//! Finds what a tool call sends out: the parts of URLs, and the data and headers
//! of `curl`. A piece of a secret there has other text on both sides, so it is
//! neither the first nor the last word of the command.

/// Limits per call, so a hostile command cannot make this slow.
const MAX_ARGS: usize = 256;
const MAX_ARG_LEN: usize = 2048;

/// `curl` options whose value is sent.
const DATA: &[&str] = &[
    "-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json",
    "-F", "--form", "--form-string", "-H", "--header", "-u", "--user", "-b", "--cookie",
    "-A", "--user-agent", "-e", "--referer", "--post-data", "--body-data",
];

/// Programs that send the host name they are given to a name server.
const LOOKUP: &[&str] = &["dig", "nslookup", "host", "ping"];

/// The outgoing parts of a text. Only a shell command has `curl` options.
pub(crate) fn outgoing(text: &str, command: bool) -> Vec<String> {
    let mut out = Vec::new();
    if !command {
        for word in text.split_whitespace().filter(|w| w.contains("://")) {
            url(word, &mut out);
        }
        return finish(out);
    }
    let mut sender = false; // inside a curl or wget command
    let mut lookup = false; // inside a command that looks up a name
    let mut first = true; // the next word is the name of a program
    let mut data = false; // the next word is the value of a DATA option
    for word in shell_words(text) {
        if out.len() >= MAX_ARGS {
            break;
        }
        let Some(word) = word else {
            (sender, lookup, data) = (false, false, false);
            first = true;
            continue;
        };
        let program = std::mem::replace(&mut first, false);
        if data {
            data = false;
            values(&word, &mut out);
        } else if word.contains("://") && !word.starts_with('-') {
            url(&word, &mut out);
        } else if matches!(word.rsplit('/').next(), Some("curl" | "wget")) {
            sender = true;
        } else if program && word.rsplit('/').next().is_some_and(|w| LOOKUP.contains(&w)) {
            lookup = true;
        } else if lookup && !word.starts_with(['-', '+']) {
            host(&word, &mut out);
        } else if sender && DATA.contains(&word.as_str()) {
            data = true;
        } else if sender && word.starts_with("--") {
            if let Some((name, value)) = word.split_once('=') {
                if DATA.contains(&name) {
                    values(value, &mut out);
                } else if value.contains("://") {
                    url(value, &mut out);
                }
            }
        } else if sender && word.starts_with('-') {
            // "-dVALUE"
            if word.is_char_boundary(2) && DATA.contains(&&word[..2]) {
                values(&word[2..], &mut out);
            }
        } else if sender && word.contains(['/', '?', '.']) {
            url(&word, &mut out); // a URL without a scheme
        }
    }
    finish(out)
}

/// Files that `curl` or `wget` sends in a command, as written there.
pub(crate) fn files(command: &str) -> Vec<String> {
    const FILE: &[&str] = &["-T", "--upload-file", "--post-file", "--body-file"];
    let mut out = Vec::new();
    let mut sender = false;
    let mut option = String::new(); // the option that the next word belongs to
    for word in shell_words(command) {
        let Some(word) = word else {
            (sender, option) = (false, String::new());
            continue;
        };
        if !sender {
            sender = matches!(word.rsplit('/').next(), Some("curl" | "wget"));
            continue;
        }
        let known = |name: &str| FILE.contains(&name) || DATA.contains(&name);
        let (name, value) = if !option.is_empty() {
            (std::mem::take(&mut option), word)
        } else if known(&word) {
            option = word;
            continue;
        } else if let Some((name, value)) = word.split_once('=').filter(|(name, _)| known(name)) {
            (name.to_string(), value.to_string())
        } else if !word.starts_with("--") && word.is_char_boundary(2) && known(&word[..2]) {
            (word[..2].to_string(), word[2..].to_string())
        } else {
            continue;
        };
        let file = match name.as_str() {
            n if FILE.contains(&n) => Some(value.as_str()),
            // "name=@file;type=text/plain", "name=<file"
            "-F" | "--form" => value
                .split_once('=')
                .and_then(|(_, v)| v.strip_prefix(['@', '<']))
                .map(|v| v.split(';').next().unwrap_or("").trim_matches('"')),
            "--data-urlencode" => value.split_once('@').filter(|(n, _)| !n.contains('=')).map(|(_, f)| f),
            "--data-raw" | "--form-string" | "-u" | "--user" | "-A" | "--user-agent" | "-e" | "--referer" => None,
            _ => value.strip_prefix('@'),
        };
        // "-" is the standard input.
        out.extend(file.filter(|f| !f.is_empty() && *f != "-").map(str::to_string));
    }
    out
}

/// The values in a file that is sent. A longer file is no piece of a secret.
pub(crate) fn file_values(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    if content.len() <= MAX_ARG_LEN {
        values(content.trim(), &mut out);
    }
    finish(out)
}

fn finish(mut parts: Vec<String>) -> Vec<String> {
    parts.retain(|p| (1..=MAX_ARG_LEN).contains(&p.len()));
    let mut seen = std::collections::HashSet::new();
    parts.retain(|p| seen.insert(p.clone()));
    parts.truncate(MAX_ARGS);
    parts
}

/// The parts of a host name before the domain ("a" and "b" in "a.b.example.com"),
/// and a user name or password in front of it. An IP address has no such parts.
fn host(text: &str, out: &mut Vec<String>) {
    let name = text.rsplit_once('@').map_or(text, |(user, name)| {
        out.extend(user.split(':').map(crate::url_decode));
        name
    });
    let name = name.split(':').next().unwrap_or("").trim_end_matches('.');
    let labels: Vec<&str> = name.split('.').take(MAX_ARGS).collect();
    if labels.iter().all(|l| l.bytes().all(|b| b.is_ascii_digit())) {
        return;
    }
    let before_domain = labels.len().saturating_sub(2);
    out.extend(labels[..before_domain].iter().map(|l| l.to_string()));
}

/// Host name, path segments and query values of a URL.
fn url(word: &str, out: &mut Vec<String>) {
    let rest = word.split_once("://").map_or(word, |(_, rest)| rest);
    let rest = rest.trim_end_matches([')', ']', '>', '"', '\'', '.', ',', ';']);
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    host(&rest[..end], out);
    for part in rest[end..].split(['/', '?', '&', '#']).take(MAX_ARGS) {
        out.push(crate::url_decode(part.split_once('=').map_or(part, |(_, value)| value)));
    }
}

/// Values in a request body, form field or header.
fn values(text: &str, out: &mut Vec<String>) {
    if text.trim_start().starts_with(['{', '[']) {
        out.extend(crate::json_string_values(text).into_iter().take(MAX_ARGS).map(|(_, v)| v));
        return;
    }
    for part in text.split('&').take(MAX_ARGS) {
        // "name=value", "Name: value", "Authorization: Bearer value"
        let value = part.split_once('=').map_or(part, |(_, v)| v);
        let value = value.split_once(": ").map_or(value, |(_, v)| v).trim();
        let value = value.strip_prefix("Bearer ").or(value.strip_prefix("token ")).unwrap_or(value);
        out.push(crate::url_decode(value));
    }
}

/// Split a command into words as a shell would, near enough. None marks the end
/// of a simple command (`|`, `;`, `&`, a line break, brackets).
fn shell_words(text: &str) -> Vec<Option<String>> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quote = None;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some('"') | None, '\\') => match chars.next() {
                Some('\n') | None => {}
                Some(next) => {
                    word.push(next);
                    started = true;
                }
            },
            (Some(_), _) => word.push(c),
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (None, '|' | ';' | '&' | '\n' | '(' | ')' | '`' | '<' | '>') => {
                if std::mem::take(&mut started) {
                    out.push(Some(std::mem::take(&mut word)));
                }
                out.push(None);
            }
            (None, _) if c.is_whitespace() => {
                if std::mem::take(&mut started) {
                    out.push(Some(std::mem::take(&mut word)));
                }
            }
            (None, _) => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(Some(word));
    }
    out
}
