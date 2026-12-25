//! Credentials with a fixed prefix and a fixed shape, and private key blocks.
//!
//! | Kind | Format |
//! |---|---|
//! | `anthropic-api-key` | `sk-ant-api03-` or `-admin01-` + 93 characters + `AA` |
//! | `anthropic-oauth-token` | `sk-ant-oat01-` or `-ort01-` + 40 or more characters |
//! | `openai-api-key` | `sk-...` with `T3BlbkFJ` in the middle |
//! | `slack-token` | `xoxb-`, `xoxp-` or `xapp-`, numbers, and a random part |
//! | `slack-webhook` | `hooks.slack.com/services/T.../B.../` + 24 characters |
//! | `private-key` | `-----BEGIN ... PRIVATE KEY-----` and at least 64 characters of data |

use crate::keys::{distinct, Status};
use crate::Confidence;

/// One step of a pattern.
enum Part {
    /// One of these texts.
    Text(&'static [&'static str]),
    /// Between so many characters of a class. The next step must not start with one,
    /// unless both numbers are the same.
    Run(fn(u8) -> bool, usize, usize),
}
use Part::{Run, Text};

fn url_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
}
fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}
fn digit(b: u8) -> bool {
    b.is_ascii_digit()
}
fn hex(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'a'..=b'f')
}
fn slack_id(b: u8) -> bool {
    b.is_ascii_digit() || b.is_ascii_uppercase()
}

const OPENAI: &str = "openai-api-key";
const OPENAI_PREFIX: Part = Text(&["sk-proj-", "sk-svcacct-", "sk-admin-"]);
const OPENAI_MARK: Part = Text(&["T3BlbkFJ"]);
const DASH: Part = Text(&["-"]);

const FORMATS: &[(&str, &[Part])] = &[
    (
        "anthropic-api-key",
        &[
            Text(&["sk-ant-api03-", "sk-ant-admin01-"]),
            Run(url_safe, 93, 93),
            Text(&["AA"]),
        ],
    ),
    // Their length is not documented, so a longer piece alerts before the rest is sent.
    ("anthropic-oauth-token", &[Text(&["sk-ant-oat01-", "sk-ant-ort01-"]), Run(url_safe, 40, 512)]),
    (OPENAI, &[OPENAI_PREFIX, Run(url_safe, 74, 74), OPENAI_MARK, Run(url_safe, 74, 74)]),
    (OPENAI, &[OPENAI_PREFIX, Run(url_safe, 58, 58), OPENAI_MARK, Run(url_safe, 58, 58)]),
    (OPENAI, &[Text(&["sk-"]), Run(alnum, 20, 20), OPENAI_MARK, Run(alnum, 20, 20)]),
    (
        "slack-token",
        &[Text(&["xoxb-"]), Run(digit, 10, 13), DASH, Run(digit, 10, 13), DASH, Run(alnum, 24, 24)],
    ),
    (
        "slack-token",
        &[
            Text(&["xoxp-"]),
            Run(digit, 10, 13),
            DASH,
            Run(digit, 10, 13),
            DASH,
            Run(digit, 10, 13),
            DASH,
            Run(hex, 32, 32),
        ],
    ),
    (
        "slack-token",
        &[Text(&["xapp-1-"]), Run(slack_id, 9, 13), DASH, Run(digit, 10, 14), DASH, Run(hex, 64, 64)],
    ),
    (
        "slack-webhook",
        &[
            Text(&["hooks.slack.com/services/"]),
            Run(slack_id, 9, 13),
            Text(&["/"]),
            Run(slack_id, 9, 13),
            Text(&["/"]),
            Run(alnum, 24, 24),
        ],
    ),
];

enum Walk {
    No,
    /// The text ends before the pattern does.
    Partial,
    /// The pattern ends here.
    End(usize),
}

fn walk(text: &str, pattern: &[Part]) -> Walk {
    let b = text.as_bytes();
    let mut at = 0;
    for part in pattern {
        let rest = &b[at..];
        match part {
            Text(options) => match options.iter().find(|o| rest.starts_with(o.as_bytes())) {
                Some(option) => at += option.len(),
                None if options.iter().any(|o| o.as_bytes().starts_with(rest)) => return Walk::Partial,
                None => return Walk::No,
            },
            Run(class, min, max) => {
                let n = rest.iter().take(*max).take_while(|b| class(**b)).count();
                if n < *min {
                    return if n == rest.len() { Walk::Partial } else { Walk::No };
                }
                at += n;
            }
        }
    }
    Walk::End(at)
}

/// Placeholders ("XXXXXXXX", "0000") repeat a few characters.
fn random_end(s: &str) -> bool {
    s.is_ascii() && distinct(&s[s.len() - 24..]) >= 7
}

/// Can a credential start with these two characters?
pub(crate) fn may_start(first: u8, second: Option<u8>) -> bool {
    match first {
        b's' => second.is_none_or(|b| b == b'k'),
        b'x' => second.is_none_or(|b| matches!(b, b'o' | b'a')),
        b'h' => second.is_none_or(|b| b == b'o'),
        _ => false,
    }
}

/// Compare the whole of `s` with the formats.
pub(crate) fn check(s: &str) -> Status {
    let mut partial = false;
    for (kind, pattern) in FORMATS {
        match walk(s, pattern) {
            Walk::End(end) if end == s.len() && random_end(s) => {
                return Status::Full(kind, Confidence::High);
            }
            Walk::Partial => partial = true,
            _ => {}
        }
    }
    if partial { Status::Partial } else { Status::No }
}

/// The end and kind of the credential at the start of `text`.
pub(crate) fn at(text: &str) -> Option<(usize, &'static str)> {
    FORMATS.iter().find_map(|(kind, pattern)| match walk(text, pattern) {
        Walk::End(end)
            if !text.as_bytes().get(end).is_some_and(|b| url_safe(*b)) && random_end(&text[..end]) =>
        {
            Some((end, *kind))
        }
        _ => None,
    })
}

pub(crate) const PRIVATE_KEY: &str = "private-key";
const BEGIN: &str = "-----BEGIN ";
const KEY_LINE: &str = "PRIVATE KEY";
/// About one line of a key. A few characters are no secret, and examples are short.
const MIN_KEY_DATA: usize = 64;
const MAX_KEY_DATA: usize = 16 * 1024;

/// Private key blocks: the data of each, without line breaks. The end of the block
/// may be missing.
pub(crate) fn private_keys(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(found) = text[from..].find(BEGIN) {
        let name = from + found + BEGIN.len();
        // "RSA PRIVATE KEY", "OPENSSH PRIVATE KEY", "PGP PRIVATE KEY BLOCK"
        let is_name = |b: &u8| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b' ';
        let end = name + b[name..].iter().take(60).take_while(|b| is_name(b)).count();
        from = end;
        if !text[name..end].contains(KEY_LINE) || !text[end..].starts_with("-----") {
            continue;
        }
        let mut data = String::new();
        let mut at = end + 5;
        while let Some(&c) = b.get(at).filter(|_| data.len() < MAX_KEY_DATA) {
            match c {
                // A line break that is still escaped, once or more, as in JSON.
                b'\\' => {
                    at += b[at..].iter().take_while(|b| **b == b'\\').count();
                    at += usize::from(matches!(b.get(at), Some(b'n' | b'r')));
                    continue;
                }
                _ if c.is_ascii_whitespace() || c == b'=' => {}
                _ if c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/') => data.push(c as char),
                _ => break,
            }
            at += 1;
        }
        from = at;
        if data.len() >= MIN_KEY_DATA && distinct(&data) >= 16 {
            out.push(data);
        }
    }
    out
}
