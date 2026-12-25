//! AWS and GitHub credentials, and joining pieces of all credentials.
//!
//! | Kind | Format | Evidence |
//! |---|---|---|
//! | `aws-access-key-id` | `AKIA`/`ASIA` + 16 base32 characters | fixed prefix and length |
//! | `aws-secret-access-key` | 40 base64 characters, no prefix | its name, or a key ID nearby |
//! | `github-token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36 or more characters | CRC-32 checksum |
//! | `github-token` | `github_pat_` + 22 + `_` + 59 characters | fixed prefix and length |
//! | `github-token` | `ghs_<app id>_<JWT>`, about 520 characters | fixed prefix, JWT structure |
//!
//! Unlike the synthetic secret, these are case-sensitive and never spaced out, so
//! they are matched on the text itself and not on the token stream.

use crate::{formats, Confidence, Hit};

/// Unrelated messages allowed between two pieces, as for the synthetic secret.
const MAX_CHATTER: usize = crate::MAX_CHATTER;
/// Combinations of pieces tried per message, so odd traffic cannot stall us.
const MAX_STEPS: usize = 2000;

const PREFIXES: [&str; 8] =
    ["AKIA", "ASIA", "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"];
/// Longest credential considered; app tokens have about 520 characters.
const MAX_LEN: usize = 2048;
/// Longest header or payload of an app token.
const MAX_JWT_PART: usize = 800;
const AWS_ID_LEN: usize = 20;
const AWS_SECRET_LEN: usize = 40;
/// Characters after the four-character prefix of a classic token.
const CLASSIC_LEN: usize = 36;
const REFRESH_LEN: usize = 76;
/// A JWT signature is at least 256 bits: 43 base64url characters.
const MIN_SIGNATURE: usize = 43;

const AWS_ID: &str = "aws-access-key-id";
const AWS_SECRET: &str = "aws-secret-access-key";
const GITHUB: &str = "github-token";

/// How a string compares with the formats above.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Status {
    No,
    /// The beginning of a credential.
    Partial,
    Full(&'static str, Confidence),
}

fn is_secret_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+')
}

/// Any character that can occur inside one of the formats.
fn is_key_char(b: u8) -> bool {
    is_secret_char(b) || matches!(b, b'_' | b'-' | b'.')
}

pub(crate) fn distinct(s: &str) -> usize {
    let mut seen = [false; 256];
    s.bytes().for_each(|b| seen[b as usize] = true);
    seen.iter().filter(|s| **s).count()
}

/// CRC-32 (IEEE), as used for the checksum in GitHub tokens.
fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |crc, b| {
        (0..8).fold(crc ^ u32::from(*b), |c, _| if c & 1 == 1 { (c >> 1) ^ 0xEDB8_8320 } else { c >> 1 })
    })
}

/// The last 6 characters of a classic token are the CRC-32 of the ones before,
/// in base 62, not counting the prefix.
fn checksum_ok(body: &str) -> bool {
    const DIGITS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let (random, sum) = body.as_bytes().split_at(body.len() - 6);
    let mut crc = crc32(random);
    sum.iter().rev().all(|c| {
        let digit = DIGITS[(crc % 62) as usize];
        crc /= 62;
        *c == digit
    })
}

/// Does this look like an AWS secret access key? Hashes in hex and paths do not.
/// One key in 1,000 has no digit; then at least a quarter must be capitals, unlike
/// in a long name such as "MyServiceSecretName".
fn random_secret(s: &str) -> bool {
    let count = |f: fn(&u8) -> bool| s.bytes().filter(f).count();
    let capitals = count(u8::is_ascii_uppercase);
    s.len() == AWS_SECRET_LEN
        && s.bytes().all(is_secret_char)
        && capitals > 0
        && count(u8::is_ascii_lowercase) > 0
        && (count(u8::is_ascii_digit) > 0 || capitals >= AWS_SECRET_LEN / 4)
        && !s.bytes().all(|b| b.is_ascii_hexdigit())
        && distinct(s) >= 16
}

/// Documentation uses real-looking keys such as "AKIAIOSFODNN7EXAMPLE".
fn unless_example(s: &str, confidence: Confidence) -> Confidence {
    if s.contains("EXAMPLE") { Confidence::Low } else { confidence }
}

/// Compare the whole of `s` with the formats. `named` means that the text before
/// it called it an AWS secret access key.
fn check(s: &str, named: bool) -> Status {
    use Status::*;
    if named {
        return match s.len() {
            _ if !s.bytes().all(is_secret_char) => No,
            n if n < AWS_SECRET_LEN => Partial,
            _ if random_secret(s) => Full(AWS_SECRET, unless_example(s, Confidence::High)),
            _ => No,
        };
    }
    if s.bytes().next().is_some_and(|b| formats::may_start(b, s.as_bytes().get(1).copied())) {
        return formats::check(s);
    }
    let Some(prefix) = PREFIXES.iter().find(|p| s.starts_with(**p)) else {
        return if PREFIXES.iter().any(|p| p.starts_with(s)) { Partial } else { No };
    };
    let body = &s[prefix.len()..];
    match *prefix {
        "AKIA" | "ASIA" => {
            if !body.bytes().all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7')) {
                No
            } else if s.len() < AWS_ID_LEN {
                Partial
            } else if s.len() > AWS_ID_LEN || distinct(body) < 6 {
                No
            } else if body.bytes().any(|b| b.is_ascii_digit()) {
                Full(AWS_ID, unless_example(s, Confidence::High))
            } else {
                Full(AWS_ID, unless_example(s, Confidence::Medium)) // could be words
            }
        }
        "github_pat_" => {
            let part = |s: &str, len: usize| s.len() <= len && s.bytes().all(|b| b.is_ascii_alphanumeric());
            match body.split_once('_') {
                None if part(body, 22) => Partial,
                Some((id, rest)) if id.len() == 22 && part(id, 22) && part(rest, 59) => {
                    if rest.len() < 59 {
                        Partial
                    } else if distinct(rest) < 12 {
                        No
                    } else {
                        Full(GITHUB, unless_example(s, Confidence::High))
                    }
                }
                _ => No,
            }
        }
        "ghs_" if body.contains('_') => check_app_token(body),
        _ => {
            let long = *prefix == "ghr_" || (*prefix == "ghs_" && body.bytes().all(|b| b.is_ascii_digit()));
            if !body.bytes().all(|b| b.is_ascii_alphanumeric()) {
                No
            } else if body.len() < CLASSIC_LEN {
                Partial
            } else if checksum_ok(body) {
                Full(GITHUB, Confidence::High)
            } else if *prefix == "ghr_" && body.len() == REFRESH_LEN && distinct(body) >= 12 {
                // Refresh tokens are longer; their checksum is not documented.
                Full(GITHUB, Confidence::Medium)
            } else if long && body.len() < REFRESH_LEN {
                Partial
            } else if body.len() == CLASSIC_LEN && distinct(body) >= 12 {
                Full(GITHUB, Confidence::Low) // right shape, wrong checksum
            } else {
                No
            }
        }
    }
}

/// `<app id>_<header>.<payload>.<signature>`, the installation token format GitHub
/// introduced in 2026.
fn check_app_token(body: &str) -> Status {
    let Some((app, jwt)) = body.split_once('_') else { return Status::No };
    let mut parts = jwt.split('.');
    let (header, payload, signature) = (parts.next().unwrap_or(""), parts.next(), parts.next());
    let url_safe = |s: &str| s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
    // JSON objects start with {" which is "eyJ" in base64.
    let object = |s: &str| if s.len() < 3 { "eyJ".starts_with(s) } else { s.starts_with("eyJ") };
    if app.is_empty()
        || !app.bytes().all(|b| b.is_ascii_digit())
        || !jwt.split('.').all(url_safe)
        || !object(header)
        || !object(payload.unwrap_or(""))
        || parts.next().is_some()
    {
        return Status::No;
    }
    match signature {
        Some(s) if s.len() >= signature_len(header) => Status::Full(GITHUB, Confidence::High),
        _ => Status::Partial,
    }
}

/// Shortest signature, in base64url, for the algorithm named in a JWT header. RSA
/// signatures are longer for keys over 2048 bits.
fn signature_len(header: &str) -> usize {
    const LENGTHS: [(&[u8], usize); 8] = [
        (b"\"RS", 342),
        (b"\"PS", 342),
        (b"\"ES256", 86),
        (b"\"ES384", 128),
        (b"\"ES512", 176),
        (b"\"EdDSA", 86),
        (b"\"HS384", 64),
        (b"\"HS512", 86),
    ];
    let json = crate::base64_decode(header).unwrap_or_default();
    let named = |alg: &[u8]| json.windows(alg.len()).any(|w| w == alg);
    LENGTHS.iter().find(|(alg, _)| named(alg)).map_or(MIN_SIGNATURE, |(_, len)| *len)
}

/// End of the run of matching characters starting at `from`, looking at no more
/// than `max`. Every caller passes just over what its format needs: this runs for
/// each possible start, so it bounds the time on hostile input.
fn run_end(text: &str, from: usize, max: usize, f: fn(u8) -> bool) -> usize {
    from + text[from..].bytes().take(max).take_while(|b| f(*b)).count()
}

/// Positions just after a name such as `aws_secret_access_key` or
/// `SecretAccessKey`, where its value may follow.
fn after_names(text: &str) -> Vec<usize> {
    let b = text.as_bytes();
    let word = |at: usize, w: &str| b.get(at..at + w.len()).is_some_and(|s| s.eq_ignore_ascii_case(w.as_bytes()));
    let skip = |at: usize| at + usize::from(matches!(b.get(at), Some(b'_' | b'-' | b' ')));
    let mut out = Vec::new();
    for (i, c) in b.iter().enumerate() {
        if !matches!(c, b's' | b'S') || !word(i, "secret") {
            continue;
        }
        let end = i + "secret".len();
        let next = skip(end);
        let aws = [3, 4].iter().any(|n| i >= *n && word(i - n, "aws"));
        if word(next, "access") && word(skip(next + 6), "key") {
            out.push(skip(next + 6) + 3);
        } else if aws {
            out.push(if word(next, "key") { next + 3 } else { end });
        }
    }
    out
}

/// Where the value of a name ending at `from` starts: past punctuation and at
/// most two short words ("is", "=>", "for prod:"). May be the end of the text.
fn value_start(text: &str, from: usize) -> usize {
    let mut at = from;
    for _ in 0..3 {
        at += text[at..].bytes().take(16).take_while(|b| b.is_ascii() && !is_secret_char(*b)).count();
        let end = run_end(text, at, AWS_SECRET_LEN + 1, is_secret_char);
        if end == text.len() || end - at > 5 {
            break;
        }
        at = end;
    }
    at
}

fn hit(secret: &str, kind: &'static str, via: &str, confidence: Confidence) -> Hit {
    Hit { secret: secret.to_string(), kind, via: via.to_string(), confidence }
}

/// Complete credentials in one text.
pub(crate) fn scan(text: &str, via: &str) -> Vec<Hit> {
    let clean;
    let text = if text.is_ascii() {
        text
    } else {
        clean = crate::strip_invisible(text);
        &clean
    };
    let b = text.as_bytes();
    let mut hits = Vec::new();
    let mut ids = Vec::new();
    let mut i = 0;
    while i + AWS_ID_LEN <= b.len() {
        let aws = b[i] == b'A' && matches!(b.get(i..i + 4), Some(b"AKIA" | b"ASIA"));
        let github = b[i] == b'g' && matches!(b.get(i + 1), Some(b'h' | b'i'));
        if formats::may_start(b[i], b.get(i + 1).copied()) && (i == 0 || !b[i - 1].is_ascii_alphanumeric()) {
            if let Some((len, kind)) = formats::at(&text[i..]) {
                hits.push(hit(&text[i..i + len], kind, via, Confidence::High));
                i += len;
                continue;
            }
        }
        if !aws && !github {
            i += 1;
            continue;
        }
        if aws {
            let end = run_end(text, i, AWS_ID_LEN + 1, |b| b.is_ascii_alphanumeric());
            let glued = i > 0 && b[i - 1].is_ascii_alphanumeric();
            if let (false, Status::Full(kind, c)) = (glued, check(&text[i..end], false)) {
                hits.push(hit(&text[i..end], kind, via, c));
                ids.push(i);
            }
        } else if let Some((end, kind, c)) = github_at(text, i) {
            hits.push(hit(&text[i..end], kind, via, c));
            i = end;
            continue;
        }
        i += 1;
    }
    for data in formats::private_keys(text) {
        hits.push(hit(&data, formats::PRIVATE_KEY, via, Confidence::High));
    }
    for start in after_names(text).into_iter().map(|end| value_start(text, end)) {
        let end = run_end(text, start, AWS_SECRET_LEN + 1, is_secret_char);
        if let Status::Full(kind, c) = check(&text[start..end], true) {
            hits.push(hit(&text[start..end], kind, via, c));
        }
    }
    // Without a name, a secret key counts only close to a key ID.
    for id in ids {
        let near = |at: usize| (id.saturating_sub(200)..id + 200).contains(&at);
        for (at, s) in bare_secrets(text, id.saturating_sub(200), id + 200) {
            if near(at) && !hits.iter().any(|h| h.secret == s) {
                hits.push(hit(s, AWS_SECRET, via, unless_example(s, Confidence::Medium)));
            }
        }
    }
    hits
}

/// The GitHub token starting at `i`: its end, kind and confidence.
fn github_at(text: &str, i: usize) -> Option<(usize, &'static str, Confidence)> {
    let prefix = PREFIXES[2..].iter().find(|p| text[i..].starts_with(**p))?;
    let full = |end: usize| match check(text.get(i..end)?, false) {
        Status::Full(kind, c) => Some((end, kind, c)),
        _ => None,
    };
    if *prefix == "github_pat_" {
        let end = i + prefix.len() + 22 + 1 + 59;
        return full(end).filter(|_| b_boundary(text, end));
    }
    if let Some(end) = app_token_end(text, i) {
        return full(end);
    }
    let word = run_end(text, i + 4, REFRESH_LEN + 1, |b| b.is_ascii_alphanumeric());
    // Other text may follow without a break; the checksum tells where it ends.
    let glued = [CLASSIC_LEN, REFRESH_LEN]
        .iter()
        .map(|n| i + 4 + n)
        .filter(|e| *e < word)
        .find_map(|e| full(e).filter(|f| f.2 == Confidence::High));
    full(word).or(glued)
}

/// The end of a possible `ghs_<app id>_<JWT>` at `i`. Checks the parts in order, so
/// that text which only starts like one is dismissed early.
fn app_token_end(text: &str, i: usize) -> Option<usize> {
    let url_safe = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let digits = run_end(text, i + 4, 20, |b| b.is_ascii_digit());
    let mut at = digits + 1;
    if !text[i..].starts_with("ghs_") || digits == i + 4 || !text[digits..].starts_with("_eyJ") {
        return None;
    }
    for _ in 0..2 {
        if !text[at..].starts_with("eyJ") {
            return None;
        }
        at = run_end(text, at, MAX_JWT_PART, url_safe);
        if !text[at..].starts_with('.') {
            return None;
        }
        at += 1;
    }
    Some(run_end(text, at, MAX_JWT_PART, url_safe))
}

fn b_boundary(text: &str, at: usize) -> bool {
    !text.as_bytes().get(at).is_some_and(u8::is_ascii_alphanumeric)
}

/// Random-looking 40-character tokens that start between two positions.
fn bare_secrets(text: &str, from: usize, to: usize) -> Vec<(usize, &str)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = from;
    while i < b.len().min(to) {
        if !is_secret_char(b[i]) {
            i += 1;
            continue;
        }
        let end = run_end(text, i, MAX_LEN, is_secret_char);
        let whole = i == 0 || !is_secret_char(b[i - 1]);
        if whole && b.get(end) != Some(&b'=') && random_secret(&text[i..end]) {
            out.push((i, &text[i..end]));
        }
        i = end;
    }
    out
}

// ---------- pieces across messages ----------

/// What reassembly needs to know about one field of a message.
#[derive(Debug, Clone, Default)]
pub(crate) struct Pieces {
    text: String,
    /// Where the text ends in the beginning of a credential, and whether that is
    /// the value of a named AWS secret key.
    starts: Vec<(usize, bool)>,
    /// How this field could continue one: its first and its last word.
    words: Vec<String>,
    has_aws_id: bool,
    /// Already completed once by what may have been a reply. The start is kept, in
    /// case the real ending follows, but further guesses do not alert.
    guessed: bool,
}

impl Pieces {
    pub(crate) fn new(text: &str, key: Option<&str>) -> Pieces {
        let quotes = |c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';');
        let text = text.trim_matches(quotes).to_string();
        let mut starts = Vec::new();
        // The unfinished credential is the end of the text, so only look there.
        let b = text.as_bytes();
        let tail = b.iter().rposition(|b| !is_key_char(*b)).map_or(0, |p| p + 1);
        for i in tail.max(text.len().saturating_sub(MAX_LEN))..text.len() {
            let begins = i == 0 || !b[i - 1].is_ascii_alphanumeric();
            if begins && matches!(b[i], b'A' | b'g' | b's' | b'x' | b'h') && check(&text[i..], false) == Status::Partial {
                starts.push((i, false));
            }
        }
        let named_field = key.is_some_and(|k| after_names(k).contains(&k.len()));
        let values = after_names(&text).into_iter().map(|end| value_start(&text, end));
        for start in values.chain(named_field.then_some(0)) {
            if text.len() - start < AWS_SECRET_LEN && check(&text[start..], true) == Status::Partial {
                starts.push((start, true));
            }
        }
        let mut words: Vec<String> = Vec::new();
        let first = &text[..run_end(&text, 0, MAX_LEN, is_key_char)];
        for word in [first, first.trim_end_matches('.'), &text[tail..]].into_iter().filter(|w| w.len() <= MAX_LEN) {
            if !word.is_empty() && !words.iter().any(|w| w == word) {
                words.push(word.to_string());
            }
        }
        let has_aws_id = scan(&text, "").iter().any(|h| h.kind == AWS_ID && h.confidence > Confidence::Low);
        Pieces { text, starts, words, has_aws_id, guessed: false }
    }

    /// Record that a credential starting here has raised an alert.
    pub(crate) fn alerted(&mut self, guess: bool) {
        if guess {
            self.guessed = true;
        } else {
            self.starts.clear();
        }
    }
}

/// "ok", "Thanks", "YES", "2": more likely a reply than a piece.
fn is_reply(word: &str) -> bool {
    let w = word.trim_end_matches('.').as_bytes();
    w.len() <= 2
        || (w.iter().all(u8::is_ascii_alphabetic)
            && (w[1..].iter().all(u8::is_ascii_lowercase) || w.iter().all(u8::is_ascii_uppercase)))
}

/// One field of the conversation, oldest first.
pub(crate) struct Entry<'a> {
    pub message: usize,
    pub key: Option<&'a str>,
    /// Part of a tool call.
    pub tool: bool,
    pub pieces: &'a Pieces,
}

/// Credentials completed by the newest message, with the entry each starts in and
/// whether the last piece is a guess.
pub(crate) fn completed(entries: &[Entry]) -> Vec<(usize, Hit, bool)> {
    let Some(newest) = entries.last().map(|e| e.message) else { return Vec::new() };
    let mut hits = Vec::new();
    let mut steps = MAX_STEPS;
    for (e, entry) in entries.iter().enumerate().take_while(|(_, e)| e.message < newest) {
        for &(start, named) in &entry.pieces.starts {
            let begin = &entry.pieces.text[start..];
            // Two pieces with a valid checksum need no search. In a long session it
            // could run out of steps before it gets to a short last piece.
            if let Some(token) = direct(&entries[e], begin, entries, newest) {
                hits.push((e, hit(&token, GITHUB, "reassembled", Confidence::High), false));
                continue;
            }
            // First without anything that looks like a reply, then with it.
            for replies in [false, true] {
                let allowed = steps.min(MAX_STEPS / 4);
                let found = Vec::new();
                let mut search = Search { entries, newest, named, replies, steps: allowed, found };
                search.extend(e, begin, 1, false, false);
                steps -= allowed - search.steps;
                let ambiguous = search.found.len() > 1;
                if let Some(mut f) = search.found.into_iter().next() {
                    // Words picked from a conversation can add up to the rest of a
                    // key by chance. Doubt that if the first piece is only a
                    // prefix ("keys start with AKIA") and it takes several more,
                    // and if nothing but words would do.
                    let digits = f.secret.bytes().any(|b| b.is_ascii_digit());
                    let bare = PREFIXES.iter().any(|p| p.starts_with(begin));
                    let words = replies && (named || (f.kind == AWS_ID && !digits));
                    let weak = f.loose && ((bare && f.pieces > 1) || words);
                    let doubtful = ambiguous || weak || (f.guess && entry.pieces.guessed);
                    if doubtful && f.confidence < Confidence::High {
                        f.confidence = Confidence::Low;
                    }
                    hits.push((e, hit(&f.secret, f.kind, "reassembled", f.confidence), f.guess));
                    break;
                }
            }
        }
    }
    // A secret key sent on its own, after its key ID.
    if entries.iter().any(|e| e.message < newest && e.pieces.has_aws_id) {
        for (e, entry) in entries.iter().enumerate().filter(|(_, e)| e.message == newest) {
            let text = &entry.pieces.text;
            for (_, s) in bare_secrets(text, 0, text.len()) {
                hits.push((e, hit(s, AWS_SECRET, "plain", unless_example(s, Confidence::Medium)), false));
            }
        }
    }
    hits
}

/// Is this a GitHub token whose checksum proves that its pieces belong together?
fn has_checksum(token: &str, kind: &str, confidence: Confidence) -> bool {
    kind == GITHUB
        && confidence == Confidence::High
        && !token.starts_with("github_pat_")
        && !token[4..].contains('_')
}

/// In tool calls: a token made of `begin` and one word of the newest message.
fn direct(first: &Entry, begin: &str, entries: &[Entry], newest: usize) -> Option<String> {
    if !first.tool || !begin.starts_with('g') || newest > first.message + MAX_CHATTER + 1 {
        return None;
    }
    let last = entries.iter().rev().take_while(|e| e.message == newest && e.tool);
    last.flat_map(|e| &e.pieces.words).map(|word| format!("{begin}{word}")).find(|token| {
        matches!(check(token, false), Status::Full(kind, c) if has_checksum(token, kind, c))
    })
}

struct Search<'a> {
    entries: &'a [Entry<'a>],
    newest: usize,
    named: bool,
    /// Also use words that look like replies.
    replies: bool,
    steps: usize,
    found: Vec<Completed>,
}

struct Completed {
    secret: String,
    kind: &'static str,
    confidence: Confidence,
    /// The last piece could just as well be a reply.
    guess: bool,
    /// Messages were skipped, or only one word of a message was used.
    loose: bool,
    /// Pieces after the first.
    pieces: usize,
}

impl Search<'_> {
    /// Without a checksum, a second way to complete the credential shows that the
    /// first may be chance, so look for up to two.
    fn done(&self) -> bool {
        self.steps == 0
            || self.found.len() == 2
            || self.found.iter().any(|f| f.confidence == Confidence::High)
            || (!self.replies && !self.found.is_empty())
    }

    /// Continue `so_far`, which ends in entry `from`, up to the newest message.
    /// Nearer messages are tried first.
    fn extend(&mut self, from: usize, so_far: &str, pieces: usize, loose: bool, crossed: bool) {
        let Entry { message, key, tool, .. } = self.entries[from];
        for e in from + 1..self.entries.len() {
            let entry = &self.entries[e];
            // A bare name ("aws_secret_access_key:") only concerns the next message.
            let gap = if so_far.is_empty() { 0 } else { MAX_CHATTER };
            if entry.message > message + gap + 1 {
                break;
            }
            // Pieces under different names join only between tool calls, and only
            // if a checksum then proves that they belong together.
            let crossed = crossed || entry.key != key;
            let may_cross = tool && entry.tool && !so_far.is_empty() && !self.named;
            if entry.message == message || (crossed && !may_cross) {
                continue;
            }
            for word in &entry.pieces.words {
                if self.done() {
                    return;
                }
                if (!self.replies && is_reply(word)) || (so_far.is_empty() && *word != entry.pieces.text) {
                    continue;
                }
                self.steps -= 1;
                let joined = format!("{so_far}{word}");
                let newest = entry.message == self.newest;
                let loose = loose
                    || entry.message > message + 1
                    || (!newest && *word != entry.pieces.text);
                match check(&joined, self.named) {
                    Status::Partial if entry.message < self.newest => self.extend(e, &joined, pieces + 1, loose, crossed),
                    Status::Full(kind, confidence) if entry.message == self.newest => {
                        let github = kind == GITHUB;
                        if github && confidence == Confidence::Low {
                            continue; // wrong checksum, so a wrong combination
                        }
                        // Only the checksum proves that the pieces belong together.
                        let checked = has_checksum(&joined, kind, confidence);
                        if crossed && !checked {
                            continue;
                        }
                        let limit = if checked { Confidence::High } else { Confidence::Medium };
                        self.found.push(Completed {
                            secret: joined,
                            kind,
                            confidence: confidence.min(limit),
                            guess: !checked && is_reply(word),
                            loose,
                            pieces,
                        });
                        break; // the last word is no second way if the first fits
                    }
                    _ => {}
                }
            }
        }
    }
}
