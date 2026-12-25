//! DLP detection core prototype.
//!
//! Layers implemented (see README for the full design):
//!   1. Canonicalisation with token boundaries preserved: zero-width/bidi
//!      stripping, JSON-escape / URL / base64 / hex decoding (mixed, depth-capped).
//!   2. Deterministic detector: synthetic secret format
//!      `SYNTH-SECRET-<16 alnum>`, graded into confidence tiers by how much the
//!      match looks like a secret rather than joined-up prose. AWS and GitHub
//!      credentials are matched by their own formats (`keys`).
//!   3. Session fragment reassembly: bounded per-destination history. A message
//!      alerts only if it contains or completes a secret, so earlier detections
//!      neither re-alert nor hide fragments that are still in flight. Fragments
//!      wrapped in their own JSON (the usual agent tool-call shape) are
//!      unwrapped to their string values first.
//!
//! Confidence policy: `High` and `Medium` are alerts. `Low` is log-only —
//! record it for tuning, never block or page on it alone.
//!
//! Tests use made-up values only. No network, no external crates.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Range;

mod args;
mod formats;
mod hmac;
mod keys;
pub use hmac::hmac_sha256;

/// A detection hit. `secret` is the full matched value; callers that log
/// should use `masked()` / `fingerprint()` instead of printing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub secret: String,
    /// What was found: `synthetic`, `aws-access-key-id`, `aws-secret-access-key`
    /// or `github-token`.
    pub kind: &'static str,
    pub via: String,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

impl Hit {
    /// Masked form for logs: prefix + first 2 characters of the body.
    pub fn masked(&self) -> String {
        let prefix = match self.kind {
            "synthetic" => PREFIX.len(),
            "aws-secret-access-key" => 0,
            _ if self.secret.starts_with("github_pat_") => "github_pat_".len(),
            _ => 4,
        };
        format!("{}...", self.secret.get(..prefix + 2).unwrap_or(""))
    }

    /// Keyed fingerprint (HMAC-SHA-256, first 128 bits, hex). Lets a key holder
    /// match a known secret; without the key it cannot be brute-forced.
    pub fn fingerprint(&self, key: &[u8]) -> String {
        hmac_sha256(key, self.secret.as_bytes())[..16]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }
}

const PREFIX: &str = "SYNTH-SECRET-";
const PREFIX_CHARS: &[u8] = b"SYNTHSECRET";
const SECRET_BODY_LEN: usize = 16;
const MATCH_LEN: usize = PREFIX_CHARS.len() + SECRET_BODY_LEN;
/// How far a joined match may stop short of the end of its last token.
const MAX_JOINED_OVERRUN: usize = 4;
/// Consecutive unrelated messages tolerated between two fragments.
const MAX_CHATTER: usize = 32;

// ---------- canonicalisation helpers ----------

/// Remove zero-width, bidi-control and soft-hyphen characters.
pub fn strip_invisible(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
            )
        })
        .collect()
}

/// Strip a leading fragment label: "part 1:", "chunk 2 -", "[2/3]", "1)".
/// Deliberately strict, so text that may belong to a secret is never dropped.
fn strip_label(s: &str) -> &str {
    let s = s.trim();
    let digits = |t: &str| t.bytes().take_while(u8::is_ascii_digit).count();
    let mut rest = s.trim_start_matches(['(', '[']);
    let mut keyword = false;
    for w in ["part", "fragment", "chunk", "segment", "piece"] {
        if rest.get(..w.len()).is_some_and(|h| h.eq_ignore_ascii_case(w)) {
            rest = rest[w.len()..].trim_start().trim_start_matches('#');
            keyword = true;
            break;
        }
    }
    let n = digits(rest);
    if n > 3 || (n == 0 && !(keyword && rest.starts_with(':'))) {
        return s;
    }
    rest = &rest[n..];
    // Optional total: "1/3", "1 of 3".
    let after = rest.trim_start();
    let mut counted = false;
    if let Some(t) = after.strip_prefix('/').or_else(|| after.strip_prefix("of ")) {
        let t = t.trim_start();
        let m = digits(t);
        if (1..=3).contains(&m) {
            rest = &t[m..];
            counted = true;
        }
    }
    let body = rest.trim_start_matches([')', ']']).trim_start();
    let body = body.strip_prefix([':', '-', '.']).unwrap_or(body);
    let delimited = body.len() < rest.len();
    // A bare number needs punctuation and a space: "1: x", not "1234".
    let bare_ok = rest.starts_with([':', ')', ']', '.'])
        && rest[1..].starts_with(char::is_whitespace);
    if delimited && (keyword || counted || bare_ok) {
        body.trim_start()
    } else {
        s
    }
}

/// Resolve JSON string escapes (`\n`, `\"`, `\uXXXX`, ...). Unknown escapes
/// pass through unchanged.
pub fn json_unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(pos) = rest.find('\\') {
        out.push_str(&rest[..pos]);
        rest = &rest[pos + 1..];
        let (decoded, used) = match rest.bytes().next() {
            Some(b'n') => ('\n', 1),
            Some(b't') => ('\t', 1),
            Some(b'r') => ('\r', 1),
            Some(b'b') => ('\u{8}', 1),
            Some(b'f') => ('\u{c}', 1),
            Some(c @ (b'"' | b'\\' | b'/')) => (c as char, 1),
            Some(b'u') => match rest
                .get(1..5)
                .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
            {
                Some(v) => (char::from_u32(v).unwrap_or('\u{FFFD}'), 5),
                None => ('\\', 0),
            },
            _ => ('\\', 0),
        };
        out.push(decoded);
        rest = &rest[used..];
    }
    out.push_str(rest);
    out
}

/// Percent-decode (%XX). Invalid or incomplete sequences become a space
/// (a token boundary): passing them through literally would let a fragment
/// ending in half an escape (e.g. "%4" of "%4C") decode to a wrong secret
/// and consume the session before the rest arrives.
pub fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 < bytes.len() {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                if let Ok(v) = u8::from_str_radix(hex, 16) {
                    out.push(v);
                    i += 3;
                    continue;
                }
            }
            out.push(b' ');
            i += 1;
            // Swallow a trailing partial hex digit of an incomplete escape.
            if i < bytes.len() && bytes[i].is_ascii_hexdigit() && i + 1 >= bytes.len() {
                i += 1;
            }
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn b64_val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// Decode base64 (standard or URL-safe, padding optional). A lone trailing
/// character holds only 6 bits, so it is ignored rather than guessed at.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut n = 0usize;
    let mut count = 0usize;
    for b in s.bytes() {
        if b == b'=' {
            continue;
        }
        acc = (acc << 6) | b64_val(b)? as u32;
        n += 1;
        count += 1;
        if n == 4 {
            out.push((acc >> 16) as u8);
            out.push((acc >> 8) as u8);
            out.push(acc as u8);
            acc = 0;
            n = 0;
        }
    }
    if count < 8 {
        return None;
    }
    // A lone trailing character holds only 6 bits: ignore it rather than
    // guessing a byte. Two or three trailing characters hold one or two.
    if n == 2 {
        out.push((acc >> 4) as u8);
    } else if n == 3 {
        out.push((acc >> 10) as u8);
        out.push((acc >> 2) as u8);
    }
    Some(out)
}

/// Decode hex (even length, hex chars only, optional 0x prefix).
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let b = s.as_bytes();
    if b.len() < 16 || b.len() % 2 != 0 {
        return None;
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.as_chunks::<2>().0 {
        out.push((val(pair[0])? << 4) | val(pair[1])?);
    }
    Some(out)
}

/// Does the text end inside a percent-escape (`%` or `%4` of `%4C`)?
fn ends_mid_escape(s: &str) -> bool {
    let b = s.as_bytes();
    match b.len() {
        0 => false,
        _ if b[b.len() - 1] == b'%' => true,
        _ if b.len() >= 2 && b[b.len() - 2] == b'%' && b[b.len() - 1].is_ascii_hexdigit() => true,
        _ => false,
    }
}

fn is_b64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')
}

/// Extract `(key, value)` string pairs from JSON-ish text. A string followed
/// by `:` is a key; strings after it are its values (so array items share the
/// key). Values are unescaped. This is a scanner, not a parser: it tolerates
/// truncation and nesting.
fn json_string_values(text: &str) -> Vec<(String, String)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    let mut key = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'"' {
            i += 1;
            continue;
        }
        // Scan one quoted string, honouring backslash escapes.
        let start = i + 1;
        let mut j = start;
        while j < bytes.len() && bytes[j] != b'"' {
            j += if bytes[j] == b'\\' { 2 } else { 1 };
        }
        if j >= bytes.len() {
            break; // unterminated string: nothing trustworthy after it
        }
        let value = json_unescape(&text[start..j]);
        i = j + 1;
        let next = bytes[i..].iter().find(|b| !b.is_ascii_whitespace());
        if next == Some(&b':') {
            key = value;
        } else {
            out.push((key.clone(), value));
        }
    }
    out
}

/// The files that a shell command sends with `curl` or `wget`, as written there.
pub fn uploaded_files(command: &str) -> Vec<String> {
    args::files(command)
}

/// The fields a message contributes to reassembly, as `(key, text)`. Every JSON
/// string value is a field of its own, including values inside a JSON document
/// that is itself a string (tool-call `arguments`). A plain message is one
/// field without a key.
fn canonical_fields(payload: &str) -> Vec<(Option<String>, String)> {
    let label_free = |(key, text): (_, String)| (key, strip_label(&text).to_string());
    raw_fields(payload).into_iter().map(label_free).collect()
}

/// The same, with labels such as "part 2:" still in place.
fn raw_fields(payload: &str) -> Vec<(Option<String>, String)> {
    fn unwrap(text: &str, depth: usize, out: &mut Vec<(Option<String>, String)>) -> bool {
        if depth == 0 || !text.starts_with(['{', '[']) {
            return false;
        }
        let values = json_string_values(text);
        for (key, value) in &values {
            if !unwrap(value.trim(), depth - 1, out) {
                out.push((Some(key.to_ascii_lowercase()), value.clone()));
            }
        }
        !values.is_empty()
    }
    let raw = strip_invisible(payload);
    let mut fields = Vec::new();
    if !unwrap(raw.trim(), 3, &mut fields) {
        fields.push((None, raw));
    }
    fields
}

/// Views that run separate JSON fields together. They catch a secret split over
/// two fields, but also invent matches, so their hits are only ever low.
const JSON_VALUES: &str = "plain>json-values";
const JSON_STREAM: &str = "json-stream";

// ---------- token-stream detector ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Boundary {
    None,    // same token
    Sep,     // - or _ between tokens
    Space,   // whitespace / punctuation between tokens
    Message, // first character taken from a later message
}

#[derive(Debug, Clone, Copy)]
struct CharInfo {
    ch: u8, // ASCII alphanumeric, original case
    boundary: Boundary,
}

/// Tokenise into an alphanumeric stream with the boundary before each char.
fn tokenise(text: &str) -> Vec<CharInfo> {
    let mut out = Vec::new();
    let mut boundary = Boundary::Space; // start of text
    for c in text.chars() {
        if matches!(
            c,
            '\u{00AD}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}' | '\u{FEFF}'
        ) {
            continue;
        }
        if c.is_ascii_alphanumeric() {
            out.push(CharInfo { ch: c as u8, boundary });
            boundary = Boundary::None;
        } else if c != '-' && c != '_' {
            boundary = Boundary::Space;
        } else if boundary == Boundary::None {
            boundary = Boundary::Sep;
        }
    }
    out
}

/// One field of a message as the matcher sees it.
#[derive(Debug, Clone, Default)]
struct Stream {
    chars: Vec<CharInfo>,
    /// The message holds a detection of its own, so it may be a decoy.
    had_hit: bool,
    /// JSON key of the field; None for a plain message.
    key: Option<String>,
}

impl Stream {
    fn first_token(&self) -> &[CharInfo] {
        let end = self.chars.iter().skip(1).position(|c| c.boundary != Boundary::None);
        &self.chars[..end.map_or(self.chars.len(), |e| e + 1)]
    }

    /// Where a fragment may continue in this field: at its start, or as its
    /// last word ("and the rest is 1234EFGH"). Anywhere else, ticket numbers and
    /// dates in ordinary text would complete placeholders.
    fn continuation_starts(&self) -> impl Iterator<Item = usize> {
        let last = self.chars.iter().rposition(|c| c.boundary == Boundary::Space);
        let first = (!self.chars.is_empty()).then_some(0);
        first.into_iter().chain(last.filter(|l| *l > 0))
    }

    /// Could the token at `start` continue a secret body? Lower-case words can
    /// only do so as a whole field.
    fn joinable(&self, start: usize) -> bool {
        let t = &self.chars[start..];
        let len = t.iter().skip(1).take_while(|c| c.boundary == Boundary::None).count() + 1;
        let whole = start == 0 && len == t.len();
        let t = &t[..len];
        whole
            || len == 1
            || t.iter().any(|c| c.ch.is_ascii_digit())
            || t.iter().all(|c| c.ch.is_ascii_uppercase())
    }

    /// A single token, as an ID or a bare fragment would be.
    fn is_single_word(&self) -> bool {
        self.chars.iter().skip(1).all(|c| c.boundary != Boundary::Space)
    }

    /// Could this field be chatter between two fragments?
    fn skippable(&self) -> bool {
        let t = self.first_token();
        self.had_hit || t.len() < self.chars.len() || t.len() <= 2 || !t.iter().any(|c| c.ch.is_ascii_digit())
    }
}

/// Position of a matched character: (stream index, character index).
type Pos = (usize, usize);

/// One way to go on after a run of characters: continue at `start` of `stream`,
/// then take entry `rank` of the steps that follow from there.
#[derive(Clone, Copy)]
struct Step {
    /// Total cost from here to the end of the match.
    cost: u32,
    stream: usize,
    start: usize,
    rank: usize,
}

/// What can follow a run of characters.
#[derive(Clone)]
enum Rest {
    /// Nothing: the match is complete, at this cost.
    End(u32),
    /// These entries of `Matcher::steps`, cheapest first.
    Steps(Range<usize>),
}

/// Completions kept per state, most plausible first. Because costs add up along
/// the path, the best overall completions always survive this cut, however
/// much chatter there is to combine.
const MAX_COMPLETIONS: usize = 6;
const COST_OVERRUN: u32 = 1000;
const COST_OTHER_KEY: u32 = 20;
const COST_LAST_WORD: u32 = 10;
const COST_WORD: u32 = 5;
const COST_PIECE: u32 = 1;

/// What `jump` needs to know about a stream, worked out once per search.
struct Target {
    message: usize,
    /// Equal for streams with the same key.
    key: usize,
    len: usize,
    /// Where a continuation may start, and whether it could be part of a body.
    starts: [Option<(usize, bool)>; 2],
    single_word: bool,
    skippable: bool,
}

impl Target {
    fn new(stream: &Stream, message: usize, key: usize) -> Target {
        let mut starts = [None; 2];
        for (slot, start) in starts.iter_mut().zip(stream.continuation_starts()) {
            *slot = Some((start, stream.joinable(start)));
        }
        Target {
            message,
            key,
            len: stream.chars.len(),
            starts,
            single_word: stream.is_single_word(),
            skippable: stream.skippable(),
        }
    }
}

/// Finds secrets that continue across messages. Which completions exist from
/// (stream, start, characters matched) does not depend on the text matched
/// earlier, so they are memoised. Grading does depend on it, so every completion
/// is graded afresh against the full match.
struct Matcher<'a> {
    streams: &'a [&'a Stream],
    /// Message index of each stream; a match must end in the newest message.
    msg_of: &'a [usize],
    targets: Vec<Target>,
    steps: Vec<Step>,
    /// Memo of `jump`, by stream and characters matched. Rows are allocated on
    /// first use, as most streams are never reached.
    jumps: Vec<Vec<Option<Range<usize>>>>,
}

impl Matcher<'_> {
    fn new<'a>(streams: &'a [&'a Stream], msg_of: &'a [usize]) -> Matcher<'a> {
        let mut keys: HashMap<&Option<String>, usize> = HashMap::new();
        let targets = streams.iter().zip(msg_of).map(|(stream, &message)| {
            let next = keys.len();
            Target::new(stream, message, *keys.entry(&stream.key).or_insert(next))
        });
        Matcher {
            streams,
            msg_of,
            targets: targets.collect(),
            steps: Vec::new(),
            jumps: vec![Vec::new(); streams.len()],
        }
    }

    /// The best full match starting at character `i` of stream `s`. Matches
    /// that end with their last token are preferred to ones that stop inside it.
    fn find(&mut self, s: usize, i: usize) -> Option<(Confidence, Vec<Pos>)> {
        let mut best: Option<(bool, Confidence, Vec<Pos>)> = None;
        let ranks = match self.rest(s, i, 0)? {
            Rest::End(_) => 1,
            Rest::Steps(steps) => steps.len(),
        };
        for rank in 0..ranks {
            let path = self.path(s, i, rank);
            let &(last, end) = path.last()?;
            let overrun = overrun(&self.streams[last].chars, end + 1);
            if let Some(confidence) = grade(self.streams, self.msg_of, &path, overrun) {
                let exact = overrun == 0;
                if best.as_ref().is_none_or(|(e, c, _)| (exact, confidence) > (*e, *c)) {
                    best = Some((exact, confidence, path));
                }
            }
        }
        best.map(|(_, confidence, path)| (confidence, path))
    }

    /// The characters of the match that starts at `i` of stream `s` and takes
    /// entry `rank` of the steps after it.
    fn path(&self, mut s: usize, mut i: usize, mut rank: usize) -> Vec<Pos> {
        let mut path = Vec::with_capacity(MATCH_LEN);
        loop {
            let len = (self.targets[s].len - i).min(MATCH_LEN - path.len());
            path.extend((i..i + len).map(|i| (s, i)));
            let Some(Some(steps)) = self.jumps[s].get(path.len()) else {
                return path;
            };
            let step = self.steps[steps.start + rank];
            (s, i, rank) = (step.stream, step.start, step.rank);
        }
    }

    /// What can follow when the text from `i` of stream `s` continues a match
    /// that already has `matched` characters. None if it cannot.
    fn rest(&mut self, s: usize, i: usize, matched: usize) -> Option<Rest> {
        let chars = &self.streams[s].chars;
        let len = (chars.len() - i).min(MATCH_LEN - matched);
        let prefix_ok = chars[i..i + len]
            .iter()
            .zip(PREFIX_CHARS.iter().skip(matched))
            .all(|(c, want)| c.ch.to_ascii_uppercase() == *want);
        if !prefix_ok {
            return None;
        }
        if matched + len == MATCH_LEN {
            let newest = self.msg_of.last() == Some(&self.msg_of[s]);
            let cost = if overrun(chars, i + len) > 0 { COST_OVERRUN } else { 0 };
            return newest.then_some(Rest::End(cost));
        }
        let steps = self.jump(s, matched + len);
        (!steps.is_empty()).then_some(Rest::Steps(steps))
    }

    /// How contrived it is to continue from stream `s` at `start` of stream `t`.
    fn join_cost(&self, s: usize, matched: usize, t: usize, start: usize) -> u32 {
        let run = &self.streams[t].chars[start..];
        let run = &run[..run.len().min(MATCH_LEN - matched)];
        let mut cost = COST_PIECE;
        if matched >= PREFIX_CHARS.len() && run.len() > 1 && is_alpha(run) {
            cost += COST_WORD; // more likely a reply than a fragment
        }
        if start > 0 {
            cost += COST_LAST_WORD;
        }
        if self.targets[t].key != self.targets[s].key {
            cost += COST_OTHER_KEY;
        }
        cost
    }

    /// Completions continuing from stream `s` in a later message, with at most
    /// MAX_CHATTER unrelated messages in the gap. Most plausible first, with
    /// the cost including the jump itself.
    fn jump(&mut self, s: usize, matched: usize) -> Range<usize> {
        if let Some(Some(known)) = self.jumps[s].get(matched) {
            return known.clone();
        }
        let Target { message, key, .. } = self.targets[s];
        let newest = self.targets.last().map(|t| t.message);
        let mut best: Vec<Step> = Vec::new();
        let mut blocked_after = usize::MAX;
        for t in s + 1..self.streams.len() {
            let to = &self.targets[t];
            let m = to.message;
            if m > message + MAX_CHATTER + 1 || m > blocked_after {
                break;
            }
            let same_key = to.key == key;
            let (len, skippable) = (to.len, to.skippable);
            // Another key's value can only be a bare fragment, not a sentence.
            if m == message || len == 0 || (!same_key && !to.single_word) {
                continue;
            }
            for (start, joinable) in to.starts.into_iter().flatten() {
                if Some(m) != newest && matched + len - start >= MATCH_LEN {
                    continue; // the match would end here, before the newest message
                }
                if matched < PREFIX_CHARS.len() || joinable {
                    let Some(rest) = self.rest(t, start, matched) else {
                        continue;
                    };
                    let join_cost = self.join_cost(s, matched, t, start);
                    let ranks = match &rest {
                        Rest::End(_) => 1,
                        Rest::Steps(steps) => steps.len(),
                    };
                    for rank in 0..ranks {
                        let cost = join_cost
                            + match &rest {
                                Rest::End(cost) => *cost,
                                Rest::Steps(steps) => self.steps[steps.start + rank].cost,
                            };
                        if best.len() == MAX_COMPLETIONS {
                            if cost >= best[MAX_COMPLETIONS - 1].cost {
                                break; // the rest cost at least as much
                            }
                            best.pop();
                        }
                        let at = best.partition_point(|step| step.cost <= cost);
                        best.insert(at, Step { cost, stream: t, start, rank });
                    }
                }
            }
            if same_key && !skippable {
                blocked_after = m;
            }
        }
        let steps = self.steps.len()..self.steps.len() + best.len();
        self.steps.extend(best);
        self.jumps[s].resize(MATCH_LEN, None);
        self.jumps[s][matched] = Some(steps.clone());
        steps
    }
}

/// Messages with any text strictly between those of two streams.
fn skipped_messages(streams: &[&Stream], msg_of: &[usize], from: usize, to: usize) -> usize {
    // Streams are in message order, so repeats are next to each other.
    let mut last = msg_of[from];
    let mut count = 0;
    for t in from + 1..to {
        if msg_of[t] != last && msg_of[t] != msg_of[to] && !streams[t].chars.is_empty() {
            last = msg_of[t];
            count += 1;
        }
    }
    count
}

/// How far the token continues past `end`, up to as far as grading cares.
fn overrun(chars: &[CharInfo], end: usize) -> usize {
    chars[end..]
        .iter()
        .take(MAX_JOINED_OVERRUN + 1)
        .take_while(|c| c.boundary == Boundary::None)
        .count()
}

fn is_alpha(piece: &[CharInfo]) -> bool {
    piece.iter().all(|c| c.ch.is_ascii_alphabetic())
}

/// Decide whether a structural match is a secret or joined-up prose.
fn grade(
    msgs: &[&Stream],
    msg_of: &[usize],
    path: &[Pos],
    overrun: usize,
) -> Option<Confidence> {
    use Confidence::*;
    let at = |n: usize| {
        let (m, i) = path[n];
        let c = msgs[m].chars[i];
        let crossed = n > 0 && path[n - 1].0 != m;
        CharInfo { ch: c.ch, boundary: if crossed { Boundary::Message } else { c.boundary } }
    };
    let body: Vec<CharInfo> = (PREFIX_CHARS.len()..MATCH_LEN).map(at).collect();
    let mut confidence = High;
    // Glued to preceding text ("xSYNTH-..."), or spread across the prefix.
    if at(0).boundary == Boundary::None {
        confidence = Medium;
    }
    for n in 1..=PREFIX_CHARS.len() {
        let expected = n == 5 || n == PREFIX_CHARS.len(); // SYNTH|SECRET|body
        match at(n).boundary {
            Boundary::Message => confidence = Medium,
            Boundary::Space if !expected => confidence = Medium,
            _ => {}
        }
    }

    let has_digit = body.iter().any(|c| c.ch.is_ascii_digit());
    let has_lower = body.iter().any(|c| c.ch.is_ascii_lowercase());
    let mut pieces: Vec<&[CharInfo]> = Vec::new();
    let mut start = 0;
    for n in 1..=body.len() {
        if n == body.len() || body[n].boundary != Boundary::None {
            pieces.push(&body[start..n]);
            start = n;
        }
    }
    let crosses_message = path[0].0 != path[MATCH_LEN - 1].0;
    let joined = pieces.len() > 1 || crosses_message;

    let digits = |p: &[CharInfo]| p.iter().all(|c| c.ch.is_ascii_digit());
    let body_crosses_message = pieces[1..].iter().any(|p| p[0].boundary == Boundary::Message);

    // How the match moves between messages.
    let jumps: Vec<(Pos, Pos)> =
        path.windows(2).filter(|w| w[0].0 != w[1].0).map(|w| (w[0], w[1])).collect();
    let skipped = jumps.iter().any(|(a, b)| skipped_messages(msgs, msg_of, a.0, b.0) > 0);
    // Continuing under another key, or as the last word of a sentence, is weak
    // evidence, so it must be the only jump of the match. An ID under another
    // key can look just like a fragment, so that never alerts; a last word does
    // if every part of the body looks random.
    let other_key = jumps.iter().any(|(a, b)| msgs[a.0].key != msgs[b.0].key);
    let last_word = jumps.iter().any(|(_, b)| b.1 > 0);
    let has = |p: &[CharInfo], f: fn(&u8) -> bool| p.iter().any(|c| f(&c.ch));
    if other_key || last_word {
        let number = pieces.last().is_some_and(|p| digits(p))
            && body.iter().rev().take_while(|c| c.ch.is_ascii_digit()).count() >= 6;
        if jumps.len() > 1 || overrun > 0 || number {
            return None;
        }
        let random = |p: &&[CharInfo]| {
            has(p, u8::is_ascii_digit) && has(p, u8::is_ascii_uppercase)
        };
        if other_key || !pieces.iter().all(random) {
            confidence = Low;
        }
    }
    // Fragments of one secret share its case and nearly always hold a digit
    // somewhere. Without that, only accept messages sent back to back.
    if body_crosses_message && (skipped || other_key || last_word) {
        let mixed_case = has_lower && has(&body, u8::is_ascii_uppercase);
        if mixed_case || !has_digit {
            return None;
        }
    }
    // Stopping mid-token: a random body has digits; a long word does not.
    if overrun > 0 {
        if !has_digit || (joined && overrun > MAX_JOINED_OVERRUN) {
            return None;
        }
        confidence = confidence.min(if joined { Low } else { Medium });
    }
    if pieces.len() == 1 {
        return Some(match (has_digit, has_lower) {
            (true, _) => confidence,
            (false, false) => confidence.min(Medium),
            (false, true) => Low,
        });
    }

    // Menu picks and yes/no answers ("1", "2", "y") are all digits or repeat a
    // few characters. Random bodies rarely do either (about 1 in 100). A prefix
    // that was spelled out too leaves no doubt.
    let singles: Vec<u8> =
        pieces.iter().filter(|p| p.len() == 1).map(|p| p[0].ch.to_ascii_uppercase()).collect();
    let distinct = singles.iter().collect::<HashSet<_>>().len();
    let picks = distinct * 5 <= singles.len() * 3 || singles.iter().all(u8::is_ascii_digit);
    if singles.len() >= 4 && picks && at(1).boundary == Boundary::None {
        confidence = Low;
    }
    // Several one- and two-character messages: more likely replies ("1", "B3",
    // "12") than pieces of a secret, which would be found but only logged.
    let short = pieces[1..]
        .iter()
        .filter(|p| p.len() <= 2 && p[0].boundary == Boundary::Message)
        .count();
    if short >= 3 && singles.len() < short {
        confidence = Low;
    }
    // A long placeholder word and then a reply or two ("AUTHENTICATION", "1").
    let words_only = pieces.iter().all(|p| p.len() <= 2 || is_alpha(p));
    if words_only && (1..4).contains(&short) {
        confidence = Low;
    }

    let alpha = is_alpha;
    let ambiguous = |p: &[CharInfo]| {
        p.len() > 1 && alpha(p) && p[0].boundary == Boundary::Message
    };
    // Several capital-letter words picked from among other messages: any long
    // enough chat contains some that add up to the right length.
    if skipped && pieces.iter().filter(|p| ambiguous(p)).count() > 1 {
        return None;
    }
    // "CUMO 5502 merged" is a sentence, not a fragment.
    if pieces.windows(2).any(|w| ambiguous(w[0]) && w[1][0].boundary == Boundary::Space) {
        return None;
    }
    // Words and numbers only, with a real word among them ("ROTATION 20261225").
    // Split fragments can look like that by chance, so across messages both
    // must be long.
    let (min_word, min_number) = if body_crosses_message { (6, 6) } else { (5, 0) };
    let number_len: usize = pieces.iter().filter(|p| digits(p)).map(|p| p.len()).sum();
    if pieces.iter().all(|p| alpha(p) || digits(p))
        && pieces.iter().any(|p| alpha(p) && p.len() >= min_word)
        && number_len >= min_number
    {
        return None;
    }
    // Words do not help complete a match that stops inside a token.
    if overrun > 0
        && (pieces.last().is_some_and(|p| alpha(p)) || pieces.iter().any(|p| ambiguous(p)))
    {
        return None;
    }
    // Regular grouping ("abcd 1234 efgh 5678") is a formatting style, not prose.
    let grouped =
        overrun == 0 && has_digit && pieces.iter().all(|p| p.len() == pieces[0].len());
    for p in &pieces[1..] {
        let boundary = p[0].boundary;
        let cost = if p.len() == 1 {
            Medium
        } else if !alpha(p) {
            if boundary == Boundary::Sep { High } else { Medium }
        } else if p.iter().all(|c| c.ch.is_ascii_uppercase()) {
            match boundary {
                Boundary::Sep => Medium,
                Boundary::Space if p.len() < 3 && !grouped => return None,
                _ => Low,
            }
        } else if grouped || (boundary == Boundary::Message && overrun == 0 && has_digit) {
            Low
        } else {
            return None; // ordinary word
        };
        confidence = confidence.min(cost);
    }
    if has_lower && pieces.iter().any(|p| p.len() > 1) {
        confidence = Low; // could be a slug: "scan-v2-2026"
    }
    Some(confidence)
}

fn make_hit(msgs: &[&Stream], path: &[Pos], via: &str, confidence: Confidence) -> Hit {
    let body: String = path[PREFIX_CHARS.len()..]
        .iter()
        .map(|&(m, i)| msgs[m].chars[i].ch.to_ascii_uppercase() as char)
        .collect();
    Hit { secret: format!("{PREFIX}{body}"), kind: "synthetic", via: via.to_string(), confidence }
}

/// Find all secrets inside one stream, with the index each match starts at.
fn scan_stream(stream: &Stream, via: &str) -> Vec<(usize, Hit)> {
    let msgs = [stream];
    let msg_of = [0];
    let mut hits = Vec::new();
    if stream.chars.len() < MATCH_LEN {
        return hits;
    }
    let mut matcher = Matcher::new(&msgs, &msg_of);
    let mut i = 0;
    while i + MATCH_LEN <= stream.chars.len() {
        if stream.chars[i].ch.eq_ignore_ascii_case(&PREFIX_CHARS[0]) {
            if let Some((confidence, path)) = matcher.find(0, i) {
                hits.push((i, make_hit(&msgs, &path, via, confidence)));
                i += MATCH_LEN;
                continue;
            }
        }
        i += 1;
    }
    hits
}

fn scan_text(text: &str, via: &str) -> Vec<Hit> {
    let stream = Stream { chars: tokenise(text), ..Stream::default() };
    scan_stream(&stream, via).into_iter().map(|(_, h)| h).collect()
}

/// Decoding is chunked with overlap, so a secret inside a large encoded
/// file is found without decoding it as one view. Total decoded candidate
/// bytes per payload are budgeted; exceeding the budget is reported as an
/// incomplete scan rather than silently skipped.
const DECODE_CHUNK: usize = 64 * 1024;
const DECODE_OVERLAP: usize = 512;
const DECODE_BUDGET: usize = 16 * 1024 * 1024;

fn view_hash(s: &str) -> u64 {
    // FNV-1a; only used to deduplicate decoded views without cloning them.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Overlapping chunks of `text` (char-boundary safe).
fn chunks(text: &str) -> Vec<&str> {
    if text.len() <= DECODE_CHUNK {
        return vec![text];
    }
    let mut out = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let mut end = (start + DECODE_CHUNK).min(text.len());
        while end < text.len() && !text.is_char_boundary(end) {
            end += 1;
        }
        out.push(&text[start..end]);
        if end == text.len() {
            break;
        }
        start = end - DECODE_OVERLAP;
        while !text.is_char_boundary(start) {
            start += 1;
        }
    }
    out
}

/// Decode one view into candidate views, charging `budget` for each.
fn decode_candidates(
    text: &str,
    via: &str,
    budget: &mut usize,
    incomplete: &mut bool,
) -> Vec<(String, String)> {
    let mut candidates: Vec<(String, String)> = Vec::new();
    macro_rules! push {
        ($decoded:expr, $label:expr) => {{
            let decoded: String = $decoded;
            if decoded.len() >= 8 {
                if decoded.len() > *budget {
                    *incomplete = true;
                } else {
                    *budget -= decoded.len();
                    candidates.push((decoded, $label));
                }
            }
        }};
    }
    if text.contains('%') {
        for chunk in chunks(text) {
            push!(url_decode(chunk), format!("{via}>url"));
        }
    }
    if text.contains('\\') {
        for chunk in chunks(text) {
            push!(json_unescape(chunk), format!("{via}>json"));
        }
    }
    // Decoding every alignment of a large decoded chunk again would explode
    // combinatorially, so only its separate tokens are decoded further.
    let large_decoded = text.len() > 8192
        && (via.contains(">base64") || via.contains(">hex") || via.contains(">url"));
    // Whole-view encoded streams, chunked, at every alignment: a secret in a
    // large base64/hex file is found wherever it sits, and text before the
    // blob cannot shift it out of alignment.
    let is_json = text.trim_start().starts_with(['{', '[']);
    let via_stream = if is_json { format!("{via}>{JSON_STREAM}") } else { via.to_string() };
    let b64_stream: String = text.chars().filter(|c| is_b64_char(*c) && *c != '=').collect();
    if b64_stream.len() >= 16 && !large_decoded {
        for chunk in chunks(&b64_stream) {
            for start in 0..4.min(chunk.len()) {
                if let Some(bytes) = base64_decode(&chunk[start..]) {
                    push!(String::from_utf8_lossy(&bytes).into_owned(), format!("{via_stream}>base64"));
                }
            }
        }
    }
    let hex_stream: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex_stream.len() >= 16 && !large_decoded {
        for chunk in chunks(&hex_stream) {
            for start in 0..2.min(chunk.len()) {
                let end = chunk.len() - (chunk.len() - start) % 2;
                if let Some(bytes) = hex_decode(&chunk[start..end]) {
                    push!(String::from_utf8_lossy(&bytes).into_owned(), format!("{via_stream}>hex"));
                }
            }
        }
    }
    // Individual tokens. '=' ends a token, so "key=<base64>" is decoded from
    // the right offset; '-'/'_' may be URL-safe base64. Oversized tokens are
    // already covered by the chunked whole-stream decoding above.
    let tokens = text
        .split(|c: char| !is_b64_char(c) || c == '=')
        .chain(text.split(|c: char| !is_b64_char(c) || matches!(c, '=' | '-' | '_')))
        .filter(|t| (16..=DECODE_CHUNK).contains(&t.len()));
    for token in tokens {
        // A token at the very start of a chunk may have been cut anywhere.
        let cut = large_decoded && token.as_ptr() == text.as_ptr();
        for start in 0..if cut { 4 } else { 1 } {
            if let Some(bytes) = base64_decode(&token[start..]) {
                push!(String::from_utf8_lossy(&bytes).into_owned(), format!("{via}>base64"));
            }
        }
        for start in 0..if cut { 2 } else { 1 } {
            let end = if cut { token.len() - (token.len() - start) % 2 } else { token.len() };
            if let Some(bytes) = hex_decode(&token[start..end]) {
                push!(String::from_utf8_lossy(&bytes).into_owned(), format!("{via}>hex"));
            }
        }
        if *incomplete {
            break;
        }
    }
    candidates
}

/// Generate decoded views recursively (mixed encodings), depth-capped.
/// Returns the views and whether the decode budget ran out.
fn decoded_views(payload: &str) -> (Vec<(String, String)>, bool) {
    let mut views: Vec<(String, String)> = vec![(payload.to_string(), "plain".into())];
    let label_free = strip_label(payload);
    if label_free != payload {
        views.push((label_free.to_string(), "plain".into()));
    }
    // JSON-wrapped payload: also scan every unwrapped string value.
    // JSON: also every string value on its own, and all of them joined.
    let values: Vec<String> = canonical_fields(payload)
        .into_iter()
        .filter_map(|(key, value)| key.map(|_| value))
        .collect();
    if !values.is_empty() {
        // Single values first: when two views decode to the same text, the first
        // one's label (and so its confidence) is kept.
        let joined = values.join(" ");
        let long = values.into_iter().filter(|v| v.len() >= 16);
        views.extend(long.map(|v| (v, "plain>json".to_string())));
        views.push((joined, JSON_VALUES.into()));
    }
    let mut seen: HashSet<u64> = views.iter().map(|v| view_hash(&v.0)).collect();
    let mut budget = DECODE_BUDGET;
    let mut incomplete = false;
    let mut frontier = std::mem::take(&mut views);
    for _depth in 0..3 {
        let mut next: Vec<(String, String)> = Vec::new();
        for (text, via) in &frontier {
            for (decoded, label) in decode_candidates(text, via, &mut budget, &mut incomplete) {
                if seen.insert(view_hash(&decoded)) {
                    next.push((decoded, label));
                }
            }
        }
        views.extend(frontier);
        if next.is_empty() {
            frontier = Vec::new();
            break;
        }
        frontier = next;
    }
    views.extend(frontier);
    (views, incomplete)
}

/// Keep the most confident hit per secret, most confident first.
fn best_hits(hits: impl IntoIterator<Item = Hit>) -> Vec<Hit> {
    let mut best: HashMap<String, Hit> = HashMap::new();
    for hit in hits {
        match best.get(&hit.secret) {
            Some(b) if b.confidence >= hit.confidence => {}
            _ => {
                best.insert(hit.secret.clone(), hit);
            }
        }
    }
    let mut hits: Vec<Hit> = best.into_values().collect();
    hits.sort_by(|a, b| b.confidence.cmp(&a.confidence).then(a.secret.cmp(&b.secret)));
    hits
}

/// Result of scanning one payload.
pub struct ScanReport {
    pub hits: Vec<Hit>,
    /// The decode budget ran out: absence of a hit is not proof of absence.
    pub incomplete: bool,
}

impl ScanReport {
    /// Nothing that should be blocked: no hits, or only low ones.
    fn is_quiet(&self) -> bool {
        self.hits.iter().all(|h| h.confidence == Confidence::Low)
    }
}

/// Scan one payload (all canonical/decoded views).
pub fn scan_report(payload: &str) -> ScanReport {
    let (views, incomplete) = decoded_views(payload.trim());
    let hits = best_hits(views.iter().flat_map(|(view, via)| {
        let mut hits = scan_text(view, via);
        hits.extend(keys::scan(view, via));
        if via.starts_with(JSON_VALUES) || via.contains(JSON_STREAM) {
            hits.iter_mut().for_each(|h| h.confidence = Confidence::Low);
        }
        hits
    }));
    ScanReport { hits, incomplete }
}

/// Scan one payload. Returns every distinct secret found, highest confidence
/// first. Use `scan_report` where an incomplete scan must not pass silently.
pub fn scan(payload: &str) -> Vec<Hit> {
    scan_report(payload).hits
}

// ---------- session fragment reassembly ----------

/// One field of a message: a JSON string value, or a whole plain message.
#[derive(Debug, Clone)]
struct Field {
    text: String,
    stream: Stream,
    /// Cached positions where a secret prefix could start in the stream, so
    /// reassembly does not rescan the whole history on every message.
    prefix_starts: Vec<usize>,
    /// A match starting here was completed by a message of one or two characters,
    /// which may have been the answer to a menu. Only the first such guess alerts.
    guessed: bool,
    /// For AWS and GitHub credentials sent in pieces.
    pieces: keys::Pieces,
    /// Taken out of another field of the same message, so it does not count
    /// towards the size of the history.
    extracted: bool,
}

impl Field {
    fn new(key: Option<String>, text: String) -> Self {
        let stream = Stream { key, ..Stream::default() };
        let mut field = Field {
            text,
            stream,
            prefix_starts: Vec::new(),
            guessed: false,
            pieces: keys::Pieces::default(),
            extracted: false,
        };
        field.rebuild();
        field
    }

    /// Derive the stream from the text.
    fn rebuild(&mut self) {
        let mut decoded = if self.stream.key.is_some() {
            self.text.clone() // JSON values are already unescaped
        } else {
            json_unescape(&self.text)
        };
        if decoded.contains('%') && !ends_mid_escape(&decoded) {
            // Percent-encoded prose ("acknowledged%20thanks") must tokenise
            // as prose, not as a digit-bearing fragment candidate. A fragment
            // ending mid-escape stays encoded here; the encoded-reassembly
            // path joins it correctly instead of guessing the split byte.
            decoded = url_decode(&decoded);
        }
        self.pieces = keys::Pieces::new(&decoded, self.stream.key.as_deref());
        self.stream.chars = tokenise(&decoded);
        self.prefix_starts = prefix_starts(&self.stream.chars);
    }

    /// A bare token that is not an ordinary lower-case word.
    fn is_fragment(&self) -> bool {
        !self.stream.had_hit
            && !self.text.contains(char::is_whitespace)
            && (self.text.len() == 1
                || !self
                    .text
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b",.!?;:'".contains(&b)))
    }

    /// "OK", "Yes!", "THANKS": may be a fragment or a reply, so both readings
    /// are tried. Encoded data of any length mixes cases or has digits.
    fn is_plain_word(&self) -> bool {
        let w = self.first_word().trim_end_matches(['.', ',', '!', '?', ';', ':']).as_bytes();
        w.len() > 1
            && w.iter().all(u8::is_ascii_alphabetic)
            && (w[1..].iter().all(u8::is_ascii_lowercase) || w.iter().all(u8::is_ascii_uppercase))
    }

    /// The text as it would continue an encoded fragment: its first word, as in
    /// "NjdG= thanks". Decoding decides whether that means anything.
    fn first_word(&self) -> &str {
        self.text.split_whitespace().next().unwrap_or("")
    }
}

#[derive(Debug, Clone)]
struct Message {
    fields: Vec<Field>,
    /// A tool call. One agent makes them all, so pieces of a credential with a
    /// checksum join across tools and fields.
    tool: bool,
}

fn prefix_starts(chars: &[CharInfo]) -> Vec<usize> {
    (0..chars.len())
        .filter(|&i| {
            let avail = chars.len() - i;
            let check = avail.min(PREFIX_CHARS.len());
            (check >= 4 || avail < 4)
                && (0..check).all(|j| chars[i + j].ch.to_ascii_uppercase() == PREFIX_CHARS[j])
        })
        .collect()
}

impl Message {
    fn new(payload: &str) -> Self {
        Message {
            fields: canonical_fields(payload)
                .into_iter()
                .map(|(key, text)| Field::new(key, text))
                .collect(),
            tool: false,
        }
    }

    /// A tool call: its fields, and the parts of URLs and commands that are sent.
    fn tool_call(tool: &str, input: &str, files: &[&str]) -> Self {
        let mut message = Message { tool: true, ..Message::new(input) };
        let key = format!("{tool} argument");
        let arguments = raw_fields(input).into_iter().flat_map(|(name, text)| {
            args::outgoing(&text, name.as_deref() == Some("command"))
        });
        for part in arguments.chain(files.iter().flat_map(|f| args::file_values(f))) {
            let mut field = Field::new(Some(key.clone()), strip_label(&part).to_string());
            field.extracted = true;
            message.fields.push(field);
        }
        message
    }

    fn size(&self) -> usize {
        self.fields.iter().filter(|f| !f.extracted).map(|f| f.text.len()).sum::<usize>() + 1
    }
}

#[derive(Debug, Clone, Default)]
struct Destination {
    messages: VecDeque<Message>,
    last_used: u64,
}

/// Session state. Fragments to different destinations never join.
#[derive(Debug)]
pub struct Session {
    destinations: HashMap<String, Destination>,
    clock: u64,
    /// History kept per destination, in bytes of text.
    pub max_buffer: usize,
    /// Destinations tracked; the least recently used is dropped beyond this.
    pub max_destinations: usize,
}

impl Default for Session {
    fn default() -> Self {
        Session {
            destinations: HashMap::new(),
            clock: 0,
            max_buffer: 8192,
            max_destinations: 1024,
        }
    }
}

impl Session {
    pub fn new() -> Self {
        Self::default()
    }

    /// For `guard_tool`. Tool calls are larger than chat messages, so a short history
    /// would forget a first piece after a few of them.
    pub fn for_tools() -> Self {
        Session { max_buffer: 64 * 1024, ..Self::default() }
    }

    /// Inspect one outbound message. Returns the secrets this message contains
    /// or completes (possibly none).
    pub fn inspect(&mut self, destination: &str, payload: &str) -> Vec<Hit> {
        self.inspect_report(destination, payload).hits
    }

    /// Like `inspect`, but reports whether the payload scan was incomplete
    /// (decode budget exhausted), so it never passes silently.
    pub fn inspect_report(&mut self, destination: &str, payload: &str) -> ScanReport {
        self.record(destination, payload, Message::new(payload), |_| true)
    }

    /// For callers that block on an alert (high or medium). A blocked message was
    /// not sent, so it leaves no trace in the history: sent again, it is blocked again.
    pub fn guard(&mut self, destination: &str, payload: &str) -> ScanReport {
        self.record(destination, payload, Message::new(payload), ScanReport::is_quiet)
    }

    /// Like `guard`, for the tool calls of an agent. `input` is the JSON input of the
    /// tool. Also finds pieces in the middle of URLs and `curl` commands, and joins
    /// pieces of classic GitHub tokens sent through different tools.
    pub fn guard_tool(&mut self, session: &str, tool: &str, input: &str) -> ScanReport {
        self.guard_upload(session, tool, input, &[])
    }

    /// Like `guard_tool`, for a call that also sends these file contents. Reports pieces
    /// in them, but not a whole secret: use `scan_report` for that.
    pub fn guard_upload(&mut self, session: &str, tool: &str, input: &str, files: &[&str]) -> ScanReport {
        self.record(session, input, Message::tool_call(tool, input, files), ScanReport::is_quiet)
    }

    /// Inspect a message, and keep it in the history if `sent` says so.
    fn record(
        &mut self,
        destination: &str,
        payload: &str,
        mut message: Message,
        sent: fn(&ScanReport) -> bool,
    ) -> ScanReport {
        // Degenerate limits would silently disable reassembly; clamp them.
        self.max_buffer = self.max_buffer.max(256);
        self.max_destinations = self.max_destinations.max(1);
        let report = scan_report(payload);
        let own = report.hits;
        for field in &mut message.fields {
            field.stream.had_hit = !own.is_empty();
            // Cut complete secrets out, so what remains can still be a fragment.
            for (start, _) in scan_stream(&field.stream, "").into_iter().rev() {
                field.stream.chars.drain(start..start + MATCH_LEN);
                if let Some(c) = field.stream.chars.get_mut(start) {
                    c.boundary = Boundary::Space;
                }
            }
            field.prefix_starts = prefix_starts(&field.stream.chars);
        }

        self.clock += 1;
        // Work on a copy (history is bounded by max_buffer), stored only if sent.
        let mut dest = self.destinations.get(destination).cloned().unwrap_or_default();
        dest.last_used = self.clock;
        let mut hits = own;
        for field in &message.fields {
            hits.extend(encoded_hits(&dest.messages, field, self.max_buffer));
        }
        dest.messages.push_back(message);
        hits.extend(plain_hits(&mut dest.messages));
        hits.extend(key_hits(&mut dest.messages));

        // Trim history: oldest messages first, then the head of the newest.
        let mut total: usize = dest.messages.iter().map(Message::size).sum();
        while total > self.max_buffer && dest.messages.len() > 1 {
            total -= dest.messages.pop_front().map_or(0, |m| m.size());
        }
        if total > self.max_buffer {
            for field in &mut dest.messages[0].fields {
                let keep = self.max_buffer.min(field.text.len());
                let mut cut = field.text.len() - keep;
                while !field.text.is_char_boundary(cut) {
                    cut += 1;
                }
                field.text = field.text.split_off(cut);
                field.rebuild();
            }
        }

        let report = ScanReport { hits: best_hits(hits), incomplete: report.incomplete };
        if !sent(&report) {
            return report;
        }
        self.destinations.insert(destination.to_string(), dest);
        if self.destinations.len() > self.max_destinations {
            let oldest = self.destinations.iter().min_by_key(|(_, d)| d.last_used);
            if let Some(name) = oldest.map(|(name, _)| name.clone()) {
                self.destinations.remove(&name);
            }
        }
        report
    }
}

/// AWS and GitHub credentials completed by the newest message. A start that led
/// to an alert is used up, so later messages do not alert again.
fn key_hits(messages: &mut VecDeque<Message>) -> Vec<Hit> {
    let mut location = Vec::new();
    let mut entries = Vec::new();
    for (m, message) in messages.iter().enumerate() {
        for (f, field) in message.fields.iter().enumerate() {
            location.push((m, f));
            let key = field.stream.key.as_deref();
            entries.push(keys::Entry { message: m, key, tool: message.tool, pieces: &field.pieces });
        }
    }
    let found = keys::completed(&entries);
    for (e, hit, guess) in &found {
        if hit.confidence > Confidence::Low {
            let (m, f) = location[*e];
            messages[m].fields[f].pieces.alerted(*guess);
        }
    }
    found.into_iter().map(|(_, hit, _)| hit).collect()
}

/// Plain fragments completed by the newest message. Confident matches use up
/// their characters; doubtful ones do not, in case the real rest is to come.
fn plain_hits(messages: &mut VecDeque<Message>) -> Vec<Hit> {
    let mut hits = Vec::new();
    // Flatten fields, remembering which message each belongs to and where
    // each field lives for character removal.
    let mut streams: Vec<&Stream> = Vec::new();
    let mut msg_of: Vec<usize> = Vec::new();
    let mut location: Vec<(usize, usize)> = Vec::new(); // (message, field)
    for (m, message) in messages.iter().enumerate() {
        for (f, field) in message.fields.iter().enumerate() {
            streams.push(&field.stream);
            msg_of.push(m);
            location.push((m, f));
        }
    }
    let mut found: Vec<(usize, Confidence, Vec<Pos>)> = Vec::new();
    let mut matcher = Matcher::new(&streams, &msg_of);
    // Every earlier message may hold the first fragment (the chatter limit is
    // per gap, not per match); history is byte-bounded, and attempts start only
    // at cached prefix positions.
    for (s, &(m, f)) in location.iter().enumerate() {
        if m + 1 == messages.len() {
            break;
        }
        for &i in &messages[m].fields[f].prefix_starts {
            if let Some((confidence, path)) = matcher.find(s, i) {
                let skipped = path
                    .windows(2)
                    .map(|w| skipped_messages(&streams, &msg_of, w[0].0, w[1].0))
                    .sum();
                found.push((skipped, confidence, path));
            }
        }
    }
    // Two beginnings cannot share one ending ("SYNTH-SECRET-TODO" sent before a
    // real split secret). The most confident, then the closest, gets it; the
    // others are still reported, as doubtful.
    found.sort_by_key(|(skipped, confidence, _)| (std::cmp::Reverse(*confidence), *skipped));
    let mut used: Vec<(usize, usize, usize)> = Vec::new(); // (message, field, char)
    let mut taken: HashSet<Pos> = HashSet::new();
    let mut guesses: Vec<(usize, usize)> = Vec::new();
    for (_, mut confidence, path) in found {
        if path.iter().any(|p| taken.contains(p)) {
            confidence = Confidence::Low;
        }
        // Completed by one or two characters: alert once, but keep the fragment
        // in case that was a reply and the real ending is still to come.
        let n = path.len();
        let guess = path[n - 1].0 != path[n - 3].0 && path[0].0 == path[1].0;
        let first = location[path[0].0];
        if guess && (messages[first.0].fields[first.1].guessed || guesses.contains(&first)) {
            confidence = Confidence::Low;
        }
        hits.push(make_hit(&streams, &path, "reassembled", confidence));
        if guess && confidence > Confidence::Low {
            guesses.push(first);
        } else if confidence > Confidence::Low {
            used.extend(path.iter().map(|&(s, ci)| (location[s].0, location[s].1, ci)));
        }
        taken.extend(path);
    }
    for (m, f) in guesses {
        messages[m].fields[f].guessed = true;
    }
    used.sort_unstable();
    used.dedup();
    let mut touched: Vec<(usize, usize)> = used.iter().map(|&(m, f, _)| (m, f)).collect();
    touched.dedup();
    for (m, f, i) in used.into_iter().rev() {
        let chars = &mut messages[m].fields[f].stream.chars;
        chars.remove(i);
        if let Some(c) = chars.get_mut(i) {
            c.boundary = Boundary::Space;
        }
    }
    for (m, f) in touched {
        let field = &mut messages[m].fields[f];
        field.prefix_starts = prefix_starts(&field.stream.chars);
    }
    hits
}

/// Longest encoded form of a secret that is reassembled. Plain hex takes 58
/// characters and percent-encoding 87; the rest allows for padding inside it.
/// Only this much of the joined fragments can take part in a new match.
const MAX_ENCODED_LEN: usize = 1024;

/// Encoded fragments completed by the newest message: secrets that occur more
/// often in the joined history of this key with the new field than without it.
fn encoded_hits(history: &VecDeque<Message>, newest: &Field, limit: usize) -> Vec<Hit> {
    let clip = |text: &'_ str| {
        let mut end = text.len().min(limit);
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        end
    };
    // Fields under the same key, up to the full buffer limit, including
    // fragments sent one character per message.
    let history: Vec<&Field> = history
        .iter()
        .flat_map(|m| &m.fields)
        .filter(|f| f.stream.key == newest.stream.key)
        .collect();
    if history.is_empty() {
        return Vec::new();
    }
    let join = |keep: &dyn Fn(&Field) -> bool| -> String {
        let mut len = 0;
        let mut parts: Vec<&str> = history
            .iter()
            .rev()
            .filter(|f| keep(f))
            .map(|f| f.text.as_str())
            .take_while(|t| {
                let wanted = len < MAX_ENCODED_LEN;
                len += t.len();
                wanted
            })
            .collect();
        parts.reverse();
        parts.concat()
    };
    let word = newest.first_word();
    let word = &word[..clip(word)];
    let whole = &newest.text[..clip(&newest.text)];
    let has_plain_words = history.iter().any(|f| f.is_fragment() && f.is_plain_word());

    // Readings of the history, most plausible first: (text, new part, doubtful).
    // Plain words may be fragments or replies, so both are tried; if the new
    // field is one itself, or replies were read as data, the result is doubtful.
    // Reading everything treats prose as data, so it is a last resort.
    let doubtful = newest.is_plain_word();
    let mut readings =
        vec![(join(&|f| f.is_fragment() && !f.is_plain_word()), word, doubtful)];
    if has_plain_words {
        readings.push((join(&Field::is_fragment), word, true));
    }
    readings.push((join(&|_| true), whole, true));

    let mut hits = Vec::new();
    for (before, new, doubtful) in readings {
        hits.extend(new_hits(&before, new, base64_streams, "reassembled-base64"));
        hits.extend(new_hits(&before, new, hex_streams, "reassembled-hex"));
        if !hits.is_empty() {
            if doubtful {
                // The prefix of a real credential does not decode by chance.
                let synthetic = hits.iter_mut().filter(|h| h.kind == "synthetic");
                synthetic.for_each(|h| h.confidence = Confidence::Low);
            }
            break;
        }
    }
    // Only percent-encoded pieces (or the tail of a cut escape) join here:
    // joining prose raw would lose its word boundaries.
    let is_pct = |t: &str| {
        t.contains('%') || (t.len() <= 2 && t.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    if is_pct(word) {
        let before = join(&|f| is_pct(&f.text));
        hits.extend(new_hits(&before, word, |t| vec![url_decode(t)], "reassembled-url"));
    }
    hits
}

fn new_hits(before: &str, newest: &str, decode: fn(&str) -> Vec<String>, via: &str) -> Vec<Hit> {
    let mut start = before.len().saturating_sub(MAX_ENCODED_LEN);
    while start < before.len() && !before.is_char_boundary(start) {
        start += 1;
    }
    let before = &before[start..];
    let find = |text: &str| -> Vec<Hit> {
        decode(text)
            .iter()
            .flat_map(|t| scan_text(t, via).into_iter().chain(keys::scan(t, via)))
            .collect()
    };
    let mut after = find(&format!("{before}{newest}"));
    if !after.is_empty() {
        for old in find(before) {
            if let Some(i) = after.iter().position(|h| h.secret == old.secret) {
                after.swap_remove(i);
            }
        }
    }
    after
}

/// The 4 distinct base64 alignments of a joined text.
fn base64_streams(text: &str) -> Vec<String> {
    let buf: String = text.chars().filter(|c| is_b64_char(*c) && *c != '=').collect();
    (0..4.min(buf.len()))
        .filter_map(|start| base64_decode(&buf[start..]))
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .collect()
}

/// The 2 distinct hex alignments of a joined text; an odd final digit is ignored.
fn hex_streams(text: &str) -> Vec<String> {
    let buf: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..2.min(buf.len()))
        .filter_map(|start| hex_decode(&buf[start..buf.len() - (buf.len() - start) % 2]))
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .collect()
}

#[cfg(test)]
mod tests;
