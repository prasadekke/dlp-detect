//! DLP detection core prototype.
//!
//! Layers implemented (see README for the full design):
//!   1. Canonicalisation with token boundaries preserved: zero-width/bidi
//!      stripping, JSON-escape / URL / base64 / hex decoding (mixed, depth-capped).
//!   2. Deterministic detector: synthetic secret format
//!      `SYNTH-SECRET-<16 alnum>`, graded into confidence tiers by how much the
//!      match looks like a secret rather than joined-up prose.
//!   3. Session fragment reassembly: bounded per-destination history. A message
//!      alerts only if it contains or completes a secret, so earlier detections
//!      neither re-alert nor hide fragments that are still in flight.
//!
//! Synthetic data only. No network, no external crates.

use std::collections::{HashMap, HashSet, VecDeque};

mod hmac;
pub use hmac::hmac_sha256;

/// A detection hit. `secret` is the full matched value; callers that log
/// should use `masked()` / `fingerprint()` instead of printing it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub secret: String,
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
        let body = self.secret.strip_prefix(PREFIX).unwrap_or("");
        format!("{PREFIX}{}...", body.get(..2).unwrap_or(""))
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
const MAX_JOINED_OVERRUN: usize = 8;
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
    let mut vals = Vec::with_capacity(s.len());
    for b in s.bytes().filter(|b| *b != b'=') {
        vals.push(b64_val(b)? as u32);
    }
    if vals.len() < 8 {
        return None;
    }
    let mut out = Vec::with_capacity(vals.len() * 3 / 4);
    for chunk in vals.chunks(4) {
        let n = chunk.iter().enumerate().fold(0, |n, (i, v)| n | v << (18 - 6 * i));
        for i in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

/// Decode hex (even length, hex chars only, optional 0x prefix).
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")).unwrap_or(s);
    let b = s.as_bytes();
    if b.len() < 16 || b.len() % 2 != 0 || !b.iter().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    (0..b.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(std::str::from_utf8(&b[i..i + 2]).ok()?, 16).ok())
        .collect()
}

fn is_b64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')
}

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
    for c in strip_invisible(text).chars() {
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

/// One message as the matcher sees it.
#[derive(Debug, Clone, Default)]
struct Stream {
    chars: Vec<CharInfo>,
    /// Holds a detection of its own, so it may be a decoy between fragments.
    had_hit: bool,
}

impl Stream {
    fn first_token(&self) -> &[CharInfo] {
        let end = self.chars.iter().skip(1).position(|c| c.boundary != Boundary::None);
        &self.chars[..end.map_or(self.chars.len(), |e| e + 1)]
    }

    /// Could this message continue a secret body?
    fn joinable(&self) -> bool {
        let t = self.first_token();
        t.len() == self.chars.len()
            || t.len() == 1
            || t.iter().any(|c| c.ch.is_ascii_digit())
            || t.iter().all(|c| c.ch.is_ascii_uppercase())
    }

    /// Could this message be chatter between two fragments?
    fn skippable(&self) -> bool {
        let t = self.first_token();
        self.had_hit || t.len() < self.chars.len() || !t.iter().any(|c| c.ch.is_ascii_digit())
    }
}

/// Position of a matched character: (message index, character index).
type Pos = (usize, usize);

/// Finds secrets that may continue across messages. Whether a match can be
/// completed from (message, chars matched) does not depend on how it got there,
/// so failures are memoised and the search stays linear in the history.
struct Matcher<'a> {
    msgs: &'a [&'a Stream],
    exact: bool,
    /// Indexed by message * MATCH_LEN + chars matched.
    failed: Vec<bool>,
}

impl Matcher<'_> {
    fn new<'a>(msgs: &'a [&'a Stream], exact: bool) -> Matcher<'a> {
        Matcher { msgs, exact, failed: vec![false; msgs.len() * MATCH_LEN] }
    }

    /// Extend `path` from character `i` of message `m`. On success `path` holds
    /// a full match ending in the newest message.
    fn extend(&mut self, m: usize, mut i: usize, path: &mut Vec<Pos>) -> Option<Confidence> {
        let depth = path.len();
        let chars = &self.msgs[m].chars;
        while path.len() < MATCH_LEN && i < chars.len() {
            if let Some(want) = PREFIX_CHARS.get(path.len()) {
                if chars[i].ch.to_ascii_uppercase() != *want {
                    path.truncate(depth);
                    return None;
                }
            }
            path.push((m, i));
            i += 1;
        }
        if path.len() == MATCH_LEN {
            if m + 1 == self.msgs.len() {
                // Counted only as far as `grade` cares, so long tokens stay cheap.
                let overrun = chars[i..]
                    .iter()
                    .take(MAX_JOINED_OVERRUN + 1)
                    .take_while(|c| c.boundary == Boundary::None)
                    .count();
                if (overrun == 0) == self.exact {
                    if let Some(confidence) = grade(self.msgs, path, overrun) {
                        return Some(confidence);
                    }
                }
            }
            path.truncate(depth);
            return None;
        }
        let matched = path.len();
        for k in (m + 1..self.msgs.len()).take(MAX_CHATTER + 1) {
            let msg = self.msgs[k];
            if msg.chars.is_empty() {
                continue;
            }
            let joinable = matched < PREFIX_CHARS.len() || msg.joinable();
            if joinable && !self.failed[k * MATCH_LEN + matched] {
                if let Some(confidence) = self.extend(k, 0, path) {
                    return Some(confidence);
                }
                self.failed[k * MATCH_LEN + matched] = true;
            }
            if !msg.skippable() {
                break;
            }
        }
        path.truncate(depth);
        None
    }
}

/// Decide whether a structural match is a secret or joined-up prose.
fn grade(msgs: &[&Stream], path: &[Pos], overrun: usize) -> Option<Confidence> {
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

    let alpha = |p: &[CharInfo]| p.iter().all(|c| c.ch.is_ascii_alphabetic());
    let digits = |p: &[CharInfo]| p.iter().all(|c| c.ch.is_ascii_digit());
    // Words and numbers only, with a real word among them ("ROTATION 20261225").
    let body_crosses_message = pieces[1..].iter().any(|p| p[0].boundary == Boundary::Message);
    if !body_crosses_message
        && pieces.iter().all(|p| alpha(p) || digits(p))
        && pieces.iter().any(|p| alpha(p) && p.len() >= 5)
    {
        return None;
    }
    // A word that merely runs past the end ("...567" + "ok") completes nothing.
    if overrun > 0 && pieces.last().is_some_and(|p| alpha(p)) {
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
    Hit { secret: format!("{PREFIX}{body}"), via: via.to_string(), confidence }
}

/// Find all secrets inside one stream, with the index each match starts at.
fn scan_stream(stream: &Stream, via: &str) -> Vec<(usize, Hit)> {
    let msgs = [stream];
    let mut hits = Vec::new();
    let mut i = 0;
    while i + MATCH_LEN <= stream.chars.len() {
        if stream.chars[i].ch.eq_ignore_ascii_case(&PREFIX_CHARS[0]) {
            let mut path = Vec::with_capacity(MATCH_LEN);
            let found = Matcher::new(&msgs, true)
                .extend(0, i, &mut path)
                .or_else(|| Matcher::new(&msgs, false).extend(0, i, &mut path));
            if let Some(confidence) = found {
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
    let stream = Stream { chars: tokenise(text), had_hit: false };
    scan_stream(&stream, via).into_iter().map(|(_, h)| h).collect()
}

/// Generate decoded views recursively (mixed encodings), depth-capped.
/// Each view is (text, via-label).
fn decoded_views(payload: &str) -> Vec<(String, String)> {
    let mut views: Vec<(String, String)> = vec![(payload.to_string(), "plain".into())];
    let label_free = strip_label(payload);
    if label_free != payload {
        views.push((label_free.to_string(), "plain".into()));
    }
    let mut seen: HashSet<String> = views.iter().map(|v| v.0.clone()).collect();
    let mut frontier = views.clone();
    for _depth in 0..3 {
        let mut next = Vec::new();
        for (text, via) in &frontier {
            let mut candidates: Vec<(String, String)> = vec![
                (url_decode(text), format!("{via}>url")),
                (json_unescape(text), format!("{via}>json")),
            ];
            // Whole view, then tokens. '=' ends a token, so "key=<base64>" is
            // decoded from the right offset; '-'/'_' may be URL-safe base64.
            let whole_b64: String = text.chars().filter(|c| is_b64_char(*c)).collect();
            let whole_hex: String = text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            let tokens: Vec<&str> = text
                .split(|c: char| !is_b64_char(c) || c == '=')
                .chain(text.split(|c: char| !is_b64_char(c) || matches!(c, '=' | '-' | '_')))
                .filter(|t| t.len() >= 16)
                .collect();
            for cand in std::iter::once(whole_b64.as_str()).chain(tokens.iter().copied()) {
                if let Some(bytes) = base64_decode(cand) {
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    candidates.push((text, format!("{via}>base64")));
                }
            }
            for cand in std::iter::once(whole_hex.as_str()).chain(tokens.iter().copied()) {
                if let Some(bytes) = hex_decode(cand) {
                    let text = String::from_utf8_lossy(&bytes).into_owned();
                    candidates.push((text, format!("{via}>hex")));
                }
            }
            for (decoded, label) in candidates {
                if decoded.len() >= 8 && seen.insert(decoded.clone()) {
                    next.push((decoded, label));
                }
            }
        }
        if next.is_empty() {
            break;
        }
        views.extend(next.iter().cloned());
        frontier = next;
    }
    views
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

/// Scan one payload (all canonical/decoded views). Returns every distinct
/// secret found, highest confidence first.
pub fn scan(payload: &str) -> Vec<Hit> {
    best_hits(decoded_views(payload.trim()).iter().flat_map(|(view, via)| scan_text(view, via)))
}

// ---------- session fragment reassembly ----------

#[derive(Debug)]
struct Message {
    /// Label-free text, for reassembling encoded fragments.
    text: String,
    stream: Stream,
}

impl Message {
    fn new(payload: &str) -> Self {
        let text = strip_label(&strip_invisible(payload)).to_string();
        let stream = Stream { chars: tokenise(&json_unescape(&text)), had_hit: false };
        Message { text, stream }
    }

    fn size(&self) -> usize {
        self.text.len() + 1 // so that empty messages still count
    }

    /// A bare token that is not an ordinary lower-case word.
    fn is_fragment(&self) -> bool {
        !self.stream.had_hit
            && !self.text.contains(char::is_whitespace)
            && (self.text.len() == 1
                || !self.text.bytes().all(|b| b.is_ascii_lowercase() || b",.!?;:'".contains(&b)))
    }

    /// "OK", "Yes": may be a fragment or a reply, so both readings are tried.
    fn is_short_word(&self) -> bool {
        self.text.len() <= 4 && self.text.bytes().all(|b| b.is_ascii_alphabetic())
    }
}

#[derive(Debug, Default)]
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

    /// Inspect one outbound message. Returns the secrets this message contains
    /// or completes (possibly none).
    pub fn inspect(&mut self, destination: &str, payload: &str) -> Vec<Hit> {
        let own = scan(payload);
        let mut message = Message::new(payload);
        message.stream.had_hit = !own.is_empty();
        // Cut complete secrets out, so what remains can still be a fragment.
        for (start, _) in scan_stream(&message.stream, "").into_iter().rev() {
            message.stream.chars.drain(start..start + MATCH_LEN);
            if let Some(c) = message.stream.chars.get_mut(start) {
                c.boundary = Boundary::Space;
            }
        }

        self.clock += 1;
        let dest = self.destinations.entry(destination.to_string()).or_default();
        dest.last_used = self.clock;
        let mut hits = own;
        if !dest.messages.is_empty() {
            hits.extend(encoded_hits(&dest.messages, &message, self.max_buffer));
        }
        dest.messages.push_back(message);
        hits.extend(plain_hits(&mut dest.messages));

        // Trim history: oldest messages first, then the head of the newest.
        let mut total: usize = dest.messages.iter().map(Message::size).sum();
        while total > self.max_buffer && dest.messages.len() > 1 {
            total -= dest.messages.pop_front().map_or(0, |m| m.size());
        }
        if total > self.max_buffer {
            let m = &mut dest.messages[0];
            let mut cut = m.text.len() - self.max_buffer.min(m.text.len());
            while !m.text.is_char_boundary(cut) {
                cut += 1;
            }
            m.text = m.text.split_off(cut);
            let cut = m.stream.chars.len().saturating_sub(self.max_buffer);
            m.stream.chars = m.stream.chars.split_off(cut);
        }

        if self.destinations.len() > self.max_destinations {
            let oldest = self.destinations.iter().min_by_key(|(_, d)| d.last_used);
            if let Some(name) = oldest.map(|(name, _)| name.clone()) {
                self.destinations.remove(&name);
            }
        }
        best_hits(hits)
    }
}

/// Plain fragments completed by the newest message. Confident matches use up
/// their characters; doubtful ones do not, in case the real rest is to come.
fn plain_hits(messages: &mut VecDeque<Message>) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut used: Vec<Pos> = Vec::new();
    {
        let msgs: Vec<&Stream> = messages.iter().map(|m| &m.stream).collect();
        let mut exact = Matcher::new(&msgs, true);
        let mut loose = Matcher::new(&msgs, false);
        for m in 0..msgs.len() - 1 {
            for i in 0..msgs[m].chars.len() {
                if !msgs[m].chars[i].ch.eq_ignore_ascii_case(&PREFIX_CHARS[0]) {
                    continue;
                }
                let mut path = Vec::with_capacity(MATCH_LEN);
                let found =
                    exact.extend(m, i, &mut path).or_else(|| loose.extend(m, i, &mut path));
                if let Some(confidence) = found {
                    hits.push(make_hit(&msgs, &path, "reassembled", confidence));
                    if confidence > Confidence::Low {
                        used.extend(&path);
                    }
                }
            }
        }
    }
    used.sort_unstable();
    used.dedup();
    for (m, i) in used.into_iter().rev() {
        let chars = &mut messages[m].stream.chars;
        chars.remove(i);
        if let Some(c) = chars.get_mut(i) {
            c.boundary = Boundary::Space;
        }
    }
    hits
}

/// Encoded fragments completed by the newest message: secrets that occur more
/// often in the joined history with it than without it.
fn encoded_hits(history: &VecDeque<Message>, newest: &Message, limit: usize) -> Vec<Hit> {
    let mut end = newest.text.len().min(limit);
    while !newest.text.is_char_boundary(end) {
        end -= 1;
    }
    let newest_text = &newest.text[..end];
    // Three readings of the history: without chatter, also without short words
    // that could be either, and everything. The last decodes prose as if it were
    // data, so it is only a doubtful fallback.
    let mut selections: Vec<Vec<bool>> = Vec::new();
    let mut hits = Vec::new();
    for level in [1, 2, 0] {
        let keep = |m: &Message| {
            level == 0 || (m.is_fragment() && (level == 1 || !m.is_short_word()))
        };
        let selected: Vec<bool> = history.iter().map(keep).collect();
        if !keep(newest) || selections.contains(&selected) || !hits.is_empty() {
            continue;
        }
        let before: String =
            history.iter().zip(&selected).filter(|(_, s)| **s).map(|(m, _)| &*m.text).collect();
        selections.push(selected);
        hits.extend(new_hits(&before, newest_text, base64_streams, "reassembled-base64"));
        hits.extend(new_hits(&before, newest_text, hex_streams, "reassembled-hex"));
        if level == 0 {
            hits.iter_mut().for_each(|h| h.confidence = Confidence::Low);
        }
    }
    // Only percent-encoded pieces (or the tail of a cut escape) join here:
    // joining prose raw would lose its word boundaries.
    let is_pct = |t: &str| {
        t.contains('%') || (t.len() <= 2 && t.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    if is_pct(newest_text) {
        let before: String =
            history.iter().map(|m| m.text.as_str()).filter(|t| is_pct(t)).collect();
        hits.extend(new_hits(&before, newest_text, |t| vec![url_decode(t)], "reassembled-url"));
    }
    hits
}

fn new_hits(before: &str, newest: &str, decode: fn(&str) -> Vec<String>, via: &str) -> Vec<Hit> {
    let find = |text: &str| -> Vec<Hit> {
        decode(text).iter().flat_map(|t| scan_text(t, via)).collect()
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
