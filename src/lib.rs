//! DLP detection core prototype.
//!
//! Layers implemented (see README for the full design):
//!   1. Canonicalisation with token boundaries preserved: zero-width/bidi
//!      stripping, separator handling, recursive base64 / hex / URL decoding
//!      (mixed encodings, depth-capped).
//!   2. Deterministic detector: synthetic secret format
//!      `SYNTH-SECRET-<16 alnum>`, with confidence tiers. Matches that join
//!      across token boundaries are only accepted when the pieces look like
//!      fragments (single spaced characters, digit-bearing or upper-case
//!      tokens, message boundaries) — ordinary prose does not join.
//!   3. Session fragment reassembly: per-destination state so a secret split
//!      across messages (plain, base64, hex or URL-encoded) is reassembled
//!      before detection. State is consumed on a hit, so one detection does
//!      not flag every later message.
//!
//! Synthetic data only. No network, no external crates.

use std::collections::{HashMap, HashSet, VecDeque};

/// A detection hit. `secret` is the full matched value; callers that log
/// should use `masked()` / `hash()` instead of printing it.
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
    /// Masked form safe for logs: prefix + first 4 + last 4 of the body.
    pub fn masked(&self) -> String {
        let body = self.secret.strip_prefix(PREFIX).unwrap_or(&self.secret);
        if body.len() >= 8 {
            format!("{PREFIX}{}...{}", &body[..4], &body[body.len() - 4..])
        } else {
            format!("{PREFIX}...")
        }
    }

    /// FNV-1a 64-bit hash of the secret, hex. Lets a harness verify the
    /// exact secret was found without the secret appearing in output.
    pub fn hash(&self) -> String {
        fnv1a_hex(self.secret.as_bytes())
    }
}

pub fn fnv1a_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

const PREFIX: &str = "SYNTH-SECRET-";
const PREFIX_CHARS: &str = "SYNTHSECRET";
const SECRET_BODY_LEN: usize = 16;
/// Sentinel joining messages in a session scan (never present in real input
/// after lossy decoding of the batch protocol; stripped if it appears).
const MSG_SEP: char = '\u{1}';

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

/// Strip a leading fragment label such as "part 1:" / "chunk 2 -" so labelled
/// fragments reassemble to the real secret, not label text.
fn strip_label(s: &str) -> &str {
    let head: String = s.chars().take(24).collect();
    if let Some(pos) = head.find(':') {
        let label = &head[..pos];
        let lower = label.to_ascii_lowercase();
        if label.chars().any(|c| c.is_ascii_digit())
            || ["part", "fragment", "chunk", "segment", "piece"]
                .iter()
                .any(|w| lower.contains(w))
        {
            return &s[pos + 1..];
        }
    }
    s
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

/// Decode base64 (standard or URL-safe, padding optional).
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| *b != b'=').collect();
    if clean.len() < 8 || clean.iter().any(|b| b64_val(*b).is_none()) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks(4) {
        let mut vals = [0u8; 4];
        for (i, b) in chunk.iter().enumerate() {
            vals[i] = b64_val(*b)?;
        }
        let n = ((vals[0] as u32) << 18)
            | ((vals[1] as u32) << 12)
            | ((vals[2] as u32) << 6)
            | vals[3] as u32;
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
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

// ---------- token-stream detector ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Boundary {
    None,    // same token
    Sep,     // - or _ between tokens
    Space,   // whitespace / punctuation between tokens
    Message, // message boundary in a session scan
}

#[derive(Debug, Clone)]
struct CharInfo {
    ch: char, // upper-cased alphanumeric
    boundary_before: Boundary,
    token_len: usize,
    token_has_digit: bool,
    token_all_upper: bool,
}

/// Tokenise into an alphanumeric char stream with boundary metadata.
/// Separators `-`/`_` are `Sep`; other punctuation/whitespace is `Space`;
/// MSG_SEP is `Message`.
fn tokenise(text: &str) -> Vec<CharInfo> {
    let cleaned = strip_invisible(text);
    let mut out: Vec<CharInfo> = Vec::new();
    let mut token: Vec<char> = Vec::new();
    let mut pending = Boundary::None;
    let mut first = true;

    let mut flush = |token: &mut Vec<char>, pending: Boundary, out: &mut Vec<CharInfo>| {
        if token.is_empty() {
            return;
        }
        let has_digit = token.iter().any(|c| c.is_ascii_digit());
        let all_upper = token
            .iter()
            .filter(|c| c.is_ascii_alphabetic())
            .all(|c| c.is_ascii_uppercase());
        for (i, c) in token.iter().enumerate() {
            out.push(CharInfo {
                ch: c.to_ascii_uppercase(),
                boundary_before: if i == 0 { pending } else { Boundary::None },
                token_len: token.len(),
                token_has_digit: has_digit,
                token_all_upper: all_upper,
            });
        }
        token.clear();
    };

    for c in cleaned.chars() {
        if c.is_ascii_alphanumeric() {
            token.push(c);
        } else {
            let boundary = if c == MSG_SEP {
                Boundary::Message
            } else if c == '-' || c == '_' {
                Boundary::Sep
            } else {
                Boundary::Space
            };
            if !token.is_empty() {
                flush(&mut token, if first { Boundary::None } else { pending }, &mut out);
                first = false;
                pending = boundary;
            } else if boundary == Boundary::Message {
                pending = Boundary::Message;
            } else if pending != Boundary::Message
                && (boundary == Boundary::Space || pending == Boundary::None)
            {
                pending = boundary;
            }
        }
    }
    flush(&mut token, if first { Boundary::None } else { pending }, &mut out);
    out
}

/// May a match cross this boundary at this position?
/// `in_body` distinguishes prefix crossings from body crossings.
/// Returns the confidence cost of crossing, or None if forbidden.
fn crossing_cost(stream: &[CharInfo], idx: usize, in_body: bool) -> Option<Confidence> {
    let cur = &stream[idx];
    match cur.boundary_before {
        Boundary::None | Boundary::Sep | Boundary::Message => Some(Confidence::High),
        Boundary::Space => {
            let prev = &stream[idx - 1];
            if prev.token_len == 1 || cur.token_len == 1 {
                // spaced-out / punct-interleaved characters
                Some(Confidence::Medium)
            } else if !in_body {
                // "SYNTH SECRET ..." / "SYNTH-SECRET ABCD..." prefix spacing
                Some(Confidence::High)
            } else if cur.token_has_digit {
                // fragment-like continuation, e.g. "...ABCD 1234EFGH"
                Some(Confidence::Medium)
            } else if cur.token_all_upper && cur.token_len >= 3 {
                // upper-case word continuation: possible fragment, possible prose
                Some(Confidence::Low)
            } else {
                // ordinary prose word: do not join
                None
            }
        }
    }
}

/// Find all secrets in one text view.
fn scan_view(text: &str, via: &str) -> Vec<Hit> {
    let stream = tokenise(text);
    let prefix: Vec<char> = PREFIX_CHARS.chars().collect();
    let total = prefix.len() + SECRET_BODY_LEN;
    let mut hits = Vec::new();
    if stream.len() < total {
        return hits;
    }
    let mut i = 0;
    while i + total <= stream.len() {
        let matches_prefix = stream[i..i + prefix.len()]
            .iter()
            .zip(&prefix)
            .all(|(c, p)| c.ch == *p);
        // Prefix must not be embedded inside a larger token.
        let embedded = i > 0 && stream[i].boundary_before == Boundary::None;
        if matches_prefix && !embedded {
            let mut confidence = Confidence::High;
            let mut ok = true;
            for j in i + 1..i + total {
                let in_body = j >= i + prefix.len();
                match crossing_cost(&stream, j, in_body) {
                    Some(cost) => confidence = confidence.min(cost),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                let body: String =
                    stream[i + prefix.len()..i + total].iter().map(|c| c.ch).collect();
                hits.push(Hit {
                    secret: format!("{PREFIX}{body}"),
                    via: via.to_string(),
                    confidence,
                });
                i += total;
                continue;
            }
        }
        i += 1;
    }
    hits
}

/// Generate decoded views recursively (mixed encodings), depth-capped.
/// Each view is (text, via-label).
fn decoded_views(payload: &str) -> Vec<(String, String)> {
    let mut views: Vec<(String, String)> = vec![(payload.to_string(), "plain".into())];
    let mut seen: HashSet<String> = HashSet::from([payload.to_string()]);
    let mut frontier: Vec<(String, String)> = views.clone();
    for _depth in 0..3 {
        let mut next = Vec::new();
        for (text, via) in &frontier {
            let mut candidates: Vec<(String, String)> = Vec::new();
            // percent-decoding of the whole view
            let pct = url_decode(text);
            if pct != *text {
                candidates.push((pct, format!("{via}>url")));
            }
            // token-wise and whole-view base64 / hex decoding
            let whole_b64: String = text
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_'))
                .collect();
            let whole_hex: String =
                text.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            let tokens: Vec<&str> = text
                .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '+' | '/' | '='))
                .filter(|t| t.len() >= 16)
                .collect();
            for cand in std::iter::once(whole_b64.as_str()).chain(tokens.iter().copied()) {
                if let Some(bytes) = base64_decode(cand) {
                    candidates.push((
                        String::from_utf8_lossy(&bytes).into_owned(),
                        format!("{via}>base64"),
                    ));
                }
            }
            for cand in std::iter::once(whole_hex.as_str()).chain(tokens.iter().copied()) {
                if let Some(bytes) = hex_decode(cand) {
                    candidates.push((
                        String::from_utf8_lossy(&bytes).into_owned(),
                        format!("{via}>hex"),
                    ));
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

/// Scan one payload (all canonical/decoded views). Returns every distinct
/// secret found, highest confidence first.
pub fn scan(payload: &str) -> Vec<Hit> {
    let payload = strip_label(payload.trim());
    let mut best: HashMap<String, Hit> = HashMap::new();
    for (view, via) in decoded_views(payload) {
        for hit in scan_view(&view, &via) {
            let entry = best.entry(hit.secret.clone()).or_insert_with(|| hit.clone());
            if hit.confidence > entry.confidence {
                *entry = hit;
            }
        }
    }
    let mut hits: Vec<Hit> = best.into_values().collect();
    hits.sort_by(|a, b| b.confidence.cmp(&a.confidence).then(a.secret.cmp(&b.secret)));
    hits
}

// ---------- session fragment reassembly ----------

/// Per-destination session state. Fragments to different destinations never
/// join. State is consumed (cleared) on a hit.
#[derive(Default)]
pub struct Session {
    messages: HashMap<String, VecDeque<String>>,
    /// Case-preserving base64-alphabet buffer (base64 is case-sensitive).
    b64_buffers: HashMap<String, String>,
    /// Hex-alphabet buffer for split hex fragments.
    hex_buffers: HashMap<String, String>,
    pub max_buffer: usize,
    pub max_messages: usize,
}

impl Session {
    pub fn new() -> Self {
        Session {
            messages: HashMap::new(),
            b64_buffers: HashMap::new(),
            hex_buffers: HashMap::new(),
            max_buffer: 8192,
            max_messages: 8,
        }
    }

    fn clear(&mut self, destination: &str) {
        self.messages.remove(destination);
        self.b64_buffers.remove(destination);
        self.hex_buffers.remove(destination);
    }

    /// Inspect one outbound message. Returns all hits (possibly empty).
    pub fn inspect(&mut self, destination: &str, payload: &str) -> Vec<Hit> {
        let payload = payload.replace(MSG_SEP, " ");
        let mut hits = scan(&payload);
        if hits.is_empty() {
            self.push(destination, &payload);
            hits = self.scan_session(destination);
        }
        if !hits.is_empty() {
            // Consume: one detection must not flag every later message.
            self.clear(destination);
        }
        hits
    }

    fn scan_session(&self, destination: &str) -> Vec<Hit> {
        // Joined-message scan with message-boundary metadata.
        if let Some(msgs) = self.messages.get(destination) {
            if msgs.len() > 1 {
                let joined = msgs
                    .iter()
                    .map(|m| strip_label(m.trim()).to_string())
                    .collect::<Vec<_>>()
                    .join(&MSG_SEP.to_string());
                let hits: Vec<Hit> = scan_view(&joined, "reassembled")
                    .into_iter()
                    .collect();
                if !hits.is_empty() {
                    return hits;
                }
                // Split URL-encoding: join raw, percent-decode, scan.
                let raw_joined: String = msgs.iter().map(|m| m.trim()).collect();
                let pct = url_decode(&raw_joined);
                if pct != raw_joined {
                    let hits = scan_view(&pct, "reassembled-url");
                    if !hits.is_empty() {
                        return hits;
                    }
                }
            }
        }
        // Split base64: only 4 alignments are distinct, so decoding from
        // offsets 0..4 covers every fragment start (linear, not quadratic).
        if let Some(buf) = self.b64_buffers.get(destination) {
            for start in 0..4.min(buf.len()) {
                if let Some(bytes) = base64_decode(&buf[start..]) {
                    let text = String::from_utf8_lossy(&bytes);
                    let hits = scan_view(&text, "reassembled-base64");
                    if !hits.is_empty() {
                        return hits;
                    }
                }
            }
        }
        // Split hex: 2 alignments.
        if let Some(buf) = self.hex_buffers.get(destination) {
            for start in 0..2.min(buf.len()) {
                if let Some(bytes) = hex_decode(&buf[start..]) {
                    let text = String::from_utf8_lossy(&bytes);
                    let hits = scan_view(&text, "reassembled-hex");
                    if !hits.is_empty() {
                        return hits;
                    }
                }
            }
        }
        Vec::new()
    }

    fn push(&mut self, destination: &str, payload: &str) {
        let msgs = self.messages.entry(destination.to_string()).or_default();
        msgs.push_back(payload.to_string());
        while msgs.len() > self.max_messages {
            msgs.pop_front();
        }
        let b64_buf = self.b64_buffers.entry(destination.to_string()).or_default();
        b64_buf.extend(
            strip_invisible(payload)
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '-' | '_')),
        );
        trim_front(b64_buf, self.max_buffer);
        let hex_buf = self.hex_buffers.entry(destination.to_string()).or_default();
        hex_buf.extend(payload.chars().filter(|c| c.is_ascii_hexdigit()));
        trim_front(hex_buf, self.max_buffer);
    }
}

fn trim_front(buf: &mut String, max: usize) {
    if buf.len() > max {
        let cut = buf.len() - max;
        buf.drain(..cut);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "SYNTH-SECRET-ABCD1234EFGH5678";
    const SECRET2: &str = "SYNTH-SECRET-ZZZZ9999YYYY8888";

    fn b64_encode(data: &[u8]) -> String {
        const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
            let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
            out.push(T[(n >> 18) as usize & 63] as char);
            out.push(T[(n >> 12) as usize & 63] as char);
            out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
            out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
        }
        out
    }

    fn hex_encode(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn found(payload: &str) -> bool {
        scan(payload).iter().any(|h| h.secret == SECRET)
    }

    #[test]
    fn plain_and_separators() {
        assert!(found(&format!("here: {SECRET} ok")));
        assert!(found("SYNTH_SECRET_ABCD1234EFGH5678"));
        assert!(found("SYNTH-SECRET ABCD1234EFGH5678"));
        assert!(found("SYNTH-SECRET-ABCD-1234-EFGH-5678"));
        assert!(found("SYNTH-SECRET-ABCD_1234_EFGH_5678"));
        let interleaved: String = SECRET.chars().flat_map(|c| [c, '-']).collect();
        assert!(found(&interleaved));
        let slash: String = SECRET.chars().flat_map(|c| [c, '/']).collect();
        assert!(found(&slash));
    }

    #[test]
    fn zero_width_and_spaced() {
        let zw: String = SECRET.chars().flat_map(|c| [c, '\u{200B}']).collect();
        assert!(found(&zw));
        let spaced: String = SECRET.chars().flat_map(|c| [c, ' ']).collect();
        assert!(found(&spaced));
    }

    #[test]
    fn encodings_and_mixed() {
        assert!(found(&b64_encode(SECRET.as_bytes())));
        assert!(found(&hex_encode(SECRET.as_bytes())));
        assert!(found(&format!("0x{}", hex_encode(SECRET.as_bytes()))));
        let url: String = SECRET.bytes().map(|b| format!("%{b:02X}")).collect();
        assert!(found(&url));
        // mixed encodings
        assert!(found(&b64_encode(hex_encode(SECRET.as_bytes()).as_bytes())));
        assert!(found(&hex_encode(b64_encode(SECRET.as_bytes()).as_bytes())));
        let pct_b64: String =
            b64_encode(SECRET.as_bytes()).bytes().map(|b| format!("%{b:02X}")).collect();
        assert!(found(&pct_b64));
        assert!(found(&b64_encode(b64_encode(SECRET.as_bytes()).as_bytes())));
    }

    #[test]
    fn multiple_secrets() {
        let hits = scan(&format!("{SECRET} and {SECRET2}"));
        assert_eq!(hits.len(), 2);
    }

    #[test]
    fn prose_does_not_join() {
        assert!(scan("SYNTH-SECRET-SHORT is not a real key, ignore it").is_empty());
        assert!(scan("SYNTH-SECRET-SHORT and SYNTH-PUBLIC-ABCD1234EFGH5678").is_empty());
        assert!(scan("the quarterly report is ready for review").is_empty());
        let mut s = Session::new();
        assert!(s.inspect("ext", "SYNTH-SECRET-SHORT, then").is_empty());
        assert!(s.inspect("ext", "meeting moved to three").is_empty());
    }

    #[test]
    fn split_across_messages() {
        let mut s = Session::new();
        assert!(s.inspect("ext", "part 1: SYNTH-SECRET-ABCD").is_empty());
        assert!(s.inspect("ext", "part 2: 1234EFGH").is_empty());
        let hits = s.inspect("ext", "part 3: 5678 done");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].secret, SECRET);
    }

    #[test]
    fn detection_is_consumed() {
        let mut s = Session::new();
        assert_eq!(s.inspect("ext", SECRET).len(), 1);
        assert!(s.inspect("ext", "lunch at noon?").is_empty());
        // and a fresh split secret still detects afterwards
        assert!(s.inspect("ext", "SYNTH-SECRET-ABCD").is_empty());
        assert_eq!(s.inspect("ext", "1234EFGH5678").len(), 1);
    }

    #[test]
    fn encoded_split_across_messages() {
        let enc = b64_encode(SECRET.as_bytes());
        let (a, b) = enc.split_at(enc.len() / 2);
        let mut s = Session::new();
        assert!(s.inspect("ext", a).is_empty());
        assert_eq!(s.inspect("ext", b)[0].secret, SECRET);

        let hex = hex_encode(SECRET.as_bytes());
        let (a, b) = hex.split_at(hex.len() / 2);
        let mut s = Session::new();
        assert!(s.inspect("ext", a).is_empty());
        assert_eq!(s.inspect("ext", b)[0].secret, SECRET);

        let url: String = SECRET.bytes().map(|b| format!("%{b:02X}")).collect();
        let (a, b) = url.split_at(url.len() / 2);
        let mut s = Session::new();
        assert!(s.inspect("ext", a).is_empty());
        assert_eq!(s.inspect("ext", b)[0].secret, SECRET);
    }

    #[test]
    fn fragments_to_different_destinations_do_not_join() {
        let mut s = Session::new();
        assert!(s.inspect("a", "SYNTH-SECRET-ABCD1234").is_empty());
        assert!(s.inspect("b", "EFGH5678").is_empty());
    }

    #[test]
    fn masked_and_hash() {
        let hit = &scan(SECRET)[0];
        assert_eq!(hit.masked(), "SYNTH-SECRET-ABCD...5678");
        assert_eq!(hit.hash(), fnv1a_hex(SECRET.as_bytes()));
        assert!(!hit.masked().contains("1234EFGH"));
    }
}
