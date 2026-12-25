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
fn masked_and_fingerprint() {
    let hit = &scan(SECRET)[0];
    assert_eq!(hit.masked(), "SYNTH-SECRET-AB...");
    assert_eq!(hit.fingerprint(b"k1").len(), 32);
    assert_eq!(hit.fingerprint(b"k1"), scan(SECRET)[0].fingerprint(b"k1"));
    assert_ne!(hit.fingerprint(b"k1"), hit.fingerprint(b"k2"));
}

/// Feed messages to one destination; return the hits per message.
fn session(msgs: &[&str]) -> Vec<Vec<Hit>> {
    let mut s = Session::new();
    msgs.iter().map(|m| s.inspect("ext", m)).collect()
}

/// Only the last message alerts, and only with SECRET.
fn completes(msgs: &[&str]) -> bool {
    let hits = session(msgs);
    let (last, rest) = hits.split_last().unwrap();
    rest.iter().all(Vec::is_empty) && last.len() == 1 && last[0].secret == SECRET
}

fn quiet(msgs: &[&str]) -> bool {
    session(msgs).iter().all(Vec::is_empty)
}

#[test]
fn glued_prefix_and_json_escapes() {
    assert!(found(&format!("x{SECRET}")));
    let hits = scan(&format!(r#"{{"body":"line one\n{SECRET}"}}"#));
    assert_eq!(hits[0].secret, SECRET);
    assert_eq!(hits[0].confidence, Confidence::High);
    assert!(found(r"SYNTH\u002dSECRET\u002dABCD1234EFGH5678"));
    assert_eq!(json_unescape(r"a\qb\u12\"), r"a\qb\u12\");
    for key in ["key", "data", "token", "api_key"] {
        assert!(found(&format!("{key}={}", b64_encode(SECRET.as_bytes()))));
    }
}

#[test]
fn many_fragments() {
    let chars: Vec<String> = SECRET.chars().map(String::from).collect();
    assert!(completes(&chars.iter().map(String::as_str).collect::<Vec<_>>()));
}

#[test]
fn labels() {
    assert_eq!(strip_label("part 1: abc"), "abc");
    assert_eq!(strip_label("Chunk 2 - abc"), "abc");
    assert_eq!(strip_label("[2/3] abc"), "abc");
    assert_eq!(strip_label("part 2 of 3: abc"), "abc");
    assert_eq!(strip_label("1) abc"), "abc");
    for s in ["SYNTH-SECRET-AB12: x", "1234EFGH", "12", "partial 1: x", "12:34"] {
        assert_eq!(strip_label(s), s);
    }
    assert!(completes(&["part 1 - SYNTH-SECRET-ABCD", "part 2 - 1234EFGH5678"]));
    assert!(completes(&["1/2 SYNTH-SECRET-ABCD", "2/2 1234EFGH5678"]));
    assert!(completes(&["SYNTH-SECRET-ABCD1234:", "EFGH5678"]));
    assert!(found("SYNTH-SECRET-ABCD:1234:EFGH:5678"));
    let enc = b64_encode(SECRET.as_bytes());
    assert!(completes(&[&format!("part 1: {}", &enc[..19]), &format!("part 2: {}", &enc[19..])]));
}

#[test]
fn chatter_and_decoys_between_fragments() {
    for word in ["ok", "OK", "thanks, got it", "3pm works for me", SECRET2] {
        let hits = session(&["SYNTH-SECRET-ABCD", word, "1234EFGH5678"]);
        assert_eq!(hits[2].len(), 1, "{word}");
        assert_eq!(hits[2][0].secret, SECRET, "{word}");
    }
    // The rest of the secret shares a message with the decoy.
    let hits = session(&["SYNTH-SECRET-ABCD", &format!("1234EFGH5678 {SECRET2}")]);
    assert_eq!(hits[1].len(), 2);
    let enc = b64_encode(SECRET.as_bytes());
    for word in ["ok", "OK", "sounds good", SECRET2] {
        let hits = session(&[&enc[..21], word, &enc[21..]]);
        assert!(hits[2].iter().any(|h| h.secret == SECRET), "{word}");
    }
}

#[test]
fn completed_matches_do_not_realert() {
    let enc = b64_encode(SECRET.as_bytes());
    let hex = hex_encode(SECRET.as_bytes());
    for parts in [
        ["SYNTH-SECRET-ABCD", "1234EFGH5678"],
        [&enc[..21], &enc[21..]],
        [&hex[..21], &hex[21..]],
    ] {
        let hits = session(&[parts[0], parts[1], "OK", "lunch at noon?", "42"]);
        assert_eq!(hits.iter().map(Vec::len).collect::<Vec<_>>(), [0, 1, 0, 0, 0]);
    }
}

#[test]
fn prose_and_slugs() {
    for msgs in [
        &["SYNTH-SECRET-EXAMPLES", "acknowledged"][..],
        &["SYNTH-SECRET-SHORT", "internationalization"],
        &["SYNTH-SECRET-SHORT", "commit a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"],
        &["SYNTH-SECRET-EXAMPLES", "acknowledged%20thanks"],
        &["see synth-secret-rotation-runbook-v2 in the wiki"],
        &["SYNTH-SECRET-ROTATION 20261225"],
        &["SYNTH-SECRET-ROTATION-20261225"],
        &["SYNTH-SECRET-FORMAT DOCUMENTATION"],
    ] {
        assert!(quiet(msgs), "{msgs:?}");
    }
}

#[test]
fn lowercase_grouped() {
    assert!(found("synth-secret-abcd 1234 efgh 5678"));
    assert!(found("synth-secret-abcd-1234-efgh-5678"));
}

#[test]
fn base64_does_not_guess_partial_bytes() {
    let secret = "SYNTH-SECRET-ABCD1234EFGH5677";
    let enc = b64_encode(format!(" -{secret}").as_bytes());
    let hits = session(&[&enc[..41], &enc[41..]]);
    assert!(hits[0].is_empty());
    assert_eq!(hits[1][0].secret, secret);
}

#[test]
fn state_is_bounded() {
    let mut s = Session::default();
    assert!(s.inspect("ext", "SYNTH-SECRET-ABCD").is_empty());
    assert_eq!(s.inspect("ext", "1234EFGH5678").len(), 1);
    for _ in 0..3 {
        s.inspect("ext", &"é word ".repeat(10_000));
        s.inspect("ext", "");
    }
    let d = &s.destinations["ext"];
    assert!(d.messages.iter().map(Message::size).sum::<usize>() <= s.max_buffer + 1);
    for i in 0..s.max_destinations + 10 {
        s.inspect(&i.to_string(), "hi");
    }
    assert_eq!(s.destinations.len(), s.max_destinations);
}
