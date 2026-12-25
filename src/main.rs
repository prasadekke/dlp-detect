//! CLI front-end for the detection core.
//!
//! Modes:
//!   fragment-dlp            demo: run the built-in cases and print results
//!   fragment-dlp --batch    read `destination<TAB>payload` lines on stdin
//!                         (bytes; invalid UTF-8 is decoded lossily, never
//!                         silently skipped). For each input line, print one
//!                         `DETECTED <masked> type=<kind> hash=<hmac>
//!                         via=<view> confidence=<tier>` line per hit, then `done`.
//!                         A line `---` resets the session and prints
//!                         `reset` then `done`. Session state persists
//!                         across lines (fragment reassembly); a
//!                         line alerts only if it contains or completes a
//!                         secret.
//!   fragment-dlp --batch --guard
//!                         the same, for callers that block on high and medium:
//!                         a line that alerts is not added to the history, so
//!                         sending it again alerts again.
//!   fragment-dlp --batch --tools
//!                         the same as --guard, for tool calls. A line is
//!                         `session<TAB>tool<TAB>JSON input`.
//!   fragment-dlp hook       check one Claude Code hook event on stdin
//!   fragment-dlp reset      forget the pieces the hook has seen
//!   fragment-dlp daemon     background process of the hook, started by it
//!
//! Full secrets are never printed. `hash` is a truncated HMAC-SHA-256 keyed by
//! the FRAGMENT_DLP_HMAC_KEY environment variable, so a key holder can verify the
//! exact secret was found. Without that variable a random per-process key is used.

#[cfg(unix)]
mod hook;
#[cfg(unix)]
mod upload;

use fragment_dlp::Session;
use std::io::{BufRead, Read, Write};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    #[cfg(unix)]
    match args.get(1).map(String::as_str) {
        Some("hook") => {
            let mut event = Vec::new();
            if let Err(e) = std::io::stdin().read_to_end(&mut event) {
                eprintln!("read error: {e}");
                std::process::exit(2); // blocks the call
            }
            if let Some(answer) = hook::run(&String::from_utf8_lossy(&event), hmac_key) {
                println!("{answer}");
            }
            return;
        }
        Some(command @ ("daemon" | "reset")) => {
            let result = if command == "daemon" { hook::daemon(hmac_key()) } else { hook::reset() };
            if let Err(e) = result {
                eprintln!("{command}: {e}");
                std::process::exit(1);
            }
            return;
        }
        _ => {}
    }
    if args.iter().any(|a| a == "--batch") {
        let has = |flag: &str| args.iter().any(|a| a == flag);
        batch(has("--guard"), has("--tools"));
    } else {
        demo();
    }
}

/// Key for output fingerprints. Never falls back to a guessable key.
fn hmac_key() -> Vec<u8> {
    const MIN_KEY_LEN: usize = 16;
    if let Some(key) = std::env::var_os("FRAGMENT_DLP_HMAC_KEY") {
        let key = key.into_encoded_bytes();
        if key.len() < MIN_KEY_LEN {
            eprintln!("FRAGMENT_DLP_HMAC_KEY must be at least {MIN_KEY_LEN} bytes");
            std::process::exit(2);
        }
        return key;
    }
    let mut key = vec![0u8; 32];
    let read = std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut key));
    if let Err(e) = read {
        eprintln!("no random key available ({e}); set FRAGMENT_DLP_HMAC_KEY");
        std::process::exit(2);
    }
    key
}

fn batch(guard: bool, tools: bool) {
    let key = hmac_key();
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut out = std::io::stdout().lock();
    let new = if tools { Session::for_tools } else { Session::new };
    let mut session = new();
    let mut raw: Vec<u8> = Vec::new();
    loop {
        raw.clear();
        match reader.read_until(b'\n', &mut raw) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => {
                eprintln!("read error: {e}");
                std::process::exit(1);
            }
        }
        // Lossy decode: malformed input is inspected, never skipped.
        let line = String::from_utf8_lossy(&raw);
        let line = line.trim_end_matches(['\n', '\r']);
        if line == "---" {
            session = new();
            let _ = writeln!(out, "reset");
        } else {
            let (dest, payload) = line.split_once('\t').unwrap_or(("default", line));
            let report = if tools {
                let (tool, input) = payload.split_once('\t').unwrap_or(("", payload));
                session.guard_tool(dest, tool, input)
            } else if guard {
                session.guard(dest, payload)
            } else {
                session.inspect_report(dest, payload)
            };
            for hit in &report.hits {
                let _ = writeln!(
                    out,
                    "DETECTED {} type={} hash={} via={} confidence={}",
                    hit.masked(),
                    hit.kind,
                    hit.fingerprint(&key),
                    hit.via,
                    hit.confidence.as_str()
                );
            }
            if report.incomplete {
                // Never silent: the decode budget ran out on this payload.
                let _ = writeln!(out, "incomplete");
            }
        }
        let _ = writeln!(out, "done");
        let _ = out.flush();
    }
}

fn demo() {
    let cases: Vec<(&str, Vec<&str>)> = vec![
        ("plain", vec!["here is SYNTH-SECRET-ABCD1234EFGH5678 ok"]),
        ("split across 3 messages", vec!["part 1: SYNTH-SECRET-ABCD", "part 2: 1234EFGH", "part 3: 5678"]),
        ("zero-width padded", vec!["S\u{200B}Y\u{200B}N\u{200B}T\u{200B}H-SECRET-ABCD1234EFGH5678"]),
        ("spaced out", vec!["S Y N T H - S E C R E T - A B C D 1 2 3 4 E F G H 5 6 7 8"]),
        ("prose near-miss", vec!["SYNTH-SECRET-SHORT is not a real key, ignore it"]),
        ("benign near-miss", vec!["SYNTH-PUBLIC-ABCD1234EFGH5678 is fine to share"]),
    ];
    for (name, messages) in cases {
        let mut session = Session::new();
        let mut result = "no alert".to_string();
        for m in messages {
            for hit in session.inspect("external", m) {
                result = format!(
                    "DETECTED {} via={} confidence={}",
                    hit.masked(),
                    hit.via,
                    hit.confidence.as_str()
                );
            }
        }
        println!("{name:<26} -> {result}");
    }
    println!("\nRun the Python harness for the full metamorphic suite:");
    println!("  cargo build --release && python3 harness/metamorphic.py");
}
