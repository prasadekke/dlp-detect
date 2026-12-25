//! CLI front-end for the detection core.
//!
//! Modes:
//!   dlp-detect            demo: run the built-in cases and print results
//!   dlp-detect --batch    read `destination<TAB>payload` lines on stdin
//!                         (bytes; invalid UTF-8 is decoded lossily, never
//!                         silently skipped). For each input line, print one
//!                         `DETECTED <masked> hash=<fnv1a> via=<view>
//!                         confidence=<tier>` line per hit, then `done`.
//!                         A line `---` resets the session and prints
//!                         `reset` then `done`. Session state persists
//!                         across lines (fragment reassembly) and is
//!                         consumed on a hit.
//!
//! Full secrets are never printed; the hash lets a harness verify the exact
//! secret was found.

use dlp_detect::Session;
use std::io::{BufRead, Write};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--batch") {
        batch();
    } else {
        demo();
    }
}

fn batch() {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut out = std::io::stdout().lock();
    let mut session = Session::new();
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
            session = Session::new();
            let _ = writeln!(out, "reset");
        } else {
            let (dest, payload) = line.split_once('\t').unwrap_or(("default", line));
            for hit in session.inspect(dest, payload) {
                let _ = writeln!(
                    out,
                    "DETECTED {} hash={} via={} confidence={}",
                    hit.masked(),
                    hit.hash(),
                    hit.via,
                    hit.confidence.as_str()
                );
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
