//! Check outgoing messages before they are sent.
//!
//!     cargo run --example guard

use fragment_dlp::{Confidence, Session};

fn main() {
    // One session per conversation. It remembers earlier messages, so it can
    // spot a secret that is sent in pieces.
    let mut session = Session::new();

    let outgoing = [
        ("slack", "lunch at noon?"),
        ("slack", "the key is SYNTH-SECRET-ABCD1234EFGH5678"),
        ("email", "first half: SYNTH-SECRET-WXYZ"),
        ("email", "ok"),
        ("email", "9876QRST5432"),
        ("email", "9876QRST5432"), // a retry is blocked too
    ];

    for (destination, message) in outgoing {
        let report = session.guard(destination, message);

        // High and medium are alerts. Low is a guess: log it, do not block on it.
        let alert = report.hits.iter().find(|h| h.confidence >= Confidence::Medium);

        match alert {
            Some(hit) => println!("BLOCK  {destination}: {message:?} -> {}", hit.masked()),
            // Too large to scan fully, so "no hit" proves nothing.
            None if report.incomplete => println!("REVIEW {destination}: scan incomplete"),
            None => println!("send   {destination}: {message:?}"),
        }
    }
}
