// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
//! Fuzz the query-name reader that an Aven runs on DNS traffic to resolvers an
//! administrator marked as their own.

use libfuzzer_sys::fuzz_target;

// Not a dependency on karstd, which would bring in the whole daemon.
#[path = "../../bins/karstd/src/sni.rs"]
#[allow(dead_code)]
mod sni;
#[path = "../../bins/karstd/src/dns_query.rs"]
mod dns_query;

fuzz_target!(|message: &[u8]| {
    if let Some(name) = dns_query::question_name(message) {
        // What the server accepts, or it would refuse the whole report.
        assert!(!name.is_empty() && name.len() <= 253);
        assert!(!name.starts_with(['-', '.']));
        assert!(name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.')));
    }
});
