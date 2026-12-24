// SPDX-License-Identifier: MIT OR Apache-2.0
#![no_main]
//! Fuzz the server-name reader that an exit Aven runs on audited connections.

use libfuzzer_sys::fuzz_target;

// Not a dependency on karstd, which would bring in the whole daemon.
#[path = "../../bins/karstd/src/sni.rs"]
mod sni;

fuzz_target!(|input: (u32, Vec<(u16, Vec<u8>)>)| {
    let (start, segments) = input;
    let mut reader = sni::Reader::new(start);
    for (offset, payload) in segments {
        let progress = reader.push(start.wrapping_add(u32::from(offset)), &payload);
        assert!(reader.held() <= 16 * 8192);
        if let sni::Progress::Done(name) = progress {
            // What the server accepts, or it would refuse the whole report.
            if let Some(name) = name {
                assert!(!name.is_empty() && name.len() <= 253);
                assert!(!name.starts_with(['-', '.']));
                assert!(name.bytes().all(
                    |b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.')
                ));
            }
            break;
        }
    }
});
