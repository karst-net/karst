// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The name a plain DNS message over UDP asks about, read from its question.
//!
//! A subnet Aven records it for resolvers an administrator marked as their own
//! — ADR-0082 §2. Queries and their responses carry the same question, so both
//! directions of one lookup count towards the same name.
//!
//! **The input is chosen by the node being audited**, or by the resolver.
//! Nothing past the first question is read, and a name that the server would
//! refuse is no name.

/// The fixed header of every message.
const HEADER: usize = 12;
/// RFC 1035 §2.3.4: 255 bytes on the wire, so at most 127 labels.
const MAX_WIRE_NAME: usize = 255;

/// The name of the first question of a standard query or its response, in the
/// form the server stores it. `None` for anything else, including a message
/// whose question uses compression, which a question has no reason to.
#[must_use]
pub fn question_name(message: &[u8]) -> Option<String> {
    let header = message.get(..HEADER)?;
    // Opcode 0 (QUERY) only: the other opcodes carry no name a user asked for.
    let opcode = (header.get(2)? >> 3) & 0x0F;
    let questions = u16::from_be_bytes([*header.get(4)?, *header.get(5)?]);
    if opcode != 0 || questions == 0 {
        return None;
    }
    let mut at = HEADER;
    let mut name = Vec::with_capacity(64);
    loop {
        let length = usize::from(*message.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        // 0xC0 is a pointer and 0x40 or 0x80 reserved: none belong here.
        if length > 63 || name.len() + length + 1 > MAX_WIRE_NAME {
            return None;
        }
        let label = message.get(at..at + length)?;
        if label.contains(&b'.') {
            return None;
        }
        if !name.is_empty() {
            name.push(b'.');
        }
        name.extend_from_slice(label);
        at += length;
    }
    // QTYPE and QCLASS follow; a message cut short before them is no question.
    message.get(at..at + 4)?;
    crate::sni::host(&name)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;

    /// A query for `name`, with `flags` as the third and fourth bytes.
    pub(crate) fn query(name: &str, flags: u16) -> Vec<u8> {
        let mut message = vec![0x12, 0x34];
        message.extend_from_slice(&flags.to_be_bytes());
        message.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
        for label in name.split('.').filter(|label| !label.is_empty()) {
            message.push(u8::try_from(label.len()).unwrap());
            message.extend_from_slice(label.as_bytes());
        }
        message.extend_from_slice(&[0, 0, 1, 0, 1]);
        message
    }

    #[test]
    fn reads_the_question_of_a_query_and_its_response() {
        assert_eq!(
            question_name(&query("Payroll.Corp.example", 0x0100)).as_deref(),
            Some("payroll.corp.example")
        );
        // A response: QR set, an answer section after the question.
        let mut response = query("payroll.corp.example", 0x8180);
        response[7] = 1;
        response.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 5]);
        assert_eq!(
            question_name(&response).as_deref(),
            Some("payroll.corp.example")
        );
        assert_eq!(
            question_name(&query("_ldap._tcp.corp.example", 0)).as_deref(),
            Some("_ldap._tcp.corp.example")
        );
    }

    #[test]
    fn anything_else_has_no_name() {
        assert_eq!(question_name(&query(".", 0)), None, "the root is no name");
        assert_eq!(
            question_name(&query("a.example", 0x2800)),
            None,
            "an update"
        );
        let mut none = query("a.example", 0);
        none[5] = 0;
        assert_eq!(question_name(&none), None, "no question");
        let full = query("a.example", 0);
        assert_eq!(question_name(&full[..full.len() - 1]), None, "cut short");
        assert_eq!(question_name(&full[..11]), None);
        let mut pointer = query("a.example", 0);
        pointer[12] = 0xC0;
        assert_eq!(question_name(&pointer), None, "compression");
        assert_eq!(
            question_name(&query("a b.example", 0)),
            None,
            "refused by the server"
        );
        assert_eq!(question_name(&query("=cmd.example", 0)), None);
        let long = ["a".repeat(63).as_str(); 4].join(".");
        assert_eq!(question_name(&query(&long, 0)), None, "longer than 253");
        let longest = [
            &*"a".repeat(63),
            &*"a".repeat(63),
            &*"a".repeat(63),
            &*"a".repeat(61),
        ]
        .join(".");
        assert_eq!(
            question_name(&query(&longest, 0)).map(|n| n.len()),
            Some(253)
        );
    }

    #[test]
    fn arbitrary_bytes_do_not_panic() {
        let mut seed = 0x9E37_79B9_u32;
        for length in 0..600 {
            let bytes: Vec<u8> = (0..length)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    seed.to_le_bytes()[0]
                })
                .collect();
            let _ = question_name(&bytes);
        }
    }
}
