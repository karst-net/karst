// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! The host name a TLS client asks for, read from its `ClientHello`.
//!
//! An exit Aven records it where an administrator asked for destinations —
//! ADR-0082. Nothing after the `ClientHello` is looked at, and a connection
//! that does not begin with one is given up on at its first byte.
//!
//! **The input is chosen by the node being audited.** Everything here is
//! bounded, and the name is only what the client claimed.

/// The longest `ClientHello` read. One with a post-quantum key share is about
/// 2 KiB, which is why it seldom fits one packet.
const MAX_HELLO: usize = 8192;
/// How many separate pieces of it are held.
const MAX_PIECES: usize = 16;
/// RFC 1035 §2.3.4, without the trailing dot.
const MAX_NAME: usize = 253;

/// Puts the start of one TCP stream together until the name is known.
#[derive(Debug)]
pub struct Reader {
    /// Sequence number of the stream's first byte.
    start: u32,
    /// (offset, bytes), in order of offset.
    pieces: Vec<(usize, Vec<u8>)>,
}

/// What is known after a segment.
#[derive(Debug, PartialEq, Eq)]
pub enum Progress {
    More,
    /// There will be no better answer.
    Done(Option<String>),
}

impl Reader {
    #[must_use]
    pub fn new(start: u32) -> Self {
        Self {
            start,
            pieces: Vec::new(),
        }
    }

    /// Bytes held.
    #[must_use]
    pub fn held(&self) -> usize {
        self.pieces.iter().map(|(_, bytes)| bytes.len()).sum()
    }

    /// Take a segment, in any order.
    pub fn push(&mut self, sequence: u32, payload: &[u8]) -> Progress {
        let offset = sequence.wrapping_sub(self.start);
        // Before the start, as a keepalive is.
        if payload.is_empty() || offset > u32::MAX / 2 {
            return Progress::More;
        }
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let Some(room) = MAX_HELLO.checked_sub(offset).filter(|room| *room > 0) else {
            return Progress::Done(None);
        };
        let payload = payload.get(..room).unwrap_or(payload);
        if offset == 0 && self.pieces.is_empty() {
            // The usual case needs no copy.
            let progress = parse(payload);
            if progress != Progress::More {
                return progress;
            }
        }
        let at = self.pieces.partition_point(|(at, _)| *at < offset);
        let full = self.pieces.len() >= MAX_PIECES;
        match self.pieces.get_mut(at) {
            Some((same, held)) if *same == offset => {
                if held.len() >= payload.len() {
                    return Progress::More;
                }
                *held = payload.to_vec();
            }
            _ if full => return Progress::Done(None),
            _ => self.pieces.insert(at, (offset, payload.to_vec())),
        }
        let mut stream = Vec::with_capacity(self.held());
        for (at, bytes) in &self.pieces {
            match stream.len().checked_sub(*at) {
                Some(known) => stream.extend_from_slice(bytes.get(known..).unwrap_or_default()),
                None => break,
            }
        }
        match parse(&stream) {
            Progress::More if stream.len() >= MAX_HELLO => Progress::Done(None),
            progress => progress,
        }
    }
}

fn parse(stream: &[u8]) -> Progress {
    const HANDSHAKE: u8 = 22;
    const CLIENT_HELLO: u8 = 1;
    // A handshake message may be spread over several records.
    let mut message = Vec::new();
    let mut records = Input(stream);
    loop {
        match (records.0.first(), records.0.get(1)) {
            (None, _) | (Some(&HANDSHAKE), None) => return Progress::More,
            (Some(&HANDSHAKE), Some(3)) => {}
            _ => return Progress::Done(None),
        }
        let Some(header) = records.take(5) else {
            return Progress::More;
        };
        let length = header.get(3..).map_or(0, big_endian);
        let fragment = records.take(length);
        message.extend_from_slice(fragment.unwrap_or(records.0));
        let mut hello = Input(&message);
        if let Some(kind) = hello.number(1) {
            if kind != usize::from(CLIENT_HELLO) {
                return Progress::Done(None);
            }
            if let Some(length) = hello.number(3) {
                if length > MAX_HELLO {
                    return Progress::Done(None);
                }
                if let Some(body) = hello.take(length) {
                    return Progress::Done(server_name(body));
                }
            }
        }
        if fragment.is_none() {
            return Progress::More;
        }
    }
}

/// The `server_name` extension of a `ClientHello` body — RFC 8446 §4.1.2 and
/// RFC 6066 §3.
fn server_name(body: &[u8]) -> Option<String> {
    let mut hello = Input(body);
    hello.take(2 + 32)?;
    hello.vector(1)?; // session ID
    hello.vector(2)?; // cipher suites
    hello.vector(1)?; // compression methods
    let mut extensions = Input(hello.vector(2)?);
    loop {
        let kind = extensions.number(2)?;
        let extension = extensions.vector(2)?;
        if kind == 0 {
            let mut names = Input(Input(extension).vector(2)?);
            loop {
                let kind = names.number(1)?;
                let name = names.vector(2)?;
                if kind == 0 {
                    return host(name);
                }
            }
        }
    }
}

/// A name in the form it is stored and compared in, if it is one. The server
/// refuses anything else, so this must not be more lenient.
pub(crate) fn host(name: &[u8]) -> Option<String> {
    let name = name.strip_suffix(b".").unwrap_or(name);
    let allowed = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
    let starts = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    if name.len() > MAX_NAME || !name.first().is_some_and(starts) || !name.iter().all(allowed) {
        return None;
    }
    Some(String::from_utf8_lossy(name).to_ascii_lowercase())
}

/// Unread bytes.
struct Input<'a>(&'a [u8]);

impl<'a> Input<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn number(&mut self, bytes: usize) -> Option<usize> {
        self.take(bytes).map(big_endian)
    }

    /// Bytes preceded by their length, itself `prefix` bytes long.
    fn vector(&mut self, prefix: usize) -> Option<&'a [u8]> {
        let length = self.number(prefix)?;
        self.take(length)
    }
}

fn big_endian(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(0, |value, byte| (value << 8) | usize::from(*byte))
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
pub(crate) mod tests {
    use super::*;

    fn with_length(prefix: usize, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.len().to_be_bytes()[8 - prefix..].to_vec();
        out.extend_from_slice(bytes);
        out
    }

    /// A `ClientHello` in one record. `padding` stands in for the extensions
    /// before the name, such as a post-quantum key share.
    pub(crate) fn hello(name: &[u8], padding: usize) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[7; 32]);
        body.extend(with_length(1, &[9; 32]));
        body.extend(with_length(2, &[0x13, 0x01]));
        body.extend(with_length(1, &[0]));
        let mut extensions = vec![0, 51];
        extensions.extend(with_length(2, &vec![0; padding]));
        let mut entry = vec![0];
        entry.extend(with_length(2, name));
        extensions.extend([0, 0]);
        extensions.extend(with_length(2, &with_length(2, &entry)));
        body.extend(with_length(2, &extensions));
        let mut message = vec![1];
        message.extend(with_length(3, &body));
        record(&message)
    }

    fn record(fragment: &[u8]) -> Vec<u8> {
        let mut out = vec![22, 3, 1];
        out.extend(with_length(2, fragment));
        out
    }

    fn done(name: &str) -> Progress {
        Progress::Done(Some(name.to_owned()))
    }

    #[test]
    fn a_name_is_read_from_one_segment_and_normalized() {
        let read = |name: &[u8]| Reader::new(5).push(5, &hello(name, 10));
        assert_eq!(read(b"Example.COM."), done("example.com"));
        for refused in [
            &b""[..],
            b"-x.com",
            b"a b",
            b"=cmd",
            b"\xff.com",
            &[b'a'; 254],
        ] {
            assert_eq!(read(refused), Progress::Done(None), "{refused:?}");
        }
    }

    #[test]
    fn a_hello_over_several_segments_is_put_together_in_any_order() {
        // The sequence numbers wrap around in the middle.
        let start = u32::MAX - 1000;
        let stream = hello(b"example.com", 2000);
        let pieces: Vec<_> = (0u32..).step_by(700).zip(stream.chunks(700)).collect();
        assert_eq!(pieces.len(), 4);
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [1, 3, 0, 2]] {
            let mut reader = Reader::new(start);
            for (n, i) in order.into_iter().enumerate() {
                let (at, piece) = pieces[i];
                let progress = reader.push(start.wrapping_add(at), piece);
                // A repeated segment changes nothing.
                if n < 3 {
                    assert_eq!(progress, Progress::More);
                    assert_eq!(reader.push(start.wrapping_add(at), piece), Progress::More);
                } else {
                    assert_eq!(progress, done("example.com"), "{order:?}");
                }
            }
        }
    }

    #[test]
    fn a_hello_over_several_records_is_put_together() {
        let whole = hello(b"example.com", 100);
        let mut split = record(&whole[5..60]);
        split.extend(record(&whole[60..]));
        assert_eq!(Reader::new(0).push(0, &split), done("example.com"));
    }

    #[test]
    fn other_protocols_are_given_up_on_at_once() {
        for first in [&b"GET / HTTP/1.1\r\n"[..], b"SSH-2.0-x", &[22, 5, 0], &[0]] {
            assert_eq!(Reader::new(0).push(0, first), Progress::Done(None));
        }
        // A ServerHello.
        assert_eq!(
            Reader::new(0).push(0, &record(&[2, 0, 0, 1, 0])),
            Progress::Done(None)
        );
    }

    #[test]
    fn what_is_held_is_bounded() {
        let mut endless = Reader::new(0);
        let stream = hello(b"example.com", 60_000);
        let mut at = 0;
        for piece in stream.chunks(1200) {
            assert!(endless.held() <= MAX_HELLO);
            if endless.push(at, piece) != Progress::More {
                break;
            }
            at += 1200;
        }
        assert!(at < 9000, "{at}");

        let mut scattered = Reader::new(0);
        let gave_up = (0..100).position(|n| scattered.push(1 + 2 * n, &[0]) != Progress::More);
        assert_eq!(gave_up, Some(MAX_PIECES));
    }

    #[test]
    fn damaged_input_never_panics() {
        let stream = hello(b"example.com", 40);
        for cut in 0..stream.len() {
            assert_eq!(Reader::new(0).push(0, &stream[..cut]), Progress::More);
        }
        let mut state = 1u32;
        for at in (0..stream.len()).cycle().take(20_000) {
            let mut damaged = stream.clone();
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            damaged[at] = (state >> 24) as u8;
            let _ = Reader::new(0).push(0, &damaged);
        }
    }
}
