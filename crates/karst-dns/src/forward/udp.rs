// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Plain UDP forwarding — the [`Transport::Plain`](crate::Transport::Plain) leg.

use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use crate::message;

/// How long one upstream has to answer before the next is tried.
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// When, counted from the first send, the same query is sent again if no
/// valid answer has arrived (#702). A single lost datagram, routine on an
/// overlay path during a session resync or path change, would otherwise cost
/// the client the whole [`TIMEOUT`] and a SERVFAIL. Resends reuse the query's
/// ID and socket, so whichever copy is answered first is accepted, and they
/// stay inside the same budget: worst-case latency and failover order are
/// unchanged, for at most two extra small packets per lost query.
pub const RESEND_AT: [Duration; 2] = [Duration::from_millis(500), Duration::from_millis(1_200)];

const MAX_MESSAGE: usize = 65_535;

pub(super) fn query_one(
    query: &[u8],
    request_id: u16,
    resolver: SocketAddr,
) -> io::Result<Vec<u8>> {
    let bind = match resolver.ip() {
        IpAddr::V4(_) => "0.0.0.0:0",
        IpAddr::V6(_) => "[::]:0",
    };
    let socket = UdpSocket::bind(bind)?;
    let started = Instant::now();
    let deadline = started + TIMEOUT;
    let mut resends = RESEND_AT.iter().map(|after| started + *after).peekable();
    socket.send_to(query, resolver)?;
    let mut buffer = vec![0; MAX_MESSAGE];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS upstream did not answer in time",
            ));
        }
        if resends.next_if(|at| *at <= now).is_some() {
            socket.send_to(query, resolver)?;
            continue;
        }
        let wake = resends.peek().map_or(deadline, |at| (*at).min(deadline));
        socket.set_read_timeout(Some(
            wake.saturating_duration_since(now)
                .max(Duration::from_millis(1)),
        ))?;
        let (length, source) = match socket.recv_from(&mut buffer) {
            Ok(received) => received,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error),
        };
        if let Some(response) = matching(buffer.get(..length), source, resolver, request_id) {
            return Ok(response);
        }
        // A datagram from elsewhere, a late answer to another query, or noise:
        // discarded, and the wait goes on. Ending the attempt on it would let
        // one stray packet cost the client its answer.
    }
}

/// `response` if it came from `resolver` and answers `request_id`.
fn matching(
    response: Option<&[u8]>,
    source: SocketAddr,
    resolver: SocketAddr,
    request_id: u16,
) -> Option<Vec<u8>> {
    let response = response?;
    if source != resolver {
        return None;
    }
    let decoded = message::decode(response).ok()?;
    (decoded.metadata.id == request_id
        && decoded.metadata.message_type == hickory_proto::op::MessageType::Response)
        .then(|| response.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, MessageType, OpCode};
    use std::thread;

    #[test]
    fn forwards_only_to_the_requested_upstream() {
        let upstream = UdpSocket::bind("127.0.0.1:0").expect("upstream");
        let address = upstream.local_addr().expect("address");
        let worker = thread::spawn(move || {
            let mut buffer = [0; 512];
            let (length, client) = upstream.recv_from(&mut buffer).expect("query");
            let request = message::decode(&buffer[..length]).expect("decode request");
            let response = Message::new(request.metadata.id, MessageType::Response, OpCode::Query);
            upstream
                .send_to(&response.to_vec().expect("response"), client)
                .expect("reply");
        });
        let request = Message::new(17, MessageType::Query, OpCode::Query);
        let response = query_one(&request.to_vec().expect("query"), 17, address).expect("forward");
        assert_eq!(message::decode(&response).expect("decode").metadata.id, 17);
        worker.join().expect("upstream worker");
    }

    fn answer(upstream: &UdpSocket, request: &[u8], client: SocketAddr, id_offset: u16) {
        let request = message::decode(request).expect("decode request");
        let response = Message::new(
            request.metadata.id.wrapping_add(id_offset),
            MessageType::Response,
            OpCode::Query,
        );
        upstream
            .send_to(&response.to_vec().expect("response"), client)
            .expect("reply");
    }

    /// #702: an upstream that never sees the first copy of a query answers
    /// the resend, well inside the timeout.
    #[test]
    fn a_lost_query_is_answered_on_its_resend() {
        let upstream = UdpSocket::bind("127.0.0.1:0").expect("upstream");
        let address = upstream.local_addr().expect("address");
        let worker = thread::spawn(move || {
            let mut buffer = [0; 512];
            let _lost = upstream.recv_from(&mut buffer).expect("first copy");
            let (length, client) = upstream.recv_from(&mut buffer).expect("resend");
            answer(&upstream, &buffer[..length], client, 0);
        });
        let started = Instant::now();
        let request = Message::new(21, MessageType::Query, OpCode::Query);
        let response = query_one(&request.to_vec().expect("query"), 21, address).expect("forward");
        assert_eq!(message::decode(&response).expect("decode").metadata.id, 21);
        assert!(
            started.elapsed() < Duration::from_millis(1_200),
            "answered only after {:?}",
            started.elapsed()
        );
        worker.join().expect("upstream worker");
    }

    /// A stray datagram, from another source or answering another ID, is
    /// ignored; the real answer that follows is returned.
    #[test]
    fn stray_datagrams_do_not_end_the_wait() {
        let upstream = UdpSocket::bind("127.0.0.1:0").expect("upstream");
        let address = upstream.local_addr().expect("address");
        let stranger = UdpSocket::bind("127.0.0.1:0").expect("stranger");
        let worker = thread::spawn(move || {
            let mut buffer = [0; 512];
            let (length, client) = upstream.recv_from(&mut buffer).expect("query");
            answer(&stranger, &buffer[..length], client, 0); // wrong source
            answer(&upstream, &buffer[..length], client, 1); // wrong ID
            stranger.send_to(b"noise", client).expect("noise");
            answer(&upstream, &buffer[..length], client, 0);
        });
        let request = Message::new(22, MessageType::Query, OpCode::Query);
        let response = query_one(&request.to_vec().expect("query"), 22, address).expect("forward");
        assert_eq!(message::decode(&response).expect("decode").metadata.id, 22);
        worker.join().expect("upstream worker");
    }

    /// An upstream that never answers still costs exactly the timeout, after
    /// the scheduled resends and no more.
    #[test]
    fn a_silent_upstream_times_out_after_the_resends() {
        let upstream = UdpSocket::bind("127.0.0.1:0").expect("upstream");
        let address = upstream.local_addr().expect("address");
        upstream
            .set_read_timeout(Some(TIMEOUT + Duration::from_millis(500)))
            .expect("timeout");
        let counter = thread::spawn(move || {
            let mut buffer = [0; 512];
            let mut copies = 0;
            while upstream.recv_from(&mut buffer).is_ok() {
                copies += 1;
            }
            copies
        });
        let started = Instant::now();
        let request = Message::new(23, MessageType::Query, OpCode::Query);
        let error =
            query_one(&request.to_vec().expect("query"), 23, address).expect_err("no answer");
        let took = started.elapsed();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            took >= TIMEOUT && took < TIMEOUT + Duration::from_millis(500),
            "took {took:?}"
        );
        assert_eq!(counter.join().expect("counter"), 1 + RESEND_AT.len());
    }
}
