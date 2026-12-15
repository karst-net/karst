// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Socket adapters for the DNS wire handler.

use std::io::{self, Read};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::service;
use crate::Resolver;

/// Receive and answer one UDP request. Keeping one datagram at a time makes
/// this usable from both a conventional socket loop and Karst's userspace IP
/// stack, which supplies the equivalent datagram boundary itself.
pub fn serve_udp_once(socket: &UdpSocket, resolver: &Resolver) -> io::Result<()> {
    serve_udp_once_with(socket, resolver, |_, _| {})
}

/// As [`serve_udp_once`], and additionally calls `on_answered` with the
/// queried name and every A/AAAA record the response carried (ADR-0068's
/// karst-net/karst input for DNS-zone-scoped Gateway affinity) whenever the
/// response actually answered with one — never for a malformed, SERVFAIL, or
/// address-less response. Kept as a second function rather than a parameter
/// on [`serve_udp_once`] with a default: a no-op closure costs nothing extra
/// to call, and every existing caller stays unchanged.
pub fn serve_udp_once_with(
    socket: &UdpSocket,
    resolver: &Resolver,
    mut on_answered: impl FnMut(&str, &[(IpAddr, Duration)]),
) -> io::Result<()> {
    let mut request = vec![0u8; 65_535];
    let (length, client) = socket.recv_from(&mut request)?;
    let Some(request) = request.get(..length) else {
        return Ok(());
    };
    let response = match service::handle_wire(resolver, request) {
        Ok(response) => response,
        Err(_) => match service::servfail_wire(request) {
            Some(response) => response,
            None => return Ok(()), // malformed datagrams are not amplifiers
        },
    };
    report_answer(request, &response, &mut on_answered);
    socket.send_to(&response, client)?;
    Ok(())
}

/// Receive and answer one RFC 7766 length-prefixed TCP DNS request.
pub fn serve_tcp_once(listener: &TcpListener, resolver: &Resolver) -> io::Result<()> {
    serve_tcp_once_with(listener, resolver, |_, _| {})
}

/// As [`serve_tcp_once`], reporting answered addresses the same way
/// [`serve_udp_once_with`] does.
///
/// Accepts and serves on the calling thread, so a server that must stay
/// responsive to other clients should accept itself and hand each stream to
/// [`serve_tcp_stream_with`] on its own thread instead.
pub fn serve_tcp_once_with(
    listener: &TcpListener,
    resolver: &Resolver,
    on_answered: impl FnMut(&str, &[(IpAddr, Duration)]),
) -> io::Result<()> {
    let (stream, _) = listener.accept()?;
    serve_tcp_stream_with(stream, resolver, TCP_REQUEST_TIMEOUT, on_answered)
}

/// How long a TCP client has to deliver its whole request, and to take the
/// answer: RFC 7766 §6.2.3 asks servers to time out idle connections, and a
/// legitimate stub sends a query the moment it connects.
pub const TCP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Answer one RFC 7766 length-prefixed request on an accepted stream.
///
/// `timeout` bounds the whole request read, not each `read` call: a per-read
/// timeout lets a client that trickles one byte at a time hold the stream
/// open indefinitely. Writing the answer gets the same bound. A client that
/// misses either gets `TimedOut` and the stream is closed (#703).
pub fn serve_tcp_stream_with(
    mut stream: TcpStream,
    resolver: &Resolver,
    timeout: Duration,
    mut on_answered: impl FnMut(&str, &[(IpAddr, Duration)]),
) -> io::Result<()> {
    // The caller may poll a non-blocking listener, and whether an accepted
    // socket inherits that flag is a platform decision POSIX declines to make:
    // BSD and macOS inherit it, Linux does not. The reads below block, with a
    // deadline, so the flag is cleared explicitly for both platforms to answer
    // DNS the same way.
    stream.set_nonblocking(false)?;
    let request = read_framed_by(&mut stream, Instant::now() + timeout)?;
    let response = match service::handle_wire(resolver, &request) {
        Ok(response) => response,
        Err(_) => match service::servfail_wire(&request) {
            Some(response) => response,
            None => return Ok(()),
        },
    };
    report_answer(&request, &response, &mut on_answered);
    stream.set_write_timeout(Some(timeout))?;
    crate::message::write_framed(&mut stream, &response)
}

/// [`crate::message::read_framed`], finished by `deadline` or not at all.
fn read_framed_by(stream: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut prefix = [0u8; 2];
    read_exact_by(stream, &mut prefix, deadline)?;
    let mut message = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    read_exact_by(stream, &mut message, deadline)?;
    Ok(message)
}

fn read_exact_by(stream: &mut TcpStream, mut buf: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !buf.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS TCP client did not send its request in time",
            ));
        }
        stream.set_read_timeout(Some(left))?;
        match stream.read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => buf = buf.get_mut(n..).unwrap_or_default(),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "DNS TCP client did not send its request in time",
                ));
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Shared by [`serve_udp_once_with`] and [`serve_tcp_once_with`]: decode the
/// request only far enough to name the query, extract the response's
/// addresses, and call the hook — skipped entirely when there is nothing to
/// report, so a hook never sees an empty address list.
fn report_answer(
    request: &[u8],
    response: &[u8],
    on_answered: &mut impl FnMut(&str, &[(IpAddr, Duration)]),
) {
    let addresses = service::answered_addresses(response);
    if addresses.is_empty() {
        return;
    }
    if let Ok(decoded) = crate::message::decode(request) {
        if let Some(query) = decoded.queries.first() {
            // Canonicalized the same way `crate::canonical_name` normalizes
            // every name this crate compares — including a `dns_zone`
            // binding's own stored form (`route_offer::canonical_zone`
            // matches it) — so a caller comparing this name against a zone
            // binding is comparing like with like, not a bare wire name
            // (lower-case, no trailing root dot) against one that still has
            // it.
            if let Ok(name) = crate::canonical_name(&query.name().to_ascii()) {
                on_answered(&name, &addresses);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Upstream};
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::thread;

    #[test]
    fn serves_an_authoritative_udp_request() {
        let listener = UdpSocket::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [],
        );
        let worker = thread::spawn(move || serve_udp_once(&listener, &resolver));
        let client = UdpSocket::bind("127.0.0.1:0").expect("client");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .expect("timeout");
        let mut request = Message::new(1, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("missing.aquifer.karst.").expect("name"),
            RecordType::A,
        ));
        client
            .send_to(&request.to_vec().expect("wire"), address)
            .expect("send");
        let mut response = [0u8; 512];
        let (length, _) = client.recv_from(&mut response).expect("response");
        assert_eq!(
            crate::message::decode(&response[..length])
                .expect("decode")
                .metadata
                .response_code,
            hickory_proto::op::ResponseCode::NXDomain
        );
        worker.join().expect("worker").expect("serve");
    }

    #[test]
    fn serves_an_authoritative_tcp_request() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [],
        );
        let worker = thread::spawn(move || serve_tcp_once(&listener, &resolver));
        let mut client = TcpStream::connect(address).expect("client");
        let mut request = Message::new(2, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("missing.aquifer.karst.").expect("name"),
            RecordType::A,
        ));
        let wire = request.to_vec().expect("wire");
        client
            .write_all(&u16::try_from(wire.len()).expect("size").to_be_bytes())
            .expect("length");
        client.write_all(&wire).expect("query");
        let mut prefix = [0u8; 2];
        client.read_exact(&mut prefix).expect("response length");
        let mut response = vec![0; usize::from(u16::from_be_bytes(prefix))];
        client.read_exact(&mut response).expect("response");
        assert_eq!(
            crate::message::decode(&response)
                .expect("decode")
                .metadata
                .response_code,
            hickory_proto::op::ResponseCode::NXDomain
        );
        worker.join().expect("worker").expect("serve");
    }

    fn tcp_query_wire(id: u16) -> Vec<u8> {
        let mut request = Message::new(id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("missing.aquifer.karst.").expect("name"),
            RecordType::A,
        ));
        let wire = request.to_vec().expect("wire");
        let mut framed = u16::try_from(wire.len())
            .expect("size")
            .to_be_bytes()
            .to_vec();
        framed.extend_from_slice(&wire);
        framed
    }

    fn karst_resolver() -> Resolver {
        Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [],
        )
    }

    /// #703: a client that connects and sends nothing is dropped at the
    /// timeout instead of holding the server.
    #[test]
    fn a_silent_tcp_client_is_dropped_at_the_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let _client = TcpStream::connect(listener.local_addr().expect("address")).expect("client");
        let (stream, _) = listener.accept().expect("accept");
        let started = Instant::now();
        let error = serve_tcp_stream_with(
            stream,
            &karst_resolver(),
            Duration::from_millis(200),
            |_, _| {},
        )
        .expect_err("a silent client must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// The timeout bounds the whole request: trickling a byte at a time,
    /// each within a per-read timeout, does not extend it.
    #[test]
    fn a_trickling_tcp_client_cannot_extend_the_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let trickler = thread::spawn(move || {
            let mut client = TcpStream::connect(address).expect("client");
            for byte in tcp_query_wire(3) {
                if client.write_all(&[byte]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(100));
            }
        });
        let (stream, _) = listener.accept().expect("accept");
        let started = Instant::now();
        let error = serve_tcp_stream_with(
            stream,
            &karst_resolver(),
            Duration::from_millis(500),
            |_, _| {},
        )
        .expect_err("a trickling client must time out");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        let _ = trickler.join();
    }

    /// A request split across writes, well within the timeout, is answered.
    #[test]
    fn a_tcp_request_in_pieces_within_the_timeout_is_answered() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept");
            serve_tcp_stream_with(stream, &karst_resolver(), Duration::from_secs(5), |_, _| {})
        });
        let mut client = TcpStream::connect(address).expect("client");
        let wire = tcp_query_wire(4);
        client.write_all(&wire[..1]).expect("first byte");
        thread::sleep(Duration::from_millis(50));
        client.write_all(&wire[1..]).expect("rest");
        let mut prefix = [0u8; 2];
        client.read_exact(&mut prefix).expect("response length");
        server.join().expect("server").expect("served");
    }

    #[test]
    fn reports_the_queried_name_and_its_addresses_on_a_successful_answer() {
        use crate::MeshPeer;
        use std::net::Ipv4Addr;
        use std::sync::{Arc, Mutex};

        type Reported = Vec<(String, Vec<(IpAddr, Duration)>)>;

        let listener = UdpSocket::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [MeshPeer::new(
                "alpha",
                [Ipv4Addr::new(100, 64, 0, 2)],
                [std::net::Ipv6Addr::LOCALHOST],
            )],
        );
        let reported: Arc<Mutex<Reported>> = Arc::new(Mutex::new(Vec::new()));
        let reported_worker = Arc::clone(&reported);
        let worker = thread::spawn(move || {
            serve_udp_once_with(&listener, &resolver, |name, addresses| {
                reported_worker
                    .lock()
                    .expect("lock")
                    .push((name.to_owned(), addresses.to_vec()));
            })
        });
        let client = UdpSocket::bind("127.0.0.1:0").expect("client");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .expect("timeout");
        let mut request = Message::new(1, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("alpha.aquifer.karst.").expect("name"),
            RecordType::A,
        ));
        client
            .send_to(&request.to_vec().expect("wire"), address)
            .expect("send");
        let mut response = [0u8; 512];
        let _ = client.recv_from(&mut response).expect("response");
        worker.join().expect("worker").expect("serve");

        let reported = reported.lock().expect("lock");
        assert_eq!(
            *reported,
            vec![(
                "alpha.aquifer.karst".to_owned(),
                vec![(
                    IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)),
                    Duration::from_secs(60)
                )]
            )],
            "the reported name must be canonical (no trailing root dot), \
             matching a dns_zone binding's own stored form"
        );
    }

    #[test]
    fn an_nxdomain_answer_reports_nothing() {
        use std::sync::{Arc, Mutex};

        let listener = UdpSocket::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let resolver = Resolver::new(
            Config::new(vec![], vec![], vec![], "aquifer.karst", true).expect("config"),
            [],
        );
        let reported: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let reported_worker = Arc::clone(&reported);
        let worker = thread::spawn(move || {
            serve_udp_once_with(&listener, &resolver, |name, _| {
                reported_worker.lock().expect("lock").push(name.to_owned());
            })
        });
        let client = UdpSocket::bind("127.0.0.1:0").expect("client");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .expect("timeout");
        let mut request = Message::new(1, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("missing.aquifer.karst.").expect("name"),
            RecordType::A,
        ));
        client
            .send_to(&request.to_vec().expect("wire"), address)
            .expect("send");
        let mut response = [0u8; 512];
        let _ = client.recv_from(&mut response).expect("response");
        worker.join().expect("worker").expect("serve");

        assert!(
            reported.lock().expect("lock").is_empty(),
            "an NXDOMAIN answer has no addresses to report"
        );
    }

    #[test]
    fn failed_split_route_returns_servfail() {
        let listener = UdpSocket::bind("127.0.0.1:0").expect("listener");
        let address = listener.local_addr().expect("address");
        let resolver = Resolver::new(
            Config::new(
                vec![Upstream::plain("192.0.2.53:53".parse().expect("global"))],
                vec![],
                vec![crate::Route {
                    match_domain: "internal.example".to_owned(),
                    resolvers: vec![Upstream::plain("127.0.0.1:9".parse().expect("down"))],
                }],
                "aquifer.karst",
                true,
            )
            .expect("config"),
            [],
        );
        let worker = thread::spawn(move || serve_udp_once(&listener, &resolver));
        let client = UdpSocket::bind("127.0.0.1:0").expect("client");
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .expect("timeout");
        let mut request = Message::new(3, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = true;
        request.add_query(Query::query(
            Name::from_ascii("db.internal.example.").expect("name"),
            RecordType::A,
        ));
        client
            .send_to(&request.to_vec().expect("wire"), address)
            .expect("send");
        let mut response = [0u8; 512];
        let (length, _) = client.recv_from(&mut response).expect("SERVFAIL");
        assert_eq!(
            crate::message::decode(&response[..length])
                .expect("decode")
                .metadata
                .response_code,
            hickory_proto::op::ResponseCode::ServFail
        );
        worker.join().expect("worker").expect("serve");
    }
}
