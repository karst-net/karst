// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use karst_control_client::transport::pb;
use pb::karst_traffic_audit_ack::Status;
use pb::KarstTrafficAuditGap as Gap;
use prost::Message as _;
use sha2::{Digest as _, Sha256};

use crate::spool::{BatchId, Spool};
use crate::{Contact, FlowUsage, NodeUsage};

/// Must not exceed the Go server's `trafficaudit.MaxRows`.
const MAX_ROWS: usize = 4096;
/// How many destinations are held while the disk cannot be written.
const MAX_FLOWS: usize = 131_072;
/// How far the wall clock may drift from the monotonic one in a window
/// before its bounds are declared approximate.
const CLOCK_TOLERANCE: Duration = Duration::from_secs(2);

/// Both clocks, read together.
#[derive(Debug, Clone, Copy)]
pub struct Now {
    pub wall: SystemTime,
    pub mono: Instant,
}

impl Now {
    #[must_use]
    pub fn read() -> Self {
        Self {
            wall: SystemTime::now(),
            mono: Instant::now(),
        }
    }
}

fn micros(t: SystemTime) -> i64 {
    t.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_micros()).ok())
        .unwrap_or(0)
}

/// The bytes to send for a batch.
#[must_use]
pub fn request(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + body.len());
    out.push(crate::KIND_TRAFFIC_AUDIT);
    out.extend_from_slice(body);
    out
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Key {
    /// `None` sorts first, so that a window's usage rows lead its batches.
    contact: Option<Contact>,
    node_id: [u8; 32],
    account: Option<String>,
}

#[derive(Debug, Default)]
struct Total {
    bytes_in: u64,
    bytes_out: u64,
    /// First and last packet in UTC microseconds, for a destination.
    seen: Option<(i64, i64)>,
}

impl Total {
    fn add(&mut self, usage: &NodeUsage) {
        self.bytes_in = self.bytes_in.saturating_add(usage.bytes_in);
        self.bytes_out = self.bytes_out.saturating_add(usage.bytes_out);
    }
}

/// Counts of the current window, and the sealed windows awaiting delivery.
/// Synchronous, and it waits for the disk: never call it from a forwarding
/// path or an async thread.
#[derive(Debug)]
pub struct Collector {
    spool: Spool,
    kind: pb::KarstTrafficAuditKind,
    window_start: Now,
    rows: BTreeMap<Key, Total>,
    /// How many of `rows` have a destination.
    flows: usize,
    gaps: BTreeSet<i32>,
    /// Unreadable batches, already reported and no longer attempted.
    unreadable: BTreeSet<BatchId>,
}

impl Collector {
    /// Open the spool and start a window at `now`. `kind` is that of usage rows.
    ///
    /// # Errors
    /// If the directory cannot be used, or another process holds it.
    pub fn open(path: &Path, kind: pb::KarstTrafficAuditKind, now: Now) -> io::Result<Self> {
        let spool = Spool::open(path)?;
        let mut gaps = BTreeSet::new();
        if spool.recovered_unclean() {
            gaps.insert(Gap::UncleanRestart as i32);
        }
        Ok(Self {
            spool,
            kind,
            window_start: now,
            rows: BTreeMap::new(),
            flows: 0,
            gaps,
            unreadable: BTreeSet::new(),
        })
    }

    /// Count towards the current window.
    pub fn add(&mut self, usage: impl IntoIterator<Item = NodeUsage>) {
        for node in usage {
            let key = Key {
                contact: None,
                node_id: node.node_id,
                account: node.account.clone(),
            };
            self.rows.entry(key).or_default().add(&node);
        }
    }

    /// Record destinations in the current window, which the node's own usage
    /// must cover too.
    pub fn add_flows(&mut self, flows: impl IntoIterator<Item = FlowUsage>) {
        for flow in flows {
            let key = Key {
                contact: Some(flow.contact),
                node_id: flow.usage.node_id,
                account: flow.usage.account.clone(),
            };
            if !self.rows.contains_key(&key) {
                if self.flows >= MAX_FLOWS {
                    self.destinations_omitted();
                    continue;
                }
                self.flows += 1;
            }
            let (first, last) = (micros(flow.first_seen), micros(flow.last_seen));
            let total = self.rows.entry(key).or_default();
            total.add(&flow.usage);
            let (start, end) = total.seen.unwrap_or((first, last));
            total.seen = Some((start.min(first), end.max(last)));
        }
    }

    /// Declare that this window lacks some destinations.
    pub fn destinations_omitted(&mut self) {
        self.gaps.insert(Gap::DestinationsOmitted as i32);
    }

    /// Begin the current window at `now` instead, leaving the time since the
    /// last one uncovered. Does nothing if something is already counted.
    pub fn restart(&mut self, now: Now) {
        if self.rows.is_empty() {
            self.window_start = now;
        }
    }

    /// Close the window at `now` and write it out. A window without rows
    /// is written too: it is what tells "no traffic" from "no reporter".
    ///
    /// # Errors
    /// If the disk cannot be written. Whatever was not written stays for the
    /// next call, which then covers a longer window.
    pub fn seal(&mut self, now: Now) -> io::Result<()> {
        let elapsed = now.mono.duration_since(self.window_start.mono);
        let start = micros(self.window_start.wall);
        let expected = self.window_start.wall + elapsed;
        let drift = now
            .wall
            .duration_since(expected)
            .unwrap_or_else(|behind| behind.duration());
        if drift > CLOCK_TOLERANCE {
            self.gaps.insert(Gap::Clock as i32);
        }
        let end = micros(now.wall).max(start.saturating_add(1));

        loop {
            let keys: Vec<_> = self.rows.keys().take(MAX_ROWS).cloned().collect();
            let id = self.spool.reserve()?;
            let batch = pb::KarstTrafficAuditBatch {
                epoch: id.epoch.to_vec(),
                sequence: id.sequence,
                window_start_us: start,
                window_end_us: end,
                gaps: self.gaps.iter().copied().collect(),
                rows: keys
                    .iter()
                    .filter_map(|key| {
                        let total = self.rows.get(key)?;
                        let mut row = pb::KarstTrafficAuditRow {
                            kind: self.kind as i32,
                            source_node_id: key.node_id.to_vec(),
                            account_mapping: key.account.clone().unwrap_or_default(),
                            bytes_in: total.bytes_in,
                            bytes_out: total.bytes_out,
                            ..Default::default()
                        };
                        if let Some(contact) = &key.contact {
                            let to = contact.destination;
                            row.kind = if contact.exit {
                                pb::KarstTrafficAuditKind::AvenExitFlow as i32
                            } else {
                                pb::KarstTrafficAuditKind::AvenSubnetFlow as i32
                            };
                            let host = contact
                                .host
                                .as_deref()
                                .map_or_else(String::new, str::to_owned);
                            // Behind an exit the name is from TLS; on a subnet
                            // it is a DNS question to the administrator's own
                            // resolver.
                            if contact.exit {
                                row.sni_host = host;
                            } else {
                                row.dns_name = host;
                            }
                            row.dst_ip = match to.ip {
                                IpAddr::V4(ip) => ip.octets().to_vec(),
                                IpAddr::V6(ip) => ip.octets().to_vec(),
                            };
                            row.dst_port = to.port.into();
                            row.protocol = to.protocol.into();
                            // The server refuses a time of zero, which only a
                            // clock before 1970 could produce.
                            let (first, last) = total.seen.unwrap_or_default();
                            row.first_seen_us = first.max(1);
                            row.last_seen_us = last.max(row.first_seen_us);
                        }
                        Some(row)
                    })
                    .collect(),
            };
            self.write(id, &batch.encode_to_vec())?;
            self.gaps.clear();
            for key in &keys {
                self.rows.remove(key);
                self.flows -= usize::from(key.contact.is_some());
            }
            if self.rows.is_empty() {
                break;
            }
        }
        self.window_start = now;
        Ok(())
    }

    fn write(&mut self, id: BatchId, body: &[u8]) -> io::Result<()> {
        match self.spool.put(id, body) {
            // The batch can be in place although the last sync failed. It
            // will be sent, so its rows must not be counted again.
            Err(_) if self.spool.read(id).is_ok_and(|stored| stored == body) => Ok(()),
            result => result,
        }
    }

    /// Batches to send, oldest first by producer run.
    ///
    /// # Errors
    /// If the spool cannot be listed.
    pub fn pending(&self) -> io::Result<Vec<BatchId>> {
        let mut ids = self.spool.pending()?;
        ids.retain(|id| !self.unreadable.contains(id));
        Ok(ids)
    }

    /// A batch's bytes. One that cannot be read is not offered by
    /// [`Self::pending`] again, so that it does not hold up the others.
    ///
    /// # Errors
    /// If it is damaged or cannot be read.
    pub fn read(&mut self, id: BatchId) -> io::Result<Vec<u8>> {
        self.spool.read(id).inspect_err(|_| {
            self.unreadable.insert(id);
        })
    }

    /// Delete a batch the control plane has settled, given its `reply`.
    /// Returns the reason if it refused the batch for good, which the next
    /// window will declare as a gap.
    ///
    /// # Errors
    /// If the reply does not settle this batch, which is then kept.
    pub fn settle(
        &mut self,
        id: BatchId,
        body: &[u8],
        reply: &[u8],
    ) -> Result<Option<String>, String> {
        let ack = pb::KarstTrafficAuditAck::decode(reply)
            .map_err(|e| format!("unreadable acknowledgment: {e}"))?;
        let digest: [u8; 32] = Sha256::digest(body).into();
        if ack.digest != digest {
            return Err("the acknowledgment is for a different batch".to_owned());
        }
        let refused = match Status::try_from(ack.status) {
            Ok(Status::Stored) => None,
            Ok(Status::Rejected) => {
                self.gaps.insert(Gap::RejectedBatch as i32);
                Some(ack.reason.escape_debug().to_string())
            }
            _ => return Err("the acknowledgment has no known status".to_owned()),
        };
        self.spool
            .acknowledge(id, &digest)
            .map_err(|e| e.to_string())?;
        Ok(refused)
    }

    /// Record that the last window was sealed and nothing was counted since.
    /// Without this the next start declares an unclean restart.
    ///
    /// # Errors
    /// If the disk cannot be written.
    pub fn clean_shutdown(&mut self) -> io::Result<()> {
        self.spool.clean_shutdown()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::Destination;
    use std::path::PathBuf;

    const KIND: pb::KarstTrafficAuditKind = pb::KarstTrafficAuditKind::EstavelleUsage;

    struct Temp(PathBuf);
    impl Temp {
        fn new() -> Self {
            let mut name = [0u8; 8];
            getrandom::fill(&mut name).unwrap();
            Self(std::env::temp_dir().join(format!("karst-audit-{:x}", u64::from_ne_bytes(name))))
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn at(start: Now, secs: u64) -> Now {
        Now {
            wall: start.wall + Duration::from_secs(secs),
            mono: start.mono + Duration::from_secs(secs),
        }
    }

    fn node(n: u16, bytes: u64) -> NodeUsage {
        let mut node_id = [0; 32];
        node_id[..2].copy_from_slice(&n.to_be_bytes());
        NodeUsage {
            node_id,
            account: Some("a".repeat(64)),
            bytes_in: bytes,
            bytes_out: 2 * bytes,
        }
    }

    fn seal(c: &mut Collector, usage: Vec<NodeUsage>, now: Now) -> io::Result<()> {
        c.add(usage);
        c.seal(now)
    }

    fn flow(node: u16, port: u16, start: Now, first: u64, last: u64) -> FlowUsage {
        FlowUsage {
            usage: self::node(node, 10),
            contact: Contact {
                destination: Destination {
                    ip: "10.0.0.5".parse().unwrap(),
                    port,
                    protocol: 6,
                },
                exit: false,
                host: None,
            },
            first_seen: at(start, first).wall,
            last_seen: at(start, last).wall,
        }
    }

    #[test]
    fn a_destination_is_one_row_per_window_spanning_all_its_packets() {
        let dir = Temp::new();
        let start = Now::read();
        let mut c = Collector::open(&dir.0, KIND, start).unwrap();
        c.add_flows([flow(1, 443, start, 5, 9), flow(1, 22, start, 1, 1)]);
        c.add_flows([flow(1, 443, start, 2, 7)]);
        c.add([node(1, 30)]);
        c.seal(at(start, 60)).unwrap();
        let rows = stored(&mut c).remove(0).2.rows;
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0].kind, KIND as i32, "usage first");
        assert!(rows[0].dst_ip.is_empty() && rows[0].first_seen_us == 0);
        assert_eq!((rows[1].dst_port, rows[2].dst_port), (22, 443));
        assert_eq!(
            rows[2].kind,
            pb::KarstTrafficAuditKind::AvenSubnetFlow as i32
        );
        assert_eq!(rows[2].dst_ip, [10, 0, 0, 5]);
        assert_eq!((rows[2].bytes_in, rows[2].bytes_out), (20, 40));
        assert_eq!(rows[2].first_seen_us, micros(at(start, 2).wall));
        assert_eq!(rows[2].last_seen_us, micros(at(start, 9).wall));
    }

    #[test]
    fn hosts_behind_one_exit_address_are_separate_rows() {
        let dir = Temp::new();
        let start = Now::read();
        let mut c = Collector::open(&dir.0, KIND, start).unwrap();
        for host in [
            None,
            Some("a.example"),
            Some("b.example"),
            Some("a.example"),
        ] {
            let mut one = flow(1, 443, start, 0, 0);
            one.contact.exit = true;
            one.contact.host = host.map(std::sync::Arc::from);
            c.add_flows([one]);
        }
        c.seal(at(start, 60)).unwrap();
        let rows = stored(&mut c).remove(0).2.rows;
        let got: Vec<_> = rows
            .iter()
            .map(|r| (r.kind(), r.sni_host.as_str(), r.bytes_in))
            .collect();
        let exit = pb::KarstTrafficAuditKind::AvenExitFlow;
        assert_eq!(
            got,
            [
                (exit, "", 10),
                (exit, "a.example", 20),
                (exit, "b.example", 10)
            ]
        );
    }

    #[test]
    fn names_asked_of_a_subnet_resolver_are_query_names() {
        let dir = Temp::new();
        let start = Now::read();
        let mut c = Collector::open(&dir.0, KIND, start).unwrap();
        for host in [Some("a.internal"), Some("b.internal"), None] {
            let mut one = flow(1, 53, start, 0, 0);
            one.contact.destination.protocol = 17;
            one.contact.host = host.map(std::sync::Arc::from);
            c.add_flows([one]);
        }
        c.seal(at(start, 60)).unwrap();
        let rows = stored(&mut c).remove(0).2.rows;
        let got: Vec<_> = rows
            .iter()
            .filter(|r| !r.dst_ip.is_empty())
            .map(|r| (r.kind(), r.dns_name.as_str(), r.sni_host.as_str()))
            .collect();
        let subnet = pb::KarstTrafficAuditKind::AvenSubnetFlow;
        assert_eq!(
            got,
            [
                (subnet, "", ""),
                (subnet, "a.internal", ""),
                (subnet, "b.internal", "")
            ]
        );
    }

    /// The server refuses a batch over 2 MiB.
    #[test]
    fn the_largest_batch_fits_what_the_server_accepts() {
        let dir = Temp::new();
        let start = Now::read();
        let mut c = Collector::open(&dir.0, KIND, start).unwrap();
        for port in 0..u16::try_from(MAX_ROWS).unwrap() {
            let mut one = flow(1, 60_000 - port, start, 0, 0);
            one.usage.account = Some("a".repeat(64));
            (one.usage.bytes_in, one.usage.bytes_out) = (u64::MAX, u64::MAX);
            one.contact.destination.ip = "2001:db8::1".parse().unwrap();
            one.contact.destination.protocol = 255;
            one.contact.exit = true;
            one.contact.host = Some("a".repeat(253).into());
            c.add_flows([one]);
        }
        c.seal(at(start, 60)).unwrap();
        let (_, body, batch) = stored(&mut c).remove(0);
        assert_eq!(batch.rows.len(), MAX_ROWS);
        assert!(body.len() < 2 << 20, "{}", body.len());
    }

    #[test]
    fn destinations_beyond_the_limit_are_declared_missing() {
        let dir = Temp::new();
        let start = Now::read();
        let mut c = Collector::open(&dir.0, KIND, start).unwrap();
        c.flows = MAX_FLOWS - 1;
        c.add_flows([flow(1, 1, start, 0, 0), flow(1, 2, start, 0, 0)]);
        c.add_flows([flow(1, 1, start, 0, 0)]);
        c.seal(at(start, 60)).unwrap();
        let batch = stored(&mut c).remove(0).2;
        assert_eq!(batch.rows.len(), 1);
        assert_eq!(batch.rows[0].bytes_in, 20, "a known one still counts");
        assert_eq!(batch.gaps, [Gap::DestinationsOmitted as i32]);
        assert_eq!(c.flows, MAX_FLOWS - 1);
    }

    fn stored(c: &mut Collector) -> Vec<(BatchId, Vec<u8>, pb::KarstTrafficAuditBatch)> {
        c.pending()
            .unwrap()
            .into_iter()
            .map(|id| {
                let body = c.read(id).unwrap();
                let batch = pb::KarstTrafficAuditBatch::decode(body.as_slice()).unwrap();
                (id, body, batch)
            })
            .collect()
    }

    fn ack(body: &[u8], status: Status) -> Vec<u8> {
        pb::KarstTrafficAuditAck {
            status: status as i32,
            digest: Sha256::digest(body).to_vec(),
            reason: "why\n".to_owned(),
        }
        .encode_to_vec()
    }

    #[test]
    fn windows_follow_one_another_and_empty_ones_are_reported() {
        let dir = Temp::new();
        let t0 = Now::read();
        let mut c = Collector::open(&dir.0, KIND, t0).unwrap();
        seal(&mut c, vec![node(1, 10)], at(t0, 60)).unwrap();
        seal(&mut c, vec![], at(t0, 120)).unwrap();
        let got = stored(&mut c);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].2.epoch, got[0].0.epoch);
        assert_eq!(got[0].2.rows[0].bytes_in, 10);
        assert_eq!(got[0].2.rows[0].bytes_out, 20);
        assert_eq!(got[0].2.rows[0].account_mapping, "a".repeat(64));
        assert!(got[0].2.gaps.is_empty());
        assert!(got[1].2.rows.is_empty());
        assert_eq!(got[0].2.window_end_us, got[1].2.window_start_us);
        assert_eq!(got[1].2.window_end_us, micros(at(t0, 120).wall));
    }

    #[test]
    fn a_large_window_is_split_without_losing_or_repeating_rows() {
        let dir = Temp::new();
        let t0 = Now::read();
        let mut c = Collector::open(&dir.0, KIND, t0).unwrap();
        let count = u16::try_from(MAX_ROWS + 1).unwrap();
        seal(&mut c, (0..count).map(|n| node(n, 1)).collect(), at(t0, 60)).unwrap();
        let got = stored(&mut c);
        let sizes: Vec<_> = got.iter().map(|(_, _, b)| b.rows.len()).collect();
        assert_eq!(sizes, [MAX_ROWS, 1]);
    }

    #[test]
    fn counts_that_cannot_be_written_move_to_the_next_window() {
        let dir = Temp::new();
        let t0 = Now::read();
        let mut c = Collector::open(&dir.0, KIND, t0).unwrap();
        let away = dir.0.with_extension("away");
        std::fs::rename(&dir.0, &away).unwrap();
        assert!(seal(&mut c, vec![node(1, 10)], at(t0, 60)).is_err());
        std::fs::rename(&away, &dir.0).unwrap();
        seal(&mut c, vec![node(1, 5), node(2, 1)], at(t0, 120)).unwrap();
        let got = stored(&mut c);
        assert_eq!(got.len(), 1);
        let rows: Vec<_> = got[0].2.rows.iter().map(|r| r.bytes_in).collect();
        assert_eq!(rows, [15, 1]);
        assert_eq!(got[0].2.window_start_us, micros(t0.wall));
    }

    #[test]
    fn only_the_matching_acknowledgment_deletes_a_batch() {
        let dir = Temp::new();
        let t0 = Now::read();
        let mut c = Collector::open(&dir.0, KIND, t0).unwrap();
        seal(&mut c, vec![node(1, 10)], at(t0, 60)).unwrap();
        let (id, body, _) = stored(&mut c).remove(0);
        assert!(c.settle(id, &body, &ack(b"other", Status::Stored)).is_err());
        assert!(c
            .settle(id, &body, &ack(&body, Status::Unspecified))
            .is_err());
        assert_eq!(c.pending().unwrap(), [id]);
        assert!(c.settle(id, &body, b"\xff").is_err());
        assert_eq!(c.settle(id, &body, &ack(&body, Status::Stored)), Ok(None));
        assert!(c.pending().unwrap().is_empty());
    }

    #[test]
    fn a_refused_batch_is_dropped_and_declared() {
        let dir = Temp::new();
        let t0 = Now::read();
        let mut c = Collector::open(&dir.0, KIND, t0).unwrap();
        seal(&mut c, vec![node(1, 10)], at(t0, 60)).unwrap();
        let (id, body, _) = stored(&mut c).remove(0);
        assert_eq!(
            c.settle(id, &body, &ack(&body, Status::Rejected)),
            Ok(Some("why\\n".to_owned()))
        );
        seal(&mut c, vec![], at(t0, 120)).unwrap();
        seal(&mut c, vec![], at(t0, 180)).unwrap();
        let got = stored(&mut c);
        assert_eq!(got[0].2.gaps, [Gap::RejectedBatch as i32]);
        assert!(got[1].2.gaps.is_empty());
    }

    #[test]
    fn undelivered_batches_and_a_crash_survive_a_restart() {
        let dir = Temp::new();
        let t0 = Now::read();
        let mut c = Collector::open(&dir.0, KIND, t0).unwrap();
        seal(&mut c, vec![node(1, 10)], at(t0, 60)).unwrap();
        let before = stored(&mut c).remove(0);
        drop(c);

        let mut c = Collector::open(&dir.0, KIND, at(t0, 90)).unwrap();
        assert!(stored(&mut c).contains(&before), "byte for byte");
        seal(&mut c, vec![], at(t0, 150)).unwrap();
        let restarted = stored(&mut c)
            .into_iter()
            .find(|(id, ..)| id.epoch == c.spool.epoch())
            .unwrap();
        assert_eq!(restarted.2.gaps, [Gap::UncleanRestart as i32]);
        c.clean_shutdown().unwrap();
        drop(c);

        let c = Collector::open(&dir.0, KIND, at(t0, 200)).unwrap();
        assert!(c.gaps.is_empty());
    }

    #[test]
    fn a_clock_step_is_declared_and_never_inverts_the_window() {
        let dir = Temp::new();
        let t0 = Now::read();
        let mut c = Collector::open(&dir.0, KIND, t0).unwrap();
        let back = Now {
            wall: t0.wall - Duration::from_secs(3600),
            mono: t0.mono + Duration::from_secs(60),
        };
        seal(&mut c, vec![node(1, 1)], back).unwrap();
        let (_, _, batch) = stored(&mut c).remove(0);
        assert_eq!(batch.gaps, [Gap::Clock as i32]);
        assert!(batch.window_end_us > batch.window_start_us);
    }

    #[test]
    fn a_damaged_batch_does_not_hold_up_the_others() {
        let dir = Temp::new();
        let t0 = Now::read();
        let mut c = Collector::open(&dir.0, KIND, t0).unwrap();
        seal(&mut c, vec![node(1, 1)], at(t0, 60)).unwrap();
        seal(&mut c, vec![node(1, 1)], at(t0, 120)).unwrap();
        let ids = c.pending().unwrap();
        let mut files: Vec<_> = std::fs::read_dir(&dir.0)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "batch"))
            .collect();
        files.sort();
        std::fs::write(&files[0], b"damaged").unwrap();
        assert!(c.read(ids[0]).is_err());
        assert_eq!(c.pending().unwrap(), ids[1..]);
    }
}
