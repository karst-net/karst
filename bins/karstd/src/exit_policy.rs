// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Linux policy routing for a locally consented exit offer.
//!
//! Exit traffic lives in a dedicated table. The main table is consulted first
//! with its default suppressed, preserving connected LAN and explicit host
//! routes; known control, relay, and peer underlay destinations get explicit
//! rules that may use the main-table default. The catch-all lookup is installed
//! last and removed first, so partial setup/cleanup cannot capture Karst's own
//! transport.
//!
//! **Once active, a change to the escapes touches only the escapes** (#687).
//! Peer endpoints are escapes, so the set changes whenever a peer arrives,
//! leaves or moves; rebuilding the whole policy for that lifted the catch-all
//! lookup for the length of the rebuild, and the exit failed open meanwhile.
//!
//! **All three priorities sit below 32766.** Every network namespace and host
//! carries the kernel's own unconditional `32766: from all lookup main` rule
//! (and `32767: from all lookup default`) whether or not Karst has ever run.
//! It is *not* suppressed — only Karst's own `MAIN_PRIORITY` rule below sets
//! `suppress_prefixlength 0` — so a priority number at or above 32766 would
//! never be reached: the kernel's own default-route rule always matches a
//! packet to any destination first and terminates the lookup right there.
//! Confirmed the hard way — `bins/karstd/tests/aquifer.rs`'s exit-node row
//! reproduced exactly this against a real network namespace holding an
//! ordinary pre-existing default route, which every one of this module's own
//! mocked unit tests below is structurally unable to see, since `Mock`
//! records calls rather than asking a kernel to resolve one.
//!
//! **Activation does not itself verify reachability.** `State::activate`'s
//! `ip` commands succeed the moment the kernel accepts a rule, whether or
//! not anything ever answers through it. An earlier version of this module
//! tried to close that gap here, by probing a fixed public address right
//! after activation — which broke the moment it ran anywhere without real
//! Internet egress, including `aquifer.rs`'s own network-namespace topology
//! and any genuinely air-gapped deployment. It does not need to: a selected
//! exit fails closed (GitHub issue #626), so the policy is active from
//! selection whether or not the exit's backing peer has a live session yet,
//! and the engine drops traffic it has nowhere to send. Whether traffic can
//! actually leave is reported one layer up, by `run.rs`'s
//! `exit_peer_established`, which reads `Engine::status()` and needs no
//! network probe.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::IpAddr;
use std::process::{Command, Stdio};

const TABLE: &str = "51888";
const PROTOCOL: &str = "186";
const ESCAPE_PRIORITY: u32 = 100;
const MAIN_PRIORITY: u32 = 250;
const EXIT_PRIORITY: u32 = 260;
const MAX_ESCAPES: usize = (MAIN_PRIORITY - ESCAPE_PRIORITY) as usize;

trait Backend {
    fn run(&mut self, args: &[String]) -> io::Result<()>;
}

#[derive(Debug, Default)]
struct Host;

impl Backend for Host {
    fn run(&mut self, args: &[String]) -> io::Result<()> {
        let output = Command::new("ip")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()?;
        if output.status.success() {
            Ok(())
        } else {
            Err(io::Error::other(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ))
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    V4,
    V6,
}

impl Family {
    fn flag(self) -> &'static str {
        match self {
            Self::V4 => "-4",
            Self::V6 => "-6",
        }
    }

    fn host_len(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }
}

#[derive(Debug)]
struct State<B> {
    backend: B,
    /// Delete commands for the exit table's default route, the main-table
    /// rule and the catch-all exit lookup, in the order they were installed.
    base: Vec<Vec<String>>,
    /// Each installed escape rule's address and the priority it holds. An
    /// address keeps its priority for as long as it stays an escape, so a
    /// change to the set touches only the rules that changed.
    escape_rules: BTreeMap<IpAddr, u32>,
    active: Option<Family>,
    interface: String,
}

impl<B: Backend> State<B> {
    fn activate(
        &mut self,
        interface: &str,
        family: Family,
        escapes: BTreeSet<IpAddr>,
    ) -> io::Result<()> {
        let escapes: BTreeSet<IpAddr> = escapes
            .into_iter()
            .filter(|address| address.is_ipv4() == (family == Family::V4))
            .collect();
        if escapes.len() > MAX_ESCAPES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} underlay escapes exceed the {MAX_ESCAPES} rule limit",
                    escapes.len()
                ),
            ));
        }
        // **Already active: change only the escapes** (#687). Peer endpoints
        // are escapes, so the set changes whenever a peer arrives, leaves or
        // moves its endpoint. Tearing everything down and rebuilding it for
        // that lifted the catch-all exit lookup for the length of the rebuild,
        // and in that window the recipient's traffic left from its own address
        // through the main table's default: the exit failed open on every
        // endpoint change. The exit table's route and both other rules stay
        // exactly as they are, so traffic keeps going into the tunnel
        // throughout.
        if self.active == Some(family) && self.interface == interface {
            return self.update_escapes(family, &escapes);
        }
        self.clear();
        self.backend.run(&["-Version".to_owned()])?;
        match self.install_all(interface, family, &escapes) {
            Ok(()) => {
                self.active = Some(family);
                interface.clone_into(&mut self.interface);
                Ok(())
            }
            Err(error) => {
                self.clear();
                Err(error)
            }
        }
    }

    /// The route, every escape, the main-table rule and, last, the catch-all
    /// exit lookup: until that succeeds, ordinary traffic continues to use the
    /// host's original main-table default. What is installed is recorded as
    /// it goes, so [`State::clear`] can remove it after a failure.
    fn install_all(
        &mut self,
        interface: &str,
        family: Family,
        escapes: &BTreeSet<IpAddr>,
    ) -> io::Result<()> {
        install(&mut self.backend, &exit_route(family, "add", interface))?;
        self.base.push(exit_route(family, "del", interface));
        self.update_escapes(family, escapes)?;
        install(&mut self.backend, &main_rule(family, "add"))?;
        self.base.push(main_rule(family, "del"));
        // Load-bearing last operation.
        install(&mut self.backend, &exit_rule(family, "add"))?;
        self.base.push(exit_rule(family, "del"));
        Ok(())
    }

    /// Make the installed escape rules exactly `wanted`, touching only the
    /// ones that differ. Stale rules go first, which frees their priorities
    /// for the new ones and keeps the total within [`MAX_ESCAPES`].
    ///
    /// On an error the rules installed so far stay recorded and the exit stays
    /// as it was, closed: the next reconcile sees a set that still differs and
    /// tries again.
    fn update_escapes(&mut self, family: Family, wanted: &BTreeSet<IpAddr>) -> io::Result<()> {
        let stale: Vec<(IpAddr, u32)> = self
            .escape_rules
            .iter()
            .filter(|(address, _)| !wanted.contains(address))
            .map(|(address, priority)| (*address, *priority))
            .collect();
        for (address, priority) in stale {
            if let Err(error) = self
                .backend
                .run(&escape_rule(family, "del", priority, address))
            {
                tracing::warn!(error = %error, %address, "could not remove exit escape rule");
            }
            self.escape_rules.remove(&address);
        }
        for address in wanted {
            if self.escape_rules.contains_key(address) {
                continue;
            }
            let priority = (ESCAPE_PRIORITY..MAIN_PRIORITY)
                .find(|slot| !self.escape_rules.values().any(|taken| taken == slot))
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("no free escape priority below {MAIN_PRIORITY}"),
                    )
                })?;
            install(
                &mut self.backend,
                &escape_rule(family, "add", priority, *address),
            )?;
            self.escape_rules.insert(*address, priority);
        }
        Ok(())
    }

    fn clear(&mut self) {
        // The catch-all exit lookup first (it is last in `base`), so nothing
        // is captured while the rest goes; the route last.
        let route = if self.base.is_empty() {
            None
        } else {
            Some(self.base.remove(0))
        };
        rollback(&mut self.backend, &mut self.base);
        for (address, priority) in std::mem::take(&mut self.escape_rules) {
            let family = if address.is_ipv4() {
                Family::V4
            } else {
                Family::V6
            };
            if let Err(error) = self
                .backend
                .run(&escape_rule(family, "del", priority, address))
            {
                tracing::warn!(error = %error, %address, "could not remove exit escape rule");
            }
        }
        if let Some(route) = route {
            if let Err(error) = self.backend.run(&route) {
                tracing::warn!(error = %error, "could not remove exit policy route");
            }
        }
        self.active = None;
        self.interface.clear();
    }
}

/// Best-effort delete before every add: a crashed prior instance leaves its
/// route *and* every rule behind under Karst's own protocol marker — `Drop`
/// does not run under `SIGKILL` — and `ip rule add`, unlike `nft add table`,
/// is not idempotent against an exact duplicate. Without this, a bare crash
/// and restart with no netmap change at all made every install fail with
/// "File exists" and the whole activation roll back, leaving a
/// previously-consented exit route permanently dormant until something *else*
/// changed enough to retry — found by `bins/karstd/tests/aquifer.rs`'s own
/// crash-recovery row, which is the only one that restarts a node with truly
/// nothing about its config or netmap different from before.
fn install(backend: &mut impl Backend, add: &[String]) -> io::Result<()> {
    let mut delete = add.to_vec();
    if let Some(verb) = delete.get_mut(2) {
        "del".clone_into(verb);
    }
    let _ = backend.run(&delete);
    backend.run(add)
}

fn exit_route(family: Family, verb: &str, interface: &str) -> Vec<String> {
    strings(&[
        family.flag(),
        "route",
        verb,
        "default",
        "dev",
        interface,
        "table",
        TABLE,
        "proto",
        PROTOCOL,
    ])
}

fn escape_rule(family: Family, verb: &str, priority: u32, address: IpAddr) -> Vec<String> {
    strings(&[
        family.flag(),
        "rule",
        verb,
        "priority",
        &priority.to_string(),
        "to",
        &format!("{address}/{}", family.host_len()),
        "lookup",
        "main",
        "protocol",
        PROTOCOL,
    ])
}

fn main_rule(family: Family, verb: &str) -> Vec<String> {
    strings(&[
        family.flag(),
        "rule",
        verb,
        "priority",
        &MAIN_PRIORITY.to_string(),
        "lookup",
        "main",
        "suppress_prefixlength",
        "0",
        "protocol",
        PROTOCOL,
    ])
}

fn exit_rule(family: Family, verb: &str) -> Vec<String> {
    strings(&[
        family.flag(),
        "rule",
        verb,
        "priority",
        &EXIT_PRIORITY.to_string(),
        "lookup",
        TABLE,
        "protocol",
        PROTOCOL,
    ])
}

fn rollback(backend: &mut impl Backend, undo: &mut Vec<Vec<String>>) {
    // Reverse order removes the catch-all exit lookup before the rest.
    while let Some(command) = undo.pop() {
        if let Err(error) = backend.run(&command) {
            tracing::warn!(error = %error, "could not remove exit policy rule");
        }
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[derive(Debug)]
pub struct Manager(State<Host>);

impl Default for Manager {
    fn default() -> Self {
        Self(State {
            backend: Host,
            base: Vec::new(),
            escape_rules: BTreeMap::new(),
            active: None,
            interface: String::new(),
        })
    }
}

impl Manager {
    /// Activate one IP family through `interface` while preserving underlay
    /// destinations in the host's main routing table.
    ///
    /// # Errors
    /// If iproute2 rejects any staged route or policy rule. Applied stages are
    /// rolled back before the error is returned.
    pub fn activate(
        &mut self,
        interface: &str,
        exit: IpAddr,
        escapes: BTreeSet<IpAddr>,
    ) -> io::Result<()> {
        let family = if exit.is_ipv4() {
            Family::V4
        } else {
            Family::V6
        };
        self.0.activate(interface, family, escapes)
    }

    /// Mark `exit`'s family active without touching host routing.
    ///
    /// For builds whose platform layer owns routing: in a macOS Network
    /// Extension the provider turns an active recipient exit into its
    /// tunnel's default route (ADR-0036), and the system keeps the provider's
    /// own sockets out of that tunnel, so there is neither policy routing to
    /// stage nor an `ip` to run it with. Nothing is recorded for rollback;
    /// [`Manager::disable`] simply clears the mark.
    pub fn delegate(&mut self, exit: IpAddr) {
        self.0.clear();
        self.0.active = Some(if exit.is_ipv4() {
            Family::V4
        } else {
            Family::V6
        });
    }

    pub fn disable(&mut self) {
        self.0.clear();
    }

    #[must_use]
    pub fn active(&self) -> bool {
        self.0.active.is_some()
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        self.disable();
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::panic,
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::indexing_slicing
    )]

    use super::*;

    #[derive(Default, Debug)]
    struct Mock {
        commands: Vec<Vec<String>>,
        fail_at: Option<usize>,
        /// A crude kernel: an `add` whose spec (everything but the verb) is
        /// already present fails "File exists", the way a real `ip rule
        /// add`/`ip route add` does — unlike `nft add table`, neither
        /// tolerates an exact duplicate. `del` clears presence and is itself
        /// never an error, matching `remove_route`'s own "already absent is
        /// not a failure" convention. Empty (the default) for every test that
        /// is not specifically about this.
        already_present: std::collections::HashSet<Vec<String>>,
    }

    /// `args` with its verb (`add`/`del`, always index 2 — `-4`/`-6`, then
    /// `route`/`rule`, then the verb) removed, so `add priority 260 ...` and
    /// `del priority 260 ...` key the same install.
    fn spec_key(args: &[String]) -> Vec<String> {
        let mut key = args.to_vec();
        if key.len() > 2 {
            key.remove(2);
        }
        key
    }

    impl Backend for Mock {
        fn run(&mut self, args: &[String]) -> io::Result<()> {
            self.commands.push(args.to_vec());
            if self.fail_at == Some(self.commands.len()) {
                return Err(io::Error::other("synthetic ip failure"));
            }
            match args.get(2).map(String::as_str) {
                Some("add") if !self.already_present.insert(spec_key(args)) => {
                    return Err(io::Error::other("RTNETLINK answers: File exists"));
                }
                Some("del") => {
                    self.already_present.remove(&spec_key(args));
                }
                _ => {}
            }
            Ok(())
        }
    }

    fn state(mock: Mock) -> State<Mock> {
        State {
            backend: mock,
            base: Vec::new(),
            escape_rules: BTreeMap::new(),
            active: None,
            interface: String::new(),
        }
    }

    #[test]
    fn activation_is_last_and_cleanup_removes_it_first() {
        let escapes = [
            "192.0.2.10".parse().unwrap(),
            "198.51.100.20".parse().unwrap(),
        ]
        .into_iter()
        .collect();
        let mut state = state(Mock::default());
        state.activate("karst0", Family::V4, escapes).unwrap();
        let activation = state.backend.commands.last().unwrap().join(" ");
        assert!(activation.contains("priority 260 lookup 51888"));

        let before = state.backend.commands.len();
        state.clear();
        let first_cleanup = state.backend.commands[before].join(" ");
        assert!(first_cleanup.contains("del priority 260"));
    }

    #[test]
    fn a_partial_failure_rolls_every_applied_stage_back() {
        // Position 9, not 6: each of the five installs now issues a
        // best-effort delete before its add (the crash-recovery fix above),
        // so the load-bearing last step — the exit table's own catch-all
        // rule — is the ninth command, not the sixth.
        let mut state = state(Mock {
            fail_at: Some(9),
            ..Mock::default()
        });
        let escapes = ["192.0.2.10".parse().unwrap()].into_iter().collect();
        assert!(state.activate("karst0", Family::V4, escapes).is_err());
        assert!(state.base.is_empty());
        assert!(state.escape_rules.is_empty());
        assert_eq!(state.active, None);
        assert!(state
            .backend
            .commands
            .iter()
            .any(|command| command.get(2).is_some_and(|v| v == "del")));
    }

    /// **The crash-recovery fix.** A prior instance's route and every rule
    /// survive a `SIGKILL` — `Drop` never runs — so a fresh process reusing
    /// the exact same priorities against the exact same kernel must not
    /// treat that as a failure. Before the fix, `bins/karstd/tests/
    /// aquifer.rs`'s own crash-recovery row hit exactly this: a bare crash
    /// and restart with no netmap change at all left a previously-active
    /// exit route permanently dormant.
    #[test]
    fn activation_tolerates_a_stale_rule_or_route_from_a_crashed_prior_instance() {
        let escapes: BTreeSet<IpAddr> = ["192.0.2.10".parse().unwrap()].into_iter().collect();

        // What a prior instance would have left installed before the crash.
        let mut crashed = state(Mock::default());
        crashed
            .activate("karst0", Family::V4, escapes.clone())
            .unwrap();
        let already_present: std::collections::HashSet<Vec<String>> = crashed
            .backend
            .commands
            .iter()
            .filter(|command| command.get(2).map(String::as_str) == Some("add"))
            .map(|command| spec_key(command))
            .collect();

        // A fresh process, with no memory of any of that — `undo` starts
        // empty, the same as any freshly constructed `State` — reusing the
        // exact same priorities against a kernel that still has them.
        let mut fresh = state(Mock {
            already_present,
            ..Mock::default()
        });
        fresh
            .activate("karst0", Family::V4, escapes)
            .expect("a bare crash and restart with an unchanged netmap must not fail activation");
    }

    #[test]
    fn only_the_selected_family_gets_escape_rules() {
        let escapes = [
            "192.0.2.10".parse().unwrap(),
            "2001:db8::10".parse().unwrap(),
        ]
        .into_iter()
        .collect();
        let mut state = state(Mock::default());
        state.activate("karst0", Family::V6, escapes).unwrap();
        let all = state
            .backend
            .commands
            .iter()
            .flatten()
            .cloned()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(all.contains("2001:db8::10/128"));
        assert!(!all.contains("192.0.2.10/32"));
    }

    fn addresses(list: &[&str]) -> BTreeSet<IpAddr> {
        list.iter()
            .map(|address| address.parse().unwrap())
            .collect()
    }

    /// Every command issued from `from` on, joined for matching.
    fn since(state: &State<Mock>, from: usize) -> Vec<String> {
        state.backend.commands[from..]
            .iter()
            .map(|command| command.join(" "))
            .collect()
    }

    /// The exit's route and its two non-escape rules: none of these may be
    /// deleted while the exit stays selected.
    fn lifts_the_exit(command: &str) -> bool {
        command.contains(" del ")
            && (command.contains("priority 260")
                || command.contains("priority 250")
                || command.contains("route del default"))
    }

    /// **The fail-open window (#687).** Peer endpoints are escapes, so the
    /// set changes whenever a peer arrives, leaves or moves its endpoint.
    /// Rebuilding the whole policy for that lifted the catch-all exit lookup
    /// for the length of the rebuild, and `aquifer.rs`'s Aven replacement row
    /// caught the recipient's traffic routed out of its own address in that
    /// window. A change to the escapes must touch the escapes alone.
    #[test]
    fn a_changed_escape_set_never_lifts_the_exit() {
        let mut state = state(Mock::default());
        state
            .activate("karst0", Family::V4, addresses(&["192.0.2.10"]))
            .unwrap();

        for escapes in [
            &["192.0.2.10", "198.51.100.20"][..],
            &["198.51.100.20"][..],
            &["198.51.100.20", "203.0.113.30"][..],
            &[][..],
        ] {
            let from = state.backend.commands.len();
            state
                .activate("karst0", Family::V4, addresses(escapes))
                .unwrap();
            let issued = since(&state, from);
            assert!(
                !issued.iter().any(|command| lifts_the_exit(command)),
                "changing the escapes to {escapes:?} lifted the exit:\n{}",
                issued.join("\n")
            );
            assert!(
                !issued.iter().any(|command| command == "-Version"),
                "changing the escapes to {escapes:?} rebuilt the policy"
            );
            assert_eq!(state.active, Some(Family::V4));
            assert_eq!(
                state.escape_rules.keys().copied().collect::<BTreeSet<_>>(),
                addresses(escapes)
            );
        }
    }

    /// An escape keeps its priority while it stays, and a freed priority is
    /// reused, so the set never outgrows the slots below the main rule.
    #[test]
    fn escapes_keep_their_priority_and_reuse_freed_ones() {
        let mut state = state(Mock::default());
        state
            .activate(
                "karst0",
                Family::V4,
                addresses(&["192.0.2.10", "198.51.100.20"]),
            )
            .unwrap();
        let kept = "198.51.100.20".parse().unwrap();
        assert_eq!(state.escape_rules[&kept], ESCAPE_PRIORITY + 1);

        let from = state.backend.commands.len();
        state
            .activate(
                "karst0",
                Family::V4,
                addresses(&["198.51.100.20", "203.0.113.30"]),
            )
            .unwrap();
        assert_eq!(state.escape_rules[&kept], ESCAPE_PRIORITY + 1);
        assert_eq!(
            state.escape_rules[&"203.0.113.30".parse().unwrap()],
            ESCAPE_PRIORITY
        );
        assert_eq!(
            since(&state, from),
            vec![
                "-4 rule del priority 100 to 192.0.2.10/32 lookup main protocol 186",
                "-4 rule del priority 100 to 203.0.113.30/32 lookup main protocol 186",
                "-4 rule add priority 100 to 203.0.113.30/32 lookup main protocol 186",
            ]
        );
    }

    /// An escape that fails to install leaves the exit closed, not torn
    /// down, and is tried again by the next reconcile.
    #[test]
    fn a_failed_escape_keeps_the_exit_and_is_retried() {
        let mut state = state(Mock::default());
        state
            .activate("karst0", Family::V4, addresses(&["192.0.2.10"]))
            .unwrap();
        let from = state.backend.commands.len();
        // The add that follows the new escape's best-effort delete.
        state.backend.fail_at = Some(from + 2);
        let both = addresses(&["192.0.2.10", "198.51.100.20"]);
        assert!(state.activate("karst0", Family::V4, both.clone()).is_err());
        assert!(!since(&state, from)
            .iter()
            .any(|command| lifts_the_exit(command)));
        assert_eq!(state.active, Some(Family::V4));
        assert_eq!(state.escape_rules.len(), 1);

        state.activate("karst0", Family::V4, both.clone()).unwrap();
        assert_eq!(
            state.escape_rules.keys().copied().collect::<BTreeSet<_>>(),
            both
        );
    }

    /// Switching family is a different exit, and still rebuilds from clean.
    #[test]
    fn a_family_change_rebuilds_the_policy() {
        let mut state = state(Mock::default());
        state
            .activate(
                "karst0",
                Family::V4,
                addresses(&["192.0.2.10", "2001:db8::10"]),
            )
            .unwrap();
        let from = state.backend.commands.len();
        state
            .activate(
                "karst0",
                Family::V6,
                addresses(&["192.0.2.10", "2001:db8::10"]),
            )
            .unwrap();
        let issued = since(&state, from);
        assert!(issued
            .iter()
            .any(|command| command.starts_with("-4 rule del priority 260")));
        assert!(issued.iter().any(|command| command
            == "-4 rule del priority 100 to 192.0.2.10/32 lookup main protocol 186"));
        assert!(issued
            .last()
            .unwrap()
            .starts_with("-6 rule add priority 260"));
        assert_eq!(state.active, Some(Family::V6));
    }

    #[test]
    fn a_delegated_exit_is_active_without_running_anything() {
        // `Manager` drives the real `Host` backend, so this would fail on any
        // machine without `ip` (or without root) if delegate or disable ran a
        // command: the point is that neither does.
        let mut manager = Manager::default();
        manager.delegate("0.0.0.0".parse().unwrap());
        assert!(manager.active());
        manager.disable();
        assert!(!manager.active());
        manager.delegate("::".parse().unwrap());
        assert!(manager.active());
    }
}
