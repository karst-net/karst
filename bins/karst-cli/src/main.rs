// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

#![forbid(unsafe_code)]
//! `karst` — first-run enrollment and control of a running `karstd`.
//!
//! Status and administration use the protected local control socket. The
//! explicit `enroll` command provisions local keys and authenticates the pinned
//! server before a daemon exists; it needs permission to write the service's
//! configuration and state directories.

use std::process::ExitCode;

use karstd::ipc::{self, Command};

const USAGE: &str = "\
karst — enroll a device and control karstd

USAGE:
    karst setup --stdin        desktop setup helper (Linux, macOS; invitation on stdin)
    karst setup --resume       retry startup using the saved device identity
    karst enroll --bundle FILE  enroll using a trusted bundle (run with sudo)
      [--config PATH] [--state-dir PATH]  absolute paths for custom installations
    karst status     peers, session state, tunnel MTU
    karst status --json  the same, as a JSON object for scripts (MDM health
                         checks) instead of people
    karst dns status KarstDNS listener, host integration, and routes
    karst dns query NAME  explain the resolver path for NAME
    karst dns revert restore the host's DNS configuration and exit
    karst aven status           subnet/exit offers, selection and forwarding readiness
    karst aven exit list        list exit routes and local selection
    karst aven exit use ROUTE_ID  persistently select an exit route
    karst aven exit disable     withdraw and forget exit consent
    karst exit-node list|use|disable  compatibility alias for aven exit
    karst file send PEER PATH     offer PATH's bytes to PEER (GitHub issue #212)
    karst file accept PEER ID     accept a pending inbound offer (hex transfer id)
    karst file reject PEER ID [REASON]  reject it (REASON: declined, too-large, busy)
    karst file pending            inbound offers awaiting accept/reject
    karst file receipts           the local log of resolved transfers
    karst bugreport  a support bundle, safe to attach to an issue
    karst metrics    Engine::Stats and route/aven state as Prometheus text
    karst down       ask the daemon to stop
    karst version    the running daemon's version (needs the daemon up)

OPTIONS:
    -s, --socket PATH   control socket (default: /run/karst/karstd.sock on
                         Linux; on macOS the Network Extension's
                         /Library/Application Support/dev.karst.packettunnel/
                         control.sock when present, else
                         /var/run/karst/karstd.sock)
    -c, --config PATH   configuration file, for `dns revert` only
                         (default: /etc/karst/karstd.toml)
    -V, --version       this CLI's own version, no daemon needed — for the
                         daemon's, use `karst version`
    -h, --help          this text

`dns revert` does not talk to the daemon — it undoes whatever host DNS change
is on disk or on the bus directly, which is what makes it usable from
`ExecStopPost=` after the daemon that applied the change has already exited.

`bugreport` reports facts about the configuration, never the configuration
itself: no PSKs, no private keys, no setup key. Attaching the config file
instead would ship every per-pair PSK in it, and whoever pasted it would have
no way to know.

`aven status` inspects both subnet and exit routing without changing it.
`aven exit use` grants local consent only to an eligible offered exit route;
`aven exit disable` clears that consent, not the node's Aven forwarding
capability or its subnet routes. Existing `exit-node` commands remain supported.

The daemon itself is started separately; `karst up` is deliberately absent
because bringing the tunnel up means running karstd with a configuration, which
is a service-manager job rather than a CLI one.
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();

    let Some((first, rest)) = refs.split_first() else {
        print!("{USAGE}");
        return ExitCode::FAILURE;
    };

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    if *first == "setup" {
        let resume = match rest {
            ["--stdin"] => false,
            ["--resume"] => true,
            _ => {
                #[cfg(target_os = "linux")]
                eprintln!("Use Karst Setup from the applications menu.");
                #[cfg(target_os = "macos")]
                eprintln!("Use Setup… from Karst's menu bar item.");
                return ExitCode::FAILURE;
            }
        };
        return match karstd::setup::from_stdin(resume) {
            Ok(message) => {
                println!("{message}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        };
    }

    if *first == "enroll" {
        return command_enroll(rest);
    }

    // `dns revert` needs no running daemon — it is meant to work when there
    // is none — so it never enters the IPC path below.
    if let ("dns", ["revert", tail @ ..]) = (*first, rest) {
        return command_dns_revert(tail);
    }

    if matches!(*first, "-h" | "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    // This CLI's own build, no socket needed — distinct from `karst version`
    // below, which asks the running daemon for *its* build and fails if
    // there is none to ask.
    if matches!(*first, "-V" | "--version") {
        println!("karst {}", karstd::VERSION);
        return ExitCode::SUCCESS;
    }
    let Some(command) = parse_command(first, rest) else {
        eprintln!("karst: unknown command {first:?}\n\n{USAGE}");
        return ExitCode::FAILURE;
    };

    let socket = match socket_arg(command_args(first, rest)) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("karst: {e}");
            return ExitCode::FAILURE;
        }
    };

    match ipc::request(&socket, &command) {
        // Older daemons do not know this additive IPC verb. Report their
        // refusal as a failed status request rather than a successful empty
        // Gateway view. Consent aliases still use the legacy IPC verbs.
        Ok(reply) if command == Command::AvenStatus && reply.starts_with("error =") => {
            eprintln!("karst: aven status failed: {reply}");
            ExitCode::FAILURE
        }
        Ok(reply) => {
            print!("{reply}");
            exit_code_for(&command, &reply)
        }
        Err(e) => report_request_error(&socket, &e),
    }
}

/// A refused exit-node change is a failure, not just text on stdout (#591):
/// a script running `karst aven exit use <id>` must be able to tell that the
/// route was unknown or ineligible without parsing the reply.
fn exit_code_for(command: &Command, reply: &str) -> ExitCode {
    let changes_exit = matches!(command, Command::ExitUse(_) | Command::ExitDisable);
    if changes_exit && reply.lines().any(|line| line.starts_with("error =")) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Parse the subcommand and its fixed positional arguments into a
/// [`Command`]. `None` for anything unrecognized — `main` reports that as an
/// unknown command.
fn parse_command(first: &str, rest: &[&str]) -> Option<Command> {
    match (first, rest) {
        ("status", ["--json", ..]) => Some(Command::StatusJson),
        ("status", _) => Some(Command::Status),
        ("dns", ["status", ..]) => Some(Command::DnsStatus),
        ("dns", ["query", name, ..]) => Some(Command::DnsQuery((*name).to_owned())),
        ("aven", ["status", ..]) => Some(Command::AvenStatus),
        ("aven", ["exit", tail @ ..]) => parse_command("exit-node", tail),
        ("exit-node", ["list", ..]) => Some(Command::ExitList),
        ("exit-node", ["use", id, ..]) => Some(Command::ExitUse((*id).to_owned())),
        ("exit-node", ["disable", ..]) => Some(Command::ExitDisable),
        ("file", ["send", peer, path, ..]) => Some(Command::FileSend {
            peer: (*peer).to_owned(),
            path: (*path).to_owned(),
        }),
        ("file", ["accept", peer, id, ..]) => Some(Command::FileAccept {
            peer: (*peer).to_owned(),
            id: (*id).to_owned(),
        }),
        ("file", ["reject", peer, id, reason, ..])
            if matches!(*reason, "declined" | "too-large" | "busy") =>
        {
            Some(Command::FileReject {
                peer: (*peer).to_owned(),
                id: (*id).to_owned(),
                reason: (*reason).to_owned(),
            })
        }
        ("file", ["reject", peer, id, ..]) => Some(Command::FileReject {
            peer: (*peer).to_owned(),
            id: (*id).to_owned(),
            reason: "declined".to_owned(),
        }),
        ("file", ["pending", ..]) => Some(Command::FilePending),
        ("file", ["receipts", ..]) => Some(Command::FileReceipts),
        ("bugreport", _) => Some(Command::BugReport),
        ("metrics", _) => Some(Command::Metrics),
        ("down", _) => Some(Command::Down),
        ("version", _) => Some(Command::Version),
        _ => None,
    }
}

/// The tail of `rest` left over once [`parse_command`]'s fixed positional
/// arguments are stripped off — what `socket_arg` parses `-s`/`--socket`
/// from.
fn command_args<'a>(first: &str, rest: &'a [&'a str]) -> &'a [&'a str] {
    match (first, rest) {
        ("aven", ["exit", tail @ ..]) => command_args("exit-node", tail),
        ("file", ["reject", _, _, reason, tail @ ..])
            if matches!(*reason, "declined" | "too-large" | "busy") =>
        {
            tail
        }
        (
            "file",
            ["reject" | "send" | "accept", _, _, tail @ ..] | ["pending" | "receipts", tail @ ..],
        )
        | ("dns", ["status", tail @ ..] | ["query", _, tail @ ..])
        | ("exit-node", ["list" | "disable", tail @ ..] | ["use", _, tail @ ..])
        | ("status", ["--json", tail @ ..])
        | ("aven", ["status", tail @ ..]) => tail,
        ("dns" | "exit-node" | "aven" | "file", []) => &[],
        _ => rest,
    }
}

/// Explain a failed control-socket request in terms of what to do about it.
fn report_request_error(socket: &std::path::Path, e: &std::io::Error) -> ExitCode {
    match e.kind() {
        // The overwhelmingly common failure is "the daemon is not running", and
        // a bare ENOENT on a socket path does not say that to most people.
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused => {
            eprintln!(
                "karst: no daemon is listening on {} — is karstd running?",
                socket.display()
            );
        }
        // The admin socket is root-only by design: exit-route consent and the
        // rest of the admin surface are the local administrator's (ADR-0024).
        std::io::ErrorKind::PermissionDenied => {
            eprintln!(
                "karst: {}: permission denied — this needs an administrator; run it with sudo",
                socket.display()
            );
        }
        _ => eprintln!("karst: {}: {e}", socket.display()),
    }
    ExitCode::FAILURE
}

/// Parse `--socket PATH`, rejecting anything else.
fn socket_arg(args: &[&str]) -> Result<std::path::PathBuf, String> {
    let mut path = None;
    let mut it = args.iter().copied();
    while let Some(arg) = it.next() {
        match arg {
            "-s" | "--socket" => {
                path = Some(it.next().ok_or_else(|| format!("{arg} needs a path"))?);
            }
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok(path.map_or_else(default_socket, |p| ipc::socket_path(Some(p))))
}

/// The macOS client ships only the Network Extension (ADR-0026), whose
/// embedded engine listens on its own root-only socket in the extension's
/// state directory. `sudo karst exit-node use …` there is the local
/// operator's consent path (ADR-0036), so the CLI prefers that socket and
/// falls back to karstd's own default, which a development `karstd` on the
/// same Mac still binds.
#[cfg(target_os = "macos")]
const NETWORK_EXTENSION_STATE_DIR: &str = "/Library/Application Support/dev.karst.packettunnel";

fn default_socket() -> std::path::PathBuf {
    // Detected by its state directory, not the socket inside it: the
    // directory is root-only, so without sudo the socket is invisible and an
    // existence check on it would send a non-admin to karstd's path with a
    // misleading "no daemon" instead of the permission error below.
    #[cfg(target_os = "macos")]
    if std::path::Path::new(NETWORK_EXTENSION_STATE_DIR).is_dir() {
        return std::path::Path::new(NETWORK_EXTENSION_STATE_DIR).join("control.sock");
    }
    ipc::socket_path(None)
}

/// Parse `--config PATH`, rejecting anything else.
fn config_arg(args: &[&str]) -> Result<std::path::PathBuf, String> {
    let mut path = None;
    let mut it = args.iter().copied();
    while let Some(arg) = it.next() {
        match arg {
            "-c" | "--config" => {
                path = Some(it.next().ok_or_else(|| format!("{arg} needs a path"))?);
            }
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok(path.map_or_else(
        || std::path::PathBuf::from(karstd::config::DEFAULT_CONFIG_PATH),
        std::path::PathBuf::from,
    ))
}

/// Restore host DNS directly from the configuration file, with no daemon
/// involved — see the module doc and `USAGE`.
fn command_dns_revert(args: &[&str]) -> ExitCode {
    let path = match config_arg(args) {
        Ok(path) => path,
        Err(e) => {
            eprintln!("karst: {e}");
            return ExitCode::FAILURE;
        }
    };
    let (settings, interface) = match karstd::config::load_dns_settings(&path) {
        Ok(loaded) => loaded,
        Err(e) => {
            eprintln!("karst: {e}");
            return ExitCode::FAILURE;
        }
    };
    match karstd::dns::revert_host(&settings, &interface) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("karst: dns revert: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(unix)]
fn command_enroll(args: &[&str]) -> ExitCode {
    let mut bundle = None;
    let mut config = std::path::PathBuf::from("/etc/karst/karstd.toml");
    // See karstd::setup's STATE for why this default differs on macOS.
    #[cfg(target_os = "macos")]
    let mut state = std::path::PathBuf::from("/var/db/karst");
    #[cfg(not(target_os = "macos"))]
    let mut state = std::path::PathBuf::from("/var/lib/karst");
    let mut it = args.iter().copied();
    while let Some(arg) = it.next() {
        match (arg, it.next()) {
            ("--bundle", Some(path)) => bundle = Some(std::path::PathBuf::from(path)),
            ("--config", Some(path)) => config = path.into(),
            ("--state-dir", Some(path)) => state = path.into(),
            _ => {
                eprintln!(
                    "usage: sudo karst enroll --bundle FILE [--config PATH] [--state-dir PATH]"
                );
                return ExitCode::FAILURE;
            }
        }
    }
    let Some(bundle) = bundle else {
        eprintln!("karst: --bundle FILE is required");
        return ExitCode::FAILURE;
    };
    match karstd::enrollment::enroll(&bundle, &config, &state) {
        Ok(()) => {
            println!(
                "Device enrolled. Configuration saved to {}. Delete the downloaded bundle.",
                config.display()
            );
            #[cfg(target_os = "linux")]
            println!("Start the installed service: sudo systemctl enable --now karstd\nThen check: sudo karst status\nNetwork access still requires your deployment's ACL and Bedrock approval.");
            #[cfg(target_os = "macos")]
            println!("Start the installed launchd service, then check: sudo karst status");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("karst: enrollment failed: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(unix))]
fn command_enroll(_: &[&str]) -> ExitCode {
    eprintln!("karst: guided enrollment is not yet supported on this platform");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn aven_exit_commands_preserve_legacy_consent_requests_and_socket_options() {
        for args in [vec!["list"], vec!["use", "exit-eu"], vec!["disable"]] {
            let mut tail = args.clone();
            tail.extend(["--socket", "/tmp/karst-test.sock"]);
            let mut aven = vec!["exit"];
            aven.extend(tail.iter().copied());
            let modern = parse_command("aven", &aven).expect("aven command");
            let legacy = parse_command("exit-node", &tail).expect("legacy command");
            assert_eq!(modern, legacy);
            assert_eq!(modern.as_str(), legacy.as_str());
            assert_eq!(
                command_args("aven", &aven),
                command_args("exit-node", &tail)
            );
            assert_eq!(
                socket_arg(command_args("aven", &aven)).expect("socket"),
                std::path::PathBuf::from("/tmp/karst-test.sock")
            );
        }
    }

    #[test]
    fn aven_status_is_read_only_and_supports_custom_socket() {
        let args = ["status", "-s", "/tmp/aven.sock"];
        assert_eq!(parse_command("aven", &args), Some(Command::AvenStatus));
        assert_eq!(
            socket_arg(command_args("aven", &args)).expect("socket"),
            std::path::PathBuf::from("/tmp/aven.sock")
        );
        assert_eq!(Command::AvenStatus.as_str(), "aven-status");
    }

    #[test]
    fn aven_commands_require_explicit_exit_action_and_reject_extra_arguments() {
        for args in [
            vec![],
            vec!["exit"],
            vec!["exit", "use"],
            vec!["use", "exit-eu"],
            vec!["disable"],
        ] {
            assert!(parse_command("aven", &args).is_none(), "{args:?}");
        }
        for args in [
            vec!["status", "extra"],
            vec!["exit", "use", "exit-eu", "other-exit"],
            vec!["exit", "disable", "--socket"],
            vec!["exit", "list", "--unknown"],
        ] {
            assert!(parse_command("aven", &args).is_some());
            assert!(socket_arg(command_args("aven", &args)).is_err(), "{args:?}");
        }
    }

    #[test]
    fn a_refused_exit_change_exits_non_zero() {
        let use_it = Command::ExitUse("exit-eu".to_owned());
        assert_eq!(
            exit_code_for(&use_it, "error = \"unknown or ineligible exit route\"\n"),
            ExitCode::FAILURE
        );
        assert_eq!(
            exit_code_for(&use_it, "selected = \"exit-eu\"\n"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            exit_code_for(&use_it, "selected = \"exit-eu\"\napplying = true\n"),
            ExitCode::SUCCESS
        );
        assert_eq!(
            exit_code_for(
                &Command::ExitDisable,
                "error = \"exit-node consent is unavailable\"\n"
            ),
            ExitCode::FAILURE
        );
        assert_eq!(
            exit_code_for(&Command::Status, "error = \"x\"\n"),
            ExitCode::SUCCESS
        );
    }
}
