// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

#![forbid(unsafe_code)]
//! `karstd` — the Karst node agent.
//!
//! # Shutdown
//!
//! There is deliberately no signal handler, with one exception: a node that
//! audits its traffic catches SIGTERM and SIGINT to save its last counts
//! (`run.rs`, `save_audit_on_signal`). Installing one needs `unsafe`, and
//! ADR-0003 confines that to `karst-tun` and the GSO paths. It also buys
//! nothing here: the TUN interface is not persistent (no `TUNSETPERSIST`), so
//! the kernel removes it when the process's descriptor closes — which happens
//! on any exit, including `SIGKILL`. Default signal disposition already gives
//! the clean teardown a handler would be written to provide.
//!
//! [`Shutdown`] exists for tests and for the IPC-driven `karst down` that
//! arrives with the CLI.

use std::path::PathBuf;
use std::process::ExitCode;

use karstd::config::{encode_hex, Config, PRIVATE_KEY_LEN};
use karstd::control::{Origin, Source};
use karstd::run::Shutdown;

const DEFAULT_CONFIG: &str = karstd::config::DEFAULT_CONFIG_PATH;

/// Built rather than a `const &str`, so the config and socket defaults it
/// prints are always [`DEFAULT_CONFIG`] and [`karstd::ipc::DEFAULT_SOCKET`]
/// themselves — a `windows-latest` runner's `-h` output is otherwise the
/// kind of thing nobody thinks to update alongside a new platform's `#[cfg]`
/// branch, and it is exactly what `packaging/windows/Product.wxs`'s own
/// operators would read first.
fn usage() -> String {
    format!(
        "\
karstd — the Karst node agent

USAGE:
    karstd [--config PATH]         run the daemon
    karstd check [--config PATH]   validate the configuration and exit
    karstd genkey                  generate a private key on stdout
    karstd pubkey [--config PATH]  print this node's public keys

OPTIONS:
    -c, --config PATH   configuration file (default: {DEFAULT_CONFIG})
    -s, --socket PATH   control socket (default: {})
    --status-socket PATH
                        a second, unprivileged read-only socket serving
                        `status` only — for a per-user client that cannot
                        reach the admin socket above (the macOS menu-bar
                        app, Karst.app, is the only such client
                        today). Absent unless given; nothing binds it by
                        default — this flag exists to be passed by
                        packaging, not typed by hand. The macOS .pkg's
                        LaunchDaemon passes
                        /var/run/karst-status/karstd.sock, which is what
                        Karst.app polls; the two must agree, so
                        change one only alongside the other.
    -V, --version       print the version and exit
    -h, --help          this text

Use `karst status` to inspect a running daemon.
",
        karstd::ipc::DEFAULT_SOCKET
    )
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();

    match refs.split_first() {
        None => command_run(&[]),
        Some((&"-h" | &"--help", _)) => {
            print!("{}", usage());
            ExitCode::SUCCESS
        }
        // Ahead of the generic `starts_with('-')` run-with-options case
        // below: `parse_args` does not know this flag, and without this arm
        // `karstd --version` would fail as an unrecognized option instead
        // of printing one.
        Some((&"-V" | &"--version", _)) => {
            println!("karstd {}", karstd::VERSION);
            ExitCode::SUCCESS
        }
        Some((&"genkey", _)) => command_genkey(),
        Some((&"check", rest)) => command_check(rest),
        Some((&"pubkey", rest)) => command_pubkey(rest),
        // Options with no subcommand means "run".
        Some((first, _)) if first.starts_with('-') => command_run(&refs),
        Some((other, _)) => {
            eprintln!("karstd: unknown command {other:?}\n\n{}", usage());
            ExitCode::FAILURE
        }
    }
}

/// Extract `--config PATH`, rejecting anything unrecognized.
///
/// An unknown option is an error rather than something to skip: a mistyped flag
/// that is silently dropped leaves the daemon running with settings the
/// operator did not choose and believes they set.
fn config_path(args: &[&str]) -> Result<PathBuf, String> {
    Ok(parse_args(args)?.0)
}

/// Parse the option set every subcommand accepts.
fn parse_args(args: &[&str]) -> Result<(PathBuf, PathBuf, Option<PathBuf>), String> {
    let mut config = PathBuf::from(DEFAULT_CONFIG);
    let mut socket = None;
    let mut status_socket = None;
    let mut it = args.iter().copied();
    while let Some(arg) = it.next() {
        match arg {
            "-c" | "--config" => {
                config = it
                    .next()
                    .ok_or_else(|| format!("{arg} needs a path"))?
                    .into();
            }
            "-s" | "--socket" => {
                socket = Some(it.next().ok_or_else(|| format!("{arg} needs a path"))?);
            }
            "--status-socket" => {
                status_socket = Some(
                    it.next()
                        .ok_or_else(|| format!("{arg} needs a path"))?
                        .into(),
                );
            }
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok((config, karstd::ipc::socket_path(socket), status_socket))
}

/// Load a configuration from whichever source the file names.
///
/// A roster loads from disk alone; a `[control]` configuration reaches the
/// coordination server (or its cache) first.
fn load(args: &[&str]) -> Result<(Config, Source), String> {
    let (config, source, _) =
        karstd::control::load_config(&config_path(args)?).map_err(|e| e.to_string())?;
    Ok((config, source))
}

/// Wires a `tracing-subscriber` transport for the messages §3.2 of
/// plans/phase-6/08-observability.md migrates off `eprintln!` — a transport
/// change for existing messages, not a behavior change: `RUST_LOG` unset
/// still prints everything an operator sees today (`info` and above), so
/// nobody has to react to this to keep seeing what they already saw.
/// Writes to stderr, matching where those messages already went.
///
/// Only the call sites §3.2 names as prioritized (handshake failures,
/// Bedrock equivocation, route/gateway state transitions, session
/// establishment/loss) have moved onto this transport so far; the rest are
/// tracked in GitHub issue [#101](https://github.com/karst-net/karst/issues/101) rather than left silently half-migrated.
///
/// Also installs a second, empty layer slot behind a
/// [`karstd::trace_export::ReloadHandle`] — GitHub issue #170. It starts as
/// a no-op and stays one for the rest of the process unless `command_run`
/// finds `[tracing] collector` set, because **this function runs before any
/// configuration is read.** Building the whole subscriber here rather than
/// after config load is deliberate: `karstd::control::load_config` itself
/// logs through `tracing::` (a stale netmap cache, a failed Bedrock fetch),
/// and those calls must not go to a subscriber that does not exist yet.
fn init_tracing() -> karstd::trace_export::ReloadHandle {
    use tracing_subscriber::layer::SubscriberExt as _;
    use tracing_subscriber::util::SubscriberInitExt as _;
    use tracing_subscriber::EnvFilter;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt_layer = tracing_subscriber::fmt::layer().with_writer(std::io::stderr);
    let (otel_layer, reload_handle) =
        tracing_subscriber::reload::Layer::new(None::<karstd::trace_export::BoxedLayer>);
    // `otel_layer` goes first: `reload::Layer<L, S>`'s `S` is fixed to
    // whatever subscriber it is applied to, and `BoxedLayer`/`ReloadHandle`
    // fix that to bare `Registry` — so it must be the first `.with()` call
    // after `registry()`, before anything (`filter`, `fmt_layer`) changes
    // the accumulated subscriber type. `EnvFilter` applied via `.with()`
    // filters globally regardless of position in the chain, so this does
    // not change what `fmt_layer` prints.
    tracing_subscriber::registry()
        .with(otel_layer)
        .with(filter)
        .with(fmt_layer)
        .init();
    reload_handle
}

fn command_run(args: &[&str]) -> ExitCode {
    let trace_reload = init_tracing();
    // First line out, ahead of anything that can fail — a config load error
    // logged one line down is useless for "is this even the build I think
    // it is" without this one above it to answer that first.
    eprintln!("karstd: version {}", karstd::VERSION);

    let (config_path, socket, status_socket) = match parse_args(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("karstd: {e}");
            return ExitCode::FAILURE;
        }
    };

    // The MSI's `ServiceInstall` points `ImagePath` straight at this binary
    // with no distinguishing flag — `try_run` itself tells "the SCM started
    // this process" apart from "an operator ran `karstd.exe` at a console",
    // and blocks for the service's whole lifetime in the former case. `None`
    // means the latter, so every other platform's foreground path below runs
    // unchanged, and so does an interactive `karstd.exe` on Windows itself.
    #[cfg(windows)]
    if let Some(result) =
        karstd::service_windows::try_run(&config_path, &socket, status_socket.as_deref())
    {
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("karstd: {e}");
                ExitCode::FAILURE
            }
        };
    }

    // A container aven launched from the admin console (#592) carries its
    // invitation in the environment and has no setup script to redeem it.
    #[cfg(unix)]
    match karstd::enrollment::enroll_from_env(&config_path) {
        Ok(karstd::enrollment::EnvEnrollment::Enrolled) => {
            eprintln!(
                "karstd: enrolled from {}",
                karstd::enrollment::INVITATION_ENV
            );
        }
        Ok(karstd::enrollment::EnvEnrollment::Reenrolled) => {
            eprintln!(
                "karstd: replaced this node's identity: enrolled from a new {} (re-keyed by control)",
                karstd::enrollment::INVITATION_ENV
            );
        }
        Ok(_) => {}
        Err(e) => {
            eprintln!(
                "karstd: enrollment from {} failed: {e}",
                karstd::enrollment::INVITATION_ENV
            );
            return ExitCode::FAILURE;
        }
    }

    let (config, source, client) = match karstd::control::load_config(&config_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("karstd: {e}");
            return ExitCode::FAILURE;
        }
    };
    describe(&source);
    // GitHub issue #170. `None` unless `[tracing] collector` is set — see
    // `init_tracing`'s doc comment for why this can only happen here, after
    // configuration has been read, and not any earlier. The daemon's very
    // first `client.sync()` inside `load_config` above therefore never gets
    // a span exported, only every one after it; that is an acceptable,
    // inherent gap (a span about reading the config that names the
    // collector cannot itself reach that collector) rather than a defect to
    // work around.
    let trace_export =
        config.tracing_collector.as_ref().and_then(
            |collector| match karstd::trace_export::install(collector, &trace_reload) {
                Ok(handle) => Some(handle),
                Err(error) => {
                    eprintln!("karstd: trace export did not start: {error}");
                    None
                }
            },
        );
    let result = karstd::run::run_with_control(
        &std::sync::Arc::new(config),
        &Shutdown::default(),
        &socket,
        client,
        status_socket.as_deref(),
    );
    // Flush whatever spans are still queued before the process exits —
    // best-effort, matching the rest of this feature's failure posture.
    if let Some(handle) = trace_export {
        handle.shutdown();
    }
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("karstd: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Say where the peer set came from.
///
/// Worth a line at startup: an operator looking at an unexpected roster needs
/// to know whether the daemon is reading a file or a server, and — if a server
/// — whether it actually reached one or fell back to what it last knew.
fn describe(source: &Source) {
    match source {
        Source::Roster => eprintln!("karstd: peers from the local roster"),
        Source::Server { origin, peers } => {
            let from = match origin {
                Origin::Server => "the coordination server",
                Origin::Cache => "the cached netmap (the server was unreachable)",
            };
            eprintln!("karstd: {peers} peer(s) from {from}");
        }
    }
}

fn command_check(args: &[&str]) -> ExitCode {
    match load(args) {
        Ok((config, source)) => {
            describe(&source);
            println!(
                "configuration is valid: interface {}, listening on {}, {} peer(s)",
                config.interface,
                config.listen,
                config.peers.len()
            );
            for peer in &config.peers {
                let ranges: Vec<String> =
                    peer.allowed_ips.iter().map(ToString::to_string).collect();
                println!(
                    "  {:<16} {:<21} {}{}",
                    peer.name,
                    peer.endpoint
                        .map_or_else(|| "(no endpoint)".to_owned(), |e| e.to_string()),
                    ranges.join(", "),
                    if peer.psk_is_fallback {
                        "  [no PSK — §7.3 fallback]"
                    } else {
                        ""
                    }
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("karstd: {e}");
            ExitCode::FAILURE
        }
    }
}

fn command_genkey() -> ExitCode {
    let mut seed = [0u8; PRIVATE_KEY_LEN];
    let mut filled = 0;
    while filled < PRIVATE_KEY_LEN {
        let chunk = karstd::random_seed();
        let end = (filled + chunk.len()).min(PRIVATE_KEY_LEN);
        match (seed.get_mut(filled..end), chunk.get(..end - filled)) {
            (Some(dst), Some(src)) => dst.copy_from_slice(src),
            _ => break,
        }
        filled = end;
    }
    println!("{}", encode_hex(&seed));
    // On stderr so it survives redirection of the key itself.
    eprintln!(
        "karstd: write this to a file with mode 600. It is the node's identity, \
         it is not recoverable, and if it reached a terminal scrollback or a \
         shell history it should be considered disclosed."
    );
    ExitCode::SUCCESS
}

/// Print this node's public keys, in a form that can be pasted into another
/// node's roster.
///
/// Reads only the private key, not the roster: a node that has just been
/// created has no peers, and its operator needs this output precisely in order
/// to register it somewhere else.
fn command_pubkey(args: &[&str]) -> ExitCode {
    let path = match config_path(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("karstd: {e}");
            return ExitCode::FAILURE;
        }
    };
    match karstd::config::load_keys(&path) {
        Ok(keys) => {
            println!(
                "kem_public_key = \"{}\"",
                encode_hex(&keys.kem_pk.to_bytes())
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("karstd: {e}");
            ExitCode::FAILURE
        }
    }
}
