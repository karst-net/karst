// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! This process's own CPU and memory percentage — ADR-0078.
//!
//! **Hand-rolled, deliberately.** Neither `karstd` nor `karst-estavelle`
//! tracks CPU anywhere today, and pulling in `sysinfo` (or any general
//! system-metrics crate) for two `/proc` reads would bring a registry,
//! platform abstraction layers for operating systems this never runs on,
//! and a transitive dependency tree neither crate's own stated posture
//! wants — the same argument `karst-estavelle`'s `metrics.rs` already makes
//! for hand-rolling its own Prometheus exposition.
//!
//! **Process-scoped, not host-scoped.** A shared or containerized host's
//! other load is not this process's concern to report, and "this process's
//! own CPU" is both simpler to compute (two reads of its own `/proc/self/*`
//! entries, no need to sum every CPU core) and more meaningful: an operator
//! watching a relay's or gateway's own figure does not want it diluted by
//! whatever else happens to share the box.
//!
//! **Linux-only.** Every production estavelle/aven deployment this project
//! ships for today is Linux. [`Sampler::tick`] returns `None` for both
//! fields on any other platform — absent, never a default of zero, which
//! would read as "idle" rather than "unknown".

#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
use std::fs;
use std::time::Instant;

/// `sysconf(_SC_CLK_TCK)`'s value, fixed rather than queried: every Linux
/// target this ships for uses `USER_HZ` = 100, and querying it for real
/// would need an FFI call this crate has no other reason to make.
const CLK_TCK: u64 = 100;

/// One CPU reading: total user+system ticks this process has consumed
/// since it started, and when the reading was taken.
#[derive(Debug, Clone, Copy)]
struct CpuReading {
    ticks: u64,
    at: Instant,
}

/// Keeps the one previous [`CpuReading`] a CPU-percent calculation needs.
///
/// CPU percent is a rate, not a point-in-time value — it needs two samples
/// a known interval apart, so the caller's own tick loop keeps one of
/// these across ticks rather than this crate re-deriving an interval of
/// its own.
#[derive(Debug, Default)]
pub struct Sampler {
    previous: Option<CpuReading>,
}

/// One tick's result: both fields `None` exactly when the platform
/// sampler had nothing to report (non-Linux, or a `/proc` read failed) —
/// never a default of zero.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Sample {
    pub cpu_percent: Option<f64>,
    pub mem_percent: Option<f64>,
}

impl Sampler {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads the current CPU/memory figures, using (and then replacing)
    /// whatever reading the previous call to this method left behind.
    ///
    /// `cpu_percent` is `None` on the very first call (nothing to compute a
    /// delta against yet) and stays `None` thereafter if the host's
    /// `/proc/self/stat` cannot be read.
    pub fn tick(&mut self) -> Sample {
        let cpu_percent = read_cpu().and_then(|now| {
            let prev = self.previous.replace(now);
            prev.and_then(|prev| cpu_percent_between(prev, now))
        });
        Sample {
            cpu_percent,
            mem_percent: read_mem_percent(),
        }
    }
}

/// CPU percent consumed between two readings. `None` if the clock did not
/// advance (two reads in the same instant) or the tick count went
/// backward (a counter reset this crate has no reason to expect, but must
/// not report as a negative percentage if it ever happened).
fn cpu_percent_between(prev: CpuReading, now: CpuReading) -> Option<f64> {
    let elapsed = now.at.saturating_duration_since(prev.at).as_secs_f64();
    if elapsed <= 0.0 || now.ticks < prev.ticks {
        return None;
    }
    // A process's own tick count over a sampler's lifetime fits comfortably
    // in an f64's exact-integer range (2^53) for any run this crate will
    // ever observe -- clippy's precision-loss warning does not apply to a
    // value that can never approach that bound.
    #[allow(clippy::cast_precision_loss)]
    let tick_seconds = (now.ticks - prev.ticks) as f64 / CLK_TCK as f64;
    Some((tick_seconds / elapsed) * 100.0)
}

#[cfg(target_os = "linux")]
fn read_cpu() -> Option<CpuReading> {
    let stat = fs::read_to_string("/proc/self/stat").ok()?;
    // Field 2 (comm) is parenthesized and may itself contain spaces or
    // parens, so the only safe split point is the *last* ')' in the line --
    // everything after it is fields 3 onward, space-separated.
    let after_comm = stat.rfind(')')?;
    let rest = stat.get(after_comm + 1..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    // fields[0] here is field 3 (state) of the whole /proc/self/stat line;
    // utime is field 14 and stime is field 15, so index 14-3=11 and
    // 15-3=12 in this slice.
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    Some(CpuReading {
        ticks: utime.checked_add(stime)?,
        at: Instant::now(),
    })
}

#[cfg(not(target_os = "linux"))]
fn read_cpu() -> Option<CpuReading> {
    None
}

#[cfg(target_os = "linux")]
fn read_mem_percent() -> Option<f64> {
    let rss_kb = parse_kb_field(&fs::read_to_string("/proc/self/status").ok()?, "VmRSS:")?;
    let total_kb = parse_kb_field(&fs::read_to_string("/proc/meminfo").ok()?, "MemTotal:")?;
    if total_kb == 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)] // see cpu_percent_between's own comment
    Some((rss_kb as f64 / total_kb as f64) * 100.0)
}

#[cfg(not(target_os = "linux"))]
fn read_mem_percent() -> Option<f64> {
    None
}

/// Finds a `"Label:    <value> kB"` line and parses the value — the shape
/// both `/proc/self/status` and `/proc/meminfo` use for every field this
/// crate reads.
#[cfg(target_os = "linux")]
fn parse_kb_field(text: &str, label: &str) -> Option<u64> {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(label) {
            return rest.split_whitespace().next()?.parse().ok();
        }
    }
    None
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn cpu_percent_between_is_none_with_no_elapsed_time() {
        let at = Instant::now();
        let prev = CpuReading { ticks: 10, at };
        let now = CpuReading { ticks: 20, at };
        assert_eq!(cpu_percent_between(prev, now), None);
    }

    #[test]
    fn cpu_percent_between_is_none_when_ticks_go_backward() {
        let prev = CpuReading {
            ticks: 50,
            at: Instant::now(),
        };
        std::thread::sleep(std::time::Duration::from_millis(1));
        let now = CpuReading {
            ticks: 10,
            at: Instant::now(),
        };
        assert_eq!(cpu_percent_between(prev, now), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_kb_field_reads_a_meminfo_style_line() {
        let text = "MemTotal:       16384000 kB\nMemFree:         1000 kB\n";
        assert_eq!(parse_kb_field(text, "MemTotal:"), Some(16_384_000));
        assert_eq!(parse_kb_field(text, "MemFree:"), Some(1000));
        assert_eq!(parse_kb_field(text, "Missing:"), None);
    }

    #[test]
    fn sampler_first_tick_has_no_cpu_percent_yet() {
        let mut s = Sampler::new();
        let sample = s.tick();
        assert_eq!(sample.cpu_percent, None);
    }
}
