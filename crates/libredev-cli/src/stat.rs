//! CLI-local resource sampling for agent metadata collectors.
//!
//! This module deliberately does not use the agent's telemetry pipeline. It
//! reads the operating system directly and keeps the calculations behind
//! [`Sampler`] and pure functions so tests can provide deterministic samples.
//! Linux is the workspace platform; unsupported systems return an error rather
//! than printing a fabricated zero.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use serde_json::{Value, json};

use crate::cli::{StatArgs, StatCommand, StatOutputArgs, StatPrefix};
use crate::EXIT_OK;

const CPU_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

/// A cumulative `/proc/stat` CPU snapshot. `busy` excludes idle and iowait;
/// `total` includes the eight non-guest fields reported by Linux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTicks {
    pub busy: u128,
    pub total: u128,
}

/// The result of a CPU sample, including the scope actually sampled. A
/// container without cgroup CPU counters honestly falls back to the host.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CpuSample {
    pub cores: f64,
    pub host: bool,
}

/// The result of a memory sample, including the scope actually sampled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemorySample {
    pub bytes: u64,
    pub host: bool,
}

/// Injectable operating-system seam used by the command and its tests.
pub trait Sampler {
    fn cpu_count(&self) -> u32;
    fn host_cpu_ticks(&self) -> Result<CpuTicks>;
    /// cgroup CPU usage in microseconds, or `None` when no cgroup counter is
    /// available.
    fn container_cpu_usage(&self) -> Result<Option<u64>>;
    /// `None` for container memory means that the caller may use the host
    /// fallback. Host callers must return a value or an error.
    fn memory_bytes(&self, host: bool) -> Result<Option<u64>>;
    fn disk_used_bytes(&self, path: &Path) -> Result<u64>;
}

/// Linux procfs, cgroup, and `df` sampler. All external values are passed as
/// individual process arguments; no path is interpolated into a shell.
#[derive(Debug, Default)]
pub struct LinuxSampler;

impl Sampler for LinuxSampler {
    fn cpu_count(&self) -> u32 {
        host_cpu_count()
    }

    fn host_cpu_ticks(&self) -> Result<CpuTicks> {
        let text = fs::read_to_string("/proc/stat").context("cannot read /proc/stat")?;
        parse_proc_stat(&text)
    }

    fn container_cpu_usage(&self) -> Result<Option<u64>> {
        // cgroup v2 reports usage_usec directly.
        if let Some(usage) = read_named_u64(
            Path::new("/sys/fs/cgroup/cpu.stat"),
            "usage_usec",
        )? {
            return Ok(Some(usage));
        }
        // cgroup v1 reports cpuacct.usage in nanoseconds.
        for path in [
            "/sys/fs/cgroup/cpu/cpuacct.usage",
            "/sys/fs/cgroup/cpuacct/cpuacct.usage",
        ] {
            if let Some(nanoseconds) = read_optional_u64(Path::new(path))? {
                return Ok(Some(nanoseconds / 1_000));
            }
        }
        Ok(None)
    }

    fn memory_bytes(&self, host: bool) -> Result<Option<u64>> {
        if host {
            let text = fs::read_to_string("/proc/meminfo").context("cannot read /proc/meminfo")?;
            return parse_proc_meminfo(&text).map(Some);
        }
        for path in [
            "/sys/fs/cgroup/memory.current",
            "/sys/fs/cgroup/memory/memory.usage_in_bytes",
        ] {
            if let Some(bytes) = read_optional_u64(Path::new(path))? {
                return Ok(Some(bytes));
            }
        }
        Ok(None)
    }

    fn disk_used_bytes(&self, path: &Path) -> Result<u64> {
        let output = Command::new("df")
            .args(["-B1", "--output=used", "--"])
            .arg(path)
            .output()
            .with_context(|| format!("cannot run df for {}", path.display()))?;
        if !output.status.success() {
            bail!(
                "df could not sample {} (status {}): {}",
                path.display(),
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        parse_df_used(&String::from_utf8_lossy(&output.stdout))
            .ok_or_else(|| anyhow!("df returned no usable byte count for {}", path.display()))
    }
}

fn host_cpu_count() -> u32 {
    let proc_count = fs::read_to_string("/proc/cpuinfo")
        .ok()
        .map(|text| {
            text.lines()
                .filter(|line| line.starts_with("processor"))
                .count()
        })
        .unwrap_or(0);
    let count = if proc_count > 0 {
        proc_count
    } else {
        std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1)
    };
    u32::try_from(count).unwrap_or(u32::MAX).max(1)
}

/// Run the real command with the Linux sampler.
pub fn run(args: StatArgs, out: &mut dyn Write) -> Result<i32> {
    run_with_sampler(args, &LinuxSampler, out, CPU_SAMPLE_INTERVAL)
}

/// Run with an injected sampler. The interval is explicit so pure tests do not
/// need to sleep; production uses a short bounded interval for a CPU delta.
pub fn run_with_sampler<S: Sampler>(
    args: StatArgs,
    sampler: &S,
    out: &mut dyn Write,
    interval: Duration,
) -> Result<i32> {
    let cpus = sampler.cpu_count();
    let output = match &args.action {
        StatCommand::Cpu(args) => args.output.clone(),
        StatCommand::Mem(args) => args.output.clone(),
        StatCommand::Disk(args) => args.output.clone(),
    };
    let sample = match args.action {
        StatCommand::Cpu(args) => {
            let sample = sample_cpu(sampler, args.host, cpus, interval)?;
            Sample {
                metric: "cpu",
                scope: if sample.host { "host" } else { "container" },
                value: sample.cores,
                unit: "cores".to_owned(),
                bytes: None,
                prefix: None,
                path: None,
            }
        }
        StatCommand::Mem(args) => {
            let sample = sample_memory(sampler, args.host)?;
            Sample {
                metric: "mem",
                scope: if sample.host { "host" } else { "container" },
                value: scale_bytes(sample.bytes, args.prefix),
                unit: args.prefix.as_str().to_owned(),
                bytes: Some(sample.bytes),
                prefix: Some(args.prefix),
                path: None,
            }
        }
        StatCommand::Disk(args) => {
            let bytes = sampler.disk_used_bytes(&args.path)?;
            Sample {
                metric: "disk",
                scope: if args.host { "host" } else { "container" },
                value: scale_bytes(bytes, args.prefix),
                unit: args.prefix.as_str().to_owned(),
                bytes: Some(bytes),
                prefix: Some(args.prefix),
                path: Some(args.path),
            }
        }
    };
    write_sample(out, &sample, &output)?;
    Ok(EXIT_OK)
}

/// Sample CPU in cores. Host samples use two procfs snapshots; container
/// samples use a cgroup usage delta when available.
pub fn sample_cpu<S: Sampler>(
    sampler: &S,
    host: bool,
    cpus: u32,
    interval: Duration,
) -> Result<CpuSample> {
    if !host {
        if let Some(before) = sampler.container_cpu_usage()? {
            sleep(interval);
            let after = sampler
                .container_cpu_usage()?
                .ok_or_else(|| anyhow!("cgroup CPU counter disappeared during sampling"))?;
            return Ok(CpuSample {
                cores: cgroup_cpu_cores(before, after, interval, cpus),
                host: false,
            });
        }
    }
    let before = sampler.host_cpu_ticks()?;
    sleep(interval);
    let after = sampler.host_cpu_ticks()?;
    Ok(CpuSample {
        cores: cpu_cores_from_ticks(before, after, cpus),
        host: true,
    })
}

/// Sample memory, preferring the container cgroup unless `--host` was set.
pub fn sample_memory<S: Sampler>(sampler: &S, host: bool) -> Result<MemorySample> {
    if host {
        let bytes = sampler
            .memory_bytes(true)?
            .ok_or_else(|| anyhow!("host memory counter is unavailable"))?;
        return Ok(MemorySample { bytes, host: true });
    }
    if let Some(bytes) = sampler.memory_bytes(false)? {
        return Ok(MemorySample { bytes, host: false });
    }
    let bytes = sampler
        .memory_bytes(true)?
        .ok_or_else(|| anyhow!("host memory counter is unavailable"))?;
    Ok(MemorySample { bytes, host: true })
}

fn sleep(interval: Duration) {
    if !interval.is_zero() {
        std::thread::sleep(interval);
    }
}

/// Convert two procfs snapshots to cores used. The calculation is pure and
/// clamps malformed/decreasing counters instead of emitting NaN or infinity.
#[must_use]
pub fn cpu_cores_from_ticks(before: CpuTicks, after: CpuTicks, cpus: u32) -> f64 {
    let (Some(busy), Some(total)) = (
        after.busy.checked_sub(before.busy),
        after.total.checked_sub(before.total),
    ) else {
        return 0.0;
    };
    if total == 0 {
        return 0.0;
    }
    (busy as f64 / total as f64 * f64::from(cpus.max(1))).clamp(0.0, f64::from(cpus.max(1)))
}

/// Convert a cgroup usage delta to cores over a wall-clock interval.
#[must_use]
pub fn cgroup_cpu_cores(before: u64, after: u64, interval: Duration, cpus: u32) -> f64 {
    let Some(delta) = after.checked_sub(before) else {
        return 0.0;
    };
    if interval.is_zero() {
        return 0.0;
    }
    (delta as f64 / interval.as_secs_f64() / 1_000_000.0)
        .clamp(0.0, f64::from(cpus.max(1)))
}

/// Parse the aggregate `cpu` line from `/proc/stat`.
pub fn parse_proc_stat(text: &str) -> Result<CpuTicks> {
    let line = text
        .lines()
        .find(|line| line.strip_prefix("cpu ").is_some())
        .ok_or_else(|| anyhow!("/proc/stat has no aggregate cpu line"))?;
    let fields = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .map(str::parse::<u128>)
        .collect::<std::result::Result<Vec<_>, _>>()
        .context("invalid aggregate cpu counters in /proc/stat")?;
    if fields.len() < 4 {
        bail!("/proc/stat aggregate cpu line is truncated");
    }
    let total = fields.iter().try_fold(0_u128, |sum, value| sum.checked_add(*value));
    let Some(total) = total else {
        bail!("/proc/stat aggregate cpu counters overflow");
    };
    let idle = fields[3] + fields.get(4).copied().unwrap_or(0);
    Ok(CpuTicks {
        busy: total.saturating_sub(idle),
        total,
    })
}

/// Parse `MemTotal` and `MemAvailable` from `/proc/meminfo` and return used
/// bytes. Values in meminfo are KiB on Linux.
pub fn parse_proc_meminfo(text: &str) -> Result<u64> {
    let mut total = None;
    let mut available = None;
    for line in text.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let kib = value
            .split_whitespace()
            .next()
            .ok_or_else(|| anyhow!("empty meminfo value for {name}"))?
            .parse::<u64>()
            .with_context(|| format!("invalid meminfo value for {name}"))?
            .checked_mul(1024)
            .ok_or_else(|| anyhow!("meminfo value for {name} overflows"))?;
        match name.trim() {
            "MemTotal" => total = Some(kib),
            "MemAvailable" => available = Some(kib),
            _ => {}
        }
    }
    let (Some(total), Some(available)) = (total, available) else {
        bail!("/proc/meminfo lacks MemTotal or MemAvailable");
    };
    Ok(total.saturating_sub(available))
}

/// Parse the last numeric `Used` column from GNU `df -B1 --output=used`.
pub fn parse_df_used(text: &str) -> Option<u64> {
    text.lines()
        .rev()
        .find_map(|line| line.split_whitespace().last()?.parse::<u64>().ok())
}

/// Scale bytes using binary (1024-based) prefixes, matching `Ki`/`Mi`/`Gi`/`Ti`.
#[must_use]
pub fn scale_bytes(bytes: u64, prefix: StatPrefix) -> f64 {
    let divisor = match prefix {
        StatPrefix::Ki => 1_u64 << 10,
        StatPrefix::Mi => 1_u64 << 20,
        StatPrefix::Gi => 1_u64 << 30,
        StatPrefix::Ti => 1_u64 << 40,
    };
    bytes as f64 / divisor as f64
}

struct Sample {
    metric: &'static str,
    scope: &'static str,
    value: f64,
    unit: String,
    bytes: Option<u64>,
    prefix: Option<StatPrefix>,
    path: Option<PathBuf>,
}

fn write_sample(out: &mut dyn Write, sample: &Sample, output: &StatOutputArgs) -> Result<()> {
    if !sample.value.is_finite() || sample.value < 0.0 {
        bail!("system sampler returned an invalid negative or non-finite value");
    }
    if output.is_json() {
        let mut body = json!({
            "metric": sample.metric,
            "scope": sample.scope,
            "value": sample.value,
            "unit": sample.unit.as_str(),
        });
        if let Some(bytes) = sample.bytes {
            body["bytes"] = Value::from(bytes);
        }
        if let Some(prefix) = sample.prefix {
            body["prefix"] = Value::String(prefix.as_str().to_owned());
        }
        if let Some(path) = &sample.path {
            body["path"] = Value::String(path.display().to_string());
        }
        writeln!(out, "{}", serde_json::to_string(&body)?)?;
    } else {
        // Metadata collectors consume this as one numeric scalar. Do not add
        // labels, units, tables, or diagnostics to stdout.
        writeln!(out, "{:.2}", sample.value)?;
    }
    Ok(())
}

fn read_optional_u64(path: &Path) -> Result<Option<u64>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    let value = text
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow!("empty system counter in {}", path.display()))?
        .parse::<u64>()
        .with_context(|| format!("invalid system counter in {}", path.display()))?;
    Ok(Some(value))
}

fn read_named_u64(path: &Path, name: &str) -> Result<Option<u64>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("cannot read {}", path.display()));
        }
    };
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        if fields.next() != Some(name) {
            continue;
        }
        return fields
            .next()
            .ok_or_else(|| anyhow!("empty {name} counter in {}", path.display()))?
            .parse::<u64>()
            .map(Some)
            .with_context(|| format!("invalid {name} counter in {}", path.display()));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use clap::Parser as _;

    use super::*;
    use crate::cli::{Cli, Command as CliCommand};

    #[derive(Debug)]
    struct FakeSampler {
        ticks: RefCell<Vec<CpuTicks>>,
        container_ticks: RefCell<Vec<u64>>,
        host_memory: u64,
        container_memory: Option<u64>,
        disk: u64,
        disk_path: RefCell<Option<PathBuf>>,
    }

    impl FakeSampler {
        fn new() -> Self {
            Self {
                ticks: RefCell::new(vec![
                    CpuTicks { busy: 25, total: 100 },
                    CpuTicks { busy: 50, total: 200 },
                ]),
                container_ticks: RefCell::new(vec![1_000_000, 3_000_000]),
                host_memory: 8 * 1024 * 1024 * 1024,
                container_memory: Some(2 * 1024 * 1024 * 1024),
                disk: 3 * 1024 * 1024 * 1024,
                disk_path: RefCell::new(None),
            }
        }
    }

    impl Sampler for FakeSampler {
        fn cpu_count(&self) -> u32 {
            4
        }

        fn host_cpu_ticks(&self) -> Result<CpuTicks> {
            Ok(self.ticks.borrow_mut().remove(0))
        }

        fn container_cpu_usage(&self) -> Result<Option<u64>> {
            Ok(Some(self.container_ticks.borrow_mut().remove(0)))
        }

        fn memory_bytes(&self, host: bool) -> Result<Option<u64>> {
            Ok(if host {
                Some(self.host_memory)
            } else {
                self.container_memory
            })
        }

        fn disk_used_bytes(&self, path: &Path) -> Result<u64> {
            *self.disk_path.borrow_mut() = Some(path.to_owned());
            Ok(self.disk)
        }
    }

    fn parse_stat(argv: &[&str]) -> StatArgs {
        let cli = Cli::try_parse_from(argv.iter().copied()).expect("stat arguments parse");
        let CliCommand::Stat(args) = cli.command else {
            panic!("expected stat command")
        };
        args
    }

    #[test]
    fn every_shipped_metadata_script_form_parses() {
        for argv in [
            &["libredev", "stat", "cpu"][..],
            &["libredev", "stat", "mem"][..],
            &["libredev", "stat", "disk", "--path", "/tmp/workspace"][..],
            &["libredev", "stat", "disk", "--path", "/home/coder/workspace"][..],
        ] {
            let _ = parse_stat(argv);
        }
    }

    #[test]
    fn host_prefix_path_and_json_flags_parse() {
        let args = parse_stat(&[
            "libredev", "stat", "mem", "--host", "--prefix", "Mi", "--output", "json",
        ]);
        let StatCommand::Mem(mem) = args.action else {
            panic!("expected mem")
        };
        assert!(mem.host);
        assert_eq!(mem.prefix, StatPrefix::Mi);
        assert!(mem.output.is_json());

        let args = parse_stat(&[
            "libredev", "stat", "disk", "--path", "/tmp/a path", "--prefix", "Gi", "--json",
        ]);
        let StatCommand::Disk(disk) = args.action else {
            panic!("expected disk")
        };
        assert_eq!(disk.path, PathBuf::from("/tmp/a path"));
        assert!(disk.output.is_json());
    }

    #[test]
    fn pure_cpu_memory_and_disk_seams_are_deterministic() {
        let before = CpuTicks { busy: 25, total: 100 };
        let after = CpuTicks { busy: 50, total: 200 };
        assert_eq!(cpu_cores_from_ticks(before, after, 4), 1.0);
        assert_eq!(cpu_cores_from_ticks(after, before, 4), 0.0);
        assert_eq!(
            cgroup_cpu_cores(1_000_000, 3_000_000, Duration::from_secs(1), 4),
            2.0
        );
        assert_eq!(cgroup_cpu_cores(3, 1, Duration::from_secs(1), 4), 0.0);

        let meminfo = "MemTotal:       1024 kB\nMemAvailable:    256 kB\n";
        assert_eq!(parse_proc_meminfo(meminfo).unwrap(), 768 * 1024);
        assert_eq!(parse_df_used("  Used\n  1073741824\n"), Some(1_073_741_824));
        assert_eq!(scale_bytes(3 * 1024 * 1024 * 1024, StatPrefix::Gi), 3.0);
        assert_eq!(scale_bytes(2 * 1024 * 1024, StatPrefix::Mi), 2.0);
    }

    #[test]
    fn host_and_container_sampling_use_the_requested_seams() {
        let sampler = FakeSampler::new();
        let host = sample_cpu(&sampler, true, 4, Duration::ZERO).unwrap();
        assert!(host.host);
        assert_eq!(host.cores, 1.0);

        let sampler = FakeSampler::new();
        let container = sample_cpu(&sampler, false, 4, Duration::from_millis(1)).unwrap();
        assert!(!container.host);
        assert!(container.cores > 0.0);

        let sampler = FakeSampler::new();
        let memory = sample_memory(&sampler, false).unwrap();
        assert!(!memory.host);
        assert_eq!(memory.bytes, 2 * 1024 * 1024 * 1024);
    }

    #[test]
    fn scalar_and_json_output_are_stable_and_path_aware() {
        let sampler = FakeSampler::new();
        let mut out = Vec::new();
        run_with_sampler(
            parse_stat(&["libredev", "stat", "cpu"]),
            &sampler,
            &mut out,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "1.00\n");

        let sampler = FakeSampler::new();
        let mut out = Vec::new();
        run_with_sampler(
            parse_stat(&[
                "libredev", "stat", "mem", "--host", "--prefix", "Mi", "--json",
            ]),
            &sampler,
            &mut out,
            Duration::ZERO,
        )
        .unwrap();
        let body: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(body["metric"], "mem");
        assert_eq!(body["scope"], "host");
        assert_eq!(body["value"].as_f64(), Some(8192.0));
        assert_eq!(body["prefix"], "Mi");
        assert_eq!(body["bytes"].as_u64(), Some(8 * 1024 * 1024 * 1024_u64));

        let sampler = FakeSampler::new();
        let mut out = Vec::new();
        run_with_sampler(
            parse_stat(&[
                "libredev", "stat", "disk", "--path", "/tmp/workspace", "--prefix", "Gi",
            ]),
            &sampler,
            &mut out,
            Duration::ZERO,
        )
        .unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "3.00\n");
        assert_eq!(
            sampler.disk_path.borrow().as_deref(),
            Some(Path::new("/tmp/workspace"))
        );
    }
}
