//! TCP listener scanner and reporter (`POST /api/v1/agent/listening-ports`).
//!
//! The agent periodically reads its own host's socket tables
//! (`/proc/net/tcp{,6}` on Linux) and reports the TCP ports `LISTEN`ing on
//! loopback or unspecified addresses — the ports a subsequent authorized
//! `tcp.v1` forward could actually reach, since the forward handler always
//! dials 127.0.0.1 inside this workspace. Reserved agent service ports
//! (1..=8, spec 13 port plan) never appear. Linux reads `/proc/net/tcp{,6}`;
//! Windows reads `Get-NetTCPConnection`; macOS reads `netstat`. Nothing is
//! inferred: a platform without a reliable socket-table source, or a failed
//! scan, produces no report, and the control plane reads that as *no data*
//! rather than an empty live set. `stop` class.

#[cfg(any(target_os = "windows", target_os = "macos", test))]
use std::net::IpAddr;
use std::sync::Arc;

#[cfg(any(target_os = "windows", target_os = "macos"))]
use std::process::Command;

use libredev_agent_api::ListeningPortsRequest;
use tokio::sync::watch;
use tokio::time::Duration;

use crate::api::AgentApi;

/// Scan cadence. The server-side read marks snapshots older than roughly
/// three of these intervals as `stale`.
const SCAN_INTERVAL: Duration = Duration::from_secs(10);
/// Re-send an unchanged snapshot at least this often, so the server's
/// staleness window tracks agent liveness, not list churn.
const REFRESH_AFTER: Duration = Duration::from_secs(60);
/// Lowest reportable port: 1..=8 are reserved agent-internal services
/// (same floor as the local API and the grant scope).
pub const MIN_REPORTED_PORT: u16 = 9;
/// Proc files scanned; the IPv6 table is absent on kernels without IPv6.
#[cfg(target_os = "linux")]
const PROC_FILES: [(&str, bool); 2] = [("/proc/net/tcp", false), ("/proc/net/tcp6", true)];

/// What one scan pass could learn about the host's TCP listeners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanOutcome {
    /// This platform has no usable socket-table source to scan: no report is
    /// ever produced, honestly distinguishing "cannot observe" from
    /// "observed nothing".
    Unsupported,
    /// The platform should have the tables but a read/parse pass failed.
    Failed(String),
    /// Deduplicated, sorted, forwardable ports the tables showed `LISTEN`ing
    /// on loopback or unspecified addresses.
    Ports(Vec<u16>),
}

/// Read the platform's TCP listener tables. Synchronous on purpose: Linux
/// reads small pseudo-files, while Windows/macOS use their socket-table
/// commands; the reporter task owns the blocking scan pass.
#[must_use]
pub fn scan_loopback_tcp_ports() -> ScanOutcome {
    #[cfg(target_os = "linux")]
    {
        let mut ports = Vec::new();
        let mut missing = 0_usize;
        let mut failures: Vec<String> = Vec::new();
        for (path, v6) in PROC_FILES {
            match std::fs::read_to_string(path) {
                Ok(text) => ports.extend(parse_proc_net_tcp(&text, v6)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => missing += 1,
                Err(error) => failures.push(format!("{path}: {error}")),
            }
        }
        if !failures.is_empty() {
            return ScanOutcome::Failed(failures.join("; "));
        }
        if missing == PROC_FILES.len() {
            return ScanOutcome::Unsupported;
        }
        ports.sort_unstable();
        ports.dedup();
        ScanOutcome::Ports(ports)
    }
    #[cfg(target_os = "windows")]
    {
        scan_windows_listeners()
    }
    #[cfg(target_os = "macos")]
    {
        scan_macos_listeners()
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        ScanOutcome::Unsupported
    }
}

/// Whether an IP address is one the agent's loopback forward can reach.
/// IPv4-mapped IPv6 addresses are judged by their embedded IPv4 address.
#[cfg(any(target_os = "windows", target_os = "macos", test))]
fn forwardable_ip(address: &str) -> bool {
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    match address {
        IpAddr::V4(address) => address.is_unspecified() || address.is_loopback(),
        IpAddr::V6(address) => {
            address.is_unspecified()
                || address.is_loopback()
                || address
                    .to_ipv4_mapped()
                    .is_some_and(|mapped| mapped.is_unspecified() || mapped.is_loopback())
        }
    }
}

/// Parse the JSON emitted by the Windows PowerShell listener query. The
/// command wraps the result in an array so an empty result is distinguishable
/// from a missing/failed command. Unknown addresses are errors, not silently
/// omitted listeners.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, serde::Deserialize)]
struct WindowsListener {
    #[serde(rename = "LocalAddress")]
    local_address: String,
    #[serde(rename = "LocalPort")]
    local_port: u16,
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_listeners(text: &str) -> Result<Vec<u16>, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("PowerShell returned no JSON listener array".to_owned());
    }
    let listeners: Vec<WindowsListener> = serde_json::from_str(text)
        .map_err(|error| format!("invalid Get-NetTCPConnection JSON: {error}"))?;
    let mut ports = Vec::new();
    for listener in listeners {
        if listener.local_port < MIN_REPORTED_PORT {
            continue;
        }
        if !forwardable_ip(&listener.local_address) {
            if listener.local_address.parse::<IpAddr>().is_err() {
                return Err(format!(
                    "unrecognized Windows listener address {:?}",
                    listener.local_address
                ));
            }
            continue;
        }
        ports.push(listener.local_port);
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

/// Parse macOS `netstat -an -p tcp` output. The header is required: an
/// empty or unrecognized command response must never become a fabricated
/// empty listener set. Listening rows with malformed endpoints are errors.
#[cfg(any(target_os = "macos", test))]
fn parse_macos_listeners(text: &str) -> Result<Vec<u16>, String> {
    let has_table_header = text
        .lines()
        .any(|line| line.contains("Local Address") && line.contains("Foreign Address"));
    if !has_table_header {
        return Err("unrecognized macOS netstat output".to_owned());
    }
    let mut ports = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 6 || !fields[0].starts_with("tcp") {
            continue;
        }
        if fields[5] != "LISTEN" {
            continue;
        }
        let local = fields[3];
        let (address, port) = local
            .rsplit_once('.')
            .ok_or_else(|| format!("malformed macOS listener endpoint {local:?}"))?;
        let port = port
            .parse::<u16>()
            .map_err(|_| format!("malformed macOS listener port in {local:?}"))?;
        if port < MIN_REPORTED_PORT {
            continue;
        }
        let address = address.trim_start_matches('[').trim_end_matches(']');
        if address == "*" || forwardable_ip(address) {
            ports.push(port);
        } else if address.parse::<IpAddr>().is_err() {
            return Err(format!("unrecognized macOS listener address {address:?}"));
        }
    }
    ports.sort_unstable();
    ports.dedup();
    Ok(ports)
}

#[cfg(target_os = "windows")]
fn scan_windows_listeners() -> ScanOutcome {
    // Get-NetTCPConnection is the Windows socket-table API, not a process
    // probe: it cannot invent listeners and needs no mesh/grant access.
    let script = "$listeners = @(Get-NetTCPConnection -AddressFamily IPv4,IPv6 -State Listen | Select-Object LocalAddress,LocalPort); ConvertTo-Json -InputObject $listeners -Compress";
    match Command::new("powershell.exe")
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            script,
        ])
        .output()
    {
        Ok(output) if output.status.success() => {
            match parse_windows_listeners(&String::from_utf8_lossy(&output.stdout)) {
                Ok(ports) => ScanOutcome::Ports(ports),
                Err(error) => ScanOutcome::Failed(error),
            }
        }
        Ok(output) => ScanOutcome::Failed(format!(
            "Get-NetTCPConnection failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ScanOutcome::Unsupported,
        Err(error) => ScanOutcome::Failed(format!("could not run PowerShell: {error}")),
    }
}

#[cfg(target_os = "macos")]
fn scan_macos_listeners() -> ScanOutcome {
    match Command::new("netstat").args(["-an", "-p", "tcp"]).output() {
        Ok(output) if output.status.success() => {
            match parse_macos_listeners(&String::from_utf8_lossy(&output.stdout)) {
                Ok(ports) => ScanOutcome::Ports(ports),
                Err(error) => ScanOutcome::Failed(error),
            }
        }
        Ok(output) => ScanOutcome::Failed(format!(
            "netstat failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => ScanOutcome::Unsupported,
        Err(error) => ScanOutcome::Failed(format!("could not run netstat: {error}")),
    }
}

/// Parse one `/proc/net/tcp{,6}` body into forwardable LISTEN ports. The
/// kernel prints addresses as host-order hex groups (`ADDR:PORT`, state in
/// field 3, `0A` = `TCP_LISTEN`). Malformed lines are skipped rather than
/// poisoning the whole scan; unparseable-but-plausible kernels should not
/// silence every other listener.
fn parse_proc_net_tcp(text: &str, v6: bool) -> impl Iterator<Item = u16> + '_ {
    text.lines().skip(1).filter_map(move |line| {
        let mut fields = line.split_whitespace();
        // Field 0 is the table index.
        let _index = fields.next()?;
        let local = fields.next()?;
        let state = fields.nth(1)?;
        if state != "0A" {
            return None;
        }
        let (address, port) = local.rsplit_once(':')?;
        let port = u16::from_str_radix(port, 16).ok()?;
        if port < MIN_REPORTED_PORT {
            return None;
        }
        if !is_forwardable_address(address, v6) {
            return None;
        }
        Some(port)
    })
}

/// True when a printed proc address is loopback or unspecified (or an
/// IPv4-mapped address whose inner v4 is one of those) — the addresses a
/// forward dialed on 127.0.0.1 can reach.
fn is_forwardable_address(hex: &str, v6: bool) -> bool {
    let Some(bytes) = parse_proc_address(hex, v6) else {
        return false;
    };
    if v6 && bytes.len() == 16 {
        if bytes.iter().all(|byte| *byte == 0) {
            return true; // ::
        }
        if bytes[..15].iter().all(|byte| *byte == 0) && bytes[15] == 1 {
            return true; // ::1
        }
        if bytes[..10].iter().all(|byte| *byte == 0) && bytes[10] == 0xff && bytes[11] == 0xff {
            // IPv4-mapped: judge by the embedded v4 address.
            return is_loopback_v4(&bytes[12..16]);
        }
        return false;
    }
    bytes.len() == 4 && (bytes[0] == 0 || is_loopback_v4(&bytes))
}

fn is_loopback_v4(bytes: &[u8]) -> bool {
    bytes.first().is_some_and(|first| *first == 127)
}

/// Decode a printed proc address (four little-endian 32-bit hex groups)
/// into network byte order.
fn parse_proc_address(hex: &str, v6: bool) -> Option<Vec<u8>> {
    let expected_groups = if v6 { 4 } else { 1 };
    if hex.len() != 8 * expected_groups {
        return None;
    }
    let mut bytes = Vec::with_capacity(4 * expected_groups);
    for group in 0..expected_groups {
        let word = u32::from_str_radix(&hex[group * 8..(group + 1) * 8], 16).ok()?;
        bytes.extend_from_slice(&word.to_ne_bytes());
    }
    Some(bytes)
}

/// Reporter state machine: report on first observation and on change, and
/// refresh quiet snapshots before the server marks them stale.
#[derive(Debug, Default)]
struct ReportCycle {
    last_reported: Option<Vec<u16>>,
    last_reported_at: Option<tokio::time::Instant>,
}

impl ReportCycle {
    fn needs_report(&self, ports: &[u16], now: tokio::time::Instant) -> bool {
        match (&self.last_reported, self.last_reported_at) {
            (Some(previous), Some(at)) => {
                previous.as_slice() != ports || now.duration_since(at) >= REFRESH_AFTER
            }
            _ => true,
        }
    }

    fn record_success(&mut self, ports: &[u16], now: tokio::time::Instant) {
        self.last_reported = Some(ports.to_vec());
        self.last_reported_at = Some(now);
    }

    /// A failed send must make the *next* tick retry even an unchanged list.
    fn record_failure(&mut self) {
        self.last_reported_at = None;
    }
}

/// Scan-and-report loop. Ends when `stop` fires, the epoch's stop sender
/// drops, or the platform proves it can never observe listeners. Every
/// transient failure degrades to a debug log: the Ports surface reads
/// missing reports as no data, never as a fabricated list.
pub async fn run(api: Arc<dyn AgentApi>, mut stop: watch::Receiver<bool>) {
    let mut cycle = ReportCycle::default();
    let mut ticker = tokio::time::interval(SCAN_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow_and_update() {
                    return;
                }
            }
            _ = ticker.tick() => {}
        }
        match scan_loopback_tcp_ports() {
            ScanOutcome::Unsupported => {
                tracing::debug!("no TCP listener table on this platform; reporting none");
                return;
            }
            ScanOutcome::Failed(error) => {
                tracing::debug!(%error, "TCP listener scan failed; keeping the last report");
            }
            ScanOutcome::Ports(ports) => {
                let now = tokio::time::Instant::now();
                if !cycle.needs_report(&ports, now) {
                    continue;
                }
                let request = ListeningPortsRequest {
                    ports: ports.clone(),
                };
                match api.listening_ports(request).await {
                    Ok(_) => cycle.record_success(&ports, now),
                    Err(error) => {
                        tracing::debug!(%error, "listening-ports report failed; will retry");
                        cycle.record_failure();
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Header line exactly as the kernel prints it (fields matter, not case).
    const V4_HEADER: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";
    const V6_HEADER: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode";

    #[test]
    fn v4_table_keeps_loopback_and_wildcard_listeners() {
        let text = [
            V4_HEADER,
            // 0100007F = 127.0.0.1 (host-order little-endian groups), port 1F90 = 8080.
            "   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 one",
            // 00000000 = 0.0.0.0 wildcard, port 0016 = 22.
            "   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 2 two",
            // Routable address: not forwardable through the agent loopback.
            "   2: 0500A8C0:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 3 three",
            // 127.0.0.1 but reserved service port.
            "   3: 0100007F:0004 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4 four",
            // Same port as row 0 (dedupe check) and an ESTABLISHED row.
            "   4: 0100007F:1F90 0100007F:C000 0A 00000000:00000000 00:00000000 00000000  1000        0 5 five",
            "   5: 0100007F:1F91 0100007F:C001 01 00000000:00000000 00:00000000 00000000  1000        0 6 six",
            // Garbage rows must not kill the scan.
            "   6: notanaddress:1F90 00000000:0000 0A 0 0 00:00000000 0 0 7 seven",
            "   7: 0100007F",
        ]
        .join("\n");
        // Raw parse keeps table row order; sort/dedupe is the scan's job.
        let ports: Vec<u16> = parse_proc_net_tcp(&text, false).collect();
        assert_eq!(ports, vec![8080, 22, 8080]);
    }

    #[test]
    fn v6_table_recognises_loopback_wildcard_and_mapped_forms() {
        // The kernel prints each 4-byte network-order group as a host-order
        // (little-endian on x86) hex word, exactly like the v4 table.
        let zeros = "0".repeat(32);
        let loopback = format!("{}01000000", "0".repeat(24)); // ::1
        let mapped_loopback = format!("{}ffff00000100007f", "0".repeat(16)); // ::ffff:127.0.0.1
        let mapped_routable = format!("{}ffff00000500a8c0", "0".repeat(16)); // ::ffff:192.168.0.5
        let routable = "10000000000000000000000000000020".to_owned();
        let text = [
            V6_HEADER,
            &format!("   0: {loopback}:1F90 {zeros}:0000 0A 0 0 00:00000000 0 0 1 a"),
            &format!("   1: {zeros}:0050 {zeros}:0000 0A 0 0 00:00000000 0 0 2 b"),
            &format!("   2: {mapped_loopback}:270F {zeros}:0000 0A 0 0 00:00000000 0 0 3 c"),
            &format!("   3: {mapped_routable}:2710 {zeros}:0000 0A 0 0 00:00000000 0 0 4 d"),
            &format!("   4: {routable}:1234 {zeros}:0000 0A 0 0 00:00000000 0 0 5 e"),
        ]
        .join("\n");
        let ports: Vec<u16> = parse_proc_net_tcp(&text, true).collect();
        assert_eq!(ports, vec![8080, 80, 9999]);
    }

    #[test]
    fn addresses_decode_to_network_order() {
        assert_eq!(
            parse_proc_address("0100007F", false).expect("v4"),
            vec![127, 0, 0, 1]
        );
        assert_eq!(parse_proc_address("0100007", false), None);
        assert_eq!(parse_proc_address("zz00007F", false), None);
        assert!(is_forwardable_address("0100007F", false));
        assert!(is_forwardable_address("00000000", false));
        assert!(!is_forwardable_address("0500A8C0", false));
    }

    #[test]
    fn windows_socket_table_parser_keeps_only_forwardable_listeners() {
        let text = r#"[
            {"LocalAddress":"127.0.0.1","LocalPort":8080},
            {"LocalAddress":"0.0.0.0","LocalPort":9000},
            {"LocalAddress":"::1","LocalPort":9000},
            {"LocalAddress":"::","LocalPort":9001},
            {"LocalAddress":"::ffff:127.0.0.1","LocalPort":9002},
            {"LocalAddress":"192.168.1.20","LocalPort":9003},
            {"LocalAddress":"127.0.0.1","LocalPort":8}
        ]"#;
        assert_eq!(
            parse_windows_listeners(text).expect("Windows socket table"),
            vec![8080, 9000, 9001, 9002]
        );
        assert_eq!(
            parse_windows_listeners("[]").expect("empty table"),
            Vec::<u16>::new()
        );
        assert!(
            parse_windows_listeners("").is_err(),
            "no output is not an empty scan"
        );
        assert!(
            parse_windows_listeners(r#"[{"LocalAddress":"not-an-ip","LocalPort":8080}]"#).is_err()
        );
    }

    #[test]
    fn macos_netstat_parser_keeps_loopback_and_wildcard_listeners() {
        let text = [
            "Active Internet connections (including servers)",
            "Proto Recv-Q Send-Q Local Address          Foreign Address        (state)",
            "tcp4       0      0  127.0.0.1.8080         *.*                    LISTEN",
            "tcp4       0      0  0.0.0.0.9000           *.*                    LISTEN",
            "tcp6       0      0  ::1.9001               *.*                    LISTEN",
            "tcp6       0      0  ::.9002                *.*                    LISTEN",
            "tcp4       0      0  192.168.1.20.9003      *.*                    LISTEN",
            "tcp4       0      0  127.0.0.1.8            *.*                    LISTEN",
            "tcp4       0      0  127.0.0.1.8080         127.0.0.1.5000         ESTABLISHED",
        ]
        .join("\n");
        assert_eq!(
            parse_macos_listeners(&text).expect("macOS socket table"),
            vec![8080, 9000, 9001, 9002]
        );
        let header_only = "Active Internet connections\nProto Recv-Q Send-Q Local Address Foreign Address (state)";
        assert_eq!(
            parse_macos_listeners(header_only).expect("no listeners"),
            Vec::<u16>::new()
        );
        assert!(parse_macos_listeners("netstat: bad option").is_err());
    }

    #[test]
    fn report_cycle_wants_first_changed_and_quiet_refreshes() {
        let now = tokio::time::Instant::now();
        let mut cycle = ReportCycle::default();
        assert!(cycle.needs_report(&[8080], now), "first scan must report");
        cycle.record_success(&[8080], now);
        assert!(!cycle.needs_report(&[8080], now), "unchanged stays quiet");
        assert!(
            cycle.needs_report(&[8080, 9000], now),
            "a changed list must report"
        );
        cycle.record_success(&[8080, 9000], now);
        assert!(
            !cycle.needs_report(&[8080, 9000], now + REFRESH_AFTER - Duration::from_secs(1)),
            "quiet lists report on a cadence, not every tick"
        );
        assert!(
            cycle.needs_report(&[8080, 9000], now + REFRESH_AFTER),
            "quiet lists must still refresh the staleness window"
        );
        cycle.record_failure();
        assert!(
            cycle.needs_report(&[8080, 9000], now),
            "a failed send must retry immediately, even unchanged"
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn live_scan_sees_a_real_loopback_listener() {
        // Honest end-to-end check: a bound TCP listener must show up in the
        // scan. Skipped (not faked) where /proc/net/tcp is unavailable.
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            return;
        };
        let port = listener.local_addr().expect("addr").port();
        let outcome = scan_loopback_tcp_ports();
        match outcome {
            ScanOutcome::Ports(ports) => {
                assert!(
                    ports.binary_search(&port).is_ok(),
                    "listener on {port} missing from {ports:?}"
                );
                assert!(
                    ports.iter().all(|port| *port >= MIN_REPORTED_PORT),
                    "reserved ports must never be reported: {ports:?}"
                );
            }
            ScanOutcome::Unsupported => {}
            ScanOutcome::Failed(error) => panic!("live scan failed: {error}"),
        }
    }

    #[tokio::test]
    async fn run_reports_a_scan_and_stops_on_signal() {
        // The loop contract test drives the cycle directly; here we only pin
        // that stop-class cancellation ends the loop on every platform.
        let (stop_tx, stop_rx) = watch::channel(false);
        let api = Arc::new(StopApi);
        let task = tokio::spawn(run(api, stop_rx));
        stop_tx.send(true).expect("stop");
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("loop ends on stop")
            .expect("loop task");
    }

    /// Minimal [`AgentApi`]: only the listening-ports call is reachable from
    /// the loop; everything else is unreachable by construction here.
    struct StopApi;

    #[async_trait::async_trait]
    impl AgentApi for StopApi {
        async fn hello(
            &self,
            _req: libredev_agent_api::HelloRequest,
        ) -> crate::api::Result<libredev_agent_api::HelloResponse> {
            unimplemented!()
        }
        async fn manifest(&self) -> crate::api::Result<libredev_agent_api::Manifest> {
            unimplemented!()
        }
        async fn startup(
            &self,
            _req: libredev_agent_api::StartupRequest,
        ) -> crate::api::Result<libredev_agent_api::Ack> {
            unimplemented!()
        }
        async fn heartbeat(
            &self,
            _req: libredev_agent_api::HeartbeatRequest,
        ) -> crate::api::Result<libredev_agent_api::HeartbeatResponse> {
            unimplemented!()
        }
        async fn lifecycle(
            &self,
            _req: libredev_agent_api::LifecycleRequest,
        ) -> crate::api::Result<libredev_agent_api::LifecycleResponse> {
            unimplemented!()
        }
        async fn log_sources(&self) -> crate::api::Result<libredev_agent_api::LogSourcesResponse> {
            unimplemented!()
        }
        async fn create_log_source(
            &self,
            _source: libredev_agent_api::LogSource,
        ) -> crate::api::Result<libredev_agent_api::LogSource> {
            unimplemented!()
        }
        async fn send_logs(
            &self,
            _source_id: &str,
            _req: libredev_agent_api::LogBatchRequest,
        ) -> crate::api::Result<libredev_agent_api::LogBatchResponse> {
            unimplemented!()
        }
        async fn script_timings(
            &self,
            _req: libredev_agent_api::ScriptTimingsRequest,
        ) -> crate::api::Result<libredev_agent_api::Ack> {
            unimplemented!()
        }
        async fn metadata(
            &self,
            _req: libredev_agent_api::MetadataRequest,
        ) -> crate::api::Result<libredev_agent_api::Ack> {
            unimplemented!()
        }
        async fn app_health(
            &self,
            _req: libredev_agent_api::AppHealthRequest,
        ) -> crate::api::Result<libredev_agent_api::Ack> {
            unimplemented!()
        }
        async fn listening_ports(
            &self,
            _req: libredev_agent_api::ListeningPortsRequest,
        ) -> crate::api::Result<libredev_agent_api::Ack> {
            Ok(libredev_agent_api::Ack::ok())
        }
        async fn stats(
            &self,
            _req: libredev_agent_api::StatsRequest,
        ) -> crate::api::Result<libredev_agent_api::StatsResponse> {
            unimplemented!()
        }
        async fn connections(
            &self,
            _req: libredev_agent_api::ConnectionEventsRequest,
        ) -> crate::api::Result<libredev_agent_api::Ack> {
            unimplemented!()
        }
        async fn secrets_ack(
            &self,
            _req: libredev_agent_api::SecretsAckRequest,
        ) -> crate::api::Result<libredev_agent_api::Ack> {
            unimplemented!()
        }
        async fn close(
            &self,
            _req: libredev_agent_api::CloseRequest,
        ) -> crate::api::Result<libredev_agent_api::Ack> {
            unimplemented!()
        }
    }
}
