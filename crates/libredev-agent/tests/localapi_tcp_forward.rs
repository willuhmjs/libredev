//! Local API unix socket integration coverage (spec 13 tcp-forward).
//! Loopback + unix socket only; polling waits use short intervals with a
//! hard bound, never open-ended sleeps.

#![cfg(unix)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use libredev_agent::localapi::{CLIENT_SESSION_HEADER, FORWARD_PREFIX, LocalApi, SOCKET_NAME};
use libredev_agent_api::ConnectionEvent;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;

/// State dirs live under /tmp so `<dir>/agent.sock` stays inside the
/// 104-byte macOS `sun_path` budget.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = Uuid::now_v7().simple().to_string();
        let path = PathBuf::from("/tmp").join(format!("ldv-{tag}-{}", &id[..8]));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn socket(&self) -> PathBuf {
        self.0.join(SOCKET_NAME)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn wait_until(what: &str, mut condition: impl FnMut() -> bool) {
    for _ in 0..500 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached within 5s: {what}");
}

/// One served instance: run task, stop handle, and captured conn events.
struct Served {
    dir: TempDir,
    stop_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
    events: Arc<Mutex<Vec<ConnectionEvent>>>,
}

impl Served {
    async fn start(tag: &str) -> Self {
        let dir = TempDir::new(tag);
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let api = Arc::new(LocalApi::new(&dir.0).with_connection_event_hook(Arc::new(
            move |event| captured.lock().unwrap().push(event),
        )));
        let (stop_tx, stop_rx) = watch::channel(false);
        let handle = tokio::spawn(api.run(stop_rx));
        let socket = dir.socket();
        wait_until("socket bound", || socket.exists()).await;
        Self {
            dir,
            stop_tx,
            handle,
            events,
        }
    }

    async fn request(&self, raw: &str) -> String {
        let mut stream = UnixStream::connect(self.dir.socket()).await.unwrap();
        stream.write_all(raw.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.unwrap();
        String::from_utf8(response).expect("responses are utf-8")
    }

    fn events(&self) -> Vec<ConnectionEvent> {
        self.events.lock().unwrap().clone()
    }

    async fn shutdown(self) {
        self.stop_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(2), self.handle)
            .await
            .expect("serve loop ends on stop")
            .expect("serve loop does not panic");
        assert!(
            !self.dir.socket().exists(),
            "stop must remove the socket file"
        );
    }
}

fn upgrade_request(port: u16, headers: &[(&str, &str)]) -> String {
    use std::fmt::Write as _;
    let mut raw = format!("GET {FORWARD_PREFIX}{port} HTTP/1.1\r\n");
    for (name, value) in headers {
        let _ = write!(raw, "{name}: {value}\r\n");
    }
    raw.push_str("\r\n");
    raw
}

fn valid_upgrade(port: u16) -> String {
    upgrade_request(
        port,
        &[
            ("Connection", "upgrade"),
            ("Upgrade", "tcp"),
            (CLIENT_SESSION_HEADER, "sess-7"),
        ],
    )
}

/// Spawns a localhost echo listener and returns its port.
async fn echo_listener() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut reader, mut writer) = socket.into_split();
                let mut buffer = [0u8; 1024];
                loop {
                    match reader.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if writer.write_all(&buffer[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    port
}

/// Reads the client-side response head (up to CRLF CRLF) from a stream
/// that has just been upgraded.
async fn read_response_head(stream: &mut UnixStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if stream.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).expect("head is utf-8")
}

#[tokio::test]
async fn hello_unknown_route_and_method_are_routed() {
    let served = Served::start("tcpfwd-route").await;
    let hello = served.request("GET / HTTP/1.1\r\n\r\n").await;
    assert!(hello.starts_with("HTTP/1.1 200 OK\r\n"), "{hello}");
    assert!(hello.contains("libredev-agent"));

    let missing = served.request("GET /api/v0/nope HTTP/1.1\r\n\r\n").await;
    assert!(missing.starts_with("HTTP/1.1 404"), "{missing}");

    let posted = served
        .request("POST /api/v0/tcp/4321 HTTP/1.1\r\n\r\n")
        .await;
    assert!(posted.starts_with("HTTP/1.1 405"), "{posted}");
    served.shutdown().await;
}

#[tokio::test]
async fn reserved_ports_and_invalid_upgrades_are_refused() {
    let served = Served::start("tcpfwd-policy").await;

    let reserved = served.request(&valid_upgrade(8)).await;
    assert!(reserved.starts_with("HTTP/1.1 400"), "{reserved}");
    assert!(reserved.contains("reserved"), "{reserved}");

    let malformed = served
        .request(&valid_upgrade(0).replace("/tcp/0", "/tcp/notaport"))
        .await;
    assert!(malformed.starts_with("HTTP/1.1 400"), "{malformed}");

    // Policy refusals happen before any dial: no listener exists on 4321
    // and the responses must not be the 502 of a failed connect.
    let no_upgrade = served
        .request("GET /api/v0/tcp/4321 HTTP/1.1\r\n\r\n")
        .await;
    assert!(no_upgrade.starts_with("HTTP/1.1 400"), "{no_upgrade}");

    let wrong_upgrade = served
        .request(&upgrade_request(
            4321,
            &[
                ("Connection", "upgrade"),
                ("Upgrade", "websocket"),
                (CLIENT_SESSION_HEADER, "sess-7"),
            ],
        ))
        .await;
    assert!(wrong_upgrade.starts_with("HTTP/1.1 400"), "{wrong_upgrade}");

    let no_session = served
        .request(&upgrade_request(
            4321,
            &[("Connection", "upgrade"), ("Upgrade", "tcp")],
        ))
        .await;
    assert!(no_session.starts_with("HTTP/1.1 400"), "{no_session}");
    assert!(no_session.contains("Session-Id"), "{no_session}");
    served.shutdown().await;
}

#[tokio::test]
async fn tcp_upgrade_proxies_bidirectional_bytes() {
    let served = Served::start("tcpfwd-echo").await;
    let port = echo_listener().await;

    let mut stream = UnixStream::connect(served.dir.socket()).await.unwrap();
    stream
        .write_all(valid_upgrade(port).as_bytes())
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let head = read_response_head(&mut stream).await;
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{head}"
    );
    assert!(head.contains("Connection: Upgrade\r\n"), "{head}");
    assert!(head.contains("Upgrade: tcp\r\n"), "{head}");

    stream.write_all(b"tunnel-ping").await.unwrap();
    let mut echoed = [0u8; 11];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"tunnel-ping");

    drop(stream);
    served.shutdown().await;
}

#[tokio::test]
async fn forward_lifecycle_reports_connection_events() {
    let served = Served::start("tcpfwd-events").await;
    let port = echo_listener().await;

    let mut stream = UnixStream::connect(served.dir.socket()).await.unwrap();
    stream
        .write_all(valid_upgrade(port).as_bytes())
        .await
        .unwrap();
    stream.flush().await.unwrap();
    read_response_head(&mut stream).await;
    stream.write_all(b"payload!").await.unwrap();
    let mut echoed = [0u8; 8];
    stream.read_exact(&mut echoed).await.unwrap();
    drop(stream);

    wait_until("disconnect event reported", || {
        served
            .events()
            .iter()
            .any(|event| event.action == "disconnect")
    })
    .await;
    let events = served.events();
    let connect = events
        .iter()
        .find(|event| event.action == "connect")
        .expect("connect event");
    // Canonical method vocabulary (2A): `tcp` is not and never was a
    // `connection_logs` method; port forwards land as `port_forwarding`.
    assert_eq!(connect.method, "port_forwarding");
    assert_eq!(connect.status_code, 101);
    assert_eq!(connect.client_session_id, "sess-7");
    // Destination (2D): the forward target travels as the reported
    // app_name and persists server-side as the destination column.
    assert_eq!(connect.app_name, format!("127.0.0.1:{port}"));
    let disconnect = events
        .iter()
        .find(|event| event.action == "disconnect")
        .expect("disconnect event");
    // One connection id names the whole forward (2A): close reuses the
    // connect id so replays cannot duplicate rows.
    assert_eq!(disconnect.id, connect.id, "one id per forward");
    assert_eq!(disconnect.method, "port_forwarding");
    assert_eq!(disconnect.app_name, format!("127.0.0.1:{port}"));
    assert_eq!(disconnect.rx_bytes, Some(8));
    assert_eq!(disconnect.tx_bytes, Some(8));
    assert_eq!(
        events
            .iter()
            .filter(|event| event.action == "disconnect")
            .count(),
        1,
        "exactly one close per forward"
    );
    served.shutdown().await;
}

#[tokio::test]
async fn unreachable_forward_target_answers_bad_gateway() {
    let served = Served::start("tcpfwd-502").await;
    // Bind then drop to learn a port with no listener.
    let port = {
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        probe.local_addr().unwrap().port()
    };
    let response = served.request(&valid_upgrade(port)).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");

    // A failed dial must not leave an audit row open: its connect (502)
    // and single close share one connection id.
    wait_until("failed-connect close reported", || {
        served.events().iter().filter(|e| e.action == "connect").count() == 1
            && served
                .events()
                .iter()
                .any(|event| event.action == "disconnect")
    })
    .await;
    let events = served.events();
    let connect = events
        .iter()
        .find(|event| event.action == "connect")
        .expect("connect event for the failed dial");
    assert_eq!(connect.method, "port_forwarding");
    assert_eq!(connect.status_code, 502);
    assert!(connect.reason.is_some(), "502 carries the dial error");
    let disconnect = events
        .iter()
        .find(|event| event.action == "disconnect")
        .expect("failed dial closes its row");
    assert_eq!(disconnect.id, connect.id);
    assert_eq!(disconnect.status_code, 502);
    assert_eq!(events.len(), 2, "paired events, nothing else");
    served.shutdown().await;
}
