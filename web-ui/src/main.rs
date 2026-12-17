//! Unprivileged frontend server. Listens only on loopback and actual LAN IPs.
//! It also forwards the notification port to ntfy on loopback, so that ntfy
//! needs no network access and is reachable only from LAN addresses.

#[cfg(feature = "server")]
use axum::extract::ConnectInfo;
#[cfg(feature = "server")]
use axum::{
    Router,
    body::Body,
    extract::Request,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{any, get},
};
#[cfg(feature = "server")]
use http_body_util::BodyExt;
#[cfg(feature = "server")]
use hyper_util::rt::TokioIo;
#[cfg(feature = "server")]
use keystone_core::api::CLIENT_IP_HEADER;
#[cfg(feature = "server")]
use keystone_core::live::LIVE_PATH;
#[cfg(feature = "server")]
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
#[cfg(feature = "server")]
use tokio::{
    net::{TcpListener, TcpStream, UnixStream},
    sync::Semaphore,
    task::JoinHandle,
    time::{self, Duration},
};
#[cfg(feature = "server")]
use tower_http::services::{ServeDir, ServeFile};
#[cfg(feature = "server")]
use tower_http::set_header::SetResponseHeaderLayer;
#[cfg(feature = "server")]
use tracing::{error, info, warn};

#[cfg(feature = "server")]
const DAEMON_SOCKET: &str = "/run/keystone/keystone.sock";
#[cfg(feature = "server")]
const HTTP_PORT: u16 = 8080;
#[cfg(feature = "server")]
const NOTIFICATIONS_PORT: u16 = keystone_core::notifications::NOTIFICATIONS_PORT;
/// Subscriptions stay open, so this bounds what a LAN client can hold.
#[cfg(feature = "server")]
const MAX_NOTIFICATION_CONNECTIONS: usize = 256;

/// The sockets the web service should be listening on.
#[cfg(feature = "server")]
struct Bindings {
    http: HashSet<SocketAddr>,
    notifications: HashSet<SocketAddr>,
}

#[cfg(feature = "server")]
#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "keystone_web_ui=info,tower_http=info".into()),
        )
        .init();

    let exe_path = std::env::current_exe()?;
    let exe_dir = exe_path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("No executable directory"))?;
    let dist_dir = std::env::var("KEYSTONE_DIST_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| exe_dir.join("dist"));

    let app = build_router(&dist_dir);

    // Never bind a wildcard socket, not even temporarily. Reconcile numeric
    // addresses so DHCP renewals, interface role changes and configured VLANs
    // are reflected without restarting the web process.
    let mut listeners: HashMap<SocketAddr, JoinHandle<()>> = HashMap::new();
    let mut notification_listeners: HashMap<SocketAddr, JoinHandle<()>> = HashMap::new();
    let notification_slots = Arc::new(Semaphore::new(MAX_NOTIFICATION_CONNECTIONS));
    let mut interval = time::interval(Duration::from_secs(5));
    loop {
        interval.tick().await;
        let desired = match fetch_lan_bindings().await {
            Ok(bindings) => bindings,
            Err(e) => {
                warn!("Cannot refresh LAN bindings: {e}");
                // Fail closed on role-discovery failures. Keep loopback usable.
                Bindings {
                    http: loopback_addresses(),
                    notifications: HashSet::new(),
                }
            }
        };

        unbind_unwanted(&mut listeners, &desired.http);
        unbind_unwanted(&mut notification_listeners, &desired.notifications);
        for address in desired.http {
            if listeners.contains_key(&address) {
                continue;
            }
            match TcpListener::bind(address).await {
                Ok(listener) => {
                    let router = app.clone();
                    let handle = tokio::spawn(async move {
                        let service = router.into_make_service_with_connect_info::<SocketAddr>();
                        if let Err(err) = axum::serve(listener, service).await {
                            error!("HTTP server on {address} exited: {err}");
                        }
                    });
                    listeners.insert(address, handle);
                    info!("Serving Keystone on {address}");
                }
                Err(e) => warn!("Unable to bind {address}: {e}"),
            }
        }
        for address in desired.notifications {
            if notification_listeners.contains_key(&address) {
                continue;
            }
            match TcpListener::bind(address).await {
                Ok(listener) => {
                    let slots = Arc::clone(&notification_slots);
                    let target =
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), NOTIFICATIONS_PORT);
                    let handle = tokio::spawn(forward_connections(listener, target, slots));
                    notification_listeners.insert(address, handle);
                    info!("Forwarding notifications on {address}");
                }
                Err(e) => warn!("Unable to bind {address}: {e}"),
            }
        }
    }
}

#[cfg(feature = "server")]
fn unbind_unwanted(
    listeners: &mut HashMap<SocketAddr, JoinHandle<()>>,
    desired: &HashSet<SocketAddr>,
) {
    listeners.retain(|address, handle| {
        let wanted = desired.contains(address);
        if !wanted {
            handle.abort();
            info!("Unbound listener {address}");
        }
        wanted
    });
}

/// Pass each connection on `listener` to `target` until either side closes. It
/// copies bytes rather than parsing HTTP, because subscriptions are WebSockets
/// and long-lived streams. ntfy decides what a client may do.
#[cfg(feature = "server")]
async fn forward_connections(listener: TcpListener, target: SocketAddr, slots: Arc<Semaphore>) {
    loop {
        let mut client = match listener.accept().await {
            Ok((client, _)) => client,
            Err(e) => {
                warn!("Notification listener failed to accept: {e}");
                time::sleep(Duration::from_secs(1)).await;
                continue;
            }
        };
        // Refusing is better than letting one client starve the others of
        // file descriptors. The client reconnects later.
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            warn!("Too many notification connections; refusing one");
            continue;
        };
        tokio::spawn(async move {
            let _slot = slot;
            // A failed connect means ntfy is stopped or restarting. Closing
            // the client's connection makes it retry.
            if let Ok(mut server) = TcpStream::connect(target).await {
                let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
            }
        });
    }
}

/// Serve real assets normally, but return the SPA entry point for client-side
/// routes such as /interfaces/enp3s0. The API and health routes take priority.
/// Headers added to every response. The admin page must never be framed by
/// another page (clickjacking), browsers must not guess content types, and
/// router URLs must not leak to the sites that LAN links lead to.
#[cfg(feature = "server")]
const SECURITY_HEADERS: &[(&str, &str)] = &[
    ("x-frame-options", "DENY"),
    ("content-security-policy", "frame-ancestors 'none'"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
];

#[cfg(feature = "server")]
fn build_router(dist_dir: &std::path::Path) -> Router {
    let mut router = Router::new()
        .route("/api/{*path}", any(proxy_to_daemon))
        .route("/health", get(health_check))
        .fallback_service(
            ServeDir::new(dist_dir).fallback(ServeFile::new(dist_dir.join("index.html"))),
        );
    for (name, value) in SECURITY_HEADERS {
        router = router.layer(SetResponseHeaderLayer::if_not_present(
            axum::http::HeaderName::from_static(name),
            axum::http::HeaderValue::from_static(value),
        ));
    }
    router
}

#[cfg(feature = "server")]
fn loopback_addresses() -> HashSet<SocketAddr> {
    [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), HTTP_PORT),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), HTTP_PORT),
    ]
    .into_iter()
    .collect()
}

#[cfg(feature = "server")]
fn addresses_to_bind(addrs: &[String]) -> HashSet<SocketAddr> {
    let mut result = loopback_addresses();
    result.extend(lan_sockets(addrs, HTTP_PORT));
    result
}

/// Sockets for the notification port. No loopback: ntfy itself is listening
/// there on the same port, and nothing local needs the forwarder.
#[cfg(feature = "server")]
fn notification_addresses_to_bind(addrs: &[String], enabled: bool) -> HashSet<SocketAddr> {
    if enabled {
        lan_sockets(addrs, NOTIFICATIONS_PORT).collect()
    } else {
        HashSet::new()
    }
}

#[cfg(feature = "server")]
fn lan_sockets(addrs: &[String], port: u16) -> impl Iterator<Item = SocketAddr> + '_ {
    addrs.iter().filter_map(move |candidate| {
        let ip = candidate.parse::<IpAddr>().ok()?;
        // Never permit wildcard/multicast or unscoped link-local sockets.
        let unsuitable = ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local());
        (!unsuitable).then_some(SocketAddr::new(ip, port))
    })
}

#[cfg(feature = "server")]
async fn fetch_lan_bindings() -> anyhow::Result<Bindings> {
    let stream = UnixStream::connect(DAEMON_SOCKET).await?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io).await?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            error!("Daemon connection error: {e}");
        }
    });

    let req = Request::builder()
        .uri("/lan-bind-addresses")
        .header("Host", "localhost")
        .body(Body::empty())?;
    let response = sender.send_request(req).await?;
    if !response.status().is_success() {
        anyhow::bail!("Daemon LAN query failed: {}", response.status());
    }
    let body = response.into_body().collect().await?.to_bytes();
    let payload: keystone_core::LanBindAddressesResponse = serde_json::from_slice(&body)?;
    Ok(Bindings {
        http: addresses_to_bind(&payload.addresses),
        notifications: notification_addresses_to_bind(
            &payload.addresses,
            payload.notifications_enabled,
        ),
    })
}

#[cfg(feature = "server")]
async fn health_check() -> impl IntoResponse {
    axum::Json(serde_json::json!({"status":"healthy", "service":"keystone-web-ui"}))
}

/// The browser's address. A request from loopback is usually Caddy proxying
/// for a browser, so the last `X-Forwarded-For` hop, which Caddy itself
/// appended, names the browser. Elsewhere the peer is the browser itself.
#[cfg(feature = "server")]
fn client_ip(peer: SocketAddr, headers: &axum::http::HeaderMap) -> IpAddr {
    let peer = peer.ip();
    if !peer.to_canonical().is_loopback() {
        return peer;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .next_back()
        .and_then(|hop| hop.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer)
}

#[cfg(feature = "server")]
async fn proxy_to_daemon(req: Request) -> Result<Response, StatusCode> {
    forward_to_daemon(std::path::Path::new(DAEMON_SOCKET), req).await
}

/// Whether a request asks to switch to the WebSocket protocol.
#[cfg(feature = "server")]
fn wants_websocket(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get(axum::http::header::UPGRADE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
}

/// Send `req` to the daemon listening on `socket` and return its response.
/// A WebSocket upgrade to the live-updates path is passed through: once the
/// daemon switches protocols, bytes are copied both ways until either side
/// closes. Other upgrades are not forwarded.
#[cfg(feature = "server")]
async fn forward_to_daemon(
    socket: &std::path::Path,
    mut req: Request,
) -> Result<Response, StatusCode> {
    // Keep the query string: several daemon endpoints require it.
    let uri = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let path = uri.strip_prefix("/api").unwrap_or(uri).to_string();

    let upgrade = if wants_websocket(req.headers()) {
        if req.uri().path().strip_prefix("/api") != Some(LIVE_PATH) {
            return Err(StatusCode::NOT_FOUND);
        }
        Some(hyper::upgrade::on(&mut req))
    } else {
        None
    };

    let stream = UnixStream::connect(socket).await.map_err(|e| {
        error!("Failed to connect to daemon socket: {e}");
        StatusCode::BAD_GATEWAY
    })?;
    let io = TokioIo::new(stream);
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    tokio::spawn(async move {
        if let Err(e) = conn.with_upgrades().await {
            error!("Daemon connection error: {e}");
        }
    });

    let (parts, body) = req.into_parts();
    let peer = parts
        .extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| *peer);
    let mut builder = Request::builder()
        .method(parts.method)
        .uri(path)
        .version(parts.version);
    for (key, value) in &parts.headers {
        // The browser must not choose the address the daemon throttles by.
        if key != axum::http::header::HOST && key != CLIENT_IP_HEADER {
            builder = builder.header(key, value);
        }
    }
    if let Some(client) = peer.map(|peer| client_ip(peer, &parts.headers)) {
        builder = builder.header(CLIENT_IP_HEADER, client.to_string());
    }
    let new_req = builder
        .header("Host", "localhost")
        .body(body)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut response = sender
        .send_request(new_req)
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    if let Some(browser) = upgrade
        && response.status() == StatusCode::SWITCHING_PROTOCOLS
    {
        let daemon = hyper::upgrade::on(&mut response);
        tokio::spawn(async move {
            match tokio::try_join!(browser, daemon) {
                Ok((browser, daemon)) => {
                    let mut browser = TokioIo::new(browser);
                    let mut daemon = TokioIo::new(daemon);
                    let _ = tokio::io::copy_bidirectional(&mut browser, &mut daemon).await;
                }
                Err(e) => warn!("Live updates upgrade failed: {e}"),
            }
        });
    }
    Ok(response.map(Body::new))
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unbind_unwanted_aborts_only_listeners_no_longer_desired() {
        let kept: SocketAddr = "192.168.1.1:80".parse().unwrap();
        let dropped: SocketAddr = "192.168.2.1:80".parse().unwrap();
        let mut listeners = HashMap::from([
            (kept, tokio::spawn(std::future::pending::<()>())),
            (dropped, tokio::spawn(std::future::pending::<()>())),
        ]);
        let dropped_handle = listeners[&dropped].abort_handle();

        unbind_unwanted(&mut listeners, &HashSet::from([kept]));

        assert_eq!(listeners.keys().copied().collect::<Vec<_>>(), [kept]);
        assert!(!listeners[&kept].is_finished());
        tokio::task::yield_now().await;
        assert!(dropped_handle.is_finished());
    }

    #[tokio::test]
    async fn deep_links_serve_spa_without_breaking_assets_or_health() {
        use tower::ServiceExt;

        let dist =
            std::env::temp_dir().join(format!("keystone-web-router-test-{}", std::process::id()));
        std::fs::create_dir_all(&dist).unwrap();
        std::fs::write(dist.join("index.html"), "<html>Keystone app</html>").unwrap();
        std::fs::write(dist.join("app.js"), "console.log('app');").unwrap();
        let router = build_router(&dist);

        for path in ["/", "/interfaces", "/interfaces/enp3s0", "/status"] {
            let response = router
                .clone()
                .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{path}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"<html>Keystone app</html>", "{path}");
        }
        let asset = router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/app.js")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(asset.status(), StatusCode::OK);
        let asset_headers = asset.headers().clone();
        assert_eq!(
            &asset.into_body().collect().await.unwrap().to_bytes()[..],
            b"console.log('app');"
        );

        for (name, value) in SECURITY_HEADERS {
            assert_eq!(asset_headers.get(*name).unwrap(), value, "{name}");
        }

        let health = router
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        std::fs::remove_dir_all(&dist).unwrap();
    }

    #[test]
    fn notifications_bind_lan_addresses_only_while_enabled() {
        let addresses = [
            "192.168.1.1".to_string(),
            "0.0.0.0".to_string(),
            "fe80::1".to_string(),
        ];
        let bindings = notification_addresses_to_bind(&addresses, true);
        assert!(bindings.contains(&SocketAddr::new(
            "192.168.1.1".parse().unwrap(),
            NOTIFICATIONS_PORT
        )));
        assert!(!bindings.iter().any(|socket| socket.ip().is_loopback()));
        assert!(!bindings.iter().any(|socket| socket.ip().is_unspecified()));
        assert!(
            !bindings
                .iter()
                .any(|socket| socket.ip().to_string() == "fe80::1")
        );
        assert!(notification_addresses_to_bind(&addresses, false).is_empty());
    }

    /// A daemon on a scratch Unix socket that accepts any WebSocket upgrade
    /// and then echoes what it receives.
    async fn echoing_daemon() -> std::path::PathBuf {
        use hyper::service::service_fn;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let path = std::env::temp_dir().join(format!(
            "keystone-proxy-test-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let service = service_fn(
                        |mut req: hyper::Request<hyper::body::Incoming>| async move {
                            let upgrade = hyper::upgrade::on(&mut req);
                            tokio::spawn(async move {
                                let mut io = TokioIo::new(upgrade.await.unwrap());
                                let mut buffer = [0u8; 4];
                                while io.read_exact(&mut buffer).await.is_ok() {
                                    io.write_all(&buffer).await.unwrap();
                                }
                            });
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(StatusCode::SWITCHING_PROTOCOLS)
                                    .header("connection", "upgrade")
                                    .header("upgrade", "websocket")
                                    .body(http_body_util::Empty::<axum::body::Bytes>::new())
                                    .unwrap(),
                            )
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .with_upgrades()
                        .await;
                });
            }
        });
        path
    }

    /// The proxy in front of `socket`, served on a loopback port.
    async fn proxy_in_front_of(socket: std::path::PathBuf) -> SocketAddr {
        let router = Router::new().route(
            "/api/{*path}",
            any(move |req: Request| {
                let socket = socket.clone();
                async move { forward_to_daemon(&socket, req).await }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        address
    }

    fn upgrade_request(path: &str) -> String {
        format!(
            "GET {path} HTTP/1.1\r\nHost: router\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
    }

    /// Read a response head, up to and including the blank line.
    async fn response_head(stream: &mut TcpStream) -> String {
        use tokio::io::AsyncReadExt;
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            stream.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        String::from_utf8(head).unwrap()
    }

    #[tokio::test]
    async fn live_updates_upgrade_is_passed_through_both_ways() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let socket = echoing_daemon().await;
        let address = proxy_in_front_of(socket.clone()).await;
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(upgrade_request(&format!("/api{LIVE_PATH}")).as_bytes())
            .await
            .unwrap();
        let head = response_head(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");

        stream.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        std::fs::remove_file(socket).unwrap();
    }

    #[tokio::test]
    async fn upgrades_elsewhere_are_refused() {
        use tokio::io::AsyncWriteExt;

        let socket = echoing_daemon().await;
        let address = proxy_in_front_of(socket.clone()).await;
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream
            .write_all(upgrade_request("/api/dashboard").as_bytes())
            .await
            .unwrap();
        let head = response_head(&mut stream).await;
        assert!(head.starts_with("HTTP/1.1 404"), "{head}");
        std::fs::remove_file(socket).unwrap();
    }

    #[tokio::test]
    async fn the_forwarder_carries_both_directions_and_refuses_past_its_limit() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = server.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = server.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4];
                    while stream.read_exact(&mut buffer).await.is_ok() {
                        stream.write_all(&buffer).await.unwrap();
                    }
                });
            }
        });
        let forwarder = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = forwarder.local_addr().unwrap();
        let slots = Arc::new(Semaphore::new(1));
        tokio::spawn(forward_connections(forwarder, target, slots));

        let mut first = TcpStream::connect(address).await.unwrap();
        first.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        first.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");

        // The one slot is taken, so this connection is closed straight away.
        let mut second = TcpStream::connect(address).await.unwrap();
        let mut rest = Vec::new();
        assert_eq!(second.read_to_end(&mut rest).await.unwrap_or(0), 0);
    }

    #[test]
    fn only_specific_lan_addresses() {
        let bindings = addresses_to_bind(&[
            "192.168.1.1".into(),
            "fd00::1".into(),
            "0.0.0.0".into(),
            "::".into(),
            "fe80::1".into(),
        ]);
        assert!(bindings.contains(&"192.168.1.1:8080".parse().unwrap()));
        assert!(bindings.contains(&"[fd00::1]:8080".parse().unwrap()));
        assert!(bindings.contains(&"127.0.0.1:8080".parse().unwrap()));
        assert!(!bindings.contains(&"0.0.0.0:8080".parse().unwrap()));
        assert!(!bindings.contains(&"[::]:8080".parse().unwrap()));
        assert!(!bindings.contains(&"[fe80::1]:8080".parse().unwrap()));
    }

    #[test]
    fn the_client_is_the_peer_unless_caddy_forwarded_it() {
        use axum::http::{HeaderMap, HeaderValue};
        let mut forwarded = HeaderMap::new();
        forwarded.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.9, 192.168.1.50"),
        );
        let lan: SocketAddr = "192.168.1.20:51000".parse().unwrap();
        let caddy: SocketAddr = "127.0.0.1:51000".parse().unwrap();

        // A LAN browser cannot claim another address.
        assert_eq!(client_ip(lan, &forwarded), lan.ip());
        // Through Caddy, the hop Caddy appended names the browser.
        assert_eq!(
            client_ip(caddy, &forwarded),
            "192.168.1.50".parse::<IpAddr>().unwrap()
        );
        assert_eq!(client_ip(caddy, &HeaderMap::new()), caddy.ip());
    }
}
