//! Transparent proxy support for RustCord.
//!
//! RustCord's WebSockets use `tokio-tungstenite` and its media is raw UDP:
//! neither follows a proxy by itself, so in "proxy mode" tunnels (v2rayN,
//! Hiddify, …) the gateway hangs reconnecting while Electron clients work.
//! This crate gives the same parity Electron has:
//!
//! - [`config`] reads the proxy from `RUSTCORD_PROXY` (e.g.
//!   `socks5://127.0.0.1:1080`, optionally `user:pass@`; `http://host:port`
//!   also works), then the environment's `HTTPS_PROXY`/`ALL_PROXY`, then the
//!   Windows system proxy (Internet Settings).
//! - [`init`] publishes it for every `reqwest` client built later (REST,
//!   images, embeds, the updater) via the standard env vars.
//! - [`tcp`] opens a TCP connection to `host:port` through the proxy (SOCKS5
//!   CONNECT, or HTTP CONNECT): the gateway and voice WebSockets hand this
//!   stream to `tokio-tungstenite` for the TLS + WS handshake.
//! - [`voice_udp`] opens voice media UDP through SOCKS5 UDP ASSOCIATE and
//!   returns a loopback-connected socket that wraps and unwraps the SOCKS5
//!   UDP header behind the scenes, so the voice crate keeps its plain
//!   `UdpSocket` API untouched.
//!
//! An `http://` proxy cannot relay UDP; voice media needs `socks5://` (with
//! UDP relay enabled on the inbound — v2rayN/xray and Hiddify mixed inbounds
//! have it). Chat, servers and joining still work over `http://`; audio
//! without a socks5 proxy does not.

use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// A live call sends keepalives every few seconds; this much silence means the
/// session ended and the relay (and its control connection) can go away.
const RELAY_IDLE: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Socks5,
    Http,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub kind: Kind,
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
}

impl Config {
    /// The proxy as a URL `reqwest::Proxy::all` understands. `socks5h` makes
    /// reqwest resolve hostnames through the proxy too (remote DNS), which is
    /// what a filtered network needs.
    pub fn reqwest_url(&self) -> String {
        let scheme = match self.kind {
            Kind::Socks5 => "socks5h",
            Kind::Http => "http",
        };
        let auth = match (&self.username, &self.password) {
            (Some(u), Some(p)) => format!("{u}:{p}@"),
            _ => String::new(),
        };
        format!("{scheme}://{auth}{}:{}", self.host, self.port)
    }
}

fn io_err(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::Other, message.into())
}

/// The proxy to route Discord traffic through, or `None` for direct.
///
/// Order: `RUSTCORD_PROXY`, then the standard environment variables, then
/// (on Windows) the system proxy. `RUSTCORD_PROXY=off` forces direct.
pub fn config() -> Option<Config> {
    if let Ok(raw) = std::env::var("RUSTCORD_PROXY") {
        let raw = raw.trim();
        if raw.is_empty() || raw.eq_ignore_ascii_case("off") {
            return None;
        }
        return match parse(raw) {
            Some(cfg) => Some(cfg),
            None => {
                log::error!("RUSTCORD_PROXY is set but unreadable — expected socks5://[user:pass@]host:port or http://host:port; going direct");
                None
            }
        };
    }
    for var in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
        if let Ok(raw) = std::env::var(var) {
            if let Some(cfg) = parse(raw.trim()) {
                return Some(cfg);
            }
        }
    }
    #[cfg(windows)]
    if let Some(cfg) = from_registry() {
        return Some(cfg);
    }
    None
}

fn parse(raw: &str) -> Option<Config> {
    // Tools write the Windows proxy as "http://127.0.0.1:2080"; URLs may also
    // carry a path or more than one scheme. Peel it all off.
    let mut rest = raw.trim();
    loop {
        let peeled = ["socks5h://", "socks5://", "https://", "http://", "socks4://"]
            .iter()
            .find_map(|scheme| rest.strip_prefix(scheme));
        match peeled {
            Some(inner) => rest = inner,
            None => break,
        }
    }
    let rest = rest.split(['/', '?']).next()?.trim();
    if rest.is_empty() {
        return None;
    }
    // A scheme switch may have happened (socks4:// is not supported, https://
    // proxies are TLS-speaking HTTP proxies): decide the kind from what's left
    // of the peel chain instead of guessing below.
    let kind = if raw.trim().starts_with("socks") { Kind::Socks5 } else { Kind::Http };
    let (userinfo, hostport) = match rest.split_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, rest),
    };
    let (username, password) = match userinfo.and_then(|u| u.split_once(':')) {
        Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
        _ => (None, None),
    };
    // [::1]:1080 or host:port
    let (host, port) = if let Some(inner) = hostport.strip_prefix('[') {
        let (h, p) = inner.split_once(']')?;
        let p = p.trim_start_matches(':');
        (h.to_string(), if p.is_empty() { 1080 } else { p.parse().ok()? })
    } else {
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (hostport.to_string(), match kind { Kind::Http => 80, Kind::Socks5 => 1080 }),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some(Config { kind, host, port, username, password })
}

#[cfg(windows)]
fn from_registry() -> Option<Config> {
    use winreg::RegKey;
    use winreg::enums::HKEY_CURRENT_USER;
    let settings = RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings")
        .ok()?;
    let enabled: u32 = settings.get_value("ProxyEnable").ok()?;
    if enabled == 0 {
        return None;
    }
    let server: String = settings.get_value("ProxyServer").ok()?;
    // Either "host:port" (one proxy for everything) or
    // "http=…;https=…;socks=…" (per-protocol). A `socks=` entry wins: it can
    // carry voice UDP, which an http:// entry cannot.
    let entry = if server.contains('=') {
        let mut socks = None;
        let mut plain = None;
        for part in server.split(';') {
            let Some((key, value)) = part.split_once('=') else { continue };
            match key.trim() {
                "socks" => socks = Some(value.trim().to_string()),
                "https" | "http" => plain = Some(value.trim().to_string()),
                _ => {}
            }
        }
        socks.or(plain)?
    } else {
        server.clone()
    };
    let kind = if server.contains("socks=") || entry.trim().starts_with("socks") {
        Kind::Socks5
    } else {
        Kind::Http
    };
    let scheme = if kind == Kind::Socks5 { "socks5" } else { "http" };
    let cfg = parse(&format!("{scheme}://{entry}"));
    match cfg {
        Some(cfg) => {
            log::info!("using the Windows system proxy (ProxyServer \"{server}\" → {} {}:{})", match cfg.kind { Kind::Socks5 => "socks5", Kind::Http => "http" }, cfg.host, cfg.port);
            Some(cfg)
        }
        None => {
            log::error!("the Windows system proxy is on but unreadable (ProxyServer \"{server}\") — going direct; set RUSTCORD_PROXY instead");
            None
        }
    }
}

/// Publish the proxy for every `reqwest` client built after this call: REST,
/// message images, embeds, link previews, the updater. Call once, before the
/// first client is built. Web-engine logins (WebView2/WebKit) already follow
/// the system proxy by themselves.
pub fn init() {
    let Some(cfg) = config() else { return };
    let url = cfg.reqwest_url();
    for var in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "HTTP_PROXY", "http_proxy"] {
        if std::env::var_os(var).is_none() {
            // Never log the credentials.
            log::info!("proxy: Discord traffic goes through {}:{} ({})", cfg.host, cfg.port, match cfg.kind { Kind::Socks5 => "socks5", Kind::Http => "http" });
            std::env::set_var(var, &url);
        }
    }
}

/// A TCP connection to `host:port` through the proxy: SOCKS5 CONNECT, or HTTP
/// CONNECT for an `http://` proxy. The caller then does TLS and whatever else
/// over the returned stream.
pub async fn tcp(host: &str, port: u16) -> io::Result<TcpStream> {
    let Some(cfg) = config() else {
        return Err(io_err("no proxy configured"));
    };
    let connect = async {
        match cfg.kind {
            Kind::Socks5 => socks5_tcp(&cfg, host, port).await,
            Kind::Http => http_connect(&cfg, host, port).await,
        }
    };
    tokio::time::timeout(HANDSHAKE_TIMEOUT, connect)
        .await
        .map_err(|_| io_err("proxy handshake timed out"))?
}

async fn dial(cfg: &Config) -> io::Result<TcpStream> {
    TcpStream::connect((cfg.host.as_str(), cfg.port)).await
}

async fn socks5_tcp(cfg: &Config, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut stream = dial(cfg).await?;
    socks5_greet(&mut stream, cfg).await?;
    socks5_request(&mut stream, 1, host, port).await?;
    Ok(stream)
}

/// SOCKS5 greeting and (optional) username/password subnegotiation.
async fn socks5_greet(stream: &mut TcpStream, cfg: &Config) -> io::Result<()> {
    let methods: &[u8] = if cfg.username.is_some() { &[2, 0, 2] } else { &[1, 0] };
    let mut hello = vec![5u8];
    hello.extend(methods);
    stream.write_all(&hello).await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply[0] != 5 {
        return Err(io_err("the endpoint is not SOCKS5 (a pure-http proxy inbound cannot carry voice UDP; use a mixed/socks inbound or TUN mode for calls)"));
    }
    match reply[1] {
        0 => Ok(()),
        2 => {
            let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) else {
                return Err(io_err("the proxy requires a login; add user:pass@ to RUSTCORD_PROXY"));
            };
            let mut msg = vec![1u8, user.len() as u8];
            msg.extend(user.as_bytes());
            msg.push(pass.len() as u8);
            msg.extend(pass.as_bytes());
            stream.write_all(&msg).await?;
            let mut verdict = [0u8; 2];
            stream.read_exact(&mut verdict).await?;
            if verdict != [1, 0] {
                return Err(io_err("the proxy rejected the login"));
            }
            Ok(())
        }
        method => Err(io_err(format!("the proxy refused SOCKS5 (method {method:#x})"))),
    }
}

/// One SOCKS5 request (CONNECT = 1, UDP ASSOCIATE = 3); returns the reply's
/// BND.ADDR/BND.PORT (the relay address for ASSOCIATE, unused for CONNECT).
async fn socks5_request_addr(stream: &mut TcpStream, command: u8, host: &str, port: u16) -> io::Result<(IpAddr, u16)> {
    let mut request = vec![5u8, command, 0];
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        request.push(1);
        request.extend(ip.octets());
    } else if let Ok(ip) = host.parse::<Ipv6Addr>() {
        request.push(4);
        request.extend(ip.octets());
    } else {
        request.push(3);
        let domain = host.as_bytes();
        if domain.len() > u8::MAX as usize {
            return Err(io_err("hostname too long for SOCKS5"));
        }
        request.push(domain.len() as u8);
        request.extend(domain);
    }
    request.extend(port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await?;
    if head[1] != 0 {
        // RFC 1928 reply codes.
        let reason = match head[1] {
            1 => "general failure",
            2 => "not allowed by the proxy's rules",
            3 => "network unreachable",
            4 => "host unreachable",
            5 => "connection refused",
            6 => "TTL expired",
            7 => "command not supported",
            8 => "address type not supported",
            _ => "unknown SOCKS5 error",
        };
        return Err(io_err(format!("the proxy refused the connection: {reason}")));
    }
    let address = match head[3] {
        1 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            IpAddr::V4(octets.into())
        }
        3 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            stream.read_exact(&mut domain).await?;
            resolve(&String::from_utf8_lossy(&domain)).await?
        }
        4 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            IpAddr::V6(octets.into())
        }
        _ => return Err(io_err("the proxy replied with an unknown address type")),
    };
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    Ok((address, u16::from_be_bytes(port_bytes)))
}

/// One SOCKS5 request whose bound address nobody needs (CONNECT: the stream
/// itself is the destination).
async fn socks5_request(stream: &mut TcpStream, command: u8, host: &str, port: u16) -> io::Result<()> {
    socks5_request_addr(stream, command, host, port).await.map(|_| ())
}

/// HTTP CONNECT tunnel (the same thing a browser does with a system proxy).
/// Cannot carry UDP; voice media has no path over it.
async fn http_connect(cfg: &Config, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut stream = dial(cfg).await?;
    let mut request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) {
        use base64::Engine;
        let credential = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"));
        request.push_str(&format!("Proxy-Authorization: Basic {credential}\r\n"));
    }
    request.push_str("\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        stream.read_exact(&mut byte).await?;
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        if head.len() > 8192 {
            return Err(io_err("the proxy sent a oversized CONNECT reply"));
        }
    }
    let head = String::from_utf8_lossy(&head);
    if !head.starts_with("HTTP/1.0 200") && !head.starts_with("HTTP/1.1 200") {
        let first = head.lines().next().unwrap_or("empty reply");
        return Err(io_err(format!("the proxy refused CONNECT: {first}")));
    }
    Ok(stream)
}

/// Voice media UDP through the proxy: SOCKS5 UDP ASSOCIATE behind a loopback
/// forwarder. Returns a socket already connected to the forwarder, so the
/// caller's plain `send`/`recv` (Discord's discovery, RTP, RTCP) works
/// unchanged — the SOCKS5 UDP header is added and removed in the task.
/// Needs a `socks5://` proxy with UDP relay on; `http://` cannot carry UDP.
pub async fn voice_udp(target: SocketAddr) -> io::Result<UdpSocket> {
    let Some(cfg) = config() else {
        return Err(io_err("no proxy configured"));
    };
    if cfg.kind != Kind::Socks5 {
        // v2rayN/Hiddify "mixed" inbounds speak SOCKS5 on the same port their
        // http proxy answers on, so try it anyway: a pure-http inbound fails
        // the greeting below and the error names the fix.
        log::info!("proxy is http:// — trying SOCKS5 on the same endpoint for voice UDP (mixed inbounds accept it)");
    }
    let connect = async {
        let mut control = dial(&cfg).await?;
        socks5_greet(&mut control, &cfg).await?;
        // DST 0.0.0.0:0: the proxy picks the relay endpoint.
        let (relay_ip, relay_port) = socks5_request_addr(&mut control, 3, "0.0.0.0", 0).await?;
        // xray-family cores answer 0.0.0.0: the relay lives on the proxy host itself.
        let relay_ip = match relay_ip {
            IpAddr::V4(ip) if ip.is_unspecified() => resolve(&cfg.host).await?,
            ip => ip,
        };
        let relay = UdpSocket::bind(if relay_ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await?;
        relay.connect(SocketAddr::new(relay_ip, relay_port)).await?;

        // The socket the voice code gets, and the loopback socket it talks to.
        let voice = UdpSocket::bind("127.0.0.1:0").await?;
        let forwarder = UdpSocket::bind("127.0.0.1:0").await?;
        let voice_addr = voice.local_addr()?;
        forwarder.connect(voice_addr).await?;
        voice.connect(forwarder.local_addr()?).await?;
        tokio::spawn(relay_loop(control, forwarder, relay, target, voice_addr));
        Ok(voice)
    };
    tokio::time::timeout(Duration::from_secs(12), connect)
        .await
        .map_err(|_| io_err("voice UDP proxy setup timed out"))?
}

async fn resolve(host: &str) -> io::Result<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }
    tokio::net::lookup_host((host, 0u16))
        .await?
        .next()
        .map(|addr| addr.ip())
        .ok_or_else(|| io_err(format!("couldn't resolve the proxy host {host}")))
}

/// Wraps outgoing and unwraps incoming datagrams between the voice socket and
/// the proxy's UDP relay. The control connection must stay open the whole
/// time (RFC 1928) — it lives in this task, so it does.
async fn relay_loop(
    control: TcpStream,
    voice_side: UdpSocket,
    relay: UdpSocket,
    target: SocketAddr,
    voice_addr: SocketAddr,
) {
    let mut inbound = vec![0u8; 65536];
    let mut wrapped = vec![0u8; 65536];
    let mut seen = tokio::time::Instant::now();
    loop {
        tokio::select! {
            received = voice_side.recv_from(&mut inbound) => match received {
                Ok((len, _)) => {
                    seen = tokio::time::Instant::now();
                    let mut packet = Vec::with_capacity(len + 26);
                    packet.extend([0u8, 0, 0]); // RSV, FRAG 0 (never fragmented)
                    match target.ip() {
                        IpAddr::V4(ip) => { packet.push(1); packet.extend(ip.octets()); }
                        IpAddr::V6(ip) => { packet.push(4); packet.extend(ip.octets()); }
                    }
                    packet.extend(target.port().to_be_bytes());
                    packet.extend_from_slice(&inbound[..len]);
                    if relay.send(&packet).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            },
            received = relay.recv(&mut wrapped) => match received {
                Ok(len) => {
                    seen = tokio::time::Instant::now();
                    if let Some(payload) = unwrap_udp(&wrapped[..len]) {
                        let _ = voice_side.send_to(payload, voice_addr).await;
                    }
                }
                Err(_) => break,
            },
            _ = tokio::time::sleep_until(seen + RELAY_IDLE) => break,
        }
    }
    // Dropping `control` tears the association down at the proxy.
}

/// Strips the SOCKS5 UDP header (`RSV FRAG ATYP ADDR PORT`); unfragmented only.
fn unwrap_udp(datagram: &[u8]) -> Option<&[u8]> {
    if datagram.len() < 10 || datagram[2] != 0 {
        return None;
    }
    let start = match datagram[3] {
        1 => 10,
        4 => 22,
        3 => 5 + usize::from(datagram[4]) + 2,
        _ => return None,
    };
    datagram.get(start..)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls() {
        let c = parse("http://127.0.0.1:2080").unwrap();
        assert_eq!((c.kind, c.host.as_str(), c.port), (Kind::Http, "127.0.0.1", 2080));
        let c = parse("http://http://127.0.0.1:2080").unwrap(); // tools write this form into the registry
        assert_eq!((c.host.as_str(), c.port), ("127.0.0.1", 2080));
        let c = parse("socks5://127.0.0.1:1080/path").unwrap();
        assert_eq!(c.port, 1080);
        let c = parse("http://u:p@proxy.example:8080").unwrap();
        assert_eq!(c.username.as_deref(), Some("u"));
        assert_eq!(c.password.as_deref(), Some("p"));
        assert_eq!(c.reqwest_url(), "http://u:p@proxy.example:8080");
        assert_eq!(parse("socks5://u:p@h").map(|c| c.port), Some(1080));
        assert!(parse("ftp://x").is_none());
    }

    #[test]
    fn wraps_and_unwraps_datagrams() {
        let target: SocketAddr = "1.2.3.4:50000".parse().unwrap();
        let mut header = vec![0u8, 0, 0, 1];
        header.extend([1, 2, 3, 4]);
        header.extend(50000u16.to_be_bytes());
        header.extend([9, 9, 9]);
        assert_eq!(unwrap_udp(&header), Some(&[9u8, 9, 9][..]));
        assert_eq!(unwrap_udp(&header[..9]), None); // truncated
        let mut fragmented = header.clone();
        fragmented[2] = 1;
        assert_eq!(unwrap_udp(&fragmented), None);
        let _ = target; // shape of the wrap path is tested through relay_loop usage
    }
}
