//! Typed, zero-shell lab guest agent and async client (ADR 0005 Decision 6, synthesis #7).
//!
//! Executes ONLY the closed [`comb_wire::GuestAction`] vocabulary using direct Linux syscalls and
//! `SIOCETHTOOL` ioctls — never spawns a shell and never accepts arbitrary commands. Designed to
//! run inside a disposable QEMU lab guest over a virtio-serial or Unix socket so double-sided
//! Cases can interleave socket/offload setup with crafted wire frames.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Duration;

use bee_core::safe_text::safe_line;
use comb_wire::{GuestAction, GuestProto, GuestSockOpt};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

use super::netlink::set_offload;

/// Protocol version spoken between [`GuestClient`] and [`GuestAgent`].
pub const GUEST_PROTOCOL_VERSION: u32 = 1;
/// Maximum JSON line accepted on the guest-agent control channel (16 KiB).
pub const MAX_GUEST_LINE: usize = 16 * 1024;
/// Maximum sockets a guest agent will hold open simultaneously between resets.
pub const MAX_HELD_SOCKETS: usize = 64;
/// Default timeout for one guest-agent request/response round-trip.
const GUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// Request sent from the harness to the lab guest agent (newline-delimited JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestRequest {
    Ping,
    Execute { id: u64, action: GuestAction },
    Reset,
}

/// Reply returned by the lab guest agent (newline-delimited JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum GuestResponse {
    Pong {
        version: u32,
        iface: String,
    },
    Ok {
        id: u64,
        detail: String,
    },
    ResetOk,
    Error {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
        message: String,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum GuestError {
    #[error("guest agent protocol error: {0}")]
    Protocol(String),
    #[error("guest action refused: {0}")]
    Action(String),
    #[error("guest agent timed out waiting for `{0}`")]
    Timeout(&'static str),
    #[error("guest agent I/O error: {0}")]
    Io(#[from] io::Error),
}

enum HeldSocket {
    Tcp(TcpListener),
    Udp(UdpSocket),
}

impl HeldSocket {
    fn raw_fd(&self) -> libc::c_int {
        match self {
            Self::Tcp(l) => l.as_raw_fd(),
            Self::Udp(u) => u.as_raw_fd(),
        }
    }
}

/// Stateful, zero-shell executor of [`GuestAction`] inside a lab guest.
pub struct GuestAgent {
    iface: String,
    bind_v4: Ipv4Addr,
    bind_v6: Ipv6Addr,
    sockets: BTreeMap<(GuestProto, u16), HeldSocket>,
}

impl GuestAgent {
    /// Create a guest agent bound to `iface` (default bind addresses `0.0.0.0` / `::`).
    pub fn new(iface: impl Into<String>) -> Self {
        Self {
            iface: iface.into(),
            bind_v4: Ipv4Addr::UNSPECIFIED,
            bind_v6: Ipv6Addr::UNSPECIFIED,
            sockets: BTreeMap::new(),
        }
    }

    /// Override the IPv4/IPv6 bind addresses used by [`GuestAction::Listen`] (useful for isolated
    /// loopback tests).
    pub fn with_bind_addrs(mut self, v4: Ipv4Addr, v6: Ipv6Addr) -> Self {
        self.bind_v4 = v4;
        self.bind_v6 = v6;
        self
    }

    /// Number of currently held lab sockets.
    pub fn held_sockets(&self) -> usize {
        self.sockets.len()
    }

    /// Close every held lab socket cleanly.
    pub fn reset(&mut self) {
        self.sockets.clear();
    }

    /// Handle one typed [`GuestRequest`] and return its [`GuestResponse`].
    pub fn handle(&mut self, req: GuestRequest) -> GuestResponse {
        match req {
            GuestRequest::Ping => GuestResponse::Pong {
                version: GUEST_PROTOCOL_VERSION,
                iface: self.iface.clone(),
            },
            GuestRequest::Reset => {
                self.reset();
                GuestResponse::ResetOk
            }
            GuestRequest::Execute { id, action } => match self.execute(action) {
                Ok(detail) => GuestResponse::Ok { id, detail },
                Err(message) => GuestResponse::Error {
                    id: Some(id),
                    message,
                },
            },
        }
    }

    /// Execute one typed [`GuestAction`] directly via Linux syscalls/ioctls (never a shell).
    pub fn execute(&mut self, action: GuestAction) -> Result<String, String> {
        match action {
            GuestAction::Listen { proto, port, ipv6 } => {
                if port == 0 {
                    return Err("listen port must be greater than zero".into());
                }
                if self.sockets.contains_key(&(proto, port)) {
                    return Err(format!("socket already listening on {proto:?}:{port}"));
                }
                if self.sockets.len() >= MAX_HELD_SOCKETS {
                    return Err(format!(
                        "held socket cap ({MAX_HELD_SOCKETS}) reached; reset guest first"
                    ));
                }
                let addr = if ipv6 {
                    SocketAddr::new(IpAddr::V6(self.bind_v6), port)
                } else {
                    SocketAddr::new(IpAddr::V4(self.bind_v4), port)
                };
                let sock = match proto {
                    GuestProto::Tcp => {
                        let l =
                            TcpListener::bind(addr).map_err(|e| format!("bind tcp {addr}: {e}"))?;
                        HeldSocket::Tcp(l)
                    }
                    GuestProto::Udp => {
                        let u =
                            UdpSocket::bind(addr).map_err(|e| format!("bind udp {addr}: {e}"))?;
                        HeldSocket::Udp(u)
                    }
                };
                self.sockets.insert((proto, port), sock);
                Ok(format!("listening {proto:?} on {addr}"))
            }
            GuestAction::SetSockOpt {
                proto,
                port,
                option,
                value,
            } => {
                let Some(sock) = self.sockets.get(&(proto, port)) else {
                    return Err(format!(
                        "no open {proto:?} socket on port {port} (run Listen first)"
                    ));
                };
                apply_sockopt(sock.raw_fd(), option, value).map_err(|e| {
                    format!("setsockopt {option:?}={value} on {proto:?}:{port}: {e}")
                })?;
                Ok(format!("setsockopt {option:?}={value} on {proto:?}:{port}"))
            }
            GuestAction::ToggleOffload { feature, enabled } => {
                set_offload(&self.iface, feature, enabled).map_err(|e| {
                    format!(
                        "toggle offload {feature:?}={enabled} on {}: {e}",
                        self.iface
                    )
                })?;
                Ok(format!(
                    "offload {feature:?}={} on {}",
                    if enabled { "on" } else { "off" },
                    self.iface
                ))
            }
            GuestAction::ConntrackHelper {
                helper,
                proto,
                port,
            } => {
                if port == 0 {
                    return Err("conntrack helper port must be greater than zero".into());
                }
                // Netfilter nf_tables netlink programming is deferred to the QEMU guest image
                // kernel-module setup; never shell out to `nft` or `iptables`.
                Err(format!(
                    "conntrack helper {helper:?} ({proto:?}:{port}) requires netfilter nf_tables \
                     netlink support inside a QEMU guest"
                ))
            }
        }
    }
}

fn apply_sockopt(fd: libc::c_int, option: GuestSockOpt, value: i32) -> io::Result<()> {
    let (level, optname) = match option {
        GuestSockOpt::ReuseAddr => (libc::SOL_SOCKET, libc::SO_REUSEADDR),
        GuestSockOpt::IpTtl => (libc::IPPROTO_IP, libc::IP_TTL),
        GuestSockOpt::TcpNoDelay => (libc::IPPROTO_TCP, libc::TCP_NODELAY),
        GuestSockOpt::TcpFastOpen => (libc::IPPROTO_TCP, libc::TCP_FASTOPEN),
        GuestSockOpt::RcvBuf => (libc::SOL_SOCKET, libc::SO_RCVBUF),
        GuestSockOpt::SndBuf => (libc::SOL_SOCKET, libc::SO_SNDBUF),
        GuestSockOpt::IpFreebind => (libc::IPPROTO_IP, libc::IP_FREEBIND),
        GuestSockOpt::Ipv6V6Only => (libc::IPPROTO_IPV6, libc::IPV6_V6ONLY),
    };
    let val: libc::c_int = value;
    // SAFETY: `fd` is an open socket descriptor owned by `HeldSocket`, and `&val` points to a
    // valid `c_int` of size `size_of::<c_int>()`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            optname,
            (&val as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Serve one connected [`UnixStream`] until EOF, handling newline-delimited [`GuestRequest`]s.
pub async fn serve_stream(stream: UnixStream, agent: &mut GuestAgent) -> io::Result<()> {
    let (r, mut w) = stream.into_split();
    let mut reader = BufReader::new(r);
    loop {
        let mut line = String::new();
        let n = (&mut reader)
            .take(MAX_GUEST_LINE as u64 + 1)
            .read_line(&mut line)
            .await?;
        if n == 0 {
            return Ok(());
        }
        let reply = if line.len() > MAX_GUEST_LINE {
            GuestResponse::Error {
                id: None,
                message: format!("request exceeds {MAX_GUEST_LINE} bytes"),
            }
        } else {
            match serde_json::from_str::<GuestRequest>(line.trim()) {
                Ok(req) => agent.handle(req),
                Err(e) => GuestResponse::Error {
                    id: None,
                    message: format!("invalid guest request: {e}"),
                },
            }
        };
        let mut out = serde_json::to_string(&reply)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        out.push('\n');
        w.write_all(out.as_bytes()).await?;
    }
}

/// Listen on a Unix domain socket at `sock_path` and serve typed guest-agent requests until the
/// process exits (`bee wire-guest-agent --socket <path> --iface <name>`).
pub async fn run_unix_server(sock_path: &Path, iface: &str) -> io::Result<()> {
    if sock_path.exists() {
        let _ = std::fs::remove_file(sock_path);
    }
    let listener = UnixListener::bind(sock_path)?;
    let mut agent = GuestAgent::new(iface);
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = serve_stream(stream, &mut agent).await;
    }
}

/// Async harness-side client speaking [`GuestRequest`] / [`GuestResponse`] over a Unix socket.
pub struct GuestClient {
    reader: BufReader<tokio::net::unix::OwnedReadHalf>,
    writer: tokio::net::unix::OwnedWriteHalf,
    next_id: u64,
}

impl GuestClient {
    /// Connect to a guest agent listening at `sock_path`.
    pub async fn connect(sock_path: &Path) -> Result<Self, GuestError> {
        let stream = tokio::time::timeout(GUEST_TIMEOUT, UnixStream::connect(sock_path))
            .await
            .map_err(|_| GuestError::Timeout("connect"))??;
        Ok(Self::from_stream(stream))
    }

    /// Wrap an already-connected [`UnixStream`].
    pub fn from_stream(stream: UnixStream) -> Self {
        let (r, w) = stream.into_split();
        Self {
            reader: BufReader::new(r),
            writer: w,
            next_id: 1,
        }
    }

    /// Verify liveness and protocol version, returning the guest's target interface name.
    pub async fn ping(&mut self) -> Result<String, GuestError> {
        match self.round_trip(&GuestRequest::Ping).await? {
            GuestResponse::Pong { version, iface } if version == GUEST_PROTOCOL_VERSION => {
                Ok(safe_line(&iface).into_owned())
            }
            GuestResponse::Pong { version, .. } => Err(GuestError::Protocol(format!(
                "guest agent speaks version {version}, expected {GUEST_PROTOCOL_VERSION}"
            ))),
            GuestResponse::Error { message, .. } => {
                Err(GuestError::Action(safe_line(&message).into_owned()))
            }
            other => Err(GuestError::Protocol(format!("unexpected pong: {other:?}"))),
        }
    }

    /// Execute one typed [`GuestAction`] in the guest.
    pub async fn execute(&mut self, action: GuestAction) -> Result<String, GuestError> {
        let id = self.next_id;
        self.next_id += 1;
        match self
            .round_trip(&GuestRequest::Execute { id, action })
            .await?
        {
            GuestResponse::Ok { id: got, detail } if got == id => {
                Ok(safe_line(&detail).into_owned())
            }
            GuestResponse::Error { message, .. } => {
                Err(GuestError::Action(safe_line(&message).into_owned()))
            }
            other => Err(GuestError::Protocol(format!(
                "unexpected reply to id {id}: {other:?}"
            ))),
        }
    }

    /// Ask the guest agent to drop all held sockets.
    pub async fn reset(&mut self) -> Result<(), GuestError> {
        match self.round_trip(&GuestRequest::Reset).await? {
            GuestResponse::ResetOk => Ok(()),
            GuestResponse::Error { message, .. } => {
                Err(GuestError::Action(safe_line(&message).into_owned()))
            }
            other => Err(GuestError::Protocol(format!(
                "unexpected reset reply: {other:?}"
            ))),
        }
    }

    async fn round_trip(&mut self, req: &GuestRequest) -> Result<GuestResponse, GuestError> {
        let mut line =
            serde_json::to_string(req).map_err(|e| GuestError::Protocol(e.to_string()))?;
        line.push('\n');
        tokio::time::timeout(GUEST_TIMEOUT, self.writer.write_all(line.as_bytes()))
            .await
            .map_err(|_| GuestError::Timeout("write"))??;

        let mut buf = String::new();
        let n = tokio::time::timeout(
            GUEST_TIMEOUT,
            (&mut self.reader)
                .take(MAX_GUEST_LINE as u64 + 1)
                .read_line(&mut buf),
        )
        .await
        .map_err(|_| GuestError::Timeout("read"))??;
        if n == 0 {
            return Err(GuestError::Protocol("guest agent closed connection".into()));
        }
        if buf.len() > MAX_GUEST_LINE {
            return Err(GuestError::Protocol(format!(
                "guest agent response exceeded {MAX_GUEST_LINE} bytes"
            )));
        }
        serde_json::from_str(buf.trim())
            .map_err(|e| GuestError::Protocol(format!("malformed guest response: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn free_tcp_port() -> u16 {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        l.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn guest_agent_executes_typed_listen_sockopt_reset_and_rejects_unknown_json() {
        let (server_stream, client_stream) = UnixStream::pair().unwrap();
        let mut agent =
            GuestAgent::new("lo").with_bind_addrs(Ipv4Addr::LOCALHOST, Ipv6Addr::LOCALHOST);
        let server = tokio::spawn(async move {
            serve_stream(server_stream, &mut agent).await.unwrap();
            agent.held_sockets()
        });

        let mut client = GuestClient::from_stream(client_stream);
        assert_eq!(client.ping().await.unwrap(), "lo");

        let port = free_tcp_port();
        // SetSockOpt before Listen must fail cleanly.
        let err = client
            .execute(GuestAction::SetSockOpt {
                proto: GuestProto::Tcp,
                port,
                option: GuestSockOpt::TcpNoDelay,
                value: 1,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, GuestError::Action(_)), "{err:?}");

        // Listen -> SetSockOpt (SO_REUSEADDR, IP_TTL, TCP_NODELAY) -> Reset.
        let detail = client
            .execute(GuestAction::Listen {
                proto: GuestProto::Tcp,
                port,
                ipv6: false,
            })
            .await
            .unwrap();
        assert!(detail.contains(&port.to_string()), "{detail}");

        for (option, value) in [
            (GuestSockOpt::ReuseAddr, 1),
            (GuestSockOpt::IpTtl, 42),
            (GuestSockOpt::TcpNoDelay, 1),
        ] {
            let ok = client
                .execute(GuestAction::SetSockOpt {
                    proto: GuestProto::Tcp,
                    port,
                    option,
                    value,
                })
                .await
                .unwrap();
            assert!(ok.contains("setsockopt"), "{ok}");
        }

        // Duplicate listen on same (proto, port) is refused.
        assert!(client
            .execute(GuestAction::Listen {
                proto: GuestProto::Tcp,
                port,
                ipv6: false,
            })
            .await
            .is_err());

        // Reset releases the socket so we can bind it again right away.
        client.reset().await.unwrap();
        let rebind = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).unwrap();
        drop(rebind);

        // Unknown / shell-like JSON is rejected by `deny_unknown_fields` on GuestRequest.
        let bad: Result<GuestRequest, _> = serde_json::from_str(r#"{"type":"exec","cmd":"id"}"#);
        assert!(bad.is_err());

        drop(client);
        assert_eq!(server.await.unwrap(), 0);
    }
}
