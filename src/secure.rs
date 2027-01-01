//! One approved service per listener. TLS is negotiated separately on each
//! hop. A routing proof never authorizes an HTTP request or a WebSocket frame.
use crate::{Event, Finding, Location, Policy, Verdict, http, inspect_request};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::ResolvesServerCertUsingSni,
    sign::CertifiedKey,
};
use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Arc,
    time::{Duration, Instant},
};

mod first_hop;
pub mod hosts;
mod profile;
mod websocket;
use first_hop::Observers;
pub use first_hop::{FirstHop, Probe};

const BAD: Finding = Finding::invalid(Location::Request);
const DOWN: Finding = Finding::new(Verdict::Unavailable, Location::Request);
const LOST: Finding = Finding::new(Verdict::UpstreamError, Location::Request);
const OK: Finding = Finding::new(Verdict::Sent, Location::Request);
const READ: Duration = Duration::from_secs(12);
const RELEASE: Duration = Duration::from_secs(15);

// Explicit provider for the Windows GNU and macOS builds. This provider
// supports conventional TLS 1.2/1.3, not hybrid post-quantum key exchange.
#[allow(
    deprecated,
    reason = "ring remains the common provider on these toolchains"
)]
pub fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}

/// Only the operator's profile supplies the DNS name, IP, and trust material.
/// No automatic certificate minting, proxy fallback, or client-selected URL.
pub struct HttpsReview {
    name: String,
    origin: SocketAddr,
    server: Arc<ServerConfig>,
    client: Arc<ClientConfig>,
    policy: Option<Policy>,
}

type Inbound = StreamOwned<ServerConnection, Timed>;
type Outbound = StreamOwned<ClientConnection, Timed>;

/// A pre-authorized, ordered byte stream supplied by an OS network adapter.
/// The provider must signal deregistration, EOF and unread bytes before release.
pub trait FlowStream: Read + Write {
    fn read_limit(&mut self, limit: Duration) -> io::Result<()>;
    fn waiting(&mut self) -> bool;
}
impl FlowStream for TcpStream {
    fn read_limit(&mut self, limit: Duration) -> io::Result<()> {
        self.set_read_timeout(Some(limit))
    }
    fn waiting(&mut self) -> bool {
        http::waiting(self)
    }
}

/// Bound a whole handshake or request even if its last byte never arrives.
struct Timed {
    io: Box<dyn FlowStream>,
    until: Instant,
}
impl Timed {
    fn new(io: TcpStream) -> io::Result<Self> {
        // Windows accepted sockets inherit FIONBIO from a polled listener.
        io.set_nonblocking(false)?;
        io.set_write_timeout(Some(READ))?;
        Ok(Self::wrap(io))
    }
    fn wrap(io: impl FlowStream + 'static) -> Self {
        Self {
            io: Box::new(io),
            until: Instant::now() + READ,
        }
    }
}
impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self
            .until
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        self.io.read_limit(left)?;
        self.io.read(buf)
    }
}
impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.io.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.io.flush()
    }
}

fn event(start: Instant, inspection_us: u128, f: Finding) -> Event {
    Event {
        verdict: f.verdict,
        location: f.location,
        part: f.part,
        elapsed_us: start.elapsed().as_micros(),
        inspection_us,
    }
}

impl HttpsReview {
    fn build(
        name: String,
        origin: SocketAddr,
        certs: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
        roots: RootCertStore,
        policy: Option<Policy>,
    ) -> io::Result<Self> {
        hosts::validate(&name)?;
        if roots.is_empty() || origin.port() == 0 || certs.is_empty() {
            return Err(invalid());
        }
        let leaf = webpki::EndEntityCert::try_from(&certs[0]).map_err(|_| invalid())?;
        let mut names = leaf.valid_dns_names();
        if !names
            .next()
            .is_some_and(|dns| dns.eq_ignore_ascii_case(&name))
            || names.next().is_some()
        {
            return Err(denied());
        }
        drop(names);
        let builder = ServerConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?;
        let certified =
            CertifiedKey::from_der(certs, key, builder.crypto_provider()).map_err(|_| invalid())?;
        certified.keys_match().map_err(|_| invalid())?;
        let mut resolver = ResolvesServerCertUsingSni::new();
        resolver.add(&name, certified).map_err(|_| invalid())?;
        let mut server = builder
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(resolver));
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        server.send_tls13_tickets = 0;
        server.max_early_data_size = 0;
        let mut client = ClientConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| invalid())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        client.alpn_protocols = server.alpn_protocols.clone();
        client.enable_early_data = false;
        client.resumption = rustls::client::Resumption::disabled();
        Ok(Self {
            name,
            origin,
            server: Arc::new(server),
            client: Arc::new(client),
            policy,
        })
    }

    /// Scoped test trust is available only for a reserved name and a local
    /// receiver. A test certificate can never authorize an Internet hop.
    #[cfg(feature = "tls-lab")]
    pub fn local_test(
        name: &str,
        origin: SocketAddr,
        leaf: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
        receiver: CertificateDer<'static>,
        policy: Option<Policy>,
    ) -> io::Result<Self> {
        if !name.ends_with(".test") || !origin.ip().is_loopback() || origin.port() < 1024 {
            return Err(denied());
        }
        let mut roots = RootCertStore::empty();
        roots.add(receiver).map_err(|_| invalid())?;
        Self::build(name.into(), origin, vec![leaf], key, roots, policy)
    }

    pub fn host(&self) -> &str {
        &self.name
    }
    pub fn destination(&self) -> SocketAddr {
        self.origin
    }

    /// Called by the OS adapter only after determining the source and route.
    /// The closure creates an already-connected socket (including the WFP
    /// redirect record where applicable). The peer is checked independently.
    pub fn serve(
        &self,
        stream: TcpStream,
        connect: impl FnOnce(SocketAddr) -> io::Result<TcpStream>,
        active: impl Fn() -> bool,
        observed: impl Fn(Event),
    ) -> io::Result<()> {
        self.serve_with_probe(stream, connect, active, observed, None)
    }

    /// A probe can only restrict release. It cannot replace or approve
    /// the policy, influence the upstream address or access request bytes.
    pub fn serve_with_probe(
        &self,
        stream: TcpStream,
        connect: impl FnOnce(SocketAddr) -> io::Result<TcpStream>,
        active: impl Fn() -> bool,
        observed: impl Fn(Event),
        probe: Option<Probe<'_>>,
    ) -> io::Result<()> {
        if !stream.local_addr()?.ip().is_loopback()
            || !stream.peer_addr()?.ip().is_loopback()
            || stream.local_addr()? == self.origin
            || !active()
        {
            return Err(denied());
        }
        self.handle(
            Timed::new(stream)?,
            connect,
            active,
            Observers {
                probe,
                completed: &observed,
            },
        )
    }

    /// No TCP redirect or public loopback listener is needed on macOS.
    #[cfg(target_os = "macos")]
    pub fn serve_provider(
        &self,
        flow: impl FlowStream + 'static,
        active: impl Fn() -> bool,
        observed: impl Fn(Event),
    ) -> io::Result<()> {
        if !active() {
            return Err(denied());
        }
        self.handle(
            Timed::wrap(flow),
            |address| TcpStream::connect_timeout(&address, Duration::from_secs(4)),
            active,
            Observers {
                probe: None,
                completed: &observed,
            },
        )
    }

    fn handle(
        &self,
        mut wire: Timed,
        connect: impl FnOnce(SocketAddr) -> io::Result<TcpStream>,
        active: impl Fn() -> bool,
        observed: Observers<'_>,
    ) -> io::Result<()> {
        let mut conn = ServerConnection::new(self.server.clone()).map_err(|_| invalid())?;
        while conn.is_handshaking() {
            conn.complete_io(&mut wire)?;
        }
        if conn.server_name() != Some(self.host()) || !active() {
            return Err(denied());
        }
        wire.until = Instant::now() + READ;
        let mut client = StreamOwned::new(conn, wire);
        let start = Instant::now();
        let mut response_started = false;
        let mut inspection = 0;
        let result = match http::secure(&mut client, self.host()) {
            Ok((r, mut auth)) => {
                if let Some(accept) = r.websocket {
                    return self.web_socket(client, &accept, auth, connect, active, observed);
                }
                let check = Instant::now();
                let review = auth.during(|| {
                    self.policy
                        .as_ref()
                        .ok_or(DOWN)
                        .and_then(|p| observed.review(p, &r))
                });
                inspection = check.elapsed().as_micros();
                review.and_then(|streaming| {
                    self.current(&mut client, check, &active)?;
                    let upstream = self.open(connect).map_err(|_| LOST)?;
                    self.current(&mut client, check, &active)?;
                    http::forward_to(
                        &mut client,
                        upstream,
                        r,
                        streaming,
                        &mut response_started,
                        self.host(),
                        &auth,
                    )
                    .map_err(|_| LOST)
                })
            }
            Err(_) => Err(BAD),
        };
        let finding = result.err().unwrap_or(OK);
        (observed.completed)(event(start, inspection, finding));
        if finding != OK && !response_started {
            let _ = http::reject(&mut client, finding);
        }
        client.conn.send_close_notify();
        let _ = client.flush();
        Ok(())
    }

    fn current(
        &self,
        client: &mut Inbound,
        start: Instant,
        active: &impl Fn() -> bool,
    ) -> Result<(), Finding> {
        let policy = self.policy.as_ref().ok_or(DOWN)?;
        if policy.sources.as_ref().is_some_and(|s| !s.valid())
            || !active()
            || start.elapsed() >= RELEASE
        {
            return Err(DOWN);
        }
        // Reject EOF, TLS close_notify, and buffered/pipelined plaintext as
        // well as a cancelled TCP connection before either upstream write.
        if !client
            .conn
            .reader()
            .into_first_chunk()
            .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
            || !client.sock.io.waiting()
        {
            return Err(Finding::new(Verdict::Cancelled, Location::Request));
        }
        Ok(())
    }
    fn open(
        &self,
        connect: impl FnOnce(SocketAddr) -> io::Result<TcpStream>,
    ) -> io::Result<Outbound> {
        let mut conn = ClientConnection::new(
            self.client.clone(),
            ServerName::try_from(self.name.clone()).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
        let stream = connect(self.origin)?;
        if stream.peer_addr()? != self.origin {
            return Err(denied());
        }
        let mut wire = Timed::new(stream)?;
        while conn.is_handshaking() {
            conn.complete_io(&mut wire)?;
        }
        wire.until = Instant::now() + Duration::from_secs(90);
        Ok(StreamOwned::new(conn, wire))
    }
}
