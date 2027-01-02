//! Transport for a single, already reviewed model request.

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use std::cell::{Cell, RefCell};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

const CONNECT: Duration = Duration::from_secs(5);
const WRITE: Duration = Duration::from_secs(6);
const READ: Duration = Duration::from_secs(30);
const TOTAL: Duration = Duration::from_secs(300);
// Count handshake and framing bytes too. The HTTP payload has a separate,
// tighter limit shared with the inspection boundary.
const MAX_WIRE: usize = 2 * crate::http::MAX_BODY;

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| io::ErrorKind::TimedOut.into())
}

#[expect(
    deprecated,
    reason = "The project's ring provider does not support post-quantum key exchange"
)]
pub(super) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn usable_destination(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast()
}

// Carry only the origin of a pre-write failure. A raw I/O error alone cannot
// distinguish provider failure from local validation or revoked permission.
#[derive(Debug)]
struct Unreachable;

impl std::fmt::Display for Unreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("upstream unreachable")
    }
}
impl std::error::Error for Unreachable {}

pub(super) fn unreachable(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|e| e.is::<Unreachable>())
}

fn before_delivery(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, Unreachable)
}

fn connection_failure(error: io::Error) -> io::Error {
    use io::ErrorKind::*;
    use rustls::Error as Tls;
    let disconnected = matches!(
        error.kind(),
        ConnectionRefused
            | NetworkUnreachable
            | HostUnreachable
            | ConnectionAborted
            | ConnectionReset
            | NotConnected
            | BrokenPipe
            | UnexpectedEof
            | TimedOut
            | WouldBlock
    );
    // Local clock, entropy and configuration errors also come from rustls.
    // Classify only identifiable peer or negotiation failures here.
    let peer_failure = matches!(
        error
            .get_ref()
            .and_then(|cause| cause.downcast_ref::<Tls>()),
        Some(
            Tls::InvalidCertificate(_)
                | Tls::NoCertificatesPresented
                | Tls::PeerIncompatible(_)
                | Tls::PeerMisbehaved(_)
                | Tls::AlertReceived(_)
                | Tls::InvalidMessage(_)
                | Tls::InappropriateMessage { .. }
                | Tls::InappropriateHandshakeMessage { .. }
                | Tls::PeerSentOversizedRecord
                | Tls::NoApplicationProtocol
        )
    );
    if disconnected || peer_failure {
        before_delivery(error.kind())
    } else {
        error
    }
}

// The OS resolver can block past a request deadline. Workers only hold the
// configured host and port. A late result cannot open a connection or replay
// a request, and stalled lookups cannot accumulate unbounded threads.
fn resolve(name: impl ToSocketAddrs + Send + 'static, timeout: Duration) -> io::Result<SocketAddr> {
    static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            ACTIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
    ACTIVE
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            (n < 16).then_some(n + 1)
        })
        .map_err(|_| io::ErrorKind::ResourceBusy)?;
    let slot = Slot;
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        let lookup = name.to_socket_addrs().map_err(|e| match e.kind() {
            io::ErrorKind::PermissionDenied
            | io::ErrorKind::InvalidInput
            | io::ErrorKind::Unsupported
            | io::ErrorKind::ResourceBusy
            | io::ErrorKind::OutOfMemory => e,
            kind => before_delivery(kind),
        });
        let result = lookup.and_then(|mut addresses| {
            let first = addresses
                .next()
                .ok_or_else(|| before_delivery(io::ErrorKind::AddrNotAvailable))?;
            if !usable_destination(first.ip())
                || addresses.any(|addr| !usable_destination(addr.ip()))
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(first)
        });
        let _ = tx.send(result);
    })?;
    rx.recv_timeout(timeout).map_err(|e| match e {
        RecvTimeoutError::Timeout => before_delivery(io::ErrorKind::TimedOut),
        RecvTimeoutError::Disconnected => io::ErrorKind::AddrNotAvailable.into(),
    })?
}

// Isolated tests can pause at a completed write or an authorized read.
// Only byte counts and a resume channel cross this boundary.
#[cfg(test)]
type IoProbe = mpsc::Sender<(usize, mpsc::Sender<()>)>;

pub(crate) struct Upstream {
    host: String,
    port: u16,
    config: Arc<ClientConfig>,
    #[cfg(test)]
    synthetic: bool,
    #[cfg(test)]
    pub(super) fail_lookup: bool,
    #[cfg(test)]
    pub(super) dial_failure: Option<mpsc::Sender<io::ErrorKind>>,
    #[cfg(test)]
    pub(super) first_part: Option<IoProbe>,
    #[cfg(test)]
    pub(super) next_read: Option<IoProbe>,
}

impl Upstream {
    pub(crate) fn new(host: &str, port: u16) -> io::Result<Self> {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_roots(host, port, roots)
    }

    fn with_roots(host: &str, port: u16, roots: RootCertStore) -> io::Result<Self> {
        if port == 0
            || host.len() > 253
            || !host.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || !host
                .rsplit('.')
                .next()
                .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_alphabetic()))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut config = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| io::ErrorKind::InvalidInput)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.resumption = rustls::client::Resumption::disabled();
        config.enable_early_data = false;
        Ok(Self {
            host: host.into(),
            port,
            config: Arc::new(config),
            #[cfg(test)]
            synthetic: false,
            #[cfg(test)]
            fail_lookup: false,
            #[cfg(test)]
            dial_failure: None,
            #[cfg(test)]
            first_part: None,
            #[cfg(test)]
            next_read: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        host: &str,
        port: u16,
        root: rustls::pki_types::CertificateDer<'static>,
    ) -> io::Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.add(root).map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut upstream = Self::with_roots(host, port, roots)?;
        upstream.synthetic = true;
        Ok(upstream)
    }

    fn address(&self) -> io::Result<SocketAddr> {
        #[cfg(test)]
        if self.synthetic {
            if self.fail_lookup {
                struct Missing;
                impl ToSocketAddrs for Missing {
                    type Iter = std::iter::Empty<SocketAddr>;
                    fn to_socket_addrs(&self) -> io::Result<Self::Iter> {
                        Err(io::Error::other("synthetic lookup failure"))
                    }
                }
                return resolve(Missing, CONNECT);
            }
            return Ok(([127, 0, 0, 1], self.port).into());
        }
        resolve((self.host.clone(), self.port), CONNECT)
    }

    // The caller has already regenerated the request from the approved message.
    // Recheck its envelope in place. Neither credentials nor the body are copied.
    fn check_envelope(&self, bytes: &[u8]) -> io::Result<()> {
        const ALLOWED: [&str; 9] = [
            "Host",
            "Content-Type",
            "Content-Length",
            "Connection",
            "Authorization",
            "X-API-Key",
            "Anthropic-Version",
            "Accept",
            "Accept-Encoding",
        ];
        let mut headers = [httparse::EMPTY_HEADER; ALLOWED.len()];
        let mut req = httparse::Request::new(&mut headers);
        let httparse::Status::Complete(offset) = req
            .parse(&bytes[..bytes.len().min(crate::http::MAX_HEADER)])
            .map_err(|_| io::ErrorKind::InvalidData)?
        else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let authority = if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        };
        let length = bytes.len() - offset;
        for (i, h) in req.headers.iter().enumerate() {
            if h.value.is_empty()
                || !ALLOWED.iter().any(|name| name.eq_ignore_ascii_case(h.name))
                || req.headers[..i]
                    .iter()
                    .any(|prior| prior.name.eq_ignore_ascii_case(h.name))
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        let field = |name: &str| {
            req.headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name))
                .map(|h| h.value)
        };
        let path = req.path.ok_or(io::ErrorKind::InvalidData)?;
        if req.method != Some("POST")
            || req.version != Some(1)
            || super::config::Protocol::for_path(path).is_none()
            || !(1..=crate::http::MAX_BODY).contains(&length)
            || !field("Host").is_some_and(|h| h.eq_ignore_ascii_case(authority.as_bytes()))
            || field("Content-Type").is_none()
            || field("Content-Length") != Some(length.to_string().as_bytes())
            || field("Connection") != Some(b"close")
            || field("Accept-Encoding").is_some_and(|v| !v.eq_ignore_ascii_case(b"identity"))
            || field("X-API-Key").is_some()
                && (path != "/v1/messages" || field("Authorization").is_some())
            || field("Anthropic-Version")
                .is_some_and(|v| path != "/v1/messages" || v != b"2023-06-01")
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(())
    }

    pub(crate) fn send(
        &self,
        request: Zeroizing<Vec<u8>>,
        downstream: &mut impl Write,
        response_started: &mut bool,
        check: impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        if *response_started {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.check_envelope(&request)?;
        let sent = Cell::new(false);
        let deadline = Instant::now() + TOTAL;
        let check = RefCell::new(check);
        let permit = || -> io::Result<Duration> {
            // The callback authorizes this operation. A timed-out local
            // check is a denial, never a provider timeout. Interrupted must
            // not make read_exact or write_all retry a denied operation.
            check.borrow_mut()().map_err(|_| io::ErrorKind::PermissionDenied)?;
            remaining(deadline)
        };
        let result = (|| {
            permit()?;
            let peer = self.address()?;
            let name =
                ServerName::try_from(self.host.clone()).map_err(|_| io::ErrorKind::InvalidInput)?;
            let mut tls = ClientConnection::new(self.config.clone(), name)
                .map_err(|_| io::ErrorKind::InvalidInput)?;
            let socket = TcpStream::connect_timeout(&peer, permit()?.min(CONNECT));
            #[cfg(test)]
            if let (Err(err), Some(probe)) = (&socket, &self.dial_failure) {
                probe.send(err.kind()).unwrap();
            }
            let socket = socket.map_err(connection_failure)?;
            let mut wire = Wire::new(&socket, &permit, deadline);
            tls.complete_io(&mut wire).map_err(connection_failure)?;
            if tls.is_handshaking()
                || tls.wants_write()
                || tls.alpn_protocol().is_some_and(|p| p != b"http/1.1")
            {
                return Err(before_delivery(io::ErrorKind::InvalidData));
            }
            // Transfer ownership to the write phase. No request or credential
            // buffer survives into response processing, including long SSEs.
            #[cfg(test)]
            {
                wire.first_part = self.first_part.as_ref();
            }
            wire.send_request(&mut tls, request, &sent)?;
            #[cfg(test)]
            {
                wire.next_read = self.next_read.as_ref();
            }
            let mut output = Output {
                writer: downstream,
                permit: &permit,
            };
            crate::http::relay_response(
                &mut output,
                rustls::Stream::new(&mut tls, &mut wire),
                response_started,
            )?;
            output.flush()
        })();
        // Never propagate raw provider, DNS or callback error messages.
        result.map_err(|e| {
            if sent.get() {
                io::Error::new(e.kind(), PartialDelivery)
            } else if unreachable(&e) {
                e
            } else {
                e.kind().into()
            }
        })
    }
}

type Permit<'a> = &'a dyn Fn() -> io::Result<Duration>;

struct Wire<'a> {
    socket: &'a TcpStream,
    permit: Permit<'a>,
    deadline: Instant,
    sent: Option<&'a Cell<bool>>,
    rx_remaining: usize,
    tx_remaining: usize,
    #[cfg(test)]
    first_part: Option<&'a IoProbe>,
    #[cfg(test)]
    next_read: Option<&'a IoProbe>,
}

impl<'a> Wire<'a> {
    fn new(socket: &'a TcpStream, permit: Permit<'a>, deadline: Instant) -> Self {
        Self {
            socket,
            permit,
            deadline,
            sent: None,
            rx_remaining: MAX_WIRE,
            tx_remaining: MAX_WIRE,
            #[cfg(test)]
            first_part: None,
            #[cfg(test)]
            next_read: None,
        }
    }

    fn send_request(
        &mut self,
        tls: &mut ClientConnection,
        request: Zeroizing<impl Zeroize + AsRef<[u8]>>,
        sent: &'a Cell<bool>,
    ) -> io::Result<()> {
        // Stream::write defers transport errors. Drain ciphertext explicitly
        // so a failed write cannot be retried by a subsequent flush.
        self.sent = Some(sent);
        for part in request.as_ref().chunks(16 * 1024) {
            tls.writer().write_all(part)?;
            while tls.wants_write() {
                if tls.write_tls(self)? == 0 {
                    return Err(io::ErrorKind::WriteZero.into());
                }
            }
            #[cfg(test)]
            if let Some(probe) = self.first_part.take() {
                let (resume, wait) = mpsc::channel();
                probe.send((part.len(), resume)).unwrap();
                wait.recv_timeout(WRITE)
                    .expect("test receiver did not resume");
            }
        }
        drop(request);
        Ok(())
    }
}

impl Read for Wire<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.rx_remaining == 0 && !buf.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.socket
            .set_read_timeout(Some((self.permit)()?.min(READ)))?;
        #[cfg(test)]
        if let Some(probe) = self.next_read {
            let (resume, wait) = mpsc::channel();
            if probe.send((self.rx_remaining, resume)).is_ok() {
                wait.recv_timeout(WRITE)
                    .expect("test sender did not resume");
            } else {
                self.next_read = None;
            }
        }
        let limit = self.rx_remaining.min(buf.len());
        let n = self.socket.read(&mut buf[..limit])?;
        self.rx_remaining -= n;
        Ok(n)
    }
}

impl Write for Wire<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.tx_remaining {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.socket
            .set_write_timeout(Some(remaining(self.deadline)?.min(WRITE)))?;
        // Check last so a revocation during socket setup cannot release a write.
        (self.permit)()?;
        if let Some(sent) = self.sent
            && !buf.is_empty()
        {
            sent.set(true);
        }
        let n = self.socket.write(buf)?;
        self.tx_remaining -= n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

struct Output<'a, W> {
    writer: &'a mut W,
    permit: Permit<'a>,
}

impl<W: Write> Write for Output<'_, W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        (self.permit)()?;
        self.writer.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        (self.permit)()?;
        self.writer.flush()
    }
}

#[derive(Debug)]
struct PartialDelivery;

impl std::fmt::Display for PartialDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("delivery interrupted, possibly partially sent")
    }
}
impl std::error::Error for PartialDelivery {}

pub(crate) fn may_have_sent(error: &io::Error) -> bool {
    error.get_ref().is_some_and(|e| e.is::<PartialDelivery>())
}

#[cfg(test)]
mod tests;
