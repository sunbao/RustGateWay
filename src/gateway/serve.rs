//! One authenticated submission per local TLS connection. The model endpoint
//! never acts as an HTTP proxy, discovery service or general-purpose listener.
use super::{
    config::{Protocol, Route},
    coverage::{Coverage, Function, Invalidation, Mode, Outage, Scope},
    ingress::Submission,
    recipe::Binding,
    runtime::{LocalGateway, Snapshot},
    upstream,
};
use crate::{Event, Finding, Location, Verdict, http};
use rustgateway_peer::{ChangeGuard, Peer as NativePeer};
mod upkeep;
use rustls::{
    ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};
use upkeep::Maintenance;

const INPUT_LIMIT: Duration = Duration::from_secs(6);
const REVIEW_LIMIT: Duration = Duration::from_secs(15);
const UNAVAILABLE: Finding = Finding::new(Verdict::Unavailable, Location::Request);
const CANCELLED: Finding = Finding::new(Verdict::Cancelled, Location::Request);
const INVALID: Finding = Finding::invalid(Location::Request);

/// System-specific ownership stays outside the safe Rust inspection library.
trait Caller: Sized {
    fn identify(socket: &TcpStream) -> io::Result<Self>;
    fn allows(&self, socket: &TcpStream, image: &Path) -> bool;
    #[cfg(windows)]
    fn rejection_origin<'a>(
        &'a self,
        _socket: &'a TcpStream,
        _image: &'a Path,
    ) -> Option<rustgateway_peer::RejectionOrigin<'a>> {
        None
    }
}
impl Caller for NativePeer {
    fn identify(socket: &TcpStream) -> io::Result<Self> {
        Self::identify(socket)
    }
    fn allows(&self, socket: &TcpStream, image: &Path) -> bool {
        self.allows(socket, image)
    }
    #[cfg(windows)]
    fn rejection_origin<'a>(
        &'a self,
        socket: &'a TcpStream,
        image: &'a Path,
    ) -> Option<rustgateway_peer::RejectionOrigin<'a>> {
        self.capture_rejection_origin(socket, image)
    }
}

struct Receiver {
    certificate: CertificateDer<'static>,
    config: Arc<ServerConfig>,
}

impl Receiver {
    fn new() -> io::Result<Self> {
        let names = vec!["127.0.0.1".to_owned()];
        #[cfg(test)]
        let names = [names, vec!["api.example.invalid".to_owned()]].concat();
        let pair = rcgen::generate_simple_self_signed(names).map_err(|_| io::ErrorKind::Other)?;
        let certificate = pair.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(pair.signing_key.serialize_der());
        let mut config = ServerConfig::builder_with_provider(upstream::provider())
            .with_safe_default_protocol_versions()
            .map_err(|_| io::ErrorKind::Other)?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key.into())
            .map_err(|_| io::ErrorKind::Other)?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        config.max_early_data_size = 0;
        config.send_tls13_tickets = 0;
        Ok(Self {
            certificate,
            config: Arc::new(config),
        })
    }
}

struct Endpoint {
    listener: TcpListener,
    session: Arc<Session>,
}
struct Session {
    receiver: Receiver,
    route: Route,
    function: Option<Function>,
    whole_file_per_request: bool,
    snapshot: Arc<Snapshot>,
    coverage: Mutex<Coverage>,
    admission: Admission,
    changed: AtomicBool,
    #[cfg(windows)]
    original_inbox: std::sync::Weak<super::notices::Notices>,
    #[cfg(test)]
    review_probe: Option<tests::ReviewProbe>,
}
enum Admission {
    Adapter(Arc<ChangeGuard>),
    #[cfg(test)]
    Isolated {
        image: std::path::PathBuf,
        authority: String,
        token: Option<zeroize::Zeroizing<String>>,
        current: AtomicBool,
        fixture: Option<(std::path::PathBuf, zeroize::Zeroizing<[u8; 32]>)>,
        proof: tests::ReceiverProof,
    },
}
impl Admission {
    fn protocol(&self) -> Protocol {
        // Only an independent synthetic listener may exercise Files here.
        // Declaring a second protocol on the provider never extends a recipe.
        #[cfg(test)]
        if let Self::Isolated {
            proof: tests::ReceiverProof::FilesOnly | tests::ReceiverProof::FilesWithoutBoundary,
            ..
        } = self
        {
            return Protocol::Files;
        }
        Protocol::Responses
    }

    fn current(&self) -> bool {
        match self {
            Self::Adapter(watch) => watch.current(),
            #[cfg(test)]
            Self::Isolated { current, .. } => current.load(Ordering::Acquire),
        }
    }

    fn binding<'a>(&self, route: &'a Route, receiver: &Receiver) -> io::Result<Binding<'a>> {
        let binding = match self {
            Self::Adapter(_) => route
                .candidate
                .bind()
                .map_err(|_| io::ErrorKind::PermissionDenied)?,
            #[cfg(test)]
            Self::Isolated {
                image,
                authority,
                token,
                fixture,
                proof,
                ..
            } => {
                let certificate = match proof {
                    tests::ReceiverProof::Temporary
                    | tests::ReceiverProof::FilesOnly
                    | tests::ReceiverProof::FilesWithoutBoundary
                    | tests::ReceiverProof::Attributed(_) => Some(&receiver.certificate),
                    tests::ReceiverProof::Pinned(pin) => Some(pin),
                    tests::ReceiverProof::Candidate => None,
                };
                if let Some(pin) = certificate {
                    let mut binding = super::recipe::isolated_binding(
                        &route.candidate,
                        pin.as_ref(),
                        image,
                        authority,
                        token.as_ref().map(|s| s.as_str()),
                    );
                    if let Some((root, key)) = fixture {
                        binding.in_lab(root, key);
                    }
                    if let tests::ReceiverProof::Attributed(operation) = proof {
                        binding.in_dedicated_lab(*operation);
                    }
                    if matches!(proof, tests::ReceiverProof::FilesOnly) {
                        binding.attest_whole_files_in_lab();
                    }
                    binding
                } else {
                    route
                        .candidate
                        .bind()
                        .map_err(|_| io::ErrorKind::PermissionDenied)?
                }
            }
        };
        binding
            .confirm_route(
                receiver.certificate.as_ref(),
                &route.image,
                &route.target.authority,
            )
            .map_err(|_| io::ErrorKind::PermissionDenied)?;
        Ok(binding)
    }
}
impl Endpoint {
    fn listen(
        snapshot: Arc<Snapshot>,
        route: Route,
        admission: Admission,
        bind: impl FnOnce(SocketAddr) -> io::Result<TcpListener>,
    ) -> io::Result<Self> {
        let scope = Scope::codex_cli(
            route.candidate.version(),
            &route.image,
            &route.target.authority,
        )
        .ok_or(io::ErrorKind::InvalidInput)?;
        let receiver = Receiver::new()?;
        if !snapshot.current() || !route.target.current() || !admission.current() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let (function, whole_file_per_request) = {
            let binding = admission.binding(&route, &receiver)?;
            (binding.function(), binding.whole_file_per_request())
        };
        let scope = match function {
            Some(operation) => scope.for_function(operation),
            None => scope,
        };
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, route.candidate.port()));
        let listener = bind(address)?;
        if listener.local_addr()? != address {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        let session = Arc::new(Session {
            receiver,
            route,
            function,
            whole_file_per_request,
            snapshot,
            coverage: Mutex::new(Coverage::new(scope, Mode::Configured)),
            admission,
            changed: AtomicBool::new(true),
            #[cfg(windows)]
            original_inbox: std::sync::Weak::new(),
            #[cfg(test)]
            review_probe: None,
        });
        Ok(Self { listener, session })
    }
}

// Each read consumes the original time budget, including the TLS handshake.
struct LocalSocket<'a> {
    stream: &'a TcpStream,
    end: Instant,
    remaining: usize,
}
impl Read for LocalSocket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let left = self
            .end
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or(io::ErrorKind::TimedOut)?;
        self.stream.set_read_timeout(Some(left))?;
        if self.remaining == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let limit = self.remaining.min(buf.len());
        let n = self.stream.read(&mut buf[..limit])?;
        self.remaining -= n;
        Ok(n)
    }
}
impl Write for LocalSocket<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.stream.write(data)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Session {
    fn same_grant(&self, binding: &Binding<'_>) -> bool {
        binding.function() == self.function
            && binding.whole_file_per_request() == self.whole_file_per_request
    }

    fn admits(&self, protocol: Protocol) -> bool {
        self.admission.protocol() == protocol && self.route.target.protocols.contains(&protocol)
    }

    fn current_binding(&self) -> io::Result<Binding<'_>> {
        let binding = self.admission.binding(&self.route, &self.receiver);
        if !binding.as_ref().is_ok_and(|b| self.same_grant(b)) {
            self.snapshot.revoke();
            if let Ok(mut row) = self.coverage.lock() {
                row.invalidate(Invalidation::Unavailable);
                self.changed.store(true, Ordering::Release);
            }
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        binding
    }

    fn authorize(
        &self,
        socket: &TcpStream,
        binding: &Binding<'_>,
        owns: impl FnOnce() -> bool,
    ) -> Result<(), Finding> {
        if !self.route.target.current()
            || self.snapshot.revoked()
            || !self.admission.current()
            || !self.same_grant(binding)
            || binding
                .confirm_route(
                    &self.receiver.certificate,
                    &self.route.image,
                    &self.route.target.authority,
                )
                .is_err()
        {
            return Err(UNAVAILABLE);
        }
        if !http::waiting(socket) {
            return Err(CANCELLED);
        }
        // The last (potentially expensive) owner check can span a replacement
        // that no other worker has observed. A cached flag alone is not enough.
        if !owns() || !self.snapshot.current() {
            return Err(UNAVAILABLE);
        }
        if !http::waiting(socket) {
            return Err(CANCELLED);
        }
        if !self.admission.current() || !self.route.target.current() || self.snapshot.revoked() {
            return Err(UNAVAILABLE);
        }
        Ok(())
    }

    fn handle<C: Caller>(&self, socket: TcpStream, notify: &dyn Fn(Event)) -> io::Result<()> {
        self.handle_with_budget::<C>(socket, notify, REVIEW_LIMIT)
    }

    fn handle_with_budget<C: Caller>(
        &self,
        socket: TcpStream,
        notify: &dyn Fn(Event),
        review_limit: Duration,
    ) -> io::Result<()> {
        let start = Instant::now();
        if socket.local_addr()?.ip() != Ipv4Addr::LOCALHOST
            || socket.peer_addr()?.ip() != Ipv4Addr::LOCALHOST
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let peer = C::identify(&socket)?;
        let owns = || peer.allows(&socket, &self.route.image);
        if !owns() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let binding = self.current_binding()?;
        socket.set_write_timeout(Some(INPUT_LIMIT))?;
        let mut wire = LocalSocket {
            stream: &socket,
            end: start + INPUT_LIMIT,
            remaining: 2 * http::MAX_BODY,
        };
        let mut connection = ServerConnection::new(self.receiver.config.clone())
            .map_err(|_| io::ErrorKind::InvalidData)?;
        connection.complete_io(&mut wire)?;
        if connection.is_handshaking()
            || !owns()
            || connection.alpn_protocol().is_some_and(|p| p != b"http/1.1")
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut tls = rustls::Stream::new(&mut connection, &mut wire);
        let authority = socket.local_addr()?.to_string();
        let period = self.coverage.lock().ok().map(|row| row.period());
        let mut observed = None;
        let submission =
            Submission::receive(&mut tls, &authority, binding.local_token(), &mut observed);
        if matches!(&submission, Err(e) if e.kind()==io::ErrorKind::PermissionDenied) {
            observed = None;
        }
        let mut inspection_us = 0;
        let mut fully_parsed = false;
        let mut response_started = false;
        let mut outage = Outage::Session;
        #[cfg(windows)]
        let mut rejection = None;
        let release = || -> Result<(), Finding> {
            let submission = submission.map_err(|_| INVALID)?;
            let path = &submission.request.path;
            let protocol = Protocol::for_path(path).ok_or(INVALID)?;
            if !self.admits(protocol) {
                return Err(INVALID);
            }
            // Content-Length, a final multipart boundary and the absence of a
            // range header establish HTTP framing, not file completeness.
            if protocol == Protocol::Files
                && (self.snapshot.independent_uploads != Some(true)
                    || !binding.whole_file_per_request())
            {
                return Err(INVALID);
            }
            if !tls
                .conn
                .reader()
                .read(&mut [0u8; 1])
                .is_err_and(|e| e.kind() == io::ErrorKind::WouldBlock)
            {
                return Err(CANCELLED);
            }
            let current = || self.authorize(&socket, &binding, owns);
            current()?;
            // This evidence belongs to one fully received, authenticated input.
            // It is never consulted for admission, reply writes or forwarding.
            #[cfg(windows)]
            let origin = self.original_inbox.upgrade().and_then(|inbox| {
                peer.rejection_origin(&socket, &self.route.image)
                    .map(|proof| (inbox, proof))
            });
            #[cfg(test)]
            self.checkpoint(tests::ReviewStage::Received);
            let begin = Instant::now();
            let review =
                submission.review_with_status(&self.snapshot.policy, binding.local_token());
            inspection_us = begin.elapsed().as_micros();
            fully_parsed = review.fully_parsed;
            #[cfg(windows)]
            {
                rejection = origin.filter(
                    |_| matches!(review.decision, Err(finding) if finding.verdict.status() == 403),
                );
            }
            #[cfg(test)]
            self.checkpoint(tests::ReviewStage::Inspected {
                accepted: review.decision.is_ok(),
            });
            let streaming = review.decision.inspect_err(|_| outage = Outage::Review)?;
            if begin.elapsed() >= review_limit {
                outage = Outage::Review;
                return Err(UNAVAILABLE);
            }
            let frame = submission
                .wire(&self.route.target.authority, streaming)
                .map_err(|_| INVALID)?;
            drop(submission);
            current()?;
            let mut stopped = None;
            let sent =
                self.route
                    .target
                    .transport
                    .send(frame, &mut tls, &mut response_started, || {
                        current().map_err(|why| {
                            stopped = Some(why);
                            io::ErrorKind::PermissionDenied.into()
                        })
                    });
            sent.map_err(|error| {
                if upstream::may_have_sent(&error) {
                    Finding::new(Verdict::UpstreamError, Location::Request)
                } else {
                    // A transport failure before the first application byte
                    // differs from revocation by the local authorization guard.
                    stopped.unwrap_or_else(|| {
                        outage = Outage::Provider;
                        UNAVAILABLE
                    })
                }
            })
        };
        let finding = match release() {
            Ok(()) => Finding::new(Verdict::Sent, Location::Request),
            Err(reason) => reason,
        };
        // A filename, an inline attachment or an arbitrary URL alone cannot
        // identify an independent upload. Both ends must authorize Files.
        let operation = if observed == Some(Protocol::Files) && self.admits(Protocol::Files) {
            crate::Operation::FileUpload
        } else {
            crate::Operation::Request
        };
        // An application can observe the terminal decision even if the desktop
        // notification channel is unavailable. Closing a card cannot resume it.
        let reply = if !response_started && finding.verdict != Verdict::Sent && owns() {
            let written = http::reject_for(&mut tls, finding, operation).and_then(|()| tls.flush());
            #[cfg(all(test, windows))]
            if rejection.is_some() && written.is_ok() {
                self.checkpoint(tests::ReviewStage::RejectionFlushed);
            }
            written
        } else {
            Ok(())
        };
        // Never publish unowned, non-model or foreign-session events.
        if observed.is_some() && owns() {
            let event = Event {
                operation,
                verdict: finding.verdict,
                location: finding.location,
                part: finding.part,
                elapsed_us: start.elapsed().as_micros(),
                inspection_us,
            };
            if observed == Some(Protocol::Responses)
                && self.admission.protocol() == Protocol::Responses
                && let Some(period) = period
                && let Ok(mut coverage) = self.coverage.lock()
            {
                coverage.observe_review(
                    crate::protocol::RESPONSES,
                    event.verdict,
                    fully_parsed,
                    outage,
                    period,
                );
                self.changed.store(true, Ordering::Release);
            }
            notify(event);
        } else {
            // A client FIN or a disconnected but still verified original login
            // may outlive the rejection. Do not invoke the general callback,
            // create a coverage observation, or retain an attachment location.
            #[cfg(windows)]
            if observed.is_some()
                && !response_started
                && let Some((inbox, proof)) = rejection
                && proof.confirm()
            {
                inbox.retain_rejection(operation, finding.verdict);
            }
        }
        reply?;
        tls.conn.send_close_notify();
        tls.flush()
    }
}

struct ServiceLifetime(Arc<Snapshot>);

impl Drop for ServiceLifetime {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

impl LocalGateway {
    pub fn run(
        self,
        notify: impl Fn(Event) + Send + Sync + 'static,
        report: impl FnMut(&str),
    ) -> io::Result<()> {
        self.run_inner(
            notify,
            report,
            #[cfg(windows)]
            std::sync::Weak::new(),
        )
    }

    /// Bind both ordinary notices and deferred risk counts to one mailbox.
    /// A subsequent gateway cannot adopt the previous callback's sender.
    #[cfg(windows)]
    pub fn run_on_desktop(
        self,
        notices: super::notices::Notices,
        report: impl FnMut(&str),
    ) -> io::Result<()> {
        let notices = Arc::new(notices);
        let original = Arc::downgrade(&notices);
        self.run_inner(move |event| notices.submit(event), report, original)
    }

    fn run_inner(
        self,
        notify: impl Fn(Event) + Send + Sync + 'static,
        mut report: impl FnMut(&str),
        #[cfg(windows)] original: std::sync::Weak<super::notices::Notices>,
    ) -> io::Result<()> {
        if !self.has_verified_route() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let watch = Arc::new(ChangeGuard::arm()?);
        let mut endpoints = Vec::new();
        for route in self.routes {
            if route.candidate.bind().is_err() {
                continue;
            }
            let endpoint = Endpoint::listen(
                self.snapshot.clone(),
                route,
                Admission::Adapter(watch.clone()),
                TcpListener::bind,
            )?;
            #[cfg(windows)]
            let endpoint = {
                let mut endpoint = endpoint;
                Arc::get_mut(&mut endpoint.session)
                    .ok_or(io::ErrorKind::InvalidData)?
                    .original_inbox = original.clone();
                endpoint
            };
            endpoint.listener.set_nonblocking(true)?;
            endpoints.push(endpoint);
        }
        if endpoints.is_empty() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let result = Self::dispatch(self.snapshot, &endpoints, notify, &mut report);
        for endpoint in &endpoints {
            endpoint.session.stopped(&mut report);
        }
        result
    }

    fn dispatch(
        snapshot: Arc<Snapshot>,
        endpoints: &[Endpoint],
        notify: impl Fn(Event) + Send + Sync + 'static,
        report: &mut dyn FnMut(&str),
    ) -> io::Result<()> {
        let (tx, rx) = mpsc::sync_channel::<(Arc<Session>, TcpStream, Instant)>(24);
        let queue = Arc::new(Mutex::new(rx));
        let notify = Arc::new(notify);
        // Drop this before disconnecting the queue on every error or unwind.
        let _lifetime = ServiceLifetime(snapshot.clone());
        for _ in 0..8 {
            let queue = queue.clone();
            let notify = notify.clone();
            let snapshot = snapshot.clone();
            std::thread::Builder::new()
                .stack_size(4 * 1024 * 1024)
                .spawn(move || {
                    // Revoke on worker loss even if no new request arrives.
                    // Normal shutdown already revoked before closing the queue.
                    let _worker = ServiceLifetime(snapshot);
                    while let Some((session, socket, accepted)) =
                        queue.lock().ok().and_then(|q| q.recv().ok())
                    {
                        if accepted.elapsed() < INPUT_LIMIT && !session.snapshot.revoked() {
                            let _ = session.handle::<NativePeer>(socket, &*notify);
                        }
                    }
                })?;
        }
        // Only workers may keep the receiving end connected.
        drop(queue);
        let mut schedules: Vec<_> = endpoints
            .iter()
            .map(|endpoint| {
                let session = &endpoint.session;
                let binding = session.current_binding()?;
                Ok((binding, Maintenance::new(Instant::now())))
            })
            .collect::<io::Result<_>>()?;
        loop {
            let mut ready = false;
            for (endpoint, (binding, schedule)) in endpoints.iter().zip(&mut schedules) {
                schedule.poll(Instant::now(), &endpoint.session, || Ok(binding), report)?;
                match endpoint.listener.accept() {
                    Ok((socket, _)) => {
                        socket.set_nonblocking(false)?;
                        ready = true;
                        if let Err(mpsc::TrySendError::Disconnected(_)) =
                            tx.try_send((endpoint.session.clone(), socket, Instant::now()))
                        {
                            return Err(io::ErrorKind::BrokenPipe.into());
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => (),
                    Err(e) => return Err(e),
                }
            }
            if !ready {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}
#[cfg(test)]
mod tests;
