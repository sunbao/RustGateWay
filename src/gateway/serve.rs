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
    // A caller without private receipts performs no additional identity
    // check. A failed check must be reported even if later checks succeed.
    #[cfg(windows)]
    fn rejection_origin<'a>(
        &'a self,
        _socket: &'a TcpStream,
        _image: &'a Path,
    ) -> io::Result<Option<rustgateway_peer::RejectionOrigin<'a>>> {
        Ok(None)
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
    ) -> io::Result<Option<rustgateway_peer::RejectionOrigin<'a>>> {
        self.capture_rejection_origin(socket, image)
            .map(Some)
            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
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
    complete_input_for: Option<Protocol>,
    snapshot: Arc<Snapshot>,
    coverage: Mutex<Coverage>,
    admission: Admission,
    changed: AtomicBool,
    #[cfg(windows)]
    original_inbox: std::sync::Weak<super::notices::Notices>,
    #[cfg(test)]
    review_probe: Option<tests::ReviewProbe>,
    #[cfg(test)]
    hello_probe: Option<mpsc::Sender<mpsc::Sender<()>>>,
    #[cfg(test)]
    evidence_wait: Option<mpsc::Sender<()>>,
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
                    | tests::ReceiverProof::FullInput(_)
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
                    if let tests::ReceiverProof::Attributed(operation)
                    | tests::ReceiverProof::FullInput(operation) = proof
                    {
                        binding.in_dedicated_lab(*operation);
                    }
                    match proof {
                        tests::ReceiverProof::FilesOnly => {
                            binding.attest_complete_input_in_lab(Protocol::Files);
                        }
                        tests::ReceiverProof::Temporary | tests::ReceiverProof::FullInput(_) => {
                            binding.attest_complete_input_in_lab(Protocol::Responses);
                        }
                        _ => {}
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
        let (function, complete_input_for) = {
            let binding = admission.binding(&route, &receiver)?;
            (binding.function(), binding.complete_input_for())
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
            complete_input_for,
            snapshot,
            coverage: Mutex::new(Coverage::new(scope, Mode::Configured)),
            admission,
            changed: AtomicBool::new(true),
            #[cfg(windows)]
            original_inbox: std::sync::Weak::new(),
            #[cfg(test)]
            review_probe: None,
            #[cfg(test)]
            hello_probe: None,
            #[cfg(test)]
            evidence_wait: None,
        });
        Ok(Self { listener, session })
    }
}

// The queue, local TLS handshake and HTTP input share the deadline set at
// accept. Review and the response have separate limits.
struct LocalSocket<'a> {
    stream: &'a TcpStream,
    end: Instant,
    remaining: usize,
    before_first_reply: Option<&'a dyn Fn() -> io::Result<()>>,
}
impl LocalSocket<'_> {
    fn time_left(&self) -> io::Result<Duration> {
        self.end
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or_else(|| io::ErrorKind::TimedOut.into())
    }
}
impl Read for LocalSocket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.time_left()?))?;
        if self.remaining == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let limit = self.remaining.min(buf.len());
        let n = self.stream.read(&mut buf[..limit])?;
        self.time_left()?;
        self.remaining -= n;
        Ok(n)
    }
}
impl Write for LocalSocket<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        // The client can queue a complete request before the handshake.
        // Recheck after receiving its hello, before rustls can answer it.
        if let Some(check) = self.before_first_reply {
            check()?;
            self.stream.set_write_timeout(Some(self.time_left()?))?;
        }
        let written = self.stream.write(data)?;
        if written != 0 {
            self.before_first_reply = None;
        }
        Ok(written)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

impl Session {
    fn same_grant(&self, binding: &Binding<'_>) -> bool {
        binding.function() == self.function
            && binding.complete_input_for() == self.complete_input_for
    }

    fn admits(&self, protocol: Protocol) -> bool {
        self.admission.protocol() == protocol && self.route.target.protocols.contains(&protocol)
    }

    fn active(&self) -> bool {
        self.admission.current() && self.route.target.current() && !self.snapshot.revoked()
    }

    fn verified_grant(&self, binding: &Binding<'_>) -> bool {
        self.same_grant(binding)
            && binding
                .confirm_route(
                    &self.receiver.certificate,
                    &self.route.image,
                    &self.route.target.authority,
                )
                .is_ok()
    }

    fn sources_current(&self, binding: &Binding<'_>) -> bool {
        self.active() && self.verified_grant(binding) && self.snapshot.current() && self.active()
    }

    fn retire(&self) {
        self.retire_as(Invalidation::Unavailable);
    }

    fn retire_as(&self, cause: Invalidation) {
        self.snapshot.revoke();
        if let Ok(mut row) = self.coverage.lock() {
            row.invalidate(cause);
            self.changed.store(true, Ordering::Release);
        }
    }

    fn current_binding(&self) -> io::Result<Binding<'_>> {
        let binding = self.admission.binding(&self.route, &self.receiver);
        if !binding.as_ref().is_ok_and(|b| self.same_grant(b)) {
            self.retire();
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
        if !self.active() || !self.verified_grant(binding) {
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
        if !self.active() {
            return Err(UNAVAILABLE);
        }
        Ok(())
    }

    #[cfg(test)]
    fn handle<C: Caller>(&self, socket: TcpStream, notify: &dyn Fn(Event)) -> io::Result<()> {
        self.handle_with_budget::<C>(socket, notify, Instant::now() + INPUT_LIMIT, REVIEW_LIMIT)
    }

    fn handle_with_budget<C: Caller>(
        &self,
        socket: TcpStream,
        notify: &dyn Fn(Event),
        input_end: Instant,
        review_limit: Duration,
    ) -> io::Result<()> {
        let start = Instant::now();
        if socket.local_addr()?.ip() != Ipv4Addr::LOCALHOST
            || socket.peer_addr()?.ip() != Ipv4Addr::LOCALHOST
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let peer = C::identify(&socket)?;
        // Remember only loss, never a successful check. A later lookup
        // cannot make this connection eligible for a reply or observation.
        let lost = std::cell::Cell::new(false);
        let owns = || {
            if !peer.allows(&socket, &self.route.image) {
                lost.set(true);
            }
            !lost.get()
        };
        if !owns() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let binding = self.current_binding()?;
        // A pending connection cannot supply a proof for a later period.
        let period = {
            let mut row = self.coverage.lock().map_err(|_| io::ErrorKind::Other)?;
            self.expire_reviews(&mut row, Instant::now());
            row.period()
        };
        let before_first_reply = || {
            #[cfg(test)]
            if let Some(probe) = &self.hello_probe {
                let (resume, wait) = mpsc::channel();
                probe.send(resume).unwrap();
                wait.recv_timeout(tests::LIMIT).unwrap();
            }
            // This socket can lose its owner while the whole session also
            // becomes invalid. Evaluate both before keeping any prior proof.
            let owner = owns();
            if !self.sources_current(&binding) {
                self.retire();
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            if !owner {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(())
        };
        let mut wire = LocalSocket {
            stream: &socket,
            end: input_end,
            remaining: 2 * http::MAX_BODY,
            before_first_reply: Some(&before_first_reply),
        };
        let mut connection = ServerConnection::new(self.receiver.config.clone())
            .map_err(|_| io::ErrorKind::InvalidData)?;
        connection
            .complete_io(&mut wire)
            .and_then(|_| {
                if connection.is_handshaking()
                    || !owns()
                    || connection.alpn_protocol().is_some_and(|p| p != b"http/1.1")
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                Ok(())
            })
            .inspect_err(|_| {
                // No authenticated observation, even when the peer has already
                // seen a server hello. Only route evidence can retire the route.
                drop(self.refresh_evidence(&binding));
            })?;
        // A later rejection or model response has its own write budget.
        socket.set_write_timeout(Some(INPUT_LIMIT))?;
        let mut tls = rustls::Stream::new(&mut connection, &mut wire);
        let authority = socket.local_addr()?.to_string();
        let mut observed = None;
        let submission =
            Submission::receive(&mut tls, &authority, binding.local_token(), &mut observed);
        if matches!(&submission, Err(e) if e.kind()==io::ErrorKind::PermissionDenied) {
            observed = None;
        }
        // Buffered TLS records and HTTP parsing can finish after the last
        // raw read. An interrupted upload is not a stable format denial.
        let input_expired = Instant::now() >= input_end
            || matches!(&submission, Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock));
        let mut inspection_us = 0;
        let mut fully_parsed = false;
        let mut response_started = false;
        let mut outage = Outage::Session;
        #[cfg(windows)]
        let mut rejection = None;
        let release = || -> Result<(), Finding> {
            if input_expired {
                return Err(CANCELLED);
            }
            let submission = submission.map_err(|_| INVALID)?;
            let path = &submission.request.path;
            let protocol = Protocol::for_path(path).ok_or(INVALID)?;
            // Valid HTTP framing does not establish a logical boundary.
            // Never send a draft delta or file slice to collect the rest.
            if !self.admits(protocol)
                || binding.complete_input_for() != Some(protocol)
                || (protocol == Protocol::Files && self.snapshot.independent_uploads != Some(true))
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
            let origin = if let Some(inbox) = self.original_inbox.upgrade() {
                let proof = peer
                    .rejection_origin(&socket, &self.route.image)
                    .map_err(|_| {
                        // The Windows capture revalidates the login, process
                        // and TCP owner. Losing one retires this caller only.
                        lost.set(true);
                        UNAVAILABLE
                    })?;
                proof.map(|proof| (inbox, proof))
            } else {
                None
            };
            #[cfg(test)]
            self.checkpoint(tests::ReviewStage::Received);
            let begin = Instant::now();
            let review_end = begin + review_limit;
            if protocol == Protocol::Responses {
                self.coverage
                    .lock()
                    .map_err(|_| UNAVAILABLE)?
                    .watch_review(review_end);
            }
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
            let unavailable =
                matches!(review.decision, Err(f) if f.verdict == Verdict::Unavailable);
            let checked_at = if protocol == Protocol::Responses {
                let mut row = self.coverage.lock().map_err(|_| UNAVAILABLE)?;
                let now = Instant::now();
                self.expire_reviews(&mut row, now);
                if row.finish_review(review_end, unavailable) {
                    self.changed.store(true, Ordering::Release);
                }
                now
            } else {
                Instant::now()
            };
            if checked_at >= review_end || unavailable {
                // A real risk still belongs to the person who submitted it.
                outage = Outage::Review;
                return Err(match review.decision {
                    Err(finding) if finding.verdict.status() == 403 => finding,
                    _ => UNAVAILABLE,
                });
            }
            let streaming = review.decision?;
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
                    let unreachable = upstream::unreachable(&error);
                    if unreachable && protocol == Protocol::Responses {
                        // Route evidence is independent of the caller's right
                        // to receive a reply. Retire it before publishing 502,
                        // even if the caller exits during the final checks.
                        let Ok(mut row) = self.coverage.lock() else {
                            self.snapshot.revoke();
                            return UNAVAILABLE;
                        };
                        row.invalidate(Invalidation::UpstreamUnavailable);
                        self.changed.store(true, Ordering::Release);
                    }
                    // A provider failure can overlap a local cancellation,
                    // policy replacement or loss of the caller. Local checks
                    // are authoritative even when lookup itself never returned.
                    stopped.unwrap_or_else(|| match current() {
                        Err(reason) => reason,
                        Ok(()) if unreachable => {
                            Finding::new(Verdict::UpstreamUnreachable, Location::Request)
                        }
                        Ok(()) => UNAVAILABLE,
                    })
                }
            })
        };
        let mut finding = match release() {
            Ok(()) => Finding::new(Verdict::Sent, Location::Request),
            Err(reason) => reason,
        };
        // A cancellation or an early rejection can precede the disk checks
        // in authorize(). Check the session independently of socket liveness.
        // Neither a FIN nor a stale policy is evidence of stable blocking.
        let risk = finding.verdict.status() == 403;
        let incomplete = finding.verdict == Verdict::Incomplete;
        let admitted = observed.is_some_and(|protocol| self.admits(protocol));
        let rejected =
            admitted && !matches!(finding.verdict, Verdict::Sent | Verdict::UpstreamError);
        let stale_at_reply = rejected && !self.sources_current(&binding);
        if stale_at_reply {
            // Withdrawal at the refusal boundary is irreversible, including
            // when the underlying file is immediately restored.
            self.snapshot.revoke();
        }
        let report_outage = stale_at_reply && !risk;
        if report_outage {
            outage = Outage::Session;
            finding = UNAVAILABLE;
        } else if admitted && incomplete && !http::waiting(&socket) {
            finding = CANCELLED;
        }
        // A filename, an inline attachment or an arbitrary URL alone cannot
        // identify an independent upload. Both ends must authorize Files.
        let operation = if observed == Some(Protocol::Files) && admitted {
            crate::Operation::FileUpload
        } else {
            crate::Operation::Request
        };
        // An application can observe the terminal decision even if the desktop
        // notification channel is unavailable. Closing a card cannot resume it.
        let reply = if !response_started && finding.verdict != Verdict::Sent && owns() {
            let written = http::reject_for(&mut tls, finding, operation).and_then(|()| tls.flush());
            #[cfg(all(test, windows))]
            if (rejection.is_some()
                || finding.verdict == Verdict::UpstreamUnreachable
                || (finding.verdict == Verdict::Unavailable && matches!(outage, Outage::Review)))
                && written.is_ok()
            {
                self.checkpoint(tests::ReviewStage::RejectionFlushed);
            }
            written
        } else {
            Ok(())
        };
        // Account for the actual verdict even after an interrupted delivery.
        // A caller's loss of identity alone never retires a healthy route.
        let owned = self
            .with_evidence(
                &binding,
                Invalidation::Unavailable,
                || observed.is_some() && owns(),
                |row, owned| {
                    if observed != Some(Protocol::Responses) || !admitted {
                        return;
                    }
                    if incomplete && (!owned || finding.verdict == Verdict::Cancelled) {
                        row.discard_proofs();
                    }
                    if owned {
                        row.observe_review(
                            crate::protocol::RESPONSES,
                            finding.verdict,
                            fully_parsed,
                            outage,
                            period,
                        );
                    }
                    if owned || incomplete {
                        self.changed.store(true, Ordering::Release);
                    }
                },
            )?
            .1;
        // Never publish unowned, non-model or foreign-session events.
        if owned {
            let event = Event {
                operation,
                verdict: finding.verdict,
                location: finding.location,
                part: finding.part,
                elapsed_us: start.elapsed().as_micros(),
                inspection_us,
            };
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
    pub fn run_on_desktop(
        self,
        notices: super::notices::Notices,
        report: impl FnMut(&str),
    ) -> io::Result<()> {
        let notices = Arc::new(notices);
        #[cfg(windows)]
        let original = Arc::downgrade(&notices);
        #[cfg(windows)]
        return self.run_inner(move |event| notices.submit(event), report, original);
        #[cfg(not(windows))]
        self.run_inner(move |event| notices.submit(event), report)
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
                    while let Some((session, socket, input_end)) =
                        queue.lock().ok().and_then(|q| q.recv().ok())
                    {
                        if Instant::now() < input_end && !session.snapshot.revoked() {
                            let _ = session.handle_with_budget::<NativePeer>(
                                socket,
                                &*notify,
                                input_end,
                                REVIEW_LIMIT,
                            );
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
                        let input_end = Instant::now() + INPUT_LIMIT;
                        socket.set_nonblocking(false)?;
                        ready = true;
                        if let Err(mpsc::TrySendError::Disconnected(_)) =
                            tx.try_send((endpoint.session.clone(), socket, input_end))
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
