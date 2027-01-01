//! NETransparentProxyProvider system-extension entry. The native adapter
//! receives only an exact registered destination, never a system-wide key.
#![allow(
    deprecated,
    reason = "The macOS 13.3 deployment API uses NWHostEndpoint"
)]
use super::Scope;
use block2::{DynBlock, RcBlock};
use objc2::{
    AnyThread, ClassType, Message, define_class,
    rc::{Retained, autoreleasepool},
    runtime::AnyObject,
};
use objc2_foundation::{
    NSArray, NSData, NSDictionary, NSError, NSHomeDirectory, NSObjectProtocol, NSString, ns_string,
};
use objc2_network_extension::{
    NEAppProxyFlow, NEAppProxyTCPFlow, NEAppProxyUDPFlow, NENetworkRule, NENetworkRuleProtocol,
    NEProvider, NEProviderStopReason, NETransparentProxyNetworkSettings,
    NETransparentProxyProvider, NWEndpoint, NWHostEndpoint,
};
use rustgateway::secure::{FlowStream, HttpsReview};
use std::{
    fs,
    io::{self, Cursor, Read, Write},
    net::SocketAddr,
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

const LIMIT: Duration = Duration::from_secs(10);
static ACTIVE: Mutex<Option<Arc<Session>>> = Mutex::new(None);

struct Session {
    review: HttpsReview,
    scope: Scope,
    ready: AtomicBool,
    count: AtomicUsize,
}
impl Session {
    fn load() -> Option<Arc<Self>> {
        // Native container only. Never ship keys inside a signed bundle.
        let dir = PathBuf::from(NSHomeDirectory().to_string())
            .join("Library/Application Support/RustGateway");
        let root = fs::symlink_metadata(&dir).ok()?;
        if !root.is_dir() || root.mode() & 0o077 != 0 {
            return None;
        }
        for file in [
            "application.txt",
            "service.json",
            "service-key.pem",
            "service.pem",
            "policy.json",
        ] {
            let meta = fs::symlink_metadata(dir.join(file)).ok()?;
            if !meta.is_file()
                || meta.uid() != root.uid()
                || meta.mode() & 0o077 != 0
                || meta.nlink() != 1
                || meta.len() > 131072
            {
                return None;
            }
        }
        let review = HttpsReview::load(&dir).ok()?;
        let source = fs::read_to_string(dir.join("application.txt")).ok()?;
        let mut lines = source.lines();
        let scope = Scope::new(
            lines.next()?,
            lines.next()?,
            review.host(),
            review.destination(),
        )?;
        if lines.next().is_some() {
            return None;
        }
        Some(Arc::new(Self {
            review,
            scope,
            ready: AtomicBool::new(false),
            count: AtomicUsize::new(0),
        }))
    }
    fn current(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
    fn admit(self: &Arc<Self>, flow: &NEAppProxyFlow) -> Option<()> {
        if !self.current() {
            return None;
        }
        let tcp = flow.downcast_ref::<NEAppProxyTCPFlow>()?;
        // SAFETY: all metadata and endpoints belong to this delivered flow.
        // No open or read has taken place, including on unknown destinations.
        let (metadata, endpoint, hint) =
            unsafe { (tcp.metaData(), tcp.remoteEndpoint(), tcp.remoteHostname()) };
        let remote = endpoint.downcast_ref::<NWHostEndpoint>()?;
        let (app, build, host, port) = unsafe {
            (
                metadata.sourceAppSigningIdentifier(),
                metadata.sourceAppUniqueIdentifier(),
                remote.hostname(),
                remote.port(),
            )
        };
        if build.len() > 64
            || !self.scope.accept(
                &app.to_string(),
                &build.to_vec(),
                &host.to_string(),
                &port.to_string(),
                hint.map(|v| v.to_string()).as_deref(),
            )
        {
            return None;
        }
        self.count
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 8).then_some(n + 1)
            })
            .ok()?;
        let permit = Permit(self.clone());
        let channel = NativeStream {
            flow: tcp.retain(),
            buffer: Cursor::new(Vec::new()),
            pending: None,
            timeout: LIMIT,
            opened: false,
        };
        // Exactly one owner issues all NE read/write calls off the provider
        // callback queue. Completion blocks never block that queue.
        let spawned = std::thread::Builder::new()
            .name("review-flow".into())
            .spawn(move || autoreleasepool(|_| channel.run(permit)));
        if spawned.is_err() {
            // The failed worker's captured stream closes the flow in Drop.
            return Some(());
        }
        Some(())
    }
}
struct Permit(Arc<Session>);
impl Drop for Permit {
    fn drop(&mut self) {
        self.0.count.fetch_sub(1, Ordering::AcqRel);
    }
}

fn failure() -> Retained<NSError> {
    // SAFETY: there is no userInfo or externally supplied error content.
    unsafe { NSError::errorWithDomain_code_userInfo(ns_string!("RustGateway.Flow"), 1, None) }
}
fn close(flow: &NEAppProxyFlow, rejected: bool) {
    let error = rejected.then(failure);
    // SAFETY: both directions refer to a retained, provider-owned flow.
    unsafe {
        flow.closeReadWithError(error.as_deref());
        flow.closeWriteWithError(error.as_deref());
    }
}
fn invalid() -> io::Error {
    io::ErrorKind::ConnectionAborted.into()
}
type Pending = mpsc::Receiver<io::Result<Vec<u8>>>;
struct NativeStream {
    flow: Retained<NEAppProxyTCPFlow>,
    buffer: Cursor<Vec<u8>>,
    pending: Option<Pending>,
    timeout: Duration,
    opened: bool,
}
// SAFETY: the sole retained reference moves to one worker before open. No
// UI objects cross threads. The NetworkExtension asynchronous callbacks use
// owned buffers and channels only, and no second native read runs concurrently.
unsafe impl Send for NativeStream {}

impl NativeStream {
    fn run(mut self, permit: Permit) {
        let session = &permit.0;
        if !session.current() || self.open().is_err() {
            return;
        }
        let _ = session.review.serve_provider(
            self,
            || session.current(),
            |event| {
                // Closed vocabulary only. No raw prompts, service identifiers,
                // credentials, app metadata or native errors in the log.
                eprintln!(
                    "review={} location={}",
                    event.verdict.label(),
                    event.location.label()
                );
            },
        );
    }
    fn open(&mut self) -> io::Result<()> {
        let (tx, rx) = mpsc::sync_channel(1);
        let completion = RcBlock::new(move |error: *mut NSError| {
            let _ = tx.try_send(error.is_null());
        });
        // SAFETY: NE copies the completion block. Use the system local endpoint.
        unsafe {
            self.flow
                .openWithLocalEndpoint_completionHandler(None, &completion);
        }
        if !rx.recv_timeout(LIMIT).unwrap_or(false) {
            return Err(invalid());
        }
        self.opened = true;
        self.arm();
        Ok(())
    }
    fn arm(&mut self) {
        if self.pending.is_some() {
            return;
        }
        let (tx, rx) = mpsc::sync_channel(1);
        self.pending = Some(rx);
        let callback = RcBlock::new(move |bytes: *mut NSData, error: *mut NSError| {
            // SAFETY: if non-null the NSData is valid only for this callback.
            let data = unsafe { bytes.as_ref() };
            let value = match data {
                Some(data) if error.is_null() && data.len() <= 1024 * 1024 => Ok(data.to_vec()),
                _ => Err(invalid()),
            };
            let _ = tx.try_send(value);
        });
        // SAFETY: at most one pending read, with no retained borrowed buffers.
        unsafe {
            self.flow.readDataWithCompletionHandler(&callback);
        }
    }
}
impl Read for NativeStream {
    fn read(&mut self, dst: &mut [u8]) -> io::Result<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.buffer.position() as usize == self.buffer.get_ref().len() {
            self.arm();
            let pending = self.pending.take().ok_or_else(invalid)?;
            let data = pending
                .recv_timeout(self.timeout)
                .map_err(|_| invalid())??;
            if data.is_empty() {
                return Ok(0);
            }
            self.buffer = Cursor::new(data);
            self.arm();
        }
        self.buffer.read(dst)
    }
}
impl Write for NativeStream {
    fn write(&mut self, src: &[u8]) -> io::Result<usize> {
        if src.is_empty() {
            return Ok(0);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        let completion = RcBlock::new(move |error: *mut NSError| {
            let _ = tx.try_send(error.is_null());
        });
        let bytes = NSData::with_bytes(src);
        // SAFETY: the data is copied and retained until completion or close.
        unsafe {
            self.flow
                .writeData_withCompletionHandler(&bytes, &completion);
        }
        if !rx.recv_timeout(LIMIT).unwrap_or(false) {
            return Err(invalid());
        }
        Ok(src.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
impl FlowStream for NativeStream {
    fn read_limit(&mut self, limit: Duration) -> io::Result<()> {
        self.timeout = limit;
        Ok(())
    }
    fn waiting(&mut self) -> bool {
        self.buffer.position() as usize == self.buffer.get_ref().len()
            && self
                .pending
                .as_ref()
                .is_some_and(|rx| matches!(rx.try_recv(), Err(mpsc::TryRecvError::Empty)))
    }
}
impl Drop for NativeStream {
    fn drop(&mut self) {
        close(&self.flow, !self.opened);
    }
}

fn settings(peer: SocketAddr) -> Retained<NETransparentProxyNetworkSettings> {
    let address = NSString::from_str(&peer.ip().to_string());
    // SAFETY: fixed non-wildcard numeric endpoint, full address prefix and
    // port 443 only. Include UDP to close QUIC for that endpoint explicitly.
    unsafe {
        let remote = NWHostEndpoint::endpointWithHostname_port(&address, ns_string!("443"));
        let rule = NENetworkRule::initWithDestinationNetwork_prefix_protocol(
            NENetworkRule::alloc(),
            &remote,
            if peer.is_ipv4() { 32 } else { 128 },
            NENetworkRuleProtocol::Any,
        );
        let config = NETransparentProxyNetworkSettings::initWithTunnelRemoteAddress(
            NETransparentProxyNetworkSettings::alloc(),
            &address,
        );
        config.setIncludedNetworkRules(Some(&NSArray::from_retained_slice(&[rule])));
        config
    }
}

define_class!(
    // SAFETY: NETransparentProxyProvider is the documented subclass point.
    // No additional instance state is required. One active provider per process.
    #[unsafe(super = NETransparentProxyProvider)]
    #[name = "RustGatewayProvider"]
    struct Provider;
    unsafe impl NSObjectProtocol for Provider {}
    impl Provider {
        #[unsafe(method(startProxyWithOptions:completionHandler:))]
        fn start(&self,_options:Option<&NSDictionary<NSString,AnyObject>>,done:&DynBlock<dyn Fn(*mut NSError)>) {
            let Some(session)=Session::load() else {
                done.call((Retained::as_ptr(&failure()).cast_mut(),));return;
            };
            if !ACTIVE.lock().is_ok_and(|mut state|{
                if state.is_some(){return false;}
                *state=Some(session.clone()); true
            }) {done.call((Retained::as_ptr(&failure()).cast_mut(),));return;}
            let config=settings(session.scope.service);
            let done=done.copy();
            let finish=RcBlock::new(move|error:*mut NSError|{
                let current=ACTIVE.lock().is_ok_and(|mut state|{
                    if !state.as_ref().is_some_and(|v|Arc::ptr_eq(v,&session)){return false;}
                    if error.is_null() {session.ready.store(true,Ordering::Release);}
                    else {*state=None;}
                    true
                });
                if current {done.call((error,));} else {done.call((Retained::as_ptr(&failure()).cast_mut(),));}
            });
            // SAFETY: setting application is asynchronous. Flow admission stays
            // closed until the OS reports success for this exact generation.
            unsafe{self.setTunnelNetworkSettings_completionHandler(Some(&config),Some(&finish));}
        }
        #[unsafe(method(stopProxyWithReason:completionHandler:))]
        fn stop(&self,_reason:NEProviderStopReason,done:&DynBlock<dyn Fn()>) {
            if let Ok(mut state)=ACTIVE.lock() && let Some(session)=state.take(){
                session.ready.store(false,Ordering::Release);
            }
            done.call(());
        }
        #[unsafe(method(handleNewFlow:))]
        fn handle(&self,flow:&NEAppProxyFlow)->bool{
            let session=ACTIVE.lock().ok().and_then(|s|s.clone());
            if session.and_then(|s|s.admit(flow)).is_none(){close(flow,true);}
            // A transparent provider returning NO would allow direct routing.
            true
        }
        #[unsafe(method(handleNewUDPFlow:initialRemoteEndpoint:))]
        fn datagram(&self,flow:&NEAppProxyUDPFlow,_remote:&NWEndpoint)->bool{
            close(flow,true);true
        }
    }
);

unsafe extern "C" {
    fn dispatch_main() -> !;
}
pub fn run() -> ! {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("RustGateway provider stopped. Protection unavailable.")
    }));
    let _ = Provider::class();
    // SAFETY: system extension process entry on the main thread.
    unsafe {
        NEProvider::startSystemExtensionMode();
        dispatch_main()
    }
}
