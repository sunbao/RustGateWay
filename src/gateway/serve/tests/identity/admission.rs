//! A pinned local receiver which has lost its permit may still own its port.
//! A refusal after receiving an HTTP body is too late for a new TLS session.
use super::*;
use crate::gateway::coverage::{Invalidation, Protection};

/// Only lengths cross this observer. The first TLS record must be exactly
/// the client's hello. Any subsequent write or reply invalidates that proof.
struct AfterHello {
    socket: TcpStream,
    read: usize,
    written: usize,
}

impl Read for AfterHello {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.socket.read(buf)?;
        self.read += n;
        Ok(n)
    }
}

impl Write for AfterHello {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.socket.write(buf)?;
        self.written += n;
        Ok(n)
    }
    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        // Preserve the socket's writev behavior. A best-effort fatal alert
        // can follow a compatibility record in the same write.
        let n = self.socket.write_vectored(bufs)?;
        self.written += n;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.socket.flush()
    }
}

// Use exactly the same pinned submission for success, wrong identity,
// lost permit, stopped listener and recovery. No direct transport is supplied.
pub(in super::super) struct Trace {
    pub server_bytes: usize,
    pub after_hello: usize,
    pub authenticated: bool,
}

impl Default for Trace {
    fn default() -> Self {
        Self {
            server_bytes: usize::MAX,
            after_hello: usize::MAX,
            authenticated: false,
        }
    }
}

pub(in super::super) fn pinned_exchange(
    address: SocketAddr,
    pin: &CertificateDer<'static>,
    frame: &str,
    trace: &mut Trace,
) -> io::Result<String> {
    assert!(address.ip().is_loopback() && frame.contains("Authorization: Bearer "));
    let mut client = pinned_client(pin, "127.0.0.1");
    client.writer().write_all(frame.as_bytes())?;
    let mut hello = Vec::new();
    client.write_tls(&mut hello)?;
    assert!(hello.len() >= 9 && hello[0] == 22 && hello[5] == 1);
    assert_eq!(
        u16::from_be_bytes([hello[3], hello[4]]) as usize + 5,
        hello.len()
    );
    assert_eq!(
        u32::from_be_bytes([0, hello[6], hello[7], hello[8]]) as usize + 9,
        hello.len()
    );
    assert!(!client.wants_write() && client.is_handshaking());
    let mut socket = get_socket(address)?;
    socket.write_all(&hello)?;
    let mut wire = AfterHello {
        socket,
        read: 0,
        written: 0,
    };
    let handshake = client.complete_io(&mut wire);
    *trace = Trace {
        server_bytes: wire.read,
        after_hello: wire.written,
        authenticated: !client.is_handshaking(),
    };
    handshake?;
    assert!(trace.authenticated);
    let mut tls = rustls::Stream::new(&mut client, &mut wire);
    tls.flush()?;
    let mut response = String::new();
    tls.read_to_string(&mut response)?;
    Ok(response)
}

pub(in super::super) fn stopped_before_data<C: Caller>(
    lab: &Lab,
    pin: &CertificateDer<'static>,
    frame: &str,
) {
    refuses_hello::<C>(lab, |trace| pinned_exchange(lab.addr(), pin, frame, trace));
}

pub(in super::super) fn refuses_hello<C: Caller>(
    lab: &Lab,
    attempt: impl FnOnce(&mut Trace) -> io::Result<String>,
) {
    let before = lab.events.lock().unwrap().len();
    let prior = json!(lab.endpoint.session.coverage.lock().unwrap().latest());
    // Sentinel values must be replaced by the live client, never assumed.
    let mut trace = Trace::default();
    let (handshake, handled) = thread::scope(|s| {
        let gateway = s.spawn(|| lab.operate::<C>());
        (attempt(&mut trace), gateway.join().unwrap())
    });
    lab.no_connection();
    empty(&lab.endpoint.listener);
    println!(
        "pinned session: server_tls_bytes={} client_bytes_after_hello={} extra_events={}",
        trace.server_bytes,
        trace.after_hello,
        lab.events.lock().unwrap().len() - before
    );
    assert_eq!((trace.server_bytes, trace.after_hello), (0, 0));
    assert!(!trace.authenticated);
    assert!(handshake.is_err_and(|e| e.kind() == io::ErrorKind::UnexpectedEof));
    assert!(handled.is_err_and(|e| e.kind() == io::ErrorKind::PermissionDenied));
    assert_eq!(lab.events.lock().unwrap().len(), before);
    let row = lab.endpoint.session.coverage.lock().unwrap();
    // An earlier, terminal 503 may still have a diagnostic observation.
    // A rejected handshake cannot create a new one.
    if row.latest().is_some() {
        assert_eq!(json!(row.latest()), prior);
    }
    assert_eq!(row.status().issue, Some(Invalidation::Unavailable));
    assert_eq!(row.status().protection, Protection::Uncovered);
}

#[test]
fn stale_sources_admission_and_target_stop_before_the_first_tls_reply() {
    for fault in [
        "admission",
        "policy.json",
        "gateway.json",
        "expired",
        "revoked",
    ] {
        let mut lab = Lab::new();
        lab.allowed_once(SAFE);
        let frame = lab.frame("/v1/responses", SAFE);
        let session = Arc::get_mut(&mut lab.endpoint.session).unwrap();
        let pin = session.receiver.certificate.clone();
        match fault {
            "admission" => {
                let Admission::Isolated { current, .. } = &session.admission else {
                    unreachable!()
                };
                current.store(false, Ordering::Release);
            }
            "revoked" => session.snapshot.revoke(),
            "expired" => Arc::get_mut(&mut session.route.target)
                .unwrap()
                .expire_after(Duration::ZERO),
            file => {
                let path = lab.folder.join(file);
                let mut data = fs::read(&path).unwrap();
                data.push(b' ');
                fs::write(path, data).unwrap();
                assert!(!session.snapshot.revoked());
            }
        }
        println!("before local handshake fault={fault}");
        stopped_before_data::<SyntheticCaller>(&lab, &pin, &frame);
    }
}
