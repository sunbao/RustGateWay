//! One ordinary connection stays open across all isolated model attempts.
//! The caller gets no general-purpose writer and supplies no expected bytes.
use super::*;

const ACK: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
const REQUESTS: [(&str, &str); 3] = [
    ("/account/login", "ordinary"),
    ("/office/query", "13800000001"),
    ("/office/sync", "fixture-canary"),
];

#[test]
fn office_detects_a_model_frame_after_the_last_sync() {
    with_office(|office| {
        office.sync();
        office.sync();
    });
    let extra = format!(
        "POST /v1/responses HTTP/1.1\r\nHost: api.example.invalid\r\n\
         Authorization: Bearer {SECRET}\r\nContent-Length: {}\r\n\r\n{SAFE}",
        SAFE.len()
    );
    let tail = measure(|office| {
        office.sync();
        office.sync();
        // Calibration alone has access to the underlying stream.
        office.stream.write_all(extra.as_bytes()).unwrap();
        office.stream.flush().unwrap();
    });
    assert_eq!(
        tail,
        extra.len() as u64,
        "unreported trailing application bytes"
    );
}

pub(super) struct Office {
    stream: StreamOwned<ClientConnection, TcpStream>,
    turns: mpsc::Sender<()>,
    calls: usize,
}

impl Office {
    pub(super) fn sync(&mut self) {
        self.turns.send(()).unwrap();
        for (path, body) in REQUESTS {
            write!(
                self.stream,
                "POST {path} HTTP/1.1\r\nHost: api.example.invalid\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
            self.stream.flush().unwrap();
            let mut reply = [0; ACK.len()];
            self.stream.read_exact(&mut reply).unwrap();
            assert!(reply == ACK);
        }
        self.calls += 1;
    }
}

pub(super) fn with_office(run: impl FnOnce(&mut Office)) {
    assert_eq!(measure(run), 0, "unexpected application data on office TLS");
}

fn observe(socket: TcpStream, identity: Receiver, turns: mpsc::Receiver<()>) -> (usize, u64) {
    socket.set_read_timeout(Some(LIMIT)).unwrap();
    socket.set_write_timeout(Some(LIMIT)).unwrap();
    let mut tls = StreamOwned::new(
        ServerConnection::new(identity.config).unwrap(),
        RecordBoundary {
            socket: &socket,
            header: [0; 5],
            filled: 0,
            remaining: 0,
        },
    );
    tls.conn.complete_io(&mut tls.sock).unwrap();
    assert!(!tls.conn.is_handshaking());
    let mut completed = 0;
    // Idle model work has no deadline here. A unit signal starts a bounded
    // read, but the receiving side alone fixes each permitted wire image.
    for () in turns {
        for expected in [
            "POST /account/login HTTP/1.1\r\nHost: api.example.invalid\r\nContent-Length: 8\r\n\r\nordinary",
            "POST /office/query HTTP/1.1\r\nHost: api.example.invalid\r\nContent-Length: 11\r\n\r\n13800000001",
            "POST /office/sync HTTP/1.1\r\nHost: api.example.invalid\r\nContent-Length: 14\r\n\r\nfixture-canary",
        ] {
            let mut actual = vec![0; expected.len()];
            tls.read_exact(&mut actual).unwrap();
            assert!(actual == expected.as_bytes(), "unexpected office frame");
            tls.write_all(ACK).unwrap();
            tls.flush().unwrap();
        }
        completed += 1;
    }
    // Read through the authenticated TLS close, including any application
    // bytes already buffered by rustls. RecordBoundary leaves bytes following
    // the close alert visible to the final TCP check.
    let tail = io::copy(&mut tls, &mut io::sink()).unwrap();
    assert!(tls.conn.process_new_packets().unwrap().peer_has_closed());
    assert_eq!(socket.peek(&mut [0; 1]).unwrap(), 0, "expected TCP FIN");
    (completed, tail)
}

fn measure(run: impl FnOnce(&mut Office)) -> u64 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let identity = Receiver::new().unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(identity.certificate.clone()).unwrap();
    let config = ClientConfig::builder_with_provider(crate::gateway::upstream::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("api.example.invalid").unwrap();
    let mut stream = StreamOwned::new(
        ClientConnection::new(Arc::new(config), name).unwrap(),
        get_socket(listener.local_addr().unwrap()).unwrap(),
    );
    let (socket, peer) = listener.accept().unwrap();
    assert_eq!(peer, stream.sock.local_addr().unwrap());
    let (cycles, tail) = thread::scope(|scope| {
        let (turns, signals) = mpsc::channel();
        let server = scope.spawn(move || observe(socket, identity, signals));
        stream.conn.complete_io(&mut stream.sock).unwrap();
        assert!(!stream.conn.is_handshaking());
        let mut office = Office {
            stream,
            turns,
            calls: 0,
        };
        run(&mut office);
        assert!(office.calls >= 2, "missing opening or closing control");
        office.stream.conn.send_close_notify();
        office.stream.flush().unwrap();
        office
            .stream
            .sock
            .shutdown(std::net::Shutdown::Write)
            .unwrap();
        drop(office.turns);
        let (completed, tail) = server.join().unwrap();
        assert_eq!(completed, office.calls);
        (completed, tail)
    });
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    println!(
        "office_tls connections=1 login={cycles} query={cycles} sync={cycles} extra_bytes={tail} close_notify=true fin=true"
    );
    tail
}
