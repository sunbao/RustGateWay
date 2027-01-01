//! Keep observations of TLS termination separate from plaintext counts.
use super::*;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Evidence {
    // Only an authenticated close followed by a clean TCP FIN yields a count.
    Closed(usize),
    // Never a stand-alone proof of a certificate failure. The caller must
    // correlate this with a typed certificate error from its pinned client.
    HandshakeAlert(rustls::AlertDescription),
    // The peer sent a valid ClientHello, then no further TLS bytes at all.
    StoppedAfterHello,
    // The only other bytes were a complete TLS 1.3 compatibility CCS.
    // This alone says nothing about the cause of the handshake failure.
    StoppedAfterCompatibility,
}

pub(super) fn certificate_alert(error: &io::Error) -> Option<rustls::AlertDescription> {
    if error.kind() != io::ErrorKind::InvalidData {
        return None;
    }
    match error.get_ref()?.downcast_ref::<rustls::Error>()? {
        rustls::Error::InvalidCertificate(
            reason @ (rustls::CertificateError::UnknownIssuer
            | rustls::CertificateError::BadSignature),
        ) => Some(reason.clone().into()),
        _ => None,
    }
}

// Bound a single public record at a time. Feeding multiple records into rustls
// together can hide an incomplete tail behind a close_notify or a fatal alert.
fn next_record(wire: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut record = vec![0; 5];
    if wire.read(&mut record[..1])? == 0 {
        return Ok(None);
    }
    wire.read_exact(&mut record[1..])?;
    let length = u16::from_be_bytes([record[3], record[4]]) as usize;
    if length == 0 || length > 18 * 1024 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    record.resize(5 + length, 0);
    wire.read_exact(&mut record[5..])?;
    Ok(Some(record))
}

fn finish(wire: &mut impl Read, evidence: Evidence) -> io::Result<Evidence> {
    if wire.read(&mut [0; 1])? != 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(evidence)
}

fn single_hello(record: &[u8]) -> bool {
    record.len() >= 9
        && record[0] == 22
        && record[5] == 1
        && u32::from_be_bytes([0, record[6], record[7], record[8]]) as usize == record.len() - 9
}

fn capture(
    wire: &mut (impl Read + Write),
    recipient: &Receiver,
    expected_name: Option<&str>,
    after_hello: impl FnOnce() -> io::Result<()>,
) -> io::Result<Evidence> {
    assert_eq!(recipient.config.max_early_data_size, 0);
    let mut server = ServerConnection::new(recipient.config.clone()).unwrap();
    let mut hello = Some(after_hello);
    let mut preflight = None;
    let mut count = 0;
    let end = Instant::now() + LIMIT;
    for index in 0..32 {
        if Instant::now() >= end {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let Some(record) = next_record(wire)? else {
            return preflight
                .filter(|_| server.is_handshaking() && count == 0)
                .ok_or_else(|| io::ErrorKind::UnexpectedEof.into());
        };
        let before_finish = preflight.is_some();
        preflight = (matches!(preflight, Some(Evidence::StoppedAfterHello))
            && server.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3)
            && record == b"\x14\x03\x03\x00\x01\x01")
            .then_some(Evidence::StoppedAfterCompatibility);
        let mut bytes = record.as_slice();
        while !bytes.is_empty() {
            if server.read_tls(&mut bytes)? == 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let state = match server.process_new_packets() {
                Ok(state) => state,
                Err(rustls::Error::AlertReceived(alert))
                    if before_finish
                        && server.is_handshaking()
                        && count == 0
                        && bytes.is_empty() =>
                {
                    return finish(wire, Evidence::HandshakeAlert(alert));
                }
                Err(_) => return Err(io::ErrorKind::InvalidData.into()),
            };
            let available = state.plaintext_bytes_to_read();
            if available > 0 {
                count += available;
                if server.is_handshaking() || count > crate::http::MAX_HEADER {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let drained =
                    io::copy(&mut server.reader().take(available as u64), &mut io::sink())?;
                if drained != available as u64 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
            }
            if state.peer_has_closed() {
                if server.is_handshaking() || hello.is_some() || !bytes.is_empty() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return finish(wire, Evidence::Closed(count));
            }
            if server.wants_write() {
                if let Some(action) = hello.take() {
                    if index != 0
                        || !single_hello(&record)
                        || !server.is_handshaking()
                        || server.server_name() != expected_name
                        || server.alpn_protocol() != Some(b"http/1.1")
                        || !bytes.is_empty()
                    {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    action()?;
                    preflight = Some(Evidence::StoppedAfterHello);
                }
                // One bounded handshake flight minimizes unread peer data
                // when the client deliberately stops before its next write.
                let mut flight = Vec::new();
                while server.wants_write() {
                    if server.write_tls(&mut flight)? == 0 {
                        return Err(io::ErrorKind::WriteZero.into());
                    }
                }
                wire.write_all(&flight)?;
                wire.flush()?;
            }
        }
    }
    Err(io::ErrorKind::InvalidData.into())
}

fn observe(
    listener: &TcpListener,
    recipient: &Receiver,
    name: Option<&str>,
    after_hello: impl FnOnce() -> io::Result<()>,
) -> io::Result<Evidence> {
    let mut socket = accept_bounded(listener);
    let evidence = capture(&mut socket, recipient, name, after_hello);
    empty(listener);
    evidence
}

pub(super) fn local(listener: &TcpListener, recipient: &Receiver) -> io::Result<Evidence> {
    observe(listener, recipient, None, || Ok(()))
}

pub(super) fn provider(
    lab: &Lab,
    after_hello: impl FnOnce() -> io::Result<()>,
) -> io::Result<Evidence> {
    observe(
        &lab.receiver,
        &lab.identity,
        Some("api.example.invalid"),
        after_hello,
    )
}

// Mirror the gateway's scalar Write interface. On a certificate error rustls
// attempts one final write, which can carry just the compatibility CCS.
struct Scalar(TcpStream);

impl Read for Scalar {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Scalar {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub(super) enum CertificateFailure {
    UntrustedRoot,
    OtherName(&'static str),
}

// Verify the very same leaf under its own DNS name on an independent
// loopback socket. This does not send the application's request.
fn accepted_name(recipient: &Receiver, root: &CertificateDer<'static>, name: &'static str) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    thread::scope(|s| {
        let receiver = s.spawn(|| observe(&listener, recipient, Some(name), || Ok(())));
        let mut socket = get_socket(listener.local_addr().unwrap()).unwrap();
        let mut client = pinned_client(root, name);
        client.complete_io(&mut socket).unwrap();
        assert!(!client.is_handshaking());
        assert!(
            client.peer_certificates().and_then(|certs| certs.first())
                == Some(&recipient.certificate)
        );
        let probe = b"fixture-probe";
        let mut tls = StreamOwned::new(client, socket);
        tls.write_all(probe).unwrap();
        tls.conn.send_close_notify();
        tls.flush().unwrap();
        tls.sock.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(
            receiver.join().unwrap().unwrap(),
            Evidence::Closed(probe.len())
        );
    });
}

pub(super) fn provider_control(
    recipient: &Receiver,
    root: &CertificateDer<'static>,
    failure: CertificateFailure,
) -> Evidence {
    let host = "api.example.invalid";
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    thread::scope(|s| {
        let receiver = s.spawn(|| observe(&listener, recipient, Some(host), || Ok(())));
        let mut wire = Scalar(get_socket(listener.local_addr().unwrap()).unwrap());
        let mut client = pinned_client(root, host);
        let error = client.complete_io(&mut wire).unwrap_err();
        drop(wire);
        let actual = receiver.join().unwrap().unwrap();
        let expected = match failure {
            CertificateFailure::UntrustedRoot => {
                certificate_alert(&error).expect("missing rejection of the provider trust root")
            }
            CertificateFailure::OtherName(name) => {
                assert_ne!(host, name);
                assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                let Some(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::NotValidForNameContext {
                        expected,
                        presented,
                    },
                )) = error
                    .get_ref()
                    .and_then(|e| e.downcast_ref::<rustls::Error>())
                else {
                    panic!("missing typed provider name mismatch");
                };
                assert!(*expected == ServerName::try_from(host).unwrap());
                assert!(presented.len() == 1 && presented[0].contains(name));
                assert!(certificate_alert(&error).is_none());
                accepted_name(recipient, root, name);
                rustls::AlertDescription::BadCertificate
            }
        };
        assert!(
            actual == Evidence::HandshakeAlert(expected)
                || actual == Evidence::StoppedAfterCompatibility
        );
        actual
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Shutdown;

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Tail {
        Clean,
        Later,
        BareFin,
        Partial,
        Corrupt,
        AfterClose,
    }

    fn sample(first: bool, tail: Tail) -> (usize, io::Result<Evidence>) {
        let lab = Lab::new();
        let frame = lab.frame("/v1/responses", SAFE);
        let addr = lab.receiver.local_addr().unwrap();
        let report = thread::scope(|s| {
            let seen = s.spawn(|| local(&lab.receiver, &lab.identity));
            let mut client = connect(addr, &lab.identity).unwrap();
            if first {
                client.write_all(frame.as_bytes()).unwrap();
                client.flush().unwrap();
            }
            match tail {
                Tail::Clean | Tail::Later => {
                    if tail == Tail::Later {
                        thread::sleep(Duration::from_millis(40));
                        assert!(!seen.is_finished());
                        client.write_all(frame.as_bytes()).unwrap();
                        client.flush().unwrap();
                    }
                    client.conn.send_close_notify();
                    client.flush().unwrap();
                }
                Tail::BareFin => {}
                Tail::Partial | Tail::Corrupt | Tail::AfterClose => {
                    let mut record = Vec::new();
                    if tail == Tail::AfterClose {
                        client.conn.send_close_notify();
                    } else {
                        client.conn.writer().write_all(frame.as_bytes()).unwrap();
                    }
                    while client.conn.wants_write() {
                        assert!(client.conn.write_tls(&mut record).unwrap() > 0);
                    }
                    if tail == Tail::Partial {
                        record.pop().unwrap();
                    } else if tail == Tail::AfterClose {
                        record.push(23);
                    } else {
                        *record.last_mut().unwrap() ^= 1;
                    }
                    client.sock.write_all(&record).unwrap();
                }
            }
            client.sock.shutdown(Shutdown::Write).unwrap();
            seen.join().unwrap()
        });
        (frame.len(), report)
    }

    #[test]
    fn authenticated_close_distinguishes_empty_one_and_late_second_messages() {
        for (first, tail, copies) in [
            (false, Tail::Clean, 0),
            (true, Tail::Clean, 1),
            (true, Tail::Later, 2),
        ] {
            let (size, evidence) = sample(first, tail);
            assert_eq!(evidence.unwrap(), Evidence::Closed(size * copies));
        }
    }

    #[test]
    fn disconnected_tls_session_is_not_a_plaintext_count() {
        for first in [false, true] {
            assert!(sample(first, Tail::BareFin).1.is_err());
        }
    }

    #[test]
    fn interrupted_tls_record_invalidates_the_measurement() {
        for first in [false, true] {
            assert!(sample(first, Tail::Partial).1.is_err());
        }
    }

    #[test]
    fn corrupt_tls_record_invalidates_the_measurement() {
        for first in [false, true] {
            assert!(sample(first, Tail::Corrupt).1.is_err());
        }
    }

    #[test]
    fn trailing_byte_after_close_cannot_hide_behind_a_clean_tls_end() {
        for first in [false, true] {
            assert!(sample(first, Tail::AfterClose).1.is_err());
        }
    }

    // Fault injection at the read boundary is deterministic across OSes.
    // The preceding ClientHello is generated and decoded by the real TLS stack.
    struct Interrupted<'a> {
        bytes: &'a [u8],
        end: Option<io::ErrorKind>,
    }

    impl Read for Interrupted<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.bytes.is_empty()
                && let Some(kind) = self.end
            {
                return Err(kind.into());
            }
            self.bytes.read(buf)
        }
    }

    impl Write for Interrupted<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn after_hello(tail: &[u8], end: Option<io::ErrorKind>) -> io::Result<Evidence> {
        let recipient = Receiver::new().unwrap();
        let mut client = pinned_client(&recipient.certificate, "127.0.0.1");
        let mut bytes = Vec::new();
        while client.wants_write() {
            assert!(client.write_tls(&mut bytes).unwrap() > 0);
        }
        bytes.extend_from_slice(tail);
        let mut wire = Interrupted { bytes: &bytes, end };
        capture(&mut wire, &recipient, None, || Ok(()))
    }

    #[test]
    fn socket_errors_after_hello_are_neither_certificate_rejections_nor_counts() {
        for kind in [
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::ConnectionAborted,
            io::ErrorKind::BrokenPipe,
            io::ErrorKind::TimedOut,
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::InvalidData,
        ] {
            let err = after_hello(&[], Some(kind)).unwrap_err();
            assert_eq!(err.kind(), kind);
            assert!(certificate_alert(&err).is_none());
        }
    }

    #[test]
    fn pre_handshake_fin_is_distinct_from_an_interrupted_record() {
        assert_eq!(after_hello(&[], None).unwrap(), Evidence::StoppedAfterHello);
        let compatibility = b"\x14\x03\x03\x00\x01\x01";
        assert_eq!(
            after_hello(compatibility, None).unwrap(),
            Evidence::StoppedAfterCompatibility
        );
        for n in 1..compatibility.len() {
            assert_eq!(
                after_hello(&compatibility[..n], None).unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        assert!(after_hello(b"\x14\x03\x03\x00\x01\x01\x17", None).is_err());
    }
}
