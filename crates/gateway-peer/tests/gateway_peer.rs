//! Native identity checks use only the test runner and synthetic loopback sockets.
use rustgateway_peer as peer;

#[cfg(not(target_os = "macos"))]
use peer::Peer;
use std::net::{Ipv4Addr, TcpListener, TcpStream};

fn connected() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (accepted, _) = listener.accept().unwrap();
    (client, accepted)
}

#[cfg(windows)]
#[test]
fn matching_recipe_accepts_only_the_verified_connection() {
    let (_client, accepted) = connected();
    let image = std::env::current_exe().unwrap();
    let peer = Peer::identify(&accepted).expect("known loopback caller");
    assert!(peer.allows(&accepted, &image));
    assert!(peer.allows(&accepted.try_clone().unwrap(), &image));
    let (_other, another_socket) = connected();
    assert!(!peer.allows(&another_socket, &image));
}

#[cfg(windows)]
#[test]
fn an_unlisted_image_and_a_bare_filename_are_denied() {
    let (_client, accepted) = connected();
    let image = std::env::current_exe().unwrap();
    let peer = Peer::identify(&accepted).unwrap();
    assert!(!peer.allows(&accepted, &image.with_file_name("unlisted.exe")));
    assert!(!peer.allows(&accepted, std::path::Path::new(image.file_name().unwrap())));
}

#[cfg(windows)]
#[test]
fn a_closed_client_loses_its_approval() {
    use std::io::Read;
    let (client, mut accepted) = connected();
    let image = std::env::current_exe().unwrap();
    let peer = Peer::identify(&accepted).unwrap();
    assert!(peer.allows(&accepted, &image));
    drop(client);
    assert_eq!(accepted.read(&mut [0; 1]).unwrap(), 0);
    assert!(!peer.allows(&accepted, &image));
    assert!(Peer::identify(&accepted).is_err());
}

#[cfg(windows)]
#[test]
fn rejection_origin_only_confirms_the_original_verified_socket() {
    let (_client, accepted) = connected();
    let (_other_client, other) = connected();
    let image = std::env::current_exe().unwrap();
    let peer = Peer::identify(&accepted).unwrap();
    assert!(peer.capture_rejection_origin(&other, &image).is_none());
    assert!(
        peer.capture_rejection_origin(&accepted, &image.with_file_name("other.exe"))
            .is_none()
    );
    let origin: peer::RejectionOrigin<'_> =
        peer.capture_rejection_origin(&accepted, &image).unwrap();
    assert!(origin.confirm());
}

#[cfg(windows)]
#[test]
fn verified_client_fin_after_rejection_preserves_only_the_original_notification() {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::time::Duration;

    let (mut client, accepted) = connected();
    for socket in [&client, &accepted] {
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
    }
    let image = std::env::current_exe().unwrap();
    let peer = Peer::identify(&accepted).unwrap();
    client.write_all(b"input").unwrap();
    (&accepted).read_exact(&mut [0; 5]).unwrap();
    let origin = peer.capture_rejection_origin(&accepted, &image).unwrap();
    (&accepted).write_all(b"denied").unwrap();
    client.read_exact(&mut [0; 6]).unwrap();
    client.shutdown(Shutdown::Write).unwrap();
    assert_eq!((&accepted).read(&mut [0; 1]).unwrap(), 0);
    assert!(!peer.allows(&accepted, &image));
    assert!(Peer::identify(&accepted).is_err());
    assert!(peer.capture_rejection_origin(&accepted, &image).is_none());
    assert!(origin.confirm());
}

#[cfg(windows)]
const CHILD: &str = "RUSTGATEWAY_SYNTHETIC_PEER";

#[cfg(windows)]
fn start_caller(
    listener: &TcpListener,
    image: &std::path::Path,
) -> (std::process::Child, TcpStream) {
    use std::io::Write;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let timeout = Duration::from_secs(10);
    let mut child = Command::new(image)
        .args(["--exact", "client_image_is_distinct_from_same_named_server"])
        .env_clear()
        .env("SystemRoot", std::env::var_os("SystemRoot").unwrap())
        .env(CHILD, "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&listener.local_addr().unwrap().port().to_le_bytes())
        .unwrap();
    let deadline = Instant::now() + timeout;
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(child.try_wait().unwrap().is_none() && Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("test accept failed: {error}"),
        }
    };
    (child, socket)
}

#[cfg(windows)]
#[test]
fn client_image_is_distinct_from_same_named_server() {
    use std::io::{Read, Write};
    use std::time::Duration;

    let timeout = Duration::from_secs(10);
    if std::env::var_os(CHILD).is_some() {
        let mut bytes = [0; 2];
        std::io::stdin().read_exact(&mut bytes).unwrap();
        let mut socket =
            TcpStream::connect((Ipv4Addr::LOCALHOST, u16::from_le_bytes(bytes))).unwrap();
        socket.set_read_timeout(Some(timeout)).unwrap();
        socket.read_exact(&mut [0; 1]).unwrap();
        return;
    }

    // The only executable copied and run here is this synthetic test itself.
    let image = std::env::current_exe().unwrap();
    let directory = image
        .parent()
        .unwrap()
        .join(format!("test-peer-{}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let copy = directory.join(image.file_name().unwrap());
    std::fs::copy(&image, &copy).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (mut child, socket) = start_caller(&listener, &copy);
    let peer = Peer::identify(&socket);
    let accepted_copy = peer.as_ref().is_ok_and(|p| p.allows(&socket, &copy));
    let accepted_server = peer.as_ref().is_ok_and(|p| p.allows(&socket, &image));
    let origin = peer
        .as_ref()
        .ok()
        .and_then(|p| p.capture_rejection_origin(&socket, &copy));
    (&socket).write_all(&[1]).unwrap();
    let exited = child.wait().unwrap();
    let accepted_after_exit = peer.as_ref().is_ok_and(|p| p.allows(&socket, &copy));
    let notice_after_exit = origin.map(|proof| proof.confirm());
    drop(peer);
    std::fs::remove_file(copy).unwrap();
    std::fs::remove_dir(directory).unwrap();
    assert!(exited.success());
    assert!(accepted_copy);
    assert!(!accepted_server);
    assert!(!accepted_after_exit);
    assert_eq!(notice_after_exit, Some(false));
}

// Three invocations of this test program, one Windows login, one listener.
// Keep B connected across A's orderly exit and C's independent connection.
#[cfg(windows)]
#[test]
fn same_image_processes_keep_individual_connections_across_a_restart() {
    use std::io::Write;

    let image = std::env::current_exe().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let (mut first, a) = start_caller(&listener, &image);
    let (mut second, b) = start_caller(&listener, &image);
    assert!(first.id() != second.id());
    let pa = Peer::identify(&a).unwrap();
    let pb = Peer::identify(&b).unwrap();
    let distinct = |p: &Peer, own: &TcpStream, other: &TcpStream| {
        assert!(p.allows(own, &image));
        assert!(!p.allows(other, &image));
        assert!(p.capture_rejection_origin(other, &image).is_none());
    };
    distinct(&pa, &a, &b);
    distinct(&pb, &b, &a);
    let receipt_a = pa.capture_rejection_origin(&a, &image).unwrap();
    let receipt_b = pb.capture_rejection_origin(&b, &image).unwrap();
    (&a).write_all(&[1]).unwrap();
    assert!(first.wait().unwrap().success());
    assert!(!pa.allows(&a, &image));
    assert!(Peer::identify(&a).is_err());
    assert!(pb.allows(&b, &image));

    let (mut third, c) = start_caller(&listener, &image);
    assert!(second.id() != third.id());
    let pc = Peer::identify(&c).unwrap();
    distinct(&pc, &c, &b);
    distinct(&pb, &b, &c);
    distinct(&pc, &c, &a);
    assert!(!pa.allows(&c, &image));
    assert!(pa.capture_rejection_origin(&c, &image).is_none());
    assert!(!receipt_a.confirm());
    assert!(receipt_b.confirm());
    assert!(pc.capture_rejection_origin(&c, &image).unwrap().confirm());
    (&c).write_all(&[1]).unwrap();
    assert!(third.wait().unwrap().success());
    assert!(pb.allows(&b, &image));
    (&b).write_all(&[1]).unwrap();
    assert!(second.wait().unwrap().success());
    assert!(!pb.allows(&b, &image));
    assert!(!pc.allows(&c, &image));
}

// Exercise the unsupported macOS path on development hosts without claiming
// that this ran on a Mac. On a Mac the test must go through platform selection.
#[cfg(not(target_os = "macos"))]
#[path = "../src/macos.rs"]
mod macos;
#[cfg(target_os = "macos")]
use peer as macos;

#[test]
fn macos_tcp_identity_unavailable_before_any_client_claim_is_read() {
    use std::io::{ErrorKind, Read, Write};
    use std::time::Duration;

    let (mut client, mut accepted) = connected();
    accepted
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let claim = format!(
        "X-Process-ID: {}\r\nX-User: fixture\r\nX-Session: fixture\r\n\r\n",
        std::process::id()
    );
    client.write_all(claim.as_bytes()).unwrap();
    // An actual process ID in a header does not establish who wrote the data.
    let image = std::env::current_exe().unwrap();
    let result = macos::Peer::identify(&accepted).map(|peer| peer.allows(&accepted, &image));
    assert_eq!(result.unwrap_err().kind(), ErrorKind::Unsupported);
    let mut original = vec![0; claim.len()];
    accepted.read_exact(&mut original).unwrap();
    assert_eq!(original, claim.as_bytes());
}

#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn unknown_platform_does_not_trust_loopback() {
    let (_client, accepted) = connected();
    assert!(Peer::identify(&accepted).is_err());
}
