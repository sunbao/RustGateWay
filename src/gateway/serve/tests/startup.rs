//! Count the binder invocation itself. A free port after failure cannot
//! distinguish a pre-bind refusal from a transiently exposed endpoint.
use super::*;

#[derive(Clone, Copy, Debug)]
enum Start {
    Valid,
    StaleGateway,
    StalePolicy,
    ExpiredTarget,
    LostSession,
    WrongImage,
    WrongAuthority,
    WrongCertificate,
    MissingAdapter,
}

fn attempt(case: Start) {
    let mut lab = Lab::new();
    let requested = lab.addr();
    let file = lab.folder.join("gateway.json");
    let mut gateway = LocalGateway::load(&file, None).unwrap();
    let mut route = gateway.routes.pop().unwrap();
    let target = Arc::get_mut(&mut route.target).unwrap();
    target.transport = Upstream::for_test(
        "api.example.invalid",
        lab.receiver.local_addr().unwrap().port(),
        lab.identity.certificate.clone(),
    )
    .unwrap();
    let mut image = route.image.clone();
    let mut authority = target.authority.clone();
    match case {
        Start::StaleGateway => fs::write(&file, b"{}").unwrap(),
        Start::StalePolicy => fs::write(lab.folder.join("policy.json"), b"{}").unwrap(),
        Start::ExpiredTarget => target.expire_after(Duration::ZERO),
        Start::WrongImage => image.set_file_name("different-fixture.exe"),
        Start::WrongAuthority => authority = "other.example.invalid".into(),
        Start::MissingAdapter => assert!(route.candidate.bind().is_err()),
        _ => (),
    }
    let admission = Admission::Isolated {
        image,
        authority,
        current: AtomicBool::new(!matches!(case, Start::LostSession)),
        token: None,
        fixture: None,
        proof: match case {
            Start::WrongCertificate => ReceiverProof::Pinned(Receiver::new().unwrap().certificate),
            Start::MissingAdapter => ReceiverProof::Candidate,
            _ => ReceiverProof::Temporary,
        },
    };
    // Retire the setup listener before the measured invocation. No client is
    // started and every possible socket, including the spare, is loopback.
    let spare = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    drop(std::mem::replace(&mut lab.endpoint.listener, spare));
    let mut attempts = Vec::new();
    let result = Endpoint::listen(gateway.snapshot, route, admission, |address| {
        attempts.push(address);
        assert_eq!(address, requested);
        TcpListener::bind(address)
    });
    if matches!(case, Start::Valid) {
        assert_eq!(attempts, [requested]);
        assert_eq!(result.unwrap().listener.local_addr().unwrap(), requested);
    } else {
        assert!(attempts.is_empty(), "{case:?} reached the binder");
        assert!(matches!(result, Err(e) if e.kind() == io::ErrorKind::PermissionDenied));
    }
    lab.no_connection();
}

#[test]
fn validates_before_binding_the_loopback_port_exactly_once() {
    attempt(Start::Valid);
    for case in [
        Start::StaleGateway,
        Start::StalePolicy,
        Start::ExpiredTarget,
        Start::LostSession,
        Start::WrongImage,
        Start::WrongAuthority,
    ] {
        attempt(case);
    }
}

#[test]
fn a_foreign_receiver_certificate_must_not_reach_bind() {
    attempt(Start::WrongCertificate);
}

#[test]
fn an_unverified_adapter_must_not_reach_bind() {
    attempt(Start::MissingAdapter);
}
