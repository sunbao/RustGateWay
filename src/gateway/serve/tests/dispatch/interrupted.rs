//! A synthetic application reopens a partially published recipe. The old
//! service has exited. Its port is unavailable until a fresh self-check.
use super::*;
use crate::gateway::{ingress::tests::while_review_unavailable, recipe::RecipeError};

mod process;

fn interrupted_install(recover: bool) {
    let mut lab = Lab::new();
    let files = Files::create(&lab);
    let mut key = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).unwrap();
    let previous = lab.endpoint.session.clone();
    let pin = &previous.receiver.certificate;
    let mut edit = previous
        .admission
        .binding(&previous.route, &previous.receiver)
        .unwrap();
    edit.in_lab(&lab.folder, &key);

    // Stop after the selector was published but before the receipt was
    // finalized. The test uses the same journal and publication checks.
    let result = edit.reconcile_if(pin, || files.read() == INITIAL);
    assert_eq!(result, Err(RecipeError::Unavailable));
    let addr = files.address();
    assert_eq!(addr, lab.addr());
    let spare = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    drop(std::mem::replace(&mut lab.endpoint.listener, spare));
    previous.snapshot.revoke();
    let changed = format!("# later edit\n{}", files.read());
    fs::write(files.config(), &changed).unwrap();

    let config = lab.folder.join("gateway.json");
    assert!(connect_pinned(files.address(), pin).is_err());
    while_review_unavailable(|| {
        assert!(
            LocalGateway::load(&config, None).is_err(),
            "unavailable self-check produced a runnable gateway"
        );
        assert!(connect_pinned(files.address(), pin).is_err());
    });
    let mut display = String::new();
    previous.stopped(&mut |row| display.push_str(row));
    assert!(display.contains("未覆盖") && display.contains("保护异常"));
    assert!(!display.contains("已验证可审查"));
    assert_eq!(files.read(), changed);
    lab.no_connection();
    if !recover {
        assert_eq!(edit.restore(), Ok(Change::Restored));
        assert_eq!(files.read(), format!("# later edit\n{INITIAL}"));
        lab.no_connection();
        return;
    }

    let mut checked = LocalGateway::load(&config, None).unwrap();
    let mut route = checked.routes.pop().unwrap();
    Arc::get_mut(&mut route.target).unwrap().transport = Upstream::for_test(
        "api.example.invalid",
        lab.receiver.local_addr().unwrap().port(),
        lab.identity.certificate.clone(),
    )
    .unwrap();
    let admission = Admission::Isolated {
        image: route.image.clone(),
        authority: route.target.authority.clone(),
        current: AtomicBool::new(true),
        token: None,
        fixture: Some((lab.folder.clone(), key)),
        proof: ReceiverProof::Temporary,
    };
    lab.endpoint = Endpoint::listen(checked.snapshot, route, admission, TcpListener::bind).unwrap();
    let next = &lab.endpoint.session;
    let binding = next.admission.binding(&next.route, &next.receiver).unwrap();
    let mut reports = String::new();
    let start = Instant::now();
    Maintenance::new(start)
        .poll(start, next, || Ok(&binding), &mut |text| {
            reports.push_str(text)
        })
        .unwrap();
    assert!(reports.contains("待验证") && !reports.contains("已验证可审查"));
    assert_eq!(files.read(), changed);
    assert_ne!(next.receiver.certificate.as_ref(), pin.as_ref());
    lab.no_connection();
    let risk = SAFE.replace("compiler warning", "fixture-canary");
    assert!(
        lab.call(&lab.frame("/v1/responses", &risk))
            .starts_with("HTTP/1.1 403 ")
    );
    lab.no_connection();
    lab.allowed_once(SAFE);
    assert_eq!(lab.events.lock().unwrap().len(), 2);
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert_eq!(files.read(), format!("# later edit\n{INITIAL}"));
}

#[test]
fn interrupted_recipe_waits_for_a_fresh_self_check_and_a_new_submission() {
    interrupted_install(true);
}

#[test]
fn interrupted_recipe_can_restore_after_a_failed_self_check_without_losing_later_edits() {
    interrupted_install(false);
}
