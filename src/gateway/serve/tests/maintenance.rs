use super::*;

#[test]
fn one_way_interface_or_power_change_rejects_both_existing_and_new_submissions() {
    let lab = Lab::new();
    let session = &lab.endpoint.session;
    let Admission::Isolated { current, .. } = &session.admission else {
        unreachable!()
    };
    let _incoming = get_socket(lab.addr()).unwrap();
    let (socket, _) = lab.endpoint.listener.accept().unwrap();
    let binding = session
        .admission
        .binding(&session.route, &session.receiver)
        .unwrap();
    assert!(session.authorize(&socket, &binding, || true).is_ok());
    current.store(false, Ordering::Release);
    assert_eq!(
        session.authorize(&socket, &binding, || true),
        Err(UNAVAILABLE)
    );
    identity::stopped_before_data::<SyntheticCaller>(
        &lab,
        &session.receiver.certificate,
        &lab.frame("/v1/responses", SAFE),
    );
    lab.no_connection();
    let next = Lab::new();
    next.no_connection();
    next.allowed_once(SAFE);
}

#[test]
fn scheduled_checks_reconcile_only_current_sessions_and_publish_read_only_status_changes() {
    let lab = Lab::new();
    let session = &lab.endpoint.session;
    let app = lab.folder.join("app");
    let state = lab.folder.join("state");
    fs::create_dir(&app).unwrap();
    fs::create_dir(&state).unwrap();
    let path = app.join("config.toml");
    let initial = "model_provider = \"openai\"\nmodel = \"fixture-canary\"\n";
    fs::write(&path, initial).unwrap();
    let mut key = zeroize::Zeroizing::new([0; 32]);
    getrandom::fill(&mut key[..]).unwrap();
    let mut binding = session
        .admission
        .binding(&session.route, &session.receiver)
        .unwrap();
    binding.in_lab(&lab.folder, &key);
    let start = Instant::now();
    let mut cycle = Maintenance::new(start);
    let mut messages = Vec::new();
    cycle
        .poll(start, session, || Ok(&binding), &mut |text| {
            messages.push(text.to_owned())
        })
        .unwrap();
    let applied = fs::read_to_string(&path).unwrap();
    assert!(applied.contains("model_provider = \"rustgateway\""));
    assert!(applied.contains(&format!("https://{}/v1", lab.addr())));
    lab.allowed_once(SAFE);
    assert!(messages.iter().any(|message| message.contains("已写入")));
    assert!(
        messages
            .iter()
            .any(|message| message.contains("尚无调用观测"))
    );
    cycle
        .poll(
            start + Duration::from_millis(20),
            session,
            || Ok(&binding),
            &mut |s| messages.push(s.to_owned()),
        )
        .unwrap();
    assert!(messages.last().unwrap().contains("已观测模型入口"));
    lab.allowed_once(SAFE);
    let reverted = applied.replace(
        "model_provider = \"rustgateway\"",
        "model_provider = \"openai\"",
    );
    fs::write(&path, &reverted).unwrap();
    cycle
        .poll(
            start + Duration::from_millis(100),
            session,
            || Ok(&binding),
            &mut |s| messages.push(s.to_owned()),
        )
        .unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), reverted);
    assert!(messages.last().unwrap().contains("变更期间未覆盖"));
    assert!(session.coverage.lock().unwrap().latest().is_none());
    cycle
        .poll(
            start + Duration::from_secs(60),
            session,
            || Ok(&binding),
            &mut |s| messages.push(s.to_owned()),
        )
        .unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), applied);
    assert!(messages.iter().any(|message| {
        message.contains("已重新写入") && message.contains("变更期间未覆盖")
    }));
    assert!(messages.last().unwrap().contains("待验证\t未覆盖"));
    assert!(session.coverage.lock().unwrap().latest().is_none());
    fs::write(&path, &reverted).unwrap();
    session.snapshot.revoke();
    assert!(
        cycle
            .poll(
                start + Duration::from_secs(120),
                session,
                || Ok(&binding),
                &mut |s| messages.push(s.to_owned())
            )
            .is_err()
    );
    assert_eq!(fs::read_to_string(&path).unwrap(), reverted);
    session.stopped(&mut |s| messages.push(s.to_owned()));
    assert!(messages.last().unwrap().contains("保护异常"));
    for message in messages {
        assert!(
            !message.contains("fixture-canary")
                && !message.contains(SECRET)
                && !message.contains("example.invalid")
                && !message.contains("127.0.0.1")
        );
    }
    binding.restore().unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), initial);
    fs::remove_file(path).unwrap();
    fs::remove_file(state.join("codex.lock")).unwrap();
    fs::remove_dir(state).unwrap();
    fs::remove_dir(app).unwrap();
}
