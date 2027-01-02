//! AC-093. The maintenance check and worker use the same synthetic files.
//! All time advances below affect only the maintenance schedule.
use super::*;
use crate::gateway::coverage::render_text;

struct Schedule {
    cycle: Maintenance,
    now: Instant,
    views: Vec<String>,
}

impl Schedule {
    fn install(lab: &Lab) -> Self {
        let now = Instant::now();
        let mut schedule = Self {
            cycle: Maintenance::new(now),
            now,
            views: vec![],
        };
        schedule.poll(lab, 0).unwrap();
        assert!(schedule.views.iter().any(|v| v.contains("已写入")));
        schedule
    }

    fn poll(&mut self, lab: &Lab, seconds: u64) -> io::Result<()> {
        self.now += Duration::from_secs(seconds);
        let session = &lab.endpoint.session;
        let binding = session.current_binding()?;
        let mut publish = |text: &str| {
            for private in [
                "gateway-lab-",
                "config.toml",
                "codex-restore",
                "fixture-canary",
                "127.0.0.1",
                "example.invalid",
                SECRET,
            ] {
                assert!(!text.contains(private));
            }
            self.views.push(text.to_owned());
        };
        let result = self
            .cycle
            .poll(self.now, session, || Ok(&binding), &mut publish);
        if result.is_err() {
            session.stopped(&mut publish);
        }
        result
    }
}

fn check_view(lab: &Lab, access: Access, reason: &str) {
    let row = lab.endpoint.session.coverage.lock().unwrap();
    assert_eq!(row.status().access, access);
    assert_eq!(row.status().protection, Protection::Uncovered);
    let text = render_text(std::slice::from_ref(&*row));
    assert!(text.contains(reason) && !text.contains("已验证可审查"));
}

fn risk_stopped(lab: &Lab) {
    let body = SAFE.replace("compiler warning", "fixture-canary");
    let reply = lab.call(&lab.frame("/v1/responses", &body));
    assert!(reply.starts_with("HTTP/1.1 403 "));
    lab.no_connection();
}

fn damaged(receipt: bool) {
    let (lab, files) = configured();
    let mut schedule = Schedule::install(&lab);
    let session = &lab.endpoint.session;
    prove(&lab);
    let old = session.coverage.lock().unwrap().latest().unwrap().clone();
    let journal = lab.folder.join("state/codex-restore.v2");
    let damaged = if receipt {
        journal.clone()
    } else {
        files.config()
    };
    let saved = fs::read(&damaged).unwrap();
    fs::write(&damaged, format!("bad = [\n# {SECRET}")).unwrap();
    let config = fs::read(files.config()).unwrap();
    let record = fs::read(&journal).unwrap();

    let result = schedule.poll(&lab, 5);
    println!(
        "receipt={receipt} local={:?} retired={}",
        result.is_ok(),
        session.snapshot.revoked()
    );
    result.unwrap();
    assert!(session.active());
    assert!(
        !session
            .coverage
            .lock()
            .unwrap()
            .confirm(&old, Proof::RiskStoppedBeforeFirstByte)
    );
    assert!(
        schedule
            .views
            .last()
            .unwrap()
            .contains("不支持自动接入\t未覆盖")
    );
    let reason = if receipt {
        "接入记录"
    } else {
        "应用配置"
    };
    check_view(&lab, Access::Unsupported, reason);
    lab.allowed_once(SAFE);
    risk_stopped(&lab);
    schedule.poll(&lab, 0).unwrap();
    check_view(&lab, Access::Unsupported, reason);
    assert!(fs::read(files.config()).unwrap() == config);
    assert!(fs::read(&journal).unwrap() == record);
    assert!(!lab.folder.join("state/codex-write.tmp").exists());
    assert!(
        !session
            .coverage
            .lock()
            .unwrap()
            .confirm(&old, Proof::RiskStoppedBeforeFirstByte)
    );

    fs::write(damaged, saved).unwrap();
    // A reply after the file was put back cannot perform a maintenance check.
    lab.allowed_once(SAFE);
    check_view(&lab, Access::Unsupported, reason);
    schedule.poll(&lab, 5).unwrap();
    {
        let mut row = session.coverage.lock().unwrap();
        assert_eq!(row.status().access, Access::Pending);
        assert!(row.latest().is_none());
        assert!(!row.confirm(&old, Proof::RiskStoppedBeforeFirstByte));
    }
    lab.no_connection();
    lab.allowed_once(SAFE);
    {
        let mut row = session.coverage.lock().unwrap();
        let sent = row.latest().unwrap().clone();
        assert!(row.confirm(&sent, Proof::DeliveredOnce));
        assert_eq!(row.status().protection, Protection::Pending);
    }
    risk_stopped(&lab);
    let mut row = session.coverage.lock().unwrap();
    let risk = row.latest().unwrap().clone();
    assert!(row.confirm(&risk, Proof::RiskStoppedBeforeFirstByte));
    assert_eq!(row.status().protection, Protection::Reviewable);
    println!(
        "receipt={receipt} config_unchanged=true receipt_unchanged=true fault_safe=1 fault_risk_connections=0 recovery=two_fresh_proofs"
    );
}

#[test]
fn invalid_application_never_overwrites_the_file_or_restores_old_evidence() {
    damaged(false);
}

#[test]
fn invalid_receipt_never_authorizes_an_edit_or_a_restore() {
    damaged(true);
}

#[test]
fn a_busy_file_retries_only_on_schedule_and_resets_after_success() {
    let (lab, files) = configured();
    let mut schedule = Schedule::install(&lab);
    prove(&lab);
    let installed = files.read();
    for count in [2, 6] {
        let writer = fs::OpenOptions::new()
            .write(true)
            .open(files.config())
            .unwrap();
        for n in 1..=count {
            schedule.poll(&lab, 5).unwrap();
            if n < 6 {
                check_view(&lab, Access::Pending, "暂时无法核对");
            } else {
                check_view(&lab, Access::Unsupported, "不支持自动接入");
            }
            for _ in 0..8 {
                schedule.poll(&lab, 0).unwrap();
            }
            if n == 1 {
                lab.allowed_once(SAFE);
                risk_stopped(&lab);
                check_view(&lab, Access::Pending, "暂时无法核对");
            }
        }
        assert!(files.read() == installed);
        drop(writer);
        schedule.poll(&lab, 5).unwrap();
        assert_eq!(
            lab.endpoint
                .session
                .coverage
                .lock()
                .unwrap()
                .status()
                .access,
            Access::Pending
        );
        assert!(!schedule.views.last().unwrap().contains("暂时无法核对"));
        prove(&lab);
    }
    println!("busy=2,6 extra_polls=64 reset=true escalation=6 auto_recovery=true");
}

#[test]
fn a_late_delivery_across_damage_and_recovery_is_only_diagnostic() {
    let (lab, files) = configured();
    let mut schedule = Schedule::install(&lab);
    prove(&lab);
    let installed = files.read();
    thread::scope(|s| {
        let request = s.spawn(|| lab.call(&lab.frame("/v1/responses", SAFE)));
        let (body, bytes) =
            Lab::receive_before_reply(&lab.identity, lab.accept_provider(), OK, LIMIT, || {
                fs::write(files.config(), "bad=[").unwrap();
                schedule.poll(&lab, 5).unwrap();
                fs::write(files.config(), installed).unwrap();
                schedule.poll(&lab, 5).unwrap();
            })
            .unwrap();
        assert!(bytes == body.len() && body.ends_with(SAFE));
        assert!(request.join().unwrap().starts_with("HTTP/1.1 200 "));
    });
    lab.no_connection();
    let mut row = lab.endpoint.session.coverage.lock().unwrap();
    let late = row.latest().unwrap().clone();
    assert!(!row.confirm(&late, Proof::DeliveredOnce));
    assert_eq!(row.status().access, Access::Pending);
    println!("delivered_before_gap=1 late_proof=false replay=0");
}

#[test]
fn another_writer_and_an_unsafe_stage_are_not_application_file_contention() {
    for writer in [true, false] {
        let (lab, files) = configured();
        let mut schedule = Schedule::install(&lab);
        let original = files.read();
        let stage = lab.folder.join("state/codex-write.tmp");
        let lock = fs::OpenOptions::new()
            .write(true)
            .open(lab.folder.join("state/codex.lock"))
            .unwrap();
        let reason = if writer {
            lock.try_lock().unwrap();
            "另一实例正在管理同一接入配置"
        } else {
            fs::create_dir(&stage).unwrap();
            "接入状态目录不符合要求"
        };
        let failure = schedule.poll(&lab, 5);
        if !writer {
            fs::remove_dir(&stage).unwrap();
        }
        assert!(failure.is_err() && lab.endpoint.session.snapshot.revoked());
        let view = schedule.views.last().unwrap();
        assert!(view.contains("网关已停止") && view.contains(reason));
        assert!(files.read() == original);
        lab.no_connection();
        println!("writer={writer} stopped=true unchanged=true connections=0");
    }
}

fn shared() -> ((Lab, Files), (Lab, Files)) {
    let a = configured();
    let mut b = configured();
    Arc::get_mut(&mut b.0.endpoint.session).unwrap().snapshot =
        a.0.endpoint.session.snapshot.clone();
    (a, b)
}

#[test]
fn only_the_damaged_route_loses_its_verified_proofs() {
    let ((a, af), (b, bf)) = shared();
    let mut first = Schedule::install(&a);
    let mut second = Schedule::install(&b);
    prove(&a);
    prove(&b);
    let other = &b.endpoint.session;
    let old = other.coverage.lock().unwrap().latest().unwrap().clone();
    let installed = bf.read();
    fs::write(af.config(), "bad=[").unwrap();
    first.poll(&a, 5).unwrap();
    second.poll(&b, 5).unwrap();
    check_view(&a, Access::Unsupported, "应用配置");
    {
        let mut row = other.coverage.lock().unwrap();
        assert_eq!(row.status().protection, Protection::Reviewable);
        assert!(row.confirm(&old, Proof::RiskStoppedBeforeFirstByte));
    }
    prove(&b);
    assert!(bf.read() == installed);
    a.no_connection();
    println!(
        "shared_snapshot=true affected=uncovered other=verified other_safe=1 other_risk_connections=0"
    );
}

#[test]
fn a_single_dispatch_loop_keeps_both_routes_checking_requests_during_damage() {
    let ((a, af), (b, bf)) = shared();
    let endpoints = [&a, &b].map(|lab| {
        let listener = lab.endpoint.listener.try_clone().unwrap();
        listener.set_nonblocking(true).unwrap();
        Endpoint {
            listener,
            session: lab.endpoint.session.clone(),
        }
    });
    let snapshot = a.endpoint.session.snapshot.clone();
    let (publish, updates) = mpsc::channel();
    let (notify, events) = mpsc::channel();
    thread::scope(|s| {
        let _stop = ServiceLifetime(snapshot.clone());
        let running = s.spawn(|| {
            LocalGateway::dispatch(
                snapshot.clone(),
                &endpoints,
                move |event| {
                    let _ = notify.send(event.verdict);
                },
                &mut |text| {
                    let _ = publish.send(text.to_owned());
                },
            )
        });
        for _ in 0..2 {
            report(&updates, "已写入");
        }
        assert_eq!(af.address(), a.addr());
        assert_eq!(bf.address(), b.addr());
        let other = bf.read();
        fs::write(af.config(), "bad=[").unwrap();
        // The real five-second timer must notice this even with no request.
        assert!(report(&updates, "不支持自动接入").contains("未覆盖"));
        for lab in [&b, &a] {
            let submit = |body| {
                exchange(
                    connect(lab.addr(), &lab.endpoint.session.receiver).unwrap(),
                    &lab.frame("/v1/responses", body),
                )
            };
            let upstream = s.spawn(move || lab.receive_once(OK));
            assert!(submit(SAFE).starts_with("HTTP/1.1 200 "));
            let actual = upstream.join().unwrap();
            assert!(actual.ends_with(SAFE) && actual.matches(SECRET).count() == 1);
            assert_eq!(events.recv_timeout(LIMIT).unwrap(), Verdict::Sent);
            assert!(
                submit(&SAFE.replace("compiler warning", "fixture-canary"))
                    .starts_with("HTTP/1.1 403 ")
            );
            assert_eq!(events.recv_timeout(LIMIT).unwrap(), Verdict::Document);
            lab.no_connection();
        }
        assert!(af.read() == "bad=[" && bf.read() == other);
        assert!(!snapshot.revoked());
        snapshot.revoke();
        assert!(running.join().unwrap().is_err());
        assert_eq!(
            events.recv_timeout(LIMIT),
            Err(RecvTimeoutError::Disconnected)
        );
        println!(
            "dispatch=1 routes=2 idle_detection=true safe_deliveries=1,1 risk_connections=0,0 original_files_unchanged=true"
        );
    });
}

#[test]
fn a_writer_conflict_stops_a_sibling_approved_before_its_first_write() {
    let ((a, _af), (mut b, _bf)) = shared();
    let mut cycle = Schedule::install(&a);
    Schedule::install(&b);
    let (probe, steps) = mpsc::channel();
    Arc::get_mut(&mut b.endpoint.session).unwrap().review_probe = Some(probe);
    let lock = fs::OpenOptions::new()
        .write(true)
        .open(a.folder.join("state/codex.lock"))
        .unwrap();
    thread::scope(|s| {
        let request = s.spawn(|| b.call(&b.frame("/v1/responses", SAFE)));
        for expected in [
            ReviewStage::Received,
            ReviewStage::Inspected { accepted: true },
        ] {
            let (stage, resume) = steps.recv_timeout(LIMIT).unwrap();
            assert_eq!(stage, expected);
            if stage != ReviewStage::Received {
                lock.try_lock().unwrap();
                assert!(cycle.poll(&a, 5).is_err());
                assert!(b.endpoint.session.snapshot.revoked());
            }
            resume.send(()).unwrap();
        }
        let reply = request.join().unwrap();
        assert!(reply.starts_with("HTTP/1.1 503 ") && !reply.contains("upstream_unreachable"));
    });
    b.no_connection();
    a.no_connection();
    println!(
        "writer_conflict=true sibling_approved=true before_first_write=true sibling_connections=0"
    );
}

#[test]
fn configuration_repair_and_local_rejection_cannot_resolve_a_provider_outage() {
    let (mut lab, files) = configured();
    let mut schedule = Schedule::install(&lab);
    prove(&lab);
    let response =
        identity::wrong_provider(&mut lab, |lab| lab.call(&lab.frame("/v1/responses", SAFE)));
    assert!(response.contains("upstream_unreachable"));
    let installed = files.read();
    fs::write(files.config(), "bad=[").unwrap();
    schedule.poll(&lab, 5).unwrap();
    check_view(&lab, Access::Unsupported, "应用配置");
    fs::write(
        files.config(),
        installed.replace(
            "model_provider = \"rustgateway\"",
            "model_provider = \"openai\"",
        ),
    )
    .unwrap();
    schedule.poll(&lab, 5).unwrap();
    assert!(files.read() == installed);
    risk_stopped(&lab);
    let session = &lab.endpoint.session;
    let mut row = session.coverage.lock().unwrap();
    let rejected = row.latest().unwrap().clone();
    assert_eq!(row.status().issue, Some(Invalidation::UpstreamUnavailable));
    assert!(!row.confirm(&rejected, Proof::RiskStoppedBeforeFirstByte));
    drop(row);
    lab.allowed_once(SAFE);
    let row = session.coverage.lock().unwrap();
    assert!(row.status().issue.is_none());
    assert_eq!(row.status().protection, Protection::Pending);
    println!(
        "config_repaired=true provider_after_local_rejection=unavailable after_one_delivery=pending"
    );
}
