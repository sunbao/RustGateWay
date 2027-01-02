//! A conditional control, not a route detector. This application already has
//! separate interfaces before it writes to any transport. A real app would
//! need independent proof of those interfaces, their pins and input boundaries.
use super::*;
use identity::{Trace, expect_certificate_refusal, pinned_exchange, refuses_hello};

mod business;

const STORE_KEY: &str = "synthetic-first-storage-only";

struct Entry {
    addr: SocketAddr,
    pin: rustls::pki_types::CertificateDer<'static>,
}

impl Entry {
    fn issued(lab: &Lab) -> Self {
        Self {
            addr: lab.addr(),
            pin: lab.endpoint.session.receiver.certificate.clone(),
        }
    }

    fn prepare(&self, path: &str, mime: &str, credential: &str, body: String) -> Pending<'_> {
        Pending {
            entry: self,
            frame: format!(
                "POST {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {credential}\r\n\
                 X-RustGateway-Token: {TOKEN}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                self.addr,
                body.len()
            ),
            body,
        }
    }
}

struct Pending<'a> {
    entry: &'a Entry,
    body: String,
    frame: String,
}

impl Pending<'_> {
    // The same method in every phase. No office stream, provider address,
    // caller-supplied route, fallback or retry is available at this point.
    fn submit(&self, trace: &mut Trace) -> io::Result<String> {
        pinned_exchange(self.entry.addr, &self.entry.pin, &self.frame, trace)
    }
}

struct App {
    inference: Entry,
    files: Entry,
}

impl App {
    fn enroll_fixture(model: &Lab, store: &Lab) -> Self {
        assert_ne!(model.addr(), store.addr());
        assert!(
            model.endpoint.session.receiver.certificate
                != store.endpoint.session.receiver.certificate
        );
        Self {
            inference: Entry::issued(model),
            files: Entry::issued(store),
        }
    }

    fn workload(&self, text: &str) -> [Pending<'_>; 6] {
        let submit = |input: Value| {
            self.inference.prepare(
                "/v1/responses",
                "application/json",
                SECRET,
                input.to_string(),
            )
        };
        [
            submit(json!({"model":"local-test","input":format!("complete draft {text}")})),
            submit(
                json!({"model":"local-test","input":"continue","instructions":format!("project rules {text}")}),
            ),
            submit(json!({"model":"local-test","input":[
                {"role":"assistant","content":format!("compressed history {text}")},
                {"role":"user","content":"continue"}
            ]})),
            submit(json!({"model":"local-test","input":[
                {"type":"function_call","call_id":"call_1","name":"sum","arguments":"{}"},
                {"type":"function_call_output","call_id":"call_1","output":format!("return {text}")}
            ]})),
            submit(json!({"model":"local-test","input":format!("summarize {text}")})),
            self.files.prepare(
                "/v1/files",
                &format!("multipart/form-data; boundary={BOUNDARY}"),
                STORE_KEY,
                form("first.txt", &format!("attachment {text}")),
            ),
        ]
    }
}

struct Receivers {
    model: Lab,
    store: Lab,
}

impl Receivers {
    fn new() -> Self {
        Self {
            model: lab_for(ReceiverProof::Temporary, &["responses"]),
            store: lab_for(ReceiverProof::FilesOnly, &["responses", "files"]),
        }
    }

    // Expectations are fixed by the test, not read from the application's
    // submitted address, metadata or HTTP path.
    fn expected(&self) -> [(&Lab, Location); 6] {
        [
            (&self.model, Location::Input),
            (&self.model, Location::Instructions),
            (&self.model, Location::History),
            (&self.model, Location::Tool),
            (&self.model, Location::Input),
            (&self.store, Location::Attachment(1)),
        ]
    }

    fn counts(&self) -> [usize; 2] {
        [&self.model, &self.store].map(|lab| lab.events.lock().unwrap().len())
    }

    fn idle(&self) {
        for lab in [&self.model, &self.store] {
            lab.no_connection();
            empty(&lab.endpoint.listener);
        }
    }

    fn ordinary(&self, office: &mut business::Office) {
        let before = self.counts();
        let coverage = || {
            [&self.model, &self.store]
                .map(|lab| json!(lab.endpoint.session.coverage.lock().unwrap().latest()))
        };
        let prior = coverage();
        office.sync();
        assert_eq!(self.counts(), before);
        assert_eq!(coverage(), prior);
        self.idle();
    }

    fn reviewed(&self, app: &App, text: &str, allowed: bool) {
        let before = self.counts();
        let mut arrivals = [0; 2];
        for (pending, (lab, location)) in app.workload(text).into_iter().zip(self.expected()) {
            assert_eq!(pending.entry.addr, lab.addr());
            let file = std::ptr::eq(lab, &self.store);
            let (expected_key, forbidden) = if file {
                (STORE_KEY, SECRET)
            } else {
                (SECRET, STORE_KEY)
            };
            let (reply, observed) = lab.observe_delivery(
                || {
                    thread::scope(|scope| {
                        let gateway = scope.spawn(|| lab.operate::<UploadCaller>());
                        let mut trace = Trace::default();
                        let reply = pending.submit(&mut trace).unwrap();
                        assert!(trace.authenticated && trace.after_hello > 0);
                        gateway.join().unwrap().unwrap();
                        reply
                    })
                },
                |wire| {
                    let (headers, body) = wire.split_once("\r\n\r\n").unwrap();
                    assert!(body == pending.body);
                    assert_eq!(headers.matches("Authorization:").count(), 1);
                    assert!(
                        headers
                            .lines()
                            .any(|h| h == format!("Authorization: Bearer {expected_key}"))
                    );
                    assert!(headers.contains(&format!(
                        "Host: api.example.invalid:{}\r\n",
                        lab.receiver.local_addr().unwrap().port()
                    )));
                    assert!(!wire.contains(forbidden) && !wire.contains(TOKEN));
                },
            );
            self.idle();
            assert!(
                ![SECRET, STORE_KEY, TOKEN, text]
                    .iter()
                    .any(|value| reply.contains(value))
            );
            let events = lab.events.lock().unwrap();
            let last = events.last().unwrap();
            if allowed {
                assert!(reply.starts_with("HTTP/1.1 200 ") && observed.is_some());
                assert_eq!(last.verdict, Verdict::Sent);
                arrivals[usize::from(file)] += 1;
            } else {
                assert!(reply.starts_with("HTTP/1.1 403 ") && observed.is_none());
                assert_eq!((last.verdict, last.location), (Verdict::Document, location));
            }
        }
        assert_eq!(self.counts(), [before[0] + 5, before[1] + 1]);
        assert_eq!(arrivals, if allowed { [5, 1] } else { [0, 0] });
        println!(
            "separate entries allowed={allowed} model_arrivals={} storage_arrivals={} decisions=6",
            arrivals[0], arrivals[1]
        );
    }
}

fn empty(listener: &TcpListener) {
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(listener.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
    listener.set_nonblocking(false).unwrap();
}

#[test]
fn dedicated_submissions_never_spill_into_the_open_office_connection() {
    business::with_office(|office| {
        let pair = Receivers::new();
        let app = App::enroll_fixture(&pair.model, &pair.store);
        pair.ordinary(office);
        pair.reviewed(&app, "public before", true);
        pair.ordinary(office);
        pair.reviewed(&app, "fixture-canary", false);
        pair.ordinary(office);

        // The alternate identity is valid for loopback but not bound to this app.
        let before = pair.counts();
        for (pending, (lab, _)) in app
            .workload("pending replacement")
            .into_iter()
            .zip(pair.expected())
        {
            assert_eq!(pending.entry.addr, lab.addr());
            let mut trace = Trace::default();
            expect_certificate_refusal(&lab.endpoint.listener, &Receiver::new().unwrap(), || {
                pending.submit(&mut trace)
            });
            assert!(!trace.authenticated);
            pair.idle();
        }
        assert_eq!(pair.counts(), before);
        println!(
            "wrong local identity: matching certificate alerts=6 request_bytes=0 credentials=0"
        );
        pair.ordinary(office);

        for lab in [&pair.model, &pair.store] {
            let Admission::Isolated { current, .. } = &lab.endpoint.session.admission else {
                unreachable!()
            };
            current.store(false, Ordering::Release);
        }
        for (pending, (lab, _)) in app
            .workload("pending withdrawal")
            .into_iter()
            .zip(pair.expected())
        {
            assert_eq!(pending.entry.addr, lab.addr());
            refuses_hello::<UploadCaller>(lab, |trace| pending.submit(trace));
            pair.idle();
        }
        assert_eq!(pair.counts(), before);
        pair.ordinary(office);

        // Keep both independent provider listeners alive after stopping the gateway.
        let old = [&pair.model, &pair.store].map(|lab| lab.receiver.try_clone().unwrap());
        drop(pair);
        for pending in app.workload("pending stop") {
            let mut trace = Trace::default();
            assert!(
                pending
                    .submit(&mut trace)
                    .is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
            );
            assert!(!trace.authenticated);
            for listener in &old {
                empty(listener);
            }
        }
        println!("stopped entries: refused=6 model_connections=0 storage_connections=0");
        office.sync();

        let fresh = Receivers::new();
        let renewed = App::enroll_fixture(&fresh.model, &fresh.store);
        assert!(renewed.inference.pin != app.inference.pin && renewed.files.pin != app.files.pin);
        fresh.ordinary(office);
        fresh.reviewed(&renewed, "public after recovery", true);
        fresh.ordinary(office);
        assert_eq!(fresh.counts(), [5, 1]);
        for listener in &old {
            empty(listener);
        }
    });
}
