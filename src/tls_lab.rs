//! Self-contained test-only client. No system resolver, global trust,
//! application credentials, public service, or active OS filters are used.
mod origin;
pub use origin::child as receiver_child;

use crate::receiver::{Counts, Receiver};
use base64::{Engine, engine::general_purpose::STANDARD};
use rustgateway::{
    Event, Location, Policy, Verdict,
    secure::{HttpsReview, hosts, tls_provider},
};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    sync::{Arc, mpsc},
    thread,
    time::Duration,
};
use tungstenite::{Message, client::IntoClientRequest};

const HOST: &str = "agent.rustgateway.test";
const AUTH: &str = "Bearer SYNTHETIC-LAB-ONLY-0987654321";
const GOOD: &str = r#"{"model":"local","input":"ordinary"}"#;
const EDITED: &str = r#"{"model":"local","input":"edited"}"#;
const PRIVATE: &str = r#"{"model":"local","input":"phone 13800000001"}"#;
const AUTH_TEXT: &str = r#"{"model":"local","input":"sample SYNTHETIC-LAB-ONLY-0987654321"}"#;
const AUTH_ESCAPED: &str =
    r#"{"model":"local","input":"sample \u0053YNTHETIC-LAB-ONLY-0987654321"}"#;
const AUTH_TOOL: &str = r#"{"model":"local","input":[{"type":"function_call_output","call_id":"call_1","output":"sample SYNTHETIC-LAB-ONLY-0987654321"}]}"#;
const HISTORY: &str = r#"{"model":"local","input":[{"role":"assistant","content":"phone 13800000001"},{"role":"user","content":"ordinary"}]}"#;
const TOOL: &str = r#"{"model":"local","input":[{"role":"user","content":"ordinary"},{"type":"function_call_output","call_id":"call_1","output":"sk-proj-SYNTHETIC00000000000000000"}]}"#;
const TIMEOUT: Duration = Duration::from_secs(15);
fn failed<T>(_: T) -> io::Error {
    io::Error::other("local TLS verification mismatch")
}
fn check(pass: bool) -> io::Result<()> {
    if pass { Ok(()) } else { Err(failed(())) }
}
fn identity() -> io::Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let issued = rcgen::generate_simple_self_signed(vec![HOST.to_string()]).map_err(failed)?;
    Ok((
        issued.cert.der().clone(),
        PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()).into(),
    ))
}

/// Exercise a real private hosts file. Retain the file handle until rollback
/// and do not reopen a path that another process could have swapped.
fn private_hosts() -> io::Result<[IpAddr; 2]> {
    let path = std::env::temp_dir().join(format!(
        "rustgateway-{:016x}.hosts",
        getrandom::u64().map_err(failed)?
    ));
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .read(true)
        .open(&path)?;
    let result = (|| {
        let original = b"# isolated loopback\r\n127.0.0.1 localhost\r\n";
        file.write_all(original)?;
        let mut lease = hosts::Lease::activate(file, HOST)?;
        let ips = lease.verify()?;
        lease.restore()?;
        Ok(ips)
    })();
    std::fs::remove_file(path)?;
    result
}

type Client = StreamOwned<ClientConnection, TcpStream>;
struct Session {
    client: Client,
    events: mpsc::Receiver<Event>,
    worker: thread::JoinHandle<io::Result<()>>,
}
struct Lab {
    receiver: Receiver,
    origin: CertificateDer<'static>,
    ips: [IpAddr; 2],
    popup: Option<mpsc::SyncSender<Event>>,
    checked: usize,
}
impl Lab {
    fn start(&self, case: &str, ipv6: bool) -> io::Result<Session> {
        let (leaf, key) = identity()?;
        let trusted = if case == "untrusted_peer" {
            identity()?.0
        } else {
            self.origin.clone()
        };
        let policy = (case != "inspection_down").then(Policy::empty);
        let review = HttpsReview::local_test(
            HOST,
            SocketAddr::from(([127, 0, 0, 1], self.receiver.port)),
            leaf.clone(),
            key,
            trusted,
            policy,
        )?;
        let listener = TcpListener::bind((self.ips[usize::from(ipv6)], 0))?;
        let addr = listener.local_addr()?;
        let wire = TcpStream::connect_timeout(&addr, TIMEOUT)?;
        wire.set_read_timeout(Some(TIMEOUT))?;
        wire.set_write_timeout(Some(TIMEOUT))?;
        let (stream, peer) = listener.accept()?;
        stream.set_nonblocking(true)?;
        check(peer == wire.local_addr()?)?;
        let (tx, events) = mpsc::channel();
        let revoke = case == "approval_revoked";
        let worker = thread::spawn(move || {
            let active = std::cell::Cell::new(true);
            review.serve(
                stream,
                |address| {
                    let socket = TcpStream::connect_timeout(&address, TIMEOUT)?;
                    active.set(!revoke);
                    Ok(socket)
                },
                || active.get(),
                |ev| {
                    let _ = tx.send(ev);
                },
            )
        });
        let mut roots = RootCertStore::empty();
        roots.add(leaf).map_err(failed)?;
        let mut config = ClientConfig::builder_with_provider(tls_provider())
            .with_safe_default_protocol_versions()
            .map_err(failed)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let sni = if case == "wrong_sni" {
            "wrong.test"
        } else {
            HOST
        };
        let conn =
            ClientConnection::new(Arc::new(config), ServerName::try_from(sni).map_err(failed)?)
                .map_err(failed)?;
        Ok(Session {
            client: StreamOwned::new(conn, wire),
            events,
            worker,
        })
    }
    fn record(
        &mut self,
        case: &str,
        prior: Counts,
        actual: Option<Event>,
        expected: Option<Verdict>,
        valid: bool,
    ) -> io::Result<()> {
        let after = self.receiver.counts()?;
        let delta = after.since(prior);
        let decision = actual.map(|e| e.verdict.label()).unwrap_or("tls_rejected");
        let sent = expected == Some(Verdict::Sent);
        let new_conn =
            (sent && case != "wss_edited") || matches!(case, "untrusted_peer" | "approval_revoked");
        let location = actual.map(|e| e.location);
        let expected_location = match case {
            "tool_result" | "wss_tool" | "wss_auth_in_tool" => Some(Location::Tool),
            "history" => Some(Location::History),
            "last_chunk" | "retry" | "wss_before_allow" | "wss_retry" => Some(Location::Input),
            _ => location,
        };
        let pass = valid
            && expected == actual.map(|e| e.verdict)
            && expected_location == location
            && delta.connections == u64::from(new_conn)
            && delta.requests == u64::from(sent)
            && (delta.bytes > 0) == sent;
        println!(
            "{}",
            json!({"case":case,"decision":decision,"location":location.map(|l|l.label()),
            "connections":delta.connections,"application_bytes":delta.bytes,"requests":delta.requests,
            "reply_verified":sent&&valid,"passed":pass})
        );
        check(pass)?;
        if let (Some(tx), Some(event)) = (&self.popup, actual) {
            #[cfg(windows)]
            if case == "last_chunk" {
                let closed = crate::win_notice::probe(crate::notice::Card {
                    verdict: event.verdict,
                    location: event.location,
                    part: event.part,
                    source: "本机 HTTPS 复验",
                    times: 1,
                });
                let diff = self.receiver.counts()?.since(after);
                let pass = closed && diff.bytes == 0 && diff.connections == 0 && diff.requests == 0;
                println!(
                    "{}",
                    json!({"probe":"notice_closed","application_bytes":diff.bytes,
                    "requests":diff.requests,"connections":diff.connections,"passed":pass})
                );
                check(pass)?;
            }
            if case == "wss_tool" {
                tx.try_send(event).map_err(failed)?;
                thread::sleep(Duration::from_millis(1800));
                check(self.receiver.counts()? == after)?;
            }
        }
        self.checked += 1;
        Ok(())
    }

    fn http(&mut self, case: &str, body: &str, expected: Verdict) -> io::Result<()> {
        let prior = self.receiver.counts()?;
        let Session {
            mut client,
            events,
            worker,
        } = self.start(case, case == "edited")?;
        if case == "wrong_sni" {
            let mut handshake = Ok(());
            while client.conn.is_handshaking() {
                if let Err(e) = client.conn.complete_io(&mut client.sock) {
                    handshake = Err(e);
                    break;
                }
            }
            let refused = worker.join().map_err(failed)?.is_err();
            return self.record(
                case,
                prior,
                events.try_recv().ok(),
                None,
                refused && handshake.is_err(),
            );
        }
        let host = if case == "wrong_host" {
            "wrong.test"
        } else {
            HOST
        };
        let head = format!(
            "POST /v1/responses HTTP/1.1\r\nHost: {host}\r\nAuthorization: {AUTH}\r\nContent-Type: application/json\r\n"
        );
        let mut payload = Vec::new();
        if case == "last_chunk" {
            let split = body.find("138").ok_or_else(|| failed(()))? + 3;
            let (prefix, tail) = body.split_at(split);
            write!(
                client,
                "{head}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{prefix}\r\n",
                prefix.len()
            )?;
            client.flush()?;
            thread::sleep(Duration::from_millis(120));
            check(self.receiver.counts()? == prior)?;
            write!(client, "{:x}\r\n{tail}\r\n0\r\n\r\n", tail.len())?;
        } else {
            let size = body.len() + usize::from(case == "truncated");
            write!(payload, "{head}Content-Length: {size}\r\n\r\n{body}")?;
            client.write_all(&payload)?;
            if case == "truncated" {
                client.conn.send_close_notify();
            }
        }
        client.flush()?;
        let mut bytes = Vec::new();
        let reply = client.read_to_end(&mut bytes);
        drop(client);
        worker.join().map_err(failed)??;
        let event = events.try_recv().map_err(failed)?;
        check(events.try_recv().is_err())?;
        let valid = if case == "truncated" && bytes.is_empty() {
            true
        } else {
            reply?;
            let text = std::str::from_utf8(&bytes).map_err(failed)?;
            let (header, data) = text.split_once("\r\n\r\n").ok_or_else(|| failed(()))?;
            let value: Value = serde_json::from_str(data).map_err(failed)?;
            header.starts_with(&format!("HTTP/1.1 {} ", expected.status()))
                && if expected == Verdict::Sent {
                    value["receipt"] == prior.requests + 1
                } else {
                    value["error"]["code"] == expected.label()
                }
        };
        self.record(case, prior, Some(event), Some(expected), valid)
    }

    fn wss(&mut self) -> io::Result<()> {
        let mut prior = self.receiver.counts()?;
        let Session {
            client,
            events,
            worker,
        } = self.start("wss", false)?;
        let mut request = format!("wss://{HOST}/v1/responses")
            .into_client_request()
            .map_err(failed)?;
        request
            .headers_mut()
            .insert("Authorization", AUTH.parse().map_err(failed)?);
        let (mut ws, _) = tungstenite::client(request, client).map_err(failed)?;
        check(self.receiver.counts()? == prior)?;
        for (case, body, expected) in [
            ("wss_before_allow", PRIVATE, Verdict::Privacy),
            ("wss_first", GOOD, Verdict::Sent),
            ("wss_retry", PRIVATE, Verdict::Privacy),
            (
                "wss_unknown",
                r#"{"model":"local","input":"ordinary","opaque":true}"#,
                Verdict::Incomplete,
            ),
            ("wss_tool", TOOL, Verdict::Credential),
            ("wss_auth_in_tool", AUTH_TOOL, Verdict::Credential),
            ("wss_edited", EDITED, Verdict::Sent),
        ] {
            let mut obj: Value = serde_json::from_str(body).map_err(failed)?;
            obj["type"] = json!("response.create");
            ws.send(Message::text(obj.to_string())).map_err(failed)?;
            let reply = ws.read().map_err(failed)?.into_text().map_err(failed)?;
            let value: Value = serde_json::from_str(&reply).map_err(failed)?;
            let valid = if expected == Verdict::Sent {
                value["type"] == "response.completed" && value["receipt"] == prior.requests + 1
            } else {
                value["error"]["code"] == expected.label()
            };
            let event = events.recv_timeout(TIMEOUT).map_err(failed)?;
            self.record(case, prior, Some(event), Some(expected), valid)?;
            prior = self.receiver.counts()?;
        }
        let _ = ws.close(None);
        drop(ws);
        worker.join().map_err(failed)??;
        check(events.try_recv().is_err() && self.receiver.counts()? == prior)
    }
}

pub fn run(desktop: bool) -> io::Result<()> {
    let ips = private_hosts()?;
    let (receiver, public) = Receiver::tls()?;
    let origin = CertificateDer::from(STANDARD.decode(public).map_err(failed)?);
    let mut lab = Lab {
        receiver,
        origin,
        ips,
        popup: crate::notice::start_as(!desktop, false, "本机 HTTPS 复验"),
        checked: 0,
    };
    check(!desktop || lab.popup.is_some())?;
    use Verdict::*;
    for (case, body, expected) in [
        ("normal", GOOD, Sent),
        ("last_chunk", PRIVATE, Privacy),
        ("retry", PRIVATE, Privacy),
        ("history", HISTORY, Privacy),
        ("tool_result", TOOL, Credential),
        ("edited", EDITED, Sent),
        (
            "unknown",
            r#"{"input":"ordinary","model":"local","opaque":true}"#,
            Incomplete,
        ),
        ("truncated", GOOD, Incomplete),
        ("inspection_down", GOOD, Unavailable),
        ("wrong_host", GOOD, Incomplete),
        ("wrong_sni", GOOD, Incomplete),
        ("untrusted_peer", GOOD, UpstreamError),
        ("approval_revoked", GOOD, Unavailable),
        ("auth_in_input", AUTH_TEXT, Credential),
        ("auth_escaped", AUTH_ESCAPED, Credential),
    ] {
        lab.http(case, body, expected)?;
    }
    lab.wss()?;
    let total = lab.receiver.counts()?;
    check(total.requests == 4 && total.connections == 5 && lab.receiver.running())?;
    println!(
        "{}",
        json!({"scope":"synthetic_private_hosts_tls","protected":false,"system_changes":0,
        "gateway_pid":std::process::id(),"receiver_pid":lab.receiver.pid(),"requests":total.requests,
        "application_bytes":total.bytes,"cases":lab.checked,"passed":true})
    );
    Ok(())
}
