mod support;
use rustgateway::{Gateway, Verdict};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::{Arc, mpsc},
    time::Duration,
};
use support::{begin, header};
const INPUT: &str = r#"{"model":"local-test","input":"reply","stream":true}"#;

#[test]
fn sends_the_first_event_while_upstream_is_still_waiting_for_the_second() {
    for chunked in [true, false] {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let gateway = Arc::new(Gateway::new(server.local_addr().unwrap().port()));
        let (release, wait) = mpsc::channel();
        let producer = std::thread::spawn(move || {
            let mut socket = server.accept().unwrap().0;
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut reader = BufReader::new(&socket);
            let mut line = String::new();
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
            }
            let mut buf = vec![0u8; INPUT.len()];
            reader.read_exact(&mut buf).unwrap();
            assert_eq!(buf, INPUT.as_bytes());
            let first = "data: first\n\n";
            let second = "data: done\n\n";
            let transport = if chunked {
                "Transfer-Encoding: chunked".to_owned()
            } else {
                format!("Content-Length: {}", first.len() + second.len())
            };
            write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream; charset=utf-8\r\n{transport}\r\nConnection: close\r\n\r\n").unwrap();
            if chunked {
                write!(socket, "{:x}\r\n{first}\r\n", first.len()).unwrap()
            } else {
                socket.write_all(first.as_bytes()).unwrap()
            }
            let got = wait.recv_timeout(Duration::from_secs(2)).is_ok();
            if chunked {
                write!(socket, "{:x}\r\n{second}\r\n0\r\n\r\n", second.len()).unwrap()
            } else {
                socket.write_all(second.as_bytes()).unwrap()
            }
            got
        });
        let (mut client, worker, port) = begin(gateway);
        client
            .write_all((header(port, "/v1/responses", INPUT.len()) + INPUT).as_bytes())
            .unwrap();
        let mut stream = BufReader::new(client);
        let mut line = String::new();
        while !line.ends_with("data: first\n\n") {
            assert!(stream.read_line(&mut line).unwrap() > 0)
        }
        let _ = release.send(());
        let mut rest = String::new();
        stream.read_to_string(&mut rest).unwrap();
        assert!(
            producer.join().unwrap(),
            "buffering deadlocked the first event"
        );
        assert!(rest.contains("data: done"));
        assert_eq!(worker.join().unwrap().verdict, Verdict::Sent);
    }
}
#[test]
fn cut_off_response_does_not_trigger_a_second_http_message() {
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let gateway = Arc::new(Gateway::new(server.local_addr().unwrap().port()));
    let producer = std::thread::spawn(move || {
        let mut socket = server.accept().unwrap().0;
        let mut buf = vec![0; 4096];
        let mut n = 0;
        while !buf[..n].ends_with(INPUT.as_bytes()) {
            let part = socket.read(&mut buf[n..]).unwrap();
            assert_ne!(part, 0);
            n += part
        }
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: 400\r\n\r\ndata: first\n\n").unwrap();
    });
    let (mut client, worker, port) = begin(gateway);
    client
        .write_all((header(port, "/v1/responses", INPUT.len()) + INPUT).as_bytes())
        .unwrap();
    let (reply, evt) = support::finish(client, worker);
    producer.join().unwrap();
    assert_eq!(evt.verdict, Verdict::UpstreamError);
    assert!(reply.starts_with("HTTP/1.1 200 ") && reply.contains("data: first"));
    assert_eq!(reply.matches("HTTP/1.1").count(), 1)
}
