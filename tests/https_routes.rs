#![cfg(feature = "tls-review")]
use rustgateway::secure::hosts::Lease;
use rustgateway::secure::hosts::{Mapping, validate};
use std::net::IpAddr;
#[cfg(feature = "tls-lab")]
#[test]
fn leaf_and_lab_must_be_scoped_to_one_test_service() {
    use rustgateway::{Policy, secure::HttpsReview};
    use rustls::pki_types::PrivatePkcs8KeyDer;
    let create = |hosts: Vec<String>, ip: &str| {
        let key = rcgen::generate_simple_self_signed(hosts).unwrap();
        let cert = key.cert.der().clone();
        HttpsReview::local_test(
            "agent.test",
            ip.parse().unwrap(),
            cert.clone(),
            PrivatePkcs8KeyDer::from(key.signing_key.serialize_der()).into(),
            cert,
            Some(Policy::empty()),
        )
    };
    assert!(create(vec!["agent.test".into()], "127.0.0.1:20000").is_ok());
    assert!(create(vec!["agent.test".into()], "192.0.2.1:20000").is_err());
    assert!(create(vec!["another.test".into()], "127.0.0.1:20000").is_err());
    assert!(
        create(
            vec!["agent.test".into(), "other.test".into()],
            "127.0.0.1:20000"
        )
        .is_err()
    );
}

#[test]
fn file_lease_reverts_on_drop_and_stale_cleanup_wont_truncate_an_edited_original() {
    let path = std::env::temp_dir().join(format!(
        "rgw-private-{:016x}.hosts",
        getrandom::u64().unwrap()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    let file = options.clone().create_new(true).open(&path).unwrap();
    let original = b"# fixture without a final LF";
    std::fs::write(&path, original).unwrap();
    let lease = Lease::activate(file, "agent.test").unwrap();
    let expected = std::fs::read(&path).unwrap();
    assert!(expected.len() > original.len());
    drop(lease);
    assert_eq!(std::fs::read(&path).unwrap(), original);
    for damaged in [false, true] {
        let mut bytes = expected.clone();
        if damaged {
            bytes[2] = b'X';
        }
        std::fs::write(&path, &bytes).unwrap();
        assert!(Lease::recover(options.open(&path).unwrap(), "wrong.test").is_err());
        assert_eq!(
            Lease::recover(options.open(&path).unwrap(), "agent.test").is_err(),
            damaged
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            if damaged { bytes.as_slice() } else { original }
        );
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn hosts_plan_preserves_the_original_including_encoding_and_no_final_newline() {
    for original in [
        b"# local only".as_slice(),
        b"\xef\xbb\xbf# keep\r\n127.0.0.1 local.test\n",
        b"\xff# keep\n",
        b"",
    ] {
        let plan = Mapping::prepare(original, "agent.test").unwrap();
        assert!(plan.mapped().starts_with(original));
        assert!(
            plan.mapped()
                .ends_with(b"127.0.0.1 agent.test\r\n::1 agent.test\r\n# RustGateway end\r\n")
        );
        assert_eq!(
            plan.addresses("agent.test").unwrap(),
            [
                "127.0.0.1".parse::<IpAddr>().unwrap(),
                "::1".parse::<IpAddr>().unwrap()
            ]
        );
        assert!(plan.addresses("other.test").is_err());
        assert_eq!(plan.restore(plan.mapped()).unwrap(), original);
        let mut changed = plan.mapped().to_vec();
        changed.push(b' ');
        assert!(plan.restore(&changed).is_err());
        assert!(Mapping::prepare(plan.mapped(), "agent.test").is_err());
    }
}
#[test]
fn never_overwrite_existing_mappings_or_accept_broad_or_injected_names() {
    for bad in [
        "",
        "*",
        "*.test",
        "agent",
        "host.test\r\n1.2.3.4 other.test",
        "127.0.0.1",
        "bad.test:443",
        "other.test/a",
        "host..test",
        "-agent.test",
        "192.168.1.1.",
        "LOCAL.TEST",
        "xn--.test",
        "test.localhost",
        "agent.local",
    ] {
        assert!(validate(bad).is_err(), "{bad}");
    }
    for line in [
        "::1 alias.test Agent.Test. # alias\n",
        "127.0.0.1 agent.test",
        "::1\tAGENT.TEST\talias",
        "\u{feff}192.0.2.1 agent.test",
        "# RustGateway begin\n",
        "a\0b",
    ] {
        assert!(Mapping::prepare(line.as_bytes(), "agent.test").is_err());
    }
    assert!(Mapping::prepare(b"# agent.test\n::1 sub.agent.test", "agent.test").is_ok());
}
