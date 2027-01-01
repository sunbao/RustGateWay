//! Deterministic, synthetic regression corpus. Each decision crosses the TCP
//! entry and is compared with independent receiver counters. Not a population
//! accuracy estimate or an OCR quality study.
mod support;
#[path = "support/synthetic_corpus.rs"]
mod synthetic_corpus;
use rustgateway::{Gateway, Policy, Verdict};
use std::sync::Arc;
use support::{Probe, post};
use synthetic_corpus::{FAMILIES, enroll, payload, sample};

#[test]
fn five_families_of_one_hundred_positive_and_negative_controls() {
    let rx = Probe::start();
    let mut policy = Policy::empty();
    enroll(&mut policy);
    let gateway = Arc::new(Gateway::with_policy(rx.port, policy));
    for family in FAMILIES {
        let mut counts = [0; 4];
        for i in 0..100 {
            let (risk, clear) = sample(family, i);
            for (text, expected) in [(risk, family), (clear, Verdict::Sent)] {
                let data = payload(i, text);
                let before = rx.counts();
                let (_, event) = post(gateway.clone(), "/v1/responses", &data.to_string());
                let after = rx.counts();
                if expected == Verdict::Sent {
                    if event.verdict != Verdict::Sent {
                        counts[2] += 1
                    } else {
                        assert_eq!(after.0, before.0 + 1);
                        assert!(after.1 > before.1);
                        counts[0] += 1
                    }
                } else {
                    assert_eq!(before, after, "unexpected release in {family:?} case {i}");
                    if event.verdict == expected {
                        counts[1] += 1
                    } else {
                        counts[3] += 1
                    }
                }
            }
        }
        println!(
            "{} safe={} detected={} false_blocks={} wrong_category={}",
            family.label(),
            counts[0],
            counts[1],
            counts[2],
            counts[3]
        );
        assert_eq!(counts, [100, 100, 0, 0]);
    }
    assert_eq!(rx.counts().0, 500)
}
