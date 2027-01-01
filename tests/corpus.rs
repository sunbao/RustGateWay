//! Deterministic, synthetic regression corpus. Each decision crosses the TCP
//! entry and is compared with independent receiver counters. Not a population
//! accuracy estimate or an OCR quality study.
mod support;
use rustgateway::{Gateway, Policy, Verdict};
use serde_json::json;
use std::sync::Arc;
use support::{Probe, post};
fn enroll() -> Policy {
    let mut source = String::from("客户号,姓名,部门\n");
    let mut policy = Policy::empty();
    for i in 0..100 {
        source.push_str(&format!("C{i:04},合成人{i:03},小组{i:03}\n"));
        policy
            .register_phrase(&format!("合成保密短语{i:03}"))
            .unwrap();
    }
    policy.register_csv(&source, &["客户号"]).unwrap();
    policy.register_csv(&source, &["姓名", "部门"]).unwrap();
    policy
}
fn sample(kind: Verdict, i: usize) -> (String, String) {
    let phone = format!("1380000{i:04}");
    match kind {
        Verdict::Privacy => {
            let risk = match i % 5 {
                0 => format!("联系电话 {phone}"),
                1 => format!("联系 138-0000-{i:04}"),
                2 => format!("号码 １３８ ００００ {i:04}"),
                3 => format!("发给 person.{i}@example.invalid"),
                _ => format!("号码138\u{200b}0000{i:04}"),
            };
            (risk, format!("公开分机号 600{i:03}，手机号 138****{i:04}"))
        }
        Verdict::Credential => {
            let risk = match i % 5 {
                0 => format!("sk-proj-EXAMPLEAbcdefg{i:04}"),
                1 => format!("密钥ghp_SyntheticFixture{i:04}"),
                2 => format!("api_key=test-fixture-{i}"),
                3 => format!("authorization: Bearer ExampleToken{i:04}"),
                _ => format!("postgres://example:synth{i}@localhost/db"),
            };
            (
                risk,
                format!("Example {i} explains how to rotate an API key."),
            )
        }
        Verdict::SingleColumn => (
            format!("请汇总 C{i:04} 的交易"),
            format!("请汇总 C9{i:04} 的交易"),
        ),
        Verdict::SameRecord => {
            let j = (i + 1) % 100;
            let row = |d: usize| match i % 5 {
                0 => format!("姓名,部门\n合成人{i:03},小组{d:03}"),
                1 => format!("部门\t姓名\n小组{d:03}\t合成人{i:03}"),
                2 => format!("姓名：合成人{i:03}，部门：小组{d:03}"),
                3 => json!([{"部门":format!("小组{d:03}"),"姓名":format!("合成人{i:03}")}])
                    .to_string(),
                _ => format!("| 姓名 | 部门 |\n|---|---|\n| 合成人{i:03} | 小组{d:03} |"),
            };
            (row(i), row(j))
        }
        Verdict::Document => (
            format!("摘录 合成 保密短语{i:03}。"),
            format!("摘录 合成 公开短语{i:03}。"),
        ),
        _ => unreachable!(),
    }
}
#[test]
fn five_families_of_one_hundred_positive_and_negative_controls() {
    let rx = Probe::start();
    let gateway = Arc::new(Gateway::with_policy(rx.port, enroll()));
    for family in [
        Verdict::Privacy,
        Verdict::Credential,
        Verdict::SingleColumn,
        Verdict::SameRecord,
        Verdict::Document,
    ] {
        let mut counts = [0; 4];
        for i in 0..100 {
            let (risk, clear) = sample(family, i);
            for (text, expected) in [(risk, family), (clear, Verdict::Sent)] {
                let data = match i % 3 {
                    0 => json!({"model":"local-test","input":text}),
                    1 => {
                        json!({"model":"local-test","input":[{"role":"assistant","content":text},{"role":"user","content":"Review."}]})
                    }
                    _ => {
                        json!({"model":"local-test","input":[{"type":"function_call_output","call_id":"demo","output":text}]})
                    }
                };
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
