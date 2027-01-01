mod support;
#[test]
fn approved_aliases_work_only_for_the_declared_field() {
    let configured = || {
        let mut p = policy(&["姓名", "部门"]);
        p.register_alias("客户名", "姓名").unwrap();
        p.register_alias("分组", "部门").unwrap();
        p
    };
    for text in [
        "分组,客户名\n北区,示例甲",
        "客户名=示例甲，分组=北区",
        r#"[{"客户名":"示例甲","部门":"北区"}]"#,
    ] {
        assert_eq!(submit(configured(), text), Verdict::SameRecord);
    }
    assert_eq!(
        submit(configured(), "姓名,客户名,分组\n示例甲,示例乙,北区"),
        Verdict::Incomplete
    );
    assert_eq!(
        submit(configured(), "客户名,分组\n示例甲,南区"),
        Verdict::Sent
    );
    let mut p = configured();
    assert!(p.register_alias("客户名", "部门").is_err());
    assert!(p.register_alias("部门", "姓名").is_err());
    assert!(p.register_alias("新名", "未知源列").is_err());
}
use rustgateway::{Gateway, Policy, Verdict};
use serde_json::json;
use std::sync::Arc;
use support::{Probe, post};
const SOURCE: &str =
    "姓名,手机号,部门,客户号\n示例甲,13800000001,北区,0007\n示例乙,13800000002,南区,0208\n";
#[test]
fn an_encoding_header_does_not_establish_a_mapping_to_the_registered_columns() {
    let rule = || policy(&["姓名", "部门"]);
    assert_eq!(
        submit(rule(), "type,field_a,field_b\ntext,示例甲,北区"),
        Verdict::Incomplete
    );
    assert_eq!(
        submit(rule(), "type,姓名,部门\ntext,示例甲,北区"),
        Verdict::SameRecord
    );
    assert_eq!(
        submit(rule(), "type,姓名,部门\ntext,示例甲,南区"),
        Verdict::Sent
    );
}
#[test]
fn long_plain_text_still_checks_the_very_last_token() {
    let mut s = "normal ".repeat(52_000);
    assert_eq!(submit(policy(&["客户号"]), &s), Verdict::Sent);
    s.push_str("０００７");
    assert_eq!(submit(policy(&["客户号"]), &s), Verdict::SingleColumn);
}
#[test]
fn typed_phone_columns_still_match_after_cleanup() {
    for s in ["+8613800000001", "138-0000-0001", "１３８０００００００１"] {
        assert_eq!(submit(policy(&["手机号"]), s), Verdict::SingleColumn)
    }
}

#[test]
fn token_checks_keep_raw_and_normalized_boundaries_for_multiple_indexes() {
    let make = || {
        let mut p = policy(&["客户号"]);
        p.register_csv("编号\nCafé\nA-001\n", &["编号"]).unwrap();
        p.register_csv(SOURCE, &["手机号"]).unwrap();
        p
    };
    for text in [
        "数据项，Ｃａｆé。",
        "查看 Cafe\u{200b}\u{301}。",
        "数据项，Ａ－００１。",
        "中文字段：０００７。",
        "联系人 +８６１３８０００００００１。",
    ] {
        assert_eq!(submit(make(), text), Verdict::SingleColumn);
    }
    for text in [
        "数据项，Cafe。",
        "代码 A-001B",
        "客户号 10007",
        "中文字段：X０００７Z。",
    ] {
        assert_eq!(submit(make(), text), Verdict::Sent);
    }
}
fn submit(p: Policy, text: &str) -> Verdict {
    let rx = Probe::start();
    let g = Arc::new(Gateway::with_policy(rx.port, p));
    let body = json!({"model":"local-test","input":text}).to_string();
    let (reply, event) = post(g, "/v1/responses", &body);
    if event.verdict == Verdict::Sent {
        assert_eq!(rx.counts().0, 1);
    } else {
        assert_eq!(rx.counts(), (0, 0));
        assert!(!reply.contains("示例甲"));
    }
    event.verdict
}
fn policy(names: &[&str]) -> Policy {
    let mut p = Policy::empty();
    p.register_csv(SOURCE, names).unwrap();
    p
}

#[test]
fn column_order_normalization_and_independent_privacy() {
    let rule = || policy(&["姓名", "手机号"]);
    for text in [
        "手机号\t姓名\n１３８-００００-０００１\t示例甲\n",
        "姓名：示例甲，手机号：+86 13800000001",
        "请总结以下数据\n姓名,手机号\n示例甲,13800000001",
        "| 手机号 | 姓名 |\n| --- | --- |\n|13800000001|示例甲|",
        r#"[{"姓名":"示例甲","手机号":"13800000001"}]"#,
    ] {
        assert_eq!(submit(rule(), text), Verdict::SameRecord);
    }
    assert_eq!(
        submit(rule(), "姓名,手机号\n示例甲,13800000002"),
        Verdict::Privacy
    );
}
#[test]
fn independent_single_column_keeps_leading_zeroes() {
    for text in [
        "0007",
        "客户号: 0007",
        "客户号\n0007",
        "请汇总客户号 0007 的订单",
    ] {
        assert_eq!(submit(policy(&["客户号"]), text), Verdict::SingleColumn);
    }
    assert_eq!(submit(policy(&["客户号"]), "客户号\n7"), Verdict::Sent);
    assert_eq!(submit(policy(&["客户号"]), "客户号\n10007"), Verdict::Sent);
}
#[test]
fn field_aliases_are_explicit_and_record_boundaries_survive_quoting() {
    let rule = || policy(&["姓名", "部门"]);
    assert_eq!(
        submit(rule(), "部门,备注,姓名\n北区,\"普通,记录\n下一行\",示例甲"),
        Verdict::SameRecord
    );
    assert_eq!(
        submit(rule(), "姓名,部门\n示例甲,南区\n示例乙,北区"),
        Verdict::Sent
    );
    assert_eq!(submit(rule(), "姓名,部门\n示例甲,\n,北区"), Verdict::Sent);
    assert_eq!(
        submit(rule(), "姓名,部门,部门\n示例甲,测试,北区"),
        Verdict::Incomplete
    );
    assert_eq!(
        submit(rule(), "示例甲\t北区\n示例乙\t南区"),
        Verdict::Incomplete
    );
    assert_eq!(
        submit(rule(), "姓名,部门\n示例甲,\"未闭合"),
        Verdict::Incomplete
    );
}
#[test]
fn same_name_different_rows_and_three_part_tuple() {
    let rule = || {
        let mut p = Policy::empty();
        p.register_csv(
            "姓名,部门,编号\n同名,北区,100\n同名,南区,200\n同名,南区,200",
            &["姓名", "部门", "编号"],
        )
        .unwrap();
        p
    };
    assert_eq!(
        submit(rule(), "姓名,部门,编号\n同名,南区,200"),
        Verdict::SameRecord
    );
    assert_eq!(
        submit(rule(), "姓名,部门,编号\n同名,南区,100"),
        Verdict::Sent
    );
}
#[test]
fn rejects_partial_bad_or_missing_indexes() {
    for source in [
        "",
        "姓名,部门",
        "姓名,部门\n甲,\n乙,南区",
        "姓名,姓名\n甲,甲",
        "姓名,部门\n甲,北区\n乙",
        "姓名,部门\n甲,\"a",
    ] {
        assert!(
            Policy::empty()
                .register_csv(source, &["姓名", "部门"])
                .is_err()
        );
    }
    assert!(Policy::empty().register_csv(SOURCE, &[]).is_err());
    assert!(
        Policy::empty()
            .register_csv(SOURCE, &["姓名", "姓名"])
            .is_err()
    );
}
#[test]
fn bullet_lists_of_explicit_arguments_are_not_csv_rows() {
    let rule = || policy(&["姓名", "部门"]);
    assert_eq!(
        submit(
            rule(),
            "- [\"show\", \"flag\", \"value\"]\n- [\"run\", \"task\", \"label\"]"
        ),
        Verdict::Sent
    );
    assert_eq!(
        submit(rule(), "- [\"run\", \"flag\", \"13800000001\"]"),
        Verdict::Privacy
    );
    assert_eq!(
        submit(rule(), "示例甲,北区\n示例乙,南区"),
        Verdict::Incomplete
    );
}
#[test]
fn text_embedded_in_an_actual_tool_result_is_compared_to_the_index() {
    let rx = Probe::start();
    let g = Arc::new(Gateway::with_policy(rx.port, policy(&["部门", "姓名"])));
    let body=json!({"model":"local-test","input":[{"type":"function_call_output","call_id":"tool_1","output":"姓名,部门\n示例乙,南区"}]}).to_string();
    let evt = post(g, "/v1/responses", &body).1;
    assert_eq!(evt.verdict, Verdict::SameRecord);
    assert_eq!(evt.location, rustgateway::Location::Tool);
    assert_eq!(rx.counts(), (0, 0));
}
