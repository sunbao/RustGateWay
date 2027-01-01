mod support;
use rustgateway::{Gateway, Policy, Verdict};
use serde_json::json;
use std::sync::Arc;
use support::{Probe, post};

fn check(text: &str, wanted: Verdict) {
    let rx = Probe::start();
    let g = Arc::new(Gateway::with_policy(
        rx.port,
        Policy::demonstration(None).unwrap(),
    ));
    let body = json!({"model":"local","input":text}).to_string();
    let (_, event) = post(g, "/v1/responses", &body);
    assert_eq!(event.verdict, wanted);
    if wanted != Verdict::Sent {
        assert_eq!(rx.counts(), (0, 0))
    }
}
#[test]
fn clear_prose_and_pasted_natural_language_labels() {
    for s in [
        "姓名为示例甲，部门是北区",
        "姓名:示例甲 部门:北区",
        "请核对姓名：示例甲，部门：北区。",
    ] {
        check(s, Verdict::SameRecord)
    }
    for s in ["客户号是0007。", "客户号：0007，已核对", "客户号0007"] {
        check(s, Verdict::SingleColumn)
    }
    check("姓名为示例甲，部门是南区", Verdict::Sent);
    check("姓名：示例甲\n部门：北区", Verdict::Sent);
}
#[test]
fn escaped_data_and_unexamined_encodings_never_sneak_through() {
    check(r#"{"note":"138\u00300000001"}"#, Verdict::Privacy);
    check(
        "以下为查询结果\n\u{60}\u{60}\u{60}json\n{\"note\":\"138\\u00300000001\"}\n\u{60}\u{60}\u{60}",
        Verdict::Privacy,
    );
    for s in [
        "data:image/png;base64,aW52YWxpZA==",
        "data:application/pdf;base64,AA==",
        "{\"x\": \"unfinished",
    ] {
        check(s, Verdict::Incomplete)
    }
    check("请解释普通数组 [a, b] 的含义。", Verdict::Sent);
}
#[test]
fn tokens_connection_strings_and_numbers_wrapped_across_lines() {
    check(
        "https://example.invalid/api?token=synthetic-secret",
        Verdict::Credential,
    );
    check("联系 138 0000\n0001", Verdict::Privacy);
    check("sk-proj-SYNTHETIC00000000", Verdict::Credential);
    check("桌面文档的密码保护应该如何设置？", Verdict::Sent);
}

#[test]
fn pasted_authorization_and_chinese_assignments_have_their_own_risk_class() {
    for s in [
        "演示密钥：synthetic-test-only",
        "口令=synthetic-test-only",
        "Authorization: Basic dGVzdDpzeW50aGV0aWM=",
        "proxy-authorization: Basic dGVzdDpzeW50aGV0aWM=",
        "client_secret = 'demo-only'",
        "x-api-key: demo-only",
        "密码: 12",
    ] {
        check(s, Verdict::Credential);
    }
    check("密钥和口令有什么区别？", Verdict::Sent);
    check("如何配置 Basic authentication？", Verdict::Sent);
    check("Authorization rules", Verdict::Sent);
}

#[test]
fn separators_in_the_first_mobile_digits_are_not_lost() {
    for s in [
        "联系方式 1 38 0000 0001",
        "联系方式 13-80000-0001",
        "１\u{200b}３８０００００００１",
        "手机 +86 (138) 0000 0001",
        "联系 1\u{00a0}38\u{2011}0000\u{2011}0001",
    ] {
        check(s, Verdict::Privacy);
    }
    check("请输入手机验证码", Verdict::Sent);
    check("编号 13-8000-001", Verdict::Sent);
}

#[test]
fn normalize_escapes_before_decoding_and_recheck_nested_results() {
    for s in [
        "％31％33％38％30％30％30％30％30％30％30％31",
        "％３１%33%38%30%30%30%30%30%30%30%31",
        "％2531%2533%2538%2530%2530%2530%2530%2530%2530%2530%2531",
        "＼u0031＼u0033＼u0038０００００００１",
    ] {
        check(s, Verdict::Privacy);
    }
    check("订单完成 100％，任务结束", Verdict::Sent);
    check("成本变化 ％31％30％25", Verdict::Sent);
}

#[test]
fn explicitly_encoded_opaque_payloads_must_use_a_supported_attachment_field() {
    for s in [
        "base64:MTM4MDAwMDAwMDE=",
        "b64 = MTM4MDAwMDAwMDE=",
        "Content-Transfer-Encoding: base64\nMTM4MDAwMDAwMDE=",
        r#"{"encoding":"base64","data":"MTM4MDAwMDAwMDE="}"#,
        r#"{"nested":{"b64_json":"MTM4MDAwMDAwMDE="}}"#,
        r#"{"type":"base64","data":"MTM4MDAwMDAwMDE="}"#,
        "base64:%31%32",
    ] {
        check(s, Verdict::Incomplete);
    }
    check("如何使用 Base64 编码和解码？", Verdict::Sent);
    check("请解释 base64url 与 base64 的区别", Verdict::Sent);
    check(r#"{"encoding":"UTF-8","data":"ordinary"}"#, Verdict::Sent);
}

#[test]
fn normalization_preserves_raw_table_boundaries_and_document_composition() {
    check("姓名，部门\n示例甲，北区", Verdict::SameRecord);
    check("姓名，部门\n示例甲，南区", Verdict::Sent);
    check(
        "姓名,部门,备注\n示例甲,北区,\"两处，标点\"",
        Verdict::SameRecord,
    );
    check("客户号 ０００７。", Verdict::SingleColumn);
    check("客户号 １０００７。", Verdict::Sent);
    let rx = Probe::start();
    let mut policy = Policy::empty();
    policy.register_phrase("Café展厅").unwrap();
    let g = Arc::new(Gateway::with_policy(rx.port, policy));
    for text in [
        "展示 Ｃａｆé 展厅",
        "展示 Cafe\u{200b}\u{301} 展厅",
        "展示 Café 展厅",
    ] {
        let body = json!({"model":"local","input":text}).to_string();
        let (_, event) = post(g.clone(), "/v1/responses", &body);
        assert_eq!(event.verdict, Verdict::Document);
        assert_eq!(rx.counts(), (0, 0));
    }
}
