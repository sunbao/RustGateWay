#![cfg(feature = "gateway-tls")]

use rustgateway::Verdict;
use rustgateway::gateway::coverage::*;
use std::path::Path;

const MODEL: &str = "/v1/responses";

fn scope() -> Scope {
    Scope::codex_cli(
        "1.2.3",
        Path::new("synthetic-user-dir/fixture-binary"),
        "synthetic-provider.invalid",
    )
    .unwrap()
    .for_function(Function::Conversation)
}

#[test]
fn ordinary_and_unrelated_routes_leave_no_observation_even_on_the_same_service() {
    let mut row = Coverage::new(scope(), Mode::Configured);
    for path in [
        "/login",
        "/search",
        "/sync",
        "/v1/models",
        "/v1/messages",
        "/v1/files",
        "/v1/responses?other",
        "//v1/responses",
    ] {
        assert!(row.observe(path, Verdict::Sent).is_none());
    }
    let first = row.observe(MODEL, Verdict::Sent).unwrap();
    let sample = serde_json::to_value(first).unwrap();
    let keys = sample
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        keys,
        [
            "application",
            "platform",
            "version",
            "image",
            "function",
            "protocol",
            "time",
            "count",
            "complete"
        ]
        .into()
    );
    assert_eq!(sample["count"], 1);
    assert_eq!(sample["complete"], true);
    assert_eq!(sample["protocol"], "responses");
    assert_eq!(sample["application"], "codex_cli");
    assert_eq!(sample["function"], "conversation");
    assert_eq!(sample["version"], "1.2.3");
    assert!(sample["time"].as_u64().unwrap() > 0);
    assert!(!sample.to_string().contains("synthetic"));
    let next = serde_json::to_value(row.observe(MODEL, Verdict::Incomplete).unwrap()).unwrap();
    assert_eq!(next["count"], 2);
    assert_eq!(next["complete"], false);
}

#[test]
fn invalid_identity_metadata_is_never_echoed_as_version_or_identity() {
    for version in ["", "unknown", "1.2", "1.2.03", "1.2.3<script>", "1.2.3\n"] {
        assert!(Scope::codex_cli(version, Path::new("test"), "provider").is_none());
    }
    assert!(Scope::codex_cli("1.2.3", Path::new(""), "provider").is_none());
    assert!(Scope::codex_cli("1.2.3", Path::new("test"), "").is_none());
}

fn assert_state(row: &Coverage, access: Access, protection: Protection) {
    let status = row.status();
    assert_eq!((status.access, status.protection), (access, protection));
}

fn verified() -> Coverage {
    let mut row = Coverage::new(scope(), Mode::Configured);
    let normal = row.observe(MODEL, Verdict::Sent).unwrap();
    assert!(row.confirm(&normal, Proof::DeliveredOnce));
    let risk = row.observe(MODEL, Verdict::Privacy).unwrap();
    assert!(row.confirm(&risk, Proof::RiskStoppedBeforeFirstByte));
    assert_state(&row, Access::Connected, Protection::Reviewable);
    row
}

#[test]
fn writing_configuration_and_observing_success_are_not_protection_evidence() {
    let mut row = Coverage::new(scope(), Mode::Configured);
    assert_state(&row, Access::Pending, Protection::Pending);
    let normal = row.observe(MODEL, Verdict::Sent).unwrap();
    assert_state(&row, Access::Connected, Protection::Pending);
    assert!(!row.confirm(&normal, Proof::RiskStoppedBeforeFirstByte));
    assert!(row.confirm(&normal, Proof::DeliveredOnce));
    row.observe(MODEL, Verdict::Privacy).unwrap();
    assert_state(&row, Access::Connected, Protection::Pending);
    let _ = verified();
}

#[test]
fn an_unclassified_format_cannot_inherit_an_earlier_stable_denial() {
    let mut row = Coverage::new(scope(), Mode::Configured);
    let old = row.observe(MODEL, Verdict::Incomplete).unwrap();
    assert!(row.confirm(&old, Proof::StableDenial));
    assert_state(&row, Access::Connected, Protection::BlockOnly);
    let latest = row.observe(MODEL, Verdict::Incomplete).unwrap();
    assert_state(&row, Access::Connected, Protection::Pending);
    assert!(!row.confirm(&old, Proof::StableDenial));
    assert!(row.confirm(&latest, Proof::StableDenial));
}

#[test]
fn block_only_requires_independent_proof_regardless_of_automatic_access() {
    for (mode, access, before) in [
        (
            Mode::Unsupported,
            Access::Unsupported,
            Protection::Uncovered,
        ),
        (Mode::Configured, Access::Connected, Protection::Pending),
    ] {
        let mut row = Coverage::new(scope(), mode);
        row.observe(MODEL, Verdict::Incomplete).unwrap();
        let repeat = row.observe(MODEL, Verdict::Incomplete).unwrap();
        assert_state(&row, access, before);
        assert!(!row.confirm(&repeat, Proof::DeliveredOnce));
        assert!(row.confirm(&repeat, Proof::StableDenial));
        assert_state(&row, access, Protection::BlockOnly);
    }
}

#[test]
fn evidence_belongs_to_its_own_invocation_and_is_invalid_after_format_changes() {
    let mut previous = verified();
    let normal = previous.observe(MODEL, Verdict::Sent).unwrap();
    let mut other = Coverage::new(scope(), Mode::Configured);
    other.observe(MODEL, Verdict::Sent).unwrap();
    assert!(!other.confirm(&normal, Proof::DeliveredOnce));
    previous.invalidate(Invalidation::FormatChanged);
    assert!(!previous.confirm(&normal, Proof::DeliveredOnce));
    assert_state(&previous, Access::Pending, Protection::Pending);
    let fresh_risk = previous.observe(MODEL, Verdict::Credential).unwrap();
    assert!(previous.confirm(&fresh_risk, Proof::RiskStoppedBeforeFirstByte));
    assert_state(&previous, Access::Connected, Protection::Pending);
    let mut old = verified();
    old.invalidate(Invalidation::EvidenceExpired);
    assert_state(&old, Access::Pending, Protection::Pending);
    let mut new_format = verified();
    new_format.observe(MODEL, Verdict::Incomplete).unwrap();
    assert_state(&new_format, Access::Connected, Protection::Pending);
}

#[test]
fn repair_cannot_cover_the_gap_or_restore_old_evidence() {
    let mut row = verified();
    let previous = row.latest().unwrap().clone();
    row.invalidate(Invalidation::ConfigurationDrift);
    assert_state(&row, Access::Pending, Protection::Uncovered);
    assert!(!row.confirm(&previous, Proof::RiskStoppedBeforeFirstByte));
    for report in [
        render_text(std::slice::from_ref(&row)),
        render_html(std::slice::from_ref(&row)),
    ] {
        assert!(report.contains("变更期间未覆盖") && !report.contains("已验证可审查"));
    }
    let new = row.observe(MODEL, Verdict::Sent).unwrap();
    assert!(row.confirm(&new, Proof::DeliveredOnce));
    assert_state(&row, Access::Connected, Protection::Pending);
}

#[test]
fn outage_or_uncontrolled_delivery_does_not_turn_into_automatic_success() {
    for reason in [
        Invalidation::GatewayStopped,
        Invalidation::Unavailable,
        Invalidation::Uncontrolled,
        Invalidation::DirectDelivery,
    ] {
        let mut row = verified();
        row.invalidate(reason);
        assert_ne!(row.status().access, Access::Connected);
        assert_eq!(row.status().protection, Protection::Uncovered);
        assert_eq!(row.status().issue, Some(reason));
        assert!(row.observe(MODEL, Verdict::Sent).is_none());
    }
    let mut failed = verified();
    failed.observe(MODEL, Verdict::Unavailable);
    assert_eq!(failed.status().issue, Some(Invalidation::Unavailable));
    assert_eq!(failed.status().protection, Protection::Uncovered);
}

#[test]
fn catalog_distinguishes_applications_and_functions_without_claiming_installed_protection() {
    let mut catalog = unverified_apps();
    assert!(catalog.len() >= 8);
    for item in &mut catalog {
        assert_state(item, Access::Unsupported, Protection::Uncovered);
        assert!(item.observe(MODEL, Verdict::Sent).is_none());
    }
    for report in [render_html(&catalog), render_text(&catalog)] {
        for label in [
            "Codex CLI",
            "Codex 桌面端",
            "ZCode",
            "WorkBuddy",
            "主对话",
            "工具回填",
            "附件预上传",
            "子智能体",
            "模型回退",
            "其他模型功能",
            "接入状态",
            "保护能力",
            "不支持自动接入",
            "未覆盖",
            "待核实",
        ] {
            assert!(report.contains(label), "missing {label}");
        }
        for unsupported in [
            "已接入",
            "仅能阻断",
            "已验证可审查",
            "全机保护",
            "受保护",
            "已安装",
        ] {
            assert!(!report.contains(unsupported), "overclaim {unsupported}");
        }
    }
}

#[test]
fn read_only_views_keep_attribution_separate_from_inspection_and_withhold_raw_paths() {
    let mut configured = Coverage::new(scope(), Mode::Configured);
    let raw = Scope::codex_cli("1.2.4", Path::new("synthetic/<script>.exe"), "untrusted<&>")
        .unwrap()
        .for_function(Function::Conversation);
    let mut unsupported = Coverage::new(raw, Mode::Unsupported);
    let pending = render_text(std::slice::from_ref(&configured));
    assert!(pending.contains("待验证") && pending.contains("尚无调用观测"));
    assert!(!pending.contains("已接入"));
    for row in [&mut configured, &mut unsupported] {
        let refusal = row.observe(MODEL, Verdict::Incomplete).unwrap();
        assert!(row.confirm(&refusal, Proof::StableDenial));
    }
    let rows = [configured, unsupported, verified()];
    let text = render_text(&rows);
    assert!(text.contains("已接入\t仅能阻断"));
    assert!(text.contains("不支持自动接入\t仅能阻断"));
    assert!(text.contains("已接入\t已验证可审查"));
    let html = render_html(&rows);
    for report in [&text, &html] {
        for label in [
            "平台",
            "版本",
            "执行位置",
            "服务",
            "协议",
            "映像",
            "1.2.3",
            "1.2.4",
            "本机",
            "Responses",
        ] {
            assert!(report.contains(label), "missing {label}");
        }
        for forbidden in [
            "synthetic",
            "untrusted",
            "fixture-binary",
            "<script",
            "<form",
            "<button",
            "href=",
            "src=",
            "暂停",
            "临时放行",
        ] {
            assert!(!report.contains(forbidden), "unexpected {forbidden}");
        }
    }
    assert!(html.contains("default-src 'none'"));
    assert!(html.contains("lang=\"zh-CN\""));
}

#[test]
fn outage_and_changed_format_are_visible_in_both_views_without_stale_success() {
    for (reason, message) in [
        (Invalidation::GatewayStopped, "保护异常"),
        (Invalidation::Unavailable, "保护异常"),
        (Invalidation::DirectDelivery, "保护失效"),
        (Invalidation::EvidenceExpired, "证据已过期"),
        (Invalidation::FormatChanged, "格式变化"),
    ] {
        let mut row = verified();
        row.invalidate(reason);
        let rows = [row];
        for report in [render_text(&rows), render_html(&rows)] {
            assert!(report.contains(message));
            assert!(!report.contains("已验证可审查"));
            assert!(!report.contains("已接入"));
        }
    }
    for report in [render_html(&[]), render_text(&[])] {
        assert!(report.contains("尚无") && !report.contains("已接入"));
    }
}

#[test]
fn shared_protocol_never_implies_conversation_or_tool_coverage() {
    let general = Scope::codex_cli("1.2.3", Path::new("fixture"), "service").unwrap();
    let mut entry = Coverage::new(general, Mode::Configured);
    let observed = entry.observe(MODEL, Verdict::Sent).unwrap();
    assert_state(&entry, Access::Pending, Protection::Pending);
    assert!(!entry.confirm(&observed, Proof::DeliveredOnce));
    let report = render_text(&[entry]);
    assert!(report.contains("功能待核实") && !report.contains("主对话"));

    let mut tool = Coverage::new(scope().for_function(Function::ToolResult), Mode::Configured);
    let mut conversation = verified();
    let receipt = conversation.observe(MODEL, Verdict::Sent).unwrap();
    tool.observe(MODEL, Verdict::Incomplete);
    assert!(!tool.confirm(&receipt, Proof::DeliveredOnce));
    let event = serde_json::to_value(tool.latest().unwrap()).unwrap();
    assert_eq!(event["function"], "tool_result");
    assert_eq!(event["count"], 1);
    assert_state(&tool, Access::Connected, Protection::Pending);
    assert_state(&conversation, Access::Connected, Protection::Reviewable);
    tool.invalidate(Invalidation::EvidenceExpired);
    assert!(tool.latest().is_none());
}

#[test]
fn lost_delivery_evidence_downgrades_only_its_own_path() {
    let mut row = verified();
    row.observe(MODEL, Verdict::UpstreamError);
    assert_eq!(
        serde_json::to_value(row.latest()).unwrap()["complete"],
        true
    );
    assert_state(&row, Access::Connected, Protection::Pending);
    assert!(render_text(&[row]).contains("送达状态未知"));
}

#[test]
fn a_failure_observation_is_never_permission_to_claim_a_working_path() {
    let mut row = verified();
    let last = row.observe(MODEL, Verdict::Unavailable).unwrap();
    assert_eq!(
        serde_json::to_value(row.latest()).unwrap()["complete"],
        false
    );
    assert!(!row.confirm(&last, Proof::DeliveredOnce));
    assert!(!row.confirm(&last, Proof::StableDenial));
    assert_state(&row, Access::Pending, Protection::Uncovered);
    assert!(row.observe(MODEL, Verdict::Sent).is_none());
}

#[test]
fn command_views_have_matching_rows_and_explicit_status_labels_on_narrow_screens() {
    fn run(args: &[&str]) -> String {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_rustgateway"))
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success() && output.stderr.is_empty());
        String::from_utf8(output.stdout).unwrap()
    }
    let text = run(&["gateway-status"]);
    let html = run(&["gateway-status", "--html"]);
    assert!(text.contains("未检测本机安装情况"));
    assert!(html.contains("未检测本机安装情况"));
    let rows = html
        .split_once("<tbody>")
        .unwrap()
        .1
        .split_once("</tbody>")
        .unwrap()
        .0;
    let table = format!("<tbody>{rows}</tbody>");
    let doc = roxmltree::Document::parse(&table).unwrap();
    let data = text
        .lines()
        .filter(|line| line.contains("\t未覆盖\t"))
        .collect::<Vec<_>>();
    let mut seen = std::collections::HashSet::new();
    for row in doc
        .root_element()
        .children()
        .filter(|node| node.has_tag_name("tr"))
    {
        let cells = row
            .children()
            .filter(|node| node.is_element())
            .collect::<Vec<_>>();
        assert_eq!(cells.len(), 5);
        let application = cells[0].text().unwrap();
        let function = cells[1].text().unwrap();
        assert!(seen.insert((application, function)));
        assert_eq!(cells[2].attribute("data-label"), Some("接入状态"));
        assert_eq!(cells[3].attribute("data-label"), Some("保护能力"));
        assert_eq!(cells[2].text(), Some("不支持自动接入"));
        assert_eq!(
            cells[3].first_element_child().unwrap().text(),
            Some("未覆盖")
        );
        let expected = format!("{application}\t{function}\t不支持自动接入\t未覆盖\t");
        assert!(data.iter().any(|line| line.starts_with(&expected)));
    }
    assert_eq!(seen.len(), data.len());
    assert!(seen.contains(&("Codex CLI", "模型草稿")));
    assert!(seen.contains(&("Codex CLI", "自动项目指令")));
}

#[test]
fn inventory_heading_separates_static_scope_from_live_and_per_route_evidence() {
    let inventory = unverified_apps();
    let html = render_html(&inventory);
    let (heading, rows) = html.split_once("<tbody>").unwrap();
    for label in [
        "本版本待核范围快照",
        "未检测本机安装情况",
        "不反映实时运行状态",
        "能否自动接入本机网关",
        "能否完整审查",
        "普通登录和查询不参与统计",
        "待核事项",
        "版本、执行位置、服务、协议与映像待核实",
    ] {
        assert!(heading.contains(label), "missing {label}");
    }
    assert!(!rows.contains("映像待核实"));
    assert!(!rows.contains("此路径尚未验证"));
    let live = render_html(&[verified()]);
    assert!(!live.contains("本版本待核范围快照"));
    assert!(live.contains("已验证可审查") && live.contains("版本 1.2.3"));
    assert!(!live.contains("映像待核实"));
    assert!(!render_html(&[]).contains("本版本待核范围快照"));
}

#[test]
fn inventory_groups_all_model_functions_and_explains_what_remains_to_check() {
    let catalog = unverified_apps();
    let html = render_html(&catalog);
    let text = render_text(&catalog);
    let table = html
        .split_once("<table>")
        .unwrap()
        .1
        .split_once("</table>")
        .unwrap()
        .0;
    let markup = format!("<table>{table}</table>");
    let doc = roxmltree::Document::parse(&markup).unwrap();
    let mut groups = Vec::new();
    let mut notes = std::collections::HashMap::new();
    for row in doc
        .descendants()
        .find(|node| node.has_tag_name("tbody"))
        .unwrap()
        .children()
        .filter(|node| node.has_tag_name("tr"))
    {
        let cells = row
            .children()
            .filter(|node| node.is_element())
            .collect::<Vec<_>>();
        let app = cells[0].text().unwrap();
        let feature = cells[1].text().unwrap();
        let note = cells[4].text().unwrap();
        if row.attribute("class") == Some("app-start") {
            groups.push(app);
        }
        assert_eq!(groups.last().copied(), Some(app));
        assert!(notes.insert((app, feature), note).is_none());
        assert!(text.lines().any(|line| line.starts_with(&format!("{app}\t{feature}\t")) && line.contains(note)));
    }
    assert_eq!(groups, ["Codex CLI", "Codex 桌面端", "ZCode", "WorkBuddy"]);
    assert_eq!(notes.len(), 29);
    for (app, feature, expected) in [
        ("Codex CLI", "主对话", "接收方身份"),
        ("Codex CLI", "工具回填", "重新审查"),
        ("Codex CLI", "附件预上传", "首个接收点"),
        ("Codex 桌面端", "后台摘要", "独立调用"),
        ("ZCode", "子智能体", "独立模型"),
        ("WorkBuddy", "模型回退", "备用模型"),
    ] {
        assert!(notes[&(app, feature)].contains(expected), "{feature}");
    }
    assert!(
        notes
            .values()
            .collect::<std::collections::HashSet<_>>()
            .len()
            >= 20
    );
}
