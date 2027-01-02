#![cfg(feature = "gateway-tls")]

use rustgateway::gateway::GatewayConfig;
use serde_json::{Value, json};

fn config() -> Value {
    json!({
        "schema": 1,
        "policy": "policy.json",
        "upstreams": [{
            "id":"provider-a",
            "base_url":"https://api.example.invalid:8443",
            "protocols":["responses"],
            "expires_at": 4102444800u64
        }],
        "recipes": [{
            "id":"editor",
            "image":std::env::current_exe().unwrap(),
            "upstream":"provider-a",
            "candidate":{
                "schema":1, "application":"codex-cli", "version":"0.0.1",
                "function":"responses", "file":"config.toml", "provider":"rustgateway",
                "port":43321, "backup":"original-keys", "restore":"unchanged-only"
            }
        }]
    })
}

fn accepted(v: &Value) -> bool {
    GatewayConfig::parse(&serde_json::to_vec(v).unwrap()).is_ok()
}

#[test]
fn no_configuration_layer_can_attest_to_a_whole_file_or_enable_independent_release() {
    let mut good = config();
    good["upstreams"][0]["protocols"] = json!(["responses", "files"]);
    assert!(accepted(&good));
    for key in ["whole_file_per_request", "independent_uploads"] {
        for root in ["", "/upstreams/0", "/recipes/0", "/recipes/0/candidate"] {
            let mut claimed = good.clone();
            claimed.pointer_mut(root).unwrap()[key] = json!(true);
            assert!(!accepted(&claimed), "accepted {root}/{key}");
        }
    }
    good["recipes"][0]["candidate"]["function"] = json!("files");
    assert!(!accepted(&good));
}

#[test]
fn a_gateway_configuration_cannot_certify_a_draft_snapshot() {
    let good = config();
    assert!(accepted(&good));
    for (key, value) in [
        ("complete_input_for", json!("responses")),
        ("whole_draft_per_request", json!(true)),
    ] {
        for root in ["", "/upstreams/0", "/recipes/0", "/recipes/0/candidate"] {
            let mut claimed = good.clone();
            claimed.pointer_mut(root).unwrap()[key] = value.clone();
            assert!(!accepted(&claimed), "accepted {root}/{key}");
        }
    }
}

#[test]
fn complete_configuration_is_accepted_but_cannot_claim_a_trusted_binding() {
    let good = config();
    assert!(accepted(&good));
    for key in ["schema", "policy", "upstreams", "recipes"] {
        let mut bad = good.clone();
        bad.as_object_mut().unwrap().remove(key);
        assert!(!accepted(&bad), "missing {key}");
    }
    for key in ["trusted", "enabled", "managed", "ready", "skip_tls_verify"] {
        let mut bad = good.clone();
        bad["recipes"][0][key] = json!(true);
        assert!(!accepted(&bad));
    }
    let raw = good
        .to_string()
        .replace(r#""schema":1"#, r#""schema":1,"\u0073chema":1"#);
    assert!(GatewayConfig::parse(raw.as_bytes()).is_err());
    assert!(GatewayConfig::parse(&vec![b' '; 128 * 1024 + 1]).is_err());
}

#[test]
fn target_is_a_single_https_origin_not_a_client_controlled_url() {
    for base in [
        "http://api.example.invalid",
        "https://",
        "https://localhost",
        "https://127.0.0.1:443",
        "https://api.example.invalid:0",
        "https://api.example.invalid:0443",
        "https://one.example.invalid@two.example.invalid",
        "https://api.example.invalid#other",
        "https://api.example.invalid/other",
        "https://api.example.invalid?override=1",
        "https://api.example.invalid\r\nHost: two.example.invalid",
        "https://api.example.invalid\\more",
        "https://api.example.invalid.",
    ] {
        let mut bad = config();
        bad["upstreams"][0]["base_url"] = json!(base);
        assert!(!accepted(&bad), "{base}");
    }
    for good_base in [
        "https://api.example.invalid",
        "https://api.example.invalid:443/",
    ] {
        let mut good = config();
        good["upstreams"][0]["base_url"] = json!(good_base);
        assert!(accepted(&good));
    }
}

#[test]
fn ambiguous_and_unbound_routes_and_unsupported_protocols_are_rejected() {
    for group in ["upstreams", "recipes"] {
        let mut bad = config();
        let list = bad[group].as_array_mut().unwrap();
        list.push(list[0].clone());
        assert!(!accepted(&bad));
        bad[group][1]["id"] = json!("second");
        assert!(!accepted(&bad));
        bad[group] = json!([]);
        assert!(!accepted(&bad));
    }
    for (ptr, value) in [
        ("/upstreams/0/id", json!(" ")),
        ("/upstreams/0/expires_at", json!(1)),
        ("/upstreams/0/protocols", json!(["responses", "responses"])),
        ("/upstreams/0/protocols", json!(["messages"])),
        ("/upstreams/0/protocols", json!(["responses", "any"])),
        ("/recipes/0/upstream", json!("other")),
        ("/recipes/0/image", json!("relative.exe")),
        ("/recipes/0/image", json!(r"\\server\share\client.exe")),
        ("/recipes/0/image", json!("/tmp/../client")),
        ("/policy", json!("../policy.json")),
        ("/policy", json!("//server/share/policy.json")),
    ] {
        let mut bad = config();
        *bad.pointer_mut(ptr).unwrap() = value;
        assert!(!accepted(&bad), "pointer {ptr}");
    }
}
