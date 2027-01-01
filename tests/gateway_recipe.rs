//! Candidate recipes cannot turn installation metadata into a trusted receiver.
#![cfg(feature = "gateway-tls")]

use rustgateway::gateway::recipe::{Recipe, RecipeError};

const CANDIDATE: &str = r#"{
    "schema":1,
    "application":"codex-cli",
    "version":"0.0.1",
    "function":"responses",
    "file":"config.toml",
    "provider":"rustgateway",
    "port":43321,
    "backup":"original-keys",
    "restore":"unchanged-only"
}"#;

#[test]
fn valid_candidate_has_no_authority_to_enable_a_real_client() {
    let recipe = Recipe::parse(CANDIDATE.as_bytes()).unwrap();
    assert!(matches!(
        recipe.bind(),
        Err(RecipeError::UnverifiedReceiver)
    ));
}

#[test]
fn missing_or_ambiguous_fields_cannot_grant_a_recipe() {
    for invalid in [
        CANDIDATE.replace(r#""schema":1,"#, ""),
        CANDIDATE.replace(r#""version":"0.0.1","#, ""),
        CANDIDATE.replace(r#""port":43321"#, r#""port":7,"\u0070ort":43321"#),
        CANDIDATE.replace(r#""schema":1"#, r#""schema":1,"verified":true"#),
        CANDIDATE.replace(r#""schema":1"#, r#""schema":2"#),
        CANDIDATE.replace("0.0.1", "*"),
        CANDIDATE.replace("codex-cli", "codex-desktop"),
        CANDIDATE.replace("responses", "background"),
        CANDIDATE.replace("config.toml", "../config.toml"),
        CANDIDATE.replace("rustgateway", "openai"),
        CANDIDATE.replace("43321", "0"),
        CANDIDATE.replace("43321", "65536"),
        CANDIDATE.replace("43321", r#""https://example.invalid""#),
        CANDIDATE.replace("original-keys", "whole-file"),
        CANDIDATE.replace("unchanged-only", "overwrite"),
    ] {
        assert!(matches!(
            Recipe::parse(invalid.as_bytes()),
            Err(RecipeError::Schema)
        ));
    }
}

#[test]
fn json_cannot_supply_its_own_route_grant_or_local_token() {
    for field in ["image", "authority", "certificate", "token", "journal_key"] {
        let candidate = CANDIDATE.replace('{', &format!(r#"{{"{field}":"synthetic","#));
        assert!(matches!(
            Recipe::parse(candidate.as_bytes()),
            Err(RecipeError::Schema)
        ));
    }
}
