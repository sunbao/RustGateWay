use super::*;
use std::{
    fs,
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
};
use toml_edit::DocumentMut;

// These markers stand in for distinct per-session public certificate bytes.
// No application is launched or enrolled. Only this unit test can manufacture
// an adapter binding without a verified installation.
const CERT: &[u8] = b"synthetic-session-a";
const ORIGINAL: &str = r#"# keep this
model = "fixture-model"
model_provider = "openai" # chosen provider

[model_providers.other]
name = "fixture-marker-not-for-backup"
"#;

struct Sandbox {
    root: PathBuf,
    recipe: Recipe,
    journal_key: Zeroizing<[u8; 32]>,
    ready: AtomicBool,
}

impl Sandbox {
    fn new() -> Self {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!(
            "rustgateway-recipe-{:x}",
            u128::from_ne_bytes(nonce)
        ));
        fs::create_dir(&root).unwrap();
        let root = root.canonicalize().unwrap();
        fs::create_dir(root.join("app")).unwrap();
        fs::create_dir(root.join("state")).unwrap();
        let recipe = Recipe {
            version: "0.0.1".into(),
            port: NonZeroU16::new(43321).unwrap(),
        };
        let mut journal_key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut journal_key[..]).unwrap();
        let fixture = Self {
            root,
            recipe,
            journal_key,
            ready: AtomicBool::new(true),
        };
        fs::write(fixture.file(), ORIGINAL).unwrap();
        fixture
    }

    fn file(&self) -> PathBuf {
        self.root.join("app").join(FILE)
    }

    fn state(&self) -> PathBuf {
        self.root.join("state").join(RECEIPT)
    }

    fn read(&self) -> String {
        fs::read_to_string(self.file()).unwrap()
    }

    fn binding(&self) -> Binding<'_> {
        Binding {
            recipe: &self.recipe,
            home: self.root.join("app"),
            state: self.root.join("state"),
            journal_key: Some(self.journal_key.clone()),
            grant: RouteGrant {
                certificate: CERT.to_vec(),
                image: self.root.join("trusted-codex.exe"),
                authority: "provider.invalid:8443".into(),
                function: None,
                complete_input_for: None,
                token: None,
            },
            check: Box::new(|| {
                if self.ready.load(Ordering::SeqCst) {
                    Ok(())
                } else {
                    Err(RecipeError::Unavailable)
                }
            }),
        }
    }
}

#[test]
fn only_the_adapter_bound_image_authority_and_session_are_accepted() {
    let fixture = Sandbox::new();
    let bound = fixture.binding();
    let trusted = fixture.root.join("trusted-codex.exe");
    let authority = "provider.invalid:8443";
    assert!(bound.confirm_route(CERT, &trusted, authority).is_ok());
    for other in [
        "provider.invalid",
        "provider.invalid:9443",
        "other.invalid:8443",
        "provider.invalid:8443/v1",
    ] {
        assert!(bound.confirm_route(CERT, &trusted, other).is_err());
    }
    let wrong = fixture.root.join("other").join("trusted-codex.exe");
    assert!(bound.confirm_route(CERT, &wrong, authority).is_err());
    assert!(
        bound
            .confirm_route(CERT, Path::new("trusted-codex.exe"), authority)
            .is_err()
    );
    assert!(
        bound
            .confirm_route(b"different", &trusted, authority)
            .is_err()
    );
    fixture.ready.store(false, Ordering::SeqCst);
    assert_eq!(
        bound.confirm_route(CERT, &trusted, authority),
        Err(RecipeError::Unavailable)
    );
}

#[test]
fn a_session_token_is_optional_but_invalid_ones_invalidate_the_grant() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    let image = fixture.root.join("trusted-codex.exe");
    let authority = "provider.invalid:8443";
    assert!(binding.local_token().is_none());
    for invalid in [
        String::new(),
        "0".repeat(31),
        "0".repeat(33),
        "z".repeat(32),
    ] {
        binding.grant.token = Some(Zeroizing::new(invalid));
        assert!(binding.confirm_route(CERT, &image, authority).is_err());
    }
    let token = "b".repeat(32);
    binding.grant.token = Some(Zeroizing::new(token.clone()));
    assert!(binding.confirm_route(CERT, &image, authority).is_ok());
    assert!(binding.local_token() == Some(token.as_str()));
    let installed = binding.reconcile(CERT).unwrap();
    assert!(!fixture.read().contains(&token));
    assert!(
        !fs::read_to_string(fixture.state())
            .unwrap()
            .contains(&token)
    );
    assert!(!installed.disclosure().contains(&token));
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        for path in [
            self.file(),
            self.state(),
            self.root.join("state").join(LOCK),
            self.root.join("state").join("codex-write.tmp"),
        ] {
            let _ = fs::remove_file(path);
        }
        for path in [
            self.root.join("app"),
            self.root.join("state"),
            self.root.clone(),
        ] {
            let _ = fs::remove_dir(path);
        }
    }
}

#[test]
fn the_right_session_and_a_passing_self_check_are_required_before_any_edit() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    assert_eq!(binding.confirm_receiver(CERT), Ok(()));
    for wrong in [b"synthetic-session-b".as_slice(), b""] {
        assert_eq!(
            binding.reconcile(wrong),
            Err(RecipeError::UnverifiedReceiver)
        );
    }
    fixture.ready.store(false, Ordering::SeqCst);
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Unavailable));
    assert_eq!(fixture.read(), ORIGINAL);
    assert!(!fixture.state().exists());
}

#[test]
fn writes_only_routing_keys_and_keeps_original_settings_after_a_restart() {
    let fixture = Sandbox::new();
    let event = fixture.binding().reconcile(CERT).unwrap();
    assert_eq!(event, Change::Installed);
    let configured = fixture.read();
    let doc = configured.parse::<DocumentMut>().unwrap();
    assert_eq!(doc["model"].as_str(), Some("fixture-model"));
    assert_eq!(doc["model_provider"].as_str(), Some("rustgateway"));
    let provider = doc["model_providers"]["rustgateway"].as_table().unwrap();
    assert_eq!(
        provider["base_url"].as_str(),
        Some("https://127.0.0.1:43321/v1")
    );
    assert_eq!(provider["wire_api"].as_str(), Some("responses"));
    assert_eq!(provider["requires_openai_auth"].as_bool(), Some(true));
    assert_eq!(provider.len(), 4);
    let receipt = fs::read_to_string(fixture.state()).unwrap();
    for metadata in [event.disclosure(), &format!("{event:?}"), &receipt] {
        assert!(!metadata.contains("fixture") && !metadata.contains("127.0.0.1"));
        assert!(!metadata.contains("synthetic-session"));
    }
    assert!(event.disclosure().contains("model_provider") && event.disclosure().contains("待验证"));
    assert_eq!(fixture.binding().reconcile(CERT), Ok(Change::Unchanged));
    assert_eq!(fixture.read(), configured);
    let edited = configured.replace("fixture-model", "later-choice");
    fs::write(fixture.file(), edited).unwrap();
    assert_eq!(fixture.binding().restore(), Ok(Change::Restored));
    assert_eq!(
        fixture.read(),
        ORIGINAL.replace("fixture-model", "later-choice")
    );
    assert!(!fixture.state().exists());
}

#[test]
fn published_configuration_requires_the_selected_route_and_untouched_provider() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    assert!(!binding.published_configuration_matches());
    assert!(!binding.state.join(LOCK).exists());
    assert_eq!(binding.reconcile(CERT), Ok(Change::Installed));
    let saved = fs::read_to_string(fixture.state()).unwrap();
    let record = Receipt::decode(&saved, &binding).unwrap();
    let installed = fixture.read();
    fs::remove_file(binding.state.join(LOCK)).unwrap();
    let stage = binding.state.join("codex-write.tmp");
    fs::write(&stage, "reserved fixture").unwrap();
    let check = |expected: bool| {
        let before = fixture.read();
        let result = binding.published_configuration_matches();
        assert_eq!(fixture.read(), before);
        assert!(fs::read_to_string(fixture.state()).unwrap() == saved);
        assert!(!binding.state.join(LOCK).exists());
        assert_eq!(fs::read_to_string(&stage).unwrap(), "reserved fixture");
        assert_eq!(result, expected);
    };
    check(true);
    let unrelated = installed.replace("fixture-model", "other-model");
    assert_ne!(unrelated, installed);
    fs::write(fixture.file(), unrelated).unwrap();
    check(true);
    for edited in [
        installed.replace(
            "model_provider = \"rustgateway\"",
            "model_provider = \"openai\"",
        ),
        installed.replace(":43321/v1", ":43322/v1"),
        installed.replace("wire_api = \"responses\"", "wire_api = \"other\""),
        installed.replace(
            "requires_openai_auth = true",
            "requires_openai_auth = false",
        ),
        format!("profile = 'custom'\n{installed}"),
        format!("{installed}http_headers = {{ X-Test = 'changed' }}\n"),
    ] {
        assert_ne!(edited, installed);
        assert!(edit::owns(&fixture.recipe, Some(&edited), record.owner).unwrap());
        fs::write(fixture.file(), edited).unwrap();
        check(false);
    }
    for edited in [
        installed.replace(" # RustGateway ", " # replaced "),
        "[invalid".to_owned(),
    ] {
        assert_ne!(edited, installed);
        fs::write(fixture.file(), edited).unwrap();
        check(false);
    }
    fs::remove_file(fixture.file()).unwrap();
    assert!(!binding.published_configuration_matches());
    assert!(!fixture.file().exists());
}

#[test]
fn published_configuration_rejects_missing_prepared_or_damaged_receipts() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    let installed = fixture.read();
    let saved = fs::read_to_string(fixture.state()).unwrap();
    let mut record = Receipt::decode(&saved, &binding).unwrap();
    record.published = false;
    for other in [record.encode(&binding).unwrap(), "broken".to_owned()] {
        fs::write(fixture.state(), &other).unwrap();
        assert!(!binding.published_configuration_matches());
        assert!(fs::read_to_string(fixture.state()).unwrap() == other);
        assert_eq!(fixture.read(), installed);
    }
    fs::remove_file(fixture.state()).unwrap();
    assert!(!binding.published_configuration_matches());
    assert!(!fixture.state().exists());
    fs::write(fixture.state(), &saved).unwrap();
    assert!(binding.published_configuration_matches());
    binding.grant.authority = "alternate.invalid:8443".to_owned();
    assert!(!binding.published_configuration_matches());
    binding.journal_key = None;
    assert!(!binding.published_configuration_matches());
    assert_eq!(fixture.read(), installed);
}

#[test]
fn reverted_selector_is_repaired_without_replacing_the_original_backup() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    fs::write(fixture.file(), "model = 'first'\n").unwrap();
    assert_eq!(binding.reconcile(CERT), Ok(Change::Installed));
    let receipt = fs::read(fixture.state()).unwrap();
    fs::write(
        fixture.file(),
        "model = 'second'\nmodel_provider = 'openai'\n",
    )
    .unwrap();
    assert_eq!(binding.reconcile(CERT), Ok(Change::Repaired));
    assert_eq!(fs::read(fixture.state()).unwrap(), receipt);
    assert_eq!(
        fixture.read().parse::<DocumentMut>().unwrap()["model_provider"].as_str(),
        Some("rustgateway")
    );
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert_eq!(fixture.read(), "model = 'second'\n");
}

#[test]
fn failure_after_install_does_not_revert_to_direct_access() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    let written = fixture.read();
    fixture.ready.store(false, Ordering::SeqCst);
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Unavailable));
    assert_eq!(fixture.read(), written);
    assert!(fixture.state().is_file());
}

#[test]
fn malformed_or_ambiguous_configurations_are_never_overwritten() {
    let fixture = Sandbox::new();
    for config in [
        "model = 42",
        "model = '   '",
        "model_provider = 42",
        "model_provider = 'external'",
        "model_provider = 'openai'\nmodel_provider = 'openai'",
        "model_providers = 42",
        "[model_providers]\nother = 'invalid'",
        "[model_providers.rustgateway]\nname = 'preexisting'",
        "profile = 'work'",
        "[model_providers.openai]\nname = 'custom'",
        "[invalid",
    ] {
        fs::write(fixture.file(), config).unwrap();
        assert_eq!(
            fixture.binding().reconcile(CERT),
            Err(RecipeError::Conflict)
        );
        assert_eq!(fixture.read(), config);
        assert!(!fixture.state().exists());
    }
}

#[test]
fn a_new_file_is_removed_only_if_it_is_still_exclusively_ours() {
    let fixture = Sandbox::new();
    fs::remove_file(fixture.file()).unwrap();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    assert!(fixture.file().exists());
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert!(!fixture.file().exists());
    binding.reconcile(CERT).unwrap();
    fs::write(
        fixture.file(),
        format!("model = 'later'\n{}", fixture.read()),
    )
    .unwrap();
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert_eq!(fixture.read(), "model = 'later'\n");
}

#[test]
fn receipt_damage_blocks_both_reapplication_and_uninstall() {
    let fixture = Sandbox::new();
    fixture.binding().reconcile(CERT).unwrap();
    let current = fixture.read();
    fs::write(fixture.state(), "broken").unwrap();
    assert_eq!(fixture.binding().restore(), Err(RecipeError::Conflict));
    assert_eq!(
        fixture.binding().reconcile(CERT),
        Err(RecipeError::Conflict)
    );
    assert_eq!(fixture.read(), current);
}

#[test]
fn an_interruption_after_backup_can_resume_without_double_installing() {
    use std::sync::atomic::AtomicUsize;
    let fixture = Sandbox::new();
    let calls = AtomicUsize::new(0);
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            Ok(())
        } else {
            Err(RecipeError::Unavailable)
        }
    });
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Unavailable));
    assert!(fixture.state().exists());
    assert_eq!(fixture.read(), ORIGINAL);
    assert_eq!(fixture.binding().reconcile(CERT), Ok(Change::Repaired));
    assert_eq!(fixture.binding().restore(), Ok(Change::Restored));
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn later_edits_to_the_same_keys_are_not_overwritten_by_uninstall() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    let edited = fixture
        .read()
        .replace(
            r#"model_provider = "rustgateway""#,
            r#"model_provider = "other""#,
        )
        .replace("https://127.0.0.1:43321/v1", "https://example.invalid/v1");
    fs::write(fixture.file(), &edited).unwrap();
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), edited);
    binding.restore().unwrap();
    let doc = fixture.read().parse::<DocumentMut>().unwrap();
    assert_eq!(doc["model_provider"].as_str(), Some("other"));
    assert_eq!(
        doc["model_providers"]["rustgateway"]["base_url"].as_str(),
        Some("https://example.invalid/v1")
    );
}

#[test]
fn reverted_owned_endpoint_is_repaired_without_taking_over_an_extra_header() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    let expected = fixture.read();
    let reverted = expected.replace("https://127.0.0.1:43321/v1", "https://provider.invalid/v1");
    fs::write(fixture.file(), &reverted).unwrap();
    assert_eq!(binding.reconcile(CERT), Ok(Change::Repaired));
    assert_eq!(fixture.read(), expected);
    let changed = format!("{reverted}http_headers = {{ \"X-Synthetic\" = 'changed' }}\n");
    fs::write(fixture.file(), &changed).unwrap();
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), changed);
}

#[test]
fn a_receipt_changed_during_self_check_prevents_publication() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        if fixture.state().is_file() {
            fs::write(fixture.state(), "conflicting edit").unwrap();
        }
        Ok(())
    });
    assert_eq!(
        binding.maintain(CERT, || true),
        Err(ReconcileError::Receipt)
    );
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn a_read_failure_is_not_evidence_that_file_contents_are_malformed() {
    let fixture = Sandbox::new();
    let writer = fs::OpenOptions::new()
        .write(true)
        .open(fixture.file())
        .unwrap();
    assert_eq!(files::contents(&writer), Err(RecipeError::Unavailable));
    drop(writer);
    fs::write(fixture.file(), [0xff]).unwrap();
    assert_eq!(files::read(&fixture.file()), Err(RecipeError::Conflict));
    fs::write(fixture.state(), [0xff]).unwrap();
    assert_eq!(
        files::read_receipt(&fixture.state()),
        Err(ReconcileError::Receipt)
    );
    fs::remove_file(fixture.state()).unwrap();
    fs::create_dir(fixture.state()).unwrap();
    let failure = fixture.binding().maintain(CERT, || true);
    fs::remove_dir(fixture.state()).unwrap();
    assert_eq!(failure, Err(ReconcileError::State(RecipeError::Conflict)));
}

#[test]
fn an_adapter_failure_never_becomes_a_local_application_error() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    for failure in [RecipeError::Unavailable, RecipeError::Conflict] {
        binding.check = Box::new(move || Err(failure));
        assert_eq!(
            binding.maintain(CERT, || true),
            Err(ReconcileError::Guard(failure))
        );
    }
    assert!(fixture.read() == ORIGINAL && !fixture.state().exists());
}

#[test]
fn an_application_edit_during_self_check_is_preserved() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        if fixture.state().is_file() {
            fs::write(fixture.file(), "model = 'new'\n").unwrap();
        }
        Ok(())
    });
    assert_eq!(
        binding.maintain(CERT, || true),
        Err(ReconcileError::Retry(RecipeError::Conflict))
    );
    assert_eq!(fixture.read(), "model = 'new'\n");
    assert_eq!(fs::read_dir(fixture.root.join("app")).unwrap().count(), 1);
}

#[test]
fn concurrent_maintenance_cannot_replace_the_backup() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    let _lock = binding.lock().unwrap();
    assert_eq!(
        fixture.binding().reconcile(CERT),
        Err(RecipeError::Unavailable)
    );
    assert_eq!(fixture.read(), ORIGINAL);
    assert!(!fixture.state().exists());
}

#[test]
fn windows_line_endings_and_a_missing_final_newline_survive_the_round_trip() {
    let fixture = Sandbox::new();
    let text = ORIGINAL.trim_end().replace('\n', "\r\n");
    fs::write(fixture.file(), &text).unwrap();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    assert_eq!(binding.reconcile(CERT), Ok(Change::Unchanged));
    binding.restore().unwrap();
    assert_eq!(fixture.read(), text);
}

#[test]
fn a_missing_file_backup_does_not_authorize_deleting_a_new_empty_file() {
    let fixture = Sandbox::new();
    fs::remove_file(fixture.file()).unwrap();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    fs::write(fixture.file(), "").unwrap();
    binding.restore().unwrap();
    assert!(fixture.file().is_file());
}

#[test]
fn an_oversized_result_does_not_create_a_stray_backup() {
    let fixture = Sandbox::new();
    let content = format!("#{}\n", "x".repeat(1024 * 1024 - 2));
    fs::write(fixture.file(), &content).unwrap();
    assert_eq!(
        fixture.binding().reconcile(CERT),
        Err(RecipeError::Conflict)
    );
    assert!(!fixture.state().exists());
    assert!(fixture.read() == content);
}

#[test]
fn the_restore_record_must_be_outside_the_application_directory() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    binding.state = binding.home.clone();
    let result = binding.reconcile(CERT);
    for name in [LOCK, RECEIPT] {
        let _ = fs::remove_file(binding.home.join(name));
    }
    assert_eq!(result, Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn failed_initial_publication_does_not_own_a_deleted_selector_on_retry() {
    let fixture = Sandbox::new();
    let later = "model = 'current-choice'\n";
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        if fixture.state().exists() {
            fs::write(fixture.file(), later).unwrap();
        }
        Ok(())
    });
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), later);
    fixture.binding().reconcile(CERT).unwrap();
    fixture.binding().restore().unwrap();
    assert_eq!(fixture.read(), later);
}

#[test]
fn a_prepared_backup_does_not_own_a_later_same_name_table() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        if fixture.state().exists() {
            Err(RecipeError::Unavailable)
        } else {
            Ok(())
        }
    });
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Unavailable));
    let user = "model_provider = 'rustgateway'\n[model_providers.rustgateway]\nname = 'RustGateway'\nwire_api = 'responses'\n";
    let prepared = fs::read_to_string(fixture.state()).unwrap();
    assert!(!Receipt::decode(&prepared, &binding).unwrap().published);
    fs::write(fixture.file(), user).unwrap();
    assert_eq!(
        fixture.binding().reconcile(CERT),
        Err(RecipeError::Conflict)
    );
    // An interrupted publication can leave the selector in this ambiguous
    // state. Neither claim the replacement table nor lose the recovery record.
    assert_eq!(fixture.binding().restore(), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), user);
    assert!(fs::read_to_string(fixture.state()).unwrap() == prepared);

    // With a distinct provider address there is no leftover gateway route.
    let custom = format!("{user}base_url = 'https://other.invalid/v1'\n");
    fs::write(fixture.file(), &custom).unwrap();
    assert_eq!(
        fixture.binding().reconcile(CERT),
        Err(RecipeError::Conflict)
    );
    assert_eq!(fixture.binding().restore(), Ok(Change::Unchanged));
    assert_eq!(fixture.read(), custom);
    assert!(!fixture.state().exists());
}

#[test]
fn a_published_backup_does_not_own_a_recreated_same_name_table() {
    let fixture = Sandbox::new();
    fixture.binding().reconcile(CERT).unwrap();
    let user = "model_provider = 'rustgateway'\n[model_providers.rustgateway]\nname = 'RustGateway'\nbase_url = 'custom'\n";
    fs::write(fixture.file(), user).unwrap();
    fixture.binding().restore().unwrap();
    assert_eq!(fixture.read(), user);
}

#[test]
fn deleting_only_the_selected_provider_table_keeps_the_published_backup() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    let installed = fixture.read();
    let saved = fs::read(fixture.state()).unwrap();
    let mut doc = installed.parse::<DocumentMut>().unwrap();
    let providers = doc["model_providers"].as_table_mut().unwrap();
    assert!(providers.remove("rustgateway").is_some());
    assert!(providers.contains_key("other"));
    assert_eq!(doc["model_provider"].as_str(), Some("rustgateway"));
    let edited = doc.to_string();
    fs::write(fixture.file(), &edited).unwrap();
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Conflict));
    assert_eq!(binding.restore(), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), edited);
    assert!(fs::read(fixture.state()).unwrap() == saved);
    // Once the owned table is back the original record is still usable.
    fs::write(fixture.file(), installed).unwrap();
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn a_dangling_selector_after_interrupted_publication_keeps_the_prepared_backup() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    assert_eq!(
        binding.reconcile_if(CERT, || fixture.read() == ORIGINAL),
        Err(RecipeError::Unavailable)
    );
    let saved = fs::read_to_string(fixture.state()).unwrap();
    assert!(!Receipt::decode(&saved, &binding).unwrap().published);
    let edited = "model = 'later'\nmodel_provider = 'rustgateway'\n";
    fs::write(fixture.file(), edited).unwrap();
    assert_eq!(binding.restore(), Err(RecipeError::Conflict));
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), edited);
    assert!(fs::read_to_string(fixture.state()).unwrap() == saved);
}

#[test]
fn selected_provider_without_an_owned_table_or_a_usable_address_preserves_recovery() {
    for property in ["", "base_url = ''", "base_url = 123", "base_url = '   '"] {
        let fixture = Sandbox::new();
        let binding = fixture.binding();
        binding.reconcile(CERT).unwrap();
        let backup = fs::read(fixture.state()).unwrap();
        let edited =
            format!("model_provider = 'rustgateway'\n[model_providers.rustgateway]\n{property}\n");
        fs::write(fixture.file(), &edited).unwrap();
        assert_eq!(binding.restore(), Err(RecipeError::Conflict));
        assert_eq!(fixture.read(), edited);
        assert!(fs::read(fixture.state()).unwrap() == backup);
    }
}

#[test]
fn a_scalar_value_cannot_replace_the_selected_provider_table() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    let edited = "model_provider = 'rustgateway'\nmodel_providers.rustgateway = 'invalid'\n";
    fs::write(fixture.file(), edited).unwrap();
    assert_eq!(binding.restore(), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), edited);
    assert!(fixture.state().is_file());
}

#[test]
fn unrelated_selectors_and_same_named_custom_providers_remain_user_owned() {
    for edited in [
        "model_provider = 'other'\n[model_providers.other]\nbase_url = 'https://other.invalid/v1'\n",
        "model_provider = 'rustgateway'\nmodel_providers = { rustgateway = { base_url = 'https://other.invalid/v1' } }\n",
    ] {
        let fixture = Sandbox::new();
        let binding = fixture.binding();
        binding.reconcile(CERT).unwrap();
        fs::write(fixture.file(), edited).unwrap();
        assert_eq!(binding.reconcile(CERT), Err(RecipeError::Conflict));
        assert_eq!(binding.restore(), Ok(Change::Unchanged));
        assert_eq!(fixture.read(), edited);
        assert!(!fixture.state().exists());
    }
}

#[test]
fn losing_the_table_marker_with_the_gateway_still_selected_preserves_recovery() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    let original = fixture.read();
    let receipt = fs::read(fixture.state()).unwrap();
    let edited = original
        .lines()
        .map(|line| {
            line.split_once(" # RustGateway ")
                .map_or(line, |(value, _)| value)
        })
        .collect::<Vec<_>>()
        .join("\n");
    assert!(edited.contains("https://127.0.0.1:43321/v1"));
    assert!(edited.contains(r#"model_provider = "rustgateway""#));
    assert!(!edited.contains(" # RustGateway "));
    fs::write(fixture.file(), &edited).unwrap();
    assert_eq!(binding.restore(), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), edited);
    assert!(fs::read(fixture.state()).unwrap() == receipt);
    fs::write(fixture.file(), original).unwrap();
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn an_unmarked_gateway_with_a_zero_padded_port_keeps_the_restore_record() {
    for (port, url) in [
        (43321, "HTTPS://127.0.0.1:043321/v1"),
        (43321, "https://127.0.0.1:000043321?mode=fixture"),
        (443, "https://127.0.0.1:00443/v1#fixture"),
        (443, "https://127.0.0.1/v1"),
    ] {
        let mut fixture = Sandbox::new();
        fixture.recipe.port = NonZeroU16::new(port).unwrap();
        let binding = fixture.binding();
        binding.reconcile(CERT).unwrap();
        let installed = fixture.read();
        let receipt = fs::read(fixture.state()).unwrap();
        let mut doc = installed.parse::<DocumentMut>().unwrap();
        let entry = doc["model_providers"]["rustgateway"]
            .as_table_mut()
            .unwrap();
        entry.decor_mut().set_suffix("");
        entry["base_url"] = toml_edit::value(url);
        let edited = doc.to_string();
        assert!(!edited.contains(" # RustGateway "));
        assert_eq!(doc["model_provider"].as_str(), Some("rustgateway"));
        fs::write(fixture.file(), &edited).unwrap();
        assert_eq!(binding.reconcile(CERT), Err(RecipeError::Conflict));
        assert_eq!(binding.restore(), Err(RecipeError::Conflict));
        assert_eq!(fixture.read(), edited);
        assert!(fs::read(fixture.state()).unwrap() == receipt);
        fs::write(fixture.file(), installed).unwrap();
        assert_eq!(binding.restore(), Ok(Change::Restored));
        assert_eq!(fixture.read(), ORIGINAL);
    }
}

#[test]
fn a_zero_padded_port_cannot_turn_another_destination_into_the_gateway() {
    for url in [
        "https://127.0.0.1:043322/v1",
        "https://other.invalid:043321/v1?note=127.0.0.1:043321",
        "https://127.0.0.1.example.invalid:043321/v1",
    ] {
        let fixture = Sandbox::new();
        let binding = fixture.binding();
        binding.reconcile(CERT).unwrap();
        let changed = format!(
            "model_provider = 'rustgateway'\n[model_providers.rustgateway]\nbase_url = '{url}'\n"
        );
        fs::write(fixture.file(), &changed).unwrap();
        assert_eq!(binding.reconcile(CERT), Err(RecipeError::Conflict));
        assert_eq!(binding.restore(), Ok(Change::Unchanged));
        assert_eq!(fixture.read(), changed);
        assert!(!fixture.state().exists());
    }
}

#[test]
fn an_unmarked_inline_provider_at_the_gateway_address_is_ambiguous() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    let changed = "model_provider = 'rustgateway'\nmodel_providers = { rustgateway = { base_url = 'https://127.0.0.1:43321/v1/' } }\n";
    fs::write(fixture.file(), changed).unwrap();
    assert_eq!(binding.restore(), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), changed);
    assert!(fixture.state().is_file());
}

#[test]
fn another_provider_or_port_is_preserved_even_if_its_name_or_address_overlaps() {
    for changed in [
        "[model_providers.other]\nbase_url = 'https://127.0.0.1:43321/v1'\n",
        "[model_providers.rustgateway]\nbase_url = 'https://127.0.0.1:43322/v1'\n",
    ] {
        let fixture = Sandbox::new();
        let binding = fixture.binding();
        binding.reconcile(CERT).unwrap();
        fs::write(fixture.file(), changed).unwrap();
        assert_eq!(binding.restore(), Ok(Change::Unchanged));
        assert_eq!(fixture.read(), changed);
        assert!(!fixture.state().exists());
    }
}

#[test]
fn revocation_during_first_session_check_prevents_even_the_undo_record() {
    let fixture = Sandbox::new();
    let current = AtomicBool::new(true);
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        current.store(false, Ordering::SeqCst);
        Ok(())
    });
    assert_eq!(
        binding.reconcile_if(CERT, || current.load(Ordering::SeqCst)),
        Err(RecipeError::Unavailable)
    );
    assert_eq!(fixture.read(), ORIGINAL);
    assert!(!fixture.state().exists());
}

#[test]
fn revocation_during_final_session_check_keeps_only_a_retriable_backup() {
    let fixture = Sandbox::new();
    let current = AtomicBool::new(true);
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        if fixture.state().exists() {
            current.store(false, Ordering::SeqCst);
        }
        Ok(())
    });
    assert_eq!(
        binding.reconcile_if(CERT, || current.load(Ordering::SeqCst)),
        Err(RecipeError::Unavailable)
    );
    assert_eq!(fixture.read(), ORIGINAL);
    assert!(fixture.state().is_file());
    assert!(!fixture.root.join("state").join("codex-write.tmp").exists());
    fixture.binding().reconcile(CERT).unwrap();
    assert_eq!(fixture.binding().restore(), Ok(Change::Restored));
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn revocation_while_staging_the_undo_record_prevents_publication() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    let stage = fixture.root.join("state").join("codex-write.tmp");
    let still_current = || !stage.exists();
    assert_eq!(
        binding.reconcile_if(CERT, still_current),
        Err(RecipeError::Unavailable)
    );
    assert_eq!(fixture.read(), ORIGINAL);
    assert!(!fixture.state().exists());
    assert!(!stage.exists());
}

#[test]
fn revocation_after_an_edit_never_claims_success_or_loses_the_backup() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    let still_current = || fixture.read() == ORIGINAL;
    assert_eq!(
        binding.reconcile_if(CERT, still_current),
        Err(RecipeError::Unavailable)
    );
    assert!(fixture.state().is_file());
    assert_eq!(binding.restore(), Ok(Change::Restored));
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn revoked_maintenance_cannot_repair_a_reverted_file_or_report_success() {
    let fixture = Sandbox::new();
    let binding = fixture.binding();
    binding.reconcile(CERT).unwrap();
    assert_eq!(
        binding.reconcile_if(CERT, || false),
        Err(RecipeError::Unavailable)
    );
    let saved = fs::read(fixture.state()).unwrap();
    fs::write(fixture.file(), ORIGINAL).unwrap();
    assert_eq!(
        binding.reconcile_if(CERT, || false),
        Err(RecipeError::Unavailable)
    );
    assert_eq!(fixture.read(), ORIGINAL);
    assert!(fs::read(fixture.state()).unwrap() == saved);
}

#[test]
fn a_well_formed_receipt_from_a_different_installation_has_no_authority() {
    let first = Sandbox::new();
    let second = Sandbox::new();
    first.binding().reconcile(CERT).unwrap();
    fs::write(second.file(), first.read()).unwrap();
    fs::write(second.state(), fs::read(first.state()).unwrap()).unwrap();
    assert_eq!(second.binding().restore(), Err(RecipeError::Conflict));
    assert_eq!(second.read(), first.read());
}

#[test]
fn a_syntactically_valid_tampered_original_cannot_change_recovery() {
    let fixture = Sandbox::new();
    fixture.binding().reconcile(CERT).unwrap();
    let original = fs::read_to_string(fixture.state()).unwrap();
    let corrupted = original.replace("openai", "default");
    assert_ne!(corrupted, original);
    fs::write(fixture.state(), corrupted).unwrap();
    assert_eq!(fixture.binding().restore(), Err(RecipeError::Conflict));
}

#[test]
fn a_restart_only_cleans_the_private_reserved_stage() {
    let fixture = Sandbox::new();
    let stage = fixture.root.join("state").join("codex-write.tmp");
    let unrelated = fixture.root.join("state").join("unrelated.tmp");
    fs::write(&stage, "simulated-interrupted-write").unwrap();
    fs::write(&unrelated, "other").unwrap();
    fixture.binding().reconcile(CERT).unwrap();
    let cleaned = !stage.exists();
    let retained = fs::read_to_string(&unrelated).unwrap();
    let _ = fs::remove_file(stage);
    let _ = fs::remove_file(unrelated);
    assert!(cleaned);
    assert_eq!(retained, "other");
}

#[test]
fn an_isolated_transport_binding_has_no_file_authority() {
    let fixture = Sandbox::new();
    let mut route = isolated_binding(
        &fixture.recipe,
        CERT,
        &fixture.root.join("client.exe"),
        "example.invalid",
        None,
    );
    assert!(route.published_configuration_matches());
    assert_eq!(route.reconcile(CERT), Err(RecipeError::Conflict));
    assert_eq!(route.restore(), Err(RecipeError::Conflict));
    route.in_lab(&fixture.root, &fixture.journal_key);
    assert!(!route.published_configuration_matches());
    assert_eq!(route.reconcile(CERT), Ok(Change::Installed));
    assert!(route.published_configuration_matches());
    route.journal_key = None;
    assert!(!route.published_configuration_matches());
}

#[test]
fn a_crash_after_publication_reuses_only_the_matching_owned_table() {
    use std::sync::Mutex;
    let fixture = Sandbox::new();
    let prepared = Mutex::new(None);
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        if fixture.state().exists() {
            *prepared.lock().unwrap() = Some(fs::read(fixture.state()).unwrap());
        }
        Ok(())
    });
    binding.reconcile(CERT).unwrap();
    let committed = fs::read(fixture.state()).unwrap();
    let pending = prepared.lock().unwrap().take().unwrap();
    assert!(pending != committed);
    fs::write(fixture.state(), pending).unwrap();
    let published = fixture.read();
    assert_eq!(fixture.binding().reconcile(CERT), Ok(Change::Unchanged));
    assert_eq!(fixture.read(), published);
    assert!(fs::read(fixture.state()).unwrap() == committed);
    fixture.binding().restore().unwrap();
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn the_application_directory_never_gets_a_temporary_configuration_copy() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        if fs::read_dir(fixture.root.join("app")).unwrap().count() != 1 {
            return Err(RecipeError::Conflict);
        }
        Ok(())
    });
    assert_eq!(binding.reconcile(CERT), Ok(Change::Installed));
}

#[test]
fn a_non_file_in_the_private_stage_slot_cannot_be_deleted_or_used() {
    let fixture = Sandbox::new();
    let path = fixture.root.join("state").join("codex-write.tmp");
    fs::create_dir(&path).unwrap();
    let result = fixture.binding().reconcile(CERT);
    fs::remove_dir(&path).unwrap();
    assert_eq!(result, Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn changing_the_staged_bytes_during_revalidation_stops_publication() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        let stage = fixture.root.join("state").join("codex-write.tmp");
        if stage.exists() {
            fs::write(&stage, "changed").unwrap();
        }
        Ok(())
    });
    assert_eq!(binding.reconcile(CERT), Err(RecipeError::Conflict));
    assert_eq!(fixture.read(), ORIGINAL);
    assert!(!fixture.root.join("state").join("codex-write.tmp").exists());
}

#[cfg(windows)]
#[test]
fn another_writable_handle_blocks_windows_publication() {
    let fixture = Sandbox::new();
    let _writer = fs::OpenOptions::new()
        .write(true)
        .open(fixture.file())
        .unwrap();
    assert!(fixture.binding().reconcile(CERT).is_err());
    assert_eq!(fixture.read(), ORIGINAL);
}

#[test]
fn a_revalidation_panic_does_not_leave_a_configuration_copy_on_disk() {
    let fixture = Sandbox::new();
    let mut binding = fixture.binding();
    binding.check = Box::new(|| {
        assert!(!fixture.state().exists(), "synthetic interruption");
        Ok(())
    });
    let stopped =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| binding.reconcile(CERT)));
    assert!(stopped.is_err());
    assert_eq!(fixture.read(), ORIGINAL);
    assert!(!fixture.root.join("state").join("codex-write.tmp").exists());
}

#[test]
fn a_receipt_stays_private_and_bound_to_the_adapter_across_session_rotation() {
    let fixture = Sandbox::new();
    fixture.binding().reconcile(CERT).unwrap();
    let receipt = fs::read_to_string(fixture.state()).unwrap();
    for label in [
        "provider.invalid",
        "trusted-codex",
        "synthetic-session",
        "fixture",
        ":43321",
    ] {
        assert!(!receipt.contains(label));
    }
    let mut redirected = fixture.binding();
    redirected.grant.authority = "provider.invalid:8444".to_string();
    assert_eq!(redirected.restore(), Err(RecipeError::Conflict));
    let mut moved = fixture.binding();
    moved.grant.image = fixture.root.join("different.exe");
    assert_eq!(moved.restore(), Err(RecipeError::Conflict));
    let mut rotated = fixture.binding();
    rotated.grant.token = Some(Zeroizing::new("c".repeat(32)));
    rotated.grant.certificate = b"new-session".to_vec();
    assert_eq!(rotated.reconcile(b"new-session"), Ok(Change::Unchanged));
    assert_eq!(rotated.restore(), Ok(Change::Restored));
    assert_eq!(fixture.read(), ORIGINAL);
}
