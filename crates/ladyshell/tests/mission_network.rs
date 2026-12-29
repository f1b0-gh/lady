use ladyshell::{
    audit::runtime::{agent_policy, inference_agent_policy, validate_policy},
    config::{Config, SandboxMode},
    environment_lock,
    nickel::Evaluated,
    plan,
    policy::{inference_policy, native_policy, validate_effective, validate_inference_effective},
};
use serde_json::{json, Value};
use std::{fs, path::Path};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const BIN: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ladyshell-codex/bin/codex";

fn missions() -> Value {
    json!({"schema_version":1,"name":"project","sources":{"include":[],"exclude":[]},
        "tools":{},"missions":{
            "dev":{"network":"inference-only","inference":{"files":{},"check_requests":2},"tools":[],"include":[],"depends_on":[],"checks":[]},
            "verify":{"network":"offline","tools":[],"include":[],"depends_on":["dev"],"checks":[["/bin/true"]]}},
        "sandbox":{"mode":"provider","gateway":"g","workspace":"w","provider":"test-provider"}})
}

#[test]
fn offline_selection_drops_the_online_provider_and_never_inherits_a_grant() -> Result<()> {
    let config = Config::from_value(missions())?;
    let selected = config.resolve("verify")?;
    assert_eq!(selected.sandbox.mode, SandboxMode::Offline);
    assert!(selected.sandbox.provider.is_none());
    assert_eq!(selected.resolved_missions, ["dev", "verify"]);
    let dev = config.resolve("dev")?;
    assert_eq!(dev.sandbox.provider.as_deref(), Some("test-provider"));
    assert_eq!(dev.sandbox.mode, SandboxMode::InferenceOnly);
    Ok(())
}

#[test]
fn unsupported_guarantees_and_conflicting_grants_are_refused() -> Result<()> {
    for profile in [json!("agent-only"), json!("full"), Value::Null] {
        let mut bad = missions();
        bad["missions"]["verify"]["network"] = profile;
        assert!(Config::from_value(bad).is_err());
    }
    let mut bad = missions();
    bad["sandbox"] = json!({"gateway":"g","workspace":"w","mode":"offline"});
    assert!(Config::from_value(bad).is_err());
    let mut bad = missions();
    bad["permissions"] = json!({"network":[{"tool":"codex","host":"chatgpt.com","port":443,"justification":"unwanted"}],"filesystem":[]});
    assert!(Config::from_value(bad)
        .and_then(|c| c.resolve("verify"))
        .is_err());
    let mut bad = missions();
    bad["missions"]["dev"]["network"] = json!("offline");
    bad["missions"]["verify"]["inference"] = bad["missions"]["dev"]
        .as_object_mut()
        .ok_or("dev")?
        .remove("inference")
        .ok_or("inference")?;
    bad["missions"]["verify"]["network"] = json!("inference-only");
    assert!(Config::from_value(bad)
        .and_then(|c| c.resolve("verify"))
        .is_err());
    Ok(())
}

#[test]
fn inference_is_limited_to_catalog_responses_and_routing() -> Result<()> {
    let policy = inference_policy(BIN, "test-provider")?;
    let rule = &policy["network_policies"]["openai_codex"];
    assert_eq!(
        rule["endpoints"],
        json!([{
            "host":"chatgpt.com","port":443,"protocol":"rest","enforcement":"enforce",
            "credential_binding":{"provider":"test-provider"},
            "rules":[{"allow":{"method":"GET","path":"/backend-api/codex/models"}},
                     {"allow":{"method":"POST","path":"/backend-api/codex/responses"}},
                     {"allow":{"method":"GET","path":"/backend-api/wham/accounts/check"}}]
        }])
    );
    assert_eq!(rule["binaries"], json!([{"path":BIN}]));
    for (method, path) in [
        ("POST", "/backend-api/wham/accounts/check"),
        ("GET", "/backend-api/wham/accounts/check/other"),
        ("GET", "/backend-api/wham/settings/user"),
    ] {
        let mut bad = policy.clone();
        bad["network_policies"]["openai_codex"]["endpoints"][0]["rules"][2] =
            json!({"allow":{"method":method,"path":path}});
        assert!(validate_inference_effective(&bad, BIN, "test-provider").is_err());
    }
    Ok(())
}

#[test]
fn overlapping_provider_grants_and_unknown_fields_are_checked_for_native_and_audit() -> Result<()> {
    for (mut policy, audit) in [
        (inference_policy(BIN, "test-provider")?, false),
        (inference_agent_policy(BIN, "test-provider")?, true),
    ] {
        let expected = policy.clone();
        let accepted = |value: &Value| {
            if audit {
                validate_policy(value, &expected, Some(BIN)).is_ok()
            } else {
                validate_inference_effective(value, BIN, "test-provider").is_ok()
            }
        };
        policy["network_policies"]["provider_codex"] =
            policy["network_policies"]["openai_codex"].clone();
        policy["network_policies"]["provider_codex"]["name"] = json!("provider_codex");
        assert!(accepted(&policy));
        for (key, value) in [
            ("access", json!("full")),
            ("credential_binding", json!({"provider":"unreviewed"})),
            (
                "rules",
                json!([{"allow":{"method":"*","path":"/backend-api/codex/responses"}}]),
            ),
            (
                "rules",
                json!([{"allow":{"method":"POST","path":"/backend-api/codex/**"}}]),
            ),
            (
                "rules",
                json!([{"allow":{"method":"GET","path":"/backend-api/codex/responses"}}]),
            ),
            ("rules", json!([])),
            ("tls", json!("skip")),
            ("allow_uninspected_credentials", json!(true)),
            ("enforcement", json!("audit")),
        ] {
            let mut bad = policy.clone();
            bad["network_policies"]["provider_codex"]["endpoints"][0][key] = value;
            assert!(!accepted(&bad), "unexpected {key} in provider rule");
        }
        let mut bad = policy.clone();
        bad["network_policies"]["provider_codex"]["binaries"][0]["path"] =
            json!("/usr/local/bin/codex");
        assert!(!accepted(&bad));
        let mut bad = policy.clone();
        bad["network_policies"]["provider_codex"]["unknown"] = json!(true);
        assert!(!accepted(&bad));
        let mut bad = policy.clone();
        bad["unknown"] = json!(true);
        assert!(!accepted(&bad));
        let mut bad = policy.clone();
        bad["filesystem_policy"]["unknown"] = json!(true);
        assert!(!accepted(&bad));
        let mut bad = policy;
        bad["network_policies"]["openai_codex"]["endpoints"][0]["rules"] = json!([]);
        assert!(!accepted(&bad));
    }
    Ok(())
}

fn desired(mission: &str) -> Result<Value> {
    desired_for(missions(), mission)
}

fn desired_for(config: Value, mission: &str) -> Result<Value> {
    let evaluated = Evaluated {
        config: Config::from_value(config)?.resolve(mission)?,
        modules_sha256: Default::default(),
        schema_sha256: "fixture".into(),
        flake_lock_sha256: "fixture".into(),
        evaluator: "fixture".into(),
    };
    let resources = tempfile::tempdir()?;
    let recipes = resources.path().join("nix");
    fs::create_dir(&recipes)?;
    for file in [
        "flake.nix",
        "flake.lock",
        "build.nix",
        "image.nix",
        "inference-guard.c",
        "dependencies.nix",
        "openssl.nix",
        "tpm2-tss.nix",
        "network-tools.nix",
    ] {
        fs::write(recipes.join(file), file)?;
    }
    let audit = resources
        .path()
        .join("crates/ladyshell/resources/audit/security-audit");
    fs::create_dir_all(&audit)?;
    fs::write(audit.join("SKILL.md"), "fixture")?;
    let executable = resources.path().join("codex");
    fs::write(&executable, b"\x7fELFsynthetic")?;
    let lock = environment_lock::create(
        evaluated.clone(),
        resources.path(),
        &executable,
        &executable,
    )?;
    Ok(
        json!({"context":{"gateway":"g","workspace":"w"},"sources":{},"evaluated":evaluated,
        "environment_lock":lock,"dependency_scan":{"mission":mission,"complete":true,"missing":[],"issues":[]}}),
    )
}

fn explain(plan: &Value) -> Result<String> {
    let mut output = Vec::new();
    ladyshell::presentation::plan(plan, &mut output)?;
    Ok(String::from_utf8(output)?)
}

#[test]
fn explanation_distinguishes_new_routes_from_unknown_history_and_narrower_rules() -> Result<()> {
    let dev = desired("dev")?;
    let offline = desired("verify")?;
    let mut config = missions();
    config["missions"]["dev"] = json!({"tools":[],"include":[],"depends_on":[],"checks":[]});
    let legacy = desired_for(config, "dev")?;
    let compare = |from: &Value, to: &Value| {
        let state = json!({"context":dev["context"], "desired_inputs":from});
        plan::plan(to, Some(&state), &json!({}))
    };

    let enabled = explain(&compare(&offline, &dev)?)?;
    assert_eq!(enabled.matches("added ").count(), 3);
    assert!(enabled.contains("descendants"));
    assert!(enabled.contains("landlock-codex-only-v1"));
    let disabled = explain(&compare(&dev, &offline)?)?;
    assert!(disabled.contains("No network grants"));
    assert_eq!(disabled.matches("removed rule").count(), 3);
    assert!(!disabled.contains("SENT"));

    let unknown = explain(&compare(&json!({}), &dev)?)?;
    assert!(unknown.contains("Previous scope unknown"));
    assert!(!unknown.contains("added "));
    assert!(unknown.contains("/backend-api/codex/responses"));

    let narrowed = explain(&compare(&legacy, &dev)?)?;
    assert_eq!(narrowed.matches("narrower").count(), 3);
    assert!(!narrowed.contains("added "));
    assert!(narrowed.contains("chatgpt.com:443/**"));
    let wider = explain(&compare(&dev, &legacy)?)?;
    assert!(wider
        .lines()
        .any(|line| line.contains("wider") && line.contains("chatgpt.com:443/**")));
    let unchanged = explain(&compare(&dev, &dev)?)?;
    assert_eq!(unchanged.matches("unchanged").count(), 3);
    Ok(())
}

#[test]
fn explanation_calls_out_broad_provider_access_only_for_the_legacy_profile() -> Result<()> {
    let mut config = missions();
    config["missions"]["dev"] = json!({"tools":[],"include":[],"depends_on":[],"checks":[]});
    let legacy = desired_for(config, "dev")?;
    for (desired, broad) in [
        (legacy, true),
        (desired("dev")?, false),
        (desired("verify")?, false),
    ] {
        let output = explain(&plan::plan(&desired, None, &json!({}))?)?;
        assert_eq!(output.contains("Full REST access"), broad, "{output}");
    }
    Ok(())
}

#[test]
fn explanation_escapes_text_and_rejects_malformed_scope() -> Result<()> {
    let mut config = missions();
    config["missions"]["dev"]["inference"]["check_requests"] = json!(0);
    config["permissions"] = json!({"network":[],"filesystem":[
        {"path":"/tmp","access":"write","justification":"build\nFAKE"},
        {"path":"/private","access":"read","justification":"\u{1b}[2J"},
    ]});
    let mut desired = desired_for(config, "dev")?;
    desired["dependency_scan"]["missing"] = json!([{"tool":"cargo","file":"build.sh"}]);
    let mut plan = plan::plan(&desired, None, &json!({}))?;
    let text = explain(&plan)?;
    assert!(text.contains("The mission lacks required tools."));
    assert!(text.contains("Check requests disabled"));
    assert!(!text.contains("SENT"));
    assert!(text.contains("ALLOW") && text.contains("DENY"));
    assert!(text.contains("cargo") && text.contains("build.sh"));
    assert!(!text.contains("\nFAKE") && !text.contains('\u{1b}'));
    let review = plan["inference"].take();
    assert!(explain(&plan).is_err());
    plan["inference"] = review;
    plan["inference"]["import_previous_edits"] = json!(true);
    assert!(explain(&plan).is_err());
    plan["inference"]["import_previous_edits"] = json!(false);
    plan["network"]["previous_known"] = Value::Null;
    assert!(explain(&plan).is_err());
    Ok(())
}

#[test]
fn lock_and_plan_show_new_and_removed_operations_and_require_reconciliation() -> Result<()> {
    let dev = desired("dev")?;
    let offline = desired("verify")?;
    let network = &dev["environment_lock"]["network"];
    assert_eq!(network["profile"], "inference-only");
    assert_eq!(network["interactive"], "landlock-codex-only-v1");
    assert!(dev["environment_lock"]["recipes_sha256"]["inference-guard.c"].is_string());
    assert!(offline["environment_lock"]["recipes_sha256"]["inference-guard.c"].is_null());
    assert_eq!(network["provider"], "test-provider");
    assert_eq!(network["descendants"], true);
    assert_eq!(network["operations"][1]["method"], "POST");
    assert_eq!(
        network["operations"][1]["path"],
        "/backend-api/codex/responses"
    );
    assert_eq!(
        offline["environment_lock"]["network"]["operations"],
        json!([])
    );
    let observed =
        json!({"image_exists":true,"sandbox":{"id":"id","phase":"Ready","policy_hash":"hash"}});
    let state = |previous: &Value| {
        json!({"context":dev["context"], "desired_inputs":previous,
        "desired_hash":"old","sandbox_id":"id","policy_hash":"hash"})
    };
    let online = plan::plan(&dev, Some(&state(&offline)), &observed)?;
    assert_eq!(online["network"]["added"], network["operations"]);
    assert_eq!(online["network"]["removed"], json!([]));
    assert_eq!(online["network"]["requested"]["provider"], "test-provider");
    assert_eq!(
        online["actions"],
        json!(["build_image", "retain_old_sandbox", "replace_sandbox"])
    );
    let reduced = plan::plan(&offline, Some(&state(&dev)), &observed)?;
    assert_eq!(reduced["network"]["removed"], network["operations"]);
    assert_eq!(reduced["network"]["added"], json!([]));
    let mut legacy = dev.clone();
    legacy["environment_lock"]
        .as_object_mut()
        .ok_or("lock")?
        .remove("network");
    let migration = plan::plan(&dev, Some(&state(&legacy)), &observed)?;
    assert_eq!(migration["network"]["previous_known"], false);
    assert_eq!(migration["network"]["added"], network["operations"]);
    let mut changed = dev.clone();
    changed["environment_lock"]["network"]["operations"][1]["method"] = json!("*");
    assert!(plan::plan(&changed, None, &json!({})).is_err());
    Ok(())
}

#[test]
#[ignore = "requires openshell policy lint (offline, no gateway)"]
fn openshell_accepts_generated_native_and_audit_policies() -> Result<()> {
    for policy in [
        native_policy(BIN)?,
        agent_policy(BIN)?,
        inference_policy(BIN, "test-provider")?,
        inference_agent_policy(BIN, "test-provider")?,
    ] {
        let path = tempfile::Builder::new().suffix(".yaml").tempfile()?;
        std::fs::write(path.path(), serde_json::to_vec(&policy)?)?;
        let output = std::process::Command::new("openshell")
            .env_clear()
            .args(["policy", "lint"])
            .arg(path.path())
            .output()?;
        assert!(output.status.success(), "{output:?}");
    }
    Ok(())
}

#[test]
fn legacy_policy_cannot_be_substituted_for_a_restricted_mission() -> Result<()> {
    let legacy = native_policy(BIN)?;
    let restricted = inference_policy(BIN, "test-provider")?;
    validate_effective(&legacy, BIN)?;
    assert!(validate_inference_effective(&legacy, BIN, "test-provider").is_err());
    assert!(validate_inference_effective(&restricted, BIN, "other").is_err());
    assert!(validate_policy(
        &agent_policy(BIN)?,
        &inference_agent_policy(BIN, "test-provider")?,
        Some(BIN)
    )
    .is_err());
    Ok(())
}

mod admission {
    use super::*;
    use ladyshell::{
        apply::{apply_with, Driver},
        error::Result as DriverResult,
    };

    struct Fixture {
        sandbox: Option<Value>,
        generation: Value,
        change_during_validation: bool,
    }
    impl Driver for Fixture {
        fn observe(&mut self, _: Option<&Value>) -> DriverResult<Value> {
            Ok(json!({"sandbox":self.sandbox,"image_exists":false}))
        }
        fn sandbox(&mut self, name: &str) -> DriverResult<Option<Value>> {
            if name == "old" {
                return Ok(Some(
                    json!({"id":"old-id","phase":"Ready","policy_hash":"old-policy"}),
                ));
            }
            Ok(self.sandbox.clone().filter(|s| s["id"] != "old-id"))
        }
        fn build(
            &mut self,
            _: &Value,
            directory: &Path,
            migration: Option<&Value>,
        ) -> DriverResult<Value> {
            assert!(migration.is_none());
            Ok(
                json!({"codex_binary":BIN,"image_id":"image","host_sources":{},"build_dir":directory,"project_snapshot":"snapshot",
                "sandbox_mode":"inference-only","inference_provider":"test-provider"}),
            )
        }
        fn capture(&mut self, current: &Value, directory: &Path) -> DriverResult<Value> {
            assert_eq!(current["sandbox_name"], "old");
            let export = directory.join("preserved");
            fs::create_dir(&export)?;
            environment_lock::atomic_json(
                &export.join("manifest.json"),
                &json!({
                    "sandbox_id":"old-id","files":{"local-only":{"sha256":"b".repeat(64),"executable":false}}
                }),
            )?;
            Ok(json!({"last_sync":export}))
        }
        fn create(&mut self, _: &str, _: &Value, owner: &str, _: &str) -> DriverResult<()> {
            self.sandbox = Some(json!({"id":"id","phase":"Ready","policy_hash":"hash",
                "runtime_generation":self.generation,"labels":{"ladyshell.owner":owner}}));
            Ok(())
        }
        fn validate(&mut self, _: &str, _: &str) -> DriverResult<Value> {
            if let Some(sandbox) = &mut self.sandbox {
                if self.change_during_validation {
                    sandbox["runtime_generation"] = json!("restarted");
                }
            }
            let mut effective = inference_policy(BIN, "test-provider")?;
            effective["network_policies"]["openai_codex"]["name"] = json!("Codex");
            Ok(effective)
        }
        fn restore(&mut self, _: &Value) -> DriverResult<()> {
            Err(std::io::Error::other("unexpected restore").into())
        }
    }

    #[test]
    fn replacement_exports_the_previous_workspace_without_migrating_edits() -> Result<()> {
        let next = desired("dev")?;
        let previous = json!({"schema_version":2,"sandbox_name":"old","sandbox_id":"old-id",
            "owner":"before","codex_binary":BIN,"context":next["context"],"policy_hash":"old-policy",
            "desired_hash":"old","desired_inputs":desired("verify")?,"host_sources":{},
            "image_id":"old-image","build_dir":"old","project_snapshot":"original"});
        let mut driver = Fixture {
            sandbox: Some(json!({"id":"old-id","phase":"Ready","policy_hash":"old-policy"})),
            generation: json!("fresh"),
            change_during_validation: false,
        };
        let root = tempfile::tempdir()?;
        let review = plan::plan(&next, Some(&previous), &driver.observe(Some(&previous))?)?;
        assert_eq!(
            review["inference"],
            json!({"offline_files":[],"online_files":[],"check_requests":2,"import_previous_edits":false})
        );
        environment_lock::atomic_json(&root.path().join("plan.json"), &review)?;
        environment_lock::atomic_json(&root.path().join("state.json"), &previous)?;
        let applied = apply_with(&next, root.path(), &mut driver)?;
        assert_eq!(applied["retained"][0]["sandbox_id"], "old-id");
        assert!(root.path().join("preserved/manifest.json").is_file());
        assert_eq!(applied["host_sources"], json!({}));
        let counter =
            ladyshell::state::read(&root.path().join("check-budget.json"))?.ok_or("budget")?;
        assert_eq!(counter["limit"], 2);
        assert_eq!(counter["used"], 0);
        assert_eq!(counter["owner"], applied["owner"]);
        Ok(())
    }

    #[test]
    fn admission_requires_stable_generation_and_records_policy_digests_without_claiming_traffic(
    ) -> Result<()> {
        let desired = desired("dev")?;
        let observed = json!({"sandbox":null,"image_exists":false});
        let plan = plan::plan(&desired, None, &observed)?;
        for (generation, changed) in [
            (Value::Null, false),
            (json!("first"), true),
            (json!("first"), false),
        ] {
            let root = tempfile::tempdir()?;
            environment_lock::atomic_json(&root.path().join("plan.json"), &plan)?;
            let mut driver = Fixture {
                sandbox: None,
                generation: generation.clone(),
                change_during_validation: changed,
            };
            let result = apply_with(&desired, root.path(), &mut driver);
            if generation.is_null() || changed {
                assert!(result.is_err());
                assert!(!root.path().join("state.json").exists());
                continue;
            }
            let state = result?;
            let evidence = &state["network_admission"];
            assert_eq!(evidence["runtime_generation"], "first");
            assert_eq!(
                evidence["requested_policy_sha256"],
                plan::digest(&inference_policy(BIN, "test-provider")?)?
            );
            assert_eq!(
                evidence["effective_policy_sha256"],
                plan::digest(&driver.validate("", "")?)?
            );
            assert!(evidence["decision_counts"].is_null());
            assert!(evidence["coverage_gaps"]
                .as_array()
                .is_some_and(|g| !g.is_empty()));
            assert!(
                evidence["started_unix_ms"].as_u64().ok_or("start")?
                    <= evidence["finished_unix_ms"].as_u64().ok_or("end")?
            );
        }
        Ok(())
    }
}

#[test]
fn openshell_static_provider_placeholder_is_inert_only_for_the_bound_name() -> Result<()> {
    // OpenShell 0.1.10 policy get --full from the synthetic egress fixture.
    // Substitute the fixed production host and port for the independent receiver.
    let mut actual: Value =
        serde_json::from_slice(include_bytes!("fixtures/static-provider-policy.json"))?;
    let endpoint = &mut actual["network_policies"]["openai_codex"]["endpoints"][0];
    assert_eq!(endpoint["host"], "host.openshell.internal");
    endpoint["host"] = json!("chatgpt.com");
    endpoint["port"] = json!(443);
    let provider = "le-p-199f85bf286c";
    let key = "_provider_le_p_199f85bf286c";
    validate_inference_effective(&actual, BIN, provider)?;
    let expected = inference_agent_policy(BIN, provider)?;
    let mut audit = expected.clone();
    audit["network_policies"] = actual["network_policies"].clone();
    validate_policy(&audit, &expected, Some(BIN))?;
    for (field, value) in [
        ("name", json!("other")),
        ("endpoints", json!([])),
        ("binaries", json!([{"path":BIN}])),
        ("extra", json!(true)),
    ] {
        let mut bad = actual.clone();
        bad["network_policies"][key][field] = value;
        assert!(validate_inference_effective(&bad, BIN, provider).is_err());
    }
    actual["network_policies"]["_provider_other"] = json!({"name":"_provider_other"});
    assert!(validate_inference_effective(&actual, BIN, provider).is_err());
    Ok(())
}

#[test]
fn inference_requires_explicit_pins_and_preserves_a_wider_offline_scope() -> Result<()> {
    let mut config = missions();
    config["missions"]["dev"]
        .as_object_mut()
        .ok_or("dev")?
        .remove("inference");
    config["sources"]["include"] = json!(["src"]);
    config["missions"]["dev"]["include"] = json!(["fixtures"]);
    assert!(Config::from_value(config.clone())
        .and_then(|c| c.resolve("dev"))
        .is_err());
    config["missions"]["dev"]["inference"] = json!({
        "files":{"src/public.rs":{"sha256":"a".repeat(64),"executable":false}},
        "check_requests":2
    });
    let config = Config::from_value(config)?;
    assert_eq!(config.resolve("dev")?.sources.include, ["src/public.rs"]);
    assert_eq!(
        config.resolve("verify")?.sources.include,
        ["fixtures", "src"]
    );
    Ok(())
}

#[test]
fn inference_refuses_unselected_protected_and_malformed_inputs() -> Result<()> {
    for (name, digest) in [
        ("other/data", "a".repeat(64)),
        ("src-other/data", "a".repeat(64)),
        ("src/../other", "a".repeat(64)),
        ("src/id_rsa", "a".repeat(64)),
        ("src/credentials", "a".repeat(64)),
        ("src/.ENV.local", "a".repeat(64)),
        ("src/hidden/child", "a".repeat(64)),
        ("src/lib", "A".repeat(64)),
        ("src/lib", "a".repeat(63)),
    ] {
        let mut bad = missions();
        bad["sources"] = json!({"include":["src"],"exclude":["src/hidden"]});
        bad["missions"]["dev"]["inference"]["files"][name] =
            json!({"sha256":digest,"executable":false});
        assert!(
            Config::from_value(bad)
                .and_then(|c| c.resolve("dev"))
                .is_err(),
            "{name}"
        );
    }
    for value in [json!(-1), json!(33), json!(1.5), Value::Null] {
        let mut bad = missions();
        bad["missions"]["dev"]["inference"]["check_requests"] = value;
        assert!(Config::from_value(bad).is_err());
    }
    let mut bad = missions();
    bad["missions"]["verify"]["inference"] = json!({"files":{},"check_requests":0});
    assert!(Config::from_value(bad).is_err());
    let mut desired = desired("dev")?;
    desired["sources"]["new"] = json!({"sha256":"a".repeat(64),"executable":false});
    assert!(plan::plan(&desired, None, &json!({})).is_err());
    Ok(())
}
