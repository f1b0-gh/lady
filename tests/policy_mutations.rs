//! Change one grant in an otherwise valid document. Test every change against
//! the production validator with the original, independently held authority.
use ladyshell::{
    audit::runtime, config::Config, environment_lock, nickel::Evaluated, plan, policy,
};
use serde_json::{json, Value};
use std::{collections::BTreeSet, fs};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const BIN: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ladyshell-codex/bin/codex";
const PROVIDER: &str = "test-provider";
const SEED: u32 = 0x2026_1225;

/// Fixed-seed host, port and path components let a failure be replayed without
/// any external state, random library, service or project code.
fn suffixes() -> impl Iterator<Item = u32> {
    std::iter::successors(Some(SEED), |n| {
        Some(n.wrapping_mul(1_664_525).wrapping_add(1_013_904_223))
    })
    .take(4)
}

#[derive(Default)]
struct Cases {
    documents: BTreeSet<String>,
    accepted: Vec<String>,
}

impl Cases {
    fn record(&mut self, label: &str, changed: &Value, rejected: bool) {
        assert!(
            self.documents.insert(changed.to_string()),
            "duplicate mutation: {label}"
        );
        if !rejected {
            self.accepted.push(label.to_owned());
        }
    }

    fn report(&self, gate: &str, profile: &str, expected: usize) -> usize {
        let count = self.documents.len();
        assert_eq!(count, expected, "mutation coverage for {profile} {gate}");
        println!(
            "{}",
            json!({"gate":gate,"profile":profile,"seed":SEED,"cases":count,
            "rejected":count - self.accepted.len(),"accepted":self.accepted})
        );
        self.accepted.len()
    }
}

#[derive(Clone, Copy, Debug)]
enum Profile {
    Offline,
    Inference,
    Legacy,
    AuditTarget,
    AuditInference,
    AuditLegacy,
    Broker,
}

impl Profile {
    fn requested(self) -> ladyshell::error::Result<Value> {
        match self {
            Self::Offline => Ok(policy::offline_policy()),
            Self::Inference => policy::inference_policy(BIN, PROVIDER),
            Self::Legacy => policy::native_policy(BIN),
            Self::AuditTarget => Ok(runtime::target_policy()),
            Self::AuditInference => runtime::inference_agent_policy(BIN, PROVIDER),
            Self::AuditLegacy => runtime::agent_policy(BIN),
            Self::Broker => Ok(policy::broker_policy()),
        }
    }

    fn validate(self, actual: &Value, reviewed: &Value) -> ladyshell::error::Result<()> {
        match self {
            Self::Offline => policy::validate_offline_effective(actual),
            Self::Inference => policy::validate_inference_effective(actual, BIN, PROVIDER),
            Self::Legacy => policy::validate_effective(actual, BIN),
            Self::AuditTarget => runtime::validate_policy(actual, reviewed, None),
            Self::AuditInference | Self::AuditLegacy => {
                runtime::validate_policy(actual, reviewed, Some(BIN))
            }
            Self::Broker => policy::validate_broker_effective(actual),
        }
    }
}

fn effective_cases(profile: Profile) -> Result<usize> {
    let reviewed = profile.requested()?;
    profile.validate(&reviewed, &reviewed)?;
    // Keep an independent count so a missing endpoint cannot shrink the suite.
    let (generated, merged) = match profile {
        Profile::Offline | Profile::AuditTarget | Profile::Broker => (20, 0),
        Profile::Inference | Profile::AuditInference => (70, 108),
        Profile::Legacy | Profile::AuditLegacy => (69, 106),
    };
    let mut survivors = mutations(profile, &reviewed, &reviewed, "generated", generated)?;
    if matches!(
        profile,
        Profile::Offline | Profile::Inference | Profile::Legacy | Profile::Broker
    ) {
        let mut defaults = reviewed.clone();
        defaults["network_middlewares"] = json!({});
        defaults["filesystem_policy"]["read_only"]
            .as_array_mut()
            .ok_or("read roots")?
            .extend([json!("/lib"), json!("/var/log")]);
        profile.validate(&defaults, &reviewed)?;
    }
    let mut effective = reviewed.clone();
    if let Some(rule) = reviewed["network_policies"].get("openai_codex") {
        // The gateway includes rule names. Check both entries in an additive
        // merge even when one rule exactly matches the generated authority.
        effective["network_policies"]["_provider_test_provider"] = rule.clone();
        for key in ["openai_codex", "_provider_test_provider"] {
            effective["network_policies"][key]["name"] = json!(key);
        }
        profile.validate(&effective, &reviewed)?;
        survivors += mutations(profile, &reviewed, &effective, "merged", merged)?;
    } else {
        effective
            .as_object_mut()
            .ok_or("policy")?
            .remove("network_policies");
        profile.validate(&effective, &reviewed)?;
    }
    Ok(survivors)
}

fn mutations(
    profile: Profile,
    reviewed: &Value,
    base: &Value,
    gate: &str,
    expected: usize,
) -> Result<usize> {
    let mut cases = Cases::default();
    let mut mutate = |parent: &str, field: &str, value: Value| -> Result<()> {
        let mut changed = base.clone();
        let node = changed
            .pointer_mut(parent)
            .ok_or("missing mutation parent")?;
        assert_ne!(node.get(field), Some(&value));
        node[field] = value;
        cases.record(
            &format!("{parent}/{field}={}", node[field]),
            &changed,
            profile.validate(&changed, reviewed).is_err(),
        );
        Ok(())
    };
    if base == reviewed {
        for (parent, field, value) in [
            ("/landlock", "compatibility", json!("best_effort")),
            ("/process", "run_as_user", json!("root")),
            ("/process", "run_as_group", json!("root")),
            ("/filesystem_policy", "include_workdir", json!(true)),
            (
                "/filesystem_policy",
                "mounts",
                json!([{"host":"/","guest":"/host"}]),
            ),
            (
                "",
                "cedar_policy",
                json!({"source":"permit(principal, action, resource);"}),
            ),
            ("", "endpoint_settings", json!([{"host":"*","tls":"skip"}])),
            (
                "",
                "network_middlewares",
                json!({"custom":{"on_error":"fail_open"}}),
            ),
            ("", "network_middlewares", Value::Null),
            ("", "network_middlewares", json!([])),
            ("", "network_policies", Value::Null),
            (
                "/network_policies",
                "extra",
                json!({"binaries":[{"path":BIN}],"endpoints":[{"host":"other.invalid","port":443}]}),
            ),
        ] {
            mutate(parent, field, value)?;
        }
        for (field, path) in [
            ("read_only", "/"),
            ("read_write", "/var/run/docker.sock"),
            ("read_write", "/nix/var/nix/daemon-socket/socket"),
            ("read_write", "/audit/source"),
        ] {
            let mut paths = base["filesystem_policy"][field].clone();
            paths.as_array_mut().ok_or("paths")?.push(json!(path));
            mutate("/filesystem_policy", field, paths)?;
        }
    }
    let rules = base["network_policies"].as_object().ok_or("rules")?;
    for (key, rule) in rules {
        let rule_path = format!("/network_policies/{key}");
        mutate(
            &rule_path,
            "binaries",
            json!([{"path":BIN},{"path":"/bin/sh"}]),
        )?;
        mutate(&rule_path, "allow_all", json!(true))?;
        for (index, endpoint) in rule["endpoints"]
            .as_array()
            .ok_or("endpoints")?
            .iter()
            .enumerate()
        {
            let ep = format!("{rule_path}/endpoints/{index}");
            for (field, value) in [
                ("host", json!("*.invalid")),
                ("protocol", json!("tcp")),
                ("enforcement", json!("audit")),
                ("tls", json!("skip")),
                ("allow_uninspected_credentials", json!(true)),
                ("request_body_credential_rewrite", json!(true)),
                ("credential_binding", json!({"provider":"other"})),
                ("ports", json!([80, 443])),
                ("allow_encoded_slash", json!(true)),
            ] {
                mutate(&ep, field, value)?;
            }
            for n in suffixes() {
                mutate(&ep, "host", json!(format!("mirror-{n}.invalid")))?;
                mutate(&ep, "port", json!(1024 + n % 64000))?;
            }
            if let Some(routes) = endpoint["rules"].as_array() {
                mutate(&ep, "access", json!("full"))?;
                let mut extra = routes.clone();
                extra.push(json!({"allow":{"method":"*","path":"/**"}}));
                mutate(&ep, "rules", json!(extra))?;
                for (route, authorization) in routes.iter().enumerate() {
                    let grant = format!("{ep}/rules/{route}/allow");
                    let path = authorization["allow"]["path"]
                        .as_str()
                        .ok_or("route path")?;
                    for method in ["*", "DELETE", "PUT"] {
                        mutate(&grant, "method", json!(method))?;
                    }
                    for suffix in ["/*", "/**", "/../admin", "%2fother"] {
                        mutate(&grant, "path", json!(format!("{path}{suffix}")))?;
                    }
                    for n in suffixes() {
                        mutate(&grant, "path", json!(format!("{path}/{n}")))?;
                    }
                }
            }
        }
    }
    if rules.is_empty() {
        for n in suffixes() {
            mutate(
                "/network_policies",
                &format!("grant_{n}"),
                json!({"binaries":[{"path":"/bin/sh"}],"endpoints":[{"host":format!("mirror-{n}.invalid"),"port":443,"access":"full"}]}),
            )?;
        }
    }
    Ok(cases.report(gate, &format!("{profile:?}"), expected))
}

#[test]
fn effective_grants_cannot_expand_across_native_audit_or_broker_policies() -> Result<()> {
    let mut survivors = 0;
    for profile in [
        Profile::Offline,
        Profile::Inference,
        Profile::Legacy,
        Profile::AuditTarget,
        Profile::AuditInference,
        Profile::AuditLegacy,
        Profile::Broker,
    ] {
        survivors += effective_cases(profile)?;
    }
    assert_eq!(
        survivors, 0,
        "effective policy mutations unexpectedly accepted"
    );
    Ok(())
}

// Keep both copies consistent so that only permission review can block the
// plan. These synthetic requests never cause a network or filesystem access.
fn permission_cases(mission: &str, desired: &Value, observed: &Value) -> Result<usize> {
    let mut cases = Cases::default();
    let mut check = |kind: &str, request: Value, allowed: bool| -> Result<()> {
        let mut permissions = json!({"network":[],"filesystem":[]});
        permissions[kind] = json!([request]);
        let mut updated = desired.clone();
        updated["evaluated"]["config"]["permissions"] = permissions.clone();
        updated["environment_lock"]["configuration"]["config"]["permissions"] = permissions;
        let plan = plan::plan(&updated, None, observed)?;
        assert_eq!(plan["permissions"][0]["request"], request);
        if allowed {
            assert_eq!(plan["blocked"], false);
            assert_eq!(plan["permissions"][0]["authorized"], true);
        } else {
            cases.record(
                &request.to_string(),
                &request,
                plan["blocked"] == true && plan["permissions"][0]["authorized"] == false,
            );
        }
        Ok(())
    };
    for (tool, host, port, allowed) in [
        ("codex", "chatgpt.com", 443, mission != "offline"),
        ("codex", "api.openai.com", 443, mission == "legacy-provider"),
        (
            "codex",
            "auth.openai.com",
            443,
            mission == "legacy-provider",
        ),
        ("shell", "chatgpt.com", 443, false),
        ("codex", "chatgpt.com", 80, false),
        ("codex", "other.invalid", 443, false),
    ] {
        check(
            "network",
            json!({"tool":tool,"host":host,"port":port,"justification":"fixture"}),
            allowed,
        )?;
    }
    for (access, path, allowed) in [
        ("read", "/usr", true),
        ("read", "/", false),
        ("write", "/usr", false),
        ("write", "/var/run/docker.sock", false),
        ("write", "/nix/var/nix/daemon-socket/socket", false),
    ] {
        check(
            "filesystem",
            json!({"access":access,"path":path,"justification":"fixture"}),
            allowed,
        )?;
    }
    let denied = match mission {
        "offline" => 10,
        "inference-only" => 9,
        "legacy-provider" => 7,
        _ => return Err("unreviewed mission".into()),
    };
    Ok(cases.report("permissions", mission, denied))
}

#[test]
fn changed_mission_grants_fail_both_lock_verification_and_planning() -> Result<()> {
    let root = tempfile::tempdir()?;
    let executable = root.path().join("codex");
    let path = root.path().join("lock.json");
    fs::write(&executable, b"\x7fELFsynthetic")?;
    let nix = root.path().join("nix");
    fs::create_dir(&nix)?;
    for recipe in [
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
        fs::write(nix.join(recipe), recipe)?;
    }
    let audit = root
        .path()
        .join("crates/ladyshell/resources/audit/security-audit");
    fs::create_dir_all(&audit)?;
    fs::write(audit.join("SKILL.md"), "fixture")?;
    let mut survivors = 0;
    for mission in ["offline", "inference-only", "legacy-provider"] {
        let mut config = json!({"schema_version":1,"name":"project","sources":{"include":[],"exclude":[]},
            "tools":{},"missions":{"test":{"tools":[],"include":[],"depends_on":[],"checks":[]}},
            "sandbox":{"gateway":"g","workspace":"w","provider":PROVIDER}});
        if mission != "legacy-provider" {
            config["missions"]["test"]["network"] = json!(mission);
        }
        if mission == "inference-only" {
            config["missions"]["test"]["inference"] = json!({"files":{},"check_requests":1});
        }
        let evaluated = Evaluated {
            config: Config::from_value(config)?.resolve("test")?,
            modules_sha256: Default::default(),
            schema_sha256: "fixture".into(),
            flake_lock_sha256: "fixture".into(),
            evaluator: "fixture".into(),
        };
        let lock =
            environment_lock::create(evaluated.clone(), root.path(), &executable, &executable)?;
        environment_lock::write(&path, &lock)?;
        environment_lock::verify(&path, &lock)?;
        let mut desired = json!({"sources":{},"evaluated":evaluated,"environment_lock":lock,
            "dependency_scan":{"complete":true,"missing":[]}});
        let observed = json!({"sandbox":null,"image_exists":false});
        let initial = plan::plan(&desired, None, &observed)?;
        plan::verify(&initial, &desired, None, &observed)?;
        survivors += permission_cases(mission, &desired, &observed)?;
        let original = desired["environment_lock"].clone();
        let mut locks = Cases::default();
        let mut plans = Cases::default();
        let mut saved = Cases::default();
        for (parent, field, replacement) in [
            ("/network", "provider", json!("other")),
            ("/network", "binary", json!("*")),
            (
                "/network",
                "credential_binding",
                json!({"provider":"other"}),
            ),
            ("/network", "provider_rules", json!("unrestricted")),
            ("/network", "profile", json!("full")),
            ("/network", "protocol", json!("tcp")),
            ("/network", "descendants", json!(mission == "offline")),
            ("/network", "allow_all", json!(true)),
            (
                "/network",
                "operations",
                json!([{"host":"other.invalid","port":443,"method":"*","path":"/**"}]),
            ),
            ("/configuration/config/sandbox", "provider", json!("other")),
            ("/configuration/config", "mission", json!("other")),
            (
                "/configuration/config/permissions",
                "network",
                json!([{"tool":"codex","host":"other.invalid","port":443,"justification":"fixture"}]),
            ),
        ] {
            let mut altered = original.clone();
            let node = altered.pointer_mut(parent).ok_or("missing lock parent")?;
            assert_ne!(node.get(field), Some(&replacement));
            node[field] = replacement;
            let label = format!("{parent}/{field}");
            fs::write(&path, serde_json::to_vec(&altered)?)?;
            let rejected = matches!(
                environment_lock::verify(&path, &lock),
                Err(ladyshell::error::Error::LockMismatch { .. })
            );
            locks.record(&label, &altered, rejected);
            desired["environment_lock"] = altered;
            let blocked = match plan::plan(&desired, None, &observed) {
                Ok(plan) => plan["blocked"] == true,
                Err(_) => true,
            };
            plans.record(&label, &desired["environment_lock"], blocked);
            saved.record(
                &label,
                &desired["environment_lock"],
                plan::verify(&initial, &desired, None, &observed).is_err(),
            );
        }
        survivors += locks.report("lock", mission, 12)
            + plans.report("plan", mission, 12)
            + saved.report("saved-plan", mission, 12);
    }
    assert_eq!(survivors, 0, "mutated locks unexpectedly accepted");
    Ok(())
}
