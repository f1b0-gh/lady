use serde_json::{json, Value};
use std::{
    error::Error,
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

type Result = std::result::Result<(), Box<dyn Error>>;

struct Fixture {
    root: tempfile::TempDir,
    state: Value,
}

impl Fixture {
    fn new(checks: Value) -> std::result::Result<Self, Box<dyn Error>> {
        let root = tempfile::tempdir()?;
        ladyshell::state::create_directory(&root.path().join("state"))?;
        let binary = "/nix/store/00000000000000000000000000000000-ladyshell-codex/bin/codex";
        let state = json!({"schema_version":2,"sandbox_mode":"provider","sandbox_name":"test","sandbox_id":"id","policy_hash":"hash","codex_binary":binary,"owner":"owner","desired_hash":"desired","image_id":"image","project_snapshot":"snapshot","build_dir":"build","context":{"gateway":"test","workspace":"default"},"desired_inputs":{"evaluated":{"config":{"checks":checks,"sandbox":{"mode":"provider","provider":"test-provider"}}}}});
        let fixture = Self { root, state };
        fixture.save()?;
        fixture.write("observed.json", &json!({"id":"id","phase":"Ready","configuration_admission":{"state":"accepted","policy_hash":"hash"},"labels":{"ladyshell.owner":"owner"}}))?;
        fixture.write(
            "policy.json",
            &json!({"policy":ladyshell::policy::native_policy(binary)?}),
        )?;
        fs::write(fixture.root.path().join("provider"), "available")?;
        let executable = fixture.root.path().join("openshell");
        fs::write(
            &executable,
            r#"#!/bin/bash
set -euo pipefail
[[ -z ${OPENSHELL_GATEWAY+x} ]]
[[ "$1 $2 $3 $4 $5 $6" == '--gateway test --workspace default --color never' ]]
shift 6
case "$1 $2" in
  'sandbox get') /bin/cat "$FIXTURE/observed.json" ;;
  'policy get') /bin/cat "$FIXTURE/policy.json" ;;
  'provider get') [[ "$3" == test-provider ]]; /bin/cat "$FIXTURE/provider" ;;
  'sandbox provider') [[ "$3 $4" == 'list test' ]]; /bin/cat "$FIXTURE/providers.json" ;;
  'sandbox exec')
    if [[ "${@: -2:1}" == /usr/local/bin/ladyshell && "${@: -1}" == snapshot-list ]]; then /bin/cat "$FIXTURE/inventory.json"; exit; fi
    count=0
    [[ ! -f "$FIXTURE/count" ]] || read -r count < "$FIXTURE/count"
    count=$((count+1))
    printf '%s\n' "$count" > "$FIXTURE/count"
    printf '%s\0' "$@" > "$FIXTURE/args.$count"
    while [[ "$1" != -- ]]; do shift; done
    shift
    case "$1" in
      fixture-pass) printf 'check output\n' ;;
      fixture-fail) exit 37 ;;
      fixture-signal) kill -TERM $$ ;;
      fixture-wait)
        trap 'exit 143' TERM
        : > "$FIXTURE/ready"
        for ((i=0;i<500;i++)); do /bin/sleep 0.01; done
        exit 98 ;;
      *) exit 97 ;;
    esac
    for name in observed.json policy.json provider inventory.json; do
      [[ ! -f "$FIXTURE/next-$name" ]] || /bin/cat "$FIXTURE/next-$name" > "$FIXTURE/$name"
    done ;;
  *) exit 99 ;;
esac
"#,
        )?;
        fs::set_permissions(executable, fs::Permissions::from_mode(0o700))?;
        Ok(fixture)
    }

    fn write(&self, name: &str, value: &Value) -> Result {
        fs::write(self.root.path().join(name), serde_json::to_vec(value)?)?;
        Ok(())
    }

    fn save(&self) -> Result {
        self.write("state/state.json", &self.state)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ladyshell"));
        command
            .env_clear()
            .args(["check", "--state"])
            .arg(self.root.path().join("state"))
            .env("PATH", self.root.path())
            .env("FIXTURE", self.root.path())
            .env("OPENSHELL_GATEWAY", "must-not-override-context");
        command
    }

    fn no_execution(&self) -> bool {
        !self.root.path().join("count").exists()
    }
}

#[test]
fn checks_preserve_arguments_output_order_and_first_failure() -> Result {
    let fixture = Fixture::new(json!([
        [
            "fixture-pass",
            "literal with spaces",
            "$(touch HOST_SENTINEL)",
            "a;b",
            "line\nbreak"
        ],
        ["fixture-fail"],
        ["fixture-pass"]
    ]))?;
    let before = fs::read(fixture.root.path().join("state/state.json"))?;
    let output = fixture
        .command()
        .current_dir(fixture.root.path())
        .output()?;
    assert_eq!(output.status.code(), Some(37), "{output:?}");
    assert_eq!(output.stdout, b"check output\n");
    assert_eq!(
        fs::read_to_string(fixture.root.path().join("count"))?,
        "2\n"
    );
    let bytes = fs::read(fixture.root.path().join("args.1"))?;
    let args: Vec<&str> = std::str::from_utf8(&bytes)?
        .split_terminator('\0')
        .collect();
    assert_eq!(
        args,
        [
            "sandbox",
            "exec",
            "--no-tty",
            "--no-login-shell",
            "--workdir",
            "/sandbox/workspace/project",
            "--timeout",
            "300",
            "--env",
            "HOME=/sandbox",
            "--env",
            "CARGO_HOME=/sandbox/workspace/cache/cargo",
            "--env",
            "XDG_CACHE_HOME=/sandbox/workspace/cache",
            "--env",
            "ZIG_GLOBAL_CACHE_DIR=/sandbox/workspace/cache/zig",
            "--env",
            "PKG_CONFIG_PATH=/usr/local/lib/ladyshell/pkgconfig",
            "--env",
            "LD_LIBRARY_PATH=/usr/local/lib/ladyshell",
            "test",
            "--",
            "fixture-pass",
            "literal with spaces",
            "$(touch HOST_SENTINEL)",
            "a;b",
            "line\nbreak"
        ]
    );
    assert!(!fixture.root.path().join("HOST_SENTINEL").exists());
    assert_eq!(
        before,
        fs::read(fixture.root.path().join("state/state.json"))?
    );
    Ok(())
}

#[test]
fn checks_reject_missing_or_malformed_configuration_before_execution() -> Result {
    for checks in [
        Value::Null,
        json!([]),
        json!([["fixture-pass"], []]),
        json!([["fixture-pass"], [""]]),
        json!([["fixture-pass"], ["bad\0command"]]),
        json!([["fixture-pass"], [3]]),
    ] {
        let fixture = Fixture::new(checks)?;
        let output = fixture.command().output()?;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(fixture.no_execution());
    }
    let fixture = Fixture::new(json!([["fixture-pass"]]))?;
    fs::remove_file(fixture.root.path().join("state/state.json"))?;
    let output = fixture.command().output()?;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(String::from_utf8(output.stderr)?.contains("State is missing"));
    assert!(fixture.no_execution());
    Ok(())
}

#[test]
fn checks_require_explicit_modes_in_config_and_runtime_state() -> Result {
    for (config, runtime) in [(false, false), (true, false), (false, true)] {
        let mut fixture = Fixture::new(json!([["fixture-pass"]]))?;
        if !config {
            fixture.state["desired_inputs"]["evaluated"]["config"]["sandbox"]
                .as_object_mut()
                .ok_or("sandbox")?
                .remove("mode");
        }
        if !runtime {
            fixture
                .state
                .as_object_mut()
                .ok_or("state")?
                .remove("sandbox_mode");
        }
        fixture.save()?;
        let output = fixture.command().output()?;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(fixture.no_execution());
    }
    Ok(())
}

#[test]
fn checks_refuse_unverified_identity_policy_and_provider() -> Result {
    for (file, pointer, value) in [
        ("observed.json", "/id", json!("replacement")),
        ("observed.json", "/labels/ladyshell.owner", json!("other")),
        ("observed.json", "/phase", json!("Stopped")),
        (
            "observed.json",
            "/configuration_admission/policy_hash",
            json!("changed"),
        ),
        (
            "policy.json",
            "/policy/landlock/compatibility",
            json!("best_effort"),
        ),
    ] {
        let fixture = Fixture::new(json!([["fixture-pass"]]))?;
        let mut document: Value =
            serde_json::from_slice(&fs::read(fixture.root.path().join(file))?)?;
        *document
            .pointer_mut(pointer)
            .ok_or("missing fixture field")? = value;
        fixture.write(file, &document)?;
        let output = fixture.command().output()?;
        assert_eq!(output.status.code(), Some(2), "{pointer}: {output:?}");
        assert!(fixture.no_execution());
    }
    for provider in [Some("expired"), Some("revoked"), None] {
        let fixture = Fixture::new(json!([["fixture-pass"]]))?;
        let path = fixture.root.path().join("provider");
        match provider {
            Some(text) => fs::write(path, text)?,
            None => fs::remove_file(path)?,
        }
        let output = fixture.command().output()?;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(fixture.no_execution());
    }
    Ok(())
}

#[test]
fn checks_revalidate_between_commands() -> Result {
    for drift in ["provider", "policy.json", "observed.json"] {
        let fixture = Fixture::new(json!([["fixture-pass"], ["fixture-pass"]]))?;
        let text = match drift {
            "provider" => "expired",
            "policy.json" => "{\"policy\":{}}",
            _ => "{\"id\":\"replacement\",\"phase\":\"Ready\",\"configuration_admission\":{\"state\":\"accepted\",\"policy_hash\":\"hash\"},\"labels\":{\"ladyshell.owner\":\"owner\"}}",
        };
        fs::write(fixture.root.path().join(format!("next-{drift}")), text)?;
        let output = fixture.command().output()?;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert_eq!(
            fs::read_to_string(fixture.root.path().join("count"))?,
            "1\n"
        );
    }
    Ok(())
}

struct RunningCheck(Child);
impl Drop for RunningCheck {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_ready(path: &Path, child: &mut Child) -> Result {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(child.try_wait()?.is_none(), "check exited before execution");
        assert!(Instant::now() < deadline, "check did not start");
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

#[test]
fn checks_hold_a_session_lease_and_preserve_termination() -> Result {
    let fixture = Fixture::new(json!([["fixture-wait"], ["fixture-pass"]]))?;
    let state = fixture.root.path().join("state");
    let mut child = RunningCheck(
        fixture
            .command()
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );
    wait_ready(&fixture.root.path().join("ready"), &mut child.0)?;
    let lock = ladyshell::state::StateLock::acquire(&state)?;
    assert!(ladyshell::state::SessionLock::acquire(&state, true).is_err());
    drop(lock);
    // SAFETY: the PID belongs to our live child, whose exit is reaped below.
    assert_eq!(unsafe { libc::kill(child.0.id() as i32, libc::SIGTERM) }, 0);
    assert_eq!(child.0.wait()?.code(), Some(143));
    let _lease = ladyshell::state::SessionLock::acquire(&state, true)?;
    assert_eq!(
        fs::read_to_string(fixture.root.path().join("count"))?,
        "1\n"
    );
    Ok(())
}

#[test]
fn checks_return_success_or_remote_signal_status() -> Result {
    for (program, status) in [("fixture-pass", 0), ("fixture-signal", 143)] {
        let fixture = Fixture::new(json!([[program]]))?;
        let output = fixture.command().output()?;
        assert_eq!(output.status.code(), Some(status), "{output:?}");
    }
    Ok(())
}

fn pruning_plan(fixture: &Fixture) -> std::result::Result<std::path::PathBuf, Box<dyn Error>> {
    use ladybom::deps;
    use ladybom_graph::{self as graph, prune_validation};
    let project = fixture.root.path().join("project");
    fs::create_dir(&project)?;
    fs::write(
        project.join("package.json"),
        json!({"dependencies":{"a":"1"}}).to_string(),
    )?;
    fs::write(
        project.join("package-lock.json"),
        json!({"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"}}})
            .to_string(),
    )?;
    let before = graph::project(deps::scan_project(&project)?)?;
    let request =
        graph::RemovalRequest::new(&before, vec![graph::root_catalog(&before)?[0].id.clone()])?;
    fs::write(project.join("package.json"), "{}")?;
    let after = graph::project(deps::scan_project(&project)?)?;
    let plan = prune_validation::plan(&before, &after, &request, &project, &[])?;
    fixture.write("inventory.json", &serde_json::to_value(&plan.expected)?)?;
    let path = fixture.root.path().join("validation-plan.json");
    fs::write(&path, serde_json::to_vec(&plan)?)?;
    Ok(path)
}
fn prune_command(fixture: &Fixture, plan: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ladyshell"));
    command
        .env_clear()
        .args(["deps", "prune", "validate", "--state"])
        .arg(fixture.root.path().join("state"))
        .arg("--plan")
        .arg(plan)
        .env("PATH", fixture.root.path())
        .env("FIXTURE", fixture.root.path());
    command
}
#[test]
fn pruning_validation_binds_checks_to_sources_and_reports_failures() -> Result {
    let fixture = Fixture::new(json!([
        ["fixture-pass"],
        ["fixture-fail"],
        ["fixture-pass"]
    ]))?;
    let plan = pruning_plan(&fixture)?;
    let output = prune_command(&fixture, &plan).output()?;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    let receipt: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(receipt["passed"], false);
    assert_eq!(receipt["checks"].as_array().ok_or("checks")?.len(), 2);
    assert_eq!(receipt["checks"][1]["exit_code"], 37);
    let fixture = Fixture::new(json!([["fixture-pass"]]))?;
    let plan = pruning_plan(&fixture)?;
    let output = prune_command(&fixture, &plan).output()?;
    assert!(output.status.success(), "{output:?}");
    let receipt: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(receipt["passed"], true);
    assert_eq!(receipt["sandbox_id"], "id");
    assert_eq!(
        receipt["checks"][0]["stdout_sha256"],
        ladyshell::files::hash(b"check output\n")
    );
    Ok(())
}

#[test]
fn pruning_validation_refuses_pending_continuous_handoff() -> Result {
    let mut fixture = Fixture::new(json!([["fixture-pass"]]))?;
    let plan = pruning_plan(&fixture)?;
    let mut session = ladyshell::continuous::model::Session::new(
        "task".into(),
        "id".into(),
        "owner".into(),
        "runtime".into(),
        "a".repeat(64),
        "b".repeat(64),
    )?;
    session.begin_checkpoint("checkpoint", 0)?;
    fixture.state["continuous"] = serde_json::to_value(session)?;
    fixture.save()?;
    let output = prune_command(&fixture, &plan).output()?;
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Continuous handoff"));
    assert!(!fixture.root.path().join("count").exists());
    Ok(())
}
#[test]
fn pruning_validation_rejects_source_drift_before_and_after_execution() -> Result {
    for after in [false, true] {
        let fixture = Fixture::new(json!([["fixture-pass"]]))?;
        let plan = pruning_plan(&fixture)?;
        fixture.write(
            if after {
                "next-inventory.json"
            } else {
                "inventory.json"
            },
            &json!({}),
        )?;
        let output = prune_command(&fixture, &plan).output()?;
        assert!(!output.status.success(), "{output:?}");
        assert!(
            output.stdout.is_empty(),
            "No success receipt for changed sources"
        );
        assert!(String::from_utf8_lossy(&output.stderr).contains("Validation sources differ"));
        if !after {
            assert!(fixture.no_execution());
        }
    }
    for drift in ["provider", "observed.json", "policy.json"] {
        let fixture = Fixture::new(json!([["fixture-pass"]]))?;
        let plan = pruning_plan(&fixture)?;
        fs::write(
            fixture.root.path().join(drift),
            if drift == "provider" { "expired" } else { "{}" },
        )?;
        let output = prune_command(&fixture, &plan).output()?;
        assert!(!output.status.success());
        assert!(fixture.no_execution());
    }
    Ok(())
}

#[test]
fn pruning_validation_requires_an_exclusive_session_lease() -> Result {
    let fixture = Fixture::new(json!([["fixture-pass"]]))?;
    let plan = pruning_plan(&fixture)?;
    let _lease = ladyshell::state::SessionLock::acquire(&fixture.root.path().join("state"), false)?;
    let output = prune_command(&fixture, &plan).output()?;
    assert!(!output.status.success());
    assert!(fixture.no_execution());
    assert!(output.stdout.is_empty());
    Ok(())
}

#[test]
fn offline_checks_need_no_provider_and_reject_provider_or_network_drift() -> Result {
    for drift in ["none", "provider", "pagination", "network"] {
        let mut fixture = Fixture::new(json!([["fixture-pass"]]))?;
        fixture.state["sandbox_mode"] = json!("offline");
        fixture.state["desired_inputs"]["evaluated"]["config"]["sandbox"] =
            json!({"mode":"offline"});
        fixture.save()?;
        fs::remove_file(fixture.root.path().join("provider"))?;
        let mut policy = ladyshell::policy::offline_policy();
        if drift == "network" {
            policy["network_policies"] = json!({"unexpected":{"endpoints":[],"binaries":[]}});
        }
        fixture.write("policy.json", &json!({"policy":policy}))?;
        fixture.write("providers.json", &json!({
            "providers": if drift == "provider" { json!([{"name":"unexpected"}]) } else { json!([]) },
            "next_page_token": if drift == "pagination" { "next" } else { "" }
        }))?;
        let output = fixture.command().output()?;
        assert_eq!(
            output.status.success(),
            drift == "none",
            "{drift}: {output:?}"
        );
        assert_eq!(fixture.no_execution(), drift != "none");
    }
    Ok(())
}

#[test]
fn offline_dependency_validation_needs_no_model_provider() -> Result {
    let mut fixture = Fixture::new(json!([["fixture-pass"]]))?;
    fixture.state["sandbox_mode"] = json!("offline");
    fixture.state["desired_inputs"]["evaluated"]["config"]["sandbox"] = json!({"mode":"offline"});
    fixture.save()?;
    fs::remove_file(fixture.root.path().join("provider"))?;
    fixture.write(
        "policy.json",
        &json!({"policy":ladyshell::policy::offline_policy()}),
    )?;
    fixture.write(
        "providers.json",
        &json!({"providers":[],"next_page_token":""}),
    )?;
    let plan = pruning_plan(&fixture)?;
    let output = prune_command(&fixture, &plan).output()?;
    assert!(output.status.success(), "{output:?}");
    assert!(!fixture.no_execution());
    Ok(())
}

#[test]
fn checks_refuse_extra_provider_access_and_duplicate_policy_keys_before_exec() -> Result {
    for case in ["broad", "duplicate", "wrong-binding"] {
        let fixture = Fixture::new(json!([["fixture-pass"]]))?;
        let path = fixture.root.path().join("policy.json");
        let mut document: Value = serde_json::from_slice(&fs::read(&path)?)?;
        let policy = &mut document["policy"];
        match case {
            "broad" => {
                policy["network_policies"]["provider"] =
                    policy["network_policies"]["openai_codex"].clone();
                policy["network_policies"]["provider"]["endpoints"][0]
                    ["allow_uninspected_credentials"] = json!(true);
            }
            "wrong-binding" => {
                policy["network_policies"]["openai_codex"]["endpoints"][0]["credential_binding"] =
                    json!({"provider":"other"});
            }
            _ => {}
        }
        let bytes = if case == "duplicate" {
            format!(r#"{{"policy":{{"version":2}},"policy":{policy}}}"#)
        } else {
            document.to_string()
        };
        fs::write(&path, bytes)?;
        let result = fixture.command().output()?;
        assert!(!result.status.success(), "{case}");
        assert!(fixture.no_execution(), "{case}");
    }
    Ok(())
}

#[test]
fn inference_checks_require_a_locked_route_and_one_selected_provider() -> Result {
    let mut fixture = Fixture::new(json!([["fixture-pass"]]))?;
    let evaluated = ladyshell::nickel::Evaluated {
        config: ladyshell::config::Config::from_value(json!({
            "schema_version":1,"name":"project","sources":{"include":[],"exclude":[]}, "tools":{},
            "missions":{"dev":{"network":"inference-only","inference":{"files":{},"check_requests":1},"tools":[],"include":[],"depends_on":[],"checks":[["fixture-pass"]]}},
            "sandbox":{"mode":"inference-only","gateway":"test","workspace":"default","provider":"test-provider"}
        }))?.resolve("dev")?,
        modules_sha256: Default::default(), schema_sha256:"fixture".into(),
        flake_lock_sha256:"fixture".into(), evaluator:"fixture".into(),
    };
    let elf = fixture.root.path().join("codex");
    fs::write(&elf, b"\x7fELFsynthetic")?;
    let lock = ladyshell::environment_lock::create(
        evaluated.clone(),
        Path::new(env!("CARGO_MANIFEST_DIR")),
        &elf,
        &elf,
    )?;
    fixture.state["sandbox_mode"] = json!("inference-only");
    fixture.state["inference_provider"] = json!("test-provider");
    fixture.state["desired_inputs"] =
        json!({"sources":{},"evaluated":evaluated,"environment_lock":lock});
    let binary = fixture.state["codex_binary"].as_str().ok_or("binary")?;
    let reviewed = ladyshell::policy::inference_policy(binary, "test-provider")?;
    let legacy = ladyshell::policy::native_policy(binary)?;
    let good = json!({"providers":[{"name":"test-provider","type":"fixture",
        "credential_keys":["CODEX_AUTH_ACCESS_TOKEN"],"config_keys":[]}],"next_page_token":""});
    let response = json!({"status":"effective","hash":"hash","policy":reviewed});
    let mut observation: Value =
        serde_json::from_slice(&fs::read(fixture.root.path().join("observed.json"))?)?;
    observation["annotations"] = json!({"internal.openshell.ai/runtime-generation":"first"});
    fixture.write("observed.json", &observation)?;
    fixture.save()?;
    fixture.write("policy.json", &response)?;
    for providers in [
        json!({"providers":[],"next_page_token":""}),
        json!({"providers":[{"name":"test-provider","type":"fixture",
            "credential_keys":["CODEX_AUTH_ACCESS_TOKEN","OTHER_CREDENTIAL"],"config_keys":[]}],"next_page_token":""}),
        json!({"providers":[{"name":"test-provider","type":"fixture",
            "credential_keys":[],"config_keys":[]}],"next_page_token":""}),
        json!({"providers":[{"name":"test-provider"}],"next_page_token":"next"}),
        json!({"providers":[{"name":"wrong"}],"next_page_token":""}),
        json!({"providers":[{"name":"test-provider"},{"name":"wrong"}],"next_page_token":""}),
    ] {
        fixture.write("providers.json", &providers)?;
        assert!(!fixture.command().output()?.status.success());
        assert!(fixture.no_execution());
    }
    fixture.write("providers.json", &good)?;
    for (field, replacement) in [
        ("policy", legacy),
        ("status", json!("pending")),
        ("hash", json!("wrong")),
    ] {
        let mut bad = response.clone();
        bad[field] = replacement;
        fixture.write("policy.json", &bad)?;
        assert!(!fixture.command().output()?.status.success(), "{field}");
        assert!(fixture.no_execution());
    }
    fixture.write("policy.json", &response)?;
    let good_state = fixture.state.clone();
    fixture.state["desired_inputs"]["environment_lock"]["network"]["provider"] = json!("wrong");
    fixture.save()?;
    assert!(!fixture.command().output()?.status.success());
    assert!(fixture.no_execution());
    fixture.state = good_state;
    fixture.save()?;
    // Admission alone cannot authorize running a check in the online workspace.
    // This fixture has no sync base or disposable verifier.
    let output = fixture.command().output()?;
    assert!(!output.status.success(), "{output:?}");
    assert!(fixture.no_execution());
    assert!(output.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-pass"));
    let plan = pruning_plan(&fixture)?;
    let output = prune_command(&fixture, &plan).output()?;
    assert!(!output.status.success(), "{output:?}");
    assert!(fixture.no_execution());
    Ok(())
}

#[test]
fn check_request_has_one_fixed_reply_even_for_host_failures() -> Result {
    use std::io::Write;
    let fixture = Fixture::new(json!([["fixture-pass"]]))?;
    for request in [
        &b"check\n"[..],
        b"",
        b"check",
        b"check\ncheck\n",
        b"check\0\n",
        b"check --command echo SECRET\n",
    ] {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ladyshell"));
        command
            .args(["check-request", "--state"])
            .arg(fixture.root.path().join("state"));
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().ok_or("stdin")?.write_all(request)?;
        let output = child.wait_with_output()?;
        assert_eq!(output.stdout, b"FAIL\n", "{output:?}");
        assert!(output.stderr.is_empty());
        assert_eq!(output.status.code(), Some(1));
        assert!(fixture.no_execution());
    }
    Ok(())
}

#[test]
fn submission_rejects_verifier_options_and_dispatch_requires_an_explicit_backend() -> Result {
    for flags in [
        vec!["--policy", "host"],
        vec!["--firecracker", "manifest", "--sha256", "digest"],
    ] {
        let reply = Command::new(env!("CARGO_BIN_EXE_ladyshell"))
            .args(["check-request", "--state", "unavailable"])
            .args(flags)
            .output()?;
        assert_eq!(reply.status.code(), Some(2), "{reply:?}");
        assert!(reply.stdout.is_empty());
    }
    for flags in [
        vec![],
        vec!["--firecracker", "manifest"],
        vec![
            "--policy",
            "host",
            "--firecracker",
            "manifest",
            "--sha256",
            "digest",
        ],
        vec!["--policy", "host", "--sha256", "digest"],
    ] {
        let reply = Command::new(env!("CARGO_BIN_EXE_ladyshell"))
            .args(["check-pending", "--state", "unavailable"])
            .args(flags)
            .output()?;
        assert_eq!(reply.status.code(), Some(2), "{reply:?}");
        assert!(reply.stdout.is_empty());
    }
    Ok(())
}

#[test]
fn inference_refuses_arbitrary_commands_before_contacting_the_gateway() -> Result {
    for top in ["inference-only", "provider"] {
        let mut fixture = Fixture::new(json!([]))?;
        fixture.state["sandbox_mode"] = json!(top);
        fixture.state["desired_inputs"]["evaluated"]["config"]["sandbox"]["mode"] =
            json!("inference-only");
        fixture.save()?;
        let result = ladyshell::run::execute(
            &fixture.root.path().join("state"),
            &["fixture-pass".into()],
            false,
            10,
            None,
        );
        let message = result.err().ok_or("command ran")?.to_string();
        assert!(message.contains("offline check"), "{message}");
    }
    Ok(())
}
