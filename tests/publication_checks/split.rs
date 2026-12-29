//! Run only from the synthetic fixture in qualification/egress/split.py.
use super::TestResult;
use ladyshell::{config::Config, environment_lock, nickel::Evaluated, openshell::Backend, state};
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    time::Instant,
};

fn request(dir: &Path, option: &str, path: &Path, frame: &[u8], pass: bool) -> TestResult<Vec<u8>> {
    let binary = env!("CARGO_BIN_EXE_ladyshell");
    let agent = state::SessionLock::acquire(dir, false)?;
    let host = state::StateLock::acquire_existing(dir)?;
    let counter = state::read(&dir.join("check-budget.json"))?.ok_or("budget")?;
    let accepted = frame == b"check\n" && counter["limit"] != counter["used"];
    let mut child = Command::new(binary)
        .args(["check-request", "--state"])
        .arg(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    child.stdin.take().ok_or("stdin")?.write_all(frame)?;
    let reply = child.wait_with_output()?;
    assert_eq!(reply.status.code(), Some(i32::from(!accepted)), "{reply:?}");
    assert!(reply.stderr.is_empty(), "{reply:?}");
    assert_eq!(reply.stdout, if accepted { b"SENT\n" } else { b"FAIL\n" });
    drop(host);
    let mut command = Command::new(binary);
    command
        .args(["check-pending", "--state"])
        .arg(dir)
        .arg(option)
        .arg(path);
    if option == "--firecracker" {
        command
            .arg("--sha256")
            .arg(ladyshell::files::hash(&fs::read(path)?));
    }
    let busy = command.output()?;
    assert_eq!(busy.status.code(), Some(1), "{busy:?}");
    assert_eq!(busy.stdout, b"FAIL\n");
    assert!(busy.stderr.is_empty());
    assert_eq!(state::read(&dir.join("check-claimed.json"))?, Some(counter));
    drop(agent);
    let result = command.output()?;
    assert_eq!(result.status.code(), Some(i32::from(!pass)), "{result:?}");
    assert!(result.stderr.is_empty(), "{result:?}");
    assert_eq!(result.stdout, if pass { b"PASS\n" } else { b"FAIL\n" });
    assert_eq!(
        state::read(&dir.join("check-claimed.json"))?,
        state::read(&dir.join("check-budget.json"))?
    );
    Ok(reply.stdout)
}

const BIN: &str = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ladyshell-codex/bin/codex";

#[derive(Clone, Copy, PartialEq)]
enum Scenario {
    Feedback,
    Paired,
    Private,
    Temporal,
}

fn inputs(host: &Path, provider: &str, pins: &Value, limit: u8) -> TestResult<Value> {
    let config=Config::from_value(json!({"schema_version":1,"name":"fixture","sources":{"include":["export.c"],"exclude":[]},
        "tools":{},"missions":{"test":{"network":"inference-only","inference":{"files":pins,"check_requests":limit},
        "tools":[],"include":[],"depends_on":[],"checks":[["/bin/sh","-c","echo SECRET && grep -qx frozen sample"]]}},
        "sandbox":{"mode":"inference-only","gateway":"openshell","workspace":"default","provider":provider}}))?.resolve("test")?;
    let evaluated = Evaluated {
        config,
        modules_sha256: Default::default(),
        schema_sha256: "fixture".into(),
        flake_lock_sha256: "fixture".into(),
        evaluator: "fixture".into(),
    };
    let binary = Path::new(env!("CARGO_BIN_EXE_ladyshell"));
    let lock = environment_lock::create(
        evaluated.clone(),
        Path::new(env!("CARGO_MANIFEST_DIR")),
        binary,
        binary,
    )?;
    Ok(json!({"project":host,"sources":pins,"evaluated":evaluated,"environment_lock":lock}))
}

#[test]
fn submission_is_independent_of_host_verification_and_private_files() -> TestResult {
    let temp = tempfile::tempdir()?;
    let dir = temp.path().join("state");
    state::create_directory(&dir)?;
    let host = temp.path().join("private");
    let pins = json!({"export.c":{"sha256":ladyshell::files::hash(b"secret"),"executable":false}});
    let current = json!({"schema_version":2,"sandbox_name":"fixture",
        "sandbox_mode":"inference-only","owner":"host","sandbox_id":"one",
        "context":{"gateway":"fixture","workspace":"default"},"policy_hash":"fixture",
        "image_id":"fixture","project_snapshot":dir,"codex_binary":BIN,
        "build_dir":dir,"desired_hash":"fixture","host_sources":{},
        "desired_inputs":inputs(&host, "fixture", &pins, 2)?});
    environment_lock::atomic_json(&dir.join("state.json"), &current)?;
    assert_eq!(state::load(&dir)?.as_ref(), Some(&current));
    let counter = json!({"schema_version":2,"owner":"host","sandbox_id":"one","limit":2,"used":0});
    environment_lock::atomic_json(&dir.join("check-budget.json"), &counter)?;
    // No host files, claim cursor or available verifier lease.
    let guard = state::StateLock::acquire_existing(&dir)?;
    let lease = state::SessionLock::acquire(&dir, true)?;
    let submit = || ladyshell::check::request(&dir, b"check\n");
    assert_eq!(submit(), b"SENT\n");
    drop(lease);
    drop(guard);
    fs::create_dir(&host)?;
    fs::write(host.join("export.c"), b"secret")?;
    fs::write(dir.join("check-claimed.json"), b"broken")?;
    let mut interrupted = current.clone();
    interrupted["isolation"] = json!({"phase":"stopping"});
    environment_lock::atomic_json(&dir.join("state.json"), &interrupted)?;
    assert!(state::load(&dir).is_err());
    assert_eq!(submit(), b"SENT\n");
    assert_eq!(submit(), b"FAIL\n");
    environment_lock::atomic_json(&dir.join("state.json"), &current)?;
    let policy = temp.path().join("missing.json");
    assert!(
        ladyshell::check::pending(&dir, ladyshell::check::Verifier::OpenShell(&policy)).is_err()
    );
    assert_eq!(fs::read(dir.join("check-claimed.json"))?, b"broken");
    assert!(!dir.join("exports").exists());
    Ok(())
}

fn exercise(
    root: &Path,
    provider: &str,
    image: &str,
    name: &str,
    owner: &str,
    backend: &Backend,
    scenario: Scenario,
) -> TestResult {
    let source = root.join("source");
    fs::create_dir(&source)?;
    let dir = root.join("state");
    state::create_directory(&dir)?;
    let vm_selected = std::env::var_os("LADYSHELL_TEST_VM").is_some_and(|s| !s.is_empty());
    let host = root.join("host");
    fs::create_dir(&host)?;
    let private = matches!(scenario, Scenario::Private | Scenario::Temporal);
    let pins = if private {
        let data = include_bytes!("../../qualification/isolation/scale/aggregate.c");
        fs::write(host.join("export.c"), data)?;
        json!({"export.c":{"sha256":ladyshell::files::hash(data),"executable":false}})
    } else {
        json!({})
    };
    let limit = if private {
        3 + u8::from(vm_selected)
    } else if scenario == Scenario::Paired {
        2
    } else if vm_selected {
        10
    } else {
        3
    };
    let ctx = json!({"gateway":"openshell","workspace":"default"});
    let binary = Path::new(env!("CARGO_BIN_EXE_ladyshell"));
    let desired = inputs(&host, provider, &pins, limit)?;
    let observed = backend.sandbox(name)?.ok_or("missing source")?;
    let current = json!({"schema_version":2,"sandbox_name":name,"sandbox_id":observed["id"],"owner":owner,
        "context":ctx,"policy_hash":observed["policy_hash"],"image_id":image,"codex_binary":BIN,
        "project_snapshot":source,"build_dir":dir,"inference_provider":provider,"sandbox_mode":"inference-only",
        "desired_inputs":desired,"desired_hash":"fixture",
        "host_sources":{},"sync":{"destination":"exports"}});
    backend.verify_execution(&current)?;
    backend.call(&[
        "sandbox",
        "exec",
        "--no-login-shell",
        "--no-tty",
        name,
        "--",
        "/bin/sh",
        "-c",
        "echo frozen >/sandbox/workspace/project/sample",
    ])?;
    fs::write(dir.join("state.json"), serde_json::to_vec(&current)?)?;
    // This fixture provisions the sandbox directly, including its initial
    // host counter. Each request below runs in a fresh CLI process.
    for record in ["check-budget.json", "check-claimed.json"] {
        environment_lock::atomic_json(
            &dir.join(record),
            &json!({
                "schema_version":2,"owner":owner,"sandbox_id":observed["id"],"limit":limit,"used":0
            }),
        )?;
    }
    let policy = root.join("host.json");
    if scenario == Scenario::Temporal {
        return temporal_checks(&dir, backend, name, &policy);
    }
    if private {
        private_checks(&dir, backend, name, &policy, &host)?;
        exhausted(&dir, &policy)?;
        assert_eq!(state::load(&dir)?.as_ref(), Some(&current));
        return Ok(());
    }
    if scenario == Scenario::Paired {
        let vm = std::env::var("LADYSHELL_TEST_VM")?;
        paired_checks(&dir, backend, name, Path::new(&vm), &policy)?;
        exhausted(&dir, &policy)?;
        assert_eq!(state::load(&dir)?.as_ref(), Some(&current));
        assert!(fs::read_dir(&source)?.next().is_none());
        return Ok(());
    }
    for frame in [
        b"check".as_slice(),
        b"check\ncheck\n",
        b"check --command echo SECRET\n",
    ] {
        fs::write(
            &policy,
            serde_json::to_vec(
                &json!({"schema_version":1,"checks":{"commands":[["/bin/true"]],"timeout":30}}),
            )?,
        )?;
        request(&dir, "--policy", &policy, frame, false)?;
        assert!(!dir.join("exports").exists());
    }
    if let Some(vm) = std::env::var_os("LADYSHELL_TEST_VM").filter(|p| !p.is_empty()) {
        exercise_vm(&dir, backend, name, Path::new(&vm))?;
        assert_eq!(state::load(&dir)?.as_ref(), Some(&current));
        assert!(fs::read_dir(&source)?.next().is_none());
    }
    let declared = Command::new(binary)
        .args(["check", "--state"])
        .arg(&dir)
        .output()?;
    assert!(declared.status.success(), "{declared:?}");
    assert!(declared.stdout.is_empty() && declared.stderr.is_empty());
    let first = fs::read_dir(dir.join("exports"))?
        .find(|e| {
            e.as_ref()
                .is_ok_and(|f| f.path().join("checks.json").is_file())
        })
        .ok_or("missing export")??
        .path();
    let receipt = state::read(&first.join("checks.json"))?.ok_or("missing receipt")?;
    assert_eq!(receipt["passed"], true);
    assert_eq!(receipt["verifier"]["sandbox_mode"], "offline");
    assert_ne!(receipt["verifier"]["sandbox_id"], current["sandbox_id"]);
    // Dependency validation holds the existing exclusive session lease.
    validate_pruning(&dir, &current, &first)?;
    for (case, script, pass) in [
        ("ok", "echo INJECT && grep -qx frozen sample", true),
        ("hostile", "echo INJECT >&2 && exit 1", false),
        (
            "oversize",
            "/bin/busybox yes INJECT | /bin/busybox head -c 4194305",
            false,
        ),
    ] {
        let checks = json!({"commands":[["/bin/sh","-c",script]],"timeout":30});
        fs::write(
            &policy,
            serde_json::to_vec(&json!({"schema_version":1,"checks":checks}))?,
        )?;
        let started = Instant::now();
        let reply = Command::new(binary)
            .args(["publication", "check-live", "--state"])
            .arg(&dir)
            .arg("--policy")
            .arg(&policy)
            .output()?;
        let bytes = reply.stdout.len() + reply.stderr.len();
        println!(
            "{}",
            json!({"case":case,"feedback_bytes":bytes,"elapsed_ms":started.elapsed().as_millis(),"passed":reply.status.success()})
        );
        assert!(bytes < 128);
        if pass {
            assert!(
                reply.status.success(),
                "{:?}",
                String::from_utf8_lossy(&reply.stderr)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&reply.stdout)?,
                json!({"passed":true,"checks":1})
            );
            assert!(reply.stderr.is_empty());
        } else {
            assert!(!reply.status.success());
            assert!(reply.stdout.is_empty());
            assert_eq!(String::from_utf8(reply.stderr)?, "Error: Offline verification did not complete successfully. Inspect the host state.\n");
        }
        let verdict = request(&dir, "--policy", &policy, b"check\n", pass)?;
        println!(
            "{}",
            json!({"backend":"offline-openshell","case":case,"feedback_bytes":verdict.len(),"passed":pass})
        );
        let receipts = fs::read_dir(dir.join("exports"))?
            .filter(|e| {
                e.as_ref()
                    .is_ok_and(|f| f.path().join("checks.json").is_file())
            })
            .map(|e| Ok(e?.path().join("checks.json")))
            .collect::<std::io::Result<Vec<_>>>()?;
        let mut matched = false;
        for path in receipts {
            let r = state::read(&path)?.ok_or("missing receipt")?;
            if r["commands"] == checks["commands"] {
                assert_eq!(r["cleanup_confirmed"], true);
                assert_eq!(r["passed"], pass);
                assert_eq!(r["verifier"]["sandbox_mode"], "offline");
                assert_ne!(r["verifier"]["sandbox_id"], current["sandbox_id"]);
                matched = true;
            }
        }
        assert!(matched, "no receipt for {case}");
        assert_eq!(state::load(&dir)?.as_ref(), Some(&current));
        assert!(fs::read_dir(&source)?.next().is_none());
        backend.verify_execution(&current)?;
    }
    exhausted(&dir, &policy)?;
    Ok(())
}

fn exhausted(dir: &Path, policy: &Path) -> TestResult {
    let counter = state::read(&dir.join("check-budget.json"))?.ok_or("missing budget")?;
    assert_eq!(counter["limit"], counter["used"]);
    let exports = || fs::read_dir(dir.join("exports")).map(Iterator::count);
    let before = exports()?;
    environment_lock::atomic_json(
        policy,
        &json!({
            "schema_version":1,"checks":{"commands":[["/bin/sh","-c","exit 0"]],"timeout":30}
        }),
    )?;
    request(dir, "--policy", policy, b"check\n", false)?;
    assert_eq!(before, exports()?);
    assert_eq!(
        state::read(&dir.join("check-budget.json"))?,
        Some(counter.clone())
    );
    println!(
        "{}",
        json!({"used":counter["used"],"exhausted":"FAIL","extra_exports":0})
    );
    Ok(())
}

#[test]
#[ignore = "requires a synthetic provider, local Docker and OpenShell 0.1.10"]
fn live_online_source_and_bounded_offline_feedback() -> TestResult {
    online_source(Scenario::Feedback)
}

#[test]
#[ignore = "requires a synthetic provider, local Docker and the reviewed v2 appliance"]
fn paired_appliance_publication_gate() -> TestResult {
    online_source(Scenario::Paired)
}

#[test]
#[ignore = "requires a synthetic provider, local Docker and OpenShell 0.1.10"]
fn live_private_inputs_only_reach_offline_checks() -> TestResult {
    online_source(Scenario::Private)
}

#[test]
#[ignore = "requires a synthetic provider, systemd cgroups and local Docker OpenShell 0.1.10"]
fn live_temporal_private_check() -> TestResult {
    online_source(Scenario::Temporal)
}

fn temporal_checks(dir: &Path, backend: &Backend, name: &str, policy: &Path) -> TestResult {
    use ladyshell::publication_checks::isolation;
    let mut previous = backend.runtime_identity(name)?.ok_or("source")?;
    let mut successful = None;
    for pass in [true, false] {
        let script = if pass {
            "test -s export.c && grep -qx frozen sample"
        } else {
            "test -s export.c && exit 47"
        };
        environment_lock::atomic_json(
            policy,
            &json!({"schema_version":1,
            "checks":{"commands":[["/bin/sh","-c",script]],"timeout":5}}),
        )?;
        assert_eq!(ladyshell::check::request(dir, b"check\n"), b"SENT\n");
        let agent = state::SessionLock::acquire(dir, false)?;
        assert!(isolation::local(dir, policy, 24).is_err());
        drop(agent);
        let start = Instant::now();
        let result = isolation::local(dir, policy, 24)?;
        println!("temporal {result}");
        assert!(start.elapsed().as_secs() >= 24);
        assert_eq!(result["passed"], pass);
        assert_eq!(result["slot_ms"], 24000);
        let next = backend.runtime_identity(name)?.ok_or("source")?;
        assert_ne!(next["runtime_generation"], previous["runtime_generation"]);
        previous = next;
        let current = state::load(dir)?.ok_or("state")?;
        backend.verify_execution(&current)?;
        backend.call(&[
            "sandbox",
            "exec",
            "--no-login-shell",
            "--no-tty",
            name,
            "--",
            "/bin/sh",
            "-c",
            "cd /sandbox/workspace/project && test ! -e export.c && grep -qx frozen sample",
        ])?;
        let evidence = Path::new(state::text(&result, "evidence")?);
        let export = evidence.parent().ok_or("export")?;
        let config = state::read(policy)?.ok_or("checks")?;
        let refusal =
            ladyshell::publication_checks::verify(&current, dir, export, &config["checks"]);
        assert!(refusal.is_err_and(|e| e.to_string().contains("cannot fall back")));
        assert!(!export.join("project/export.c").try_exists()?);
        assert!(isolation::approve(dir, evidence, &"0".repeat(64)).is_err());
        let digest = ladyshell::files::hash(&fs::read(evidence)?);
        if pass {
            let original = state::read(evidence)?.ok_or("evidence")?;
            let altered = dir.join("altered.json");
            for pointer in [
                "/after/supervisor",
                "/ticket/job",
                "/inputs/export.c/sha256",
                "/receipt/cleanup_confirmed",
                "/receipt/verifier/runtime_generation",
                "/slot_ms",
                "/overrun",
            ] {
                let mut changed = original.clone();
                *changed.pointer_mut(pointer).ok_or("evidence field")? = Value::Null;
                environment_lock::atomic_json(&altered, &changed)?;
                let pin = ladyshell::files::hash(&fs::read(&altered)?);
                assert!(
                    isolation::approve(dir, &altered, &pin).is_err(),
                    "{pointer}"
                );
            }
            let review = isolation::approve(dir, evidence, &digest)?;
            assert_eq!(review, isolation::approve(dir, evidence, &digest)?);
            successful = Some((evidence.to_owned(), digest));
        } else {
            assert!(isolation::approve(dir, evidence, &digest).is_err());
            let (old, pin) = successful.as_ref().ok_or("earlier result")?;
            assert!(isolation::approve(dir, old, pin).is_err());
        }
        assert!(ladyshell::publication_checks::live(dir, policy).is_err());
    }
    // Consume the last request with a check that cannot finish on time.
    // The host may miss several slots while removing the offline workload.
    environment_lock::atomic_json(
        policy,
        &json!({"schema_version":1,
        "checks":{"commands":[["/bin/sleep","10"]],"timeout":5}}),
    )?;
    assert_eq!(ladyshell::check::request(dir, b"check\n"), b"SENT\n");
    let result = isolation::local(dir, policy, 5)?;
    println!("overrun {result}");
    let slot = result["slot_ms"].as_u64().ok_or("missing slot")?;
    assert!(slot >= 10000 && slot.is_multiple_of(5000));
    assert!(result["restart_ms"].as_u64().is_some_and(|ms| ms >= slot));
    assert_eq!(result["overrun"], true);
    assert_eq!(result["passed"], false);
    let evidence = Path::new(state::text(&result, "evidence")?);
    let pin = ladyshell::files::hash(&fs::read(evidence)?);
    assert!(isolation::approve(dir, evidence, &pin).is_err());
    let next = backend.runtime_identity(name)?.ok_or("source")?;
    assert_ne!(next["runtime_generation"], previous["runtime_generation"]);
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        let name = name.to_string_lossy();
        assert!(!name.starts_with("private-check-") && !name.starts_with("checked-source-"));
    }
    Ok(())
}

fn private_checks(
    dir: &Path,
    backend: &Backend,
    name: &str,
    policy: &Path,
    host: &Path,
) -> TestResult {
    let online = |command: &str| {
        backend.call(&[
            "sandbox",
            "exec",
            "--no-login-shell",
            "--no-tty",
            name,
            "--",
            "/bin/sh",
            "-c",
            command,
        ])
    };
    let absent = "test ! -e /sandbox/workspace/project/export.c";
    online(absent)?;
    let checks = json!({"commands":[["/bin/sh","-c","test -s export.c && grep -qx frozen sample"]],"timeout":30});
    environment_lock::atomic_json(policy, &json!({"schema_version":1,"checks":checks}))?;
    request(dir, "--policy", policy, b"check\n", true)?;
    if let Some(vm) = std::env::var_os("LADYSHELL_TEST_VM").filter(|p| !p.is_empty()) {
        request(dir, "--firecracker", Path::new(&vm), b"check\n", true)?;
    }
    online(absent)?;
    let pin = host.join("export.c");
    let original = fs::read(&pin)?;
    fs::write(&pin, b"changed")?;
    request(dir, "--policy", policy, b"check\n", false)?;
    fs::write(&pin, &original)?;
    for item in fs::read_dir(dir.join("exports"))? {
        let export = item?.path();
        assert!(!export.join("project/export.c").try_exists()?);
        assert!(!export.join("checks.json").try_exists()?);
        assert!(!export.join("check-vm.json").try_exists()?);
    }
    online("echo collision >/sandbox/workspace/project/export.c")?;
    request(dir, "--policy", policy, b"check\n", false)?;
    let mut current = state::load(dir)?.ok_or("state")?;
    let collision = fs::read_dir(dir.join("exports"))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.join("project/export.c").is_file())
        .ok_or("missing collision")?;
    current["last_sync"] = json!(collision);
    assert!(ladyshell::checkout::run(&current, dir, true).is_err());
    assert_eq!(fs::read(pin)?, original);
    assert!(!fs::read_dir(dir)?.any(|item| item.is_ok_and(|e| e
        .file_name()
        .to_string_lossy()
        .starts_with("private-check-"))));
    println!("private inputs verified offline, absent online and from exports, drift and collision refused");
    Ok(())
}

fn online_source(scenario: Scenario) -> TestResult {
    let image = std::env::var("LADYSHELL_TEST_IMAGE")?;
    let provider = std::env::var("LADYSHELL_TEST_PROVIDER")?;
    let owner = provider
        .strip_prefix("le-p-")
        .ok_or("expected a fixture provider")?;
    assert_eq!(owner.len(), 12);
    assert!(owner.bytes().all(|b| b.is_ascii_hexdigit()));
    let name = format!("ls-v-{owner}");
    let root = tempfile::tempdir()?;
    let backend = Backend::new(&json!({"gateway":"openshell","workspace":"default"}))?;
    let path = root.path().join("origin.json");
    fs::write(
        &path,
        serde_json::to_vec(&ladyshell::policy::inference_policy(BIN, &provider)?)?,
    )?;
    assert!(backend.sandbox_identity(&name)?.is_none());
    let created = backend.call(&[
        "sandbox",
        "create",
        "--name",
        &name,
        "--from",
        &image,
        "--policy",
        path.to_str().ok_or("path")?,
        "--no-auto-providers",
        "--provider",
        &provider,
        "--label",
        &format!("ladyshell.owner={owner}"),
        "--detach",
        "--",
        "/bin/sleep",
        "infinity",
    ]);
    let id = backend.sandbox_identity(&name)?;
    let result = match created {
        Ok(_) => std::panic::catch_unwind(|| {
            exercise(
                root.path(),
                &provider,
                &image,
                &name,
                owner,
                &backend,
                scenario,
            )
        }),
        Err(error) => Ok(Err(error.into())),
    };
    if let Some(obs) = backend.sandbox_identity(&name)? {
        assert_eq!(obs["labels"]["ladyshell.owner"], owner);
        assert_eq!(id.ok_or("source identity missing")?["id"], obs["id"]);
        backend.call(&["sandbox", "delete", &name])?;
        assert!(backend.sandbox_identity(&name)?.is_none());
    }
    result.unwrap_or_else(|e| std::panic::resume_unwind(e))
}

fn exercise_vm(dir: &Path, backend: &Backend, name: &str, vm: &Path) -> TestResult {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("qualification");
    let source = fs::read_to_string(fixtures.join("isolation/scale/aggregate.c"))?;
    let policy = dir.parent().ok_or("state parent")?.join("changed.json");
    let mut changed = state::read(vm)?.ok_or("missing manifest")?;
    changed["initrd"]["sha256"] = json!("f".repeat(64));
    fs::write(&policy, serde_json::to_vec(&changed)?)?;
    assert_eq!(ladyshell::check::request(dir, b"check\n"), b"SENT\n");
    assert!(ladyshell::check::pending(
        dir,
        ladyshell::check::Verifier::Firecracker {
            manifest: vm,
            sha256: &"0".repeat(64),
        }
    )
    .is_err());
    request(dir, "--firecracker", &policy, b"check\n", false)?;
    assert!(!dir.join("exports").exists());

    // Identical writes to stdout and stderr. Only the test status changes.
    let spoof = fs::read_to_string(fixtures.join("jailer/hostile.c"))?;
    let mut seen = std::collections::BTreeSet::new();
    for (case, candidate, pass) in [
        ("passing", source.to_owned(), true),
        (
            "failing",
            source.replace("(key / 32)", "((key + 1) / 32)"),
            false,
        ),
        ("forged-verdict", spoof.clone(), false),
        ("noisy-pass", spoof.replace("RESULT 41", "RESULT 42"), true),
        (
            "compiler-diagnostic",
            "#error PASS SECRET-DO-NOT-RETURN\n".into(),
            false,
        ),
    ] {
        // A synthetic online client emits the sole allowed request after it edits a file.
        let frame = backend.call(&[
            "sandbox",
            "exec",
            "--no-login-shell",
            "--no-tty",
            name,
            "--",
            "/bin/sh",
            "-c",
            r#"printf '%s' "$1" > /sandbox/workspace/project/export.c && echo check"#,
            "fixture",
            &candidate,
        ])?;
        assert_eq!(frame, b"check\n");
        let start = Instant::now();
        let verdict = request(dir, "--firecracker", vm, &frame, pass)?;
        let observed = backend.call(&[
            "sandbox",
            "exec",
            "--no-login-shell",
            "--no-tty",
            name,
            "--",
            "/bin/sh",
            "-c",
            r#"printf '%s' "$1""#,
            "fixture",
            std::str::from_utf8(&verdict)?,
        ])?;
        assert_eq!(observed, verdict);
        let mut found = 0;
        for entry in fs::read_dir(dir.join("exports"))? {
            let path = entry?.path();
            assert!(!path.join("checks.json").exists());
            let receipt = state::read(&path.join("check-vm.json"))?.ok_or("missing VM receipt")?;
            if !seen.insert(state::text(&receipt, "generation")?.to_owned()) {
                continue;
            }
            assert_eq!(receipt["cleanup_confirmed"], true, "{receipt}");
            assert_eq!(receipt["passed"], pass);
            assert_eq!(
                fs::read_to_string(path.join("project/export.c"))?,
                candidate
            );
            assert_eq!(
                receipt["snapshot_sha256"],
                ladyshell::publication_checks::export_digest(&path)?
            );
            found += 1;
        }
        assert_eq!(found, 1);
        assert!(fs::read_dir(dir)?
            .all(|e| e.is_ok_and(|f| !f.file_name().to_string_lossy().starts_with("check-vm-"))));
        println!(
            "{}",
            json!({"backend":"jailed-firecracker","case":case,"feedback_bytes":5,"elapsed_ms":start.elapsed().as_millis(),"passed":pass})
        );
    }
    Ok(())
}

fn validate_pruning(dir: &Path, current: &Value, export: &Path) -> TestResult {
    use ladybom::deps::declarations::{IdentifiedRoot, NodeRef, Root};
    use ladyshell::deps::prune_validation::{self, ValidationPlan};
    let root = Root {
        manifest: "sample".into(),
        native: None,
        to: NodeRef {
            graph: "fixture".into(),
            purl: "pkg:npm/example@1".into(),
        },
        kind: "fixture".into(),
        condition: Value::Null,
    };
    let plan = ValidationPlan {
        schema_version: 1,
        before_graph_sha256: "1".repeat(64),
        after_graph_sha256: "2".repeat(64),
        request_sha256: "3".repeat(64),
        exclusions: vec![],
        removed_declarations: vec![IdentifiedRoot {
            id: ladyshell::files::hash(&serde_json::to_vec(&root)?),
            root,
        }],
        expected: ladyshell::snapshot::inventory(&export.join("project"))?,
    };
    let result = prune_validation::run(dir, &plan)?;
    assert!(result.passed);
    assert_ne!(result.sandbox_id, current["sandbox_id"]);
    assert_ne!(result.policy_hash, current["policy_hash"]);
    assert_eq!(result.checks.len(), 1);
    assert!(result.checks[0].diagnostic.is_none());
    assert!(result.checks[0].stdout_sha256.is_none());
    Ok(())
}

/// Two independent jobs must cover the same bytes. Even a clean, passing
/// OpenShell job cannot stand in for a failed or missing appliance.
fn paired_checks(
    dir: &Path,
    backend: &Backend,
    name: &str,
    vm: &Path,
    policy: &Path,
) -> TestResult {
    use ladyshell::publication_checks::revalidate;
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("qualification");
    let source = fs::read_to_string(fixtures.join("isolation/scale/aggregate.c"))?;
    let pin = ladyshell::files::hash(&fs::read(vm)?);
    let commands = json!([[
        "/bin/sh",
        "-c",
        "grep -qx frozen sample && test -s export.c"
    ]]);
    let checks = json!({"commands":commands,"timeout":90,"appliance":{"manifest":vm,"sha256":pin}});
    fs::write(
        policy,
        serde_json::to_vec(&json!({"schema_version":1,"checks":checks}))?,
    )?;
    let mut previous = std::collections::BTreeSet::new();
    for pass in [false, true] {
        let candidate = if pass {
            source.clone()
        } else {
            source.replace("(key / 32)", "((key + 1) / 32)")
        };
        let long = "z".repeat(180);
        let frame = backend.call(&[
            "sandbox",
            "exec",
            "--no-login-shell",
            "--no-tty",
            name,
            "--",
            "/bin/sh",
            "-ec",
            r#"cd /sandbox/workspace/project
               printf '%s' "$1" > export.c
               /bin/busybox yes x | /bin/busybox head -c 2097152 > "$2"
               echo check"#,
            "fixture",
            &candidate,
            &long,
        ])?;
        let reply = request(dir, "--policy", policy, &frame, pass)?;
        let mut matched = 0;
        for entry in fs::read_dir(dir.join("exports"))? {
            let path = entry?.path();
            let Some(receipt) = state::read(&path.join("checks.json"))? else {
                continue;
            };
            if receipt["commands"] != commands || !previous.insert(path.clone()) {
                continue;
            }
            matched += 1;
            assert_eq!(receipt["cleanup_confirmed"], true, "{receipt}");
            assert_eq!(receipt["results"][0]["exit_code"], 0, "{receipt}");
            assert_eq!(receipt["passed"], pass, "{receipt}");
            assert_eq!(
                fs::metadata(path.join("project").join(&long))?.len(),
                2 * 1024 * 1024
            );
            let records = fs::read_dir(&path)?.collect::<std::io::Result<Vec<_>>>()?;
            let proof = records
                .iter()
                .find(|f| f.file_name().to_string_lossy().starts_with("checks-vm-"))
                .ok_or("missing paired evidence")?
                .path();
            let observed = state::read(&proof)?.ok_or("missing VM record")?;
            assert_eq!(observed["passed"], pass);
            assert_eq!(observed["cleanup_confirmed"], true);
            assert_eq!(observed["snapshot_sha256"], receipt["snapshot_sha256"]);
            assert_eq!(revalidate(&path, &checks).is_ok(), pass);
            if pass {
                let mut changed = checks.clone();
                changed["appliance"]["sha256"] = json!("f".repeat(64));
                assert!(revalidate(&path, &changed).is_err());
                assert!(revalidate(&path, &json!({"commands":commands,"timeout":90})).is_err());
                let original = fs::read(&proof)?;
                fs::write(&proof, b"{}")?;
                assert!(revalidate(&path, &checks).is_err());
                fs::write(&proof, original)?;
                revalidate(&path, &checks)?;
            }
        }
        assert_eq!(matched, 1);
        println!(
            "{}",
            json!({"backend":"paired","archive_input_bytes":2097152,"path_bytes":long.len(),"feedback_bytes":reply.len(),"passed":pass})
        );
    }
    Ok(())
}
