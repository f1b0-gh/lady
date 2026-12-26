//! Host-selected checks. Inference-only missions never run checks in the source sandbox.
mod budget;
pub(crate) mod firecracker;
use crate::{
    config::{sandbox_mode, SandboxMode},
    error::{ensure, Error, Result},
    interactive::terminal_status,
    openshell::{Backend, SANDBOX_ENV},
    publication_checks,
    state::{self, SessionLock, StateLock},
};
pub(crate) use budget::claim;
pub(crate) use budget::provision;
use serde_json::{json, Value};
use std::{path::Path, process::Stdio};

pub fn run(directory: &Path) -> Result<i32> {
    let lock = StateLock::acquire(directory)?;
    crate::continuous::host::execution_directory(&lock.directory)?;
    let current = state::load(&lock.directory)?.ok_or_else(|| {
        invalid("State is missing; apply an environment before running check".into())
    })?;
    let _lease = SessionLock::acquire(&lock.directory, crate::run::inference_only(&current))?;
    crate::continuous::native::admit(&current)?;
    let config = &current["desired_inputs"]["evaluated"]["config"];
    let checks: Vec<Vec<String>> =
        serde_json::from_value(config["checks"].clone()).map_err(|_| {
            invalid("Resolved checks are missing or invalid; reconcile with plan/apply".into())
        })?;
    ensure!(!checks.is_empty(), "No checks declared for this mission");
    // Validate the entire sequence before executing even its first command.
    for command in &checks {
        ensure!(
            !command.is_empty()
                && command
                    .iter()
                    .all(|arg| !arg.is_empty() && !arg.contains('\0')),
            "Each check requires a list of nonempty arguments"
        );
    }
    if sandbox_mode(config)? == SandboxMode::InferenceOnly {
        let policy = json!({"commands":checks, "timeout":300});
        native(&lock, &current, &policy, || Ok(())).map_err(|source| {
            Error::OfflineVerification {
                source: Box::new(source),
            }
        })?;
        return Ok(0);
    }
    let backend = Backend::new(&current["context"])?;
    let name = state::text(&current, "sandbox_name")?;
    // A shared session lease prevents apply/destroy while allowing sync to capture.
    drop(lock);
    for args in checks {
        backend.verify_execution(&current)?;
        crate::run::verify_provider(&backend, &current)?;
        let mut command = backend.command();
        command.args([
            "sandbox",
            "exec",
            "--no-tty",
            "--no-login-shell",
            "--workdir",
            "/sandbox/workspace/project",
            "--timeout",
            "300",
        ]);
        for variable in SANDBOX_ENV {
            command.args(["--env", variable]);
        }
        command
            .args([name, "--"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        let status = terminal_status(&mut command)?;
        if status != 0 {
            return Ok(status);
        }
    }
    Ok(0)
}

fn invalid(message: String) -> Error {
    Error::InvalidInput { message }
}

/// Only the trusted host chooses a backend and a policy. Never derive either
/// path, a command, or the state directory from an agent message.
pub enum Verifier<'a> {
    OpenShell(&'a Path),
    Firecracker { manifest: &'a Path, sha256: &'a str },
}

/// Submit one signal. The reply acknowledges storage only. No verifier
/// selection, host policy, private input or execution result enters this path.
pub fn request(directory: &Path, message: &[u8]) -> &'static [u8; 5] {
    if message == b"check\n" && state::StateLock::with_inbox(directory, submit).is_ok() {
        b"SENT\n"
    } else {
        b"FAIL\n"
    }
}

fn submit(lock: &StateLock) -> Result<()> {
    let source = || state::inbox_state(&lock.directory);
    let current = source()?;
    let review = crate::policy::inference_workspace(&current)?;
    budget::reserve(lock, &current, review.check_requests)?;
    let after = source()?;
    ensure!(
        ["owner", "sandbox_id", "build_dir", "desired_hash"]
            .iter()
            .all(|key| current[*key] == after[*key]),
        "Source changed during submission"
    );
    Ok(())
}

/// Host-only. Run one queued check on the current edits after the interactive
/// session has ended. The host must keep both completion and timing private.
pub fn pending(directory: &Path, verifier: Verifier<'_>) -> Result<()> {
    let lock = StateLock::acquire_existing(directory)?;
    crate::continuous::host::execution_directory(&lock.directory)?;
    let _lease = SessionLock::acquire(&lock.directory, true)?;
    let current = state::load(&lock.directory)?.ok_or_else(|| invalid("Missing state".into()))?;
    let desired = &current["desired_inputs"];
    let review = crate::policy::inference_workspace(&current)?;
    ensure!(
        current.get("isolation").is_none(),
        "Use the isolated verifier for this workspace"
    );
    budget::claim(&lock, &current, review.check_requests)?;
    let project = std::fs::canonicalize(state::text(desired, "project")?)?;
    match verifier {
        Verifier::OpenShell(path) => {
            let policy = crate::publication_policy::Policy::load_checks(path, &project)?;
            let checks = policy
                .checks
                .as_ref()
                .ok_or_else(|| invalid("Host checks required".into()))?;
            native(&lock, &current, checks, || policy.verify_inputs())
        }
        Verifier::Firecracker { manifest, sha256 } => {
            firecracker::run(&lock, &current, manifest, sha256, &project)
        }
    }
}

fn native(
    lock: &StateLock,
    current: &Value,
    policy: &Value,
    validate: impl Fn() -> Result<()>,
) -> Result<()> {
    publication_checks::Selection::parse(policy)?.native()?;
    publication_checks::with_live_export(lock, current, |export| {
        validate()?;
        publication_checks::verify(current, &lock.directory, export, policy)?;
        validate()?;
        publication_checks::revalidate(export, policy)
    })
}
