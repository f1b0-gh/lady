use super::{
    docker::Group, ensure, files, host, invalid, json, plan, state, Isolation, Path, Result,
    Submission, Value,
};
use crate::{
    continuous::native,
    publication_checks::{self as checks, Driver, Limits, Native, Selection},
    publication_policy::Policy,
    snapshot,
};
use std::time::{Duration, Instant};

// Keep a minimum quiet interval even when teardown finishes near a slot.
// This is scheduling slack, not a bound on residual hardware state.
pub(super) const QUIET: Duration = Duration::from_millis(40);

/// A zero exit or nonzero exit is a normal outcome. A missing teardown
/// observation must leave the source fenced in either case.
struct Window {
    native: Native,
    deadline: Instant,
    group: Option<Group>,
}

impl Window {
    fn remaining(&self) -> Result<()> {
        ensure!(
            Instant::now() < self.deadline,
            "Verification window expired"
        );
        Ok(())
    }
}

impl Driver for Window {
    fn create(&mut self, current: &Value, directory: &Path) -> Result<Value> {
        self.remaining()?;
        let identity = self.native.create(current, directory)?;
        self.group = Some(Group::observe(&identity, &self.native.verified()?)?);
        Ok(identity)
    }

    fn install(&mut self, source: &Path) -> Result<()> {
        self.remaining()?;
        self.native.install(source)
    }

    fn inventory(&mut self) -> Result<snapshot::Inventory> {
        self.remaining()?;
        self.native.inventory()
    }

    fn check(&mut self, args: &[String], timeout: u32) -> Result<Vec<u8>> {
        self.remaining()?;
        self.native.check(args, timeout)
    }

    fn delete(&mut self) -> Result<()> {
        self.native.delete()?;
        if self.native.launched {
            self.group
                .as_ref()
                .ok_or_else(|| invalid("Verifier observation lost".into()))?
                .absent(false)?;
        }
        Ok(())
    }
}

fn run_window(
    source: &Submission,
    frozen: &super::Capture,
    selection: &Selection,
    deadline: Instant,
) -> Result<Value> {
    let directory = &source.lock.directory;
    let _verification = state::StateLock::acquire(&directory.join("verification"))?;
    checks::cleanup_pending(directory, &mut checks::NativeCleanup)?;
    checks::private::with_inputs(directory, &source.current, &frozen.export, |merged| {
        let mut native = Native::new(&source.current, directory, selection)?;
        native.limits = Some(Limits {
            deadline,
            output_bytes: 4 * 1024 * 1024,
        });
        let mut driver = Window {
            native,
            deadline,
            group: None,
        };
        let outcome =
            checks::verify_selected(&source.current, directory, merged, selection, &mut driver);
        let receipt = state::read(&merged.join("checks.json"))?
            .ok_or_else(|| invalid("Missing verifier cleanup evidence".into()))?;
        ensure!(
            receipt["cleanup_confirmed"] == true,
            "Unconfirmed verifier removal"
        );
        if let Ok(passed) = outcome {
            ensure!(receipt == passed, "Verifier receipt changed");
            checks::validate_receipt(merged, selection, &receipt, &checks::export_digest(merged)?)?;
        } else {
            ensure!(receipt["passed"] == false, "Uncertain verifier result");
        }
        Ok(receipt)
    })
}

fn restart_slot(window: Duration, elapsed: Duration) -> Result<Duration> {
    let period = window.as_nanos();
    ensure!(period > 0, "Empty verification window");
    let slots = u32::try_from(elapsed.as_nanos().div_ceil(period).max(1))
        .map_err(|_| invalid("Restart slot out of range".into()))?;
    window
        .checked_mul(slots)
        .ok_or_else(|| invalid("Restart delay out of range".into()))
}

fn stopped(source: &Submission, frozen: &super::Capture, group: &Group) -> Result<()> {
    source.lock.verify_directory()?;
    let item = frozen
        .backend
        .runtime_identity(state::text(&source.current, "sandbox_name")?)?
        .ok_or_else(|| invalid("Stopped source missing".into()))?;
    ensure!(
        item["id"] == source.current["sandbox_id"]
            && item["labels"] == frozen.before["labels"]
            && item["phase"] == "Stopped"
            && item["runtime_generation"] == frozen.before["runtime_generation"],
        "Source did not remain stopped"
    );
    group.absent(true)
}

/// Run one queued check on the qualified local Docker gateway. Only the
/// trusted host sees the report. The online workspace retains public files.
pub fn local(directory: &Path, policy_path: &Path, window_seconds: u32) -> Result<Value> {
    use host::Driver as _;
    ensure!(
        (1..=86400).contains(&window_seconds),
        "Invalid restart period"
    );
    let source = Submission::open(directory)?;
    let current = &source.current;
    let project = Path::new(state::text(&current["desired_inputs"], "project")?);
    ensure!(project.is_absolute(), "Expected absolute project path");
    let policy = Policy::load_checks(policy_path, &project.canonicalize()?)?;
    let config = policy
        .checks
        .as_ref()
        .ok_or_else(|| invalid("Missing checks".into()))?;
    let selection = Selection::parse(config)?;
    ensure!(
        selection.plan.is_none()
            && selection.appliance.is_none()
            && selection.policy.timeout <= window_seconds,
        "Local temporal isolation requires bounded native OpenShell checks"
    );
    let (frozen, ticket) = source.freeze(
        Isolation::Temporal { window_seconds },
        selection.digest()?,
        plan::digest(&source.review.files)?,
        state::text(current, "image_id")?.into(),
    )?;
    let before = Group::observe(current, &frozen.before)?;
    let verify_export = || -> Result<()> {
        ensure!(
            checks::export_digest(&frozen.export)? == ticket.snapshot_sha256,
            "Frozen edits changed"
        );
        policy.verify_inputs()
    };
    verify_export()?;
    frozen.validate(&source.lock, current)?;
    source.bind(&frozen, &ticket, "stopping", &Value::Null)?;
    native::Native.stop(current)?;
    stopped(&source, &frozen, &before)?;
    let start = Instant::now();
    let window = Duration::from_secs(window_seconds.into());
    let receipt = run_window(&source, &frozen, &selection, start + (window - QUIET))?;
    verify_export()?;
    stopped(&source, &frozen, &before)?;
    let elapsed = start.elapsed();
    let slot = restart_slot(window, elapsed + QUIET)?;
    let overrun = slot > window;
    std::thread::sleep(slot.saturating_sub(start.elapsed()));
    stopped(&source, &frozen, &before)?;
    let restart = start.elapsed();
    native::Native.start(current)?;
    let observed = frozen.backend.verify_execution(current)?;
    crate::run::verify_provider(&frozen.backend, current)?;
    let after = Group::observe(current, &observed)?;
    before.restarted(&after, state::text(current, "sandbox_id")?)?;
    let generation = state::text(&observed, "runtime_generation")?;
    ensure!(
        frozen.before["runtime_generation"] != generation
            && frozen.backend.verify_execution(current)? == observed,
        "Online generation changed unexpectedly"
    );
    let (expected, _) = checks::verified_inventory(&frozen.export)?;
    ensure!(
        native::Native.inventory(current)? == expected,
        "Public workspace changed during restart"
    );
    verify_export()?;
    let report = json!({
        "schema_version":1,"ticket":ticket,"inputs":source.review.files,"inputs_sha256":ticket.inputs_sha256,
        "checks":config,"receipt":receipt,"stopped":true,"cleanup_confirmed":true,
        "before":before,"after":after,"generation":generation,"window_seconds":window_seconds,
        "elapsed_ms":elapsed.as_millis(),"restart_ms":restart.as_millis(),"slot_ms":slot.as_millis(),
        "quiet_ms":QUIET.as_millis(),"overrun":overrun,"passed":receipt["passed"]==true && !overrun
    });
    let path = frozen.export.join("isolation.json");
    files::publish_json(&path, &report, false)?;
    source.bind(&frozen, &ticket, "ready", &json!(generation))?;
    Ok(
        json!({"evidence":path,"passed":report["passed"],"overrun":report["overrun"],
        "restart_ms":report["restart_ms"],"slot_ms":report["slot_ms"]}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn early_results_share_a_slot_and_overruns_wait() -> Result<()> {
        let window = Duration::from_secs(10);
        for (elapsed, expected) in [
            (0, 10),
            (1, 10),
            (9999, 10),
            (10000, 10),
            (10001, 20),
            (20001, 30),
        ] {
            assert_eq!(
                restart_slot(window, Duration::from_millis(elapsed))?,
                Duration::from_secs(expected)
            );
        }
        assert!(restart_slot(Duration::ZERO, Duration::ZERO).is_err());
        Ok(())
    }
}
