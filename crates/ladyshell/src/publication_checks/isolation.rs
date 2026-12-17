//! Host-only submission, capture and review. A submission never opens a
//! verifier queue, waits for a slot, or reads a receipt.
mod dedicated;
mod docker;
mod temporal;

pub(super) use dedicated::verify_placement;
pub use dedicated::{dispatch, verify};
pub use temporal::local;

use super::{capture, export_digest, invalid, Capture};
use crate::{
    continuous::{host, model::digest},
    environment_lock::atomic_json,
    error::{ensure, Result},
    files, plan, policy,
    state::{self, SessionLock, StateLock},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{io::Read, path::Path};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
enum Isolation {
    Temporal { window_seconds: u32 },
    Dedicated { placement: dedicated::Placement },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Ticket {
    schema_version: u8,
    job: String,
    source_sha256: String,
    snapshot_sha256: String,
    policy_sha256: String,
    inputs_sha256: String,
    image_id: String,
    isolation: Isolation,
}

impl Ticket {
    fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1
                && [
                    &self.job,
                    &self.source_sha256,
                    &self.snapshot_sha256,
                    &self.policy_sha256,
                    &self.inputs_sha256,
                ]
                .iter()
                .all(|value| digest(value))
                && self.image_id.strip_prefix("sha256:").is_some_and(digest),
            "Malformed verifier ticket"
        );
        Ok(())
    }
}

struct Submission {
    lock: StateLock,
    _lease: SessionLock,
    current: Value,
    review: crate::config::Inference,
}

impl Submission {
    fn open(directory: &Path) -> Result<Self> {
        let lock = StateLock::acquire_existing(directory)?;
        let lease = SessionLock::acquire(&lock.directory, true)?;
        host::execution_directory(&lock.directory)?;
        crate::run::ensure_no_pending(&lock.directory)?;
        crate::publication_recovery::ensure_available(&lock.directory)?;
        let current = load(&lock.directory)?;
        let review = policy::inference_workspace(&current)?;
        ensure!(
            current.get("continuous").is_none()
                && current.get("storage").is_none()
                && current.get("retained").is_none_or(|v| v == &json!([]))
                && state::read(&lock.directory.join("operation.json"))?
                    .is_none_or(|op| op["phase"] == "complete"),
            "Isolation requires a single native source without retained or pending workloads"
        );
        Ok(Self {
            lock,
            _lease: lease,
            current,
            review,
        })
    }

    fn freeze(
        &self,
        isolation: Isolation,
        checks: String,
        inputs: String,
        image_id: String,
    ) -> Result<(Capture, Ticket)> {
        if let Some(previous) = self.current.get("isolation") {
            let ticket: Ticket = serde_json::from_value(previous["ticket"].clone())?;
            ensure!(
                std::mem::discriminant(&ticket.isolation) == std::mem::discriminant(&isolation),
                "Provision a separate source to change isolation modes"
            );
        }
        crate::check::claim(&self.lock, &self.current, self.review.check_requests)?;
        let frozen = capture(&self.lock, &self.current)?;
        let mut entropy = [0; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
        let ticket = Ticket {
            schema_version: 1,
            job: files::hash(&entropy),
            source_sha256: source_binding(&self.current, &frozen.before)?,
            snapshot_sha256: export_digest(&frozen.export)?,
            policy_sha256: checks,
            inputs_sha256: inputs,
            image_id,
            isolation,
        };
        ticket.validate()?;
        frozen.validate(&self.lock, &self.current)?;
        Ok((frozen, ticket))
    }

    fn bind(
        &self,
        frozen: &Capture,
        ticket: &Ticket,
        phase: &str,
        generation: &Value,
    ) -> Result<()> {
        self.lock.verify_directory()?;
        let mut next = self.current.clone();
        next["isolation"] = json!({
            "phase":phase, "ticket":ticket, "export":frozen.export,
            "source":frozen.before, "generation":generation,
        });
        atomic_json(&self.lock.directory.join("state.json"), &next)
    }
}

fn source_binding(current: &Value, before: &Value) -> Result<String> {
    plan::digest(&json!({
        "sandbox":current["sandbox_id"], "owner":current["owner"], "context":current["context"],
        "desired":current["desired_hash"], "image":current["image_id"], "observed":before,
    }))
}

fn load(directory: &Path) -> Result<Value> {
    state::load(directory)?.ok_or_else(|| invalid("Missing source state".into()))
}

fn check_evidence(current: &Value, export: &Path, evidence: &Value) -> Result<()> {
    let binding = &current["isolation"];
    let ticket: Ticket = serde_json::from_value(binding["ticket"].clone())?;
    ticket.validate()?;
    ensure!(
        binding["phase"] == "ready"
            && Path::new(state::text(binding, "export")?) == export
            && ticket.source_sha256 == source_binding(current, &binding["source"])?
            && ticket.snapshot_sha256 == export_digest(export)?
            && evidence["schema_version"] == 1
            && evidence["ticket"] == binding["ticket"]
            && evidence["cleanup_confirmed"] == true
            && evidence["passed"] == true,
        "Stale or unsuccessful isolated verification"
    );
    let receipt = &evidence["receipt"];
    let identity = &receipt["verifier"];
    let selected = super::Selection::parse(&evidence["checks"])?;
    selected.native()?;
    ensure!(
        selected.digest()? == ticket.policy_sha256
            && identity["sandbox_id"] != current["sandbox_id"]
            && digest(state::text(receipt, "snapshot_sha256")?)
            && evidence["inputs_sha256"] == ticket.inputs_sha256,
        "Isolated verifier inputs changed"
    );
    let pins: crate::sources::Snapshot = serde_json::from_value(evidence["inputs"].clone())?;
    ensure!(
        plan::digest(&pins)? == ticket.inputs_sha256,
        "Private inventory changed"
    );
    let mut combined = pins;
    for (name, entry) in super::verified_inventory(export)?.0 {
        let record = crate::sources::FileRecord {
            sha256: entry.sha256,
            executable: entry.executable,
        };
        ensure!(
            combined.insert(name, record).is_none(),
            "Private input collision"
        );
    }
    super::validate_receipt(export, &selected, receipt, &plan::digest(&json!(combined))?)?;
    match ticket.isolation {
        Isolation::Temporal { window_seconds } => {
            let before: docker::Group = serde_json::from_value(evidence["before"].clone())?;
            let after: docker::Group = serde_json::from_value(evidence["after"].clone())?;
            before.restarted(&after, state::text(current, "sandbox_id")?)?;
            let slot_ms = u64::from(window_seconds) * 1000;
            ensure!(
                selected.plan.is_none()
                    && identity["image_id"] == ticket.image_id
                    && selected.appliance.is_none()
                    && evidence["stopped"] == true
                    && evidence["window_seconds"] == window_seconds
                    && evidence["quiet_ms"] == json!(temporal::QUIET.as_millis())
                    && evidence["slot_ms"] == slot_ms
                    && evidence["restart_ms"]
                        .as_u64()
                        .is_some_and(|delay| delay >= slot_ms)
                    && evidence["elapsed_ms"]
                        .as_u64()
                        .is_some_and(|time| u128::from(time) + temporal::QUIET.as_millis()
                            <= u128::from(slot_ms))
                    && evidence["generation"] == binding["generation"]
                    && evidence["generation"] != binding["source"]["runtime_generation"]
                    && evidence["overrun"] == false,
                "Missing temporal isolation evidence"
            );
        }
        Isolation::Dedicated { placement } => {
            ensure!(
                selected.plan.is_some()
                    && evidence["placement"] == json!(placement)
                    && evidence["verified_image_id"] == ticket.image_id
                    && if evidence["archive"].is_null() {
                        identity["image_id"] == ticket.image_id
                    } else {
                        Path::new(state::text(evidence, "archive")?).is_absolute()
                            && identity["image_id"] == evidence["archive"]
                    },
                "Dedicated Firecracker evidence required"
            );
        }
    }
    Ok(())
}

/// The operator obtains the digest through a trusted host channel after
/// reviewing the evidence. Never take it from a job, agent or report field.
pub fn approve(directory: &Path, evidence: &Path, sha256: &str) -> Result<Value> {
    let lock = StateLock::acquire_existing(directory)?;
    let _lease = SessionLock::acquire(&lock.directory, true)?;
    let mut current = load(&lock.directory)?;
    policy::inference_workspace(&current)?;
    let bytes = files::read_limited(evidence, 16 * 1024 * 1024)?;
    ensure!(
        files::hash(&bytes) == sha256,
        "Evidence differs from the reviewed digest"
    );
    let reviewed = crate::json::parse(&bytes)?;
    let export = Path::new(state::text(&current["isolation"], "export")?);
    check_evidence(&current, export, &reviewed)?;
    let target = export.join("isolated-review.json");
    if let Some(record) = state::read(&target)? {
        ensure!(
            record == reviewed,
            "Existing review belongs to different evidence"
        );
    } else {
        files::publish_json(&target, &reviewed, false)?;
    }
    lock.verify_directory()?;
    current["isolation"]["review"] =
        json!({"file_sha256":sha256,"record_sha256":plan::digest(&reviewed)?});
    atomic_json(&lock.directory.join("state.json"), &current)?;
    Ok(current["isolation"]["review"].clone())
}

pub(crate) fn require_review(current: &Value, export: &Path) -> Result<()> {
    let Some(binding) = current.get("isolation") else {
        return Ok(());
    };
    let approved = state::text(&binding["review"], "record_sha256")?;
    let evidence = state::read(&export.join("isolated-review.json"))?
        .ok_or_else(|| invalid("Missing reviewed isolation evidence".into()))?;
    ensure!(
        plan::digest(&evidence)? == approved,
        "Isolated review evidence changed"
    );
    check_evidence(current, export, &evidence)
}

pub(crate) fn recheck(directory: &Path, publication: &Value) -> Result<()> {
    let current = state::load(directory)?;
    let expected = current
        .as_ref()
        .and_then(|v| v.get("isolation"))
        .map(plan::digest)
        .transpose()?;
    ensure!(
        publication["isolation_sha256"] == json!(expected),
        "Isolation approval changed during publication"
    );
    if let Some(current) = current {
        require_review(&current, Path::new(state::text(publication, "export")?))?;
    }
    Ok(())
}

/// Compute pins locally during host provisioning. Measurements by
/// themselves grant no permission to launch a verifier.
pub fn pins(policy_path: &Path, private: &Path) -> Result<Value> {
    let private = files::absolute(private)?;
    let policy = crate::publication_policy::Policy::load_checks(policy_path, &private)?;
    let config = policy
        .checks
        .as_ref()
        .ok_or_else(|| invalid("Missing worker checks".into()))?;
    let selection = super::Selection::parse(config)?;
    selection.native()?;
    ensure!(
        selection.plan.is_some(),
        "Dedicated jobs require OpenShell Firecracker"
    );
    let records = super::records(&crate::snapshot::inventory(&private)?);
    let inputs: crate::sources::Snapshot = serde_json::from_value(records)?;
    ensure!(!inputs.is_empty(), "Empty private input set");
    Ok(json!({"policy_sha256":selection.digest()?,"inputs_sha256":plan::digest(&inputs)?}))
}
