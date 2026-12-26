//! Two independent host processes. The scheduler, not the agent, provisions
//! the placement lease and transports a sealed public job between them.
use super::{
    digest, ensure, files, invalid, json, plan, policy, state, Isolation, Path, Result, StateLock,
    Submission, Ticket, Value,
};
use crate::{publication_checks as checks, snapshot, sources};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt},
    path::PathBuf,
};

const ROOT: &str = "/run/ladyshell";
const MAX_PENDING: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Placement {
    lease: String,
    source_host: String,
    verifier_host: String,
    starts_ms: u64,
    verify_ms: u64,
    expires_ms: u64,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Grant {
    schema_version: u8,
    boot_id: String,
    physical_host: String,
    exclusive_verifier: bool,
    placement: Placement,
    image_id: String,
    archive: Option<PathBuf>,
    policy_sha256: String,
    inputs_sha256: String,
}

impl Grant {
    // The local VM driver also accepts an image archive. Only the scheduler
    // on the verifier may select its path. No path crosses in the ticket.
    fn image(&self) -> Result<Value> {
        let Some(path) = &self.archive else {
            return Ok(json!(self.image_id));
        };
        ensure!(
            path.is_absolute() && path.canonicalize()? == *path,
            "Expected canonical host image archive"
        );
        let mut archive = files::open_regular(path)?.take(8 * 1024 * 1024 * 1024 + 1);
        let mut hash = Sha256::new();
        let size = std::io::copy(&mut archive, &mut hash)?;
        ensure!(
            size > 0
                && archive.limit() > 0
                && format!("sha256:{:x}", hash.finalize()) == self.image_id,
            "Worker image archive changed"
        );
        Ok(json!(path))
    }

    fn validate(&self, verifier: bool, boot: &str, now: u128) -> Result<()> {
        let p = &self.placement;
        let local = if verifier {
            &p.verifier_host
        } else {
            &p.source_host
        };
        ensure!(
            self.schema_version == 1
                && self.exclusive_verifier
                && self.boot_id == boot
                && !boot.is_empty()
                && digest(&p.lease)
                && digest(&p.source_host)
                && digest(&p.verifier_host)
                && p.source_host != p.verifier_host
                && *local == self.physical_host
                && p.starts_ms < p.verify_ms
                && p.verify_ms < p.expires_ms
                && p.expires_ms - p.starts_ms <= 86_400_000
                && (u128::from(p.starts_ms)..u128::from(p.expires_ms)).contains(&now)
                && verifier == (now >= u128::from(p.verify_ms))
                && digest(&self.policy_sha256)
                && digest(&self.inputs_sha256)
                && self.image_id.strip_prefix("sha256:").is_some_and(digest),
            "Unverified, co-located or expired physical placement"
        );
        Ok(())
    }

    fn load(verifier: bool) -> Result<Self> {
        // Only a scheduler with physical inventory can distinguish guests
        // sharing a machine. Never infer placement from VM IDs or addresses.
        let root = Path::new(ROOT);
        let file = files::open_regular(&root.join("placement.json"))?;
        for meta in [files::open_directory(root)?.metadata()?, file.metadata()?] {
            ensure!(
                meta.uid() == 0 && meta.mode() & 0o022 == 0,
                "Untrusted scheduler lease"
            );
        }
        let bytes = files::read_file(file, 8192)?;
        let grant: Self = serde_json::from_value(crate::json::parse(&bytes)?)?;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
        grant.validate(verifier, boot.trim(), policy::observation_time()?)?;
        Ok(grant)
    }

    fn isolation(&self) -> Isolation {
        Isolation::Dedicated {
            placement: self.placement.clone(),
        }
    }

    fn admit(&self, ticket: &Ticket) -> Result<()> {
        ticket.validate()?;
        ensure!(
            ticket.isolation == self.isolation()
                && ticket.policy_sha256 == self.policy_sha256
                && ticket.inputs_sha256 == self.inputs_sha256
                && ticket.image_id == self.image_id,
            "Job does not match the verifier reservation"
        );
        Ok(())
    }
}

pub(in crate::publication_checks) fn verify_placement(expected: &str) -> Result<()> {
    ensure!(
        plan::digest(&Grant::load(true)?)? == expected,
        "Dedicated host lease changed"
    );
    Ok(())
}

fn stage(
    export: &Path,
    outbox: &Path,
    ticket: &Ticket,
    validate: impl FnOnce() -> Result<()>,
) -> Result<Value> {
    let queue = files::open_directory(outbox)?;
    queue.try_lock().map_err(std::io::Error::from)?;
    ensure!(
        queue.metadata()?.mode() & 0o077 == 0
            && fs::read_dir(outbox)?.take(MAX_PENDING).count() < MAX_PENDING,
        "Outbox unavailable"
    );
    let target = outbox.join(&ticket.job);
    ensure!(!target.try_exists()?, "Duplicate job");
    let tmp = tempfile::Builder::new()
        .prefix(".staging-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(outbox)?;
    let project = tmp.path().join("project");
    fs::create_dir(&project)?;
    let (inventory, expected) = checks::verified_inventory(export)?;
    ensure!(
        expected == ticket.snapshot_sha256,
        "Export changed before dispatch"
    );
    for (name, entry) in &inventory {
        let (actual, bytes) = snapshot::local_bytes(&export.join("project"), name)?;
        ensure!(actual == *entry, "Edit changed during dispatch");
        crate::image::write_source(&project, name, &bytes, entry.executable)?;
    }
    let path = tmp.path().join("ticket.json");
    files::publish_json(&path, ticket, false)?;
    let pin = files::hash(&files::read_limited(&path, 8192)?);
    ensure!(
        snapshot::inventory(&project)? == inventory,
        "Staged public edits changed"
    );
    crate::continuous::worker::sync_tree(tmp.path())?;
    validate()?;
    fs::rename(tmp.path(), &target)?;
    queue.sync_all()?;
    Ok(json!({"job":target,"ticket_sha256":pin}))
}

/// Stage public edits in a local, private outbox. The host transfers only
/// complete job directories, on its own schedule and authenticated channel.
pub fn dispatch(directory: &Path, outbox: &Path) -> Result<Value> {
    let grant = Grant::load(false)?;
    let source = Submission::open(directory)?;
    let project =
        Path::new(state::text(&source.current["desired_inputs"], "project")?).canonicalize()?;
    let outbox = files::absolute(outbox)?;
    ensure!(
        source.review.files.is_empty()
            && !outbox.starts_with(&project)
            && !outbox.starts_with(&source.lock.directory),
        "Dedicated jobs require a public-only source and separate outbox"
    );
    let reservation = source
        .lock
        .directory
        .join(format!("dispatch-{}.json", grant.placement.lease));
    ensure!(!reservation.try_exists()?, "Placement was already used");
    let (frozen, ticket) = source.freeze(
        grant.isolation(),
        grant.policy_sha256.clone(),
        grant.inputs_sha256.clone(),
        grant.image_id.clone(),
    )?;
    // The local Docker binding ties the source to the scheduler's host.
    super::docker::Group::observe(&source.current, &frozen.before)?;
    frozen.validate(&source.lock, &source.current)?;
    grant.admit(&ticket)?;
    files::publish_json(&reservation, &ticket, false)?;
    ensure!(
        Grant::load(false)? == grant,
        "Placement changed before dispatch"
    );
    source.bind(
        &frozen,
        &ticket,
        "ready",
        &frozen.before["runtime_generation"],
    )?;
    stage(&frozen.export, &outbox, &ticket, || {
        frozen.validate(&source.lock, &source.current)?;
        ensure!(
            Grant::load(false)? == grant,
            "Placement changed while staging"
        );
        Ok(())
    })
}

fn receive(job: &Path, sha256: &str, grant: &Grant) -> Result<Ticket> {
    let bytes = files::read_limited(&job.join("ticket.json"), 8192)?;
    ensure!(files::hash(&bytes) == sha256, "Unexpected ticket");
    let ticket: Ticket = serde_json::from_value(crate::json::parse(&bytes)?)?;
    grant.admit(&ticket)?;
    let inventory = snapshot::inventory(&job.join("project"))?;
    ensure!(
        plan::digest(&checks::records(&inventory))? == ticket.snapshot_sha256,
        "Received export differs from the submitted edits"
    );
    Ok(ticket)
}

/// Each lease is consumed once, even on failure. The persistent worker
/// directory and input root are never mounted in either guest.
pub fn verify(
    directory: &Path,
    job: &Path,
    sha256: &str,
    policy_path: &Path,
    private: &Path,
) -> Result<Value> {
    let grant = Grant::load(true)?;
    let lock = StateLock::acquire_existing(directory)?;
    let job = files::absolute(job)?;
    let private = files::absolute(private)?;
    let policy_path = files::absolute(policy_path)?;
    for (one, two) in [
        (&private, &job),
        (&private, &lock.directory),
        (&job, &lock.directory),
    ] {
        ensure!(
            !one.starts_with(two) && !two.starts_with(one),
            "Verifier roots must be separate"
        );
    }
    ensure!(
        !policy_path.starts_with(&job),
        "Job cannot supply its checks"
    );
    let policy = crate::publication_policy::Policy::load_checks(&policy_path, &private)?;
    let config = policy
        .checks
        .as_ref()
        .ok_or_else(|| invalid("Missing worker checks".into()))?;
    let selection = checks::Selection::parse(config)?;
    selection.native()?;
    ensure!(
        selection.plan.is_some() && selection.digest()? == grant.policy_sha256,
        "Expected the approved OpenShell Firecracker gateway policy"
    );
    let ticket = receive(&job, sha256, &grant)?;
    let attempt = lock.directory.join(&grant.placement.lease);
    fs::DirBuilder::new().mode(0o700).create(&attempt)?;
    files::open_directory(&lock.directory)?.sync_all()?;
    files::publish_json(&attempt.join("ticket.json"), &ticket, false)?;
    // Reconstruct the manifest from measured bytes, never accept a source
    // path, authority, cleanup journal or receipt from the incoming job.
    let inventory = snapshot::inventory(&job.join("project"))?;
    let project = attempt.join("project");
    fs::create_dir(&project)?;
    for (name, entry) in &inventory {
        let (actual, data) = snapshot::local_bytes(&job.join("project"), name)?;
        ensure!(*entry == actual, "Incoming edit changed");
        crate::image::write_source(&project, name, &data, entry.executable)?;
    }
    files::publish_json(
        &attempt.join("manifest.json"),
        &json!({"schema_version":2,"files":checks::records(&inventory)}),
        false,
    )?;
    ensure!(
        checks::export_digest(&attempt)? == ticket.snapshot_sha256 && Grant::load(true)? == grant,
        "Delivery or placement changed"
    );
    let inputs = checks::records(&snapshot::inventory(&private)?);
    let pins: sources::Snapshot = serde_json::from_value(inputs)?;
    ensure!(
        !pins.is_empty() && plan::digest(&pins)? == ticket.inputs_sha256,
        "Unexpected private input set"
    );
    let spec = sources::Sources {
        include: pins.keys().cloned().collect(),
        exclude: vec![],
    };
    let current = json!({"image_id":grant.image()?});
    let receipt = checks::private::with_pins(
        &attempt,
        &private,
        &spec,
        &attempt,
        |actual| {
            ensure!(*actual == pins, "Private pins changed");
            Ok(())
        },
        |merged| {
            policy.verify_inputs()?;
            ensure!(
                Grant::load(true)? == grant,
                "Placement changed before launch"
            );
            let _verification = StateLock::acquire(&attempt.join("verification"))?;
            let mut driver = checks::Native::new(&current, &attempt, &selection)?;
            driver.placement = Some(plan::digest(&grant)?);
            let result =
                checks::verify_selected(&current, &attempt, merged, &selection, &mut driver)?;
            checks::revalidate(merged, config)?;
            Ok(result)
        },
    )?;
    lock.verify_directory()?;
    policy.verify_inputs()?;
    ensure!(
        Grant::load(true)? == grant
            && receive(&job, sha256, &grant)? == ticket
            && current["image_id"] == grant.image()?,
        "Placement or input changed before release"
    );
    let evidence = attempt.join("isolation.json");
    files::publish_json(
        &evidence,
        &json!({
            "schema_version":1,"ticket":ticket,"inputs":pins,"inputs_sha256":ticket.inputs_sha256,
            "checks":config,"receipt":receipt,"placement":grant.placement,
            "archive":grant.archive, "verified_image_id":grant.image_id,
            "cleanup_confirmed":true,"passed":true
        }),
        false,
    )?;
    Ok(json!({"evidence":evidence,"passed":true}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn grant() -> Grant {
        Grant {
            schema_version: 1,
            boot_id: "first".into(),
            physical_host: "a".repeat(64),
            exclusive_verifier: true,
            placement: Placement {
                lease: "1".repeat(64),
                source_host: "a".repeat(64),
                verifier_host: "b".repeat(64),
                starts_ms: 10,
                verify_ms: 20,
                expires_ms: 30,
            },
            image_id: format!("sha256:{}", "3".repeat(64)),
            archive: None,
            policy_sha256: "4".repeat(64),
            inputs_sha256: "5".repeat(64),
        }
    }

    #[test]
    fn host_roles_slots_and_boot_cannot_be_substituted() -> Result<()> {
        let mut grant = grant();
        grant.validate(false, "first", 10)?;
        for time in [9, 20, 30] {
            assert!(grant.validate(false, "first", time).is_err());
        }
        assert!(grant.validate(true, "first", 20).is_err());
        assert!(grant.validate(false, "next", 10).is_err());
        grant.physical_host = grant.placement.verifier_host.clone();
        grant.validate(true, "first", 20)?;
        for time in [19, 30] {
            assert!(grant.validate(true, "first", time).is_err());
        }
        grant.exclusive_verifier = false;
        assert!(grant.validate(true, "first", 20).is_err());
        grant.exclusive_verifier = true;
        grant.placement.source_host = grant.physical_host.clone();
        assert!(grant.validate(true, "first", 20).is_err());
        Ok(())
    }

    #[test]
    fn transfer_omits_host_metadata_and_refuses_changed_jobs_or_full_queue() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let source = temp.path();
        let queue = source.join("outbox");
        state::create_directory(&queue)?;
        fs::create_dir(source.join("project"))?;
        fs::write(source.join("project/edit"), b"edit")?;
        fs::write(source.join("private"), b"secret")?;
        let inventory = snapshot::inventory(&source.join("project"))?;
        files::publish_json(
            &source.join("manifest.json"),
            &json!({
                "schema_version":2,"files":checks::records(&inventory),"sandbox_id":"private-id"
            }),
            false,
        )?;
        let grant = grant();
        let mut ticket = Ticket {
            schema_version: 1,
            job: "c".repeat(64),
            source_sha256: "d".repeat(64),
            snapshot_sha256: checks::export_digest(source)?,
            image_id: grant.image_id.clone(),
            policy_sha256: grant.policy_sha256.clone(),
            inputs_sha256: grant.inputs_sha256.clone(),
            isolation: grant.isolation(),
        };
        let job = queue.join(&ticket.job);
        assert!(stage(source, &queue, &ticket, || Err(invalid(
            "lost lease".into()
        )))
        .is_err());
        assert_eq!(fs::read_dir(&queue)?.count(), 0);
        let receipt = stage(source, &queue, &ticket, || Ok(()))?;
        let sha = state::text(&receipt, "ticket_sha256")?;
        assert_eq!(fs::read_dir(&job)?.count(), 2);
        assert!(!job.join("private").try_exists()?);
        assert!(!job.join("manifest.json").try_exists()?);
        assert_eq!(receive(&job, sha, &grant)?, ticket);
        assert!(receive(&job, &"0".repeat(64), &grant).is_err());
        assert!(stage(source, &queue, &ticket, || Ok(())).is_err());
        let mut stale = grant;
        stale.placement.lease = "6".repeat(64);
        assert!(receive(&job, sha, &stale).is_err());
        stale.placement.lease = "1".repeat(64);
        fs::write(job.join("project/edit"), b"altered")?;
        assert!(receive(&job, sha, &stale).is_err());
        fs::remove_file(job.join("project/edit"))?;
        symlink(source.join("private"), job.join("project/edit"))?;
        assert!(receive(&job, sha, &stale).is_err());
        for i in 1..MAX_PENDING {
            fs::create_dir(queue.join(i.to_string()))?;
        }
        ticket.job = "e".repeat(64);
        assert!(stage(source, &queue, &ticket, || Ok(())).is_err());
        assert_eq!(fs::read_dir(queue)?.count(), MAX_PENDING);
        Ok(())
    }
}
