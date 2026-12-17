//! Required checks on a frozen export in a separate, disposable OpenShell instance.
pub mod firecracker;
mod gateway;
pub mod isolation;
mod private;
use crate::{
    check::firecracker::{Binding, Pin, Prepared},
    continuous::host::Driver as RuntimeDriver,
    environment_lock::atomic_json,
    error::{ensure, Error, Result},
    files, snapshot, state,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckPolicy {
    pub commands: Vec<Vec<String>>,
    pub timeout: u32,
}
impl CheckPolicy {
    pub fn parse(value: &Value) -> Result<Self> {
        let policy: Self = serde_json::from_value(value.clone())?;
        ensure!(
            (1..=86400).contains(&policy.timeout),
            "Check timeout must be between 1 and 86400 seconds"
        );
        ensure!(
            !policy.commands.is_empty() && policy.commands.len() <= 32,
            "Required checks must contain 1 to 32 commands"
        );
        for command in &policy.commands {
            ensure!(
                !command.is_empty()
                    && command.len() <= 128
                    && !command[0].is_empty()
                    && command
                        .iter()
                        .all(|a| a.len() <= 16384 && !a.contains('\0')),
                "Invalid required check command"
            );
        }
        Ok(policy)
    }
}
/// A paired appliance is an additional required test. An external compute
/// driver owns its own identity and cannot be substituted for either half.
pub(crate) struct Selection {
    policy: CheckPolicy,
    plan: Option<firecracker::Plan>,
    gateway: Option<gateway::Gateway>,
    pub(crate) appliance: Option<Pin>,
}

impl Selection {
    pub(crate) fn parse(config: &Value) -> Result<Self> {
        let mut checks = config.clone();
        let appliance = checks
            .as_object_mut()
            .and_then(|v| v.remove("appliance"))
            .map(serde_json::from_value::<Pin>)
            .transpose()?;
        let gateway = checks
            .as_object_mut()
            .and_then(|v| v.remove("firecracker_gateway"))
            .map(serde_json::from_value::<gateway::Gateway>)
            .transpose()?;
        let (policy, plan) = firecracker::selection(&checks)?;
        if let Some(target) = &gateway {
            ensure!(
                plan.is_some(),
                "Firecracker gateway requires an isolation plan"
            );
            target.validate()?;
        }
        if let Some(pin) = &appliance {
            ensure!(
                plan.is_none(),
                "Cannot combine a compute driver with a paired appliance"
            );
            ensure!(
                pin.manifest.is_absolute() && crate::continuous::model::digest(&pin.sha256),
                "A paired appliance requires an absolute host manifest and SHA-256 pin"
            );
        }
        Ok(Self {
            policy,
            plan,
            gateway,
            appliance,
        })
    }

    pub(crate) fn native(&self) -> Result<()> {
        ensure!(
            self.plan.is_some() == self.gateway.is_some(),
            "Native Firecracker checks require a reviewed firecracker_gateway"
        );
        Ok(())
    }

    fn digest(&self) -> Result<String> {
        if let Some(target) = &self.gateway {
            return crate::plan::digest(&json!({"checks":self.policy, "firecracker":self.plan,
                "firecracker_gateway":target}));
        }
        match &self.appliance {
            Some(pin) => crate::plan::digest(&json!({"checks":self.policy, "appliance":pin})),
            None => firecracker::policy_digest(&self.policy, self.plan.as_ref()),
        }
    }

    fn validate_appliance(&self, export: &Path, receipt: &Value) -> Result<()> {
        let Some(pin) = &self.appliance else {
            ensure!(
                receipt.get("appliance").is_none(),
                "Unexpected appliance evidence"
            );
            return Ok(());
        };
        let observed = &receipt["appliance"];
        let generation = state::text(observed, "generation")?;
        ensure!(
            crate::continuous::model::digest(generation)
                && observed["schema_version"] == 1
                && observed["passed"] == true
                && observed["cleanup_confirmed"] == true
                && observed["snapshot_sha256"] == receipt["snapshot_sha256"]
                && observed["appliance_sha256"] == pin.sha256
                && observed["checks_sha256"] == binding(receipt)?
                && crate::continuous::model::digest(state::text(observed, "archive_sha256")?)
                && state::read(&export.join(format!("checks-vm-{generation}.json")))?.as_ref()
                    == Some(observed),
            "Paired Firecracker evidence is missing or changed"
        );
        Ok(())
    }
}

fn binding(receipt: &Value) -> Result<String> {
    crate::plan::digest(
        &json!({"policy":receipt["policy_sha256"],"verifier":receipt["verifier_sha256"],
        "snapshot":receipt["snapshot_sha256"],"results":receipt["results"]}),
    )
}

/// Trusted host adapter. Creation must return the verified offline policy,
/// complete provider discovery and runtime generation. Recheck them before
/// every effect, including installation and inventory.
pub trait Driver {
    fn create(&mut self, current: &Value, directory: &Path) -> Result<Value>;
    fn install(&mut self, source: &Path) -> Result<()>;
    fn inventory(&mut self) -> Result<snapshot::Inventory>;
    fn check(&mut self, arguments: &[String], timeout: u32) -> Result<Vec<u8>>;
    fn delete(&mut self) -> Result<()>;
}
fn records(inventory: &snapshot::Inventory) -> Value {
    Value::Object(
        inventory
            .iter()
            .map(|(p, e)| {
                (
                    p.clone(),
                    json!({"sha256":e.sha256,"executable":e.executable}),
                )
            })
            .collect(),
    )
}
pub fn export_digest(export: &Path) -> Result<String> {
    Ok(verified_inventory(export)?.1)
}
pub(crate) fn verified_inventory(export: &Path) -> Result<(snapshot::Inventory, String)> {
    let manifest = state::read(&export.join("manifest.json"))?
        .ok_or_else(|| invalid("Export manifest is missing".into()))?;
    ensure!(
        manifest["schema_version"] == 2,
        "Unsupported export manifest"
    );
    let inventory = snapshot::inventory(&export.join("project"))?;
    let actual = records(&inventory);
    ensure!(
        actual == manifest["files"],
        "Export files or modes differ from manifest"
    );
    Ok((inventory, crate::plan::digest(&actual)?))
}
fn offline_digest(identity: &Value) -> Result<String> {
    for key in [
        "sandbox_id",
        "sandbox_name",
        "runtime_generation",
        "owner",
        "image_id",
        "policy_hash",
    ] {
        state::text(identity, key)?;
    }
    ensure!(
        identity["sandbox_mode"] == "offline",
        "Checks require an offline verifier"
    );
    crate::openshell::validate_no_providers(&identity["provider_discovery"])?;
    crate::policy::validate_offline_effective(&identity["effective_policy"])?;
    crate::plan::digest(&identity["effective_policy"])
}

fn completed(receipt: &Value, policy: &CheckPolicy) -> bool {
    receipt["commands"] == json!(policy.commands)
        && receipt["results"].as_array().is_some_and(|results| {
            results.len() == policy.commands.len()
                && results
                    .iter()
                    .zip(&policy.commands)
                    .all(|(result, command)| {
                        result["command"] == json!(command)
                            && result["exit_code"] == 0
                            && result["output_sha256"]
                                .as_str()
                                .is_some_and(crate::continuous::model::digest)
                    })
        })
}

// Hold the verification lease while retaining the exact previous bytes. The
// active receipt is replaced atomically, never edited through this hard link.
fn preserve_checks(export: &Path) -> Result<()> {
    let path = export.join("checks.json");
    if path.try_exists()? {
        let bytes = files::read_limited(&path, 16 * 1024 * 1024)?;
        let history = export.join(format!("checks-{}.json", files::hash(&bytes)));
        match std::fs::hard_link(&path, &history) {
            Ok(()) => std::fs::File::open(export)?.sync_all()?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                ensure!(
                    files::read_limited(&history, bytes.len())? == bytes,
                    "Changed check history"
                );
            }
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub fn revalidate(export: &Path, config: &Value) -> Result<()> {
    let selected = Selection::parse(config)?;
    let receipt = state::read(&export.join("checks.json"))?
        .ok_or_else(|| invalid("Required checks have not run for this export".into()))?;
    validate_receipt(export, &selected, &receipt, &export_digest(export)?)
}

fn validate_receipt(
    export: &Path,
    selected: &Selection,
    receipt: &Value,
    snapshot: &str,
) -> Result<()> {
    firecracker::validate_identity(&receipt["verifier"], selected.plan.as_ref())?;
    if let Some(target) = &selected.gateway {
        let identity = &receipt["verifier"];
        let compute: gateway::Compute = serde_json::from_value(identity["compute"].clone())?;
        let (name, owner) = compute.names()?;
        ensure!(
            identity["context"] == target.context()
                && json!(compute.target) == json!(target)
                && Some(&compute.plan) == selected.plan.as_ref()
                && identity["runtime_generation"] == compute.generation
                && identity["sandbox_name"] == name
                && identity["owner"] == owner,
            "Firecracker gateway binding changed"
        );
        state::text(identity, "gateway_generation")?;
    }
    selected.validate_appliance(export, receipt)?;
    ensure!(
        receipt["schema_version"] == 2
            && receipt["passed"] == true
            && receipt["cleanup_confirmed"] == true
            && completed(receipt, &selected.policy)
            && receipt["verifier_sha256"] == crate::plan::digest(&receipt["verifier"])?
            && receipt["effective_policy_sha256"] == offline_digest(&receipt["verifier"])?
            && receipt["snapshot_sha256"] == snapshot
            && receipt["policy_sha256"] == selected.digest()?,
        "Required checks do not match the exact export and host policy"
    );
    Ok(())
}
pub fn verify(current: &Value, directory: &Path, export: &Path, config: &Value) -> Result<Value> {
    verify_native(current, directory, export, config, None)
}

pub(crate) struct Limits {
    pub deadline: std::time::Instant,
    pub output_bytes: usize,
}

pub(crate) fn verify_native(
    current: &Value,
    directory: &Path,
    export: &Path,
    config: &Value,
    limits: Option<Limits>,
) -> Result<Value> {
    ensure!(
        current.get("isolation").is_none(),
        "An isolated workspace cannot fall back to ordinary verification"
    );
    crate::continuous::host::execution_directory(directory)?;
    let selected = Selection::parse(config)?;
    selected.native()?;
    ensure!(
        limits.is_none() || (selected.appliance.is_none() && selected.plan.is_none()),
        "Pruning requires native checks"
    );
    let _verification = state::StateLock::acquire(&directory.join("verification"))?;
    cleanup_pending(directory, &mut NativeCleanup)?;
    let mut driver = Native::new(current, directory, &selected)?;
    driver.limits = limits;
    verify_selected(current, directory, export, &selected, &mut driver)
}
pub fn verify_with(
    current: &Value,
    directory: &Path,
    export: &Path,
    policy: &CheckPolicy,
    driver: &mut impl Driver,
) -> Result<Value> {
    let selected = Selection {
        policy: policy.clone(),
        plan: None,
        gateway: None,
        appliance: None,
    };
    verify_selected(current, directory, export, &selected, driver)
}
fn verify_selected(
    current: &Value,
    directory: &Path,
    export: &Path,
    selected: &Selection,
    driver: &mut impl Driver,
) -> Result<Value> {
    let policy = &selected.policy;
    crate::continuous::host::execution_directory(directory)?;
    CheckPolicy::parse(&serde_json::to_value(policy)?)?;
    crate::continuous::host::ensure_ready(current)?;
    if current.get("continuous").is_some() {
        let manifest = state::read(&export.join("manifest.json"))?
            .ok_or_else(|| invalid("Export manifest is missing".into()))?;
        crate::continuous::host::verify_export(current, &manifest)?;
    }
    let digest = export_digest(export)?;
    let frozen = tempfile::Builder::new()
        .prefix("checked-source-")
        .tempdir_in(directory)?;
    let inventory = snapshot::inventory(&export.join("project"))?;
    ensure!(
        crate::plan::digest(&records(&inventory))? == digest,
        "Export changed before freezing checks"
    );
    for (path, expected) in &inventory {
        let (entry, data) = snapshot::local_bytes(&export.join("project"), path)?;
        ensure!(&entry == expected, "Export changed while freezing checks");
        let target = frozen.path().join(path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, data)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &target,
            std::fs::Permissions::from_mode(if entry.executable { 0o700 } else { 0o600 }),
        )?;
    }
    ensure!(
        snapshot::inventory(frozen.path())? == inventory,
        "Frozen source differs from export"
    );
    preserve_checks(export)?;
    let mut receipt = json!({"schema_version":2,"export":export,"snapshot_sha256":digest,"policy_sha256":selected.digest()?,"commands":policy.commands,"passed":false,"cleanup_confirmed":false,"results":[]});
    atomic_json(&export.join("checks.json"), &receipt)?;
    let checked = (|| -> Result<()> {
        let identity = driver.create(current, directory)?;
        ensure!(
            identity["sandbox_id"].is_string() && identity["sandbox_id"] != current["sandbox_id"],
            "Verifier must be a separate sandbox"
        );
        firecracker::validate_identity(&identity, selected.plan.as_ref())?;
        receipt["effective_policy_sha256"] = json!(offline_digest(&identity)?);
        receipt["verifier_sha256"] = json!(crate::plan::digest(&identity)?);
        receipt["verifier"] = identity;
        atomic_json(&export.join("checks.json"), &receipt)?;
        driver.install(frozen.path())?;
        ensure!(
            driver.inventory()? == inventory,
            "Verifier did not receive the exact exported source"
        );
        for command in &policy.commands {
            let output = driver.check(command, policy.timeout)?;
            receipt["results"]
                .as_array_mut()
                .ok_or_else(|| invalid("Invalid check receipt".into()))?
                .push(
                    json!({"command":command,"output_sha256":files::hash(&output),"exit_code":0}),
                );
            ensure!(
                driver.inventory()? == inventory,
                "Required check changed the source snapshot"
            );
            atomic_json(&export.join("checks.json"), &receipt)?;
        }
        if let Some(pin) = &selected.appliance {
            let project =
                Path::new(state::text(&current["desired_inputs"], "project")?).canonicalize()?;
            let vm = Prepared::stage(directory, &project, &pin.manifest, &pin.sha256)?;
            let checks = binding(&receipt)?;
            // An interruption or invalid transcript leaves both verdict and
            // cleanup unconfirmed even if deleting the OpenShell job succeeds.
            receipt["appliance"] = json!({"passed":false, "cleanup_confirmed":false});
            atomic_json(&export.join("checks.json"), &receipt)?;
            receipt["appliance"] = vm.execute(
                export,
                Some(Binding {
                    snapshot: &digest,
                    checks: &checks,
                }),
                Duration::from_secs(u64::from(policy.timeout)),
            )?;
            ensure!(
                receipt["appliance"]["passed"] == true,
                "Offline VM checks failed"
            );
            selected.validate_appliance(export, &receipt)?;
            ensure!(
                driver.inventory()? == inventory,
                "OpenShell source changed during VM checks"
            );
        }
        ensure!(
            export_digest(export)? == digest,
            "Export changed during required checks"
        );
        Ok(())
    })();
    // Both operations must run, including when the guest could not be
    // removed. The frozen copy can contain host-only verifier inputs.
    let cleanup = driver.delete().and(frozen.close().map_err(Into::into));
    let cleaned = cleanup.is_ok()
        && receipt
            .get("appliance")
            .is_none_or(|record| record["cleanup_confirmed"] == true);
    receipt["cleanup_confirmed"] = json!(cleaned);
    receipt["passed"] = json!(checked.is_ok() && cleaned);
    if let Err(e) = &checked {
        receipt["error"] = json!(e.to_string());
    }
    if let Err(e) = &cleanup {
        receipt["cleanup_error"] = json!(e.to_string());
    }
    atomic_json(&export.join("checks.json"), &receipt)?;
    checked?;
    cleanup?;
    Ok(receipt)
}
struct Native {
    launched: bool,
    compute: Option<gateway::Compute>,
    backend: crate::openshell::Backend,
    current: Value,
    directory: PathBuf,
    name: String,
    owner: String,
    identity: Option<Value>,
    limits: Option<Limits>,
    placement: Option<String>,
}
impl Native {
    fn new(current: &Value, directory: &Path, selection: &Selection) -> Result<Self> {
        let entropy = tempfile::Builder::new()
            .prefix("verifier-")
            .tempdir_in(directory)?;
        let owner = files::hash(entropy.path().as_os_str().as_encoded_bytes())[..32].to_owned();
        let mut current = current.clone();
        let compute = selection
            .gateway
            .clone()
            .zip(selection.plan.clone())
            .map(|(target, plan)| gateway::Compute::new(target, plan))
            .transpose()?;
        let (name, owner) = if let Some(compute) = &compute {
            current["context"] = compute.target.context();
            compute.names()?
        } else {
            (format!("lady-check-{}", &owner[..8]), owner)
        };
        Ok(Self {
            backend: crate::openshell::Backend::new(&current["context"])?,
            current,
            compute,
            directory: directory.to_owned(),
            name,
            owner,
            identity: None,
            limits: None,
            placement: None,
            launched: false,
        })
    }
    fn verified(&self) -> Result<Value> {
        self.admit_effect()?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| invalid("Verifier identity is missing".into()))?;
        let observation = self.backend.verify_execution(identity)?;
        if let Some(compute) = &self.compute {
            ensure!(
                observation["runtime_generation"] == identity["gateway_generation"]
                    && json!(compute.observe(identity)?) == identity["firecracker"]
                    && self.backend.verify_execution(identity)? == observation,
                "Firecracker verifier restarted or changed"
            );
        } else {
            ensure!(
                self.generation(identity)? == identity["runtime_generation"],
                "Verifier restarted"
            );
        }
        self.admit_effect()?;
        Ok(observation)
    }
    fn admit_effect(&self) -> Result<()> {
        if let Some(expected) = &self.placement {
            isolation::verify_placement(expected)?;
        }
        Ok(())
    }
    fn generation(&self, identity: &Value) -> Result<String> {
        let observed = crate::continuous::native::Native.observe(identity)?;
        ensure!(
            observed.sandbox_id == identity["sandbox_id"]
                && observed.owner == self.owner
                && observed.phase == "Ready",
            "Verifier identity or readiness changed"
        );
        Ok(observed.runtime)
    }
    fn command(&self, args: &[String], timeout: u32) -> Result<std::process::Command> {
        self.verified()?;
        let mut command = self.backend.command();
        command.args([
            "sandbox",
            "exec",
            "--no-tty",
            "--no-login-shell",
            "--workdir",
            "/sandbox/workspace/project",
            "--timeout",
            &timeout.to_string(),
        ]);
        for variable in crate::openshell::SANDBOX_ENV {
            command.args(["--env", variable]);
        }
        command.arg(&self.name).arg("--").args(args);
        Ok(command)
    }
}
impl Driver for Native {
    fn create(&mut self, _: &Value, _: &Path) -> Result<Value> {
        let policy_path = self.directory.join(format!("{}-policy.json", self.name));
        atomic_json(&policy_path, &crate::policy::offline_policy())?;
        let mut intent = json!({"schema_version":1,"sandbox_name":self.name,"owner":self.owner,"context":self.current["context"],"deleted":false});
        if let Some(compute) = &self.compute {
            intent["compute"] = json!(compute);
            intent["image_id"] = self.current["image_id"].clone();
            compute.preflight(&intent)?;
        }
        let journal = self.directory.join(format!("{}.json", self.name));
        atomic_json(&journal, &intent)?;
        self.admit_effect()?;
        self.launched = true;
        self.backend.create_native(
            &self.name,
            &json!({"image_id":self.current["image_id"],"policy_path":policy_path}),
            &self.owner,
            None,
        )?;
        let observed = self
            .backend
            .sandbox(&self.name)?
            .ok_or_else(|| invalid("Verifier was not created".into()))?;
        ensure!(
            observed["labels"]["ladyshell.owner"] == self.owner && observed["phase"] == "Ready",
            "Verifier is not ready or has a foreign owner"
        );
        let mut identity = json!({
            "sandbox_name":self.name, "sandbox_id":observed["id"], "owner":self.owner,
            "context":self.current["context"], "policy_hash":observed["policy_hash"],
            "image_id":self.current["image_id"], "sandbox_mode":"offline",
            "desired_inputs":{"evaluated":{"config":{"sources":{"exclude":[]},"sandbox":{"mode":"offline"}}}}
        });
        if let Some(compute) = &self.compute {
            identity["compute"] = json!(compute);
            identity["gateway_generation"] = observed["runtime_generation"].clone();
            identity["runtime_generation"] = json!(compute.generation);
        }
        self.identity = Some(identity.clone());
        atomic_json(&journal, &identity)?;
        if let Some(compute) = &self.compute {
            identity["firecracker"] = json!(compute.observe(&identity)?);
        } else {
            identity["runtime_generation"] = json!(self.generation(&identity)?);
        }
        let (effective, providers) = self
            .backend
            .offline_evidence(&self.name, Some(state::text(&identity, "policy_hash")?))?;
        identity["effective_policy"] = effective;
        identity["provider_discovery"] = providers;
        self.identity = Some(identity.clone());
        self.verified()?;
        atomic_json(&journal, &identity)?;
        Ok(identity)
    }
    fn install(&mut self, source: &Path) -> Result<()> {
        let rm=self.command(&["/bin/sh".into(),"-c".into(),"rm -rf -- /sandbox/workspace/project/* /sandbox/workspace/project/.[!.]* /sandbox/workspace/project/..?*".into()],60)?;
        crate::process::capture(rm, Duration::from_secs(65), 1024 * 1024)
            .map_err(|e| e.context("Resetting verifier project contents"))?;
        let archive_file = tempfile::NamedTempFile::new_in(&self.directory)?;
        let mut archive = tar::Builder::new(archive_file.as_file());
        for (path, entry) in snapshot::inventory(source)? {
            let (_, bytes) = snapshot::local_bytes(source, &path)?;
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            header.set_mode(if entry.executable { 0o755 } else { 0o644 });
            header.set_cksum();
            archive.append_data(&mut header, path, bytes.as_slice())?;
        }
        archive.finish()?;
        drop(archive);
        archive_file.as_file().sync_all()?;
        self.verified()?;
        let remote = "/sandbox/workspace/ladyshell-checked-source.tar";
        let mut upload = self.backend.command();
        upload
            .args(["sandbox", "upload", "--no-git-ignore", &self.name])
            .arg(archive_file.path())
            .arg(remote);
        crate::process::capture(upload, Duration::from_secs(300), 1024 * 1024)
            .map_err(|e| e.context("Uploading frozen verifier source"))?;
        let command = self.command(
            &[
                "/bin/tar".into(),
                "-x".into(),
                "-f".into(),
                remote.into(),
                "-C".into(),
                "/sandbox/workspace/project".into(),
            ],
            120,
        )?;
        crate::process::capture(command, Duration::from_secs(125), 1024 * 1024)
            .map_err(|e| e.context("Installing frozen verifier source"))?;
        crate::process::capture(
            self.command(&["/bin/rm".into(), "--".into(), remote.into()], 30)?,
            Duration::from_secs(35),
            1024 * 1024,
        )?;
        Ok(())
    }
    fn inventory(&mut self) -> Result<snapshot::Inventory> {
        self.verified()?;
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| invalid("Verifier identity is missing".into()))?;
        let inventory = crate::sync::observe_inventory(identity, &self.backend)?;
        self.verified()?;
        Ok(inventory)
    }
    fn check(&mut self, arguments: &[String], timeout: u32) -> Result<Vec<u8>> {
        let command = self.command(arguments, timeout)?;
        let mut budget = Duration::from_secs(u64::from(timeout) + 5);
        let mut bytes = 4 * 1024 * 1024;
        if let Some(limits) = &self.limits {
            budget = budget.min(
                limits
                    .deadline
                    .saturating_duration_since(std::time::Instant::now()),
            );
            ensure!(!budget.is_zero(), "Overall check budget exceeded");
            bytes = bytes.min(limits.output_bytes);
        }
        crate::process::capture(command, budget, bytes)
    }
    fn delete(&mut self) -> Result<()> {
        let journal = self.directory.join(format!("{}.json", self.name));
        if !self.launched {
            return Ok(());
        }
        let intent =
            state::read(&journal)?.ok_or_else(|| invalid("Verifier intent disappeared".into()))?;
        ensure!(
            intent["owner"] == self.owner
                && intent["sandbox_name"] == self.name
                && intent["context"] == self.current["context"]
                && intent["compute"] == json!(self.compute),
            "Verifier intent changed during cleanup"
        );
        let observed = self.backend.sandbox_identity(&self.name)?;
        if let Some(observed) = observed {
            ensure!(
                observed["labels"]["ladyshell.owner"] == self.owner,
                "Verifier ownership changed; refusing deletion"
            );
            if let Some(identity) = &self.identity {
                ensure!(
                    observed["id"] == identity["sandbox_id"],
                    "Verifier identity changed; refusing deletion"
                );
            }
            self.backend.call(&["sandbox", "delete", &self.name])?;
            ensure!(
                self.backend.sandbox_identity(&self.name)?.is_none(),
                "Verifier deletion not confirmed"
            );
        }
        if let Some(compute) = &self.compute {
            compute.removed(&intent)?;
        }
        atomic_json(
            &journal,
            &json!({"schema_version":1,"sandbox_name":self.name,"owner":self.owner,"identity":self.identity,"deleted":true}),
        )?;
        Ok(())
    }
}
fn invalid(message: String) -> Error {
    Error::InvalidInput { message }
}

/// Identity observations and deletion only; this interface never runs project code.
pub trait CleanupDriver {
    fn observe(&mut self, identity: &Value) -> Result<Option<Value>>;
    fn remove(&mut self, identity: &Value) -> Result<()>;
}
struct NativeCleanup;
impl CleanupDriver for NativeCleanup {
    fn observe(&mut self, identity: &Value) -> Result<Option<Value>> {
        crate::openshell::Backend::new(&identity["context"])?
            .sandbox_identity(state::text(identity, "sandbox_name")?)
    }
    fn remove(&mut self, identity: &Value) -> Result<()> {
        crate::openshell::Backend::new(&identity["context"])?.call(&[
            "sandbox",
            "delete",
            state::text(identity, "sandbox_name")?,
        ])?;
        Ok(())
    }
}
/// Recover verifiers left by a terminated controller, preserving their receipts.
pub fn cleanup(directory: &Path) -> Result<Value> {
    let lock = state::StateLock::acquire(directory)?;
    cleanup_with(&lock, &mut NativeCleanup)
}
pub fn cleanup_with(lock: &state::StateLock, driver: &mut impl CleanupDriver) -> Result<Value> {
    let _lease = state::SessionLock::acquire(&lock.directory, true)?;
    let _verification = state::StateLock::acquire(&lock.directory.join("verification"))?;
    cleanup_pending(&lock.directory, driver)
}
fn cleanup_pending(directory: &Path, driver: &mut impl CleanupDriver) -> Result<Value> {
    let mut deleted = 0;
    for entry in std::fs::read_dir(directory)? {
        let path = entry?.path();
        let Some(name) = path.file_name().and_then(|p| p.to_str()) else {
            continue;
        };
        if !name.starts_with("lady-check-")
            || !name.ends_with(".json")
            || name.ends_with("-policy.json")
        {
            continue;
        }
        let mut intent =
            state::read(&path)?.ok_or_else(|| invalid("Verifier intent disappeared".into()))?;
        if intent["deleted"] == true {
            continue;
        }
        ensure!(
            name == format!("{}.json", state::text(&intent, "sandbox_name")?),
            "Verifier journal name changed"
        );
        let owner = state::text(&intent, "owner")?;
        ensure!(!owner.is_empty(), "Verifier owner is missing");
        if let Some(observed) = driver.observe(&intent)? {
            ensure!(
                observed["labels"]["ladyshell.owner"] == owner,
                "Verifier ownership changed; refusing deletion"
            );
            if let Some(id) = intent.get("sandbox_id") {
                ensure!(
                    id.is_string() && observed["id"] == *id,
                    "Verifier identity changed; refusing deletion"
                );
            }
            driver.remove(&intent)?;
            ensure!(
                driver.observe(&intent)?.is_none(),
                "Verifier deletion not confirmed"
            );
            deleted += 1;
        }
        if let Some(value) = intent.get("compute") {
            serde_json::from_value::<gateway::Compute>(value.clone())?.removed(&intent)?;
        }
        intent["deleted"] = json!(true);
        intent["cleanup_recovered"] = json!(true);
        atomic_json(&path, &intent)?;
    }
    Ok(json!({"deleted":deleted,"evidence_retained":true}))
}

/// Check a retained export without rerunning its producing agent.
pub fn retained(directory: &Path, export: &Path, policy_path: &Path) -> Result<Value> {
    let lock = state::StateLock::acquire(directory)?;
    crate::continuous::host::execution_directory(&lock.directory)?;
    let _lease = state::SessionLock::acquire(&lock.directory, true)?;
    let current =
        state::load(&lock.directory)?.ok_or_else(|| invalid("State is missing".into()))?;
    let project = Path::new(state::text(&current["desired_inputs"], "project")?);
    let export = files::absolute(export)?;
    ensure!(
        export.starts_with(
            lock.directory
                .join(state::text(&current["sync"], "destination")?)
        ),
        "Select an export retained by this state"
    );
    let manifest = state::read(&export.join("manifest.json"))?
        .ok_or_else(|| invalid("Export is missing".into()))?;
    ensure!(
        manifest["sandbox_id"] == current["sandbox_id"],
        "Export belongs to another sandbox"
    );
    let policy = crate::publication_policy::Policy::load(policy_path, project)?;
    let checks = policy
        .checks
        .as_ref()
        .ok_or_else(|| invalid("Host policy has no required checks".into()))?;
    verify(&current, &lock.directory, &export, checks)
}

/// Capture the current project. Inference verification requires an exclusive
/// lease so that an active agent cannot observe its duration.
/// Host callers retain typed errors. Only the bounded CLI projection may be
/// returned to the agent.
pub fn live(directory: &Path, policy_path: &Path) -> Result<Value> {
    let lock = state::StateLock::acquire_existing(directory)?;
    crate::continuous::host::execution_directory(&lock.directory)?;
    crate::run::ensure_no_pending(&lock.directory)?;
    let current =
        state::load(&lock.directory)?.ok_or_else(|| invalid("State is missing".into()))?;
    let _lease =
        state::SessionLock::acquire(&lock.directory, crate::run::inference_only(&current))?;
    ensure!(
        current.get("image_profile").is_none(),
        "Live checks require a native workspace"
    );
    let project = Path::new(state::text(&current["desired_inputs"], "project")?);
    let policy = crate::publication_policy::Policy::load(policy_path, project)?;
    let checks = policy
        .checks
        .as_ref()
        .ok_or_else(|| invalid("Host policy has no required checks".into()))?;
    let selected = Selection::parse(checks)?;
    selected.native()?;
    let commands = selected.policy.commands.len() + usize::from(selected.appliance.is_some());
    with_live_export(&lock, &current, |export| {
        policy.verify_inputs()?;
        verify(&current, &lock.directory, export, checks)?;
        policy.verify_inputs()?;
        revalidate(export, checks)
    })?;
    Ok(json!({"passed": true, "checks": commands}))
}

/// The caller holds the session lease and the state lock throughout the check.
/// No automatic checkout, publication, or advancement of the sync base.
pub(crate) fn with_live_export<T>(
    lock: &state::StateLock,
    current: &Value,
    check: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    ensure!(
        current.get("isolation").is_none(),
        "Use the isolated verifier for this workspace"
    );
    let captured = capture(lock, current)?;
    let result = private::with_inputs(&lock.directory, current, &captured.export, check)?;
    captured.validate(lock, current)?;
    Ok(result)
}

struct Capture {
    backend: crate::openshell::Backend,
    before: Value,
    export: PathBuf,
}

impl Capture {
    fn validate(&self, lock: &state::StateLock, current: &Value) -> Result<()> {
        lock.verify_directory()?;
        ensure!(
            self.backend.verify_execution(current)? == self.before,
            "Source runtime changed during offline checks"
        );
        crate::run::verify_provider(&self.backend, current)?;
        crate::continuous::native::admit(current)
    }
}

/// This step must never open the host project. A verifier may first need
/// to take the online workload and its network supervisor out of service.
fn capture(lock: &state::StateLock, current: &Value) -> Result<Capture> {
    crate::continuous::host::execution_directory(&lock.directory)?;
    crate::run::ensure_no_pending(&lock.directory)?;
    ensure!(
        current.get("image_profile").is_none(),
        "Live checks require a native workspace"
    );
    crate::continuous::native::admit(current)?;
    let backend = crate::openshell::Backend::new(&current["context"])?;
    let before = backend.verify_execution(current)?;
    state::text(&before, "runtime_generation")?;
    crate::run::verify_provider(&backend, current)?;
    let frozen = crate::sync::sync(current, &lock.directory, &backend, false)?;
    let captured = Capture {
        backend,
        before,
        export: PathBuf::from(state::text(&frozen, "last_sync")?),
    };
    captured.validate(lock, current)?;
    Ok(captured)
}
