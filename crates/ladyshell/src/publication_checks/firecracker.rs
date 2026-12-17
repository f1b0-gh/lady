//! Host integration for a jailed, offline OpenShell Firecracker verifier.
//!
//! Only the embedding host can supply a driver. A report, guest response or
//! project path cannot select an executable or establish these observations.
use super::{invalid, CheckPolicy, Driver, Selection};
use crate::{
    error::{ensure, Result},
    files, snapshot, state,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{io::Read, path::Path};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub driver_sha256: String,
    pub vmm_sha256: String,
    pub jailer_sha256: String,
    pub kernel_sha256: String,
    pub root_sha256: String,
    pub guest_sha256: String,
    pub config_sha256: String,
    pub vcpus: u16,
    pub memory_mib: u32,
    pub process_limit: u32,
    pub disk_mib: u32,
}

impl Plan {
    fn validate(&self) -> Result<()> {
        ensure!(
            [
                &self.driver_sha256,
                &self.vmm_sha256,
                &self.jailer_sha256,
                &self.kernel_sha256,
                &self.root_sha256,
                &self.guest_sha256,
                &self.config_sha256
            ]
            .iter()
            .all(|d| crate::continuous::model::digest(d))
                && self.vcpus > 0
                && self.memory_mib > 0
                && self.process_limit > 0
                && self.disk_mib > 0,
            "Missing Firecracker identity or resource limit"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub plan: Plan,
    pub generation: String,
    pub sandbox_id: String,
    pub kvm: bool,
    pub jailer: bool,
    pub seccomp: bool,
    pub landlock: bool,
    pub read_only_root: bool,
    pub private_disk: bool,
    pub limits_enforced: bool,
    pub authenticated_vsock: bool,
    pub channel_generation: String,
    pub network_interfaces: u32,
    pub host_shares: u32,
    pub providers: u32,
}

impl Observation {
    pub(super) fn validate(&self, plan: &Plan, generation: &str, sandbox: &str) -> Result<()> {
        ensure!(
            self.plan == *plan
                && self.generation == generation
                && self.channel_generation == generation
                && crate::continuous::model::digest(generation)
                && self.sandbox_id == sandbox,
            "Firecracker inputs, sandbox or control channel changed"
        );
        ensure!(
            self.kvm
                && self.jailer
                && self.seccomp
                && self.landlock
                && self.read_only_root
                && self.private_disk
                && self.limits_enforced
                && self.authenticated_vsock
                && self.network_interfaces == 0
                && self.host_shares == 0
                && self.providers == 0,
            "Missing Firecracker isolation controls"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Removal {
    pub generation: String,
    pub terminated: bool,
    pub socket_removed: bool,
    pub disk_removed: bool,
}

impl Removal {
    pub(super) fn validate(&self, generation: &str) -> Result<()> {
        ensure!(
            self.generation == generation
                && self.terminated
                && self.socket_removed
                && self.disk_removed,
            "Firecracker cleanup incomplete"
        );
        Ok(())
    }
}

/// Extension for a trusted host implementation of the publication driver.
/// Configure only records the requested generation. Create must bind a new
/// guest to it. Observe must read live host state, including OpenShell identity,
/// enforced limits and the authenticated channel. Delete may only target
/// resources of this generation, even on partial creation or failed admission.
pub trait Host: Driver {
    fn configure(&mut self, plan: &Plan, generation: &str) -> Result<()>;
    fn observe(&mut self) -> Result<Observation>;
    fn removal(&mut self) -> Result<Removal>;
}

pub(crate) fn selection(config: &Value) -> Result<(CheckPolicy, Option<Plan>)> {
    let mut checks = config.clone();
    let plan = checks
        .as_object_mut()
        .and_then(|v| v.remove("firecracker"))
        .map(serde_json::from_value::<Plan>)
        .transpose()?;
    if let Some(selected) = &plan {
        selected.validate()?;
    }
    Ok((CheckPolicy::parse(&checks)?, plan))
}

pub(super) fn policy_digest(checks: &CheckPolicy, plan: Option<&Plan>) -> Result<String> {
    match plan {
        Some(plan) => crate::plan::digest(&json!({"checks":checks,"firecracker":plan})),
        None => crate::plan::digest(checks),
    }
}

pub(super) fn validate_identity(identity: &Value, plan: Option<&Plan>) -> Result<()> {
    match (plan, identity.get("firecracker")) {
        (None, None) => Ok(()),
        (Some(plan), Some(value)) => serde_json::from_value::<Observation>(value.clone())?
            .validate(
                plan,
                state::text(identity, "runtime_generation")?,
                state::text(identity, "sandbox_id")?,
            ),
        _ => Err(invalid("Verifier differs from reviewed driver".into())),
    }
}

/// A host selecting Firecracker cannot fall back to the stock Docker verifier.
pub fn verify_with(
    current: &Value,
    directory: &Path,
    export: &Path,
    config: &Value,
    host: &mut impl Host,
) -> Result<Value> {
    let selected = Selection::parse(config)?;
    ensure!(
        selected.gateway.is_none(),
        "Embedded drivers cannot override the selected gateway"
    );
    let plan = selected
        .plan
        .as_ref()
        .ok_or_else(|| invalid("A reviewed Firecracker plan is required".into()))?;
    crate::continuous::host::execution_directory(directory)?;
    let _lease = state::StateLock::acquire(&directory.join("verification"))?;
    let mut entropy = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
    let generation = files::hash(&entropy);
    host.configure(plan, &generation)?;
    let mut driver = Guard {
        host,
        plan,
        generation,
        sandbox: None,
    };
    super::verify_selected(current, directory, export, &selected, &mut driver)
}

struct Guard<'a, H> {
    host: &'a mut H,
    plan: &'a Plan,
    generation: String,
    sandbox: Option<String>,
}
impl<H: Host> Guard<'_, H> {
    fn admitted(&mut self) -> Result<Observation> {
        let id = self
            .sandbox
            .as_deref()
            .ok_or_else(|| invalid("Unbound VM".into()))?;
        let observed = self.host.observe()?;
        observed.validate(self.plan, &self.generation, id)?;
        Ok(observed)
    }
}
impl<H: Host> Driver for Guard<'_, H> {
    fn create(&mut self, current: &Value, dir: &Path) -> Result<Value> {
        let mut identity = self.host.create(current, dir)?;
        self.sandbox = Some(state::text(&identity, "sandbox_id")?.into());
        ensure!(
            identity["runtime_generation"] == self.generation,
            "Unexpected VM generation"
        );
        identity["firecracker"] = json!(self.admitted()?);
        Ok(identity)
    }
    fn install(&mut self, source: &Path) -> Result<()> {
        self.admitted()?;
        self.host.install(source)
    }
    fn inventory(&mut self) -> Result<snapshot::Inventory> {
        self.admitted()?;
        let result = self.host.inventory()?;
        self.admitted()?;
        Ok(result)
    }
    fn check(&mut self, argv: &[String], timeout: u32) -> Result<Vec<u8>> {
        self.admitted()?;
        self.host.check(argv, timeout)
    }
    fn delete(&mut self) -> Result<()> {
        self.host.delete()?;
        self.host.removal()?.validate(&self.generation)
    }
}
