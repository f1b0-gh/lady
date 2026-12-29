use crate::error::{bail, ensure, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<crate::storage::Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<crate::deps::DependencyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<crate::audit::config::AuditConfig>,
    pub schema_version: u32,
    pub name: String,
    pub sources: Sources,
    pub tools: BTreeMap<String, Tool>,
    pub missions: BTreeMap<String, Mission>,
    pub sandbox: Sandbox,
    #[serde(default)]
    pub image: Image,
    #[serde(default)]
    pub sync: Sync,
    #[serde(default)]
    pub permissions: Permissions,
}
pub use nickel_util::sources::Sources;
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    pub version: String,
    #[serde(default = "runtime")]
    pub phase: String,
}
fn runtime() -> String {
    "runtime".into()
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mission {
    #[serde(default, skip_serializing_if = "MissionNetwork::is_default")]
    pub network: MissionNetwork,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference: Option<Inference>,
    pub tools: Vec<String>,
    pub include: Vec<String>,
    pub depends_on: Vec<String>,
    pub checks: Vec<Vec<String>>,
}
/// Exact host input reserved for offline verification, plus the total number of
/// broker requests allowed for a newly provisioned sandbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inference {
    pub files: crate::sources::Snapshot,
    pub check_requests: u8,
}

impl Inference {
    pub(crate) fn validate(&self, sources: &Sources) -> Result<()> {
        ensure!(
            self.check_requests <= 32,
            "Maximum 32 offline check requests"
        );
        ensure!(self.files.len() <= 5000, "Maximum 5000 inference files");
        for (path, record) in &self.files {
            relative_path(path)?;
            ensure!(
                !crate::sources::excluded(path, sources)
                    && crate::continuous::model::digest(&record.sha256),
                "Excluded inference file or invalid SHA-256: {path}"
            );
        }
        Ok(())
    }
}
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum MissionNetwork {
    #[default]
    #[serde(skip)]
    SandboxDefault,
    Offline,
    InferenceOnly,
}
impl MissionNetwork {
    fn is_default(&self) -> bool {
        *self == Self::SandboxDefault
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sandbox {
    pub mode: SandboxMode,
    pub gateway: String,
    pub workspace: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
}
/// Required network ceiling. Missions can inherit it or narrow access.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    Provider,
    Offline,
    InferenceOnly,
}
impl SandboxMode {
    fn permits(self, selected: Self) -> bool {
        self == Self::Provider || selected == Self::Offline || selected == self
    }
}
pub(crate) fn sandbox_mode(config: &Value) -> Result<SandboxMode> {
    let mode = config["sandbox"].get("mode").ok_or_else(|| {
        invalid("Set sandbox.mode to offline, inference-only or provider and review a new lock and plan".into())
    })?;
    Ok(serde_json::from_value(mode.clone())?)
}

pub(crate) fn runtime_mode(state: &Value) -> Result<SandboxMode> {
    let config = &state["desired_inputs"]["evaluated"]["config"];
    let mode = sandbox_mode(config)?;
    ensure!(
        state["sandbox_mode"] == config["sandbox"]["mode"],
        "Missing or inconsistent runtime mode. Review a new lock and plan before execution"
    );
    Ok(mode)
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Image {
    pub backend: String,
    pub profile: String,
    pub platform: String,
}
impl Default for Image {
    fn default() -> Self {
        Self {
            backend: "nix".into(),
            profile: "openshell-native".into(),
            platform: "x86_64-linux".into(),
        }
    }
}
impl Image {
    pub fn broker() -> Self {
        Self {
            backend: "nix".into(),
            profile: "openshell-worker-v1".into(),
            platform: "x86_64-linux".into(),
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sync {
    pub mode: String,
    pub destination: String,
}
impl Default for Sync {
    fn default() -> Self {
        Self {
            mode: "files".into(),
            destination: "exports".into(),
        }
    }
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permissions {
    pub network: Vec<Network>,
    pub filesystem: Vec<Filesystem>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub tool: String,
    pub host: String,
    pub port: u16,
    pub justification: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filesystem {
    pub path: String,
    pub access: String,
    pub justification: String,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedConfig {
    /// Absent in older locks whose inference images contained the pinned files.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub offline_check_inputs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inference: Option<Inference>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage: Option<crate::storage::Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<crate::deps::DependencyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<crate::audit::config::AuditConfig>,
    pub schema_version: u32,
    pub name: String,
    pub mission: String,
    pub sources: Sources,
    pub tools: BTreeMap<String, Tool>,
    pub checks: Vec<Vec<String>>,
    pub sandbox: Sandbox,
    pub resolved_missions: Vec<String>,
    pub permissions: Permissions,
    pub image: Image,
    pub sync: Sync,
}
pub fn identifier(s: &str) -> Result<()> {
    ensure!(
        !s.is_empty()
            && s.len() <= 64
            && s.as_bytes()[0].is_ascii_lowercase()
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-'),
        "Invalid identifier: {s}"
    );
    Ok(())
}
pub fn relative_path(s: &str) -> Result<()> {
    nickel_util::sources::relative_path(s).map_err(Into::into)
}
impl Config {
    pub fn from_value(value: Value) -> Result<Self> {
        let config: Self = serde_json::from_value(value)?;
        config.validate()?;
        Ok(config)
    }
    pub fn validate(&self) -> Result<()> {
        if let Some(storage) = &self.storage {
            storage.validate()?;
        }
        if let Some(dependencies) = &self.dependencies {
            dependencies.validate()?;
        }
        if let Some(audit) = &self.audit {
            audit.validate()?;
        }
        ensure!(self.schema_version == 1, "schema_version 1 is required");
        identifier(&self.name)?;
        ensure!(
            self.image == Image::default() || self.image == Image::broker(),
            "Supported image: Nix, openshell-native or openshell-worker-v1, x86_64-linux"
        );
        if self.image == Image::broker() {
            ensure!(
                self.storage.is_some() && self.sandbox.provider.is_none()
                    && self.sandbox.mode == SandboxMode::Offline
                    && self.tools.is_empty() && self.dependencies.is_none() && self.audit.is_none()
                    && self.permissions.network.is_empty() && self.permissions.filesystem.is_empty(),
                "Fixed broker requires offline mode, bounded storage and no provider, tools, dependencies, audit or extra permissions"
            );
        } else if self.sandbox.mode == SandboxMode::Offline {
            ensure!(
                self.sandbox.provider.is_none()
                    && self.permissions.network.is_empty()
                    && self.audit.is_none(),
                "Offline native mode forbids providers, network requests and agent audits"
            );
        } else {
            ensure!(
                self.sandbox.provider.is_some()
                    || self
                        .missions
                        .values()
                        .all(|m| m.network == MissionNetwork::Offline),
                "Native profile requires a provider"
            );
        }
        ensure!(self.sync.mode == "files", "Unsupported sync mode");
        relative_path(&self.sync.destination)?;
        ensure!(
            !["state.json", "operation.json", "plan.json", ".lock"].contains(
                &self
                    .sync
                    .destination
                    .split('/')
                    .next()
                    .ok_or_else(|| invalid("Missing destination".into()))?
            ),
            "Reserved destination"
        );
        for path in self.sources.include.iter().chain(&self.sources.exclude) {
            relative_path(path)?;
        }
        for id in [&self.sandbox.gateway, &self.sandbox.workspace] {
            identifier(id)?;
        }
        if let Some(provider) = &self.sandbox.provider {
            identifier(provider)?;
        }
        for (name, tool) in &self.tools {
            identifier(name)?;
            ensure!(tool.phase == "runtime", "The runtime phase is required");
            let parts: Vec<_> = tool.version.split('.').collect();
            ensure!(
                parts.len() == 3
                    && parts
                        .iter()
                        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())),
                "An exact x.y.z version is required"
            );
        }
        ensure!(
            !self.missions.is_empty(),
            "At least one mission is required"
        );
        ensure!(self.missions.len() <= 1024, "Maximum 1024 missions");
        for (name, mission) in &self.missions {
            ensure!(
                mission.inference.is_some() == (self.mode(mission) == SandboxMode::InferenceOnly),
                "Only inference-only missions require an explicit inference.files map and inference.check_requests limit: {name}"
            );
            if let Some(inference) = &mission.inference {
                inference.validate(&self.sources)?;
            }
            ensure!(
                self.image != Image::broker()
                    || (mission.checks.is_empty() && mission.network.is_default()),
                "Fixed broker profile does not support native checks or network selection"
            );
            ensure!(
                self.sandbox.mode != SandboxMode::Offline
                    || mission.network != MissionNetwork::InferenceOnly,
                "An offline sandbox cannot grant inference"
            );
            identifier(name)?;
            for path in &mission.include {
                relative_path(path)?;
            }
            for tool in &mission.tools {
                ensure!(self.tools.contains_key(tool), "Unknown tool: {tool}");
            }
            for parent in &mission.depends_on {
                let inherited = self
                    .missions
                    .get(parent)
                    .ok_or_else(|| invalid(format!("Unknown mission: {parent}")))?;
                ensure!(
                    self.mode(inherited).permits(self.mode(mission)),
                    "Mission {name} would widen network access for inherited checks from {parent}"
                );
            }
            for command in &mission.checks {
                ensure!(
                    !command.is_empty()
                        && command.iter().all(|a| !a.is_empty() && !a.contains('\0')),
                    "A list of nonempty arguments is required"
                );
            }
        }
        for request in &self.permissions.network {
            identifier(&request.tool)?;
            ensure!(request.port > 0, "Invalid port");
            ensure!(
                !request.host.is_empty()
                    && request.host.split(['.', '-']).all(|p| !p.is_empty()
                        && p.bytes()
                            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())),
                "An explicit network host is required"
            );
            ensure!(
                !request.justification.trim().is_empty(),
                "A justification is required"
            );
        }
        for request in &self.permissions.filesystem {
            ensure!(
                ["read", "write"].contains(&request.access.as_str()),
                "Invalid access"
            );
            ensure!(
                request.path.starts_with('/'),
                "An absolute path is required"
            );
            if request.path != "/" {
                relative_path(&request.path[1..])?;
            }
            ensure!(
                !request.justification.trim().is_empty(),
                "A justification is required"
            );
        }
        // Validate the entire graph, including missions not selected by this invocation.
        let mut order = Vec::new();
        let mut visiting = BTreeSet::new();
        for name in self.missions.keys() {
            self.visit(name, &mut order, &mut visiting)?;
        }
        Ok(())
    }
    fn mode(&self, mission: &Mission) -> SandboxMode {
        match mission.network {
            MissionNetwork::SandboxDefault => self.sandbox.mode,
            MissionNetwork::Offline => SandboxMode::Offline,
            MissionNetwork::InferenceOnly => SandboxMode::InferenceOnly,
        }
    }
    fn visit(
        &self,
        name: &str,
        order: &mut Vec<String>,
        visiting: &mut BTreeSet<String>,
    ) -> Result<()> {
        let mut done: BTreeSet<String> = order.iter().cloned().collect();
        let mut stack = vec![(name, false)];
        while let Some((current, exiting)) = stack.pop() {
            if done.contains(current) {
                continue;
            }
            if exiting {
                visiting.remove(current);
                done.insert(current.into());
                order.push(current.into());
                continue;
            }
            ensure!(visiting.insert(current.into()), "Mission cycle: {current}");
            let Some(mission) = self.missions.get(current) else {
                bail!("Unknown mission: {current}")
            };
            stack.push((current, true));
            for parent in mission.depends_on.iter().rev() {
                stack.push((parent, false));
            }
        }
        Ok(())
    }
    pub fn resolve(&self, mission: &str) -> Result<ResolvedConfig> {
        self.validate()?;
        let mut order = Vec::new();
        self.visit(mission, &mut order, &mut BTreeSet::new())?;
        let selected = self
            .missions
            .get(mission)
            .ok_or_else(|| invalid(format!("Unknown mission: {mission}")))?;
        let mut sandbox = self.sandbox.clone();
        sandbox.mode = self.mode(selected);
        if sandbox.mode == SandboxMode::Offline {
            ensure!(
                self.permissions.network.is_empty() && self.audit.is_none(),
                "Offline missions forbid network requests and agent audits"
            );
            sandbox.provider = None;
        }
        let mut tools = BTreeMap::new();
        let mut include: BTreeSet<_> = self.sources.include.iter().cloned().collect();
        let mut checks = Vec::new();
        for name in &order {
            let m = self
                .missions
                .get(name)
                .ok_or_else(|| invalid(format!("Unknown mission: {name}")))?;
            for tool in &m.tools {
                tools.insert(
                    tool.clone(),
                    self.tools
                        .get(tool)
                        .ok_or_else(|| invalid(format!("Unknown tool: {tool}")))?
                        .clone(),
                );
            }
            include.extend(m.include.iter().cloned());
            checks.extend(m.checks.iter().cloned());
        }
        if let Some(inference) = &selected.inference {
            ensure!(
                self.dependencies.is_none(),
                "Inference images cannot prepare dependencies from private sources"
            );
            // Inheritance may widen the project scope but never the private check inputs.
            for path in inference.files.keys() {
                ensure!(
                    std::path::Path::new(path)
                        .ancestors()
                        .any(|ancestor| { ancestor.to_str().is_some_and(|s| include.contains(s)) }),
                    "Inference file outside selected project sources: {path}"
                );
            }
            include = inference.files.keys().cloned().collect();
        }
        Ok(ResolvedConfig {
            offline_check_inputs: selected.inference.is_some(),
            inference: selected.inference.clone(),
            storage: self.storage.clone(),
            dependencies: self.dependencies.clone(),
            audit: self.audit.clone(),
            schema_version: 1,
            name: self.name.clone(),
            mission: mission.into(),
            sources: Sources {
                include: include.into_iter().collect(),
                exclude: self.sources.exclude.clone(),
            },
            tools,
            checks,
            sandbox,
            resolved_missions: order,
            permissions: self.permissions.clone(),
            image: self.image.clone(),
            sync: self.sync.clone(),
        })
    }
}
impl ResolvedConfig {
    pub fn verify_inference_sources(&self, actual: &crate::sources::Snapshot) -> Result<()> {
        match (&self.inference, self.sandbox.mode) {
            (Some(inference), SandboxMode::InferenceOnly) => {
                ensure!(
                    self.offline_check_inputs && self.dependencies.is_none(),
                    "Inference requires an empty online project. Run lock, plan and apply"
                );
                inference.validate(&self.sources)?;
                ensure!(
                    self.sources.include.iter().eq(inference.files.keys())
                        && *actual == inference.files,
                    "Inference source paths, SHA-256 or executable bits differ from the approved files"
                );
            }
            (None, SandboxMode::Offline | SandboxMode::Provider) if !self.offline_check_inputs => {}
            _ => bail!("Inference source review required: reconcile with lock, plan and apply"),
        }
        Ok(())
    }
    pub(crate) fn validate_broker(&self) -> Result<()> {
        ensure!(
            self.image == Image::broker() && self.schema_version == 1,
            "Fixed broker image profile is required"
        );
        self.storage
            .as_ref()
            .ok_or_else(|| invalid("Broker storage missing".into()))?
            .validate()?;
        ensure!(
            self.sandbox.provider.is_none()
                && self.sandbox.mode == SandboxMode::Offline
                && self.tools.is_empty()
                && self.checks.is_empty()
                && self.dependencies.is_none()
                && self.audit.is_none()
                && self.permissions.network.is_empty()
                && self.permissions.filesystem.is_empty(),
            "Fixed broker configuration contains unsupported capabilities"
        );
        Ok(())
    }
}
pub fn resolve(value: Value, mission: &str) -> Result<Value> {
    Ok(serde_json::to_value(
        Config::from_value(value)?.resolve(mission)?,
    )?)
}

fn invalid(message: String) -> Error {
    Error::InvalidConfiguration { message }
}
