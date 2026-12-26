use crate::{
    config::{identifier, Permissions, Sandbox, SandboxMode},
    error::{ensure, Error, Result},
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
const READ_ONLY: &[&str] = &[
    "/nix/store",
    "/usr",
    "/bin",
    "/etc",
    "/proc",
    "/dev/urandom",
];
const READ_WRITE: &[&str] = &["/tmp", "/dev/null", "/sandbox/.codex", "/sandbox/workspace"];
const HOSTS: &[&str] = &["api.openai.com", "chatgpt.com", "auth.openai.com"];
const INFERENCE_HOST: &str = "chatgpt.com";
const INFERENCE_ROUTES: [(&str, &str, &str); 3] = [
    ("models", "GET", "/backend-api/codex/models"),
    ("responses", "POST", "/backend-api/codex/responses"),
    (
        "workspace-routing",
        "GET",
        "/backend-api/wham/accounts/check",
    ),
];

/// The operation list is part of the lock. A route change requires a new plan
/// even if the spelling of the selected mission stays the same.
pub(crate) fn network_contract(sandbox: &Sandbox) -> Result<Value> {
    let provider = sandbox.provider.as_deref();
    if let Some(name) = provider {
        identifier(name)?;
    }
    ensure!(
        (sandbox.mode == SandboxMode::Offline) == provider.is_none(),
        "Native network profile and provider disagree"
    );
    let (profile, operations, binding) = match sandbox.mode {
        SandboxMode::Offline => ("offline", Vec::<Value>::new(), Value::Null),
        SandboxMode::InferenceOnly => (
            "inference-only",
            INFERENCE_ROUTES.iter().map(|(id, method, path)|
                json!({"id":id,"host":INFERENCE_HOST,"port":443,"method":method,"path":path})).collect(),
            json!({"provider":provider,"host":INFERENCE_HOST,"port":443,
                "credential_keys":["CODEX_AUTH_ACCESS_TOKEN"],"config_keys":[]}),
        ),
        SandboxMode::Provider => (
            "legacy-provider",
            HOSTS.iter().map(|host| json!({"id":"full","host":host,"port":443,"method":"*","path":"/**"})).collect(),
            json!("provider-profile"),
        ),
    };
    let mut contract = json!({
        "profile":profile, "provider":provider, "credential_binding":binding,
        "provider_rules":if provider.is_some() {"identical-endpoints-only"} else {"forbidden"},
        "binary":provider.map(|_| "codex"), "descendants":provider.is_some(),
        "protocol":provider.map(|_| "rest"), "operations":operations,
    });
    if sandbox.mode == SandboxMode::InferenceOnly {
        contract["interactive"] = json!("landlock-codex-only-v1");
    }
    Ok(contract)
}

pub(crate) fn locked_network(desired: &Value) -> Result<Value> {
    let sandbox: Sandbox =
        serde_json::from_value(desired["evaluated"]["config"]["sandbox"].clone())?;
    let expected = network_contract(&sandbox)?;
    ensure!(
        desired["environment_lock"]["network"] == expected
            && desired["environment_lock"]["configuration"] == desired["evaluated"],
        "Configuration or network grants changed: run lock and review the plan before apply"
    );
    Ok(expected)
}

/// Older route-only locks can still be used to export a retained sandbox.
/// Starting an inference session requires the additional source review.
pub(crate) fn locked_inference(desired: &Value) -> Result<crate::config::Inference> {
    locked_network(desired)?;
    let config: crate::config::ResolvedConfig =
        serde_json::from_value(desired["evaluated"]["config"].clone())?;
    let actual = serde_json::from_value(desired["sources"].clone())?;
    config.verify_inference_sources(&actual)?;
    config
        .inference
        .ok_or_else(|| invalid("Missing inference review".into()))
}

pub(crate) fn inference_workspace(current: &Value) -> Result<crate::config::Inference> {
    let review = locked_inference(&current["desired_inputs"])?;
    ensure!(
        current["sandbox_mode"] == "inference-only"
            && current["host_sources"] == json!({})
            && (review.files.is_empty() || current.get("continuous").is_none()),
        "Inference requires an empty online source baseline"
    );
    Ok(review)
}

pub(crate) fn requested(config: &Value, binary: &str) -> Result<Value> {
    match crate::config::sandbox_mode(config)? {
        SandboxMode::Provider => native_policy(binary),
        SandboxMode::Offline => Ok(offline_policy()),
        SandboxMode::InferenceOnly => {
            inference_policy(binary, crate::state::text(&config["sandbox"], "provider")?)
        }
    }
}

pub(crate) fn observation_time() -> Result<u128> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| invalid("Host clock precedes the Unix epoch".into()))?
        .as_millis())
}

/// A pre-execution observation covers admission only. It cannot establish
/// how many requests were later made or what the receiver saw.
pub(crate) fn admission(
    started: u128,
    observed: &Value,
    requested: &Value,
    effective: &Value,
) -> Result<Value> {
    let generation = crate::state::text(observed, "runtime_generation")?;
    ensure!(
        crate::continuous::model::token(generation),
        "Invalid runtime generation"
    );
    let finished = observation_time()?;
    ensure!(
        finished >= started,
        "Host clock moved backwards during policy validation"
    );
    Ok(json!({
        "schema_version":1,
        "runtime_generation":generation,
        "requested_policy_sha256":crate::plan::digest(requested)?,
        "effective_policy_sha256":crate::plan::digest(effective)?,
        "started_unix_ms":started, "finished_unix_ms":finished,
        "decision_counts":null, "coverage_gaps":["traffic-not-observed"],
    }))
}

/// Historical provider policy. Only the default provider profile uses this.
pub fn native_policy(binary: &str) -> Result<Value> {
    let endpoints = HOSTS
        .iter()
        .map(|host| {
            json!({
                "host":host,"port":443,"protocol":"rest","enforcement":"enforce","access":"full"
            })
        })
        .collect();
    codex_policy(binary, endpoints)
}

/// Explicit REST grants for a static provider with no profile endpoints.
/// The provider binding authorizes credential use separately from network access.
pub fn inference_policy(binary: &str, provider: &str) -> Result<Value> {
    identifier(provider)?;
    let rules = INFERENCE_ROUTES
        .iter()
        .map(|(_, method, path)| json!({"allow":{"method":method,"path":path}}))
        .collect::<Vec<_>>();
    codex_policy(
        binary,
        vec![json!({
            "host":INFERENCE_HOST,"port":443,"protocol":"rest","enforcement":"enforce",
            "rules":rules,"credential_binding":{"provider":provider},
        })],
    )
}

fn codex_policy(binary: &str, endpoints: Vec<Value>) -> Result<Value> {
    let suffix = binary
        .strip_prefix("/nix/store/")
        .and_then(|s| s.strip_suffix("/bin/codex"))
        .ok_or_else(|| invalid("A Codex Nix path is required".into()))?;
    let (hash, name) = suffix
        .split_once('-')
        .ok_or_else(|| invalid("Invalid Nix identity".into()))?;
    ensure!(
        hash.len() == 32
            && hash
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
            && ["ladyshell-codex", "lab-codex"].contains(&name),
        "An exact Codex Nix path is required"
    );
    let mut policy = offline_policy();
    policy["network_policies"]["openai_codex"] = json!({
        "endpoints": endpoints, "binaries":[{"path":binary}]
    });
    Ok(policy)
}
fn strings(value: &Value) -> Result<BTreeSet<&str>> {
    value
        .as_array()
        .ok_or_else(|| invalid("A list of paths is required".into()))?
        .iter()
        .map(|v| {
            v.as_str()
                .ok_or_else(|| invalid("Path must be a string".into()))
        })
        .collect()
}
pub fn validate_effective(actual: &Value, binary: &str) -> Result<()> {
    let expected = native_policy(binary)?;
    validate_confinement(actual, &expected)?;
    validate_provider_network(actual, &expected, binary)
}

pub fn validate_inference_effective(actual: &Value, binary: &str, provider: &str) -> Result<()> {
    let expected = inference_policy(binary, provider)?;
    validate_confinement(actual, &expected)?;
    validate_provider_network(actual, &expected, binary)
}

pub fn offline_policy() -> Value {
    json!({"version":1,"landlock":{"compatibility":"hard_requirement"},"process":{"run_as_user":"sandbox","run_as_group":"sandbox"},"filesystem_policy":{"include_workdir":false,"read_only":READ_ONLY,"read_write":READ_WRITE},"network_policies":{}})
}

pub fn validate_offline_effective(actual: &Value) -> Result<()> {
    validate_networkless(actual, &offline_policy())
}

fn validate_networkless(actual: &Value, expected: &Value) -> Result<()> {
    validate_confinement(actual, expected)?;
    // OpenShell omits empty maps. Null and every nonempty map remain invalid.
    ensure!(
        actual
            .get("network_policies")
            .is_none_or(|v| v.as_object().is_some_and(|m| m.is_empty())),
        "Offline network rules must be empty"
    );
    Ok(())
}

fn validate_confinement(actual: &Value, expected: &Value) -> Result<()> {
    ensure!(
        actual
            .as_object()
            .is_some_and(|fields| fields.keys().all(|key| [
                "version",
                "landlock",
                "process",
                "filesystem_policy",
                "network_policies",
                "network_middlewares"
            ]
            .contains(&key.as_str()))),
        "Unknown policy field"
    );
    ensure!(
        actual["filesystem_policy"]
            .as_object()
            .is_some_and(|fields| fields.keys().all(|key| [
                "read_only",
                "read_write",
                "include_workdir"
            ]
            .contains(&key.as_str()))),
        "Unknown filesystem policy field"
    );
    for field in ["version", "landlock", "process"] {
        ensure!(
            actual.get(field) == expected.get(field),
            "Policy mismatch: {field}"
        );
    }
    let filesystem = &actual["filesystem_policy"];
    ensure!(
        filesystem["include_workdir"] == false,
        "include_workdir must remain false"
    );
    ensure!(
        strings(&filesystem["read_write"])?
            == strings(&expected["filesystem_policy"]["read_write"])?,
        "Write access mismatch"
    );
    let read = strings(&filesystem["read_only"])?;
    let required = strings(&expected["filesystem_policy"]["read_only"])?;
    let allowed: BTreeSet<_> = required
        .iter()
        .copied()
        .chain(["/lib", "/var/log"])
        .collect();
    ensure!(
        required.is_subset(&read) && read.is_subset(&allowed),
        "Read access mismatch"
    );
    ensure!(
        actual
            .get("network_middlewares")
            .is_none_or(|v| v.as_object().is_some_and(|m| m.is_empty())),
        "Unauthorized network middleware"
    );
    Ok(())
}
/// Overlapping rules are additive in OpenShell. Treat even provider-generated
/// entries as untrusted and compare the entire endpoint, including its binding.
pub(crate) fn validate_provider_network(
    actual: &Value,
    expected: &Value,
    binary: &str,
) -> Result<()> {
    let rules = actual["network_policies"]
        .as_object()
        .ok_or_else(|| invalid("Missing network rules".into()))?;
    let endpoints = expected["network_policies"]["openai_codex"]["endpoints"]
        .as_array()
        .ok_or_else(|| invalid("Missing reviewed endpoints".into()))?;
    ensure!(rules.contains_key("openai_codex"), "Missing Codex rule");
    // OpenShell 0.1.10 emits a name-only rule even when the bound static
    // provider contributes no endpoints. Never exempt a provider by prefix.
    let placeholder = endpoints
        .first()
        .and_then(|endpoint| endpoint["credential_binding"]["provider"].as_str())
        .map(|provider| format!("_provider_{}", provider.replace('-', "_")));
    for (name, rule) in rules {
        if placeholder.as_ref() == Some(name) && *rule == json!({"name":name}) {
            continue;
        }
        ensure!(
            rule.as_object()
                .is_some_and(|fields| fields
                    .keys()
                    .all(|key| ["name", "binaries", "endpoints"].contains(&key.as_str())))
                && rule.get("name").is_none_or(Value::is_string),
            "Unknown network rule field"
        );
        ensure!(
            rule["binaries"] == json!([{"path":binary}]),
            "Unauthorized network binary"
        );
        let grants = rule["endpoints"]
            .as_array()
            .ok_or_else(|| invalid("Missing endpoints".into()))?;
        ensure!(
            !grants.is_empty() && grants.iter().all(|grant| endpoints.contains(grant)),
            "Network endpoint exceeds the reviewed operations or credential binding"
        );
        if name == "openai_codex" {
            ensure!(
                endpoints.iter().all(|endpoint| grants.contains(endpoint)),
                "Missing Codex endpoint"
            );
        }
    }
    Ok(())
}
pub fn review(requests: &Permissions) -> Vec<Value> {
    review_for_mode(requests, SandboxMode::Provider)
}

pub(crate) fn review_for_mode(requests: &Permissions, mode: SandboxMode) -> Vec<Value> {
    let mut results = Vec::new();
    for request in &requests.network {
        let authorized = request.tool == "codex"
            && match mode {
                SandboxMode::Provider => HOSTS.contains(&request.host.as_str()),
                SandboxMode::InferenceOnly => request.host == INFERENCE_HOST,
                SandboxMode::Offline => false,
            }
            && request.port == 443;
        results.push(json!({"kind":"network","request":request,"authorized":authorized}));
    }
    for request in &requests.filesystem {
        let allowed = if request.access == "read" {
            READ_ONLY
        } else {
            READ_WRITE
        };
        results.push(json!({"kind":"filesystem","request":request,"authorized":allowed.contains(&request.path.as_str())}));
    }
    results
}
fn invalid(message: String) -> Error {
    Error::InvalidInput { message }
}

/// Closed network policy for the fixed WASI broker. Only the three separately
/// capped storage roots and /dev/null are writable; components get no ambient I/O.
pub fn broker_policy() -> Value {
    json!({"version":1,"landlock":{"compatibility":"hard_requirement"},
        "process":{"run_as_user":"sandbox","run_as_group":"sandbox"},
        "filesystem_policy":{"include_workdir":false,"read_only":READ_ONLY.iter().copied().chain(["/sandbox/workspace/project"]).collect::<Vec<_>>(),
            "read_write":["/dev/null", "/var/lib/ladyshell/broker/control",
                "/var/lib/ladyshell/broker/artifacts", "/var/lib/ladyshell/broker/incoming"]},
        "network_policies":{}})
}

pub fn validate_broker_effective(actual: &Value) -> Result<()> {
    validate_networkless(actual, &broker_policy())
}
