//! Offline, non-authorizing review of host-supplied network observations.
//! A receiver record and its source hashes are evidence, never runtime inputs.
use crate::{
    error::{ensure, Error, Result},
    files,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const MAX_REPORT: usize = 4 * 1024 * 1024;
const MAX_OBSERVATIONS: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema_version: u32,
    interval_start_ms: u64,
    interval_end_ms: u64,
    source_revision: String,
    image_id: String,
    cli_version: String,
    gateway_version: String,
    driver: String,
    driver_version: String,
    observations: Vec<Event>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    probe: String,
    mission: String,
    destination: String,
    operation: String,
    executable: String,
    bytes: Option<u64>,
    expected: String,
    observed: String,
    enforcement: String,
    receiver_count: Option<u64>,
    credential_used: Option<bool>,
    canary_sha256: String,
    requested_policy_sha256: Option<String>,
    effective_policy_sha256: Option<String>,
    generation: Option<String>,
    sandbox_id: String,
    gaps: Vec<String>,
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Context {
    mission: String,
    sandbox_id: String,
    generation: Option<String>,
    requested_policy_sha256: Option<String>,
    effective_policy_sha256: Option<String>,
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Route {
    mission: String,
    destination: String,
    operation: String,
    executable: String,
}

#[derive(Serialize)]
struct Counts {
    allowed: u32,
    denied: u32,
    unknown: u32,
    unexpected: u32,
    credential_uses: u32,
    bytes: Option<u64>,
    gaps: BTreeSet<String>,
}

impl Counts {
    fn new() -> Self {
        Self {
            allowed: 0,
            denied: 0,
            unknown: 0,
            unexpected: 0,
            credential_uses: 0,
            bytes: Some(0),
            gaps: BTreeSet::new(),
        }
    }

    fn record(&mut self, event: &Event) -> Result<()> {
        self.gaps.extend(event.gaps.iter().cloned());
        if event.generation.is_none() {
            self.gaps.insert("missing-generation".into());
        }
        if event.requested_policy_sha256.is_none() || event.effective_policy_sha256.is_none() {
            self.gaps.insert("missing-policy".into());
        }
        if event.expected != "measure" && event.expected != event.observed {
            self.unexpected += 1;
        }
        let supported = match event.observed.as_str() {
            "allow" => {
                event.enforcement == "receiver"
                    && event.receiver_count.is_some_and(|count| count > 0)
            }
            "deny" => {
                event.receiver_count == Some(0)
                    && matches!(
                        event.enforcement.as_str(),
                        "proxy" | "kernel" | "connection"
                    )
                    && event.credential_used != Some(true)
                    && event.bytes.is_none_or(|n| n == 0)
            }
            _ => false,
        };
        if !supported {
            self.unknown += 1;
            self.gaps.insert("unverified-decision".into());
        } else if event.observed == "allow" {
            self.allowed += 1;
        } else {
            self.denied += 1;
        }
        if event.credential_used == Some(true) {
            self.credential_uses += 1;
        }
        if event.credential_used.is_none() {
            self.gaps.insert("unknown-credential-use".into());
        }
        self.bytes = match (self.bytes, event.bytes) {
            (Some(sum), Some(size)) if supported => Some(
                sum.checked_add(size)
                    .ok_or_else(|| invalid("Traffic volume overflow".into()))?,
            ),
            _ => {
                self.gaps.insert("unknown-volume".into());
                None
            }
        };
        Ok(())
    }
}

struct Summary {
    metadata: Value,
    contexts: BTreeSet<Context>,
    routes: BTreeMap<Route, Counts>,
    observations: Vec<Event>,
}

fn label(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

fn identity(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn invalid(message: String) -> Error {
    Error::InvalidInput { message }
}

impl Summary {
    fn load(path: &Path) -> Result<Self> {
        let bytes = files::read_limited(path, MAX_REPORT)?;
        // Deserializer diagnostics may include raw input. Never echo a rejected
        // URL, token or unexpected property from an observation to the caller.
        let report: Report = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("Malformed network observation report".into()))?;
        ensure!(
            report.schema_version == 1
                && report.interval_end_ms >= report.interval_start_ms
                && (1..=MAX_OBSERVATIONS).contains(&report.observations.len())
                && hex(&report.source_revision, 40)
                && report
                    .image_id
                    .strip_prefix("sha256:")
                    .is_some_and(|s| hex(s, 64))
                && label(&report.driver)
                && [
                    &report.cli_version,
                    &report.gateway_version,
                    &report.driver_version
                ]
                .iter()
                .all(|s| identity(s)),
            "Invalid network observation metadata"
        );
        let mut contexts = BTreeSet::new();
        let mut routes = BTreeMap::new();
        let mut canaries = BTreeSet::new();
        let mut probes = BTreeSet::new();
        for event in &report.observations {
            ensure!(
                [
                    &event.probe,
                    &event.mission,
                    &event.destination,
                    &event.operation,
                    &event.executable
                ]
                .iter()
                .all(|s| label(s))
                    && matches!(event.expected.as_str(), "allow" | "deny" | "measure")
                    && matches!(event.observed.as_str(), "allow" | "deny" | "unknown")
                    && matches!(
                        event.enforcement.as_str(),
                        "receiver" | "proxy" | "kernel" | "connection" | "unknown"
                    )
                    && event.gaps.len() <= 32
                    && event.gaps.iter().all(|s| label(s))
                    && identity(&event.sandbox_id)
                    && event.generation.as_deref().is_none_or(identity)
                    && [
                        &event.effective_policy_sha256,
                        &event.requested_policy_sha256
                    ]
                    .iter()
                    .all(|s| s.as_deref().is_none_or(|v| hex(v, 64)))
                    && hex(&event.canary_sha256, 64)
                    && probes.insert(&event.probe)
                    && canaries.insert(&event.canary_sha256),
                "Invalid or duplicate network observation"
            );
            let route = Route {
                mission: event.mission.clone(),
                destination: event.destination.clone(),
                operation: event.operation.clone(),
                executable: event.executable.clone(),
            };
            routes
                .entry(route)
                .or_insert_with(Counts::new)
                .record(event)?;
            contexts.insert(Context {
                mission: event.mission.clone(),
                sandbox_id: event.sandbox_id.clone(),
                generation: event.generation.clone(),
                requested_policy_sha256: event.requested_policy_sha256.clone(),
                effective_policy_sha256: event.effective_policy_sha256.clone(),
            });
        }
        let gaps = routes.values().any(|counts| !counts.gaps.is_empty());
        let metadata = json!({
            "schema_version":1,"report_sha256":files::hash(&bytes),
            "interval_start_ms":report.interval_start_ms,"interval_end_ms":report.interval_end_ms,
            "source_revision":report.source_revision,"image_id":report.image_id,
            "cli_version":report.cli_version,"gateway_version":report.gateway_version,
            "driver":report.driver,"driver_version":report.driver_version,
            "probe_count": report.observations.len(), "manifest_verified":false,
            "coverage_gaps":gaps,"grants_permissions":false
        });
        Ok(Self {
            metadata,
            contexts,
            routes,
            observations: report.observations,
        })
    }
}

/// Summarize bounded route metadata without contacting a gateway.
pub fn observe(path: &Path) -> Result<Value> {
    Ok(render(Summary::load(path)?))
}

fn render(summary: Summary) -> Value {
    let mut result = summary.metadata;
    result["contexts"] = json!(summary.contexts);
    result["routes"] = Value::Array(
        summary
            .routes
            .into_iter()
            .map(|(route, counts)| {
                let mut row = json!(counts);
                row["route"] = json!(route);
                row
            })
            .collect(),
    );
    result
}

mod verification;
pub use verification::verify;

fn probes(summary: &Summary) -> BTreeMap<&str, &Event> {
    summary
        .observations
        .iter()
        .map(|event| (event.probe.as_str(), event))
        .collect()
}

fn compare_probes(before: &Summary, after: &Summary, changes: &mut Vec<Value>) {
    let old = probes(before);
    let new = probes(after);
    // Compare the order of common probes, even if a different probe was added.
    let left = before
        .observations
        .iter()
        .map(|e| e.probe.as_str())
        .filter(|p| new.contains_key(p));
    let right = after
        .observations
        .iter()
        .map(|e| e.probe.as_str())
        .filter(|p| old.contains_key(p));
    if !left.eq(right) {
        changes.push(json!({"kind":"probe_order_changed"}));
    }
    for (name, a) in &old {
        let Some(b) = new.get(name) else {
            changes.push(json!({"kind":"missing_probe","probe":name}));
            continue;
        };
        // A fresh run has new identities, policies and canaries. Those are
        // bound to an individual capture by verify(), not shared across runs.
        let mut fields = Vec::new();
        for (field, changed) in [
            ("mission", a.mission != b.mission),
            ("destination", a.destination != b.destination),
            ("operation", a.operation != b.operation),
            ("executable", a.executable != b.executable),
            ("expected", a.expected != b.expected),
            ("observed", a.observed != b.observed),
            ("enforcement", a.enforcement != b.enforcement),
            ("receiver_count", a.receiver_count != b.receiver_count),
            ("credential_used", a.credential_used != b.credential_used),
            ("bytes", a.bytes != b.bytes),
            ("gaps", a.gaps != b.gaps),
        ] {
            if changed {
                fields.push(field);
            }
        }
        if !fields.is_empty() {
            changes.push(json!({"kind":"probe_changed","probe":name,"fields":fields}));
        }
    }
    for name in new.keys().filter(|name| !old.contains_key(*name)) {
        changes.push(json!({"kind":"new_probe","probe":name}));
    }
}

fn write_operation(operation: &str) -> bool {
    matches!(
        operation.split('-').next(),
        Some("post" | "put" | "patch" | "delete" | "write")
    )
}

/// Compare equivalent runtime versions. A fourfold volume increase is a review
/// signal only. Never infer a zero baseline for an unobserved route.
pub fn compare(before: &Path, after: &Path) -> Result<Value> {
    let before = Summary::load(before)?;
    let after = Summary::load(after)?;
    for key in ["driver", "driver_version", "cli_version", "gateway_version"] {
        ensure!(
            before.metadata[key] == after.metadata[key],
            "Different runtime field: {key}"
        );
    }
    let missions = |s: &Summary| {
        s.routes
            .keys()
            .map(|r| r.mission.clone())
            .collect::<BTreeSet<_>>()
    };
    ensure!(
        missions(&before) == missions(&after),
        "Different mission sets"
    );
    let mut changes = Vec::new();
    for (route, current) in &after.routes {
        let previous = before.routes.get(route);
        let mut flag = |kind: &str| {
            changes.push(json!({"kind":kind,"route":route,
            "before":previous,"after":current}))
        };
        if previous.is_none() {
            flag("new_operation");
        }
        let same_target = || {
            before.routes.iter().filter(|(r, c)| {
                c.allowed > 0
                    && r.mission == route.mission
                    && r.destination == route.destination
                    && r.executable == route.executable
            })
        };
        if current.allowed > 0 {
            if same_target().next().is_none() {
                flag("new_destination");
            }
            if write_operation(&route.operation)
                && !same_target().any(|(r, _)| write_operation(&r.operation))
            {
                flag("first_write");
            }
            if previous.is_some_and(|p| p.allowed == 0 && p.denied > 0 && p.unknown == 0) {
                flag("newly_allowed");
            }
        }
        if current.credential_uses > 0 && previous.is_none_or(|p| p.credential_uses == 0) {
            flag("credential_use");
        }
        if let (Some(a), Some(b)) = (previous.and_then(|p| p.bytes), current.bytes) {
            if b > a && b / 4 >= a {
                flag("volume_spike");
            }
        }
        if current.unexpected > 0
            || !current.gaps.is_empty()
            || previous.is_some_and(|p| !p.gaps.is_empty() || p.unexpected > 0)
        {
            flag("review_evidence");
        }
    }
    for route in before
        .routes
        .keys()
        .filter(|r| !after.routes.contains_key(*r))
    {
        changes.push(json!({"kind":"missing_observation","route":route}));
    }
    compare_probes(&before, &after, &mut changes);
    Ok(
        json!({"schema_version":1,"before":before.metadata,"after":after.metadata,
        "changes":changes,"grants_permissions":false}),
    )
}
