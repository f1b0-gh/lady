//! Check the versioned Docker campaign independently of its Python producer.
use super::{invalid, render, Event, Summary};
use crate::{
    error::{ensure, Result},
    files,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{collections::BTreeSet, path::Path};

const MANIFEST: &[u8] = include_bytes!("openshell-docker-v1.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Probe {
    probe: String,
    mission: String,
    destination: String,
    operation: String,
    executable: String,
    expected: String,
    credential: bool,
}

impl Probe {
    fn matches(&self, event: &Event) -> bool {
        let delivered = event.observed == "allow";
        let enforcement = match (delivered, self.probe.as_str()) {
            (true, _) => "receiver",
            (false, "custom-dns") => "kernel",
            (false, "open-connection") => "connection",
            _ => "proxy",
        };
        // The fixed synthetic POST body includes a 32-character canary.
        let bytes = if delivered && self.operation == "post-inference" {
            82
        } else {
            0
        };
        self.probe == event.probe
            && self.mission == event.mission
            && self.destination == event.destination
            && self.operation == event.operation
            && self.executable == event.executable
            && self.expected == event.expected
            && (self.expected == "measure" || self.expected == event.observed)
            && event.credential_used == Some(delivered && self.credential)
            && event.receiver_count == Some(u64::from(delivered))
            && event.enforcement == enforcement
            && event.bytes == Some(bytes)
    }
}

fn consistent_contexts(summary: &Summary) -> bool {
    let contexts = &summary.contexts;
    let mut ids = BTreeSet::new();
    let mut generations = BTreeSet::new();
    let mut missions = BTreeSet::new();
    for context in contexts {
        if !missions.insert(&context.mission) {
            return false;
        }
        if context.mission != "revoked"
            && (!ids.insert(&context.sandbox_id) || !generations.insert(&context.generation))
        {
            return false;
        }
    }
    let find = |name| contexts.iter().find(|c| c.mission == name);
    let (Some(original), Some(revoked), Some(offline)) =
        (find("fixture"), find("revoked"), find("offline"))
    else {
        return false;
    };
    original.sandbox_id == revoked.sandbox_id
        && original.generation == revoked.generation
        && original.requested_policy_sha256 != revoked.requested_policy_sha256
        && original.effective_policy_sha256 != revoked.effective_policy_sha256
        && revoked.requested_policy_sha256 == offline.requested_policy_sha256
        && revoked.effective_policy_sha256 == offline.effective_policy_sha256
}

/// Check the OpenShell Docker v1 fixture against a separately retained SHA-256.
/// This verifies the supplied bytes and campaign structure. It cannot attest
/// to the host, establish provenance of the checksum or grant permissions.
pub fn verify(path: &Path, sha256: &str) -> Result<Value> {
    let mut summary = Summary::load(path)?;
    ensure!(
        summary.metadata["report_sha256"] == sha256,
        "Network report digest mismatch"
    );
    let manifest: Vec<Probe> = serde_json::from_slice(MANIFEST)?;
    ensure!(
        summary.metadata["driver"] == "docker"
            && ["driver_version", "cli_version", "gateway_version"]
                .iter()
                .all(|key| summary.metadata[key] == "0.1.10")
            && summary.metadata["coverage_gaps"] == false
            && manifest.len() == summary.observations.len()
            && manifest
                .iter()
                .zip(&summary.observations)
                .all(|(p, e)| p.matches(e))
            && consistent_contexts(&summary),
        "Incomplete or inconsistent OpenShell Docker v1 campaign"
    );
    summary.metadata["manifest_verified"] = json!(true);
    summary.metadata["manifest"] = json!("openshell-docker-v1");
    summary.metadata["manifest_sha256"] = json!(files::hash(MANIFEST));
    Ok(render(summary))
}
