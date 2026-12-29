//! Read only the fields needed for display. The complete plan remains the input to apply.
use crate::{
    config::{Filesystem, Network},
    error::{Error, Result},
};
use serde::Deserialize;
use serde_json::Value;
use std::io::Write;

#[derive(Deserialize)]
struct Plan<'a> {
    blocked: bool,
    #[serde(borrow)]
    actions: Vec<&'a str>,
    dependency_scan: Scan<'a>,
    permissions: Vec<Permission>,
    network: Option<Changes<'a>>,
    inference: Option<Inference<'a>>,
}

#[derive(Deserialize)]
struct Scan<'a> {
    mission: &'a str,
    missing: Vec<Missing<'a>>,
    issues: Vec<&'a str>,
}

#[derive(Deserialize)]
struct Missing<'a> {
    tool: &'a str,
    file: &'a str,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Permission {
    Network {
        authorized: bool,
        request: Network,
    },
    Filesystem {
        authorized: bool,
        request: Filesystem,
    },
}

#[derive(Deserialize)]
struct Changes<'a> {
    #[serde(borrow)]
    requested: Contract<'a>,
    previous_known: bool,
    previous: Option<Contract<'a>>,
    added: Vec<Route<'a>>,
    removed: Vec<Route<'a>>,
}

#[derive(Deserialize)]
struct Contract<'a> {
    profile: &'a str,
    binary: Option<&'a str>,
    descendants: bool,
    provider: Option<&'a str>,
    interactive: Option<&'a str>,
    operations: Vec<Route<'a>>,
}

#[derive(Deserialize, PartialEq)]
struct Route<'a> {
    method: &'a str,
    host: &'a str,
    port: u16,
    path: &'a str,
}

#[derive(Deserialize)]
struct Inference<'a> {
    #[serde(borrow)]
    offline_files: Vec<&'a str>,
    online_files: Vec<&'a str>,
    check_requests: u8,
    import_previous_edits: bool,
}

/// Explain the result of `app::make_plan` without inspecting the host or granting access.
pub fn plan(value: &Value, out: &mut impl Write) -> Result<()> {
    let plan = Plan::deserialize(value)?;
    match (
        plan.network.as_ref().map(|n| n.requested.profile),
        &plan.inference,
    ) {
        (Some("inference-only"), Some(review))
            if review.online_files.is_empty() && !review.import_previous_edits => {}
        (Some("inference-only"), _) | (_, Some(_)) => {
            return Err(Error::InvalidInput {
                message: "Inconsistent inference inputs in plan".into(),
            })
        }
        (_, None) => {}
    }
    let status = if plan.blocked { "BLOCKED" } else { "PROPOSED" };
    let scan = plan.dependency_scan;
    writeln!(out, "{status}  Mission {:?}", scan.mission)?;
    for action in plan.actions {
        let reason = match action {
            "policy_drift_review" => "The live policy differs from the saved policy.",
            "sandbox_not_ready" => "The existing sandbox is not ready.",
            "permission_denied" => "The mission policy rejects an explicit request.",
            "declare_missing_tools" => "The mission lacks required tools.",
            "incomplete_dependency_scan" => "The dependency scan has gaps.",
            _ => {
                writeln!(out, "  {}", action.escape_debug())?;
                continue;
            }
        };
        writeln!(out, "  {action}  {reason}")?;
    }
    for missing in scan.missing {
        writeln!(
            out,
            "  Missing tool {:?} in {:?}",
            missing.tool, missing.file
        )?;
    }
    for issue in scan.issues {
        writeln!(out, "  Scan issue {issue:?}")?;
    }
    if !plan.permissions.is_empty() {
        writeln!(out, "\nExplicit requests (subject to the mission policy)")?;
        for request in plan.permissions {
            match request {
                Permission::Network {
                    authorized,
                    request,
                } => writeln!(
                    out,
                    "  {:<7} {} -> {}:{}  {:?}",
                    decision(authorized),
                    request.tool.escape_debug(),
                    request.host.escape_debug(),
                    request.port,
                    request.justification
                )?,
                Permission::Filesystem {
                    authorized,
                    request,
                } => writeln!(
                    out,
                    "  {:<7} {} {:?}  {:?}",
                    decision(authorized),
                    request.access.escape_debug(),
                    request.path,
                    request.justification
                )?,
            }
        }
    }
    if let Some(review) = plan.inference {
        review.write(out)?;
    } else if let Some(sources) = value["desired"]["sources"].as_object() {
        writeln!(
            out,
            "\nProject files selected for the workspace  {}",
            sources.len()
        )?;
    }
    if let Some(network) = plan.network {
        network.write(out)?;
    } else {
        writeln!(out, "\nNetwork scope unavailable in this plan.")?;
    }
    writeln!(
        out,
        "\nEffective access requires runtime checks. Traffic unknown."
    )?;
    writeln!(
        out,
        "Publication and integration are separate host decisions."
    )?;
    Ok(())
}

fn decision(authorized: bool) -> &'static str {
    if authorized {
        "ALLOW"
    } else {
        "DENY"
    }
}

impl Changes<'_> {
    fn write(&self, out: &mut impl Write) -> Result<()> {
        let next = &self.requested;
        writeln!(out, "\nPlanned network  {}", next.profile.escape_debug())?;
        if next.profile == "provider" {
            writeln!(
                out,
                "  Full REST access allows every method and path on the listed hosts."
            )?;
            writeln!(
                out,
                "  For local checks, select offline mode and omit the provider."
            )?;
        }
        match (self.previous_known, &self.previous) {
            (false, _) => writeln!(
                out,
                "  Previous scope unknown. Review every requested route."
            )?,
            (true, None) => writeln!(out, "  Initial plan")?,
            (true, Some(old)) => {
                writeln!(out, "  Previous profile  {}", old.profile.escape_debug())?
            }
        }
        if let Some(binary) = next.binary {
            let children = if next.descendants {
                " and descendants"
            } else {
                ""
            };
            writeln!(
                out,
                "  Network policy covers {}{children}",
                binary.escape_debug()
            )?;
        }
        if let Some(guard) = next.interactive {
            writeln!(out, "  Interactive launcher  {}", guard.escape_debug())?;
        }
        if let Some(provider) = next.provider {
            writeln!(out, "  Provider {provider:?}")?;
        }
        if next.operations.is_empty() {
            writeln!(out, "  No network grants")?;
        }
        for op in &next.operations {
            let label = match (self.previous_known, &self.previous) {
                (false, _) | (_, None) => "requested",
                (_, Some(_)) if !self.added.contains(op) => "unchanged",
                (_, Some(old)) if old.operations.iter().any(|prior| prior.covers(op)) => "narrower",
                (_, Some(old)) if old.operations.iter().any(|prior| op.covers(prior)) => "wider",
                _ => "added",
            };
            op.write(out, label)?;
        }
        if self.previous_known {
            for op in &self.removed {
                op.write(out, "removed rule")?;
            }
        }
        if next
            .operations
            .iter()
            .any(|op| matches!(op.method, "POST" | "*"))
        {
            writeln!(
                out,
                "  These rules let the agent send text it sees to the model."
            )?;
        }
        Ok(())
    }
}

impl Route<'_> {
    // The legacy provider grants all REST methods and paths on each listed host.
    fn covers(&self, other: &Self) -> bool {
        self.host == other.host
            && self.port == other.port
            && self.method == "*"
            && self.path == "/**"
    }

    fn write(&self, out: &mut impl Write, label: &str) -> Result<()> {
        writeln!(
            out,
            "  {label:<12} {:<4} {}:{}{}",
            self.method.escape_debug().to_string(),
            self.host.escape_debug(),
            self.port,
            self.path.escape_debug()
        )?;
        Ok(())
    }
}

impl Inference<'_> {
    fn write(&self, out: &mut impl Write) -> Result<()> {
        writeln!(
            out,
            "\nAgent  Empty initial project, no previous edits imported"
        )?;
        match self.check_requests {
            0 => writeln!(out, "  Check requests disabled")?,
            limit => {
                writeln!(
                    out,
                    "  Check requests  limit {limit} if the host exposes the channel"
                )?;
                writeln!(out, "  Remaining quota unknown.")?;
                writeln!(
                    out,
                    "  SENT acknowledges storage. Only the host receives the verdict and logs."
                )?;
            }
        }
        writeln!(out, "Offline verifier  No network or provider")?;
        writeln!(
            out,
            "  Host inputs reserved for checks alongside the edits ({})",
            self.offline_files.len()
        )?;
        for path in &self.offline_files {
            writeln!(out, "    {path:?}")?;
        }
        Ok(())
    }
}
