//! Assemble private test inputs only after capturing the online edits.
//! Delete the combined tree after checking. Its manifest omits the sandbox
//! ID so its receipts cannot authorize publication of the online edits.
use super::{atomic_json, export_digest, invalid, records, verified_inventory};
use crate::{
    config::ResolvedConfig,
    error::{ensure, Result},
    image, policy, run, snapshot, sources, state,
};
use serde_json::{json, Value};
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

pub(super) fn with_inputs<T>(
    directory: &Path,
    current: &Value,
    export: &Path,
    check: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    if !run::inference_only(current) || policy::inference_workspace(current)?.files.is_empty() {
        return check(export);
    }
    let desired = &current["desired_inputs"];
    let config: ResolvedConfig = serde_json::from_value(desired["evaluated"]["config"].clone())?;
    let host = Path::new(state::text(desired, "project")?);
    with_pins(
        directory,
        host,
        &config.sources,
        export,
        |snapshot| config.verify_inference_sources(snapshot),
        check,
    )
}

pub(super) fn with_pins<T>(
    directory: &Path,
    host: &Path,
    sources: &sources::Sources,
    export: &Path,
    validate: impl Fn(&sources::Snapshot) -> Result<()>,
    check: impl FnOnce(&Path) -> Result<T>,
) -> Result<T> {
    let (edits, original) = verified_inventory(export)?;
    let staging = tempfile::Builder::new()
        .prefix("private-check-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(directory)?;
    let project = staging.path().join("project");
    fs::create_dir(&project)?;
    let mut expected = sources::snapshot(host, sources, Some(&project))?;
    validate(&expected)?;
    for (name, entry) in edits {
        let (actual, bytes) = snapshot::local_bytes(&export.join("project"), &name)?;
        ensure!(
            actual == entry,
            "Online edit changed before offline verification"
        );
        // Exclusive creation rejects both direct overwrites and file/directory conflicts.
        image::write_source(&project, &name, &bytes, entry.executable)?;
        expected.insert(
            name,
            sources::FileRecord {
                sha256: entry.sha256,
                executable: entry.executable,
            },
        );
    }
    let merged = records(&snapshot::inventory(&project)?);
    ensure!(merged == json!(expected), "Private input inventory changed");
    atomic_json(
        &staging.path().join("manifest.json"),
        &json!({
            "schema_version":2, "files":merged
        }),
    )?;
    let digest = export_digest(staging.path())?;
    let checked = check(staging.path());
    let unchanged = export_digest(staging.path());
    staging.close()?;
    let result = checked?;
    ensure!(
        unchanged? == digest && export_digest(export)? == original,
        "Check inputs changed during offline verification"
    );
    validate(&sources::snapshot(host, sources, None)?)?;
    Ok(result)
}
