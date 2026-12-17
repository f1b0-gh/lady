use crate::{
    config::{relative_path, ResolvedConfig},
    environment_lock,
    error::{ensure, Error, Result},
    files, policy,
    process::capture,
    sources::{self, Snapshot},
    state::text,
};
use serde_json::{json, Value};
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    time::Duration,
};
mod archive;
mod broker;
pub use archive::archive_image_id;
fn run(args: &[&str], timeout: u64) -> Result<String> {
    let (name, rest) = args
        .split_first()
        .ok_or_else(|| invalid("Empty command".into()))?;
    let mut command = Command::new(name);
    command.args(rest);
    Ok(String::from_utf8(capture(
        command,
        Duration::from_secs(timeout),
        8 * 1024 * 1024,
    )?)?
    .trim()
    .into())
}
pub fn load_archive(archive: &str, image_id: &str) -> Result<()> {
    run(&["docker", "load", "-i", archive], 180)?;
    ensure!(
        run(
            &["docker", "image", "inspect", image_id, "--format", "{{.Id}}"],
            30
        )? == image_id,
        "Loaded image identity mismatch"
    );
    Ok(())
}
fn stage_project(desired: &Value, config: &ResolvedConfig, source: &Path) -> Result<Snapshot> {
    ensure!(
        config.inference.is_some()
            == (config.sandbox.mode == crate::config::SandboxMode::InferenceOnly),
        "Source mode differs from the inference review"
    );
    // Never materialize host check inputs in an image build directory or the Nix store.
    let actual = sources::snapshot(
        Path::new(text(desired, "project")?),
        &config.sources,
        config.inference.is_none().then_some(source),
    )?;
    config.verify_inference_sources(&actual)?;
    ensure!(
        serde_json::to_value(&actual)? == desired["sources"],
        "Sources changed since plan"
    );
    if config.inference.is_some() {
        ensure!(
            fs::read_dir(source)?.next().is_none(),
            "Inference staging directory is not empty"
        );
        return Ok(Snapshot::new());
    }
    Ok(actual)
}

pub fn build(desired: &Value, directory: &Path, migration: Option<&Value>) -> Result<Value> {
    let config: ResolvedConfig = serde_json::from_value(desired["evaluated"]["config"].clone())?;
    if config.image == crate::config::Image::broker() {
        return broker::build(desired, directory, migration);
    }
    ensure!(
        config.image == crate::config::Image::default(),
        "Unsupported image profile"
    );
    policy::locked_network(desired)?;
    let staging = tempfile::Builder::new()
        .prefix("build-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(directory)?;
    let mut source = staging.path().join("project");
    fs::create_dir(&source)?;
    let actual = stage_project(desired, &config, &source)?;
    let out = staging.keep();
    if let Some(migration) = migration {
        ensure!(
            config.inference.is_none(),
            "Cannot merge a previous workspace into a pinned inference image"
        );
        let base: Snapshot = serde_json::from_value(migration["base"].clone())?;
        let remote: Snapshot = serde_json::from_value(migration["remote"].clone())?;
        let chosen = crate::merge::merge_files(&base, &actual, &remote)?;
        let merged = out.join("merged-project");
        fs::create_dir(&merged)?;
        for (name, record) in chosen {
            relative_path(&name)?;
            let origin = if record.origin == "remote" {
                Path::new(text(migration, "directory")?)
            } else {
                &source
            };
            let data = files::read_limited(&origin.join(&name), 16 * 1024 * 1024)?;
            ensure!(
                files::hash(&data) == record.sha256,
                "Merge source changed: {name}"
            );
            write_source(&merged, &name, &data, record.executable)?;
        }
        source = merged;
    }
    for name in ["codex", "codex-code-mode-host", "ladyshell"] {
        let record = &desired["artifacts"][name];
        let original = Path::new(text(record, "path")?);
        let mut input = files::open_regular(original)?.take(1024 * 1024 * 1024 + 1);
        let target = out.join(name);
        let mut output = File::create(&target)?;
        let size = std::io::copy(&mut input, &mut output)?;
        ensure!(size <= 1024 * 1024 * 1024, "Artifact is too large");
        drop(output);
        ensure!(
            environment_lock::artifact_hash(&target)? == text(record, "sha256")?,
            "Artifact changed since plan: {name}"
        );
    }
    environment_lock::atomic_json(&out.join("config.json"), &config)?;
    let dependencies = if let Some(dependencies) = &config.dependencies {
        let staged = sources::snapshot(&source, &config.sources, None)?;
        let inventory = crate::deps::scan_snapshot(&source, &staged)?;
        ensure!(
            serde_json::to_value(&inventory.inputs)? == desired["dependency_inventory"]["inputs"],
            "Dependency manifests changed since plan; explicitly replan"
        );
        let preparation =
            crate::deps::prepare::plan(&source, &staged, dependencies, &config.tools)?;
        files::publish_json(&out.join("preparation.json"), &preparation, false)?;
        Some(json!({"schema_version":1,
            "preparation_sha256":files::hash(&files::read_limited(&out.join("preparation.json"), 16 * 1024 * 1024)?),
            "manifest_inputs":inventory.inputs,"tools":config.tools,
            "projects":dependencies.projects,"allowed_hosts":dependencies.allowed_hosts}))
    } else {
        None
    };
    let resources = Path::new(text(desired, "resources")?);
    let nix = resources.join("nix");
    let mut command = Command::new("nix");
    command
        .args([
            "--extra-experimental-features",
            "nix-command flakes",
            "build",
            "--impure",
            "--no-link",
            "--print-out-paths",
            "--file",
        ])
        .arg(nix.join("build.nix"));
    for (name, value) in [
        ("flakePath", nix),
        ("configPath", out.join("config.json")),
        ("sourcePath", source.clone()),
        ("codexPath", out.join("codex")),
        ("codexHostPath", out.join("codex-code-mode-host")),
        ("runtimePath", out.join("ladyshell")),
    ] {
        command.arg("--argstr").arg(name).arg(value);
    }
    if dependencies.is_some() {
        command
            .arg("--argstr")
            .arg("preparationPath")
            .arg(out.join("preparation.json"))
            .args(["--option", "sandbox", "true"]);
    }
    let archive = String::from_utf8(capture(command, Duration::from_secs(900), 8 * 1024 * 1024)?)?;
    let archive = archive.trim();
    ensure!(
        archive.starts_with("/nix/store/") && !archive.contains('\n'),
        "Unexpected Nix output"
    );
    let image_id = archive_image_id(Path::new(archive))?;
    load_archive(archive, &image_id)?;
    let uid = run(
        &[
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            &image_id,
            "/bin/id",
            "-u",
        ],
        30,
    )?;
    ensure!(uid == "10001", "Incorrect image identity");
    run(
        &[
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            &image_id,
            "/bin/test",
            "-w",
            ".",
        ],
        30,
    )?;
    for (tool, spec) in &config.tools {
        let executable = if tool == "rust" { "rustc" } else { tool };
        let binary = format!("/bin/{executable}");
        let probe: Vec<&str> = match tool.as_str() {
            "zig" | "openssl" => vec![&binary, "version"],
            "perl" => vec![&binary, "-e", "printf '%vd', $^V"],
            "pydantic" | "jsonschema" | "setuptools" => vec![
                "/bin/python3",
                "-P",
                "-c",
                "import importlib.metadata, sys; print(importlib.metadata.version(sys.argv[1]))",
                tool,
            ],
            "tpm2-tss" => vec!["/bin/pkg-config", "--modversion", "tss2-esys"],
            _ => vec![&binary, "--version"],
        };
        // Trusted version probes must not import Python modules from project sources.
        let mut command = vec![
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--workdir",
            "/tmp",
            &image_id,
        ];
        command.extend(probe);
        let version = run(&command, 30)?;
        ensure!(
            tool_version_matches(executable, &version, &spec.version),
            "Incorrect effective version: {tool}"
        );
        if tool == "rust" {
            let cargo = run(
                &[
                    "docker",
                    "run",
                    "--rm",
                    "--network",
                    "none",
                    &image_id,
                    "/bin/cargo",
                    "--version",
                ],
                30,
            )?;
            // Cargo is pinned by the same Nix closure. Its patch release need not
            // equal rustc's (e.g. Rust 1.98.1 ships Cargo 1.98.0).
            ensure!(
                cargo.split_whitespace().next() == Some("cargo"),
                "Cargo is unavailable in the Rust toolchain"
            );
        }
    }
    let binary = run(
        &[
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            &image_id,
            "/bin/readlink",
            "-f",
            "/usr/local/bin/codex",
        ],
        30,
    )?;
    run(
        &[
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            &image_id,
            "/usr/local/bin/ladyshell",
            "--version",
        ],
        30,
    )?;
    if config.sandbox.mode == crate::config::SandboxMode::InferenceOnly {
        let version = run(
            &[
                "docker",
                "run",
                "--rm",
                "--network",
                "none",
                &image_id,
                "/bin/inference-guard",
                &binary,
                "--version",
            ],
            30,
        )?;
        ensure!(
            version.starts_with("codex-cli "),
            "Guarded Codex startup failed"
        );
    }
    let policy_path = out.join("policy.yaml");
    let policy = policy::requested(&desired["evaluated"]["config"], &binary)?;
    environment_lock::atomic_json(&policy_path, &policy)?;
    let mut result = json!({"image_id":image_id,"archive":archive,"policy_path":policy_path,"build_dir":out,"project_snapshot":source,"host_sources":actual,"codex_binary":binary,"dependencies":dependencies});
    if config.sandbox.mode != crate::config::SandboxMode::Provider {
        result["sandbox_mode"] = json!(config.sandbox.mode);
    }
    if config.sandbox.mode == crate::config::SandboxMode::InferenceOnly {
        result["inference_provider"] = json!(config.sandbox.provider);
    }
    Ok(result)
}
pub fn tool_version_matches(tool: &str, output: &str, expected: &str) -> bool {
    if tool == "python" || tool == "python3" {
        output.trim() == format!("Python {expected}")
    } else if matches!(tool, "rustc" | "cargo") {
        let mut parts = output.split_whitespace();
        parts.next() == Some(tool) && parts.next() == Some(expected)
    } else if matches!(tool, "cmake" | "make" | "openssl" | "maturin" | "uv") {
        let prefix = match tool {
            "cmake" => "cmake version ",
            "make" => "GNU Make ",
            "openssl" => "OpenSSL ",
            "uv" => "uv ",
            _ => "maturin ",
        };
        output
            .strip_prefix(prefix)
            .and_then(|rest| rest.split_whitespace().next())
            == Some(expected)
    } else {
        output.trim().trim_start_matches('v') == expected
    }
}
pub fn write_source(root: &Path, name: &str, data: &[u8], executable: bool) -> Result<()> {
    relative_path(name)?;
    let target = root.join(name);
    let parent = target
        .parent()
        .ok_or_else(|| invalid("Missing export parent".into()))?;
    fs::create_dir_all(parent)?;
    files::open_directory(parent)?;
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&target)?;
    std::io::Write::write_all(&mut file, data)?;
    file.set_permissions(fs::Permissions::from_mode(if executable {
        0o755
    } else {
        0o644
    }))?;
    Ok(())
}
fn invalid(message: String) -> Error {
    Error::InvalidInput { message }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn inference_checks_pins_without_staging_them_for_nix() -> Result<()> {
        let host = tempfile::tempdir()?;
        let source = tempfile::tempdir()?;
        let data = b"private fixture";
        fs::write(host.path().join("input"), data)?;
        let pins = json!({"input":{"sha256":files::hash(data),"executable":false}});
        let config = Config::from_value(json!({
            "schema_version":1,"name":"project","sources":{"include":["input"],"exclude":[]},
            "tools":{},"missions":{"test":{"network":"inference-only",
                "inference":{"files":pins,"check_requests":0},
                "tools":[],"include":[],"depends_on":[],"checks":[]}},
            "sandbox":{"gateway":"local","workspace":"default","provider":"fixture"}
        }))?
        .resolve("test")?;
        let desired = json!({"project":host.path(),"sources":pins});
        assert!(stage_project(&desired, &config, source.path())?.is_empty());
        assert!(source.path().read_dir()?.next().is_none());
        let mut legacy = config.clone();
        legacy.offline_check_inputs = false;
        assert!(stage_project(&desired, &legacy, source.path()).is_err());
        fs::write(host.path().join("input"), b"changed")?;
        assert!(stage_project(&desired, &config, source.path()).is_err());
        assert!(source.path().read_dir()?.next().is_none());
        Ok(())
    }
}
