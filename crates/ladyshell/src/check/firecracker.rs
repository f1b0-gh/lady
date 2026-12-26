//! A host-pinned, single-use nested KVM appliance. Its verdict is feedback
//! only. It cannot issue an OpenShell identity or a publication receipt.
use super::invalid;
use crate::{
    environment_lock::atomic_json,
    error::{ensure, Result},
    files, process, publication_checks, snapshot,
    state::StateLock,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Seek, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

// The shared inventory allows 256 MiB of data and 5,000 paths up to
// 4,096 bytes. The remaining 32 MiB bounds GNU long names and tar padding.
const MAX_ARCHIVE: u64 = 288 * 1024 * 1024;
const LEGACY_ARCHIVE: u64 = 256 * 1024;
const TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    path: PathBuf,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Appliance {
    schema_version: u32,
    qemu: Artifact,
    bios: Artifact,
    linuxboot: Artifact,
    vapic: Artifact,
    kernel: Artifact,
    initrd: Artifact,
}

impl Artifact {
    fn bytes(&self, project: &Path, mib: usize) -> Result<Vec<u8>> {
        ensure!(
            self.path.is_absolute()
                && self.path.canonicalize()? == self.path
                && !self.path.starts_with(project),
            "Use an absolute trusted appliance path outside the project"
        );
        let data = files::read_limited(&self.path, mib * 1024 * 1024)?;
        ensure!(
            !data.is_empty() && files::hash(&data) == self.sha256,
            "Appliance input changed"
        );
        Ok(data)
    }
}

fn payload(
    archive: &mut fs::File,
    source: &Path,
    inventory: &snapshot::Inventory,
    legacy: bool,
) -> Result<(u64, String)> {
    ensure!(!inventory.is_empty(), "Empty check input");
    snapshot::validate(inventory)?;
    let limit = if legacy { LEGACY_ARCHIVE } else { MAX_ARCHIVE };
    let mut tar = tar::Builder::new(archive);
    for (name, entry) in inventory {
        ensure!(!legacy || name.len() <= 99, "Path requires a v2 appliance");
        let (actual, data) = snapshot::local_bytes(source, name)?;
        ensure!(actual == *entry, "Source changed while preparing the VM");
        let mut header = if legacy {
            tar::Header::new_ustar()
        } else {
            tar::Header::new_gnu()
        };
        header.set_size(data.len() as u64);
        header.set_mode(if entry.executable { 0o700 } else { 0o600 });
        tar.append_data(&mut header, name, data.as_slice())?;
        ensure!(
            tar.get_mut().stream_position()? <= limit - 1024,
            "Archive too large"
        );
    }
    let file = tar.into_inner()?;
    let size = file.stream_position()?;
    ensure!(size <= limit, "Archive too large");
    file.rewind()?;
    let mut hash = Sha256::new();
    ensure!(
        std::io::copy(file, &mut hash)? == size,
        "Incomplete VM archive"
    );
    file.rewind()?;
    Ok((size, format!("{:x}", hash.finalize())))
}

fn align(image: &mut fs::File) -> Result<()> {
    let pos = image.stream_position()?;
    image.write_all(&[0; 3][..(pos.next_multiple_of(4) - pos) as usize])?;
    Ok(())
}

// Linux accepts concatenated newc archives. Only the two constant names below
// enter the outer initramfs. All project paths stay inside the opaque tar.
fn header(image: &mut fs::File, name: &str, size: u64) -> Result<()> {
    align(image)?;
    image.write_all(b"070701")?;
    for field in [
        1,
        0o100600,
        0,
        0,
        1,
        0,
        size,
        0,
        0,
        0,
        0,
        name.len() as u64 + 1,
        0,
    ] {
        write!(image, "{field:08x}")?;
    }
    image.write_all(name.as_bytes())?;
    image.write_all(&[0])?;
    align(image)
}

fn append_request(
    scratch: &Path,
    export: &Path,
    nonce: &str,
    legacy: bool,
) -> Result<(String, String)> {
    let (inventory, snapshot) = publication_checks::verified_inventory(export)?;
    let mut archive = tempfile::tempfile_in(scratch)?;
    let (size, digest) = payload(&mut archive, &export.join("project"), &inventory, legacy)?;
    let mut image = fs::OpenOptions::new()
        .append(true)
        .open(scratch.join("initrd"))?;
    image.seek(std::io::SeekFrom::End(0))?;
    let request = format!("{nonce} {digest} {size}\n");
    header(&mut image, "lady-request", size + request.len() as u64)?;
    image.write_all(request.as_bytes())?;
    ensure!(
        std::io::copy(&mut archive, &mut image)? == size,
        "VM request truncated"
    );
    header(&mut image, "TRAILER!!!", 0)?;
    Ok((snapshot, digest))
}

fn decision(bytes: &[u8], nonce: &str, digest: &str) -> Result<bool> {
    for (word, passed) in [("PASS", true), ("FAIL", false)] {
        let expected = format!("KVM ready\nJAILED\nCLEANED\n{word} {nonce} {digest}\n");
        if bytes == expected.as_bytes() {
            return Ok(passed);
        }
    }
    Err(invalid("Unexpected appliance response".into()))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pin {
    pub manifest: PathBuf,
    pub sha256: String,
}

pub(crate) struct Binding<'a> {
    pub snapshot: &'a str,
    pub checks: &'a str,
}

pub(crate) struct Prepared {
    scratch: tempfile::TempDir,
    legacy: bool,
    path: PathBuf,
    manifest: Vec<u8>,
}

pub(super) fn run(
    lock: &StateLock,
    current: &Value,
    path: &Path,
    sha256: &str,
    project: &Path,
) -> Result<()> {
    let prepared = Prepared::stage(&lock.directory, project, path, sha256)?;
    publication_checks::with_live_export(lock, current, |export| {
        let verdict = prepared.execute(export, None, TIMEOUT)?;
        ensure!(verdict["passed"] == true, "Offline VM checks failed");
        Ok(())
    })
}

impl Prepared {
    pub(crate) fn stage(
        directory: &Path,
        project: &Path,
        path: &Path,
        sha256: &str,
    ) -> Result<Self> {
        // SAFETY: geteuid has no preconditions.
        ensure!(
            unsafe { libc::geteuid() } != 0,
            "The outer VM requires an unprivileged user"
        );
        let path = path.canonicalize()?;
        ensure!(
            !path.starts_with(project) && !path.starts_with(directory),
            "The host must supply the appliance manifest"
        );
        let manifest = files::read_limited(&path, 16384)?;
        ensure!(
            files::hash(&manifest) == sha256,
            "Appliance manifest differs from the host pin"
        );
        let vm: Appliance = serde_json::from_value(crate::json::parse(&manifest)?)?;
        ensure!(
            matches!(vm.schema_version, 1 | 2),
            "Unknown appliance version"
        );
        // Run the exact pinned bytes in private scratch. No project paths, search
        // path lookup or caller environment enter the launcher.
        let scratch = tempfile::Builder::new()
            .prefix("check-vm-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(directory)?;
        let qemu = scratch.path().join("qemu-system-x86_64");
        fs::write(&qemu, vm.qemu.bytes(project, 128)?)?;
        fs::set_permissions(&qemu, fs::Permissions::from_mode(0o500))?;
        for (name, artifact) in [
            ("bios-256k.bin", &vm.bios),
            ("linuxboot_dma.bin", &vm.linuxboot),
            ("kvmvapic.bin", &vm.vapic),
        ] {
            fs::write(scratch.path().join(name), artifact.bytes(project, 2)?)?;
        }
        fs::write(scratch.path().join("kernel"), vm.kernel.bytes(project, 64)?)?;
        fs::write(
            scratch.path().join("initrd"),
            vm.initrd.bytes(project, 192)?,
        )?;
        Ok(Self {
            scratch,
            legacy: vm.schema_version == 1,
            path,
            manifest,
        })
    }

    pub(crate) fn execute(
        self,
        export: &Path,
        binding: Option<Binding<'_>>,
        timeout: Duration,
    ) -> Result<Value> {
        let Self {
            scratch,
            legacy,
            path,
            manifest,
        } = self;
        let mut entropy = [0u8; 32];
        fs::File::open("/dev/urandom")?.read_exact(&mut entropy)?;
        let nonce = files::hash(&entropy);
        let (snapshot, digest) = append_request(scratch.path(), export, &nonce, legacy)?;
        ensure!(
            binding
                .as_ref()
                .is_none_or(|expected| expected.snapshot == snapshot),
            "Verifier snapshots differ"
        );
        let qemu = scratch.path().join("qemu-system-x86_64");
        let mut command = Command::new(qemu);
        command.current_dir(scratch.path()).env_clear().args([
            "-L",
            ".",
            "-no-user-config",
            "-nodefaults",
            "-display",
            "none",
            "-serial",
            "stdio",
            "-monitor",
            "none",
            "-no-reboot",
            "-nic",
            "none",
            "-accel",
            "kvm",
            "-cpu",
            "host",
            "-m",
            if legacy { "1024" } else { "2560" },
            "-kernel",
            "kernel",
            "-initrd",
            "initrd",
            "-append",
            "console=ttyS0 quiet loglevel=0 panic=1 lady_nested_test lady_check rdinit=/init",
        ]);
        use std::os::unix::process::CommandExt;
        // capture owns the child's process group. Close inherited descriptors
        // and make the disposable VM die even if this broker is killed.
        let parent = std::process::id();
        // SAFETY: only async-signal-safe syscalls run in the forked child.
        unsafe {
            command.pre_exec(move || {
                if libc::syscall(
                    libc::SYS_close_range,
                    3_u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    return Err(std::io::ErrorKind::Interrupted.into());
                }
                Ok(())
            });
        }
        let verify = || -> Result<()> {
            ensure!(
                files::read_limited(&path, 16384)? == manifest,
                "Appliance manifest changed"
            );
            ensure!(
                publication_checks::export_digest(export)? == snapshot,
                "Export changed"
            );
            Ok(())
        };
        verify()?;
        let receipt = match binding.as_ref() {
            Some(_) => export.join(format!("checks-vm-{nonce}.json")),
            None => export.join("check-vm.json"),
        };
        ensure!(!receipt.try_exists()?, "VM generation already used");
        let mut record = json!({"schema_version":1,"appliance_sha256":files::hash(&manifest),
            "generation":nonce,"snapshot_sha256":snapshot,"archive_sha256":digest,
            "passed":false,"cleanup_confirmed":false});
        if let Some(binding) = binding {
            record["checks_sha256"] = json!(binding.checks);
        }
        atomic_json(&receipt, &record)?;
        let limit = if legacy {
            Duration::from_secs(90)
        } else {
            TIMEOUT
        };
        let output = process::capture(command, timeout.min(limit), 512)?;
        let passed = decision(&output, &nonce, &digest)?;
        scratch.close()?;
        verify()?;
        record["cleanup_confirmed"] = json!(true);
        record["passed"] = json!(passed);
        atomic_json(&receipt, &record)?;
        Ok(record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_complete_generation_bound_transcript_can_pass() {
        let nonce = "1".repeat(64);
        let digest = "f".repeat(64);
        let good = format!("KVM ready\nJAILED\nCLEANED\nPASS {nonce} {digest}\n");
        assert_eq!(decision(good.as_bytes(), &nonce, &digest).ok(), Some(true));
        assert_eq!(
            decision(good.replace("PASS", "FAIL").as_bytes(), &nonce, &digest).ok(),
            Some(false)
        );
        for mutation in [
            good.replace("JAILED\n", ""),
            good.replace("CLEANED\n", ""),
            good.replace(&nonce, &"2".repeat(64)),
            good.replace(&digest, &"a".repeat(64)),
            format!("{good}{good}"),
            format!("{good}SECRET"),
            good.trim().to_owned(),
        ] {
            assert!(decision(mutation.as_bytes(), &nonce, &digest).is_err());
        }
    }

    #[test]
    fn input_is_regular_bounded_and_matches_the_export() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source = root.path().join("project");
        fs::create_dir(&source)?;
        let file = source.join("sample");
        fs::write(&file, b"test")?;
        let inventory = snapshot::inventory(&source)?;
        let archive = |inventory: &snapshot::Inventory, legacy| {
            let mut file = tempfile::tempfile_in(root.path())?;
            let (size, digest) = payload(&mut file, &source, inventory, legacy)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            assert_eq!(files::hash(&bytes), digest);
            assert_eq!(size, bytes.len() as u64);
            Ok::<_, crate::error::Error>(bytes)
        };
        assert!(!archive(&inventory, true)?.is_empty());
        fs::write(&file, b"other")?;
        assert!(archive(&inventory, false).is_err());
        fs::write(&file, vec![1; 1024 * 1024])?;
        let large = snapshot::inventory(&source)?;
        assert!(archive(&large, true).is_err());
        let long = "x".repeat(220);
        fs::rename(&file, source.join(&long))?;
        let large = snapshot::inventory(&source)?;
        let bytes = archive(&large, false)?;
        let mut tar = tar::Archive::new(bytes.as_slice());
        let mut entries = tar.entries()?;
        let mut entry = entries
            .next()
            .ok_or_else(|| invalid("missing tar item".into()))??;
        assert_eq!(&*entry.path()?, Path::new(&long));
        assert_eq!(
            std::io::copy(&mut entry, &mut std::io::sink())?,
            1024 * 1024
        );
        assert!(entries.next().is_none());
        fs::remove_file(source.join(&long))?;
        std::os::unix::fs::symlink("/dev/null", &file)?;
        assert!(archive(&inventory, false).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires a reviewed v2 aggregate appliance and local nested AMD KVM"]
    fn full_inventory_fits_a_fresh_jailed_appliance() -> Result<()> {
        let trusted = |key| std::env::var(key).map_err(|_| invalid(format!("Missing {key}")));
        let manifest = trusted("LADYSHELL_TEST_VM")?;
        let pin = trusted("LADYSHELL_TEST_VM_SHA256")?;
        let root = tempfile::Builder::new()
            .prefix("lady-full-vm-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        println!("scratch {}", root.path().display());
        let project = root.path().join("project");
        fs::create_dir(&project)?;
        let vm = Prepared::stage(root.path(), &project, Path::new(&manifest), &pin)?;
        assert!(!vm.legacy);
        assert_eq!(
            fs::metadata(vm.scratch.path())?.permissions().mode() & 0o077,
            0
        );
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../qualification/isolation/scale/aggregate.c");
        let bytes = fs::copy(fixture, project.join("export.c"))?;
        let mut remaining = snapshot::TOTAL_LIMIT as u64 - bytes;
        let mut index = 0;
        while remaining != 0 {
            let path = project.join(format!("{}-{index}", "x".repeat(190)));
            let size = remaining.min(snapshot::FILE_LIMIT as u64);
            fs::File::create_new(path)?.set_len(size)?;
            remaining -= size;
            index += 1;
        }
        let inventory = snapshot::inventory(&project)?;
        assert_eq!(
            inventory.values().map(|file| file.size).sum::<usize>(),
            snapshot::TOTAL_LIMIT
        );
        let mut entries = serde_json::Map::new();
        for (path, file) in inventory {
            entries.insert(
                path,
                json!({"executable":file.executable,"sha256":file.sha256}),
            );
        }
        atomic_json(
            &root.path().join("manifest.json"),
            &json!({"schema_version":2,"files":entries}),
        )?;
        let receipt = vm.execute(root.path(), None, TIMEOUT)?;
        assert_eq!(receipt["cleanup_confirmed"], true);
        assert_eq!(receipt["passed"], true);
        println!("full inventory {receipt}");
        root.close()?;
        Ok(())
    }
}
