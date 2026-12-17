//! Host-owned request counter. The build directory follows the original
//! sandbox through continuous activation. Sync and policy changes never
//! allocate new credit for the same sandbox.
use super::invalid;
use crate::{
    error::{ensure, Result},
    files, state,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Budget {
    schema_version: u8,
    owner: String,
    sandbox_id: String,
    limit: u8,
    used: u8,
}

fn initial(current: &Value, limit: u8) -> Result<(PathBuf, Budget)> {
    let path = Path::new(state::text(current, "build_dir")?).join("check-budget.json");
    ensure!(path.is_absolute(), "Expected an absolute build directory");
    Ok((
        path,
        Budget {
            schema_version: 2,
            owner: state::text(current, "owner")?.into(),
            sandbox_id: state::text(current, "sandbox_id")?.into(),
            limit,
            used: 0,
        },
    ))
}

fn read(path: &Path) -> Result<Budget> {
    let bytes = files::read_limited(path, 4096)?;
    Ok(serde_json::from_value(crate::json::parse(&bytes)?)?)
}

/// Apply may have been interrupted between writing the initial counter
/// and publishing the state. Only the exact, unused record is resumable.
pub(crate) fn provision(current: &Value, limit: u8) -> Result<()> {
    let (path, budget) = initial(current, limit)?;
    for record in [path.with_file_name("check-claimed.json"), path] {
        if record.try_exists()? {
            ensure!(
                read(&record)? == budget,
                "Unexpected existing check counter"
            );
        } else {
            files::publish_json(&record, &budget, false)?;
        }
    }
    Ok(())
}

/// Only submissions touch this counter. The host never writes results,
/// consumption progress or verifier timestamps here.
pub(super) fn reserve(lock: &state::StateLock, current: &Value, limit: u8) -> Result<()> {
    lock.verify_directory()?;
    let (path, mut expected) = initial(current, limit)?;
    // Two host state paths referring to one build still share a counter.
    let directory = files::open_directory(Path::new(state::text(current, "build_dir")?))?;
    directory.try_lock().map_err(std::io::Error::from)?;
    let previous = read(&path)?;
    expected.used = previous.used;
    ensure!(
        previous == expected && previous.used < limit,
        "Invalid or exhausted check budget"
    );
    expected.used += 1;
    files::publish_json(&path, &expected, true)?;
    lock.verify_directory()
}

/// Claim a single submission before dispatch. The separate host cursor
/// advances even when verification fails or the controller is interrupted.
pub(crate) fn claim(lock: &state::StateLock, current: &Value, limit: u8) -> Result<()> {
    lock.verify_directory()?;
    let (path, mut expected) = initial(current, limit)?;
    let cursor = path.with_file_name("check-claimed.json");
    // A lock on the cursor itself would be lost on atomic replacement.
    let guard = state::StateLock::acquire_claim(Path::new(state::text(current, "build_dir")?))?;
    let claimed = read(&cursor)?;
    expected.used = claimed.used;
    ensure!(claimed == expected, "Invalid check cursor");
    let submitted = read(&path)?;
    expected.used = submitted.used;
    ensure!(
        submitted == expected && submitted.used <= limit && claimed.used < submitted.used,
        "No pending check or inconsistent counters"
    );
    expected.used = claimed.used + 1;
    files::publish_json(&cursor, &expected, true)?;
    guard.verify_directory()?;
    lock.verify_directory()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
    };

    fn private_state() -> std::io::Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
    }

    #[test]
    fn reservations_survive_restart_and_cannot_be_reprovisioned() -> Result<()> {
        let temp = private_state()?;
        let current = json!({"build_dir":temp.path(),"owner":"a","sandbox_id":"one"});
        let acquire = || state::StateLock::acquire_existing(temp.path());
        let lock = acquire()?;
        assert!(reserve(&lock, &current, 2).is_err());
        provision(&current, 2)?;
        provision(&current, 2)?;
        let concurrent = files::open_directory(temp.path())?;
        concurrent.try_lock().map_err(std::io::Error::from)?;
        assert!(reserve(&lock, &current, 2).is_err());
        drop(concurrent);
        reserve(&lock, &current, 2)?;
        assert!(acquire().is_err());
        drop(lock);
        let lock = acquire()?;
        for key in ["owner", "sandbox_id"] {
            let mut other = current.clone();
            other[key] = json!("different");
            assert!(reserve(&lock, &other, 2).is_err());
        }
        assert!(reserve(&lock, &current, 3).is_err());
        assert!(provision(&current, 2).is_err());
        reserve(&lock, &current, 2)?;
        assert!(reserve(&lock, &current, 2).is_err());
        Ok(())
    }

    #[test]
    fn only_the_host_cursor_advances_on_claim_even_across_interruptions() -> Result<()> {
        let temp = private_state()?;
        let current = json!({"build_dir":temp.path(),"owner":"a","sandbox_id":"one"});
        let lock = state::StateLock::acquire_existing(temp.path())?;
        provision(&current, 2)?;
        assert!(claim(&lock, &current, 2).is_err());
        let guard = state::StateLock::acquire_claim(temp.path())?;
        state::StateLock::with_inbox(temp.path(), |inbox| reserve(inbox, &current, 2))?;
        assert!(claim(&lock, &current, 2).is_err());
        drop(guard);
        let (path, _) = initial(&current, 2)?;
        let submitted = fs::read(&path)?;
        claim(&lock, &current, 2)?;
        drop(lock);
        let lock = state::StateLock::acquire_existing(temp.path())?;
        assert!(claim(&lock, &current, 2).is_err());
        assert_eq!(fs::read(path)?, submitted);
        let cursor = temp.path().join("check-claimed.json");
        fs::remove_file(&cursor)?;
        reserve(&lock, &current, 2)?;
        assert!(claim(&lock, &current, 2).is_err());
        fs::write(&cursor, b"{}")?;
        assert!(claim(&lock, &current, 2).is_err());
        assert!(reserve(&lock, &current, 2).is_err());
        Ok(())
    }

    #[test]
    fn disabled_missing_corrupt_and_linked_counters_are_closed() -> Result<()> {
        let temp = private_state()?;
        let current = json!({"build_dir":temp.path(),"owner":"a","sandbox_id":"one"});
        let lock = state::StateLock::acquire_existing(temp.path())?;
        let (path, budget) = initial(&current, 1)?;
        provision(&current, 0)?;
        assert!(reserve(&lock, &current, 0).is_err());
        for body in ["{", "{}", &" ".repeat(4097)] {
            fs::write(&path, body)?;
            assert!(reserve(&lock, &current, 1).is_err());
        }
        fs::remove_file(&path)?;
        assert!(reserve(&lock, &current, 1).is_err());
        let other = temp.path().join("other");
        files::publish_json(&other, &budget, false)?;
        symlink(&other, &path)?;
        assert!(reserve(&lock, &current, 1).is_err());
        assert!(provision(&current, 1).is_err());
        assert_eq!(read(&other)?, budget);
        Ok(())
    }
}
