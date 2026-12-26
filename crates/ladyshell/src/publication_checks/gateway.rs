//! OpenShell owns the workload. A local privileged observer must independently
//! bind the workload to its current jail and attest teardown after deletion.
use super::{
    firecracker::{Observation, Plan, Removal},
    invalid,
};
use crate::{
    config::identifier,
    error::{ensure, Result},
    files,
    openshell::Backend,
    state,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::Shutdown,
    os::{fd::AsRawFd, unix::net::UnixStream},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Gateway {
    gateway: String,
    workspace: String,
    driver_version: String,
    /// Explicit opt-in for the private 0.1.10 VM runtime. The privileged
    /// observer must verify this pin before provisioning and on every use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vm_runtime_sha256: Option<String>,
}

impl Gateway {
    pub(super) fn validate(&self) -> Result<()> {
        identifier(&self.gateway)?;
        identifier(&self.workspace)?;
        ensure!(
            semver::Version::parse(&self.driver_version).is_ok(),
            "Invalid compute driver version"
        );
        if let Some(pin) = &self.vm_runtime_sha256 {
            ensure!(
                self.driver_version == "0.1.10" && crate::continuous::model::digest(pin),
                "Unsupported or unpinned Firecracker VM runtime"
            );
        }
        Ok(())
    }

    pub(super) fn context(&self) -> Value {
        json!({"gateway":self.gateway, "workspace":self.workspace})
    }

    fn admit(&self, info: &Value) -> Result<()> {
        self.validate()?;
        let (name, implementation) = if self.vm_runtime_sha256.is_some() {
            ("vm", "openshell-driver-vm")
        } else {
            ("firecracker", "firecracker")
        };
        let drivers = info["compute_drivers"]
            .as_array()
            .ok_or_else(|| invalid("Missing compute drivers".into()))?;
        ensure!(
            info["status"] == "healthy"
                && drivers.len() == 1
                && drivers[0]["name"] == name
                && drivers[0]["capabilities"]["driver_name"] == implementation
                && drivers[0]["capabilities"]["driver_version"] == self.driver_version,
            "Expected one healthy, version-matched OpenShell Firecracker driver"
        );
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Compute {
    pub(super) target: Gateway,
    pub(super) plan: Plan,
    pub(super) generation: String,
}

impl Compute {
    pub(super) fn new(target: Gateway, plan: Plan) -> Result<Self> {
        let mut bytes = [0; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        Ok(Self {
            target,
            plan,
            generation: files::hash(&bytes),
        })
    }

    // The full random generation is visible to the driver at creation, split
    // between two short fields that survive the OpenShell label size limit.
    pub(super) fn names(&self) -> Result<(String, String)> {
        ensure!(
            crate::continuous::model::digest(&self.generation),
            "Invalid compute generation"
        );
        // OpenShell 0.1.10 limits names to 19 characters. Keep the
        // dedicated driver's existing split for its retained receipts.
        let owner_length = if self.target.vm_runtime_sha256.is_some() {
            56
        } else {
            32
        };
        let (owner, suffix) = self.generation.split_at(owner_length);
        Ok((format!("lady-check-{suffix}"), owner.to_owned()))
    }

    fn query(&self, action: &str, identity: &Value) -> Result<Value> {
        self.target.validate()?;
        let (name, owner) = self.names()?;
        ensure!(
            identity["context"] == self.target.context()
                && identity["sandbox_name"] == name
                && identity["owner"] == owner,
            "Compute observation target changed"
        );
        let backend = Backend::new(&identity["context"])?;
        self.target.admit(&crate::json::parse(
            &backend.call(&["gateway", "info", "--output", "json"])?,
        )?)?;
        let mut challenge = [0; 32];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut challenge)?;
        let request = json!({
            "schema_version":1,"action":action,"challenge":files::hash(&challenge),
            "compute":self, "sandbox_name":name, "owner":owner,
            "sandbox_id":identity["sandbox_id"], "gateway_generation":identity["gateway_generation"],
            "image_id":identity["image_id"],"policy_hash":identity["policy_hash"]
        });
        let path = format!("/run/ladyshell/firecracker/{}.sock", self.target.gateway);
        let socket = UnixStream::connect(path)?;
        root_peer(&socket)?;
        exchange(socket, &request)
    }

    pub(super) fn preflight(&self, intent: &Value) -> Result<()> {
        let mut expected = json!({"ready":true});
        if let Some(pin) = &self.target.vm_runtime_sha256 {
            expected["vm_runtime_sha256"] = json!(pin);
        }
        ensure!(
            self.query("preflight", intent)? == expected,
            "Firecracker host unavailable"
        );
        Ok(())
    }

    pub(super) fn observe(&self, identity: &Value) -> Result<Observation> {
        state::text(identity, "gateway_generation")?;
        let result: Observation = serde_json::from_value(self.query("observe", identity)?)?;
        result.validate(
            &self.plan,
            &self.generation,
            state::text(identity, "sandbox_id")?,
        )?;
        Ok(result)
    }

    pub(super) fn removed(&self, intent: &Value) -> Result<()> {
        let removal: Removal = serde_json::from_value(self.query("removal", intent)?)?;
        removal.validate(&self.generation)
    }
}

fn root_peer(stream: &UnixStream) -> Result<()> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let length = std::mem::size_of_val(&credentials) as libc::socklen_t;
    let mut actual = length;
    // SAFETY: the live stream owns the fd and both output buffers are valid
    // for the length passed to Linux SO_PEERCRED.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            std::ptr::from_mut(&mut credentials).cast(),
            &mut actual,
        )
    };
    ensure!(
        rc == 0 && actual == length && credentials.pid > 0 && credentials.uid == 0,
        "Firecracker observer must be a local privileged service"
    );
    Ok(())
}

fn exchange(mut socket: UnixStream, request: &Value) -> Result<Value> {
    let bytes = serde_json::to_vec(request)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    socket.write_all(&bytes)?;
    socket.shutdown(Shutdown::Write)?;
    let mut reply = Vec::new();
    let mut chunk = [0; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        ensure!(!remaining.is_zero(), "Firecracker observation timed out");
        socket.set_read_timeout(Some(remaining))?;
        let count = socket.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        ensure!(
            reply.len() + count <= 16384,
            "Firecracker observation too large"
        );
        reply.extend_from_slice(&chunk[..count]);
    }
    let value = crate::json::parse(&reply)?;
    ensure!(
        value
            .as_object()
            .is_some_and(|v| v.len() == 2 && v.contains_key("result"))
            && value["request_sha256"] == files::hash(&bytes),
        "Unbound Firecracker observation"
    );
    Ok(value["result"].clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exclusive_gateway_and_driver_version_are_required() -> Result<()> {
        let target = Gateway {
            gateway: "fixture".into(),
            workspace: "default".into(),
            driver_version: "1.0.0".into(),
            vm_runtime_sha256: None,
        };
        target.validate()?;
        let valid = json!({"status":"healthy","compute_drivers":[{"name":"firecracker",
            "capabilities":{"driver_name":"firecracker","driver_version":"1.0.0"}}]});
        target.admit(&valid)?;
        for (path, value) in [
            ("/status", json!("unavailable")),
            ("/compute_drivers", json!([])),
            (
                "/compute_drivers",
                json!([valid["compute_drivers"][0], valid["compute_drivers"][0]]),
            ),
            ("/compute_drivers/0/name", json!("docker")),
            ("/compute_drivers/0/capabilities/driver_name", json!("vm")),
            (
                "/compute_drivers/0/capabilities/driver_version",
                json!("1.0.1"),
            ),
        ] {
            let mut bad = valid.clone();
            *bad.pointer_mut(path)
                .ok_or_else(|| invalid("fixture".into()))? = value;
            assert!(target.admit(&bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn vm_transport_requires_separate_runtime_pin_and_exact_abi() -> Result<()> {
        let mut target: Gateway = serde_json::from_value(json!({
            "gateway":"fixture","workspace":"default","driver_version":"0.1.10"
        }))?;
        let vm = json!({"status":"healthy","compute_drivers":[{"name":"vm",
            "capabilities":{"driver_name":"openshell-driver-vm","driver_version":"0.1.10"}}]});
        assert!(target.admit(&vm).is_err());
        target.vm_runtime_sha256 = Some("invalid".into());
        assert!(target.admit(&vm).is_err());
        target.vm_runtime_sha256 = Some("a".repeat(64));
        target.admit(&vm)?;
        let mut bad = vm.clone();
        bad["compute_drivers"][0]["capabilities"]["driver_name"] = json!("firecracker");
        assert!(target.admit(&bad).is_err());
        target.driver_version = "0.1.11".into();
        assert!(target.validate().is_err());
        Ok(())
    }

    #[test]
    fn socket_requires_local_root_and_a_single_challenge_bound_reply() -> Result<()> {
        let request = json!({"challenge":"fresh"});
        let reply = json!({"request_sha256":files::hash(&serde_json::to_vec(&request)?),"result":{"ready":true}});
        for (data, valid) in [
            (serde_json::to_vec(&reply)?, true),
            (
                serde_json::to_vec(&json!({"request_sha256":"stale","result":{}}))?,
                false,
            ),
            (format!("{reply}{reply}").into_bytes(), false),
            (vec![b' '; 16385], false),
        ] {
            let (client, mut server) = UnixStream::pair()?;
            // SAFETY: geteuid has no preconditions or failure case.
            assert_eq!(root_peer(&client).is_ok(), unsafe { libc::geteuid() } == 0);
            server.write_all(&data)?;
            server.shutdown(Shutdown::Write)?;
            assert_eq!(exchange(client, &request).is_ok(), valid);
        }
        Ok(())
    }
}
