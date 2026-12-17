//! OpenShell 0.1.10 on a local Docker daemon using systemd cgroups v2.
//! Observe both sides of the network channel independently of the gateway.
use super::{digest, ensure, invalid, state, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{path::PathBuf, process::Command, time::Duration};

fn docker(args: &[&str]) -> Result<String> {
    let mut command = Command::new("docker");
    command
        .env_remove("DOCKER_CONTEXT")
        .args(["--host", "unix:///var/run/docker.sock"])
        .args(args);
    Ok(String::from_utf8(crate::process::capture(
        command,
        Duration::from_secs(10),
        65536,
    )?)?)
}

fn daemon() -> Result<String> {
    let id = docker(&["info", "--format", "{{.ID}}"])?;
    ensure!(!id.trim().is_empty(), "Missing local Docker daemon");
    Ok(id.trim().to_owned())
}

fn containers(sandbox: &str) -> Result<Vec<Value>> {
    let ids = docker(&[
        "ps",
        "-aq",
        "--no-trunc",
        "--filter",
        &format!("label=openshell.ai/sandbox-id={sandbox}"),
    ])?;
    ensure!(ids.lines().count() <= 2, "Unexpected sandbox sidecars");
    let mut records = Vec::new();
    for id in ids.lines() {
        ensure!(digest(id), "Invalid Docker identity");
        let text = docker(&[
            "inspect",
            id,
            "--format",
            r#"{"id":{{json .Id}},"state":{{json .State}},"labels":{{json .Config.Labels}},"image":{{json .Image}},"network":{{json .HostConfig.NetworkMode}},"mounts":{{json .Mounts}},"privileged":{{json .HostConfig.Privileged}}}"#,
        ])?;
        let record = crate::json::parse(text.as_bytes())?;
        ensure!(
            record["id"] == id
                && record["labels"]["openshell.ai/sandbox-id"] == sandbox
                && record["privileged"] == false,
            "Docker identity changed"
        );
        records.push(record);
    }
    Ok(records)
}

fn scope(id: &str) -> PathBuf {
    PathBuf::from(format!("/sys/fs/cgroup/system.slice/docker-{id}.scope"))
}

fn running(item: &Value) -> Result<String> {
    let id = state::text(item, "id")?;
    let pid = item["state"]["Pid"]
        .as_u64()
        .filter(|pid| *pid > 0)
        .ok_or_else(|| invalid("Missing Docker process".into()))?;
    let expected = format!("0::/system.slice/docker-{id}.scope");
    ensure!(
        item["state"]["Running"] == true
            && item["state"]["Paused"] == false
            && item["state"]["Restarting"] == false
            && std::fs::read_to_string(format!("/proc/{pid}/cgroup"))?.trim() == expected
            && std::fs::read_to_string(scope(id).join("cgroup.events"))?
                .lines()
                .any(|line| line == "populated 1"),
        "Missing live process group"
    );
    Ok(id.into())
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Group {
    daemon: String,
    sandbox: String,
    workload: String,
    supervisor: String,
    runtime: String,
}

impl Group {
    pub(super) fn observe(current: &Value, gateway: &Value) -> Result<Self> {
        let sandbox = state::text(current, "sandbox_id")?;
        let server = daemon()?;
        let mut items = containers(sandbox)?;
        items.sort_by_key(|row| row["labels"]["openshell.ai/isolation-role"] != "sandbox");
        let [worker, proxy] = items.as_slice() else {
            return Err(invalid(
                "Expected one workload and one network supervisor".into(),
            ));
        };
        ensure!(
            worker["network"] == "none"
                && worker["mounts"]
                    .as_array()
                    .is_some_and(|mounts| mounts.iter().all(|mount| matches!(
                        mount["Destination"].as_str(),
                        Some("/.openshell/channel" | "/.openshell/channel/control")
                    )))
                && proxy["labels"]["openshell.ai/isolation-role"] == "supervisor"
                && proxy["labels"]["openshell.ai/managed-by"] == "openshell",
            "Unexpected Docker network, mounts or supervisor"
        );
        let group = Self {
            daemon: server,
            sandbox: sandbox.into(),
            workload: running(worker)?,
            supervisor: running(proxy)?,
            runtime: crate::continuous::native::runtime_binding(current, gateway, worker)?,
        };
        ensure!(group.daemon == daemon()?, "Docker daemon changed");
        Ok(group)
    }

    pub(super) fn absent(&self, stopped: bool) -> Result<()> {
        ensure!(
            std::fs::read_to_string("/sys/fs/cgroup/system.slice/cgroup.events")?
                .lines()
                .any(|line| line == "populated 1"),
            "Lost system cgroup observer"
        );
        self.confirm_teardown(
            stopped,
            &containers(&self.sandbox)?,
            &daemon()?,
            scope(&self.workload).try_exists()?,
            scope(&self.supervisor).try_exists()?,
        )
    }

    fn confirm_teardown(
        &self,
        stopped: bool,
        remaining: &[Value],
        observed: &str,
        worker_live: bool,
        proxy_live: bool,
    ) -> Result<()> {
        let expected = if stopped {
            matches!(remaining, [item] if item["id"] == self.workload
                && item["state"]["Running"] == false && item["state"]["Pid"] == 0
                && item["state"]["Status"] == "exited" && item["state"]["Restarting"] == false)
        } else {
            remaining.is_empty()
        };
        ensure!(
            expected && self.daemon == observed && !worker_live && !proxy_live,
            "Workload or network supervisor teardown unconfirmed"
        );
        Ok(())
    }

    pub(super) fn restarted(&self, next: &Self, sandbox: &str) -> Result<()> {
        ensure!(
            self.sandbox == sandbox
                && !self.daemon.is_empty()
                && [
                    &self.runtime,
                    &next.runtime,
                    &self.workload,
                    &self.supervisor,
                    &next.supervisor
                ]
                .iter()
                .all(|value| digest(value))
                && self.daemon == next.daemon
                && self.sandbox == next.sandbox
                && self.workload == next.workload
                && self.supervisor != next.supervisor
                && self.runtime != next.runtime,
            "Source did not start a fresh runtime"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stopped_workload_alone_is_insufficient() -> Result<()> {
        let group = Group {
            daemon: "local".into(),
            sandbox: "source".into(),
            workload: "a".repeat(64),
            supervisor: "b".repeat(64),
            runtime: "c".repeat(64),
        };
        let rows = [serde_json::json!({"id":group.workload,
            "state":{"Running":false,"Pid":0,"Status":"exited","Restarting":false}})];
        group.confirm_teardown(true, &rows, "local", false, false)?;
        group.confirm_teardown(false, &[], "local", false, false)?;
        assert!(group
            .confirm_teardown(true, &rows, "new-daemon", false, false)
            .is_err());
        assert!(group
            .confirm_teardown(true, &rows, "local", false, true)
            .is_err());
        assert!(group
            .confirm_teardown(true, &rows, "local", true, false)
            .is_err());
        assert!(group
            .confirm_teardown(true, &[], "local", false, false)
            .is_err());
        assert!(group
            .confirm_teardown(false, &rows, "local", false, false)
            .is_err());
        assert!(group.restarted(&group, "source").is_err());
        Ok(())
    }
}
