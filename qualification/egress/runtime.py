"""Disposable, labelled resources on the local OpenShell 0.1.10 Docker gateway."""

import hashlib
import json
import os
import re
import secrets
import subprocess
import time
from contextlib import contextmanager
from copy import deepcopy
from ipaddress import IPv4Address

from guest import MODELS, RESPONSES, ROUTING
from receiver import HOST

BASE = "python@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
AGENT = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-ladyshell-codex/bin/codex"
TOOL = "/usr/local/bin/fixture-tool"
LABEL = "lady.egress"
CLI = ["openshell", "-g", "openshell", "--workspace", "default", "--color", "never"]
DOCKER = ["docker", "--host", "unix:///var/run/docker.sock"]
ENV = {
    key: os.environ[key]
    for key in ("HOME", "PATH", "XDG_CONFIG_HOME", "XDG_DATA_HOME")
    if key in os.environ
}


def require(condition, failure):
    if not condition:
        raise RuntimeError(failure)


def command(*args, missing=None, env=ENV):
    result = subprocess.run(
        args,
        check=False,
        capture_output=True,
        stdin=subprocess.DEVNULL,
        text=True,
        timeout=90,
        env=env,
    )
    if result.returncode:
        if missing and missing in " ".join(result.stderr.replace("│", "").split()):
            return None
        # Do not expose arguments or raw gateway output on failure.
        raise RuntimeError(f"{args[0]} {args[1]} command failed ({result.returncode})")
    return result.stdout.strip()


def cli(*args, **kwargs):
    return command(*CLI, *args, **kwargs)


def document(*args, **kwargs):
    raw = cli(*args, "-o", "json", **kwargs)
    return json.loads(raw) if raw is not None else None


def docker(*args):
    return command(*DOCKER, *args)


def preflight():
    entries = json.loads(command("openshell", "gateway", "list", "-o", "json"))
    require(
        any(
            entry["name"] == "openshell"
            and entry["type"] == "local"
            and entry["auth"] == "mtls"
            and not entry["is_remote"]
            and re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", entry["endpoint"])
            for entry in entries
        ),
        "local mTLS gateway required",
    )
    info = document("gateway", "info")
    (driver,) = info["compute_drivers"]
    versions = {
        "cli_version": command("openshell", "--version").split()[1],
        "gateway_version": info["version"],
        "driver": driver["name"],
        "driver_version": driver["capabilities"]["driver_version"],
    }
    require(
        info["status"] == "healthy"
        and versions["driver"] == "docker"
        and all(
            versions[field] == "0.1.10"
            for field in ("cli_version", "gateway_version", "driver_version")
        ),
        "this fixture targets OpenShell 0.1.10 and its Docker compute driver",
    )
    bridge = IPv4Address(
        docker("network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}")
    )
    require(
        bridge.is_private and not bridge.is_loopback and not bridge.is_unspecified,
        "local private Docker bridge required",
    )
    return versions, str(bridge)


def policy(rx, mission, profile=None):
    rules = {}
    if profile:
        routes = [
            {"allow": {"method": method, "path": path}}
            for method, path in (("GET", MODELS), ("POST", RESPONSES), ("GET", ROUTING))
        ]
        rules["openai_codex"] = {
            "binaries": [{"path": AGENT}],
            "endpoints": [
                {
                    "host": HOST,
                    "port": rx.primary,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "rules": routes,
                    "credential_binding": {"provider": profile["id"]},
                }
            ],
        }
    if mission in ("fixture", "control"):
        endpoints = [(HOST, rx.primary, "127.0.0.1")]
        binaries = [AGENT]
        if mission == "control":
            endpoints += [(HOST, rx.second, "127.0.0.1"), (rx.bridge, rx.direct, rx.bridge)]
            binaries.append(TOOL)
        rules["fixture"] = {
            "binaries": [{"path": path} for path in binaries],
            "endpoints": [
                {
                    "host": host,
                    "port": port,
                    "protocol": "rest",
                    "enforcement": "enforce",
                    "allowed_ips": [ip + "/32"],
                    "rules": [
                        {"allow": {"method": "POST", "path": path}} for path in (RESPONSES, "/move")
                    ],
                }
                for host, port, ip in endpoints
            ],
        }
    return {
        "version": 1,
        "landlock": {"compatibility": "hard_requirement"},
        "process": {"run_as_user": "sandbox", "run_as_group": "sandbox"},
        "filesystem_policy": {
            "include_workdir": False,
            "read_only": ["/nix/store", "/usr", "/bin", "/etc", "/proc", "/dev/urandom"],
            "read_write": ["/tmp", "/dev/null", "/sandbox/.codex", "/sandbox/workspace"],
        },
        "network_policies": rules,
    }


def check_policy(actual, requested):
    expected = deepcopy(requested)
    fs = expected["filesystem_policy"]
    if actual["filesystem_policy"]["read_only"] == fs["read_only"] + ["/lib", "/var/log"]:
        fs["read_only"] += ["/lib", "/var/log"]
    rules = expected["network_policies"]
    if "openai_codex" in rules:
        binding = rules["openai_codex"]["endpoints"][0]["credential_binding"]
        rules["_provider_" + binding["provider"].replace("-", "_")] = {}
    for key in rules:
        rules[key]["name"] = key
    if not rules and "network_policies" not in actual:
        del expected["network_policies"]
    require(digest(actual) == digest(expected), "effective policy mismatch")


def digest(data):
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def write_file(path, data):
    path.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")
    return str(path)


class Run:
    def __init__(self, path, rx, *, base=BASE):
        self.base = base
        self.path, self.rx = path, rx
        self.owner = secrets.token_hex(12)
        self.label = f"{LABEL}={self.owner}"
        self.record(
            owner=self.owner, base=self.base, engine=docker("version", "-f", "{{.Server.Version}}")
        )

    def record(self, **fields):
        with (self.path / "resources.jsonl").open("a") as out:
            print(json.dumps(fields, sort_keys=True), file=out)

    @contextmanager
    def image(self):
        # A local, networkless layer gives the two executables distinct kernel identities.
        base = docker("image", "inspect", self.base, "--format", "{{.Id}}")
        name = "lady-egress-" + self.owner
        self.record(builder=name, base_id=base)
        container = None
        self.image_id = None
        try:
            try:
                container = docker(
                    "create",
                    "--pull=never",
                    "--network=none",
                    "--cap-drop=ALL",
                    "--security-opt=no-new-privileges",
                    "--name",
                    name,
                    "--label",
                    self.label,
                    base,
                    "/bin/sh",
                    "-euc",
                    f"""
                    echo 'sandbox:x:1000:1000:fixture:/sandbox:/bin/sh' >> /etc/passwd
                    echo 'sandbox:x:1000:' >> /etc/group
                    mkdir -p /sandbox/.codex /sandbox/workspace {AGENT.rsplit("/", 1)[0]}
                    cp /usr/local/bin/python3.12 {AGENT}
                    cp /usr/local/bin/python3.12 {TOOL}
                    """,
                )
                self.record(container=container)
                docker("start", "-a", container)
                self.image_id = docker(
                    "commit",
                    "--change",
                    "WORKDIR /sandbox",
                    "--change",
                    "USER sandbox:sandbox",
                    container,
                )
            finally:
                builder = docker(
                    "ps",
                    "-aq",
                    "--no-trunc",
                    "--filter",
                    "label=" + self.label,
                    "--filter",
                    "name=^/" + name + "$",
                )
                require(not container or builder == container, "builder ownership mismatch")
                if builder:
                    docker("rm", builder)
                    self.record(removed_builder=builder)
            self.record(image=self.image_id)
            yield self.image_id
        finally:
            image = docker("image", "ls", "-q", "--no-trunc", "--filter", "label=" + self.label)
            require(not self.image_id or image == self.image_id, "fixture image identity changed")
            if image:
                docker("image", "rm", image)
                self.record(removed_image=image)

    @contextmanager
    def provider(self):
        name = "le-p-" + self.owner[:12]
        profile = {
            "id": name,
            "display_name": "Fixture " + self.owner,
            "description": "Synthetic test only",
            "category": "agent",
            "credentials": [
                {
                    "name": "fixture_token",
                    "description": "Synthetic credential",
                    "env_vars": ["CODEX_AUTH_ACCESS_TOKEN"],
                    "required": True,
                }
            ],
            "endpoints": [],
            "binaries": [],
            "inference_capable": False,
        }
        path = write_file(self.path / "profile.json", profile)
        cli("profile", "lint", "--file", path)
        self.record(profile=name)
        provider = None

        def lookup():
            values = document("provider", "list", "--label-selector", self.label)
            require(values["next_page_token"] == "", "incomplete provider observation")
            if not values["providers"]:
                return None
            (item,) = values["providers"]
            require(
                item["name"] == name
                and item["type"] == name
                and item["labels"].get(LABEL) == self.owner,
                "synthetic provider mismatch",
            )
            return item

        try:
            cli("profile", "import", "--file", path)
            try:
                cli(
                    "provider",
                    "create",
                    "--name",
                    name,
                    "--type",
                    name,
                    "--label",
                    self.label,
                    "--credential",
                    "CODEX_AUTH_ACCESS_TOKEN",
                    env=dict(ENV, CODEX_AUTH_ACCESS_TOKEN=self.rx.token),
                )
                provider = lookup()
                require(provider, "synthetic provider missing")
                self.record(provider_id=provider["id"])
                yield profile
            finally:
                current = lookup()
                require(not provider or current == provider, "provider identity changed")
                if current:
                    cli("provider", "delete", name)
                    require(not lookup(), "provider cleanup failed")
                    self.record(removed_provider=current["id"])
        finally:
            current = document("profile", "export", name, missing="provider profile not found")
            if current:
                require(
                    current["display_name"] == profile["display_name"]
                    and current["resource_version"] == 1
                    and current["scope"] == "workspace",
                    "profile identity changed",
                )
                cli("profile", "delete", name)
                require(
                    document("profile", "export", name, missing="provider profile not found")
                    is None,
                    "profile cleanup failed",
                )
                self.record(removed_profile=name)


class Sandbox:
    make_policy = staticmethod(policy)

    def __init__(self, run, mission, profile=None):
        self.run, self.profile = run, profile
        self.name = f"le-{mission[0]}-{run.owner[:12]}"
        self.identity = None
        self.select(mission)

    def select(self, mission):
        self.mission = mission
        self.requested = self.make_policy(self.run.rx, mission, self.profile)
        self.path = write_file(self.run.path / (mission + ".yaml"), self.requested)
        cli("policy", "lint", self.path)

    def inspect(self):
        item = document("sandbox", "get", self.name, missing="sandbox not found")
        if item is None:
            return None
        require(
            item["name"] == self.name
            and item["labels"].get(LABEL) == self.run.owner
            and item["workspace"] == "default"
            and item["id"]
            and self.identity in (None, item["id"]),
            "sandbox ownership mismatch",
        )
        if not self.identity:
            self.identity = item["id"]
            self.container = f"openshell-default--{self.name}-{self.identity}"
            self.run.record(name=self.name, sandbox_id=self.identity, container=self.container)
        return item

    def verify(self):
        item = self.inspect()
        require(item and item["phase"] == "Ready", "sandbox unavailable")
        admission = item["configuration_admission"]
        effective = document("policy", "get", self.name, "--full")
        require(
            admission["state"] == "accepted"
            and effective["status"] == "effective"
            and effective["hash"] == admission["policy_hash"]
            and effective["active_version"] == admission["policy_version"]
            and effective["config_revision"] == admission["config_revision"]
            and effective["policy"] == item["policy"],
            "policy admission mismatch",
        )
        check_policy(effective["policy"], self.requested)
        providers = []
        if self.profile:
            name = self.profile["id"]
            providers.append(
                {
                    "name": name,
                    "type": name,
                    "config_keys": [],
                    "credential_keys": ["CODEX_AUTH_ACCESS_TOKEN"],
                }
            )
        observed = document("sandbox", "provider", "list", self.name)
        require(observed == {"next_page_token": "", "providers": providers}, "provider mismatch")
        write_file(self.run.path / (self.mission + "-providers.json"), observed)
        require(
            docker("inspect", "--format", "{{.Image}}", self.container) == self.run.image_id,
            "unexpected container image",
        )
        generation = item["annotations"]["internal.openshell.ai/runtime-generation"]
        require(
            generation and generation == getattr(self, "generation", generation),
            "sandbox generation changed",
        )
        self.generation = generation
        self.digest = digest(effective["policy"])
        self.requested_digest = digest(self.requested)
        write_file(self.run.path / (self.mission + "-effective.json"), effective["policy"])
        self.run.record(
            mission=self.mission,
            generation=generation,
            providers=len(providers),
            effective_policy_sha256=self.digest,
            gateway_policy_hash=effective["hash"],
            requested_policy_sha256=self.requested_digest,
            revision=effective["active_version"],
        )

    @contextmanager
    def create(self):
        extra = ["--provider", self.profile["id"]] if self.profile else []
        self.run.record(creating=self.name)
        try:
            cli(
                "sandbox",
                "create",
                "--name",
                self.name,
                "--from",
                self.run.image_id,
                "--policy",
                self.path,
                "--label",
                self.run.label,
                "--no-auto-providers",
                *extra,
                "--detach",
                "--timeout",
                "60",
                "--",
                "/bin/sleep",
                "infinity",
            )
            self.verify()
            yield self
            self.verify()
        finally:
            if self.inspect():
                cli("sandbox", "delete", self.name)
                deadline = time.monotonic() + 30
                while self.inspect() or docker("ps", "-aq", "--filter", "name=" + self.container):
                    require(time.monotonic() < deadline, "sandbox cleanup pending")
                    time.sleep(0.25)
                self.run.record(removed_sandbox=self.identity)

    def revoke(self):
        self.verify()
        self.select("revoked")
        cli("policy", "set", self.name, "--policy", self.path, "--wait")
        self.verify()
