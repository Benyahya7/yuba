"""Dispatchers — where approved tool execution actually happens.

Interface::

    dispatch(mission: dict, stage: str) -> list[result dict]

Two implementations:

- :class:`LocalDispatcher` — runs the tool wrappers on this machine.
- :class:`KaliDispatcher` — runs the same tool commands on a Kali Linux
  host over SSH (system ``ssh`` via subprocess, BatchMode, strict host-key
  checking against a project ``known_hosts`` file). Configuration comes
  from a gitignored ``kali.json`` in the project root (see
  ``kali.example.json`` for the template). When no config is present the
  dispatcher fails cleanly with :class:`KaliNotConfigured` — it never
  guesses a host and never attempts a connection.

The gate is enforced *inside* both dispatchers as well as in the runner
(defence in depth): dispatch re-verifies the approver signature, the
embedded scope signature + hash, that every target is in scope, and
that the stage is allowed — before any tool function is called and,
for Kali, before any SSH attempt. A caller who bypasses the runner
still cannot get a tool to run.
"""

from __future__ import annotations

import json
import shlex
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from . import mission as mission_mod
from . import scope as scope_mod
from . import tools

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_KALI_CONFIG = PROJECT_ROOT / "kali.json"

# Per-tool timeouts (seconds), mirroring aegis.tools wrapper defaults.
TOOL_TIMEOUTS: dict[str, int] = {
    "nmap": 120,
    "nuclei": 600,
    "nikto": 600,
    "ffuf": 300,
    "sqlmap": 900,
}


class DispatcherRefused(Exception):
    """Raised when the dispatcher gate stops an execution request."""


class KaliNotConfigured(DispatcherRefused):
    """Raised when Kali dispatch is requested but kali.json is absent
    or incomplete. A clean, explicit failure — no connection attempted."""


class Dispatcher:
    """Interface. Implementations return a list of tool result dicts."""

    name = "base"

    def dispatch(self, mission: dict, stage: str) -> list[dict]:
        raise NotImplementedError


def _gate_check(mission: dict, stage: str) -> None:
    """Full Phase 1 gate, re-checked at dispatch time. Raises on failure."""
    try:
        mission_mod.verify_approval(mission)
    except mission_mod.MissionError as exc:
        raise DispatcherRefused(str(exc)) from exc
    scope = mission["scope_snapshot"]
    try:
        scope_mod.verify_scope(scope)
    except scope_mod.ScopeError as exc:
        raise DispatcherRefused(
            f"embedded scope failed verification: {exc}") from exc
    if mission_mod.scope_hash(scope) != mission["scope_hash"]:
        raise DispatcherRefused(
            "embedded scope hash does not match the hash recorded at creation")
    for target in mission["targets"]:
        if not scope_mod.target_in_scope(scope, target):
            raise DispatcherRefused(f"target OUT OF SCOPE: {target}")
    if not scope_mod.stage_in_scope(scope, stage):
        raise DispatcherRefused(f"stage not allowed by scope: {stage}")
    if stage not in tools.STAGE_TOOLS:
        raise DispatcherRefused(f"stage {stage!r} has no tool integration")


class LocalDispatcher(Dispatcher):
    """Runs wrappers on this host, through the gate."""

    name = "local"

    def dispatch(self, mission: dict, stage: str) -> list[dict]:
        _gate_check(mission, stage)
        results: list[dict] = []
        for _tool_name, tool_fn in tools.STAGE_TOOLS[stage]:
            for target in mission["targets"]:
                results.append(tool_fn(target))
        return results


# ---------------------------------------------------------------------------
# Kali SSH transport
# ---------------------------------------------------------------------------

@dataclass
class KaliConfig:
    """Connection settings for the Kali host.

    Loaded from the gitignored ``kali.json`` in the project root; see
    ``kali.example.json`` for the template. ``key_path`` and
    ``known_hosts`` are local paths (``~`` is expanded at use time).
    ``remote_wordlist`` is the wordlist path *on the Kali host* used by
    ffuf (the local project wordlist does not exist there).
    """

    host: str = ""
    user: str = "kali"
    port: int = 22
    key_path: str = ""
    known_hosts: str = ""
    remote_wordlist: str = "/usr/share/wordlists/dirb/common.txt"

    @classmethod
    def from_dict(cls, data: dict) -> "KaliConfig":
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        return cls(**{k: v for k, v in data.items() if k in known})

    @classmethod
    def from_file(cls, path: str | Path) -> "KaliConfig":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise KaliNotConfigured(f"{path}: kali config must be a JSON object")
        return cls.from_dict(data)

    @classmethod
    def load_default(cls, path: str | Path | None = None) -> "KaliConfig | None":
        """Load ``kali.json`` from the project root; None when absent."""
        cfg_path = Path(path) if path is not None else DEFAULT_KALI_CONFIG
        if not cfg_path.exists():
            return None
        return cls.from_file(cfg_path)

    def missing_fields(self) -> list[str]:
        missing = []
        if not self.host:
            missing.append("host")
        if not self.user:
            missing.append("user")
        if not self.key_path:
            missing.append("key_path")
        if not self.known_hosts:
            missing.append("known_hosts")
        if not self.port or int(self.port) <= 0:
            missing.append("port")
        return missing


def _url(target: str) -> str:
    if target.startswith(("http://", "https://")):
        return target
    return f"http://{target}"


def build_remote_tool_command(tool: str, target: str,
                              config: KaliConfig | None = None) -> list[str]:
    """Pure function: the argv a tool wrapper would run, for the Kali host.

    Mirrors :mod:`aegis.tools` command lines, adapted for remote stdout
    capture (nikto writes JSON to stdout with ``-output -``; sqlmap uses a
    fixed throwaway output dir under /tmp on the Kali host; ffuf uses the
    wordlist path configured for the Kali host).
    """
    wordlist = (config.remote_wordlist if config is not None
                else KaliConfig().remote_wordlist)
    if tool == "nmap":
        return ["nmap", "-Pn", "-sV", "--top-ports", "100", "-oX", "-", target]
    if tool == "nuclei":
        return ["nuclei", "-u", _url(target), "-jsonl", "-silent", "-nc",
                "-timeout", "15"]
    if tool == "nikto":
        return ["nikto", "-h", target, "-Format", "json",
                "-output", "-", "-nointeractive"]
    if tool == "ffuf":
        base = _url(target).rstrip("/")
        return ["ffuf", "-u", f"{base}/FUZZ", "-w", wordlist,
                "-of", "json", "-o", "-", "-s",
                "-mc", "200,201,204,301,302,307,401,403"]
    if tool == "sqlmap":
        url = _url(target)
        if "?" not in url:
            url = f"{url}/?id=1"
        return ["sqlmap", "-u", url, "--batch", "--level", "1", "--risk", "1",
                "--flush-session", "--output-dir", "/tmp/aegis-sqlmap-out"]
    raise ValueError(f"unknown tool: {tool!r}")


def build_ssh_command(config: KaliConfig,
                      remote_command: list[str] | str) -> list[str]:
    """Pure function: the full local ``ssh`` argv for a remote command.

    BatchMode (no interactive prompts, ever), strict host-key checking
    against the project known_hosts file, identity file from the config.
    This function is unit-tested directly — it is exactly the command
    :meth:`KaliDispatcher.dispatch` would execute.
    """
    if isinstance(remote_command, (list, tuple)):
        remote_str = shlex.join(list(remote_command))
    else:
        remote_str = remote_command
    return [
        "ssh",
        "-o", "BatchMode=yes",
        "-o", "StrictHostKeyChecking=yes",
        "-o", f"UserKnownHostsFile={Path(config.known_hosts).expanduser()}",
        "-o", "ConnectTimeout=10",
        "-p", str(config.port),
        "-i", str(Path(config.key_path).expanduser()),
        f"{config.user}@{config.host}",
        remote_str,
    ]


class KaliDispatcher(Dispatcher):
    """SSH-to-Kali transport.

    Runs the full gate first (identical to LocalDispatcher), then — only
    if a valid ``kali.json`` config exists — executes each tool command
    on the Kali host over SSH and maps the outcome into the same result
    shape the local wrappers return (``tool``/``target``/``status`` plus
    ``output`` or, for nmap, ``xml``).
    """

    name = "kali"

    def __init__(self, config: KaliConfig | None = None,
                 config_path: str | Path | None = None):
        # An explicit config wins; otherwise load kali.json if present.
        # config stays None when nothing is configured — dispatch then
        # fails cleanly (after the gate) instead of guessing a host.
        if config is not None:
            self.config: KaliConfig | None = config
        else:
            self.config = KaliConfig.load_default(config_path)

    # -- internal ------------------------------------------------------

    def _require_config(self) -> KaliConfig:
        if self.config is None:
            raise KaliNotConfigured(
                "Kali dispatcher is not configured: no kali.json found in "
                f"the project root ({DEFAULT_KALI_CONFIG}). Copy "
                "kali.example.json to kali.json and fill in host, user, "
                "port, key_path and known_hosts. No connection attempted."
            )
        missing = self.config.missing_fields()
        if missing:
            raise KaliNotConfigured(
                "Kali dispatcher is not configured: kali.json is missing "
                f"field(s): {', '.join(missing)}. No connection attempted."
            )
        return self.config

    def _run_remote(self, config: KaliConfig, tool: str, target: str) -> dict:
        remote_cmd = build_remote_tool_command(tool, target, config)
        ssh_cmd = build_ssh_command(config, remote_cmd)
        timeout = TOOL_TIMEOUTS.get(tool, 300)
        try:
            proc = subprocess.run(ssh_cmd, capture_output=True, text=True,
                                  timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"tool": tool, "target": target, "status": "timeout",
                    "detail": f"{tool} via Kali ssh exceeded {timeout}s"}
        except OSError as exc:
            return {"tool": tool, "target": target, "status": "error",
                    "detail": f"failed to launch ssh for {tool}: {exc}"}
        if proc.returncode == 127:
            return {"tool": tool, "target": target,
                    "status": "tool_unavailable",
                    "detail": f"{tool} binary not found on Kali host "
                              f"{config.host}; scan not executed"}
        if proc.returncode != 0:
            return {"tool": tool, "target": target, "status": "error",
                    "detail": (proc.stderr or proc.stdout).strip()[:2000]}
        result: dict = {"tool": tool, "target": target, "status": "ok",
                        "output": proc.stdout}
        if tool == "nmap":
            result["xml"] = result.pop("output")
        return result

    # -- interface -----------------------------------------------------

    def dispatch(self, mission: dict, stage: str) -> list[dict]:
        # Gate FIRST — identical to LocalDispatcher, and strictly before
        # any config check or SSH attempt: an unapproved / out-of-scope
        # mission is refused even on a machine with no Kali config.
        _gate_check(mission, stage)
        config = self._require_config()
        tool_names = [name for name, _fn in tools.STAGE_TOOLS[stage]]
        if shutil.which("ssh") is None:
            return [{
                "tool": name, "target": target, "status": "tool_unavailable",
                "detail": "ssh binary not found on this host; "
                          "Kali dispatch not executed",
            } for name in tool_names for target in mission["targets"]]
        results: list[dict] = []
        for tool_name in tool_names:
            for target in mission["targets"]:
                results.append(self._run_remote(config, tool_name, target))
        return results
