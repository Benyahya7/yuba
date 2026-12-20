"""Tool wrappers.

Every wrapper must:

- resolve the tool for the current platform before running (see
  :func:`resolve_tool` — PATH plus the project-local ``tools/`` folder);
- if it cannot be resolved, return a structured ``tool_unavailable``
  result — the runner records that in the audit log. Never fail
  silently, never fake output;
- return a dict with at least ``tool``, ``target``, ``status`` where status is
  one of ``ok``, ``tool_unavailable``, ``error``, ``timeout``. On ``ok`` the
  raw machine-readable output is included (``xml`` for nmap, ``output`` for
  the others) so :mod:`aegis.findings` can normalise it.

Stage map (Phase 2): each stage is gated separately by the signed scope.

- ``recon``       → nmap
- ``vuln``        → nuclei
- ``web``         → nikto, ffuf
- ``exploit-sql`` → sqlmap — its OWN stage on purpose: a scope that allows
  web/vuln scanning does NOT unlock sqlmap; the signed scope must list
  ``exploit-sql`` explicitly.

Cross-platform resolution (Phase 4): a tool is looked up in two places,
in order — the project-local ``tools/`` folder (where
:mod:`aegis.toolsetup` downloads the free portable builds) and the
system PATH. Candidate names are platform-aware:

- Windows: ``nmap.exe`` / ``nuclei.exe`` / ``ffuf.exe``; sqlmap is a
  Python project, so the candidates are the ``sqlmap`` command,
  ``python -m sqlmap``, and ``python <tools>/sqlmap/sqlmap.py`` (the
  layout the tool-setup download creates); nikto is a Perl script, so
  the candidates are ``nikto.pl`` / ``nikto`` and, when Perl is
  installed, ``perl nikto.pl``.
- Linux/macOS: the plain command names (``nmap``, ``nuclei``, …), with
  the same sqlmap Python fallbacks.

:func:`tool_candidates` is a pure function of (tool, platform) so tests
can exercise the Windows layout on any host.
"""

from __future__ import annotations

import importlib.util
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WORDLIST = PROJECT_ROOT / "examples" / "wordlist.txt"

# Project-local folder for downloaded portable tool builds (gitignored;
# see aegis.toolsetup). Checked BEFORE the system PATH so a build the
# user fetched with the "Get the free tools" button always wins.
TOOLS_DIR = PROJECT_ROOT / "tools"

TOOL_NAMES = ("nmap", "nuclei", "nikto", "ffuf", "sqlmap")


# ---------------------------------------------------------------------------
# Platform-aware tool resolution (Phase 4)
# ---------------------------------------------------------------------------

def current_platform() -> str:
    """The platform string resolution uses (``sys.platform``)."""
    return sys.platform


def is_windows(platform: str | None = None) -> bool:
    plat = platform if platform is not None else sys.platform
    return plat.startswith("win")


def tool_candidates(tool: str, platform: str | None = None) -> list[list[str]]:
    """Pure function: ordered argv prefixes that could run ``tool``.

    Each candidate is the beginning of a command line (one element for a
    plain binary, more for interpreter-based tools like sqlmap/nikto).
    The project ``tools/`` folder comes first, then the system PATH.
    """
    plat = platform if platform is not None else sys.platform
    win = plat.startswith("win")
    td = TOOLS_DIR
    if tool == "nmap":
        if win:
            return [[str(td / "nmap.exe")], ["nmap.exe"], ["nmap"]]
        return [[str(td / "nmap")], ["nmap"]]
    if tool == "nuclei":
        if win:
            return [[str(td / "nuclei.exe")], ["nuclei.exe"], ["nuclei"]]
        return [[str(td / "nuclei")], ["nuclei"]]
    if tool == "ffuf":
        if win:
            return [[str(td / "ffuf.exe")], ["ffuf.exe"], ["ffuf"]]
        return [[str(td / "ffuf")], ["ffuf"]]
    if tool == "nikto":
        # Nikto is a Perl script (nikto.pl). On Windows there is no
        # native build: try the script directly, then via a Perl
        # interpreter when one is installed.
        if win:
            return [[str(td / "nikto.pl")], ["nikto.pl"], ["nikto"],
                    ["perl", str(td / "nikto.pl")], ["perl", "nikto.pl"]]
        return [[str(td / "nikto")], ["nikto"],
                [str(td / "nikto.pl")], ["nikto.pl"]]
    if tool == "sqlmap":
        # sqlmap is a Python project — there is no compiled binary.
        # Candidates: an installed `sqlmap` command, `python -m sqlmap`,
        # then the copies the tool-setup download lays down in tools/.
        return [["sqlmap"],
                [sys.executable, "-m", "sqlmap"],
                [sys.executable, str(td / "sqlmap" / "sqlmap.py")],
                [sys.executable, str(td / "sqlmap.py")]]
    raise ValueError(f"unknown tool: {tool!r}")


def _looks_like_path(text: str) -> bool:
    return "/" in text or "\\" in text


def _candidate_ok(candidate: list[str]) -> bool:
    """True when this candidate argv prefix can actually be launched."""
    head = candidate[0]
    if head == sys.executable:
        # Python-based candidate: [python, "-m", module] needs the
        # module importable; [python, script.py] needs the file.
        if len(candidate) >= 3 and candidate[1] == "-m":
            try:
                return importlib.util.find_spec(candidate[2]) is not None
            except (ImportError, ValueError):
                return False
        return len(candidate) >= 2 and Path(candidate[1]).exists()
    if len(candidate) >= 2:
        # Interpreter + script, e.g. ["perl", ".../nikto.pl"]: the
        # interpreter must be on PATH AND the script must exist (or
        # itself be findable on PATH). Checking the interpreter alone
        # would claim nikto is installed wherever Perl is.
        if shutil.which(head) is None:
            return False
        script = candidate[1]
        return Path(script).exists() or shutil.which(script) is not None
    if _looks_like_path(head):
        return Path(head).exists()
    return shutil.which(head) is not None


def resolve_tool(tool: str, platform: str | None = None) -> list[str] | None:
    """Resolve ``tool`` to a launchable argv prefix, or None.

    Checks the project ``tools/`` folder and the system PATH, using the
    platform-appropriate candidate names. Returns None when the tool is
    not installed in either place — callers report that honestly.
    """
    for candidate in tool_candidates(tool, platform):
        if _candidate_ok(candidate):
            return list(candidate)
    return None


def tool_available(name: str) -> bool:
    return resolve_tool(name) is not None


def _unavailable(tool: str, target: str) -> dict:
    return {
        "tool": tool,
        "target": target,
        "status": "tool_unavailable",
        "detail": f"{tool} not found on this host (system PATH or the "
                  "project tools/ folder); scan not executed",
    }


def _run(tool: str, target: str, cmd: list[str], timeout: int) -> dict:
    """Shared subprocess plumbing: timeout / launch-error / rc handling."""
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"tool": tool, "target": target, "status": "timeout",
                "detail": f"{tool} exceeded {timeout}s"}
    except OSError as exc:
        return {"tool": tool, "target": target, "status": "error",
                "detail": f"failed to launch {tool}: {exc}"}
    if proc.returncode != 0:
        return {"tool": tool, "target": target, "status": "error",
                "detail": (proc.stderr or proc.stdout).strip()[:2000]}
    return {"tool": tool, "target": target, "status": "ok", "output": proc.stdout}


def _url(target: str) -> str:
    """Bare host/IP targets get an http:// URL; full URLs pass through."""
    if target.startswith(("http://", "https://")):
        return target
    return f"http://{target}"


# --------------------------------------------------------------------------
# nmap — stage: recon
# --------------------------------------------------------------------------

def run_nmap(target: str, timeout: int = 120) -> dict:
    """Ping-scan + top-100 TCP port scan of one in-scope target via nmap -oX."""
    prefix = resolve_tool("nmap")
    if prefix is None:
        return _unavailable("nmap", target)
    cmd = prefix + ["-Pn", "-sV", "--top-ports", "100", "-oX", "-", target]
    result = _run("nmap", target, cmd, timeout)
    if result["status"] == "ok":
        result["xml"] = result.pop("output")
    return result


# --------------------------------------------------------------------------
# nuclei — stage: vuln
# --------------------------------------------------------------------------

def run_nuclei(target: str, timeout: int = 600) -> dict:
    """Template-based vulnerability scan; JSONL output for the parser."""
    prefix = resolve_tool("nuclei")
    if prefix is None:
        return _unavailable("nuclei", target)
    cmd = prefix + ["-u", _url(target), "-jsonl", "-silent", "-nc",
                    "-timeout", "15"]
    return _run("nuclei", target, cmd, timeout)


# --------------------------------------------------------------------------
# nikto — stage: web
# --------------------------------------------------------------------------

def run_nikto(target: str, timeout: int = 600) -> dict:
    """Web-server scan; JSON written to a temp file (nikto's reliable path)."""
    prefix = resolve_tool("nikto")
    if prefix is None:
        return _unavailable("nikto", target)
    with tempfile.TemporaryDirectory(prefix="aegis-nikto-") as tmp:
        out_file = Path(tmp) / "nikto.json"
        cmd = prefix + ["-h", target, "-Format", "json",
                        "-output", str(out_file), "-nointeractive"]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout)
        except subprocess.TimeoutExpired:
            return {"tool": "nikto", "target": target, "status": "timeout",
                    "detail": f"nikto exceeded {timeout}s"}
        except OSError as exc:
            return {"tool": "nikto", "target": target, "status": "error",
                    "detail": f"failed to launch nikto: {exc}"}
        if not out_file.exists():
            return {"tool": "nikto", "target": target, "status": "error",
                    "detail": (proc.stderr or proc.stdout).strip()[:2000]
                              or "nikto produced no output file"}
        return {"tool": "nikto", "target": target, "status": "ok",
                "output": out_file.read_text(encoding="utf-8",
                                             errors="replace")}


# --------------------------------------------------------------------------
# ffuf — stage: web
# --------------------------------------------------------------------------

def run_ffuf(target: str, timeout: int = 300) -> dict:
    """Content discovery against the project wordlist; JSON output."""
    prefix = resolve_tool("ffuf")
    if prefix is None:
        return _unavailable("ffuf", target)
    base = _url(target).rstrip("/")
    cmd = prefix + ["-u", f"{base}/FUZZ", "-w", str(WORDLIST),
                    "-of", "json", "-o", "-", "-s",
                    "-mc", "200,201,204,301,302,307,401,403"]
    return _run("ffuf", target, cmd, timeout)


# --------------------------------------------------------------------------
# sqlmap — stage: exploit-sql (its OWN stage; locked unless the signed
# scope lists "exploit-sql" explicitly)
# --------------------------------------------------------------------------

def run_sqlmap(target: str, timeout: int = 900) -> dict:
    """Conservative SQL-injection test (level 1 / risk 1, batch mode).

    The default test URL appends a dummy ``?id=1`` parameter — sqlmap needs a
    parameter to test. Output goes to a throwaway directory so no session
    files pollute the project.
    """
    prefix = resolve_tool("sqlmap")
    if prefix is None:
        return _unavailable("sqlmap", target)
    url = _url(target)
    if "?" not in url:
        url = f"{url}/?id=1"
    with tempfile.TemporaryDirectory(prefix="aegis-sqlmap-") as tmp:
        cmd = prefix + ["-u", url, "--batch", "--level", "1", "--risk", "1",
                        "--flush-session", "--output-dir", tmp]
        return _run("sqlmap", target, cmd, timeout)


# Stage -> ordered list of (tool name, wrapper). The runner and the local
# dispatcher both read this map; a stage with no entry has no integration
# and the gate refuses it.
STAGE_TOOLS: dict[str, list[tuple[str, object]]] = {
    "recon": [("nmap", run_nmap)],
    "vuln": [("nuclei", run_nuclei)],
    "web": [("nikto", run_nikto), ("ffuf", run_ffuf)],
    "exploit-sql": [("sqlmap", run_sqlmap)],
}
