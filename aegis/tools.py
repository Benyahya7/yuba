"""Tool wrappers.

Every wrapper must:

- check the binary exists before running;
- if it does not, return a structured ``tool_unavailable`` result — the runner
  records that in the audit log. Never fail silently, never fake output;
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
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
WORDLIST = PROJECT_ROOT / "examples" / "wordlist.txt"


def tool_available(name: str) -> bool:
    return shutil.which(name) is not None


def _unavailable(tool: str, target: str) -> dict:
    return {
        "tool": tool,
        "target": target,
        "status": "tool_unavailable",
        "detail": f"{tool} binary not found on this host; scan not executed",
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
    if not tool_available("nmap"):
        return _unavailable("nmap", target)
    cmd = ["nmap", "-Pn", "-sV", "--top-ports", "100", "-oX", "-", target]
    result = _run("nmap", target, cmd, timeout)
    if result["status"] == "ok":
        result["xml"] = result.pop("output")
    return result


# --------------------------------------------------------------------------
# nuclei — stage: vuln
# --------------------------------------------------------------------------

def run_nuclei(target: str, timeout: int = 600) -> dict:
    """Template-based vulnerability scan; JSONL output for the parser."""
    if not tool_available("nuclei"):
        return _unavailable("nuclei", target)
    cmd = ["nuclei", "-u", _url(target), "-jsonl", "-silent", "-nc",
           "-timeout", "15"]
    return _run("nuclei", target, cmd, timeout)


# --------------------------------------------------------------------------
# nikto — stage: web
# --------------------------------------------------------------------------

def run_nikto(target: str, timeout: int = 600) -> dict:
    """Web-server scan; JSON written to a temp file (nikto's reliable path)."""
    if not tool_available("nikto"):
        return _unavailable("nikto", target)
    with tempfile.TemporaryDirectory(prefix="aegis-nikto-") as tmp:
        out_file = Path(tmp) / "nikto.json"
        cmd = ["nikto", "-h", target, "-Format", "json",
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
    if not tool_available("ffuf"):
        return _unavailable("ffuf", target)
    base = _url(target).rstrip("/")
    cmd = ["ffuf", "-u", f"{base}/FUZZ", "-w", str(WORDLIST),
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
    if not tool_available("sqlmap"):
        return _unavailable("sqlmap", target)
    url = _url(target)
    if "?" not in url:
        url = f"{url}/?id=1"
    with tempfile.TemporaryDirectory(prefix="aegis-sqlmap-") as tmp:
        cmd = ["sqlmap", "-u", url, "--batch", "--level", "1", "--risk", "1",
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
