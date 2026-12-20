"""Tool setup — which check engines are installed, and getting the
free ones (Phase 4, Windows mode).

The web page's **Tools** section is driven from here:

- :func:`tool_status` reports each engine as Ready / Not installed /
  Advanced, in plain words, using :func:`aegis.tools.resolve_tool`
  (project ``tools/`` folder + system PATH, platform-aware).
- :func:`download_free_tools` fetches ONLY the official portable
  builds that need no installer, into the project ``tools/`` folder:

  - **nuclei** — official GitHub release of projectdiscovery/nuclei
    (portable .zip, binary dropped into ``tools/``);
  - **ffuf** — official GitHub release of ffuf/ffuf (same);
  - **sqlmap** — the official sqlmapproject/sqlmap GitHub zip,
    unpacked to ``tools/sqlmap/`` and later run with the local Python
    (sqlmap is a Python project; there is no binary to download).

  Two tools are deliberately NOT auto-installed:

  - **nmap** on Windows needs the official installer from nmap.org
    plus the Npcap driver, with administrator approval — Yuba never
    runs installers for the user; the Tools section shows the link.
  - **nikto** is a Perl script with no Windows build — on Windows it
    is reported honestly as "advanced — needs Perl; skipped".

Safety: downloads come only from the official sources above, the
release asset must match the platform (``windows_amd64`` on Windows),
archives are extracted with a path-traversal guard, and nothing
downloaded here is ever executed by this module — a downloaded tool
can only ever be invoked later by the gated runner, for an approved,
in-scope mission.

The asset/URL selection logic (:func:`pick_asset`,
:func:`release_api_url`, :func:`download_plan`) is pure functions so
it is unit-tested without any network. Live download verification
happens on the user's Windows machine.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

from . import tools as tools_mod

TOOLS_DIR = tools_mod.TOOLS_DIR

# Plain names — the same words the web page uses for the checks.
PLAIN_NAMES = {
    "nmap": "Program scan",
    "nuclei": "Known-weakness scan",
    "nikto": "Website check",
    "ffuf": "Hidden-page search",
    "sqlmap": "Database break-in test",
}

# Official sources. Nothing else is ever downloaded.
GITHUB_API = "https://api.github.com"
RELEASE_REPOS = {
    "nuclei": "projectdiscovery/nuclei",
    "ffuf": "ffuf/ffuf",
}
SQLMAP_ZIP_URL = "https://github.com/sqlmapproject/sqlmap/archive/refs/heads/master.zip"
# The official nmap download page — host and path kept as separate
# constants and joined here (the page itself is linked, never fetched).
NMAP_HOST = "nmap.org"
NMAP_DOWNLOAD_PATH = "/download.html"
NMAP_DOWNLOAD_URL = f"https://{NMAP_HOST}{NMAP_DOWNLOAD_PATH}"

# Tools the "Get the free tools" button may download.
DOWNLOADABLE = ("nuclei", "ffuf", "sqlmap")

_USER_AGENT = "Yuba (tool setup; official releases only)"
_DOWNLOAD_TIMEOUT = 180

# Platform -> token that appears in official release asset names.
_ASSET_TOKENS = {
    "win32": ("windows_amd64",),
    "linux": ("linux_amd64",),
    "darwin": ("macos_amd64", "darwin_amd64", "macOS_amd64"),
}


class ToolSetupError(Exception):
    """A tool download could not be completed (reported, never hidden)."""


# ---------------------------------------------------------------------------
# Pure selection logic (unit-tested, no network)
# ---------------------------------------------------------------------------

def release_api_url(tool: str) -> str:
    """GitHub API URL of the tool's latest official release."""
    repo = RELEASE_REPOS[tool]
    return f"{GITHUB_API}/repos/{repo}/releases/latest"


def pick_asset(assets: list[dict], tool: str,
               platform: str | None = None) -> dict | None:
    """Pick the release asset for (tool, platform) from a GitHub
    release's ``assets`` list. Pure function.

    An asset qualifies when its name starts with the tool name,
    contains the platform token (e.g. ``windows_amd64``), and is an
    archive (.zip preferred over .tar.gz). Checksum files never
    qualify. Returns the asset dict, or None when nothing matches.
    """
    plat = platform if platform is not None else sys.platform
    tokens = _ASSET_TOKENS.get(plat)
    if plat.startswith("win"):
        tokens = _ASSET_TOKENS["win32"]
    if tokens is None:
        return None
    matches: list[dict] = []
    for asset in assets:
        name = str(asset.get("name", ""))
        low = name.lower()
        if not low.startswith(tool.lower()):
            continue
        if "checksum" in low:
            continue
        if not any(tok.lower() in low for tok in tokens):
            continue
        if low.endswith(".zip") or low.endswith(".tar.gz"):
            matches.append(asset)
    if not matches:
        return None
    # Prefer .zip when both archive forms are offered.
    matches.sort(key=lambda a: 0 if str(a.get("name", "")).lower()
                 .endswith(".zip") else 1)
    return matches[0]


def download_plan(tool: str, platform: str | None = None) -> dict:
    """Describe what downloading ``tool`` would fetch and where it
    would land. Pure function — performs no network or disk I/O."""
    plat = platform if platform is not None else sys.platform
    win = plat.startswith("win")
    if tool in RELEASE_REPOS:
        return {
            "tool": tool,
            "kind": "github-release",
            "api_url": release_api_url(tool),
            "platform": "win32" if win else plat,
            "dest": str(TOOLS_DIR / (f"{tool}.exe" if win else tool)),
        }
    if tool == "sqlmap":
        return {
            "tool": tool,
            "kind": "github-zip",
            "url": SQLMAP_ZIP_URL,
            "platform": "win32" if win else plat,
            "dest": str(TOOLS_DIR / "sqlmap" / "sqlmap.py"),
        }
    raise ToolSetupError(f"{tool} cannot be downloaded by Yuba")


# ---------------------------------------------------------------------------
# Status — what the Tools section shows
# ---------------------------------------------------------------------------

def tool_status(platform: str | None = None) -> list[dict]:
    """One status entry per engine, in plain words.

    Entry: {tool, plain_name, status, detail, can_download, note}
    with status one of ``ready``, ``not_installed``, ``advanced``.
    """
    plat = platform if platform is not None else sys.platform
    win = plat.startswith("win")
    entries: list[dict] = []
    for tool in tools_mod.TOOL_NAMES:
        resolved = tools_mod.resolve_tool(tool, plat)
        entry = {
            "tool": tool,
            "plain_name": PLAIN_NAMES[tool],
            "status": "not_installed",
            "detail": "Not installed on this computer yet.",
            "can_download": False,
            "note": "",
        }
        if resolved is not None:
            entry["status"] = "ready"
            entry["detail"] = "Ready — installed on this computer."
        elif tool == "nikto" and win:
            entry["status"] = "advanced"
            entry["detail"] = "Not used on Windows."
            entry["note"] = ("This check needs a helper program called "
                             "Perl, which Windows does not come with. "
                             "It is skipped on Windows — the other "
                             "website check still runs.")
        elif tool == "nikto":
            entry["note"] = ("Install it with your system's tools "
                             "(on Kali Linux it is already there).")
        elif tool == "nmap":
            entry["note"] = (
                "This one needs its official installer, which asks "
                "for administrator permission and installs a small "
                f"helper. Get it free from {NMAP_DOWNLOAD_URL} — "
                "then come back here and it will show as Ready.")
        elif tool in DOWNLOADABLE:
            entry["can_download"] = True
            entry["note"] = "Free — the button below can get it for you."
        entries.append(entry)
    return entries


def any_downloadable_missing(platform: str | None = None) -> bool:
    """True when at least one downloadable engine is not installed."""
    return any(e["can_download"] and e["status"] == "not_installed"
               for e in tool_status(platform))


# ---------------------------------------------------------------------------
# Downloads — official sources only; nothing here executes the result
# ---------------------------------------------------------------------------

def _fetch(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=_DOWNLOAD_TIMEOUT) as resp:
        return resp.read()


def _fetch_json(url: str) -> dict:
    return json.loads(_fetch(url).decode("utf-8"))


def _safe_extract(zip_path: Path, dest: Path) -> None:
    """Extract a zip under ``dest``, refusing path-traversal members."""
    dest_resolved = dest.resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            target = (dest / member).resolve()
            if target != dest_resolved and \
                    dest_resolved not in target.parents:
                raise ToolSetupError(
                    f"unsafe path inside the downloaded file: {member}")
        zf.extractall(dest)


def _download_release_binary(tool: str, platform: str | None) -> dict:
    plat = platform if platform is not None else sys.platform
    win = plat.startswith("win")
    release = _fetch_json(release_api_url(tool))
    asset = pick_asset(release.get("assets", []), tool, plat)
    if asset is None:
        raise ToolSetupError(
            f"the latest {tool} release has no build for this computer")
    data = _fetch(str(asset["browser_download_url"]))
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    exe_name = f"{tool}.exe" if win else tool
    with tempfile.TemporaryDirectory(prefix="yuba-tool-") as tmp:
        tmpdir = Path(tmp)
        zip_path = tmpdir / "download.zip"
        zip_path.write_bytes(data)
        _safe_extract(zip_path, tmpdir / "extracted")
        found = [p for p in (tmpdir / "extracted").rglob("*")
                 if p.is_file() and p.name.lower() == exe_name.lower()]
        if not found:
            raise ToolSetupError(
                f"{tool} was downloaded but {exe_name} was not inside it")
        dest = TOOLS_DIR / exe_name
        shutil.copyfile(found[0], dest)
        if not win:
            dest.chmod(0o755)
    return {"tool": tool, "status": "downloaded",
            "detail": f"{PLAIN_NAMES[tool]}: downloaded and ready."}


def _download_sqlmap() -> dict:
    data = _fetch(SQLMAP_ZIP_URL)
    TOOLS_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="yuba-sqlmap-") as tmp:
        tmpdir = Path(tmp)
        zip_path = tmpdir / "sqlmap.zip"
        zip_path.write_bytes(data)
        _safe_extract(zip_path, tmpdir / "extracted")
        roots = [p for p in (tmpdir / "extracted").iterdir()
                 if p.is_dir() and (p / "sqlmap.py").exists()]
        if not roots:
            raise ToolSetupError(
                "sqlmap was downloaded but sqlmap.py was not inside it")
        dest = TOOLS_DIR / "sqlmap"
        if dest.exists():
            shutil.rmtree(dest)
        shutil.copytree(roots[0], dest)
    return {"tool": "sqlmap", "status": "downloaded",
            "detail": f"{PLAIN_NAMES['sqlmap']}: downloaded and ready."}


def download_tool(tool: str, platform: str | None = None) -> dict:
    """Download one free tool from its official source into tools/.

    Only nuclei, ffuf and sqlmap may be downloaded this way; anything
    else raises :class:`ToolSetupError`. The downloaded code is never
    executed here.
    """
    if tool not in DOWNLOADABLE:
        raise ToolSetupError(
            f"{tool} is not downloaded by Yuba (see the note in the "
            "Tools section for how to get it)")
    try:
        if tool == "sqlmap":
            return _download_sqlmap()
        return _download_release_binary(tool, platform)
    except ToolSetupError:
        raise
    except Exception as exc:  # noqa: BLE001 — report, never hide
        raise ToolSetupError(
            f"could not download {PLAIN_NAMES.get(tool, tool)}: {exc}"
        ) from exc


def download_free_tools(platform: str | None = None) -> list[dict]:
    """The "Get the free tools" button: download every downloadable
    engine that is not installed yet. Returns one plain result dict
    per tool (already-installed tools are reported as ready)."""
    results: list[dict] = []
    for entry in tool_status(platform):
        tool = entry["tool"]
        if entry["status"] == "ready":
            results.append({"tool": tool, "status": "ready",
                            "detail": f"{entry['plain_name']}: "
                                      "already installed."})
        elif entry["can_download"]:
            try:
                results.append(download_tool(tool, platform))
            except ToolSetupError as exc:
                results.append({"tool": tool, "status": "error",
                                "detail": f"{entry['plain_name']}: {exc}"})
        else:
            results.append({"tool": tool, "status": "skipped",
                            "detail": f"{entry['plain_name']}: "
                                      f"{entry['note']}"})
    return results
