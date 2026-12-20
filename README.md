# Yuba — AI-assisted penetration-testing platform (Phase 4)

> **Yuba** (named after Juba, king of Numidia; formerly "Aegis by
> Benyahya"). A defensive, **authorized-testing-only** platform.
> The Python package is still called `aegis` — only the product name
> changed.

## ⚠️ Authorized use only

This tool exists to test systems **you own or are explicitly authorized to test**.
It is built so that running a scan without authorization paperwork is not merely
discouraged — it is **technically blocked**:

- No mission can be created from a scope file that is not **cryptographically
  signed** (Ed25519) by the scope signer's key.
- No mission can run until a **separate approver** signs off on it.
- Every target in a mission is re-checked against the signed scope at run time.
- Every action is written to a **hash-chained, append-only audit log** that
  detects tampering.

Scanning systems without authorization is illegal in most jurisdictions.
The authors accept no responsibility for misuse.

## Architecture (Phase 2)

```
scope.yaml/json ──sign (scope key)──▶ signed scope
                                        │
mission create (requires valid signed scope) ──▶ mission: PENDING_APPROVAL
                                        │
approver approve (approver key signature) ──▶ mission: APPROVED
                                        │
runner: re-verify scope signature + approval, check every target ∈ scope
        └─▶ dispatcher (local, or Kali VM over SSH) — re-checks the same gate
              └─▶ tool wrappers ──▶ results ──▶ findings (normalised,
              │                                 severity-scored)
              ├─ recon → nmap        ├─ web → nikto, ffuf
              ├─ vuln  → nuclei      └─ exploit-sql → sqlmap (own stage!)
audit log (hash-chained JSONL) ◀── every step above appends an entry
                                        │
report generator ──▶ JSON + HTML mission report; dashboard ──▶ one static
HTML page over all missions

AI agents (six, suggest-only) read findings and write suggestions into the
mission record + audit log. They have no execute path — a human still
creates and approves any follow-up mission through the gate above.
```

sqlmap is gated behind its **own** scope stage, `exploit-sql`: a scope that
allows `web`/`vuln` does **not** unlock it. The signed scope must list
`exploit-sql` explicitly.

## Layout

| Path | Purpose |
|---|---|
| `aegis/keys.py` | Ed25519 keypair generation/loading (scope signer + approver) |
| `aegis/scope.py` | Scope policy: canonical form, sign/verify, target-in-scope checks |
| `aegis/audit.py` | Hash-chained append-only audit log + tamper verification |
| `aegis/mission.py` | Mission lifecycle: create (signed scope) → approve → approved |
| `aegis/runner.py` | Gated runner: refuses anything not APPROVED and in-scope |
| `aegis/dispatcher.py` | Execution dispatch: local (gate re-checked inside) + Kali VM over SSH (gate re-checked, then ssh transport) |
| `kali.example.json` | Template for the gitignored `kali.json` (host/user/port/key_path/known_hosts) |
| `aegis/tools.py` | Tool wrappers: nmap, nuclei, nikto, ffuf, sqlmap (missing tools reported honestly); cross-platform resolution — project `tools/` folder + PATH, `.exe` names on Windows |
| `aegis/toolsetup.py` | **Tool setup** (Phase 4): per-engine status in plain words + downloads of the free portable builds (nuclei, ffuf, sqlmap) from their official sources |
| `tools/` | Downloaded portable tool builds (gitignored) |
| `Yuba.bat` | Windows double-click launcher for the web page |
| `aegis/findings.py` | Normalises tool output into severity-scored findings (rules documented in-module) |
| `aegis/agents.py` | Six suggest-only agents (rule-based, offline; no execute path) |
| `aegis/report.py` | JSON + HTML report generation (incl. findings) |
| `aegis/dashboard.py` | Static dashboard over all missions (`reports/dashboard.html`) |
| `aegis/webui.py` | **Yuba web page** (Phase 3): local, plain-language UI over the same gated paths |
| `aegis/cli.py` | Command-line interface (incl. `serve` for the web page) |
| `scopes/` | Scopes signed from the web page (gitignored) |
| `keys/` | Private keys (gitignored, never logged, never committed) |
| `tests/run_tests.py` | Gate proofs (unsigned scope, tamper, unapproved, out-of-scope) |

## Quick start

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python -m aegis.cli keygen                 # create signer + approver keys
.venv/bin/python -m aegis.cli scope-sign examples/scope.example.json
.venv/bin/python -m aegis.cli mission-create --scope examples/scope.example.json \
    --name demo --targets 127.0.0.1 --stages recon
.venv/bin/python -m aegis.cli mission-approve --mission <MISSION_ID>
.venv/bin/python -m aegis.cli mission-run --mission <MISSION_ID>
.venv/bin/python -m aegis.cli audit-verify --mission <MISSION_ID>
.venv/bin/python -m aegis.cli report --mission <MISSION_ID>
.venv/bin/python -m aegis.cli agents-suggest --mission <MISSION_ID>
.venv/bin/python -m aegis.cli dashboard
.venv/bin/python tests/run_tests.py                  # run the gate proofs
```

## The easy way — the Yuba web page (Phase 3)

For anybody, no commands needed after starting it once:

```bash
.venv/bin/python -m aegis.cli serve     # or: python -m aegis.webui
```

Then open **http://127.0.0.1:8765** in a browser (only this computer
can see it). From there everything is plain words:

1. If it's your first time, click **Set up Yuba** — one click creates
   the safety keys on this computer.
2. Click **Start a new check**, type the address of a computer or
   website you own or have permission to check, and tick what to look
   at. (The strong database test is a separate, clearly marked option
   that stays off unless you switch it on.) Creating a check runs
   nothing.
3. On the check's page, click **Approve this check**, then **Run the
   check**. Before anything runs, the signed permission and the
   approval are verified all over again — the web page uses the exact
   same gate as the command line.
4. Read the findings in plain English, plus ideas for what to check
   next (ideas only — they never run by themselves), and open the full
   report if you want the details.

## Phase 2 status

Built: nuclei/ffuf/nikto/sqlmap wrappers (sqlmap behind its own
`exploit-sql` scope stage), findings pipeline with documented severity
rules, six suggest-only rule-based agents, local dispatcher (gate
re-checked at dispatch), a static dashboard, and the **Kali SSH
transport**: `KaliDispatcher` re-runs the full gate, then runs the tool
commands on a Kali host via the system `ssh` (BatchMode, strict host-key
checking against a project `known_hosts`). Config lives in a gitignored
`kali.json` (template: `kali.example.json`); with no config it fails
cleanly with a "not configured" error and attempts no connection.
On the build VM none of the five tool binaries are installed, so wrappers
exercise their honest `tool_unavailable` path and the output parsers are
fixture-tested (`tests/fixtures/`). The SSH transport is unit-tested via
its pure command-builder functions — no real Kali VM exists yet, so no
live SSH connection has been made.

## Windows quick start (Phase 4 — no Linux, no Kali)

Yuba runs on a normal Windows computer. The scanning tools that need
Linux are *not* required: most engines have free Windows builds, and
Yuba can fetch the portable ones for you.

1. **Install Python** (free) from python.org — on the installer
   screen, tick **"Add python.exe to PATH"**.
2. **Download this project** (on GitHub: Code → Download ZIP) and
   unzip it anywhere, e.g. your Documents folder.
3. **Double-click `Yuba.bat`.** A small black window opens and Yuba
   prints the page address. Leave that window open while you use
   Yuba; close it to stop Yuba.
4. **Open the page** it names — http://127.0.0.1:8765 — in your
   browser. Only your computer can see it.
5. **Click "Set up Yuba"** (first time only) — one click creates the
   safety keys on your computer.
6. **Click "Get the free tools"** in the Tools section — Yuba
   downloads the free engines (known-weakness scan, hidden-page
   search, database break-in test) from their official homes into
   the project's `tools/` folder. Downloading never runs them.
   - The **program scan** (nmap) is the one exception: on Windows it
     needs its official installer (it asks for administrator
     permission and installs the Npcap helper), so Yuba does not
     install it for you — the Tools section links to the official
     download page on nmap.org. Install it, and it shows as Ready.
   - The **website check** via nikto needs Perl, which Windows does
     not include; on Windows it is honestly marked "Advanced" and
     skipped — the other website check (hidden-page search) still
     runs.
7. **Start a check** from the home page, approve it, run it — the
   same signed-permission + approval gate as everywhere else.

The Kali Linux dispatcher remains available as the pro option for
people who already run Kali (see Phase 2 status below).

## Phase 3 status

Built: the **Yuba web page** (`aegis/webui.py`, `aegis serve`) — a
local, standard-library-only web UI on 127.0.0.1:8765 that makes the
whole flow usable by anybody: one-click key setup, a plain-language
"new check" form (the sqlmap database test is a separate danger-zone
checkbox, off by default), a big Approve button, a Run button, and
findings rewritten as plain-English sentences with their risk level.
It is a front-end only: creating, approving, and running go through
the same signed-scope + approver + runner code paths as the CLI, and
the runner's full gate re-check still happens on every run. The
product was renamed from "Aegis by Benyahya" to **Yuba** in this
phase (package and folder names unchanged).

Still to come:

- Live run against a real Kali VM + live parser validation against real
  tool output there
- LLM-backed agents behind the same suggest-only interface

## Phase 4 status

Built: **Windows mode** — Yuba no longer needs Linux or a Kali VM
for normal use. Tool resolution is cross-platform
(`aegis/tools.py`): each engine is looked up in the project `tools/`
folder first, then the system PATH, with platform-appropriate names
(`.exe` builds on Windows; sqlmap via the local Python; nikto via
Perl where present). The web page gained a **Tools section**
(`aegis/toolsetup.py`) that shows every engine as Ready / Not
installed in plain words and offers **"Get the free tools"** — one
click downloads the official portable builds of nuclei and ffuf
(from their GitHub releases) and the official sqlmap zip, into
`tools/`. nmap on Windows is *not* auto-installed (its official
installer needs administrator rights and Npcap); the Tools section
links to the official download page instead. nikto on Windows is
marked "Advanced — needs Perl" and skipped. A double-click
`Yuba.bat` launcher and the Windows quick start above complete the
mode. The Kali dispatcher stays as the pro option, unchanged.

Verified by tests on the build VM (Linux): platform candidate
selection (including simulated-Windows `.exe` names), release-asset
selection from sample payloads, honest status reporting, and the
gate refusing an unapproved mission before any tool lookup. The
live download itself is verified on the user's Windows machine —
no Windows binaries were downloaded onto the Linux build VM.
