# BUILD_LOG — Aegis by Benyahya, Phase 1

## 2026-12-19 — Phase 1 build

### Environment check
- Python 3.12.3 on the VM. `cryptography` and `nacl` not preinstalled;
  `yaml` present; **nmap NOT installed** on this VM.
- Created project venv `.venv` and installed `cryptography 51.0.1`
  (free/local pip install, $0). The nmap wrapper is therefore expected to
  exercise its "tool unavailable" path on this machine — per spec it records
  that in the audit log instead of failing silently.

### Step 1 — Skeleton ✅
- `~/workspace/aegis-pentest/` with `aegis/` package, `keys/`, `missions/`,
  `reports/`, `tests/`, `examples/`; `README.md` (purpose, authorized-use-only
  warning, architecture), `requirements.txt`, `.gitignore` (keys/, missions/,
  reports/, .venv/).

### Step 2 — Keys + scope policy ✅
- `aegis/keys.py`: two Ed25519 keypairs — `scope_signer` and `approver` —
  stored as PEM in `keys/` (private keys chmod 600, gitignored, never printed
  or logged; only a short public-key fingerprint is displayable).
- `aegis/scope.py`: scope load (JSON/YAML), structural validation (required
  fields, known stages, expiry), canonical-form signing, signature
  verification (unsigned → hard error; tampered → hard error), and
  `target_in_scope` using `ipaddress` (literal hostname/IP match, CIDR
  containment; a CIDR target must be a subnet of a scoped CIDR).

### Step 3 — Approver gate ✅
- `aegis/mission.py`: mission created only after scope signature verifies;
  starts `PENDING_APPROVAL`. `approve_mission` signs the mission identity
  (mission_id + scope hash + targets + stages) with the separate **approver**
  key → `APPROVED`. `verify_approval` re-checks status + signature, so an
  approval can't be transplanted or survive post-approval edits.

### Step 4 — Hash-chained audit log ✅
- `aegis/audit.py`: per-mission append-only JSONL; each entry carries
  seq, UTC timestamp, event, data, `prev_hash`, and `hash` =
  SHA-256(prev_hash + canonical entry). `verify_chain` detects edits,
  deletions, and reordering.

### Step 5 — Gated runner + nmap wrapper ✅
- `aegis/runner.py`: the only execution path. Re-verifies approval, embedded
  scope signature + hash, every target ∈ scope, every stage allowed and
  implemented — all-or-nothing, refusals are audit-logged. Stage map:
  `recon` → nmap only in Phase 1.
- `aegis/tools.py`: `run_nmap` checks `shutil.which("nmap")` first; missing
  binary returns a structured `tool_unavailable` result that the runner
  writes to the audit log (expected on this VM — nmap is not installed).
- `aegis/agents.py`: Phase 2 stub — `Agent.suggest()` only; no execute
  method exists by design.

### Step 6 — Report stub ✅
- `aegis/report.py`: builds `reports/<id>.json` + self-contained
  `reports/<id>.html` from the mission record and audit log, including the
  audit-chain validity verdict.
- `aegis/cli.py`: keygen / scope-sign / scope-verify / mission-create /
  mission-approve / mission-run / audit-verify / report. No bypass flags.

### Step 7 — Tests ✅ (8/8 passed, exit code 0)

Run: `.venv/bin/python tests/run_tests.py`

- (a) unsigned scope rejected at mission creation — `ScopeError: scope is
  UNSIGNED — a mission cannot be created from it` ✅
- (a2) scope tampered after signing rejected — `ScopeError: scope signature
  INVALID` ✅
- (setup) valid signed scope verifies ✅
- (c) unapproved mission refused — `RunnerRefused: mission … is
  PENDING_APPROVAL — not approved; the runner refuses to run it` ✅
- (d) out-of-scope target refused even when approved — `RunnerRefused:
  target OUT OF SCOPE: 203.0.113.10` (documentation-range IP, never scanned —
  the gate fired before any tool ran) ✅
- (b) tampered audit log detected — chain intact before (3 entries);
  after editing one entry's data: `entry 0: hash mismatch — entry content
  was modified after writing` ✅
- (e) happy path — signed scope + approval → DONE; nmap missing on this VM,
  so the result is honestly `tool_unavailable` and the audit log contains a
  `tool.unavailable` event (no fake scan output) ✅
- (f) report generated (JSON + HTML), `audit_chain_valid: true` ✅

CLI smoke test also passed end-to-end: keygen → scope-sign → mission-create
(PENDING_APPROVAL) → mission-approve → mission-run (nmap tool_unavailable)
→ audit-verify (chain intact, 5 entries) → report written.

No external target was scanned at any point; the only target ever passed to
a tool wrapper was 127.0.0.1, and nmap is not installed so nothing executed.

## Left for Phase 2
- Kali Linux VM dispatcher (SSH, locked-down) for the heavy toolset
- AI agent layer on the `aegis/agents.py` stub (suggest-only, never execute)
- More tool wrappers: nuclei, ffuf, nikto, sqlmap (sqlmap behind its own
  scope stage), httpx/subfinder for recon
- Web dashboard over missions/audit/reports
- Real nmap runs (install nmap or dispatch to the Kali VM) + XML parsing
  into structured findings with severity scoring

## 2026-12-19 — Phase 2 build (approved by Soufiane 2026-12-19)

### Environment check
- All five tools MISSING on this VM: nmap, nuclei, ffuf, nikto, sqlmap
  (checked with `command -v`). Every wrapper will therefore exercise its
  honest `tool_unavailable` path here, and every output parser is tested
  against saved sample fixtures, labelled as fixture-tested. Nothing was
  installed system-wide.

### Step 1 — Tool wrappers ✅
- `aegis/scope.py`: added stage `exploit-sql` to KNOWN_STAGES — sqlmap's
  OWN stage, separate from `web`/`vuln`, so it stays locked unless a signed
  scope lists it explicitly. (Extends the vocabulary; weakens nothing —
  every stage still has to be signed into the scope.)
- `aegis/tools.py`: shared subprocess plumbing (`_run`, `_unavailable`);
  new wrappers `run_nuclei` (stage vuln, JSONL), `run_nikto` (stage web,
  JSON via temp file), `run_ffuf` (stage web, JSON, project wordlist
  `examples/wordlist.txt`), `run_sqlmap` (stage exploit-sql, conservative
  level 1 / risk 1, batch, throwaway output dir). All check the binary
  first and return honest `tool_unavailable` when missing.
- `STAGE_TOOLS` map now lives in tools.py: recon→nmap, vuln→nuclei,
  web→nikto+ffuf, exploit-sql→sqlmap.

### Step 2 — Findings pipeline ✅ (fixture-tested)
- `aegis/findings.py`: normalises tool results into findings
  {title, target, severity, evidence, tool}. Severity rules documented in
  the module docstring (nmap: open port Info, cleartext legacy services
  Medium, ftp Low; nuclei: template severity passthrough; nikto: outdated
  → Medium else Low; ffuf: sensitive path 200 → Medium, other 200 → Low,
  401/403 → Info; sqlmap: injectable parameter → High, DBMS fingerprint
  → Info). Parsers never raise on malformed input.
- Fixtures in `tests/fixtures/`: nmap-sample.xml, nuclei-sample.jsonl,
  ffuf-sample.json, nikto-sample.json, sqlmap-sample.txt — hand-written in
  each tool's real output format; labelled FIXTURE (no tool is installed
  here, so nothing here is live-tested yet).

### Step 3 — Dispatcher + runner refactor ✅
- `aegis/dispatcher.py`: `Dispatcher` interface `dispatch(mission, stage)`.
  `LocalDispatcher` runs the wrappers on this host and re-runs the FULL
  gate at dispatch time (approver signature, scope signature + hash,
  targets ∈ scope, stage allowed + integrated) — defence in depth, so
  bypassing the runner still cannot execute a tool. `KaliDispatcher` is a
  stub: `KaliConfig` placeholders (host/user/key path/port), `dispatch`
  raises NotImplementedError, no connection attempted.
- `aegis/runner.py`: gate checks unchanged; execution now goes through a
  dispatcher (local default, injectable); results are normalised into
  `mission["findings"]` via findings.py and a `findings.parsed` audit
  event (count + by-severity) is written.

### Step 4 — AI agent layer ✅ (suggest-only)
- `aegis/agents.py` rewritten: six rule-based agents (Recon, OSINT,
  Vulnerability, Web, Network, Reporting), deterministic and offline —
  no LLM, no API keys, no network. Each emits structured Suggestions
  {action, rationale, agent, tool, stage, target, evidence}. The Web
  agent explicitly surfaces the sqlmap lock (suggests asking the client
  to extend the signed scope with `exploit-sql`).
- HARD CONSTRAINT kept: the module imports neither tools, runner,
  dispatcher nor subprocess; no `execute` method exists. `run_agents()`
  writes only `mission["suggestions"]` + an `agents.suggested` audit
  entry. Acting on a suggestion still requires a human to create +
  approve a new mission through the gate.

### Step 5 — Reports + dashboard + CLI ✅
- `aegis/report.py`: mission reports now include `findings` and
  `suggestions` (JSON) and a Findings table (HTML).
- `aegis/dashboard.py`: static generator → `reports/dashboard.html` from
  real on-disk data: every mission with status, scope, targets, stages,
  per-severity finding counts, suggestion count, and audit-chain
  validity; header totals. No server, no JS, no external assets.
- `aegis/cli.py`: new commands `agents-suggest --mission ID` and
  `dashboard`. Still no bypass flags anywhere.
- `examples/scope.phase2.example.json`: localhost scope with all four
  stages incl. `exploit-sql` for local Phase 2 testing.

### Step 6 — Tests ✅ (17/17 passed, exit code 0)

Run: `.venv/bin/python tests/run_tests.py` — all 8 Phase 1 proofs still
pass, plus:

- (g) sqlmap LOCKED at creation without `exploit-sql` in the signed
  scope — `MissionError: stage 'exploit-sql' is not allowed by scope
  'test-scope-nosql'` ✅
- (h) sqlmap refused by the RUNNER even when a mission carrying the
  stage was approved (stage edited in pre-approval, approver signed it;
  runner re-checked the scope) — `RunnerRefused: stage not allowed by
  scope: exploit-sql` ✅
- (i) sqlmap unlocked with `exploit-sql` signed in → DONE, result
  honestly `tool_unavailable` (sqlmap MISSING on this VM) ✅
- (i2) `web` stage dispatched nikto + ffuf, both honestly
  `tool_unavailable` ✅
- (j) findings normalisation on fixtures for all 5 tools: nmap 3
  findings (telnet Medium, ssh/http Info, closed 443 ignored); nuclei
  Critical + Medium passthrough; ffuf .env/admin Medium + 301 Info;
  nikto outdated Medium + 2 Low; sqlmap param 'id' High + DBMS Info;
  `tool_unavailable` result → no findings ✅ (fixture-tested — no tool
  is installed here)
- (k) agents suggest-only: 4 suggestions recorded on the happy-path
  mission, all six agents ran (audit entry), the ONLY new audit event
  was `agents.suggested` (no tool.executed / runner.started), mission
  status stayed DONE, and agents.py imports no execution machinery
  (AST-checked: no tools/runner/dispatcher/subprocess; no `execute`
  attribute on any agent) ✅
- (l) LocalDispatcher refuses an unapproved mission by itself —
  `DispatcherRefused` ✅; (l2) KaliDispatcher raises NotImplementedError,
  no connection attempted ✅
- (m) dashboard generated from on-disk data (10 missions incl. test
  missions, chain-validity shown) ✅

CLI smoke test (Phase 2): signed `scope.phase2.example.json` →
mission-create (stages recon,vuln,web,exploit-sql, target 127.0.0.1) →
approve → run: 5 tool results, all honestly `tool_unavailable` →
agents-suggest: 3 suggestions recorded, nothing executed →
audit-verify: chain intact, 11 entries → report + dashboard written.

No external target was scanned at any point; the only target used
anywhere is 127.0.0.1, and no tool binary exists on this VM to execute.

## 2026-12-19 — Kali dispatcher transport + GitHub publication (ordered by Soufiane)

### Step 1 — Kali SSH transport ✅
- `aegis/dispatcher.py`: `KaliDispatcher` is no longer a stub. It runs the
  FULL gate first (identical `_gate_check` to LocalDispatcher — approver
  signature, scope signature + hash, targets ∈ scope, stage allowed),
  strictly before any config check or SSH attempt.
- Transport: system `ssh` via subprocess — `BatchMode=yes`,
  `StrictHostKeyChecking=yes` with `UserKnownHostsFile` from config,
  `ConnectTimeout=10`, `-p <port>`, `-i <key_path>`, `user@host`, then the
  remote command as a single `shlex.join`-quoted string.
- Pure functions, unit-tested: `build_remote_tool_command(tool, target,
  config)` mirrors the aegis.tools argv for all 5 tools (nikto JSON to
  stdout via `-output -`; ffuf uses the Kali-host wordlist from config;
  sqlmap uses a throwaway `/tmp/aegis-sqlmap-out` dir) and
  `build_ssh_command(config, remote_command)` builds the exact ssh argv.
- Result shape identical to LocalDispatcher: `tool`/`target`/`status`
  plus `output` (or `xml` for nmap); remote exit 127 → `tool_unavailable`,
  non-zero → `error` with stderr, timeout → `timeout`, ssh missing
  locally → `tool_unavailable` for every tool/target.
- Config: gitignored `kali.json` in the project root (host, user, port,
  key_path, known_hosts, remote_wordlist); committed template
  `kali.example.json`. `.gitignore` now also excludes `kali.json` and
  `kali_known_hosts`. No Kali VM exists yet, so NO real connection was
  attempted during development or tests.

### Step 2 — Tests ✅ (19/19 passed, exit code 0)
Run: `.venv/bin/python tests/run_tests.py` — all Phase 1 (8) and Phase 2
proofs still pass (the old "(l2) Kali stub inert" proof was replaced),
plus:
- (n) KaliDispatcher refuses an UNAPPROVED mission before any SSH
  attempt — with config deliberately absent it raises the gate's
  DispatcherRefused, not KaliNotConfigured ✅
- (o) KaliDispatcher with no kali.json fails cleanly —
  `KaliNotConfigured: Kali dispatcher is not configured: no kali.json
  found in the project root (...). Copy kali.example.json to kali.json
  ... No connection attempted.` ✅
- (p) build_ssh_command constructs the exact ssh argv —
  `['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
  '-o', 'UserKnownHostsFile=/home/test/proj/kali_known_hosts', '-o',
  'ConnectTimeout=10', '-p', '2222', '-i', '/home/test/.ssh/aegis_kali',
  'kali@kali.test', 'nmap -Pn -sV --top-ports 100 -oX - 127.0.0.1']` ✅

### Step 3 — GitHub publication (prepared; repo creation blocked on browser)
- Safety check CLEAN: `.gitignore` verified to exclude `keys/`,
  `missions/`, `reports/`, `.venv/`, `kali.json`, `__pycache__/`
  (plus `*.pyc`, `audit/`, `kali_known_hosts`). Grep of the whole
  publishable tree for "PRIVATE KEY", token/password/secret assignment
  patterns, `ghp_`/`github_pat`/`sk-`/bearer patterns: no hits.
  Example scopes are unsigned placeholders (localhost only).
- Publishable file list (27 files): `.gitignore`, `BUILD_LOG.md`,
  `README.md`, `requirements.txt`, `kali.example.json`,
  `aegis/*.py` (13 modules), `examples/scope.example.json`,
  `examples/scope.phase2.example.json`, `examples/wordlist.txt`,
  `tests/run_tests.py`, `tests/fixtures/*` (5 fixtures).
- Repo creation via GitHub MCP `create_repository` attempted
  2026-12-19: failed `403 Resource not accessible by integration`
  (the known account limit). Repository `Benyahya7/aegis-by-benyahya`
  does not exist yet (verified by search). Creation must happen via
  the live browser (github.com/new — public, name
  `aegis-by-benyahya`, description in README/BUILD_LOG), after which
  files can be pushed one-by-one with `create_or_update_file`
  (README first, verified, then the rest).

## 2026-12-19 — Phase 3 build: the Yuba web page (approved by Soufiane 2026-12-19)

Requirement in Soufiane's words: "Has to be easy to use for anybody."
Also ordered this session: the product is renamed **Yuba** (after Juba,
king of Numidia). The internal package name `aegis` and the folder name
stay unchanged so no import breaks; the new name shows in the web page
and the README title.

### Step 1 — Web UI module ✅
- `aegis/webui.py`: local web page over the EXISTING gated code paths —
  nothing about the gate changed. Python standard library only
  (`http.server`), binds **127.0.0.1 only** (default port 8765), no
  external assets, no JavaScript, works offline.
- Flow, all in plain words (no tool names, no "stage"/"CIDR" jargon):
  home page lists checks with plain status words (Waiting for
  approval / Approved / Running / Finished / Refused — a refusal is
  recognised from the audit record, since the runner deliberately
  leaves a refused mission's stored status untouched) and findings
  counts as colour chips per severity.
- "Start a new check" form: one address field; checkboxes "See what's
  running" (recon), "Look for known weaknesses" (vuln), "Check the
  website" (web: nikto+ffuf), and a separate red danger-zone checkbox
  "Try to break into the database (advanced)" (exploit-sql/sqlmap),
  OFF by default. Submitting builds a scope, signs it with the local
  scope key, writes it to `scopes/` (new gitignored dir), and creates
  the mission via `mission.create_mission` → PENDING_APPROVAL. The
  page states plainly that nothing runs until approved.
- Check page: big Approve button (`mission.approve_mission`, local
  approver key), then a Run button (`runner.run_mission` — full gate
  re-check unchanged; a refusal is shown in plain words, not as a
  crash). After a run, the suggest-only agents record their ideas
  automatically (they cannot execute; same Phase 2 path).
- Findings are shown as plain-English sentences via `plain_finding()`
  (tool+title+severity → e.g. "An outdated program is running on the
  website — medium risk"), with the original evidence kept as a small
  detail line. Suggestions appear as "Ideas for what to check next"
  with the note that they never run by themselves. Links to the
  mission report and the dashboard are served by the UI itself.
- Keys: if `keys/` is missing a keypair, the home page offers a
  one-click "Set up Yuba" button (`keys.generate_keypair`). Private
  keys are never rendered on any page.
- The work lives in framework-free handler functions
  (`handle_new_check`, `handle_approve`, `handle_run`, `handle_ideas`,
  `handle_setup`) so tests can drive the exact code the buttons call.

### Step 2 — CLI `serve` command ✅
- `aegis/cli.py`: new `serve [--port 8765]` subcommand (also runnable
  as `python -m aegis.webui`). All previous commands untouched.
- `.gitignore`: added `scopes/`.

### Step 3 — Rename to Yuba ✅
- README title is now "Yuba — AI-assisted penetration-testing
  platform (Phase 3)", with a note that it was formerly "Aegis by
  Benyahya" and that the Python package keeps the name `aegis`.
- The web page brands itself "Yuba" throughout. The static report and
  dashboard generators keep their existing wording (test (m) asserts
  the dashboard's current title string; changing it is cosmetic and
  can ride along with a future report/dashboard refresh).
- README also gained a "The easy way — the Yuba web page" section and
  a Phase 3 status section; the layout table lists `aegis/webui.py`
  and `scopes/`.

### Step 4 — Tests ✅ (23/23 passed, exit code 0)
Run: `.venv/bin/python tests/run_tests.py` — all 19 previous proofs
still pass, plus:
- (q) UI server binds 127.0.0.1 and serves the home page —
  `GET / -> HTTP 200`, page shows "Yuba" and the new-check button ✅
- (r) creating a check through the UI handler leaves the mission
  PENDING_APPROVAL with `results=[]` and an audit log containing ONLY
  `mission.created` — nothing ran; the check page shows "Waiting for
  approval" and the Approve button ✅
- (s) approve via the UI handler → APPROVED; run via the UI handler →
  DONE through the real runner (nmap missing on this VM, so the result
  is honestly `tool_unavailable`), no refusal ✅
- (t) danger-zone checkbox: OFF ⇒ signed scope stages are exactly
  `["web"]` (no `exploit-sql` in mission or scope); ON ⇒
  `["web", "exploit-sql"]` in both, and the scope signature verifies ✅

HTTP smoke test (real `aegis serve` on port 8791, curl): POST /new →
303 to the check page showing "Waiting for approval" → POST approve →
"Approved. Nothing has run yet" + Run button → POST run → "Finished",
the honest plain-words line "could not run — the tool it needs is not
installed…", and the "Ideas for what to check next" section → report
and dashboard both served with HTTP 200. Server stopped afterwards.

No external target was touched at any point; every UI test target is
127.0.0.1, and no tool binary exists on this VM to execute.

## Left after Phase 3
- Same as after Phase 2 (real Kali VM live run, LLM-backed agents,
  live parser validation) — the web page will drive all of it through
  the dispatcher the day a Kali VM exists; no UI change needed.
- Optional cosmetic follow-up: rebrand the static report/dashboard
  generators to "Yuba" and update test (m)'s asserted string.

### Step 5 — Phase 3 published to GitHub ✅ (2026-12-19)
- Repo was renamed by Soufiane's order: https://github.com/Benyahya7/yuba
  (public, owner Benyahya7; the old aegis-by-benyahya URL redirects).
- Pushed via GitHub connector `create_or_update_file`, one file at a time,
  commit message "Yuba — Phase 3: easy web UI": `aegis/webui.py` (NEW),
  `aegis/cli.py`, `tests/run_tests.py`, `README.md`, `BUILD_LOG.md`,
  `.gitignore` — 6/6 verified present by reading the repo tree back
  (webui.py exists; README title reads "Yuba").
- Nothing from `keys/`, `missions/`, `reports/`, `scopes/`, `.venv/`, or
  `kali.json` was pushed.

### Step 4 — Published to GitHub ✅ (2026-12-19)
- Repo: https://github.com/Benyahya7/aegis-by-benyahya (public, owner Benyahya7)
- Pushed via GitHub connector `create_or_update_file`, one file at a time,
  commit message "Aegis by Benyahya — Phase 1+2 (initial publish)".
  README.md pushed first and read back (SHA verified) before the rest.
- **27/27 files verified present** by reading the repo tree back:
  `.gitignore`, `BUILD_LOG.md`, `README.md`, `requirements.txt`,
  `kali.example.json`, `aegis/*.py` (13 modules), `examples/*` (3),
  `tests/run_tests.py`, `tests/fixtures/*` (5).
- Nothing from `keys/`, `missions/`, `reports/`, `.venv/`, or `kali.json`
  was pushed. One transient: the `aegis/__init__.py` write call timed out
  client-side after 300s, but the file was confirmed present on read-back.
- Note: this publish entry itself was appended locally after the push, so
  the GitHub copy of BUILD_LOG.md ends at Step 3.

## Left after Phase 2
- Wire the Kali VM: implement KaliDispatcher.dispatch over SSH (config
  placeholders are in place), run the heavy toolset there. — DONE above
  (transport implemented + unit-tested; live run awaits a real Kali VM).
- LLM-backed agents behind the same suggest-only Agent interface
  (Phase 2 engine is deterministic/offline by design).
- Install the real tools somewhere (Kali VM) and live-test the parsers
  against real output — today they are fixture-tested only.
- Live scan of Soufiane's own machines (laptop/workstation) under a
  signed scope, when he asks.
- Mission graph / severity triage UI beyond the static dashboard.

## 2026-12-19 — Phase 4 build: Windows mode (approved by Soufiane 2026-12-19)

Goal in Soufiane's words: a normal Windows user installs Yuba and
clicks — no Linux, no Kali required. The Kali dispatcher stays as the
pro option. No gate is touched: everything still goes through signed
scope + approver + runner/dispatcher re-checks. Python standard
library only.

### Step 1 — Cross-platform tool layer ✅
- `aegis/tools.py`: new resolution layer. `tool_candidates(tool,
  platform)` is a pure function returning ordered argv prefixes;
  `resolve_tool(tool)` returns the first launchable prefix or None.
  Lookup order: the project-local `tools/` folder (new, gitignored —
  where the tool-setup downloads land) first, then the system PATH.
- Windows candidates: `nmap.exe` / `nuclei.exe` / `ffuf.exe`; sqlmap
  (a Python project) → `sqlmap` command, `python -m sqlmap`,
  `python tools/sqlmap/sqlmap.py`, `python tools/sqlmap.py`; nikto
  (a Perl script) → `nikto.pl` / `nikto`, and `perl nikto.pl` when
  Perl is installed. Linux/macOS keeps the plain command names plus
  the same sqlmap Python fallbacks. Linux behaviour otherwise
  identical — every wrapper now builds its argv as
  `resolve_tool(...) + args` instead of a hard-coded name.
- `.gitignore`: added `tools/`.

### Step 2 — Tool setup helper + web UI Tools section ✅
- `aegis/toolsetup.py` (new): `tool_status()` reports each engine in
  plain words (Ready / Not installed / Advanced) from
  `tools.resolve_tool`. `pick_asset()` / `release_api_url()` /
  `download_plan()` are pure functions (unit-tested, no network):
  asset must start with the tool name, carry the platform token
  (`windows_amd64` on Windows), be an archive, and never be a
  checksum file.
- `download_free_tools()` fetches ONLY official portable builds into
  `tools/`: nuclei + ffuf from their official GitHub releases
  (projectdiscovery/nuclei, ffuf/ffuf), sqlmap as the official
  sqlmapproject/sqlmap GitHub zip (unpacked to `tools/sqlmap/`, run
  later with the local Python). Zip extraction has a path-traversal
  guard; this module never executes downloaded code.
- NOT auto-installed, by design: nmap (Windows needs the official
  installer + Npcap with admin rights — the Tools section shows the
  official nmap.org download link instead) and nikto on Windows
  ("advanced — needs Perl; skipped", shown honestly).
- `aegis/webui.py`: home page gained the **Tools** section (engine
  list with plain status words + notes, nmap note rendered as a link
  to the official download page) and the "Get the free tools" button
  (POST /tools/get → `handle_get_tools`). On Windows, the plain
  "tool not installed" result line now points to the Tools section
  on the home page.
- Note: the download code path is built and unit-tested, but no
  Windows binaries were downloaded onto this Linux VM — live
  download verification happens on the user's Windows machine.

### Step 3 — Windows launcher + README ✅
- `Yuba.bat` (new, project root): double-click launcher — cd's to
  its own folder, prefers `.venv\Scripts\python.exe` when present,
  else `python`, runs `python -m aegis.cli serve`, pauses on exit.
- README: title bumped to Phase 4; new "Windows quick start"
  section (install Python with PATH ticked → download/unzip the
  project → double-click Yuba.bat → open the page → Set up Yuba →
  Get the free tools → start a check), with the nmap-installer and
  nikto/Perl exceptions stated plainly; new Phase 4 status section;
  layout table gained toolsetup.py, tools/ and Yuba.bat rows.

### Step 4 — Web UI wording ✅
- On Windows, the plain "tool not installed" result line now reads
  "…not installed on this computer yet. You can get it free from
  the Tools section on the home page." (verified under a simulated
  win32 platform; the Linux wording is unchanged).

### Step 5 — Tests ✅ (27/27 passed, exit code 0)
Run: `.venv/bin/python tests/run_tests.py` — all 23 previous proofs
still pass, plus:
- (u) platform resolution: win32 candidates use `.exe` names with
  the project `tools/` folder first (also under a monkeypatched
  `sys.platform`); Linux candidates contain no `.exe`; sqlmap keeps
  its Python forms (`-m sqlmap`, `tools/sqlmap/sqlmap.py`) ✅
- (v) asset selection: from a sample GitHub release payload,
  `pick_asset` chooses `nuclei_3.3.0_windows_amd64.zip` and
  `ffuf_2.1.0_windows_amd64.zip`, returns None when the payload has
  no Windows build, and `download_plan` points at the official
  projectdiscovery/nuclei release API with dest `tools/nuclei.exe` ✅
- (w) toolsetup status honest on this VM: all five engines report
  `not_installed` (matching real resolution — none are installed
  here); nmap and nikto are never offered as downloads; the nmap
  note carries the official download link; nikto reports
  `advanced` for a simulated Windows platform ✅ (this proof caught
  a real bug on the first run: the `perl nikto.pl` candidate
  resolved on interpreter presence alone — fixed so interpreter +
  script candidates require BOTH to exist)
- (x) gate before tool lookup: with `tools.resolve_tool` rigged to
  raise AssertionError if called, running an UNAPPROVED mission
  still raises RunnerRefused — the refusal happens before any tool
  lookup ✅

Smoke check: the rendered home page contains the Tools section,
the "Get the free tools" button, per-engine statuses, and the
official nmap download link. No Windows binaries were downloaded
onto this Linux VM (`tools/` was never created here) — the live
download path is code-complete and unit-tested; it is verified for
real on the user's Windows machine.

## Left after Phase 4
- Live verification on a real Windows machine: Yuba.bat launch,
  "Get the free tools" download, first real Windows-mode scan.
- Same older items: real Kali VM live run, LLM-backed agents,
  live parser validation against real tool output.

## 2026-12-19 — Phase 4 published to GitHub

Pushed to https://github.com/Benyahya7/yuba (branch main) with commit
message "Yuba — Phase 4: Windows mode", one file at a time via
create_or_update_file: aegis/toolsetup.py (new), Yuba.bat (new),
aegis/tools.py, aegis/webui.py, tests/run_tests.py, README.md,
BUILD_LOG.md, .gitignore. Repo tree read back and verified: all 8
files present; README spot-check shows the Phase 4 title and the
"Windows quick start" section. Nothing under keys/, missions/,
reports/, scopes/, tools/, .venv/ or kali.json was pushed.

## 2026-12-19 — Phase 5: renamed to Yuba everywhere (Soufiane's order)

Renamed to Yuba everywhere at Soufiane's order — the Aegis name
belongs to the original AEGIS-X builder (@d3e4fault); removed from
the product. His product is **Yuba**, only Yuba.

### What changed
- Python package `aegis/` → `yuba/`; every import and module
  reference updated (`yuba.cli`, `yuba.webui`, …) across code,
  tests, Yuba.bat, the Kali dispatcher strings, examples and docs.
- Project folder `~/workspace/aegis-pentest/` → `~/workspace/yuba/`.
  The `.venv` was recreated in the new location (venvs embed
  absolute paths): `pip install -r requirements.txt`
  (cryptography 51.0.1 + PyYAML) — verified importable.
- The word "Aegis" scrubbed from all product-facing text: README
  (the "formerly …" note removed entirely), web UI text, the
  report.py and dashboard.py generated titles (generator AND the
  test (m) assertion updated together), CLI help/prog name, code
  comments/docstrings, temp-dir prefixes, the `/tmp/yuba-sqlmap-out`
  path and the `yuba_kali` key name in tests/examples.
- Historical Phase 1–4 entries above keep their original wording
  as the work record; this entry is the rename record.
- One outside reference to the old path remains in a proactivity
  working file (`~/workspace/proactivity/hidden_files/…/conversation.md`)
  — outside this project; the parent agent owns memory/notes updates.

### Verification (all in the NEW location, under the `yuba` name)
- Full test suite: **27/27 proofs passed, exit 0**
  (`.venv/bin/python tests/run_tests.py`).
- Import sweep: all 14 `yuba.*` modules import cleanly.
- CLI smoke end-to-end on 127.0.0.1: keygen (existing keys reported)
  → scope-sign → mission-create `89165d8acbdd` (PENDING_APPROVAL)
  → mission-approve (APPROVED) → mission-run (nmap honestly
  `tool_unavailable`) → audit-verify (chain intact, 6 entries)
  → report (JSON + HTML written).
- Web UI smoke over HTTP (port 8793, curl): GET / 200 → POST /new
  303 → mission `4e7a9ded323d` "Waiting for approval" → POST
  approve 200 → POST run 200 → "Finished" + "Ideas for what to
  check next" + honest "could not run" line → report 200,
  dashboard 200. Server stopped afterwards.
- `Yuba.bat` points at the new module path
  (`.venv\Scripts\python.exe -m yuba.cli serve` / `python -m yuba.cli serve`).
- Final grep for "aegis" (case-insensitive) over the project tree:
  the only hits are in this BUILD_LOG's historical Phase 1–4
  entries and this Phase 5 note (plus runtime artefacts under the
  gitignored missions/reports/scopes dirs, which are local run
  records, never published).

### GitHub
- Pushed the `yuba/` package + all changed files to
  https://github.com/Benyahya7/yuba with commit message
  "Yuba — name cleanup: Yuba only"; old `aegis/` package files
  deleted from the repo where the connector allows (see the
  Phase 5 publish note appended after the push).
