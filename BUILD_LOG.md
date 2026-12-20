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
