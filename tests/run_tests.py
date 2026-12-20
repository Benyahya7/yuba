#!/usr/bin/env python3
"""Gate proofs for Yuba (formerly Aegis by Benyahya) — Phase 1 + 2 + 3 + 4.

Phase 1 proofs:
  (a) an UNSIGNED scope is rejected at mission creation;
  (a2) a scope TAMPERED after signing is rejected;
  (b) a TAMPERED audit log is detected by chain verification;
  (c) an UNAPPROVED mission is refused by the runner;
  (d) an OUT-OF-SCOPE target is refused by the runner;
  (e) happy path: signed scope + approval runs to DONE, and the nmap
      wrapper honestly records `tool_unavailable` when nmap is missing
      (or `ok`/`error` if it is installed). Localhost targets only.

Phase 2 proofs:
  (g) sqlmap stage LOCKED at creation when the signed scope lacks
      the `exploit-sql` stage;
  (h) sqlmap stage refused by the RUNNER even when a mission carrying
      it was approved (runner re-checks the scope independently);
  (i) sqlmap unlocked when the signed scope lists `exploit-sql`
      (honest tool_unavailable on this VM — sqlmap is not installed);
  (i2) the `web` stage runs both web wrappers (nikto + ffuf) honestly;
  (j) findings normalisation over saved fixtures for all five tools;
  (k) agent suggestions NEVER execute anything (no new tool/runner
      audit events, mission status untouched, agents module imports
      no execution machinery);
  (l) the local dispatcher enforces the gate itself;
  (m) the static dashboard generates from real on-disk data;
  (n) the Kali dispatcher refuses an UNAPPROVED mission before any
      SSH attempt (gate fires before config/connection);
  (o) the Kali dispatcher with no kali.json fails cleanly with a
      'not configured' error and attempts no connection;
  (p) build_ssh_command / build_remote_tool_command construct the
      exact ssh argv (pure functions, unit-tested, no connection).

Phase 3 proofs (the Yuba web page — same gates, plainer words):
  (q) the UI server binds 127.0.0.1 and serves the home page;
  (r) creating a check through the UI handler makes a mission in
      PENDING_APPROVAL and runs NOTHING (audit shows only creation);
  (s) approving through the UI handler, then running, completes a
      localhost mission through the real runner;
  (t) the database break-in checkbox: OFF ⇒ the `exploit-sql` stage
      is absent from the signed scope; ON ⇒ it is present (and the
      scope signature verifies).

Phase 4 proofs (Windows mode — same gates, no Linux required):
  (u) platform resolution picks `.exe` candidate names on a
      simulated Windows platform (pure functions + a monkeypatched
      sys.platform), tools/ folder first, and no `.exe` on Linux;
  (v) release-asset selection picks the windows_amd64 archive from a
      sample GitHub release payload (and nothing when there is no
      Windows build);
  (w) toolsetup status reports honestly on this host: every engine's
      status matches real resolution, nmap/nikto are never offered
      as downloads, and nikto reads "advanced" for Windows;
  (x) the gate refuses an UNAPPROVED mission before ANY tool lookup
      happens (resolve_tool is rigged to explode if called).

Run:  .venv/bin/python tests/run_tests.py
Exit code 0 = all proofs passed.
"""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegis import agents as agents_mod  # noqa: E402
from aegis import findings as findings_mod  # noqa: E402
from aegis import keys, mission as mission_mod, scope as scope_mod  # noqa: E402
from aegis.audit import AuditLog, verify_chain  # noqa: E402
from aegis.dispatcher import (DispatcherRefused, KaliConfig,  # noqa: E402
                              KaliDispatcher, KaliNotConfigured,
                              LocalDispatcher, build_remote_tool_command,
                              build_ssh_command)
from aegis.runner import RunnerRefused, run_mission  # noqa: E402

RESULTS: list[tuple[str, bool, str]] = []


def check(name: str, ok: bool, evidence: str) -> None:
    RESULTS.append((name, ok, evidence))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}\n       {evidence}")


def expect_raises(name: str, exc_types, fn, evidence_hint: str = "") -> None:
    try:
        fn()
    except exc_types as exc:
        check(name, True, f"raised {type(exc).__name__}: {exc}")
    except Exception as exc:  # noqa: BLE001
        check(name, False, f"raised WRONG exception {type(exc).__name__}: {exc}")
    else:
        check(name, False, f"no exception raised — gate did not fire. {evidence_hint}")


def main() -> int:
    # Keys (idempotent; keys/ is gitignored and never printed).
    for role in keys.ROLES:
        if not (keys.KEYS_DIR / f"{role}.key.pem").exists():
            keys.generate_keypair(role)

    base_scope = {
        "scope_id": "test-scope-001",
        "client": "Test Lab",
        "targets": ["127.0.0.1", "127.0.0.0/8"],
        "stages": ["recon"],
        "expires": "2027-12-31",
    }
    tmp = Path(tempfile.mkdtemp(prefix="aegis-tests-"))

    # ---- (a) unsigned scope rejected -------------------------------------
    unsigned_path = tmp / "unsigned.json"
    unsigned_path.write_text(json.dumps(base_scope), encoding="utf-8")
    expect_raises(
        "(a) unsigned scope rejected at mission creation",
        scope_mod.ScopeError,
        lambda: mission_mod.create_mission(
            unsigned_path, "t-unsigned", ["127.0.0.1"], ["recon"]),
    )

    # ---- (a2) tampered-after-signing scope rejected ----------------------
    signed = scope_mod.sign_scope(base_scope)
    tampered = dict(signed)
    tampered["targets"] = ["127.0.0.1", "8.8.8.8"]  # attacker widens scope
    expect_raises(
        "(a2) scope tampered after signing rejected",
        scope_mod.ScopeError,
        lambda: scope_mod.verify_scope(tampered),
    )

    # A validly signed scope file for the remaining tests.
    signed_path = tmp / "signed.json"
    signed_path.write_text(json.dumps(signed), encoding="utf-8")
    try:
        scope_mod.verify_scope(scope_mod.load_scope(signed_path))
        check("(setup) valid signed scope verifies", True, "signature VALID")
    except Exception as exc:  # noqa: BLE001
        check("(setup) valid signed scope verifies", False, str(exc))

    # ---- (c) unapproved mission refused ----------------------------------
    m_pending = mission_mod.create_mission(
        signed_path, "t-unapproved", ["127.0.0.1"], ["recon"])
    expect_raises(
        "(c) unapproved (PENDING_APPROVAL) mission refused by runner",
        RunnerRefused,
        lambda: run_mission(m_pending["mission_id"]),
    )

    # ---- (d) out-of-scope target refused ---------------------------------
    m_oos = mission_mod.create_mission(
        signed_path, "t-outofscope", ["203.0.113.10"], ["recon"])
    mission_mod.approve_mission(m_oos["mission_id"])  # approved, but target is outside scope
    expect_raises(
        "(d) out-of-scope target refused by runner (even when approved)",
        RunnerRefused,
        lambda: run_mission(m_oos["mission_id"]),
    )

    # ---- (b) tampered audit log detected ---------------------------------
    audit_file = mission_mod.audit_path(m_oos["mission_id"])
    ok_before, msg_before = verify_chain(audit_file)
    lines = audit_file.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[0])
    entry["data"]["name"] = "forged-name"  # rewrite history
    lines[0] = json.dumps(entry, sort_keys=True)
    tampered_audit = tmp / "tampered.audit.jsonl"
    tampered_audit.write_text("\n".join(lines) + "\n", encoding="utf-8")
    ok_after, msg_after = verify_chain(tampered_audit)
    check(
        "(b) tampered audit log detected",
        ok_before and not ok_after,
        f"before tamper: {msg_before} | after tamper: {msg_after}",
    )

    # ---- (e) happy path ---------------------------------------------------
    m_ok = mission_mod.create_mission(
        signed_path, "t-happy", ["127.0.0.1"], ["recon"])
    mission_mod.approve_mission(m_ok["mission_id"])
    try:
        finished = run_mission(m_ok["mission_id"])
        statuses = [r["status"] for r in finished["results"]]
        nmap_present = shutil.which("nmap") is not None
        expected = "ok" if nmap_present else "tool_unavailable"
        events = [e["event"] for e in AuditLog(
            mission_mod.audit_path(m_ok["mission_id"])).entries()]
        check(
            "(e) approved in-scope mission runs to DONE; nmap result honest "
            f"(nmap {'installed' if nmap_present else 'MISSING on this host'})",
            finished["status"] == "DONE"
            and statuses == [expected]
            and "runner.finished" in events
            and (nmap_present or "tool.unavailable" in events),
            f"status={finished['status']}, result statuses={statuses}, "
            f"audit events={events}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(e) happy path", False, f"unexpected {type(exc).__name__}: {exc}")

    # Report generation smoke test.
    from aegis import report as report_mod
    try:
        jp, hp = report_mod.generate_report(m_ok["mission_id"])
        data = json.loads(jp.read_text(encoding="utf-8"))
        check("(f) report generated (JSON + HTML) with valid chain verdict",
              jp.exists() and hp.exists() and data["audit_chain_valid"] is True,
              f"{jp.name}, {hp.name}, audit_chain_valid={data['audit_chain_valid']}")
    except Exception as exc:  # noqa: BLE001
        check("(f) report generated", False, f"{type(exc).__name__}: {exc}")

    # ==================================================================
    # Phase 2 proofs
    # ==================================================================
    fixtures = Path(__file__).resolve().parent / "fixtures"

    # A scope WITHOUT exploit-sql (web allowed), and one WITH it.
    scope_no_sql = scope_mod.sign_scope({
        "scope_id": "test-scope-nosql", "client": "Test Lab",
        "targets": ["127.0.0.1", "127.0.0.0/8"],
        "stages": ["recon", "web", "vuln"], "expires": "2027-12-31",
    })
    nosql_path = tmp / "signed-nosql.json"
    nosql_path.write_text(json.dumps(scope_no_sql), encoding="utf-8")
    scope_all = scope_mod.sign_scope({
        "scope_id": "test-scope-all", "client": "Test Lab",
        "targets": ["127.0.0.1", "127.0.0.0/8"],
        "stages": ["recon", "web", "vuln", "exploit-sql"],
        "expires": "2027-12-31",
    })
    all_path = tmp / "signed-all.json"
    all_path.write_text(json.dumps(scope_all), encoding="utf-8")

    # ---- (g) sqlmap locked at creation ----------------------------------
    expect_raises(
        "(g) mission with stage 'exploit-sql' rejected at creation when "
        "the signed scope does not list it",
        mission_mod.MissionError,
        lambda: mission_mod.create_mission(
            nosql_path, "t-sql-locked", ["127.0.0.1"], ["exploit-sql"]),
    )

    # ---- (h) sqlmap refused by runner even if approved ------------------
    m_sneak = mission_mod.create_mission(
        nosql_path, "t-sql-sneak", ["127.0.0.1"], ["web"])
    sneaked = mission_mod.load_mission(m_sneak["mission_id"])
    sneaked["stages"] = ["exploit-sql"]  # edited pre-approval; approver signs it
    mission_mod.save_mission(sneaked)
    mission_mod.approve_mission(m_sneak["mission_id"])
    expect_raises(
        "(h) runner refuses 'exploit-sql' not in signed scope (even approved)",
        RunnerRefused,
        lambda: run_mission(m_sneak["mission_id"]),
    )

    # ---- (i) sqlmap unlocked when the scope lists exploit-sql -----------
    m_sql = mission_mod.create_mission(
        all_path, "t-sql-ok", ["127.0.0.1"], ["exploit-sql"])
    mission_mod.approve_mission(m_sql["mission_id"])
    try:
        finished_sql = run_mission(m_sql["mission_id"])
        sql_expected = "ok" if shutil.which("sqlmap") else "tool_unavailable"
        check(
            "(i) sqlmap runs when scope lists 'exploit-sql'; result honest "
            f"(sqlmap {'installed' if shutil.which('sqlmap') else 'MISSING on this host'})",
            finished_sql["status"] == "DONE"
            and [r["tool"] for r in finished_sql["results"]] == ["sqlmap"]
            and finished_sql["results"][0]["status"] == sql_expected,
            f"status={finished_sql['status']}, "
            f"results={[(r['tool'], r['status']) for r in finished_sql['results']]}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(i) sqlmap unlocked path", False,
              f"unexpected {type(exc).__name__}: {exc}")

    # ---- (i2) web stage runs both web wrappers honestly ------------------
    m_web = mission_mod.create_mission(
        all_path, "t-web", ["127.0.0.1"], ["web"])
    mission_mod.approve_mission(m_web["mission_id"])
    try:
        finished_web = run_mission(m_web["mission_id"])
        got = sorted((r["tool"], r["status"]) for r in finished_web["results"])
        exp_web = sorted(
            (t, "ok" if shutil.which(t) else "tool_unavailable")
            for t in ("nikto", "ffuf"))
        check(
            "(i2) 'web' stage dispatches nikto + ffuf with honest statuses",
            finished_web["status"] == "DONE" and got == exp_web,
            f"results={got}, expected={exp_web}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(i2) web stage", False, f"unexpected {type(exc).__name__}: {exc}")

    # ---- (j) findings normalisation on fixtures --------------------------
    def fixture_result(tool: str, key: str, fname: str) -> dict:
        return {"tool": tool, "target": "127.0.0.1", "status": "ok",
                key: (fixtures / fname).read_text(encoding="utf-8")}

    try:
        f_nmap = findings_mod.normalize_result(
            fixture_result("nmap", "xml", "nmap-sample.xml"))
        f_nuclei = findings_mod.normalize_result(
            fixture_result("nuclei", "output", "nuclei-sample.jsonl"))
        f_ffuf = findings_mod.normalize_result(
            fixture_result("ffuf", "output", "ffuf-sample.json"))
        f_nikto = findings_mod.normalize_result(
            fixture_result("nikto", "output", "nikto-sample.json"))
        f_sql = findings_mod.normalize_result(
            fixture_result("sqlmap", "output", "sqlmap-sample.txt"))
        f_none = findings_mod.normalize_result(
            {"tool": "nmap", "target": "127.0.0.1",
             "status": "tool_unavailable", "detail": "missing"})
        ok_j = (
            len(f_nmap) == 3
            and sorted(x["severity"] for x in f_nmap) == ["Info", "Info", "Medium"]
            and any("telnet" in x["title"] for x in f_nmap)
            and sorted(x["severity"] for x in f_nuclei) == ["Critical", "Medium"]
            and len(f_ffuf) == 3
            and any(x["severity"] == "Medium" and ".env" in x["title"]
                    for x in f_ffuf)
            and len(f_nikto) == 3
            and sum(1 for x in f_nikto if x["severity"] == "Medium") == 1
            and len(f_sql) == 2
            and any(x["severity"] == "High" and "'id'" in x["title"]
                    for x in f_sql)
            and f_none == []
        )
        check(
            "(j) findings normalisation on fixtures (all 5 tools, fixture-tested)",
            ok_j,
            f"nmap={[(x['severity'], x['title'][:28]) for x in f_nmap]}; "
            f"nuclei={[x['severity'] for x in f_nuclei]}; "
            f"ffuf={[x['severity'] for x in f_ffuf]}; "
            f"nikto={[x['severity'] for x in f_nikto]}; "
            f"sqlmap={[(x['severity'], x['title'][:30]) for x in f_sql]}; "
            f"unavailable->{f_none}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(j) findings normalisation", False,
              f"{type(exc).__name__}: {exc}")

    # ---- (k) agent suggestions never execute ------------------------------
    try:
        audit_file_ok = mission_mod.audit_path(m_ok["mission_id"])
        events_before = [e["event"] for e in AuditLog(audit_file_ok).entries()]
        suggestions = agents_mod.run_agents(m_ok["mission_id"])
        events_after = [e["event"] for e in AuditLog(audit_file_ok).entries()]
        new_events = events_after[len(events_before):]
        reloaded = mission_mod.load_mission(m_ok["mission_id"])
        agent_names = {s["agent"] for s in suggestions}
        six = {"recon", "osint", "vulnerability", "web", "network",
               "reporting"}
        last_entry = AuditLog(audit_file_ok).entries()[-1]
        agents_ran = set(last_entry["data"].get("agents", []))
        import ast as _ast
        src = Path(agents_mod.__file__).read_text(encoding="utf-8")
        imported = set()
        for node in _ast.walk(_ast.parse(src)):
            if isinstance(node, _ast.Import):
                imported.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, _ast.ImportFrom):
                imported.add((node.module or "").split(".")[-1])
        no_exec_surface = (
            not any(hasattr(a, "execute") for a in agents_mod.ALL_AGENTS)
            and not ({"tools", "runner", "dispatcher", "subprocess"}
                     & imported)
        )
        check(
            "(k) agents suggest-only: suggestions recorded, NOTHING executed",
            len(suggestions) > 0
            and agent_names <= six
            and agents_ran == six
            and reloaded["status"] == "DONE"
            and reloaded.get("suggestions") == suggestions
            and new_events == ["agents.suggested"]
            and no_exec_surface,
            f"{len(suggestions)} suggestions from {sorted(agent_names)}; "
            f"all six agents ran per audit entry: {sorted(agents_ran)}; "
            f"new audit events after agents ran: {new_events}; "
            f"mission status still {reloaded['status']}; "
            f"agents.py imports={sorted(imported)}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(k) agent suggestions", False,
              f"{type(exc).__name__}: {exc}")

    # ---- (l) dispatcher enforces the gate; Kali stub inert ----------------
    expect_raises(
        "(l) LocalDispatcher refuses an UNAPPROVED mission on its own",
        DispatcherRefused,
        lambda: LocalDispatcher().dispatch(
            mission_mod.load_mission(m_pending["mission_id"]), "recon"),
    )
    # ---- (n) Kali refuses UNAPPROVED mission before any SSH attempt -----
    # Config deliberately absent: if the gate did not fire first, this
    # would raise KaliNotConfigured instead of DispatcherRefused(gate).
    expect_raises(
        "(n) KaliDispatcher refuses an UNAPPROVED mission before any "
        "SSH attempt (gate fires before config/connection)",
        DispatcherRefused,
        lambda: KaliDispatcher(config_path=tmp / "no-kali.json").dispatch(
            mission_mod.load_mission(m_pending["mission_id"]), "recon"),
    )

    # ---- (o) Kali with NO config fails cleanly ---------------------------
    expect_raises(
        "(o) KaliDispatcher with no kali.json fails cleanly with a "
        "'not configured' error (no connection attempted)",
        KaliNotConfigured,
        lambda: KaliDispatcher(config_path=tmp / "no-kali.json").dispatch(
            mission_mod.load_mission(m_ok["mission_id"]), "recon"),
    )

    # ---- (p) ssh command construction (pure function) --------------------
    try:
        import shlex as _shlex
        cfg = KaliConfig(
            host="kali.test", user="kali", port=2222,
            key_path="/home/test/.ssh/aegis_kali",
            known_hosts="/home/test/proj/kali_known_hosts",
            remote_wordlist="/usr/share/wordlists/dirb/common.txt")
        remote = build_remote_tool_command("nmap", "127.0.0.1", cfg)
        ssh_cmd = build_ssh_command(cfg, remote)
        expected_remote = ["nmap", "-Pn", "-sV", "--top-ports", "100",
                           "-oX", "-", "127.0.0.1"]
        ok_p = (
            remote == expected_remote
            and ssh_cmd[0] == "ssh"
            and "BatchMode=yes" in ssh_cmd
            and "StrictHostKeyChecking=yes" in ssh_cmd
            and "UserKnownHostsFile=/home/test/proj/kali_known_hosts" in ssh_cmd
            and ssh_cmd[ssh_cmd.index("-p") + 1] == "2222"
            and ssh_cmd[ssh_cmd.index("-i") + 1] == "/home/test/.ssh/aegis_kali"
            and "kali@kali.test" in ssh_cmd
            and ssh_cmd[-1] == _shlex.join(expected_remote)
            # ffuf uses the Kali-host wordlist; sqlmap keeps its own argv
            and build_remote_tool_command("ffuf", "127.0.0.1", cfg)[
                build_remote_tool_command("ffuf", "127.0.0.1", cfg).index("-w") + 1]
                == "/usr/share/wordlists/dirb/common.txt"
            and build_remote_tool_command("sqlmap", "127.0.0.1", cfg)[0] == "sqlmap"
        )
        check(
            "(p) build_ssh_command constructs the exact ssh argv (pure "
            "function, no connection made)",
            ok_p,
            f"ssh_cmd={ssh_cmd}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(p) ssh command construction", False,
              f"{type(exc).__name__}: {exc}")

    # ---- (m) dashboard -----------------------------------------------------
    from aegis import dashboard as dashboard_mod
    try:
        dash_path = dashboard_mod.generate_dashboard()
        dash_html = dash_path.read_text(encoding="utf-8")
        dash_data = dashboard_mod.collect_dashboard_data()
        check(
            "(m) static dashboard generated from on-disk mission data",
            dash_path.exists()
            and m_ok["mission_id"] in dash_html
            and "Aegis by Benyahya" in dash_html
            and any(m["mission_id"] == m_ok["mission_id"]
                    and m["audit_chain_valid"] for m in dash_data["missions"]),
            f"{dash_path.name}: {len(dash_data['missions'])} missions, "
            f"finding totals={dash_data['finding_totals']}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(m) dashboard", False, f"{type(exc).__name__}: {exc}")

    # ==================================================================
    # Phase 3 proofs — the Yuba web page
    # ==================================================================
    from aegis import webui

    # ---- (q) UI server serves the home page on 127.0.0.1 only ------------
    server = None
    try:
        import threading as _threading
        import urllib.request as _urlreq
        server = webui.make_server(0)  # port 0 → any free port
        host_q, port_q = server.server_address[0], server.server_address[1]
        _threading.Thread(target=server.serve_forever, daemon=True).start()
        with _urlreq.urlopen(f"http://127.0.0.1:{port_q}/",
                             timeout=5) as resp:
            home_html = resp.read().decode("utf-8")
            http_status = resp.status
        check(
            "(q) Yuba web page serves the home page, bound to 127.0.0.1 only",
            http_status == 200 and host_q == "127.0.0.1"
            and "Yuba" in home_html and "Start a new check" in home_html,
            f"GET / -> HTTP {http_status} on {host_q}:{port_q}; "
            "home page shows the product name and the new-check button",
        )
    except Exception as exc:  # noqa: BLE001
        check("(q) Yuba web page home page", False,
              f"{type(exc).__name__}: {exc}")
    finally:
        if server is not None:
            server.shutdown()
            server.server_close()

    # ---- (r) UI create → PENDING_APPROVAL, nothing runs ------------------
    m_ui = None
    try:
        m_ui = webui.handle_new_check(
            {"target": "127.0.0.1", "check_running": "on"})
        events_ui = [e["event"] for e in AuditLog(
            mission_mod.audit_path(m_ui["mission_id"])).entries()]
        mission_page = webui.render_mission(m_ui["mission_id"]) or ""
        check(
            "(r) creating a check on the web page leaves it "
            "PENDING_APPROVAL and runs NOTHING",
            m_ui["status"] == mission_mod.STATUS_PENDING
            and m_ui["results"] == []
            and m_ui["stages"] == ["recon"]
            and events_ui == ["mission.created"]
            and "Waiting for approval" in mission_page
            and "Approve this check" in mission_page,
            f"status={m_ui['status']}, stages={m_ui['stages']}, "
            f"results={m_ui['results']}, audit events={events_ui}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(r) UI create", False, f"{type(exc).__name__}: {exc}")

    # ---- (s) UI approve + run completes through the real runner ----------
    if m_ui is None:
        check("(s) UI approve + run", False, "skipped — (r) failed")
    else:
        try:
            approved_ui = webui.handle_approve(m_ui["mission_id"])
            finished_ui, refusal_ui = webui.handle_run(m_ui["mission_id"])
            statuses_ui = [r["status"] for r in finished_ui["results"]]
            expected_ui = "ok" if shutil.which("nmap") else "tool_unavailable"
            check(
                "(s) approving and running from the web page completes "
                "a localhost check through the real runner",
                approved_ui["status"] == mission_mod.STATUS_APPROVED
                and refusal_ui is None
                and finished_ui["status"] == mission_mod.STATUS_DONE
                and statuses_ui == [expected_ui],
                f"after approve: {approved_ui['status']}; after run: "
                f"{finished_ui['status']}, result statuses={statuses_ui}, "
                f"refusal={refusal_ui}",
            )
        except Exception as exc:  # noqa: BLE001
            check("(s) UI approve + run", False,
                  f"{type(exc).__name__}: {exc}")

    # ---- (t) danger-zone checkbox controls the exploit-sql stage ---------
    try:
        m_no_sql = webui.handle_new_check(
            {"target": "127.0.0.1", "check_website": "on"})
        m_with_sql = webui.handle_new_check(
            {"target": "127.0.0.1", "check_website": "on",
             "check_database": "on"})
        scope_mod.verify_scope(m_with_sql["scope_snapshot"])  # must verify
        check(
            "(t) database break-in checkbox OFF ⇒ 'exploit-sql' absent "
            "from the signed scope; ON ⇒ present and signed",
            "exploit-sql" not in m_no_sql["stages"]
            and "exploit-sql" not in m_no_sql["scope_snapshot"]["stages"]
            and m_no_sql["scope_snapshot"]["stages"] == ["web"]
            and "exploit-sql" in m_with_sql["stages"]
            and "exploit-sql" in m_with_sql["scope_snapshot"]["stages"],
            f"off: mission stages={m_no_sql['stages']}, signed scope "
            f"stages={m_no_sql['scope_snapshot']['stages']}; "
            f"on: mission stages={m_with_sql['stages']}, signed scope "
            f"stages={m_with_sql['scope_snapshot']['stages']}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(t) danger-zone checkbox", False,
              f"{type(exc).__name__}: {exc}")

    # ==================================================================
    # Phase 4 proofs — Windows mode
    # ==================================================================
    from aegis import tools as tools_mod
    from aegis import toolsetup as toolsetup_mod

    # ---- (u) platform resolution picks .exe names on Windows --------------
    try:
        win_nmap = tools_mod.tool_candidates("nmap", platform="win32")
        win_nuclei = tools_mod.tool_candidates("nuclei", platform="win32")
        win_ffuf = tools_mod.tool_candidates("ffuf", platform="win32")
        win_sqlmap = tools_mod.tool_candidates("sqlmap", platform="win32")
        lin_nuclei = tools_mod.tool_candidates("nuclei", platform="linux")
        old_platform = sys.platform
        sys.platform = "win32"  # simulated Windows
        try:
            patched_ffuf = tools_mod.tool_candidates("ffuf")
        finally:
            sys.platform = old_platform
        ok_u = (
            win_nmap[0][0].endswith("nmap.exe")
            and any(c[0].endswith("nuclei.exe") for c in win_nuclei)
            and any(c[0].endswith("ffuf.exe") for c in win_ffuf)
            # the project tools/ folder is checked first
            and win_nuclei[0][0].startswith(str(tools_mod.TOOLS_DIR))
            # sqlmap stays a Python project: -m and tools/ script forms
            and any(c[1:] == ["-m", "sqlmap"] for c in win_sqlmap
                    if len(c) > 1)
            and any("sqlmap.py" in part for c in win_sqlmap for part in c)
            # Linux candidates carry no .exe anywhere
            and all(".exe" not in part for c in lin_nuclei for part in c)
            # with sys.platform monkeypatched, the default follows it
            and patched_ffuf[0][0].endswith("ffuf.exe")
        )
        check(
            "(u) platform resolution: Windows candidates use .exe names "
            "(tools/ folder first), Linux candidates do not",
            ok_u,
            f"win32 nmap first candidate={win_nmap[0]}, "
            f"win32 nuclei={win_nuclei}, linux nuclei={lin_nuclei}, "
            f"monkeypatched-sys.platform ffuf first={patched_ffuf[0]}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(u) platform resolution", False,
              f"{type(exc).__name__}: {exc}")

    # ---- (v) release-asset selection from a sample payload ----------------
    try:
        sample_nuclei = [
            {"name": "nuclei_3.3.0_linux_amd64.zip",
             "browser_download_url": "asset-linux"},
            {"name": "nuclei_3.3.0_windows_amd64.zip",
             "browser_download_url": "asset-windows"},
            {"name": "nuclei_3.3.0_windows_arm64.zip",
             "browser_download_url": "asset-win-arm"},
            {"name": "nuclei_3.3.0_checksums.txt",
             "browser_download_url": "asset-checksums"},
        ]
        sample_ffuf = [
            {"name": "ffuf_2.1.0_linux_amd64.tar.gz",
             "browser_download_url": "asset-linux"},
            {"name": "ffuf_2.1.0_windows_amd64.zip",
             "browser_download_url": "asset-windows"},
            {"name": "ffuf_2.1.0_checksums.txt",
             "browser_download_url": "asset-checksums"},
        ]
        picked_nuclei = toolsetup_mod.pick_asset(
            sample_nuclei, "nuclei", "win32")
        picked_ffuf = toolsetup_mod.pick_asset(sample_ffuf, "ffuf", "win32")
        picked_none = toolsetup_mod.pick_asset(
            [a for a in sample_nuclei if "windows" not in a["name"]],
            "nuclei", "win32")
        plan = toolsetup_mod.download_plan("nuclei", platform="win32")
        ok_v = (
            picked_nuclei is not None
            and picked_nuclei["name"] == "nuclei_3.3.0_windows_amd64.zip"
            and picked_ffuf is not None
            and picked_ffuf["name"] == "ffuf_2.1.0_windows_amd64.zip"
            and picked_none is None
            and plan["api_url"].endswith(
                "/repos/projectdiscovery/nuclei/releases/latest")
            and plan["dest"].endswith("nuclei.exe")
        )
        check(
            "(v) asset selection picks the windows_amd64 archive from a "
            "sample release payload (and None when there is none)",
            ok_v,
            f"nuclei->{picked_nuclei and picked_nuclei['name']}, "
            f"ffuf->{picked_ffuf and picked_ffuf['name']}, "
            f"no-windows-payload->{picked_none}, plan dest={plan['dest']}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(v) asset selection", False, f"{type(exc).__name__}: {exc}")

    # ---- (w) toolsetup status is honest on this host -----------------------
    try:
        statuses = toolsetup_mod.tool_status()
        by_tool = {e["tool"]: e for e in statuses}
        win_by_tool = {e["tool"]: e
                       for e in toolsetup_mod.tool_status(platform="win32")}
        ok_w = (
            len(statuses) == 5
            and all(
                e["status"] == ("ready" if tools_mod.resolve_tool(e["tool"])
                                else "not_installed")
                for e in statuses)
            and by_tool["nmap"]["can_download"] is False
            and "nmap.org" in by_tool["nmap"]["note"]
            and by_tool["nikto"]["can_download"] is False
            and by_tool["nuclei"]["can_download"] is True
            and by_tool["ffuf"]["can_download"] is True
            and by_tool["sqlmap"]["can_download"] is True
            and toolsetup_mod.any_downloadable_missing()
            # on a simulated Windows platform, nikto is 'advanced'
            and win_by_tool["nikto"]["status"] == "advanced"
        )
        check(
            "(w) toolsetup status matches real resolution on this host; "
            "nmap/nikto never offered as downloads; nikto is 'advanced' "
            "for Windows",
            ok_w,
            "statuses="
            + ", ".join(f"{e['tool']}:{e['status']}" for e in statuses)
            + f"; win32 nikto:{win_by_tool['nikto']['status']}",
        )
    except Exception as exc:  # noqa: BLE001
        check("(w) toolsetup status", False, f"{type(exc).__name__}: {exc}")

    # ---- (x) gate refuses BEFORE any tool lookup ---------------------------
    orig_resolve = tools_mod.resolve_tool

    def _boom(*args, **kwargs):
        raise AssertionError("tool lookup happened before the gate refused")

    tools_mod.resolve_tool = _boom
    try:
        try:
            run_mission(m_pending["mission_id"])
            gate_outcome = ("none", "mission ran — gate did not fire")
        except RunnerRefused as exc:
            gate_outcome = ("runner", str(exc))
        except AssertionError as exc:
            gate_outcome = ("boom", str(exc))
    finally:
        tools_mod.resolve_tool = orig_resolve
    check(
        "(x) unapproved mission is refused by the gate BEFORE any tool "
        "lookup (resolve_tool rigged to explode if called)",
        gate_outcome[0] == "runner",
        f"outcome={gate_outcome[0]}: {gate_outcome[1]}",
    )

    passed = sum(1 for _, ok, _ in RESULTS if ok)
    print(f"\n{passed}/{len(RESULTS)} proofs passed")
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    raise SystemExit(main())
