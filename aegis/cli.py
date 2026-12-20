"""Command-line interface.

    python -m aegis.cli keygen
    python -m aegis.cli scope-sign SCOPE.json [--out SIGNED.json]
    python -m aegis.cli scope-verify SCOPE.json
    python -m aegis.cli mission-create --scope SIGNED.json --name N \
        --targets 127.0.0.1,10.0.0.5 --stages recon
    python -m aegis.cli mission-approve --mission ID
    python -m aegis.cli mission-run --mission ID
    python -m aegis.cli audit-verify --mission ID
    python -m aegis.cli report --mission ID
    python -m aegis.cli agents-suggest --mission ID   (Phase 2, suggest-only)
    python -m aegis.cli dashboard                     (Phase 2, static HTML)
    python -m aegis.cli serve [--port 8765]           (Phase 3, Yuba web page)

No command prints private key material. There is no flag to bypass the
scope signature, the approver gate, or the scope check — by design.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import agents as agents_mod, dashboard as dashboard_mod
from . import keys, mission as mission_mod, report as report_mod
from . import scope as scope_mod
from .audit import verify_chain
from .runner import RunnerRefused, run_mission


def _fail(msg: str) -> int:
    print(f"ERROR: {msg}", file=sys.stderr)
    return 1


def cmd_keygen(args) -> int:
    for role in keys.ROLES:
        try:
            keys.generate_keypair(role, overwrite=args.force)
            print(f"generated {role} keypair (fingerprint {keys.fingerprint(role)})")
        except FileExistsError:
            print(f"{role} keypair already exists (fingerprint "
                  f"{keys.fingerprint(role)}) — use --force to replace")
    return 0


def cmd_scope_sign(args) -> int:
    try:
        scope = scope_mod.load_scope(args.scope)
        signed = scope_mod.sign_scope(scope)
    except Exception as exc:
        return _fail(str(exc))
    out = Path(args.out) if args.out else Path(args.scope)
    out.write_text(json.dumps(signed, indent=2, sort_keys=True), encoding="utf-8")
    print(f"signed scope {signed['scope_id']!r} -> {out}")
    return 0


def cmd_scope_verify(args) -> int:
    try:
        scope = scope_mod.load_scope(args.scope)
        scope_mod.verify_scope(scope)
    except Exception as exc:
        return _fail(str(exc))
    print(f"scope {scope['scope_id']!r}: signature VALID")
    return 0


def cmd_mission_create(args) -> int:
    try:
        mission = mission_mod.create_mission(
            args.scope, args.name,
            [t.strip() for t in args.targets.split(",") if t.strip()],
            [s.strip() for s in args.stages.split(",") if s.strip()],
        )
    except Exception as exc:
        return _fail(str(exc))
    print(f"mission created: {mission['mission_id']} (status {mission['status']})")
    print(f"next step: mission-approve --mission {mission['mission_id']}")
    return 0


def cmd_mission_approve(args) -> int:
    try:
        mission = mission_mod.approve_mission(args.mission)
    except Exception as exc:
        return _fail(str(exc))
    print(f"mission {mission['mission_id']} APPROVED by "
          f"{mission['approval']['signed_by']}")
    return 0


def cmd_mission_run(args) -> int:
    try:
        mission = run_mission(args.mission)
    except RunnerRefused as exc:
        return _fail(f"runner REFUSED: {exc}")
    except Exception as exc:
        return _fail(str(exc))
    print(f"mission {mission['mission_id']} finished: "
          f"{len(mission['results'])} tool result(s)")
    for r in mission["results"]:
        print(f"  - {r['tool']} {r['target']}: {r['status']}")
    return 0


def cmd_audit_verify(args) -> int:
    ok, msg = verify_chain(mission_mod.audit_path(args.mission))
    print(("OK: " if ok else "TAMPER DETECTED: ") + msg)
    return 0 if ok else 1


def cmd_report(args) -> int:
    try:
        json_path, html_path = report_mod.generate_report(args.mission)
    except Exception as exc:
        return _fail(str(exc))
    print(f"report written: {json_path}\nreport written: {html_path}")
    return 0


def cmd_agents_suggest(args) -> int:
    try:
        suggestions = agents_mod.run_agents(args.mission)
    except Exception as exc:
        return _fail(str(exc))
    print(f"{len(suggestions)} suggestion(s) recorded for mission "
          f"{args.mission} (suggest-only — nothing was executed):")
    for s in suggestions:
        needs = s.get("tool") or "manual"
        stage = s.get("stage") or "no stage"
        print(f"  - [{s['agent']}] {s['action']} "
              f"(needs: {needs}, stage: {stage})")
    return 0


def cmd_serve(args) -> int:
    from . import webui
    try:
        webui.serve(port=args.port)
    except OSError as exc:
        return _fail(f"could not start the Yuba web page: {exc}")
    return 0


def cmd_dashboard(args) -> int:
    try:
        path = dashboard_mod.generate_dashboard()
    except Exception as exc:
        return _fail(str(exc))
    print(f"dashboard written: {path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen"); p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_keygen)

    p = sub.add_parser("scope-sign"); p.add_argument("scope"); p.add_argument("--out")
    p.set_defaults(fn=cmd_scope_sign)

    p = sub.add_parser("scope-verify"); p.add_argument("scope")
    p.set_defaults(fn=cmd_scope_verify)

    p = sub.add_parser("mission-create")
    p.add_argument("--scope", required=True); p.add_argument("--name", required=True)
    p.add_argument("--targets", required=True); p.add_argument("--stages", required=True)
    p.set_defaults(fn=cmd_mission_create)

    p = sub.add_parser("mission-approve"); p.add_argument("--mission", required=True)
    p.set_defaults(fn=cmd_mission_approve)

    p = sub.add_parser("mission-run"); p.add_argument("--mission", required=True)
    p.set_defaults(fn=cmd_mission_run)

    p = sub.add_parser("audit-verify"); p.add_argument("--mission", required=True)
    p.set_defaults(fn=cmd_audit_verify)

    p = sub.add_parser("report"); p.add_argument("--mission", required=True)
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("agents-suggest"); p.add_argument("--mission", required=True)
    p.set_defaults(fn=cmd_agents_suggest)

    p = sub.add_parser("dashboard")
    p.set_defaults(fn=cmd_dashboard)

    p = sub.add_parser("serve"); p.add_argument("--port", type=int, default=8765)
    p.set_defaults(fn=cmd_serve)

    args = parser.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
