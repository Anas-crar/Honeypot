"""TRAPSIG Attack Simulator CLI (runs on attacker computer with lab.json)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from scenarios import (
    SCENARIO_RUNNERS,
    SCENARIOS,
    collect_training_runs,
    run_demo,
    run_preflight,
    sync_targets,
    validate_lab_pack,
)


def _load_pack(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise RuntimeError(
            f"Lab pack not found: {path}. Export lab.json from Dashboard -> Settings -> Simulator Pack."
        )
    data = json.loads(path.read_text(encoding="utf-8"))
    validate_lab_pack(data)
    return data


def _cmd_targets(args: argparse.Namespace) -> int:
    pack = _load_pack(Path(args.lab))
    targets = pack.get("targets") or []
    print(f"Central: {pack.get('central_url', 'unknown')}")
    if not targets:
        print("No running targets recorded in lab.json. Run 'sync' after assigning devices.")
        return 0
    print(f"{'SENSOR':<8} {'DEVICE':<18} {'LAB IP':<16} {'STATUS':<12} {'PORTS'}")
    print("-" * 74)
    for t in targets:
        ports_str = ", ".join(f"{p['port']}/{p['name']}" for p in t.get("ports") or [])
        print(
            f"{str(t.get('sensor_id', '')):<8} "
            f"{str(t.get('device_id', '')):<18} "
            f"{str(t.get('lab_ip', '')):<16} "
            f"{str(t.get('device_status', '')):<12} "
            f"{ports_str}"
        )
    return 0


def _cmd_list(args: argparse.Namespace) -> int:
    lab_path = Path(args.lab)
    running_devs: set[str] = set()
    if lab_path.exists():
        try:
            pack = _load_pack(lab_path)
            running_devs = {str(t.get("device_id")) for t in pack.get("targets") or [] if t.get("device_id")}
        except Exception:
            pass
    print(f"{'SCENARIO':<18} {'NEEDS DEVICE':<18} {'STATE':<18} {'DESCRIPTION'}")
    print("-" * 88)
    for spec in SCENARIOS.values():
        req = spec.requires or "any"
        if spec.requires is None:
            state = "READY" if (running_devs or not lab_path.exists()) else "NO TARGETS"
        elif spec.requires in running_devs:
            state = "READY"
        else:
            state = f"NEEDS {spec.requires}"
        print(f"{spec.name:<18} {req:<18} {state:<18} {spec.description}")
    return 0


def _cmd_sync(args: argparse.Namespace) -> int:
    lab_path = Path(args.lab)
    pack = _load_pack(lab_path)
    updated = sync_targets(pack)
    lab_path.write_text(json.dumps(updated, indent=2), encoding="utf-8")
    print(f"Synced {len(updated.get('targets', []))} target(s) into {lab_path}")
    return _cmd_targets(args)


def _cmd_preflight(args: argparse.Namespace) -> int:
    pack = _load_pack(Path(args.lab))
    print("Running preflight probe across all running devices...")
    res = run_preflight(pack, wait_seconds=float(args.wait))
    for st in res.get("steps", []):
        if "error" in st:
            print(f"  [FAIL] {st['device_id']} ({st['ip']}:{st['port']}): {st['error']}")
        else:
            print(f"  [OK] {st['device_id']} ({st['ip']}:{st['port']}): HTTP {st['http_status']}")
    print(f"Confirmed in Central ES: {', '.join(res.get('confirmed_devices', [])) or 'none'}")
    if res.get("missing_devices"):
        print(f"MISSING telemetry in Central ES: {', '.join(res['missing_devices'])}")
    return 0 if res.get("ok") else 1


def _cmd_run(args: argparse.Namespace) -> int:
    scenario_name = str(args.scenario).strip().lower()
    if scenario_name not in SCENARIO_RUNNERS:
        raise RuntimeError(f"Unknown scenario {scenario_name!r}. Available: {', '.join(SCENARIO_RUNNERS)}")
    pack = _load_pack(Path(args.lab))
    targets = list(pack.get("targets") or [])
    creds_override = (args.username, args.password) if (args.username and args.password) else None
    print(f"Running scenario '{scenario_name}'...")
    results = SCENARIO_RUNNERS[scenario_name](targets, creds_override)
    passed = sum(1 for r in results if r["ok"])
    print(f"Completed '{scenario_name}': {passed}/{len(results)} step(s) succeeded.")
    return 0 if results else 1


def _cmd_demo(args: argparse.Namespace) -> int:
    scenario_name = str(args.scenario).strip().lower()
    if scenario_name not in SCENARIO_RUNNERS:
        raise RuntimeError(f"Unknown scenario {scenario_name!r}. Available: {', '.join(SCENARIO_RUNNERS)}")
    pack = _load_pack(Path(args.lab))
    creds_override = (args.username, args.password) if (args.username and args.password) else None
    out = run_demo(pack, scenario_name, wait_seconds=float(args.wait), creds_override=creds_override)
    if not out.get("confirmed"):
        print(f"\nDEMO FAILED: {out.get('error', 'Adaptation not confirmed')}", file=sys.stderr)
        return 1

    before = out["before"]
    after = out["after"]
    print("\n=== BEFORE vs AFTER COMPARISON ===")
    print(f"{'STEP':<40} | {'BEFORE':<28} | {'AFTER'}")
    print("-" * 102)
    max_len = max(len(before), len(after))
    changed = 0
    for idx in range(max_len):
        b = before[idx] if idx < len(before) else {"step": "-", "ok": False, "detail": "n/a"}
        a = after[idx] if idx < len(after) else {"step": "-", "ok": False, "detail": "n/a"}
        step_lbl = (a["step"] if a["step"] != "-" else b["step"])[:39]
        b_txt = f"{'OK' if b['ok'] else 'BLOCKED'}: {b['detail']}"[:27]
        a_txt = f"{'OK' if a['ok'] else 'BLOCKED'}: {a['detail']}"[:30]
        if (b["ok"], b["detail"]) != (a["ok"], a["detail"]):
            changed += 1
        print(f"{step_lbl:<40} | {b_txt:<28} | {a_txt}")
    print(f"\nDecision: {out['decision']['chosen_action']} | Changed step(s): {changed}/{max_len}")
    if changed == 0:
        print("WARNING: Second run observed identical behaviour; report honestly or check target support.")
        return 1
    return 0


def _cmd_collect(args: argparse.Namespace) -> int:
    pack = _load_pack(Path(args.lab))
    manifest = collect_training_runs(
        pack,
        repeats=int(args.repeats),
        seed=int(args.seed),
        pause_seconds=float(args.pause),
    )
    out_path = Path(args.out)
    out_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    print(f"Collected {len(manifest['runs'])} varied lab run(s) -> {out_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="TRAPSIG Lab Attack Simulator")
    parser.add_argument("--lab", default="lab.json", help="Path to exported lab.json (default: ./lab.json)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("targets", help="Show running honeypot devices and ports from lab.json")
    sub.add_parser("list", help="List available attack scenarios and prerequisites")
    sub.add_parser("sync", help="Refresh targets in lab.json from Central Simulator API")

    pf = sub.add_parser("preflight", help="Contact every running device and confirm log delivery")
    pf.add_argument("--wait", type=float, default=15.0, help="Seconds to wait for Elasticsearch indexing")

    run_p = sub.add_parser("run", help="Run a scenario against lab targets")
    run_p.add_argument("scenario", choices=sorted(SCENARIO_RUNNERS.keys()))
    run_p.add_argument("--username", help="Optional username override if edited in Dashboard")
    run_p.add_argument("--password", help="Optional password override if edited in Dashboard")

    demo_p = sub.add_parser("demo", help="Run before -> confirm adaptation -> after comparison")
    demo_p.add_argument("scenario", choices=sorted(SCENARIO_RUNNERS.keys()))
    demo_p.add_argument("--wait", type=float, default=25.0, help="Timeout waiting for confirmed adaptation")
    demo_p.add_argument("--username", help="Optional username override")
    demo_p.add_argument("--password", help="Optional password override")

    col_p = sub.add_parser("collect", help="Collect varied lab runs into a manifest for Stage 6 ML training")
    col_p.add_argument("--repeats", type=int, default=3, help="Repeats per eligible scenario")
    col_p.add_argument("--seed", type=int, default=42, help="Random seed for order/credential variation")
    col_p.add_argument("--pause", type=float, default=1.0, help="Max pause between runs (seconds)")
    col_p.add_argument("--out", default="run_manifest.json", help="Output manifest path")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "targets":
            return _cmd_targets(args)
        if args.command == "list":
            return _cmd_list(args)
        if args.command == "sync":
            return _cmd_sync(args)
        if args.command == "preflight":
            return _cmd_preflight(args)
        if args.command == "run":
            return _cmd_run(args)
        if args.command == "demo":
            return _cmd_demo(args)
        if args.command == "collect":
            return _cmd_collect(args)
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
