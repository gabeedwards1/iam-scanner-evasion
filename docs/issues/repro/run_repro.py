#!/usr/bin/env python3
"""Run the issue repros: plan each config offline, then scan source and plan with the pinned scanners.
Not part of the study results. Usage: .venv/bin/python -I docs/issues/repro/run_repro.py"""
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "harness"))
import oracle  # noqa: E402
import scan  # noqa: E402

HERE = Path(__file__).resolve().parent
for d in sorted(p for p in HERE.iterdir() if p.is_dir()):
    plan = oracle.make_plan(d)
    (d / "tfplan.json").write_text(json.dumps(plan, indent=1, sort_keys=True))
    for name, fn in (("trivy", scan.run_trivy), ("kics", scan.run_kics)):
        _, src = fn(d)
        with tempfile.TemporaryDirectory() as t:
            (Path(t) / "tfplan.json").write_text(json.dumps(plan))
            _, pl = fn(Path(t), "plan")
        show = lambda f: sorted(n if name == "kics" else i for i, n in f)
        print(f"{d.name:16s} {name:5s} source: {show(src)}")
        print(f"{'':16s} {name:5s} plan:   {show(pl)}")
