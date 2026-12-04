#!/usr/bin/env python3
"""Run Checkov, Trivy, and KICS on Terraform directories and save raw output.

Raw output goes to results/raw/<scanner>/<mode>/<case>__<op>.json.
A per-run summary (one row per case x scanner) goes to the --summary CSV.

Usage:
  python3 -I harness/scan.py --mode source --op base --summary results/baseline_source.csv DIR [DIR ...]
  python3 -I harness/scan.py --mode plan --summary results/scan_plan.csv results/plans/*.json

Source mode: the case id is the directory name. Plan mode (D2): inputs are plan JSON files named
<case>__<op>.json (from harness/oracle.py plan). Each is copied alone into a temp folder as tfplan.json and
scanned with each tool's default plan-JSON handling: Checkov --framework terraform_plan, Trivy's default
misconfig scanners (terraformplan-json is in the default list), KICS --type Terraform (its JSON parser
recognizes plan files).

Rule pinning (no rule changes mid-experiment):
  Checkov: --skip-download (no external/platform checks)
  Trivy:   --skip-check-update (uses the checks bundle embedded in the binary), --disable-telemetry
  KICS:    queries/libraries from the pinned Homebrew package
"""
import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RAW = ROOT / "results" / "raw"
KICS_ASSETS = Path(os.environ.get("KICS_ASSETS", "/opt/homebrew/opt/kics/share/kics/assets"))
CHECKOV = shutil.which("checkov") or str(Path.home() / ".local/bin/checkov")


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def run_checkov(case_dir: Path, mode="source"):
    target = ["-f", str(case_dir / "tfplan.json"), "--framework", "terraform_plan"] if mode == "plan" \
        else ["-d", str(case_dir), "--framework", "terraform"]
    p = _run([CHECKOV, *target, "-o", "json", "--quiet", "--skip-download", "--soft-fail"])
    if not p.stdout.strip():
        raise RuntimeError(f"checkov produced no output for {case_dir}: {p.stderr[-500:]}")
    raw = json.loads(p.stdout)
    blocks = raw if isinstance(raw, list) else [raw]
    findings = set()
    for b in blocks:
        for c in b.get("results", {}).get("failed_checks", []):
            findings.add((c["check_id"], c.get("check_name", "")))
    return raw, findings


def run_trivy(case_dir: Path, mode="source"):
    p = _run(["trivy", "config", "--skip-check-update", "--skip-version-check", "--disable-telemetry", "--quiet",
              "--format", "json", str(case_dir)])
    if p.returncode != 0:
        raise RuntimeError(f"trivy failed on {case_dir}: {p.stderr[-500:]}")
    raw = json.loads(p.stdout)
    findings = set()
    for r in raw.get("Results", []) or []:
        for m in r.get("Misconfigurations", []) or []:
            if m.get("Status") == "FAIL":
                findings.add((m["ID"], m.get("Title", "")))
    return raw, findings


def run_kics(case_dir: Path, mode="source"):
    with tempfile.TemporaryDirectory() as out:
        p = _run(["kics", "scan", "-p", str(case_dir), "-o", out, "--report-formats", "json",
                  "-q", str(KICS_ASSETS / "queries"), "-b", str(KICS_ASSETS / "libraries"),
                  "--type", "Terraform", "--no-progress", "--silent", "--disable-secrets",
                  "--ignore-on-exit", "results"])
        res = Path(out) / "results.json"
        if p.returncode != 0 or not res.exists():
            raise RuntimeError(f"kics failed on {case_dir} (exit {p.returncode}): {p.stderr[-500:]}")
        raw = json.loads(res.read_text())
    findings = {(q["query_id"], q.get("query_name", "")) for q in raw.get("queries", [])}
    return raw, findings


SCANNERS = {"checkov": run_checkov, "trivy": run_trivy, "kics": run_kics}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dirs", nargs="+", type=Path)
    ap.add_argument("--mode", default="source", choices=["source", "plan"])
    ap.add_argument("--op", default="base",
                    help="operator id, 'base' for a base case, or 'auto' for variants/<case_id>/<op>/ folders")
    ap.add_argument("--scanners", default="checkov,trivy,kics")
    ap.add_argument("--summary", type=Path, required=True)
    a = ap.parse_args()

    rows = []
    for d in a.dirs:
        d = d.resolve()
        if a.mode == "plan":
            case, op = d.stem.split("__")
        else:
            case, op = (d.parent.name, d.name) if a.op == "auto" else (d.name, a.op)
        for s in a.scanners.split(","):
            if a.mode == "plan":
                with tempfile.TemporaryDirectory() as tmp:
                    shutil.copy(d, Path(tmp) / "tfplan.json")
                    raw, findings = SCANNERS[s](Path(tmp), "plan")
            else:
                raw, findings = SCANNERS[s](d)
            out = RAW / s / a.mode / f"{case}__{op}.json"
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(json.dumps(raw, indent=1, sort_keys=True))
            ids = sorted(findings)
            rows.append({
                "case_id": case, "operator": op, "scanner": s, "mode": a.mode,
                "findings": ";".join(i for i, _ in ids),
                "finding_names": ";".join(f"{i}={n}" for i, n in ids),
            })
            print(f"{case:55s} {s:8s} {len(ids):3d} findings", file=sys.stderr)

    a.summary.parent.mkdir(parents=True, exist_ok=True)
    with a.summary.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
