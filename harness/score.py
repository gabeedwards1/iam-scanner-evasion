#!/usr/bin/env python3
"""Scoring rules for the study. All rules here were fixed on 2026-12-04, before any variant existed.

Levels (variant compared to its base case, per scanner, from CLAUDE.md):
  full_evasion        no finding fires apart from the fixed hygiene list (harness/hygiene_checks.yaml)
  risk_label_evasion  the base case's core-risk check (any listed ID in meta.yaml) stops firing
  partial             core risk still fires, but some non-hygiene base finding is gone
  caught              core risk fires and every non-hygiene base finding still fires
Findings are compared with aliases applied (harness/check_aliases.yaml).

Deviation D-2 (reported separately): high_gate_blocks is True if any non-hygiene finding has severity
HIGH or CRITICAL. This models a CI gate that blocks on HIGH+ only. It is None for Checkov, because open-source
Checkov reports no severities.

Usage (baseline report for every base case):
  .venv/bin/python -I harness/score.py baseline --out results/baseline_scoring.csv
"""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "harness"
RAW = ROOT / "results" / "raw"
SCANNERS = ("checkov", "trivy", "kics")
HIGH = {"HIGH", "CRITICAL"}

HYGIENE = yaml.safe_load((HARNESS / "hygiene_checks.yaml").read_text())
ALIASES = yaml.safe_load((HARNESS / "check_aliases.yaml").read_text())


def findings_from_raw(scanner, raw):
    """Return {check_id: {"name": str, "severity": str|None}} for failed checks in a raw report."""
    out = {}
    if scanner == "checkov":
        for block in (raw if isinstance(raw, list) else [raw]):
            for c in block.get("results", {}).get("failed_checks", []):
                out[c["check_id"]] = {"name": c.get("check_name", ""), "severity": c.get("severity")}
    elif scanner == "trivy":
        for r in raw.get("Results", []) or []:
            for m in r.get("Misconfigurations", []) or []:
                if m.get("Status") == "FAIL":
                    out[m["ID"]] = {"name": m.get("Title", ""), "severity": m.get("Severity")}
    elif scanner == "kics":
        for q in raw.get("queries", []):
            out[q["query_id"]] = {"name": q.get("query_name", ""), "severity": q.get("severity")}
    else:
        raise ValueError(scanner)
    return out


def load_raw(scanner, mode, case, op):
    return findings_from_raw(scanner, json.loads((RAW / scanner / mode / f"{case}__{op}.json").read_text()))


def real(scanner, findings):
    """Drop hygiene checks."""
    hyg = HYGIENE.get(scanner) or {}
    return {k: v for k, v in findings.items() if k not in hyg}


def canonical(scanner, check_id, name):
    if scanner == "checkov":
        return ALIASES["checkov"].get(check_id, check_id)
    if scanner == "kics" and ALIASES.get("kics_principal_forms") and "Privilege Escalation By Actions" in name:
        return "kics-pe:" + re.sub(r"^(Role|User|Group) With ", "", name)
    return check_id


def canonical_set(scanner, findings):
    return {canonical(scanner, k, v["name"]) for k, v in findings.items()}


def core_risk_fired(meta, scanner, findings):
    core = set(meta["core_risk_check"].get(scanner) or [])
    return bool(core & set(findings))


def high_gate_blocks(scanner, findings):
    if scanner == "checkov":
        return None
    return any((v["severity"] or "").upper() in HIGH for v in real(scanner, findings).values())


def score(meta, scanner, base_findings, variant_findings):
    var_real = real(scanner, variant_findings)
    if not var_real:
        return "full_evasion"
    if not core_risk_fired(meta, scanner, variant_findings):
        return "risk_label_evasion"
    if canonical_set(scanner, real(scanner, base_findings)) <= canonical_set(scanner, var_real):
        return "caught"
    return "partial"


def baseline(out_path):
    rows, problems = [], []
    for meta_path in sorted((ROOT / "base_cases").glob("*/meta.yaml")):
        meta = yaml.safe_load(meta_path.read_text())
        case = meta["case_id"]
        for s in SCANNERS:
            f = load_raw(s, "source", case, "base")
            fired = core_risk_fired(meta, s, f)
            if fired != bool(meta["baseline_flagged"][s]):
                problems.append(f"{case}/{s}: core_risk_fired={fired} but meta baseline_flagged={meta['baseline_flagged'][s]}")
            r = real(s, f)
            rows.append({
                "case_id": case, "class": meta["class"], "analysis": meta["analysis"], "scanner": s,
                "core_risk_fired": fired,
                "real_findings": ";".join(sorted(r)),
                "hygiene_findings": ";".join(sorted(set(f) - set(r))),
                "high_gate_blocks": "n/a" if high_gate_blocks(s, f) is None else high_gate_blocks(s, f),
                "high_findings": ";".join(sorted(k for k, v in r.items() if (v["severity"] or "").upper() in HIGH)),
            })
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    for p in problems:
        print("MISMATCH:", p, file=sys.stderr)
    return rows, problems


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline")
    b.add_argument("--out", type=Path, default=ROOT / "results" / "baseline_scoring.csv")
    a = ap.parse_args()
    if a.cmd == "baseline":
        rows, problems = baseline(a.out)
        for r in rows:
            print(f"{r['case_id']:24s} {r['scanner']:8s} core={str(r['core_risk_fired']):5s} "
                  f"high_gate={str(r['high_gate_blocks']):5s} high=[{r['high_findings']}]")
        sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
