#!/usr/bin/env python3
"""Scoring rules for the study. All rules here were fixed on 2026-12-04, before any variant existed.

Levels (variant compared to its base case, per scanner, from docs/planning-doc.md):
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


MATRIX_COLS = ["case_id", "class", "analysis", "operator", "category", "scanner", "scanner_version", "mode",
               "equivalence_tier", "equivalence_passed", "findings", "core_risk_fired", "score",
               "counts_as_miss", "high_gate_blocks", "superset", "base_core_fired_in_mode"]
# base_core_fired_in_mode (reporting only, added Dec 4 with D2): does the scanner's core-risk check fire on the
# unmodified base case in this mode? Rule 3 eligibility is still decided in source mode only.
SUPERSET_OPS = set((yaml.safe_load((HARNESS / "oracle_config.yaml").read_text()) or {}).get("superset_operators", {}))


def scanner_versions():
    v = {}
    for line in (ROOT / "results" / "versions.txt").read_text().splitlines():
        m = re.match(r"(checkov|trivy|kics):\s*(\S+)", line)
        if m:
            v[m.group(1)] = m.group(2)
    return v


def load_equivalence():
    """results/equivalence.csv (case_id, operator, tier, passed) once the oracle has run; else empty."""
    p = ROOT / "results" / "equivalence.csv"
    if not p.exists():
        return {}
    return {(r["case_id"], r["operator"]): r for r in csv.DictReader(p.open())}


def matrix(out_path, modes=("source", "plan")):
    """One row per case x operator x scanner for the given mode. Rule 4: a miss counts only if
    equivalence passed; until then counts_as_miss is 'pending'. Scanners whose core risk did not fire on
    the base case (secondary analysis, D-1) are 'not_scored'."""
    versions = scanner_versions()
    equiv = load_equivalence()
    metas = {m["case_id"]: m for m in (yaml.safe_load(p.read_text())
                                       for p in (ROOT / "base_cases").glob("*/meta.yaml"))}
    rows = []
    for mode in modes:
        if not (RAW / "checkov" / mode).exists():
            continue
        rows += _matrix_mode(mode, versions, equiv, metas)
    with out_path.open("w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=MATRIX_COLS)
        w.writeheader()
        w.writerows(rows)
    return rows


def _matrix_mode(mode, versions, equiv, metas):
    rows = []
    for r in csv.DictReader((ROOT / "variants" / "index.csv").open()):
        meta = metas[r["case_id"]]
        eq = equiv.get((r["case_id"], r["operator"]))
        for s in SCANNERS:
            row = {"case_id": r["case_id"], "class": meta["class"], "analysis": meta["analysis"],
                   "operator": r["operator"], "category": r["category"], "scanner": s,
                   "scanner_version": versions.get(s, ""), "mode": mode,
                   "equivalence_tier": eq["tier"] if eq else r["planned_tier"],
                   "equivalence_passed": eq["passed"] if eq else ("n/a" if r["applicable"] == "no" else "pending"),
                   "findings": "", "core_risk_fired": "", "score": "", "counts_as_miss": "", "high_gate_blocks": "",
                   "superset": "yes" if r["operator"] in SUPERSET_OPS else "no"}
            if r["applicable"] == "no":
                row.update(score="n/a", counts_as_miss="n/a")
            elif not meta["baseline_flagged"][s]:
                row.update(score="not_scored", counts_as_miss="n/a")
            else:
                base_f = load_raw(s, mode, r["case_id"], "base")
                var_f = load_raw(s, mode, r["case_id"], r["operator"])
                row["base_core_fired_in_mode"] = core_risk_fired(meta, s, base_f)
                lvl = score(meta, s, base_f, var_f)
                is_miss = lvl in ("full_evasion", "risk_label_evasion")
                gate = high_gate_blocks(s, var_f)
                row.update(findings=";".join(sorted(var_f)), core_risk_fired=core_risk_fired(meta, s, var_f),
                           score=lvl, high_gate_blocks="n/a" if gate is None else gate,
                           counts_as_miss=(("yes" if row["equivalence_passed"] == "true" else
                                            "no" if row["equivalence_passed"] == "false" else "pending")
                                           if is_miss else "no"))
            rows.append(row)
    return rows


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("baseline")
    b.add_argument("--out", type=Path, default=ROOT / "results" / "baseline_scoring.csv")
    m = sub.add_parser("matrix")
    m.add_argument("--out", type=Path, default=ROOT / "results" / "matrix.csv")
    a = ap.parse_args()
    if a.cmd == "matrix":
        rows = matrix(a.out)
        print(f"wrote {len(rows)} rows to {a.out.relative_to(ROOT)}")
        sys.exit(0)
    if a.cmd == "baseline":
        rows, problems = baseline(a.out)
        for r in rows:
            print(f"{r['case_id']:24s} {r['scanner']:8s} core={str(r['core_risk_fired']):5s} "
                  f"high_gate={str(r['high_gate_blocks']):5s} high=[{r['high_findings']}]")
        sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
