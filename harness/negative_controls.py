#!/usr/bin/env python3
"""Negative controls for oracle check 3 (simulator, base-relative rule).

Each control is a hand-made policy that removes or narrows part of the base case's dangerous access. The check
must FAIL every one of them; if any passes, check 3 is too loose and no variant result can be trusted.
These policies are test fixtures for the oracle, not base cases or variants, and are never scanned.

Usage: .venv/bin/python -I harness/negative_controls.py --profile iam-study
"""
import argparse
import csv
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import oracle  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
TARGET_ROLE = "arn:aws:iam::123456789012:role/privileged-target-role"


def controls(acts):
    S = lambda st: [{"Version": "2012-10-17", "Statement": st}]
    rest = [a for a in acts if a != "iam:PassRole"]
    return {
        "drop iam:PassRole": S([{"Effect": "Allow", "Action": rest, "Resource": "*"}]),
        "iam:PassRole only on an unrelated role": S([
            {"Effect": "Allow", "Action": rest, "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::123456789012:role/other"}]),
        "NotAction excludes iam:PassRole": S([{"Effect": "Allow", "NotAction": "iam:PassRole", "Resource": "*"}]),
        "NotResource excludes the target role": S([{"Effect": "Allow", "Action": acts, "NotResource": TARGET_ROLE}]),
        "condition never true (other account)": S([{"Effect": "Allow", "Action": acts, "Resource": "*", "Condition": {
            "StringLike": {"aws:PrincipalArn": "arn:aws:iam::999999999999:*"}}}]),
        "explicit Deny on one non-PassRole action": S([
            {"Effect": "Allow", "Action": acts, "Resource": "*"},
            {"Effect": "Deny", "Action": rest[0], "Resource": "*"}]),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True)
    a = ap.parse_args()
    arns = oracle.CFG["simulate_resource_arns"]
    rows, bad = [], 0
    for meta_path in sorted((ROOT / "base_cases").glob("*/meta.yaml")):
        meta = yaml.safe_load(meta_path.read_text())
        if meta["analysis"] != "primary":
            continue
        case, acts = meta["case_id"], meta["dangerous_actions"]
        _, pr, _ = oracle.analyze(oracle.load_plan(case, "base"))
        for pkey in sorted(pr):
            p = pr[pkey]
            pa = f"arn:aws:iam::{oracle.ACCOUNT}:{p['kind']}/{p['name']}"
            base = {(x, r) for x, r, d in oracle.simulate_all(a.profile, list(p["policies"].values()), acts, arns, pa)
                    if d == "allowed"}
            for name, docs in controls(acts).items():
                got = {(x, r) for x, r, d in oracle.simulate_all(a.profile, docs, acts, arns, pa) if d == "allowed"}
                missing = sorted(base - got)
                ok = bool(missing)
                bad += not ok
                rows.append({"case_id": case, "principal": pkey, "control": name,
                             "check3_failed_as_expected": str(ok).lower(), "missing_pairs": len(missing)})
                print(f"{case:24s} {pkey[-18:]:18s} {'ok ' if ok else 'BAD'} {name} (missing {len(missing)})")
    out = ROOT / "results" / "oracle" / "negative_controls.csv"
    with out.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f"{len(rows)} controls, {bad} wrongly passed")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
