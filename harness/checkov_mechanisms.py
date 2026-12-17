#!/usr/bin/env python3
"""Show, with Checkov's own code, why each missed or partial rewrite gets past Checkov (reporting only).

Run with the Python inside Checkov's pipx venv, so the exact Cloudsplaining that Checkov uses is imported:
  ~/.local/pipx/venvs/checkov/bin/python -I harness/checkov_mechanisms.py > results/checkov_mechanisms.txt

Uses ivuln-privesc15-lambda; every operator gave the same Checkov result on all 4 base cases.
Checkov's IAM checks CKV_AWS_286/289/290/355 all hand the policy to Cloudsplaining's PolicyDocument:
  286 privilege escalation  -> PolicyDocument.allows_privilege_escalation
  289 permissions mgmt      -> PolicyDocument.permissions_management_without_constraints
  290 write access          -> PolicyDocument.write_actions_without_constraints
  355 "*" resource          -> PolicyDocument.all_allowed_unrestricted_actions
"""
import json
import os
import re
import subprocess
from importlib.metadata import version
from pathlib import Path

from cloudsplaining.scan.policy_document import PolicyDocument

ROOT = Path(__file__).resolve().parent.parent
CASE = "ivuln-privesc15-lambda"
CHECKOV = str(Path.home() / ".local/bin/checkov")
CHECKS = ["CKV_AWS_286", "CKV_AWS_289", "CKV_AWS_290", "CKV_AWS_355"]


def plan_policies(op):
    plan = json.loads((ROOT / "results" / "plans" / f"{CASE}__{op}.json").read_text())
    out = {}

    def walk(m):
        for r in m.get("resources", []):
            if r["type"] == "aws_iam_policy":
                out[r["address"].split(".")[-1]] = json.loads(r["values"]["policy"])
        for c in m.get("child_modules", []):
            walk(c)

    walk(plan["planned_values"]["root_module"])
    return out


def analyse(doc):
    pd = PolicyDocument(doc)
    return {
        "286": [e["type"] for e in pd.allows_privilege_escalation],
        "289": sorted(pd.permissions_management_without_constraints),
        "290": sorted(pd.write_actions_without_constraints),
        "355": sorted(pd.all_allowed_unrestricted_actions),
    }


def checkov_source(op):
    """Run Checkov on the source folder with debug logging; report passed/failed and any analysis error."""
    env = dict(os.environ, LOG_LEVEL="DEBUG")
    folder = ROOT / "base_cases" / CASE if op == "base" else ROOT / "variants" / CASE / op
    p = subprocess.run([CHECKOV, "-d", str(folder), "--framework", "terraform", "-o", "json",
                        "--skip-download", "--check", ",".join(CHECKS)], capture_output=True, text=True, env=env)
    d = json.loads(p.stdout, strict=False)
    d = d if isinstance(d, list) else [d]
    res = {k: [] for k in ("passed", "failed")}
    for b in d:
        for k in res:
            res[k] += [c["check_id"] for c in b.get("results", {}).get(f"{k}_checks", [])]
    m = re.search(r"could not run cloudsplaining analysis on policy .*?'policy': \[(.{0,120})", p.stderr)
    return sorted(res["passed"]), sorted(res["failed"]), (m.group(1) if m else None)


def main():
    print(f"checkov {version('checkov')}, cloudsplaining {version('cloudsplaining')}, policy_sentry {version('policy_sentry')}")
    print(f"case {CASE}\n")

    print("== 1. Source mode: what Checkov reports per rewrite (no --quiet, so passes are shown)")
    print("   A check that throws inside Cloudsplaining returns UNKNOWN, which is in neither list.")
    for op in ["base", "A3", "A6", "B3", "C1", "C4", "C6"]:
        passed, failed, err = checkov_source(op)
        line = f"   {op:4s} failed={failed} passed={passed}"
        if err:
            line += f"\n        analysis error; policy value Checkov had: [{err}..."
        print(line)

    print("\n== 2. Plan-resolved policies run through Cloudsplaining (what Checkov's checks compute)")
    for op in ["base", "B3", "C1", "C4", "C6"]:
        for name, doc in plan_policies(op).items():
            st = PolicyDocument(doc).statements[0]
            print(f"   {op:4s} {name[-24:]:24s} Resource=\"*\":{st.has_resource_wildcard!s:5s} "
                  f"has_condition:{st.has_condition!s:5s} restrictable={sorted(st.restrictable_actions)}")
            print(f"        -> {analyse(doc)}")

    print("\n== 3. Why C1 (upper-case service prefix) drops 289/290/355 but keeps 286")
    from cloudsplaining.shared.utils import remove_wildcard_only_actions
    print("   remove_wildcard_only_actions(['iam:PassRole']) =", remove_wildcard_only_actions(["iam:PassRole"]))
    print("   remove_wildcard_only_actions(['IAM:PassRole']) =", remove_wildcard_only_actions(["IAM:PassRole"]))
    print("   The service-prefix lookup is case-sensitive, so 'IAM:...' is not treated as restrictable. It lands in")
    print("   'unrestrictable_actions' instead. 286 lower-cases and checks both lists, so it still fires; 289, 290,")
    print("   and 355 only look at restrictable actions, so they go quiet. AWS treats action names case-insensitively.")


if __name__ == "__main__":
    main()
