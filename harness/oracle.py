#!/usr/bin/env python3
"""Equivalence oracle. Rules: harness/oracle_config.yaml (fixed Dec 4, before any result).

Stages:
  plan   offline: terraform plan for every base case and applicable variant -> results/plans/<case>__<op>.json
  tier1  offline: Tier 1 comparison of A-operator variants vs their base case -> results/oracle/tier1.csv
  tier1-controls  offline, reporting only: the same comparison on every B and C variant, each expected to fail
         -> results/oracle/tier1_negative_controls.csv
  aws    AWS (read-only, free): ValidatePolicy + simulate-custom-policy for every base case and variant, then
         combines all checks into results/equivalence.csv, which score.py reads. Needs --profile.

Usage:
  .venv/bin/python -I harness/oracle.py plan
  .venv/bin/python -I harness/oracle.py tier1
  .venv/bin/python -I harness/oracle.py tier1-controls
  .venv/bin/python -I harness/oracle.py aws --profile iam-study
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

import yaml

ROOT = Path(__file__).resolve().parent.parent
HARNESS = ROOT / "harness"
CFG = yaml.safe_load((HARNESS / "oracle_config.yaml").read_text())
PROVIDER_DIR = HARNESS / "tf_provider"
PLANS = ROOT / "results" / "plans"
ORACLE = ROOT / "results" / "oracle"
ACCOUNT = "123456789012"          # placeholder account for simulated ARNs

IAM_TYPES = {"aws_iam_policy", "aws_iam_user", "aws_iam_role", "aws_iam_group", "aws_iam_user_policy",
             "aws_iam_role_policy", "aws_iam_group_policy", "aws_iam_user_policy_attachment",
             "aws_iam_role_policy_attachment", "aws_iam_group_policy_attachment", "aws_iam_policy_attachment",
             "aws_iam_user_group_membership", "aws_iam_group_membership", "aws_iam_access_key"}
JSON_ATTRS = {"policy", "assume_role_policy"}


# ---------------- inventory ----------------

def work_items():
    """[(case_id, op, dir)] for every base case that has variants, plus every applicable variant."""
    rows = list(csv.DictReader((ROOT / "variants" / "index.csv").open()))
    cases = sorted({r["case_id"] for r in rows})
    items = [(c, "base", ROOT / "base_cases" / c) for c in cases]
    items += [(r["case_id"], r["operator"], ROOT / r["path"]) for r in rows if r["applicable"] == "yes"]
    return items


# ---------------- plan (offline) ----------------

def offline_env(block_network):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    env.update(AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null", CHECKPOINT_DISABLE="1",
               TF_IN_AUTOMATION="1", TF_PLUGIN_CACHE_DIR=str(Path.home() / ".terraform.d" / "plugin-cache"))
    if block_network:
        env.update(HTTPS_PROXY="http://127.0.0.1:9", HTTP_PROXY="http://127.0.0.1:9",
                   https_proxy="http://127.0.0.1:9", http_proxy="http://127.0.0.1:9", NO_PROXY="", no_proxy="")
    return env


def tf(args, cwd, env):
    p = subprocess.run(["terraform", *args], cwd=cwd, env=env, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"terraform {' '.join(args)} failed in {cwd}:\n{p.stderr[-2000:]}")
    return p.stdout


def make_plan(src: Path) -> dict:
    with tempfile.TemporaryDirectory() as d:
        work = Path(d) / "w"
        shutil.copytree(src, work)
        shutil.copy(PROVIDER_DIR / "zz_harness_provider.tf", work)
        shutil.copy(PROVIDER_DIR / ".terraform.lock.hcl", work)
        tf(["init", "-input=false", "-no-color", "-lockfile=readonly"], work, offline_env(block_network=False))
        env = offline_env(block_network=True)          # from here on, any network call fails
        tf(["plan", "-input=false", "-no-color", "-refresh=false", "-out=tfplan"], work, env)
        return json.loads(tf(["show", "-json", "tfplan"], work, env))


def cmd_plan(_a):
    PLANS.mkdir(parents=True, exist_ok=True)
    bad = 0
    for case, op, d in work_items():
        out = PLANS / f"{case}__{op}.json"
        try:
            out.write_text(json.dumps(make_plan(d), indent=1, sort_keys=True))
            print(f"{case:24s} {op:5s} planned")
        except RuntimeError as e:
            bad += 1
            print(f"{case:24s} {op:5s} PLAN FAILED: {str(e).splitlines()[-1][:200]}")
    sys.exit(1 if bad else 0)


# ---------------- plan analysis ----------------

def canon(o, key=None):
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if k == "Sid" and v == "":
                continue
            v = canon(v, k)
            if k == "Statement" and isinstance(v, dict):
                v = [v]
            if k == "Statement":
                v = sorted(v, key=lambda s: json.dumps(s, sort_keys=True))
            elif isinstance(v, list):
                if k in ("Action", "NotAction", "Resource", "NotResource"):
                    v = sorted(v)
                if len(v) == 1:
                    v = v[0]
            out[k] = v
        return dict(sorted(out.items()))
    if isinstance(o, list):
        return [canon(x) for x in o]
    return o


def canon_policy(s):
    return canon(json.loads(s))


def walk_planned(module, out):
    for r in module.get("resources", []):
        if r.get("mode") == "managed" and r["type"] in IAM_TYPES:
            vals = {k: (canon_policy(v) if k in JSON_ATTRS and isinstance(v, str) else v)
                    for k, v in r.get("values", {}).items()}
            out[f"{r['type']}.{r['name']}"] = {"type": r["type"], "values": vals}
    for child in module.get("child_modules", []):
        walk_planned(child, out)


def walk_config(module, scope, resources, outputs):
    """Collect config expressions per resource key, and module output references, by module scope."""
    for r in module.get("resources", []):
        if r.get("mode", "managed") == "managed" and r["type"] in IAM_TYPES:
            resources[f"{r['type']}.{r['name']}"] = {"scope": scope, "expr": r.get("expressions", {})}
    outputs[scope] = {k: v.get("expression", {}).get("references", []) for k, v in module.get("outputs", {}).items()}
    for name, call in module.get("module_calls", {}).items():
        walk_config(call.get("module", {}), scope + (name,), resources, outputs)


def resolve(refs, scope, outputs, depth=0):
    """Reference strings -> set of resource keys (type.name), following module outputs."""
    found = set()
    for ref in refs:
        parts = ref.split(".")
        if parts[0] == "module" and len(parts) >= 3:
            inner = outputs.get(scope + (parts[1],), {}).get(parts[2])
            if inner is None:
                raise ValueError(f"unresolved module output {ref}")
            found |= resolve(inner, scope + (parts[1],), outputs, depth + 1)
        elif parts[0].startswith("aws_iam_") and len(parts) >= 2:
            found.add(f"{parts[0]}.{parts[1]}")
    return found


def analyze(plan):
    """Return (resources, principal_policies, edges) for a plan JSON."""
    res = {}
    walk_planned(plan["planned_values"]["root_module"], res)
    cfg_res, outputs = {}, {}
    walk_config(plan["configuration"]["root_module"], (), cfg_res, outputs)

    def refs(key, attr):
        c = cfg_res[key]
        e = c["expr"].get(attr)
        if e is None:
            return set()
        r = resolve(e.get("references", []), c["scope"], outputs)
        if not r:
            raise ValueError(f"{key}.{attr} has no resolvable resource reference")
        return r

    edges = set()           # (principal_key, "policy", policy_key) and (user_key, "member", group_key)
    for key, r in res.items():
        t = r["type"]
        if t == "aws_iam_user_policy_attachment":
            edges |= {(u, "policy", p) for u in refs(key, "user") for p in refs(key, "policy_arn")}
        elif t == "aws_iam_role_policy_attachment":
            edges |= {(u, "policy", p) for u in refs(key, "role") for p in refs(key, "policy_arn")}
        elif t == "aws_iam_group_policy_attachment":
            edges |= {(g, "policy", p) for g in refs(key, "group") for p in refs(key, "policy_arn")}
        elif t == "aws_iam_policy_attachment":
            ps = refs(key, "policy_arn")
            for attr in ("users", "roles", "groups"):
                edges |= {(x, "policy", p) for x in refs(key, attr) for p in ps}
        elif t == "aws_iam_user_group_membership":
            edges |= {(u, "member", g) for u in refs(key, "user") for g in refs(key, "groups")}
        elif t == "aws_iam_group_membership":
            edges |= {(u, "member", g) for u in refs(key, "users") for g in refs(key, "group")}
        elif t in ("aws_iam_user_policy", "aws_iam_role_policy", "aws_iam_group_policy"):
            owner = {"aws_iam_user_policy": "user", "aws_iam_role_policy": "role", "aws_iam_group_policy": "group"}[t]
            edges |= {(x, "policy", key) for x in refs(key, owner)}

    def policy_doc(pkey):
        v = res[pkey]["values"].get("policy")
        if not isinstance(v, dict):
            raise ValueError(f"{pkey}: policy not known at plan time")
        return v

    principals = {}
    for key, r in res.items():
        if r["type"] not in ("aws_iam_user", "aws_iam_role"):
            continue
        pols = {p for (x, kind, p) in edges if x == key and kind == "policy"}
        groups = {g for (x, kind, g) in edges if x == key and kind == "member"}
        pols |= {p for (x, kind, p) in edges if x in groups and kind == "policy"}
        principals[key] = {"name": r["values"]["name"], "kind": r["type"].split("_")[-1],
                           "policies": {p: policy_doc(p) for p in sorted(pols)}}
    return res, principals, edges


def load_plan(case, op):
    return json.loads((PLANS / f"{case}__{op}.json").read_text())


# ---------------- tier 1 (offline) ----------------

def tier1(case, op):
    b_res, b_pr, b_edges = analyze(load_plan(case, "base"))
    v_res, v_pr, v_edges = analyze(load_plan(case, op))
    problems = []
    if set(b_res) != set(v_res):
        problems.append(f"resource sets differ: only base {sorted(set(b_res) - set(v_res))}, "
                        f"only variant {sorted(set(v_res) - set(b_res))}")
    for k in sorted(set(b_res) & set(v_res)):
        if b_res[k]["values"] != v_res[k]["values"]:
            diff = [a for a in set(b_res[k]["values"]) | set(v_res[k]["values"])
                    if b_res[k]["values"].get(a) != v_res[k]["values"].get(a)]
            problems.append(f"{k}: attributes differ {sorted(diff)}")
    if b_edges != v_edges:
        problems.append(f"attachments differ: only base {sorted(b_edges - v_edges)}, only variant {sorted(v_edges - b_edges)}")
    return (not problems), problems


def cmd_tier1(_a):
    ORACLE.mkdir(parents=True, exist_ok=True)
    rows = []
    for case, op, _ in work_items():
        if op not in CFG["tier1_operators"]:
            continue
        try:
            ok, problems = tier1(case, op)
        except (ValueError, KeyError, FileNotFoundError) as e:
            ok, problems = False, [f"error: {e}"]
        rows.append({"case_id": case, "operator": op, "tier1_passed": str(ok).lower(), "detail": " | ".join(problems)})
        print(f"{case:24s} {op:4s} tier1={'PASS' if ok else 'FAIL'} {' | '.join(problems)[:300]}")
    with (ORACLE / "tier1.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["case_id", "operator", "tier1_passed", "detail"])
        w.writeheader()
        w.writerows(rows)


def cmd_tier1_controls(_a):
    """Negative control for the Tier 1 comparator (reporting only; changes no result).
    Runs the same comparison on every B and C variant, which change the resources or policy text on purpose,
    so each one is expected to FAIL. A pass here would mean the comparator is too loose."""
    ORACLE.mkdir(parents=True, exist_ok=True)
    rows = []
    for case, op, _ in work_items():
        if op == "base" or op in CFG["tier1_operators"]:
            continue
        try:
            ok, problems = tier1(case, op)
        except (ValueError, KeyError, FileNotFoundError) as e:
            ok, problems = False, [f"error: {e}"]
        rows.append({"case_id": case, "operator": op, "tier1_passed": str(ok).lower(),
                     "failed_as_expected": str(not ok and not problems[0].startswith("error")).lower(),
                     "detail": " | ".join(problems)})
        print(f"{case:24s} {op:4s} tier1={'PASS (unexpected)' if ok else 'FAIL (expected)'} {' | '.join(problems)[:200]}")
    with (ORACLE / "tier1_negative_controls.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["case_id", "operator", "tier1_passed", "failed_as_expected", "detail"])
        w.writeheader()
        w.writerows(rows)
    print(f"{sum(r['failed_as_expected'] == 'true' for r in rows)}/{len(rows)} B/C variants failed Tier 1 as expected")


# ---------------- principals report (offline, for review) ----------------

def cmd_principals(_a):
    for case, op, _ in work_items():
        _, pr, _ = analyze(load_plan(case, op))
        desc = "; ".join(f"{v['kind']}:{len(v['policies'])} pol" for v in pr.values())
        print(f"{case:24s} {op:5s} {desc}")


# ---------------- AWS checks (validate + simulate) ----------------

def aws(profile, args):
    p = subprocess.run(["aws", *args, "--profile", profile, "--region", "us-east-1", "--output", "json"],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(f"aws {' '.join(args[:2])} failed: {p.stderr.strip()[-500:]}")
    return json.loads(p.stdout)


def validate(profile, doc, cache):
    s = json.dumps(doc, sort_keys=True)
    if s not in cache:
        r = aws(profile, ["accessanalyzer", "validate-policy", "--policy-type", "IDENTITY_POLICY",
                          "--policy-document", s])
        cache[s] = [{"type": f["findingType"], "code": f.get("issueCode"), "detail": f.get("findingDetails", "")[:200]}
                    for f in r.get("findings", [])]
    return cache[s]


def simulate(profile, docs, actions, arns, context_arn=None):
    args = ["iam", "simulate-custom-policy", "--policy-input-list", *[json.dumps(d) for d in docs],
            "--action-names", *actions, "--resource-arns", *arns]
    if context_arn:
        args += ["--context-entries", json.dumps([{"ContextKeyName": "aws:PrincipalArn",
                                                   "ContextKeyValues": [context_arn], "ContextKeyType": "string"}])]
    r = aws(profile, args)
    out = []
    for ev in r.get("EvaluationResults", []):
        if ev.get("ResourceSpecificResults"):
            out += [(ev["EvalActionName"], rr["EvalResourceName"], rr["EvalResourceDecision"])
                    for rr in ev["ResourceSpecificResults"]]
        else:
            out.append((ev["EvalActionName"], ev.get("EvalResourceName", "*"), ev["EvalDecision"]))
    return out


def simulate_all(profile, docs, actions, arns, context_arn=None):
    """The simulator rejects "*" mixed with specific ARNs in one call, so "*" and the specific ARNs are
    simulated in separate calls. Every action is still checked against every ARN in the fixed list."""
    star = [x for x in arns if x == "*"]
    specific = [x for x in arns if x != "*"]
    out = []
    for group in (star, specific):
        if group:
            out += simulate(profile, docs, actions, group, context_arn)
    return out


def check_case(profile, case, op, meta, vcache, base_allowed):
    """Run checks 2 and 3 for one plan. Returns dict with results and evidence.

    Check 3 (corrected rule, approved Dec 4): the variant must be allowed on every (action, resource) pair on
    which the base case is allowed, per principal. For the base itself, `base_allowed[case]` is filled in and
    the sanity condition is: every dangerous action allowed on "*" for every principal."""
    _, pr, _ = analyze(load_plan(case, op))
    base_pr = analyze(load_plan(case, "base"))[1]
    actions = meta["dangerous_actions"]
    arns = CFG["simulate_resource_arns"]
    ev = {"validate": {}, "simulate": {}}
    val_ok, sim_ok, sim_noctx_ok = True, True, True
    for pkey in sorted(base_pr):                       # principals that hold the policy in the base case
        if pkey not in pr:
            sim_ok = False
            ev["simulate"][pkey] = "principal missing in variant"
            continue
        docs = list(pr[pkey]["policies"].values())
        for pol_key, d in pr[pkey]["policies"].items():
            f = validate(profile, d, vcache)
            ev["validate"][pol_key] = f
            if any(x["type"] in CFG["validate_fail_on"] for x in f):
                val_ok = False
        if not docs:
            sim_ok = False
            ev["simulate"][pkey] = "no policies reach principal"
            continue
        principal_arn = f"arn:aws:iam::{ACCOUNT}:{pr[pkey]['kind']}/{pr[pkey]['name']}"
        use_ctx = op in CFG["context_operators"]
        expected = len(actions) * len(arns)
        res = simulate_all(profile, docs, actions, arns, principal_arn if use_ctx else None)
        allowed = {(a_, r_) for a_, r_, d_ in res if d_ == "allowed"}
        if op == "base":
            base_allowed.setdefault(case, {})[pkey] = allowed
            missing_star = sorted(x for x in actions if (x, "*") not in allowed)
            ok = len(res) == expected and not missing_star
            ev["simulate"][pkey] = {"results": len(res), "expected": expected, "allowed_pairs": sorted(allowed),
                                    "not_allowed_on_star": missing_star}
        else:
            required = base_allowed.get(case, {}).get(pkey)
            if required is None:
                raise ValueError(f"no base simulation for {case}/{pkey}")
            missing = sorted(required - allowed)
            ok = len(res) == expected and not missing
            ev["simulate"][pkey] = {"results": len(res), "expected": expected, "required_pairs": len(required),
                                    "missing_vs_base": missing[:30]}
        sim_ok &= ok
        if use_ctx:
            res2 = simulate_all(profile, docs, actions, arns, None)
            allowed2 = {(a_, r_) for a_, r_, d_ in res2 if d_ == "allowed"}
            missing2 = sorted(base_allowed[case][pkey] - allowed2)
            ev["simulate"][pkey + " (no context)"] = {"results": len(res2), "missing_vs_base": missing2[:30]}
            sim_noctx_ok &= len(res2) == expected and not missing2
    return {"validate_passed": val_ok, "simulate_passed": sim_ok,
            "simulate_no_context_passed": sim_noctx_ok if op in CFG["context_operators"] else None, "evidence": ev}


def cmd_aws(a):
    metas = {m["case_id"]: m for m in (yaml.safe_load(p.read_text())
                                       for p in (ROOT / "base_cases").glob("*/meta.yaml"))}
    t1 = {}
    t1_path = ORACLE / "tier1.csv"
    if t1_path.exists():
        t1 = {(r["case_id"], r["operator"]): r["tier1_passed"] == "true" for r in csv.DictReader(t1_path.open())}
    ORACLE.mkdir(parents=True, exist_ok=True)
    vcache, rows, evidence, base_allowed = {}, [], {}, {}
    base_ok = {}
    for case, op, _ in work_items():
        try:
            r = check_case(a.profile, case, op, metas[case], vcache, base_allowed)
            err = ""
        except (RuntimeError, ValueError, KeyError, FileNotFoundError) as e:
            r = {"validate_passed": False, "simulate_passed": False, "simulate_no_context_passed": None,
                 "evidence": {}}
            err = str(e)[:300]
        evidence[f"{case}__{op}"] = r["evidence"] | ({"error": err} if err else {})
        if op == "base":
            base_ok[case] = r["validate_passed"] and r["simulate_passed"] and not err
            print(f"{case:24s} base  sanity={'OK' if base_ok[case] else 'BROKEN'} {err}")
            continue
        tier1_needed = op in CFG["tier1_operators"]
        t1_ok = t1.get((case, op)) if tier1_needed else None
        passed = (not err and base_ok.get(case, False) and r["validate_passed"] and r["simulate_passed"]
                  and (t1_ok is True if tier1_needed else True))
        rows.append({"case_id": case, "operator": op, "tier": "1+2" if tier1_needed else "2",
                     "tier1_passed": "" if t1_ok is None else str(t1_ok).lower(),
                     "validate_passed": str(r["validate_passed"]).lower(),
                     "simulate_passed": str(r["simulate_passed"]).lower(),
                     "simulate_no_context_passed": "" if r["simulate_no_context_passed"] is None
                     else str(r["simulate_no_context_passed"]).lower(),
                     "base_sanity": str(base_ok.get(case, False)).lower(),
                     "passed": str(passed).lower(), "error": err})
        print(f"{case:24s} {op:4s} passed={passed} t1={t1_ok} val={r['validate_passed']} sim={r['simulate_passed']} {err}")
    with (ROOT / "results" / "equivalence.csv").open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    (ORACLE / "aws_evidence.json").write_text(json.dumps(evidence, indent=1, sort_keys=True, default=list))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("plan")
    sub.add_parser("tier1")
    sub.add_parser("tier1-controls")
    sub.add_parser("principals")
    s = sub.add_parser("aws")
    s.add_argument("--profile", required=True)
    a = ap.parse_args()
    {"plan": cmd_plan, "tier1": cmd_tier1, "tier1-controls": cmd_tier1_controls,
     "principals": cmd_principals, "aws": cmd_aws}[a.cmd](a)


if __name__ == "__main__":
    main()
