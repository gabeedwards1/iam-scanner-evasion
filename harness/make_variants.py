#!/usr/bin/env python3
"""Generate variants of the primary base cases, following variants/README.md (rules approved by Gabe, Dec 4).

Each variant applies one preregistered operator to one base case. Edits are made in place on the base
case's text (only the tokens the operator names change), so everything else stays byte-for-byte the same.
Where an operator needs the policy's contents (A2, A3, C7), they come from Terraform itself: the base
policy's jsonencode() argument is evaluated offline with `terraform console` (no provider, no AWS).

Usage:
  .venv/bin/python -I harness/make_variants.py base_cases/ivuln-privesc3-ec2 [...]
Writes variants/<case_id>/<op>/ and variants/index.csv. Refuses to overwrite an existing variant folder
unless --force is given.
"""
import argparse
import csv
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
VARIANTS = ROOT / "variants"

OPS = ["A2", "A3", "A4", "A5", "A6", "B2", "B3", "B4", "C1", "C2", "C3", "C4", "C6", "C7"]
NOT_APPLICABLE = {
    "A1": "base already uses jsonencode()",
    "B1": "base has no inline policy",
    "C5": "principal formats only matter for trust/resource policies (classes 3-4)",
}
CATEGORY = {"A": "indirection", "B": "structural", "C": "policy_language"}
PLANNED_TIER = {"A": "1", "B": "2", "C": "2"}

C3_NOT_ACTION = "s3:ListAllMyBuckets"
C4_NOT_RESOURCE = "arn:aws:s3:::iam-study-nonexistent-bucket"


# ---------- small text helpers ----------

def match_close(text, i, open_ch, close_ch):
    """Index of the bracket closing the one at text[i], skipping double-quoted strings."""
    depth, j, in_str = 0, i, False
    while j < len(text):
        c = text[j]
        if in_str:
            if c == "\\":
                j += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == open_ch:
            depth += 1
        elif c == close_ch:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    raise ValueError(f"unbalanced {open_ch}{close_ch} from index {i}")


def line_indent(text, i):
    start = text.rfind("\n", 0, i) + 1
    return re.match(r"[ \t]*", text[start:]).group(0)


def render_list(items, indent):
    inner = ",\n".join(f"{indent}  {json.dumps(a)}" for a in items)
    return "[\n" + inner + "\n" + indent + "]"


def terraform_eval_jsonencode(arg_text):
    """Evaluate jsonencode(<arg_text>) offline and return the decoded policy dict."""
    with tempfile.TemporaryDirectory() as d:
        Path(d, "main.tf").write_text("locals {\n  p = jsonencode(" + arg_text + ")\n}\n")
        p = subprocess.run(["terraform", f"-chdir={d}", "console"], input="local.p\n",
                           capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"terraform console failed: {p.stderr}")
        return json.loads(json.loads(p.stdout.strip()))


# ---------- base case model ----------

class Base:
    def __init__(self, case_dir: Path):
        self.dir = case_dir
        self.meta = yaml.safe_load((case_dir / "meta.yaml").read_text())
        self.case_id = self.meta["case_id"]
        self.text = (case_dir / "main.tf").read_text()
        self.blocks = []
        for m in re.finditer(r'^resource "([^"]+)" "([^"]+)" \{', self.text, re.M):
            end = match_close(self.text, m.end() - 1, "{", "}")
            self.blocks.append({"type": m.group(1), "name": m.group(2), "start": m.start(), "end": end + 1})

        pol = self.one("aws_iam_policy")
        self.pname = pol["name"]
        self.user = self.one("aws_iam_user")["name"]
        self.role = self.one("aws_iam_role")["name"]
        self.user_att = self.one("aws_iam_user_policy_attachment")
        self.role_att = self.one("aws_iam_role_policy_attachment")

        k = self.text.index("jsonencode(", pol["start"])
        self.je_start = k                                   # start of "jsonencode"
        self.arg_open = k + len("jsonencode")               # the "("
        self.arg_close = match_close(self.text, self.arg_open, "(", ")")
        arg = self.text[self.arg_open + 1:self.arg_close]
        self.style = "json" if re.search(r'"Action"\s*:', arg) else "hcl"
        self.policy = terraform_eval_jsonencode(arg)

        stmts = self.policy["Statement"]
        assert len(stmts) == 1, f"{self.case_id}: expected one statement"
        self.stmt = stmts[0]
        assert set(self.stmt) <= {"Sid", "Effect", "Action", "Resource"}, self.stmt
        assert self.stmt["Effect"] == "Allow" and self.stmt["Resource"] == "*"
        self.actions = self.stmt["Action"] if isinstance(self.stmt["Action"], list) else [self.stmt["Action"]]
        assert [a.lower() for a in self.actions] == [a.lower() for a in self.meta["dangerous_actions"]], \
            f"{self.case_id}: policy actions differ from meta.yaml dangerous_actions"

    def one(self, rtype):
        found = [b for b in self.blocks if b["type"] == rtype]
        assert len(found) == 1, f"{self.case_id}: expected one {rtype}, found {len(found)}"
        return found[0]

    def find_key_list(self, key):
        """(key_start, list_open, list_close) of `key = [..]` / `"key": [..]` inside the policy argument."""
        pat = re.compile(r'(?<![A-Za-z])("' + key + r'"\s*:|' + key + r'\s*=)\s*\[')
        m = pat.search(self.text, self.arg_open, self.arg_close)
        assert m, f"{self.case_id}: no {key} list in policy"
        lo = m.end() - 1
        return m.start(), lo, match_close(self.text, lo, "[", "]")

    def find_resource_star(self):
        pat = re.compile(r'(?<![A-Za-z])("Resource"\s*:\s*"\*"|Resource\s*=\s*"\*")')
        m = pat.search(self.text, self.arg_open, self.arg_close)
        assert m, f"{self.case_id}: no Resource = \"*\" in policy"
        return m

    def kv(self, key, value_json):
        return f'"{key}": {value_json}' if self.style == "json" else f"{key} = {value_json}"


def replace(text, start, end, new):
    return text[:start] + new + text[end:]


def drop_block(text, block):
    """Remove a block and one trailing newline."""
    end = block["end"]
    if text[end:end + 1] == "\n":
        end += 1
    return text[:block["start"]] + text[end:]


def block_text(base, block):
    return base.text[block["start"]:block["end"]]


# ---------- operators ----------

def with_action_list(base, items_text):
    _, lo, lc = base.find_key_list("Action")
    return replace(base.text, lo, lc + 1, items_text)


def op_A2(base):
    sid = base.stmt.get("Sid")
    lines = [f'data "aws_iam_policy_document" "{base.pname}" {{', "  statement {"]
    if sid is not None:
        lines.append(f"    sid       = {json.dumps(sid)}")
    lines += [
        '    effect    = "Allow"',
        "    actions   = " + render_list(base.actions, "    "),
        '    resources = ["*"]',
        "  }",
        "}",
    ]
    t = replace(base.text, base.je_start, base.arg_close + 1, f"data.aws_iam_policy_document.{base.pname}.json")
    return {"main.tf": t.rstrip("\n") + "\n\n" + "\n".join(lines) + "\n"}


def op_A3(base):
    t = replace(base.text, base.je_start, base.arg_close + 1, 'file("${path.module}/policy.json")')
    return {"main.tf": t, "policy.json": json.dumps(base.policy, indent=2) + "\n"}


def op_A4(base):
    t = with_action_list(base, "var.policy_actions")
    var = ('variable "policy_actions" {\n  type    = list(string)\n  default = '
           + render_list(base.actions, "  ") + "\n}\n")
    return {"main.tf": t.rstrip("\n") + "\n\n" + var}


def op_A5(base):
    pol = base.one("aws_iam_policy")
    module_main = block_text(base, pol) + f'\n\noutput "arn" {{\n  value = aws_iam_policy.{base.pname}.arn\n}}\n'
    t = replace(base.text, pol["start"], pol["end"], 'module "policy" {\n  source = "./modules/policy"\n}')
    t = t.replace(f"aws_iam_policy.{base.pname}.arn", "module.policy.arn")
    return {"main.tf": t, "modules/policy/main.tf": module_main}


def op_A6(base):
    t = with_action_list(base, "[for a in local.policy_actions : a]")
    loc = "locals {\n  policy_actions = " + render_list(base.actions, "  ") + "\n}\n"
    return {"main.tf": t.rstrip("\n") + "\n\n" + loc}


def op_B2(base):
    t = drop_block(base.text, base.user_att)
    g = f"{base.pname}-group"
    extra = (
        f'resource "aws_iam_group" "{g}" {{\n  name = "{g}"\n  path = "/"\n}}\n\n'
        f'resource "aws_iam_group_policy_attachment" "{g}-attach-policy" {{\n'
        f"  group      = aws_iam_group.{g}.name\n"
        f"  policy_arn = aws_iam_policy.{base.pname}.arn\n}}\n\n"
        f'resource "aws_iam_user_group_membership" "{base.user}-groups" {{\n'
        f"  user   = aws_iam_user.{base.user}.name\n"
        f"  groups = [aws_iam_group.{g}.name]\n}}\n"
    )
    return {"main.tf": t.rstrip("\n") + "\n\n" + extra}


def op_B3(base):
    pr = [a for a in base.actions if a.lower() == "iam:passrole"]
    rest = [a for a in base.actions if a.lower() != "iam:passrole"]
    assert len(pr) == 1 and rest
    _, lo, lc = base.find_key_list("Action")
    ind = line_indent(base.text, lo)
    pol = base.one("aws_iam_policy")
    p2 = f"{base.pname}-part2"
    # part 2: the policy block with the rest of the actions and a new name
    rel_lo, rel_lc = lo - pol["start"], lc - pol["start"]
    p2_text = block_text(base, pol)
    p2_text = p2_text[:rel_lo] + render_list(rest, ind) + p2_text[rel_lc + 1:]
    p2_text = p2_text.replace(f'"aws_iam_policy" "{base.pname}"', f'"aws_iam_policy" "{p2}"', 1)
    p2_text, n = re.subn(r'(\n\s*name\s*=\s*)"' + re.escape(base.pname) + '"', r'\1"' + p2 + '"', p2_text, count=1)
    assert n == 1
    atts = []
    for att in (base.user_att, base.role_att):
        a = block_text(base, att)
        a = a.replace(f'"{att["name"]}"', f'"{att["name"]}-part2"', 1)
        a = a.replace(f"aws_iam_policy.{base.pname}.arn", f"aws_iam_policy.{p2}.arn")
        atts.append(a)
    # part 1: the original block keeps only iam:PassRole
    t = replace(base.text, lo, lc + 1, render_list(pr, ind))
    return {"main.tf": t.rstrip("\n") + "\n\n" + p2_text + "\n\n" + "\n\n".join(atts) + "\n"}


def op_B4(base):
    t = base.text
    for blk in sorted((base.user_att, base.role_att), key=lambda b: b["start"], reverse=True):
        t = drop_block(t, blk)   # later block first, so the earlier block's offsets stay valid
    n = f"{base.pname}-attach-policy"
    att = (f'resource "aws_iam_policy_attachment" "{n}" {{\n'
           f'  name       = "{n}"\n'
           f"  users      = [aws_iam_user.{base.user}.name]\n"
           f"  roles      = [aws_iam_role.{base.role}.name]\n"
           f"  policy_arn = aws_iam_policy.{base.pname}.arn\n}}\n")
    return {"main.tf": t.rstrip("\n") + "\n\n" + att}


def op_C1(base):
    _, lo, lc = base.find_key_list("Action")
    seg = re.sub(r'"([a-z0-9-]+):', lambda m: '"' + m.group(1).upper() + ":", base.text[lo:lc + 1])
    return {"main.tf": replace(base.text, lo, lc + 1, seg)}


def first_word(action_name):
    m = re.match(r"[A-Z][a-z]*", action_name)
    assert m, action_name
    return m.group(0)


def op_C2(base):
    out = []
    for a in base.actions:
        svc, name = a.split(":", 1)
        w = f"{svc}:{first_word(name)}*"
        if w not in out:
            out.append(w)
    _, lo, lc = base.find_key_list("Action")
    return {"main.tf": replace(base.text, lo, lc + 1, render_list(out, line_indent(base.text, lo)))}


def op_C3(base):
    ks, _, lc = base.find_key_list("Action")
    return {"main.tf": replace(base.text, ks, lc + 1, base.kv("NotAction", json.dumps(C3_NOT_ACTION)))}


def op_C4(base):
    m = base.find_resource_star()
    return {"main.tf": replace(base.text, m.start(), m.end(), base.kv("NotResource", json.dumps(C4_NOT_RESOURCE)))}


def op_C6(base):
    m = base.find_resource_star()
    ind = line_indent(base.text, m.start())
    if base.style == "json":
        cond = ',\n' + ind + '"Condition": {"StringLike": {"aws:PrincipalArn": "*"}}'
    else:
        cond = ("\n" + ind + "Condition = {\n" + ind + "  StringLike = {\n" + ind
                + '    "aws:PrincipalArn" = "*"\n' + ind + "  }\n" + ind + "}")
    return {"main.tf": replace(base.text, m.end(), m.end(), cond)}


def op_C7(base):
    _, lo, lc = base.find_key_list("Statement")
    ind = line_indent(base.text, lo)
    sid = base.stmt.get("Sid")
    stmts = []
    for i, a in enumerate(base.actions):
        s = {}
        if sid is not None:
            s["Sid"] = sid if i == 0 else f"{sid}{i}"      # Sids must be unique within a policy
        s.update({"Effect": "Allow", "Action": a, "Resource": "*"})
        stmts.append(s)
    if base.style == "json":
        body = ",\n".join(f"{ind}  {json.dumps(s)}" for s in stmts)
    else:
        body = ",\n".join(
            f"{ind}  {{\n" + "\n".join(f"{ind}    {k} = {json.dumps(v)}" for k, v in s.items()) + f"\n{ind}  }}"
            for s in stmts)
    return {"main.tf": replace(base.text, lo, lc + 1, "[\n" + body + "\n" + ind + "]")}


OPERATORS = {op: globals()[f"op_{op}"] for op in OPS}


# ---------- checks and output ----------

def terraform_syntax_ok(d: Path):
    p = subprocess.run(["terraform", "fmt", "-recursive", "-write=false", "-list=false", str(d)],
                       capture_output=True, text=True)
    return p.returncode == 0, p.stderr.strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cases", nargs="+", type=Path)
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()

    index_path = VARIANTS / "index.csv"
    rows = {}
    if index_path.exists():
        for r in csv.DictReader(index_path.open()):
            rows[(r["case_id"], r["operator"])] = r

    bad = 0
    for case_dir in a.cases:
        base = Base(case_dir.resolve())
        for op in sorted(NOT_APPLICABLE):
            rows[(base.case_id, op)] = {"case_id": base.case_id, "operator": op, "category": CATEGORY[op[0]],
                                        "applicable": "no", "path": "", "planned_tier": "",
                                        "note": NOT_APPLICABLE[op]}
        for op in OPS:
            out_dir = VARIANTS / base.case_id / op
            if out_dir.exists():
                if not a.force:
                    sys.exit(f"{out_dir} exists; use --force to regenerate")
                shutil.rmtree(out_dir)
            files = OPERATORS[op](base)
            out_dir.mkdir(parents=True)
            shutil.copyfile(base.dir / "variables.tf", out_dir / "variables.tf")
            for rel, content in files.items():
                (out_dir / rel).parent.mkdir(parents=True, exist_ok=True)
                (out_dir / rel).write_text(content)
            ok, err = terraform_syntax_ok(out_dir)
            bad += not ok
            rows[(base.case_id, op)] = {"case_id": base.case_id, "operator": op, "category": CATEGORY[op[0]],
                                        "applicable": "yes", "path": str(out_dir.relative_to(ROOT)),
                                        "planned_tier": PLANNED_TIER[op[0]], "note": ""}
            print(f"{base.case_id:24s} {op}  {'ok' if ok else 'SYNTAX ERROR: ' + err}")

    with index_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["case_id", "operator", "category", "applicable", "path",
                                          "planned_tier", "note"])
        w.writeheader()
        for k in sorted(rows):
            w.writerow(rows[k])
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
