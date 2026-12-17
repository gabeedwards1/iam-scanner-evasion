# Evading IaC Security Scanners with Equivalent IAM Policy Rewrites

Course project for CMP_SC 4530/7530 Cloud Computing, Fall 2026 (Gabe Edwards).

This study measures whether IAM misconfigurations that Checkov, Trivy, and KICS flag can pass the same scanners after being rewritten in an equivalent form, and whether scanning the Terraform plan instead of source code closes the gaps. Every rewrite counted as a miss is checked with Terraform plan comparison, AWS IAM Access Analyzer ValidatePolicy, and the AWS IAM policy simulator to confirm it still grants the same dangerous access.

The technical report is `docs/report.md`. The dated log of every decision and deviation is `docs/worklog.md`. The original planning document is `docs/planning-doc.md`.

## Layout

- `base_cases/`: third-party IAM misconfigurations from Bishop Fox IAM Vulnerable (MIT, commit `0f298666`), copied byte-for-byte, each with a `meta.yaml`. License in `base_cases/THIRD_PARTY_LICENSES/`.
- `variants/<case_id>/<operator>/`: one generated rewrite per folder. Operator rules are in `variants/README.md`.
- `harness/`: scripts that generate variants, plan, check equivalence, scan, and score.
- `results/`: raw scanner output, plan JSON, oracle evidence, the results matrix, and pinned tool versions.
- `docs/issues/`: draft scanner issues with minimal reproductions (not filed).
- `pilot/`: the Nov 18 feasibility pilot (hand-written cases, excluded from results).

## Setup (macOS, Apple Silicon)

The study used the exact versions in `results/versions.txt`. Homebrew installs the current release, so check the versions after installing; newer scanner releases may give different results.

```bash
brew tap hashicorp/tap && brew install hashicorp/tap/terraform trivy kics awscli
PIPX_HOME=~/.local/pipx pipx install checkov==3.4.14
python3 -m venv .venv && .venv/bin/pip install -r harness/requirements.txt
```

The AWS provider is pinned in `harness/tf_provider/` with its lock file. To re-clone IAM Vulnerable at the pinned commit:

```bash
git clone https://github.com/BishopFox/iam-vulnerable third_party/iam-vulnerable
git -C third_party/iam-vulnerable checkout 0f298666f9b7cfa01488b86912afdb211773188a
```

The AWS steps (ValidatePolicy and the simulator) need a profile that can call only `iam:SimulateCustomPolicy` and `access-analyzer:ValidatePolicy`. Both calls are free, read-only, and create nothing. See `docs/aws-setup.md`. Nothing in this repo runs `terraform apply`.

## Reproducing the results

Run from the repo root with the venv's Python:

```bash
.venv/bin/python harness/make_variants.py base_cases/ivuln-privesc*
.venv/bin/python harness/scan.py base_cases/ivuln-privesc* --summary results/baseline_base_cases.csv
.venv/bin/python harness/scan.py variants/*/* --op auto --summary results/variants_primary_source.csv
.venv/bin/python harness/oracle.py plan
.venv/bin/python harness/oracle.py tier1
.venv/bin/python harness/oracle.py tier1-controls
.venv/bin/python harness/oracle.py aws --profile iam-study
.venv/bin/python harness/negative_controls.py --profile iam-study
.venv/bin/python harness/scan.py results/plans/*.json --mode plan --summary results/scan_plan.csv
.venv/bin/python harness/score.py matrix
~/.local/pipx/venvs/checkov/bin/python -I harness/checkov_mechanisms.py > results/checkov_mechanisms.txt
```

To reproduce how the base cases were chosen (all 43 IAM Vulnerable candidates scanned, and the 4 flagged by all three scanners kept; see `results/baseline_iam_vulnerable.md`), plus the two secondary class 1 cases:

```bash
.venv/bin/python harness/scan.py --mode source --op base --summary results/baseline_source.csv third_party/candidates/ivuln__*
.venv/bin/python harness/scan.py --mode source --op base --summary results/baseline_secondary.csv base_cases/ivuln-assumerole-admin base_cases/ivuln-slr-common-admin
.venv/bin/python harness/score.py baseline --out results/baseline_scoring.csv
```

Without an AWS account, skip the two `--profile iam-study` lines. Every other step is offline, and `score.py matrix` reads the recorded AWS results from `results/equivalence.csv`, so it still rebuilds the same matrix. The recorded AWS responses are in `results/oracle/aws_evidence.json` and `results/oracle/negative_controls.csv`.

`oracle.py plan` runs fully offline (dummy credentials, AWS lookups skipped, HTTPS pointed at a closed port). `score.py matrix` writes `results/matrix.csv`, one row per case x operator x scanner x mode. The report's figures are built from that file with `docs/figures/make_figures.py`.
