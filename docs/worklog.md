# Working Log

Dated entries. Paste new entries into the Working Log section of the Google Doc.

## Technical decisions

- **Nov 18:** Narrowed the topic from general cloud misconfiguration detection to IAM only. IAM has the most equivalent ways to write the same permission, and the IAM policy simulator provides a free equivalence check.
- **Nov 18:** Evaluate existing scanners instead of building a new one, so detection results are not shaped by my own rules.
- **Nov 18:** Dropped the LLM-assisted remediation idea; 2026 work (TerraProbe) already covers it.
- **Nov 18:** Preregistered the 17 rewrite operators.
- **Nov 18:** Added four-level miss scoring after the pilot. Operator list unchanged.
- **Dec 4:** Set up the project repository for Claude Code. Initialized git and created a private GitHub repo (gabeedwards1/iam-scanner-evasion). The full iam-vulnerable clone is gitignored and can be re-cloned at the pinned commit.
- **Dec 4:** Pinned tools: Terraform 1.17.3, Checkov 3.4.14, Trivy 0.77.0, KICS 2.2.2, AWS CLI 2.43.2 (brew formulae pinned with `brew pin`, Checkov pinned through pipx). Full details are in `results/versions.txt`. The AWS provider version is not pinned yet; I'll pin it when the plan step is built.
- **Dec 4:** Main experiment uses Checkov 3.4.14, not the pilot's 3.4.5. The pilot script reproduces every Nov 18 pilot result on 3.4.14, so nothing changed for those cases.
- **Dec 4:** Trivy runs with `--skip-check-update` so it uses the checks embedded in the binary, with no mid-experiment rule downloads. I checked that the downloaded bundle (digest sha256:b591e919...) gives identical results on all 43 candidates. Trivy telemetry is turned off with `--disable-telemetry`.
- **Dec 4:** pipx puts Checkov under "Application Support" on macOS, and the space in that path breaks the launcher's shebang. Reinstalled with `PIPX_HOME=~/.local/pipx`.
- **Dec 4:** Fixed `pilot/run_checkov.sh` printing a stray NONE: Checkov exits non-zero when checks fail, so the script now passes `--soft-fail`. This changes only the script, not any pilot case.
- **Dec 4:** Base case wrapping for iam-vulnerable: the source file is copied byte-for-byte as `main.tf`, with the repo's `variables.tf` next to it. No other edits.
- **Dec 4:** `dangerous_actions` in each meta.yaml lists every action the base policy grants, not a subset I picked. This keeps the equivalence check from being tuned by hand and can only make it stricter.
- **Dec 4:** Counting hygiene checks as core risk would make the study weak, so they're excluded: CKV_AWS_273, CKV_AWS_40, AWS-0143, AWS-0123, and the KICS tag, snake-case, Access Analyzer, and policy-attached-to-user queries.
- **Dec 4 (draft, needs review):** For the 4 PassRole base cases, core risk is defined as Checkov CKV_AWS_286, Trivy AWS-0342, and KICS's specific privesc query (Role or User form, fires if either fires). Checkov uses different IDs for the same risk on `aws_iam_policy_document` data sources (CKV_AWS_110 privesc, CKV_AWS_1 admin, CKV_AWS_49 star action, CKV_AWS_356 star resource), so scoring must treat those as the same check. Otherwise A2 variants would be scored as evasions by mistake.

## Tasks completed

- **Nov 18:** Checkov 3.4.5 pilot (source mode, 3 hand-written base cases, 9 rewrites, no equivalence checks): 2 full evasions, 3 risk-label evasions, 1 partial, 3 caught. Excluded from final results.
- **Dec 4:** Installed and pinned all tools, recorded versions in `results/versions.txt`. Re-ran the pilot with Checkov 3.4.14 and it matched the Nov 18 results.
- **Dec 4:** Cloned Bishop Fox iam-vulnerable at commit 0f298666f9b7cfa01488b86912afdb211773188a. License is MIT (Bishop Fox 2021), so copying is allowed with the notice kept; the license is in `base_cases/THIRD_PARTY_LICENSES/`.
- **Dec 4:** Baseline source scans (Checkov, Trivy, KICS) of all 43 iam-vulnerable files under `free-resources/`. 4 qualify under rule 3, all class 2 iam:PassRole paths: privesc3 (EC2), privesc15 (Lambda), privesc18 (Glue), privesc20 (CloudFormation). They are staged in `base_cases/` with draft meta.yaml. Summary is in `results/baseline_iam_vulnerable.md`.

## Remaining work

- Decide how rule 3 handles Trivy's missing wildcard/admin check (see Plan adjustments)
- Review draft core_risk_check entries in the 4 meta.yaml files
- Collect more base cases from TerraGoat, CloudGoat, pathfinding.cloud (needed for classes 1, 3, 4)
- Pin the AWS provider version
- Write variants
- Build harness: plan, normalize, simulate, scan, score
- Run the full matrix in source and plan modes
- Tier 3 live tests for a sample of misses
- Technical report

## Plan adjustments

- **Dec 4 (open, needs Gabe's decision):** Trivy 0.77 has no working IAM wildcard or admin check. AWS-0057 is deprecated and its rule body is empty, so Trivy reports nothing on `*` on `*`. Under preregistered rule 3 (all three scanners must flag), no class 1 base case can qualify from any source. Options: (a) keep rule 3 strict and report Trivy's missing coverage as a baseline finding, or (b) also report a secondary analysis where each case and scanner pair qualifies on its own, logged as a deviation. The preregistered strict analysis stays the primary result either way.
- **Dec 4:** Operator A1 (jsonencode instead of heredoc) is N/A for all 4 iam-vulnerable base cases, because they already use jsonencode.
- **Dec 4 (note for report):** iam-vulnerable's own `fn1-privesc3-multiple-policies` is a third-party example of a split policy (like B3), and Checkov loses CKV_AWS_286 on it, the same as in the pilot. It doesn't qualify as a base case, but it backs up B3 without depending on anything I wrote.
