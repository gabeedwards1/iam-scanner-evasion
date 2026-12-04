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
- **Dec 4 (approved by Gabe):** For the 4 PassRole base cases, core risk is defined as Checkov CKV_AWS_286 or CKV_AWS_110, Trivy AWS-0342, and the KICS privesc query for that path in its role, user, or group form. Core risk fires if any listed ID fires. The aliases are the same check logic on a different resource or principal type. Without them, A2 (data source) and B2 (group) variants would count as evasions when the scanner actually caught the same risk. Checkov uses different IDs for the same risk on `aws_iam_policy_document` data sources (CKV_AWS_110 privesc, CKV_AWS_1 admin, CKV_AWS_49 star action, CKV_AWS_356 star resource), so scoring must treat those as the same check. Otherwise A2 variants would be scored as evasions by mistake.

## Tasks completed

- **Nov 18:** Checkov 3.4.5 pilot (source mode, 3 hand-written base cases, 9 rewrites, no equivalence checks): 2 full evasions, 3 risk-label evasions, 1 partial, 3 caught. Excluded from final results.
- **Dec 4:** Installed and pinned all tools, recorded versions in `results/versions.txt`. Re-ran the pilot with Checkov 3.4.14 and it matched the Nov 18 results.
- **Dec 4:** Cloned Bishop Fox iam-vulnerable at commit 0f298666f9b7cfa01488b86912afdb211773188a. License is MIT (Bishop Fox 2021), so copying is allowed with the notice kept; the license is in `base_cases/THIRD_PARTY_LICENSES/`.
- **Dec 4:** Staged the 2 secondary class 1 cases (ivuln-assumerole-admin, ivuln-slr-common-admin), copied byte-for-byte. Their rescans match the candidate scans: Checkov and KICS flag both, Trivy flags neither.
- **Dec 4:** Baseline source scans (Checkov, Trivy, KICS) of all 43 iam-vulnerable files under `free-resources/`. 4 qualify under rule 3, all class 2 iam:PassRole paths: privesc3 (EC2), privesc15 (Lambda), privesc18 (Glue), privesc20 (CloudFormation). They are staged in `base_cases/` with draft meta.yaml. Summary is in `results/baseline_iam_vulnerable.md`.

- **Dec 4 (approved by Gabe):** Fixed the hygiene list in `harness/hygiene_checks.yaml`. These checks fire because a principal or resource exists, or because of naming, tagging, or account setup, not because of what a policy grants: CKV_AWS_273, CKV_AWS_40, AWS-0143, AWS-0123, plus the KICS queries for policies attached to users, snake case, tags, and Access Analyzer. "Full evasion" now means no finding fires apart from this list. Without it, full evasion could never happen on iam-vulnerable cases, because each one creates an IAM user. Any finding not on the list counts, including new ones that only a variant triggers.
- **Dec 4:** Fixed the check aliases in `harness/check_aliases.yaml`: Checkov's 8 data-source vs policy-resource pairs (1/62, 49/63, 110/286, 107/287, 108/288, 109/289, 111/290, 356/355, confirmed in the Checkov source), and KICS privesc queries matched across their Role, User, and Group forms. These follow from the alias rule Gabe approved for core risk. They are used when comparing all of a variant's findings to the base case, so an A2 variant isn't scored "partial" only because its IDs changed.
- **Dec 4, deviation D-2 (approved by Gabe):** New column `high_gate_blocks`, reported separately from the preregistered scoring. It is true if any non-hygiene finding is HIGH or CRITICAL, which models a CI gate that only blocks HIGH+. It is n/a for Checkov because open-source Checkov reports no severities. Baseline result before any rewrite: under a HIGH+ gate, Trivy and KICS would block none of the 4 primary PassRole cases, because all their core-risk checks are MEDIUM. The only HIGH finding is KICS 575a2155 (exact "*" on "*") on the 2 class 1 cases. Details in `results/baseline_scoring.csv`.
- **Dec 4:** Added `harness/score.py` with all of the above rules. Tested on the hand-written pilot cases (harness testing only): 7 of 8 pilot scores match. `c6_vacuous_condition` is now partial instead of risk-label evasion, because the approved class 1 core-risk set (CKV_AWS_62/63, CKV2_AWS_40) still fires on it. That is the intended effect of the broad set.
- **Dec 4 (approved by Gabe):** Variant rules in `variants/README.md`. A1, B1, and C5 are N/A for the 4 primary cases. A4 uses one form (a variable with a default). B2 moves only the user to a group, since roles can't join groups. C6 uses `StringLike aws:PrincipalArn "*"`, which is truly vacuous, instead of the pilot's `aws:SourceIp 0.0.0.0/0`, which fails for IPv6 and for requests with no source IP. C7 is applied as one statement per action, each with a single-string Action, because the base lists hold several actions.
- **Dec 4:** Variants are generated by `harness/make_variants.py`, not written by hand. It edits only the tokens the operator names, keeps everything else byte-for-byte, and gets the policy's contents for A2, A3, and C7 from Terraform itself (`terraform console`, offline). I read the diffs for all 14 operators on privesc20 (JSON-style syntax, with a Sid) and on the structural and HCL operators of privesc15. All 56 variants pass a `terraform fmt` syntax check.
- **Dec 4:** Source-mode (D1) scans of all 56 primary variants with all three scanners. Candidate misses: Checkov 20/56, Trivy 16/56, KICS 28/56. All of these are pending equivalence (rule 4). All 54 full-evasion cells still show the hygiene findings on the IAM user, so the scanners parsed the files; these aren't parse failures. Summary and prediction scorecard are in `results/d1_source_first_look.md`; every row is in `results/matrix.csv`.
- **Dec 4:** The prediction that Trivy misses C7 was wrong. Trivy fires AWS-0342 on the single-string form in all 4 cases, so it must normalize Action to a list before the check runs. The other predictions held, except that KICS caught A4 (A5 did evade).

- **Dec 4 (approved by Gabe, before any equivalence result):** The oracle rules are fixed in `harness/oracle_config.yaml`, and the oracle is made stricter than the planning doc. A variant counts as a miss only if it passes all three checks: (1) for A operators, Tier 1 plan comparison; (2) for every variant, Access Analyzer `ValidatePolicy` reports no ERROR finding on any of its policies, so AWS would accept it; (3) for every variant, including the A ones, the IAM policy simulator allows every dangerous action for every principal against every resource ARN in a fixed list. Any check that fails or can't run means not equivalent. Every base case must also pass checks 2 and 3, or the oracle is treated as broken. Gabe's stated goal: only validated findings, and a null result is acceptable.
- **Dec 4 (approved by Gabe):** Superset flag for C2 and C3, which grant strictly more actions than the base. They are valid under the category C definition, but results are reported both with and without them.
- **Dec 4:** Planning runs offline. Each copy gets a harness provider file with dummy credentials and every AWS lookup skipped, and HTTPS_PROXY points at a closed port during plan, so any AWS call fails instead of using real credentials. AWS provider pinned at 6.75.0. The source folders the scanners read are never modified.

## Predictions from reading the check source (Dec 4, before any variant exists)

Written down now so they count as predictions, not explanations after the fact. Source mode, for the 4 PassRole base cases.

- **Checkov CKV_AWS_286** (Cloudsplaining 0.7.0). It looks at one policy document at a time. It fires only if every action of a Rhino Security Labs escalation method is allowed, with Resource "*" and no Condition block. It expands wildcards and NotAction. Predictions: B3 (split) evades, C6 (any Condition, even a vacuous one) evades, A3 (file()) evades in source mode. C2 and C3 are caught. B1, B2, and B4 are caught, since it doesn't look at attachments.
- **Trivy AWS-0342.** It fires on an exact, case-sensitive "iam:PassRole" string in a list-valued Action, with Allow, in a standalone aws_iam_policy, unless the same policy also Denies iam:PassRole. It ignores Resource and Condition. Predictions: C1, C2, and C3 evade. C7 (single string instead of a list) also evades, even though C7 was preregistered as a control. C4 and C6 are caught.
- **KICS privesc queries.** They work per principal. They gather the policies attached to a role, user, or group via inline policy or attachment resources, and they need each action separately (the actions may come from different policies). Each action is matched by lowercased exact string, and Resource must be exactly "*". Conditions are ignored. Predictions: C1 is caught (case-insensitive) and B3 is caught. C2, C3, and C4 evade. A4 and A5 may evade when the attachment's role or user reference isn't a plain `aws_iam_role.x` style reference, because KICS resolves it by splitting the reference on ".".

## Remaining work

- Collect more base cases from TerraGoat, CloudGoat, pathfinding.cloud (needed for classes 1, 3, 4)
- Pin the AWS provider version
- Write variants for the 2 secondary class 1 cases
- Equivalence oracle: Tier 1 (plan + normalize) and Tier 2 (simulator, needs Gabe's AWS profile)
- Plan-mode (D2) scans
- Run the full matrix in source and plan modes
- Tier 3 live tests for a sample of misses
- Technical report

## Plan adjustments

- **Dec 4, deviation D-1 (decided by Gabe, option b):** Trivy 0.77 has no working IAM wildcard or admin check. AWS-0057 is deprecated and its rule body is empty, so under rule 3 no class 1 case can qualify from any source. Decision: rule 3 stays as written and the strict analysis is the primary result. Trivy's missing coverage is reported as a baseline finding. On top of that, a secondary analysis is reported separately and labeled as a deviation:
  - A (base case, scanner) pair is included only if that scanner's core-risk check fires on the base case in source mode at baseline.
  - A base case enters the secondary pool if the core-risk check of at least two of the three scanners fires. It must also come from an approved third-party source and not be labeled non-exploitable by that source (so iam-vulnerable fp1 to fp5 are out).
  - Timing: this was decided after the iam-vulnerable baseline scans and before any variant was written or scanned, so no variant result shaped it.
  - Pool cap (decided by Gabe, Dec 4): only the two class 1 `"*"` on `"*"` cases from iam-vulnerable, privesc-AssumeRole and service-linked-role-common. Class 1 is where Trivy's missing check matters; adding more class 2 cases would mostly repeat the primary four. About 18 iam-vulnerable cases met the D-1 rule; the rest are not used.
- **Dec 4 (approved by Gabe, broad set):** Class 1 core risk is every check whose stated purpose is admin or wildcard-admin access, plus same-logic aliases. For Checkov that's CKV_AWS_62/CKV_AWS_1, CKV_AWS_63/CKV_AWS_49, and CKV2_AWS_40. For KICS it's 575a2155 (full permissions) and 2f37c4a3 (full privileges). Trivy has none. Listing more checks makes a miss harder to claim, which errs in the scanner's favor.
- **Dec 4:** For class 1, `dangerous_actions` can't be copied from the policy, because "*" is not one action the simulator can test. It is instead the 26 actions in Cloudsplaining 0.7.0's PRIVILEGE_ESCALATION_METHODS (a third-party list). If a variant still allows all of them on "*", the principal can still make itself admin.
- **Dec 4:** service-linked-role-common declares `data "aws_iam_policy"`, which reads from AWS during `terraform plan`. Its plan-mode (D2) runs will need AWS access, so ask Gabe first.
- **Dec 4:** Operator A1 (jsonencode instead of heredoc) is N/A for all 4 iam-vulnerable base cases, because they already use jsonencode.
- **Dec 4 (note for report):** iam-vulnerable's own `fn1-privesc3-multiple-policies` is a third-party example of a split policy (like B3), and Checkov loses CKV_AWS_286 on it, the same as in the pilot. It doesn't qualify as a base case, but it backs up B3 without depending on anything I wrote.
