# D2 plan JSON scanning: results (primary analysis, class 2 privilege escalation)

Date: 2026-12-04. Same scanners, versions, base cases and variants as D1 (`results/d1_source_validated.md`).
Input: the 60 plan JSONs in `results/plans/` (4 bases, 56 variants), produced offline by `harness/oracle.py plan`.
Each plan is scanned alone with each tool's default plan handling: Checkov `--framework terraform_plan`, Trivy
`trivy config` (terraformplan-json is in its default scanner list), KICS `--type Terraform` (no separate plan
platform; its JSON parser picks up the plan). All 56 variants already passed the equivalence oracle, so every
miss here is validated. Scoring is unchanged: each variant is compared to its base case scanned in the same mode.

## Does each scanner still flag the base case in plan mode?

| Scanner | Core-risk check fires on base (source) | On base (plan) |
|---|---|---|
| Checkov | 4/4 | 4/4 |
| Trivy | 4/4 | 0/4 |
| KICS | 4/4 | 0/4 |

So for Trivy and KICS, plan mode loses detection before any rewrite is applied. Their D2 "misses" below are
mostly inherited from the base, not caused by the operator. Column `base_core_fired_in_mode` in
`results/matrix.csv` shows this per row.

## Validated misses, source vs plan

| Scanner | D1 source | D2 plan | Change |
|---|---|---|---|
| Checkov | 20/56 | 12/56 | better: fixes every Category A miss (A3, A6) |
| Trivy | 16/56 | 36/56 | worse |
| KICS | 28/56 | 56/56 | worse: misses everything, including the base |

By operator (misses out of 4 cases, source -> plan):

| Operator | Checkov | Trivy | KICS |
|---|---|---|---|
| A2 data source | 0 -> 0 | 0 -> 0 | 4 -> 4 |
| A3 external .json | 4 -> 0 | 4 -> 0 | 4 -> 4 |
| A4 variables | 0 -> 0 | 0 -> 0 | 0 -> 4 |
| A5 local module | 0 -> 0 | 0 -> 0 | 4 -> 4 |
| A6 dynamic / for | 4 -> 0 | 0 -> 0 | 4 -> 4 |
| B2 group | 0 -> 0 | 0 -> 4 | 0 -> 4 |
| B3 split | 4 -> 4 | 0 -> 4 | 0 -> 4 |
| B4 attachment type | 0 -> 0 | 0 -> 4 | 0 -> 4 |
| C1 case | 0 -> 0 | 4 -> 4 | 0 -> 4 |
| C2 partial wildcard (superset) | 0 -> 0 | 4 -> 4 | 4 -> 4 |
| C3 NotAction (superset) | 0 -> 0 | 4 -> 4 | 4 -> 4 |
| C4 NotResource | 4 -> 4 | 0 -> 4 | 4 -> 4 |
| C6 vacuous condition | 4 -> 4 | 0 -> 4 | 0 -> 4 |
| C7 single string (control) | 0 -> 0 | 0 -> 4 | 0 -> 4 |

## Combined defenses (variants that get past every scanner/mode in the setup)

| Setup | Variants evading everything |
|---|---|
| All 3 scanners, source only | 4 (A3) |
| All 3 scanners, plan only | 12 (B3, C4, C6) |
| All 3 scanners, source + plan | 0 |
| Checkov alone, source + plan | 12 (B3, C4, C6) |
| Trivy alone, source + plan | 12 (C1, C2, C3) |
| KICS alone, source + plan | 28 (A2, A3, A5, A6, C2, C3, C4) |

## Why (mechanisms)

- **Checkov**: CKV_AWS_286 judges each policy's own text, and the plan has every policy fully resolved. That's why
  A3 (file()) and A6 (dynamic blocks), which Checkov couldn't evaluate in source, are caught in plan mode. B3, C4
  and C6 are evaluated and pass in both modes, so plan mode can't help with them. This matches the
  preregistered hypothesis for Checkov exactly: D2 fixes Category A, not Category C (or B3).
- **Trivy (confirmed by a diagnostic)**: the base cases write the policy as `jsonencode({...literal...})`. Terraform
  records that in the plan's `configuration` section as an empty expression `{}` (no constant value, no
  references). Trivy's plan parser appears to use the planned policy value only when that expression has
  references. Evidence: the base and A4 plans differ only in that expression (`{}` vs a reference to
  `var.policy_actions`) and the policy strings are byte-identical, yet only A4 is flagged. Adding one dummy
  reference to a temp copy of each base plan, with the policy text unchanged, makes AWS-0342 fire on all 4. A2, A3,
  A4 and A6 add a reference and are caught; the base and all B and C variants keep the literal and are missed.
  A5 is an exception I haven't explained (its expression is also `{}`, inside the module, but it is caught).
  This looks like a Trivy bug worth reporting, after Gabe reviews it.
- **KICS (explained from the query source)**: KICS does read policy content from the plan (its per-policy "Lambda
  IAM InvokeFunction Misconfigured" query fires on the lambda base). Its privilege escalation queries are per
  principal: for each `aws_iam_role[targetRole]` they look for an attachment where
  `split(attachment.role, ".")[1] == targetRole`, then look up the policy by `split(attachment.policy_arn, ".")[1]`
  (`libraries/common.rego`, `role_unrecommended_permission_policy_scenarios` and `get_role_from_policy_attachment`).
  In source mode the resource key is the bare label (`privesc15-...-role`) and `attachment.role` is reference
  text (`aws_iam_role.privesc15-...-role.name`), so the join works. KICS's parsed plan payload (`--payload-path`)
  keys resources by full address instead (`aws_iam_role.privesc15-...-role`). `split(x, ".")[1]` can never
  contain a dot, and the key always does, so the join can't match in plan mode whatever the values are.
  The plan values break it too: `role` is a resolved name with no dots and `policy_arn` is unknown, so KICS
  drops it. A temp-copy diagnostic that restored both fields as reference text still produced no privesc
  finding, which fits the key mismatch. KICS lists no Terraform plan platform, so plan scanning isn't really a
  supported path for these checks. Probably worth an issue too, after Gabe reviews it.

## Caveats

- Plans are "create" plans: every IAM resource is new, so computed values like policy ARNs are unknown. That fits
  the threat model (an insider adding a new policy), but a plan that only updates existing resources would have
  more known values.
- Plans were made offline with dummy credentials. The fields that matter here (policy text, unknown ARNs, the
  configuration expressions) don't depend on that: a new policy's ARN is unknown in any plan, and configuration
  expressions come from the source.
- The diagnostics (patched plans) ran in a temp folder only. They are not variants, were never scored, and
  aren't in `results/`.
