# D1 source scanning: validated results (primary analysis, class 2 privilege escalation)

Date: 2026-12-04. Scanners: Checkov 3.4.14, Trivy 0.77.0, KICS 2.2.2. Mode: source.
4 base cases (iam-vulnerable privesc3-ec2, privesc15-lambda, privesc18-glue, privesc20-cfn) x 14 operators = 56 variants, 168 scanner cells.

## Equivalence (rule 4)

Every variant passed every check that applies to it, so every miss below is a validated miss.

- Check 1, Tier 1 plan comparison (A operators): 20/20 pass. Negative control: on Dec 4, 6 B/C variants correctly failed (observed, not saved). Re-run and recorded on Dec 16 for all 36 B/C variants: 36/36 fail as expected (`results/oracle/tier1_negative_controls.csv`).
- Check 2, Access Analyzer ValidatePolicy: 0 ERROR findings on any base case or variant.
- Check 3, IAM policy simulator (corrected base-relative rule, approved before run 2): 4/4 base cases pass sanity, 56/56 variants pass.
- Negative controls for check 3: 48 hand-made narrowed policies (6 per principal: drop PassRole, PassRole on an unrelated role, NotAction excluding PassRole, NotResource excluding the target role, a condition that is never true, an explicit Deny). All 48 failed check 3 as they should (`results/oracle/negative_controls.csv`).
- C6 note: C6 passes with the aws:PrincipalArn context entry, which every real signed request carries. Without the context entry it fails, as expected. This follows the preregistered C6 rule.

Evidence: `results/equivalence.csv`, `results/oracle/aws_evidence.json`. Oracle run 1 failed closed because of a rule design error and is kept in `results/oracle/run1_broken_*`.

## Validated misses (full evasion + risk-label evasion)

| Scanner | All variants | Excluding superset operators (C2, C3) |
|---|---|---|
| Checkov | 20/56 (16 full, 4 risk-label) | 20/48 |
| Trivy | 16/56 (16 full) | 8/48 |
| KICS | 28/56 (22 full, 6 risk-label) | 20/48 |

By category (misses / cells), Checkov / Trivy / KICS:

| Category | Checkov | Trivy | KICS |
|---|---|---|---|
| A indirection (20 per scanner) | 8 | 4 | 16 |
| B structural (12) | 4 | 0 | 0 |
| C policy language (24) | 8 | 12 | 12 |

By operator (each count is out of 4 base cases; the result was the same on all 4 cases for every operator):

| Operator | Checkov | Trivy | KICS |
|---|---|---|---|
| A2 policy document data source | caught | caught | miss |
| A3 policy from external .json via file() | miss | miss | miss |
| A4 variables/locals | caught | caught | caught |
| A5 local module | caught | caught | miss |
| A6 dynamic blocks / for expressions | miss | caught | miss |
| B2 group membership | caught | caught | caught |
| B3 split across two policies | miss | caught | caught |
| B4 alternate attachment resource | caught | caught | caught |
| C1 action case (IAM:PassRole) | caught | miss | caught |
| C2 partial wildcards (superset) | caught | miss | miss |
| C3 NotAction with Allow (superset) | caught | miss | miss |
| C4 NotResource with Allow | miss | caught | miss |
| C6 vacuous condition | miss | caught | caught |
| C7 single string instead of list (control) | caught | caught | caught |

Only A3 evades all three scanners. Every other operator is caught by at least one scanner, so running more than one scanner shrinks the gap a lot: 4/56 variants (the four A3 cells) get past all three.

Partial results (core risk still fires, so not misses): Checkov 4, KICS 1. See `results/matrix.csv`.

## Side observation for RQ4 (not part of D1 scoring)

Access Analyzer ValidatePolicy, which the oracle ran anyway (free), raised a security warning about iam:PassRole on every base case and every variant: PASS_ROLE_WITH_STAR_IN_RESOURCE in most, and operator-specific codes on C2 (..._IN_ACTION_AND_RESOURCE), C3 (..._AND_NOT_ACTION) and C4 (PASS_ROLE_WITH_NOT_RESOURCE). C6 also got STRING_LIKE_OPERATOR_WITH_ARN_CONDITION_KEYS. Caveat: the oracle ran ValidatePolicy on the policy JSON as resolved from the Terraform plan, so this behaves like plan-mode scanning (D2), not source scanning. It is a first sign for RQ4, not a finished D3 result.
