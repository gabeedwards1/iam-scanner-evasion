# Baseline scans: Bishop Fox IAM Vulnerable (Dec 4)

Source: github.com/BishopFox/iam-vulnerable at commit 0f298666f9b7cfa01488b86912afdb211773188a (MIT license).
Scanners: Checkov 3.4.14, Trivy 0.77.0 (embedded checks), KICS 2.2.2. Source mode (D1) only. Full versions in `versions.txt`.

Every `.tf` file under `modules/free-resources/privesc-paths` and `modules/free-resources/tool-testing` was scanned on its own (43 candidates), with the repo's `variables.tf` copied next to it. No file references resources in another file, so each one scans standalone. Raw output is in `raw/<scanner>/source/ivuln__<file>__base.json`, and every finding is in `baseline_source.csv`.

## Which candidates qualify as base cases

Rule 3: a base case is used only if the core-risk check fires in all three scanners. Generic hygiene checks don't count. These are CKV_AWS_273 (SSO), CKV_AWS_40 and AWS-0143 and KICS "IAM Policies Attached To User" (policy attached to a user), AWS-0123 (group MFA), and the KICS tag, snake-case, and Access Analyzer queries.

Qualifying (4 of 43, all class 2, privilege escalation via iam:PassRole):

| Base case | Checkov | Trivy | KICS |
|---|---|---|---|
| ivuln-privesc3-ec2 | CKV_AWS_286 | AWS-0342 | PE ec2:RunInstances + iam:PassRole |
| ivuln-privesc15-lambda | CKV_AWS_286 | AWS-0342 | PE lambda:CreateFunction + iam:PassRole + lambda:InvokeFunction |
| ivuln-privesc18-glue | CKV_AWS_286 | AWS-0342 | PE glue:CreateDevEndpoint + iam:PassRole |
| ivuln-privesc20-cfn | CKV_AWS_286 | AWS-0342 | PE cloudformation:CreateStack + iam:PassRole |

## Secondary pool (deviation D-1)

Capped at the two class 1 cases, both `"*"` on `"*"`. Each scanner is scored only on cases where its own core-risk check fires at baseline, so Trivy is not scored on these.

| Base case | Checkov | Trivy | KICS |
|---|---|---|---|
| ivuln-assumerole-admin | CKV_AWS_62, 63, CKV2_AWS_40 | none (no class 1 check) | 575a2155 Full Permissions, 2f37c4a3 Full Privileges |
| ivuln-slr-common-admin | CKV_AWS_62, 63, CKV2_AWS_40 | none (no class 1 check) | 575a2155 Full Permissions, 2f37c4a3 Full Privileges |

## Why so few qualify

- **Trivy 0.77 has no working IAM wildcard or admin check.** AWS-0057 (no-policy-wildcards) is still in the bundle but is marked `deprecated: true` and has an empty rule body. Trivy reports nothing on `"Action": "*", "Resource": "*"`, whether the policy is inline, standalone, heredoc, or jsonencode. (I checked this on the pilot's base_admin and on `service-linked-role-common.tf`.) Its only IAM risk checks that fired here are AWS-0342 (iam:PassRole on `*`, 11 cases) and AWS-0345 (unrestricted `s3:*`, 1 case). So under the strict rule, no class 1 case can qualify from any source.
- **KICS has privesc queries only for specific action combos.** It misses the CodeBuild, SageMaker, DataPipeline, Lambda+DynamoDB, SSM, and EC2 Instance Connect paths.
- **Checkov's CKV_AWS_286 skips some escalation actions.** It does not fire on iam:PutRolePolicy (privesc12) or iam:AttachRolePolicy (privesc9) alone.
- **No class 3 or 4 cases.** iam-vulnerable has none. `privesc-permissive-role-trust.tf` trusts the account's own root, not any account, and no scanner flags it.

## Notable non-qualifying candidates

| Candidate | Checkov | Trivy | KICS | Note |
|---|---|---|---|---|
| sre (iam:*, ec2:*, s3:* on *) | CKV2_AWS_40, CKV_AWS_286 | AWS-0345 only (the s3:* part) | Full Privileges | Borderline: Trivy only fires on the S3 piece, not the iam:* risk |
| service-linked-role-common (* on *) | CKV_AWS_62/63, CKV2_AWS_40, 286 | none | Full Privileges | Clean class 1 example that Trivy misses entirely |
| fn1-privesc3-multiple-policies | 289, 290, 355 (no 286) | AWS-0342 | PE ec2 + PassRole | Bishop Fox's own split-policy case (like our B3). Checkov loses CKV_AWS_286, the same as in our pilot |
| fn4-ExploitableNotAction | 286-290, 355 | none | none | Third-party NotAction example |
| privesc16 (Lambda+DynamoDB), privesc21 (DataPipeline) | 286 | AWS-0342 | none | Fail only because KICS has no query for the path |
| codeBuild, sageMaker notebook/processing/training | 289, 290, 355 (no 286) | AWS-0342 | none | Only Trivy flags the escalation risk |
| privesc1, 2, 4, 5, 6, 7, 8, 10, 11, 13, 14, 17, 19 | 286 | none | per-action PE query | Fail only because Trivy has no check |
| privesc9 (AttachRolePolicy), privesc12 (PutRolePolicy) | 289, 355 (no 286) | none | per-action PE query | Only KICS flags the escalation risk |

## Operator applicability

All four qualifying cases already use `jsonencode()`, so A1 (jsonencode instead of heredoc) is N/A for them.
