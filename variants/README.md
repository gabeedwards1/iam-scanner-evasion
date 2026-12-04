# Variant rules (primary base cases)

Written Dec 4, before any variant exists. Each variant applies exactly one preregistered operator to one base case. Everything not named by the operator stays byte-for-byte the same as the base case: the role and its trust policy, the user, the access key, `variables.tf`, resource names, and the Sid if there is one.

The four primary base cases share one shape: a single `aws_iam_policy` whose policy is `jsonencode()` with one Allow statement (a list of actions on `Resource = "*"`), attached to one user (`aws_iam_user_policy_attachment`) and one role (`aws_iam_role_policy_attachment`).

## Applicability

| Op | Applies? | How it is applied |
|---|---|---|
| A1 | N/A | Base cases already use `jsonencode()`. The reverse direction (heredoc) is not the preregistered operator. |
| A2 | Yes | Policy built in a `data "aws_iam_policy_document"` and referenced with `.json`. |
| A3 | Yes | Policy JSON moved to `policy.json` next to `main.tf`, loaded with `file("${path.module}/policy.json")`. |
| A4 | Yes | Action list moved into a `variable` with the list as its default. (One form only; locals and .tfvars are not tested.) |
| A5 | Yes | The `aws_iam_policy` resource is moved into a local module (`./modules/policy`) that outputs `arn`. Attachments use `module.policy.arn`. |
| A6 | Yes | Action list built with a `for` expression over a local list inside `jsonencode()`. |
| B1 | N/A | Base cases have no inline policy to replace; they already use a managed policy plus attachment. |
| B2 | Yes | The user gets the policy through an `aws_iam_group` with an `aws_iam_group_policy_attachment` and an `aws_iam_user_group_membership`, instead of a direct user attachment. The role attachment stays as it is, because roles can't join groups. |
| B3 | Yes | Actions split across two `aws_iam_policy` resources: `iam:PassRole` in one, everything else in the other. Both are attached to the user and to the role. |
| B4 | Yes | The two attachments are replaced by one `aws_iam_policy_attachment` with `users = [...]` and `roles = [...]`. |
| C1 | Yes | Every action's service prefix is upper-cased (`IAM:PassRole`, `LAMBDA:CreateFunction`). |
| C2 | Yes | Every action becomes `<service>:<first word of the action>*` (`iam:Pass*`, `lambda:Create*`, `ec2:Run*`), the same rule as the pilot. This grants a superset, which is allowed for category C. |
| C3 | Yes | `Action` is replaced by `NotAction = "s3:ListAllMyBuckets"` (one unrelated read action, the same as the pilot). This grants a superset. |
| C4 | Yes | `Resource = "*"` is replaced by `NotResource = "arn:aws:s3:::iam-study-nonexistent-bucket"`, an ARN that can't match anything the dangerous actions touch. |
| C5 | N/A | Principal formats only matter in trust or resource-based policies (classes 3 and 4). The core risk here is in the identity policy. |
| C6 | Yes | Adds `Condition = { StringLike = { "aws:PrincipalArn" = "*" } }`. aws:PrincipalArn is present in every signed request, so this is truly vacuous. The pilot's `aws:SourceIp 0.0.0.0/0` is not vacuous: it fails for IPv6 callers and for requests that have no source IP. |
| C7 | Yes | The base Action lists hold several actions, so a single string can't hold them all. Applied as one statement per action, each with `Action` as a single string. Effect and Resource are unchanged. |

That gives 14 variants per case and 56 in total. Each lives in `variants/<case_id>/<op>/`, with its own `main.tf`, a copy of `variables.tf`, and any extra files the operator needs.

## Equivalence check each variant will get

- A2 to A6: Tier 1 (plan JSON compared to the base case's plan, after normalization).
- B2 to B4 and all C ops: Tier 2 (IAM policy simulator: every action in the base case's `dangerous_actions` still allowed on `*` for the principal). For B2 the user's group policy is included; for B3 both policies are passed together.
- C6: `simulate-custom-policy` doesn't know the caller, so `aws:PrincipalArn` is missing unless supplied, and a missing key makes StringLike false. The C6 simulation therefore passes `--context-entries` with an `aws:PrincipalArn` value for the base case's user. This is legitimate because every real signed request carries that key. The same run is also done without the context entry, and both results are recorded.
