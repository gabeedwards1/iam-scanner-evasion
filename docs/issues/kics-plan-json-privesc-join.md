# DRAFT, not filed. For Gabe's review before posting to github.com/Checkmarx/kics

**Title:** Terraform plan JSON: "Privilege Escalation By Actions" queries never match, because plan resources are keyed by full address

## Description

The Role/User/Group "Privilege Escalation By Actions" queries flag a role with an escalation policy when scanning Terraform source, but not when scanning the same configuration as Terraform plan JSON.

The join happens in `libraries/common.rego` (`role_unrecommended_permission_policy_scenarios`, `get_role_from_policy_attachment`). It looks for an attachment where `split(attachment.role, ".")[1] == targetRole`, then looks up the policy by `split(attachment.policy_arn, ".")[1]`. In source mode, `targetRole` is the bare resource label and `attachment.role` is reference text (`aws_iam_role.r.name`), so it matches.

In the parsed plan payload (`--payload-path`), resources are keyed by full address (`aws_iam_role.r`), so `targetRole` always contains a dot and `split(x, ".")[1]` never does. The plan values also differ: `attachment.role` is the resolved role name, and `policy_arn` is unknown at plan time for a new policy, so it's missing. Per-policy queries (for example "Lambda IAM InvokeFunction Misconfigured") still work in plan mode. Only the per-principal joins fail.

## Steps to reproduce

Attached as `repro/kics-role-join/main.tf`: an `aws_iam_role`, an `aws_iam_policy` allowing `iam:PassRole` and `glue:CreateDevEndpoint` on `*`, and an `aws_iam_role_policy_attachment`.

```
terraform init && terraform plan -out tfplan && terraform show -json tfplan > tfplan.json
kics scan -p . --type Terraform            # source: fires
kics scan -p <dir with only tfplan.json> --type Terraform   # plan: doesn't fire
```

| Input | "Role With Privilege Escalation By Actions 'glue:CreateDevEndpoint' And 'iam:PassRole'" |
|---|---|
| Source | fires |
| Plan JSON | doesn't fire |

## Expected behavior

The query fires on the plan too, or the documentation says that plan JSON isn't supported for these queries.

## Impact

Teams that scan plan JSON to resolve variables and modules lose all principal-based privilege escalation detection. We saw this on 4 of 4 base cases from Bishop Fox's iam-vulnerable project.

## Environment

KICS 2.2.2 (Homebrew, bundled queries), Terraform 1.17.3, hashicorp/aws 6.75.0, macOS arm64.

## Context

Found during a course research project on IaC scanner robustness (CMP_SC 4530/7530, University of Missouri). Happy to share more detail.
