# DRAFT, not filed. For Gabe's review before posting to github.com/aquasecurity/trivy

**Title:** terraformplan-json: IAM policy checks skip `jsonencode()` policies that have no references (AWS-0342 fires in source mode, not in plan mode)

## Description

When scanning Terraform plan JSON, Trivy doesn't seem to evaluate an `aws_iam_policy` whose `policy` is `jsonencode()` of a literal object. The same configuration scanned as source is flagged. If the policy expression has any reference (for example, a `local` used for the action list), the plan is flagged correctly, even though the planned policy string is byte-identical.

In the plan's `configuration` section, Terraform records `jsonencode({...literal...})` as an empty expression (`"policy": {}`): no `constant_value` and no `references`. The computed policy string is present in `planned_values` and `resource_changes`. It looks like the plan parser takes the attribute from the configuration expression and only falls back to the planned value when the expression has references.

## Steps to reproduce

Two configs, attached as `repro/trivy-literal/main.tf` and `repro/trivy-reference/main.tf`. They differ only in `Action = ["iam:PassRole"]` vs `Action = local.actions` (with `local.actions = ["iam:PassRole"]`).

```
terraform init && terraform plan -out tfplan && terraform show -json tfplan > tfplan.json
trivy config --skip-check-update --format json .                 # source
mkdir p && mv tfplan.json p/ && trivy config --skip-check-update --format json p   # plan
```

| Config | Source | Plan JSON |
|---|---|---|
| literal (`jsonencode` of a literal) | AWS-0342 | nothing |
| reference (`Action = local.actions`) | AWS-0342 | AWS-0342 |

The planned `policy` value is `{"Statement":[{"Action":["iam:PassRole"],"Effect":"Allow","Resource":"*"}],"Version":"2012-10-17"}` in both plans.

## Expected behavior

AWS-0342 fires on both plans, since the planned policy is identical.

## Impact

`jsonencode` of a literal is the most common way to write an IAM policy in Terraform, so plan-mode scanning silently skips most policies. We saw this on 4 of 4 base cases from Bishop Fox's iam-vulnerable project, which are flagged in source mode and missed in plan mode.

## Environment

Trivy 0.77.0 (embedded checks, `--skip-check-update`), Terraform 1.17.3, hashicorp/aws 6.75.0, macOS arm64.

## Context

Found during a course research project on IaC scanner robustness (CMP_SC 4530/7530, University of Missouri). Happy to share more detail.
