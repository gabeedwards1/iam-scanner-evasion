# AWS profile for the equivalence oracle

The oracle makes two kinds of AWS call. Both are free, read-only, and create no resources:

- `iam:SimulateCustomPolicy` (IAM policy simulator, used with custom policies only)
- `access-analyzer:ValidatePolicy` (checks that AWS accepts a policy document)

Neither API looks at anything in the account. They only evaluate the policy text they're sent.

## Steps (in Gabe's own account, AWS console)

1. IAM > Users > Create user, named `iam-study-oracle`. No console access.
2. Add an inline policy with exactly this content. Neither action supports resource-level restrictions, so the Resource has to be `"*"`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "iam:SimulateCustomPolicy",
        "access-analyzer:ValidatePolicy"
      ],
      "Resource": "*"
    }
  ]
}
```

3. Security credentials > Create access key (use case: CLI).
4. In this project's Claude Code session, run: `! aws configure --profile iam-study` (region `us-east-1`, output `json`).
5. Optional check: `! aws sts get-caller-identity --profile iam-study`. The account ID it prints must never be committed.

## When the study is done

Delete the access key and the `iam-study-oracle` user. The key is long-lived, but it can only call the two APIs above.
