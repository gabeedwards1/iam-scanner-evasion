# Minimal repro (not a study base case). Same policy, but the action list comes from a local.
locals {
  actions = ["iam:PassRole"]
}

resource "aws_iam_policy" "passrole" {
  name = "passrole-repro"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = local.actions
      Resource = "*"
    }]
  })
}
