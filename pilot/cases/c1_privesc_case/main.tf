resource "aws_iam_policy" "p" {
  name   = "p"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow",
    Action = ["IAM:PassRole", "Lambda:CreateFunction", "Lambda:InvokeFunction"], Resource = "*" }] })
}
