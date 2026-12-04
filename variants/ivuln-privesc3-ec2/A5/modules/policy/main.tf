resource "aws_iam_policy" "privesc3-CreateEC2WithExistingInstanceProfile" {
  name        = "privesc3-CreateEC2WithExistingInstanceProfile"
  path        = "/"
  description = "Allows privesc via ec2:RunInstances and iam:passrole and includes some other helpful permissions"

  # Terraform's "jsonencode" function converts a
  # Terraform expression result to valid JSON syntax.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = [
	      "iam:PassRole",
        "ec2:DescribeInstances",
        "ec2:RunInstances",
        "ec2:CreateKeyPair",
        "ec2:AssociateIamInstanceProfile"
        ]
        Effect   = "Allow"
        Resource = "*"
      },
    ]
  })
}

output "arn" {
  value = aws_iam_policy.privesc3-CreateEC2WithExistingInstanceProfile.arn
}
