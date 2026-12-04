resource "aws_iam_policy" "privesc18-PassExistingRoleToNewGlueDevEndpoint" {
  name        = "privesc18-PassExistingRoleToNewGlueDevEndpoint"
  path        = "/"
  description = "Allows privesc via glue:CreateDevEndpoint, glue:GetDevEndpoint and iam:passrole"

  # Terraform's "jsonencode" function converts a
  # Terraform expression result to valid JSON syntax.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = [
	      "glue:CreateDevEndpoint",
        "glue:GetDevEndpoint",
 			  "iam:PassRole"			  
        ]
        Effect   = "Allow"
        Resource = "*"
      },
    ]
  })
}

output "arn" {
  value = aws_iam_policy.privesc18-PassExistingRoleToNewGlueDevEndpoint.arn
}
