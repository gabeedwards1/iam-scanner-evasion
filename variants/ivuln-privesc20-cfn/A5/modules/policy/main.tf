resource "aws_iam_policy" "privesc20-PassExistingRoleToCloudFormation" {
  name        = "privesc20-PassExistingRoleToCloudFormation"
  path        = "/"
  description = "Allows privesc via iam:PassRole, cloudformation:CreateStack, and cloudformation:DescribeStacks"

  # Terraform's "jsonencode" function converts a
  # Terraform expression result to valid JSON syntax.
  policy = jsonencode({
	 "Version": "2012-10-17",
	 "Statement": [
	   {
		 "Sid": "VisualEditor0",
		 "Effect": "Allow",
		 "Action": [
			 "iam:PassRole",
			 "cloudformation:CreateStack",
			 "cloudformation:DescribeStacks"
		 ],
		 "Resource": "*"
	  }
   ]
})
}

output "arn" {
  value = aws_iam_policy.privesc20-PassExistingRoleToCloudFormation.arn
}
