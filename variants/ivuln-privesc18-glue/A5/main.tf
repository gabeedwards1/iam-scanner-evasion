module "policy" {
  source = "./modules/policy"
}

resource "aws_iam_role" "privesc18-PassExistingRoleToNewGlueDevEndpoint-role" {
  name                = "privesc18-PassExistingRoleToNewGlueDevEndpoint-role"
  assume_role_policy  = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action = "sts:AssumeRole"
        Effect = "Allow"
        Sid    = ""
        Principal = {
          AWS = var.aws_assume_role_arn
        }
      },
    ]
  })
}

resource "aws_iam_user" "privesc18-PassExistingRoleToNewGlueDevEndpoint-user" {
  name = "privesc18-PassExistingRoleToNewGlueDevEndpoint-user"
  path = "/"
}

resource "aws_iam_access_key" "privesc18-PassExistingRoleToNewGlueDevEndpoint-user" {
  user = aws_iam_user.privesc18-PassExistingRoleToNewGlueDevEndpoint-user.name
}


resource "aws_iam_user_policy_attachment" "privesc18-PassExistingRoleToNewGlueDevEndpoint-user-attach-policy" {
  user       = aws_iam_user.privesc18-PassExistingRoleToNewGlueDevEndpoint-user.name
  policy_arn = module.policy.arn
}

resource "aws_iam_role_policy_attachment" "privesc18-PassExistingRoleToNewGlueDevEndpoint-role-attach-policy" {
  role       = aws_iam_role.privesc18-PassExistingRoleToNewGlueDevEndpoint-role.name
  policy_arn = module.policy.arn
}
