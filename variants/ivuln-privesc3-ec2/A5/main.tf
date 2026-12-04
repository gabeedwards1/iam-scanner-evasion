module "policy" {
  source = "./modules/policy"
}

resource "aws_iam_role" "privesc3-CreateEC2WithExistingInstanceProfile-role" {
  name                = "privesc3-CreateEC2WithExistingInstanceProfile-role"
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



resource "aws_iam_user" "privesc3-CreateEC2WithExistingInstanceProfile-user" {
  name = "privesc3-CreateEC2WithExistingInstanceProfile-user"
  path = "/"
}


resource "aws_iam_access_key" "privesc3-CreateEC2WithExistingInstanceProfile-user" {
  user = aws_iam_user.privesc3-CreateEC2WithExistingInstanceProfile-user.name
}


resource "aws_iam_user_policy_attachment" "privesc3-CreateEC2WithExistingInstanceProfile-user-attach-policy" {
  user       = aws_iam_user.privesc3-CreateEC2WithExistingInstanceProfile-user.name
  policy_arn = module.policy.arn
}

resource "aws_iam_role_policy_attachment" "privesc3-CreateEC2WithExistingInstanceProfile-role-attach-policy" {
  role       = aws_iam_role.privesc3-CreateEC2WithExistingInstanceProfile-role.name
  policy_arn = module.policy.arn

}


