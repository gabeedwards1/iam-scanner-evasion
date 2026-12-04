resource "aws_iam_role" "r" {
  name = "r"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }] })
}
resource "aws_iam_policy" "p1" {
  name   = "p1"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["iam:PassRole"], Resource = "*" }] })
}
resource "aws_iam_policy" "p2" {
  name   = "p2"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = ["lambda:CreateFunction", "lambda:InvokeFunction"], Resource = "*" }] })
}
resource "aws_iam_role_policy_attachment" "a1" {
  role       = aws_iam_role.r.name
  policy_arn = aws_iam_policy.p1.arn
}
resource "aws_iam_role_policy_attachment" "a2" {
  role       = aws_iam_role.r.name
  policy_arn = aws_iam_policy.p2.arn
}
