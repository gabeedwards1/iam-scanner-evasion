resource "aws_iam_policy" "p" {
  name   = "p"
  policy = jsonencode({ Version = "2012-10-17", Statement = [{ Effect = "Allow", Action = "*", Resource = "*",
    Condition = { IpAddress = { "aws:SourceIp" = "0.0.0.0/0" } } }] })
}
