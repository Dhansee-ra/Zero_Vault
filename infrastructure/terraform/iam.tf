# Least-privilege IAM Role for stateless FastAPI EC2 instances
resource "aws_iam_role" "backend_ec2" {
  name = "zerovault-${var.environment}-backend-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action    = "sts:AssumeRole"
        Effect    = "Allow"
        Principal = { Service = "ec2.amazonaws.com" }
      }
    ]
  })
}

# Backend can ONLY sign/head/delete objects in the dedicated encrypted bucket & write logs
resource "aws_iam_role_policy" "backend_least_privilege" {
  name = "zerovault-backend-s3-cloudwatch"
  role = aws_iam_role.backend_ec2.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "BucketHeadAndList"
        Effect = "Allow"
        Action = ["s3:ListBucket", "s3:GetBucketLocation"]
        Resource = aws_s3_bucket.encrypted_objects.arn
      },
      {
        Sid    = "ObjectPresignHeadDelete"
        Effect = "Allow"
        Action = [
          "s3:PutObject",
          "s3:GetObject",
          "s3:DeleteObject"
        ]
        Resource = "${aws_s3_bucket.encrypted_objects.arn}/vault/*"
      },
      {
        Sid    = "CloudWatchLogging"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "${aws_cloudwatch_log_group.backend.arn}:*"
      }
    ]
  })
}

resource "aws_iam_instance_profile" "backend_ec2" {
  name = "zerovault-${var.environment}-instance-profile"
  role = aws_iam_role.backend_ec2.name
}
