resource "random_id" "bucket_suffix" {
  byte_length = 4
}

# Private S3 bucket storing strictly client-side encrypted ciphertext objects
resource "aws_s3_bucket" "encrypted_objects" {
  bucket = "zerovault-${var.environment}-objects-${random_id.bucket_suffix.hex}"
}

resource "aws_s3_bucket_public_access_block" "encrypted_objects" {
  bucket                  = aws_s3_bucket.encrypted_objects.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "encrypted_objects" {
  bucket = aws_s3_bucket.encrypted_objects.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Server-side SSE-S3 acts as defense-in-depth beneath client-side AES-256-GCM
resource "aws_s3_bucket_server_side_encryption_configuration" "encrypted_objects" {
  bucket = aws_s3_bucket.encrypted_objects.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# Enforce TLS-only access to S3 bucket
resource "aws_s3_bucket_policy" "enforce_tls" {
  bucket = aws_s3_bucket.encrypted_objects.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          aws_s3_bucket.encrypted_objects.arn,
          "${aws_s3_bucket.encrypted_objects.arn}/*"
        ]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      }
    ]
  })
}

# CORS allows browser direct presigned PUT/GET without routing payloads through FastAPI
resource "aws_s3_bucket_cors_configuration" "encrypted_objects" {
  bucket = aws_s3_bucket.encrypted_objects.id

  cors_rule {
    allowed_headers = ["*"]
    allowed_methods = ["GET", "PUT", "HEAD"]
    allowed_origins = var.allowed_cors_origins
    expose_headers  = ["ETag", "Content-Length"]
    max_age_seconds = 3600
  }
}

# Automatically abort orphaned multipart uploads after 1 day
resource "aws_s3_bucket_lifecycle_configuration" "encrypted_objects" {
  bucket = aws_s3_bucket.encrypted_objects.id

  rule {
    id     = "abort-incomplete-multipart"
    status = "Enabled"
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}
