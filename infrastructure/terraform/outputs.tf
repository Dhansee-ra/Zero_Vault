output "vpc_id" {
  description = "ID of ZeroVault VPC"
  value       = aws_vpc.main.id
}

output "alb_dns_name" {
  description = "Public DNS name of the Application Load Balancer"
  value       = aws_lb.app.dns_name
}

output "s3_bucket_name" {
  description = "Private encrypted object storage bucket name"
  value       = aws_s3_bucket.encrypted_objects.id
}

output "rds_endpoint" {
  description = "Private RDS PostgreSQL endpoint"
  value       = aws_db_instance.postgres.endpoint
}

output "cloudwatch_log_group" {
  description = "CloudWatch log group for FastAPI instances"
  value       = aws_cloudwatch_log_group.backend.name
}
