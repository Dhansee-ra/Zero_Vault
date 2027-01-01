variable "aws_region" {
  description = "AWS region for ZeroVault deployment"
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment (staging or production)"
  type        = string
  default     = "production"
}

variable "vpc_cidr" {
  description = "CIDR block for ZeroVault VPC"
  type        = string
  default     = "10.20.0.0/16"
}

variable "allowed_cors_origins" {
  description = "Frontend HTTPS origins permitted to PUT/GET directly to encrypted S3 bucket"
  type        = list(string)
  default     = ["https://app.zerovault.example.com"]
}

variable "acm_certificate_arn" {
  description = "ARN of ACM TLS certificate attached to ALB HTTPS listener (required for HTTPS)"
  type        = string
  default     = ""
}

variable "db_instance_class" {
  description = "RDS PostgreSQL instance class"
  type        = string
  default     = "db.t4g.micro"
}

variable "db_name" {
  description = "PostgreSQL database name"
  type        = string
  default     = "zerovault"
}

variable "db_username" {
  description = "PostgreSQL master username"
  type        = string
  default     = "zerovault_admin"
}

variable "db_password" {
  description = "PostgreSQL master password (supply via TF_VAR_db_password or Secrets Manager; never commit)"
  type        = string
  sensitive   = true
}

variable "ec2_instance_type" {
  description = "EC2 instance type for stateless FastAPI backend Auto Scaling Group"
  type        = string
  default     = "t3.small"
}

variable "ec2_ami_id" {
  description = "Amazon Linux 2023 / Ubuntu AMI ID for FastAPI backend instances"
  type        = string
  default     = "ami-0c02fb55956c7d316"
}

variable "asg_min_size" {
  description = "Minimum FastAPI EC2 instances in Auto Scaling Group"
  type        = number
  default     = 2
}

variable "asg_max_size" {
  description = "Maximum FastAPI EC2 instances in Auto Scaling Group"
  type        = number
  default     = 6
}
