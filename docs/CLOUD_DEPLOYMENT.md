# ZeroVault — AWS Cloud Deployment & Scalability Guide

## 1. Production AWS Architecture

```mermaid
flowchart TB
    User["User Browser (HTTPS + Web Crypto)"] --> ALB["Application Load Balancer (ACM TLS 1.3)"]
    User -->|"Direct Presigned PUT/GET (TLS)"| S3["Private AWS S3 Bucket (Public Access Blocked)"]
    ALB --> ASG["Auto Scaling Group: Private EC2 FastAPI Instances"]
    ASG --> RDS["Private RDS PostgreSQL (Multi-AZ, Encrypted)"]
    ASG --> Redis["ElastiCache Redis (Rate Limiting)"]
    ASG --> CW["CloudWatch Logs & 5XX Alarms"]
```

---

## 2. Two Deployment Tiers

### Option A: Scalable Production Architecture (Terraform in `infrastructure/terraform/`)
- **VPC**: 2 public subnets (ALB + NAT Gateway) and 2 private subnets (FastAPI EC2 ASG + RDS PostgreSQL).
- **Application Load Balancer**: Terminates TLS 1.3 via ACM certificate, redirects HTTP `:80` to HTTPS `:443`, and health-checks `/health`.
- **EC2 Auto Scaling Group**: Runs stateless Dockerized FastAPI containers (`min=2, max=6`, CPU target-tracking at 65%), using IMDSv2 and a least-privilege IAM Instance Profile (`s3:PutObject`, `s3:GetObject`, `s3:DeleteObject` scoped to `arn:aws:s3:::bucket/vault/*`, plus CloudWatch Logs).
- **RDS PostgreSQL**: Private subnet (`publicly_accessible=false`), encrypted gp3 storage, 7-day automated backups, Multi-AZ in production.
- **Private S3 Bucket**: Public access blocked, TLS-only bucket policy (`aws:SecureTransport=true`), versioning enabled, SSE-S3 defense-in-depth, CORS restricted to frontend HTTPS origin, lifecycle rule aborting incomplete multipart uploads after 1 day.

### Option B: Low-Cost Single-Instance Alternative (~$10–$20/month)
For portfolio demos or low-traffic staging:
1. Provision a single `t3.small` or `t4g.small` EC2 instance with Docker & Caddy/Nginx (automatic Let's Encrypt HTTPS).
2. Run `docker compose up -d` with PostgreSQL and Redis containers on the instance EBS volume, pointing `STORAGE_BACKEND=s3` to a private AWS S3 bucket (pay-per-GB, near-zero idle cost).
3. Trade-off vs Option A: Single point of failure (no Multi-AZ RDS or ALB auto scaling), but preserves the exact same zero-knowledge encryption and direct-to-S3 presigned URL scalability.

---

## 3. Terraform Usage (Do Not Auto-Provision Without Approval)

```powershell
cd infrastructure/terraform
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars and set $env:TF_VAR_db_password="your-strong-password"
terraform init -backend=false
terraform validate
# Only run plan/apply when explicitly ready to provision AWS resources:
# terraform plan -out=tfplan
# terraform apply tfplan
```
