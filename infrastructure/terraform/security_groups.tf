# ALB Security Group: Accepts HTTPS (443) and HTTP->HTTPS redirect (80) from internet
resource "aws_security_group" "alb" {
  name        = "zerovault-alb-sg"
  description = "Public HTTPS/HTTP access to ZeroVault Application Load Balancer"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# Backend FastAPI EC2 Security Group: Only accepts traffic on port 8000 from ALB
resource "aws_security_group" "backend" {
  name        = "zerovault-backend-sg"
  description = "FastAPI backend instances accessible only from ALB"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port       = 8000
    to_port         = 8000
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# RDS PostgreSQL Security Group: Only accepts port 5432 from backend instances
resource "aws_security_group" "rds" {
  name        = "zerovault-rds-sg"
  description = "RDS PostgreSQL accessible strictly from FastAPI backend instances"
  vpc_id      = aws_vpc.main.id

  ingress {
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.backend.id]
  }
}
