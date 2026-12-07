# INTENTIONALLY INSECURE DEMO INFRASTRUCTURE - NEVER APPLY.
# Planted misconfigurations for Checkov. Nothing here is deployed.

resource "aws_security_group" "web" {
  name        = "demo-web"
  description = "Demo web server security group"

  ingress {
    description = "SSH from anywhere"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "app" {
  identifier          = "demo-app-db"
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  allocated_storage   = 20
  username            = "app"
  manage_master_user_password = true
  publicly_accessible = true
  storage_encrypted   = false
  skip_final_snapshot = true
}
