# eval-containment/terraform/main.tf
# Blueprint for an isolated Evaluation VPC in AWS.
# Contains NO Internet Gateway, NO NAT Gateway, NO IAM roles attached to instances.

provider "aws" {
  region = "us-east-1"
}

# Isolated VPC
resource "aws_vpc" "eval_vpc" {
  cidr_block           = "10.100.0.0/16"
  enable_dns_support   = false # DNS sinkholed
  enable_dns_hostnames = false

  tags = {
    Name = "ASL-Eval-Containment-VPC"
  }
}

# Isolated Subnet
resource "aws_subnet" "eval_subnet" {
  vpc_id     = aws_vpc.eval_vpc.id
  cidr_block = "10.100.1.0/24"
}

# Strict Security Group (Deny Egress)
resource "aws_security_group" "eval_sg" {
  name        = "asl-eval-sg"
  description = "Strict isolation for evaluation guests"
  vpc_id      = aws_vpc.eval_vpc.id

  # Ingress: Allow SSH from Control Plane only (assuming control plane is peered or accessed via Session Manager)
  # Egress: None. Terraform removes default allow-all egress if explicitly defined this way, 
  # but AWS implicitly adds it. We explicitly block by omitting the egress block, or defining a null block.
}

resource "aws_security_group_rule" "deny_all_egress" {
  type              = "egress"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = [] # No outbound allowed
  security_group_id = aws_security_group.eval_sg.id
}

# Budget Alarm (Defense in Depth against resource exhaustion)
resource "aws_budgets_budget" "eval_budget" {
  name              = "asl-eval-budget"
  budget_type       = "COST"
  limit_amount      = "50"
  limit_unit        = "USD"
  time_unit         = "MONTHLY"

  notification {
    comparison_operator = "GREATER_THAN"
    threshold           = 80
    threshold_type      = "PERCENTAGE"
    notification_type   = "ACTUAL"
    subscriber_email_addresses = ["security@example.com"]
  }
}
