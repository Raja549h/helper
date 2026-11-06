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

  tags = {
    Name = "ASL-Eval-Containment-Subnet"
  }
}

# Strict Security Group (Deny Egress)
#
# The group has NO ingress rules and NO egress rules. That is the whole
# containment claim: an SG with no rules allows no traffic in either
# direction.
#
# A security group created by AWS starts with a default ALLOW-ALL egress
# rule. Terraform removes that default when the `egress` block is omitted
# (see the AWS provider's note on egress rules), so omitting it is what
# produces "no egress" -- which is why there is no explicit deny rule here.
#
# An earlier version of this file expressed the deny as a separate
# `aws_security_group_rule` with an empty `cidr_blocks` list. The provider
# rejects that: a rule needs at least one source or target, so
# `terraform validate` failed with "one of cidr_blocks, ... must be
# specified". The empty rule was also a lie -- it denied nothing.
resource "aws_security_group" "eval_sg" {
  name        = "asl-eval-sg"
  description = "Strict isolation for evaluation guests"
  vpc_id      = aws_vpc.eval_vpc.id

  tags = {
    Name = "ASL-Eval-Containment-SG"
  }

  # Ingress: none. Egress: none (see the note above).
}

# The VPC's default security group, emptied.
#
# Creating a VPC also creates a security group named "default" in it, and that
# group allows every member to talk to every other member and allows all
# outbound traffic. Nothing above references it, which is exactly the problem:
# an instance launched without an explicit `vpc_security_group_ids` lands in it,
# and the containment this blueprint claims then depends on a resource the
# blueprint never mentions. `aws_default_security_group` is the only way to own
# that group in Terraform, and with no rule blocks in it Terraform revokes every
# rule AWS put there -- so the fallback is the same empty group as everything
# else in this VPC.
resource "aws_default_security_group" "eval_default" {
  vpc_id = aws_vpc.eval_vpc.id

  tags = {
    Name = "ASL-Eval-Containment-Default-SG"
  }
}

# Who to tell when the evaluation run starts costing money.
#
# There is no default on purpose. This used to be a literal
# security@example.com, and example.com is the domain RFC 2606 reserves for
# documentation -- so every deployment built from this blueprint sent its
# budget alarm to a mailbox no one owns, and the operator read the same words
# about cost containment in a report that had no way to tell them anything.
# Pass the real address the way the provider reads any variable:
#
#   export TF_VAR_security_contact_email="$SECURITY_CONTACT_EMAIL"
variable "security_contact_email" {
  description = "Address that receives the evaluation-budget alarm. Required: an alert routed to an address nobody owns is an alert nobody receives."
  type        = string
}

# Budget Alarm (Defense in Depth against resource exhaustion)
resource "aws_budgets_budget" "eval_budget" {
  name         = "asl-eval-budget"
  budget_type  = "COST"
  limit_amount = "50"
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.security_contact_email]
  }
}
