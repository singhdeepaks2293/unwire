terraform {
  backend "s3" {}
}
provider "aws" { region = var.region }
variable "region" { type = string }
variable "db_password" { sensitive = true }
locals { name = "demo" }
resource "aws_vpc" "main" { cidr_block = "10.0.0.0/16" }
resource "aws_instance" "web" {
  ami = data.aws_ami.ubuntu.id
  subnet_id = module.app.subnet_id
  depends_on = [aws_vpc.main]
  tags = { Name = local.name }
}
data "aws_ami" "ubuntu" {}
module "app" {
  source = "./modules/app"
  region = var.region
}
output "web_ip" { value = aws_instance.web.public_ip }
