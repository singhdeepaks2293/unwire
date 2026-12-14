variable "region" {}
resource "aws_subnet" "app" {}
output "subnet_id" { value = aws_subnet.app.id }
