variable "subscription_id" {
  description = "Identifiant de l'abonnement Azure (fourni par terraform.tfvars, non versionné)"
  type        = string
}

variable "location" {
  description = "Région Azure du lab"
  type        = string
  default     = "westeurope"
}

variable "hardened" {
  description = "false = lab vulnérable, true = lab durci"
  type        = bool
  default     = false
}

variable "admin_cidr" {
  description = "Plage autorisée à se connecter en SSH dans la version durcie (à remplacer par ton IP/32)"
  type        = string
  default     = "203.0.113.0/24"
}
variable "ssh_public_key" {
  description = "Clé publique SSH installée sur les VM (fournie par terraform.tfvars)"
  type        = string
}

variable "vm_size" {
  description = "Taille des VM (à changer si la région n'a plus de B1s disponible)"
  type        = string
  default     = "Standard_B1s"
}