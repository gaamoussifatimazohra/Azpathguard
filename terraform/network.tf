resource "azurerm_resource_group" "rg" {
  name     = "rg-azpathguard-lab"
  location = var.location
}

resource "azurerm_virtual_network" "vnet" {
  name                = "vnet-azpathguard"
  address_space       = ["10.0.0.0/16"]
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name
}

resource "azurerm_subnet" "web" {
  name                 = "snet-web"
  resource_group_name  = azurerm_resource_group.rg.name
  virtual_network_name = azurerm_virtual_network.vnet.name
  address_prefixes     = ["10.0.1.0/24"]
}

resource "azurerm_subnet" "internal" {
  name                 = "snet-internal"
  resource_group_name  = azurerm_resource_group.rg.name
  virtual_network_name = azurerm_virtual_network.vnet.name
  address_prefixes     = ["10.0.2.0/24"]
}

# NSG web : SSH ouvert à Internet (vulnérable) ou limité à la plage d'administration (durci)
resource "azurerm_network_security_group" "nsg_web" {
  name                = "nsg-web"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name

  security_rule {
    name                       = var.hardened ? "allow-ssh-admin" : "allow-ssh-internet"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = var.hardened ? var.admin_cidr : "*"
    destination_address_prefix = "*"
  }
}

# NSG interne : SSH latéral autorisé (vulnérable) ou refusé explicitement (durci)
resource "azurerm_network_security_group" "nsg_internal" {
  name                = "nsg-internal"
  location            = azurerm_resource_group.rg.location
  resource_group_name = azurerm_resource_group.rg.name

  security_rule {
    name                       = var.hardened ? "deny-ssh-vnet" : "allow-ssh-vnet"
    priority                   = var.hardened ? 90 : 100
    direction                  = "Inbound"
    access                     = var.hardened ? "Deny" : "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet_network_security_group_association" "web" {
  subnet_id                 = azurerm_subnet.web.id
  network_security_group_id = azurerm_network_security_group.nsg_web.id
}

resource "azurerm_subnet_network_security_group_association" "internal" {
  subnet_id                 = azurerm_subnet.internal.id
  network_security_group_id = azurerm_network_security_group.nsg_internal.id
}