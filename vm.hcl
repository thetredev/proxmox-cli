name = "app"

disk "scsi0" {
  storage = "vmdata"
  size    = "8G"
}

network "net1" {
  bridge = "vmbr0"
  vlan_tag = 5000
}
