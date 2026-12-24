package installrule

// Machine is what the installer found out and nobody typed.
type Machine struct {
	// UEFI selects systemd-boot; otherwise GRUB goes onto the boot disk.
	UEFI bool
	// SerialConsole keeps the first serial port as a console, because the
	// operator installed over it.
	SerialConsole bool
}

// PasswordHashFile is where the installed system reads the password hash of
// the recovery administrator.
const PasswordHashFile = "/var/lib/nas/recovery-password-hash" // #nosec G101 -- a path

// Block is the machine's part of local.nix. Every answer in it is a Literal.
//
// @ decreases
func Block(s Settings, m Machine) (res string) {
	res = "  networking.hostName = " + s.host.String() + ";\n" +
		"  networking.hostId = " + s.hostID.String() + ";\n" +
		"  nas.trustedInterfaces = [ " + s.iface.String() + " ];\n"
	if m.UEFI {
		res += "  boot.loader.systemd-boot.enable = true;\n" +
			"  boot.loader.efi.canTouchEfiVariables = true;\n"
	} else {
		res += "  boot.loader.grub.enable = true;\n" +
			"  boot.loader.grub.device = " + s.bootDisk.String() + ";\n"
	}
	if m.SerialConsole {
		res += "  boot.kernelParams = [ \"console=tty0\" \"console=ttyS0,115200n8\" ];\n"
	}
	res += "  users.users." + s.administrator.String() + " = {\n" +
		"    isNormalUser = true;\n" +
		"    extraGroups = [ \"wheel\" \"nas-administrators\" \"nas-operations\" ];\n" +
		"    hashedPasswordFile = \"" + PasswordHashFile + "\";\n"
	if s.key.String() != "\"\"" {
		res += "    openssh.authorizedKeys.keys = [ " + s.key.String() + " ];\n"
	}
	return res + "  };\n"
}
