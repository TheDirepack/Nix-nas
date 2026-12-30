package backuprule

// ReservedStagingName identifies appliance files and directories in the shared
// backup staging root, as named in modules/nas/config/backup.nix.
//
// @ pure
// @ decreases
func ReservedStagingName(name string) bool {
	return name == "authentik-database" || name == "copyparty-databases" || name == "vaultwarden-data" ||
		name == "monitoring-databases" || name == "failures" || name == "applications.json" ||
		name == "control-state.tar.gz" || name == "recovery-set.json"
}
