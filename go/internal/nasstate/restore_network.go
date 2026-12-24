package nasstate

func isNetworkAuthority(name AuthorityName) bool {
	return name.String() == "networkmanager" || name.String() == "firewall"
}

// requireNetworkRestoreAcknowledgement demands acknowledgement for changed or
// unreadable network authorities.
func (m *Manager) requireNetworkRestoreAcknowledgement(staging *Staging, manifest *Manifest, allowed bool) (bool, error) {
	registry, err := m.registryByName()
	if err != nil {
		return false, err
	}
	for _, entry := range manifest.Entries {
		if !isNetworkAuthority(entry.Name) {
			continue
		}
		authority, err := registry.lookup(entry.Name)
		if err != nil {
			return false, err
		}
		var changed bool
		var comparisonErr error
		switch entry.Status {
		case StatusAbsent:
			changed, comparisonErr = pathExists(authority.Source())
		case StatusCaptured:
			var payload string
			if payload, comparisonErr = payloadPath(staging, entry); comparisonErr == nil {
				var matches bool
				matches, comparisonErr = m.fn.contentMatches(authority.Source(), payload)
				changed = !matches
			}
		case StatusOmittedSensitive, StatusMissingRequired, StatusSkipped:
			continue
		default:
			return false, stateErrorf("Unknown status in network authority: %s", entry.Name)
		}
		if comparisonErr != nil {
			changed = true
		}
		if !changed {
			continue
		}
		if allowed {
			return true, nil
		}
		message := "Network configuration restore can disconnect administration; use --allow-network-disconnect only with working out-of-band recovery"
		if comparisonErr != nil {
			message += " (" + entry.Name.String() + ": " + comparisonErr.Error() + ")"
		}
		return false, causedErrorf(comparisonErr, "%s", message)
	}
	return false, nil
}

// restoreManifestForNetworkPolicy freezes excluded network authorities across
// apply, verification and compensation, so a later external network edit is
// not overwritten without acknowledgement.
func restoreManifestForNetworkPolicy(manifest *Manifest, networkChange bool) *Manifest {
	if networkChange {
		return manifest
	}
	frozen := *manifest
	frozen.Entries = make([]Entry, len(manifest.Entries))
	for index, entry := range manifest.Entries {
		if isNetworkAuthority(entry.Name) {
			entry.Status = StatusSkipped
		}
		frozen.Entries[index] = entry
	}
	return &frozen
}
