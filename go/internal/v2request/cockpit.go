package v2request

const CockpitPath = "/cockpit"

// CockpitRootGrant identifies the capability for the shared root bridge.
//
// @ ensures root == (group == "application.cockpit.admin")
// @ decreases
func CockpitRootGrant(group string) (root bool) {
	return group == "application.cockpit.admin"
}

type CockpitRoute struct {
	Service, Exposure, Path, AuthMode, Capability string
	PathCount                                     int
}

// Allowed authorizes the exclusive V2 route to the shared Cockpit bridge.
//
// @ ensures permitted == (r.Service == "cockpit" && r.Exposure == "path" && r.PathCount == 1 && r.Path == CockpitPath && r.AuthMode == "identity" && r.Capability == "admin")
// @ decreases
func (r CockpitRoute) Allowed() (permitted bool) {
	return r.Service == "cockpit" && r.Exposure == "path" && r.PathCount == 1 && r.Path == CockpitPath &&
		r.AuthMode == "identity" && r.Capability == "admin"
}
