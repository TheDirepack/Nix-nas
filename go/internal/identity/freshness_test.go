package identity

import (
	"slices"
	"testing"
	"time"
)

// swapAccount replaces the automation account with a login account while the
// caller waits for the automation role.
type swapAccount struct{ *fakeAK }

func (s swapAccount) FindRole(name string) (*RoleRecord, error) {
	s.users[0].Type = "internal"
	return s.fakeAK.FindRole(name)
}

func TestTheAutomationRoleIsOnlyGrantedToTheAccountThatIsThereNow(t *testing.T) {
	f := provisionAK(t, true)
	_, err := ProvisionRuntimeToken(swapAccount{f}, time.Hour)
	wantError(t, err, "not an enabled service account")
	if got := f.called("AddRoleUser"); len(got) != 0 {
		t.Fatalf("the role went to an account that is no service account: %v", got)
	}
}

func TestAnAccountIsUpdatedFromItsGroupsAtTheTimeOfTheUpdate(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addUser(f, 7, "bob", true, "nas_users")
	f.afterOp = func(op, _ string) {
		if op == "CreateUser" {
			f.users[1].GroupPKs = append(f.users[1].GroupPKs, spk("app"))
		}
	}
	plan := mustPlan(t, accountJSON()+","+accountJSON(`username="bob"`, `name="Bob"`, `email="bob@example.test"`))
	_, err := ApplyAccountPlan(f, cfg, plan, false)
	noError(t, err)
	if bob := f.users[1]; !slices.Contains(bob.GroupPKs, spk("app")) {
		t.Fatalf("the update dropped an application assignment made after the plan was read: %v", bob.GroupPKs)
	}
}

func TestAnAccountThatLostItsManagedMarkIsNotDeactivated(t *testing.T) {
	cfg := accountConfig(t)
	f := accountAK(t)
	addUser(f, 1, "admin", true, "nas_admin")
	addManaged(f, 8, "old", true, "nas_users")
	plan := mustPlan(t, accountJSON(`username="admin"`, `name="Admin"`, `email="admin@example.test"`, `groups=["nas_admin"]`))
	plan.DeactivateMissing = true
	f.afterOp = func(op, _ string) {
		if op == "UpdateUser" {
			f.users[1].Attributes = Attributes{}
		}
	}
	_, err := ApplyAccountPlan(f, cfg, plan, false)
	if err == nil || !f.users[1].Active {
		t.Fatalf("a user without the managed mark was deactivated: err=%v active=%v", err, f.users[1].Active)
	}
}

func TestAFolderCreatedAfterTheReadIsNotReplaced(t *testing.T) {
	f := newST(t)
	f.writeState(emptyOwnership())
	f.r.EnsureFolder = func(id FolderID) error {
		f.api.folders[id.String()] = ObservedFolder{ID: id.String(), Path: "/made/by/hand"}
		return nil
	}
	_, err := f.apply(desiredOf([]SyncthingFolder{testFolder("alice", deviceAlice)}, []SyncthingDevice{testDevice(deviceAlice, "A")}))
	wantError(t, err, "unmanaged Syncthing folder")
	for _, m := range f.api.mutations() {
		if m == "PUT folder nas-alice-backup" {
			t.Fatalf("a folder that appeared after the read was replaced: %v", f.api.mutations())
		}
	}
}

func TestADeviceCreatedAfterTheReadIsNotReplaced(t *testing.T) {
	f := newST(t)
	f.writeState(emptyOwnership())
	f.r.EnsureFolder = func(FolderID) error {
		f.api.devices[devID(deviceAlice)] = ObservedDevice{DeviceID: devID(deviceAlice), Name: "by hand"}
		return nil
	}
	_, err := f.apply(desiredOf([]SyncthingFolder{testFolder("alice", deviceAlice)}, []SyncthingDevice{testDevice(deviceAlice, "A")}))
	wantError(t, err, "unmanaged Syncthing device")
	if got := f.api.devices[devID(deviceAlice)].Name; got != "by hand" {
		t.Fatalf("a device that appeared after the read was replaced: %q", got)
	}
}
