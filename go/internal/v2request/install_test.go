package v2request

import "testing"

func TestSelectInstallOperation(t *testing.T) {
	for _, item := range []struct {
		unpublished, remove bool
		want                InstallOperation
	}{
		{true, true, DisallowedInstall},
		{true, false, LinkNewProjection},
		{false, true, RemoveProjection},
		{false, false, RenameProjection},
	} {
		if got := SelectInstallOperation(item.unpublished, item.remove); got != item.want {
			t.Errorf("install operation for unpublished=%v remove=%v is %v, want %v",
				item.unpublished, item.remove, got, item.want)
		}
	}
}
