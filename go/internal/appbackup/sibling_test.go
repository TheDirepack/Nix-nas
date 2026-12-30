package appbackup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheStorageOfACopiedApplication(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	zfs := filepath.Join(dir, "zfs")
	// A dataset exists when it was created, or when it is one of the template.
	script := `#!/bin/sh
echo "$*" >>` + log + `
case "$1" in
list) for name; do :; done; case "$name" in *copy*) echo "dataset does not exist" >&2; exit 1;; esac;;
get) printf 'recordsize\t16384\n';;
create) for name; do case "$name" in mountpoint=*) mkdir "${name#mountpoint=}";; esac; done;;
esac
`
	if err := os.WriteFile(zfs, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	restore := Restore{StorageTools: dir}
	makeSibling := func(model, next Place) error {
		finish, err := restore.MakeSibling(t.Context(), model, next)
		if finish != nil {
			if cleanup := finish(err != nil); cleanup != nil {
				t.Error(cleanup)
			}
		}
		return err
	}
	model := Place{Path: filepath.Join(dir, "apps/tool/data")}
	if err := os.MkdirAll(model.Path, 0o750); err != nil {
		t.Fatal(err)
	}
	next := Place{Path: filepath.Join(dir, "apps/copy/data")}
	for range 2 { // the second application of this name finds its data
		if err := makeSibling(model, next); err != nil {
			t.Fatal(err)
		}
	}
	if info, err := os.Stat(next.Path); err != nil || info.Mode().Perm() != 0o750 {
		t.Errorf("%v %v", info, err)
	}

	model.Dataset = "tank/apps/tool/data"
	dataset := Place{Path: filepath.Join(dir, "apps/copy2/data"), Dataset: "tank/apps/copy2/data"}
	if err := makeSibling(model, dataset); err != nil {
		t.Fatal(err)
	}
	calls, _ := os.ReadFile(log)
	for _, want := range []string{"create -o mountpoint=" + dir + "/apps/copy2 tank/apps/copy2\n",
		"create -o mountpoint=" + dataset.Path + " -o recordsize=16384 " + dataset.Dataset + "\n"} {
		if !strings.Contains(string(calls), want) {
			t.Errorf("no %q in %s", want, calls)
		}
	}

	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "apps/link")); err != nil {
		t.Fatal(err)
	}
	plain := Place{Path: model.Path}
	for name, place := range map[string][2]Place{
		"link":              {plain, {Path: filepath.Join(dir, "apps/link/data")}},
		"other place":       {plain, {Path: filepath.Join(dir, "other/copy/data")}},
		"same place":        {plain, plain},
		"dataset elsewhere": {model, {Path: filepath.Join(dir, "apps/copy3/data"), Dataset: "tank/copy3/x/data"}},
		"files in the way":  {model, {Path: next.Path, Dataset: "tank/apps/copy/data"}},
	} {
		if err := makeSibling(place[0], place[1]); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Error("a link led out of the directory")
	}
}
