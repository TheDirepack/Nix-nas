package authentik

import "testing"

func TestBlueprintObjectNamespaces(t *testing.T) {
	groups, apps := []string{"application.media.read"}, []string{"v2-media"}
	if err := validateBlueprintObjects(groups, apps); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct{ groups, apps []string }{
		{apps, nil}, {nil, groups}, {append(groups, groups[0]), apps}, {groups, append(apps, apps[0])},
	} {
		if validateBlueprintObjects(test.groups, test.apps) == nil {
			t.Errorf("accepted groups %v, apps %v", test.groups, test.apps)
		}
	}
}
