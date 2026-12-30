package secret

import "testing"

func TestTablePassword(t *testing.T) {
	const header = "\"Group\",\"Title\",\"Username\",\"Password\",\"URL\",\"Notes\"\n"
	table := FromBytes([]byte(header +
		"\"Passwords/Other/NixOS NAS\",\"key\",\"\",\"below another group\",\"\",\"\"\n" +
		"\"Passwords/Recycle Bin\",\"key\",\"\",\"deleted\",\"\",\"\"\n" +
		"\"Passwords/NixOS NAS\",\"odd\",\"\",\"a\"\"b,\"\"\nc\",\"\",\"\"\"Passwords/NixOS NAS\"\"\"\n" +
		"\"Passwords/NixOS NAS\",\"key\",\"user\",\"value\",\"\",\"\"\n" +
		"\"Passwords/NixOS NAS\",\"empty\",\"\",\"\",\"\",\"\"\n"))
	for title, want := range map[string]string{"key": "value", "odd": "a\"b,\"\nc", "empty": ""} {
		if got, found := table.TablePassword("NixOS NAS", title); !found || string(got.bytes()) != want {
			t.Errorf("%s = %q, %t", title, got.bytes(), found)
		}
	}
	for _, title := range []string{"Key", "ke", "keys", ""} {
		if _, found := table.TablePassword("NixOS NAS", title); found {
			t.Errorf("%q was found", title)
		}
	}
	if _, found := table.TablePassword("Group", "Title"); found {
		t.Error("the header is an entry")
	}
	// A table that ends early proves nothing about what follows.
	for _, broken := range []string{"", "x", "\"", "\"a", "\"a\"x", "\"P/G\",\"key\",\"\",\"val"} {
		if _, found := FromBytes([]byte(broken)).TablePassword("G", "key"); found {
			t.Errorf("%q holds an entry", broken)
		}
	}
}
