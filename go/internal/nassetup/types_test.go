package nassetup

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestSmartConstructorsRejectLooseIdentifiers(t *testing.T) {
	for _, bad := range []string{"", "-lead", ".lead", "1000", "9lives", "a|b", "a b", "a/b", "a:b", "ünï", strings.Repeat("a", 65), "a\n"} {
		if _, err := NewUsername(bad); err == nil {
			t.Errorf("username %q accepted", bad)
		}
	}
	for _, good := range []string{"a", "nasadmin", "a.b-c_d", "Alice", strings.Repeat("a", 64)} {
		if _, err := NewUsername(good); err != nil {
			t.Errorf("username %q: %v", good, err)
		}
	}
	for _, bad := range []string{"", "a|nas_admin", "a,nas_admin", "-lead", "has space", "tab\t", "nul\x00", "dél", strings.Repeat("g", 257)} {
		if _, err := NewGroup(bad); err == nil {
			t.Errorf("group %q accepted", bad)
		}
	}
	for _, bad := range []string{"", "log", "mirror", "mirror-1", "raidz2", "draid", "spares", "9tank", "-tank", "ta nk", "tank/nas", strings.Repeat("a", 129)} {
		if _, err := NewPoolName(bad); err == nil {
			t.Errorf("pool %q accepted", bad)
		}
	}
	pool := mustPool("tank")
	for _, bad := range []string{"", "tank", "tank/", "tank//nas", "tank/nas/", "other/nas", "tankx/nas", "tank/na s", "tank/nas;rm", "tank/.", "tank/..", "tank/../nas", "tank/nas/.", "tank/./nas"} {
		if _, err := NewDatasetName(bad, pool); err == nil {
			t.Errorf("dataset %q accepted", bad)
		}
	}
	for _, good := range []string{"tank/nas", "tank/a/b.c-d:e", "tank/.a", "tank/..a", "tank/.../b"} {
		if _, err := NewDatasetName(good, pool); err != nil {
			t.Errorf("dataset %q: %v", good, err)
		}
	}
	if _, err := NewDatasetName("tank/nas", PoolName{}); err == nil {
		t.Error("a dataset needs a validated pool")
	}
}

func TestPlanDigestAcceptsOnlyLowercaseSHA256Hex(t *testing.T) {
	for _, bad := range []string{"", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		if _, err := NewPlanDigest(bad); err == nil {
			t.Errorf("digest %q accepted", bad)
		}
	}
	a, err := NewPlanDigest(strings.Repeat("a", 64))
	mustOK(t, err)
	b, _ := NewPlanDigest(strings.Repeat("b", 64))
	if !a.Equal(a) || a.Equal(b) || a.Equal(PlanDigest{}) {
		t.Fatal("digest equality")
	}
}

func TestValidatedTypesValidateWhileDecoding(t *testing.T) {
	var account accountFields
	mustErr(t, decodeStrict([]byte(`{"username":"../x","name":"n","email":"e","active":true,"groups":[],"attributes":{}}`), &account), "invalid user identifier")
	mustErr(t, decodeStrict([]byte(`{"username":"alice","groups":["bad group"]}`), &account), "invalid group")
	mustOK(t, decodeStrict([]byte(`{"username":"alice","name":"n","email":"e","active":true,"groups":["g"],"attributes":{}}`), &account))
	mustErr(t, decodeStrict([]byte(`{"username":"alice","extra":1}`), &account), "unknown field")
	mustErr(t, decodeStrict([]byte(`{"username":"alice"} {}`), &account), "trailing")
	var result storageResult
	mustErr(t, decodeStrict([]byte(`{"pool":"tank","dataset":"nas"}`), &result), "dataset")
	encoded, err := json.Marshal(account)
	mustOK(t, err)
	if !strings.Contains(string(encoded), `"username":"alice"`) {
		t.Fatalf("%s", encoded)
	}
}

func TestRetirementProofIsTypedAndStrict(t *testing.T) {
	for _, tc := range []struct {
		doc  string
		want bool
	}{
		{`{"absent":true,"removed":true,"slug":"nas-setup"}`, true},
		{`{"removed":true,"slug":"nas-setup"}`, true},
		{`{"absent":true,"removed":false,"slug":"nas-setup"}`, true},
		{`{"removed":false,"reason":"not-found"}`, false},
		{`{"slug":"nas-setup"}`, false},
		{`{"absent":true,"slug":"other"}`, false},
	} {
		var proof retirementProof
		mustOK(t, decodeLenient([]byte(tc.doc), &proof))
		if proof.retired() != tc.want {
			t.Errorf("%s: %v", tc.doc, proof.retired())
		}
	}
	var proof retirementProof
	mustErr(t, decodeLenient([]byte(`{"absent":"true","slug":"nas-setup"}`), &proof), "cannot unmarshal")
}

func TestSourceNeverGuessesAuthentikAPIPrefixes(t *testing.T) {
	entries, err := os.ReadDir(".")
	mustOK(t, err)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), "_test.go") || !strings.HasSuffix(entry.Name(), ".go") {
			continue
		}
		raw, err := os.ReadFile(entry.Name())
		mustOK(t, err)
		for _, forbidden := range []string{"/api/v3", "net/http", "promote_bootstrap_runtime", "operational-runtime-select"} {
			if strings.Contains(string(raw), forbidden) {
				t.Errorf("%s contains %s: Authentik URLs belong to nas-identity-sync", entry.Name(), forbidden)
			}
		}
	}
}
