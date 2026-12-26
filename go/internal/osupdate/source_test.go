package osupdate

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// upstream gives the checkout a remote and a clone in which new revisions
// are made.
func (h *host) upstream() (work string) {
	h.t.Helper()
	remote := h.at("remote.git")
	gitIn(h.t, h.Root, "clone", "-q", "--bare", h.at("checkout"), remote)
	h.git("remote", "add", "origin", remote)
	h.git("fetch", "-q", "origin")
	h.git("branch", "-q", "--set-upstream-to", "origin/main")
	work = h.at("work")
	gitIn(h.t, h.Root, "clone", "-q", remote, work)
	return work
}

func publish(t *testing.T, work, content string, sign ...string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(work, "flake.nix"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, work, append(append([]string{}, sign...), "commit", "-q", "-a", "-m", content)...)
	gitIn(t, work, "push", "-q", "origin", "HEAD:main")
	return gitIn(t, work, "rev-parse", "HEAD")
}

// signingKey returns the Git options that sign with a new key, and its line
// for the allowed signers.
func signingKey(t *testing.T) (options []string, allowed string) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	key := filepath.Join(t.TempDir(), "key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	public, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	return []string{"-c", "gpg.format=ssh", "-c", "user.signingkey=" + key, "-c", "commit.gpgsign=true", "-c", "tag.gpgsign=true"},
		"test@example.com " + string(public)
}

func TestSyncBuildsTheFetchedRevisionAndPromotesItLast(t *testing.T) {
	h := newHost(t)
	first, work := h.git("rev-parse", "HEAD"), h.upstream()
	second := publish(t, work, "two")
	h.write("machine/local.nix", "{ }")
	h.hook("nixos-rebuild", `[ "$1" != build ] || exit 9`)
	h.ended(h.apply("--sync"), 9, "cancelled")
	if got := h.git("rev-parse", "HEAD"); got != first {
		t.Errorf("a revision that does not build was promoted: %s", got)
	}
	h.hook("nixos-rebuild", "")
	h.forget()
	h.ended(h.update("--sync"), 0, "", "No services or generations were changed.")
	if got := h.git("rev-parse", "HEAD"); got != second {
		t.Errorf("checkout is at %s instead of %s", got, second)
	}
	if !strings.Contains(h.log(), "?rev="+second+"&") || strings.Contains(h.log(), "?rev="+first) {
		t.Errorf("built another revision:\n%s", h.log())
	}
	if got := strings.Count(h.log(), "--override-input machine path:"+h.at("machine")); got != 2 {
		t.Errorf("%d of 2 commands read the settings of the machine:\n%s", got, h.log())
	}
	h.runs(h.old, h.old)
}

func TestSyncRefusesASourceItCannotTrust(t *testing.T) {
	h := newHost(t)
	h.ended(h.update("--sync"), 1, "", "no configured upstream")
	work := h.upstream()
	for _, address := range []string{"http://example.com/x", "git://example.com/x", "ftp://example.com/x", "ext::sh -c x"} {
		h.git("remote", "set-url", "origin", address)
		h.ended(h.update("--sync"), 1, "", "must use https:// or ssh")
	}
	h.git("remote", "set-url", "origin", h.at("remote.git"))
	h.commit("local")
	publish(t, work, "two")
	h.ended(h.update("--sync"), 1, "", "not a fast-forward")
	h.write("checkout/flake.nix", "changed")
	h.ended(h.update(), 1, "", "dirty Git working tree")
	if strings.Contains(h.log(), "nix ") {
		t.Errorf("evaluated:\n%s", h.log())
	}
}

func TestSyncNeedsAnAllowedSignature(t *testing.T) {
	h := newHost(t)
	work := h.upstream()
	sign, allowed := signingKey(t)
	other, foreign := signingKey(t)
	h.write("signers", allowed)
	h.write("foreign", foreign)
	h.Signers = h.at("signers")

	// Neither the checkout nor the revision may name the keys.
	h.git("config", "gpg.ssh.allowedSignersFile", h.at("foreign"))
	for name, options := range map[string][]string{"unsigned": nil, "foreign": other} {
		publish(t, work, name, options...)
		h.ended(h.apply("--sync"), 1, "", "no key in nas.update.allowedSigners signed it")
	}
	if strings.Contains(h.log(), "nix ") {
		t.Errorf("evaluated an unverified revision:\n%s", h.log())
	}
	gitIn(t, work, append(append([]string{}, sign...), "tag", "-s", "v1", "-m", "v1")...)
	gitIn(t, work, "push", "-q", "origin", "v1")
	h.ended(h.update("--sync"), 0, "")
	signed := publish(t, work, "signed", sign...)
	h.ended(h.apply("--sync"), 0, "complete")
	if got := h.git("rev-parse", "HEAD"); got != signed {
		t.Errorf("checkout is at %s instead of %s", got, signed)
	}
}

func TestSourceMayBeBelowTheRepository(t *testing.T) {
	c := checkout{directory: "/srv/a b/nas", top: "/srv/a b", below: "nas"}
	if got := c.flake("abc"); got != "git+file:///srv/a%20b?rev=abc&shallow=1&dir=nas" {
		t.Error(got)
	}
}

func TestUnpackedReleaseIsCheckedAgainstItsManifest(t *testing.T) {
	h := newHost(t)
	if err := os.RemoveAll(h.at("checkout/.git")); err != nil {
		t.Fatal(err)
	}
	h.write("checkout/MANIFEST.sha256", strings.Repeat("0", 64)+"  flake.nix\n")
	h.ended(h.update(), 1, "")
	if strings.Contains(h.log(), "nix ") {
		t.Errorf("evaluated a damaged release:\n%s", h.log())
	}
	sum := exec.Command("sha256sum", "flake.nix")
	sum.Dir = h.at("checkout")
	manifest, err := sum.Output()
	if err != nil {
		t.Fatal(err)
	}
	h.write("checkout/MANIFEST.sha256", string(manifest))
	h.ended(h.apply(), 0, "complete")
	h.ended(h.update("--sync"), 1, "", "--sync requires a Git checkout.")
	if status := h.status(); status.Git || status.Dirty != nil || status.Revision != "unknown" {
		t.Errorf("%+v", status)
	}
}
