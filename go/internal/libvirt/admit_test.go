package libvirt

import (
	"strings"
	"testing"

	"github.com/TheDirepack/Nix-nas/go/internal/appspec"
)

func TestVMSourceAdmission(t *testing.T) {
	devices := func(inner string) string {
		return `<domain type="kvm"><name>app</name><devices>` + inner + `</devices></domain>`
	}
	for name, test := range map[string]struct{ xml, want string }{
		"ordinary source": {`<domain type="kvm" xmlns:libosinfo="http://libosinfo.org/xmlns/libvirt/domain/1.0"><name>nas-v2-app</name>
			<metadata><libosinfo:libosinfo><libosinfo:os id="x"/></libosinfo:libosinfo></metadata><description>/etc is text</description>
			<os><type>hvm</type><loader readonly="yes" type="pflash">/nix/store/x-OVMF/FV/OVMF_CODE.fd</loader><cmdline>/init quiet</cmdline></os>
			<devices><disk type="file" device="disk"><source file="/tank/virtual-machines/app/app.qcow2"/><target dev="vda"/></disk>
			<interface type="bridge"><source bridge="br0"/></interface><console type="pty"/>
			<tpm model="tpm-crb"><backend type="emulator" version="2.0"/></tpm>
			<rng model="virtio"><backend model="random">/dev/urandom</backend></rng></devices></domain>`, ""},
		"libvirt directories": {`<domain type="kvm"><name>app</name><os><nvram>/var/lib/libvirt/qemu/nvram/app_VARS.fd</nvram></os>
			<devices><disk type="file"><source file="/var/lib/libvirt/images/app/os.qcow2"/></disk></devices></domain>`, ""},
		"libvirt state":    {devices(`<disk type="file"><source file="/var/lib/libvirt/qemu/nvram/x"/></disk>`), "gives access to /var/lib"},
		"foreign image":    {devices(`<disk type="file"><source file="/var/lib/libvirt/images/other/os.qcow2"/></disk>`), "must be inside"},
		"shared image":     {devices(`<disk type="file"><source file="/var/lib/libvirt/images/other.qcow2"/></disk>`), "must be inside"},
		"foreign name":     {`<domain type="kvm"><name>other</name></domain>`, "another owner"},
		"container domain": {`<domain type="lxc"><name>app</name></domain>`, "must be kvm or qemu"},
		"host device":      {devices(`<hostdev mode="subsystem" type="pci"/>`), "<hostdev>"},
		"block disk":       {devices(`<disk type="block"><source dev="/dev/sda"/></disk>`), `<disk type="block">`},
		"device as file":   {devices(`<disk type="file"><source file="/dev/sda"/></disk>`), "gives access to /dev"},
		"QEMU name":        {devices(`<disk type="file"><source file="json:{}"/></disk>`), "not an absolute path"},
		"unclean path":     {devices(`<disk type="file"><source file="/tank/../dev/sda"/></disk>`), "not a clean absolute path"},
		"secret image":     {devices(`<disk type="file"><source file="/run/nas-secrets/x"/></disk>`), "gives access to /run"},
		"host directory":   {devices(`<filesystem><source dir="/run/nas-secrets"/></filesystem>`), "<filesystem>"},
		"program":          {devices(`<emulator>/tmp/qemu</emulator>`), "<emulator>"},
		"interface script": {devices(`<interface type="bridge"><script path="/tmp/x"/></interface>`), "<script>"},
		"serial device":    {devices(`<serial type="dev"><source path="/dev/ttyS0"/></serial>`), `<serial type="dev">`},
		"TPM device":       {devices(`<tpm><backend type="passthrough"><device path="/dev/tpm0"/></backend></tpm>`), "host device to <tpm>"},
		"entropy daemon":   {devices(`<rng><backend model="egd" type="udp"/></rng>`), "host device to <rng>"},
		"security label":   {`<domain type="kvm"><name>app</name><seclabel type="none"/></domain>`, "<seclabel>"},
		"kernel":           {`<domain type="kvm"><name>app</name><os><kernel>/etc/shadow</kernel></os></domain>`, "gives access to /etc"},
		"QEMU arguments": {`<domain type="kvm" xmlns:qemu="http://libvirt.org/schemas/domain/qemu/1.0"><name>app</name><qemu:commandline/></domain>`,
			"<commandline>"},
	} {
		t.Run(name, func(t *testing.T) {
			domain, err := parseDomain([]byte(test.xml))
			if err != nil {
				t.Fatal(err)
			}
			requireRefusal(t, admitDomain(domain, "app", domain.first("name").text.String(), appspec.StoragePaths{}), test.want)
		})
	}
}

func requireRefusal(t *testing.T, err error, want string) {
	t.Helper()
	if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
		t.Fatalf("got %v, want %q", err, want)
	}
}

func TestConfiguredVMImagesBelongToOneGuest(t *testing.T) {
	paths := appspec.StoragePaths{VMImages: "/srv/guest-images", BackupStaging: "/srv/staging"}
	for path, allowed := range map[string]bool{
		"/srv/guest-images/app/drive.qcow2": true, "/srv/guest-images/other/drive.qcow2": false,
		"/srv/guest-images/drive.qcow2": false, "/srv/guest-images/app": false, "/srv": false,
		"/tank/virtual-machines/another.qcow2": false, "/srv/staging/db": false,
	} {
		if err := admitPath("source", "app", path, paths); (err == nil) != allowed {
			t.Errorf("VM path %s: %v", path, err)
		}
	}
}
