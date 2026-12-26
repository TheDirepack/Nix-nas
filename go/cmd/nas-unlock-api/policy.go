// +gobra
//go:build !nasblackbox

package main

import (
	"errors"
	"flag"
	"log/syslog"
	"os"
	"os/user"
	"strconv"
	"time"
)

type policy struct{}

// caddyUIDs admits root and the Caddy service user.
// @ ensures acc(allowed) && forall k uint32 :: k elem domain(allowed) ==> k == 0 || k == caddy
func caddyUIDs() (allowed map[uint32]bool /*@, ghost caddy uint32 @*/) {
	allowed = map[uint32]bool{0: true}
	// @ ghost var c uint32
	name := os.Getenv("NAS_CADDY_USER")
	if name == "" {
		name = "caddy"
	}
	if u, err := user.Lookup(name); err == nil {
		if uid, err := strconv.ParseUint(u.Uid, 10, 32); err == nil {
			allowed[uint32(uid)] = true
			// @ c = uint32(uid)
		}
	}
	return allowed /*@, c @*/
}

func registerPolicyFlags(*flag.FlagSet) policy { return policy{} }

// @ ensures err == nil ==> euid == 0
func (policy) requireRoot() (err error /*@, ghost euid int @*/) {
	uid := os.Geteuid()
	if uid != 0 {
		return errors.New("nas-unlock-api must run as root") /*@, uid @*/
	}
	return nil /*@, uid @*/
}

// @ ensures acc(res) && forall k uint32 :: k elem domain(res) ==> k == 0 || k == caddy
func (policy) allowedUIDs() (res map[uint32]bool /*@, ghost caddy uint32 @*/) {
	res /*@, caddy @*/ = caddyUIDs()
	return res /*@, caddy @*/
}

func (policy) activationLimit() time.Duration { return 0 }

type journal struct{ w *syslog.Writer }

func (j journal) Notice(msg string) {
	if j.w != nil {
		_ = j.w.Notice(msg)
	}
}

// recordUnlock comes from record.go. Gobra reads only the files with its header,
// and the audit log has none.
var recordUnlock func(user string, succeeded bool)

// @ trusted
// @ decreases _
func (journal) Unlock(user string, succeeded bool) { recordUnlock(user, succeeded) }

func newLogger() journal {
	w, _ := syslog.New(syslog.LOG_NOTICE|syslog.LOG_USER, "nas-unlock-api")
	return journal{w: w}
}
