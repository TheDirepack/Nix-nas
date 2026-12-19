package oplockrule

import "strings"

// DefaultPath is searched when the child environment has no PATH entry.
const DefaultPath = "/bin:/usr/bin"

// pathPrefix introduces the PATH entry of an environment.
const pathPrefix = "PATH="

// Plan is what nas-operation-run does with its parsed command line.
type Plan int

const (
	PlanCommandNotAllowed Plan = 0
	PlanNoParent          Plan = 1
	PlanValidate          Plan = 2
	PlanNeedAction        Plan = 3
	PlanNeedCommand       Plan = 4
	PlanInherit           Plan = 5
	PlanAcquire           Plan = 6
)

/*@
ghost
decreases
pure func PlanSpec(validateCurrent, rawCommand, tokenPresent, actionGiven, commandGiven bool) Plan {
	return validateCurrent ?
		(rawCommand ? PlanCommandNotAllowed : !tokenPresent ? PlanNoParent : PlanValidate) :
		!actionGiven ? PlanNeedAction :
		!commandGiven ? PlanNeedCommand :
		tokenPresent ? PlanInherit : PlanAcquire
}

ghost
decreases
pure func prefixed(entry, prefix string) bool {
	return strings.HasPrefix(entry, prefix)
}

// PathSpec is the value of the last PATH entry of environment, which is the
// one exec.Cmd honours, or DefaultPath without one.
ghost
decreases len(environment)
pure func PathSpec(environment seq[string]) string {
	return len(environment) == 0 ? DefaultPath :
		prefixed(environment[len(environment)-1], pathPrefix) ? environment[len(environment)-1][len(pathPrefix):] :
		PathSpec(environment[:len(environment)-1])
}

ghost
decreases
pure func SlashSpec(name string) bool {
	return exists i int :: { name[i] } 0 <= i && i < len(name) && name[i] == '/'
}

// DirSpec is how an empty PATH element is read: as the current directory.
ghost
decreases
pure func DirSpec(part string) string {
	return part == "" ? "." : part
}
@*/

// Decide maps the parsed command line onto the action taken. A coordination
// token in the environment always means the caller already owns the lock, so
// the lock is acquired only without one and never while validating.
//
// @ ensures res == PlanSpec(validateCurrent, rawCommand, tokenPresent, actionGiven, commandGiven)
// @ ensures res == PlanAcquire ==> !tokenPresent && !validateCurrent && actionGiven && commandGiven
// @ ensures res == PlanInherit ==> tokenPresent && !validateCurrent && actionGiven && commandGiven
// @ ensures validateCurrent ==> res != PlanAcquire && res != PlanInherit && res != PlanNeedAction && res != PlanNeedCommand
// @ decreases
func Decide(validateCurrent, rawCommand, tokenPresent, actionGiven, commandGiven bool) (res Plan) {
	if validateCurrent {
		if rawCommand {
			return PlanCommandNotAllowed
		}
		if !tokenPresent {
			return PlanNoParent
		}
		return PlanValidate
	}
	if !actionGiven {
		return PlanNeedAction
	}
	if !commandGiven {
		return PlanNeedCommand
	}
	if tokenPresent {
		return PlanInherit
	}
	return PlanAcquire
}

// ReplaceEnv returns environment with every key entry removed and exactly one
// key=value entry appended, so a child sees only the given value even when
// the inherited environment repeated the key.
//
// @ preserves forall j int :: { &environment[j] } 0 <= j && j < len(environment) ==> acc(&environment[j], 1/4)
// @ ensures seq(environment) == old(seq(environment))
// @ ensures forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
// @ ensures 1 <= len(res) && len(res) <= len(environment) + 1
// @ ensures res[len(res)-1] == key + "=" + value
// @ ensures forall j int :: { res[j] } 0 <= j && j+1 < len(res) ==> !prefixed(res[j], key + "=") && res[j] elem seq(environment)
// @ ensures forall i int :: { environment[i] } 0 <= i && i < len(environment) && !prefixed(environment[i], key + "=") ==> environment[i] elem seq(res)
// @ decreases
func ReplaceEnv(environment []string, key, value string) (res []string) {
	// @ ghost entry := seq(environment)
	prefix := key + "="
	out := make([]string, len(environment)+1)
	n := 0
	// @ invariant 0 <= i && i <= len(environment)
	// @ invariant 0 <= n && n <= i
	// @ invariant forall j int :: { &environment[j] } 0 <= j && j < len(environment) ==> acc(&environment[j], 1/4)
	// @ invariant forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
	// @ invariant seq(environment) == entry
	// @ invariant len(out) == len(environment) + 1
	// @ invariant prefix == key + "="
	// @ invariant forall j int :: { out[j] } 0 <= j && j < n ==> !prefixed(out[j], prefix) && out[j] elem entry
	// @ invariant forall j int :: { environment[j] } 0 <= j && j < i && !prefixed(environment[j], prefix) ==> environment[j] elem seq(out)[:n]
	// @ decreases len(environment) - i
	for i := 0; i < len(environment); i++ {
		if !strings.HasPrefix(environment[i], prefix) {
			out[n] = environment[i]
			n++
		}
	}
	out[n] = prefix + value
	return out[:n+1]
}

// SearchPath returns the PATH value the child will search: that of the last
// PATH entry, else DefaultPath.
//
// @ preserves forall j int :: { &environment[j] } 0 <= j && j < len(environment) ==> acc(&environment[j], 1/4)
// @ ensures seq(environment) == old(seq(environment))
// @ ensures res == PathSpec(seq(environment))
// @ decreases
func SearchPath(environment []string) (res string) {
	// @ ghost entry := seq(environment)
	// @ assert entry[:len(environment)] == entry
	// @ invariant 0 <= i && i <= len(environment)
	// @ invariant forall j int :: { &environment[j] } 0 <= j && j < len(environment) ==> acc(&environment[j], 1/4)
	// @ invariant seq(environment) == entry
	// @ invariant PathSpec(entry) == PathSpec(entry[:i])
	// @ decreases i
	for i := len(environment); i > 0; i-- {
		last := environment[i-1]
		// @ assert entry[:i][i-1] == last
		// @ assert entry[:i][:i-1] == entry[:i-1]
		if strings.HasPrefix(last, pathPrefix) {
			return last[len(pathPrefix):]
		}
	}
	return DefaultPath
}

// HasSlash reports whether name names a path rather than a command to look
// up.
//
// @ ensures res == SlashSpec(name)
// @ decreases
func HasSlash(name string) (res bool) {
	// @ invariant 0 <= i && i <= len(name)
	// @ invariant forall j int :: { name[j] } 0 <= j && j < i ==> name[j] != '/'
	// @ decreases len(name) - i
	for i := 0; i < len(name); i++ {
		if name[i] == '/' {
			return true
		}
	}
	return false
}

// Candidates lists the paths a command may resolve to, in search order. A name
// with a slash (direct) is used as given and never searched for; otherwise
// only the directories of the child's own PATH are tried, an empty element
// meaning the current directory.
//
// @ preserves forall j int :: { &environment[j] } 0 <= j && j < len(environment) ==> acc(&environment[j], 1/4)
// @ ensures seq(environment) == old(seq(environment))
// @ ensures forall j int :: { &res[j] } 0 <= j && j < len(res) ==> acc(&res[j])
// @ ensures direct == SlashSpec(name)
// @ ensures direct ==> len(res) == 1 && res[0] == name
// @ ensures !direct ==> len(res) == len(strings.SplitSpec(PathSpec(seq(environment)), ":"))
// @ ensures !direct ==> forall i int :: { res[i] } 0 <= i && i < len(res) ==> res[i] == DirSpec(strings.SplitSpec(PathSpec(seq(environment)), ":")[i]) + "/" + name
// @ decreases
func Candidates(name string, environment []string) (res []string, direct bool) {
	if HasSlash(name) {
		return []string{name}, true
	}
	// @ ghost entry := seq(environment)
	dirs := strings.Split(SearchPath(environment), ":")
	out := make([]string, len(dirs))
	// @ invariant 0 <= i && i <= len(dirs)
	// @ invariant forall j int :: { &environment[j] } 0 <= j && j < len(environment) ==> acc(&environment[j], 1/4)
	// @ invariant seq(environment) == entry
	// @ invariant forall j int :: { &dirs[j] } 0 <= j && j < len(dirs) ==> acc(&dirs[j])
	// @ invariant forall j int :: { &out[j] } 0 <= j && j < len(out) ==> acc(&out[j])
	// @ invariant len(out) == len(dirs)
	// @ invariant len(dirs) == len(strings.SplitSpec(PathSpec(seq(environment)), ":"))
	// @ invariant forall j int :: { dirs[j] } 0 <= j && j < len(dirs) ==> dirs[j] == strings.SplitSpec(PathSpec(seq(environment)), ":")[j]
	// @ invariant forall j int :: { out[j] } 0 <= j && j < i ==> out[j] == DirSpec(dirs[j]) + "/" + name
	// @ decreases len(dirs) - i
	for i := 0; i < len(dirs); i++ {
		dir := dirs[i]
		if dir == "" {
			dir = "."
		}
		out[i] = dir + "/" + name
	}
	return out, false
}
