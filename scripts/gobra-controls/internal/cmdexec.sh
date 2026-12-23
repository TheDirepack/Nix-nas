# shellcheck shell=bash
check_mutation cmdexec '/^func (r \*OS) Run(/,/^}/ s/.*@ publicCommand(c).*//' 'low(' 'Precondition of call c.Argv\(\) might not hold'
check_mutation cmdexec 's/^\tif !secretOut {$/\tif true {/' 'secretOut ==> res.Stdout == nil'
check_mutation cmdexec '/^func (c Command) Argv/,/^}/ s/out := \[\]string{string(c.prog)}/out := []string{""}/' 'out[0] == string(c.prog)' 'Loop invariant might not be established'
check_mutation cmdexec '/^func permitsSecretStdin/,/^}/ s/argv\[1\] == "-n" \&\& //' 'argv[1] == "-n"'
