# shellcheck shell=bash
check_mutation limits 's/return remaining - 1, NodeAccepted/return remaining, NodeAccepted/' 'decision == NodeAccepted ==> next == remaining-1'
check_mutation limits 's/case remaining <= 0:/case remaining == 0:/' '(decision == NodesExceeded) == (depth <= MaxYAMLDepth && remaining <= 0)'
check_mutation authority "s/ || name\[0\] < 'a'//" "allowed ==> 'a' <= name[0]"
check_mutation authority "s/ && ch != '-' {/ \&\& ch != '-' \&\& ch != '\/' {/" "name[j] == '-'" 'Loop invariant might not be preserved'
check_mutation edit 's/if !present || expected != current {/if !present {/' '(res == EditOK) == (present ? (expected != "" && expected == current) : expected == "")'
