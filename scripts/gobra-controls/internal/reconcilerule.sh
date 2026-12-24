# shellcheck shell=bash
check_mutation state '/^func Observed/,/^}/ s/^\t\tknown = Running(state)$/\t\tknown = true/' 'res == (KnownSpec(code, state) ? state : "")'
check_mutation state '/^func Running/,/^}/ s/ || state == "refreshing"//' 'res == RunningSpec(state)'
check_mutation state 's/^\tcase "", "activating"/\tcase "activating"/' 'res == StableSpec(state)'
check_mutation state 's/^\tif state == "inactive" {/\tif state == "inactive" || state == "failed" {/' 'res == RecoveryQueue ==> state == "inactive"'
check_mutation rollback 's/return failed \&\& (applied || cancelled)/return failed \&\& applied/' 'res == (failed && (applied || cancelled))'
check_mutation rollback 's/^\tif !linked {/\tif false {/' 'res == StepStart ==> RunningSpec(prior) && !runs(prior, now, activated) && linked'
check_mutation rollback 's/^\tif !Stable(now) \&\& !starting {/\tif false {/' 'now == "" ==> res == StepUnverified'
check_mutation units 's/if units\[k\] == units\[n\] {/if false {/' 'units[i] != units[n]' 'Loop invariant might not be preserved'
