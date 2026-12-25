# shellcheck shell=bash
check_mutation lifecycle 's/if stored != fingerprint {/if false {/' 'stored == fingerprint' 'Assert might fail'
check_mutation lifecycle 's/if fingerprint != stored {/if false {/' 'fingerprint == stored' 'Assert might fail'
check_mutation main 's/if !setuprule.ValidPool(s.Pool) || !setuprule.ValidDataset(s.Dataset, s.Pool) {/if !setuprule.ValidPool(s.Pool) {/' 'len(s.Dataset) <= 255'
check_mutation main "s/ || s\[0\] < 'a' || s\[0\] > 'z' {/ {/" "'a' <= s[0]"
check_mutation create '/^func (a \*app) createFrom(/,/^}/ { /commandError(err, result)/,/^\t}$/ s/return false, err/return false, nil/ }' 'err == nil ==> created'
check_mutation create 's/^\treturn cause$/\treturn nil/' 'cause != nil ==> err != nil'
check_mutation main 's/^\t\tif len(args) != 1 {$/\t\tif false {/' 'Permission to args[0] might not suffice' 'Call might fail'
check_mutation lifecycle 's/if attempt == 120 {/if attempt == 121 {/' 'attempt <= 120' 'Loop invariant might not be preserved'
check_mutation existing '/^func placements/,/^}/ s/ || within(fields\[3\], managed) {/ {/' 'outside(res[j].Dataset, managed)' 'Loop invariant might not be preserved'
check_mutation existing '/^func evictions/,/^}/ s/ || within(fields\[3\], managed) {/ {/' 'outside(mounts[j], managed)' 'Loop invariant might not be preserved'
check_mutation existing 's/if !within(name, dataset) {/if len(name) < len(dataset) {/' 'placed(res, dataset, target)' 'Assert might fail'
