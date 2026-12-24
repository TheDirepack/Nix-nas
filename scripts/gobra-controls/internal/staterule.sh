# shellcheck shell=bash
check_mutation names 's/if len(s) > MaxMemberNameBytes {/if false {/' 'len(s) <= MaxMemberNameBytes'
check_mutation names 's/if _, err := syspath.NewRel(s); err != nil {/if false {/' 'syspath.RelSpec(s)'
check_mutation names "s/ \&\& (c < 'a' || c > 'f') {/ {/" 'res == (len(s) == n'
check_mutation names "s/ || s\[0\] < 'a' || s\[0\] > 'z' {/ {/" "'a' <= s[0]"
check_mutation limits 's/if size < 0 || size > limit-total {/if size < 0 {/' 'ok == (0 <= size'
check_mutation limits 's/if bundle > MaxArchiveBytes {/if bundle > 4*MaxArchiveBytes {/' 'expanded+3*bundle <= 4*MaxArchiveBytes' 'Assert might fail'
check_mutation limits 's/res = 1 + (required-1)\/blockSize/res = (required-1)\/blockSize/' 'res*blockSize >= required'
