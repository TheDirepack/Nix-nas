# shellcheck shell=bash
check_mutation backuprule 's/^\tcase underPool:/\tcase false:/' 'underPool ==> res == SamePool'
check_mutation backuprule 's/^\tcase zfsOnPool:/\tcase false:/' 'zfsOnPool ==> res == SamePool'
check_mutation backuprule 's/return l == Network || l == OffPool || l == SystemDisk }/return l != Invalid }/' 'res == (l == Network || l == OffPool || l == SystemDisk)'
check_mutation backuprule "/^func Under/,/^}/ s/ \&\& p\[len(root)\] == '\/')/)/" 'res == UnderSpec(p, root)'
check_mutation backuprule '/^func NetworkLocation/,/^}/ s/if thisHost {/if false {/' 'thisHost ==> res == ThisHost'
check_mutation backuprule 's/ \&\& i+3 < len(field) \&\& / \&\& i+2 < len(field) \&\& /' 'Assertion unknown might not hold' 'Precondition of call might not hold'
check_mutation backuprule "/^func number/,/^}/ s/ \&\& s\[from\] != '0'//" 'ok ==> numberSpec(s, from, end)'
check_mutation backuprule 's/return ok \&\& end == len(s) /return ok /' 'res ==> SnapshotNameSpec(s, dash)'
check_mutation backuprule "/^func OwnSnapshot/,/^}/ s/ || reference\[at\] != '@'//" "reference[len(dataset)] == '@'"
