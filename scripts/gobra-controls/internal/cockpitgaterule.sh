# shellcheck shell=bash
check_mutation cockpitgaterule '/^func Both(/,/^}/ s/case a == Admin \&\& b == Admin:/case a == Admin || b == Admin:/' '(res == Admin) == (a == Admin'
check_mutation cockpitgaterule '/^func Member(/,/^}/ s/return false \/\*@, 0 @\*\//return true \/*@, 0 @*\//' 'groups[at] == admin'
check_mutation cockpitgaterule 's/case !sameUser || !member:/case !sameUser:/' 'res == Admin ==> status == statusOK'
check_mutation cockpitgaterule 's/if found != 1 || !sameUser {/if found == 0 || !sameUser {/' '(res == Admin) == (answered'
check_mutation cockpitgaterule 's/} else if !ended\[i\] {/} else if false {/' 'present[j] || ended[j]' 'Loop invariant might not be preserved'
check_mutation cockpitgaterule 's/return open \&\& sinceAdmitted < grace, open/return sinceAdmitted < grace, open/' 'res ==> verdict == Admin'
