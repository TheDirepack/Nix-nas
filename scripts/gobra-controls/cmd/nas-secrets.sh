# shellcheck shell=bash
check_mutation main 's/^\t\treturn 0, false$/\t\treturn 1, false/' '!done ==> code == 0'
check_mutation coordinator 's/^.*requires forall i int ::.*$/\/\//' 'Permission to' 'Precondition of call'
check_mutation main 's/if name == "activate-stdin" || name == "activate-stdin-report" {/if false {/' 'name == "activate-stdin" || name == "activate-stdin-report" ==> len(res) == 11'
check_mutation main 's/"--", self, name)/"--", name, self)/' 'res[len(res)-2] == self'
