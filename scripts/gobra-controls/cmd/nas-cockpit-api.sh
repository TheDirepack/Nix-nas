# shellcheck shell=bash
check_mutation main 's/if strings\.HasPrefix(arg, "-") && arg != "-" {/if false {/' '!strings.HasPrefix(args[j], "-") || args[j] == "-"' 'Loop invariant might not be preserved'
check_mutation main '/^func actionArgs/,/^}/ s/if len(rest) != len(selected\.arguments) {/if len(rest) < len(selected.arguments) {/' 'len(res) == arity(name)'
check_mutation payload 's/if len(data) > maxJSONInput {/if len(data) > maxJSONInput+1 {/' 'len(data) <= maxJSONInput' 'Assert might fail'
check_mutation main 's/^\tif uid != 0 {$/\tif false {/' 'uid == 0' 'Assert might fail'
