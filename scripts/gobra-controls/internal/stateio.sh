# shellcheck shell=bash
check_mutation extract 's/if !staterule.ValidMemberName(name) || size < 0 /if size < 0 /' 'syspath.RelSpec(name)'
check_mutation extract 's/if _, found := e.seen\[name\]; found {/if false {/' '!old(e.Seen(name))'
check_mutation extract 's/if !staterule.ValidMemberName(name) || size < 0 || /if !staterule.ValidMemberName(name) || /' '0 <= size' 'Precondition of call finishFile\(.*might not hold'
check_mutation signature 's/if err != nil || !hmac.Equal(sum, expected) {/if err != nil {/' 'hmac.Equal(sum, expected)' 'Assert might fail'
check_mutation verify 's/if len(raw) < 64 || len(raw) > 256 {/if len(raw) > 256 {/' '64 <= len(raw)' 'Assert might fail'
check_mutation authority '/^func capturePolicies/,/^}/ s/^\tif err != nil {$/\tif false {/' 'acc(policies)' 'Assignment might fail'
check_mutation authority '/^func refuseUnsupported/,/^}/ s/if info.IsDir() || info.Mode().IsRegular() {/if true {/' '(err == nil) == Supported(info)'
check_mutation authority '/^func authorityTree/,/^}/ s/refuseUnsupported(items\[i\].name, items\[i\].info); err != nil {/refuseUnsupported(items[i].name, items[i].info); false \&\& err != nil {/' 'Supported(items[j].info)' 'Loop invariant might not be preserved'
