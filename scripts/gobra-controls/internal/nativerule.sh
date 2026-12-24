# shellcheck shell=bash
check_mutation session 's/len(value) > 48/len(value) > 49/' 'valid ==> 1 <= len(value) && len(value) <= 48'
check_mutation firewall "s/|| name\[2\] != '2'//" "owned ==> len(name) == 16"
check_mutation blueprint "s/|| slug\[2\] != '-'//" "owned ==> 4 <= len(slug)"
check_mutation blueprint '/^func SafeBlueprintRune/,/^}/ s/ch > 159/ch > 158/' 'safe == (ch >= 32'
check_mutation directive '/^func SafeDirectiveValue/,/^}/ s/return true/return false/' 'value[i] != 13) ==> safe'
check_mutation directive '/^func SafeSandboxMount/,/^}/ s/if path == "\/" {/if false {/' 'safe == (path != "/"'
check_mutation directive "/^func SafeSandboxMount/,/^}/ s/if path\[i\] == ':' {/if false {/" "path[j] != ':'" 'Loop invariant might not be preserved'
check_mutation placeholder 's/if len(value)-i < len(RequestPlaceholder) || value\[i:i+len(RequestPlaceholder)\] != RequestPlaceholder {/if false {/' 'RequestPlaceholderAt(value, j)' 'Loop invariant might not be preserved'
check_mutation systemd "s/ || value\[0\] == '-'//" "allowed ==> len(value) >= 1 && value[0] != '-'"
check_mutation unit "s/case c == '%' || /case /" 'unitText(value, i, exec)' 'Loop invariant might not be preserved'
check_mutation unit "s/ || c == '\$' \&\& exec:/:/" 'unitText(value, i, exec)' 'Loop invariant might not be preserved'
check_mutation unit "/^func QuoteUnit/,/^}/ s/case c == '\"':/case false:/" 'unitText(value, i, exec)' 'Loop invariant might not be preserved'
check_mutation caddy "/^func QuoteCaddy/,/^}/ s/if c == '\"' \&\& mark == '\"' {/if false {/" 'caddyText(value, i, mark)' 'Loop invariant might not be preserved'
check_mutation caddy "/^func QuoteCaddy/,/^}/ s/if holds(value, '\`') {/if false {/" 'plainFor(v[j], mark)' 'Precondition of call .* might not hold'
check_mutation caddy "s/^\(\treturn '!' <= c.*\) \&\& c != '#'/\1/" 'ok == (33 <= c'
check_mutation caddy 's/if len(name) == 0 || !headerAlnum(name\[0\]) {/if len(name) == 0 {/' 'safe == (len(name) > 0'
