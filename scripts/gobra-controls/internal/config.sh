# shellcheck shell=bash
check_mutation config 's/ || u.User != nil {/ {/' 'res.AuthentikReadyURL.Scheme == "http" && res.AuthentikReadyURL.Host != "" && res.AuthentikReadyURL.User == nil'
check_mutation config 's/u.Scheme != "http"/u.Scheme != "https"/' 'res.AuthentikReadyURL.Scheme == "http"'
check_mutation config "s/ || c == '\\\\'' || c == '\"' / /" 'emailByteSpec(s[j])' 'Loop invariant might not be preserved'
check_mutation config '/^func abs/,/^}/ s/if err != nil {/if false {/' 'len(*errs) == old(len(*errs)) ==> res.IsClean()'
