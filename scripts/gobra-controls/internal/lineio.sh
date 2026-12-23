# shellcheck shell=bash
check_mutation lineio 's/return ErrExtraInput/return nil/' '(res == nil) == errors.Is(err, eof)'
check_mutation lineio 's/len(out) == 0 ||/len(out) < 0 ||/' 'err == nil ==> 1 <= len(res) && len(res) <= MaxPlainLine'
check_mutation lineio 's/ || !utf8.ValidString(line) {/ {/' 'utf8.ValidString(res)'
check_mutation lineio 's/^\t\ts.one\[0\] = 0$//' 's.one[0] == 0' 'Fold might fail'
