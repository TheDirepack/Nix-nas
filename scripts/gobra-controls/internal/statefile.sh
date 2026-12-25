# shellcheck shell=bash
check_mutation cleanup '/^func CloseInto/,/^}/ s/\*result, //' '*result == nil ==> old(*result) == nil'
