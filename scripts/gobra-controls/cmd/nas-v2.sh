# shellcheck shell=bash
check_mutation cleanup '/^func closeInto/,/^}/ s/\*result, //' '*result == nil ==> old(*result) == nil'
