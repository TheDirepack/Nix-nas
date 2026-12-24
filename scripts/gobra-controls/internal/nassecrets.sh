# shellcheck shell=bash
check_mutation commands 's/CmdShowNtfyPassword, CmdShowZFSKey, CmdShowZFSKeyStdin, CmdShowAuthentikBootstrap:/CmdShowNtfyPassword, CmdShowZFSKeyStdin, CmdShowAuthentikBootstrap:/' '!res == (c == CmdStatus'
check_mutation commands '/^func ParseCommand/,/^}/ s/return 0, false/return CmdInit, true/' 'ok ==> name == "init"'
check_mutation app 's/if code <= 0 || code > 255 {/if code < 0 || code > 255 {/' '1 <= res'
check_mutation app 's/unix.LOCK_EX|unix.LOCK_NB/unix.LOCK_NB/' 'Permission to unix.Flocked() might not suffice'
check_mutation activate 's/^\t\treturn ExitTerminate$/\t\treturn 0/' '1 <= res'
check_mutation activate 's/v.stage("authentik", "api-token", api, accRoot, accRoot)/v.stage("authentik", "api-token", api, accAuthentik, accAuthentik)/' 'inTable' 'Precondition of call v\.stage\(.*might not hold'
check_mutation activate '/^func (v \*activation) afterCommit/,/^}/ s/^\tif v.post == nil {$/\tif false {/' 'runtimeMode(v.mode)' 'Assert might fail'
check_mutation activate 's/^\tif v.post.retireBootEnvironment {$/\tif true {/' 'v.post.retireBootEnvironment' 'Assert might fail'
