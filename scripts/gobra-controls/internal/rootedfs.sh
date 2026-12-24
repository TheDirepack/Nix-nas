# shellcheck shell=bash
check_mutation rootedfs 's/err != nil || !filepath\.IsLocal(name)/err != nil/' "res[0] != '/'"
check_mutation rootedfs 's/if gid < 0 {/if gid < -1 {/' '!strict || gid >= 0' 'Assert might fail'
