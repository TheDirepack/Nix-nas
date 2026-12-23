# shellcheck shell=bash
check_mutation bundle 's/if req\.Unpublished && len(req\.Remove) > 0 {/if false {/' '!(req.Unpublished && len(req.Remove) > 0)'
check_mutation bundle 's/if file\.Path == "" || file\.Mode != file\.Mode\.Perm() {/if file.Path == "" {/' 'file.Mode == file.Mode.Perm()'
check_mutation bundle '/^func (e \*entry) stage/,/^}/ s/if unpublished {/if false {/' '!unpublished' 'Assert might fail'
check_mutation bundle '/^func (e \*entry) install/,/^}/ s/SelectInstallOperation(unpublished, e\.remove)/SelectInstallOperation(unpublished, false)/' '!(unpublished && e.remove)'
check_mutation roots 's/if clean == "\/" {/if false {/' 'res != "/"'
check_mutation roots '/^func (r \*roots) locate/,/^}/ s/!filepath\.IsLocal(candidateRel)/false/' "relative[0] != '/'"
check_mutation files 's/if gid < 0 {/if gid < -1 {/' '!strict || gid >= 0' 'Assert might fail'
