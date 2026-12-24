# shellcheck shell=bash
check_mutation setupkp 's/if present \&\& dataset.holdsKey() {/if present \&\& false {/' 'dataset == DatasetUnencrypted' 'Precondition of call .* might not hold'
check_mutation setupkp 's/if err := hostfs.PublishDatabase(next, d.Path, aside); err != nil {/if err != nil {/' 'unix.NonReplacing()'
check_mutation setupkp 's/err != nil || created.Mode\&unix.S_IFMT != unix.S_IFREG/err != nil/' 'created.Mode&unix.S_IFMT == unix.S_IFREG' 'Assert might fail'
check_mutation setupkp 's/if uid != 0 {/if uid != 1 {/' 'euid == 0'
