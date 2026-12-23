# shellcheck shell=bash
check_mutation setupkp 's/if present \&\& dataset.holdsKey() {/if present \&\& false {/' 'dataset == DatasetUnencrypted' 'Assert might fail'
check_mutation setupkp 's/err = hostfs.MoveDatabase(d.Path, aside, d.Progress)/err = nil/' 'Permission to unix.NonReplacing() might not suffice' 'Assert might fail'
check_mutation setupkp 's/err != nil || created.Mode\&unix.S_IFMT != unix.S_IFREG/err != nil/' 'created.Mode&unix.S_IFMT == unix.S_IFREG' 'Assert might fail'
check_mutation setupkp 's/if uid != 0 {/if uid != 1 {/' 'euid == 0'
