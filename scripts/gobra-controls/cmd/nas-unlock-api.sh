# shellcheck shell=bash
check_mutation policy 's/if uid != 0 {/if uid != 1 {/' 'euid == 0'
check_mutation policy 's/allowed = map\[uint32\]bool{0: true}/allowed = map[uint32]bool{0: true, 1: true}/' 'k == 0 || k == caddy'
