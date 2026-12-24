# shellcheck shell=bash
check_mutation main '/^func createPool/,/^}/ { /^\tif err := target.verify(p.Devices); err != nil {$/,/^\t}$/d }' 'Permission to Checked(disks) might not suffice' 'Precondition of call .* might not hold'
check_mutation main '/^func createPool/,/^}/ { /^\t\t\tif err := target.verify(p.Devices); err != nil {$/,/^\t\t\t}$/d }' 'Permission to Checked(disks) might not suffice' 'Precondition of call .* might not hold'
check_mutation main 's/ || p.Ashift > 16 {/ {/' 'p.Ashift <= 16'
check_mutation devices 's/unix.Open(disk.Path, unix.O_RDONLY|unix.O_EXCL|/unix.Open(disk.Path, unix.O_RDONLY|/' 'unix.OpenFlags(fd) ==' 'Precondition of call .* might not hold'
check_mutation devices 's/if observed != disk {/if false {/' 'observed == disk' 'Precondition of call .* might not hold'
check_mutation devices 's/if !writable {/if false {/' 'Assertion writable might not hold' 'Precondition of call .* might not hold'
check_mutation main 's/n < 1 || n > limit || /n < 1 || /' 'res <= limit'
check_mutation devices 's/^\tif storageplanrule.AllowDisk(.*{$/\tif false {/' 'zones == storageplanrule.Conventional' 'Precondition of call .* might not hold'
