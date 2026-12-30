# Licences

Nix-nas is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either [version 2](../LICENSE) of the License, or (at your option) any later version.

`nas-v2` and `nas-preset` contain libraries under the Apache License 2.0. Together with these, they are distributed under version 3 of the GPL.

The files here are the licence texts of others' work that their own packages do not bring along. The build puts them, and the texts that the packages do bring, into `/etc/nix-nas/licenses` of an installed NAS.

| File | For |
|---|---|
| `patternfly.txt` | The styles of `@patternfly/patternfly` |
| `popper.txt`, `react-popper.txt` | Code inside `@patternfly/react-core` |
| `alpine.txt`, `bootstrap.txt` | Code in the page of Hangar |
| `font-awesome-5.txt`, `OFL-1.1.txt` | The fonts of PatternFly: Font Awesome 5 Free and Red Hat |
| `go.txt` | The Go standard library, and the stubs in `go/verification` that name the Go authors |

The other programs of a NAS are separate packages of nixpkgs under their own licences.
