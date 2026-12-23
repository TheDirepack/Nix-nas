# shellcheck shell=bash
check_mutation keepass 's/s.cli("mkdir", s.db.Path,/s.cli("mkdir", cmdexec.Int(len(lsRes.Stdout)), s.db.Path,/' 'low(extra[i].ArgValue())' 'Precondition of call s.cli\(.*might not hold'
check_mutation keepass 's/^\t\treturn "authentik-secret-key"$/\t\treturn "authentik-bootstrap-token"/' 'res == e.KeySpec()'
check_mutation keepass '/^func (d \*Database) Unlock/,/^}/ s/^\tif !res.OK() {$/\tif false {/' 'res.OK()' 'Assert might fail'
check_mutation keepass 's/res = Group{s: n.String()}/res = Group{s: ""}/' 'res.ArgValue() == s'
