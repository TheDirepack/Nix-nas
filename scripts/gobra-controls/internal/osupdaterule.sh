# shellcheck shell=bash
check_mutation osupdaterule '/^func Next(/,/^}/ s/case Apply, Verify, Persist, Confirm:/case Apply, Verify, Persist:/' '(res == Finished) == (step == Confirm && ok)'
check_mutation osupdaterule '/^func Next(/,/^}/ s/return Rollback/return Stopped/' '(res == Rollback) == (ActivatedSpec(step) && !ok)'
check_mutation osupdaterule '/^func Locate(/,/^}/ s/case path == "":/case false:/' '(res == Candidate) == (path != "" && path == candidate)'
check_mutation osupdaterule '/^func Assess(/,/^}/ s/case step == Confirm \&\& done:/case step == Confirm:/' '(res == Completed) == (step == Confirm && done)'
check_mutation osupdaterule '/^func Assess(/,/^}/ s/case running == Candidate \&\& persistent == Candidate:/case running == Candidate:/' 'res == Unconfirmed ==>'
check_mutation osupdaterule '/^func Admits(/ s/left != Manual/true/' 'res == (left != Manual)'
check_mutation osupdaterule '/^func Pending(/,/^}/ s/left == Manual || //' 'res == (left == Manual ||'
