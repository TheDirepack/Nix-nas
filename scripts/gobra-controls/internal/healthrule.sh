# shellcheck shell=bash
check_mutation healthrule '/^func Worse/,/^}/ s/case a == OK:/case a != Stale:/' 'res == OK ==> a == OK && b == OK'
check_mutation healthrule '/^func Worse/,/^}/ s/case a == Failed || b == Failed:/case a == Failed:/' 'a == Failed || b == Failed ==> res == Failed'
check_mutation healthrule '/^func Area/,/^}/ s/return Unknown/return OK/' 'len(answers) == 0 ==> res == Unknown'
check_mutation unit '/^func Judge/,/^}/ s/case u.Phase == Unobserved:/case false:/' 'u.Phase == Unobserved && !u.Restarting ==> res == NotObserved'
check_mutation unit '/^func Judge/,/^}/ s/return WasSkipped/return Fine/' 'res == Fine && u.Expected ==>'
check_mutation unit '/^func Judge/,/^}/ s/case u.Finite \&\& u.Ran:/case u.Finite:/' 'res == Fine && u.Expected ==>'
check_mutation unit '/^func Broken(/,/^}/ s/ || v == IsExhausted//' 'v == IsExhausted'
