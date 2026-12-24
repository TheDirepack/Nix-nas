# shellcheck shell=bash
check_mutation process 's/unix.Rlimit{}/unix.Rlimit{Cur: 1}/' 'CoreLimitZero' 'Fold might fail'
check_mutation process 's/PR_SET_DUMPABLE, 0/PR_SET_DUMPABLE, 1/' 'ProcessNotDumpable' 'Fold might fail'
