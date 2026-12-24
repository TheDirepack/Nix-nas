# shellcheck shell=bash
check_mutation publication 's/return compiled != "" && compiled == observed/return compiled != ""/' 'matches == (compiled != "" && compiled == observed)'
