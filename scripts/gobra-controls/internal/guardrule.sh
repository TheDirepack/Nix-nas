# shellcheck shell=bash
check_mutation rollback 's/return claimed && persisted/return claimed/' 'allowed == (claimed && persisted)'
check_mutation rollback 's/(state != RollbackArmed || !commandMatches)/state != RollbackArmed/' 'claimed == (recordExists ? (state == RollbackArmed && commandMatches) : fromRecoveryHook)'
check_mutation rollback 's/ || !recordExists \&\& !fromRecoveryHook {/ {/' 'claimed == (recordExists ? (state == RollbackArmed && commandMatches) : fromRecoveryHook)'
