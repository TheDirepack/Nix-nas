#!/usr/bin/env bats

setup() {
  work="$BATS_TEST_TMPDIR/work"
  mkdir -p "$work"
  cleanup_lib="$BATS_TEST_DIRNAME/../../scripts/lib/nas-vm-cleanup.sh"
  process_cleanup_lib="$BATS_TEST_DIRNAME/../../scripts/lib/nas-vm-process-cleanup.sh"
  resource_injection="$BATS_TEST_DIRNAME/../vm/resource-failure-injection.sh"
  persistent_lifecycle="$BATS_TEST_DIRNAME/../vm/persistent-lifecycle.sh"
}

@test "persistent-start cleanup disarms only after a healthy QEMU startup" {
  run "$persistent_lifecycle"
  if [ "$status" -ne 0 ]; then
    printf '%s\n' "$output"
  fi
  [ "$status" -eq 0 ]
  [[ "$output" == *"Persistent QEMU lifecycle contract passed"* ]]
}

@test "resource failures retain phase and cleanup observability" {
  run "$resource_injection"
  [ "$status" -eq 0 ]
  [[ "$output" == *"VM resource failure-injection contract passed"* ]]
}

@test "one EXIT trap runs every VM cleanup handler in reverse order" {
  cat >"$work/run.sh" <<SH
#!/usr/bin/env bash
set -Eeuo pipefail
source "$cleanup_lib"
log="$work/cleanup.log"
first() { printf 'first:%s\\n' "\$1" >>"\$log"; }
second() { printf 'second:%s\\n' "\$1" >>"\$log"; }
nas_vm_cleanup_add first
nas_vm_cleanup_add second
trap nas_vm_cleanup_trap EXIT
exit 23
SH
  chmod +x "$work/run.sh"
  run "$work/run.sh"
  [ "$status" -eq 23 ]
  [ "$(cat "$work/cleanup.log")" = $'second:23\nfirst:23' ]
}

@test "cleanup continues after an injected handler failure and preserves the test failure" {
  cat >"$work/run.sh" <<SH
#!/usr/bin/env bash
set -Eeuo pipefail
source "$cleanup_lib"
log="$work/cleanup.log"
broken() { printf 'broken:%s\\n' "\$1" >>"\$log"; return 91; }
survivor() { printf 'survivor:%s\\n' "\$1" >>"\$log"; }
nas_vm_cleanup_add survivor
nas_vm_cleanup_add broken
trap nas_vm_cleanup_trap EXIT
exit 17
SH
  chmod +x "$work/run.sh"
  run "$work/run.sh"
  [ "$status" -eq 17 ]
  [ "$(cat "$work/cleanup.log")" = $'broken:17\nsurvivor:17' ]
  [[ "$output" == *"VM-CLEANUP-HANDLER-FAILURE: broken=91"* ]]
}

@test "process cleanup escalates from TERM to KILL within its grace period" {
  run bash -c '
    set -Eeuo pipefail
    source "$1"
    (trap "" TERM; sleep 60) &
    pid=$!
    nas_vm_stop_process "$pid" 1
    ! kill -0 "$pid" 2>/dev/null
  ' process-cleanup "$process_cleanup_lib"
  [ "$status" -eq 0 ]
}

@test "process cleanup rejects zero before any signal probe" {
  for pid in 0 00 000 -1 invalid; do
    marker="$work/kill-probe-$pid"
    run bash -c '
      source "$1"
      marker=$2
      kill() { : > "$marker"; return 1; }
      nas_vm_stop_process "$3" 1
      rc=$?
      [[ "$rc" -eq 2 ]]
    ' process-cleanup "$process_cleanup_lib" "$marker" "$pid"
    [ "$status" -eq 0 ]
    [ ! -e "$marker" ]
  done
}

