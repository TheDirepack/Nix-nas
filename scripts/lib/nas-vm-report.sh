# shellcheck shell=bash
# Progress and failure reports of the guest tests.

# The test driver buffers a command's stdout until the command returns, so
# progress also goes to the serial line, which every runner logs live. That is
# not /dev/console: the kernel command line of the driver ends in console=tty0.
nas_vm_console() {
  local console="${NAS_TEST_CONSOLE:-/dev/ttyS0}"
  [[ -w "$console" ]] || return 0
  printf 'nas-vm-test: %s\n' "$*" >"$console" 2>/dev/null || true
}

log() { printf '\n==> %s\n' "$*"; nas_vm_console "==> $*"; }
pass() { printf 'PASS: %s\n' "$*"; nas_vm_console "PASS: $*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# Prints one line of a script as it is written there. The guest tests are
# joined into one generated script, so a line number alone cannot be looked up.
# The source is public; BASH_COMMAND would hold expanded secrets.
nas_vm_source_line() {
  local line
  line="$(sed -n "$2{p;q}" "$1" 2>/dev/null)" || true
  printf '%s' "${line#"${line%%[![:space:]]*}"}"
}
