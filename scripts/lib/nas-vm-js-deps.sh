#!/usr/bin/env bash

NAS_VM_COCKPIT_JS_DEPS_PATH=""
NAS_VM_COCKPIT_JS_DEPS_OWNED=0

nas_vm_js_deps_remove() {
  rm -rf -- "$1"
}

nas_vm_js_deps_cleanup() {
  local cleanup_status=0
  if ((NAS_VM_COCKPIT_JS_DEPS_OWNED == 1)) && [[ -n "$NAS_VM_COCKPIT_JS_DEPS_PATH" ]]; then
    nas_vm_js_deps_remove "$NAS_VM_COCKPIT_JS_DEPS_PATH" || cleanup_status=$?
  fi
  NAS_VM_COCKPIT_JS_DEPS_PATH=""
  NAS_VM_COCKPIT_JS_DEPS_OWNED=0
  return "$cleanup_status"
}

nas_vm_cockpit_js_deps_prepare() {
  local repo=$1 target
  target="$repo/cockpit/node_modules"
  [[ ! -e "$target" && ! -L "$target" ]] || {
    printf 'VM suite: dependency directory already exists: %s\n' "$target" >&2
    return 1
  }
  mkdir -- "$target" || return $?
  NAS_VM_COCKPIT_JS_DEPS_PATH="$target"
  NAS_VM_COCKPIT_JS_DEPS_OWNED=1
  if [[ "${NAS_FULL_SUITE_TEST_FAILURE:-}" == after-cockpit-js-deps-directory ]]; then
    printf 'VM suite: injected failure after Cockpit dependency directory creation\n' >&2
    return 97
  fi
  npm --prefix "$repo/cockpit" ci --no-audit --no-fund
}
