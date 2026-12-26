"""Execute the production transaction shell at its dependency boundaries.

Native adapter rollback is tested in each adapter suite. Here external adapter
commands are failing stand-ins; Git history and the transaction/rollback shell
are real. These assertions prove ordering and revision recovery, not live OS
convergence.
"""

from __future__ import annotations

import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

from tests.go_binaries import binary

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "services"))
from tests.v2_cli import nas_v2_history as history  # noqa: E402


class V2TransactionFaultTests(unittest.TestCase):
    def render(self, source, replacements):
        source = source.replace("${nasInternal.nasV2}/bin/nas-v2 guard", "guard_command")
        source = source.replace("${nasInternal.nasV2}/bin/nas-v2 generation select", "select_command")
        for key in sorted(replacements, key=len, reverse=True):
            value = replacements[key]
            source = source.replace("${" + key + "}", value)
        source = source.replace("${lib.optionalString networkingEnabled ''", "")
        source = source.replace("${lib.optionalString firewalldEnabled ''", "")
        source = source.replace("''}", "").replace("''${", "${")
        self.assertNotIn("${lib.", source)
        self.assertNotIn("${pkgs.", source)
        return source

    def test_transaction_failures_do_not_commit_and_rollback_restores_real_authority(self):
        source = (ROOT / "modules/nas/config/managed-services-transactions.nix").read_text()
        post = source.split("postStart = ''", 1)[1].split("    '';", 1)[0]
        rollback = source.split("rollbackToApplied = pkgs.writeShellScript \"nas-v2-rollback-to-applied\" ''", 1)[
            1
        ].split("  '';", 1)[0]
        clear_guard = source.split("pkgs.writeShellScript \"nas-v2-clear-current-guard\" ''", 1)[1].split("  '';", 1)[0]
        stages = ("nmstate", "firewalld", "nft", "systemd", "caddy", "mark-applied", "ack-pending", "select", "cancel")
        for established in (False, True):
            for stage in stages:
                with self.subTest(established=established, stage=stage), tempfile.TemporaryDirectory() as raw:
                    root = pathlib.Path(raw)
                    authority = root / "services.yaml"
                    repo = root / "history.git"
                    authority.write_text("schemaVersion: 3\nservices: {}\n")
                    history.ensure_bootstrap_applied(authority=authority, repository=repo)
                    if established:
                        authority.write_text("schemaVersion: 3\nservices:\n  old: {}\n")
                        old = history.record_desired(authority=authority, repository=repo)["head"]
                        history.mark_applied(authority=authority, repository=repo, commit=old)
                        history.clear_previous_applied(authority=authority, repository=repo)
                    baseline = authority.read_bytes()
                    authority.write_text("schemaVersion: 3\nservices:\n  new: {}\n")
                    failed = history.record_desired(authority=authority, repository=repo)["head"]
                    # As on the appliance, the link of the current generation leads to the plan.
                    running, trial = root / "generations" / ("a" * 40), root / "generations" / ("b" * 40)
                    running.mkdir(parents=True)
                    trial.mkdir()
                    applied = subprocess.check_output(
                        ["git", "--git-dir", repo, "rev-parse", "refs/nas/applied"], text=True
                    ).strip()
                    (running / "plan.json").write_text('{"desiredRevision": "' + applied + '"}')
                    (root / "applied").symlink_to(running)
                    (root / "current").symlink_to(trial)
                    plan = root / "plan.json"
                    plan.symlink_to(root / "current/plan.json")
                    plan.write_text('{"desiredRevision": "' + failed + '"}')
                    real_history = shlex.join(
                        [
                            str(binary("nas-v2")),
                            "history",
                            "--authority",
                            str(authority),
                            "--repository",
                            str(repo),
                        ]
                    )
                    replacements = {
                        "lib.escapeShellArgs historyArgs": "history_command",
                        "lib.escapeShellArgs nmstateArgs": "dependency nmstate",
                        "lib.escapeShellArgs statelessFirewalldArgs": "dependency firewalld",
                        "lib.escapeShellArgs systemdReconcileArgs": "dependency systemd",
                        "pkgs.systemd": str(root / "tools"),
                        "pkgs.nftables": str(root / "tools"),
                        'lib.escapeShellArg "${firewalldProjectionPath}/connections.nft"': "connections.nft",
                        "pkgs.coreutils": "/usr",
                        "pkgs.git": "/usr",
                        "pkgs.jq": str(root / "tools"),
                        "caddyPackage": str(root / "tools"),
                        "guardUnitShell": "guard_unit=test-guard",
                        "clearGuardCurrent": "bash " + shlex.quote(str(root / "clear-guard.sh")),
                        "lib.escapeShellArg planPath": shlex.quote(str(plan)),
                        "lib.escapeShellArg caddyActivePath": shlex.quote(str(root / "caddy.conf")),
                        "lib.escapeShellArg reconcilePendingPath": shlex.quote(str(root / "pending")),
                        "lib.escapeShellArg newerEditFile": shlex.quote(str(root / "newer-edit")),
                        "lib.escapeShellArg guardCurrentFile": shlex.quote(str(root / "guard")),
                        "nasInternal.secretRoot": str(root),
                        "nasInternal.nasV2": str(root / "tools"),
                        "lib.escapeShellArg budgetFile": shlex.quote(str(root / "budget.json")),
                        'lib.escapeShellArg "${currentLink}/plan.json"': shlex.quote(str(root / "current/plan.json")),
                        "lib.escapeShellArg currentLink": shlex.quote(str(root / "current")),
                        "lib.escapeShellArg appliedLink": shlex.quote(str(root / "applied")),
                        "lib.escapeShellArg appliedBeforeLink": shlex.quote(str(root / "applied-before")),
                        "lib.escapeShellArg settledLink": shlex.quote(str(root / "settled")),
                        "lib.escapeShellArg guardStateDir": shlex.quote(str(root / "guard-state")),
                        'lib.escapeShellArg "${pkgs.systemd}/bin/systemctl"': shlex.quote(
                            str(root / "tools/bin/systemctl")
                        ),
                        "lib.escapeShellArg historyRepoPath": shlex.quote(str(repo)),
                        "lib.escapeShellArg (builtins.dirOf desiredPath)": shlex.quote(str(root)),
                    }
                    clear_script = clear_guard.replace(
                        "${pkgs.util-linux}/bin/flock", shlex.quote(shutil.which("flock") or "flock")
                    )
                    (root / "clear-guard.sh").write_text(self.render(clear_script, replacements))
                    post_script = self.render(post, replacements)
                    rollback_script = self.render(rollback, replacements)
                    rollback_script = rollback_script.replace(
                        '"${restore_args[@]}"', 'history_command "${restore_args[@]:1}"'
                    )
                    tools = root / "tools/bin"
                    tools.mkdir(parents=True)
                    (tools / "nas-v2").symlink_to(binary("nas-v2"))

                    def executable(name, body):
                        path = tools / name
                        path.write_text("#!/bin/bash\nset -euo pipefail\n" + body)
                        path.chmod(0o700)

                    executable(
                        "jq",
                        "exec "
                        + shlex.join(
                            [
                                sys.executable,
                                "-c",
                                "import json,sys;query,*path=[a for a in sys.argv[1:] if a[0]!='-'];"
                                "value=json.load(open(path[0]) if path else sys.stdin).get(query.split()[0].strip('.'));"
                                "print('' if value is None else str(value).lower() if isinstance(value,bool) else value)",
                            ]
                        )
                        + ' "$@"\n',
                    )
                    recompile = root / "recompile.py"
                    recompile.write_text(
                        f"import sys,json,pathlib; sys.path[:0]=[{str(ROOT)!r},{str(ROOT / 'services')!r}]; from tests.v2_cli import nas_v2_history as h; result=h.record_desired(authority=pathlib.Path({str(authority)!r}),repository=pathlib.Path({str(repo)!r})); pathlib.Path({str(plan)!r}).write_text(json.dumps({{'desiredRevision':result['head']}}))\n"
                    )
                    executable(
                        "systemctl",
                        'printf "%s\\n" "$*" >> "$LOG"\nif [[ "$*" == "restart "*nas-managed-services-reconcile.service ]]; then '
                        + shlex.join([sys.executable, str(recompile)])
                        + '; bash "$POST" || true; fi\n',
                    )
                    for tool in ("caddy", "nft"):
                        executable(tool, f'printf "{tool}\\n" >> "$LOG"\n[[ "${{FAIL_STAGE:-}}" != {tool} ]]\n')
                    prelude = f"""
dependency() {{ printf '%s\\n' "$1" >> "$LOG"; [[ "${{FAIL_STAGE:-}}" != "$1" ]]; }}
history_command() {{
  printf '%s\\n' "$1" >> "$LOG"
  [[ "${{FAIL_STAGE:-}}" != "$1" ]] || return 97
  {real_history} "$@"
}}
guard_command() {{ dependency cancel; }}
select_command() {{ dependency select && {shlex.quote(str(binary("nas-v2")))} generation select "$@"; }}
"""

                    post_path = root / "post.sh"
                    post_path.write_text("set -euo pipefail\n" + prelude + post_script)
                    rollback_path = root / "rollback.sh"
                    rollback_path.write_text("set -euo pipefail\n" + prelude + rollback_script)
                    import os

                    env = {**os.environ, "LOG": str(root / "calls"), "POST": str(post_path), "FAIL_STAGE": stage}
                    result = subprocess.run(
                        ["bash", str(post_path)], env=env, capture_output=True, text=True, timeout=15
                    )
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    calls = (root / "calls").read_text().splitlines()
                    self.assertIn(stage, calls)
                    if stage in stages[:5]:
                        self.assertNotIn("mark-applied", calls)
                    (root / "ready").touch()
                    env["FAIL_STAGE"] = "systemd"
                    compensation = subprocess.run(
                        ["bash", str(rollback_path)], env=env, capture_output=True, text=True, timeout=15
                    )
                    # The repeated apply fails in its own unit, not in the rollback.
                    self.assertEqual(compensation.returncode, 0, compensation.stdout + compensation.stderr)
                    self.assertEqual(authority.read_bytes(), baseline)
                    self.assertFalse(history.history_status(authority=authority, repository=repo)["inSync"])
                    self.assertEqual((root / "current").resolve(), running.resolve())
                    # Authentik never sees a generation that a rollback took back.
                    self.assertFalse((root / "settled").is_symlink())
                    # The state that worked before failed too: another rollback does not loop.
                    # An edit that arrived meanwhile is applied afterwards. The start of an
                    # apply removes the plan, which the selection of the routes needs again.
                    (root / "calls").unlink()
                    plan.unlink()
                    (root / "pending").touch()
                    result = subprocess.run(
                        ["bash", str(rollback_path)], env=env, capture_output=True, text=True, timeout=15
                    )
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertNotIn(
                        "restart --no-block nas-managed-services-reconcile.service", (root / "calls").read_text()
                    )
                    self.assertEqual(plan.resolve(), running.resolve() / "plan.json")
                    self.assertFalse((root / "pending").exists())
                    self.assertIn("nas-managed-services-source-dirty.service", (root / "calls").read_text())
                    # A lock stopped the apply, and waits until everything has stopped.
                    (root / "calls").unlink()
                    (root / "ready").unlink()
                    subprocess.run(["bash", str(rollback_path)], env=env, check=True, capture_output=True, timeout=15)
                    self.assertNotIn("start", re.findall(r"^(?:re)?(start)", (root / "calls").read_text(), re.M))
                    env.pop("FAIL_STAGE")
                    result = subprocess.run(
                        ["bash", str(post_path)], env=env, capture_output=True, text=True, timeout=15
                    )
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertEqual((root / "applied").resolve(), (root / "current").resolve())
                    self.assertEqual((root / "settled").resolve(), (root / "current").resolve())
                    self.assertEqual(authority.read_bytes(), baseline)
                    self.assertTrue(history.history_status(authority=authority, repository=repo)["inSync"])


if __name__ == "__main__":
    unittest.main()
