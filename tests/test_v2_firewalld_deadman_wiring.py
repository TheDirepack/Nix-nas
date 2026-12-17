from __future__ import annotations

import unittest

from repo_test_utils import text


class V2TransactionWiringTests(unittest.TestCase):
    def test_dependency_failure_before_guard_arming_does_not_attempt_rollback(self) -> None:
        managed = text("modules/nas/config/managed-services-transactions.nix")
        failure_unit = managed.split("systemd.services.nas-v2-apply-failed = {", 1)[1].split("    };", 1)[0]
        self.assertIn("unitConfig.ConditionPathExists = guardCurrentFile;", failure_unit)

    def test_core_apply_is_guarded_before_compile_and_marks_compiled_revision_last(self) -> None:
        managed = text("modules/nas/config/managed-services-transactions.nix")
        pre_start = managed.split("preStart = lib.mkBefore ''", 1)[1].split("    '';", 1)[0]
        post_start = managed.split("postStart = lib.mkForce ''", 1)[1].split("    '';", 1)[0]

        self.assertIn("nas-v2 guard", pre_start)
        self.assertIn("systemd-run", pre_start)
        self.assertIn("nas-v2 apply-budget", pre_start)
        self.assertIn(".transactionSeconds", pre_start)
        self.assertIn('--timeout "$guard_timeout"', pre_start)
        self.assertLess(pre_start.index("nas-v2 apply-budget"), pre_start.index("nas-v2 guard"))
        self.assertIn("${guardUnitShell}", pre_start)
        self.assertIn("bootstrap", pre_start)
        self.assertNotIn(" record", pre_start)
        self.assertIn("desiredRevision", post_start)
        firewall_reconcile = post_start.index("statelessFirewalldArgs")
        firewall_args = managed.split("statelessFirewalldArgs =", 1)[1].split("systemdReconcileArgs =", 1)[0]
        self.assertNotIn("--projection-root", firewall_args)
        self.assertIn('"--lan-zone"\n    cfg.networking.firewall.zone', firewall_args)
        systemd_reconcile = post_start.index("systemdReconcileArgs")
        mark_applied = post_start.index("mark-applied")
        cancel = post_start.index("cancel")
        clear_previous = post_start.index("clear-previous-applied")
        self.assertLess(firewall_reconcile, systemd_reconcile)
        self.assertLess(systemd_reconcile, mark_applied)
        self.assertLess(mark_applied, cancel)
        self.assertLess(cancel, clear_previous)
        self.assertIn('mark-applied --commit "$desired_head"', post_start)
        self.assertIn("restore-applied", managed)
        self.assertIn("nas-v2-apply-failed.service", managed)

    def test_old_firewall_specific_ack_protocol_is_not_in_transaction_module(self) -> None:
        managed = text("modules/nas/config/managed-services-transactions.nix")
        self.assertNotIn("pending.json", managed)
        self.assertNotIn("--acknowledge", managed)
        self.assertNotIn("firewalldDeadmanStateDir", managed)
        self.assertNotIn("nas-v2-firewall-rollback.timer", managed)

    def test_rollback_guard_is_scoped_to_systemd_invocation(self) -> None:
        managed = text("modules/nas/config/managed-services-transactions.nix")
        self.assertIn("INVOCATION_ID", managed)
        self.assertIn('guard_unit="nas-v2-apply-rollback-$guard_suffix"', managed)
        self.assertIn("systemctl stop 'nas-v2-apply-rollback-*.timer'", managed)
        self.assertIn("rev-parse --verify HEAD", managed)
        post_start = managed.split("postStart = lib.mkForce ''", 1)[1].split("    '';", 1)[0]
        self.assertNotIn("rev-parse --verify HEAD", post_start)

    def test_compiler_owns_git_recording_under_authority_lock(self) -> None:
        apply_source = text("go/cmd/nas-v2/apply.go").split("func (options managedApply) run(", 1)[1]
        body = apply_source.split("func runManagedApply", 1)[0]
        self.assertLess(body.index("lockAuthority"), body.index("readDesiredFile"))
        self.assertLess(body.index("compileApplySnapshot"), body.index("recordSnapshot"))
        self.assertLess(body.index("recordSnapshot"), body.index("options.publish"))
        self.assertIn('plan["desiredRevision"] = revision', body)


if __name__ == "__main__":
    unittest.main()
