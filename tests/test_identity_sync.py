from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

import nas_identity_model as identity_model  # noqa: E402
import nas_identity_sync as sync  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "authentik-identity.json"

PROXY_MAPPINGS = [
    {"scope_name": "openid", "pk": "mapping-openid"},
    {"scope_name": "email", "pk": "mapping-email"},
    {"scope_name": "profile", "pk": "mapping-profile"},
    {"scope_name": "entitlements", "pk": "mapping-entitlements"},
    {"scope_name": "ak_proxy", "pk": "mapping-proxy"},
]


class IdentityModelTests(unittest.TestCase):
    def model(self) -> identity_model.IdentityModel:
        return sync.fixture_model(FIXTURE)

    def test_fixture_is_v2_native_and_excludes_disabled_users(self) -> None:
        model = self.model()
        self.assertEqual([user.uid for user in model.users], ["admin", "alice", "guest"])
        self.assertEqual(model.administrators, ("admin",))
        self.assertEqual(sync.model_status(model)["capabilityModel"], "managed-services-v2")

    def test_unresolved_syncthing_endpoint_fails_before_sending_the_api_key(self) -> None:
        with (
            mock.patch.object(sync, "SYNCTHING_URL", ""),
            mock.patch.object(sync, "SYNCTHING_URL_ERROR", "effective state is malformed"),
            mock.patch.object(sync, "http_json") as request,
        ):
            with self.assertRaisesRegex(sync.SyncError, "endpoint is unavailable"):
                sync.syncthing_request("/rest/system/status")
        request.assert_not_called()

    def test_retire_bootstrap_administrator_requires_a_verified_replacement_then_deletes_akadmin(self) -> None:
        groups = [{"pk": "admins", "name": "nas_admin", "users_obj": [{"pk": 2}]}]
        users = [
            {"username": "akadmin", "pk": 1, "is_active": True, "groups": ["admins"]},
            {"username": "nasadmin", "pk": 2, "is_active": True, "groups": ["admins"]},
        ]
        with (
            mock.patch.object(sync, "authentik_list", side_effect=[users, groups]),
            mock.patch.object(sync, "authentik_request") as request,
        ):
            result = sync.retire_bootstrap_administrator("runtime-token", "nasadmin")
        self.assertEqual(result, {"retiredBootstrapAdministrator": "akadmin", "verifiedAdministrator": "nasadmin"})
        request.assert_called_once_with("runtime-token", "core/users/1/", method="DELETE")

        with (
            mock.patch.object(sync, "authentik_list", side_effect=[[users[1]], groups]),
            mock.patch.object(sync, "authentik_request") as request,
        ):
            result = sync.retire_bootstrap_administrator("bootstrap-token", "nasadmin")
        self.assertEqual(result, {"retiredBootstrapAdministrator": "akadmin", "verifiedAdministrator": "nasadmin"})
        request.assert_not_called()

    def test_retirement_command_uses_one_time_bootstrap_authority(self) -> None:
        source = (SERVICES / "nas_identity_sync.py").read_text(encoding="utf-8")
        self.assertIn(
            "retire_bootstrap_administrator(authentik_token(bootstrap=True), args.administrator)",
            source,
        )

    def test_bootstrap_cannot_be_its_own_verified_replacement(self) -> None:
        users = [{"username": "akadmin", "pk": 1, "is_active": True}]
        groups = [{"pk": "admins", "name": "nas_admin", "users_obj": [{"pk": 1}]}]
        with (
            mock.patch.object(sync, "authentik_list", side_effect=[users, groups]) as listing,
            mock.patch.object(sync, "authentik_request") as request,
        ):
            with self.assertRaisesRegex(sync.SyncError, "replacement"):
                sync.retire_bootstrap_administrator("bootstrap-token", "akadmin")
        listing.assert_not_called()
        request.assert_not_called()

    def test_bootstrap_retirement_requires_a_distinct_enabled_explicit_administrator(self) -> None:
        bootstrap = {"username": "akadmin", "pk": 1, "is_active": True}
        for enabled, members in ((False, [1, 2]), (True, [1])):
            with self.subTest(enabled=enabled, members=members):
                users = [bootstrap, {"username": "replacement", "pk": 2, "is_active": enabled}]
                groups = [{"pk": "admins", "name": "nas_admin", "users": members}]
                with (
                    mock.patch.object(sync, "authentik_list") as authentik_list,
                    mock.patch.object(sync, "authentik_request") as request,
                ):
                    authentik_list.side_effect = [users, groups]
                    with self.assertRaisesRegex(sync.SyncError, "enabled explicit member"):
                        sync.retire_bootstrap_administrator("bootstrap-token", "replacement")
                self.assertEqual(
                    authentik_list.call_args_list,
                    [
                        mock.call("bootstrap-token", "core/users/?include_groups=true"),
                        mock.call("bootstrap-token", "core/groups/?include_users=true"),
                    ],
                )
                request.assert_not_called()

    def test_portal_proxy_requires_a_valid_public_host(self) -> None:
        with mock.patch.object(sync, "PUBLIC_HOST", "https://not-a-host"):
            with self.assertRaisesRegex(sync.SyncError, "NAS_PUBLIC_HOST"):
                sync.ensure_portal_proxy("runtime-token")

    def test_portal_proxy_reconciles_provider_application_and_embedded_outpost_for_public_hosts(self) -> None:
        flows = [
            {"slug": "default-authentication-flow", "pk": "authentication"},
            {"slug": "default-provider-authorization-implicit-consent", "pk": "authorization"},
            {"slug": "default-invalidation-flow", "pk": "invalidation"},
        ]
        outpost = {
            "pk": "embedded",
            "managed": "goauthentik.io/outposts/embedded",
            "providers": [],
            "config": {"existing": "value"},
        }
        for public_host in ("nas.local", "nas-test.local:8443"):
            with self.subTest(public_host=public_host):
                with (
                    mock.patch.object(sync, "PUBLIC_HOST", public_host),
                    mock.patch.object(sync, "authentik_list", side_effect=[flows, PROXY_MAPPINGS, [], [], [outpost]]),
                    mock.patch.object(
                        sync,
                        "authentik_request",
                        side_effect=[{"pk": "portal-provider"}, None, None],
                    ) as request,
                ):
                    self.assertEqual(
                        sync.ensure_portal_proxy("bootstrap-token"),
                        {"provider": "NAS Portal", "application": "nas-portal"},
                    )

                provider_request, application_request, outpost_request = request.call_args_list[:3]
                self.assertEqual(provider_request.args, ("bootstrap-token", "providers/proxy/"))
                self.assertEqual(provider_request.kwargs["method"], "POST")
                self.assertEqual(provider_request.kwargs["body"]["external_host"], f"https://{public_host}")
                self.assertEqual(provider_request.kwargs["body"]["mode"], "forward_single")
                self.assertEqual(
                    provider_request.kwargs["body"]["property_mappings"],
                    ["mapping-openid", "mapping-email", "mapping-profile", "mapping-entitlements", "mapping-proxy"],
                )
                self.assertEqual(application_request.args, ("bootstrap-token", "core/applications/"))
                self.assertEqual(application_request.kwargs["body"]["meta_launch_url"], f"https://{public_host}")
                self.assertEqual(outpost_request.args, ("bootstrap-token", "outposts/instances/embedded/"))
                self.assertEqual(
                    outpost_request.kwargs,
                    {
                        "method": "PATCH",
                        "body": {
                            "providers": ["portal-provider"],
                            "config": {
                                "existing": "value",
                                "authentik_host": f"https://{public_host}/identity/",
                                "authentik_host_browser": f"https://{public_host}/identity/",
                            },
                        },
                    },
                )

    def test_portal_proxy_waits_for_authentik_default_flows(self) -> None:
        flows = [
            {"slug": "default-authentication-flow", "pk": "authentication"},
            {"slug": "default-provider-authorization-implicit-consent", "pk": "authorization"},
            {"slug": "default-invalidation-flow", "pk": "invalidation"},
        ]
        outpost = {"pk": "embedded", "managed": "goauthentik.io/outposts/embedded", "providers": [], "config": {}}
        with (
            mock.patch.object(sync, "PUBLIC_HOST", "nas.local"),
            mock.patch.object(sync, "authentik_list", side_effect=[[], flows, PROXY_MAPPINGS, [], [], [outpost]]),
            mock.patch.object(sync, "authentik_request", side_effect=[{"pk": "portal-provider"}, None, None]),
            mock.patch.object(sync.time, "sleep") as sleep,
        ):
            self.assertEqual(
                sync.ensure_portal_proxy("bootstrap-token"),
                {"provider": "NAS Portal", "application": "nas-portal"},
            )
        sleep.assert_called_once_with(1)

    def test_proxy_provider_waits_for_all_identity_header_scope_mappings(self) -> None:
        with (
            mock.patch.object(sync, "authentik_list", side_effect=[PROXY_MAPPINGS[:1], PROXY_MAPPINGS]),
            mock.patch.object(sync.time, "monotonic", side_effect=[0, 0]),
            mock.patch.object(sync.time, "sleep") as sleep,
        ):
            self.assertEqual(
                sync.default_proxy_property_mappings("bootstrap-token"),
                ["mapping-openid", "mapping-email", "mapping-profile", "mapping-entitlements", "mapping-proxy"],
            )
        sleep.assert_called_once_with(1)

    def test_cockpit_launcher_uses_forward_single_proxy_provider(self) -> None:
        flows = [
            {"slug": "default-authentication-flow", "pk": "auth"},
            {"slug": "default-provider-authorization-implicit-consent", "pk": "authorization"},
            {"slug": "default-invalidation-flow", "pk": "invalidation"},
        ]
        with (
            mock.patch.object(sync, "PUBLIC_HOST", "nas.local"),
            mock.patch.object(
                sync,
                "authentik_list",
                side_effect=[
                    flows,
                    PROXY_MAPPINGS,
                    [],  # providers/proxy/
                    [],  # core/applications/
                    [{"managed": "goauthentik.io/outposts/embedded", "pk": 7, "providers": []}],
                    None,
                ],
            ),
            mock.patch.object(sync, "authentik_request", side_effect=[{"pk": 9}, None, None]) as request,
        ):
            self.assertEqual(
                sync.ensure_cockpit_launcher("bootstrap-token"),
                {"provider": "NAS Cockpit", "application": "nas-cockpit"},
            )
        provider_request, application_request, outpost_request = request.call_args_list[:3]
        payload = provider_request.kwargs["body"]
        self.assertEqual(provider_request.args[1], "providers/proxy/")
        self.assertEqual(payload["mode"], "forward_single")
        self.assertEqual(payload["external_host"], "https://nas.local/cockpit/")
        self.assertEqual(payload["internal_host"], "http://127.0.0.1:9092")
        self.assertEqual(application_request.kwargs["body"]["meta_launch_url"], "https://nas.local/cockpit/")
        self.assertEqual(outpost_request.kwargs["body"], {"providers": [9]})
        self.assertEqual(outpost_request.args[1], "outposts/instances/7/")

    def test_cockpit_launcher_requires_valid_public_host(self) -> None:
        with mock.patch.object(sync, "PUBLIC_HOST", "not valid"):
            with self.assertRaisesRegex(sync.SyncError, "NAS_PUBLIC_HOST"):
                sync.ensure_cockpit_launcher("bootstrap-token")

    def test_setup_launcher_is_provider_backed_and_assigned_to_embedded_outpost(self) -> None:
        flows = [
            {"slug": "default-authentication-flow", "pk": "auth"},
            {"slug": "default-provider-authorization-implicit-consent", "pk": "authorization"},
            {"slug": "default-invalidation-flow", "pk": "invalidation"},
        ]
        with (
            mock.patch.object(sync, "PUBLIC_HOST", "nas-test.local:8443"),
            mock.patch.object(
                sync,
                "authentik_list",
                side_effect=[
                    flows,
                    PROXY_MAPPINGS,
                    [],  # providers/proxy/
                    [{"slug": "nas-setup", "provider": None}],  # core/applications/
                    [{"managed": "goauthentik.io/outposts/embedded", "pk": 7, "providers": []}],
                ],
            ),
            mock.patch.object(sync, "authentik_request", side_effect=[{"pk": 11}, None, None]) as request,
        ):
            self.assertEqual(
                sync.ensure_setup_launcher("bootstrap-token"),
                {"provider": "NAS Setup", "application": "nas-setup"},
            )

        provider_request, application_request, outpost_request = request.call_args_list
        self.assertEqual(provider_request.args[1], "providers/proxy/")
        self.assertEqual(provider_request.kwargs["body"]["external_host"], "https://nas-test.local:8443/setup/")
        self.assertEqual(application_request.args[1], "core/applications/nas-setup/")
        self.assertEqual(application_request.kwargs["body"]["provider"], 11)
        self.assertEqual(application_request.kwargs["body"]["meta_launch_url"], "https://nas-test.local:8443/setup/")
        self.assertEqual(outpost_request.args[1], "outposts/instances/7/")
        self.assertEqual(outpost_request.kwargs["body"], {"providers": [11]})

    def test_capability_report_uses_canonical_authentik_assignments(self) -> None:
        report = identity_model.capability_status(self.model())
        users = {row["id"]: row for row in report["users"]}
        self.assertEqual(report["capabilityModel"], "managed-services-v2")
        self.assertIn("application.grafana.admin", users["admin"]["capabilities"])
        self.assertIn("application.vaultwarden.access", users["alice"]["capabilities"])
        self.assertIn("application.syncthing.access", users["alice"]["capabilities"])
        self.assertEqual(users["guest"]["capabilities"], {})
        for row in users.values():
            self.assertNotIn("nas_allow_ai", row["groups"])
            self.assertNotIn("nas_allow_syncthing", row["groups"])

    def test_syncthing_devices_are_authentik_attributes_plus_v2_capability(self) -> None:
        with tempfile.TemporaryDirectory() as raw, mock.patch.object(sync, "SHARE_ROOT", pathlib.Path(raw)):
            folders, devices = sync.desired_syncthing(self.model())
        self.assertEqual(set(folders), {"nas-admin-backup", "nas-alice-backup"})
        self.assertEqual(len(devices), 2)
        self.assertEqual(folders["nas-alice-backup"]["type"], "receiveonly")
        self.assertEqual(folders["nas-alice-backup"]["pullerMaxPendingKiB"], 16384)

    def test_syncthing_v2_readback_converges_without_retired_weak_hash_setting(self) -> None:
        with tempfile.TemporaryDirectory() as raw, mock.patch.object(sync, "SHARE_ROOT", pathlib.Path(raw)):
            folders, devices = sync.desired_syncthing(self.model())
        self.assertTrue(all("weakHashThresholdPct" not in folder for folder in folders.values()))
        observed_folders = json.loads(json.dumps(list(folders.values())))
        for folder in observed_folders:
            folder.pop("weakHashThresholdPct", None)

        with (
            mock.patch.object(
                sync,
                "syncthing_request",
                side_effect=[observed_folders, list(devices.values())],
            ),
            mock.patch.object(sync, "SYNCTHING_VERIFY_ATTEMPTS", 1),
        ):
            sync.verify_syncthing_configuration(
                folders,
                devices,
                removed_folders=set(),
                removed_devices=set(),
            )

    def test_syncthing_access_is_not_inferred_from_old_groups(self) -> None:
        user = identity_model.User(
            "alice",
            "alice@example.test",
            "Alice",
            frozenset({identity_model.USER_GROUP, "nas_allow_syncthing"}),
            {
                "nasSyncthingDevices": [
                    json.dumps({"id": "IIIIIII-JJJJJJJ-KKKKKKK-LLLLLLL-MMMMMMM-NNNNNNN-OOOOOOO-PPPPPPP"})
                ]
            },
        )
        self.assertFalse(user.personal_sync)

    def test_conflicting_syncthing_device_definitions_fail_closed(self) -> None:
        device_id = "IIIIIII-JJJJJJJ-KKKKKKK-LLLLLLL-MMMMMMM-NNNNNNN-OOOOOOO-PPPPPPP"
        attrs_a = {"nasSyncthingDevices": [json.dumps({"id": device_id, "name": "A"})]}
        attrs_b = {"nasSyncthingDevices": [json.dumps({"id": device_id, "name": "B"})]}
        groups = frozenset({"application.syncthing.access"})
        model = identity_model.IdentityModel(
            (
                identity_model.User("a", "a@example.test", "A", groups, attrs_a),
                identity_model.User("b", "b@example.test", "B", groups, attrs_b),
            ),
            (),
            ("a",),
        )
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaisesRegex(identity_model.SyncError, "conflicting Authentik definitions"):
                identity_model.desired_syncthing(model, pathlib.Path(raw))

    def test_syncthing_device_cannot_be_claimed_by_multiple_users(self) -> None:
        device_id = "IIIIIII-JJJJJJJ-KKKKKKK-LLLLLLL-MMMMMMM-NNNNNNN-OOOOOOO-PPPPPPP"
        attrs = {"nasSyncthingDevices": [json.dumps({"id": device_id, "name": "Shared"})]}
        groups = frozenset({"application.syncthing.access"})
        model = identity_model.IdentityModel(
            (
                identity_model.User("alice", "alice@example.test", "Alice", groups, attrs),
                identity_model.User("bob", "bob@example.test", "Bob", groups, attrs),
            ),
            (),
            ("admin",),
        )
        with tempfile.TemporaryDirectory() as raw:
            with self.assertRaisesRegex(identity_model.SyncError, "claimed by multiple users: alice, bob"):
                identity_model.desired_syncthing(model, pathlib.Path(raw))

    def test_syncthing_personal_folders_and_devices_are_disjoint(self) -> None:
        alice_device = "IIIIIII-JJJJJJJ-KKKKKKK-LLLLLLL-MMMMMMM-NNNNNNN-OOOOOOO-PPPPPPP"
        bob_device = "AAAAAAA-BBBBBBB-CCCCCCC-DDDDDDD-EEEEEEE-FFFFFFF-GGGGGGG-HHHHHHH"
        groups = frozenset({"application.syncthing.access"})
        model = identity_model.IdentityModel(
            (
                identity_model.User(
                    "alice",
                    "alice@example.test",
                    "Alice",
                    groups,
                    {"nasSyncthingDevices": [json.dumps({"id": alice_device, "name": "Alice laptop"})]},
                ),
                identity_model.User(
                    "bob",
                    "bob@example.test",
                    "Bob",
                    groups,
                    {"nasSyncthingDevices": [json.dumps({"id": bob_device, "name": "Bob laptop"})]},
                ),
            ),
            (),
            ("admin",),
        )
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            folders, devices = identity_model.desired_syncthing(model, root)
        self.assertEqual(set(devices), {alice_device, bob_device})
        self.assertEqual(folders["nas-alice-backup"]["path"], str(root / "users/alice/syncthing"))
        self.assertEqual(folders["nas-bob-backup"]["path"], str(root / "users/bob/syncthing"))
        self.assertEqual(folders["nas-alice-backup"]["devices"], [{"deviceID": alice_device}])
        self.assertEqual(folders["nas-bob-backup"]["devices"], [{"deviceID": bob_device}])

    def test_build_model_requires_explicit_enabled_nas_admin(self) -> None:
        with self.assertRaisesRegex(identity_model.SyncError, "No enabled members of nas_admin"):
            identity_model.build_model(
                {
                    "users": [
                        {
                            "pk": 1,
                            "username": "alice",
                            "is_active": True,
                            "groups_obj": [{"name": "nas_users"}],
                        }
                    ],
                    "groups": [{"pk": "users", "name": "nas_users", "users_obj": [{"username": "alice"}]}],
                }
            )

    def test_build_model_keeps_enabled_users_after_incompatible_account(self) -> None:
        model = identity_model.build_model(
            {
                "users": [
                    {"pk": 1, "username": "akadmin", "is_active": True, "groups_obj": [{"name": "nas_admin"}]},
                    {"pk": 2, "username": "[EMAIL]", "is_active": True, "groups_obj": [{"name": "nas_users"}]},
                    {"pk": 6, "username": "bob", "is_active": True, "groups_obj": [{"name": "nas_users"}]},
                ],
                "groups": [
                    {"pk": 4, "name": "nas_admin", "users_obj": [{"username": "akadmin"}]},
                    {"pk": 5, "name": "nas_users", "users_obj": [{"username": "[EMAIL]"}, {"username": "bob"}]},
                ],
            }
        )
        uids = tuple(user.uid for user in model.users)
        self.assertEqual(model.administrators, ("akadmin",))
        # An incompatible username must not stop the model loop: enabled users
        # recorded after the incompatible account remain in model.users.
        self.assertIn("akadmin", uids)
        self.assertIn("bob", uids)
        # The incompatible account is preserved in reports (disabled/unsupported)
        # rather than silently dropped, so administrators can see it.
        self.assertIn("[EMAIL]", uids)

    def test_account_plan_accepts_only_base_roles(self) -> None:
        normalized = identity_model.normalized_account_plan(
            {"username": "alice", "groups": [identity_model.USER_GROUP]},
            0,
        )
        self.assertEqual(normalized["groups"], [identity_model.USER_GROUP])
        with self.assertRaisesRegex(identity_model.SyncError, "application capability assignments are Authentik-owned"):
            identity_model.normalized_account_plan(
                {"username": "alice", "groups": ["application.syncthing.access"]},
                0,
            )

    def test_inactive_account_plan_collapses_to_disabled_role(self) -> None:
        normalized = identity_model.normalized_account_plan(
            {"username": "alice", "active": False, "groups": [identity_model.USER_GROUP]},
            0,
        )
        self.assertEqual(normalized["groups"], [identity_model.DISABLED_GROUP])
        with self.assertRaisesRegex(identity_model.SyncError, "cannot disable"):
            identity_model.normalized_account_plan(
                {"username": "alice", "active": False, "groups": [identity_model.ADMIN_GROUP]},
                0,
            )

    def test_akadmin_is_not_managed_by_account_plans(self) -> None:
        with self.assertRaisesRegex(identity_model.SyncError, "bootstrap account"):
            identity_model.normalized_account_plan({"username": "akadmin"}, 0)


class IdentitySyncTests(unittest.TestCase):
    def test_unreadable_authority_aborts_reconciliation_before_any_syncthing_mutation(self) -> None:
        user = identity_model.User(
            "alice",
            "alice@example.test",
            "Alice",
            frozenset({"application.syncthing.access"}),
            {"nasSyncthingDevices": ["bad-device-payload"]},
        )
        model = identity_model.IdentityModel((user,), (), ("admin",))
        with tempfile.TemporaryDirectory() as raw:
            effective = pathlib.Path(raw) / "effective.json"
            effective.write_text("{not json", encoding="utf-8")
            with (
                mock.patch.object(sync, "SYNCTHING_ENABLED", True),
                mock.patch.dict(os.environ, {"NAS_V2_EFFECTIVE": str(effective)}, clear=False),
                mock.patch.object(sync, "syncthing_request") as request,
            ):
                with self.assertRaises(ValueError):
                    sync.reconcile_syncthing(model)
        request.assert_not_called()

    def test_syncthing_reconciliation_pins_one_endpoint_for_every_call(self) -> None:
        # A port learned between calls must not split reads, writes and the
        # post-write verification across two Syncthing instances.
        model = identity_model.IdentityModel((), (), ("admin",))
        calls: list[tuple[str, str | None]] = []

        def record(path: str, *, method: str = "GET", body=None, base_url=None):
            calls.append((path, base_url))
            if path.endswith(("/folders", "/devices")):
                return []
            return {"requiresRestart": False}

        with (
            tempfile.TemporaryDirectory() as raw,
            mock.patch.object(sync, "SYNCTHING_ENABLED", True),
            mock.patch.object(sync, "SYNCTHING_URL", "http://pinned.invalid:8384"),
            mock.patch.object(sync, "SYNCTHING_JOURNAL_PATH", pathlib.Path(raw) / "journal.json"),
            mock.patch.object(sync, "STATE_PATH", pathlib.Path(raw) / "state.json"),
            mock.patch.object(sync, "load_state", return_value={}),
            mock.patch.object(sync, "object_by_identifier", return_value={}),
            mock.patch.object(sync, "syncthing_request", side_effect=record),
            mock.patch.object(sync, "SYNCTHING_VERIFY_ATTEMPTS", 1),
        ):
            sync.reconcile_syncthing(model)
        self.assertTrue(calls)
        self.assertEqual({base_url for _, base_url in calls}, {"http://pinned.invalid:8384"})

    def test_ensure_groups_reconciles_only_base_identity_roles(self) -> None:
        existing = [
            {"pk": name, "name": name, "is_superuser": name == identity_model.ADMIN_GROUP}
            for name in identity_model.RESERVED_GROUPS
        ]
        refreshed = [
            {
                **row,
                "users_obj": ([{"username": "admin"}] if row["name"] == identity_model.ADMIN_GROUP else []),
            }
            for row in existing
        ]
        with (
            mock.patch.object(sync, "authentik_list", side_effect=[existing, refreshed]),
            mock.patch.object(sync, "authentik_request") as request,
        ):
            result = sync.ensure_groups("token")
        self.assertEqual(result["createdGroups"], [])
        self.assertEqual(result["correctedSuperuserGroups"], [])
        self.assertIsNone(result["bootstrappedAdministrator"])
        request.assert_not_called()

    def test_verify_token_reports_reserved_group_presence(self) -> None:
        groups = [{"name": name} for name in identity_model.RESERVED_GROUPS]
        with mock.patch.object(sync, "authentik_list", side_effect=[[{"username": "admin"}], groups]):
            result = sync.verify_token("token")
        self.assertTrue(result["ok"])
        self.assertEqual(result["reservedGroupsMissing"], [])
        self.assertEqual(result["reservedGroupsPresent"], sorted(identity_model.RESERVED_GROUPS))

    def test_fixture_loader_rejects_non_object_json(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = pathlib.Path(raw) / "fixture.json"
            path.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(identity_model.SyncError, "Fixture must contain"):
                sync.fixture_model(path)

    def test_state_loader_is_fail_closed_for_malformed_json(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = pathlib.Path(raw) / "state.json"
            with mock.patch.object(sync, "STATE_PATH", path):
                self.assertEqual(sync.load_state(), {"folders": [], "devices": []})
                path.write_text("{", encoding="utf-8")
                with self.assertRaisesRegex(identity_model.SyncError, "Invalid identity sync state"):
                    sync.load_state()

    def test_atomic_write_json_is_idempotent(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            path = pathlib.Path(raw) / "state.json"
            self.assertTrue(sync.atomic_write_json(path, {"value": 1}))
            self.assertFalse(sync.atomic_write_json(path, {"value": 1}))
            self.assertTrue(sync.atomic_write_json(path, {"value": 2}))
            self.assertEqual(json.loads(path.read_text(encoding="utf-8")), {"value": 2})

    def test_syncthing_object_index_rejects_duplicates_and_malformed_rows(self) -> None:
        with self.assertRaisesRegex(identity_model.SyncError, "duplicate identifier"):
            sync.object_by_identifier([{"id": "a"}, {"id": "a"}], "id", label="folder")
        with self.assertRaisesRegex(identity_model.SyncError, "invalid object"):
            sync.object_by_identifier([{"missing": "id"}], "id", label="folder")

    def test_expected_subset_matches_device_sets_by_id(self) -> None:
        observed = {"devices": [{"deviceID": "A"}, {"deviceID": "B"}], "type": "receiveonly"}
        expected = {"devices": [{"deviceID": "A"}], "type": "receiveonly"}
        self.assertTrue(sync.expected_subset(observed, expected))
        self.assertFalse(sync.expected_subset(observed, {"type": "sendonly"}))

    def test_syncthing_api_key_prefers_dedicated_file_then_config_xml(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            with mock.patch.object(sync, "SYNCTHING_CONFIG_DIR", root):
                (root / "apikey").write_text("dedicated\n", encoding="utf-8")
                self.assertEqual(sync.syncthing_api_key(), "dedicated")
                (root / "apikey").unlink()
                (root / "config.xml").write_text(
                    "<configuration><apikey>xml-key</apikey></configuration>", encoding="utf-8"
                )
                self.assertEqual(sync.syncthing_api_key(), "xml-key")

    def test_root_reads_syncthing_key_files_only_as_the_syncthing_account(self) -> None:
        real_run = subprocess.run
        calls: list[dict[str, object]] = []

        def drop_privileges(command, **kwargs):
            calls.append({key: kwargs[key] for key in ("user", "group", "extra_groups", "env")})
            for key in ("user", "group", "extra_groups"):
                kwargs.pop(key)
            return real_run(command, **kwargs)

        account = SimpleNamespace(pw_uid=4321, pw_gid=4322)
        with tempfile.TemporaryDirectory() as raw:
            root = pathlib.Path(raw)
            (root / "config.xml").write_text("<apikey>xml-key</apikey>", encoding="utf-8")
            with (
                mock.patch.object(sync, "SYNCTHING_CONFIG_DIR", root),
                mock.patch.object(sync.os, "geteuid", return_value=0),
                mock.patch.object(sync.pwd, "getpwnam", return_value=account) as getpwnam,
                mock.patch.object(sync.subprocess, "run", side_effect=drop_privileges),
            ):
                self.assertEqual(sync.syncthing_api_key(), "xml-key")
            getpwnam.assert_called_with(sync.SYNCTHING_USER)
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertEqual(call, {"user": 4321, "group": 4322, "extra_groups": [], "env": {}})

    def test_source_never_reintroduces_copyparty_or_legacy_capability_authority(self) -> None:
        source = (ROOT / "services" / "nas_identity_sync.py").read_text(encoding="utf-8")
        model = (ROOT / "services" / "nas_identity_model.py").read_text(encoding="utf-8")
        self.assertNotIn("render_copyparty", source)
        self.assertNotIn("nas_allow_files", source + model)
        self.assertNotIn("nas_allow_syncthing", source + model)
        self.assertIn("Managed Services V2", source)
        self.assertIn("application_capability_allowed", model)

    def test_read_only_status_cli_does_not_wait_for_mutation_lock(self):
        with (
            mock.patch.object(sync.sys, "argv", ["nas-identity-sync", "status"]),
            mock.patch.object(sync, "authentik_token", return_value="runtime-token"),
            mock.patch.object(sync, "load_model", return_value=mock.sentinel.model),
            mock.patch.object(sync, "model_status", return_value={"ok": True}),
            mock.patch.object(sync, "acquire_lock", side_effect=AssertionError("read-only status locked")),
        ):
            self.assertEqual(sync.main(), 0)


if __name__ == "__main__":
    unittest.main()
