#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright 2027 Dehowy
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for RDPFix INI checks, password expiration detection, and workflow state machine."""

from __future__ import annotations

import datetime
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import multi_rdp_workflow as wf
import rdp_wrapper_manager as mgr


class TestIniParserAndPatch(unittest.TestCase):
    def test_ini_support_and_patch_codes_injection(self) -> None:
        sample_block = """[10.0.26100.10248]
SingleUserPatch.x64=1
SingleUserOffset.x64=AC92B
SingleUserCode.x64=mov_eax_1_nop_2
DefPolicyPatch.x64=1
DefPolicyOffset.x64=A9ACD
DefPolicyCode.x64=CDefPolicy_Query_r9d_rdi_jmp
LocalOnlyPatch.x64=1
LocalOnlyOffset.x64=9FDB1
LocalOnlyCode.x64=jmpshort
SLInitHook.x64=1
SLInitOffset.x64=C0AE8
SLInitFunc.x64=New_CSLQuery_Initialize

[10.0.26100.10248-SLInit]
bServerSku.x64=135354
bRemoteConnAllowed.x64=13536C
bFUSEnabled.x64=13537C
bAppServerAllowed.x64=135360
bMultimonAllowed.x64=135370
lMaxUserSessions.x64=135358
ulMaxDebugSessions.x64=135378
bInitialized.x64=135350
"""
        with tempfile.TemporaryDirectory() as td:
            ini = Path(td) / "rdpwrap.ini"
            ini.write_text("[Main]\r\nUpdated=2025-01-01\r\n\r\n[PatchCodes]\r\njmpshort=EB\r\n", encoding="utf-8")

            r1 = mgr.check_ini_support(ini, "10.0.26100.10248")
            self.assertFalse(r1.supported)

            orig = ini.read_text(encoding="utf-8")
            patched, added = mgr.ensure_patch_codes_in_ini(
                orig, ["mov_eax_1_nop_2", "CDefPolicy_Query_r9d_rdi_jmp", "jmpshort"]
            )
            self.assertEqual(set(added), {"mov_eax_1_nop_2", "CDefPolicy_Query_r9d_rdi_jmp"})

            body = patched.replace("\r\n", "\n").rstrip("\n")
            final = (body + "\n\n" + sample_block.strip() + "\n\n").replace("\n", "\r\n")
            ini.write_bytes(final.encode("utf-8"))

            r2 = mgr.check_ini_support(ini, "10.0.26100.10248")
            self.assertTrue(r2.supported, r2.details)
            self.assertTrue(ini.read_bytes().endswith(b"\r\n\r\n"))


class TestPasswordExpiryEvaluation(unittest.TestCase):
    def setUp(self) -> None:
        self.now = datetime.datetime(2027, 1, 1, 12, 0, 0)
        self.max_42_days = 42 * 86400

    def test_never_expires_clean(self) -> None:
        state, ok, summary, last_set, exp_at, days_left = wf.evaluate_password_expiry(
            password_never_expires=True,
            password_expired_flag=False,
            must_change_at_next_logon=False,
            password_age_seconds=100 * 86400,
            max_password_age_seconds=self.max_42_days,
            now=self.now,
        )
        self.assertEqual(state, "never_expires")
        self.assertTrue(ok)
        self.assertIsNone(exp_at)
        self.assertIsNone(days_left)
        self.assertIsNotNone(last_set)
        self.assertIn("永不过期", summary)

    def test_never_expires_but_must_change_flagged(self) -> None:
        state, ok, _summary, _, _, _ = wf.evaluate_password_expiry(
            password_never_expires=True,
            password_expired_flag=False,
            must_change_at_next_logon=True,
            password_age_seconds=0,
            max_password_age_seconds=self.max_42_days,
            now=self.now,
        )
        self.assertEqual(state, "must_change")
        self.assertFalse(ok)

    def test_expired_overdue_account(self) -> None:
        # 106 days old with 42-day max age -> overdue by 64 days
        state, ok, summary, _, exp_at, days_left = wf.evaluate_password_expiry(
            password_never_expires=False,
            password_expired_flag=True,
            must_change_at_next_logon=True,
            password_age_seconds=106 * 86400,
            max_password_age_seconds=self.max_42_days,
            now=self.now,
        )
        self.assertEqual(state, "expired")
        self.assertFalse(ok)
        self.assertIsNotNone(exp_at)
        self.assertAlmostEqual(days_left or 0.0, -64.0, places=2)
        self.assertIn("已过期", summary)

    def test_will_expire_future_account(self) -> None:
        state, ok, summary, _, exp_at, days_left = wf.evaluate_password_expiry(
            password_never_expires=False,
            password_expired_flag=False,
            must_change_at_next_logon=False,
            password_age_seconds=37 * 86400,
            max_password_age_seconds=self.max_42_days,
            now=self.now,
        )
        self.assertEqual(state, "will_expire")
        self.assertFalse(ok)
        self.assertIsNotNone(exp_at)
        self.assertAlmostEqual(days_left or 0.0, 5.0, places=2)
        self.assertIn("即将过期", summary)

    def test_system_policy_unlimited(self) -> None:
        state, ok, _summary, _, exp_at, _ = wf.evaluate_password_expiry(
            password_never_expires=False,
            password_expired_flag=False,
            must_change_at_next_logon=False,
            password_age_seconds=200 * 86400,
            max_password_age_seconds=wf.TIMEQ_FOREVER,
            now=self.now,
        )
        self.assertEqual(state, "policy_unlimited")
        self.assertTrue(ok)
        self.assertIsNone(exp_at)


class TestGroupPolicyAndValidation(unittest.TestCase):
    def test_group_policy_all_configured(self) -> None:
        gp = wf.evaluate_group_policy(
            system_rdp_enabled=True,
            policy_allow_rdp=0,
            policy_max_connections=999999,
            policy_single_session=1,
            gpedit_available=True,
        )
        self.assertTrue(gp.all_configured)
        self.assertEqual(gp.missing_items, [])

    def test_group_policy_missing_items(self) -> None:
        gp = wf.evaluate_group_policy(
            system_rdp_enabled=False,
            policy_allow_rdp=None,
            policy_max_connections=1,
            policy_single_session=None,
            gpedit_available=False,
        )
        self.assertFalse(gp.all_configured)
        self.assertEqual(len(gp.missing_items), 3)

    def test_loopback_validation(self) -> None:
        self.assertTrue(wf.validate_loopback_address("127.0.0.2")[0])
        self.assertTrue(wf.validate_loopback_address("127.0.0.5:3389")[0])
        self.assertFalse(wf.validate_loopback_address("127.0.0.1")[0])
        self.assertFalse(wf.validate_loopback_address("192.168.1.10")[0])
        self.assertFalse(wf.validate_loopback_address("127.0.0.0")[0])
        self.assertFalse(wf.validate_loopback_address("not-an-ip")[0])

    def test_username_validation(self) -> None:
        self.assertTrue(wf.validate_new_username("rdp_worker1")[0])
        self.assertFalse(wf.validate_new_username("")[0])
        self.assertFalse(wf.validate_new_username("Administrator")[0])
        self.assertFalse(wf.validate_new_username("bad/name")[0])
        self.assertFalse(wf.validate_new_username("a" * 21)[0])


class TestWorkflowStateMachineAndIdempotency(unittest.TestCase):
    def _make_sample_env(self, td: Path, installed: bool = True, ini_ok: bool = True) -> mgr.EnvSnapshot:
        ini = td / "rdpwrap.ini"
        ini.write_text("[Main]\r\n", encoding="utf-8")
        return mgr.EnvSnapshot(
            is_64bit_windows=True,
            is_admin=True,
            termsrv=mgr.TermsrvVersionInfo("10.0.26100.10248", "10.0.26100.10248", Path("termsrv.dll")),
            service=mgr.ServiceStatusInfo(
                state="RUNNING",
                pid=1234,
                service_dll=r"%ProgramFiles%\RDP Wrapper\rdpwrap.dll" if installed else r"%SystemRoot%\System32\termsrv.dll",
                installed_mode="rdpwrap" if installed else "native",
                port_3389_listening=True,
            ),
            ini_check=mgr.IniCheckResult(
                supported=ini_ok,
                version="10.0.26100.10248",
                ini_path=ini,
                summary="支持" if ini_ok else "不支持",
                details=[],
            ),
            rdpwrap_dir=td,
            offset_finder_dir=td,
        )

    def _make_account(
        self,
        name: str = "worker1",
        in_rdp: bool = True,
        password_ok: bool = True,
        expiry_state: str = "never_expires",
    ) -> wf.LocalAccountInfo:
        return wf.LocalAccountInfo(
            name=name,
            enabled=True,
            is_builtin=False,
            is_sandbox=False,
            is_current_user=False,
            in_rdp_group=in_rdp,
            in_admin_group=False,
            password_never_expires=password_ok,
            password_expired_flag=(expiry_state == "expired"),
            must_change_at_next_logon=(expiry_state in ("expired", "must_change")),
            password_not_required=False,
            password_age_seconds=50 * 86400,
            max_password_age_seconds=42 * 86400,
            password_last_set=datetime.datetime(2026, 11, 1),
            password_expires_at=None if password_ok else datetime.datetime(2026, 12, 13),
            days_until_expiry=None if password_ok else -19.0,
            expiry_state=expiry_state,
            expiry_summary="正常" if password_ok else "已过期",
            password_ok=password_ok,
        )

    def test_build_workflow_steps_distinguishes_completed_and_incomplete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = self._make_sample_env(Path(td), installed=True, ini_ok=True)
            acct = self._make_account(name="rdp_worker", in_rdp=True, password_ok=False, expiry_state="expired")
            gp = wf.evaluate_group_policy(True, 0, 999999, 1, True)
            steps = wf.build_workflow_steps(
                accounts=[acct],
                target_account="rdp_worker",
                rdp_group_name="Remote Desktop Users",
                max_password_age_days=42,
                gp=gp,
                env=env,
                sessions=[],
                loopback_target="127.0.0.2",
            )
            by_id = {s.step_id: s for s in steps}
            self.assertTrue(by_id["account"].completed)
            self.assertFalse(by_id["password_expiry"].completed)
            self.assertIn("已过期", by_id["password_expiry"].status_label)
            self.assertTrue(by_id["rdp_user_access"].completed)
            self.assertTrue(by_id["group_policy"].completed)
            self.assertTrue(by_id["rdpwrap_install"].completed)
            self.assertTrue(by_id["rdpwrap_ini"].completed)
            self.assertFalse(by_id["connect_local_rdp"].completed)

    def test_completed_steps_are_skipped_without_reexecution(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env = self._make_sample_env(Path(td), installed=True, ini_ok=True)
            acct = self._make_account(name="rdp_worker", in_rdp=True, password_ok=True)
            gp = wf.evaluate_group_policy(True, 0, 999999, 1, True)
            steps = wf.build_workflow_steps(
                accounts=[acct],
                target_account="rdp_worker",
                rdp_group_name="Remote Desktop Users",
                max_password_age_days=42,
                gp=gp,
                env=env,
                sessions=[],
                loopback_target="127.0.0.2",
            )
            fake_snap = wf.WorkflowSnapshot(
                current_user="mainuser",
                target_account="rdp_worker",
                accounts=[acct],
                rdp_group_name="Remote Desktop Users",
                admin_group_name="Administrators",
                max_password_age_days=42,
                group_policy=gp,
                sessions=[],
                loopback_target="127.0.0.2",
                env=env,
                steps=steps,
            )
            logs: list[str] = []
            with (
                mock.patch.object(mgr, "collect_snapshot", return_value=env),
                mock.patch.object(wf, "collect_workflow_snapshot", return_value=fake_snap),
                mock.patch.object(wf, "fix_account_password_never_expires") as m_pwd,
                mock.patch.object(wf, "ensure_rdp_enabled_and_user_authorized") as m_rdp,
                mock.patch.object(wf, "configure_rdp_group_policy") as m_gp,
                mock.patch.object(mgr, "run_install_rdp_wrapper") as m_inst,
                mock.patch.object(mgr, "apply_ini_patch_and_restart") as m_patch,
            ):
                mgr.run_incomplete_workflow_steps(
                    rdpwrap_dir=Path(td),
                    offset_finder_dir=Path(td),
                    termsrv_path=Path("termsrv.dll"),
                    target_account="rdp_worker",
                    loopback_target="127.0.0.2",
                    single_session_mode=1,
                    log=logs.append,
                    include_launch_rdp=False,
                    open_page_on_fallback=False,
                )
                m_pwd.assert_not_called()
                m_rdp.assert_not_called()
                m_gp.assert_not_called()
                m_inst.assert_not_called()
                m_patch.assert_not_called()
                self.assertEqual(sum(1 for ln in logs if "[跳过]" in ln), 6)


if __name__ == "__main__":
    unittest.main()
