#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright 2027 Dehowy
# SPDX-License-Identifier: Apache-2.0
"""Unit tests for RDPFix INI checks, password expiration detection, and workflow state machine."""

from __future__ import annotations

import datetime
import io
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

import dependency_manager as deps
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


class TestSimpleRemoteChannel(unittest.TestCase):
    def test_launch_simpleremote_executes_popen_with_exe_dir(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            sr_exe = Path(td) / "SimpleRemote.exe"
            sr_exe.write_bytes(b"MZ")
            logs: list[str] = []
            with (
                mock.patch.object(wf, "_is_loopback_port_open", return_value=True),
                mock.patch.object(wf.subprocess, "Popen") as m_popen,
            ):
                launched = wf.launch_local_rdp_by_channel(
                    channel=wf.RDP_CHANNEL_SIMPLEREMOTE,
                    loopback_target="127.0.0.2",
                    username="rdp_worker",
                    simpleremote_path=sr_exe,
                    log=logs.append,
                )
                self.assertEqual(launched, sr_exe)
                m_popen.assert_called_once_with([str(sr_exe)], cwd=str(sr_exe.parent))
                self.assertTrue(any("127.0.0.2" in ln for ln in logs))

    def test_launch_simpleremote_rejects_missing_exe_and_127_0_0_1(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "SimpleRemote.exe"
            with self.assertRaises(FileNotFoundError):
                wf.launch_simpleremote(simpleremote_path=missing, loopback_target="127.0.0.2")
            missing.write_bytes(b"MZ")
            with self.assertRaises(ValueError):
                wf.launch_simpleremote(simpleremote_path=missing, loopback_target="127.0.0.1")


class TestDependencyManager(unittest.TestCase):
    def test_validate_download_url_and_mirror(self) -> None:
        self.assertTrue(
            deps.validate_download_url("https://github.com/stascorp/rdpwrap/releases/download/v1.6.2/RDPWrap-v1.6.2.zip")[0]
        )
        self.assertFalse(
            deps.validate_download_url("http://github.com/stascorp/rdpwrap/releases/download/v1.6.2/RDPWrap-v1.6.2.zip")[0]
        )
        self.assertFalse(deps.validate_download_url("https://evil.example.com/a.zip")[0])

        mirrored = deps.apply_mirror_prefix(
            "https://github.com/stascorp/rdpwrap/releases/download/v1.6.2/RDPWrap-v1.6.2.zip",
            "https://mirror.example.org",
        )
        self.assertTrue(mirrored.startswith("https://mirror.example.org/https://github.com/"))
        self.assertTrue(deps.validate_download_url(mirrored, mirror_prefix="https://mirror.example.org")[0])

    def test_validate_and_normalize_ini_payload(self) -> None:
        self.assertFalse(deps.validate_ini_payload(b"<html>404 Not Found</html>")[0])
        valid_ini = ("[Main]\nUpdated=2027-01-01\n\n[PatchCodes]\nnop=90\n" + "; pad\n" * 100).encode("utf-8")
        self.assertTrue(deps.validate_ini_payload(valid_ini)[0])
        norm = deps.normalize_ini_bytes(b"\xef\xbb\xbf" + valid_ini)
        self.assertFalse(norm.startswith(b"\xef\xbb\xbf"))
        self.assertTrue(norm.endswith(b"\r\n\r\n"))

    def test_safe_extract_zip_strip_prefix_single_file_and_zipslip(self) -> None:
        # 1. OffsetFinder 64bit/ strip_prefix
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("32bit/RDPWrapOffsetFinder.exe", b"x86")
            zf.writestr("64bit/RDPWrapOffsetFinder.exe", b"x64")
            zf.writestr("64bit/Zydis.dll", b"zydis")
        with tempfile.TemporaryDirectory() as td:
            files = deps.safe_extract_zip(buf.getvalue(), Path(td), strip_prefix="64bit/")
            self.assertEqual(set(files), {"RDPWrapOffsetFinder.exe", "Zydis.dll"})
            self.assertEqual((Path(td) / "RDPWrapOffsetFinder.exe").read_bytes(), b"x64")

        # 2. SimpleRemote single_file_dest
        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, "w") as zf:
            zf.writestr("SimpleRemote.exe", b"SR_BIN")
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td) / "CustomSimpleRemote.exe"
            files2 = deps.safe_extract_zip(
                buf2.getvalue(), Path(td), only_filenames={"simpleremote.exe"}, single_file_dest=dest
            )
            self.assertEqual(files2, ["CustomSimpleRemote.exe"])
            self.assertEqual(dest.read_bytes(), b"SR_BIN")

        # 3. Zip-Slip rejection
        bad = io.BytesIO()
        with zipfile.ZipFile(bad, "w") as zf:
            zf.writestr("../escape.exe", b"bad")
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):
                deps.safe_extract_zip(bad.getvalue(), Path(td))

    def test_download_missing_dependencies_skips_ready_and_downloads_missing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rw_dir = Path(td) / "rdpwrap"
            of_dir = Path(td) / "offset"
            sr_exe = Path(td) / "SimpleRemote.exe"
            rw_dir.mkdir()
            (rw_dir / "RDPWInst.exe").write_bytes(b"READY")
            (rw_dir / "rdpwrap.ini").write_bytes(b"[Main]\r\n[PatchCodes]\r\n" + b"x" * 600)

            of_zip = io.BytesIO()
            with zipfile.ZipFile(of_zip, "w") as zf:
                zf.writestr("64bit/RDPWrapOffsetFinder.exe", b"OF64")
                zf.writestr("64bit/Zydis.dll", b"ZYDIS")

            sr_zip = io.BytesIO()
            with zipfile.ZipFile(sr_zip, "w") as zf:
                zf.writestr("SimpleRemote.exe", b"SR64")

            def fake_dl(candidates, _mirror, _timeout, _log):
                u = candidates[0]
                if "OffsetFinder" in u:
                    return of_zip.getvalue(), "a" * 64, u
                if "SimpleRemote" in u:
                    return sr_zip.getvalue(), "b" * 64, u
                raise AssertionError(f"Unexpected download for ready dep: {u}")

            with (
                mock.patch.object(deps, "resolve_candidate_urls", side_effect=lambda spec, **kw: list(spec.fallback_urls)),
                mock.patch.object(deps, "_download_from_candidates", side_effect=fake_dl),
            ):
                results = deps.download_missing_dependencies(
                    rdpwrap_dir=rw_dir,
                    offset_finder_dir=of_dir,
                    simpleremote_path=sr_exe,
                    include_optional=True,
                    force=False,
                )
            actions = {r.dep_id: r.action for r in results}
            self.assertEqual(actions["rdpwrap"], "skipped")
            self.assertEqual(actions["rdpwrap_ini"], "skipped")
            self.assertEqual(actions["offset_finder"], "downloaded")
            self.assertEqual(actions["simpleremote"], "downloaded")
            self.assertTrue((of_dir / "RDPWrapOffsetFinder.exe").exists())
            self.assertTrue(sr_exe.exists())


if __name__ == "__main__":
    unittest.main()
