#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright 2027 Dehowy
# SPDX-License-Identifier: Apache-2.0
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""
Windows 多用户同时远程本地桌面全流程检测与执行模块（纯 Python 标准库）

参考流程：
  https://github.com/sMythicalBird/ZenlessZoneZero-Auto/wiki/Windows多用户同时远程本地桌面

设计原则：
  1. 执行方式优先级：优先用命令 / Win32 API / 注册表代替用户执行；
     无法通过命令完成的步骤（如缺失第三方二进制、交互式输入密码登录、
     启动目标程序等），再快捷打开对应页面或工具交给用户手动操作。
  2. 流程检测与幂等性：逐步检测 7 个环节状态，明确区分「已完成 / 未完成」，
     已完成的步骤不重复执行。
  3. 账户密码过期检测：基于 Win32 netapi32 (NetUserEnum / NetUserModalsGet)
     精确检测多开账户的密码永不过期标志、密码过期时间、已过期/剩余天数与
     下次登录须改密标志，并支持一键命令修复。
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import dataclasses
import datetime
import ipaddress
import os
import re
import socket
import subprocess
import sys
import tempfile
import webbrowser
from pathlib import Path
from typing import TYPE_CHECKING, Callable, Optional

if sys.platform == "win32":
    import winreg
else:
    winreg = None  # type: ignore

if TYPE_CHECKING:
    from rdp_wrapper_manager import EnvSnapshot

LogFn = Callable[[str], None]

# ============================================================================
# 常量与上游链接
# ============================================================================

WORKFLOW_WIKI_URL = (
    "https://github.com/sMythicalBird/ZenlessZoneZero-Auto/wiki/"
    "Windows%E5%A4%9A%E7%94%A8%E6%88%B7%E5%90%8C%E6%97%B6%E8%BF%9C%E7%A8%8B"
    "%E6%9C%AC%E5%9C%B0%E6%A1%8C%E9%9D%A2/552cc1b6bba7ba51f67e4bbda04447c63d2ce9fd"
)
RDPWRAP_RELEASES_URL = "https://github.com/stascorp/rdpwrap/releases"
RDPWRAP_INI_UPSTREAM_URL = "https://github.com/sebaxakerhtc/rdpwrap.ini/blob/master/rdpwrap.ini"
OFFSET_FINDER_UPSTREAM_URL = "https://github.com/llccd/RDPWrapOffsetFinder"
SIMPLEREMOTE_RELEASES_URL = "https://github.com/beckzhu/SimpleRemote/releases"

TERMINAL_SERVER_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"
TERMINAL_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"

SID_REMOTE_DESKTOP_USERS = "S-1-5-32-555"
SID_ADMINISTRATORS = "S-1-5-32-544"

DEFAULT_LOOPBACK_IP = "127.0.0.2"
DEFAULT_MAX_CONNECTIONS = 999999
DEFAULT_SIMPLEREMOTE_PATH = Path.home() / "Desktop" / "SimpleRemote.exe"

RDP_CHANNEL_MSTSC = "mstsc"
RDP_CHANNEL_SIMPLEREMOTE = "simpleremote"
VALID_RDP_CHANNELS = (RDP_CHANNEL_MSTSC, RDP_CHANNEL_SIMPLEREMOTE)

# Win32 NetAPI flags
FILTER_NORMAL_ACCOUNT = 0x0002
MAX_PREFERRED_LENGTH = 0xFFFFFFFF
TIMEQ_FOREVER = 0xFFFFFFFF

UF_ACCOUNTDISABLE = 0x0002
UF_PASSWD_NOTREQD = 0x0020
UF_PASSWD_CANT_CHANGE = 0x0040
UF_DONT_EXPIRE_PASSWD = 0x10000
UF_PASSWORD_EXPIRED = 0x800000

BUILTIN_ACCOUNT_NAMES = {
    "administrator",
    "guest",
    "defaultaccount",
    "wdagutilityaccount",
}
SANDBOX_PREFIXES = ("codexsandbox", "wdag")

INVALID_USERNAME_CHARS_RE = re.compile(r'["/\\\[\]:;|=,+*?<>@]')

WTS_STATE_NAMES = {
    0: "Active",
    1: "Connected",
    2: "ConnectQuery",
    3: "Shadow",
    4: "Disconnected",
    5: "Idle",
    6: "Listen",
    7: "Reset",
    8: "Down",
    9: "Init",
}


# ============================================================================
# 数据模型
# ============================================================================

@dataclasses.dataclass
class LocalAccountInfo:
    name: str
    enabled: bool
    is_builtin: bool
    is_sandbox: bool
    is_current_user: bool
    in_rdp_group: bool
    in_admin_group: bool
    password_never_expires: bool
    password_expired_flag: bool
    must_change_at_next_logon: bool
    password_not_required: bool
    password_age_seconds: int
    max_password_age_seconds: int
    password_last_set: Optional[datetime.datetime]
    password_expires_at: Optional[datetime.datetime]
    days_until_expiry: Optional[float]
    expiry_state: str  # never_expires / policy_unlimited / expired / must_change / will_expire
    expiry_summary: str
    password_ok: bool


@dataclasses.dataclass
class GroupPolicyStatus:
    system_rdp_enabled: bool
    policy_allow_rdp: Optional[int]          # 期望 0 (已启用允许连接)
    policy_max_connections: Optional[int]    # 期望 >= 2 (默认 999999)
    policy_single_session: Optional[int]     # 1=已启用(按教程推荐), 0=已禁用(同账号多会话)
    gpedit_available: bool
    all_configured: bool
    missing_items: list[str]
    details: list[str]


@dataclasses.dataclass
class RdpSessionInfo:
    session_id: int
    station_name: str
    state: int
    state_name: str
    username: str


@dataclasses.dataclass
class WorkflowStepStatus:
    step_id: str
    order: int
    title: str
    completed: bool
    status_label: str
    execution_mode: str  # command / command_or_page / manual_page
    summary: str
    details: list[str]
    can_auto_fix: bool
    auto_action_label: str
    manual_action_label: str


@dataclasses.dataclass
class WorkflowSnapshot:
    current_user: str
    target_account: Optional[str]
    accounts: list[LocalAccountInfo]
    rdp_group_name: str
    admin_group_name: str
    max_password_age_days: Optional[int]
    group_policy: GroupPolicyStatus
    sessions: list[RdpSessionInfo]
    loopback_target: str
    env: "EnvSnapshot"
    steps: list[WorkflowStepStatus]
    rdp_channel: str = RDP_CHANNEL_MSTSC
    simpleremote_path: Path = dataclasses.field(default_factory=lambda: DEFAULT_SIMPLEREMOTE_PATH)


# ============================================================================
# 纯逻辑评估函数（便于跨平台单元测试）
# ============================================================================

def evaluate_password_expiry(
    password_never_expires: bool,
    password_expired_flag: bool,
    must_change_at_next_logon: bool,
    password_age_seconds: int,
    max_password_age_seconds: int,
    now: Optional[datetime.datetime] = None,
) -> tuple[
    str,
    bool,
    str,
    Optional[datetime.datetime],
    Optional[datetime.datetime],
    Optional[float],
]:
    """
    根据 Win32 USER_INFO_3 与 USER_MODALS_INFO_0 数据计算账户密码过期状态。

    返回:
      (expiry_state, password_ok, summary, password_last_set, password_expires_at, days_until_expiry)
    """
    ref_now = now or datetime.datetime.now()
    last_set: Optional[datetime.datetime] = None
    if password_age_seconds > 0:
        last_set = ref_now - datetime.timedelta(seconds=password_age_seconds)

    # 1. 已开启「密码永不过期」
    if password_never_expires:
        if must_change_at_next_logon or password_expired_flag:
            return (
                "must_change",
                False,
                "虽已设永不过期，但标记了「下次登录须更改密码/已过期」，将导致 RDP 登录失败",
                last_set,
                None,
                None,
            )
        return (
            "never_expires",
            True,
            "已开启「密码永不过期」，无过期风险",
            last_set,
            None,
            None,
        )

    # 2. 系统密码策略本身不限期限
    if max_password_age_seconds == TIMEQ_FOREVER or max_password_age_seconds <= 0:
        if must_change_at_next_logon or password_expired_flag:
            return (
                "must_change",
                False,
                "系统密码策略无期限，但账户已被标记「下次登录须更改密码/已过期」",
                last_set,
                None,
                None,
            )
        return (
            "policy_unlimited",
            True,
            "系统最大密码期限为永不过期（建议同时勾选账户「密码永不过期」）",
            last_set,
            None,
            None,
        )

    # 3. 系统有明确最大密码期限（常见为 42 天），且账户未设永不过期
    remaining_sec = max_password_age_seconds - password_age_seconds
    expires_at = ref_now + datetime.timedelta(seconds=remaining_sec)
    days_left = remaining_sec / 86400.0
    exp_date_str = expires_at.strftime("%Y-%m-%d %H:%M")

    if remaining_sec <= 0 or password_expired_flag or must_change_at_next_logon:
        overdue_days = max(0.0, -days_left)
        if remaining_sec <= 0:
            summary = (
                f"密码已过期！过期时间 {exp_date_str}（已超时 {overdue_days:.1f} 天），"
                "会导致远程桌面登录失败，建议立即设为永不过期"
            )
        else:
            summary = (
                f"账户已被标记密码过期/须改密（预计到期 {exp_date_str}），"
                "会导致远程桌面登录失败，建议立即修复"
            )
        return ("expired", False, summary, last_set, expires_at, days_left)

    max_days = max_password_age_seconds // 86400
    urgency = "即将过期！" if days_left <= 7 else "存在过期风险："
    summary = (
        f"{urgency}未设置密码永不过期（系统策略 {max_days} 天），"
        f"将于 {exp_date_str} 过期（剩余 {days_left:.1f} 天），建议设为永不过期"
    )
    return ("will_expire", False, summary, last_set, expires_at, days_left)


def evaluate_group_policy(
    system_rdp_enabled: bool,
    policy_allow_rdp: Optional[int],
    policy_max_connections: Optional[int],
    policy_single_session: Optional[int],
    gpedit_available: bool,
) -> GroupPolicyStatus:
    """判定本地组策略三项远程桌面连接配置是否完整就绪。"""
    missing: list[str] = []
    details: list[str] = []

    if policy_allow_rdp == 0:
        details.append("OK: 允许用户通过使用远程桌面服务进行远程连接 = 已启用 (fDenyTSConnections=0)")
    else:
        missing.append("允许用户通过使用远程桌面服务进行远程连接 (需设为已启用 / fDenyTSConnections=0)")
        details.append(f"未完成: fDenyTSConnections 当前={policy_allow_rdp!r}（期望 0）")

    if policy_max_connections is not None and policy_max_connections >= 2:
        details.append(f"OK: 限制连接的数量 = 已启用 (MaxInstanceCount={policy_max_connections})")
    else:
        missing.append("限制连接的数量 (需设为已启用且 >= 2，如 999999)")
        details.append(f"未完成: MaxInstanceCount 当前={policy_max_connections!r}（期望 >= 2）")

    if policy_single_session == 1:
        details.append("OK: 将远程桌面服务用户限制到单独的远程桌面服务会话 = 已启用 (fSingleSessionPerUser=1，按教程推荐)")
    elif policy_single_session == 0:
        details.append("OK: 将远程桌面服务用户限制到单独的远程桌面服务会话 = 已禁用 (fSingleSessionPerUser=0，允许同账号多会话)")
    else:
        missing.append("将远程桌面服务用户限制到单独的远程桌面服务会话 (未配置，教程推荐设为已启用=1)")
        details.append(f"未完成: fSingleSessionPerUser 当前={policy_single_session!r}（未配置）")

    if not system_rdp_enabled:
        details.append("提示: 系统设置中的远程桌面开关 (Control\\Terminal Server\\fDenyTSConnections) 当前未开启")

    return GroupPolicyStatus(
        system_rdp_enabled=system_rdp_enabled,
        policy_allow_rdp=policy_allow_rdp,
        policy_max_connections=policy_max_connections,
        policy_single_session=policy_single_session,
        gpedit_available=gpedit_available,
        all_configured=(len(missing) == 0),
        missing_items=missing,
        details=details,
    )


def validate_loopback_address(addr: str) -> tuple[bool, str]:
    """
    校验本地回环连接地址：
      - 必须是 127.0.0.2 ~ 127.255.255.254（或带端口号如 127.0.0.2:3389）
      - 明确禁止 127.0.0.1（Windows mstsc 连接 127.0.0.1 会拒绝连接自身）
    """
    raw = (addr or "").strip()
    if not raw:
        return False, "回环地址不能为空，建议使用 127.0.0.2"
    host = raw
    if ":" in raw:
        host, port_s = raw.rsplit(":", 1)
        if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
            return False, f"端口号无效: {port_s!r}"
    try:
        ip = ipaddress.IPv4Address(host)
    except ValueError:
        return False, f"不是有效的 IPv4 地址: {host!r}（建议使用 127.0.0.2）"
    if not ip.is_loopback:
        return False, f"{host} 不是本地回环地址（127.x.y.z），连接本地桌面请使用 127.0.0.2 等回环地址"
    if str(ip) == "127.0.0.1":
        return False, "不能使用 127.0.0.1（mstsc 会报错拒绝连接同一控制台会话），请改用 127.0.0.2"
    if str(ip) in ("127.0.0.0", "127.255.255.255"):
        return False, f"{host} 为保留网络/广播地址，请改用 127.0.0.2"
    return True, f"回环地址有效: {raw}"


def validate_new_username(username: str) -> tuple[bool, str]:
    name = (username or "").strip()
    if not name:
        return False, "用户名不能为空"
    if len(name) > 20:
        return False, "Windows 本地用户名长度不能超过 20 个字符"
    if name.endswith("."):
        return False, "用户名不能以英文句点 '.' 结尾"
    if INVALID_USERNAME_CHARS_RE.search(name):
        return False, '用户名包含 Windows 禁止字符（"/\\[]:;|=,+*?<>@）'
    if name.lower() in BUILTIN_ACCOUNT_NAMES:
        return False, f"不能使用系统保留内置用户名: {name}"
    return True, ""


def pick_default_target_account(accounts: list[LocalAccountInfo]) -> Optional[str]:
    """
    自动挑选最合适的多开目标账户：
      1. 优先：已启用、非内置、非当前用户、非沙箱，且已在 Remote Desktop Users 组中；
      2. 其次：已启用、非内置、非当前用户、非沙箱的本地账户；
      3. 再次：已启用、非内置、非当前用户的其他本地账户（排除沙箱优先）。
    """
    normal_candidates = [
        a
        for a in accounts
        if a.enabled and not a.is_builtin and not a.is_current_user and not a.is_sandbox
    ]
    in_rdp = [a for a in normal_candidates if a.in_rdp_group]
    if in_rdp:
        return in_rdp[0].name
    if normal_candidates:
        return normal_candidates[0].name
    return None


# ============================================================================
# Win32 原生探测实现（netapi32 / advapi32 / wtsapi32 / winreg）
# ============================================================================

class _USER_INFO_3(ctypes.Structure):
    _fields_ = [
        ("usri3_name", wt.LPWSTR),
        ("usri3_password", wt.LPWSTR),
        ("usri3_password_age", wt.DWORD),
        ("usri3_priv", wt.DWORD),
        ("usri3_home_dir", wt.LPWSTR),
        ("usri3_comment", wt.LPWSTR),
        ("usri3_flags", wt.DWORD),
        ("usri3_script_path", wt.LPWSTR),
        ("usri3_auth_flags", wt.DWORD),
        ("usri3_full_name", wt.LPWSTR),
        ("usri3_usr_comment", wt.LPWSTR),
        ("usri3_parms", wt.LPWSTR),
        ("usri3_workstations", wt.LPWSTR),
        ("usri3_last_logon", wt.DWORD),
        ("usri3_last_logoff", wt.DWORD),
        ("usri3_acct_expires", wt.DWORD),
        ("usri3_max_storage", wt.DWORD),
        ("usri3_units_per_week", wt.DWORD),
        ("usri3_logon_hours", ctypes.c_void_p),
        ("usri3_bad_pw_count", wt.DWORD),
        ("usri3_num_logons", wt.DWORD),
        ("usri3_logon_server", wt.LPWSTR),
        ("usri3_country_code", wt.DWORD),
        ("usri3_code_page", wt.DWORD),
        ("usri3_user_id", wt.DWORD),
        ("usri3_primary_group_id", wt.DWORD),
        ("usri3_profile", wt.LPWSTR),
        ("usri3_home_dir_drive", wt.LPWSTR),
        ("usri3_password_expired", wt.DWORD),
    ]


class _USER_INFO_1008(ctypes.Structure):
    _fields_ = [("usri1008_flags", wt.DWORD)]


class _USER_MODALS_INFO_0(ctypes.Structure):
    _fields_ = [
        ("usrmod0_min_passwd_len", wt.DWORD),
        ("usrmod0_max_passwd_age", wt.DWORD),
        ("usrmod0_min_passwd_age", wt.DWORD),
        ("usrmod0_force_logoff", wt.DWORD),
        ("usrmod0_password_hist_len", wt.DWORD),
    ]


class _LOCALGROUP_MEMBERS_INFO_1(ctypes.Structure):
    _fields_ = [
        ("lgrmi1_sid", ctypes.c_void_p),
        ("lgrmi1_sidusage", wt.DWORD),
        ("lgrmi1_name", wt.LPWSTR),
    ]


class _WTS_SESSION_INFOW(ctypes.Structure):
    _fields_ = [
        ("SessionId", wt.DWORD),
        ("pWinStationName", wt.LPWSTR),
        ("State", wt.DWORD),
    ]


def get_current_username() -> str:
    return os.environ.get("USERNAME") or os.environ.get("USER") or ""


def resolve_local_group_name_by_sid(sid_str: str, fallback: str) -> str:
    """根据 Well-known SID 解析本机语言对应的本地组名（如 S-1-5-32-555 -> Remote Desktop Users）。"""
    if sys.platform != "win32":
        return fallback
    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32.ConvertStringSidToSidW.argtypes = [wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        advapi32.ConvertStringSidToSidW.restype = wt.BOOL
        advapi32.LookupAccountSidW.argtypes = [
            wt.LPCWSTR,
            ctypes.c_void_p,
            wt.LPWSTR,
            ctypes.POINTER(wt.DWORD),
            wt.LPWSTR,
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(wt.DWORD),
        ]
        advapi32.LookupAccountSidW.restype = wt.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        p_sid = ctypes.c_void_p()
        if not advapi32.ConvertStringSidToSidW(sid_str, ctypes.byref(p_sid)):
            return fallback
        try:
            name_len = wt.DWORD(256)
            dom_len = wt.DWORD(256)
            name_buf = ctypes.create_unicode_buffer(256)
            dom_buf = ctypes.create_unicode_buffer(256)
            use = wt.DWORD(0)
            if advapi32.LookupAccountSidW(
                None, p_sid, name_buf, ctypes.byref(name_len), dom_buf, ctypes.byref(dom_len), ctypes.byref(use)
            ):
                return name_buf.value or fallback
        finally:
            kernel32.LocalFree(p_sid)
    except Exception:
        pass
    return fallback


def get_local_group_members(group_name: str) -> set[str]:
    """查询指定本地组的成员名集合（小写归一化比较时请注意保留原大小写）。"""
    if sys.platform != "win32" or not group_name:
        return set()
    try:
        netapi32 = ctypes.WinDLL("netapi32", use_last_error=True)
        netapi32.NetLocalGroupGetMembers.argtypes = [
            wt.LPCWSTR,
            wt.LPCWSTR,
            wt.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            wt.DWORD,
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(ctypes.c_size_t),
        ]
        netapi32.NetLocalGroupGetMembers.restype = wt.DWORD
        netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi32.NetApiBufferFree.restype = wt.DWORD

        p_buf = ctypes.c_void_p()
        entries_read = wt.DWORD(0)
        total_entries = wt.DWORD(0)
        resume = ctypes.c_size_t(0)
        rc = netapi32.NetLocalGroupGetMembers(
            None,
            group_name,
            1,
            ctypes.byref(p_buf),
            MAX_PREFERRED_LENGTH,
            ctypes.byref(entries_read),
            ctypes.byref(total_entries),
            ctypes.byref(resume),
        )
        members: set[str] = set()
        if rc == 0 and p_buf:
            try:
                arr = ctypes.cast(p_buf, ctypes.POINTER(_LOCALGROUP_MEMBERS_INFO_1))
                for i in range(entries_read.value):
                    name = arr[i].lgrmi1_name
                    if name:
                        members.add(name.lower())
            finally:
                netapi32.NetApiBufferFree(p_buf)
        return members
    except Exception:
        return set()


def get_max_password_age_seconds() -> int:
    """读取本地计算机账户策略中的最大密码期限（秒）；0xFFFFFFFF 表示永不过期。"""
    if sys.platform != "win32":
        return TIMEQ_FOREVER
    try:
        netapi32 = ctypes.WinDLL("netapi32", use_last_error=True)
        netapi32.NetUserModalsGet.argtypes = [wt.LPCWSTR, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
        netapi32.NetUserModalsGet.restype = wt.DWORD
        netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi32.NetApiBufferFree.restype = wt.DWORD

        p_mod = ctypes.c_void_p()
        rc = netapi32.NetUserModalsGet(None, 0, ctypes.byref(p_mod))
        if rc == 0 and p_mod:
            try:
                mod = ctypes.cast(p_mod, ctypes.POINTER(_USER_MODALS_INFO_0)).contents
                return int(mod.usrmod0_max_passwd_age)
            finally:
                netapi32.NetApiBufferFree(p_mod)
    except Exception:
        pass
    return TIMEQ_FOREVER


def list_local_accounts() -> tuple[list[LocalAccountInfo], str, str, int]:
    """
    枚举本机全部本地用户账号及其 RDP 组成员关系、密码过期详情。
    返回: (accounts, rdp_group_name, admin_group_name, max_password_age_seconds)
    """
    rdp_group_name = resolve_local_group_name_by_sid(SID_REMOTE_DESKTOP_USERS, "Remote Desktop Users")
    admin_group_name = resolve_local_group_name_by_sid(SID_ADMINISTRATORS, "Administrators")
    max_age_sec = get_max_password_age_seconds()

    if sys.platform != "win32":
        return [], rdp_group_name, admin_group_name, max_age_sec

    rdp_members = get_local_group_members(rdp_group_name)
    admin_members = get_local_group_members(admin_group_name)
    current_user_low = get_current_username().lower()

    accounts: list[LocalAccountInfo] = []
    try:
        netapi32 = ctypes.WinDLL("netapi32", use_last_error=True)
        netapi32.NetUserEnum.argtypes = [
            wt.LPCWSTR,
            wt.DWORD,
            wt.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            wt.DWORD,
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(wt.DWORD),
            ctypes.POINTER(wt.DWORD),
        ]
        netapi32.NetUserEnum.restype = wt.DWORD
        netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        netapi32.NetApiBufferFree.restype = wt.DWORD

        p_buf = ctypes.c_void_p()
        entries_read = wt.DWORD(0)
        total_entries = wt.DWORD(0)
        resume = wt.DWORD(0)
        rc = netapi32.NetUserEnum(
            None,
            3,
            FILTER_NORMAL_ACCOUNT,
            ctypes.byref(p_buf),
            MAX_PREFERRED_LENGTH,
            ctypes.byref(entries_read),
            ctypes.byref(total_entries),
            ctypes.byref(resume),
        )
        now = datetime.datetime.now()
        if rc == 0 and p_buf:
            try:
                arr = ctypes.cast(p_buf, ctypes.POINTER(_USER_INFO_3))
                for i in range(entries_read.value):
                    u = arr[i]
                    name = u.usri3_name or ""
                    low = name.lower()
                    flags = int(u.usri3_flags)
                    enabled = not bool(flags & UF_ACCOUNTDISABLE)
                    never_exp = bool(flags & UF_DONT_EXPIRE_PASSWD)
                    exp_flag = bool(flags & UF_PASSWORD_EXPIRED)
                    must_chg = bool(u.usri3_password_expired != 0)
                    pw_not_req = bool(flags & UF_PASSWD_NOTREQD)
                    pw_age = int(u.usri3_password_age)

                    exp_state, pw_ok, exp_summary, last_set, exp_at, days_left = evaluate_password_expiry(
                        password_never_expires=never_exp,
                        password_expired_flag=exp_flag,
                        must_change_at_next_logon=must_chg,
                        password_age_seconds=pw_age,
                        max_password_age_seconds=max_age_sec,
                        now=now,
                    )
                    accounts.append(
                        LocalAccountInfo(
                            name=name,
                            enabled=enabled,
                            is_builtin=(low in BUILTIN_ACCOUNT_NAMES),
                            is_sandbox=any(low.startswith(p) for p in SANDBOX_PREFIXES),
                            is_current_user=(low == current_user_low),
                            in_rdp_group=(low in rdp_members),
                            in_admin_group=(low in admin_members),
                            password_never_expires=never_exp,
                            password_expired_flag=exp_flag,
                            must_change_at_next_logon=must_chg,
                            password_not_required=pw_not_req,
                            password_age_seconds=pw_age,
                            max_password_age_seconds=max_age_sec,
                            password_last_set=last_set,
                            password_expires_at=exp_at,
                            days_until_expiry=days_left,
                            expiry_state=exp_state,
                            expiry_summary=exp_summary,
                            password_ok=pw_ok,
                        )
                    )
            finally:
                netapi32.NetApiBufferFree(p_buf)
    except Exception:
        pass

    accounts.sort(
        key=lambda a: (
            not (a.enabled and not a.is_builtin and not a.is_current_user and not a.is_sandbox),
            not a.in_rdp_group,
            a.name.lower(),
        )
    )
    return accounts, rdp_group_name, admin_group_name, max_age_sec


def _read_reg_dword(subkey: str, value_name: str) -> Optional[int]:
    if winreg is None:
        return None
    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, access) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            return int(val)
    except OSError:
        return None


def _write_reg_dword(subkey: str, value_name: str, value: int) -> None:
    if winreg is None:
        raise RuntimeError("仅支持在 Windows 上修改注册表")
    access = winreg.KEY_SET_VALUE | winreg.KEY_CREATE_SUB_KEY | winreg.KEY_WOW64_64KEY
    with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, subkey, 0, access) as k:
        winreg.SetValueEx(k, value_name, 0, winreg.REG_DWORD, int(value))


def query_group_policy_status() -> GroupPolicyStatus:
    """读取系统远程桌面开关与本地组策略三项配置状态。"""
    sys_deny = _read_reg_dword(TERMINAL_SERVER_KEY, "fDenyTSConnections")
    pol_deny = _read_reg_dword(TERMINAL_POLICY_KEY, "fDenyTSConnections")
    pol_max = _read_reg_dword(TERMINAL_POLICY_KEY, "MaxInstanceCount")
    pol_single = _read_reg_dword(TERMINAL_POLICY_KEY, "fSingleSessionPerUser")

    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    gpedit_available = (sys_root / "System32" / "gpedit.msc").exists()

    return evaluate_group_policy(
        system_rdp_enabled=(sys_deny == 0),
        policy_allow_rdp=pol_deny,
        policy_max_connections=pol_max,
        policy_single_session=pol_single,
        gpedit_available=gpedit_available,
    )


def enumerate_rdp_sessions() -> list[RdpSessionInfo]:
    """通过 wtsapi32 枚举当前 Windows 会话，识别目标多开账户是否已建立 RDP 会话。"""
    if sys.platform != "win32":
        return []
    sessions: list[RdpSessionInfo] = []
    try:
        wtsapi32 = ctypes.WinDLL("wtsapi32", use_last_error=True)
        wtsapi32.WTSEnumerateSessionsW.argtypes = [
            wt.HANDLE,
            wt.DWORD,
            wt.DWORD,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wt.DWORD),
        ]
        wtsapi32.WTSEnumerateSessionsW.restype = wt.BOOL
        wtsapi32.WTSQuerySessionInformationW.argtypes = [
            wt.HANDLE,
            wt.DWORD,
            wt.DWORD,
            ctypes.POINTER(wt.LPWSTR),
            ctypes.POINTER(wt.DWORD),
        ]
        wtsapi32.WTSQuerySessionInformationW.restype = wt.BOOL
        wtsapi32.WTSFreeMemory.argtypes = [ctypes.c_void_p]

        p_sess = ctypes.c_void_p()
        count = wt.DWORD(0)
        if wtsapi32.WTSEnumerateSessionsW(None, 0, 1, ctypes.byref(p_sess), ctypes.byref(count)):
            try:
                arr = ctypes.cast(p_sess, ctypes.POINTER(_WTS_SESSION_INFOW))
                for i in range(count.value):
                    s = arr[i]
                    u_ptr = wt.LPWSTR()
                    u_bytes = wt.DWORD(0)
                    uname = ""
                    if wtsapi32.WTSQuerySessionInformationW(
                        None, s.SessionId, 5, ctypes.byref(u_ptr), ctypes.byref(u_bytes)
                    ):
                        uname = u_ptr.value or ""
                        wtsapi32.WTSFreeMemory(u_ptr)
                    sessions.append(
                        RdpSessionInfo(
                            session_id=int(s.SessionId),
                            station_name=s.pWinStationName or "",
                            state=int(s.State),
                            state_name=WTS_STATE_NAMES.get(int(s.State), str(s.State)),
                            username=uname,
                        )
                    )
            finally:
                wtsapi32.WTSFreeMemory(p_sess)
    except Exception:
        pass
    return sessions


def _find_account(accounts: list[LocalAccountInfo], name: Optional[str]) -> Optional[LocalAccountInfo]:
    if not name:
        return None
    low = name.strip().lower()
    for a in accounts:
        if a.name.lower() == low:
            return a
    return None


def _is_loopback_port_open(host: str, port: int = 3389, timeout: float = 0.35) -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        return s.connect_ex((host, port)) == 0
    except OSError:
        return False
    finally:
        s.close()


# ============================================================================
# 全流程 7 步状态汇总（明确区分「已完成 / 未完成」）
# ============================================================================

def build_workflow_steps(
    accounts: list[LocalAccountInfo],
    target_account: Optional[str],
    rdp_group_name: str,
    max_password_age_days: Optional[int],
    gp: GroupPolicyStatus,
    env: "EnvSnapshot",
    sessions: list[RdpSessionInfo],
    loopback_target: str = DEFAULT_LOOPBACK_IP,
    rdp_channel: str = RDP_CHANNEL_MSTSC,
    simpleremote_path: Path = DEFAULT_SIMPLEREMOTE_PATH,
) -> list[WorkflowStepStatus]:
    """根据各项实时探测数据生成 7 个有序环节的「已完成 / 未完成」状态。"""
    acct = _find_account(accounts, target_account)
    steps: list[WorkflowStepStatus] = []

    # ---- 步骤 1: 多开本地账户准备 ----
    if acct and acct.enabled and not acct.is_builtin:
        s1_done = True
        s1_label = "已完成"
        s1_summary = f"已选定已启用的多开账户：{acct.name}"
        s1_details = [
            f"账户名={acct.name}, 状态=已启用, 属于 {rdp_group_name}={'是' if acct.in_rdp_group else '否'}, "
            f"属于管理员组={'是' if acct.in_admin_group else '否'}"
        ]
        if acct.is_current_user:
            s1_details.append("注意：当前选定的是正在登录的主账户；多用户同时本地远程通常建议使用独立的新建账户。")
    else:
        s1_done = False
        s1_label = "未完成"
        if acct and not acct.enabled:
            s1_summary = f"账户 {acct.name} 当前处于禁用状态，需启用或新建多开账户"
        else:
            s1_summary = "尚未检测到可用的独立多开本地账户，建议通过命令创建新用户"
        s1_details = ["点击「命令新建用户」输入用户名与密码自动创建（或打开本地用户和组手动创建）。"]

    steps.append(
        WorkflowStepStatus(
            step_id="account",
            order=1,
            title="准备多开本地账户",
            completed=s1_done,
            status_label=s1_label,
            execution_mode="command_or_page",
            summary=s1_summary,
            details=s1_details,
            can_auto_fix=not s1_done,
            auto_action_label="已完成" if s1_done else "命令新建账户",
            manual_action_label="打开本地用户和组",
        )
    )

    # ---- 步骤 2: 多开账户密码过期检测 ----
    rdp_risk_accounts = [
        a for a in accounts if a.enabled and a.in_rdp_group and not a.password_ok
    ]
    if acct is None:
        s2_done = False
        s2_label = "未完成"
        s2_summary = "请先完成步骤 1 选定或创建多开账户后再检测密码过期时间"
        s2_details = [
            f"当前系统最大密码期限：{'永不过期' if max_password_age_days is None else f'{max_password_age_days} 天'}"
        ]
        s2_can_fix = False
    elif acct.password_ok:
        s2_done = True
        s2_label = "已完成"
        s2_summary = f"账户 {acct.name}：{acct.expiry_summary}"
        s2_details = [
            f"系统最大密码期限：{'永不过期' if max_password_age_days is None else f'{max_password_age_days} 天'}",
            f"密码上次修改：{acct.password_last_set.strftime('%Y-%m-%d %H:%M') if acct.password_last_set else '未知/未设置'}",
            f"密码永不过期标志：{'已开启' if acct.password_never_expires else '未开启'}",
        ]
        other_risks = [a for a in rdp_risk_accounts if a.name.lower() != acct.name.lower()]
        if other_risks:
            for ra in other_risks:
                s2_details.append(f"额外提醒：其他远程桌面账户 {ra.name} — {ra.expiry_summary}")
        s2_can_fix = False
    else:
        s2_done = False
        s2_label = "未完成（已过期）" if acct.expiry_state in ("expired", "must_change") else "未完成（会过期）"
        s2_summary = f"账户 {acct.name}：{acct.expiry_summary}"
        s2_details = [
            f"系统最大密码期限：{'永不过期' if max_password_age_days is None else f'{max_password_age_days} 天'}",
            f"密码上次修改：{acct.password_last_set.strftime('%Y-%m-%d %H:%M') if acct.password_last_set else '未知'}",
            f"密码过期时间：{acct.password_expires_at.strftime('%Y-%m-%d %H:%M') if acct.password_expires_at else '需立即改密'}",
            f"密码永不过期标志：{'已开启' if acct.password_never_expires else '未开启'} | 下次登录须改密：{'是' if acct.must_change_at_next_logon else '否'}",
        ]
        s2_can_fix = True

    steps.append(
        WorkflowStepStatus(
            step_id="password_expiry",
            order=2,
            title="多开账户密码过期检测",
            completed=s2_done,
            status_label=s2_label,
            execution_mode="command",
            summary=s2_summary,
            details=s2_details,
            can_auto_fix=s2_can_fix,
            auto_action_label="已完成" if s2_done else "命令设为永不过期",
            manual_action_label="打开用户/密码策略",
        )
    )

    # ---- 步骤 3: 开启系统远程桌面并授权远程桌面用户 ----
    s3_details: list[str] = []
    if gp.system_rdp_enabled:
        s3_details.append("OK: 系统设置「启用远程桌面」已开启 (fDenyTSConnections=0)")
    else:
        s3_details.append("未完成: 系统设置「启用远程桌面」当前处于关闭状态")

    if acct is None:
        s3_user_ok = False
        s3_details.append("未完成: 尚未选定多开目标账户")
    elif acct.in_rdp_group:
        s3_user_ok = True
        s3_details.append(f"OK: 账户 {acct.name} 已在「{rdp_group_name}」组中")
    else:
        s3_user_ok = False
        if acct.in_admin_group:
            s3_details.append(
                f"未完成: 账户 {acct.name} 虽在管理员组，但尚未加入「{rdp_group_name}」组（建议按流程加入）"
            )
        else:
            s3_details.append(f"未完成: 账户 {acct.name} 尚未加入「{rdp_group_name}」组，无法远程登录")

    s3_done = gp.system_rdp_enabled and s3_user_ok
    if s3_done:
        s3_summary = f"系统远程桌面已开启，且 {acct.name} 已加入「{rdp_group_name}」"  # type: ignore[union-attr]
    else:
        missing_parts = []
        if not gp.system_rdp_enabled:
            missing_parts.append("系统远程桌面未开启")
        if acct is None:
            missing_parts.append("未选定多开账户")
        elif not s3_user_ok:
            missing_parts.append(f"{acct.name} 未加入远程桌面用户组")
        s3_summary = "；".join(missing_parts)

    steps.append(
        WorkflowStepStatus(
            step_id="rdp_user_access",
            order=3,
            title="开启远程桌面并授权用户",
            completed=s3_done,
            status_label="已完成" if s3_done else "未完成",
            execution_mode="command",
            summary=s3_summary,
            details=s3_details,
            can_auto_fix=(not s3_done and (acct is not None or not gp.system_rdp_enabled)),
            auto_action_label="已完成" if s3_done else "命令开启并授权",
            manual_action_label="打开远程桌面设置",
        )
    )

    # ---- 步骤 4: 配置本地组策略（远程桌面连接三项策略） ----
    s4_done = gp.all_configured
    if s4_done:
        mode_note = "已启用(1)" if gp.policy_single_session == 1 else "已禁用(0)"
        s4_summary = (
            f"三项组策略均已配置：允许远程连接=已启用，最大连接数={gp.policy_max_connections}，"
            f"单用户单会话={mode_note}"
        )
    else:
        s4_summary = f"尚有 {len(gp.missing_items)} 项本地组策略未配置"

    steps.append(
        WorkflowStepStatus(
            step_id="group_policy",
            order=4,
            title="配置远程桌面本地组策略",
            completed=s4_done,
            status_label="已完成" if s4_done else "未完成",
            execution_mode="command",
            summary=s4_summary,
            details=gp.details,
            can_auto_fix=not s4_done,
            auto_action_label="已完成" if s4_done else "命令写入策略",
            manual_action_label="打开组策略编辑器",
        )
    )

    # ---- 步骤 5: 安装 RDP Wrapper 补丁 ----
    s5_done = env.service.installed_mode == "rdpwrap"
    has_installer = (env.rdpwrap_dir / "RDPWInst.exe").exists()
    if s5_done:
        s5_summary = f"RDP Wrapper 已安装（ServiceDll={env.service.service_dll}）"
        s5_details = [f"RDP Wrapper 目录: {env.rdpwrap_dir}"]
        s5_can_fix = False
        s5_mode = "command"
        s5_auto_lbl = "已完成"
    elif env.service.installed_mode == "third_party":
        s5_summary = f"冲突：ServiceDll 当前指向其他第三方 DLL ({env.service.service_dll})"
        s5_details = ["需先将 ServiceDll 恢复为原生 termsrv.dll 后再安装 RDP Wrapper。"]
        s5_can_fix = False
        s5_mode = "manual_page"
        s5_auto_lbl = "需先处理冲突"
    elif has_installer:
        s5_summary = "未安装 RDP Wrapper，已找到本机 RDPWInst.exe，可直接命令安装"
        s5_details = [f"将执行: \"{env.rdpwrap_dir / 'RDPWInst.exe'}\" -i"]
        s5_can_fix = True
        s5_mode = "command"
        s5_auto_lbl = "命令安装补丁"
    else:
        s5_summary = f"未安装且缺少 {env.rdpwrap_dir / 'RDPWInst.exe'}，需先下载解压 RDP Wrapper"
        s5_details = [
            f"请从 {RDPWRAP_RELEASES_URL} 下载并解压到 {env.rdpwrap_dir}，再点击检测/安装。"
        ]
        s5_can_fix = False
        s5_mode = "manual_page"
        s5_auto_lbl = "缺少安装程序"

    steps.append(
        WorkflowStepStatus(
            step_id="rdpwrap_install",
            order=5,
            title="安装 RDP Wrapper 补丁",
            completed=s5_done,
            status_label="已完成" if s5_done else "未完成",
            execution_mode=s5_mode,
            summary=s5_summary,
            details=s5_details,
            can_auto_fix=s5_can_fix,
            auto_action_label=s5_auto_lbl,
            manual_action_label="打开下载页/目录" if not has_installer else "打开 RDPConf/目录",
        )
    )

    # ---- 步骤 6: 校验并修补 rdpwrap.ini + 重启服务 ----
    ini_ok = bool(env.ini_check and env.ini_check.supported)
    svc_ok = env.service.state == "RUNNING" and env.service.port_3389_listening
    s6_done = s5_done and ini_ok and svc_ok
    has_offset_finder = any(
        (env.offset_finder_dir / fn).exists()
        for fn in ("RDPWrapOffsetFinder.exe", "RDPWrapOffsetFinder_nosymbol.exe")
    )
    if s6_done:
        ver = env.termsrv.fixed_version if env.termsrv else "未知"
        s6_summary = f"已就绪：rdpwrap.ini 支持 [{ver}]，TermService=RUNNING 且 3389 监听中"
        s6_details = list(env.ini_check.details) if env.ini_check else []
        s6_can_fix = False
        s6_mode = "command"
        s6_auto_lbl = "已完成"
    elif not ini_ok:
        ver = env.termsrv.fixed_version if env.termsrv else "未知"
        if has_offset_finder and (env.rdpwrap_dir / "rdpwrap.ini").exists():
            s6_summary = f"当前 termsrv.dll [{ver}] 不受支持，可用 OffsetFinder 自动修补并重启服务"
            s6_can_fix = True
            s6_mode = "command"
            s6_auto_lbl = "命令修补并重启"
        else:
            s6_summary = f"当前 [{ver}] 不受支持且缺少 OffsetFinder/rdpwrap.ini，请打开页面手动更新配置"
            s6_can_fix = False
            s6_mode = "manual_page"
            s6_auto_lbl = "缺少修补工具"
        s6_details = list(env.ini_check.details) if env.ini_check else [env.error or "无法读取 rdpwrap.ini"]
    else:
        s6_summary = (
            f"INI 已支持，但服务未就绪（TermService={env.service.state}, "
            f"3389监听={'是' if env.service.port_3389_listening else '否'}）"
        )
        s6_details = ["可通过命令执行 RDPWInst.exe -r 重启 TermService 服务。"]
        s6_can_fix = True
        s6_mode = "command"
        s6_auto_lbl = "命令重启服务"

    steps.append(
        WorkflowStepStatus(
            step_id="rdpwrap_ini",
            order=6,
            title="校验/修补 INI 与服务运行",
            completed=s6_done,
            status_label="已完成" if s6_done else "未完成",
            execution_mode=s6_mode,
            summary=s6_summary,
            details=s6_details,
            can_auto_fix=s6_can_fix,
            auto_action_label=s6_auto_lbl,
            manual_action_label="打开 INI/下载页",
        )
    )

    # ---- 步骤 7: 连接本地远程桌面（127.0.0.2，支持 mstsc / SimpleRemote 双渠道） ----
    valid_ip, ip_msg = validate_loopback_address(loopback_target)
    prereqs_done = all(st.completed for st in steps)
    channel = rdp_channel if rdp_channel in VALID_RDP_CHANNELS else RDP_CHANNEL_MSTSC
    sr_exists = simpleremote_path.exists() and simpleremote_path.is_file()
    channel_label = "SimpleRemote" if channel == RDP_CHANNEL_SIMPLEREMOTE else "Windows 远程桌面 (mstsc)"

    target_sessions = []
    if acct is not None:
        target_sessions = [
            s
            for s in sessions
            if s.username.lower() == acct.name.lower()
            and s.station_name.lower() != "console"
        ]
    active_target_sess = [s for s in target_sessions if s.state in (0, 1)]
    disconn_target_sess = [s for s in target_sessions if s.state == 4]

    if active_target_sess:
        s7_done = True
        s7_label = "已完成（已连接）"
        sess = active_target_sess[0]
        s7_summary = (
            f"检测到多开账户 {acct.name} 已处于活跃远程会话 "  # type: ignore[union-attr]
            f"(Session {sess.session_id}, {sess.station_name})"
        )
        s7_details = [
            f"当前选定连接渠道：{channel_label}",
            "提示：启动挂机/自动化脚本后，远程桌面窗口可以最小化，但请勿关闭/断开连接。",
        ]
        s7_can_auto = False
        s7_auto_lbl = "已连接"
        s7_manual_lbl = "打开 SimpleRemote" if channel == RDP_CHANNEL_SIMPLEREMOTE else "打开远程桌面客户端"
    else:
        s7_done = False
        s7_label = "待手动连接" if prereqs_done else "未完成"
        s7_details = [
            f"连接渠道：{channel_label} | 目标地址：{loopback_target}（{ip_msg}）",
            f"SimpleRemote 路径：{simpleremote_path}（{'已就绪' if sr_exists else '未找到，可一键下载依赖'}）",
            "说明：输入多开账户密码登录、以及在远程桌面中通过文件资源管理器启动目标游戏/脚本需用户手动操作。",
            "重要提醒：启动脚本后可最小化远程桌面窗口，但不要断开连接，否则脚本可能无法正常运行！",
        ]
        if channel == RDP_CHANNEL_SIMPLEREMOTE and not sr_exists:
            s7_summary = f"未找到 SimpleRemote ({simpleremote_path})，请先一键下载依赖或切换至 mstsc 渠道"
            s7_can_auto = False
            s7_auto_lbl = "缺少 SimpleRemote"
            s7_manual_lbl = "打开下载页"
        else:
            s7_can_auto = valid_ip
            s7_auto_lbl = (
                "用 SimpleRemote 启动"
                if channel == RDP_CHANNEL_SIMPLEREMOTE
                else f"用 mstsc 连接 {loopback_target}"
            )
            s7_manual_lbl = "打开 mstsc 客户端" if channel == RDP_CHANNEL_SIMPLEREMOTE else "打开 SimpleRemote"
            if disconn_target_sess:
                sess = disconn_target_sess[0]
                s7_summary = (
                    f"检测到 {acct.name} 的远程会话 (Session {sess.session_id}) 已断开，可通过 {channel_label} 重新连接 {loopback_target}"  # type: ignore[union-attr]
                )
            elif prereqs_done and valid_ip:
                s7_summary = f"前置 6 步已全部完成，可通过 {channel_label} 启动本地远程连接 {loopback_target}"
            elif not valid_ip:
                s7_summary = ip_msg
            else:
                s7_summary = f"请先完成前置步骤，再通过 {channel_label} 拉起本地远程连接（勿使用 127.0.0.1）"

    steps.append(
        WorkflowStepStatus(
            step_id="connect_local_rdp",
            order=7,
            title="连接本地远程桌面",
            completed=s7_done,
            status_label=s7_label,
            execution_mode="manual_page",
            summary=s7_summary,
            details=s7_details,
            can_auto_fix=s7_can_auto,
            auto_action_label=s7_auto_lbl,
            manual_action_label=s7_manual_lbl,
        )
    )

    return steps


def collect_workflow_snapshot(
    env: "EnvSnapshot",
    target_account: Optional[str] = None,
    loopback_target: str = DEFAULT_LOOPBACK_IP,
    rdp_channel: str = RDP_CHANNEL_MSTSC,
    simpleremote_path: Path = DEFAULT_SIMPLEREMOTE_PATH,
) -> WorkflowSnapshot:
    accounts, rdp_group_name, admin_group_name, max_age_sec = list_local_accounts()
    chosen_account = target_account.strip() if target_account and target_account.strip() else None
    if chosen_account is None or _find_account(accounts, chosen_account) is None:
        chosen_account = pick_default_target_account(accounts)

    max_days: Optional[int] = None
    if max_age_sec != TIMEQ_FOREVER and max_age_sec > 0:
        max_days = max_age_sec // 86400

    gp = query_group_policy_status()
    sessions = enumerate_rdp_sessions()
    channel = rdp_channel if rdp_channel in VALID_RDP_CHANNELS else RDP_CHANNEL_MSTSC
    steps = build_workflow_steps(
        accounts=accounts,
        target_account=chosen_account,
        rdp_group_name=rdp_group_name,
        max_password_age_days=max_days,
        gp=gp,
        env=env,
        sessions=sessions,
        loopback_target=loopback_target,
        rdp_channel=channel,
        simpleremote_path=simpleremote_path,
    )
    return WorkflowSnapshot(
        current_user=get_current_username(),
        target_account=chosen_account,
        accounts=accounts,
        rdp_group_name=rdp_group_name,
        admin_group_name=admin_group_name,
        max_password_age_days=max_days,
        group_policy=gp,
        sessions=sessions,
        loopback_target=loopback_target,
        env=env,
        steps=steps,
        rdp_channel=channel,
        simpleremote_path=simpleremote_path,
    )


# ============================================================================
# 命令执行函数（优先级 1：优先用命令 / API / 注册表代替用户操作）
# ============================================================================

def _run_cmd(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="mbcs",
        errors="replace",
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def _net_user_set_password_never_expires_api(username: str) -> tuple[bool, int]:
    """使用 Win32 NetUserGetInfo + NetUserSetInfo(Level 1008) 原子开启 UF_DONT_EXPIRE_PASSWD 并清除过期标志。"""
    if sys.platform != "win32":
        return False, -1
    netapi32 = ctypes.WinDLL("netapi32", use_last_error=True)
    netapi32.NetUserGetInfo.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    netapi32.NetUserGetInfo.restype = wt.DWORD
    netapi32.NetUserSetInfo.argtypes = [
        wt.LPCWSTR,
        wt.LPCWSTR,
        wt.DWORD,
        ctypes.c_void_p,
        ctypes.POINTER(wt.DWORD),
    ]
    netapi32.NetUserSetInfo.restype = wt.DWORD
    netapi32.NetApiBufferFree.argtypes = [ctypes.c_void_p]

    p_buf = ctypes.c_void_p()
    rc = netapi32.NetUserGetInfo(None, username, 3, ctypes.byref(p_buf))
    if rc != 0 or not p_buf:
        return False, int(rc)
    try:
        u = ctypes.cast(p_buf, ctypes.POINTER(_USER_INFO_3)).contents
        new_flags = (int(u.usri3_flags) | UF_DONT_EXPIRE_PASSWD) & ~UF_PASSWORD_EXPIRED
    finally:
        netapi32.NetApiBufferFree(p_buf)

    info = _USER_INFO_1008(usri1008_flags=new_flags)
    parm_err = wt.DWORD(0)
    rc2 = netapi32.NetUserSetInfo(None, username, 1008, ctypes.byref(info), ctypes.byref(parm_err))
    return rc2 == 0, int(rc2)


def fix_account_password_never_expires(username: str, log: LogFn) -> LocalAccountInfo:
    """
    步骤 2 命令执行：为指定本地账户设置「密码永不过期」并清除已过期/须改密状态。
    """
    accounts, _, _, _ = list_local_accounts()
    acct = _find_account(accounts, username)
    if acct is None:
        raise ValueError(f"未找到本地账户: {username}")
    if acct.password_ok and acct.password_never_expires:
        log(f"[密码过期] 账户 {acct.name} 已设置密码永不过期且状态正常，跳过重复执行。")
        return acct

    log(f"[密码过期] 正在为账户 {acct.name} 开启「密码永不过期」并清除过期标记...")
    ok_api, rc_api = _net_user_set_password_never_expires_api(acct.name)
    if ok_api:
        log(f"[密码过期] NetUserSetInfo(1008) 设置 UF_DONT_EXPIRE_PASSWD 成功。")
    else:
        log(f"[密码过期] NetUserSetInfo 返回 {rc_api}，改用 PowerShell Set-LocalUser...")
        ps_safe = acct.name.replace("'", "''")
        proc = _run_cmd(
            [
                "powershell.exe",
                "-NoProfile",
                "-Command",
                f"Set-LocalUser -Name '{ps_safe}' -PasswordNeverExpires $true",
            ],
            timeout=30,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"设置密码永不过期失败 (rc={proc.returncode}): {err}")

    # 同步清除可能残留的“下次登录必须更改密码”标志
    proc_chg = _run_cmd(["net.exe", "user", acct.name, "/logonpasswordchg:no"], timeout=20)
    if proc_chg.returncode == 0:
        log(f"[密码过期] 已确认清除 {acct.name} 的「下次登录须更改密码」标志。")

    # 复检
    accounts_after, _, _, _ = list_local_accounts()
    acct_after = _find_account(accounts_after, acct.name)
    if acct_after is None:
        raise RuntimeError(f"修复后未能重新读取账户 {acct.name}")
    log(f"[密码过期] 复检结果: {acct_after.expiry_summary}")
    if not acct_after.password_ok:
        raise RuntimeError(
            f"已设置密码永不过期，但账户 {acct.name} 仍需修改密码（{acct_after.expiry_summary}）。\n"
            "请使用「重置密码」或打开「本地用户和组」为其重设密码。"
        )
    return acct_after


def create_local_rdp_account(
    username: str,
    password: str,
    add_to_rdp_group: bool,
    password_never_expires: bool,
    log: LogFn,
) -> LocalAccountInfo:
    """
    步骤 1 命令执行：通过 `net user /add` 创建多开本地账户，可选同时设为密码永不过期并加入远程桌面用户组。
    注意：日志中绝不打印明文密码。
    """
    ok, err_msg = validate_new_username(username)
    if not ok:
        raise ValueError(err_msg)
    if not password:
        raise ValueError("远程桌面登录默认禁止空密码，请为多开账户设置非空密码。")

    accounts, _, _, _ = list_local_accounts()
    existing = _find_account(accounts, username)
    if existing is not None:
        raise ValueError(f"本地账户 {existing.name} 已存在，请直接在下拉框选择该账户。")

    clean_name = username.strip()
    log(f"[新建账户] 执行命令: net.exe user \"{clean_name}\" ****** /add /active:yes")
    proc = _run_cmd(["net.exe", "user", clean_name, password, "/add", "/active:yes"], timeout=30)
    if proc.returncode != 0:
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        raise RuntimeError(f"创建本地账户失败（退出码={proc.returncode}）：{out}")
    log(f"[新建账户] 本地账户 {clean_name} 创建成功。")

    if password_never_expires:
        fix_account_password_never_expires(clean_name, log)

    if add_to_rdp_group:
        ensure_rdp_enabled_and_user_authorized(clean_name, log)

    accounts_after, _, _, _ = list_local_accounts()
    created = _find_account(accounts_after, clean_name)
    if created is None:
        raise RuntimeError(f"账户 {clean_name} 创建后未能查询到")
    return created


def reset_local_account_password(
    username: str,
    new_password: str,
    set_never_expires: bool,
    log: LogFn,
) -> LocalAccountInfo:
    """重置指定本地账户的密码（日志掩码隐藏密码），并可选设为密码永不过期。"""
    if not new_password:
        raise ValueError("远程桌面登录默认禁止空密码，新密码不能为空。")
    accounts, _, _, _ = list_local_accounts()
    acct = _find_account(accounts, username)
    if acct is None:
        raise ValueError(f"未找到本地账户: {username}")

    log(f"[重置密码] 执行命令: net.exe user \"{acct.name}\" ******")
    proc = _run_cmd(["net.exe", "user", acct.name, new_password], timeout=30)
    if proc.returncode != 0:
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        raise RuntimeError(f"重置密码失败（退出码={proc.returncode}）：{out}")
    log(f"[重置密码] 账户 {acct.name} 密码已重置。")

    if set_never_expires:
        return fix_account_password_never_expires(acct.name, log)

    accounts_after, _, _, _ = list_local_accounts()
    updated = _find_account(accounts_after, acct.name)
    if updated is None:
        raise RuntimeError(f"重置密码后未能读取账户 {acct.name}")
    return updated


def ensure_rdp_enabled_and_user_authorized(username: Optional[str], log: LogFn) -> None:
    """
    步骤 3 命令执行：
      1. 开启系统远程桌面开关 (fDenyTSConnections=0) 并启用远程桌面防火墙规则；
      2. 将目标账户加入 Remote Desktop Users (SID S-1-5-32-555)。
      已完成的子项自动跳过，不重复执行。
    """
    gp = query_group_policy_status()
    if gp.system_rdp_enabled:
        log("[远程桌面] 系统设置 fDenyTSConnections 已为 0（已开启），跳过。")
    else:
        log("[远程桌面] 写入注册表 HKLM\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\fDenyTSConnections = 0")
        _write_reg_dword(TERMINAL_SERVER_KEY, "fDenyTSConnections", 0)
        fw = _run_cmd(
            [
                "netsh.exe",
                "advfirewall",
                "firewall",
                "set",
                "rule",
                "group=@FirewallAPI.dll,-28752",
                "new",
                "enable=Yes",
            ],
            timeout=20,
        )
        if fw.returncode == 0:
            log("[远程桌面] 已放行 Windows 防火墙「远程桌面」规则组。")
        else:
            log(f"[远程桌面] 提示：放行防火墙规则返回 {fw.returncode}（若仅本机 127.0.0.2 回环连接通常不受影响）。")

    if not username:
        return

    accounts, rdp_group_name, _, _ = list_local_accounts()
    acct = _find_account(accounts, username)
    if acct is None:
        raise ValueError(f"未找到本地账户: {username}")

    if acct.in_rdp_group:
        log(f"[远程桌面用户] 账户 {acct.name} 已在「{rdp_group_name}」组中，跳过重复添加。")
        return

    log(f"[远程桌面用户] 执行命令: net.exe localgroup \"{rdp_group_name}\" \"{acct.name}\" /add")
    proc = _run_cmd(["net.exe", "localgroup", rdp_group_name, acct.name, "/add"], timeout=20)
    if proc.returncode != 0:
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        # 1378 = already a member
        if "1378" not in out:
            raise RuntimeError(f"添加账户至「{rdp_group_name}」失败（rc={proc.returncode}）：{out}")
    log(f"[远程桌面用户] 已将 {acct.name} 加入「{rdp_group_name}」。")


def configure_rdp_group_policy(
    max_connections: int = DEFAULT_MAX_CONNECTIONS,
    single_session_per_user: int = 1,
    force_single_session_value: bool = False,
    log: Optional[LogFn] = None,
) -> GroupPolicyStatus:
    """
    步骤 4 命令执行：配置远程桌面服务本地组策略注册表项（只写入未完成项，幂等不重复写）。
      - fDenyTSConnections = 0 (允许远程连接)
      - MaxInstanceCount = max_connections (限制连接数 >= 2，默认 999999)
      - fSingleSessionPerUser = 1 (按教程推荐：单用户单会话) 或 0 (同账号多会话)
    """
    _log = log or (lambda _m: None)
    if max_connections < 2:
        raise ValueError("最大连接数至少应为 2（推荐 999999）。")
    if single_session_per_user not in (0, 1):
        raise ValueError("fSingleSessionPerUser 仅支持 0 或 1。")

    before = query_group_policy_status()
    changed = False

    if before.policy_allow_rdp != 0:
        _log("[组策略] 写入 fDenyTSConnections = 0（允许用户通过使用远程桌面服务进行远程连接：已启用）")
        _write_reg_dword(TERMINAL_POLICY_KEY, "fDenyTSConnections", 0)
        changed = True
    else:
        _log("[组策略] 允许远程连接已配置 (fDenyTSConnections=0)，跳过。")

    if before.policy_max_connections is None or before.policy_max_connections < 2:
        _log(f"[组策略] 写入 MaxInstanceCount = {max_connections}（限制连接的数量：已启用）")
        _write_reg_dword(TERMINAL_POLICY_KEY, "MaxInstanceCount", max_connections)
        changed = True
    else:
        _log(f"[组策略] 最大连接数已配置 (MaxInstanceCount={before.policy_max_connections})，跳过。")

    need_single = (
        before.policy_single_session not in (0, 1)
        or (force_single_session_value and before.policy_single_session != single_session_per_user)
    )
    if need_single:
        mode_desc = "已启用（单用户单会话，按教程推荐）" if single_session_per_user == 1 else "已禁用（允许同用户多会话）"
        _log(f"[组策略] 写入 fSingleSessionPerUser = {single_session_per_user}（{mode_desc}）")
        _write_reg_dword(TERMINAL_POLICY_KEY, "fSingleSessionPerUser", single_session_per_user)
        changed = True
    else:
        _log(f"[组策略] 单用户单会话策略已配置 (fSingleSessionPerUser={before.policy_single_session})，跳过。")

    if changed:
        _log("[组策略] 刷新计算机策略 (gpupdate /target:computer /force)...")
        try:
            gp_proc = _run_cmd(["gpupdate.exe", "/target:computer", "/force"], timeout=25)
            _log(f"[组策略] gpupdate 退出码: {gp_proc.returncode}")
        except Exception as exc:
            _log(f"[组策略] 提示：gpupdate 未完成 ({exc})，但注册表策略已直接写入并生效。")
    else:
        _log("[组策略] 三项策略均已完成配置，无需重复写入。")

    return query_group_policy_status()


def launch_local_rdp_connection(
    loopback_target: str = DEFAULT_LOOPBACK_IP,
    username: Optional[str] = None,
    log: Optional[LogFn] = None,
) -> Path:
    """
    步骤 7 命令执行：生成预填回环地址与多开用户名的临时 .rdp 配置，并拉起 mstsc.exe 交由用户手动登录。
    """
    _log = log or (lambda _m: None)
    ok, msg = validate_loopback_address(loopback_target)
    if not ok:
        raise ValueError(msg)

    host = loopback_target.split(":", 1)[0]
    port = int(loopback_target.split(":", 1)[1]) if ":" in loopback_target else 3389
    if not _is_loopback_port_open(host, port):
        _log(f"[连接本地桌面] 警告：检测到 {host}:{port} 当前未监听，连接可能失败；仍将拉起 mstsc。")

    lines = [
        f"full address:s:{loopback_target.strip()}",
        "prompt for credentials:i:1",
        "screen mode id:i:1",
        "smart sizing:i:1",
    ]
    if username and username.strip():
        lines.append(f"username:s:.\\{username.strip()}")

    safe_user = re.sub(r"[^A-Za-z0-9_.-]+", "_", (username or "local").strip())
    rdp_file = Path(tempfile.gettempdir()) / f"rdpfix_{safe_user}_{host}.rdp"
    rdp_file.write_bytes(("\r\n".join(lines) + "\r\n").encode("utf-16"))

    _log(f"[连接本地桌面] 启动命令: mstsc.exe \"{rdp_file}\"（目标={loopback_target}, 用户={username or '手动输入'}）")
    _log("[连接本地桌面] 提示：请在弹出的远程桌面窗口中输入密码登录；启动脚本后可最小化窗口，切勿断开连接。")
    subprocess.Popen(["mstsc.exe", str(rdp_file)])
    return rdp_file


def launch_simpleremote(
    simpleremote_path: Path = DEFAULT_SIMPLEREMOTE_PATH,
    loopback_target: str = DEFAULT_LOOPBACK_IP,
    username: Optional[str] = None,
    log: Optional[LogFn] = None,
) -> Path:
    """
    步骤 7（SimpleRemote 渠道）：启动 SimpleRemote.exe，并在日志中给出本地回环连接参数指引。
    """
    _log = log or (lambda _m: None)
    ok, msg = validate_loopback_address(loopback_target)
    if not ok:
        raise ValueError(msg)

    exe_path = Path(simpleremote_path)
    if not exe_path.exists() or not exe_path.is_file():
        raise FileNotFoundError(
            f"未找到 SimpleRemote 程序: {exe_path}。\n"
            "可通过「依赖管理 → 一键下载依赖」自动获取，或手动检查路径配置。"
        )

    host = loopback_target.split(":", 1)[0]
    port = int(loopback_target.split(":", 1)[1]) if ":" in loopback_target else 3389
    if not _is_loopback_port_open(host, port):
        _log(f"[SimpleRemote] 警告：检测到 {host}:{port} 当前未监听，连接可能失败；仍将启动 SimpleRemote。")

    _log(f"[SimpleRemote] 启动程序: \"{exe_path}\"")
    _log(
        f"[SimpleRemote] 建议在 SimpleRemote 中连接：协议=RDP, 地址={host}, 端口={port}, "
        f"用户名=.\\{username.strip() if username and username.strip() else '<多开账户名>'}"
    )
    _log("[SimpleRemote] 提示：启动脚本后可最小化窗口，但请勿断开远程桌面连接。")
    subprocess.Popen([str(exe_path)], cwd=str(exe_path.parent))
    return exe_path


def launch_local_rdp_by_channel(
    channel: str = RDP_CHANNEL_MSTSC,
    loopback_target: str = DEFAULT_LOOPBACK_IP,
    username: Optional[str] = None,
    simpleremote_path: Path = DEFAULT_SIMPLEREMOTE_PATH,
    log: Optional[LogFn] = None,
) -> Path:
    """按指定连接渠道（mstsc / simpleremote）启动本地远程桌面连接。"""
    if channel == RDP_CHANNEL_SIMPLEREMOTE:
        return launch_simpleremote(
            simpleremote_path=simpleremote_path,
            loopback_target=loopback_target,
            username=username,
            log=log,
        )
    if channel == RDP_CHANNEL_MSTSC:
        return launch_local_rdp_connection(
            loopback_target=loopback_target,
            username=username,
            log=log,
        )
    raise ValueError(f"不支持的连接渠道: {channel!r}（仅支持 {VALID_RDP_CHANNELS}）")


# ============================================================================
# 快捷打开页面 / 工具（优先级 2：无法纯命令完成或需手动确认时的快捷入口）
# ============================================================================

def _open_url(url: str, log: LogFn) -> None:
    log(f"[打开页面] 在浏览器中打开: {url}")
    webbrowser.open(url)


def open_local_users_page(log: LogFn) -> None:
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    lusrmgr = sys_root / "System32" / "lusrmgr.msc"
    if lusrmgr.exists():
        log("[打开页面] 启动本地用户和组管理界面 (lusrmgr.msc)...")
        subprocess.Popen(["mmc.exe", str(lusrmgr)])
        return
    log("[打开页面] 当前系统无 lusrmgr.msc（如家庭版），改打开 Windows「其他用户」设置页...")
    os.startfile("ms-settings:otherusers")  # type: ignore[attr-defined]


def open_password_policy_or_users_page(log: LogFn) -> None:
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    lusrmgr = sys_root / "System32" / "lusrmgr.msc"
    secpol = sys_root / "System32" / "secpol.msc"
    if lusrmgr.exists():
        log("[打开页面] 打开本地用户和组 (lusrmgr.msc) — 右键多开账户 → 属性 → 勾选「密码永不过期」。")
        subprocess.Popen(["mmc.exe", str(lusrmgr)])
        return
    if secpol.exists():
        log("[打开页面] 打开本地安全策略 (secpol.msc) — 账户策略 → 密码策略。")
        subprocess.Popen(["mmc.exe", str(secpol)])
        return
    log("[打开页面] 打开用户账户管理 (netplwiz)...")
    subprocess.Popen(["netplwiz.exe"])


def open_remote_desktop_settings(log: LogFn) -> None:
    log("[打开页面] 打开 Windows 设置 → 系统 → 远程桌面 (ms-settings:remotedesktop)...")
    try:
        os.startfile("ms-settings:remotedesktop")  # type: ignore[attr-defined]
    except OSError:
        subprocess.Popen(["SystemPropertiesRemote.exe"])


def open_group_policy_editor(log: LogFn) -> None:
    sys_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    gpedit = sys_root / "System32" / "gpedit.msc"
    path_hint = "计算机配置 → 管理模板 → Windows组件 → 远程桌面服务 → 远程桌面会话主机 → 连接"
    if gpedit.exists():
        log(f"[打开页面] 启动本地组策略编辑器 (gpedit.msc)。导航路径：{path_hint}")
        subprocess.Popen(["mmc.exe", str(gpedit)])
    else:
        log(
            "[打开页面] 当前系统未安装 gpedit.msc（通常为 Windows 家庭版）。"
            "本工具已支持通过命令直接写入注册表策略使其生效。"
        )
        open_remote_desktop_settings(log)


def open_rdpwrap_manual_page(rdpwrap_dir: Path, log: LogFn) -> None:
    rdpconf = rdpwrap_dir / "RDPConf.exe"
    if rdpconf.exists():
        log(f"[打开页面] 启动 {rdpconf} 查看 RDP Wrapper 状态...")
        subprocess.Popen([str(rdpconf)], cwd=str(rdpwrap_dir))
    elif rdpwrap_dir.exists():
        log(f"[打开页面] 打开 RDP Wrapper 目录: {rdpwrap_dir}")
        os.startfile(str(rdpwrap_dir))  # type: ignore[attr-defined]
    else:
        _open_url(RDPWRAP_RELEASES_URL, log)


def open_ini_manual_page(rdpwrap_dir: Path, offset_finder_dir: Path, log: LogFn) -> None:
    ini_path = rdpwrap_dir / "rdpwrap.ini"
    has_of = any(
        (offset_finder_dir / fn).exists()
        for fn in ("RDPWrapOffsetFinder.exe", "RDPWrapOffsetFinder_nosymbol.exe")
    )
    if not has_of:
        _open_url(RDPWRAP_INI_UPSTREAM_URL, log)
        _open_url(OFFSET_FINDER_UPSTREAM_URL, log)
    if ini_path.exists():
        log(f"[打开页面] 用系统关联编辑器打开 {ini_path}")
        os.startfile(str(ini_path))  # type: ignore[attr-defined]
    elif rdpwrap_dir.exists():
        os.startfile(str(rdpwrap_dir))  # type: ignore[attr-defined]
    else:
        _open_url(RDPWRAP_RELEASES_URL, log)


def open_mstsc_client(log: LogFn) -> None:
    log("[打开页面] 打开 Windows 远程桌面连接 (mstsc.exe)。提示：请输入 127.0.0.2（勿用 127.0.0.1）。")
    subprocess.Popen(["mstsc.exe"])


def open_simpleremote_download_page(log: LogFn) -> None:
    _open_url(SIMPLEREMOTE_RELEASES_URL, log)


def open_step_manual_page(
    step_id: str,
    rdpwrap_dir: Path,
    offset_finder_dir: Path,
    log: LogFn,
    rdp_channel: str = RDP_CHANNEL_MSTSC,
    simpleremote_path: Path = DEFAULT_SIMPLEREMOTE_PATH,
) -> None:
    """按步骤 ID 快捷打开对应的系统设置页、MMC 管理单元、本地工具或上游下载页。"""
    if step_id == "account":
        open_local_users_page(log)
    elif step_id == "password_expiry":
        open_password_policy_or_users_page(log)
    elif step_id == "rdp_user_access":
        open_remote_desktop_settings(log)
    elif step_id == "group_policy":
        open_group_policy_editor(log)
    elif step_id == "rdpwrap_install":
        open_rdpwrap_manual_page(rdpwrap_dir, log)
    elif step_id == "rdpwrap_ini":
        open_ini_manual_page(rdpwrap_dir, offset_finder_dir, log)
    elif step_id == "connect_local_rdp":
        if rdp_channel == RDP_CHANNEL_SIMPLEREMOTE:
            if not (simpleremote_path.exists() and simpleremote_path.is_file()):
                open_simpleremote_download_page(log)
            else:
                open_mstsc_client(log)
        else:
            if simpleremote_path.exists() and simpleremote_path.is_file():
                launch_simpleremote(simpleremote_path=simpleremote_path, log=log)
            else:
                open_mstsc_client(log)
    else:
        _open_url(WORKFLOW_WIKI_URL, log)
