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
RDP Wrapper 自动化安装、检测与修补工具（GUI + CLI 自检）

实现路径：路径 A（编排调用现有 RDPWInst.exe 与 RDPWrapOffsetFinder，仅用 Python 标准库）
参考依据：
  - stascorp/rdpwrap 源码 (RDPWrap.cpp, RDPWInst.dpr)
  - https://github.com/anhkgg/SuperRDP/issues/418

默认路径：
  - RDP Wrapper 目录: C:\\Program Files\\RDP Wrapper
  - OffsetFinder 目录: %USERPROFILE%\\Desktop\\RDPWrapOffsetFinder-1.0_64bit
  - 系统 termsrv.dll: C:\\Windows\\System32\\termsrv.dll
"""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes as wt
import dataclasses
import datetime
import os
import platform
import queue
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Callable, Optional

import dependency_manager as deps
import multi_rdp_workflow as wf

if sys.platform == "win32":
    import winreg
else:
    winreg = None  # type: ignore


# ============================================================================
# 默认路径与常量（严格保留用户指定路径与源码规范）
# ============================================================================

DEFAULT_RDPWRAP_DIR = Path(r"C:\Program Files\RDP Wrapper")
DEFAULT_OFFSET_FINDER_DIR = Path.home() / "Desktop" / "RDPWrapOffsetFinder-1.0_64bit"
DEFAULT_TERMSRV_PATH = Path(r"C:\Windows\System32\termsrv.dll")
DEFAULT_SIMPLEREMOTE_PATH = wf.DEFAULT_SIMPLEREMOTE_PATH
ISSUE_REFERENCE_URL = "https://github.com/anhkgg/SuperRDP/issues/418"

TERMSERVICE_PARAMS_KEY = r"SYSTEM\CurrentControlSet\Services\TermService\Parameters"

# 依据 RDPWrap.cpp New_CSLQuery_Initialize() 所需的 8 个 x64 SLInit 偏移字段
REQUIRED_SLINIT_KEYS_X64 = (
    "bInitialized.x64",
    "bServerSku.x64",
    "lMaxUserSessions.x64",
    "bAppServerAllowed.x64",
    "bRemoteConnAllowed.x64",
    "bMultimonAllowed.x64",
    "ulMaxDebugSessions.x64",
    "bFUSEnabled.x64",
)

# 依据 RDPWrap.cpp Hook() 的补丁三元组：(开关键, 偏移键, 补丁码键)
PATCH_TRIPLES_X64 = (
    ("LocalOnlyPatch.x64", "LocalOnlyOffset.x64", "LocalOnlyCode.x64"),
    ("SingleUserPatch.x64", "SingleUserOffset.x64", "SingleUserCode.x64"),
    ("DefPolicyPatch.x64", "DefPolicyOffset.x64", "DefPolicyCode.x64"),
)

# 常见标准 [PatchCodes] 兜底定义（与官方/sebaxakerhtc rdpwrap.ini 一致，防止旧 ini 缺定义）
KNOWN_PATCH_CODES = {
    "nop": "90",
    "Zero": "00",
    "nop_2": "9090",
    "nop_3": "909090",
    "nop_4": "90909090",
    "nop_7": "90909090909090",
    "nopjmp": "90E9",
    "jmpshort": "EB",
    "mov_eax_1_nop_1": "B80100000090",
    "mov_eax_1_nop_2": "B8010000009090",
    "pop_eax_add_esp_12_nop_2": "5883C40C9090",
    "CDefPolicy_Query_eax_esi": "B80001000089862003000090",
    "CDefPolicy_Query_edx_ecx": "BA000100008991200300005E90",
    "CDefPolicy_Query_eax_rdi": "B80001000089873806000090",
    "CDefPolicy_Query_eax_rdi_jmp": "B80001000089873806000090EB",
    "CDefPolicy_Query_r9d_rdi_jmp": "C7873806000000010000EB",
    "CDefPolicy_Query_eax_ecx": "B80001000089812403000090",
    "CDefPolicy_Query_eax_rcx": "B80001000089813806000090",
    "CDefPolicy_Query_eax_rcx_jmp": "B80001000089813806000090EB",
    "CDefPolicy_Query_edi_rcx": "BF0001000089B938060000909090",
}

HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
SECTION_RE = re.compile(r"^\s*\[([^\]]+)\]\s*$")


# ============================================================================
# 数据模型
# ============================================================================

@dataclasses.dataclass
class TermsrvVersionInfo:
    fixed_version: str      # VS_FIXEDFILEINFO 四段版本（RDPWrap.dll 实际匹配键）
    string_version: str     # StringFileInfo\FileVersion（供参考）
    file_path: Path


@dataclasses.dataclass
class IniCheckResult:
    supported: bool
    version: str
    ini_path: Path
    summary: str
    details: list[str]
    has_main_section: bool = False
    has_slinit_section: bool = False
    missing_patch_codes: list[str] = dataclasses.field(default_factory=list)
    missing_trailing_newline: bool = False


@dataclasses.dataclass
class ServiceStatusInfo:
    state: str              # RUNNING / STOPPED / START_PENDING / STOP_PENDING / UNKNOWN
    pid: int
    service_dll: str
    installed_mode: str     # rdpwrap / native / third_party / unknown
    port_3389_listening: bool


@dataclasses.dataclass
class EnvSnapshot:
    is_64bit_windows: bool
    is_admin: bool
    termsrv: Optional[TermsrvVersionInfo]
    service: ServiceStatusInfo
    ini_check: Optional[IniCheckResult]
    rdpwrap_dir: Path
    offset_finder_dir: Path
    error: str = ""


# ============================================================================
# Windows 系统与版本探测（纯标准库 ctypes / winreg / subprocess）
# ============================================================================

class VS_FIXEDFILEINFO(ctypes.Structure):
    _fields_ = [
        ("dwSignature", wt.DWORD),
        ("dwStrucVersion", wt.DWORD),
        ("dwFileVersionMS", wt.DWORD),
        ("dwFileVersionLS", wt.DWORD),
        ("dwProductVersionMS", wt.DWORD),
        ("dwProductVersionLS", wt.DWORD),
        ("dwFileFlagsMask", wt.DWORD),
        ("dwFileFlags", wt.DWORD),
        ("dwFileOS", wt.DWORD),
        ("dwFileType", wt.DWORD),
        ("dwFileSubtype", wt.DWORD),
        ("dwFileDateMS", wt.DWORD),
        ("dwFileDateLS", wt.DWORD),
    ]


def is_64bit_windows() -> bool:
    if sys.platform != "win32":
        return False
    arch = os.environ.get("PROCESSOR_ARCHITECTURE", "").upper()
    wow64 = os.environ.get("PROCESSOR_ARCHITEW6432", "").upper()
    return "64" in arch or "64" in wow64 or platform.machine().endswith("64")


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(extra_args: Optional[list[str]] = None) -> bool:
    """使用 ShellExecuteW('runas') 请求 UAC 提权重启当前脚本。"""
    if sys.platform != "win32":
        return False
    script = os.path.abspath(sys.argv[0])
    args = [script] + (extra_args if extra_args is not None else sys.argv[1:])
    params = subprocess.list2cmdline(args)
    # 优先使用 pythonw.exe 启动 GUI 避免多余黑框，若不存在则用当前 sys.executable
    exe = sys.executable
    if exe.lower().endswith("python.exe"):
        pythonw = Path(exe).with_name("pythonw.exe")
        if pythonw.exists() and "--check-only" not in args:
            exe = str(pythonw)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, os.getcwd(), 1)
    return rc > 32


def get_termsrv_version(termsrv_path: Path = DEFAULT_TERMSRV_PATH) -> TermsrvVersionInfo:
    """
    严格参照 RDPWrap.cpp::GetModuleVersion / RDPWInst.dpr::GetFileVersion：
    读取 PE 版本资源中的 VS_FIXEDFILEINFO (dwFileVersionMS / dwFileVersionLS)，
    拼接为 Major.Minor.Release.Build。同时读取 StringFileInfo\\FileVersion 作对照。
    """
    if not termsrv_path.exists():
        raise FileNotFoundError(f"未找到系统文件: {termsrv_path}")

    version_dll = ctypes.WinDLL("version", use_last_error=True)
    version_dll.GetFileVersionInfoSizeW.argtypes = [wt.LPCWSTR, ctypes.POINTER(wt.DWORD)]
    version_dll.GetFileVersionInfoSizeW.restype = wt.DWORD
    version_dll.GetFileVersionInfoW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, wt.LPVOID]
    version_dll.GetFileVersionInfoW.restype = wt.BOOL
    version_dll.VerQueryValueW.argtypes = [
        wt.LPCVOID,
        wt.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wt.UINT),
    ]
    version_dll.VerQueryValueW.restype = wt.BOOL

    handle = wt.DWORD(0)
    size = version_dll.GetFileVersionInfoSizeW(str(termsrv_path), ctypes.byref(handle))
    if size == 0:
        err = ctypes.get_last_error()
        raise OSError(f"GetFileVersionInfoSizeW 失败 (code={err})")

    buf = ctypes.create_string_buffer(size)
    if not version_dll.GetFileVersionInfoW(str(termsrv_path), 0, size, buf):
        err = ctypes.get_last_error()
        raise OSError(f"GetFileVersionInfoW 失败 (code={err})")

    p_fixed = ctypes.c_void_p()
    fixed_len = wt.UINT(0)
    if not version_dll.VerQueryValueW(buf, "\\", ctypes.byref(p_fixed), ctypes.byref(fixed_len)):
        raise OSError("VerQueryValueW('\\') 读取 VS_FIXEDFILEINFO 失败")

    ffi = ctypes.cast(p_fixed, ctypes.POINTER(VS_FIXEDFILEINFO)).contents
    major = (ffi.dwFileVersionMS >> 16) & 0xFFFF
    minor = ffi.dwFileVersionMS & 0xFFFF
    release = (ffi.dwFileVersionLS >> 16) & 0xFFFF
    build = ffi.dwFileVersionLS & 0xFFFF
    fixed_ver = f"{major}.{minor}.{release}.{build}"

    # 尝试读取 StringFileInfo\FileVersion 作为辅助显示
    string_ver = ""
    p_trans = ctypes.c_void_p()
    trans_len = wt.UINT(0)
    if version_dll.VerQueryValueW(
        buf, r"\VarFileInfo\Translation", ctypes.byref(p_trans), ctypes.byref(trans_len)
    ) and trans_len.value >= 4:
        lang_cp = ctypes.cast(p_trans, ctypes.POINTER(wt.WORD * 2)).contents
        subblock = f"\\StringFileInfo\\{lang_cp[0]:04x}{lang_cp[1]:04x}\\FileVersion"
        p_str = ctypes.c_void_p()
        str_len = wt.UINT(0)
        if version_dll.VerQueryValueW(buf, subblock, ctypes.byref(p_str), ctypes.byref(str_len)):
            string_ver = ctypes.wstring_at(p_str).strip()

    return TermsrvVersionInfo(
        fixed_version=fixed_ver,
        string_version=string_ver or fixed_ver,
        file_path=termsrv_path,
    )


def read_termservice_dll_registry() -> str:
    """以 64 位注册表视图读取 TermService\\Parameters\\ServiceDll。"""
    if winreg is None:
        return ""
    access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, TERMSERVICE_PARAMS_KEY, 0, access) as k:
            val, _ = winreg.QueryValueEx(k, "ServiceDll")
            return str(val)
    except OSError:
        return ""


def is_port_listening(port: int = 3389, host: str = "127.0.0.1", timeout: float = 0.4) -> bool:
    """检测本地 RDP 端口是否处于监听状态。"""
    for family, addr in ((socket.AF_INET, (host, port)), (socket.AF_INET6, ("::1", port))):
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            if s.connect_ex(addr) == 0:
                return True
        except OSError:
            pass
        finally:
            s.close()
    return False


def query_termservice_status() -> ServiceStatusInfo:
    """通过 sc.exe queryex TermService 查询服务状态、PID、ServiceDll 与 3389 端口。"""
    state = "UNKNOWN"
    pid = 0
    try:
        proc = subprocess.run(
            ["sc.exe", "queryex", "TermService"],
            capture_output=True,
            text=True,
            encoding="mbcs",
            errors="replace",
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        out = proc.stdout or ""
        m_state = re.search(r"STATE\s*:\s*\d+\s+([A-Z_]+)", out)
        if m_state:
            state = m_state.group(1)
        m_pid = re.search(r"PID\s*:\s*(\d+)", out)
        if m_pid:
            pid = int(m_pid.group(1))
    except Exception:
        pass

    service_dll = read_termservice_dll_registry()
    low = service_dll.lower()
    if "rdpwrap.dll" in low:
        mode = "rdpwrap"
    elif "termsrv.dll" in low:
        mode = "native"
    elif service_dll:
        mode = "third_party"
    else:
        mode = "unknown"

    return ServiceStatusInfo(
        state=state,
        pid=pid,
        service_dll=service_dll,
        installed_mode=mode,
        port_3389_listening=is_port_listening(3389),
    )


# ============================================================================
# INI 解析、严格支持性判定与安全修补
# ============================================================================

def parse_ini_sections(text: str) -> dict[str, dict[str, str]]:
    """
    轻量保真 INI 解析器，语义贴近 RDPWrap.cpp 中的自写 INI_FILE：
    - 忽略空行与 ';' 或 '#' 注释行
    - 节名保留原文（同时提供大小写不敏感查找）
    - 允许重复键时后者覆盖前者（与 GetVariableInSection 行为一致）
    """
    sections: dict[str, dict[str, str]] = {}
    current: Optional[str] = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(";") or line.startswith("#"):
            continue
        m = SECTION_RE.match(line)
        if m:
            current = m.group(1).strip()
            sections.setdefault(current, {})
            continue
        if current is not None and "=" in line:
            k, v = line.split("=", 1)
            key = k.strip()
            # 去掉行尾注释（若有）
            val = v.split(";", 1)[0].strip()
            if key:
                sections[current][key] = val
    return sections


def _get_ci(mapping: dict[str, str], key: str) -> Optional[str]:
    if key in mapping:
        return mapping[key]
    low = key.lower()
    for k, v in mapping.items():
        if k.lower() == low:
            return v
    return None


def _get_section_ci(sections: dict[str, dict[str, str]], name: str) -> Optional[dict[str, str]]:
    if name in sections:
        return sections[name]
    low = name.lower()
    for k, v in sections.items():
        if k.lower() == low:
            return v
    return None


def _is_valid_nonzero_hex(value: Optional[str]) -> bool:
    if not value:
        return False
    cleaned = value.strip()
    if cleaned.lower().startswith("0x"):
        cleaned = cleaned[2:]
    if not HEX_RE.match(cleaned):
        return False
    return int(cleaned, 16) > 0


def check_ini_support(ini_path: Path, version_str: str) -> IniCheckResult:
    """
    基于解析 rdpwrap.ini 判断当前 termsrv.dll (VS_FIXEDFILEINFO) 版本是否受支持。

    【支持】判定条件（全部满足才判定为支持）：
      1. rdpwrap.ini 存在且可读；
      2. 存在主节 [<version>]，且在 x64 下至少启用 1 项核心 Patch/Hook，
         且所有已启用项的 Offset 均为非零合法十六进制；
      3. 若主节启用 SLInitHook.x64=1，则必须存在 [<version>-SLInit] 节，
         且 8 个必需的 .x64 偏移键全部存在且为非零合法十六进制；
      4. 主节中所有启用的 *Code.x64 引用的补丁码名称均在 [PatchCodes] 节中存在定义。

    【不支持】判定条件：
      上述任一条件不满足即判定为不支持，并在 details 中列出具体缺失/异常项。
    """
    details: list[str] = []
    if not ini_path.exists():
        return IniCheckResult(
            supported=False,
            version=version_str,
            ini_path=ini_path,
            summary=f"未找到配置文件: {ini_path}",
            details=[f"文件不存在: {ini_path}"],
        )

    raw_bytes = ini_path.read_bytes()
    missing_trailing_nl = not raw_bytes.endswith(b"\n")
    text = raw_bytes.decode("utf-8", errors="replace")
    sections = parse_ini_sections(text)

    main_sec = _get_section_ci(sections, version_str)
    slinit_sec_name = f"{version_str}-SLInit"
    slinit_sec = _get_section_ci(sections, slinit_sec_name)
    patch_codes_sec = _get_section_ci(sections, "PatchCodes") or {}

    if main_sec is None:
        details.append(f"缺少主配置节 [{version_str}]")
        return IniCheckResult(
            supported=False,
            version=version_str,
            ini_path=ini_path,
            summary=f"不支持：rdpwrap.ini 中缺少 [{version_str}] 配置节",
            details=details,
            has_main_section=False,
            has_slinit_section=slinit_sec is not None,
            missing_trailing_newline=missing_trailing_nl,
        )

    active_hooks = 0
    missing_codes: list[str] = []
    problems: list[str] = []

    # 1. 检查 3 组核心 Patch（LocalOnly / SingleUser / DefPolicy）
    for flag_k, off_k, code_k in PATCH_TRIPLES_X64:
        flag_v = _get_ci(main_sec, flag_k)
        if flag_v == "1":
            active_hooks += 1
            off_v = _get_ci(main_sec, off_k)
            code_v = _get_ci(main_sec, code_k)
            if not _is_valid_nonzero_hex(off_v):
                problems.append(f"[{version_str}] {off_k} 缺失或非有效十六进制偏移 (当前={off_v!r})")
            if not code_v:
                problems.append(f"[{version_str}] {code_k} 未配置补丁码名")
            elif _get_ci(patch_codes_sec, code_v) is None:
                missing_codes.append(code_v)
                problems.append(f"[PatchCodes] 中缺少 {code_k} 引用的补丁码定义: {code_v}")
            else:
                details.append(f"OK: {flag_k}=1, {off_k}={off_v}, {code_k}={code_v}")

    # 2. 检查 SLInitHook.x64 及其对应的 [<version>-SLInit] 节
    slinit_flag = _get_ci(main_sec, "SLInitHook.x64")
    if slinit_flag == "1":
        active_hooks += 1
        sl_off = _get_ci(main_sec, "SLInitOffset.x64")
        sl_func = _get_ci(main_sec, "SLInitFunc.x64") or "New_CSLQuery_Initialize"
        if not _is_valid_nonzero_hex(sl_off):
            problems.append(f"[{version_str}] SLInitOffset.x64 缺失或无效 (当前={sl_off!r})")
        else:
            details.append(f"OK: SLInitHook.x64=1, SLInitOffset.x64={sl_off}, SLInitFunc.x64={sl_func}")

        if slinit_sec is None:
            problems.append(f"已启用 SLInitHook.x64=1，但缺少 [{slinit_sec_name}] 节")
        else:
            missing_sl_keys = []
            for k in REQUIRED_SLINIT_KEYS_X64:
                v = _get_ci(slinit_sec, k)
                if not _is_valid_nonzero_hex(v):
                    missing_sl_keys.append(f"{k}={v!r}")
            if missing_sl_keys:
                problems.append(
                    f"[{slinit_sec_name}] 缺少或存在非法偏移项: {', '.join(missing_sl_keys)}"
                )
            else:
                details.append(f"OK: [{slinit_sec_name}] 8 项 x64 偏移完整有效")

    # 3. 检查 SLPolicyInternal.x64（兼容 Win8/早期配置）
    if _get_ci(main_sec, "SLPolicyInternal.x64") == "1":
        active_hooks += 1
        sp_off = _get_ci(main_sec, "SLPolicyOffset.x64")
        if not _is_valid_nonzero_hex(sp_off):
            problems.append(f"[{version_str}] SLPolicyOffset.x64 缺失或无效")

    if active_hooks == 0:
        problems.append(f"[{version_str}] 未启用任何有效的 x64 Patch/Hook 规则")

    if missing_trailing_nl:
        details.append("注意：rdpwrap.ini 末尾缺少换行符（建议补齐，防止自写解析器漏读末行）")

    if problems:
        return IniCheckResult(
            supported=False,
            version=version_str,
            ini_path=ini_path,
            summary=f"不支持：[{version_str}] 配置不完整（{len(problems)} 项问题）",
            details=problems + details,
            has_main_section=True,
            has_slinit_section=slinit_sec is not None,
            missing_patch_codes=missing_codes,
            missing_trailing_newline=missing_trailing_nl,
        )

    return IniCheckResult(
        supported=True,
        version=version_str,
        ini_path=ini_path,
        summary=f"支持：rdpwrap.ini 已包含完整有效的 [{version_str}] 与 [{slinit_sec_name}] 配置",
        details=details,
        has_main_section=True,
        has_slinit_section=slinit_sec is not None,
        missing_patch_codes=[],
        missing_trailing_newline=missing_trailing_nl,
    )


def remove_ini_sections(text: str, section_names: set[str]) -> str:
    """从原始 INI 文本中移除指定的节（大小写不敏感），用于幂等覆盖写入。"""
    targets = {s.lower() for s in section_names}
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    skipping = False
    for line in lines:
        m = SECTION_RE.match(line.strip())
        if m:
            sec_name = m.group(1).strip().lower()
            skipping = sec_name in targets
        if not skipping:
            out.append(line)
    return "".join(out)


def ensure_patch_codes_in_ini(text: str, required_codes: list[str]) -> tuple[str, list[str]]:
    """
    确保所需补丁码名存在于 [PatchCodes] 节中。
    返回 (更新后的文本, 实际新增的补丁码列表)。
    """
    sections = parse_ini_sections(text)
    patch_sec = _get_section_ci(sections, "PatchCodes") or {}
    to_add: list[tuple[str, str]] = []
    for code_name in required_codes:
        if _get_ci(patch_sec, code_name) is None:
            hex_val = KNOWN_PATCH_CODES.get(code_name)
            if hex_val is None:
                raise ValueError(
                    f"新偏移段引用了未知补丁码 '{code_name}'，且本地 [PatchCodes] 中未定义，请手动确认。"
                )
            to_add.append((code_name, hex_val))

    if not to_add:
        return text, []

    lines = text.splitlines(keepends=True)
    insert_idx: Optional[int] = None
    in_patch_codes = False
    for idx, line in enumerate(lines):
        m = SECTION_RE.match(line.strip())
        if m:
            if in_patch_codes:
                insert_idx = idx
                break
            if m.group(1).strip().lower() == "patchcodes":
                in_patch_codes = True

    add_lines = [f"{k}={v}\r\n" for k, v in to_add]
    if in_patch_codes:
        if insert_idx is None:
            lines.extend(add_lines)
        else:
            # 插在下一个节头之前，保留节间空行
            while insert_idx > 0 and lines[insert_idx - 1].strip() == "":
                insert_idx -= 1
            lines[insert_idx:insert_idx] = add_lines
        return "".join(lines), [k for k, _ in to_add]

    # 极端情况：原 ini 连 [PatchCodes] 都没有
    prefix = text.rstrip("\r\n") + "\r\n\r\n[PatchCodes]\r\n" + "".join(add_lines)
    return prefix, [k for k, _ in to_add]


def update_main_updated_date(text: str) -> str:
    """将 [Main] 中的 Updated=YYYY-MM-DD 更新为当前日期（若存在）。"""
    today = datetime.date.today().strftime("%Y-%m-%d")
    return re.sub(r"(?im)^Updated\s*=\s*.*$", f"Updated={today}", text, count=1)


# ============================================================================
# 核心执行流程：安装、修补（OffsetFinder）、服务重启
# ============================================================================

LogFn = Callable[[str], None]


def _run_cmd(
    cmd: list[str],
    cwd: Optional[Path] = None,
    timeout: int = 90,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="mbcs",
        errors="replace",
        timeout=timeout,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def run_install_rdp_wrapper(rdpwrap_dir: Path, log: LogFn) -> bool:
    """
    步骤 1：在 C:\\Program Files\\RDP Wrapper 下执行 `RDPWInst.exe -i`。
    参照 RDPWInst.dpr 源码：
      - 若已安装（ServiceDll 指向 rdpwrap.dll），RDPWInst -i 会返回 ERROR_INVALID_FUNCTION(1)。
      - 若检测到其他第三方 ServiceDll（如残留的 superrdp.dll），RDPWInst -i 会返回 ERROR_NOT_SUPPORTED(50)。
    """
    installer = rdpwrap_dir / "RDPWInst.exe"
    if not installer.exists():
        raise FileNotFoundError(f"未找到安装程序: {installer}")

    svc_before = query_termservice_status()
    if svc_before.installed_mode == "rdpwrap":
        log(f"[安装] 检测到 TermService\\Parameters\\ServiceDll 已指向 RDP Wrapper ({svc_before.service_dll})，跳过重复安装。")
        return True
    if svc_before.installed_mode == "third_party":
        raise RuntimeError(
            f"检测到 TermService\\Parameters\\ServiceDll 仍指向其他第三方 DLL: {svc_before.service_dll}。\n"
            "依据 RDPWInst.dpr 源码，安装程序会拒绝覆盖第三方 ServiceDll（返回 ERROR_NOT_SUPPORTED）。\n"
            "请先将 ServiceDll 恢复为 %SystemRoot%\\System32\\termsrv.dll 后再安装。"
        )

    log(f"[安装] 工作目录: {rdpwrap_dir}")
    log(f"[安装] 执行命令: \"{installer}\" -i")
    proc = _run_cmd([str(installer), "-i"], cwd=rdpwrap_dir, timeout=90)
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if output:
        for line in output.splitlines():
            log(f"  | {line}")
    log(f"[安装] RDPWInst.exe 退出码: {proc.returncode}")

    if proc.returncode == 1 and "already installed" in output.lower():
        log("[安装] RDPWInst.exe 报告已安装，继续后续步骤。")
        return True
    if proc.returncode != 0:
        raise RuntimeError(f"RDPWInst.exe -i 执行失败（退出码={proc.returncode}）。请确认已使用管理员权限运行。")

    svc_after = query_termservice_status()
    if svc_after.installed_mode != "rdpwrap":
        raise RuntimeError(
            f"RDPWInst.exe -i 返回 0，但注册表 ServiceDll 未更新为 rdpwrap.dll（当前={svc_after.service_dll!r}）。"
        )
    log(f"[安装] 安装完成，当前 ServiceDll = {svc_after.service_dll}")
    return True


def run_uninstall_rdp_wrapper(rdpwrap_dir: Path, keep_settings: bool, log: LogFn) -> bool:
    """参照 RDPWInst.dpr：执行 `RDPWInst.exe -u` 或 `RDPWInst.exe -u -k`。"""
    installer = rdpwrap_dir / "RDPWInst.exe"
    if not installer.exists():
        raise FileNotFoundError(f"未找到安装程序: {installer}")

    args = [str(installer), "-u"] + (["-k"] if keep_settings else [])
    log(f"[卸载] 执行命令: {' '.join(args)}")
    proc = _run_cmd(args, cwd=rdpwrap_dir, timeout=90)
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if output:
        for line in output.splitlines():
            log(f"  | {line}")
    log(f"[卸载] RDPWInst.exe 退出码: {proc.returncode}")
    if proc.returncode != 0:
        raise RuntimeError(f"卸载失败（退出码={proc.returncode}）")
    return True


def restart_termservice(rdpwrap_dir: Path, log: LogFn) -> ServiceStatusInfo:
    """
    服务重启方式（参照 RDPWInst.dpr `-r` 实现）：
      1. 优先调用 `RDPWInst.exe -r`（内部枚举与 TermService 共享 svchost 的服务、
         启用 SeDebugPrivilege 终止宿主进程、再依次启动共享服务与 TermService）；
      2. 若调用后服务未在合理时间内恢复 RUNNING，则自动回退到终止卡住的 svchost + `sc start TermService`；
      3. 轮询等待 TermService 变为 RUNNING 并检查 TCP 3389 端口监听。
    """
    installer = rdpwrap_dir / "RDPWInst.exe"
    if installer.exists():
        log(f"[服务重启] 调用官方方式: \"{installer}\" -r")
        proc = _run_cmd([str(installer), "-r"], cwd=rdpwrap_dir, timeout=60)
        output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        if output:
            for line in output.splitlines():
                log(f"  | {line}")
        log(f"[服务重启] RDPWInst.exe -r 退出码: {proc.returncode}")
    else:
        log("[服务重启] 未找到 RDPWInst.exe，改用 net stop / start TermService...")
        _run_cmd(["net.exe", "stop", "TermService", "/y"], timeout=30)
        _run_cmd(["net.exe", "start", "TermService"], timeout=30)

    # 轮询等待服务稳定运行（最多 12 秒）
    status = query_termservice_status()
    for _ in range(12):
        status = query_termservice_status()
        if status.state == "RUNNING" and status.port_3389_listening:
            break
        time.sleep(1.0)

    # 若仍未 RUNNING（如卡在 START_PENDING 或 STOPPED），执行一次兜底重启
    if status.state != "RUNNING":
        log(f"[服务重启] 首次重启后状态为 {status.state} (PID={status.pid})，尝试兜底重启...")
        if status.pid > 0:
            _run_cmd(["taskkill.exe", "/F", "/PID", str(status.pid)], timeout=15)
            time.sleep(1.5)
        _run_cmd(["sc.exe", "start", "TermService"], timeout=20)
        for _ in range(10):
            status = query_termservice_status()
            if status.state == "RUNNING" and status.port_3389_listening:
                break
            time.sleep(1.0)

    log(
        f"[服务重启] 最终状态: TermService={status.state} (PID={status.pid}), "
        f"3389监听={'是' if status.port_3389_listening else '否'}"
    )
    return status


def run_offset_finder(
    offset_finder_dir: Path,
    termsrv_path: Path,
    expected_version: str,
    log: LogFn,
) -> str:
    """
    步骤 3（获取偏移）：参考 https://github.com/anhkgg/SuperRDP/issues/418
    调用 RDPWrapOffsetFinder.exe（支持符号），若失败/超时则自动回退至 RDPWrapOffsetFinder_nosymbol.exe。
    注意：直接传入系统最新的 C:\\Windows\\System32\\termsrv.dll 绝对路径，
    避免误读 OffsetFinder 目录中可能残留的旧版 termsrv.dll。
    """
    if not offset_finder_dir.exists():
        raise FileNotFoundError(f"未找到 OffsetFinder 目录: {offset_finder_dir}")
    if not termsrv_path.exists():
        raise FileNotFoundError(f"未找到系统 termsrv.dll: {termsrv_path}")

    candidates = [
        ("RDPWrapOffsetFinder.exe", 60),
        ("RDPWrapOffsetFinder_nosymbol.exe", 30),
    ]
    available = [(offset_finder_dir / name, t) for name, t in candidates if (offset_finder_dir / name).exists()]
    if not available:
        raise FileNotFoundError(
            f"在 {offset_finder_dir} 中未找到 RDPWrapOffsetFinder.exe 或 RDPWrapOffsetFinder_nosymbol.exe"
        )

    errors: list[str] = []
    for exe_path, timeout_sec in available:
        log(f"[修补] 执行偏移查找: \"{exe_path}\" \"{termsrv_path}\"")
        try:
            proc = _run_cmd([str(exe_path), str(termsrv_path)], cwd=offset_finder_dir, timeout=timeout_sec)
        except subprocess.TimeoutExpired:
            msg = f"{exe_path.name} 执行超时 ({timeout_sec}s)"
            log(f"[修补] 警告: {msg}，尝试备选工具...")
            errors.append(msg)
            continue

        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()
        if proc.returncode != 0 or not out:
            msg = f"{exe_path.name} 失败 (rc={proc.returncode}, stderr={err or '无'})"
            log(f"[修补] 警告: {msg}")
            errors.append(msg)
            continue

        # 校验输出确实包含目标版本的两个配置节
        parsed = parse_ini_sections(out)
        main_sec = _get_section_ci(parsed, expected_version)
        slinit_sec = _get_section_ci(parsed, f"{expected_version}-SLInit")
        if main_sec is None or slinit_sec is None:
            msg = (
                f"{exe_path.name} 输出中未包含预期的 [{expected_version}] 与 "
                f"[{expected_version}-SLInit] 节（实际节: {list(parsed.keys())}）"
            )
            log(f"[修补] 警告: {msg}")
            errors.append(msg)
            continue

        # 校验 SLInit 8 个关键偏移均为有效非零十六进制
        bad_sl = [k for k in REQUIRED_SLINIT_KEYS_X64 if not _is_valid_nonzero_hex(_get_ci(slinit_sec, k))]
        if bad_sl:
            msg = f"{exe_path.name} 输出的 SLInit 节偏移不完整: {', '.join(bad_sl)}"
            log(f"[修补] 警告: {msg}")
            errors.append(msg)
            continue

        log(f"[修补] {exe_path.name} 成功解析出 [{expected_version}] 偏移配置。")
        return _extract_version_block(out, expected_version)

    raise RuntimeError("所有 OffsetFinder 工具均未能生成有效偏移配置：\n" + "\n".join(errors))


def _extract_version_block(raw_output: str, version_str: str) -> str:
    """从 OffsetFinder 标准输出中提取纯净的 [<ver>] 与 [<ver>-SLInit] 节文本。"""
    targets = {version_str.lower(), f"{version_str}-slinit".lower()}
    kept: list[str] = []
    keep = False
    for raw_line in raw_output.splitlines():
        s = raw_line.strip()
        m = SECTION_RE.match(s)
        if m:
            sec = m.group(1).strip().lower()
            keep = sec in targets
            if keep:
                if kept and kept[-1] != "":
                    kept.append("")
                kept.append(f"[{m.group(1).strip()}]")
            continue
        if keep and s:
            kept.append(s)
    return "\r\n".join(kept) + "\r\n"


def apply_ini_patch_and_restart(
    rdpwrap_dir: Path,
    offset_finder_dir: Path,
    termsrv_path: Path,
    version_str: str,
    log: LogFn,
) -> tuple[IniCheckResult, ServiceStatusInfo, Path]:
    """
    完整修补流程：
      1. 调用 OffsetFinder 生成当前 build 偏移；
      2. 备份原 rdpwrap.ini；
      3. 校验并补齐 [PatchCodes] 中缺失的补丁码定义（防静默失效）；
      4. 幂等替换/追加 [<ver>] 与 [<ver>-SLInit]，末尾强制保留 CRLF 空行（防自写解析器漏读末行崩溃）；
      5. 二次检测 INI 确认变为“支持”；
      6. 调用 RDPWInst.exe -r 重启 TermService 并核验运行状态与 3389 端口；
      7. 若重启后服务异常崩溃/未运行，自动回滚 rdpwrap.ini 备份并报告失败原因。
    """
    ini_path = rdpwrap_dir / "rdpwrap.ini"
    if not ini_path.exists():
        raise FileNotFoundError(f"未找到 {ini_path}，请先执行步骤 1（安装）。")

    patch_block = run_offset_finder(offset_finder_dir, termsrv_path, version_str, log)
    log("[修补] 生成的配置内容如下：")
    for line in patch_block.splitlines():
        log(f"  + {line}")

    # 备份原 ini
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    backup_path = ini_path.with_name(f"rdpwrap.ini.bak.{stamp}")
    shutil.copy2(ini_path, backup_path)
    log(f"[修补] 已备份原配置至: {backup_path}")

    try:
        orig_text = ini_path.read_text(encoding="utf-8", errors="replace")

        # 检查新块引用的 PatchCodes
        new_secs = parse_ini_sections(patch_block)
        new_main = _get_section_ci(new_secs, version_str) or {}
        referenced_codes = []
        for flag_k, _, code_k in PATCH_TRIPLES_X64:
            if _get_ci(new_main, flag_k) == "1":
                cv = _get_ci(new_main, code_k)
                if cv:
                    referenced_codes.append(cv)

        patched_text, added_codes = ensure_patch_codes_in_ini(orig_text, referenced_codes)
        if added_codes:
            log(f"[修补] 已自动向 [PatchCodes] 补齐缺失的补丁码定义: {', '.join(added_codes)}")
        else:
            log("[修补] 校验通过：[PatchCodes] 已包含所需全部补丁码定义。")

        # 幂等移除旧同版本节并追加新节
        patched_text = remove_ini_sections(
            patched_text, {version_str, f"{version_str}-SLInit"}
        )
        patched_text = update_main_updated_date(patched_text)
        # 统一 CRLF，并严格保证文件末尾留有空行（Issue #418 防崩溃要点）
        body = patched_text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
        final_text = (body + "\n\n" + patch_block.replace("\r\n", "\n").rstrip("\n") + "\n\n").replace(
            "\n", "\r\n"
        )
        ini_path.write_bytes(final_text.encode("utf-8"))
        log(f"[修补] 已写入 {ini_path}（UTF-8 无 BOM，CRLF，末尾保留空行）。")

        # 二次检测 INI
        recheck = check_ini_support(ini_path, version_str)
        log(f"[复检] {recheck.summary}")
        if not recheck.supported:
            raise RuntimeError("写入后复检仍为不支持：\n" + "\n".join(recheck.details))

        # 重启服务并验证
        svc_status = restart_termservice(rdpwrap_dir, log)
        if svc_status.state != "RUNNING":
            raise RuntimeError(
                f"写入配置并重启后，TermService 未能进入 RUNNING 状态（当前={svc_status.state}）。"
            )

        _log_rdpwrap_runtime_tail(rdpwrap_dir, log)
        return recheck, svc_status, backup_path

    except Exception as exc:
        log(f"[回滚] 修补或重启校验失败: {exc}")
        try:
            shutil.copy2(backup_path, ini_path)
            log(f"[回滚] 已将 {backup_path.name} 还原回 {ini_path}。")
            restart_termservice(rdpwrap_dir, log)
        except Exception as rb_exc:
            log(f"[回滚] 警告：自动回滚时出错: {rb_exc}")
        raise


def _log_rdpwrap_runtime_tail(rdpwrap_dir: Path, log: LogFn) -> None:
    """读取 rdpwrap.dll 生成的运行日志（\\rdpwrap.txt）尾部，辅助确认 Patch 是否生效。"""
    candidates = [Path(r"C:\rdpwrap.txt"), rdpwrap_dir / "rdpwrap.txt"]
    for p in candidates:
        if p.exists():
            try:
                lines = p.read_text(encoding="mbcs", errors="replace").splitlines()
                tail = lines[-15:]
                if tail:
                    log(f"[运行日志] {p} 最近输出：")
                    for ln in tail:
                        log(f"  > {ln}")
                return
            except OSError:
                pass


def collect_snapshot(
    rdpwrap_dir: Path,
    offset_finder_dir: Path,
    termsrv_path: Path,
) -> EnvSnapshot:
    win64 = is_64bit_windows()
    admin = is_admin()
    svc = query_termservice_status()
    termsrv: Optional[TermsrvVersionInfo] = None
    ini_res: Optional[IniCheckResult] = None
    err = ""
    try:
        termsrv = get_termsrv_version(termsrv_path)
        ini_res = check_ini_support(rdpwrap_dir / "rdpwrap.ini", termsrv.fixed_version)
    except Exception as exc:
        err = str(exc)

    return EnvSnapshot(
        is_64bit_windows=win64,
        is_admin=admin,
        termsrv=termsrv,
        service=svc,
        ini_check=ini_res,
        rdpwrap_dir=rdpwrap_dir,
        offset_finder_dir=offset_finder_dir,
        error=err,
    )


def execute_workflow_step_command(
    step_id: str,
    rdpwrap_dir: Path,
    offset_finder_dir: Path,
    termsrv_path: Path,
    target_account: Optional[str],
    loopback_target: str,
    single_session_mode: int,
    log: LogFn,
    open_page_on_fallback: bool = True,
    rdp_channel: str = wf.RDP_CHANNEL_MSTSC,
    simpleremote_path: Path = DEFAULT_SIMPLEREMOTE_PATH,
) -> bool:
    """
    按「优先命令执行；无法命令完成时再快捷打开对应页面」原则执行单个流程环节。
    若该步骤当前已处于「已完成」状态，直接跳过不重复执行。
    返回 True 表示步骤已完成或已成功拉起，False 表示需要用户先通过页面手动处理。
    """
    env = collect_snapshot(rdpwrap_dir, offset_finder_dir, termsrv_path)
    snap = wf.collect_workflow_snapshot(
        env=env,
        target_account=target_account,
        loopback_target=loopback_target,
        rdp_channel=rdp_channel,
        simpleremote_path=simpleremote_path,
    )
    step = next((s for s in snap.steps if s.step_id == step_id), None)
    if step is None:
        raise ValueError(f"未知的流程步骤: {step_id}")

    if step.completed:
        log(f"[跳过] 步骤 {step.order}（{step.title}）状态为「{step.status_label}」，不重复执行。")
        return True

    acct = snap.target_account
    if step_id == "account":
        log("[步骤 1] 创建新用户需要提供用户名与密码；未能自动创建，将打开本地用户和组供手动创建。")
        if open_page_on_fallback:
            wf.open_local_users_page(log)
        return False

    if step_id == "password_expiry":
        if not acct:
            log("[步骤 2] 尚未选定多开账户，请先完成步骤 1。")
            return False
        wf.fix_account_password_never_expires(acct, log)
        return True

    if step_id == "rdp_user_access":
        wf.ensure_rdp_enabled_and_user_authorized(acct, log)
        return True

    if step_id == "group_policy":
        wf.configure_rdp_group_policy(
            max_connections=wf.DEFAULT_MAX_CONNECTIONS,
            single_session_per_user=single_session_mode,
            force_single_session_value=False,
            log=log,
        )
        return True

    if step_id == "rdpwrap_install":
        if step.can_auto_fix:
            run_install_rdp_wrapper(rdpwrap_dir, log)
            return True
        log(f"[步骤 5] 无法通过命令完成安装：{step.summary}")
        if open_page_on_fallback:
            wf.open_rdpwrap_manual_page(rdpwrap_dir, log)
        return False

    if step_id == "rdpwrap_ini":
        if not (env.ini_check and env.ini_check.supported):
            if step.can_auto_fix:
                tv = get_termsrv_version(termsrv_path)
                apply_ini_patch_and_restart(
                    rdpwrap_dir, offset_finder_dir, termsrv_path, tv.fixed_version, log
                )
                return True
            log(f"[步骤 6] 无法通过命令自动修补：{step.summary}")
            if open_page_on_fallback:
                wf.open_ini_manual_page(rdpwrap_dir, offset_finder_dir, log)
            return False
        restart_termservice(rdpwrap_dir, log)
        return True

    if step_id == "connect_local_rdp":
        wf.launch_local_rdp_by_channel(
            channel=rdp_channel,
            loopback_target=loopback_target,
            username=acct,
            simpleremote_path=simpleremote_path,
            log=log,
        )
        return True

    return False


def run_incomplete_workflow_steps(
    rdpwrap_dir: Path,
    offset_finder_dir: Path,
    termsrv_path: Path,
    target_account: Optional[str],
    loopback_target: str,
    single_session_mode: int,
    log: LogFn,
    include_launch_rdp: bool = False,
    open_page_on_fallback: bool = True,
    rdp_channel: str = wf.RDP_CHANNEL_MSTSC,
    simpleremote_path: Path = DEFAULT_SIMPLEREMOTE_PATH,
) -> wf.WorkflowSnapshot:
    """
    顺序遍历流程步骤 1..6（可选含步骤 7）：
      - 逐步重新检测当前状态；
      - 已完成步骤严格跳过不重复执行；
      - 未完成步骤优先用命令执行，无法命令完成时快捷打开对应页面交给用户手动处理。
    """
    step_order = [
        "account",
        "password_expiry",
        "rdp_user_access",
        "group_policy",
        "rdpwrap_install",
        "rdpwrap_ini",
    ]
    if include_launch_rdp:
        step_order.append("connect_local_rdp")

    for sid in step_order:
        ok = execute_workflow_step_command(
            step_id=sid,
            rdpwrap_dir=rdpwrap_dir,
            offset_finder_dir=offset_finder_dir,
            termsrv_path=termsrv_path,
            target_account=target_account,
            loopback_target=loopback_target,
            single_session_mode=single_session_mode,
            log=log,
            open_page_on_fallback=open_page_on_fallback,
            rdp_channel=rdp_channel,
            simpleremote_path=simpleremote_path,
        )
        if not ok and sid == "account":
            log("[流程] 步骤 1（多开账户）尚未完成，已暂停后续依赖账户的步骤；请创建账户后重试。")
            break

    final_env = collect_snapshot(rdpwrap_dir, offset_finder_dir, termsrv_path)
    return wf.collect_workflow_snapshot(
        env=final_env,
        target_account=target_account,
        loopback_target=loopback_target,
        rdp_channel=rdp_channel,
        simpleremote_path=simpleremote_path,
    )


def format_workflow_report(snap: wf.WorkflowSnapshot) -> str:
    """生成适合命令行输出的结构化全流程与密码过期检测报告。"""
    ch_text = "SimpleRemote" if snap.rdp_channel == wf.RDP_CHANNEL_SIMPLEREMOTE else "Windows 远程桌面 (mstsc)"
    lines = [
        f"64位 Windows     : {snap.env.is_64bit_windows}",
        f"管理员权限       : {snap.env.is_admin}",
        f"当前登录用户     : {snap.current_user}",
        f"目标多开账户     : {snap.target_account or '（未检测到）'}",
        f"连接渠道         : {ch_text}",
        f"SimpleRemote路径 : {snap.simpleremote_path} ({'存在' if snap.simpleremote_path.exists() else '未找到'})",
        f"本地回环地址     : {snap.loopback_target}",
        f"系统最大密码期限 : {'永不过期' if snap.max_password_age_days is None else f'{snap.max_password_age_days} 天'}",
    ]
    if snap.env.termsrv:
        lines.append(
            f"termsrv.dll 版本 : {snap.env.termsrv.fixed_version} "
            f"(StringFileInfo: {snap.env.termsrv.string_version})"
        )
    lines.append("")
    lines.append("【全流程分步检测】")
    for st in snap.steps:
        mark = "已完成" if st.completed else st.status_label
        lines.append(f"  {st.order}. [{mark}] {st.title} — {st.summary}")
        for d in st.details:
            lines.append(f"       - {d}")

    rdp_accounts = [a for a in snap.accounts if a.enabled and a.in_rdp_group]
    if rdp_accounts:
        lines.append("")
        lines.append(f"【远程桌面用户组 ({snap.rdp_group_name}) 密码过期检测】")
        for a in rdp_accounts:
            tag = "正常" if a.password_ok else "风险/已过期"
            lines.append(f"  - {a.name} [{tag}]: {a.expiry_summary}")
    return "\n".join(lines)


# ============================================================================
# Tkinter GUI（新建账户 / 重置密码弹窗 + 主窗口）
# ============================================================================

class _CreateAccountDialog(tk.Toplevel):
    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent)
        self.title("命令新建多开本地账户")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.result: Optional[tuple[str, str, bool, bool]] = None
        self.username_var = tk.StringVar()
        self.password_var = tk.StringVar()
        self.confirm_var = tk.StringVar()
        self.never_exp_var = tk.BooleanVar(value=True)
        self.add_rdp_var = tk.BooleanVar(value=True)

        body = ttk.Frame(self, padding=14)
        body.pack(fill=tk.BOTH, expand=True)

        ttk.Label(body, text="用户名：").grid(row=0, column=0, sticky=tk.W, pady=4)
        user_entry = ttk.Entry(body, textvariable=self.username_var, width=28)
        user_entry.grid(row=0, column=1, sticky=tk.EW, pady=4)

        ttk.Label(body, text="密码（远程桌面必填）：").grid(row=1, column=0, sticky=tk.W, pady=4)
        ttk.Entry(body, textvariable=self.password_var, show="*", width=28).grid(
            row=1, column=1, sticky=tk.EW, pady=4
        )

        ttk.Label(body, text="确认密码：").grid(row=2, column=0, sticky=tk.W, pady=4)
        ttk.Entry(body, textvariable=self.confirm_var, show="*", width=28).grid(
            row=2, column=1, sticky=tk.EW, pady=4
        )

        ttk.Checkbutton(
            body,
            text="创建后自动设为「密码永不过期」（推荐，避免 42 天后过期）",
            variable=self.never_exp_var,
        ).grid(row=3, column=0, columnspan=2, sticky=tk.W, pady=(8, 2))

        ttk.Checkbutton(
            body,
            text="创建后自动开启远程桌面并加入「Remote Desktop Users」组",
            variable=self.add_rdp_var,
        ).grid(row=4, column=0, columnspan=2, sticky=tk.W, pady=(2, 8))

        btns = ttk.Frame(body)
        btns.grid(row=5, column=0, columnspan=2, sticky=tk.E, pady=(6, 0))
        ttk.Button(btns, text="取消", command=self.destroy).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(btns, text="命令创建", command=self._on_ok).pack(side=tk.RIGHT)

        user_entry.focus_set()
        self.bind("<Return>", lambda _e: self._on_ok())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _on_ok(self) -> None:
        uname = self.username_var.get().strip()
        ok, err = wf.validate_new_username(uname)
        if not ok:
            messagebox.showerror("用户名无效", err, parent=self)
            return
        pw = self.password_var.get()
        if not pw:
            messagebox.showerror("密码不能为空", "Windows 远程桌面默认禁止空密码登录，请设置密码。", parent=self)
            return
        if pw != self.confirm_var.get():
            messagebox.showerror("密码不一致", "两次输入的密码不一致，请重新确认。", parent=self)
            return
        self.result = (uname, pw, self.add_rdp_var.get(), self.never_exp_var.get())
        self.destroy()


class _ResetPasswordDialog(tk.Toplevel):
    def __init__(self, parent: tk.Misc, username: str) -> None:
        super().__init__(parent)
        self.title(f"重置本地账户密码 — {username}")
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()

        self.result: Optional[tuple[str, bool]] = None
        self.password_var = tk.StringVar()
        self.confirm_var = tk.StringVar()
        self.never_exp_var = tk.BooleanVar(value=True)

        body = ttk.Frame(self, padding=14)
        body.pack(fill=tk.BOTH, expand=True)

        ttk.Label(body, text=f"目标账户：{username}").grid(row=0, column=0, columnspan=2, sticky=tk.W, pady=(0, 8))
        ttk.Label(body, text="新密码：").grid(row=1, column=0, sticky=tk.W, pady=4)
        pw_entry = ttk.Entry(body, textvariable=self.password_var, show="*", width=28)
        pw_entry.grid(row=1, column=1, sticky=tk.EW, pady=4)

        ttk.Label(body, text="确认新密码：").grid(row=2, column=0, sticky=tk.W, pady=4)
        ttk.Entry(body, textvariable=self.confirm_var, show="*", width=28).grid(
            row=2, column=1, sticky=tk.EW, pady=4
        )

        ttk.Checkbutton(
            body,
            text="同时设为「密码永不过期」并清除下次登录须改密标志",
            variable=self.never_exp_var,
        ).grid(row=3, column=0, columnspan=2, sticky=tk.W, pady=(8, 8))

        btns = ttk.Frame(body)
        btns.grid(row=4, column=0, columnspan=2, sticky=tk.E)
        ttk.Button(btns, text="取消", command=self.destroy).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(btns, text="确认重置", command=self._on_ok).pack(side=tk.RIGHT)

        pw_entry.focus_set()
        self.bind("<Return>", lambda _e: self._on_ok())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _on_ok(self) -> None:
        pw = self.password_var.get()
        if not pw:
            messagebox.showerror("密码不能为空", "远程桌面登录默认禁止空密码，请输入新密码。", parent=self)
            return
        if pw != self.confirm_var.get():
            messagebox.showerror("密码不一致", "两次输入的新密码不一致。", parent=self)
            return
        self.result = (pw, self.never_exp_var.get())
        self.destroy()


class RDPWrapperManagerApp(tk.Tk):
    def __init__(
        self,
        rdpwrap_dir: Path = DEFAULT_RDPWRAP_DIR,
        offset_finder_dir: Path = DEFAULT_OFFSET_FINDER_DIR,
        termsrv_path: Path = DEFAULT_TERMSRV_PATH,
        initial_account: Optional[str] = None,
        initial_loopback: str = wf.DEFAULT_LOOPBACK_IP,
        single_session_mode: int = 1,
        rdp_channel: str = wf.RDP_CHANNEL_MSTSC,
        simpleremote_path: Path = DEFAULT_SIMPLEREMOTE_PATH,
    ) -> None:
        super().__init__()
        self.title("RDPFix — 多用户远程桌面向导 & RDP Wrapper 管理工具")
        self.geometry("1080x820")
        self.minsize(960, 700)

        self.rdpwrap_dir_var = tk.StringVar(value=str(rdpwrap_dir))
        self.offset_dir_var = tk.StringVar(value=str(offset_finder_dir))
        self.termsrv_var = tk.StringVar(value=str(termsrv_path))
        self.simpleremote_path_var = tk.StringVar(value=str(simpleremote_path))

        self.target_account_var = tk.StringVar(value=initial_account or "")
        self.loopback_var = tk.StringVar(value=initial_loopback or wf.DEFAULT_LOOPBACK_IP)
        self.rdp_channel_var = tk.StringVar(
            value="SimpleRemote（外部多标签客户端）"
            if rdp_channel == wf.RDP_CHANNEL_SIMPLEREMOTE
            else "Windows 远程桌面 (mstsc)"
        )
        self.single_session_var = tk.StringVar(
            value="1 - 已启用（单用户单会话，教程推荐）"
            if single_session_mode == 1
            else "0 - 已禁用（允许同账号多会话）"
        )
        self.mirror_prefix_var = tk.StringVar(value="")
        self.include_optional_deps_var = tk.BooleanVar(value=True)
        self.deps_summary_var = tk.StringVar(value="依赖状态检测中...")
        self.pwd_banner_var = tk.StringVar(value="正在检测多开账户密码过期状态...")
        self.workflow_progress_var = tk.StringVar(value="流程检测中...")

        self.status_admin_var = tk.StringVar(value="检测中...")
        self.status_ver_var = tk.StringVar(value="检测中...")
        self.status_install_var = tk.StringVar(value="检测中...")
        self.status_ini_var = tk.StringVar(value="检测中...")
        self.status_svc_var = tk.StringVar(value="检测中...")

        self._log_queue: queue.Queue[str] = queue.Queue()
        self._busy = False
        self._action_buttons: list[ttk.Button] = []
        self._step_widgets: dict[str, dict[str, object]] = {}
        self._dep_widgets: dict[str, dict[str, object]] = {}
        self._account_display_to_name: dict[str, str] = {}
        self._last_wf_snapshot: Optional[wf.WorkflowSnapshot] = None
        self._last_dep_statuses: list[deps.DependencyStatus] = []
        self._log_file = Path(__file__).resolve().with_name("rdp_wrapper_manager.log")

        self._build_ui()
        self.after(100, self._drain_log_queue)
        self.after(150, self.refresh_status)

    def _build_ui(self) -> None:
        style = ttk.Style(self)
        if "vista" in style.theme_names():
            style.theme_use("vista")

        root = ttk.Frame(self, padding=10)
        root.pack(fill=tk.BOTH, expand=True)

        # 顶部权限提示栏（若非管理员）
        if not is_admin():
            top_warn = ttk.Frame(root)
            top_warn.pack(fill=tk.X, pady=(0, 6))
            ttk.Label(
                top_warn,
                text="当前为普通用户权限（可完整检测所有流程状态与密码过期；执行命令修改或写入 Program Files 需管理员权限）",
                foreground="#B54708",
            ).pack(side=tk.LEFT)
            ttk.Button(top_warn, text="以管理员身份重启", command=self._on_elevate).pack(side=tk.RIGHT)

        # 主标签页
        notebook = ttk.Notebook(root)
        notebook.pack(fill=tk.BOTH, expand=False, pady=(0, 8))

        wf_tab = ttk.Frame(notebook, padding=10)
        deps_tab = ttk.Frame(notebook, padding=10)
        adv_tab = ttk.Frame(notebook, padding=10)
        notebook.add(wf_tab, text="多用户远程桌面全流程向导")
        notebook.add(deps_tab, text="一键下载依赖")
        notebook.add(adv_tab, text="RDP Wrapper 高级管理")

        self._build_workflow_tab(wf_tab)
        self._build_dependencies_tab(deps_tab)
        self._build_advanced_tab(adv_tab)

        # 底部共享执行日志区
        log_frame = ttk.LabelFrame(root, text="执行日志与诊断详情", padding=8)
        log_frame.pack(fill=tk.BOTH, expand=True)

        self.log_text = scrolledtext.ScrolledText(
            log_frame,
            wrap=tk.WORD,
            height=10,
            font=("Consolas", 9),
            state=tk.DISABLED,
        )
        self.log_text.pack(fill=tk.BOTH, expand=True)

        bottom = ttk.Frame(root)
        bottom.pack(fill=tk.X, pady=(6, 0))
        ttk.Label(
            bottom,
            text=f"修补参考：{ISSUE_REFERENCE_URL}",
            foreground="#555555",
        ).pack(side=tk.LEFT)
        ttk.Button(
            bottom,
            text="打开流程 Wiki",
            command=lambda: webbrowser.open(wf.WORKFLOW_WIKI_URL),
        ).pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(bottom, text="清空日志", command=self._clear_log).pack(side=tk.RIGHT)

    def _build_workflow_tab(self, parent: ttk.Frame) -> None:
        # 1. 目标账户、连接渠道、回环地址与全局操作区
        cfg = ttk.LabelFrame(parent, text="多开账户与连接配置（优先命令执行，无法命令完成时快捷打开页面）", padding=8)
        cfg.pack(fill=tk.X, pady=(0, 8))
        cfg.columnconfigure(1, weight=1)
        cfg.columnconfigure(4, weight=1)

        ttk.Label(cfg, text="多开目标账户：").grid(row=0, column=0, sticky=tk.W, pady=3)
        self.account_combo = ttk.Combobox(cfg, textvariable=self.target_account_var, state="readonly", width=34)
        self.account_combo.grid(row=0, column=1, columnspan=2, sticky=tk.EW, padx=(0, 6), pady=3)
        self.account_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_status())

        btn_new_acct = ttk.Button(cfg, text="新建多开账户", command=self._on_create_account)
        btn_new_acct.grid(row=0, column=3, padx=3, pady=3)
        btn_reset_pw = ttk.Button(cfg, text="重置密码", command=self._on_reset_password)
        btn_reset_pw.grid(row=0, column=4, sticky=tk.W, padx=3, pady=3)
        btn_launch_sr = ttk.Button(cfg, text="用 SimpleRemote 启动", command=self._on_launch_simpleremote_direct)
        btn_launch_sr.grid(row=0, column=5, sticky=tk.E, padx=(6, 0), pady=3)
        self._action_buttons.extend([btn_new_acct, btn_reset_pw, btn_launch_sr])

        ttk.Label(cfg, text="本地回环地址：").grid(row=1, column=0, sticky=tk.W, pady=3)
        lp_entry = ttk.Entry(cfg, textvariable=self.loopback_var, width=16)
        lp_entry.grid(row=1, column=1, sticky=tk.W, padx=(0, 8), pady=3)
        lp_entry.bind("<FocusOut>", lambda _e: self.refresh_status())

        ttk.Label(cfg, text="连接渠道：").grid(row=1, column=2, sticky=tk.E, padx=(4, 4), pady=3)
        self.channel_combo = ttk.Combobox(
            cfg,
            textvariable=self.rdp_channel_var,
            state="readonly",
            values=[
                "Windows 远程桌面 (mstsc)",
                "SimpleRemote（外部多标签客户端）",
            ],
            width=26,
        )
        self.channel_combo.grid(row=1, column=3, sticky=tk.EW, padx=(0, 8), pady=3)
        self.channel_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_status())

        ttk.Label(cfg, text="单用户会话策略：").grid(row=1, column=4, sticky=tk.E, padx=(4, 4), pady=3)
        self.single_session_combo = ttk.Combobox(
            cfg,
            textvariable=self.single_session_var,
            state="readonly",
            values=[
                "1 - 已启用（单用户单会话，教程推荐）",
                "0 - 已禁用（允许同账号多会话）",
            ],
            width=28,
        )
        self.single_session_combo.grid(row=1, column=5, sticky=tk.EW, pady=3)

        top_actions = ttk.Frame(cfg)
        top_actions.grid(row=2, column=0, columnspan=6, sticky=tk.EW, pady=(6, 0))
        self.progress_label = ttk.Label(top_actions, textvariable=self.workflow_progress_var, foreground="#1E40AF")
        self.progress_label.pack(side=tk.LEFT)

        btn_run_pending = ttk.Button(
            top_actions,
            text="一键执行未完成步骤（跳过已完成，命令优先）",
            command=self._on_run_incomplete_workflow,
        )
        btn_run_pending.pack(side=tk.RIGHT, padx=(6, 0))
        btn_refresh_wf = ttk.Button(top_actions, text="刷新全流程检测", command=self.refresh_status)
        btn_refresh_wf.pack(side=tk.RIGHT, padx=(6, 0))
        btn_dump_wf = ttk.Button(top_actions, text="输出检测报告到日志", command=self._on_log_workflow_report)
        btn_dump_wf.pack(side=tk.RIGHT)
        self._action_buttons.extend([btn_run_pending, btn_refresh_wf, btn_dump_wf])

        # 2. 账户密码过期专项检测栏
        pwd_frame = ttk.LabelFrame(parent, text="账户密码过期检测（防止本地账户 42 天后密码过期导致无法远程登录）", padding=8)
        pwd_frame.pack(fill=tk.X, pady=(0, 8))
        pwd_frame.columnconfigure(0, weight=1)

        self.pwd_banner_label = ttk.Label(pwd_frame, textvariable=self.pwd_banner_var, anchor=tk.W, wraplength=800)
        self.pwd_banner_label.grid(row=0, column=0, sticky=tk.EW, padx=(0, 8))
        self.pwd_fix_btn = ttk.Button(
            pwd_frame,
            text="命令设为密码永不过期",
            command=lambda: self._on_run_single_step("password_expiry"),
        )
        self.pwd_fix_btn.grid(row=0, column=1, sticky=tk.E)
        self._action_buttons.append(self.pwd_fix_btn)

        # 3. 7 步流程清单区
        steps_frame = ttk.LabelFrame(parent, text="逐步流程检测与执行（已完成步骤自动跳过，不重复执行）", padding=8)
        steps_frame.pack(fill=tk.BOTH, expand=True)
        steps_frame.columnconfigure(2, weight=1)

        headers = [("步骤", 20), ("状态", 16), ("检测摘要", 0), ("命令执行（优先）", 18), ("备用/页面入口", 18)]
        for col, (h_text, w) in enumerate(headers):
            lbl = ttk.Label(steps_frame, text=h_text, font=("Microsoft YaHei UI", 9, "bold"))
            if w:
                lbl.configure(width=w)
            lbl.grid(row=0, column=col, sticky=tk.W, padx=4, pady=(0, 4))

        step_defs = [
            ("account", "1. 准备多开本地账户"),
            ("password_expiry", "2. 多开账户密码过期检测"),
            ("rdp_user_access", "3. 开启远程桌面并授权用户"),
            ("group_policy", "4. 配置远程桌面本地组策略"),
            ("rdpwrap_install", "5. 安装 RDP Wrapper 补丁"),
            ("rdpwrap_ini", "6. 校验/修补 INI 与服务运行"),
            ("connect_local_rdp", "7. 连接本地远程桌面"),
        ]
        for idx, (sid, title) in enumerate(step_defs, start=1):
            title_lbl = ttk.Label(steps_frame, text=title, anchor=tk.W)
            title_lbl.grid(row=idx, column=0, sticky=tk.W, padx=4, pady=3)

            status_var = tk.StringVar(value="检测中...")
            status_lbl = ttk.Label(steps_frame, textvariable=status_var, width=15, anchor=tk.W)
            status_lbl.grid(row=idx, column=1, sticky=tk.W, padx=4, pady=3)

            summary_var = tk.StringVar(value="...")
            summary_lbl = ttk.Label(steps_frame, textvariable=summary_var, anchor=tk.W, wraplength=430)
            summary_lbl.grid(row=idx, column=2, sticky=tk.EW, padx=4, pady=3)

            auto_btn = ttk.Button(
                steps_frame,
                text="执行",
                width=18,
                command=lambda s=sid: self._on_run_single_step(s),
            )
            auto_btn.grid(row=idx, column=3, padx=3, pady=2)

            manual_btn = ttk.Button(
                steps_frame,
                text="打开页面",
                width=18,
                command=lambda s=sid: self._on_open_step_page(s),
            )
            manual_btn.grid(row=idx, column=4, padx=3, pady=2)

            self._step_widgets[sid] = {
                "status_var": status_var,
                "status_lbl": status_lbl,
                "summary_var": summary_var,
                "auto_btn": auto_btn,
                "manual_btn": manual_btn,
            }
            self._action_buttons.extend([auto_btn, manual_btn])

    def _build_dependencies_tab(self, parent: ttk.Frame) -> None:
        # 1. 下载配置与一键操作
        top = ttk.LabelFrame(
            parent,
            text="一键下载外部依赖（运行时直连上游 GitHub 官方源按需拉取，不随 RDPFix 发行包打包第三方二进制）",
            padding=8,
        )
        top.pack(fill=tk.X, pady=(0, 8))
        top.columnconfigure(1, weight=1)

        self._add_path_row(top, 0, "RDP Wrapper 目录：", self.rdpwrap_dir_var, is_dir=True)
        self._add_path_row(top, 1, "OffsetFinder 目录：", self.offset_dir_var, is_dir=True)
        self._add_path_row(
            top,
            2,
            "SimpleRemote 路径：",
            self.simpleremote_path_var,
            is_dir=False,
            filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")],
        )

        ttk.Label(top, text="GitHub 镜像前缀(可选)：", width=20, anchor=tk.W).grid(row=3, column=0, sticky=tk.W, pady=2)
        ttk.Entry(top, textvariable=self.mirror_prefix_var).grid(row=3, column=1, sticky=tk.EW, padx=(0, 6), pady=2)
        ttk.Label(top, text="留空直连官方源", foreground="#666666").grid(row=3, column=2, sticky=tk.W, pady=2)

        action_bar = ttk.Frame(top)
        action_bar.grid(row=4, column=0, columnspan=3, sticky=tk.EW, pady=(6, 0))
        ttk.Checkbutton(
            action_bar,
            text="包含可选依赖（最新社区 rdpwrap.ini、SimpleRemote）",
            variable=self.include_optional_deps_var,
        ).pack(side=tk.LEFT)
        btn_dl_missing = ttk.Button(
            action_bar,
            text="一键下载缺失依赖（跳过已就绪）",
            command=self._on_download_missing_deps,
        )
        btn_dl_missing.pack(side=tk.RIGHT, padx=(6, 0))
        btn_recheck_deps = ttk.Button(action_bar, text="刷新依赖状态", command=self.refresh_status)
        btn_recheck_deps.pack(side=tk.RIGHT)
        self._action_buttons.extend([btn_dl_missing, btn_recheck_deps])

        # 2. 依赖列表
        tbl = ttk.LabelFrame(parent, text="外部依赖明细与来源校验（HTTPS 白名单 + Zip-Slip 防护 + SHA-256 记录）", padding=8)
        tbl.pack(fill=tk.BOTH, expand=True)
        tbl.columnconfigure(2, weight=1)

        ttk.Label(tbl, textvariable=self.deps_summary_var, foreground="#1E40AF").grid(
            row=0, column=0, columnspan=5, sticky=tk.W, pady=(0, 6)
        )

        headers = [("依赖组件", 24), ("状态", 12), ("检测详情与部署目标", 0), ("下载 / 更新", 14), ("官方上游", 12)]
        for col, (h_text, w) in enumerate(headers):
            lbl = ttk.Label(tbl, text=h_text, font=("Microsoft YaHei UI", 9, "bold"))
            if w:
                lbl.configure(width=w)
            lbl.grid(row=1, column=col, sticky=tk.W, padx=4, pady=(0, 4))

        for idx, dep_id in enumerate(deps.DEPENDENCY_ORDER, start=2):
            spec = deps.DEPENDENCY_SPECS[dep_id]
            req_tag = "必选" if spec.required else "可选"
            ttk.Label(tbl, text=f"{spec.name} ({req_tag})", anchor=tk.W).grid(
                row=idx, column=0, sticky=tk.W, padx=4, pady=4
            )

            st_var = tk.StringVar(value="检测中...")
            st_lbl = ttk.Label(tbl, textvariable=st_var, width=12, anchor=tk.W)
            st_lbl.grid(row=idx, column=1, sticky=tk.W, padx=4, pady=4)

            sum_var = tk.StringVar(value=spec.description)
            ttk.Label(tbl, textvariable=sum_var, anchor=tk.W, wraplength=430).grid(
                row=idx, column=2, sticky=tk.EW, padx=4, pady=4
            )

            dl_btn = ttk.Button(
                tbl,
                text="下载",
                width=14,
                command=lambda d=dep_id: self._on_download_single_dep(d),
            )
            dl_btn.grid(row=idx, column=3, padx=3, pady=3)

            open_btn = ttk.Button(
                tbl,
                text="打开官方页",
                width=12,
                command=lambda u=spec.homepage_url: webbrowser.open(u),
            )
            open_btn.grid(row=idx, column=4, padx=3, pady=3)

            self._dep_widgets[dep_id] = {
                "status_var": st_var,
                "status_lbl": st_lbl,
                "summary_var": sum_var,
                "dl_btn": dl_btn,
            }
            self._action_buttons.extend([dl_btn, open_btn])

        ttk.Label(
            tbl,
            text="说明：若下载 RDP Wrapper 时被安全软件误报拦截，或写入 Program Files 权限不足，请以管理员身份运行并检查 Windows Defender 记录。",
            foreground="#666666",
            wraplength=960,
        ).grid(row=len(deps.DEPENDENCY_ORDER) + 2, column=0, columnspan=5, sticky=tk.W, pady=(8, 0))

    def _build_advanced_tab(self, parent: ttk.Frame) -> None:
        # 1. 路径配置区
        path_frame = ttk.LabelFrame(parent, text="工具与系统路径", padding=10)
        path_frame.pack(fill=tk.X, pady=(0, 8))
        path_frame.columnconfigure(1, weight=1)

        self._add_path_row(path_frame, 0, "RDP Wrapper 目录：", self.rdpwrap_dir_var, is_dir=True)
        self._add_path_row(path_frame, 1, "OffsetFinder 目录：", self.offset_dir_var, is_dir=True)
        self._add_path_row(path_frame, 2, "系统 termsrv.dll：", self.termsrv_var, is_dir=False)
        self._add_path_row(
            path_frame,
            3,
            "SimpleRemote 路径：",
            self.simpleremote_path_var,
            is_dir=False,
            filetypes=[("可执行文件", "*.exe"), ("所有文件", "*.*")],
        )

        # 2. 状态总览区
        status_frame = ttk.LabelFrame(parent, text="当前环境与检测状态", padding=10)
        status_frame.pack(fill=tk.X, pady=(0, 8))
        status_frame.columnconfigure(1, weight=1)

        rows = [
            ("运行权限 / 架构：", self.status_admin_var),
            ("termsrv.dll 版本：", self.status_ver_var),
            ("RDP Wrapper 安装：", self.status_install_var),
            ("INI 支持判定：", self.status_ini_var),
            ("TermService / 3389：", self.status_svc_var),
        ]
        self._status_labels: dict[str, ttk.Label] = {}
        for idx, (label_text, var) in enumerate(rows):
            ttk.Label(status_frame, text=label_text, width=18, anchor=tk.W).grid(
                row=idx, column=0, sticky=tk.W, pady=2
            )
            lbl = ttk.Label(status_frame, textvariable=var, anchor=tk.W)
            lbl.grid(row=idx, column=1, sticky=tk.EW, pady=2)
            self._status_labels[label_text] = lbl

        # 3. 操作按钮区
        btn_frame = ttk.LabelFrame(parent, text="RDP Wrapper 自动化与分步操作", padding=10)
        btn_frame.pack(fill=tk.X)

        btn_specs = [
            ("一键全自动（安装 → 检测 → 必要时修补）", self._on_auto_all),
            ("1. 安装 (RDPWInst -i)", self._on_install),
            ("2. 检测 INI 状态", self._on_check_only),
            ("3. 修补 INI 并重启", self._on_patch_only),
            ("重启服务 (RDPWInst -r)", self._on_restart),
            ("卸载 (RDPWInst -u)", self._on_uninstall),
            ("刷新状态", self.refresh_status),
        ]
        for i, (text, cmd) in enumerate(btn_specs):
            btn = ttk.Button(btn_frame, text=text, command=cmd)
            if i == 0:
                btn.grid(row=0, column=0, columnspan=3, sticky=tk.EW, padx=3, pady=(0, 6))
            else:
                r = 1 + (i - 1) // 3
                c = (i - 1) % 3
                btn.grid(row=r, column=c, sticky=tk.EW, padx=3, pady=3)
            self._action_buttons.append(btn)
        for c in range(3):
            btn_frame.columnconfigure(c, weight=1)

    def _add_path_row(
        self,
        parent: ttk.LabelFrame,
        row: int,
        label: str,
        var: tk.StringVar,
        is_dir: bool,
        filetypes: Optional[list[tuple[str, str]]] = None,
    ) -> None:
        ttk.Label(parent, text=label, width=20, anchor=tk.W).grid(row=row, column=0, sticky=tk.W, pady=2)
        ttk.Entry(parent, textvariable=var).grid(row=row, column=1, sticky=tk.EW, padx=(0, 6), pady=2)

        def browse() -> None:
            if is_dir:
                chosen = filedialog.askdirectory(initialdir=var.get() or "C:\\")
            else:
                chosen = filedialog.askopenfilename(
                    initialdir=str(Path(var.get()).parent),
                    filetypes=filetypes or [("DLL 文件", "*.dll"), ("所有文件", "*.*")],
                )
            if chosen:
                var.set(chosen)
                self.refresh_status()

        ttk.Button(parent, text="浏览...", width=8, command=browse).grid(row=row, column=2, pady=2)

    def _get_selected_account_name(self) -> Optional[str]:
        raw = self.target_account_var.get().strip()
        if not raw:
            return None
        return self._account_display_to_name.get(raw, raw)

    def _get_selected_channel(self) -> str:
        return (
            wf.RDP_CHANNEL_SIMPLEREMOTE
            if self.rdp_channel_var.get().strip().lower().startswith("simpleremote")
            else wf.RDP_CHANNEL_MSTSC
        )

    def _get_simpleremote_path(self) -> Path:
        raw = self.simpleremote_path_var.get().strip()
        return Path(raw) if raw else DEFAULT_SIMPLEREMOTE_PATH

    def _get_single_session_mode(self) -> int:
        return 0 if self.single_session_var.get().strip().startswith("0") else 1

    def log(self, message: str) -> None:
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] {message}"
        self._log_queue.put(line)
        try:
            with self._log_file.open("a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass

    def _drain_log_queue(self) -> None:
        flushed = False
        while True:
            try:
                line = self._log_queue.get_nowait()
            except queue.Empty:
                break
            self.log_text.configure(state=tk.NORMAL)
            self.log_text.insert(tk.END, line + "\n")
            flushed = True
        if flushed:
            self.log_text.see(tk.END)
            self.log_text.configure(state=tk.DISABLED)
        self.after(100, self._drain_log_queue)

    def _clear_log(self) -> None:
        self.log_text.configure(state=tk.NORMAL)
        self.log_text.delete("1.0", tk.END)
        self.log_text.configure(state=tk.DISABLED)

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        state = tk.DISABLED if busy else tk.NORMAL
        for btn in self._action_buttons:
            btn.configure(state=state)
        if not busy and self._last_wf_snapshot is not None:
            self._apply_workflow_button_states(self._last_wf_snapshot)

    def _get_paths(self) -> tuple[Path, Path, Path]:
        return (
            Path(self.rdpwrap_dir_var.get().strip()),
            Path(self.offset_dir_var.get().strip()),
            Path(self.termsrv_var.get().strip()),
        )

    def _require_admin_or_prompt(self, action_name: str) -> bool:
        if not is_64bit_windows():
            messagebox.showerror("环境不匹配", "本工具仅支持 64 位 Windows 运行环境。")
            return False
        if is_admin():
            return True
        yes = messagebox.askyesno(
            "需要管理员权限",
            f"执行“{action_name}”需要管理员权限（用于配置用户/组策略、安装或修补 RDP Wrapper 及重启 TermService）。\n\n"
            "是否立即请求 UAC 提权并重新启动本程序？",
        )
        if yes:
            self._on_elevate()
        return False

    def _on_elevate(self) -> None:
        if relaunch_as_admin():
            self.destroy()
        else:
            messagebox.showwarning("提权取消", "未能以管理员身份重启（用户取消了 UAC 或系统拒绝）。")

    def _run_in_worker(self, name: str, fn: Callable[[], None]) -> None:
        if self._busy:
            return
        self._set_busy(True)

        def worker() -> None:
            try:
                self.log(f"========== 开始：{name} ==========")
                fn()
                self.log(f"========== 完成：{name} ==========")
            except Exception as exc:
                self.log(f"[错误] {name} 失败：{exc}")
                self.after(0, lambda e=exc: messagebox.showerror(f"{name}失败", str(e)))
            finally:
                self.after(0, lambda: self._set_busy(False))
                self.after(50, self.refresh_status)

        threading.Thread(target=worker, daemon=True).start()

    def _apply_workflow_button_states(self, wf_snap: wf.WorkflowSnapshot) -> None:
        for st in wf_snap.steps:
            w = self._step_widgets.get(st.step_id)
            if not w:
                continue
            auto_btn: ttk.Button = w["auto_btn"]  # type: ignore[assignment]
            manual_btn: ttk.Button = w["manual_btn"]  # type: ignore[assignment]
            auto_btn.configure(text=st.auto_action_label)
            manual_btn.configure(text=st.manual_action_label)
            if self._busy:
                auto_btn.configure(state=tk.DISABLED)
                manual_btn.configure(state=tk.DISABLED)
            else:
                manual_btn.configure(state=tk.NORMAL)
                # 已完成步骤禁用执行按钮，避免重复执行；缺少前提工具时禁用命令按钮以引导点击右侧“打开页面”
                if st.completed or (not st.can_auto_fix and st.step_id != "account"):
                    auto_btn.configure(state=tk.DISABLED)
                else:
                    auto_btn.configure(state=tk.NORMAL)

        pwd_step = next((s for s in wf_snap.steps if s.step_id == "password_expiry"), None)
        if pwd_step and not self._busy:
            if pwd_step.completed:
                self.pwd_fix_btn.configure(text="密码无过期风险", state=tk.DISABLED)
            elif pwd_step.can_auto_fix:
                self.pwd_fix_btn.configure(text="命令设为密码永不过期", state=tk.NORMAL)
            else:
                self.pwd_fix_btn.configure(text="请先选定多开账户", state=tk.DISABLED)

    def refresh_status(self) -> None:
        rdpwrap_dir, offset_dir, termsrv_path = self._get_paths()
        sr_path = self._get_simpleremote_path()
        channel = self._get_selected_channel()
        snap = collect_snapshot(rdpwrap_dir, offset_dir, termsrv_path)
        selected_acct = self._get_selected_account_name()
        loopback = self.loopback_var.get().strip() or wf.DEFAULT_LOOPBACK_IP
        wf_snap = wf.collect_workflow_snapshot(
            env=snap,
            target_account=selected_acct,
            loopback_target=loopback,
            rdp_channel=channel,
            simpleremote_path=sr_path,
        )
        self._last_wf_snapshot = wf_snap

        # 更新外部依赖状态面板
        dep_statuses = deps.check_all_dependencies(rdpwrap_dir, offset_dir, sr_path)
        self._last_dep_statuses = dep_statuses
        req_total = sum(1 for d in dep_statuses if d.required)
        req_ready = sum(1 for d in dep_statuses if d.required and d.ready)
        all_ready = sum(1 for d in dep_statuses if d.ready)
        self.deps_summary_var.set(
            f"依赖就绪统计：必选 {req_ready}/{req_total} 已就绪，总计 {all_ready}/{len(dep_statuses)} 已就绪"
        )
        for ds in dep_statuses:
            dw = self._dep_widgets.get(ds.dep_id)
            if not dw:
                continue
            st_var: tk.StringVar = dw["status_var"]  # type: ignore[assignment]
            st_lbl: ttk.Label = dw["status_lbl"]  # type: ignore[assignment]
            sum_var: tk.StringVar = dw["summary_var"]  # type: ignore[assignment]
            dl_btn: ttk.Button = dw["dl_btn"]  # type: ignore[assignment]
            st_var.set("[已就绪]" if ds.ready else ("[缺失]" if ds.required else "[未下载]"))
            st_lbl.configure(
                foreground="#0B7A0B" if ds.ready else ("#C62828" if ds.required else "#B54708")
            )
            sum_var.set(f"{ds.summary}（{ds.license_note}）")
            dl_btn.configure(text="重新下载/更新" if ds.ready else "立即下载")

        # 更新多开账户下拉框
        self._account_display_to_name.clear()
        combo_values: list[str] = []
        selected_display = ""
        for a in wf_snap.accounts:
            if a.is_builtin or not a.enabled:
                continue
            tags: list[str] = []
            if a.is_current_user:
                tags.append("当前登录")
            if a.in_rdp_group:
                tags.append("RDP组")
            if not a.password_ok:
                tags.append("密码已过期!" if a.expiry_state in ("expired", "must_change") else "密码会过期")
            else:
                tags.append("密码永不过期")
            if a.is_sandbox:
                tags.append("沙箱")
            disp = f"{a.name}  [{' | '.join(tags)}]"
            self._account_display_to_name[disp] = a.name
            combo_values.append(disp)
            if wf_snap.target_account and a.name.lower() == wf_snap.target_account.lower():
                selected_display = disp

        self.account_combo.configure(values=combo_values)
        if selected_display:
            self.target_account_var.set(selected_display)
        elif not combo_values:
            self.target_account_var.set("")

        # 更新进度与密码过期横幅
        prereq_done = sum(1 for st in wf_snap.steps[:6] if st.completed)
        total_done = sum(1 for st in wf_snap.steps if st.completed)
        self.workflow_progress_var.set(
            f"前置准备进度：{prereq_done}/6 已完成（总计 {total_done}/7） | "
            f"系统最大密码期限：{'永不过期' if wf_snap.max_password_age_days is None else f'{wf_snap.max_password_age_days} 天'}"
        )

        pwd_step = next(s for s in wf_snap.steps if s.step_id == "password_expiry")
        self.pwd_banner_var.set(pwd_step.summary)
        self.pwd_banner_label.configure(
            foreground="#0B7A0B"
            if pwd_step.completed
            else ("#C62828" if "已过期" in pwd_step.status_label else "#B54708")
        )

        # 更新 7 步清单 UI
        for st in wf_snap.steps:
            w = self._step_widgets.get(st.step_id)
            if not w:
                continue
            status_var: tk.StringVar = w["status_var"]  # type: ignore[assignment]
            status_lbl: ttk.Label = w["status_lbl"]  # type: ignore[assignment]
            summary_var: tk.StringVar = w["summary_var"]  # type: ignore[assignment]
            status_var.set(f"[{st.status_label}]")
            if st.completed:
                status_lbl.configure(foreground="#0B7A0B")
            elif st.status_label == "待手动连接":
                status_lbl.configure(foreground="#1D4ED8")
            else:
                status_lbl.configure(foreground="#C62828")
            summary_var.set(st.summary)

        self._apply_workflow_button_states(wf_snap)

        # 更新高级管理页的 5 项环境状态
        arch_txt = "64位 Windows" if snap.is_64bit_windows else "非 64 位 Windows（不支持）"
        adm_txt = "管理员" if snap.is_admin else "普通用户（执行安装/修补前需提权）"
        self.status_admin_var.set(f"{adm_txt} | {arch_txt}")
        self._status_labels["运行权限 / 架构："].configure(
            foreground="#0B7A0B" if (snap.is_admin and snap.is_64bit_windows) else "#B54708"
        )

        if snap.termsrv:
            ver_txt = f"{snap.termsrv.fixed_version} (VS_FIXEDFILEINFO)"
            if snap.termsrv.string_version and snap.termsrv.string_version != snap.termsrv.fixed_version:
                ver_txt += f" | StringFileInfo: {snap.termsrv.string_version}"
            self.status_ver_var.set(ver_txt)
        else:
            self.status_ver_var.set(f"读取失败: {snap.error}")

        mode_map = {
            "rdpwrap": f"已安装 ({snap.service.service_dll})",
            "native": f"未安装，当前为系统原生 ({snap.service.service_dll})",
            "third_party": f"冲突：第三方 ServiceDll ({snap.service.service_dll})",
            "unknown": "未知（无法读取 ServiceDll）",
        }
        self.status_install_var.set(mode_map.get(snap.service.installed_mode, snap.service.service_dll))
        self._status_labels["RDP Wrapper 安装："].configure(
            foreground="#0B7A0B"
            if snap.service.installed_mode == "rdpwrap"
            else ("#C62828" if snap.service.installed_mode == "third_party" else "#333333")
        )

        if snap.ini_check:
            self.status_ini_var.set(snap.ini_check.summary)
            self._status_labels["INI 支持判定："].configure(
                foreground="#0B7A0B" if snap.ini_check.supported else "#C62828"
            )
        else:
            self.status_ini_var.set(f"无法检测: {snap.error}")
            self._status_labels["INI 支持判定："].configure(foreground="#C62828")

        port_txt = "3389 监听中" if snap.service.port_3389_listening else "3389 未监听"
        self.status_svc_var.set(f"TermService={snap.service.state} (PID={snap.service.pid}) | {port_txt}")
        self._status_labels["TermService / 3389："].configure(
            foreground="#0B7A0B"
            if (snap.service.state == "RUNNING" and snap.service.port_3389_listening)
            else "#C62828"
        )

    # ---- 全流程向导按钮事件 ----

    def _on_log_workflow_report(self) -> None:
        self.refresh_status()
        if self._last_wf_snapshot is None:
            return
        self.log("========== 全流程与密码过期检测报告 ==========")
        for line in format_workflow_report(self._last_wf_snapshot).splitlines():
            self.log(line)

    def _on_create_account(self) -> None:
        if not self._require_admin_or_prompt("新建多开本地账户"):
            return
        dlg = _CreateAccountDialog(self)
        self.wait_window(dlg)
        if dlg.result is None:
            return
        uname, pw, add_rdp, never_exp = dlg.result

        def task() -> None:
            created = wf.create_local_rdp_account(
                username=uname,
                password=pw,
                add_to_rdp_group=add_rdp,
                password_never_expires=never_exp,
                log=self.log,
            )
            self.after(0, lambda n=created.name: self.target_account_var.set(n))

        self._run_in_worker(f"命令新建多开账户 ({uname})", task)

    def _on_reset_password(self) -> None:
        acct = self._get_selected_account_name()
        if not acct:
            messagebox.showinfo("提示", "请先在下拉框中选择一个多开目标账户。")
            return
        if not self._require_admin_or_prompt(f"重置账户 {acct} 密码"):
            return
        dlg = _ResetPasswordDialog(self, acct)
        self.wait_window(dlg)
        if dlg.result is None:
            return
        new_pw, never_exp = dlg.result
        self._run_in_worker(
            f"重置账户密码 ({acct})",
            lambda: wf.reset_local_account_password(acct, new_pw, never_exp, self.log),
        )

    def _on_open_step_page(self, step_id: str) -> None:
        rdpwrap_dir, offset_dir, _ = self._get_paths()
        try:
            wf.open_step_manual_page(
                step_id,
                rdpwrap_dir,
                offset_dir,
                self.log,
                rdp_channel=self._get_selected_channel(),
                simpleremote_path=self._get_simpleremote_path(),
            )
        except Exception as exc:
            self.log(f"[错误] 打开对应页面失败：{exc}")
            messagebox.showerror("打开页面失败", str(exc))

    def _on_launch_simpleremote_direct(self) -> None:
        loopback = self.loopback_var.get().strip() or wf.DEFAULT_LOOPBACK_IP
        ok, msg = wf.validate_loopback_address(loopback)
        if not ok:
            messagebox.showerror("回环地址无效", msg)
            return
        sr_path = self._get_simpleremote_path()
        acct = self._get_selected_account_name()
        if not sr_path.exists():
            yes = messagebox.askyesno(
                "未找到 SimpleRemote",
                f"在以下路径未找到 SimpleRemote.exe：\n{sr_path}\n\n"
                "是否立即通过「一键下载依赖」从 GitHub 上游自动下载？",
            )
            if yes:
                self._on_download_single_dep("simpleremote")
            return
        try:
            wf.launch_simpleremote(
                simpleremote_path=sr_path,
                loopback_target=loopback,
                username=acct,
                log=self.log,
            )
        except Exception as exc:
            self.log(f"[错误] 启动 SimpleRemote 失败：{exc}")
            messagebox.showerror("启动 SimpleRemote 失败", str(exc))

    def _on_download_single_dep(self, dep_id: str) -> None:
        rdpwrap_dir, offset_dir, _ = self._get_paths()
        sr_path = self._get_simpleremote_path()
        mirror = self.mirror_prefix_var.get().strip()
        need_admin = dep_id in ("rdpwrap", "rdpwrap_ini") and "program files" in str(rdpwrap_dir).lower()
        if need_admin and not self._require_admin_or_prompt(f"下载依赖至 {rdpwrap_dir}"):
            return
        existing = next((d for d in self._last_dep_statuses if d.dep_id == dep_id), None)
        force = bool(existing and existing.ready)
        if force and not messagebox.askyesno(
            "确认重新下载/更新",
            f"「{deps.DEPENDENCY_SPECS[dep_id].name}」当前已就绪。\n是否从上游重新下载并覆盖更新？",
        ):
            return

        def task() -> None:
            res = deps.download_dependency(
                dep_id=dep_id,
                rdpwrap_dir=rdpwrap_dir,
                offset_finder_dir=offset_dir,
                simpleremote_path=sr_path,
                force=force,
                mirror_prefix=mirror,
                log=self.log,
            )
            self.log(f"[依赖下载] 完成：{res.name} ({res.action}) -> {res.target_path}")

        self._run_in_worker(f"下载依赖 ({deps.DEPENDENCY_SPECS[dep_id].name})", task)

    def _on_download_missing_deps(self) -> None:
        rdpwrap_dir, offset_dir, _ = self._get_paths()
        sr_path = self._get_simpleremote_path()
        include_opt = self.include_optional_deps_var.get()
        mirror = self.mirror_prefix_var.get().strip()

        statuses = deps.check_all_dependencies(rdpwrap_dir, offset_dir, sr_path)
        missing = [
            s for s in statuses if (not s.ready) and (include_opt or s.required)
        ]
        if not missing:
            self.log("[依赖下载] 所选范围的外部依赖均已就绪，无需重复下载。")
            messagebox.showinfo("依赖已全部就绪", "当前所选外部依赖均已就绪，无需重复下载。")
            return

        need_admin = any(
            s.dep_id in ("rdpwrap", "rdpwrap_ini") and "program files" in str(rdpwrap_dir).lower()
            for s in missing
        )
        if need_admin and not self._require_admin_or_prompt("下载依赖至 Program Files"):
            return

        def task() -> None:
            results = deps.download_missing_dependencies(
                rdpwrap_dir=rdpwrap_dir,
                offset_finder_dir=offset_dir,
                simpleremote_path=sr_path,
                include_optional=include_opt,
                force=False,
                mirror_prefix=mirror,
                log=self.log,
            )
            dl_cnt = sum(1 for r in results if r.action in ("downloaded", "updated"))
            skip_cnt = sum(1 for r in results if r.action == "skipped")
            self.log(f"[依赖下载] 汇总：新下载 {dl_cnt} 项，跳过已就绪 {skip_cnt} 项。")

        self._run_in_worker("一键下载缺失依赖", task)

    def _on_run_single_step(self, step_id: str) -> None:
        if step_id == "account":
            self._on_create_account()
            return
        if step_id == "connect_local_rdp":
            loopback = self.loopback_var.get().strip() or wf.DEFAULT_LOOPBACK_IP
            ok, msg = wf.validate_loopback_address(loopback)
            if not ok:
                messagebox.showerror("回环地址无效", msg)
                return
            acct = self._get_selected_account_name()
            channel = self._get_selected_channel()
            sr_path = self._get_simpleremote_path()
            try:
                wf.launch_local_rdp_by_channel(
                    channel=channel,
                    loopback_target=loopback,
                    username=acct,
                    simpleremote_path=sr_path,
                    log=self.log,
                )
            except Exception as exc:
                self.log(f"[错误] 启动远程桌面连接失败：{exc}")
                messagebox.showerror("启动连接失败", str(exc))
            return

        if not self._require_admin_or_prompt(f"执行步骤 {step_id}"):
            return
        rdpwrap_dir, offset_dir, termsrv_path = self._get_paths()
        acct = self._get_selected_account_name()
        loopback = self.loopback_var.get().strip() or wf.DEFAULT_LOOPBACK_IP
        ss_mode = self._get_single_session_mode()
        channel = self._get_selected_channel()
        sr_path = self._get_simpleremote_path()

        def task() -> None:
            execute_workflow_step_command(
                step_id=step_id,
                rdpwrap_dir=rdpwrap_dir,
                offset_finder_dir=offset_dir,
                termsrv_path=termsrv_path,
                target_account=acct,
                loopback_target=loopback,
                single_session_mode=ss_mode,
                log=self.log,
                open_page_on_fallback=True,
                rdp_channel=channel,
                simpleremote_path=sr_path,
            )

        self._run_in_worker(f"执行流程步骤 ({step_id})", task)

    def _on_run_incomplete_workflow(self) -> None:
        self.refresh_status()
        snap = self._last_wf_snapshot
        if snap is None:
            return
        pending_prereqs = [s for s in snap.steps[:6] if not s.completed]
        if not pending_prereqs:
            # 前 6 步均已完成，检查步骤 7
            step7 = snap.steps[6]
            if step7.completed:
                self.log("[流程] 全部 7 个环节均已完成，不重复执行。")
                messagebox.showinfo("流程已完成", "全部 7 个环节均已完成，无需重复执行。")
                return
            yes = messagebox.askyesno(
                "前置步骤已全部完成",
                f"前 6 步已全部完成！\n\n是否立即启动本地远程桌面连接 ({snap.loopback_target}) 交由您手动登录？",
            )
            if yes:
                self._on_run_single_step("connect_local_rdp")
            return

        # 若步骤 1 未完成，先弹窗引导命令新建账户
        if any(s.step_id == "account" for s in pending_prereqs):
            if not self._require_admin_or_prompt("新建多开本地账户并继续执行未完成步骤"):
                return
            dlg = _CreateAccountDialog(self)
            self.wait_window(dlg)
            if dlg.result is None:
                self.log("[流程] 已取消新建账户；您也可点击步骤 1 的「打开本地用户和组」手动创建。")
                return
            uname, pw, add_rdp, never_exp = dlg.result
            rdpwrap_dir, offset_dir, termsrv_path = self._get_paths()
            loopback = self.loopback_var.get().strip() or wf.DEFAULT_LOOPBACK_IP
            ss_mode = self._get_single_session_mode()

            channel = self._get_selected_channel()
            sr_path = self._get_simpleremote_path()

            def task_with_create() -> None:
                created = wf.create_local_rdp_account(uname, pw, add_rdp, never_exp, self.log)
                self.after(0, lambda n=created.name: self.target_account_var.set(n))
                run_incomplete_workflow_steps(
                    rdpwrap_dir=rdpwrap_dir,
                    offset_finder_dir=offset_dir,
                    termsrv_path=termsrv_path,
                    target_account=created.name,
                    loopback_target=loopback,
                    single_session_mode=ss_mode,
                    log=self.log,
                    include_launch_rdp=False,
                    open_page_on_fallback=True,
                    rdp_channel=channel,
                    simpleremote_path=sr_path,
                )

            self._run_in_worker("一键执行未完成步骤（含新建多开账户）", task_with_create)
            return

        if not self._require_admin_or_prompt("一键执行全部未完成步骤"):
            return
        rdpwrap_dir, offset_dir, termsrv_path = self._get_paths()
        acct = self._get_selected_account_name()
        loopback = self.loopback_var.get().strip() or wf.DEFAULT_LOOPBACK_IP
        ss_mode = self._get_single_session_mode()
        channel = self._get_selected_channel()
        sr_path = self._get_simpleremote_path()

        def task() -> None:
            final_snap = run_incomplete_workflow_steps(
                rdpwrap_dir=rdpwrap_dir,
                offset_finder_dir=offset_dir,
                termsrv_path=termsrv_path,
                target_account=acct,
                loopback_target=loopback,
                single_session_mode=ss_mode,
                log=self.log,
                include_launch_rdp=False,
                open_page_on_fallback=True,
                rdp_channel=channel,
                simpleremote_path=sr_path,
            )
            if all(s.completed for s in final_snap.steps[:6]) and not final_snap.steps[6].completed:
                ch_name = "SimpleRemote" if channel == wf.RDP_CHANNEL_SIMPLEREMOTE else f"mstsc ({loopback})"
                self.log(
                    f"[流程] 前 6 步已全部完成！点击步骤 7 通过 {ch_name} 启动即可开始本地远程登录。"
                )

        self._run_in_worker("一键执行未完成步骤（命令优先）", task)

    # ---- 高级管理按钮事件 ----

    def _on_check_only(self) -> None:
        rdpwrap_dir, offset_dir, termsrv_path = self._get_paths()

        def task() -> None:
            snap = collect_snapshot(rdpwrap_dir, offset_dir, termsrv_path)
            if snap.error or not snap.termsrv or not snap.ini_check:
                raise RuntimeError(snap.error or "无法读取系统版本或 ini 文件")
            self.log(
                f"[检测] termsrv.dll VS_FIXEDFILEINFO={snap.termsrv.fixed_version} "
                f"(StringFileInfo={snap.termsrv.string_version})"
            )
            self.log(f"[检测] ServiceDll={snap.service.service_dll} (模式={snap.service.installed_mode})")
            self.log(f"[检测] INI 结论: {snap.ini_check.summary}")
            for line in snap.ini_check.details:
                self.log(f"  - {line}")
            self.log(
                f"[检测] 服务状态: TermService={snap.service.state} (PID={snap.service.pid}), "
                f"3389监听={'是' if snap.service.port_3389_listening else '否'}"
            )

        self._run_in_worker("检测 INI 与服务状态", task)

    def _on_install(self) -> None:
        if not self._require_admin_or_prompt("安装 RDP Wrapper"):
            return
        rdpwrap_dir, _, _ = self._get_paths()
        self._run_in_worker("安装 RDP Wrapper", lambda: run_install_rdp_wrapper(rdpwrap_dir, self.log))

    def _on_patch_only(self) -> None:
        if not self._require_admin_or_prompt("修补 rdpwrap.ini 并重启服务"):
            return
        rdpwrap_dir, offset_dir, termsrv_path = self._get_paths()

        def task() -> None:
            tv = get_termsrv_version(termsrv_path)
            self.log(f"[修补] 目标 termsrv.dll 版本: {tv.fixed_version}")
            apply_ini_patch_and_restart(rdpwrap_dir, offset_dir, termsrv_path, tv.fixed_version, self.log)

        self._run_in_worker("修补 INI 并重启服务", task)

    def _on_restart(self) -> None:
        if not self._require_admin_or_prompt("重启 TermService"):
            return
        rdpwrap_dir, _, _ = self._get_paths()
        self._run_in_worker("重启 TermService", lambda: restart_termservice(rdpwrap_dir, self.log))

    def _on_uninstall(self) -> None:
        if not self._require_admin_or_prompt("卸载 RDP Wrapper"):
            return
        if not messagebox.askyesno("确认卸载", "确定要执行 RDPWInst.exe -u 卸载 RDP Wrapper 吗？"):
            return
        rdpwrap_dir, _, _ = self._get_paths()
        self._run_in_worker("卸载 RDP Wrapper", lambda: run_uninstall_rdp_wrapper(rdpwrap_dir, False, self.log))

    def _on_auto_all(self) -> None:
        if not self._require_admin_or_prompt("一键全自动（安装 → 检测 → 必要时修补）"):
            return
        rdpwrap_dir, offset_dir, termsrv_path = self._get_paths()

        def task() -> None:
            # 1. 安装
            run_install_rdp_wrapper(rdpwrap_dir, self.log)

            # 2. 检测
            tv = get_termsrv_version(termsrv_path)
            self.log(
                f"[检测] 当前系统 termsrv.dll 真实匹配版本 (VS_FIXEDFILEINFO): {tv.fixed_version} "
                f"(StringFileInfo: {tv.string_version})"
            )
            ini_path = rdpwrap_dir / "rdpwrap.ini"
            res = check_ini_support(ini_path, tv.fixed_version)
            self.log(f"[检测] 判定结果: {'支持' if res.supported else '不支持'} — {res.summary}")
            for line in res.details:
                self.log(f"  - {line}")

            # 3. 必要时修补
            if not res.supported:
                self.log("[流程] 检测到当前 build 不受支持，触发自动修补流程...")
                recheck, svc_status, backup_path = apply_ini_patch_and_restart(
                    rdpwrap_dir, offset_dir, termsrv_path, tv.fixed_version, self.log
                )
                self.log(
                    f"[完成] 修补成功！备份={backup_path.name}, "
                    f"TermService={svc_status.state}, 3389监听={svc_status.port_3389_listening}"
                )
            else:
                self.log("[流程] 当前 build 已受支持，无需修补；核验服务状态...")
                svc = query_termservice_status()
                if svc.state != "RUNNING" or not svc.port_3389_listening:
                    svc = restart_termservice(rdpwrap_dir, self.log)
                _log_rdpwrap_runtime_tail(rdpwrap_dir, self.log)
                self.log(
                    f"[完成] 全部就绪！TermService={svc.state}, 3389监听={svc.port_3389_listening}"
                )

        self._run_in_worker("一键全自动（安装 → 检测 → 必要时修补）", task)


# ============================================================================
# CLI 入口（支持 --check-only / --auto-elevate / 默认启动 GUI）
# ============================================================================

def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(description="RDPFix — 多用户本地远程桌面向导与 RDP Wrapper 管理工具")
    parser.add_argument("--rdpwrap-dir", type=Path, default=DEFAULT_RDPWRAP_DIR)
    parser.add_argument("--offset-finder-dir", type=Path, default=DEFAULT_OFFSET_FINDER_DIR)
    parser.add_argument("--termsrv", type=Path, default=DEFAULT_TERMSRV_PATH)
    parser.add_argument(
        "--simpleremote-path",
        type=Path,
        default=DEFAULT_SIMPLEREMOTE_PATH,
        help="SimpleRemote.exe 路径（默认 %%USERPROFILE%%\\Desktop\\SimpleRemote.exe）",
    )
    parser.add_argument(
        "--rdp-channel",
        type=str,
        choices=wf.VALID_RDP_CHANNELS,
        default=wf.RDP_CHANNEL_MSTSC,
        help="本地远程桌面启动渠道：mstsc（默认）或 simpleremote",
    )
    parser.add_argument("--account", type=str, default=None, help="指定多开目标本地账户名（默认自动识别）")
    parser.add_argument("--loopback", type=str, default=wf.DEFAULT_LOOPBACK_IP, help="本地回环地址（默认 127.0.0.2，禁止 127.0.0.1）")
    parser.add_argument(
        "--single-session-mode",
        type=int,
        choices=(0, 1),
        default=1,
        help="写入组策略时的 fSingleSessionPerUser 值：1=已启用(教程推荐)，0=已禁用(允许同账号多会话)",
    )
    parser.add_argument(
        "--launch-simpleremote",
        action="store_true",
        help="直接通过 SimpleRemote 渠道启动本地远程桌面客户端",
    )
    parser.add_argument(
        "--deps-check",
        action="store_true",
        help="无界面检测全部外部依赖就绪状态（退出码：0=必选已就绪，2=存在必选缺失）",
    )
    parser.add_argument(
        "--download-deps",
        action="store_true",
        help="无界面一键下载缺失的外部依赖（默认跳过已就绪项）",
    )
    parser.add_argument(
        "--dep",
        type=str,
        choices=("all",) + deps.DEPENDENCY_ORDER,
        default="all",
        help="配合 --download-deps 指定要下载的依赖项（默认 all）",
    )
    parser.add_argument(
        "--required-only",
        action="store_true",
        help="配合 --download-deps --dep all 使用：仅下载必选依赖（跳过可选依赖）",
    )
    parser.add_argument(
        "--force-download",
        action="store_true",
        help="配合 --download-deps 使用：强制重新下载并覆盖已就绪的依赖",
    )
    parser.add_argument(
        "--mirror-prefix",
        type=str,
        default="",
        help="可选 HTTPS GitHub 下载镜像前缀（留空直连 GitHub 官方源）",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="无界面执行只读环境与 INI 支持性检测，输出判定结果后退出",
    )
    parser.add_argument(
        "--run-all",
        action="store_true",
        help="无界面执行 RDP Wrapper 完整流程（安装 → 检测 → 必要时修补并重启），需管理员权限",
    )
    parser.add_argument(
        "--workflow-check",
        action="store_true",
        help="无界面执行多用户本地远程桌面 7 步全流程与账户密码过期只读检测",
    )
    parser.add_argument(
        "--workflow-run",
        action="store_true",
        help="无界面按命令优先原则执行全流程中未完成的前置步骤（已完成自动跳过），需管理员权限",
    )
    parser.add_argument(
        "--launch-rdp",
        action="store_true",
        help="配合 --workflow-run 使用：前置步骤全部完成后按 --rdp-channel 自动拉起本地远程桌面连接",
    )
    parser.add_argument(
        "--no-elevate",
        action="store_true",
        help="启动 GUI 时不自动弹出 UAC 提权（仍可在界面内点击按钮提权）",
    )
    args = parser.parse_args()

    if args.deps_check:
        statuses = deps.check_all_dependencies(args.rdpwrap_dir, args.offset_finder_dir, args.simpleremote_path)
        print(deps.format_dependency_report(statuses))
        return 0 if all(s.ready for s in statuses if s.required) else 2

    if args.download_deps:
        log = lambda m: print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {m}", flush=True)
        if args.dep == "all":
            deps.download_missing_dependencies(
                rdpwrap_dir=args.rdpwrap_dir,
                offset_finder_dir=args.offset_finder_dir,
                simpleremote_path=args.simpleremote_path,
                include_optional=(not args.required_only),
                force=args.force_download,
                mirror_prefix=args.mirror_prefix,
                log=log,
            )
        else:
            deps.download_dependency(
                dep_id=args.dep,
                rdpwrap_dir=args.rdpwrap_dir,
                offset_finder_dir=args.offset_finder_dir,
                simpleremote_path=args.simpleremote_path,
                force=args.force_download,
                mirror_prefix=args.mirror_prefix,
                log=log,
            )
        statuses = deps.check_all_dependencies(args.rdpwrap_dir, args.offset_finder_dir, args.simpleremote_path)
        print("")
        print(deps.format_dependency_report(statuses))
        return 0

    if args.launch_simpleremote:
        log = lambda m: print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {m}", flush=True)
        wf.launch_simpleremote(
            simpleremote_path=args.simpleremote_path,
            loopback_target=args.loopback,
            username=args.account,
            log=log,
        )
        return 0

    if args.workflow_check:
        env = collect_snapshot(args.rdpwrap_dir, args.offset_finder_dir, args.termsrv)
        wf_snap = wf.collect_workflow_snapshot(
            env=env,
            target_account=args.account,
            loopback_target=args.loopback,
            rdp_channel=args.rdp_channel,
            simpleremote_path=args.simpleremote_path,
        )
        print(format_workflow_report(wf_snap))
        return 0 if all(st.completed for st in wf_snap.steps[:6]) else 2

    if args.workflow_run:
        if not is_64bit_windows():
            print("[错误] 仅支持 64 位 Windows。")
            return 1
        if not is_admin():
            print("[错误] --workflow-run 需要以管理员权限运行。")
            return 1
        log = lambda m: print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {m}", flush=True)
        final_snap = run_incomplete_workflow_steps(
            rdpwrap_dir=args.rdpwrap_dir,
            offset_finder_dir=args.offset_finder_dir,
            termsrv_path=args.termsrv,
            target_account=args.account,
            loopback_target=args.loopback,
            single_session_mode=args.single_session_mode,
            log=log,
            include_launch_rdp=args.launch_rdp,
            open_page_on_fallback=False,
            rdp_channel=args.rdp_channel,
            simpleremote_path=args.simpleremote_path,
        )
        print("")
        print(format_workflow_report(final_snap))
        return 0 if all(st.completed for st in final_snap.steps[:6]) else 2

    if args.check_only:
        snap = collect_snapshot(args.rdpwrap_dir, args.offset_finder_dir, args.termsrv)
        print(f"64位 Windows : {snap.is_64bit_windows}")
        print(f"管理员权限   : {snap.is_admin}")
        if snap.termsrv:
            print(f"termsrv 版本 : {snap.termsrv.fixed_version} (StringFileInfo: {snap.termsrv.string_version})")
        print(f"ServiceDll   : {snap.service.service_dll} ({snap.service.installed_mode})")
        print(f"TermService  : {snap.service.state} (PID={snap.service.pid}), 3389监听={snap.service.port_3389_listening}")
        if snap.ini_check:
            print(f"INI 支持判定 : {'支持' if snap.ini_check.supported else '不支持'} | {snap.ini_check.summary}")
            for d in snap.ini_check.details:
                print(f"  - {d}")
            return 0 if snap.ini_check.supported else 2
        print(f"检测错误     : {snap.error}")
        return 1

    if args.run_all:
        if not is_64bit_windows():
            print("[错误] 仅支持 64 位 Windows。")
            return 1
        if not is_admin():
            print("[错误] --run-all 需要以管理员权限运行。")
            return 1
        log = lambda m: print(f"[{datetime.datetime.now().strftime('%H:%M:%S')}] {m}", flush=True)
        run_install_rdp_wrapper(args.rdpwrap_dir, log)
        tv = get_termsrv_version(args.termsrv)
        res = check_ini_support(args.rdpwrap_dir / "rdpwrap.ini", tv.fixed_version)
        log(f"[检测] {res.summary}")
        if not res.supported:
            apply_ini_patch_and_restart(args.rdpwrap_dir, args.offset_finder_dir, args.termsrv, tv.fixed_version, log)
        else:
            svc = query_termservice_status()
            if svc.state != "RUNNING" or not svc.port_3389_listening:
                restart_termservice(args.rdpwrap_dir, log)
        return 0

    # GUI 模式：若非管理员且未指定 --no-elevate，自动请求一次 UAC 提权，取消则降级以只读界面打开
    if is_64bit_windows() and not is_admin() and not args.no_elevate:
        if relaunch_as_admin(sys.argv[1:] + ["--no-elevate"]):
            return 0

    app = RDPWrapperManagerApp(
        rdpwrap_dir=args.rdpwrap_dir,
        offset_finder_dir=args.offset_finder_dir,
        termsrv_path=args.termsrv,
        initial_account=args.account,
        initial_loopback=args.loopback,
        single_session_mode=args.single_session_mode,
        rdp_channel=args.rdp_channel,
        simpleremote_path=args.simpleremote_path,
    )
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
