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
RDPFix 外部依赖状态检测与一键下载模块（纯 Python 标准库）

合规与安全原则：
  1. 本项目不复制、不内嵌、不随发行包分发任何第三方 .exe / .dll 二进制文件；
     仅在用户主动触发时，直接从各上游官方 GitHub Releases / Raw 源按需拉取。
  2. 下载 URL 校验：默认仅允许 HTTPS 及可信上游主机白名单（支持用户显式指定镜像前缀）。
  3. 解压安全：严格执行 Zip-Slip 路径穿越校验，记录 SHA-256 摘要，并自动备份现有 rdpwrap.ini。
  4. 幂等执行：默认跳过已就绪依赖（除非用户显式勾选强制更新/覆盖）。
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import io
import json
import re
import shutil
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Callable, Optional

LogFn = Callable[[str], None]

USER_AGENT = "RDPFix-DependencyManager/1.0 (+https://github.com/Dehowy/RDPFix)"
DEFAULT_TIMEOUT_SEC = 45

TRUSTED_HOSTS = {
    "github.com",
    "api.github.com",
    "raw.githubusercontent.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "codeload.github.com",
    "cdn.jsdelivr.net",
}

# ============================================================================
# 外部依赖官方来源定义
# ============================================================================

@dataclasses.dataclass(frozen=True)
class DependencySpec:
    dep_id: str
    name: str
    description: str
    required: bool
    homepage_url: str
    release_api_url: Optional[str]
    asset_regex: Optional[str]
    fallback_urls: tuple[str, ...]
    license_note: str


DEPENDENCY_SPECS: dict[str, DependencySpec] = {
    "rdpwrap": DependencySpec(
        dep_id="rdpwrap",
        name="RDP Wrapper",
        description="RDPWInst.exe / RDPConf.exe / RDPCheck.exe 核心安装包",
        required=True,
        homepage_url="https://github.com/stascorp/rdpwrap/releases",
        release_api_url="https://api.github.com/repos/stascorp/rdpwrap/releases/latest",
        asset_regex=r"^RDPWrap-.*\.zip$",
        fallback_urls=(
            "https://github.com/stascorp/rdpwrap/releases/download/v1.6.2/RDPWrap-v1.6.2.zip",
        ),
        license_note="上游 stascorp/rdpwrap (Apache-2.0)",
    ),
    "rdpwrap_ini": DependencySpec(
        dep_id="rdpwrap_ini",
        name="最新社区 rdpwrap.ini",
        description="sebaxakerhtc 维护的较新 Windows 版本偏移配置表",
        required=False,
        homepage_url="https://github.com/sebaxakerhtc/rdpwrap.ini",
        release_api_url=None,
        asset_regex=None,
        fallback_urls=(
            "https://raw.githubusercontent.com/sebaxakerhtc/rdpwrap.ini/master/rdpwrap.ini",
            "https://cdn.jsdelivr.net/gh/sebaxakerhtc/rdpwrap.ini@master/rdpwrap.ini",
        ),
        license_note="社区公开配置 sebaxakerhtc/rdpwrap.ini",
    ),
    "offset_finder": DependencySpec(
        dep_id="offset_finder",
        name="RDPWrapOffsetFinder (64-bit)",
        description="针对新版本 termsrv.dll 自动查找并生成偏移的工具（仅提取 64bit 目录）",
        required=True,
        homepage_url="https://github.com/llccd/RDPWrapOffsetFinder/releases",
        release_api_url="https://api.github.com/repos/llccd/RDPWrapOffsetFinder/releases/latest",
        asset_regex=r"^RDPWrapOffsetFinder.*\.zip$",
        fallback_urls=(
            "https://github.com/llccd/RDPWrapOffsetFinder/releases/download/v1.0/RDPWrapOffsetFinder-1.0.zip",
        ),
        license_note="llccd/RDPWrapOffsetFinder (MIT，含 Zydis 及 Windows SDK 符号库)",
    ),
    "simpleremote": DependencySpec(
        dep_id="simpleremote",
        name="SimpleRemote 客户端",
        description="开源轻量化 Windows 远程桌面多标签管理客户端（可选启动渠道）",
        required=False,
        homepage_url="https://github.com/beckzhu/SimpleRemote/releases",
        release_api_url="https://api.github.com/repos/beckzhu/SimpleRemote/releases/latest",
        asset_regex=r"^SimpleRemote.*\.zip$",
        fallback_urls=(
            "https://github.com/beckzhu/SimpleRemote/releases/download/1.2/SimpleRemote.6.7.zip",
        ),
        license_note="beckzhu/SimpleRemote 独立发行程序",
    ),
}

DEPENDENCY_ORDER = ("rdpwrap", "rdpwrap_ini", "offset_finder", "simpleremote")


@dataclasses.dataclass
class DependencyStatus:
    dep_id: str
    name: str
    ready: bool
    required: bool
    target_path: Path
    summary: str
    missing_files: list[str]
    homepage_url: str
    license_note: str


@dataclasses.dataclass
class DownloadResult:
    dep_id: str
    name: str
    action: str  # "skipped" | "downloaded" | "updated"
    source_url: str
    target_path: Path
    sha256: str = ""
    extracted_files: list[str] = dataclasses.field(default_factory=list)


# ============================================================================
# 安全校验与压缩包/配置处理（纯函数，便于单元测试）
# ============================================================================

def apply_mirror_prefix(url: str, mirror_prefix: str = "") -> str:
    """
    若用户显式提供镜像前缀（如 https://gh-proxy.com/），仅对 github.com /
    raw.githubusercontent.com 链接进行前缀拼接。
    """
    prefix = (mirror_prefix or "").strip()
    if not prefix:
        return url
    parsed = urllib.parse.urlparse(url)
    if parsed.hostname not in ("github.com", "raw.githubusercontent.com"):
        return url
    if not prefix.endswith("/"):
        prefix += "/"
    return prefix + url


def validate_download_url(url: str, mirror_prefix: str = "") -> tuple[bool, str]:
    """校验下载链接必须是 HTTPS 且位于可信上游主机白名单（或用户显式指定的 HTTPS 镜像主机）。"""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() != "https":
        return False, f"仅允许 HTTPS 下载链接，已拒绝: {url}"
    host = (parsed.hostname or "").lower()
    allowed_hosts = set(TRUSTED_HOSTS)
    if mirror_prefix and mirror_prefix.strip():
        mp = urllib.parse.urlparse(mirror_prefix.strip())
        if mp.scheme.lower() != "https" or not mp.hostname:
            return False, f"镜像前缀必须为有效的 HTTPS 地址: {mirror_prefix!r}"
        allowed_hosts.add(mp.hostname.lower())
    if host not in allowed_hosts:
        return False, f"下载主机不在可信上游白名单中: {host}"
    return True, ""


def validate_ini_payload(raw_bytes: bytes) -> tuple[bool, str]:
    """校验下载的 rdpwrap.ini 是否为有效配置文本，防止写入 HTML 错误页或截断文件。"""
    if len(raw_bytes) < 512:
        return False, f"rdpwrap.ini 内容过小（{len(raw_bytes)} 字节），疑似下载不完整"
    text = raw_bytes.decode("utf-8", errors="replace")
    low_head = text[:256].lower()
    if "<html" in low_head or "<!doctype html" in low_head:
        return False, "下载内容为 HTML 页面而非 rdpwrap.ini 配置"
    if "[Main]" not in text or "[PatchCodes]" not in text:
        return False, "下载的 rdpwrap.ini 缺少必需的 [Main] 或 [PatchCodes] 节"
    return True, ""


def normalize_ini_bytes(raw_bytes: bytes) -> bytes:
    """统一转换为 UTF-8 无 BOM、CRLF 换行且末尾保留空行（防止自写解析器漏读末行）。"""
    text = raw_bytes.decode("utf-8-sig", errors="replace")
    body = text.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n")
    return (body + "\n\n").replace("\n", "\r\n").encode("utf-8")


def safe_extract_zip(
    zip_bytes: bytes,
    target_dir: Path,
    strip_prefix: Optional[str] = None,
    only_filenames: Optional[set[str]] = None,
    single_file_dest: Optional[Path] = None,
) -> list[str]:
    """
    安全解压 ZIP 字节流（内置 Zip-Slip 路径穿越检查）：
      - strip_prefix: 若指定（如 "64bit/"），仅提取该前缀下条目并剥离前缀；
      - only_filenames: 若指定（小写文件名集合），仅提取匹配文件；
      - single_file_dest: 若指定（如 SimpleRemote.exe 目标路径），将首个匹配文件直接写至该路径。
    返回成功落盘的相对路径/文件名列表。
    """
    extracted: list[str] = []
    prefix_low = strip_prefix.lower().rstrip("/") + "/" if strip_prefix else None
    target_root = target_dir.resolve()

    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            raw_name = info.filename.replace("\\", "/")
            if raw_name.startswith("/") or re.match(r"^[A-Za-z]:", raw_name):
                raise ValueError(f"压缩包包含非法绝对路径条目: {info.filename}")

            rel_name = raw_name
            if prefix_low is not None:
                if not rel_name.lower().startswith(prefix_low):
                    continue
                rel_name = rel_name[len(prefix_low) :]
                if not rel_name:
                    continue

            parts = [p for p in rel_name.split("/") if p]
            if not parts or any(p in ("..", ".") for p in parts):
                raise ValueError(f"压缩包包含非法相对路径条目: {info.filename}")

            base_low = parts[-1].lower()
            if only_filenames is not None and base_low not in only_filenames:
                continue

            payload = zf.read(info)
            if single_file_dest is not None:
                single_file_dest.parent.mkdir(parents=True, exist_ok=True)
                tmp = single_file_dest.with_suffix(single_file_dest.suffix + ".tmp")
                tmp.write_bytes(payload)
                tmp.replace(single_file_dest)
                extracted.append(single_file_dest.name)
                return extracted

            dest = (target_root / Path(*parts)).resolve()
            if target_root != dest and target_root not in dest.parents:
                raise ValueError(f"检测到路径穿越风险: {info.filename}")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(payload)
            extracted.append("/".join(parts))

    if not extracted:
        raise RuntimeError(
            f"压缩包中未匹配到预期文件（prefix={strip_prefix!r}, filter={only_filenames!r}）。"
        )
    return extracted


# ============================================================================
# 依赖就绪状态检测
# ============================================================================

def check_all_dependencies(
    rdpwrap_dir: Path,
    offset_finder_dir: Path,
    simpleremote_path: Path,
) -> list[DependencyStatus]:
    """检测 4 项外部依赖在本机的就绪状态，明确区分「已就绪 / 缺失」。"""
    results: list[DependencyStatus] = []

    # 1. RDP Wrapper 核心程序
    spec_rw = DEPENDENCY_SPECS["rdpwrap"]
    rw_inst = rdpwrap_dir / "RDPWInst.exe"
    rw_missing = [] if rw_inst.exists() else ["RDPWInst.exe"]
    results.append(
        DependencyStatus(
            dep_id="rdpwrap",
            name=spec_rw.name,
            ready=(len(rw_missing) == 0),
            required=spec_rw.required,
            target_path=rdpwrap_dir,
            summary=(
                f"已就绪：{rw_inst} 存在"
                if not rw_missing
                else f"缺失：未在 {rdpwrap_dir} 找到 RDPWInst.exe"
            ),
            missing_files=rw_missing,
            homepage_url=spec_rw.homepage_url,
            license_note=spec_rw.license_note,
        )
    )

    # 2. rdpwrap.ini 配置文件
    spec_ini = DEPENDENCY_SPECS["rdpwrap_ini"]
    ini_path = rdpwrap_dir / "rdpwrap.ini"
    ini_ready = ini_path.exists() and ini_path.stat().st_size >= 512
    results.append(
        DependencyStatus(
            dep_id="rdpwrap_ini",
            name=spec_ini.name,
            ready=ini_ready,
            required=spec_ini.required,
            target_path=ini_path,
            summary=(
                f"已存在：{ini_path}（{ini_path.stat().st_size // 1024} KB，可按需更新至社区最新版）"
                if ini_ready
                else f"缺失：未找到 {ini_path}"
            ),
            missing_files=[] if ini_ready else ["rdpwrap.ini"],
            homepage_url=spec_ini.homepage_url,
            license_note=spec_ini.license_note,
        )
    )

    # 3. RDPWrapOffsetFinder (64-bit)
    spec_of = DEPENDENCY_SPECS["offset_finder"]
    of_exe = offset_finder_dir / "RDPWrapOffsetFinder.exe"
    of_nosym = offset_finder_dir / "RDPWrapOffsetFinder_nosymbol.exe"
    of_zydis = offset_finder_dir / "Zydis.dll"
    of_missing: list[str] = []
    if not of_exe.exists() and not of_nosym.exists():
        of_missing.append("RDPWrapOffsetFinder.exe / RDPWrapOffsetFinder_nosymbol.exe")
    if not of_zydis.exists():
        of_missing.append("Zydis.dll")
    results.append(
        DependencyStatus(
            dep_id="offset_finder",
            name=spec_of.name,
            ready=(len(of_missing) == 0),
            required=spec_of.required,
            target_path=offset_finder_dir,
            summary=(
                f"已就绪：{offset_finder_dir}（含 64 位偏移查找工具与 Zydis.dll）"
                if not of_missing
                else f"缺失：{', '.join(of_missing)}"
            ),
            missing_files=of_missing,
            homepage_url=spec_of.homepage_url,
            license_note=spec_of.license_note,
        )
    )

    # 4. SimpleRemote 可选客户端
    spec_sr = DEPENDENCY_SPECS["simpleremote"]
    sr_ready = simpleremote_path.exists() and simpleremote_path.is_file()
    results.append(
        DependencyStatus(
            dep_id="simpleremote",
            name=spec_sr.name,
            ready=sr_ready,
            required=spec_sr.required,
            target_path=simpleremote_path,
            summary=(
                f"已就绪：{simpleremote_path}"
                if sr_ready
                else f"未下载（可选）：未找到 {simpleremote_path}"
            ),
            missing_files=[] if sr_ready else [simpleremote_path.name],
            homepage_url=spec_sr.homepage_url,
            license_note=spec_sr.license_note,
        )
    )

    return results


# ============================================================================
# 网络解析与下载执行
# ============================================================================

def resolve_candidate_urls(
    spec: DependencySpec,
    mirror_prefix: str = "",
    timeout: int = 15,
    log: Optional[LogFn] = None,
) -> list[str]:
    """
    解析依赖候选下载 URL 列表：
      1. 若配置了 GitHub Releases API，先查询最新 Release 资产链接；
      2. 若 API 限流或失败，自动无缝回退到预置官方 Release 直链 / 镜像链。
    """
    _log = log or (lambda _m: None)
    urls: list[str] = []

    if spec.release_api_url and spec.asset_regex:
        try:
            req = urllib.request.Request(
                spec.release_api_url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "application/vnd.github+json",
                },
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                release_data = json.loads(resp.read().decode("utf-8", errors="replace"))
            tag = release_data.get("tag_name", "unknown")
            pat = re.compile(spec.asset_regex, re.IGNORECASE)
            for asset in release_data.get("assets", []):
                aname = str(asset.get("name", ""))
                aurl = str(asset.get("browser_download_url", ""))
                if aurl and pat.match(aname):
                    _log(f"[依赖下载] 已从 GitHub Releases 解析 {spec.name} 最新资产: {tag} / {aname}")
                    urls.append(aurl)
                    break
        except Exception as exc:
            _log(f"[依赖下载] 查询 {spec.name} GitHub API 失败（将使用预置官方直链回退）：{exc}")

    for fb in spec.fallback_urls:
        if fb not in urls:
            urls.append(fb)

    # 若指定了镜像前缀，将镜像 URL 排在直链前面并保留直链作兜底
    if mirror_prefix and mirror_prefix.strip():
        expanded: list[str] = []
        for u in urls:
            mirrored = apply_mirror_prefix(u, mirror_prefix)
            if mirrored != u and mirrored not in expanded:
                expanded.append(mirrored)
            if u not in expanded:
                expanded.append(u)
        return expanded
    return urls


def _download_from_candidates(
    candidate_urls: list[str],
    mirror_prefix: str,
    timeout: int,
    log: LogFn,
) -> tuple[bytes, str, str]:
    """按候选顺序尝试 HTTPS 流式下载，返回 (payload_bytes, sha256_hex, used_url)。"""
    errors: list[str] = []
    for url in candidate_urls:
        ok, err = validate_download_url(url, mirror_prefix=mirror_prefix)
        if not ok:
            errors.append(err)
            log(f"[依赖下载] 跳过不安全链接：{err}")
            continue

        log(f"[依赖下载] 正在下载: {url}")
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                final_url = resp.geturl()
                ok_final, err_final = validate_download_url(final_url, mirror_prefix=mirror_prefix)
                if not ok_final:
                    raise ValueError(f"重定向目标未通过安全白名单校验：{err_final}")

                buf = io.BytesIO()
                hasher = hashlib.sha256()
                total = 0
                while True:
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    buf.write(chunk)
                    hasher.update(chunk)
                    total += len(chunk)

                if total == 0:
                    raise RuntimeError("下载返回空内容（0 字节）")
                digest = hasher.hexdigest()
                log(f"[依赖下载] 下载完成：{total / 1024:.1f} KB, SHA-256={digest[:16]}...")
                return buf.getvalue(), digest, url
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, RuntimeError) as exc:
            msg = f"{url} -> {exc}"
            errors.append(msg)
            log(f"[依赖下载] 下载失败，尝试下一个候选源：{exc}")

    raise RuntimeError("所有候选下载源均失败：\n" + "\n".join(f"  - {e}" for e in errors))


def _ensure_dir_writable(target_dir: Path) -> None:
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        probe = target_dir / ".rdpfix_write_probe.tmp"
        probe.write_bytes(b"ok")
        probe.unlink()
    except PermissionError as exc:
        raise PermissionError(
            f"无权写入目录 {target_dir}（可能需要以管理员权限运行本工具，或检查安全软件拦截）。"
        ) from exc


def download_dependency(
    dep_id: str,
    rdpwrap_dir: Path,
    offset_finder_dir: Path,
    simpleremote_path: Path,
    force: bool = False,
    mirror_prefix: str = "",
    timeout: int = DEFAULT_TIMEOUT_SEC,
    log: Optional[LogFn] = None,
) -> DownloadResult:
    """
    下载并部署单个外部依赖（默认幂等：已就绪且 force=False 时跳过）。
    """
    _log = log or (lambda _m: None)
    spec = DEPENDENCY_SPECS.get(dep_id)
    if spec is None:
        raise ValueError(f"未知的依赖项 ID: {dep_id}")

    statuses = {
        s.dep_id: s
        for s in check_all_dependencies(rdpwrap_dir, offset_finder_dir, simpleremote_path)
    }
    st = statuses[dep_id]
    if st.ready and not force:
        _log(f"[依赖下载] 跳过「{spec.name}」：{st.summary}")
        return DownloadResult(
            dep_id=dep_id,
            name=spec.name,
            action="skipped",
            source_url="",
            target_path=st.target_path,
        )

    candidates = resolve_candidate_urls(spec, mirror_prefix=mirror_prefix, timeout=15, log=_log)
    payload, sha256, used_url = _download_from_candidates(candidates, mirror_prefix, timeout, _log)

    if dep_id == "rdpwrap":
        _ensure_dir_writable(rdpwrap_dir)
        try:
            files = safe_extract_zip(payload, rdpwrap_dir)
        except PermissionError as exc:
            raise PermissionError(
                f"解压 RDP Wrapper 到 {rdpwrap_dir} 被拒绝（可能为权限不足或 Windows Defender 拦截了 RDPWInst.exe）。"
            ) from exc
        if not (rdpwrap_dir / "RDPWInst.exe").exists():
            raise RuntimeError(
                f"已解压文件 {files}，但未检测到 {rdpwrap_dir / 'RDPWInst.exe'}，"
                "请检查是否被 Windows Defender 隔离。"
            )
        _log(f"[依赖下载] {spec.name} 已部署至 {rdpwrap_dir}（{len(files)} 个文件）。")
        return DownloadResult(
            dep_id=dep_id,
            name=spec.name,
            action="updated" if st.ready else "downloaded",
            source_url=used_url,
            target_path=rdpwrap_dir,
            sha256=sha256,
            extracted_files=files,
        )

    if dep_id == "rdpwrap_ini":
        ok_ini, err_ini = validate_ini_payload(payload)
        if not ok_ini:
            raise RuntimeError(err_ini)
        _ensure_dir_writable(rdpwrap_dir)
        ini_path = rdpwrap_dir / "rdpwrap.ini"
        if ini_path.exists():
            stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
            bak = ini_path.with_name(f"rdpwrap.ini.bak.{stamp}")
            shutil.copy2(ini_path, bak)
            _log(f"[依赖下载] 已备份原有 rdpwrap.ini 至 {bak.name}")
        normalized = normalize_ini_bytes(payload)
        ini_path.write_bytes(normalized)
        _log(f"[依赖下载] 已写入最新社区 rdpwrap.ini（{len(normalized) // 1024} KB，UTF-8 无 BOM，CRLF 尾空行）。")
        return DownloadResult(
            dep_id=dep_id,
            name=spec.name,
            action="updated" if st.ready else "downloaded",
            source_url=used_url,
            target_path=ini_path,
            sha256=sha256,
            extracted_files=["rdpwrap.ini"],
        )

    if dep_id == "offset_finder":
        _ensure_dir_writable(offset_finder_dir)
        try:
            files = safe_extract_zip(payload, offset_finder_dir, strip_prefix="64bit/")
        except RuntimeError:
            # 兼容未来版本若不再嵌套 64bit/ 目录
            files = safe_extract_zip(payload, offset_finder_dir)
        _log(f"[依赖下载] {spec.name} 已部署至 {offset_finder_dir}（提取 64 位文件：{', '.join(files)}）。")
        return DownloadResult(
            dep_id=dep_id,
            name=spec.name,
            action="updated" if st.ready else "downloaded",
            source_url=used_url,
            target_path=offset_finder_dir,
            sha256=sha256,
            extracted_files=files,
        )

    if dep_id == "simpleremote":
        _ensure_dir_writable(simpleremote_path.parent)
        files = safe_extract_zip(
            payload,
            simpleremote_path.parent,
            only_filenames={"simpleremote.exe"},
            single_file_dest=simpleremote_path,
        )
        _log(f"[依赖下载] {spec.name} 已部署至 {simpleremote_path}。")
        return DownloadResult(
            dep_id=dep_id,
            name=spec.name,
            action="updated" if st.ready else "downloaded",
            source_url=used_url,
            target_path=simpleremote_path,
            sha256=sha256,
            extracted_files=files,
        )

    raise ValueError(f"未实现的依赖处理逻辑: {dep_id}")


def download_missing_dependencies(
    rdpwrap_dir: Path,
    offset_finder_dir: Path,
    simpleremote_path: Path,
    include_optional: bool = True,
    force: bool = False,
    mirror_prefix: str = "",
    timeout: int = DEFAULT_TIMEOUT_SEC,
    log: Optional[LogFn] = None,
) -> list[DownloadResult]:
    """
    一键下载全部缺失依赖（默认跳过已就绪项，不重复下载）。
    返回每项依赖的执行结果列表。
    """
    _log = log or (lambda _m: None)
    results: list[DownloadResult] = []
    for dep_id in DEPENDENCY_ORDER:
        spec = DEPENDENCY_SPECS[dep_id]
        if not include_optional and not spec.required:
            _log(f"[依赖下载] 跳过可选依赖「{spec.name}」（未勾选可选依赖）。")
            continue
        res = download_dependency(
            dep_id=dep_id,
            rdpwrap_dir=rdpwrap_dir,
            offset_finder_dir=offset_finder_dir,
            simpleremote_path=simpleremote_path,
            force=force,
            mirror_prefix=mirror_prefix,
            timeout=timeout,
            log=_log,
        )
        results.append(res)
    return results


def format_dependency_report(statuses: list[DependencyStatus]) -> str:
    lines = ["【外部依赖就绪状态】"]
    for st in statuses:
        tag = "已就绪" if st.ready else ("缺失(必选)" if st.required else "缺失(可选)")
        lines.append(f"  - [{tag}] {st.name} — {st.summary}")
        lines.append(f"       来源: {st.homepage_url} | 许可: {st.license_note}")
    return "\n".join(lines)
