# RDPFix

基于 Python 标准库（Tkinter）的 **RDP Wrapper** 自动化管理工具（64 位 Windows），将 **安装 → 检测 → 必要时修补并重启服务** 封装为带图形界面的单文件脚本。

本工具仅作为**外部程序编排器**，通过命令行子进程调用用户本机已准备的 `RDPWInst.exe` 与 `RDPWrapOffsetFinder`，不复制、不内嵌也不分发任何第三方二进制文件（`.exe` / `.dll`）。

---

## 功能特性

- **零第三方 Python 依赖**：仅使用 Python 3 标准库（`tkinter`、`ctypes`、`winreg`、`subprocess`、`socket` 等）。
- **一键全自动流程**：安装（`RDPWInst.exe -i`）→ 检测（`VS_FIXEDFILEINFO` 版本读取 + `rdpwrap.ini` 完整度校验）→ 不支持时自动修补并重启 `TermService`。
- **源码级版本与 INI 校验**：参照 `stascorp/rdpwrap` 的 `RDPWrap.cpp` 逻辑，读取 `C:\Windows\System32\termsrv.dll` 的 `VS_FIXEDFILEINFO` 四段版本号（而非易产生偏差的 `StringFileInfo`），并完整校验主配置节、`[PatchCodes]` 引用以及 `-SLInit` 的 8 项 x64 偏移。
- **防崩溃安全写入与自动回滚**：
  - 写入前自动备份 `rdpwrap.ini`；
  - 自动检查并补齐 `[PatchCodes]` 中可能缺失的标准补丁码；
  - 强制使用 UTF-8 无 BOM、CRLF 换行且文件末尾保留空行，避免自写 INI 解析器漏读末行导致 `TermService` 崩溃；
  - 若重启后 `TermService` 未能进入 `RUNNING` 状态，自动还原备份。
- **自动回退**：修补阶段优先调用 `RDPWrapOffsetFinder.exe`，失败或超时时自动回退到离线版 `RDPWrapOffsetFinder_nosymbol.exe`。

---

## 运行环境与前置准备

1. **操作系统**：64 位 Windows（安装、修改 `rdpwrap.ini` 与重启服务需要管理员权限，启动 GUI 时会自动请求 UAC 提权）。
2. **Python**：Python 3.10+（内置 `tkinter`）。
3. **外部工具（需自行从原上游获取，本仓库与发行包均不包含第三方二进制）**：
   - **RDP Wrapper**：准备于 `C:\Program Files\RDP Wrapper`（需包含 `RDPWInst.exe`、`rdpwrap.dll`、`rdpwrap.ini`）。
   - **RDPWrapOffsetFinder（64-bit）**：准备于 `%USERPROFILE%\Desktop\RDPWrapOffsetFinder-1.0_64bit`（或在 GUI 中手动选择目录，参考 [llccd/RDPWrapOffsetFinder](https://github.com/llccd/RDPWrapOffsetFinder) 与 [anhkgg/SuperRDP#418](https://github.com/anhkgg/SuperRDP/issues/418)）。

---

## 使用方式

### 1. 图形界面（推荐）
直接双击 [launch_rdp_wrapper_gui.bat](launch_rdp_wrapper_gui.bat)，或在终端执行：

```powershell
python rdp_wrapper_manager.py
```

如需以普通用户只读模式打开（不自动弹 UAC）：

```powershell
python rdp_wrapper_manager.py --no-elevate
```

### 2. 命令行模式
- **仅检测当前系统与 INI 支持状态**（退出码：`0` = 支持，`2` = 不支持，`1` = 错误）：
  ```powershell
  python rdp_wrapper_manager.py --check-only
  ```
- **无界面执行完整流程**（需管理员权限终端）：
  ```powershell
  python rdp_wrapper_manager.py --run-all
  ```

---

## 发行包与二进制排除策略

- 本仓库及发行包仅发布本项目自身的源码脚本（`rdp_wrapper_manager.py`、`launch_rdp_wrapper_gui.bat`、`LICENSE`、`README.md`）。
- 已在 `.gitignore` 与 `.gitattributes`（`export-ignore`）中显式排除 `*.exe`、`*.dll`、`*.sys`、`*.pdb`、`*.ini` 及本地备份/日志，确保不会将第三方可执行文件、系统 DLL 或符号缓存打包进仓库或发行包。
- 若您自行二次打包并纳入第三方二进制文件，请务必核对每个组件的再分发条款并补充 `THIRD_PARTY_NOTICES`。

---

## License 与第三方声明

### 本项目许可证
本项目自研代码采用 **[Apache License 2.0](LICENSE)** 开源许可协议。

```text
Copyright 2027 Dehowy
SPDX-License-Identifier: Apache-2.0
```

### 第三方工具归属说明
本项目仅通过外部进程命令行调用以下工具，**不包含其源代码或二进制文件**，各外部工具受其各自许可证约束：
- **RDP Wrapper Library**（上游：[stascorp/rdpwrap](https://github.com/stascorp/rdpwrap)）：上游源码使用 Apache-2.0；社区修改发行版请以对应发行包内的 `LICENSE` / `NOTICE` 为准。
- **RDPWrapOffsetFinder**（上游：[llccd/RDPWrapOffsetFinder](https://github.com/llccd/RDPWrapOffsetFinder)）：仓库标示 MIT 许可证，其运行依赖 Zydis 及 Microsoft Windows SDK 组件（如 `dbghelp.dll`、`symsrv.dll`），请从原上游自行获取并遵守相应再分发条款。

### 合规提示
开源许可证仅适用于代码版权许可，不代表授权突破或规避 Microsoft Windows 或远程桌面服务（如 RDS CAL）的产品许可条款，请仅在合规授权的环境中使用。
