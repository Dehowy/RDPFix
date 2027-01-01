# RDPFix

基于 Python 标准库（Tkinter + Win32 `ctypes`）的 **Windows 多用户本地远程桌面全流程向导 & RDP Wrapper 自动化管理工具**（64 位 Windows）。

本工具仅作为**系统配置与外部程序编排器**，通过命令行、注册表、Win32 API 及外部子进程（`RDPWInst.exe`、`RDPWrapOffsetFinder`）协助完成多用户本地远程桌面部署，不复制、不内嵌也不分发任何第三方二进制文件（`.exe` / `.dll`）。

---

## 功能特性

### 1. 多用户本地远程桌面 7 步流程向导
参考 [Windows 多用户同时远程本地桌面流程](https://github.com/sMythicalBird/ZenlessZoneZero-Auto/wiki/Windows%E5%A4%9A%E7%94%A8%E6%88%B7%E5%90%8C%E6%97%B6%E8%BF%9C%E7%A8%8B%E6%9C%AC%E5%9C%B0%E6%A1%8C%E9%9D%A2/552cc1b6bba7ba51f67e4bbda04447c63d2ce9fd)，按以下三项核心原则提供逐步检测与执行：

- **执行方式优先级**：优先通过命令、Win32 API 与注册表自动完成配置；对于无法纯命令完成的环节（例如缺失外部安装包、交互式输入密码登录、远程桌面内手动启动目标程序等），快捷打开对应系统设置页、MMC 管理单元、浏览器下载页或 `mstsc.exe` 交给用户手动操作。
- **逐步检测与幂等防重复**：逐项检测 7 个环节的实时状态，明确区分 **「已完成 / 未完成」**；一键执行时严格跳过已完成步骤，不重复执行。
- **多开账户密码过期检测**：基于 Win32 `netapi32`（`NetUserEnum` / `NetUserModalsGet`）精确检测本地多开账户的「密码永不过期」标志、系统最大密码期限（常见为 42 天）、密码过期时间、已超时/剩余天数及「下次登录须改密」标志，并支持一键命令设为永不过期（防止 42 天后突然无法远程登录）。

#### 7 步流程清单
1. **准备多开本地账户**：自动识别已启用的独立本地账户；支持命令新建账户（`net user /add`），兜底打开 `lusrmgr.msc` / 系统用户设置。
2. **多开账户密码过期检测**：检测目标多开账户及 `Remote Desktop Users` 组内其他账户的密码过期状态；支持一键命令设置 `UF_DONT_EXPIRE_PASSWD` 并清除须改密标志，同时提供重置密码对话框。
3. **开启远程桌面并授权用户**：检测 `fDenyTSConnections` 与 `Remote Desktop Users`（SID `S-1-5-32-555`，兼容中英文系统）成员关系；命令开启远程桌面、放行防火墙并将目标账户加入远程桌面用户组，兜底打开 `ms-settings:remotedesktop`。
4. **配置远程桌面本地组策略**：检测并写入 `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` 三项策略（允许远程连接 `fDenyTSConnections=0`、最大连接数 `MaxInstanceCount=999999`、单用户单会话 `fSingleSessionPerUser`），兜底打开 `gpedit.msc`。
5. **安装 RDP Wrapper 补丁**：检测 `TermService\Parameters\ServiceDll`；存在 `RDPWInst.exe` 时自动安装，缺失时快捷打开上游发布页/目录。
6. **校验/修补 `rdpwrap.ini` 与服务运行**：读取 `termsrv.dll` 的 `VS_FIXEDFILEINFO` 版本并完整校验主配置节、`[PatchCodes]` 与 `-SLInit` 的 8 项 x64 偏移；不支持时自动调用 `RDPWrapOffsetFinder` 修补、补齐 `[PatchCodes]`、强制 CRLF 尾空行并重启 `TermService`（失败自动回滚）。
7. **连接本地远程桌面（双渠道：mstsc / SimpleRemote）**：检测是否已存在目标多开账户的活跃远程会话；校验回环地址（默认 `127.0.0.2`，明确禁止 `127.0.0.1`），支持在 **Windows 原生远程桌面 (`mstsc.exe`)** 与 **SimpleRemote (`%USERPROFILE%\Desktop\SimpleRemote.exe`)** 之间切换或一键启动。

### 2. 一键下载外部依赖（运行时按需拉取，不内嵌二进制）
- 提供专门的 **「一键下载依赖」** 标签页与 CLI 命令（`--deps-check` / `--download-deps`），在用户主动触发时直接从各上游 GitHub 官方源拉取缺失组件，**自动跳过已就绪依赖**，绝不将第三方 `.exe` / `.dll` 打包进 RDPFix 仓库或发行包。
- 支持 4 项依赖组件：
  1. **RDP Wrapper（必选）**：`stascorp/rdpwrap` GitHub Releases（回退 `v1.6.2`）→ 解压至 `C:\Program Files\RDP Wrapper`。
  2. **最新社区 `rdpwrap.ini`（可选）**：`sebaxakerhtc/rdpwrap.ini` Raw 主源（自动回退 jsDelivr 镜像）→ 校验 `[Main]`/`[PatchCodes]`、自动备份原配置并以 UTF-8 无 BOM + CRLF 尾空行写入。
  3. **RDPWrapOffsetFinder 64-bit（必选）**：`llccd/RDPWrapOffsetFinder` GitHub Releases（回退 `v1.0`）→ 仅提取压缩包内 `64bit/` 目录并平铺部署至 `%USERPROFILE%\Desktop\RDPWrapOffsetFinder-1.0_64bit`。
  4. **SimpleRemote（可选）**：`beckzhu/SimpleRemote` GitHub Releases（回退 `1.2`）→ 提取 `SimpleRemote.exe` 至 `%USERPROFILE%\Desktop\SimpleRemote.exe`。
- 安全机制：仅允许 HTTPS 可信上游域名（支持显式填写 HTTPS 镜像前缀）、Zip-Slip 路径穿越防护、下载日志记录 SHA-256 摘要。

### 3. 零第三方 Python 依赖
- 仅使用 Python 3 标准库（`tkinter`、`ctypes`、`winreg`、`subprocess`、`socket`、`ipaddress`、`urllib`、`zipfile` 等）。

---

## 运行环境与前置准备

1. **操作系统**：64 位 Windows（检测功能支持普通用户只读运行；修改账户、组策略、安装/修补 RDP Wrapper 与重启服务需要管理员权限，启动 GUI 时会自动请求 UAC 提权）。
2. **Python**：Python 3.10+（内置 `tkinter`）。
3. **外部工具（本仓库与发行包均不包含第三方二进制；可自行获取，或在程序内通过「一键下载依赖」按需从原上游拉取）**：
   - **RDP Wrapper**：默认目录 `C:\Program Files\RDP Wrapper`（需包含 `RDPWInst.exe`、`rdpwrap.dll`、`rdpwrap.ini`）。
   - **RDPWrapOffsetFinder（64-bit）**：默认目录 `%USERPROFILE%\Desktop\RDPWrapOffsetFinder-1.0_64bit`（参考 [llccd/RDPWrapOffsetFinder](https://github.com/llccd/RDPWrapOffsetFinder) 与 [anhkgg/SuperRDP#418](https://github.com/anhkgg/SuperRDP/issues/418)）。
   - **SimpleRemote（可选连接渠道）**：默认路径 `%USERPROFILE%\Desktop\SimpleRemote.exe`（参考 [beckzhu/SimpleRemote](https://github.com/beckzhu/SimpleRemote/releases)）。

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
- **多用户本地远程桌面全流程 + 账户密码过期只读检测**（退出码：`0` = 前置 6 步全部完成，`2` = 存在未完成步骤）：
  ```powershell
  python rdp_wrapper_manager.py --workflow-check
  ```
- **命令优先执行全流程未完成步骤（自动跳过已完成项，需管理员权限）**：
  ```powershell
  python rdp_wrapper_manager.py --workflow-run
  # 如需指定目标多开账户、回环地址、通过 SimpleRemote 启动：
  python rdp_wrapper_manager.py --workflow-run --account <用户名> --loopback 127.0.0.2 --rdp-channel simpleremote --launch-rdp
  ```
- **直接通过 SimpleRemote 启动本地远程桌面客户端**：
  ```powershell
  python rdp_wrapper_manager.py --launch-simpleremote --loopback 127.0.0.2
  ```
- **检测与一键下载缺失外部依赖**：
  ```powershell
  # 检测所有依赖就绪状态
  python rdp_wrapper_manager.py --deps-check
  # 一键下载缺失依赖（自动跳过已就绪项）
  python rdp_wrapper_manager.py --download-deps
  # 仅下载/更新指定依赖（如最新社区 rdpwrap.ini 或 SimpleRemote）
  python rdp_wrapper_manager.py --download-deps --dep rdpwrap_ini --force-download
  ```
- **仅检测 RDP Wrapper 与 `rdpwrap.ini` 支持状态**（退出码：`0` = 支持，`2` = 不支持，`1` = 错误）：
  ```powershell
  python rdp_wrapper_manager.py --check-only
  ```
- **仅执行 RDP Wrapper 安装 → 检测 → 必要时修补并重启**（需管理员权限）：
  ```powershell
  python rdp_wrapper_manager.py --run-all
  ```

---

## 发行包与二进制排除策略

- 本仓库及发行包仅发布本项目自身的源码脚本（`rdp_wrapper_manager.py`、`multi_rdp_workflow.py`、`dependency_manager.py`、`launch_rdp_wrapper_gui.bat`、`tests/test_rdpfix.py`、`LICENSE`、`README.md`）。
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
