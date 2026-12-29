# third_party — 上游源码与许可

本目录下的 `timer.c` **不是**本仓库作者所写，来自公开的上游项目，按 MIT 许可使用。

## 来源

| 项 | 值 |
|---|---|
| 直接来源 | [`cuteaplane/CVE-2026-98260-for-OPD2501`](https://github.com/cuteaplane/CVE-2026-98260-for-OPD2501) 的 `timer/timer.c` |
| 该移植基于 | [`zjns/CVE-2026-98260`](https://github.com/zjns/CVE-2026-98260)（`adapt-6.1.157-findx7` 分支） |
| 另致谢 | [`woshigenm/CVE-2026-98260`](https://github.com/woshigenm/CVE-2026-98260) |
| 版权 | © 2026 @zjns and contributors / @woshigenm / cuteaplane |
| 许可 | MIT（见 `LICENSE`） |
| 预编译说明 | 见 `LICENSE-PREBUILT`（仅约束其分发的预编译二进制；**从源码自行编译不适用**） |

## 本仓库对上游源码做了什么

- **未修改源码**。`timer` 二进制由 `third_party/timer.c` 用 Android NDK r28c
  （`aarch64-linux-android35-clang -O2 -std=gnu11 -static -pthread`）原样编译而来；
- 编译产物 `timer` 放在仓库根目录，方便直接 `adb push`；
- 本仓库**没有**再分发上游的预编译二进制（`LICENSE-PREBUILT` 里的"禁止倒卖 / 禁止付费服务"
  等条款针对的是预编译件；此处为源码自编译，仍保留该文件以示尊重）。

## 本仓库自己写的部分

- `recon.c` / `recon`：环境自检、`kmem` 事件枚举、tracefs 指针泄漏与基址推算、
  POSIX timer 预填 + VMA 碎片化（**不写内核内存**）；
- `cve98260.sh`（设备侧包装）、`cve98260.py`（主机侧编排，含多设备方向键选择器）；
- `README.md`、`.gitattributes`、`.gitignore`。

## 使用约束（继承上游意图）

- 仅用于**自己拥有**的设备上的安全研究；
- 不用于倒卖、付费服务、非单机游戏作弊；
- 内核 exploit 失败可能 panic / 重启，属正常现象；
- 按 MIT：本软件按"原样"提供，作者不承担任何担保与责任。
