# OPD2405 MultiRoot · OPPO Pad 3 现有 root 方案

面向 **OPPO Pad 3（OPD2405 / OP6159L1，Android 16，ColorOS `16.0.5.1301(CN01)`，内核 `6.1.157-android14-11-o-g80a775ace889`）** 的临时 root 方案。

**不解锁 Bootloader、不刷 boot 镜像；重启即失效。**

---

## 一键入口 `main.py`

统一调度仓库里已有的三个模块（`python main.py <cve> <mode> [su管理器] [参数...]`），其余参数原样转发给对应模块。

```powershell
python main.py list

# CVE-2026-98260：root 一次性 / fake late-load KernelSU
python main.py cve-2026-98260 root
python main.py cve-2026-98260 fake resukisu --reboot-on-fail --retry 3 --clean

# CVE-2026-99491：UAF → uid0 → late-load KernelSU
python main.py cve-2026-99491 fake resukisu
python main.py cve-2026-99491 fake resukisu --reboot-on-fail --retry 3 --clean

# CVE-2026-53361：AF_UNIX GC → uid0 → fake KernelSU
python main.py cve-2026-53361 fake resukisu
python main.py cve-2026-53361 root

# 只做 preflight
python main.py cve-2026-98260 probe --dry-run
python main.py cve-2026-99491 fake resukisu --dry-run
python main.py cve-2026-53361 probe --dry-run
```

- `<cve>` 可写 `cve-2026-98260` / `cve-2026-99491` / `cve-2026-53361`，也接受 `98260` / `99491` / `53361` / `cve98260` / `cve99491` / `cve53361` 别名；
- `<mode>` 缺省：98260 → `root`，99491 / 53361 → `fake`；
- `[su管理器]` 位置参数等价于 `--manager`，可用别名 `resukisu` / `kernelsu` / `ksunext` / `sukisu` / `sukisu-nova` / `yukisu` / `fina` / `milksu` / `7kimisu`，或直接写包名；
- 其余参数（`--serial` / `--adb` / `--retry N` / `--reboot-on-fail` / `--clean` / `--dry-run` / `--timeout` / `--seconds` / `--list`）全部透传。

---

## 模块索引（详细说明）

| 模块 | CVE | 类型 | 详细 README |
|---|---|---|---|
| [`CVE-2026-98260/`](CVE-2026-98260/) | CVE-2026-98260 | POSIX CPU timer UAF（Timer 链） | [`CVE-2026-98260/README.md`](CVE-2026-98260/README.md) |
| [`CVE-2026-99491/`](CVE-2026-99491/) | CVE-2026-99491（+ CVE-2026-98499 泄漏） | Wacom HID `touch_input` UAF（uhidroot 链） | [`CVE-2026-99491/README.md`](CVE-2026-99491/README.md) |
| [`CVE-2026-53361/`](CVE-2026-53361/) | CVE-2026-53361 | AF_UNIX GC + `oob_skb` UAF（`fake`/`root`） | [`CVE-2026-53361/README.md`](CVE-2026-53361/README.md) |

`main.py` 是根目录统一入口，本身不含 exploit；各模块的机制、文件、参数、实测记录、注意点见上表对应 README。
第三方来源与许可见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

---

## 实测状态

| 命令 | 结束状态 |
|---|---|
| `python main.py cve-2026-98260 fake resukisu ...` | `KSU_LOADED` → `su -c id` → `uid=0(root) … context=u:r:ksu:s0`，`Enforcing`，`kernelsu … Live` |
| `python main.py cve-2026-99491 fake resukisu ...` | `TOOL_RC=0` → `su -c id` → `uid=0(root) … context=u:r:ksu:s0`，`Enforcing`，`kernelsu … Live` |
| `python main.py cve-2026-53361 fake resukisu --clean` | `CVE53361_RESULT=OK`（`root=1 ksu=1 crown=1 enforce_after=1`）→ `su -c id` → `uid=0(root) gid=0(root) … context=u:r:ksu:s0`，`Enforcing`，`kernelsu … Live`，内核 `Crowning manager: com.resukisu.resukisu`，ReSukiSU 显示「工作中 LKM 越狱模式」 |

共同前提：`adb shell`（uid 2000，`u:r:shell:s0`，组含 `readtracefs` / `uhid`）；已安装 ReSukiSU（`com.resukisu.resukisu` v4.2.0-rc3）。一次开机只成功一次，失败/parked 后需重启再来。

---

## 未包含

- cve-2026-143204 : TCP OOO 队列 UAF / UAR，公开资料与本机试验均未能在 OPD2405 上通过 race gate（始终 `pooo=1 rmem=1344 bl=0 root=0`，未出现 `rmem=0 root=1`），故不收录。
- cve-2026-43499 : GhostLock（rtmutex / futex PI，`remove_waiter()` 误用 `current` 而非 `waiter::task`）；本机 `6.1.157` 的 `vmlinux` 反汇编显示已是修复版（`remove_waiter` 读 `waiter->task`、锁 `waiter_task->pi_lock`、`rt_mutex_adjust_prio_chain(..., waiter_task)`），不可用于提权（仅缺后续的 `!waiter_task` NULL 检查，属 DoS 面）。
- cve-2026-43284 : Dirty Frag（xfrm ESP-in-UDP 共享 frag 原地解密写 page cache）；本机 `esp_input` / `esp6_input` 虽没有 `skb_has_shared_frag()` 检查，但 6.1 没有 `MSG_SPLICE_PAGES` 零拷贝路径（`__ip_append_data` 无对应分支、无 `skb_splice_from_iter`），属意外缓解（accidental mitigation）；且 `CONFIG_USER_NS=n`、shell `CapEff=0` 无 `CAP_NET_ADMIN`，不可用。
- 其他 CVE（64560 / 2025-40214 等）：无本机适配与实测。

---

## 风险

- cve-2026-98260 : `fake` 是内核 cred 写入 + KernelSU late-load；时序不对会 park（`parking without reap`），极端情况 panic / 重启；失败后必须重启，不要 kill 进程；仅限自有设备。
- cve-2026-99491 : `tool` 是内核 UAF 利用；失败会 park（如 `PAUSE_RETAIN leak_failed`），不要 kill，重启即清干净；成功后 `late-load.sh` 仅在 `DISARMED` 标记存在时释放 holder（避免释放悬空对象），否则保留到重启；仅限自有设备。
- cve-2026-53361 : shell 域链（safegate → credleak → capwrite → credchild）；safegate/capwrite 为竞态，早期失败会把整机留在 permissive（链条打印 `CVE53361_ENFORCE_LEFT_PERMISSIVE=1`，重启恢复）；`fake` 经 `extractko`/`loader` 装载 KernelSU LKM，`ksud install`/`late-load` 后由 shell 侧 su 做 `dynamic-manager set-apk` 加冕管理器（`crown=1`）；不要执行 `ksud unload` / `ksud post-fs-data`；仅限自有设备。
- 通用 : 重启后 root / KernelSU 全部消失（未解锁 Bootloader 的必然结果）；遵循上游意图，禁止倒卖、禁止付费服务、禁止用于非单机游戏作弊。

---

## 免责声明

- 本仓库内容仅供**自有设备**的安全研究、漏洞验证与学习交流使用，不得用于任何未经合法授权的设备或系统。
- 使用者应自行确认对目标设备拥有合法所有权与操作权限，并自行承担使用本仓库内容所产生的一切后果（包括但不限于设备损坏、数据丢失、系统不稳定、保修失效等）。
- 严禁将本仓库内容用于任何非法目的、商业转售、付费服务、恶意攻击或非单机游戏作弊；因滥用产生的一切法律责任由使用者自行承担。
- 本仓库按现状提供，不作任何明示或暗示的保证，亦不对任何直接或间接损失承担责任；如不同意上述条款，请勿使用或分发本仓库内容。
- 第三方组件与上游研究成果的版权及许可归各自作者所有，详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。

---

## 许可

本仓库整体按 **GPL-2.0** 分发，见 [`LICENSE`](LICENSE)。

- `CVE-2026-98260/third_party/` 的 timer 源码为上游 **MIT**（保留其 `LICENSE` / `LICENSE-PREBUILT` / `NOTICE.md`，MIT 与 GPL-2.0 兼容）；
- `CVE-2026-99491/src/`、`CVE-2026-99491/templates/6.1.json` 来自 `aapplle/uhidroot` 系 **GPL-2.0**；
- `CVE-2026-53361/engine` 引擎二进制与 `extractko` / `loader` 来自 ExtractKit（引擎为 Aoki-Shinshi / woshigenm clean-room harness，**MPL-2.0**，见 `CVE-2026-53361/third_party/`）；`cve53361.sh` 改写自 ExtractKit harness，其内嵌 profile 与 `ksyms` 由本机 `vmlinux`/符号表生成，其余脚本为本仓库自写；
- 其余（`main.py`、`cve98260.py/sh`、`cve99491.py`、`calibrate.py`、`build.sh`、`late-load.sh`、`run.sh`、`README` 等）为本仓库自写，按 GPL-2.0 分发。

详见 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
