# Third-party notices

本仓库整体以 **GPL-2.0** 分发（见 `LICENSE`）。下面列出非本仓库作者自写的部分。

## CVE-2026-98260・Timer 链

- `CVE-2026-98260/timer` 与 `CVE-2026-98260/third_party/timer.c`：来自
  [`cuteaplane/CVE-2026-98260-for-OPD2501`](https://github.com/cuteaplane/CVE-2026-98260-for-OPD2501)
  与 [`zjns/CVE-2026-98260`](https://github.com/zjns/CVE-2026-98260)，**MIT** 许可；
  许可与声明见 `CVE-2026-98260/third_party/{LICENSE,LICENSE-PREBUILT,NOTICE.md}`。
  MIT 与 GPL-2.0 兼容。
- `CVE-2026-98260/{recon,recon.c,cve98260.sh,cve98260.py,README.md}` 与 `proof/proof.png`
  为本仓库自写 / 自带。

## CVE-2026-99491・uhidroot 链

- `CVE-2026-99491/src/`（`tool.c`、`ko_patch.c`、`ksu_boot.c`、`probe.c`、头文件、`Makefile`、
  `README.md`、`LICENSE`）：原生利用引擎源码，**GPL-2.0**。
  - 上游：[`aapplle/uhidroot`](https://github.com/aapplle/uhidroot)（GPL-2.0）。
  - 取用路径：经 [`touchscale/Oplus-Multi-Root`](https://github.com/touchscale/Oplus-Multi-Root)
    的 `third_party/uhidroot/native/tool/`（commit `e6c4ef4`）vendoring；该副本相对上游
    `aapplle/uhidroot` 有少量改动（只保留 `real_cred` 模式、`ALLOW_SHELL` 环境变量等）。
  - 本仓库仅统一换行为 LF；`tool` 由 `CVE-2026-99491/build.sh` 从这些源码自行编译
    （默认 `aarch64-linux-gnu-gcc -O2 -static`，亦可 `sh build.sh ndk <NDK_BIN>`），
    不再分发任何预编译第三方二进制。
- `CVE-2026-99491/templates/6.1.json`：6.1 家族标定基线，来自 `aapplle/uhidroot`
  （经 `Oplus-Multi-Root` 的 `third_party/uhidroot/app/src/main/assets/templates/6.1.json`），
  **GPL-2.0**。`profile.json` 由本仓库 `calibrate.py` 基于该基线 + OPD2405 自己的
  `vmlinux` 重新计算生成。
- 利用链公开研究：[`woshigenm/CVE-2026-99491`](https://github.com/woshigenm/CVE-2026-99491)
  （GPL-2.0）、CVE-2026-98499 ToolSerial 越界读（KASLR 泄漏）。
- 本仓库自写：`calibrate.py`、`build.sh`、`late-load.sh`、`run.sh`、`cve99491.py`、`README.md`。
  更细的逐项来源见 `CVE-2026-99491/THIRD_PARTY_NOTICES.md`。

## CVE-2026-53361・EK-53361 / AF_UNIX GC 链

- `CVE-2026-53361/EK-53361`：ExtractKit `payload/ek53361` 的引擎二进制（未修改），
  上游 [`Aoki-Shinshi/CVE-2026-53361`](https://github.com/Aoki-Shinshi/CVE-2026-53361)
  clean-room research harness（Aoki-Shinshi / woshigenm），**MPL-2.0**；NOTICE 与许可副本见
  `CVE-2026-53361/third_party/{NOTICE-ek53361.txt,LICENSE-MPL-2.0.txt}`。
- `CVE-2026-53361/ek-extractko`、`CVE-2026-53361/ek-loader`：ExtractKit payload 工具
  （二进制未修改；MPL-2.0 / MIT）。
- `CVE-2026-53361/cve53361.sh`：由 ExtractKit 的 `ek53361_chain.sh` 改写（不再 pin
  `post.sh`、去掉 `execprobe` 强制判据、按 `EK53361_MODE` 验收、加 fake 管理器加冕）。
- `CVE-2026-53361/EK-53361.profile`：以 ExtractKit 的 6.1.157 KMI 模板为底，按 OPD2405
  `vmlinux`/符号表重算链接地址生成；`CVE-2026-53361/ek-g80a775ace889.ksyms` 由 OPD2405
  `vmlinux` 符号表导出。
- 其余（`post_root.sh`、`post_fake.sh`、`fake_load.sh`、`ksu_helper.c`、`cve53361.py` 等）
  为本仓库自写，GPL-2.0；更细的逐项来源见 `CVE-2026-53361/THIRD_PARTY_NOTICES.md`。

## 其他

- `main.py`、根 `README.md`、本文件：本仓库自写，GPL-2.0。
