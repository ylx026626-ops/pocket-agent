# PocketAgent 0.1.0 · Phase 5 基准与 Phase 6 验收

2026-12-30（UTC+8） · Windows x64 GNU 与 [Oregon GCP e2-micro 实测](#oregon-gcp-e2-micro-live-measurements)。Phase 5 以 `2e688c9` 为优化基线，**保留 B，撤回 A**。Phase 6 以 `1185307` 的发布物为对照，在合并后的 `main@4bb83b0` 验收。任务指定的 `codex.exe` 参照值为 412,404,000 B（393.2991 MiB），仅用于体积换算。

## 发布物

| 交付文件 | 字节 | MiB | 体积降幅 | SHA-256 |
| --- | ---: | ---: | ---: | --- |
| `dist/usb-portable/pocket-agent.exe` | 2,097,152 | 2.000000 | 99.4915% | `bf49c6bd393d9f158b0d77a3626fe44628c9a4c79076b6ebb99b34e623825f20` |
| `dist/cloud-linux/pocket-agent` | 2,492,432 | 2.376968 | 99.3956% | `0dc79d7ec5b9cee1ad8fe2f0c75d4a83b122f3222c56b623fac0e5803b66c228` |

降幅为 `100 × (1 − 发布字节数 / 412404000)`。Phase 6 合入 50 项离线评测后，两端的发布文件与 Phase 5 逐字节一致，**每端增量 0 B**。已核对两个 `dist` 目录的全部 9 个文件，含校验清单、[README](../README.md) 中的两份速用指南、空的 `.pocket-portable` 和两份 LF 脚本。

## 构建与依赖

- Windows NT 10.0.26300 x64，Intel Family 6 Model 170 Stepping 4，程序报告 16 个可用逻辑处理器、16,890 MB RAM，Windows PowerShell。采样位于本机仓库盘，未用物理 U 盘。
- `rustc 1.101.0 (4fe83d837 2026-12-22)`，LLVM 23.1.8，`cargo 1.101.0 (6b5fa4792 2026-12-16)`，Rust 2021。主机目标 `x86_64-pc-windows-gnu`，默认构建输出 `target/release/pocket-agent.exe`。
- `$HOME\.cargo\bin` 在 PATH 首位。`RUSTFLAGS`、`CARGO_ENCODED_RUSTFLAGS` 均未设置。[.cargo/config.toml](../.cargo/config.toml) 为 GNU 设置 `getrandom_backend="windows_legacy"`，为 musl 指定 `rust-lld` 和 `-C link-self-contained=yes`。
- 项目不要求外部 C 编译器。Rustls 0.23.49、rustls-rustcrypto 0.1.0-pre.0、webpki-roots 1.0.12、flate2 1.2.0 的 Rust 后端、miniz_oxide 0.9.1 和 regex-lite 0.1.9。双目标构建树无 `cc`、`ring`、`aws-lc-sys` 或 `openssl-sys`。Unix 的 `libc` 绑定和工具链自带 musl 仍参与链接。
- 未增删 crate。基线、A、B、最终构建的 `Cargo.lock` SHA-256 均为 `ee38c952044555962c50006447f6b1be021c1095fe7355f771ef3f6a9476afb8`。无 UPX。
- 每组独立执行 `cargo build --release --locked` 和 `cargo build --release --locked --target x86_64-unknown-linux-musl`。选择 B 后再次执行两条命令，产物与 B 一致。

Phase 6 除常规构建外，另用空的 `--target-dir target/phase6-rebuild` 执行上述两条命令。仅 Windows 重建时将 `SOURCE_DATE_EPOCH` 设为原发布版 PE 头的 `TimeDateStamp`（`1798583260`），固定 GNU 链接器写入的时间戳。Linux 重建时未设置该变量。两次构建各自与对应的 `dist` 文件逐字节比较，长度及 SHA-256 均与上表和各包 `SHA256SUMS.txt` 相符。

## 选择性优化 A/B

基线使用 `opt-level="z"`、`lto="fat"`、`codegen-units=1`、`panic="abort"`、`strip=true`。按提交中的原始清单，只有 `sha2`、`miniz_oxide`、`regex-lite` 单独设为 3。任务描述还提到 `flate2`，原清单未覆盖它，三组保持一致。A、B 分别从基线添加一对 `[profile.release.package.*] opt-level=3`。

判据为相关工作负载的五次吞吐中位数至少提高 5%，每个目标增量不超过 51,200 B，Windows 严格小于 5,242,880 B，Linux 严格小于 5,767,168 B。所有增量都相对基线。正负百分比为 `100 × (候选中位数 / 基线中位数 − 1)`。

| 构建 | Windows B（变化） | musl B（变化） | AES-128-GCM 16 KiB | ChaCha20-Poly1305 16 KiB | ChaCha20-Poly1305 4 KiB | 判定 |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Baseline | 2,097,664 | 2,492,496 | 112.939207 | 136.996168 | 131.261036 | 参照 |
| A · `aes` + `polyval` | 2,093,568 (−4,096) | 2,488,016 (−4,480) | 108.614330 | 135.324921 | 128.792823 | AES −3.83%，撤回 |
| B · `chacha20` + `poly1305` | 2,097,152 (−512) | 2,492,432 (−64) | 110.096920 | 176.535532 | 168.926944 | ChaCha +28.86% / +28.70%，保留 |

**测量范围。** [bench.rs](../src/cli/bench.rs) 仅测文件 I/O。对应算法吞吐由临时 Windows Rust 探针实测，直接链接各轮 Cargo JSON 列出的 release `aes-gcm 0.11.1` 和 `chacha20poly1305 0.11.0` 及相应依赖，使用同一优化、LTO 和 panic 设置。每轮使用合成数据原地加密、认证解密并校验还原，单位 MiB/s，分子计双向有效载荷。16 KiB × 8,192 次配 5 B 附加数据模拟 TLS 记录大小，4 KiB × 16,384 次配 48 B 附加数据模拟 Vault 尺寸。指标不含网络、口令派生和文件操作。不同 CPU、实际 TLS 会话及 Linux 吞吐需分别验证。

每个构建先跑一次预热，轮换顺序跑五轮，每轮先执行对应 `pocket-agent.exe bench`，再运行算法探针。数据目录与工作区各有同一份 2,097,152 B 的 `sample.bin`（0–255 字节循环）。下表为命令本身的五次中位数，单位十进制 MB/s。每次随机值内部再取 31 个 4 KiB 样本的中位数。缓存 I/O 不作为加密收益判据。

| 构建 | 数据目录顺序读 | 数据目录随机读 | 工作区顺序读 | 工作区随机读 |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 1,799.82 | 2,560.00 | 1,819.50 | 2,409.41 |
| A | 1,921.70 | 2,560.00 | 1,935.89 | 2,560.00 |
| B | 1,908.58 | 2,560.00 | 1,924.88 | 2,560.00 |

<details>
<summary>五轮算法原始值与复测探针</summary>

| 构建 | AES 16 KiB | ChaCha 16 KiB | ChaCha 4 KiB |
| --- | --- | --- | --- |
| Baseline | 111.361917 / 112.939207 / 113.961037 / 112.750322 / 112.958757 | 136.996168 / 135.651059 / 138.279206 / 137.062739 / 135.749793 | 131.261036 / 130.411903 / 131.616127 / 130.826132 / 132.429872 |
| A | 108.614330 / 105.754883 / 108.158076 / 109.061131 / 108.982713 | 130.900379 / 135.071051 / 135.324921 / 135.331811 / 135.331703 | 128.792823 / 130.515357 / 131.167391 / 128.356420 / 126.424348 |
| B | 109.988852 / 110.096920 / 110.762694 / 111.601003 / 109.757309 | 175.717321 / 177.214825 / 176.431532 / 177.825531 / 176.535532 | 168.778619 / 169.173809 / 168.926944 / 166.756863 / 169.719316 |

在每个待测清单下将以下内容存为 `temp/bench_run/ab.rs`。固定输入仅作基准，不能用于保存真实数据。

```rust
use chacha20poly1305::{AeadInOut, KeyInit, ChaCha20Poly1305};
use aes_gcm::Aes128Gcm;
use std::{hint::black_box as bb, time::Instant};

macro_rules! roundtrip {
    ($cipher:expr, $n:expr, $ad:expr, $loops:expr) => {{
        let ctx = $cipher;
        let mut data = Vec::with_capacity($n + 16);
        data.resize($n, 0x5au8);
        let mut nonce = [0u8;12];
        let count: u64 = $loops;
        let started = Instant::now();
        for i in 0u64..count {
            nonce[4..].copy_from_slice(&i.to_be_bytes());
            let n = nonce.into();
            ctx.encrypt_in_place(&n, bb(&$ad), &mut data).unwrap();
            bb(&data);
            ctx.decrypt_in_place(&n, bb(&$ad), &mut data).unwrap();
            bb(&data);
        }
        let seconds=started.elapsed().as_secs_f64();
        assert_eq!(data, vec![0x5a; $n]);
        2.0*count as f64*$n as f64 / 1048576.0 / seconds
    }};
}

fn main() {
    let aes = || Aes128Gcm::new_from_slice(bb(&[1;16])).unwrap();
    let chacha = |seed| ChaCha20Poly1305::new_from_slice(bb(&[seed;32])).unwrap();
    let ad = [23, 3, 3, 64, 16];
    let a = roundtrip!(aes(), 16384, ad, 8192);
    let b = roundtrip!(chacha(2), 16384, ad, 8192);
    let v = roundtrip!(chacha(3), 4096, [4;48], 16384);
    println!("{a:.6} {b:.6} {v:.6}");
}
```

从仓库根用 PowerShell 获取本次锁定构建的依赖路径。每种配置各保留一份不同文件名的探针和 CLI，再交错测量。

```powershell
$build = cargo build --release --locked --message-format=json
if ($LASTEXITCODE) { throw 'cargo build failed' }
$flags = @('--edition=2021', '--crate-name', 'aead_probe', '-C', 'opt-level=z',
    '-C', 'lto=fat', '-C', 'codegen-units=1', '-C', 'panic=abort', '-C', 'strip=symbols')
foreach ($item in ($build | ConvertFrom-Json)) {
    if ($item.reason -ne 'compiler-artifact') { continue }
    foreach ($file in $item.filenames) {
        if ($file -notlike '*.rlib') { continue }
        $flags += @('-L', ('dependency=' + (Split-Path -Parent $file)))
        if ($item.target.name -in @('aes_gcm','chacha20poly1305')) {
            $flags += @('--extern', ($item.target.name + '=' + $file))
        }
    }
}
rustc @flags -o temp/bench_run/probe.exe temp/bench_run/ab.rs
```

</details>

## 二进制结构

**Windows PE32+。** 通过 DOS 头中的 PE 偏移定位 `Machine=0x8664`、可选头 `0x20b` 与 9 个节。按节表将导入目录 RVA 换算成文件位置，遍历描述符至全零项。延迟导入目录 RVA 为 0。共 7 项。

| 系统组件 | 导入名称 |
| --- | --- |
| 基础、同步、网络 | `KERNEL32.dll`、`ntdll.dll`、`api-ms-win-core-synch-l1-2-0.dll`、`WS2_32.dll` |
| 系统服务及随机数 | `ADVAPI32.dll`、`bcryptprimitives.dll` |
| Windows 自带 CRT | `msvcrt.dll` |

无 `VCRUNTIME*`、`MSVCP*`、Python、Node、libgcc、libwinpthread 或其他需另行分发的 DLL。外部 Shell 和已配置的 MCP 程序按需启动。

**Linux ELF64。** 小端，`e_machine=62`（x86-64），`e_type=3`（ET_DYN，静态 PIE）。从 `e_phoff=64` 逐项解析 10 个 56 B 程序头。`PT_INTERP=0`，`PT_DYNAMIC=1`，逐个读取 16 B 动态项直至 `DT_NULL`，19 个非终止项中 `DT_NEEDED=0`。Oregon 实机的 `file` 识别为 `static-pie linked, stripped`，`ldd` 输出 `statically linked`。

## Windows 最终 release 实测

在 `temp/bench_run/` 内复制并核验二进制，构造独立的工作区和 `USERPROFILE`、`HOME`、`APPDATA`、`LOCALAPPDATA`、`TEMP`、`TMP`、`TMPDIR`。Windows 非便携模式实际使用 `USERPROFILE\.pocket`。便携副本旁放置空标记。两种模式各自通过 `doctor` 确认解析到预期目录。

### 启动与内存

每条命令先运行一次检查输出，再按表中顺序轮换 20 轮。Python 3.14.5 用 `perf_counter_ns` 从启动子进程计至退出，标准流指向空设备，包含创建、初始化、等待和退出开销。中位数取排序后第 10、11 项均值，P95 取第 19 项。没有清空 OS 缓存。

| 命令（ms） | 最小 | 中位数 | P95 | 最大 |
| --- | ---: | ---: | ---: | ---: |
| `version` | 8.5739 | 8.9904 | 10.4427 | 11.0827 |
| `doctor` | 12.0777 | 12.8626 | 13.7338 | 15.2181 |
| `--portable doctor` + 标记 | 17.0574 | 18.6704 | 20.9150 | 21.5365 |

<details>
<summary>启动耗时原始样本，单位 ms</summary>

| 轮次 | version | doctor | --portable doctor |
| ---: | ---: | ---: | ---: |
| 1 | 11.0827 | 13.7338 | 20.9150 |
| 2 | 10.0804 | 15.2181 | 18.4724 |
| 3 | 8.7654 | 12.8530 | 18.3589 |
| 4 | 10.4427 | 13.0417 | 18.3564 |
| 5 | 8.8650 | 13.4199 | 19.5288 |
| 6 | 9.1994 | 12.6917 | 17.6776 |
| 7 | 8.8926 | 13.1183 | 18.9497 |
| 8 | 8.9978 | 12.7131 | 18.3009 |
| 9 | 9.3225 | 12.7411 | 18.9772 |
| 10 | 9.6198 | 13.3622 | 21.5365 |
| 11 | 8.5739 | 12.0777 | 19.2153 |
| 12 | 8.8584 | 12.9226 | 17.5557 |
| 13 | 8.8835 | 13.2728 | 19.8966 |
| 14 | 8.6661 | 12.8721 | 18.0451 |
| 15 | 9.0416 | 12.3811 | 18.5568 |
| 16 | 9.2799 | 12.2011 | 18.3243 |
| 17 | 8.8409 | 13.3400 | 20.6202 |
| 18 | 9.5701 | 12.8332 | 19.8992 |
| 19 | 8.6630 | 12.7381 | 18.7840 |
| 20 | 8.9830 | 12.4158 | 17.0574 |

</details>

内存另起 20 个进程/命令。等待进程结束后保留句柄，用 Win32 `GetProcessMemoryInfo` 读取 `PROCESS_MEMORY_COUNTERS_EX`，分别取各项最大值。`PeakPagefileUsage` 对应进程提交峰值（PeakPagedMemorySize64），不等于写入交换文件的实际字节数。

| 命令 | PeakWorkingSetSize B | MiB | PeakPagefileUsage B | MiB |
| --- | ---: | ---: | ---: | ---: |
| `version` | 5,173,248 | 4.934 | 897,024 | 0.855 |
| `doctor` | 5,640,192 | 5.379 | 897,024 | 0.855 |
| `--portable doctor` | 5,664,768 | 5.402 | 901,120 | 0.859 |
| `bench` | 5,693,440 | 5.430 | 917,504 | 0.875 |

三条启动中位数均低于 25 ms，仅 `version` 低于 10 ms。以上命令峰值工作集均小于 15 MiB。未覆盖长会话、模型请求和子进程。程序报告的 `memory_budget` 仅用于内部资源计账。

### 完整 I/O 输出

最终版本在独立工作区的单次原始输出。只把公共路径前缀缩写为 `<run>`（`temp\bench_run\final`）。每目录各有一份 2 MiB 样本。写入测试另开独占、关闭即删除的临时文件，先同步写，再读回。两次测试均未修改配置。

```text
> pocket-agent.exe bench
Portable=false storage=per_turn persistence=writable
Data <run>\host\USERPROFILE\.pocket
Workspace <run>\work
CPU=16 RAM=16890 MB shell=Windows PowerShell memory_budget=0/7000000 bytes
No active profile, proxy unresolved
Cached I/O samples, up to 2 MiB per location. OS caching affects results.
data_dir
  sequential read 2097152 bytes 2695.22 MB/s 0.778 ms
  random 4 KiB read median 2560.00 MB/s 0.002 ms (31 samples)
workspace
  sequential read 2097152 bytes 2801.43 MB/s 0.749 ms
  random 4 KiB read median 2560.00 MB/s 0.002 ms (31 samples)
Recommended per_turn (conservative when data samples are missing). Configuration unchanged.

> pocket-agent.exe bench --write
Portable=false storage=per_turn persistence=writable
Data <run>\host\USERPROFILE\.pocket
Workspace <run>\work
CPU=16 RAM=16890 MB shell=Windows PowerShell memory_budget=0/7000000 bytes
No active profile, proxy unresolved
Cached I/O samples, up to 2 MiB per location. OS caching affects results.
data_dir
  sequential write+sync 2097152 bytes 315.25 MB/s 6.652 ms
  random 4 KiB write+sync median 10.73 MB/s 0.382 ms (31 samples)
  sequential read 2097152 bytes 2077.21 MB/s 1.010 ms
  random 4 KiB read median 2730.67 MB/s 0.002 ms (31 samples)
workspace
  sequential write+sync 2097152 bytes 371.28 MB/s 5.649 ms
  random 4 KiB write+sync median 10.94 MB/s 0.374 ms (31 samples)
  sequential read 2097152 bytes 2134.94 MB/s 0.982 ms
  random 4 KiB read median 2730.67 MB/s 0.002 ms (31 samples)
Recommended per_turn (conservative when data samples are missing). Configuration unchanged.
```

### 补充负载

`bench` 不调用下列路径。分别列出完整命令和直接链接最终 `libpocket_agent.rlib` 的 Windows 辅助程序结果，避免把算法吞吐解释成端到端延迟。

| 路径 | 工作量与验证 | 五轮中位数 |
| --- | --- | ---: |
| release CLI · `migrate-codex --source . search PHASE5_NEEDLE` | 2,000 个合成 JSONL 文件，每轮核对全部 20 个 ID | 1,844.8738 ms |
| release 库 · `search_files` | 同一语料，`literal`、路径 `.`、上限 100、4 个工作线程预算。计入 prepare + execute，命中 20 条、无截断 | 1,033.9143 ms |
| release CLI · `migrate-codex --source DIR export phase5-demo` | 1,000 条合成消息。每轮独立 gzip 解码并用 `sessions show` 回读验证 | 38.5506 ms |
| release 库 · `MemoryBudget::fast_gzip` | 10,000 条合成 JSONL，每轮 64 次，980,000 B → 30,813 B，解压逐字节核对 | 2,100.4405 MiB/s |
| release 库 · `vault_key_v1` | 合成口令，16 B 盐，PBKDF2-HMAC-SHA256 600,000 轮，32 B 输出 | 85.5884 ms |
| release 依赖 · Vault 尺寸 AEAD | B 的 ChaCha20-Poly1305，4 KiB，含认证解密，独立于口令派生 | 168.926944 MiB/s |

语料由 20 个目录各 100 个文件组成。每文件 403 B，两行分别是 `session_meta` 和 `event_msg/user_message`。编号 `0000…1999`，每 100 个文件第一个写入 `PHASE5_NEEDLE`，其余写入 `PHASE5_ABSENT`，均追加空格和 256 个 `x`。全程显式指定合成源目录。CLI 包含启动、遍历、解析和结果收集，工具探针在进程内搜索原始文本。

- CLI 搜索五次为 1940.3568、1838.3357、1835.2032、1888.6240、1844.8738 ms。
- `search_files` 五次为 1033.9143、1034.0223、1055.5317、1030.4151、1015.9585 ms。
- CLI 导出五次为 44.8799、39.8157、37.2559、38.5506、36.9653 ms。计时止于命令退出。每份还原 148,108 B，含一条头记录和 1,000 条消息，压缩后 3,733–3,766 B。

### USB 会话与文件快照

[usb_vault_undo_stress.rs](../tests/usb_vault_undo_stress.rs) 在独立子进程中重定向 7 个宿主环境目录，对树中每个相对路径记录长度、修改时间与文件 SHA-256。`usb_safe_zero_writes_until_one_flush` 追加 10 轮、40 条消息，每两轮执行一次独立工作区补丁与回滚，逐步检查 U 盘目录快照不变、数据目录尚未创建。一次 `flush` 后只出现 `.pocket/sessions/<id>.jsonl.gz` 及其父目录，校验单个 gzip 成员、完整记录和回放。临时模式与挂起写入的独立回归亦通过。

release 冒烟在标记副本上依次运行 `doctor`、`--portable doctor`、`--portable sessions list`、`--portable --ephemeral doctor` 和只读 `bench`。每次前后 17 个目录或文件节点逐项相同，新增文件 **0**。普通便携诊断确认 `Portable=true storage=usb_safe persistence=writable`。便携 `bench` 跳过未初始化数据目录，工作区顺序读 2,740.66 MB/s（0.765 ms），4 KiB 随机读 2,560.00 MB/s（0.002 ms，31 次），建议 `usb_safe`。

本版解析器拒绝 `--usb-safe` 和 `vault init`（两者返回 2）。采用默认便携策略和首次 `vault set PROFILE`。目录快照只能证明观察点间没有可见变化，无法审计瞬时写入、注册表、系统预取、终端或外部进程。批准的工作区编辑和 Vault 变更具有单独的写入路径。

### Windows 只读网络验证

用隔离配置设置三个无凭据档案，提供 `--profile ID doctor --check-net`，清空继承的代理和密钥环境，明确直连。按 [doctor.rs](../src/cli/doctor.rs) 的实现，此命令初始化 TLS 配置并检查下一跳 TCP。另以最终 release 库的 `platform::tls_config(TlsRoute::Provider)`、Rustls `ClientConnection`、SNI 和默认信任根完成真实握手，读取协商版本与套件。当前环境允许出站，未读真实密钥，未发送 HTTP 或模型请求。

| 端点 | CLI TCP | 实际协商 | 套件 |
| --- | --- | --- | --- |
| `api.openai.com:443` | 成功 | TLS 1.3 | `TLS13_AES_128_GCM_SHA256` |
| `generativelanguage.googleapis.com:443` | 成功 | TLS 1.3 | `TLS13_AES_256_GCM_SHA384` |
| `api.anthropic.com:443` | 成功 | TLS 1.3 | `TLS13_AES_128_GCM_SHA256` |

## Phase 6 质量门禁

| 命令 | 本次结果 |
| --- | --- |
| `cargo fmt --all -- --check` | 通过 |
| `cargo test --locked` | Windows **324 项通过，0 失败，0 忽略，0 过滤** |
| `cargo clippy --locked --all-targets -- -D warnings` | 通过，零警告 |
| `cargo clippy --locked --target x86_64-unknown-linux-musl --all-targets -- -D warnings` | 通过，零警告 |
| 双目标 `cargo build --release --locked` | Windows GNU 和 Linux musl 均与 Phase 5 发布物逐字节一致 |

Windows 核心回归共 274 项，含库单测 186、隔离与 MCP 21、协议 40、畸形输入 16、USB/Vault/回滚 11。[四个新增目标](../evals/README.md)按顺序通过 13、13、12、12 项，`eval_01` 至 `eval_50` 各执行一次。主程序单测和文档测试均为 0 项。合计 `274 + 13 + 13 + 12 + 12 = 324`。

### Phase 5 Linux 测试交接与执行范围

Phase 5 的 `cargo test --locked --target x86_64-unknown-linux-musl --no-run` 交叉编译了下表 6 个测试程序与配套 debug CLI，静态 ELF 校验通过。后续 Oregon 现场原生运行了其中的隔离与 MCP 目标，21 项全部通过。

Phase 5 的本地脚本替身测试覆盖重复部署、路径覆盖、保留无关文件、拒绝上级目录、两个 RSS 分支、错误校验值和退出清理。

本机 Cargo 将测试生成在 `debug/build/pocket-agent/<hash>/out/`。按 Cargo JSON 的 `profile.test` 和 `executable` 提取并逐个校验副本，统一交接目录为 `target/x86_64-unknown-linux-musl/debug/deps/`。不随 release 包部署。

| 用途 | 文件 | 字节 |
| --- | --- | ---: |
| 库单元测试 | `pocket_agent-69d48d1e23d85233` | 77,767,608 |
| 主程序单元测试 | `pocket_agent-d99604eca61a1b21` | 7,548,216 |
| 进程隔离与 MCP | `adversarial_isolation_mcp-9b5b2681c8666696` | 58,253,440 |
| 协议与 CLI | `e2e_llm_protocols-d8a1cfe273d212ba` | 69,386,384 |
| 畸形输入 | `fuzz_malformed_inputs-f5ed7be4abfdf339` | 67,425,448 |
| USB、Vault、回滚 | `usb_vault_undo_stress-9032edf9a2d83f1f` | 60,356,488 |
| 集成测试依赖的 debug CLI | `pocket-agent` | 66,025,760 |

**跨平台子进程路径。** 后缀为 `d8a1cfe273d212ba` 和 `9032edf9a2d83f1f` 的测试使用 `env!("CARGO_BIN_EXE_pocket-agent")`。这两份二进制内含 Windows 反斜杠路径。Linux 把该字符串视为一个文件名，在 PATH 中查找。上传上表 7 个文件到独立空目录后，可在该目录用 Bash 创建仅本次测试生效的同名链接。下列命令用于复测完整的 Phase 5 交接包，现场记录只覆盖 `adversarial_isolation_mcp`。

```bash
(
  set -e
  alias_dir=$(mktemp -d)
  trap 'rm -rf -- "$alias_dir"' EXIT
  bins=(pocket_agent-* adversarial_isolation_mcp-* e2e_llm_protocols-* fuzz_malformed_inputs-* usb_vault_undo_stress-*)
  chmod +x -- pocket-agent "${bins[@]}"
  cli=$(grep -aoE '[A-Z]:\\[A-Za-z0-9_.\\ -]+\\target\\x86_64-unknown-linux-musl\\debug\\pocket-agent' e2e_llm_protocols-* | head -n 1)
  test -n "$cli"
  ln -s -- "$PWD/pocket-agent" "$alias_dir/$cli"
  export PATH="$alias_dir:$PATH"
  for test_bin in "${bins[@]}"; do
    "./$test_bin" --test-threads=1
  done
)
```

## Oregon GCP e2-micro Live Measurements

现场时间为 2026-12-30 06:45（UTC+8，`2026-12-29T22:45Z`）。测试机位于 GCP `us-west1-a`（`e2-micro`），运行 Debian 13。

### 主机与发布物

`free -m` 记录的物理内存共 964 MiB，已用 572 MiB，空闲 228 MiB，缓冲与缓存 306 MiB，可用 392 MiB。Swap 共 1,023 MiB，已用 232 MiB，空闲 791 MiB。

```text
$ uname -a
Linux linux-e2-micro 6.12.121+deb13-cloud-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.12.121-1 (2026-12-06) x86_64 GNU/Linux
$ file ./pocket-agent
./pocket-agent: ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), static-pie linked, stripped
$ ldd ./pocket-agent
statically linked
$ sha256sum -c SHA256SUMS.txt
pocket-agent: OK
```

现场文件 **2,492,432 B（2.377 MiB）**，SHA-256 为 `0dc79d7ec5b9cee1ad8fe2f0c75d4a83b122f3222c56b623fac0e5803b66c228`，与 Linux 发布包逐项相符。

### 启动耗时与峰值 RSS

前三条命令各计时 20 次，包含进程创建至退出。中位数取排序后第 10、11 项的均值，P95 取第 19 项。`bench` 只测 RSS 和 I/O。现场使用 `VmHWM-sampled`，每条命令另启 5 个子进程，从各自的 `/proc/<pid>/status` 采样并取最大值。进程最后一次采样到退出之间的峰值可能漏记。

| 命令 | 最小 ms | 中位数 ms | P95 ms | 最大 ms | 峰值 RSS KiB | MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `version` | 0.6334 | **0.8179** | 1.2678 | 1.7250 | 804 | 0.785 |
| `doctor` | 1.1950 | **1.3746** | 1.7762 | 2.7913 | 1,728 | 1.688 |
| `--portable doctor` | 1.2139 | **1.4091** | 1.9382 | 1.9461 | 1,724 | 1.684 |
| `bench` | — | — | — | — | **1,796** | **1.754** |

### 缓存读取与存储建议

`bench` 报告 `CPU=2 RAM=1011 MB shell=bash`，建议采用 `per_turn`。每个目录顺序读取 2 MiB，随机读取 4 KiB 共 31 次，按耗时中位数计算随机读吞吐量。结果受操作系统缓存影响。

| 位置 | 顺序读 MB/s | 耗时 ms | 随机 4 KiB 读 MB/s | 中位耗时 ms |
| --- | ---: | ---: | ---: | ---: |
| `data_dir` | 1,670.08 | 1.256 | 1,142.54 | 0.004 |
| `workspace` | 1,838.50 | 1.141 | 1,132.43 | 0.004 |

### 便携与临时模式的零写入检查

| 命令 | 退出码 | 结果 | 相对初始目录快照 |
| --- | ---: | --- | --- |
| `--portable --ephemeral doctor` | 0 | stdout 含 `Portable=true storage=ephemeral persistence=ephemeral` | 不变，新增 0 个文件 |
| `--portable --ephemeral sessions list` | 1 | 拒绝访问磁盘会话，stderr 含 `read_only` | 不变，新增 0 个文件 |
| `--portable sessions list` | 0 | 正常列举会话 | 不变，新增 0 个文件 |

[会话目录检查](../src/session/mod.rs#L152-L159)在临时模式下拒绝磁盘操作。[验收脚本](../scripts/verify_linux.sh#L111-L135)要求第二条命令同时满足退出码和标准错误两项条件。每条命令后均与同一份初始快照比较路径、大小和修改时间。快照只反映观察点之间的可见变化。

### 美国俄勒冈直连与 TLS 1.3

现场未使用代理或调用 API。CLI 初始化 TLS 配置并检查下一跳 TCP，OpenAI 档案的输出为 `TLS configuration ready. TCP connection to next hop succeeded. No API request sent.`。Python `ssl` 另行验证证书并完成 TLS 1.3 握手。

| 直连端点 | `doctor --check-net` 退出码 | Python 独立握手 | 协商套件 |
| --- | ---: | --- | --- |
| `api.openai.com:443` | 0 | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` |
| `generativelanguage.googleapis.com:443` | 0 | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` |
| `api.anthropic.com:443` | 0 | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` |

### Linux 原生集成测试

在 Oregon 的 Debian 13（内核 6.12）上原生执行 `x86_64-unknown-linux-musl` 目标的 `adversarial_isolation_mcp`，结果为 `21 passed; 0 failed; 0 ignored; finished in 6.50s`。覆盖 Unix `pre_exec` 文件描述符清理、进程组内孙进程回收、stdio MCP 监督、沙箱隔离和 SSRF 防护。这 21 项单独计数，Windows 的 324 项全量结果见上文。

### 复测方法

上述数据来自 Phase 6 现场逐项记录。原脚本在预期的 `read_only` 处提前退出。修订版在本地通过 Bash 语法检查和 Windows 发布版三条离线命令验证，本轮未在远端重跑整份脚本。

从仓库根目录部署后，验收脚本在 `/tmp/pocket-agent-verify` 独占目录内使用隔离 HOME。记录各项 `RESULT` 行和清理后的最终退出码。Linux 集成测试程序需单独运行。

```bash
DEPLOY_HOST=your-server.example.com DEPLOY_USER=your-user bash scripts/deploy_linux.sh
ssh your-user@your-server.example.com 'cd ~/pocket-agent && ./verify_linux.sh'
```
