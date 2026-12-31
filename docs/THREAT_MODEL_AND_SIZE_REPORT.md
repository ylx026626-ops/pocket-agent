# PocketAgent 0.1.0 · 部署威胁模型与二进制体积剖析

Phase 6 技术白皮书 · 发布基线 `1185307` · 合并验收 `main@4bb83b0` · Windows x64 GNU / Linux x86-64 musl

**部署结论。** 陌生 Windows 电脑上，便携模式约束应用数据的写入位置，临时模式让新会话只驻留内存。能记录输入或读取进程内存的宿主仍能接触解锁后的密钥。Oregon 的 964 MiB 实例上，四个短命令中最高的采样峰值 RSS 为 **1,796 KiB（1.754 MiB，约占物理内存 0.182%）**。长会话和外部工具需要另计资源。

| 发布物 | 文件大小 | MiB | 相对 `codex.exe` 的体积降幅 | 运行时依赖边界 |
| --- | ---: | ---: | ---: | --- |
| `dist/usb-portable/pocket-agent.exe` | 2,097,152 B | 2.000000 | **99.49%** | 7 个系统 DLL，需另行分发的运行库 DLL 为 0 个 |
| `dist/cloud-linux/pocket-agent` | 2,492,432 B | 2.376968 | **99.40%** | 静态 PIE，0 个 `DT_NEEDED` 项 |

参照值取自 [Phase 5 基准](BENCHMARKS.md)，`codex.exe` 为 412,404,000 B（约 393.3 MiB）。降幅按 `100 × (1 − 文件字节数 / 412404000)` 计算，仅比较裸文件。全文以 1 MiB = 1,048,576 B、1 KiB = 1,024 B 换算，MB 使用十进制。

**证据范围。** 部署边界依据[架构契约](ARCHITECTURE.md)及下文链接的源码。Windows A/B 数据沿用 Phase 5 记录。Phase 6 合并后在 Windows 运行全套测试，重建两端 release 并核对发布包。Oregon 数据来自[现场验收记录](BENCHMARKS.md#oregon-gcp-e2-micro-live-measurements)。本轮在本地复核修订后的零写入检查，未重新连接服务器。

## 1. 系统安全模型与部署边界

模型输出、工作区文件、网页、MCP 返回值均按不可信输入处理。内置工具受工作区与审批策略约束。批准 Shell 或 MCP 后，外部程序获得当前用户的系统权限。以下保证以运行中的二进制、操作系统和审批界面可信为前提。

### 1.1 场景 A · 陌生 Windows PC 上的 U 盘便携模式

保护对象包括 Vault 口令与 API Key、会话文本、获准修改的文件以及宿主上的个人目录。需要分别考虑遗失的 U 盘、被改写的配置、指向工作区外的文件路径和掌控宿主的攻击者。便携包从 U 盘运行，仍使用宿主 Windows 内核。

首次使用先运行 `pocket-agent.exe doctor`，核对 `Portable=true`、`storage=usb_safe` 和 `Data` 指向的实际目录。若标记缺失且未传 `--portable`，Windows 默认数据目录是 `%USERPROFILE%\.pocket`。需要临时会话时再用 `--portable --ephemeral doctor` 核对两项存储状态。

| 风险 | 应用控制 | 适用范围与失效处理 |
| --- | --- | --- |
| 配置和会话误写宿主 | [路径解析](../src/config.rs#L74-L165)检查可执行文件旁的普通文件 `.pocket-portable`，也可显式传 `--portable`。两者均选择 `<exe_dir>/.pocket/`，工作区另行解析 | 标记异常或路径重定向会被拒绝。数据目录与受保护宿主目录重叠时暂停写入，不回退到用户主目录 |
| 频繁写盘、意外拔盘 | 未覆盖存储配置时，便携模式默认 `usb_safe`。[会话存储](../src/session/store.rs)在普通轮次内只更新 RAM，**会话持久化写入 0 次**，连建目录也推迟。`/save` 或正常退出时才发布有改动的 `.jsonl.gz` | 先检查 `/usb` 并等保存成功再拔盘。写入暂停后保留尚在进程中的数据，进程异常终止可能丢失未保存内容。Vault 更新、导出和获批的工作区编辑有各自的写入路径 |
| 临时使用留下会话 | `--ephemeral` 优先于配置，新会话只驻留 RAM，可读取已有配置与 Vault。[退出流程](../src/cli/mod.rs#L738-L766)跳过保存，[磁盘会话目录](../src/session/mod.rs#L152-L159)拒绝访问 | 禁止持久化新会话和更改 Vault。工具权限独立，要求无工作区写入时不要批准补丁、Shell、MCP 或使用 `--yes` |
| 诱导读取或覆盖工作区外文件 | [Workspace 沙箱](../src/tools/sandbox.rs)固定根句柄和文件身份，逐组件检查规范路径、卷与文件 ID。拒绝绝对路径、`..`、symlink、junction、其他 reparse point、多硬链接文件、NTFS ADS 的 `:` 及 `CON`、`NUL`、`COM1`、`CLOCK$` 等保留设备名 | 数据目录、标记、当前可执行文件及其别名受保护。[检查点](../src/tools/checkpoint.rs)只覆盖本进程的内置补丁，最多 64 项、共 2 MiB。外部工具的操作无法通过 `/undo` 回滚 |
| 附带运行库或失控子进程 | PE 导入目录仅列出系统组件，详见第 3 节。Windows [启动器](../src/tools/shell.rs)限制可继承句柄，并在恢复子进程执行前将其加入 Job Object | Shell 及配置的 MCP 仍需对应的外部程序。进程生命周期管理无法限制其全部文件和网络权限 |

**零写入的实测含义。** [USB 压力用例](../tests/usb_vault_undo_stress.rs#L405-L497)追加 10 轮、40 条消息，每两轮在独立工作区做一次补丁和撤销。各检查点的便携目录快照一致，数据目录尚未创建。一次 `flush` 后仅增加会话归档及父目录，验证单个 gzip 成员并回读。另据 [Windows 发布版测试](BENCHMARKS.md)，五条便携诊断或只读命令前后 17 个节点一致，新增文件 0 个。两项证据均来自本地目录，未做物理 U 盘拔插或系统级写入跟踪。

#### Vault v1 的保护范围

1. **静态凭据。** [Vault](../src/vault.rs) 将密钥保存在 `secrets.enc`。解密前核对帧长、版本与固定轮数。[`vault_key_v1`](../src/types.rs#L594-L610) 使用 PBKDF2-HMAC-SHA256 **600,000 轮**，以 16 B 盐派生 32 B 密钥。每次封装重新生成盐和 12 B nonce。ChaCha20-Poly1305 以原始 48 B 头为 AAD，验证 16 B 标签后才解析明文。`zeroize::Zeroizing` 在正常释放时清除受管口令、派生密钥、明文及含凭据的请求头缓冲区。
2. **更新与恢复。** 更改已有 Vault 时先认证旧帧并复核磁盘版本。先把上一份已认证密文发布为 `secrets.enc.bak`，再替换主文件并回读。备份发布失败会阻止主文件替换。`vault recover` 要求显式操作并独立认证备份，恢复后回到上一代。缺少外部可信版本记录时，跨进程重启无法识别所有旧有效副本的回放。
3. **凭据去向。** 便携模式忽略继承的模型密钥环境变量。[`CredentialBinding`](../src/types.rs#L780-L812) 绑定档案、提供商类型、规范化 HTTPS 地址（含路径前缀）和有效代理。仅匹配对应内置源时可自动放行。自定义源要在当前会话确认，`exec` 需提供精确的 `--allow-origin`。同一绑定用于[取密钥和构建客户端](../src/cli/mod.rs#L684-L711)，路由改变时丢弃旧客户端及其连接、票据。该约束固定凭据投递目的地，证书验证另由 TLS 完成。

**残余风险。** 会话 gzip 仍是可读明文。掌控宿主的攻击者可以记录按键、截屏、转储进程内存或修改正在运行的程序。强行终止和 `panic="abort"` 可能跳过析构。OS Prefetch、换页、崩溃转储、终端回滚缓冲区（scrollback）与历史记录都可能留痕。目录快照只能比较观察点之间的可见状态。无法信任宿主时，应保持 Vault 锁定，避免输入密钥或处理敏感原文。

### 1.2 场景 B · 小内存云主机

目标是保护云主机上的凭据、会话、工作区、进程和内存余量。模型可提出高开销工具调用，网络对端可返回异常的地址集合、重定向或不完整响应，子进程可迟迟不退出。以下机制依赖可信内核和文件系统，仍需为外部工具、其他进程与操作系统留出资源。

在 Linux 非便携模式下，默认数据目录是 `$HOME/.pocket`。未显式选择其他策略时，[会话存储](../src/session/store.rs#L239-L254)使用 `per_turn` 逐轮写入日志，保存时再归档。日志与归档都可能含敏感文本，主机账户及其目录权限直接影响保密性。

| 边界 | 实现与触发条件 | 可验证的结果与限制 |
| --- | --- | --- |
| 运行库 | [目标配置](../.cargo/config.toml)以 `rust-lld` 和 `link-self-contained=yes` 链接 `x86_64-unknown-linux-musl` | 静态 PIE 无动态解释器和依赖共享库条目。仍依赖主机内核、文件权限、网络及获准启动的外部程序 |
| 内部内存 | [`MemoryBudget`](../src/types.rs#L375-L419) 的上限为 **7,000,000 B（7 MB）**。申请时原子检查加法与剩余额度，超限拒绝。工具输出、历史、压缩工作区和受管线程栈共享额度 | [`MemoryPermit::shrink_to`](../src/types.rs#L468-L502) 只向下收缩，归还多占的额度，析构时归还余额。[工具批次](../src/agent/mod.rs#L478-L498)按实际保留的消息重新计算占用。这个上限仅约束受管预留，不限制整个进程的 RSS、子进程或系统缓存 |
| Linux 文件描述符 | [`pre_exec`](../src/tools/shell.rs#L518-L650) 对 FD ≥ 3 先调用 `close_range` 并设置 `CLOSE_RANGE_CLOEXEC`。遇 `ENOSYS`、`EINVAL` 或 `EPERM`，用固定缓冲区通过 `getdents64` 枚举 `/proc/self/fd`，逐项设置 `FD_CLOEXEC` | 仅在目录打不开时才扫描 `[3, limit)`。`limit` 由 fork 前的 `_SC_OPEN_MAX` 提供，必须在 3 至 65,536 之间。上限未知、过高或无法可靠标记时拒绝启动。目标是在 exec 时关闭额外 FD |
| Unix 子孙进程 | Shell 与 [MCP stdio](../src/mcp/stdio.rs) 共用启动器。`CommandExt::process_group(0)` 通过 `setpgid(0, 0)` 建组。[回收路径](../src/tools/shell.rs#L403-L486)使用 `waitid` 配合 `WNOWAIT` 观察组长，核对组号，先 `kill(-pgid, SIGKILL)` 再 `waitpid` | 正常结束、超时和取消都清理同组孙进程，避免遗留管道。启动器未调用 `setsid`。自行创建新会话或离开该组的后代超出组信号覆盖范围 |
| 并发替换父目录 | [`atomic_write_file` 的发布实现](../src/platform/atomic.rs#L145-L211)在 Unix 生产路径使用 `atomic_write_file_pinned`。以禁止跟随链接的目录 FD 读取 `(dev, ino)`，在暂存前与批准时的身份比较 | 不符即返回 `ParentChanged`。一致才经该 FD 执行 `openat`、同步临时文件、复核与 `renameat` 或 `renameat2`。改名后目录同步失败会锁定为 `CommitUncertain`。单文件发布不提供多文件断电原子性 |

#### SSRF 与 IPv4/IPv6 双栈

[`web_fetch`](../src/tools/web_fetch.rs) 只访问公开 HTTPS 目标的 443 端口。每一跳都按以下顺序收窄访问范围。

1. DNS 查询前检查主机语法，阻止本地域名及 `metadata.google.internal` 等目标。DNS 名按绝对域名查询。拒绝空结果和超过 64 项的集合。
2. [地址策略](../src/types.rs#L1735-L1826)将 IPv4-mapped IPv6 归一到 IPv4，逐项检查 A 和 AAAA。拒绝私网、回环、链路本地、云元数据地址及本机接口地址。IPv6 限于 `2000::/3` 内通过特殊前缀排除检查的地址。任意一项不合规便拒绝整组，即使本机没有该地址族的路由。
3. 全部通过后才选首个有路由的地址，把主机、数值 IP、端口和路径绑定到 `PinnedHop`。审批后在拨号前再检查该 IP。[传输层](../src/llm/http.rs#L1364-L1384)直连并比对 `peer_addr`，用原主机做证书校验和 Host，不借用模型代理、凭据、连接池或会话票据。最多 3 次重定向，每跳重新解析、固定并审批，响应体合计上限 1 MiB。

模型服务和诊断的[双栈拨号](../src/llm/http.rs#L357-L406)使用另一条路径。若两族都有地址，第二次尝试优先切换地址族，在总截止时间内分配各地址的连接时间。此策略只改善可达性，网页抓取仍须先通过整组地址检查。

### 1.3 Oregon GCP `e2-micro` 实机记录

现场时间为 2026-12-30 06:45（UTC+8，`2026-12-29T22:45Z`）。测试机位于 GCP `us-west1-a`（`e2-micro`），运行 Debian 13。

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

现场文件为 **2,492,432 B（2.377 MiB）**，SHA-256 为 `0dc79d7ec5b9cee1ad8fe2f0c75d4a83b122f3222c56b623fac0e5803b66c228`。两项数值均与第 3 节解析的本地 ELF 一致。

#### 启动耗时与峰值驻留内存

前三条命令各启动独立进程 20 次，计时覆盖进程启动至退出。中位数取排序后第 10、11 项均值，P95 取第 19 项。RSS 单独采样，现场来源为 `VmHWM-sampled`。[验收脚本](../scripts/verify_linux.sh#L70-L109)的这条路径另起 5 个子进程，读取各自的 `/proc/<pid>/status` 并保留观察到的最大 `VmHWM`。短进程在最后一次采样与退出之间的增长可能漏记。

| 命令 | 最小 ms | 中位数 ms | P95 ms | 最大 ms | 峰值 RSS KiB | MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `version` | 0.6334 | **0.8179** | 1.2678 | 1.7250 | 804 | 0.785 |
| `doctor` | 1.1950 | **1.3746** | 1.7762 | 2.7913 | 1,728 | 1.688 |
| `--portable doctor` | 1.2139 | **1.4091** | 1.9382 | 1.9461 | 1,724 | 1.684 |
| `bench` | — | — | — | — | **1,796** | **1.754** |

最高采样值为 `1,796 / 1,024 = 1.75390625 MiB`，即 **< 1.8 MiB**。按物理内存计算，`100 × 1796 / (964 × 1024) ≈ 0.18194%`，即 **< 0.2%**。分母不计 Swap。测试没有覆盖长对话、完整模型流、Shell 或 MCP 子进程的内存峰值。

#### 缓存 I/O 与持久化

[`bench`](../src/cli/bench.rs#L108-L170) 报告 `CPU=2 RAM=1011 MB shell=bash`，建议采用 `per_turn`。每个目录顺序读取 2 MiB，随机读取 4 KiB 共 31 次，按耗时中位数计算随机读吞吐量。结果受操作系统缓存影响。

| 位置 | 顺序读 MB/s | 耗时 ms | 随机 4 KiB 读 MB/s | 中位耗时 ms |
| --- | ---: | ---: | ---: | ---: |
| `data_dir` | 1,670.08 | 1.256 | 1,142.54 | 0.004 |
| `workspace` | 1,838.50 | 1.141 | 1,132.43 | 0.004 |

| 命令 | 退出码 | 结果 | 相对初始目录快照 |
| --- | ---: | --- | --- |
| `--portable --ephemeral doctor` | 0 | stdout 含 `Portable=true storage=ephemeral persistence=ephemeral` | 不变，新增 0 个文件 |
| `--portable --ephemeral sessions list` | 1 | 拒绝访问磁盘会话，stderr 含 `read_only` | 不变，新增 0 个文件 |
| `--portable sessions list` | 0 | 正常列举会话 | 不变，新增 0 个文件 |

[会话目录检查](../src/session/mod.rs#L152-L159)在临时模式下拒绝访问磁盘会话。[修订后的脚本](../scripts/verify_linux.sh#L111-L135)仅对第二条命令接受退出码 1，同时要求 stderr 含 `read_only`。每次都与同一份初始快照比较路径、大小与修改时间。原脚本在第二条命令处提前退出，表中列出的是现场逐项结果。

#### 美国俄勒冈直连网络

| 直连端点 | `doctor --check-net` 退出码 | Python 独立握手 | 协商套件 |
| --- | ---: | --- | --- |
| `api.openai.com:443` | 0 | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` |
| `generativelanguage.googleapis.com:443` | 0 | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` |
| `api.anthropic.com:443` | 0 | `TLSv1.3` | `TLS_AES_256_GCM_SHA384` |

现场未使用代理或调用 API。[CLI](../src/cli/doctor.rs#L123-L161) 初始化 TLS 配置并检查下一跳 TCP，OpenAI 档案的输出为 `TLS configuration ready. TCP connection to next hop succeeded. No API request sent.`。[Python `ssl`](../scripts/verify_linux.sh#L137-L163) 另行验证证书并完成 TLS 1.3 握手。现场测试未覆盖 PocketAgent 在 Linux 上的认证请求、完整 SSE 流或计费。

#### Linux 原生集成测试

在 Oregon 的 Debian 13（内核 6.12）上原生执行 `x86_64-unknown-linux-musl` 目标的 [`adversarial_isolation_mcp`](../tests/adversarial_isolation_mcp.rs)，结果为 `21 passed; 0 failed; 0 ignored; finished in 6.50s`。覆盖 Unix `pre_exec` 文件描述符清理、进程组内孙进程回收、stdio MCP 监督、沙箱隔离和 SSRF 防护。

## 2. 密码实现、协议与故障处理

### 2.1 客户端 TLS 与受限复用

[`client_provider` 与 `tls_config`](../src/platform/mod.rs) 使用 `rustls 0.23.49`、`rustls-rustcrypto 0.1.0-pre.0` 和 `webpki-roots 1.0.12`。`OnceLock` 延迟初始化信任根和配置模板。客户端保留服务器证书链与主机名验证，使用 HTTP/1.1 ALPN，关闭客户端证书认证和 early data。

- **签名路径。** 设置 `provider.key_provider = &NOOP_KEY_PROVIDER`，私钥加载直接返回错误。这样切断了客户端对私钥加载及签名实现的引用，使 fat LTO 有机会消除不可达代码。两份成品没有逐函数归因数据，无法单列这一项节省的字节数。
- **套件筛选。** 针对[架构审查](audits/phase1b_architecture_review.md)记录的短记录处理问题，从 TLS 1.2 协商列表移除 `TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256` 与 `TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256`。仍保留 TLS 1.2 AES-128/256-GCM、TLS 1.3 ChaCha20-Poly1305，以及 P-384、RSA、Ed25519 签名验证。Vault 的 AEAD 不受这项 TLS 筛选影响。
- **复用范围。** 每个模型路由独立设置 `Resumption::in_memory_sessions(8)`，最多缓存一条空闲连接，TTL 为 20 秒。只有 HTTP 消息定界完整、流式解析与生成收尾成功后才回收。固定目标的网页请求禁用恢复并发送 `Connection: close`。
- **有界票据处理。** [空闲探测](../src/llm/http.rs#L653-L700)在归还与复用时切到非阻塞模式。每次探测最多读 8 次，含被中断的读取，每轮检查取消与截止时间。必须在完整 TLS 记录边界遇到 `WouldBlock`，若读到新字节还需确认 TLS 1.3 票据计数增长。遇 EOF、`close_notify`、残缺记录、待读明文、待写数据或超限即弃用连接。

[架构契约](ARCHITECTURE.md)将预发布版提供方标为实验性。Windows 的 Rustls 握手记录、Oregon 的独立握手与本地回环回归提供不同层次的证据。双平台四种模型协议的真实应用流仍需单独验收。

### 2.2 提交、重试与工具副作用

| 已知状态 | 处理约束 | 依据 |
| --- | --- | --- |
| 模型 POST 已写出至少一个字节，尚无最终 HTTP 状态即失败 | `submitted && !response` 触发 `submission_uncertain`。保留原始失败原因，不自动重发，也不推定已收费或免费。再次提交前先核实服务端状态 | [`Attempt` 与 `Submission`](../src/llm/http.rs#L1072-L1111)、[协调器](../src/agent/mod.rs#L380-L398) |
| 收到明确的 HTTP 429 或 500–599，且请求未被接受 | 最多重试 3 次，共 4 次尝试。遵守 `Retry-After`、退避、取消与总期限。已接受请求的部分流失败保留可确认的用量，禁止透明重放 | [生成循环](../src/llm/mod.rs#L516-L571)、[重试策略](../src/llm/retry.rs#L125-L165) |
| 可能有写入副作用的 MCP `tools/call` 遇到断连、超时或取消 | 中断调用只向上报告一次失败，绝不自动重放。重新发现工具时更新代次，旧句柄失效。按需重启受退避和每滚动 60 秒最多 2 次的限制。远端操作可能已生效 | [MCP 监督器](../src/mcp/mod.rs)、[隔离回归](../tests/adversarial_isolation_mcp.rs) |

### 2.3 三轮五路跨模型红队审查

[架构审查](audits/phase1b_architecture_review.md)先确定约束，Phase 4 每轮由四路 GPT max 专项审查和一路 Gemini Neon XHigh 交叉审查组成。下表按各轮合并清单与修复记录归纳。测试数为该轮 Windows 全套执行数，不能跨轮相加。

| 阶段 | 关键决策与回归证据 | 记录结果 |
| --- | --- | --- |
| [Phase 1B / 1C](audits/phase1b_architecture_review.md) | 确定客户端 TLS、Vault 去向绑定、原子发布、工作区身份与受管进程边界，区分设计约束和集成验证 | 骨架阶段 35 项通过 |
| [第 1 轮](audits/round1_redteam.md) | 处理合并清单中的 18 项问题，涵盖凭据地址规范化、父目录身份检查、USB 待存记录和中断 RPC 处理 | 242 项通过，未推迟任何 P0/P1 |
| [第 2 轮](audits/round2_redteam.md) | 增补 TLS 票据和关闭告警检查、双栈拨号、Linux FD 枚举、内存额度归还与 MCP 最后应答处理 | 259 项通过 |
| [第 3 轮](audits/round3_redteam.md) | 为 TLS 探测及 FD 回退设硬上限，补齐撤销容量、提交不确定性与工具代次失效检查。五路均报告 0 个 P0，12 个 P1 已处理 | 274 项通过，0 失败、0 忽略 |

**合并清单最终未解决项为 0 P0、0 P1。** 结论限于已记录的问题和检查范围。

### 2.4 Phase 6 合并验收

Windows 上的 `cargo test --locked` 共 **324 项通过，0 失败，0 忽略，0 过滤**。其中 274 项为核心回归，[四个离线评测目标](../evals/README.md)分别通过 13、13、12、12 项。`cargo fmt` 检查通过，Windows GNU 与 Linux musl 的全目标 Clippy 均为零警告。第 1.3 节的 Linux 原生测试结果单独统计。

## 3. 最终发布文件的 PE32+ 与 ELF64 体积剖析

### 3.1 文件身份与计数方法

以下路径相对仓库根目录。Python 使用 `hashlib.sha256` 对完整字节流取摘要，用 `struct.unpack_from` 按小端读取头字段。Phase 6 从空构建目录重建，Windows 使用原版 PE 时间戳 `SOURCE_DATE_EPOCH=1798583260`。两端产物与对应的 `dist` 文件逐字节相同，摘要匹配各包 `SHA256SUMS.txt` 及 [Phase 5 发布清单](BENCHMARKS.md#发布物)。新增 50 项评测对两个可执行文件的体积增量均为 **0 B**。

| 本次读取路径 | SHA-256 |
| --- | --- |
| `dist/usb-portable/pocket-agent.exe` | `bf49c6bd393d9f158b0d77a3626fe44628c9a4c79076b6ebb99b34e623825f20` |
| `dist/cloud-linux/pocket-agent` | `0dc79d7ec5b9cee1ad8fe2f0c75d4a83b122f3222c56b623fac0e5803b66c228` |

每个有文件内容的节记为半开区间 `[文件偏移, 文件偏移 + 文件字节数)`。将这些区间与各头表一起排序，检查无重叠、无越界，逐字节检查间隙是否全为零，直至文件结尾。下表偏移用十六进制，大小用十进制 B。文件占比为 `100 × 该行文件字节数 / 文件总字节数`，显示至小数点后五位。合计按整数计算，分项四舍五入会产生尾差。

### 3.2 Windows x64 · PE32+

DOS 头 `0x3C` 处的 `e_lfanew` 指向 `0x80` 的 PE 签名。COFF 的 `Machine=0x8664`，节数 9。可选头从 `0x98` 开始，长 240 B，`Magic=0x020B`。节表从 `0x188` 开始，9 × 40 B，止于 `0x2F0`。`FileAlignment=512`，`SectionAlignment=4096`。

| 节或头部 | 文件偏移 | RVA | VirtualSize B | 文件 B | 其中节尾补零 B | 文件占比 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 各头及节表 | `0x000000` | — | — | 752 | — | 0.03586% |
| 头部补零 | `0x0002F0` | — | — | 272 | — | 0.01297% |
| `.text` | `0x000400` | `0x001000` | 1,702,920 | 1,703,424 | 504 | 81.22559% |
| `.data` | `0x1A0200` | `0x1A1000` | 3,248 | 3,584 | 336 | 0.17090% |
| `.rdata` | `0x1A1000` | `0x1A2000` | 266,848 | 267,264 | 416 | 12.74414% |
| `.pdata` | `0x1E2400` | `0x1E4000` | 46,164 | 46,592 | 428 | 2.22168% |
| `.xdata` | `0x1EDA00` | `0x1F0000` | 61,372 | 61,440 | 68 | 2.92969% |
| `.bss` | `0x000000` | `0x1FF000` | 480 | 0 | 0 | 0.00000% |
| `.idata` | `0x1FCA00` | `0x200000` | 6,264 | 6,656 | 392 | 0.31738% |
| `.tls` | `0x1FE400` | `0x202000` | 152 | 512 | 360 | 0.02441% |
| `.reloc` | `0x1FE600` | `0x203000` | 6,400 | 6,656 | 256 | 0.31738% |
| **合计** | | | | **2,097,152** | **2,760** | **100%** |

节行的文件偏移和文件 B 取自 `PointerToRawData` 和 `SizeOfRawData`。`.bss` 的原始指针为零，只在内存中占 480 B。其余 8 节的原始大小均大于 `VirtualSize`，多出的 2,760 B 实测全零，已包含在对应节的文件 B 中。`.tls` 保存线程局部存储数据。

**字节平衡。** `752 + 272 = 1,024 B`，与 `SizeOfHeaders` 一致。`1,024 + 2,096,128 = 2,097,152 B`。末节 `.reloc` 从 `0x1FE600` 延伸至 `0x200000`，恰好到文件末尾。

将导入目录的 `RVA 0x200000` 映射到 `.idata` 的文件偏移 `0x1FCA00`，遍历导入描述符至全零项。延迟导入目录的 RVA 和长度均为零。实际导入的 7 个名称如下表所示。

| 用途 | 导入名称 |
| --- | --- |
| 基础系统与同步 | `KERNEL32.dll`、`ntdll.dll`、`api-ms-win-core-synch-l1-2-0.dll` |
| 系统服务与随机数 | `ADVAPI32.dll`、`bcryptprimitives.dll` |
| 网络与系统 CRT | `WS2_32.dll`、`msvcrt.dll` |

导入表无另需分发的 `VCRUNTIME`、`MSVCP`、`libgcc` 或 `libwinpthread`。结论适用于交付的主程序，用户另行配置的外部工具有独立依赖。

### 3.3 Linux x86-64 · ELF64 节表

ELF 标识为 64 位、小端，`e_machine=62`，`e_type=3`（`ET_DYN`），入口虚拟地址 `0x095000`。`e_phoff=0x40`，程序头 10 × 56 B。`e_shoff=0x260190`，节头 26 × 64 B。按 `e_shstrndx=25` 指定的 `.shstrtab` 解码节名。表中编号与原始节头索引相同。

| 索引与节名或文件区域 | 文件偏移 | sh_size B | 文件 B | 文件占比 |
| --- | ---: | ---: | ---: | ---: |
| ELF 头 | `0x000000` | — | 64 | 0.00257% |
| 程序头表 | `0x000040` | — | 560 | 0.02247% |
| 0 · `SHT_NULL` | `0x000000` | 0 | 0 | 0.00000% |
| 1 · `.dynsym` | `0x000270` | 24 | 24 | 0.00096% |
| 2 · `.gnu.hash` | `0x000288` | 28 | 28 | 0.00112% |
| 3 · `.hash` | `0x0002A4` | 16 | 16 | 0.00064% |
| 4 · `.dynstr` | `0x0002B4` | 1 | 1 | 0.00004% |
| 补零 | `0x0002B5` | — | 3 | 0.00012% |
| 5 · `.rela.dyn` | `0x0002B8` | 77,160 | 77,160 | 3.09577% |
| 补零 | `0x013020` | — | 32 | 0.00128% |
| 6 · `.rodata` | `0x013040` | 215,297 | 215,297 | 8.63803% |
| 补零 | `0x047941` | — | 3 | 0.00012% |
| 7 · `.gcc_except_table` | `0x047944` | 5,492 | 5,492 | 0.22035% |
| 8 · `.eh_frame_hdr` | `0x048EB8` | 38,996 | 38,996 | 1.56458% |
| 补零 | `0x05270C` | — | 4 | 0.00016% |
| 9 · `.eh_frame` | `0x052710` | 268,516 | 268,516 | 10.77325% |
| 补零 | `0x093FF4` | — | 12 | 0.00048% |
| 10 · `.text` | `0x094000` | 1,814,966 | 1,814,966 | 72.81908% |
| 11 · `.init` | `0x24F1B6` | 3 | 3 | 0.00012% |
| 12 · `.fini` | `0x24F1B9` | 3 | 3 | 0.00012% |
| 补零 | `0x24F1BC` | — | 4 | 0.00016% |
| 13 · `.tdata` | `0x24F1C0` | 56 | 56 | 0.00225% |
| 14 · `.tbss` ¹ | `0x24F1F8` | 72 | 0 | 0.00000% |
| 15 · `.fini_array` | `0x24F1F8` | 8 | 8 | 0.00032% |
| 16 · `.init_array` | `0x24F200` | 8 | 8 | 0.00032% |
| 补零 | `0x24F208` | — | 24 | 0.00096% |
| 17 · `.data.rel.ro` | `0x24F220` | 63,912 | 63,912 | 2.56424% |
| 18 · `.dynamic` | `0x25EBC8` | 320 | 320 | 0.01284% |
| 19 · `.got` | `0x25ED08` | 1,256 | 1,256 | 0.05039% |
| 20 · `.got.plt` | `0x25F1F0` | 24 | 24 | 0.00096% |
| 补零 | `0x25F208` | — | 24 | 0.00096% |
| 21 · `.relro_padding` ¹ | `0x25F208` | 3,576 | 0 | 0.00000% |
| 22 · `.data` | `0x25F220` | 3,552 | 3,552 | 0.14251% |
| 23 · `.bss` ¹ | `0x260000` | 6,368 | 0 | 0.00000% |
| 24 · `.comment` | `0x260000` | 171 | 171 | 0.00686% |
| 25 · `.shstrtab` | `0x2600AB` | 229 | 229 | 0.00919% |
| 节头表 | `0x260190` | — | 1,664 | 0.06676% |
| **合计** | | | **2,492,432** | **100%** |

¹ `.tbss`、`.relro_padding` 和 `.bss` 的类型均为 `SHT_NOBITS`，`sh_offset` 是节头记录的偏移，`sh_size` 不占文件空间。例如 `0x25F208` 处实际只有 24 B 文件补零，`.relro_padding` 的 3,576 B 只计入内存映射。第 0 项 `SHT_NULL` 的节头字节已随节头表统计。

**字节平衡。** 22 个有文件内容的节共 2,490,038 B。8 处零填充共 `3 + 32 + 3 + 4 + 12 + 4 + 24 + 24 = 106 B`。连同 ELF 头、程序头表、节头表，`64 + 560 + 2,490,038 + 106 + 1,664 = 2,492,432 B`。节头表止于 `0x260810`，正好是文件结尾。

### 3.4 ELF64 程序头与静态链接证据

程序头描述装载视图。表中的占比按 `p_filesz` 计算。多个段可覆盖同一文件区间，例如 `PT_GNU_RELRO` 与第 3 号 `PT_LOAD`。因此不能把程序头各行相加，也不能在节表总数上再加段大小。

| 索引与类型 | 标志 | p_offset | p_vaddr | p_filesz B | p_memsz B | p_align B | 文件占比 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 · `PT_PHDR` | R | `0x000040` | `0x000040` | 560 | 560 | 8 | 0.02247% |
| 1 · `PT_LOAD` | R | `0x000000` | `0x000000` | 606,196 | 606,196 | 4,096 | 24.32147% |
| 2 · `PT_LOAD` | R-X | `0x094000` | `0x095000` | 1,814,972 | 1,814,972 | 4,096 | 72.81932% |
| 3 · `PT_LOAD` | RW | `0x24F1C0` | `0x2511C0` | 65,608 | 69,184 | 4,096 | 2.63229% |
| 4 · `PT_LOAD` | RW | `0x25F220` | `0x262220` | 3,552 | 9,920 | 4,096 | 0.14251% |
| 5 · `PT_TLS` | R | `0x24F1C0` | `0x2511C0` | 56 | 128 | 8 | 0.00225% |
| 6 · `PT_DYNAMIC` | RW | `0x25EBC8` | `0x260BC8` | 320 | 320 | 8 | 0.01284% |
| 7 · `PT_GNU_RELRO` | R | `0x24F1C0` | `0x2511C0` | 65,608 | 69,184 | 1 | 2.63229% |
| 8 · `PT_GNU_EH_FRAME` | R | `0x048EB8` | `0x048EB8` | 38,996 | 38,996 | 4 | 1.56458% |
| 9 · `PT_GNU_STACK` | RW | `0x000000` | `0x000000` | 0 | 0 | 0 | 0.00000% |

- 四个 `PT_LOAD` 的文件区间互不重叠，合计 2,490,328 B。其余 2,104 B 为段间补零 40 B（12 + 4 + 24）、`.comment` 171 B、`.shstrtab` 229 B 和节头表 1,664 B。`p_memsz` 描述映射大小，RSS 需在运行时采样。
- 程序头中 `PT_INTERP` 为 0 个，`PT_DYNAMIC` 为 1 个。自 `0x25EBC8` 逐项解析 16 B 动态记录，`DT_NULL` 前共 19 项，`DT_NEEDED` 为 0 个。`DT_FLAGS_1=0x08000001` 含 PIE 标志。`.rela.dyn` 为 3,215 × 24 = 77,160 B。静态 PIE 仍保留重定位信息，现场 `file` 与 `ldd` 结果与此一致。

### 3.5 两份文件相差的 395,280 B 在哪里

下表按文件布局归类，保留 PE 节内的对齐字节。差值统一取 Linux 减 Windows。不同 ABI 的栏目只能用来定位文件开销，不能推断单个 crate 的成本。

| 归类 | PE32+ B | ELF64 B | 差值 B |
| --- | ---: | ---: | ---: |
| 代码 `.text` | 1,703,424 | 1,814,966 | +111,542 |
| 展开与异常信息，PE 的 `.pdata`、`.xdata` 和 ELF 的 `.eh_frame`、`.eh_frame_hdr`、`.gcc_except_table` | 108,032 | 313,004 | +204,972 |
| 重定位 `.reloc` / `.rela.dyn` | 6,656 | 77,160 | +70,504 |
| 只读数据 `.rdata` / `.rodata` | 267,264 | 215,297 | −51,967 |
| 其余节、头表与独立填充 | 11,776 | 72,005 | +60,229 |
| **合计** | **2,097,152** | **2,492,432** | **+395,280** |

最大的差额来自展开与异常信息，占净差额的 **51.85%**。即使采用 `panic="abort"`，两份文件仍保留这些节。仅凭体积差额无法将其归因于 musl，也不能据此认定这些节可以安全删除。

## 4. 体积工程与 Phase 5 取舍

### 4.1 全局偏向体积，局部优化吞吐

[发布配置](../Cargo.toml)与[目标配置](../.cargo/config.toml)共同确定两端的构建方式。[Phase 5 构建记录](BENCHMARKS.md)使用相同的锁文件和锁定依赖，未使用 UPX。

| 配置 | 作用与边界 |
| --- | --- |
| `opt-level="z"` | 默认按体积优化，主程序、协议和序列化代码沿用这一设置 |
| `lto="fat"`、`codegen-units=1` | 在 crate 间执行链接时优化，每个 crate 使用单个代码生成单元，让优化器能跨模块处理内联和不可达代码。共享代码使按依赖包简单相加失去意义 |
| `panic="abort"`、`strip=true` | panic 时终止进程，发布时剥离符号。保留装载、重定位及平台所需的元数据，实际存量见第 3 节 |
| 纯 Rust 密码、压缩与检索栈 | TLS 使用 Rustls 与 RustCrypto，`flate2` 使用 `rust_backend`、`runtime_detection` 与 `miniz_oxide`，正则使用 `regex-lite`。两端活动构建树未启用 `cc`、`ring`、`aws-lc-sys`、`openssl-sys`，无需另装 C/C++ 编译器。Unix 仍使用 `libc` 绑定和工具链自带的 musl |
| `[profile.release.package.*] opt-level=3` | 基线只对 `sha2`、`miniz_oxide`、`regex-lite` 提高优化等级，分别覆盖哈希、压缩和正则。最终再加入 `chacha20`、`poly1305`。`flate2` 沿用全局设置 |

### 4.2 选择性优化的 A/B 实测

两组候选各自在基线上增加一对 `opt-level=3` 覆盖。验收要求相关工作负载吞吐中位数至少提升 5%，单目标增量不超过 51,200 B，Windows 文件严格小于 5,242,880 B，Linux 文件严格小于 5,767,168 B。

| 构建 | Windows B（相对基线） | Linux B（相对基线） | AES-128-GCM 16 KiB | ChaCha20-Poly1305 16 KiB | ChaCha20-Poly1305 4 KiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 基线 | 2,097,664 | 2,492,496 | 112.939207 | 136.996168 | 131.261036 |
| A · `aes` + `polyval` | 2,093,568（−4,096） | 2,488,016（−4,480） | 108.614330 | 135.324921 | 128.792823 |
| B · `chacha20` + `poly1305` | 2,097,152（−512） | 2,492,432（−64） | 110.096920 | 176.535532 | 168.926944 |

后三列为 Windows 独立 Rust 探针预热后交错运行五轮的中位数，单位 MiB/s。探针链接对应 release 依赖，对合成数据做原地加密、认证解密与还原校验，双向有效载荷都计入吞吐。16 KiB 模拟 TLS 记录，4 KiB 模拟 Vault 载荷。变化率按 `100 × (候选中位数 / 基线中位数 − 1)` 计算。

- **保留 B。** ChaCha20-Poly1305 在 16 KiB 和 4 KiB 上的吞吐变化分别为 **+28.86%** 和 **+28.70%**，两端分别减少 512 B 和 64 B。本次复核的文件大小与 B 一致。
- **撤回 A。** 虽然两端文件更小，目标 AES-128-GCM 16 KiB 吞吐变化为 **−3.83%**，未达到 5% 的提速门槛。

[原始样本与探针](BENCHMARKS.md)只支持上述算法工作负载的比较。探针不含网络、口令派生和文件操作。`pocket-agent bench` 测量文件 I/O，Oregon 的启动、RSS 和缓存读速不能验证 Linux 的 AEAD 吞吐。
