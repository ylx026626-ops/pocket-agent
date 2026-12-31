# PocketAgent · 50 项确定性离线压力评测

Phase 6 将 `eval_01` 至 `eval_50` 分成四个 Rust 集成测试目标。离线评测以可重复的本地输入检查行为，无需模型账号、真实密钥或公网服务。合并后的 `main@4bb83b0` 在 Windows 上执行 `cargo test --locked`，274 项核心回归和 50 项离线评测共 **324 项通过，0 失败，0 忽略，0 过滤**。Windows 和 Linux 的 release 可执行文件均增加 **0 字节（0 bytes）**。

## 目标索引与单独运行

从包含 [Cargo.toml](../Cargo.toml) 的仓库根目录运行。表中路径相对仓库根目录，编号范围含首尾。每条命令的 `--test` 参数都是文件名去掉 `.rs` 后的完整名称。

| 测试文件 | 编号范围 | 项数 | 覆盖领域 | 运行命令 |
| --- | --- | ---: | --- | --- |
| `tests/eval_01_protocols_compaction.rs` | `eval_01..eval_13` | 13 | 模型流式协议、工具调用与结果配对、上下文压缩 | `cargo test --locked --test eval_01_protocols_compaction` |
| `tests/eval_02_patch_undo_tools.rs` | `eval_14..eval_26` | 13 | 内置工具、工作区补丁、检查点与多步撤销 | `cargo test --locked --test eval_02_patch_undo_tools` |
| `tests/eval_03_mcp_isolation_net.rs` | `eval_27..eval_38` | 12 | MCP stdio、子进程隔离与清理、网络访问边界 | `cargo test --locked --test eval_03_mcp_isolation_net` |
| `tests/eval_04_usb_vault_migration.rs` | `eval_39..eval_50` | 12 | USB 会话持久化、Vault 凭据保护、旧会话迁移 | `cargo test --locked --test eval_04_usb_vault_migration` |

**实跑结果。** 全量输出中，四个目标依次通过 13、13、12、12 项，编号 01–50 各出现一次。Oregon 上另行执行的 21 项 Linux 集成测试单独记录在[基准与验收](../docs/BENCHMARKS.md#oregon-gcp-e2-micro-live-measurements)，不计入 Windows 总数。

## 如何核对覆盖与计数

1. 在上述命令末尾加 `-- --list` 可列出对应目标的测试名。按编号核对四组各有 13、13、12、12 项，`01–50` 连续且没有重复。列出名称只检查发现情况。
2. 逐组执行表中原命令，核对每组 `test result` 的通过数、失败数和忽略数。需要限制 Cargo 联网时，在已缓存锁定依赖的环境里给 `cargo test` 加 `--offline`。
3. 在同一平台执行 `cargo test --locked` 跑全套。全量结果已包含自动发现的集成测试，逐组运行的次数无需再加一次。

[第三轮回归记录](../docs/audits/round3_redteam.md) 与 [Phase 5 验收](../docs/BENCHMARKS.md) 的 Windows 基线按测试目标累计。核心测试覆盖单个组件、端到端行为和异常输入，评测组再按工作流检查跨组件行为。

| 已记录的核心测试目标 | 通过数 |
| --- | ---: |
| [库单元测试](../src/lib.rs) | 186 |
| [模型协议与 CLI 端到端测试](../tests/e2e_llm_protocols.rs) | 40 |
| [畸形输入与模糊测试回归](../tests/fuzz_malformed_inputs.rs) | 16 |
| [隔离与 MCP 对抗回归](../tests/adversarial_isolation_mcp.rs) | 21 |
| [USB、Vault 与回滚压力测试](../tests/usb_vault_undo_stress.rs) | 11 |
| **核心回归小计** | **274** |

`274 + 13 + 13 + 12 + 12 = 324`。协议目标也编译了协调器的单元测试，因此这里统计的是跨目标执行项。平台条件编译和新增回归都可能影响总数，核对评测覆盖时以 50 个编号为准。

## 为什么发布体积增量为 0 B

`tests/` 下的集成测试各自编译为独立测试程序，依赖 PocketAgent 库。[CLI 入口](../src/main.rs) 和[库模块树](../src/lib.rs) 均不引入这些目标，常规 `cargo build --release --locked` 无需链接评测代码。`evals/` 只存放目录说明。测试程序会占用构建目录空间，发布包不携带这些程序。两份成品的文件大小和逐节核算见[威胁模型与体积报告](../docs/THREAT_MODEL_AND_SIZE_REPORT.md)。
