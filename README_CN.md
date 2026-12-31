# PocketAgent

[English](README.md) | 简体中文

一款 **~2 MB、100% 纯 Rust、零 C 依赖** 的极轻量命令行 AI 智能体运行器（Harness），同时覆盖三大真实使用场景：**Windows U 盘便携启动**、**低配 Linux 云主机常驻**，以及配合零 npm 依赖 Node.js HTTPS 中转服务的**陌生电脑无痕即用即焚**。

- **极致单二进制**：Windows x64 GNU 约 2.03 MiB，Linux x86-64 `musl` 静态 PIE 约 2.41 MiB（0 动态库依赖，无 UPX 壳，无 Tokio / Reqwest / OpenSSL / SQLite / 外部 `rg` 依赖）。
- **毫秒冷启动与 < 2 MiB 驻留内存**：在 964 MiB 内存的 GCP `e2-micro`（Debian 13）上实测 `version` 冷启动中位数 **0.82 ms**，四条短命令最高峰值 RSS **1.75 MiB**。
- **四大原生流式协议**：OpenAI Responses、OpenAI Chat Completions（及兼容中转）、Google Gemini、Anthropic Messages——全部基于纯 Rust HTTP/1.1 + `rustls` + `rustls-rustcrypto` 实现。
- **务实的安全与交互体验**：RAM-First `usb_safe` 护盘架构、加密 `Vault v1`（PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305）+ 可选免密 `keys.json`、聊天默认 `auto` 自动放行 + 不可绕过的高危 Shell 黑名单单次确认、工作区路径沙箱、拨号期 SSRF 防护 `web_fetch`、无需 Git 的内存 `/undo [N]`、Windows 原生 `ReadConsoleW` 中文 IME 行编辑，以及受管 `stdio` MCP 客户端。

---

## 核心指标与实测基线

| 指标 | Windows x64 GNU | Linux x86-64 `musl`（964 MiB `e2-micro`） |
| --- | ---: | ---: |
| 当前 0.1.0 发布二进制体积 | 2,131,456 B（约 2.03 MiB） | 2,528,144 B（约 2.41 MiB） |
| 运行时依赖 | 7 个 Windows 系统 DLL | 静态 PIE，0 个动态依赖 |
| `version` 冷启动中位数（20 次） | 8.99 ms | **0.82 ms** |
| `doctor` / `--portable doctor` 中位数（20 次） | 12.86 / 18.67 ms | **1.37 / 1.41 ms** |
| 四条短命令最高峰值内存 | 工作集 5.43 MiB | **1,796 KiB（1.75 MiB）RSS** |
| 自动化测试套件 | **385 项 Rust 测试** + **12 项 Relay 测试**（0 失败） | 另含 21 项 Linux 原生隔离测试 |

> 冷启动耗时与 RSS 数据来自 Phase 5/6 基准实测（当时发布体积为 2.00 MiB / 2.38 MiB，后续新增了可选 `keys.json`、高危命令黑名单与 Windows `ReadConsoleW` 中文输入支持）。内存数据限于短命令与基准测试，不含长对话与外部子进程。完整复测方法与剖析见 [docs/BENCHMARKS.md](docs/BENCHMARKS.md) 与 [docs/THREAT_MODEL_AND_SIZE_REPORT.md](docs/THREAT_MODEL_AND_SIZE_REPORT.md)。

---

## 三种运行模式

| 运行场景 | 入口方式 | 数据位置与留痕边界 |
| --- | --- | --- |
| **Windows U 盘便携版** | 同目录放 `pocket-agent.exe` 与空文件 `.pocket-portable` | 100% 收口于程序旁 `.pocket/`，默认 `usb_safe`（对话轮次 0 随机写） |
| **Linux 云主机常驻版** | 复制静态 `pocket-agent` 至任意 x86-64 Linux（或用 `scripts/deploy_linux.sh`） | 默认 `$HOME/.pocket/`，`per_turn` 逐轮写入、退出原子归档 `.jsonl.gz` |
| **无痕即用即焚中转（`relay/`）** | 自建零 npm 依赖 `relay/server.mjs` + HTTPS 反代 | 陌生电脑一行命令拉起；校验二进制 SHA-256，真 API Key 永不离境服务器，退出立即吊销 4h 内存令牌并清除临时目录 |

### 1. Windows U 盘便携速用

将 `pocket-agent.exe` 与空文件 `.pocket-portable` 放入 U 盘同一目录，在目录内打开 PowerShell：

```powershell
.\pocket-agent.exe version
.\pocket-agent.exe doctor
.\pocket-agent.exe bench
```

创建 `.pocket\config.json`（UTF-8 无 BOM），通过加密金库保存 API Key 并启动对话：

```powershell
$dir = Join-Path (Get-Location) '.pocket'
$cfg = Join-Path $dir 'config.json'
if (-not (Test-Path -LiteralPath $cfg)) {
    [void][IO.Directory]::CreateDirectory($dir)
    $model = Read-Host 'Model ID'
    $profile = @{ kind = 'openai_responses'; model = $model; context_window = 32768; max_output_tokens = 2048 }
    $json = @{ storage = 'usb_safe'; active_provider = 'main'; providers = @{ main = $profile } } | ConvertTo-Json -Depth 5
    [IO.File]::WriteAllText($cfg, $json, [Text.UTF8Encoding]::new($false))
}
.\pocket-agent.exe doctor --check-net
.\pocket-agent.exe vault set main
.\pocket-agent.exe chat
```

- `usb_safe` 模式下运行期对 U 盘 **0 写入**，仅在 `/save` 或 `/exit` 正常退出时做一次原子顺序写；拔盘前请等待正常退出。
- 只读 U 盘或需要严格零落盘时，运行 `.\pocket-agent.exe --portable --ephemeral chat`。
- 宿主机零污染边界覆盖应用自身的配置、密钥与会话；操作系统预取、页面文件、终端历史及已批准的工作区修改仍会产生常规系统痕迹。

### 2. Linux 云主机与非交互 `exec` 模式

Linux 主机不放 `.pocket-portable` 时默认使用 `$HOME/.pocket/`：

```bash
umask 077
mkdir -p "$HOME/.pocket"
cat > "$HOME/.pocket/config.json" <<'JSON'
{
  "active_provider": "main",
  "providers": {
    "main": {
      "kind": "openai_responses",
      "model": "YOUR_MODEL_ID",
      "context_window": 32768,
      "max_output_tokens": 2048
    }
  },
  "limits": { "parallelism": 2 }
}
JSON
./pocket-agent doctor --check-net
./pocket-agent vault set main
./pocket-agent chat
```

非交互脚本模式（`exec` 不提示解锁 Vault，直接读取环境变量中的密钥）：

```bash
printf '%s\n' '阅读当前目录文档并列出核心命令' |
  OPENAI_API_KEY="$OPENAI_API_KEY" ./pocket-agent --ephemeral --workspace "$PWD" exec --json
```

通过 SSH 一键部署静态二进制并在远端执行离线与直连验收：

```bash
DEPLOY_HOST=your-server.example.com DEPLOY_USER=your-user bash scripts/deploy_linux.sh
ssh your-user@your-server.example.com 'cd ~/pocket-agent && ./verify_linux.sh'
```

### 3. 自建零依赖无痕中转服务（`relay/`）

`relay/server.mjs` 基于 Node.js v22+ 原生模块实现（零 npm 依赖），让你可以在任意陌生电脑用一行命令拉起纯内存版 PocketAgent，且**真实上游 API Key 永远只保存在你自己的服务器上**：

1. 生成加盐 `scrypt` 口令哈希：
   ```bash
   node relay/hash-passphrase.mjs --generate
   ```
2. 将双端构建好的 `pocket-agent.exe` 与 `pocket-agent` 放入 `bin_dir`（如 `/var/lib/pocket-relay/bin/`），后续原子 `mv` 替换即可自动刷新 SHA-256。
3. 编写中转配置文件（建议权限 `600`）：
   ```json
   {
     "route_prefix": "/p",
     "public_base_url": "https://relay.example.com/p",
     "passphrase_scrypt": "scrypt$16384$8$1$<salt_hex>$<digest_hex>",
     "bin_dir": "/var/lib/pocket-relay/bin",
     "session_ttl_seconds": 14400,
     "max_sessions": 16,
     "default_provider": "main",
     "upstreams": {
       "main": {
         "url": "https://api.openai.com/v1/chat/completions",
         "api_key": "YOUR_UPSTREAM_API_KEY",
         "model": "YOUR_MODEL_ID",
         "context_window": 128000,
         "max_output_tokens": 8192
       }
     }
   }
   ```
4. 在服务器启动中转（默认监听 `127.0.0.1:18789`），前置 Caddy / Nginx 提供 HTTPS 反代：
   ```bash
   RELAY_CONFIG=/etc/pocket-relay/config.json node relay/server.mjs
   ```
5. 在任意客户端一行拉起：
   - **Windows PowerShell**：`irm https://relay.example.com/p | iex`
   - **Linux / macOS Bash**：`curl -fsSL https://relay.example.com/p/sh | bash`

退出会话后，启动脚本会自动调用 `POST /logout` 吊销服务端令牌、清零临时 `keys.json` 并删除临时目录。

---

## 模型协议、凭据与安全边界

| 原生流式协议 | `kind` | 默认域名 | 非便携模式默认密钥变量 |
| --- | --- | --- | --- |
| OpenAI Responses | `openai_responses` | `api.openai.com` | `OPENAI_API_KEY` |
| OpenAI Chat Completions 及兼容中转 | `openai_chat` | `api.openai.com` | `OPENAI_API_KEY` |
| Google Gemini | `gemini` | `generativelanguage.googleapis.com` | `GEMINI_API_KEY` |
| Anthropic Messages | `anthropic` | `api.anthropic.com` | `ANTHROPIC_API_KEY` |

- **三种凭据来源**：
  - **加密金库（`secrets.enc`）**：600,000 轮 PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305，内存密钥使用 `zeroize` 退出清零。
  - **可选免密 `keys.json`**：`.pocket/keys.json` 中以 `{"profile_id": "api-key"}` 存储，适合可信环境或无痕中转签发的短期令牌。
  - **环境变量**：非便携模式默认优先读取（便携模式会刻意忽略宿主机 API Key 环境变量）。
- **自定义端点（`base_url`）**：支持 HTTPS 域名及可选路径前缀（`openai_chat` 省略 `/v1` 后缀）。自定义端点默认需在交互中确认或在 `exec` 中传入 `--allow-origin URL`，也可在对应档案显式配置 `"trusted_origin": true`。
- **代理支持**：支持 `--proxy http://host:port`、配置文件代理、环境变量、Windows 系统代理与 `NO_PROXY`。

---

## 内置工具、审批策略与 `/undo`

| 工具 | 能力与安全边界 |
| --- | --- |
| `read_file` | 按行范围读取工作区文本，防二进制文件与 UTF-8 安全字节截断 |
| `search_files` | 纯 Rust 多线程字面量 / glob / 正则搜索，跳过 `.git`、符号链接、二进制与常见构建目录 |
| `apply_patch` | 支持 Codex 风格 `*** Begin Patch` 与搜索替换，原子写盘并记录内存检查点 |
| `shell` | 自适应 PowerShell / Git Bash / cmd / Bash / sh，超时与输出上限控制，Win32 Job Object / POSIX PGID 整棵子进程树回收，剥离敏感环境变量 |
| `web_fetch` | 拨号期 SSRF 防护（拦截回环、内网、链路本地、云元数据 IP 与 IPv4-mapped IPv6），固定 IP 拨号、重定向复查与网页正文提取 |
| `mcp` | 受管 `stdio` JSON-RPC 2.0 客户端（`initialize` / `tools/list` / `tools/call`），支持退避重启与 `/mcp` 状态查看 |

- **审批机制**：
  - 交互聊天默认 `approval_mode: "auto"`，普通读写与排查命令单行回显并自动放行（随时可用 `/approval ask` 切回逐条审批）。
  - **高危 Shell 黑名单**：清盘/格式化、递归删系统目录、窃取敏感凭据文件及自定义 `danger_patterns` 命中时，聊天模式**强制单次 `[y/N]` 确认**（禁止缓存会话放行、不可被 `--yes` 跳过），无头 `exec` 模式恒拒绝。
- **无需 Git 的 `/undo [N]`**：内置文件修改前自动在内存环形池保存 gzip 快照（最多 64 事务 / 2 MiB 预算），支持预览并原子回滚；Shell 与 MCP 外部操作无法通过检查点撤销。

---

## 命令速查

| CLI 子命令 | 用途 |
| --- | --- |
| `chat`（默认） | 启动交互式流式聊天 |
| `exec [--json] [--allow-origin URL] [PROMPT]` | 一次性执行（省略提示词时读取最多 256 KiB UTF-8 标准输入） |
| `help` · `version` · `doctor [--check-net]` · `bench [--write]` | 帮助、版本、环境自检与只读/显式写入 I/O 基准 |
| `vault status \| set [PROFILE] \| rotate \| delete [PROFILE] \| recover` | 管理加密金库 `secrets.enc` |
| `sessions list \| search TEXT \| show ID` | 查看本地 `.jsonl.gz` 会话历史与费用账本 |
| `migrate-codex [--source DIR] list \| search TEXT \| export ID` | 只读检索并导出 Codex 历史会话 |

通用选项：`--portable`、`--ephemeral`、`--workspace DIR`、`--profile ID`、`--model PROFILE_OR_NAME`、`--effort LEVEL`、`--proxy URL`、`--no-color`、`--yes`、`--`。退出码：`0` 成功、`1` 运行错误、`2` 配置/参数错误、`130` 取消。

| 聊天内斜杠命令 | 用途 |
| --- | --- |
| `/profile [ID]` · `/model [PROFILE or NAME]` · `/effort [LEVEL]` | 切换档案、模型或推理等级 |
| `/approval [auto\|ask]` | 查看或切换普通工具审批模式 |
| `/compact` · `/clear` · `/cost` | 压缩上下文、清空当前上下文与批准、查看用量费用 |
| `/usb` · `/save` · `/sessions` · `/search TEXT` | 查看存储策略、主动保存、列出或搜索会话 |
| `/undo [N]` · `/mcp` · `/vault [...]` | 回滚内置补丁、查看 MCP 状态、管理或解锁/锁定金库 |
| `/help` · `/exit` | 显示帮助、保存并正常退出 |

---

## 从源码构建与验证

环境要求：Rust（`edition = 2021`，已于 Rust `1.101.0` 验证）及 Node.js `v22+`（仅运行 `relay/` 及其测试需要）。

> **注意**：构建时请保持 `RUSTFLAGS` 与 `CARGO_ENCODED_RUSTFLAGS` **未设置**，避免覆盖 [.cargo/config.toml](.cargo/config.toml) 中针对 Windows GNU（`getrandom_backend="windows_legacy"`）与 Linux `musl` 自包含静态链接的目标参数。

```powershell
# 代码格式、全量单测/集成/50 项离线评测与严格 Clippy
cargo fmt --all -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings

# 零依赖中转服务测试（Node.js v22+）
node --test relay/server.test.mjs

# 双平台发布构建（Windows GNU + Linux 静态 musl）
cargo build --release --locked --target x86_64-pc-windows-gnu
cargo build --release --locked --target x86_64-unknown-linux-musl
cargo clippy --locked --target x86_64-unknown-linux-musl --all-targets -- -D warnings
```

在原生 Linux / macOS 环境下直接执行 `cargo build --release --locked` 与 `cargo test --locked` 即可。

---

## 安全审计与架构文档

在 [Phase 1B 架构审查](docs/audits/phase1b_architecture_review.md) 后，项目完成了三轮跨模型对抗性红队审计（[第一轮](docs/audits/round1_redteam.md) · [第二轮](docs/audits/round2_redteam.md) · [第三轮](docs/audits/round3_redteam.md)），最终全部 P0/P1 项清零（**0 未解 P0 / 0 未解 P1**），并附带 [50 项确定性离线评测](evals/README.md)。

- [架构与模块契约](docs/ARCHITECTURE.md)
- [技术规格书](docs/SPEC.md)
- [威胁模型与段级体积报告](docs/THREAT_MODEL_AND_SIZE_REPORT.md)
- [基准测试与实机验收记录](docs/BENCHMARKS.md)
- [Linux SSH 部署脚本](scripts/deploy_linux.sh) · [Linux 验收脚本](scripts/verify_linux.sh)

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
