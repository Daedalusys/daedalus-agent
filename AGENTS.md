# daedalus-agent

Daedalus fleet 的异构 Linux 被控端：一个静态 Go 二进制（`CGO_ENABLED=0`），装在任意 Linux 发行版
节点上，读系统信息、接受控制面下发的包/文件意图、做 best-effort 回滚、回报状态。控制面经 gRPC
（`AgentService`）下发意图，本仓把每次意图的终局落进本地哈希链审计。

> **定位（照 README 原文）**：`P0.5 entry ticket; replaced by daedalus-atomic on migration per spec G7`。
> `daedalus-atomic` 是迁移后的终态形态，两者在 spec G7 下互斥：atomic 节点上 `rpm -q daedalus-agent`
> 必须不存在。本仓是入场券，不是终态——这是现状，不要改写这几句。

**与另外三仓**：`daedalus-core`（主仓：镜像编排 + core runtime）、`daedalus-sdk`（安全核心包 + proto
契约，本仓 `go.mod` 钉 `v0.6.0`）、`daedalus-plugins`（14 个 Go 能力插件）。本仓只消费 SDK，不自建
安全包、不发布镜像。本地构建要求 `../daedalus-sdk` 平级就位：`go.mod` 的
`replace github.com/Daedalusys/daedalus-sdk => ../daedalus-sdk` 指向它。

## 目录地图

| 路径 | 内容 |
|---|---|
| `cmd/daedalus-agent/` | 唯一二进制：`daemon`（默认 `start`）/ `status` / `version` / `register` / `apply` / `report` |
| `cmd/detect-test/` | `detecttest` build tag 下的 `snapshot.Detect()` 调试工具，不进生产二进制 |
| `internal/rpc/` | `AgentService` 服务端：`Register`、`Heartbeat`、`ApplyIntent`、`RollbackIntent`、`ReportStatus`、快照请求、工具调用 |
| `internal/daemon/` `internal/config/` `internal/cert/` `internal/secret/` | 守护进程生命周期、配置加载、TLS 证书、凭据缓存与校验 |
| `internal/exec/` `internal/rollback/` `internal/snapshot/` | 意图执行、回滚计划与执行（dnf / apt 句柄）、目录快照与保留策略 |
| `internal/audit/` | 本地哈希链审计 |
| `internal/filespec/` `internal/toolcall/` `internal/agentclient/` | 目录级 `file` 意图规格、工具调用策略、控制面客户端 |
| `scripts/` | 发布与安装：`install.sh`、`postinstall.sh`、`uninstall.sh`、`sdk-pin.sh`、`check-release-assets.sh` |
| `.github/workflows/` | `ci.yml`、`release.yml`、`add-to-project.yml` |
| `docs/` | 本仓没有入库的 `docs/`；计划与规格件写 `docs/superpowers/`（`.gitignore` 排除，本地协作产物，不入库） |

## 注释尺子

与 `daedalus-core`、`daedalus-sdk`、`daedalus-plugins` 同一把：

- **代码注释必须是英文**。三仓旧条款（「注释必须中文」）已废止，四仓统一英文；本仓原有的英文 Go doc 注释与三仓新标准一致，不需要豁免。
- **注释门禁**：由 `daedalus-core` 仓的 `tests/ci/comment-language.sh` 统一守四仓（扫 `.go`/`.sh`/`.ts`/`.yml` 的注释行）。允许清单已清零（`BASELINE_MAX=0`），四仓任一处出现中文注释即红；heredoc 体、跨行引号字符串与字符串字面量里的文本不算注释，不受约束。
- **该留**：why（为什么这样做、为什么不能那样做）；证据型 why（实测日期、run id、issue 号、错误原文）；不变量（invariant，读代码看不出来的约束）。
- **该删**：只写 what（复述代码）；现状陈述（「现在是什么」）；进度痕迹（计划编号 / 轮次 / 阶段，如 `Task 5`、`T7`）；精确行号引用（`foo.go:123`）；与代码矛盾或与相邻文件重复的描述。
- 标识符、字符串字面量、API 协议字段（JSON 键 / proto 字段 / 系统命令 / URL）保留英文，不译。
- 单文件注释密度软上限 ~15%（注释行 / 总行数）。
- **存量现状**：2026-12-19 实测 4,564 行注释里 CJK 占 2,055 行、涉及 88 个文件；英文化批次已翻完，注释门禁在本仓扫描到的中文注释为 0 行。拆文件或改逻辑时原样搬移，不顺手翻。

**文档正文（含本文件）用中文**，代码注释用英文。

## 构建与测试

```bash
gofmt -l .                                              # 必须为空
go build ./... && go vet ./... && go test ./...
go test ./internal/tx/ -v 2>&1 | grep -c '^=== RUN'    # 测试函数计数；搬移测试文件前后用它对齐
```

- 需要平级的 `../daedalus-sdk`（见 `go.mod` 的 `replace`）。CI 用 `scripts/sdk-pin.sh` 从 `go.mod` 的 require 推出 SDK checkout ref，占位/缺失即 fail-closed。
- 两组 build tag 隔离的测试不进 `go test ./...`：`realmachine`（`internal/rollback/package_manager_real_test.go`，只在 CI 的 Package Manager Shapes job 的真 apt/dnf 容器里跑）与 `detecttest`（`cmd/detect-test/`）。
- `ci.yml` 三个 job：Go Test、Install E2E（systemd 容器里真装）、Package Manager Shapes。**三者都不阻塞合并**，`main` 无分支保护；红不是门。
- 发布由 `v*` tag 驱动（`release.yml` + `.goreleaser.yml`）：一个版本恰好三个资产（amd64 / arm64 tarball + `SHA256SUMS`），tag 不可重发。手工 `go build` + `tar` 已弃用（版本报 `0.1.0-dev`）。

## 跨仓契约边界

- **不改 SDK 公开面**：`daedalus-sdk` 的包、类型与 proto 契约归 SDK 仓；本仓只消费。要改契约先改 SDK 并发布，再在本仓 `go.mod` 抬版本。
- **不动 proto**：`agent/v1` 生成码只读；不在本仓改 `.proto`，不手改 `*.pb.go`。
- **不改字符串字面量**：Go 里的中文错误消息、脚本里的中文 `echo` 是行为面，不是注释。
- **`AgentService` 的线上形状**是控制面（`daedalus-core` 侧）与本仓的共享契约；改 handler 即跨仓变更，先对齐对端。
