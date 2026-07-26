# SurfaceMatrix E2E 回归 harness

把整条链固化成可重复的测试:起栈 → 扫描 → 排序 → **经 Matrix Runtime 持久化往返** →
复扫从 runtime 读历史 → AI 研判在无模型时降级。

```bash
test/e2e/run.sh            # 起栈、跑测试、拆栈
test/e2e/run.sh --verbose  # 同上,go test -v
test/e2e/run.sh --keep     # 跑完保留栈,便于排查
test/e2e/run.sh --external  # 不管理栈,打已在跑的那个
test/e2e/run.sh --container # 用出厂镜像扫(带引擎),真跑发现那半条链
```

断言用 Go 写(`e2e_test.go`,build tag `e2e`),不是 Python:本库自 M4 起是纯 Go
单二进制,harness 沿用 `matrix-runtime` 的 `e2e/run.sh` 形状,但不为测试再引一套
运行时。`go test ./...` 不会碰到它——没有 `-tags e2e` 就编译不进去,所以普通测试
永远不需要一个栈。

## 前置条件

- Go 工具链(与 `go.mod` 同档:1.23)。
- `docker compose`,或 `podman-compose` + rootless socket:

  ```bash
  systemctl --user start podman.socket
  export DOCKER_HOST=unix:///run/user/$(id -u)/podman/podman.sock
  ```

- `matrix-runtime` 检出在本库同级目录(提供 `migrations/`),或用
  `MATRIX_RUNTIME_PATH` 指到别处。
- SELinux 主机(Fedora/RHEL)无需额外配置:compose 里的挂载已带 `:z`。

## 环境变量

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `MATRIX_RUNTIME_PATH` | `../matrix-runtime` | migrations 来源 |
| `SURFACEMATRIX_E2E_RUNTIME_URL` | `http://127.0.0.1:8080` | runtime data/AI API |
| `SURFACEMATRIX_E2E_TARGET` | `127.0.0.1` | 被扫目标 |
| `SURFACEMATRIX_E2E_BINARY` | `bin/surfacematrix` | 被测二进制 |
| `SURFACEMATRIX_E2E_AUTH_TOKEN` | 空 | 设了才跑 auth 那档 |
| `SURFACEMATRIX_E2E_STACK` | `managed` | `external` = 栈由外部管理 |
| `SURFACEMATRIX_E2E_SCAN` | `host` | `container` = 用出厂镜像扫,引擎齐全 |
| `SURFACEMATRIX_E2E_PROJECT` | `surfacematrix` | compose project 名,固定成一套栈 |

## 只扫自己的东西

这套测试**真的会扫**。默认目标是本机回环,即栈自身——跑这个脚本的人按定义拥有
它。改 `SURFACEMATRIX_E2E_TARGET` 就是在声明"这个目标我有授权"。靶场级的功能
验证(recall / 诱饵误报 / 排序正确性)在 Part 3 用 rangematrix 做,那里有 ground
truth。

## 覆盖了什么

| 测试 | 断言的是 |
| --- | --- |
| `TestStackIsHealthy` | 栈没起来时先失败,别让产品背锅 |
| `TestScanPersistsThroughTheRuntime` | 扫描结果在 **runtime 自己的 API** 里读得到 |
| `TestDiscoveryRunsRealEngines` | 出厂镜像真跑引擎:ports/web 阶段 ok、扫出服务(仅 container 模式) |
| `TestRankingIsScoreDescendingInTheRuntime` | 排序契约在消费者读到的地方成立 |
| `TestRescanReadsItsHistoryFromTheRuntime` | 不传基线文件,生命周期来自 store |
| `TestTriageDegradesWithoutAModel` | 无模型 → skip,主流程不受影响,且说清楚了 |
| `TestTriageDegradesWhenTheGatewayIsUnreachable` | 配了但网关挂了 → skip,扫描照样出结果 |
| `TestPublicProviderNeedsAnExplicitOptIn` | 点了公网 provider 又没显式开闸 → 一个请求都不发 |
| `TestDataSovereigntyDefaults` | 默认栈不提供公网 provider,点名要也不给答 |
| `TestAuthenticationIsEnforcedWhenConfigured` | 配了 token 就必须挡住无凭证请求 |
| `TestDataModelSurfaces` | v0.1 往返严格断言;v0.2 探测后如实记录 |

关键的几条断言读的是 **runtime 的 API,不是扫描器自己的输出**——扫描器跟自己
对上账不说明任何问题。

## 已知的上游缺口

data-model v0.2 在 runtime 的 PostgreSQL 后端**尚未实现**(`ErrPostgresNotImplemented`,
上游明说是 follow-up),`GET /v1/data/scan-jobs` 因此报错。这本身在预期内;值得记
一笔的是**报错的形状**:它返回 `500 internal`,自托管的人看到只会以为自己的数据库
坏了,而不是"这个功能还没做"——`501 not_implemented` 才说得清。

本库 pin 的是 v0.1.0,不消费这些端点,所以测试**探测并如实记录**,不因上游的待办
把本库流水线判红。上游补上 v0.2 之后,把那条 `t.Skipf` 换成断言即可。

## 两种扫描模式

`host` 模式跑刚编出来的二进制:快,但引擎取决于开发机上装了什么——没装就全阶段
skip,那半条链等于没测。所以真正的发现断言(`TestDiscoveryRunsRealEngines`)只在
`container` 模式跑,`host` 模式下明确 skip 而不是"没找到也算过"。

`container` 模式跑的是 `deploy/docker-compose.yml` 里的 `cli` profile:出厂镜像 +
镜像自带的五个引擎,目标是 compose 网络内的 `matrixd` 容器。第一次要构建镜像
(约 450 MB),之后走缓存。

## CI

`.github/workflows/e2e.yml`:`workflow_dispatch` + 每日定时,不挂在 PR 上——它要
起数据库、起 matrixd、构建带引擎的镜像,不该由每个 PR 买单。

**这个 workflow 从没跑过**:GitHub Actions 目前被组织级停用(申诉中)。它按本地
验证过的同一条命令写成,但在 Actions 恢复之前,唯一真正跑过的地方是本地。
