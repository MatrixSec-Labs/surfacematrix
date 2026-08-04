# 靶场功能验证(rangematrix)

其他测试问"产品做到了它说的吗";这套问**它说的东西值不值钱**。rangematrix 的每个
场景都埋了已知暴露,并附一份机器可读的标准答案(`manifest.json`),于是召回、误报、
以及本产品赖以立足的**排序**都能被评分,而不是被"看起来挺像回事"糊弄过去。

```bash
RANGE_ISOLATION_ACK=1 test/range/run.sh
RANGE_ISOLATION_ACK=1 test/range/run.sh --verbose    # go test -v
RANGE_ISOLATION_ACK=1 test/range/run.sh --keep       # 跑完保留靶场
RANGE_ISOLATION_ACK=1 test/range/run.sh --external   # 评一个已经起着的靶场
```

评分逻辑在 `internal/rangecheck`,和"起靶场"分开:规则本身可以在没有靶场的机器上
单测,`go test ./...` 就跑得到。靶场那半边在 `range` build tag 后面,没有 tag 编译
不进去。

## 隔离(不可协商)

场景会运行**真实可利用**的漏洞服务(Log4Shell 等)。起靶场用的是 rangematrix 自己的
`up.sh`,隔离规则由它执行——本脚本不重新实现,只是**没有这些前提就拒绝跑**:

- 网络 `internal: true`,零 egress;**不发布任何端口**到宿主
- `RANGE_ISOLATION_ACK=1` 是操作者对"这台机器是隔离的"的显式声明
- 脚本退出即 teardown(`--keep` / `--external` 除外)

扫描从靶场 DMZ 网络**内部**发起,那正是场景 ground truth 假定的发现起点。刻意**不
走 deploy bundle 的 compose**:那会把扫描器同时接到别的网络上,而"一个容器同时连着
隔离靶场和别处"正是隔离规则要防的事。这一跑没有 runtime、不落盘——持久化是 Part 2
的断言,这里只问"看见了什么、怎么排的序"。

## 环境变量

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `RANGE_ISOLATION_ACK` | 无 | 必须为 `1` |
| `RANGEMATRIX_PATH` | `../rangematrix` | rangematrix 检出位置 |
| `RANGE_SCENARIO` | `acme-perimeter-01` | 场景 id |
| `RANGE_TARGET` | `acme.range` | 扫描起点 |
| `RANGE_RESOLVER` | `10.10.0.53` | 靶场自己的 DNS |
| `RANGE_FEEDS_DIR` | `bin/range-feeds` | KEV/EPSS 缓存(**起靶场前**在宿主上抓好) |

feeds 必须提前抓:KEV 决定 P0,而靶场里没有 egress。没有 feeds 的一跑,是拿"没有
依据做判断的扫描器"去评"排序对不对",评了也不算数。

## 当前成绩(2026-08-03,acme-perimeter-01,契约 v0.1.1)

```
assets:   recall 80%(5 个应发现的找到 4 个)
findings: 1 / 3 检出(f3 .git 泄露)
decoys:   0 条误报                                    ← 裁决"info 级不算 finding"之后,从 7 条降到 0
ranking:  3 条要求仍 ungradable(f1/f2 未检出)
stages:   七个阶段全部 ok
```

通过:不认领够不着的资产、**不给诱饵扣帽子**、tier 与 ground truth 无冲突。

### 剩下的差距,各有归属

| 缺口 | 归属 |
| --- | --- |
| **f1 Log4Shell 未检出** | 靶场现已提供 in-range collaborator(`up.sh --with-oob`,`oob.acme.range`),本 harness 也已指过去(`--oob-collaborator`)。**仍未通**:nuclei v3.11 的 interactsh 客户端**只走 TLS 注册**,而该 collaborator 是明文 —— 实测报 `tls: first record does not look like a TLS handshake`。需要 collaborator 侧提供 TLS(自签即可)。另:podman 这里**忽略 `--dns`**,所以 harness 额外用 `--add-host` 把 collaborator 钉到地址上。 |
| **f2 未检出** | #53 只补上了"版本 → CVE"这一半。另一半是**拿到版本**:postgres 是非 HTTP 服务,我们没有 banner 抓取。 |
| **f1 也拿不到版本** | Solr 8.11.0 只在 `/solr/admin/info/system` 自报版本;httpx 探的是服务根 URL,那里只报出 `nginx/1.27.5`(当前版本,规则正确地不匹配)。**版本获取**需要按产品探已知端点,是独立能力。 |
| **a4(10.10.0.9:5432)未发现** | 该主机**不在区里**(zone 里没有 db 记录),只有扫子网才够得到。手工 `scan 10.10.0.0/24` 能找到它——即操作员要把网段也纳入目标。 |
| **7 条诱饵误报** | **新暴露的精度问题**:tech-detect / missing-security-headers / nginx-eol / dns-rebinding 这类通用信息类模板被当成 finding 产出。一个纯静态宣传页产出 7 行,正是"扫描器数出一堆东西"的老毛病。已单独提报。 |
| **f3 排 P3(期望 P2)** | 我们的规则要求"可达 + high/critical"才进 P2,git-config 是 medium。但它泄露的是**被复用的部署凭据**——排序模型是否该给"已抽出凭据的 leaked_secret"更多权重,提报待裁。 |

## 已知的上游问题(rangematrix)

场景的 compose 挂载没有 SELinux 标签(`:z`/`:Z`),在 Fedora/RHEL Enforcing 的宿主上
CoreDNS 和 nginx 读不到自己的配置,双双 `Permission denied` 退出——靶场自带的
`verify.sh` 会报 6 项 FAIL,看起来像"靶场坏了"。给 `dns` 和 `edge` 的挂载加 `:z` 之后
恢复到 12 PASS / 3 FAIL,DNS 与 AXFR 都正常。和本库 deploy bundle 里修过的是同一个坑
(commit 34cce4f)。已整理给 Root。
