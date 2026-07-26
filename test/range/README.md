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

## 当前成绩(2026-07-26,acme-perimeter-01)

```
assets: recall 20%(5 个应发现的里只找到 1 个)
findings: 0 / 3 检出
ranking: 3 条要求全部 ungradable —— 检出在排序被测到之前就失败了
stages: 五个阶段全部 ok
```

通过的两项也有意义:**不认领够不着的资产**(internal 段的 a3 没被瞎报),以及
**不给诱饵扣帽子**(a9 零 finding)。

这个成绩是本轮验证的产出,不是待修的红灯。差距见下,已定位到具体能力缺口。

## 这轮验证挖出了什么

**已修**(见同一 PR):

1. `dnsx` 调用方式是错的——域名走了 `-d`,而那是暴破入口、必须配 `-w`,真实二进制
   直接 `missing wordlist` 退出。**自 M1 起,任何域名目标的 DNS 解析阶段就没成功过**;
   单测用的桩二进制什么参数都收,所以一直没暴露。现在走 `-l` 列表文件,测试也改成
   校验真实 dnsx 接受的形状。
2. 没有办法指定解析器。引擎默认用自带的公网 resolver,对私有区一无所知。新增
   `--resolvers`,接到 dnsx / naabu / httpx 的 `-r`。

**尚未修,是能力缺口**(建议开 spec issue,不在本 PR 塞功能):

3. **没有主动子域枚举**(AXFR / 字典暴破)。subfinder 是纯被动的,靠公网数据源;
   隔离区里它什么也拿不到。而场景的 `dev`(影子子域 a1)和 `marketing`(诱饵 a9)
   只在权威区里,区传是开着的——`dig axfr` 拿得到,我们拿不到。a1 丢了,挂在它上面的
   a2 就丢了,f1(Log4Shell)和 f3(.git 泄露)也就无从检出。**这一条是当前 20%
   召回的主因。**
4. **findings 只来自 nuclei 模板**。f2 的预期检出路径是"naabu 开放 5432 + 服务版本
   指纹 → CVE",我们没有版本到 CVE 的映射,所以即使扫到了服务也产不出 finding。
5. 补充事实:手工用 `scan 10.10.0.0/24` 扫子网,能找到 4 个资产 / 4 个服务(含
   `10.10.0.9:5432`),说明 CIDR 目标是好的——缺口在(3)(4),不在端口扫描。

## 已知的上游问题(rangematrix)

场景的 compose 挂载没有 SELinux 标签(`:z`/`:Z`),在 Fedora/RHEL Enforcing 的宿主上
CoreDNS 和 nginx 读不到自己的配置,双双 `Permission denied` 退出——靶场自带的
`verify.sh` 会报 6 项 FAIL,看起来像"靶场坏了"。给 `dns` 和 `edge` 的挂载加 `:z` 之后
恢复到 12 PASS / 3 FAIL,DNS 与 AXFR 都正常。和本库 deploy bundle 里修过的是同一个坑
(commit 34cce4f)。已整理给 Root。
