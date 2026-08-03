# CTEM 全环 live E2E(签名回流桩)

其他测试各测一条腿。这套测**论点本身**:扫描发现暴露、按预测排序 → 有人验证它在这
个环境里到底能不能被利用、**签名写回** → 下一次扫描按**证据**排序。预测进、证据出——
这就是全部主张,在真机上跑通之前它只是张图。

```bash
test/ctem/run.sh                                   # 打栈自身,快
RANGE_ISOLATION_ACK=1 test/ctem/run.sh --range     # 打 rangematrix 靶场(真暴露)
test/ctem/run.sh --rebuild                         # matrix-runtime 变更后重建镜像
test/ctem/run.sh --keep --verbose                  # 留栈排查
```

## 验证方是**桩**

`test/ctem/verifierkey` 里是一把**测试密钥**,种子就写在源码里。它不复现任何漏洞,只是
用栈所信任的那把钥匙签一份 claim,把**消费侧**——签名写入、存储、读回、重排、可解释
——先在真机上证明。adversarymatrix 的真验证接在同一个接口后面,那是第二步。

因此:

- claim 声明的 `verified_by` 是 `surfacematrix-ctem-harness`,**不是** `adversarymatrix`
  ——被它碰过的 finding 绝不能读起来像"真有人打通了"。
- 这把钥匙**永远不能进真实环境的 keyring**。信任它 = 信任每一个能读到本仓库的人来
  决定运维先修什么,而这正是一份验证所携带的权限。

## 契约怎么消费

claim 字节和写入端点**一律走 matrix-sdk**(`data.BuildVerificationClaim` /
`data.VerifyFinding`),不自己拼 JSON、不自己算签名字节、不自己造端点——见 handbook
`standards/coding.md` 的防漂移铁律。签名咬合的是**逐字节**的 claim,自造必漂移,而且
单测会假绿(测的是自己格式对自己 stub)。

## 断言了什么

| 测试 | 断言的是 |
| --- | --- |
| `TestCTEMLoop` | 扫 → 签名回写 → 复扫:被验证可利用的**升到 P0 并排第一**,被验证不可利用的**降到 P3**,两者的判词、验证方、replay 句柄都出现在输出里 |
| `TestUnsignedAndForgedClaimsAreRefused` | 未签名 / keyring 不认的 key / 换把钥匙签的签名 / 张冠李戴到别的 finding —— 四条**全部被拒**,且 finding 原样不动 |
| `TestTheRangeGainsNoRouteOut` | 靶场模式下扫描器同时连着靶场与栈,**靶场没有因此拿到任何出路** |

第二条才是这套东西值得信任的原因:一份验证压过所有启发式,所以写入口必须是契约描述
的那道窄门。任何一条被放过,就等于"能连上 runtime 的东西都能决定运维先修什么"。

## 靶场模式的隔离

扫描器**同时**接入靶场 DMZ 和栈的网络——一个进程既要扫隔离靶场又要经 runtime 落库,
只能这样。它不在两者间转发(容器默认不转发,靶场自己的网络仍是 `internal`),而且
harness **断言**这一点而不是假设它:从靶场容器里访问 runtime 必须失败。

靶场里跑的是**真实可利用**的服务,所以 `--range` 必须显式 `RANGE_ISOLATION_ACK=1`,
起停都交给 rangematrix 自己的 `up.sh` / `teardown.sh`。

## 环境变量

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `MATRIX_RUNTIME_PATH` | `../matrix-runtime` | migrations / 镜像来源 |
| `RANGEMATRIX_PATH` | `../rangematrix` | 靶场检出 |
| `RANGE_SCENARIO` | `acme-perimeter-01` | 场景 id |
| `CTEM_RUNTIME_URL` | `http://127.0.0.1:8080` | 宿主侧 runtime 地址 |
| `CTEM_SCAN` | `container` | `host` = 跑本地二进制(需自备引擎) |
| `CTEM_TARGET` | 栈自身 / `acme.range` | 扫描目标 |
| `CTEM_AUTH_TOKEN` | 空 | 配了 auth 才需要 |

`MATRIX_VERIFIER_KEYRING` 由 `run.sh` 自己算好传给栈(`go run ./test/ctem/keyring`),
不用手工设。

## 实测结果(2026-08-03,acme-perimeter-01)

```
first scan: 11 findings on acme.range
second scan: 8 findings
verifying 1 exploitable and 1 not exploitable
rescan: 19 findings
promoted "DNS Rebinding Attack": P3 -> P0      ← 排序改由证据决定
--- PASS: TestCTEMLoop (783s)
--- PASS: TestUnsignedAndForgedClaimsAreRefused
--- PASS: TestTheRangeGainsNoRouteOut
```

## 为什么要扫三次

靶场上这些信息类 nuclei 模板**不是每轮都触发**(同一场景连续三轮:11 / 8 / 19 条)。
所以候选只从**前两轮都报过**的 finding 里挑,每侧挑多个,断言落在复扫里真的复现的那
几条上;一条都没复现才算失败。否则一次靶场抖动会被读成"产品坏了"。

这也是本轮记下的一条事实:**acme-perimeter-01 的 finding 集不稳定**,靠单条 finding
复现的断言在这里都不可靠。

## 已知缺口

- **真验证还没接**:本轮是签名桩。adversarymatrix 真打通 → 真 claim 的那一步是 M7 的
  第二半。
- **f1 / f2 仍未检出**,所以 ground truth 的 `truly_exploitable` 锚点还用不上:
  Log4Shell 的 nuclei 模板要 OOB 回连(靶场零 egress),f2 要非 HTTP 的版本获取。
  见 `test/range/README.md`。
