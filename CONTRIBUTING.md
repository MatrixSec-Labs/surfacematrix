# 贡献指南

感谢参与 SurfaceMatrix!

## 流程
1. Fork 或开分支(`feat/…` / `fix/…`)。
2. 提交遵循 **Conventional Commits**,并带 **DCO 签名**(`git commit -s`)。
3. 确保 `go test` / `pytest` 与 lint 通过。
4. 开 PR,填模板检查清单,关联 Issue。

## 代码规范
- Go:`gofmt` + `golangci-lint`;Python:`ruff` + `mypy`。
- 新增代码带测试;不新增未经讨论的第三方依赖。
- **AI 调用经 Matrix AI Gateway**(不直连模型供应商;BYO-model / 数据主权)。
- 扫描能力**编排成熟开源引擎**,不自造扫描器。

## 责任使用
SurfaceMatrix 含主动侦察 / 扫描能力。**仅对你拥有或获明确授权的资产使用**;遵守 `SECURITY.md` 与当地法律。

## 报告漏洞
见 `SECURITY.md`(私密披露渠道)。
