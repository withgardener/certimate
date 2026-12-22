# Fork 相对上游的改动（upstream divergence）

本文件记录 `withgardener/certimate` 相对上游 `certimate-go/certimate` 的**有意偏离**，
用于后续合并上游提交时核对。原则：只做加法式改动，不改上游既有函数签名、行为与数据结构，
尽量把新逻辑放进新包，以便逐条 rebase。

当前基线：上游 `f887514d`（0.4.42）。

## 1. 新增 CA 提供商：AWS Certificate Manager（`aws-acm`）

| 文件 | 改动 |
| --- | --- |
| `internal/domain/provider.go` | 新增常量 `CAProviderTypeAWSCertificateManager = CAProviderType(AccessProviderTypeAWS + "-acm")`（按 ASCII 顺序插入在 `CAProviderTypeActalisSSL` 之后） |
| `internal/certawsacm/` | **新增包**：通过 AWS ACM 申请证书，产出与 `internal/certacme` 相同形状的 `ObtainCertificateResponse` |
| `internal/workflow/engine/executor_bizapply.go` | `execObtainCertificate` 顶部加一个 `if` 分支（`nodeCfg.CAProvider == "aws-acm"`）转发到新方法 `execObtainCertificateByAWSCertificateManager`；ACME 路径未改动 |
| `go.mod` | `github.com/youmark/pkcs8` 由间接依赖提升为直接依赖（用于解密 ACM 导出的 PKCS#8 加密私钥） |

行为要点：

- 复用现有 AWS 授权（`domain.AccessConfigForAWS`：`authMethod`/`accessKeyId`/`secretAccessKey`），
  区域取自节点配置 `caProviderConfig.region`（必填）。
- 流程：`RequestCertificate`（`Options.Export=ENABLED`，顶层 `ValidationMethod=DNS` 与 `Options.ValidationMethod=DNS` 都要写——只写 `Options` 时 ACM 会默认成 EMAIL 验证；
  `DomainName` = 第一个域名，其余进 `SubjectAlternativeNames`）→ `DescribeCertificate` →
  `ExportCertificate`（随机 ASCII 口令，解密后输出未加密 PEM）。
- **DNS 验证记录需用户手动添加**：首次运行（域名验证状态仍为 `PENDING_VALIDATION`）时，
  会先对每条待验证记录做一次公共 DNS 查询（`net.Resolver.LookupCNAME`，每条 5 秒超时）：
  - 全部记录已能解析到对应目标（用户已添加记录，只是 ACM 还没把域名标记为 `SUCCESS`）→
    不报错，继续轮询直到 `ISSUED`（受 `pollTimeout` 约束，默认 30 分钟）；
  - 有记录查不到或目标不符 → 返回包含待添加 CNAME 记录与 zone file 片段的错误，
    不轮询等待，也不调用任何 DNS 写入 API。
  添加记录后重新运行即可完成签发。ACM 会复用同域名的验证记录，后续续签无需再改 DNS。
  查询函数挂在 `Client.lookupCNAME`（函数类型，可在单测中注入替身）。
- `RequestCertificate` 携带 `IdempotencyToken`（域名列表 + 密钥算法的 SHA-256 前 32 位十六进制），
  一小时内反复重跑不会在 ACM 中堆出多条 `PENDING_VALIDATION` 的证书请求；
  同域名、同算法的续签若恰好落在同一小时内，ACM 会返回同一张证书。
- 不支持的能力（给出明确报错）：`RSA3072`/`RSA4096`/`EC521` 等 ACM 不支持新签发的密钥算法、
  IP 证书、`keySource` 为 `reuse`/`custom`（ACM 由服务端生成私钥）、缺少 `region`。
- `DisableCommonName` 在 `aws-acm` 模式下被忽略（ACM 的 `DomainName` 必填，签出的证书必定带
  `CN=<DomainName>`），只记一条 warn 日志，不报错。
- 响应映射：`CAProvider="aws-acm"`；`FullChainCertificate` = 证书 + 证书链；
  `IssuerCertificate` = 证书链；`ACMEAccountUrl=""`、`ACMECertificateUrl=""`（证书集合的
  `acmeCertUrl` 字段是 PocketBase 的 `url` 类型，存 ACM ARN 会被校验拒绝；ARN 不落库、不改 schema）；
  `ARIReplaced=false`。因此不自动清理旧的 ACM 证书，旧证书留在 ACM 账号里（每区域配额 2500 张，可手动删）。
- 刚调用 `RequestCertificate` 后 ACM 需要几秒才填充 `DomainValidationOptions`，期间的
  `DescribeCertificate` 可能为空：此时不立刻报错，继续轮询最多 `defaultValidationInfoTimeout`（2 分钟）
  （`Client.validationInfoTimeout`，单测可注入小值），超时仍为空才返回「no domain validation options」错误。

## 2. UI 接入（`ui/`）

| 文件 | 改动 |
| --- | --- |
| `ui/src/domain/provider.ts` | `accessProvidersMap` 的 AWS 项追加 `ACCESS_USAGES.CA`；`CA_PROVIDERS` 新增 `AWS_ACM`（按 ASCII 顺序插在 `ACTALISSSL` 之后）；`caProvidersMap` 末尾追加 `[CA_PROVIDERS.AWS_ACM, "aws.amazon.com"]` |
| `ui/src/components/workflow/designer/forms/BizApplyNodeConfigFieldsCAProviderAWSCertificateManager.tsx` | **新增组件**：CA 额外配置（`caProviderConfig`）里的 `region` 输入（`AutoComplete`，给出常用区域建议、允许手输，必填） |
| `ui/src/components/workflow/designer/forms/BizApplyNodeConfigForm.tsx` | 新增 `isCAProviderAWSCertificateManager`（`fieldCAProvider === CA_PROVIDERS.AWS_ACM`）；挂载上面的 `region` 字段；aws-acm 模式下用 `Show` 卸载质询相关字段（`challengeType`/`provider`/`providerAccessId`/`providerConfig` 嵌套字段）并显示「DNS 验证记录需手动添加」提示；`validityLifetime`/`preferredChain`/`acmeProfile`/`disableCommonName`/`nameservers`/`dnsPropagationWait`/`dnsPropagationTimeout`/`dnsTTL`/`httpDelayWait`/`disableFollowCNAME`/`disableARI` 加 `hidden`；`keySource` 的 `reuse`/`custom` 置灰并自动回落到 `auto`；切换 CA 提供商时清空 `caProviderConfig` |
| `ui/src/pages/settings/SettingsSSLProvider.tsx` | 全局默认 CA 列表过滤掉 `aws-acm`（它必须按节点指定 region，不是 ACME CA） |
| `ui/src/i18n/resources/{zh,en}/nls.workflow.nodes.json` | 新增 `workflow_node.apply.form.ca_provider_aws_acm_region`、`…ca_provider_aws_acm_validation`、`…ca_provider_aws_acm_key_source` |

行为要点：

- `caProviderConfig` 以对象形态 `{ region: "us-east-1" }` 写入节点配置（嵌套 `Form.Item name={["caProviderConfig", "region"]}`），
  与后端 `nodeCfg.CAProviderConfig["region"]` 对应；切换/清空 CA 提供商时 `setFieldValue("caProviderConfig", void 0)`。
- aws-acm 模式下质询相关字段是**卸载**而不是仅隐藏：`Form` 为 `preserve={false}`，卸载后 `validateFields()`
  不会因 `challengeType`/`provider` 必填而卡住提交，节点配置里也不再残留 ACME 质询字段。
- 其余 CA 提供商（ACME 系）的表单字段、顺序与校验均未改动，`caProviderConfig` 在它们下面仍为空。
- 表单 zod schema（`getSchema`）里的 `challengeType`、`provider` 改为条件必填：`caProvider === "aws-acm"` 时允许缺省（否则节点级校验 `safeParse` 会误报「流程编排未就绪」），ACME 系仍按原规则必填（在 `superRefine` 里补校验）。

## 3. 合并上游时的核对清单

1. `internal/domain/provider.go`：确认 `CAProviderType*` 常量列表仍保持 ASCII 排序，
   我们的 `CAProviderTypeAWSCertificateManager` 仍在 `CAProviderTypeActalisSSL` 之后。
2. `internal/workflow/engine/executor_bizapply.go`：确认 `execObtainCertificate` 顶部的 `aws-acm`
   分支仍在，且新方法 `execObtainCertificateByAWSCertificateManager` 未被上游的 ACME 改动波及
   （上游若调整 `execObtainCertificate` 的签名，本分支需同步改）。
3. `internal/certawsacm/`：若上游改动了 `internal/certacme`（尤其是
   `ObtainCertificateResponse` 字段）或 `domain.Certificate`，应同步核对本包。
4. `go.mod`：确认 `github.com/youmark/pkcs8`、`github.com/aws/aws-sdk-go-v2/service/acm` 仍可用；
   上游若升级 AWS SDK，注意 `types.CertificateOptions`/`types.KeyAlgorithm` 等字段是否变化。
5. `internal/workflow/engine/executor_bizapply.go` 的 `checkCanSkip` 无需改动（`caProvider` 相关
   配置项已在比较列表内）。
6. `ui/src/domain/provider.ts`：确认 `ACCESS_PROVIDERS`/`CA_PROVIDERS` 仍是 ASCII 排序、AWS 的
   `usages` 仍含 `ACCESS_USAGES.CA`、`caProvidersMap` 仍有 `CA_PROVIDERS.AWS_ACM` 项
   （`name`/`icon`/`provider` 由 `type.split("-")[0]` 即 `aws` 派生，无需额外映射）。
7. `ui/src/components/workflow/designer/forms/BizApplyNodeConfigForm.tsx`：确认
   `isCAProviderAWSCertificateManager` 的 `Show`/`hidden` 分支仍在（上游若重排 `challenge`/`certificate`/
   `advanced` 区段，需把 `Show when={!isCAProviderAWSCertificateManager}`、`caProviderConfig` 嵌套字段与各
   `hidden` 条件一并搬过去）；`SettingsSSLProvider.tsx` 的默认 CA 过滤也需保留。
8. UI 回归：`cd ui && npm ci && npm run build`，随后仓库根 `go build ./...`（`ui/dist` 由 `ui/embed.go`
   嵌入，不入库）。`npm run lint` 在本分支基线上本就会因 prettier 的 `endOfLine: crlf` 与仓库内大量 LF
   源码而失败，核对时只看非 prettier 规则有无新增问题。

## 4. Fork 专属构建发布（GHCR）

- `.github/workflows/push_docker_image_ghcr.yml`（新增）：在 `feat/aws-acm-issuer` 分支 push 或手动
  `workflow_dispatch`（可指定 tag，默认 `aws-acm`）时，构建前端 → 用 `Dockerfile_gh` 构建并推送
  `ghcr.io/withgardener/certimate`（platforms: linux/amd64（arm64 需要时再加，QEMU 太慢）；tag：`aws-acm` 与 `sha-<短哈希>`）。
  仅 fork 使用，合并上游时可原样保留，不要带入上游的 GitHub 仓库。
- `.gitmodules`：子模块 `pkg/sdk3rd-forked` 的 URL 由 `git@github.com:...` 改为 `https://github.com/...`，
  让 GitHub Actions 的 checkout 能直接拉取子模块；上游若改了该 URL，请保留我们的 https 写法。
