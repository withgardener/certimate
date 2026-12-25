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

## 5. 新增部署提供商：veilx.io（`veilx`）

把签发好的证书上传到 veilx.io（CDN 平台）并绑定到站点域名上。纯加法改动，未触碰上游任何既有 provider。

| 文件 | 改动 |
| --- | --- |
| `internal/domain/provider.go` | 新增 `AccessProviderTypeVeilX = AccessProviderType("veilx")`（ASCII 顺序插在 `upyun` 之后）、`DeploymentProviderTypeVeilX = DeploymentProviderType(AccessProviderTypeVeilX)`（插在 `upyun-file` 之后） |
| `internal/domain/access.go` | 新增 `AccessConfigForVeilX{ Username, Password }`（`json:"username"` / `json:"password"`） |
| `pkg/core/deployer/providers/veilx/` | **新增包**：`veilx.go`（`core.Deployer` 实现，内置 resty HTTP 客户端，未新增 `pkg/sdk3rd` 包）+ `veilx_test.go`（`httptest` 假服务单测） |
| `internal/certmgmt/deployers/sp_veilx.go` | **新增**：`Registries.MustRegister(domain.DeploymentProviderTypeVeilX, …)` |
| `ui/src/domain/provider.ts` | `ACCESS_PROVIDERS` 新增 `VEILX`、`accessProvidersMap` 新增 `veilx`（`ACCESS_USAGES.HOSTING`）、`DEPLOYMENT_PROVIDERS` 新增 `VEILX`、`deploymentProvidersMap` 新增 `[VEILX, "provider.veilx", DEPLOYMENT_CATEGORIES.CDN]`（均在 ASCII 顺序位插入） |
| `ui/public/imgs/providers/veilx.svg` | **新增**：占位品牌图标（与 Cdnfly 等同类文字 SVG 风格） |
| `ui/src/components/access/forms/AccessConfigFieldsProviderVeilX.tsx` | **新增**：账号密码表单（`username`/`password`），已在 `AccessConfigFieldsProvider.tsx` 注册 |
| `ui/src/components/workflow/designer/forms/BizDeployNodeConfigFieldsProviderVeilX.tsx` | **新增**：部署配置表单（`siteId` 支持多值的文本输入、`domainNames`、`certificateName`、`deleteOldCertificate`），已在 `BizDeployNodeConfigFieldsProvider.tsx` 注册 |
| `ui/src/i18n/resources/{zh,en}/nls.provider.json` | 新增 `"veilx": "VeilX"` |
| `ui/src/i18n/resources/{zh,en}/nls.access.json` | 新增 `veilx_username`、`veilx_password` |
| `ui/src/i18n/resources/{zh,en}/nls.workflow.nodes.json` | 新增 `workflow_node.deploy.form.veilx_site_id`、`…veilx_domain_names`、`…veilx_certificate_name`、`…veilx_delete_old_certificate` |

接口步骤（每次 `Deploy` 全量重跑）：

1. `POST {baseUrl}/login`，JSON `{"username","password"}` → `data.token`（JWT），后续请求带 `Authorization: Bearer <token>`（每次 `Deploy` 只登录一次）。
2. 对**每个** `siteId` 拉 `GET {baseUrl}/site/{siteId}/domain_name` → 该站点的域名列表（`id`、`domain_name`、`certificate_enable`、`certificate_id`）。
3. 选定待绑定域名（多站点规则）：
   - 配置了 `domainNames` 时，在所有已列站点的域名中全局按名称匹配（忽略大小写）；某个名字在任何站点都找不到就报错，错误里列出所填域名与各站点域名。
   - 否则在每个已列站点内按证书 SAN 自动匹配（精确 + 通配符，复用 `pkg/utils/cert/hostname.IsMatchByCertificate`）；**任一指定站点一个都没匹配到就报错**，错误里写明站点 ID、该站点域名与证书覆盖的主机名。
4. `POST {baseUrl}/certificate` 只上传一次，JSON `{"name","description":"","ssl_pem","ssl_key"}`，其中 `ssl_pem` / `ssl_key` 是**完整 PEM 文本的 Base64 编码字符串**（不是原文 PEM）→ `data.id`；多站点共用同一张证书 ID。
5. 逐个 `PUT {baseUrl}/site/{siteId}/domain_name/certificate`，JSON `{"domain_name_id","certificate_enable":true,"certificate_id"}`；路径里的 `siteId` 是**该域名所属站点**（目标结构 `targetDomain{SiteId, SiteDomain}` 自带）。
6. 若开启 `deleteOldCertificate`：重新拉取**每个**已列站点的域名列表并合并判断，对被替换下来的旧 `certificate_id`（`!=` 新 id、且跨所有已列站点都不再被任何域名引用）调用 `DELETE {baseUrl}/certificate/{id}`；删除失败只记 warn，不影响部署结果。

行为约束与配置项：

- `DeployerConfig`：`BaseUrl`（默认 `https://www.veilx.io/prod-api`，仅用于对接自建/测试网关）、`Username`、`Password`、`SiteIds []int64`（必填，空列表或含 `<= 0` 直接报错，内部去重保序）、`DomainNames`（选填，`;`/`,`/空白分隔，自动去重）、`CertificateName`（默认 `certimate`）、`DeleteOldCertificate`（默认关）、`Timeout`（秒，默认 30）、`AllowInsecureConnections`。
- 节点扩展配置（`providerConfig`）与 `sp_veilx.go` 的键名：`siteId`、`domainNames`、`certificateName`、`deleteOldCertificate`、`timeout`、`baseUrl`、`allowInsecureConnections`。
- `siteId` 字段名不变，但可填多个：`pkg/core/deployer/providers/veilx.ParseSiteIds(v any)` 兼容 JSON number（老配置存的单个数字）、数字字符串，以及用 `;`、`,`、`、` 或空白分隔的多值字符串，也接受由这些元素组成的切片；`sp_veilx.go` 直接取 `options.ProviderExtendedConfig["siteId"]` 的原始值交给它解析（不用 `xmaps.GetInt64`，字符串形式拿不到）。非法片段（非数字、小数、`<= 0`）返回明确错误。
- 先选定域名再上传证书：任一站点无匹配域名时不会在 veilx.io 上留下孤立证书（也不会有任何绑定）。
- 判定「旧证书仍在使用」时只看各站点域名列表里的 `certificate_id`（跨所有已列站点合并判断），不区分 `certificate_enable`，宁可少删；任一站点域名列表拉取失败则放弃本次清理。
- 所有响应同时校验 HTTP 状态码与 JSON 业务码 `code == 200`；日志不打印 token、也不打印响应正文（`login` 响应正文含 JWT）。
- 显式 `domainNames` 模式不强制证书覆盖域名，仅在覆盖不到时记一条 warn（带站点 ID，与 1Panel 的 `specified` 匹配模式语义一致）。
- 该 provider 为 SaaS 端点，未开启 resty 自动重试，避免 `POST /certificate` 重试时在对方账号里重复上传证书。

UI 表单校验要点：

- 表单的 `getSchema` 只对已挂载的 veilx 字段生效（`providerConfig` 在父表单里是 `z.any()`，其它 provider 选择不受影响）。
- `siteId` 是**支持多值的文本输入**：schema 用 `z.union([z.string(), z.number()]).nullish()`（兼容老配置里的 number）+ `superRefine` 里按 `[,;、\s]+` 拆段校验「非空且每段都是正整数」，字段清空时不会误报「流程编排未就绪」；初始值为 `""`。
- 其它字段全部可选（`domainNames`/`certificateName` 为 `nullish()`，`deleteOldCertificate` 为 `boolean().nullish()`，初始值 `false`）。
- 未在 `ui/src/domain/provider.ts` 之外新增 provider 常量；`ui` 侧无需改动任何既有 provider 的表单或顺序。

合并上游时的核对点：

1. `internal/domain/provider.go`：`AccessProviderTypeVeilX` 仍在 `AccessProviderTypeUpyun` 与 `AccessProviderTypeVercel` 之间，
   `DeploymentProviderTypeVeilX` 仍在 `DeploymentProviderTypeUpyunFile` 与 `DeploymentProviderTypeVercel` 之间。
2. `internal/domain/access.go`：`AccessConfigForVeilX` 未被上游同名结构覆盖；上游若给 `AccessConfigFor*` 加公共字段，无需同步。
3. `pkg/core/deployer/providers/veilx/`：上游若调整 `core.Deployer` 接口（如 `Deploy` 签名）或 `pkg/utils/cert/hostname`、`pkg/utils/cert/x509` 的函数名，需同步本包。
4. `internal/certmgmt/deployers/sp_veilx.go`：确认 `xmaps.GetString/GetBool/GetInt`、`ProviderFactoryOptions` 字段与 `dplyimpl.ParseSiteIds` 未被改名或删除
   （`siteId` 走 `ParseSiteIds` 而非 `xmaps.GetInt64`，改回 `GetInt64` 会让多站点字符串形式失效）。
5. `ui/src/domain/provider.ts`：确认 `ACCESS_PROVIDERS.VEILX`/`DEPLOYMENT_PROVIDERS.VEILX` 与 `accessProvidersMap`/`deploymentProvidersMap` 的两处映射仍在，
   图标文件名仍为 `veilx.svg`，`usages` 仍包含 `ACCESS_USAGES.HOSTING`（否则部署节点里选不中授权）。
6. `ui/src/components/access/forms/AccessConfigFieldsProvider.tsx` 与
   `ui/src/components/workflow/designer/forms/BizDeployNodeConfigFieldsProvider.tsx`：两个注册表（import + map 项）都要保留，
   上游若重排这两个文件，需把 veilx 的两行一并搬过去并保持 ASCII 排序。
7. i18n 三组 key（`provider.veilx`、`access.form.veilx_*`、`workflow_node.deploy.form.veilx_*`）需与表单引用完全一致，中英文档同时存在。
8. 回归：`go test ./pkg/core/deployer/providers/veilx/...`（假 veilx 服务的单元测试，不依赖真实账号）与 `cd ui && npm run build`。

## 6. 新增质询方式：`dns-persist-01`（Google Trust Services 持久化 DNS 验证）

新增 `dns-01`、`http-01` 之外的第三种质询方式 `dns-persist-01`（draft-ietf-acme-dns-persist-01），
记录名 `_validation-persist.<domain>`、TXT 值形如 `pki.goog; accounturi=<ACME 账户 URI>; policy=wildcard`，
记录常驻，续期时无需再改 DNS，也不需要 DNS API 提供商。纯加法改动，`dns-01`/`http-01`/`aws-acm` 分支行为未改。

| 文件 | 改动 |
| --- | --- |
| `internal/certacme/client_challenge.go` | **新增文件**：把原 `ObtainCertificate` 中的质询 switch 原样搬进 `configureChallenge(mgr, request)`（新增 `acmeChallengeManager` 接口，`*resolver.SolverManager` 即实现）；新增 `CHALLENGE_TYPE_DNSPERSIST01 = "dns-persist-01"` 分支与 `configureDNSPersist01Challenge` / `buildDNSPersist01Envs` / `newDNSPersist01ChallengeOptions` |
| `internal/certacme/client_obtain.go` | `ObtainCertificateRequest` 新增三个可选字段 `DnsPersistIssuerDomainName` / `DnsPersistUntil` / `DnsPersistWait`；原质询 switch 换成一行 `configureChallenge(c.client.Challenge, request)` |
| `internal/certacme/client_challenge_test.go` | **新增文件**：无外网单测（质询方式常量、未知质询方式报错文案、dns-01/http-01 未注册提供商报错、dns-persist-01 环境变量与选项、setter 错误透传） |
| `internal/domain/workflow.go` | `AsBizApply()` 与 `WorkflowNodeConfigForBizApply` 追加可选字段 `dnsPersistIssuerDomainName` / `dnsPersistUntil` / `dnsPersistWait`（只加不改） |
| `internal/domain/workflow_test.go` | **新增文件**：节点配置解析单测（dns-persist-01 新字段、旧节点零值、aws-acm 字段透传） |
| `internal/workflow/engine/executor_bizapply.go` | `ObtainCertificateRequest` 构造处透传上述三个字段 |
| `ui/src/components/workflow/designer/forms/BizApplyNodeConfigForm.tsx` | 质询方式新增 `DNS-PERSIST-01` 单选（IP 场景禁用）；dns-persist-01 下用 `Show` 卸载 provider / providerAccessId / providerConfig 嵌套字段，新增 `dnsPersistIssuerDomainName` / `dnsPersistWait` / `dnsPersistUntil` 字段与提示；`dnsPropagationWait` / `dnsPropagationTimeout` 在 dns-persist-01 下也显示；schema 枚举与 `superRefine` 同步（dns-persist-01 不校验 provider、禁止 IP） |
| `ui/src/components/workflow/designer/forms/BizApplyNodeConfigFieldsProvider.tsx` | `useComponent` 的 `challenge` 参数类型扩为三段联合，新增 `"dns-persist-01"`（该模式无子组件） |
| `ui/src/domain/workflow.ts` | `WorkflowNodeConfigForBizApply` 追加上述三个可选字段 |
| `ui/src/i18n/resources/{zh,en}/nls.workflow.nodes.json` | 新增 `challenge_type.errmsg.no_ip_in_dnspersist01`、`challenge_type_dnspersist01.tips`、`dns_persist_issuer_domain_name`、`dns_persist_wait`、`dns_persist_until` |

行为要点：

- 后端 dns-persist-01 分支不读取 `Provider` / `ProviderAccessConfig` / `ProviderExtendedConfig`（该模式无 DNS API 提供商），也不要求前端提交这些字段。
- lego v5.3.1 的 dns-persist-01 使用内置的非交互提供商（`internal/dnspersist`，经 `challenge.PersistentProvider` 接口注入），在 `SetDNSPersist01` 内部创建并读取环境变量：`DNSPERSIST_MANUAL_MODE=wait`（Certimate 无交互终端，不读 stdin）、`DNSPERSIST_MANUAL_WAIT`（= `dnsPersistWait`，未设置时 lego 默认 60 秒）、`DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT`（复用 `dnsPropagationTimeout`，未设置时 lego 默认 60 秒）；因此先 `os.Setenv` 再调用 `SetDNSPersist01`。
- `dnspersist01.SetDefaultClient(dnspersist01.NewClient(&dnspersist01.Options{RecursiveNameservers: request.Nameservers}))`，与 dns-01 一样复用 `nameservers`。
- 选项与 dns-01 同构：`WithIssuerDomainName(request.DnsPersistIssuerDomainName)`（空串无操作；非空时须为 ACME 质询提供的 issuer-domain-name 之一，由 lego 规范化与校验）、`WithPersistUntil(time.Unix(dnsPersistUntil, 0))`（仅 `> 0` 时附加，同时进入 TXT 值的 `persistUntil=`）、`CondOptions(dnsPropagationWait > 0, PropagationWait(...))`、`CondOptions(len(nameservers) > 0 || dnsPropagationWait > 0, DisableAuthoritativeNssPropagationRequirement())`。
- 若常驻 TXT 记录已存在且匹配，lego 不会调用 Persist（不等待）；否则在 wait 模式下等待并在日志中给出目标记录名与 TXT 值（不读标准输入），再轮询传播直到超时或通过。
- `aws-acm` 路径完全未改动：`execObtainCertificate` 顶部的 `aws-acm` 分支仍在质询配置之前返回；UI 在该模式下卸载整段 challenge 区段，与 dns-persist-01 的 `Show` 互不影响。

合并上游时的核对点：

1. `internal/certacme/client_challenge.go`：上游若改动 `ObtainCertificate` 的质询 switch 或 `ObtainCertificateRequest` 字段，需把 `CHALLENGE_TYPE_DNSPERSIST01` 分支与 `configureDNSPersist01Challenge` 一并同步；模式必须保持固定为 `wait`。
2. `internal/certacme/client_obtain.go`：确认仍是 `configureChallenge(c.client.Challenge, request)` 一行调用，未知质询方式报错文案不变。
3. lego 升级时核对其 `internal/dnspersist/manual.go` 的环境变量名（`DNSPERSIST_MANUAL_MODE` / `DNSPERSIST_MANUAL_WAIT` / `DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT`）、`SetDNSPersist01(opts ...dnspersist01.ChallengeOption) error` 签名，以及 `dnspersist01.Options = internal.Options` 的别名关系，以及提供商的默认值（超时 60 秒 / 轮询 2 秒）。
4. `internal/domain/workflow.go` 与 `internal/workflow/engine/executor_bizapply.go`：三个 `dnsPersist*` 字段的解析、结构体定义与透传需同时存在，JSON 键与前端一致（`dnsPersistIssuerDomainName` / `dnsPersistUntil` / `dnsPersistWait`）。
5. UI：`BizApplyNodeConfigForm.tsx` 的 `DNS-PERSIST-01` 单选、`Show when={fieldChallengeType !== CHALLENGE_TYPE_DNSPERSIST01}` 与 dns-persist-01 字段块、`superRefine` 中「dns-persist-01 不校验 provider」的条件在重排后需保留；`BizApplyNodeConfigFieldsProvider.tsx` 的 `challenge` 联合类型与 i18n 五组 key 中英文同时存在。
6. 回归：`go test ./internal/certacme/... ./internal/domain/...` 与 `cd ui && npm run build`。


