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
- 流程：`RequestCertificate`（`Options.Export=ENABLED`、`Options.ValidationMethod=DNS`，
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
  同域名、同算法的续签若恰好落在同一小时内，ACM 会返回同一张证书（`previousArn == certificateArn`
  时跳过旧证书清理）。
- 不支持的能力（给出明确报错）：`RSA3072`/`RSA4096`/`EC521` 等 ACM 不支持新签发的密钥算法、
  IP 证书、`keySource` 为 `reuse`/`custom`（ACM 由服务端生成私钥）、缺少 `region`。
- `DisableCommonName` 在 `aws-acm` 模式下被忽略（ACM 的 `DomainName` 必填，签出的证书必定带
  `CN=<DomainName>`），只记一条 warn 日志，不报错。
- 响应映射：`CAProvider="aws-acm"`；`FullChainCertificate` = 证书 + 证书链；
  `IssuerCertificate` = 证书链；`ACMEAccountUrl=""`；`ACMECertificateUrl` 借用保存 ACM 证书 ARN
  （不新增数据库字段、不改 schema）；`ARIReplaced=false`。
- 续签时若上一次的 `ACMECertificateUrl` 是 ARN 且与本次不同，会 best-effort 调用
  `DeleteCertificate` 清理旧证书，失败只记 warn。

## 2. 合并上游时的核对清单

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
6. 回归：`go build ./...`、`go vet ./internal/... ./cmd/...`、`go test ./internal/...`。
