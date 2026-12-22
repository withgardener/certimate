package certawsacm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/samber/lo"
	"github.com/youmark/pkcs8"
	"golang.org/x/net/publicsuffix"

	"github.com/certimate-go/certimate/internal/certacme"
	"github.com/certimate-go/certimate/internal/domain"
	xcert "github.com/certimate-go/certimate/pkg/utils/cert"
)

const (
	// 证书签发状态的轮询间隔与超时时间。
	defaultPollInterval = 10 * time.Second
	defaultPollTimeout  = 30 * time.Minute

	// 查询公共 DNS 中验证记录的超时时间。
	dnsLookupTimeout = 5 * time.Second

	// 幂等令牌长度。AWS ACM 要求 1-32 个 \w 字符。
	idempotencyTokenLength = 32

	// 导出私钥时使用的随机口令长度。AWS ACM 要求口令为 ASCII 字符，且不能包含 # $ %。
	exportPassphraseLength = 32
	exportPassphraseChars  = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

type ObtainCertificateRequest struct {
	// 待签发证书的域名或 IP 地址列表。
	DomainOrIPs []string
	// 私钥算法。
	KeyAlgorithm domain.CertificateKeyAlgorithmType
	// 私钥来源，可取值 "auto"、"reuse"、"custom"（零值时默认值 "auto"）。
	// AWS ACM 由服务端生成私钥，仅支持 "auto"。
	KeySource string
	// 上一次申请得到的 ACM 证书 ARN（若存在）。
	// 本次签发成功后会尝试删除该旧证书，删除失败仅记录日志。
	PreviousCertificateArn string
	// 是否不包含 CommonName。
	// 注意：AWS ACM 的 DomainName 为必填项，签发出的证书一定带有 CN=<DomainName>，
	// 因此该选项在 aws-acm 模式下不生效，仅记录一条警告日志。
	DisableCommonName bool
}

// 通过 AWS Certificate Manager 申请证书。
//
// 流程：RequestCertificate（DNS 验证、允许导出）→ DescribeCertificate 等待域名验证与签发完成
// → ExportCertificate 导出证书并解密私钥。
//
// 注意：域名的 DNS 验证记录（CNAME）需要由用户手动添加，本方法不调用任何 DNS API。
// 首次运行时会返回包含待添加记录的报错信息；添加记录后重新运行即可完成签发。
// AWS ACM 会复用同名的验证记录，因此后续续签无需再次修改 DNS。
func (c *Client) ObtainCertificate(ctx context.Context, request *ObtainCertificateRequest) (*certacme.ObtainCertificateResponse, error) {
	if request == nil {
		return nil, fmt.Errorf("the request is nil")
	}

	// 校验私钥来源
	// AWS ACM 由服务端生成私钥，不支持复用已有私钥或使用自带私钥
	switch strings.ToLower(strings.TrimSpace(request.KeySource)) {
	case "", "auto":
	default:
		return nil, fmt.Errorf("unsupported key source '%s': aws acm generates the private key on the server side, it does not support reusing or importing private keys", request.KeySource)
	}

	// 校验域名列表
	// AWS ACM 不支持为 IP 地址签发证书
	domains := make([]string, 0, len(request.DomainOrIPs))
	for _, domainOrIP := range request.DomainOrIPs {
		domainOrIP = strings.TrimSpace(domainOrIP)
		if domainOrIP == "" {
			continue
		}
		if net.ParseIP(domainOrIP) != nil {
			return nil, fmt.Errorf("unsupported ip address '%s': aws acm does not support issuing certificates for ip addresses", domainOrIP)
		}
		domains = append(domains, domainOrIP)
	}
	if len(domains) == 0 {
		return nil, fmt.Errorf("no domain to request")
	}

	// 校验私钥算法
	keyAlgorithm, err := toACMKeyAlgorithm(request.KeyAlgorithm)
	if err != nil {
		return nil, err
	}

	// AWS ACM 的 DomainName 为必填项，无法签出不带 CommonName 的证书，这里忽略该选项
	if request.DisableCommonName {
		c.logger.Warn("the 'disableCommonName' option is ignored because aws acm always issues a certificate with a common name")
	}

	// 请求签发证书
	// 注意：必须显式开启 EXPORT 选项，否则后续无法导出私钥
	reqIn := &acm.RequestCertificateInput{
		DomainName:   aws.String(domains[0]),
		KeyAlgorithm: keyAlgorithm,
		// 注意：顶层 ValidationMethod 与 Options.ValidationMethod 都要显式指定 DNS；
		// 只写 Options 时 ACM 仍会按顶层缺省值走 EMAIL 验证（请求证书时验证方法会被定成电子邮件）
		ValidationMethod: types.ValidationMethodDns,
		// 幂等令牌由域名列表与密钥算法生成，保证一小时内反复重跑时不会在 ACM 中生成重复的证书请求
		IdempotencyToken: aws.String(newIdempotencyToken(domains, keyAlgorithm)),
		Options: &types.CertificateOptions{
			Export:           types.CertificateExportEnabled,
			ValidationMethod: types.ValidationMethodDns,
		},
	}
	if len(domains) > 1 {
		reqIn.SubjectAlternativeNames = domains[1:]
	}

	reqOut, err := c.sdkClient.RequestCertificate(ctx, reqIn)
	if err != nil {
		return nil, fmt.Errorf("failed to request certificate: %w", err)
	}

	certificateArn := aws.ToString(reqOut.CertificateArn)
	if certificateArn == "" {
		return nil, fmt.Errorf("failed to request certificate: empty certificate arn")
	}
	c.logger.Info("certificate requested", slog.String("certificateArn", certificateArn))

	// 等待证书签发完成
	if err := c.waitUntilIssued(ctx, certificateArn); err != nil {
		return nil, err
	}

	// 导出证书
	resp, err := c.exportCertificate(ctx, certificateArn)
	if err != nil {
		return nil, err
	}

	// 尽力清理上一次申请得到的旧证书
	if previousArn := strings.TrimSpace(request.PreviousCertificateArn); previousArn != "" &&
		previousArn != certificateArn && strings.HasPrefix(previousArn, "arn:") {
		if err := c.deleteCertificate(ctx, previousArn); err != nil {
			c.logger.Warn("could not delete previous certificate",
				slog.String("certificateArn", previousArn),
				slog.Any("error", err))
		} else {
			c.logger.Info("previous certificate deleted", slog.String("certificateArn", previousArn))
		}
	}

	return resp, nil
}

// 等待证书签发完成。
//
// 在首次检查时，若仍有域名等待验证，则直接返回包含待添加 CNAME 记录的错误信息（不轮询等待）；
// 若所有域名都已通过验证，则继续轮询直到证书状态为 ISSUED。
func (c *Client) waitUntilIssued(ctx context.Context, certificateArn string) error {
	timeout := c.pollTimeout
	if timeout <= 0 {
		timeout = defaultPollTimeout
	}
	interval := c.pollInterval
	if interval <= 0 {
		interval = defaultPollInterval
	}

	deadline := time.Now().Add(timeout)
	for isFirstDescribe := true; ; isFirstDescribe = false {
		detail, err := c.describeCertificate(ctx, certificateArn)
		if err != nil {
			return err
		}

		// 证书已签发
		if detail.Status == types.CertificateStatusIssued {
			return nil
		}

		// 证书状态异常
		switch detail.Status {
		case types.CertificateStatusFailed,
			types.CertificateStatusValidationTimedOut,
			types.CertificateStatusRevoked,
			types.CertificateStatusExpired,
			types.CertificateStatusInactive:
			return fmt.Errorf("certificate issuance failed, status: %s%s", detail.Status, formatFailureReason(detail.FailureReason))
		}

		// 收集仍未通过验证的域名及其验证记录
		pendingRecords, err := findPendingValidationRecords(detail)
		if err != nil {
			return err
		}

		// 首次检查：仍有域名等待验证时，返回需要用户手动添加的 DNS 记录
		if isFirstDescribe {
			if len(detail.DomainValidationOptions) == 0 {
				return fmt.Errorf("no domain validation options returned by aws acm yet, please re-run this node later")
			}
			if len(pendingRecords) > 0 {
				// 用户可能已经添加了验证记录，但 ACM 需要几分钟才会把域名标记为已验证，
				// 因此先查询公共 DNS 确认记录是否已存在，避免误报「请添加 CNAME」
				if !c.areValidationRecordsPublished(ctx, pendingRecords) {
					return newManualValidationError(pendingRecords)
				}

				c.logger.Info("dns validation records are already published, waiting for aws acm to validate the domain")
			}
		}

		if time.Now().After(deadline) {
			return fmt.Errorf("timed out waiting for certificate to be issued, last status: %s", detail.Status)
		}

		// 等待下一轮轮询
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func (c *Client) describeCertificate(ctx context.Context, certificateArn string) (*types.CertificateDetail, error) {
	descOut, err := c.sdkClient.DescribeCertificate(ctx, &acm.DescribeCertificateInput{
		CertificateArn: aws.String(certificateArn),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to describe certificate: %w", err)
	}
	if descOut.Certificate == nil {
		return nil, fmt.Errorf("failed to describe certificate: empty certificate detail")
	}

	return descOut.Certificate, nil
}

// 从证书详情中提取仍未通过验证的域名的验证记录。
func findPendingValidationRecords(detail *types.CertificateDetail) ([]cnameRecord, error) {
	pendingRecords := make([]cnameRecord, 0, len(detail.DomainValidationOptions))
	for _, dvo := range detail.DomainValidationOptions {
		if dvo.ValidationStatus == types.DomainStatusFailed {
			return nil, fmt.Errorf("domain validation failed, domain: %s%s", aws.ToString(dvo.DomainName), formatFailureReason(detail.FailureReason))
		}
		if dvo.ValidationStatus == types.DomainStatusSuccess {
			// 该域名已通过验证
			continue
		}

		resourceRecord := dvo.ResourceRecord
		if resourceRecord == nil {
			continue
		}

		record := cnameRecord{
			Name:  strings.TrimSpace(aws.ToString(resourceRecord.Name)),
			Value: strings.TrimSpace(aws.ToString(resourceRecord.Value)),
		}
		if record.Name == "" || record.Value == "" {
			continue
		}
		if resourceRecord.Type != "" && resourceRecord.Type != types.RecordTypeCname {
			return nil, fmt.Errorf("unsupported resource record type '%s'", resourceRecord.Type)
		}

		pendingRecords = append(pendingRecords, record)
	}

	return pendingRecords, nil
}

// 导出证书并解密私钥。
func (c *Client) exportCertificate(ctx context.Context, certificateArn string) (*certacme.ObtainCertificateResponse, error) {
	passphrase, err := generatePassphrase(exportPassphraseLength)
	if err != nil {
		return nil, fmt.Errorf("failed to generate passphrase: %w", err)
	}

	expOut, err := c.sdkClient.ExportCertificate(ctx, &acm.ExportCertificateInput{
		CertificateArn: aws.String(certificateArn),
		Passphrase:     []byte(passphrase),
	})
	if err != nil {
		return nil, fmt.Errorf("failed to export certificate: %w", err)
	}

	certificatePEM := strings.TrimSpace(aws.ToString(expOut.Certificate))
	certificateChainPEM := strings.TrimSpace(aws.ToString(expOut.CertificateChain))
	encryptedPrivateKeyPEM := strings.TrimSpace(aws.ToString(expOut.PrivateKey))
	if certificatePEM == "" || encryptedPrivateKeyPEM == "" {
		return nil, fmt.Errorf("failed to export certificate: empty certificate or private key")
	}

	privkeyPEM, err := decryptPrivateKeyPEM(encryptedPrivateKeyPEM, passphrase)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt exported private key: %w", err)
	}

	return &certacme.ObtainCertificateResponse{
		// 注意：AWS ACM 不使用 ACME 协议，CA 字段仅用于标识证书来源的 CA 提供商
		CAProvider: domain.CAProviderTypeAWSCertificateManager,
		// ACM 不返回 CSR
		CSR:                  "",
		FullChainCertificate: lo.Ternary(certificateChainPEM == "", certificatePEM, certificatePEM+"\n"+certificateChainPEM),
		// 与 ACME 语义保持一致：IssuerCertificate 为颁发者证书链（不含服务器证书本身）
		IssuerCertificate: certificateChainPEM,
		PrivateKey:        privkeyPEM,
		// ACM 没有账户概念
		ACMEAccountUrl: "",
		// 注意：借用该字段保存 ACM 证书的 ARN，便于后续关联（如证书续期、部署或吊销）
		ACMECertificateUrl: certificateArn,
		// ACM 不支持 ARI
		ARIReplaced: false,
	}, nil
}

// 删除指定的 ACM 证书。
func (c *Client) deleteCertificate(ctx context.Context, certificateArn string) error {
	_, err := c.sdkClient.DeleteCertificate(ctx, &acm.DeleteCertificateInput{
		CertificateArn: aws.String(certificateArn),
	})
	if err != nil {
		return fmt.Errorf("failed to delete certificate: %w", err)
	}

	return nil
}

// 查询公共 DNS 中指定名称的 CNAME 记录，返回其指向的目标。
// 抽成函数类型以便在单元测试中注入替身。
type cnameLookupFunc func(ctx context.Context, fqdn string) (string, error)

var lookupCNAMEByDefault cnameLookupFunc = func(ctx context.Context, fqdn string) (string, error) {
	return net.DefaultResolver.LookupCNAME(ctx, fqdn)
}

// 检查所有待验证的 CNAME 记录是否已发布到公共 DNS。
// 全部记录都能解析到预期目标时返回 true，否则返回 false。
func (c *Client) areValidationRecordsPublished(ctx context.Context, records []cnameRecord) bool {
	if len(records) == 0 {
		return false
	}

	lookupCNAME := c.lookupCNAME
	if lookupCNAME == nil {
		lookupCNAME = lookupCNAMEByDefault
	}

	for _, record := range records {
		name := normalizeFQDN(record.Name)

		lookupCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
		target, err := lookupCNAME(lookupCtx, name)
		cancel()
		if err != nil {
			c.logger.Info("dns validation record is not published yet",
				slog.String("name", record.Name),
				slog.Any("error", err))
			return false
		}

		if !strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(target), "."), normalizeFQDN(record.Value)) {
			c.logger.Info("dns validation record is not published yet",
				slog.String("name", record.Name),
				slog.String("want", record.Value),
				slog.String("got", target))
			return false
		}
	}

	return true
}

// 生成幂等令牌（32 个十六进制字符）。
// 相同域名列表与密钥算法总是得到相同令牌，AWS ACM 在一小时内会将其视为同一次请求。
func newIdempotencyToken(domains []string, keyAlgorithm types.KeyAlgorithm) string {
	hasher := sha256.New()
	for _, domain := range domains {
		hasher.Write([]byte(normalizeFQDN(domain)))
		hasher.Write([]byte{0})
	}
	hasher.Write([]byte(keyAlgorithm))

	return hex.EncodeToString(hasher.Sum(nil))[:idempotencyTokenLength]
}

// 待添加的 DNS 验证记录。
type cnameRecord struct {
	Name  string
	Value string
}

// 返回包含待添加 CNAME 记录的错误信息，提示用户手动添加后重新运行。
func newManualValidationError(records []cnameRecord) error {
	var builder strings.Builder
	builder.WriteString("the certificate is pending domain validation, please add the following CNAME record(s) to your dns provider and then re-run this node: ")
	builder.WriteString("aws acm reuses the validation record of the same domain name, so future renewals need no dns change\n")
	for _, record := range records {
		fmt.Fprintf(&builder, "%s CNAME %s\n", record.Name, record.Value)
	}

	builder.WriteString("\nzone file:\n")
	builder.WriteString(fmt.Sprintf("$ORIGIN %s\n", ensureTrailingDot(guessZoneName(records[0].Name))))
	builder.WriteString("$TTL 3600\n")
	for _, record := range records {
		fmt.Fprintf(&builder, "%s CNAME %s\n", ensureTrailingDot(record.Name), ensureTrailingDot(record.Value))
	}

	return fmt.Errorf("%s", builder.String())
}

// 猜测记录所属的 Zone 名称，用于生成 zone file。仅做静态推断，不发起任何网络请求。
func guessZoneName(recordName string) string {
	name := normalizeFQDN(recordName)
	if zone, err := publicsuffix.EffectiveTLDPlusOne(name); err == nil && zone != "" {
		return zone
	}

	return name
}

func normalizeFQDN(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

func ensureTrailingDot(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "."
	}
	if strings.HasSuffix(name, ".") {
		return name
	}

	return name + "."
}

// 将证书私钥算法映射为 AWS ACM 的密钥算法。
func toACMKeyAlgorithm(keyAlgorithm domain.CertificateKeyAlgorithmType) (types.KeyAlgorithm, error) {
	switch keyAlgorithm {
	case domain.CertificateKeyAlgorithmTypeRSA2048:
		return types.KeyAlgorithmRsa2048, nil
	case domain.CertificateKeyAlgorithmTypeEC256:
		return types.KeyAlgorithmEcPrime256v1, nil
	case domain.CertificateKeyAlgorithmTypeEC384:
		return types.KeyAlgorithmEcSecp384r1, nil
	default:
		// AWS ACM 的签名算法由密钥算法决定，无法单独指定：
		// EC_secp384r1 对应 SHA384WITHECDSA，EC_prime256v1 对应 SHA256WITHECDSA，RSA_2048 对应 SHA256WITHRSA
		return "", fmt.Errorf("unsupported key algorithm '%s': aws acm only supports RSA2048, EC256 (P-256) and EC384 (P-384)", keyAlgorithm)
	}
}

// 解密 AWS ACM 导出的加密私钥（PKCS#8），并转换为未加密的 PEM 内容。
func decryptPrivateKeyPEM(encryptedPrivateKeyPEM, passphrase string) (string, error) {
	block, _ := pem.Decode([]byte(encryptedPrivateKeyPEM))
	if block == nil {
		return "", fmt.Errorf("could not decode pem block")
	}

	decrypted, err := pkcs8.ParsePKCS8PrivateKey(block.Bytes, []byte(passphrase))
	if err != nil {
		return "", fmt.Errorf("could not parse pkcs8 private key: %w", err)
	}

	// 与 ACME 签发保持一致：转换为 PKCS#1 或 SEC1 格式编码，以满足更好的兼容性
	privkeyPEM, err := xcert.ConvertPrivateKeyToPEM(decrypted, false)
	if err != nil {
		return "", fmt.Errorf("could not convert private key to pem: %w", err)
	}

	return strings.TrimSpace(privkeyPEM), nil
}

// 生成随机口令，仅包含 ASCII 字母与数字（AWS ACM 不接受 # $ %）。
func generatePassphrase(length int) (string, error) {
	if length <= 0 {
		length = exportPassphraseLength
	}

	var builder strings.Builder
	builder.Grow(length)
	max := big.NewInt(int64(len(exportPassphraseChars)))
	for i := 0; i < length; i++ {
		idx, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		builder.WriteByte(exportPassphraseChars[idx.Int64()])
	}

	return builder.String(), nil
}

func formatFailureReason(reason types.FailureReason) string {
	if reason == "" {
		return ""
	}

	return fmt.Sprintf(", failure reason: %s", reason)
}
