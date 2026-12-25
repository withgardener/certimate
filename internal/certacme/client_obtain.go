package certacme

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/certimate-go/certimate/internal/domain"
	xcert "github.com/certimate-go/certimate/pkg/utils/cert"
	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/log"
	"github.com/samber/lo"
)

type ObtainCertificateRequest struct {
	DomainOrIPs       []string
	PrivateKeyType    certcrypto.KeyType
	PrivateKeyPEM     string
	ValidityNotBefore time.Time
	ValidityNotAfter  time.Time
	NoCommonName      bool

	// 提供商相关
	ChallengeType          string
	Provider               domain.ACMEChallengeProviderType
	ProviderAccessConfig   map[string]any
	ProviderExtendedConfig map[string]any

	// 解析相关
	DisableFollowCNAME bool
	Nameservers        []string

	// DNS-01 质询相关
	DnsPropagationWait    int
	DnsPropagationTimeout int
	DnsTTL                int

	// HTTP-01 质询相关
	HttpDelayWait int

	// DNS-PERSIST-01 质询相关
	DnsPersistIssuerDomainName string // issuer-domain-name，例如 pki.goog（为空时由 lego 自动选择）
	DnsPersistUntil            int    // persistUntil，UNIX 时间戳（秒），<= 0 表示不写入 TXT 记录值
	DnsPersistWait             int    // 非交互等待秒数（lego 的 DNSPERSIST_MANUAL_WAIT），<= 0 时使用 lego 默认值

	// ACME 相关
	PreferredChain string
	ACMEProfile    string

	// ARI 相关
	ARIReplacesAccountUrl string
	ARIReplacesCertId     string
}

type ObtainCertificateResponse struct {
	CAProvider           domain.CAProviderType
	CSR                  string
	FullChainCertificate string
	IssuerCertificate    string
	PrivateKey           string
	ACMEAccountUrl       string
	ACMECertificateUrl   string
	ARIReplaced          bool
}

func (c *ACMEClient) ObtainCertificate(ctx context.Context, request *ObtainCertificateRequest) (*ObtainCertificateResponse, error) {
	if request == nil {
		return nil, fmt.Errorf("the request is nil")
	}

	os.Setenv("LEGO_DISABLE_CNAME_SUPPORT", strconv.FormatBool(request.DisableFollowCNAME))

	if err := configureChallenge(c.client.Challenge, request); err != nil {
		return nil, err
	}

	var privkey crypto.Signer
	if request.PrivateKeyPEM != "" {
		pk, err := certcrypto.ParsePEMPrivateKey([]byte(request.PrivateKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("failed to parse private key: %w", err)
		}

		privkey = pk
	}

	req := certificate.ObtainRequest{
		Domains:          request.DomainOrIPs,
		KeyType:          request.PrivateKeyType,
		PrivateKey:       privkey,
		Bundle:           true,
		EnableCommonName: !request.NoCommonName,
		PreferredChain:   request.PreferredChain,
		Profile:          request.ACMEProfile,
		NotBefore:        request.ValidityNotBefore,
		NotAfter:         request.ValidityNotAfter,
		ReplacesCertID:   lo.If(request.ARIReplacesAccountUrl == c.account.ACMEAccountUrl, request.ARIReplacesCertId).Else(""),
	}
	resp, err := c.client.Certificate.Obtain(ctx, req)
	if err != nil {
		ariErr := &acme.AlreadyReplacedError{}
		if !errors.As(err, &ariErr) {
			return nil, err
		}

		log.Warn("the certificate has already been replaced, try to obtain again without ARI ...")

		// reset ARI and retry if failure
		req.ReplacesCertID = ""
		resp, err = c.client.Certificate.Obtain(ctx, req)
		if err != nil {
			return nil, err
		}
	}

	// lego 自 v5 起返回的私钥 PEM 内容使用 PKCS#8 格式编码，
	// 这里转换为 PKCS#1 或 SEC1 格式编码，以满足更好的兼容性。
	privkeyPEM := strings.TrimSpace(string(resp.PrivateKey))
	if t1, err := xcert.ParsePrivateKeyFromPEM(privkeyPEM); err == nil {
		if t2, err := xcert.ConvertPrivateKeyToPEM(t1, false); err == nil {
			privkeyPEM = t2
		}
	}

	return &ObtainCertificateResponse{
		CAProvider:           domain.CAProviderType(c.account.CA),
		CSR:                  strings.TrimSpace(string(resp.CSR)),
		FullChainCertificate: strings.TrimSpace(string(resp.Certificate)),
		IssuerCertificate:    strings.TrimSpace(string(resp.IssuerCertificate)),
		PrivateKey:           privkeyPEM,
		ACMEAccountUrl:       c.account.ACMEAccountUrl,
		ACMECertificateUrl:   resp.CertURL,
		ARIReplaced:          req.ReplacesCertID != "",
	}, nil
}
