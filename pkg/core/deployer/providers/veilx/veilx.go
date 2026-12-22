package veilx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"

	"github.com/go-resty/resty/v2"

	"github.com/certimate-go/certimate/pkg/core"
	xcert "github.com/certimate-go/certimate/pkg/utils/cert"
	xcerthostname "github.com/certimate-go/certimate/pkg/utils/cert/hostname"
	xcertx509 "github.com/certimate-go/certimate/pkg/utils/cert/x509"
)

type (
	Provider     = core.Deployer
	DeployResult = core.DeployerDeployResult
)

const (
	// veilx.io API 基础地址默认值。
	defaultBaseUrl = "https://www.veilx.io/prod-api"
	// 上传到 veilx.io 的证书名称默认值。
	defaultCertificateName = "certimate"
	// 请求超时默认值（单位：秒）。
	defaultTimeout = 30
	// veilx.io API 成功业务码。
	apiCodeSuccess = 200
)

type DeployerConfig struct {
	// veilx.io API 基础地址。
	// 零值时默认值 "https://www.veilx.io/prod-api"。
	// 仅用于对接自建/测试网关，正常使用无需修改。
	BaseUrl string `json:"baseUrl,omitempty"`
	// veilx.io 账号用户名。
	Username string `json:"username"`
	// veilx.io 账号密码。
	Password string `json:"password"`
	// 站点 ID。
	SiteId int64 `json:"siteId"`
	// 待绑定证书的域名名称列表（多个域名用分号或逗号分隔）。
	// 选填。零值时按证书 SAN 自动匹配站点内域名。
	DomainNames string `json:"domainNames,omitempty"`
	// 上传到 veilx.io 的证书名称。
	// 零值时默认值 "certimate"。
	CertificateName string `json:"certificateName,omitempty"`
	// 绑定成功后，是否删除被替换下来的旧证书。
	DeleteOldCertificate bool `json:"deleteOldCertificate,omitempty"`
	// 请求超时（单位：秒）。
	// 零值时默认值 30。
	Timeout int `json:"timeout,omitempty"`
	// 是否允许不安全的连接。
	AllowInsecureConnections bool `json:"allowInsecureConnections,omitempty"`
}

type Deployer struct {
	config     *DeployerConfig
	logger     *slog.Logger
	httpClient *resty.Client
}

var _ Provider = (*Deployer)(nil)

func NewDeployer(config *DeployerConfig) (*Deployer, error) {
	if config == nil {
		return nil, fmt.Errorf("the configuration of the deployer provider is nil")
	}

	timeout := defaultTimeout
	if config.Timeout > 0 {
		timeout = config.Timeout
	}

	client := resty.New().SetTimeout(time.Duration(timeout) * time.Second)
	if config.AllowInsecureConnections {
		client.SetTLSClientConfig(&tls.Config{InsecureSkipVerify: true})
	}

	return &Deployer{
		config:     config,
		logger:     slog.Default(),
		httpClient: client,
	}, nil
}

func (d *Deployer) SetLogger(logger *slog.Logger) {
	if logger == nil {
		d.logger = slog.New(slog.DiscardHandler)
	} else {
		d.logger = logger
	}
}

func (d *Deployer) Deploy(ctx context.Context, certPEM, privkeyPEM string) (*DeployResult, error) {
	// 解析证书内容
	certX509, err := xcert.ParseCertificateFromPEM(certPEM)
	if err != nil {
		return nil, fmt.Errorf("failed to parse certificate: %w", err)
	}

	// 参数校验
	if d.config.SiteId <= 0 {
		return nil, fmt.Errorf("invalid site id: '%d'", d.config.SiteId)
	}

	// 登录，获取访问令牌
	token, err := d.login(ctx)
	if err != nil {
		return nil, err
	}

	// 获取站点域名列表
	siteDomains, err := d.listSiteDomains(ctx, token)
	if err != nil {
		return nil, err
	}

	// 确定待绑定的域名（先确定目标，避免无匹配域名时在 veilx.io 上留下孤立证书）
	targetDomains, err := d.selectTargetDomains(siteDomains, certX509)
	if err != nil {
		return nil, err
	}

	d.logger.Info("found domain names to deploy", slog.Int("domainCount", len(targetDomains)))

	// 上传证书
	certId, err := d.uploadCertificate(ctx, token, certPEM, privkeyPEM)
	if err != nil {
		return nil, err
	}

	// 逐个绑定证书
	replacedCertIds := make([]int64, 0)
	for _, siteDomain := range targetDomains {
		if err := d.bindDomainCertificate(ctx, token, siteDomain.Id, certId); err != nil {
			return nil, err
		}

		if siteDomain.CertificateId > 0 && siteDomain.CertificateId != certId {
			replacedCertIds = append(replacedCertIds, siteDomain.CertificateId)
		}
	}

	// 清理被替换下来的旧证书（删除失败只记录警告，不影响部署结果）
	if d.config.DeleteOldCertificate && len(replacedCertIds) > 0 {
		d.deleteOldCertificates(ctx, token, certId, replacedCertIds)
	}

	return &DeployResult{}, nil
}

// veilx.io API 通用响应结构。
type apiResponse struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

// 站点域名。
type siteDomain struct {
	Id                int64  `json:"id"`
	SiteId            int64  `json:"site_id"`
	DomainName        string `json:"domain_name"`
	CertificateEnable bool   `json:"certificate_enable"`
	CertificateId     int64  `json:"certificate_id"`
}

// 登录，获取访问令牌（JWT）。
func (d *Deployer) login(ctx context.Context) (string, error) {
	reqBody := map[string]string{
		"username": d.config.Username,
		"password": d.config.Password,
	}
	res, err := d.sendRequest(ctx, "", http.MethodPost, "/login", reqBody)
	if err != nil {
		return "", fmt.Errorf("failed to login: %w", err)
	}

	respData := &struct {
		Token string `json:"token"`
	}{}
	if err := decodeResponseData(res, respData); err != nil {
		return "", fmt.Errorf("failed to login: %w", err)
	} else if respData.Token == "" {
		return "", fmt.Errorf("failed to login: no auth token in response")
	}

	d.logger.Debug("veilx.io logged in")
	return respData.Token, nil
}

// 上传证书，返回证书 ID。
// 注意：veilx.io 要求 ssl_pem/ssl_key 为完整 PEM 内容的 Base64 编码字符串。
func (d *Deployer) uploadCertificate(ctx context.Context, token, certPEM, privkeyPEM string) (int64, error) {
	certName := d.config.CertificateName
	if certName == "" {
		certName = defaultCertificateName
	}

	reqBody := map[string]string{
		"name":        certName,
		"description": "",
		"ssl_pem":     base64.StdEncoding.EncodeToString([]byte(certPEM)),
		"ssl_key":     base64.StdEncoding.EncodeToString([]byte(privkeyPEM)),
	}
	res, err := d.sendRequest(ctx, token, http.MethodPost, "/certificate", reqBody)
	if err != nil {
		return 0, fmt.Errorf("failed to upload certificate: %w", err)
	}

	respData := &struct {
		Id int64 `json:"id"`
	}{}
	if err := decodeResponseData(res, respData); err != nil {
		return 0, fmt.Errorf("failed to upload certificate: %w", err)
	} else if respData.Id <= 0 {
		return 0, fmt.Errorf("failed to upload certificate: no certificate id in response")
	}

	d.logger.Info("ssl certificate uploaded", slog.Int64("certificateId", respData.Id), slog.String("certificateName", certName))
	return respData.Id, nil
}

// 获取站点域名列表。
func (d *Deployer) listSiteDomains(ctx context.Context, token string) ([]siteDomain, error) {
	res, err := d.sendRequest(ctx, token, http.MethodGet, fmt.Sprintf("/site/%d/domain_name", d.config.SiteId), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get site domain names: %w", err)
	}

	var siteDomains []siteDomain
	if err := decodeResponseData(res, &siteDomains); err != nil {
		return nil, fmt.Errorf("failed to get site domain names: %w", err)
	}

	d.logger.Debug("veilx.io site domain names fetched", slog.Int64("siteId", d.config.SiteId), slog.Int("domainCount", len(siteDomains)))
	return siteDomains, nil
}

// 绑定证书到指定域名。
func (d *Deployer) bindDomainCertificate(ctx context.Context, token string, domainNameId, certId int64) error {
	reqBody := map[string]any{
		"domain_name_id":     domainNameId,
		"certificate_enable": true,
		"certificate_id":     certId,
	}
	if _, err := d.sendRequest(ctx, token, http.MethodPut, fmt.Sprintf("/site/%d/domain_name/certificate", d.config.SiteId), reqBody); err != nil {
		return fmt.Errorf("failed to bind certificate to domain name ('%d'): %w", domainNameId, err)
	}

	d.logger.Info("ssl certificate bound to domain name", slog.Int64("domainNameId", domainNameId), slog.Int64("certificateId", certId))
	return nil
}

// 删除证书。
func (d *Deployer) deleteCertificate(ctx context.Context, token string, certId int64) error {
	if _, err := d.sendRequest(ctx, token, http.MethodDelete, fmt.Sprintf("/certificate/%d", certId), nil); err != nil {
		return fmt.Errorf("failed to delete certificate ('%d'): %w", certId, err)
	}

	return nil
}

// 删除被替换下来的旧证书。
// 仍被站点内其它域名引用的证书不会被删除；删除失败只记录警告。
func (d *Deployer) deleteOldCertificates(ctx context.Context, token string, newCertId int64, replacedCertIds []int64) {
	// 重新获取站点域名列表，确认旧证书是否仍在使用中
	siteDomains, err := d.listSiteDomains(ctx, token)
	if err != nil {
		d.logger.Warn("failed to get site domain names before deleting old certificates", slog.Any("error", err))
		return
	}

	inUseCertIds := make(map[int64]bool)
	for _, siteDomain := range siteDomains {
		if siteDomain.CertificateId > 0 {
			inUseCertIds[siteDomain.CertificateId] = true
		}
	}

	deletedCertIds := make(map[int64]bool)
	for _, oldCertId := range replacedCertIds {
		if oldCertId == newCertId || inUseCertIds[oldCertId] || deletedCertIds[oldCertId] {
			continue
		}

		deletedCertIds[oldCertId] = true
		if err := d.deleteCertificate(ctx, token, oldCertId); err != nil {
			d.logger.Warn("failed to delete old certificate", slog.Int64("certificateId", oldCertId), slog.Any("error", err))
		} else {
			d.logger.Info("old certificate deleted", slog.Int64("certificateId", oldCertId))
		}
	}
}

// 确定待绑定的域名。
//   - 若配置了 domainNames，则按域名名称匹配（忽略大小写）；
//   - 否则按证书 SAN 自动匹配（精确匹配 + 通配符匹配）。
func (d *Deployer) selectTargetDomains(siteDomains []siteDomain, certX509 *x509.Certificate) ([]siteDomain, error) {
	if domainNames := splitDomainNames(d.config.DomainNames); len(domainNames) > 0 {
		targetDomains := make([]siteDomain, 0)
		missingDomainNames := make([]string, 0)
		for _, domainName := range domainNames {
			matched := false
			for _, siteDomain := range siteDomains {
				if strings.EqualFold(strings.TrimSpace(siteDomain.DomainName), domainName) {
					targetDomains = append(targetDomains, siteDomain)
					matched = true
				}
			}
			if !matched {
				missingDomainNames = append(missingDomainNames, domainName)
			}
		}

		if len(missingDomainNames) > 0 {
			return nil, fmt.Errorf("domain names not found in site '%d': [%s]; available domain names: [%s]",
				d.config.SiteId,
				strings.Join(missingDomainNames, ", "),
				strings.Join(getSiteDomainNames(siteDomains), ", "),
			)
		}

		// 显式指定域名时不强制要求证书覆盖，仅提示
		for _, siteDomain := range targetDomains {
			if !xcerthostname.IsMatchByCertificate(certX509, siteDomain.DomainName) {
				d.logger.Warn("the certificate does not cover the specified domain name", slog.String("domainName", siteDomain.DomainName))
			}
		}

		return targetDomains, nil
	}

	targetDomains := make([]siteDomain, 0)
	for _, siteDomain := range siteDomains {
		if xcerthostname.IsMatchByCertificate(certX509, siteDomain.DomainName) {
			targetDomains = append(targetDomains, siteDomain)
		}
	}

	if len(targetDomains) == 0 {
		return nil, fmt.Errorf("no matching domain names in site '%d': the certificate covers [%s], but the site has [%s]",
			d.config.SiteId,
			strings.Join(getCertCoveredNames(certX509), ", "),
			strings.Join(getSiteDomainNames(siteDomains), ", "),
		)
	}

	return targetDomains, nil
}

// 发起一次 veilx.io API 请求，并校验 HTTP 状态码与响应业务码。
func (d *Deployer) sendRequest(ctx context.Context, token string, method, path string, reqBody any) (*apiResponse, error) {
	req := d.httpClient.R().
		SetContext(ctx).
		SetHeader("Accept", "application/json").
		SetHeader("Content-Type", "application/json")
	if token != "" {
		req.SetHeader("Authorization", "Bearer "+token)
	}
	if reqBody != nil {
		req.SetBody(reqBody)
	}

	baseUrl := d.config.BaseUrl
	if baseUrl == "" {
		baseUrl = defaultBaseUrl
	}

	resp, err := req.Execute(method, strings.TrimRight(baseUrl, "/")+path)
	if err != nil {
		return nil, fmt.Errorf("failed to send request: %w", err)
	}

	d.logger.Debug("veilx.io api responded", slog.String("method", method), slog.String("path", path), slog.Int("statusCode", resp.StatusCode()))
	if resp.StatusCode() < http.StatusOK || resp.StatusCode() >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("unexpected response status code: %d", resp.StatusCode())
	}

	res := &apiResponse{}
	if err := json.Unmarshal(resp.Body(), res); err != nil {
		return nil, fmt.Errorf("failed to unmarshal response: %w", err)
	} else if res.Code != apiCodeSuccess {
		return nil, fmt.Errorf("unexpected response code: %d (message: '%s')", res.Code, res.Message)
	}

	return res, nil
}

// 解析响应中的 data 字段。
func decodeResponseData(res *apiResponse, output any) error {
	if res == nil || output == nil {
		return nil
	}
	if len(res.Data) == 0 || string(res.Data) == "null" {
		return nil
	}

	if err := json.Unmarshal(res.Data, output); err != nil {
		return fmt.Errorf("failed to unmarshal response data: %w", err)
	}

	return nil
}

// 拆分域名名称列表（以分号、逗号或空白字符分隔）。
func splitDomainNames(s string) []string {
	domainNames := make([]string, 0)
	seen := make(map[string]bool)
	for _, field := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ';' || r == ',' || unicode.IsSpace(r)
	}) {
		domainName := strings.TrimSpace(field)
		if domainName == "" {
			continue
		}

		lowerDomainName := strings.ToLower(domainName)
		if seen[lowerDomainName] {
			continue
		}
		seen[lowerDomainName] = true

		domainNames = append(domainNames, domainName)
	}

	return domainNames
}

// 提取站点域名名称列表（用于错误提示）。
func getSiteDomainNames(siteDomains []siteDomain) []string {
	domainNames := make([]string, 0, len(siteDomains))
	for _, siteDomain := range siteDomains {
		domainNames = append(domainNames, siteDomain.DomainName)
	}

	return domainNames
}

// 提取证书覆盖的主机名列表（用于错误提示）。
func getCertCoveredNames(certX509 *x509.Certificate) []string {
	if certX509 == nil {
		return []string{}
	}

	names := xcertx509.GetSubjectAltNames(certX509)
	if len(names) == 0 {
		if commonName := xcertx509.GetSubjectCommonName(certX509); commonName != "" {
			names = append(names, commonName)
		}
	}

	return names
}
