package veilx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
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
	// 站点 ID 列表。
	// 支持同时配置多个站点（如 129;130;131）。
	// 见 [ParseSiteIds]。
	SiteIds []int64 `json:"siteIds,omitempty"`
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
	siteIds, err := normalizeSiteIds(d.config.SiteIds)
	if err != nil {
		return nil, err
	}

	// 登录，获取访问令牌
	token, err := d.login(ctx)
	if err != nil {
		return nil, err
	}

	// 逐个站点获取域名列表
	siteDomainLists := make([]siteDomainList, 0, len(siteIds))
	for _, siteId := range siteIds {
		siteDomains, err := d.listSiteDomains(ctx, token, siteId)
		if err != nil {
			return nil, err
		}

		siteDomainLists = append(siteDomainLists, siteDomainList{SiteId: siteId, Domains: siteDomains})
	}

	// 确定待绑定的域名（先确定目标，避免无匹配域名时在 veilx.io 上留下孤立证书）
	targetDomains, err := d.selectTargetDomains(siteDomainLists, certX509)
	if err != nil {
		return nil, err
	}

	d.logger.Info("found domain names to deploy", slog.Any("siteIds", siteIds), slog.Int("domainCount", len(targetDomains)))

	// 上传证书（多个站点共用同一份上传结果）
	certId, err := d.uploadCertificate(ctx, token, certPEM, privkeyPEM)
	if err != nil {
		return nil, err
	}

	// 逐个绑定证书
	replacedCertIds := make([]int64, 0)
	for _, targetDomain := range targetDomains {
		if err := d.bindDomainCertificate(ctx, token, targetDomain.SiteId, targetDomain.DomainNameId(), certId); err != nil {
			return nil, err
		}

		if oldCertId := targetDomain.OldCertificateId(); oldCertId > 0 && oldCertId != certId {
			replacedCertIds = append(replacedCertIds, oldCertId)
		}
	}

	// 清理被替换下来的旧证书（删除失败只记录警告，不影响部署结果）
	if d.config.DeleteOldCertificate && len(replacedCertIds) > 0 {
		d.deleteOldCertificates(ctx, token, certId, replacedCertIds, siteIds)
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

// 单个站点的域名列表。
type siteDomainList struct {
	SiteId  int64
	Domains []siteDomain
}

// 待绑定证书的站点域名。
type targetDomain struct {
	// 域名所属站点 ID。
	SiteId int64
	// 站点域名。
	SiteDomain siteDomain
}

// 域名 ID。
func (t targetDomain) DomainNameId() int64 {
	return t.SiteDomain.Id
}

// 绑定前该域名正在使用的证书 ID（零值表示原本没有绑定证书）。
func (t targetDomain) OldCertificateId() int64 {
	return t.SiteDomain.CertificateId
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

// 获取指定站点的域名列表。
func (d *Deployer) listSiteDomains(ctx context.Context, token string, siteId int64) ([]siteDomain, error) {
	res, err := d.sendRequest(ctx, token, http.MethodGet, fmt.Sprintf("/site/%d/domain_name", siteId), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to get site domain names of site '%d': %w", siteId, err)
	}

	var siteDomains []siteDomain
	if err := decodeResponseData(res, &siteDomains); err != nil {
		return nil, fmt.Errorf("failed to get site domain names of site '%d': %w", siteId, err)
	}

	d.logger.Debug("veilx.io site domain names fetched", slog.Int64("siteId", siteId), slog.Int("domainCount", len(siteDomains)))
	return siteDomains, nil
}

// 绑定证书到指定站点下的指定域名。
func (d *Deployer) bindDomainCertificate(ctx context.Context, token string, siteId, domainNameId, certId int64) error {
	reqBody := map[string]any{
		"domain_name_id":     domainNameId,
		"certificate_enable": true,
		"certificate_id":     certId,
	}
	if _, err := d.sendRequest(ctx, token, http.MethodPut, fmt.Sprintf("/site/%d/domain_name/certificate", siteId), reqBody); err != nil {
		return fmt.Errorf("failed to bind certificate to domain name ('%d') of site '%d': %w", domainNameId, siteId, err)
	}

	d.logger.Info("ssl certificate bound to domain name", slog.Int64("siteId", siteId), slog.Int64("domainNameId", domainNameId), slog.Int64("certificateId", certId))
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
// 仍被已列出站点中其它域名引用的证书不会被删除；删除失败只记录警告。
// 若任一站点域名列表拉取失败，则放弃本次清理（宁可少删）。
func (d *Deployer) deleteOldCertificates(ctx context.Context, token string, newCertId int64, replacedCertIds []int64, siteIds []int64) {
	// 重新获取各站点域名列表，确认旧证书是否仍在使用中
	inUseCertIds := make(map[int64]bool)
	for _, siteId := range siteIds {
		siteDomains, err := d.listSiteDomains(ctx, token, siteId)
		if err != nil {
			d.logger.Warn("failed to get site domain names before deleting old certificates", slog.Int64("siteId", siteId), slog.Any("error", err))
			return
		}

		for _, siteDomain := range siteDomains {
			if siteDomain.CertificateId > 0 {
				inUseCertIds[siteDomain.CertificateId] = true
			}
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
//   - 若配置了 domainNames，则在所有已列出站点的域名中按名称匹配（忽略大小写）；
//   - 否则在每个已列出站点中按证书 SAN 自动匹配（精确匹配 + 通配符匹配），
//     任一站点一个都没匹配到即报错。
func (d *Deployer) selectTargetDomains(siteDomainLists []siteDomainList, certX509 *x509.Certificate) ([]targetDomain, error) {
	if domainNames := splitDomainNames(d.config.DomainNames); len(domainNames) > 0 {
		targetDomains := make([]targetDomain, 0)
		missingDomainNames := make([]string, 0)
		for _, domainName := range domainNames {
			matched := false
			for _, siteDomainList := range siteDomainLists {
				for _, siteDomain := range siteDomainList.Domains {
					if strings.EqualFold(strings.TrimSpace(siteDomain.DomainName), domainName) {
						targetDomains = append(targetDomains, targetDomain{SiteId: siteDomainList.SiteId, SiteDomain: siteDomain})
						matched = true
					}
				}
			}
			if !matched {
				missingDomainNames = append(missingDomainNames, domainName)
			}
		}

		if len(missingDomainNames) > 0 {
			return nil, fmt.Errorf("domain names not found in sites %s: [%s]; available domain names: %s",
				formatSiteIds(siteDomainLists),
				strings.Join(missingDomainNames, ", "),
				describeSiteDomainLists(siteDomainLists),
			)
		}

		// 显式指定域名时不强制要求证书覆盖，仅提示
		for _, targetDomain := range targetDomains {
			if !xcerthostname.IsMatchByCertificate(certX509, targetDomain.SiteDomain.DomainName) {
				d.logger.Warn("the certificate does not cover the specified domain name",
					slog.Int64("siteId", targetDomain.SiteId),
					slog.String("domainName", targetDomain.SiteDomain.DomainName),
				)
			}
		}

		return targetDomains, nil
	}

	targetDomains := make([]targetDomain, 0)
	unmatchedSites := make([]string, 0)
	for _, siteDomainList := range siteDomainLists {
		matchedCount := 0
		for _, siteDomain := range siteDomainList.Domains {
			if xcerthostname.IsMatchByCertificate(certX509, siteDomain.DomainName) {
				targetDomains = append(targetDomains, targetDomain{SiteId: siteDomainList.SiteId, SiteDomain: siteDomain})
				matchedCount++
			}
		}

		if matchedCount == 0 {
			unmatchedSites = append(unmatchedSites, fmt.Sprintf("site '%d' (domain names: [%s])",
				siteDomainList.SiteId,
				strings.Join(getSiteDomainNames(siteDomainList.Domains), ", "),
			))
		}
	}

	if len(unmatchedSites) > 0 {
		return nil, fmt.Errorf("no matching domain names in the following sites: %s; the certificate covers [%s]",
			strings.Join(unmatchedSites, ", "),
			strings.Join(getCertCoveredNames(certX509), ", "),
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

// 描述各站点及其域名（用于错误提示）。
func describeSiteDomainLists(siteDomainLists []siteDomainList) string {
	descriptions := make([]string, 0, len(siteDomainLists))
	for _, siteDomainList := range siteDomainLists {
		descriptions = append(descriptions, fmt.Sprintf("site '%d': [%s]",
			siteDomainList.SiteId,
			strings.Join(getSiteDomainNames(siteDomainList.Domains), ", "),
		))
	}

	return strings.Join(descriptions, "; ")
}

// 格式化站点 ID 列表（用于错误提示）。
func formatSiteIds(siteDomainLists []siteDomainList) string {
	siteIds := make([]string, 0, len(siteDomainLists))
	for _, siteDomainList := range siteDomainLists {
		siteIds = append(siteIds, fmt.Sprintf("'%d'", siteDomainList.SiteId))
	}

	return "[" + strings.Join(siteIds, ", ") + "]"
}

// 校验并去重站点 ID 列表。
func normalizeSiteIds(siteIds []int64) ([]int64, error) {
	if len(siteIds) == 0 {
		return nil, fmt.Errorf("no site id specified")
	}

	normalized := make([]int64, 0, len(siteIds))
	seen := make(map[int64]bool, len(siteIds))
	for _, siteId := range siteIds {
		if siteId <= 0 {
			return nil, fmt.Errorf("invalid site id: '%d', must be a positive integer", siteId)
		}
		if seen[siteId] {
			continue
		}
		seen[siteId] = true

		normalized = append(normalized, siteId)
	}

	return normalized, nil
}

// 解析站点 ID 列表配置项。
// 兼容以下输入形态（扩展配置里的值可能是 JSON number，也可能是字符串）：
//   - 单个整数，如 129（JSON number）；
//   - 以分号、逗号、顿号或空白字符分隔的字符串，如 "129;130;131"、"129,130"、"129、130"；
//   - 由上述元素组成的切片，如 []any{float64(129), "130;131"}；
//   - 空字符串片段被忽略。
//
// 出参：
//   - 站点 ID 列表（已去重、保持首次出现顺序）；
//   - 错误（含非法片段或非正整数时）。
func ParseSiteIds(v any) ([]int64, error) {
	tokens, err := getSiteIdTokens(v)
	if err != nil {
		return nil, err
	}

	siteIds := make([]int64, 0, len(tokens))
	seen := make(map[int64]bool, len(tokens))
	for _, token := range tokens {
		siteId, err := strconv.ParseInt(token, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("invalid site id '%s': must be a positive integer", token)
		} else if siteId <= 0 {
			return nil, fmt.Errorf("invalid site id '%s': must be a positive integer", token)
		}

		if seen[siteId] {
			continue
		}
		seen[siteId] = true

		siteIds = append(siteIds, siteId)
	}

	return siteIds, nil
}

// 提取站点 ID 片段（每个片段应为一个整数）。
func getSiteIdTokens(v any) ([]string, error) {
	switch tv := v.(type) {
	case nil:
		return []string{}, nil

	case string:
		return strings.FieldsFunc(tv, isSiteIdSeparator), nil

	case json.Number:
		return []string{tv.String()}, nil

	case float64:
		return getSiteIdTokenFromFloat(tv)
	case float32:
		return getSiteIdTokenFromFloat(float64(tv))

	case int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64:
		return []string{fmt.Sprintf("%d", tv)}, nil

	case []int64:
		tokens := make([]string, 0, len(tv))
		for _, siteId := range tv {
			tokens = append(tokens, strconv.FormatInt(siteId, 10))
		}
		return tokens, nil

	case []string:
		tokens := make([]string, 0, len(tv))
		for _, s := range tv {
			tokens = append(tokens, strings.FieldsFunc(s, isSiteIdSeparator)...)
		}
		return tokens, nil

	case []any:
		tokens := make([]string, 0, len(tv))
		for _, item := range tv {
			subTokens, err := getSiteIdTokens(item)
			if err != nil {
				return nil, err
			}
			tokens = append(tokens, subTokens...)
		}
		return tokens, nil

	default:
		return nil, fmt.Errorf("unsupported site id value type: %T", v)
	}
}

// 浮点数片段转站点 ID 片段（小数直接报错）。
func getSiteIdTokenFromFloat(v float64) ([]string, error) {
	if v != math.Trunc(v) {
		return nil, fmt.Errorf("invalid site id '%v': must be a positive integer", v)
	}

	return []string{strconv.FormatInt(int64(v), 10)}, nil
}

// 判断是否为站点 ID 分隔符（分号、逗号、顿号或空白字符）。
func isSiteIdSeparator(r rune) bool {
	return r == ';' || r == ',' || r == '、' || unicode.IsSpace(r)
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
