package veilx

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// 模拟的 veilx.io 服务，用于单元测试（不依赖真实站点与账号）。
type fakeVeilXServer struct {
	server *httptest.Server

	mu sync.Mutex

	username string
	password string
	token    string

	// 站点 ID 到域名列表的映射。
	siteDomains  map[int64][]siteDomain
	certificates map[int64]map[string]string
	nextCertId   int64

	listedSiteIds   []int64
	uploadedCertIds []int64
	boundDomainIds  []int64
	boundSiteIds    []int64
	deletedCertIds  []int64
}

func newFakeVeilXServer(t *testing.T, siteDomains map[int64][]siteDomain) *fakeVeilXServer {
	t.Helper()

	f := &fakeVeilXServer{
		username:     "test-user",
		password:     "test-pass",
		token:        "test-token",
		siteDomains:  siteDomains,
		certificates: make(map[int64]map[string]string),
		nextCertId:   4395,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /prod-api/login", f.handleLogin)
	mux.HandleFunc("POST /prod-api/certificate", f.handleUploadCertificate)
	mux.HandleFunc("GET /prod-api/site/{siteId}/domain_name", f.handleListSiteDomains)
	mux.HandleFunc("PUT /prod-api/site/{siteId}/domain_name/certificate", f.handleBindDomainCertificate)
	mux.HandleFunc("DELETE /prod-api/certificate/{certId}", f.handleDeleteCertificate)

	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)

	return f
}

func (f *fakeVeilXServer) writeJSON(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

func (f *fakeVeilXServer) isAuthorized(r *http.Request) bool {
	return r.Header.Get("Authorization") == "Bearer "+f.token
}

func (f *fakeVeilXServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.writeJSON(w, `{"code":400,"message":"invalid request","data":null}`)
		return
	}

	if req.Username != f.username || req.Password != f.password {
		f.writeJSON(w, `{"code":500,"message":"incorrect username or password","data":null}`)
		return
	}

	f.writeJSON(w, `{"code":200,"message":"success","data":{"token":"`+f.token+`","refresh_token":"test-refresh-token"}}`)
}

func (f *fakeVeilXServer) handleUploadCertificate(w http.ResponseWriter, r *http.Request) {
	if !f.isAuthorized(r) {
		w.WriteHeader(http.StatusUnauthorized)
		f.writeJSON(w, `{"code":401,"message":"unauthorized","data":null}`)
		return
	}

	var req map[string]string
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.writeJSON(w, `{"code":400,"message":"invalid request","data":null}`)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	certId := f.nextCertId
	f.nextCertId++
	f.certificates[certId] = req
	f.uploadedCertIds = append(f.uploadedCertIds, certId)

	f.writeJSON(w, `{"code":200,"message":"success","data":{"id":`+strconv.FormatInt(certId, 10)+`}}`)
}

func (f *fakeVeilXServer) handleListSiteDomains(w http.ResponseWriter, r *http.Request) {
	if !f.isAuthorized(r) {
		w.WriteHeader(http.StatusUnauthorized)
		f.writeJSON(w, `{"code":401,"message":"unauthorized","data":null}`)
		return
	}

	siteId, err := strconv.ParseInt(r.PathValue("siteId"), 10, 64)
	if err != nil {
		f.writeJSON(w, `{"code":400,"message":"invalid site id","data":null}`)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	domains, ok := f.siteDomains[siteId]
	if !ok {
		f.writeJSON(w, `{"code":404,"message":"site not found","data":null}`)
		return
	}
	f.listedSiteIds = append(f.listedSiteIds, siteId)

	data, err := json.Marshal(domains)
	if err != nil {
		f.writeJSON(w, `{"code":500,"message":"internal error","data":null}`)
		return
	}

	f.writeJSON(w, `{"code":200,"message":"success","data":`+string(data)+`}`)
}

func (f *fakeVeilXServer) handleBindDomainCertificate(w http.ResponseWriter, r *http.Request) {
	if !f.isAuthorized(r) {
		w.WriteHeader(http.StatusUnauthorized)
		f.writeJSON(w, `{"code":401,"message":"unauthorized","data":null}`)
		return
	}

	siteId, err := strconv.ParseInt(r.PathValue("siteId"), 10, 64)
	if err != nil {
		f.writeJSON(w, `{"code":400,"message":"invalid site id","data":null}`)
		return
	}

	var req struct {
		DomainNameId      int64 `json:"domain_name_id"`
		CertificateEnable bool  `json:"certificate_enable"`
		CertificateId     int64 `json:"certificate_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		f.writeJSON(w, `{"code":400,"message":"invalid request","data":null}`)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	domains, ok := f.siteDomains[siteId]
	if !ok {
		f.writeJSON(w, `{"code":404,"message":"site not found","data":null}`)
		return
	}

	for i := range domains {
		if domains[i].Id == req.DomainNameId {
			domains[i].CertificateEnable = req.CertificateEnable
			domains[i].CertificateId = req.CertificateId
			f.siteDomains[siteId] = domains
			f.boundDomainIds = append(f.boundDomainIds, req.DomainNameId)
			f.boundSiteIds = append(f.boundSiteIds, siteId)
			f.writeJSON(w, `{"code":200,"message":"success","data":null}`)
			return
		}
	}

	f.writeJSON(w, `{"code":404,"message":"domain name not found","data":null}`)
}

func (f *fakeVeilXServer) handleDeleteCertificate(w http.ResponseWriter, r *http.Request) {
	if !f.isAuthorized(r) {
		w.WriteHeader(http.StatusUnauthorized)
		f.writeJSON(w, `{"code":401,"message":"unauthorized","data":null}`)
		return
	}

	certId, err := strconv.ParseInt(r.PathValue("certId"), 10, 64)
	if err != nil {
		f.writeJSON(w, `{"code":400,"message":"invalid certificate id","data":null}`)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	delete(f.certificates, certId)
	f.deletedCertIds = append(f.deletedCertIds, certId)
	f.writeJSON(w, `{"code":200,"message":"success","data":null}`)
}

func (f *fakeVeilXServer) baseUrl() string {
	return f.server.URL + "/prod-api"
}

// 生成测试用证书与私钥。
func generateTestCertificate(t *testing.T, commonName string, dnsNames []string) (string, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: commonName,
		},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)

	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	privkeyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	return certPEM, privkeyPEM
}

func newTestDeployer(t *testing.T, config *DeployerConfig) *Deployer {
	t.Helper()

	deployer, err := NewDeployer(config)
	require.NoError(t, err)
	deployer.SetLogger(nil)

	return deployer
}

func TestDeployAutoMatchByCertificateSAN(t *testing.T) {
	fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
		132: {
			{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
			{Id: 181, SiteId: 132, DomainName: "static.wild.example.com", CertificateEnable: true, CertificateId: 152},
			{Id: 182, SiteId: 132, DomainName: "www.other-example.com", CertificateEnable: false, CertificateId: 0},
		},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com", "*.wild.example.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:  fakeServer.baseUrl(),
		Username: "test-user",
		Password: "test-pass",
		SiteIds:  []int64{132},
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.NoError(t, err)

	// 证书以 Base64 后的 PEM 上传，且名称为默认值
	require.Len(t, fakeServer.uploadedCertIds, 1)
	uploadedCertId := fakeServer.uploadedCertIds[0]
	uploaded := fakeServer.certificates[uploadedCertId]
	assert.Equal(t, "certimate", uploaded["name"])
	assert.Equal(t, "", uploaded["description"])
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte(certPEM)), uploaded["ssl_pem"])
	assert.Equal(t, base64.StdEncoding.EncodeToString([]byte(privkeyPEM)), uploaded["ssl_key"])

	// 仅按证书 SAN 覆盖的域名被绑定（精确匹配 + 通配符匹配）
	assert.ElementsMatch(t, []int64{180, 181}, fakeServer.boundDomainIds)
	for _, siteDomain := range fakeServer.siteDomains[132] {
		switch siteDomain.Id {
		case 180, 181:
			assert.True(t, siteDomain.CertificateEnable)
			assert.Equal(t, uploadedCertId, siteDomain.CertificateId)
		case 182:
			assert.False(t, siteDomain.CertificateEnable)
			assert.Equal(t, int64(0), siteDomain.CertificateId)
		}
	}

	// 未开启旧证书清理，不应删除任何证书
	assert.Empty(t, fakeServer.deletedCertIds)
}

func TestDeployWithSpecifiedDomainNames(t *testing.T) {
	fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
		132: {
			{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
			{Id: 181, SiteId: 132, DomainName: "static.wild.example.com", CertificateEnable: false, CertificateId: 0},
			{Id: 182, SiteId: 132, DomainName: "www.other-example.com", CertificateEnable: false, CertificateId: 0},
		},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:         fakeServer.baseUrl(),
		Username:        "test-user",
		Password:        "test-pass",
		SiteIds:         []int64{132},
		DomainNames:     "www.other-example.com; LF3-IPS.zstaticcdn.com",
		CertificateName: "certimate-test",
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.NoError(t, err)

	// 显式指定的域名按名称匹配（忽略大小写），不受证书 SAN 限制
	assert.ElementsMatch(t, []int64{182, 180}, fakeServer.boundDomainIds)
	assert.Equal(t, "certimate-test", fakeServer.certificates[fakeServer.uploadedCertIds[0]]["name"])
}

func TestDeployAutoMatchWithMultipleSites(t *testing.T) {
	fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
		129: {
			{Id: 180, SiteId: 129, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
			{Id: 181, SiteId: 129, DomainName: "www.other-example.com", CertificateEnable: false, CertificateId: 0},
		},
		130: {
			{Id: 200, SiteId: 130, DomainName: "static.wild.example.com", CertificateEnable: false, CertificateId: 0},
			{Id: 201, SiteId: 130, DomainName: "video.wild.example.com", CertificateEnable: false, CertificateId: 0},
			{Id: 202, SiteId: 130, DomainName: "unrelated.example.com", CertificateEnable: false, CertificateId: 0},
		},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com", "*.wild.example.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:  fakeServer.baseUrl(),
		Username: "test-user",
		Password: "test-pass",
		SiteIds:  []int64{129, 130},
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.NoError(t, err)

	// 两个站点都拉取了域名列表
	assert.ElementsMatch(t, []int64{129, 130}, fakeServer.listedSiteIds)

	// 证书只上传一次，两个站点共用
	assert.Len(t, fakeServer.uploadedCertIds, 1)
	uploadedCertId := fakeServer.uploadedCertIds[0]

	// 每个站点内按证书 SAN 匹配到的域名都被绑定
	assert.ElementsMatch(t, []int64{180, 200, 201}, fakeServer.boundDomainIds)

	// 绑定请求带上域名所属的站点 ID
	for i, domainNameId := range fakeServer.boundDomainIds {
		expectedSiteId := int64(129)
		if domainNameId >= 200 {
			expectedSiteId = 130
		}
		assert.Equal(t, expectedSiteId, fakeServer.boundSiteIds[i], "unexpected site id for domain name %d", domainNameId)
	}

	for siteId, siteDomains := range fakeServer.siteDomains {
		for _, siteDomain := range siteDomains {
			switch siteDomain.Id {
			case 180, 200, 201:
				assert.Equal(t, uploadedCertId, siteDomain.CertificateId, "site %d domain %s should be bound", siteId, siteDomain.DomainName)
			case 181, 202:
				assert.Equal(t, int64(0), siteDomain.CertificateId, "site %d domain %s should not be bound", siteId, siteDomain.DomainName)
			}
		}
	}
}

func TestDeployMultiSitesWithPartialNoMatch(t *testing.T) {
	fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
		129: {
			{Id: 180, SiteId: 129, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
		},
		130: {
			{Id: 200, SiteId: 130, DomainName: "static.other-example.com", CertificateEnable: false, CertificateId: 0},
			{Id: 201, SiteId: 130, DomainName: "video.other-example.com", CertificateEnable: false, CertificateId: 0},
		},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:  fakeServer.baseUrl(),
		Username: "test-user",
		Password: "test-pass",
		SiteIds:  []int64{129, 130},
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.Error(t, err)

	// 只要有一个指定站点没匹配到域名就报错，且报错要指明站点、该站点域名与证书 SAN
	errMsg := err.Error()
	assert.Contains(t, errMsg, "no matching domain names in the following sites")
	assert.Contains(t, errMsg, "site '130'")
	assert.Contains(t, errMsg, "static.other-example.com")
	assert.Contains(t, errMsg, "video.other-example.com")
	assert.Contains(t, errMsg, "lf3-ips.zstaticcdn.com")
	assert.NotContains(t, errMsg, "site '129'")

	// 报错时不应上传证书或绑定任何域名
	assert.Empty(t, fakeServer.uploadedCertIds)
	assert.Empty(t, fakeServer.boundDomainIds)
}

func TestDeployWithSpecifiedDomainNamesAcrossSites(t *testing.T) {
	fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
		129: {
			{Id: 180, SiteId: 129, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
		},
		130: {
			{Id: 200, SiteId: 130, DomainName: "static.wild.example.com", CertificateEnable: false, CertificateId: 0},
		},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:     fakeServer.baseUrl(),
		Username:    "test-user",
		Password:    "test-pass",
		SiteIds:     []int64{129, 130},
		DomainNames: "static.wild.example.com; lf3-ips.zstaticcdn.com",
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.NoError(t, err)

	// 显式域名在所有已列站点的域名中全局匹配
	assert.ElementsMatch(t, []int64{180, 200}, fakeServer.boundDomainIds)
	assert.ElementsMatch(t, []int64{129, 130}, fakeServer.boundSiteIds)
	assert.Len(t, fakeServer.uploadedCertIds, 1)
}

func TestDeployDeleteOldCertificate(t *testing.T) {
	t.Run("deleteReplacedCertificate", func(t *testing.T) {
		fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
			132: {
				{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: true, CertificateId: 152},
			},
		})
		certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

		deployer := newTestDeployer(t, &DeployerConfig{
			BaseUrl:              fakeServer.baseUrl(),
			Username:             "test-user",
			Password:             "test-pass",
			SiteIds:              []int64{132},
			DeleteOldCertificate: true,
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.NoError(t, err)

		require.Equal(t, []int64{180}, fakeServer.boundDomainIds)
		assert.Equal(t, []int64{152}, fakeServer.deletedCertIds)
	})

	t.Run("keepCertificateInUseInSameSite", func(t *testing.T) {
		fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
			132: {
				{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: true, CertificateId: 152},
				{Id: 181, SiteId: 132, DomainName: "static.wild.example.com", CertificateEnable: true, CertificateId: 152},
			},
		})
		certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

		deployer := newTestDeployer(t, &DeployerConfig{
			BaseUrl:              fakeServer.baseUrl(),
			Username:             "test-user",
			Password:             "test-pass",
			SiteIds:              []int64{132},
			DeleteOldCertificate: true,
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.NoError(t, err)

		// 旧证书 152 仍被同站点的域名 181 使用中，不应被删除
		require.Equal(t, []int64{180}, fakeServer.boundDomainIds)
		assert.Empty(t, fakeServer.deletedCertIds)
	})

	t.Run("keepCertificateInUseInOtherSite", func(t *testing.T) {
		fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
			129: {
				{Id: 180, SiteId: 129, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: true, CertificateId: 152},
			},
			130: {
				// 该域名不在本次证书 SAN 覆盖范围内，不会被绑定，仍指向旧证书 152
				{Id: 200, SiteId: 130, DomainName: "legacy.other-example.com", CertificateEnable: true, CertificateId: 152},
				// 该域名会被绑定，同时保证站点 130 也有匹配项
				{Id: 201, SiteId: 130, DomainName: "video.wild.example.com", CertificateEnable: true, CertificateId: 152},
			},
		})
		certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com", "*.wild.example.com"})

		deployer := newTestDeployer(t, &DeployerConfig{
			BaseUrl:              fakeServer.baseUrl(),
			Username:             "test-user",
			Password:             "test-pass",
			SiteIds:              []int64{129, 130},
			DeleteOldCertificate: true,
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.NoError(t, err)

		require.ElementsMatch(t, []int64{180, 201}, fakeServer.boundDomainIds)

		// 站点 130 的域名 200（未被证书覆盖、未被告绑定）仍在使用旧证书 152，
		// 跨站点重新拉取域名列表检查后不应删除
		assert.Empty(t, fakeServer.deletedCertIds)
	})

	t.Run("deleteReplacedCertificateAcrossSites", func(t *testing.T) {
		fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
			129: {
				{Id: 180, SiteId: 129, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: true, CertificateId: 152},
			},
			130: {
				{Id: 200, SiteId: 130, DomainName: "static.wild.example.com", CertificateEnable: false, CertificateId: 0},
			},
		})
		certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com", "*.wild.example.com"})

		deployer := newTestDeployer(t, &DeployerConfig{
			BaseUrl:              fakeServer.baseUrl(),
			Username:             "test-user",
			Password:             "test-pass",
			SiteIds:              []int64{129, 130},
			DeleteOldCertificate: true,
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.NoError(t, err)

		require.ElementsMatch(t, []int64{180, 200}, fakeServer.boundDomainIds)
		// 两个站点都已换用新证书，旧证书 152 不再被任何域名引用，可以删除
		assert.Equal(t, []int64{152}, fakeServer.deletedCertIds)
	})
}

func TestDeployNoMatchingDomainName(t *testing.T) {
	fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
		132: {
			{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
			{Id: 181, SiteId: 132, DomainName: "static.wild.example.com", CertificateEnable: false, CertificateId: 0},
		},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "www.other-example.com", []string{"www.other-example.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:  fakeServer.baseUrl(),
		Username: "test-user",
		Password: "test-pass",
		SiteIds:  []int64{132},
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.Error(t, err)

	// 错误信息应包含站点、站点内域名与证书 SAN，且不应上传/绑定任何内容
	errMsg := err.Error()
	assert.Contains(t, errMsg, "no matching domain names in the following sites")
	assert.Contains(t, errMsg, "site '132'")
	assert.Contains(t, errMsg, "www.other-example.com")
	assert.Contains(t, errMsg, "lf3-ips.zstaticcdn.com")
	assert.Contains(t, errMsg, "static.wild.example.com")
	assert.Empty(t, fakeServer.uploadedCertIds)
	assert.Empty(t, fakeServer.boundDomainIds)
}

func TestDeploySpecifiedDomainNameNotFound(t *testing.T) {
	fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{
		129: {
			{Id: 180, SiteId: 129, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
		},
		130: {
			{Id: 200, SiteId: 130, DomainName: "static.wild.example.com", CertificateEnable: false, CertificateId: 0},
		},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:     fakeServer.baseUrl(),
		Username:    "test-user",
		Password:    "test-pass",
		SiteIds:     []int64{129, 130},
		DomainNames: "not-found.example.com",
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.Error(t, err)

	// 报错要列出已列站点、站点内域名与所填域名
	errMsg := err.Error()
	assert.Contains(t, errMsg, "domain names not found in sites")
	assert.Contains(t, errMsg, "not-found.example.com")
	assert.Contains(t, errMsg, "site '129': [lf3-ips.zstaticcdn.com]")
	assert.Contains(t, errMsg, "site '130': [static.wild.example.com]")
	assert.Empty(t, fakeServer.uploadedCertIds)
}

func TestDeployWithInvalidConfig(t *testing.T) {
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

	t.Run("emptySiteIds", func(t *testing.T) {
		deployer := newTestDeployer(t, &DeployerConfig{
			Username: "test-user",
			Password: "test-pass",
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "no site id specified")
	})

	t.Run("invalidSiteId", func(t *testing.T) {
		deployer := newTestDeployer(t, &DeployerConfig{
			Username: "test-user",
			Password: "test-pass",
			SiteIds:  []int64{129, 0},
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid site id")
	})

	t.Run("invalidCredentials", func(t *testing.T) {
		fakeServer := newFakeVeilXServer(t, map[int64][]siteDomain{132: {}})
		deployer := newTestDeployer(t, &DeployerConfig{
			BaseUrl:  fakeServer.baseUrl(),
			Username: "test-user",
			Password: "wrong-pass",
			SiteIds:  []int64{132},
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.Error(t, err)
		assert.True(t, strings.HasPrefix(err.Error(), "failed to login:"), "unexpected error: %v", err)
	})
}

func TestParseSiteIds(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		testcases := []struct {
			name     string
			input    any
			expected []int64
		}{
			{name: "jsonNumber", input: float64(132), expected: []int64{132}},
			{name: "int64", input: int64(129), expected: []int64{129}},
			{name: "int", input: 130, expected: []int64{130}},
			{name: "jsonNumberType", input: json.Number("4395"), expected: []int64{4395}},
			{name: "singleString", input: "132", expected: []int64{132}},
			{name: "semicolon", input: "129;130;131", expected: []int64{129, 130, 131}},
			{name: "comma", input: "129,130", expected: []int64{129, 130}},
			{name: "ideographicComma", input: "129、130", expected: []int64{129, 130}},
			{name: "spaces", input: " 129  130 ", expected: []int64{129, 130}},
			{name: "mixedSeparators", input: "129; 130,131、132", expected: []int64{129, 130, 131, 132}},
			{name: "duplicated", input: "129;129;130", expected: []int64{129, 130}},
			{name: "emptyString", input: "", expected: []int64{}},
			{name: "blankString", input: "  ", expected: []int64{}},
			{name: "nil", input: nil, expected: []int64{}},
			{name: "int64Slice", input: []int64{129, 130}, expected: []int64{129, 130}},
			{name: "stringSlice", input: []string{"129", "130;131"}, expected: []int64{129, 130, 131}},
			{name: "anySlice", input: []any{float64(129), "130;131"}, expected: []int64{129, 130, 131}},
		}

		for _, tc := range testcases {
			t.Run(tc.name, func(t *testing.T) {
				siteIds, err := ParseSiteIds(tc.input)
				require.NoError(t, err)
				assert.Equal(t, tc.expected, siteIds)
			})
		}
	})

	t.Run("invalid", func(t *testing.T) {
		testcases := []struct {
			name        string
			input       any
			errContains string
		}{
			{name: "nonNumeric", input: "129;abc", errContains: "invalid site id 'abc'"},
			{name: "zero", input: "0", errContains: "invalid site id '0'"},
			{name: "negative", input: "-5", errContains: "invalid site id '-5'"},
			{name: "floatString", input: "129.0", errContains: "invalid site id '129.0'"},
			{name: "floatNumber", input: float64(129.5), errContains: "invalid site id '129.5'"},
			{name: "unsupportedType", input: struct{}{}, errContains: "unsupported site id value type"},
		}

		for _, tc := range testcases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := ParseSiteIds(tc.input)
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.errContains)
			})
		}
	})
}
