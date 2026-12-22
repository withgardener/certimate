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

	siteId       int64
	domains      []siteDomain
	certificates map[int64]map[string]string
	nextCertId   int64

	uploadedCertIds []int64
	boundDomainIds  []int64
	deletedCertIds  []int64
}

func newFakeVeilXServer(t *testing.T, siteId int64, domains []siteDomain) *fakeVeilXServer {
	t.Helper()

	f := &fakeVeilXServer{
		username:     "test-user",
		password:     "test-pass",
		token:        "test-token",
		siteId:       siteId,
		domains:      domains,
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

	f.writeJSON(w, `{"code":200,"message":"success","data":{"id":`+jsonInt64(certId)+`}}`)
}

func (f *fakeVeilXServer) handleListSiteDomains(w http.ResponseWriter, r *http.Request) {
	if !f.isAuthorized(r) {
		w.WriteHeader(http.StatusUnauthorized)
		f.writeJSON(w, `{"code":401,"message":"unauthorized","data":null}`)
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	data, err := json.Marshal(f.domains)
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

	for i := range f.domains {
		if f.domains[i].Id == req.DomainNameId {
			f.domains[i].CertificateEnable = req.CertificateEnable
			f.domains[i].CertificateId = req.CertificateId
			f.boundDomainIds = append(f.boundDomainIds, req.DomainNameId)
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

	certId, err := parseInt64Path(r.PathValue("certId"))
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

func parseInt64Path(s string) (int64, error) {
	return strconv.ParseInt(s, 10, 64)
}

func jsonInt64(v int64) string {
	return strconv.FormatInt(v, 10)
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
	fakeServer := newFakeVeilXServer(t, 132, []siteDomain{
		{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
		{Id: 181, SiteId: 132, DomainName: "static.wild.example.com", CertificateEnable: true, CertificateId: 152},
		{Id: 182, SiteId: 132, DomainName: "www.other-example.com", CertificateEnable: false, CertificateId: 0},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com", "*.wild.example.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:  fakeServer.baseUrl(),
		Username: "test-user",
		Password: "test-pass",
		SiteId:   132,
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
	for _, siteDomain := range fakeServer.domains {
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
	fakeServer := newFakeVeilXServer(t, 132, []siteDomain{
		{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
		{Id: 181, SiteId: 132, DomainName: "static.wild.example.com", CertificateEnable: false, CertificateId: 0},
		{Id: 182, SiteId: 132, DomainName: "www.other-example.com", CertificateEnable: false, CertificateId: 0},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:         fakeServer.baseUrl(),
		Username:        "test-user",
		Password:        "test-pass",
		SiteId:          132,
		DomainNames:     "www.other-example.com; LF3-IPS.zstaticcdn.com",
		CertificateName: "certimate-test",
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.NoError(t, err)

	// 显式指定的域名按名称匹配（忽略大小写），不受证书 SAN 限制
	assert.ElementsMatch(t, []int64{182, 180}, fakeServer.boundDomainIds)
	assert.Equal(t, "certimate-test", fakeServer.certificates[fakeServer.uploadedCertIds[0]]["name"])
}

func TestDeployDeleteOldCertificate(t *testing.T) {
	t.Run("deleteReplacedCertificate", func(t *testing.T) {
		fakeServer := newFakeVeilXServer(t, 132, []siteDomain{
			{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: true, CertificateId: 152},
		})
		certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

		deployer := newTestDeployer(t, &DeployerConfig{
			BaseUrl:              fakeServer.baseUrl(),
			Username:             "test-user",
			Password:             "test-pass",
			SiteId:               132,
			DeleteOldCertificate: true,
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.NoError(t, err)

		require.Equal(t, []int64{180}, fakeServer.boundDomainIds)
		assert.Equal(t, []int64{152}, fakeServer.deletedCertIds)
	})

	t.Run("keepCertificateInUse", func(t *testing.T) {
		fakeServer := newFakeVeilXServer(t, 132, []siteDomain{
			{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: true, CertificateId: 152},
			{Id: 181, SiteId: 132, DomainName: "static.wild.example.com", CertificateEnable: true, CertificateId: 152},
		})
		certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

		deployer := newTestDeployer(t, &DeployerConfig{
			BaseUrl:              fakeServer.baseUrl(),
			Username:             "test-user",
			Password:             "test-pass",
			SiteId:               132,
			DeleteOldCertificate: true,
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.NoError(t, err)

		// 旧证书 152 仍被域名 181 使用中，不应被删除
		require.Equal(t, []int64{180}, fakeServer.boundDomainIds)
		assert.Empty(t, fakeServer.deletedCertIds)
	})
}

func TestDeployNoMatchingDomainName(t *testing.T) {
	fakeServer := newFakeVeilXServer(t, 132, []siteDomain{
		{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
		{Id: 181, SiteId: 132, DomainName: "static.wild.example.com", CertificateEnable: false, CertificateId: 0},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "www.other-example.com", []string{"www.other-example.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:  fakeServer.baseUrl(),
		Username: "test-user",
		Password: "test-pass",
		SiteId:   132,
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.Error(t, err)

	// 错误信息应包含站点内域名与证书 SAN，且不应上传/绑定任何内容
	errMsg := err.Error()
	assert.Contains(t, errMsg, "no matching domain names in site '132'")
	assert.Contains(t, errMsg, "www.other-example.com")
	assert.Contains(t, errMsg, "lf3-ips.zstaticcdn.com")
	assert.Contains(t, errMsg, "static.wild.example.com")
	assert.Empty(t, fakeServer.uploadedCertIds)
	assert.Empty(t, fakeServer.boundDomainIds)
}

func TestDeploySpecifiedDomainNameNotFound(t *testing.T) {
	fakeServer := newFakeVeilXServer(t, 132, []siteDomain{
		{Id: 180, SiteId: 132, DomainName: "lf3-ips.zstaticcdn.com", CertificateEnable: false, CertificateId: 0},
	})
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

	deployer := newTestDeployer(t, &DeployerConfig{
		BaseUrl:     fakeServer.baseUrl(),
		Username:    "test-user",
		Password:    "test-pass",
		SiteId:      132,
		DomainNames: "not-found.example.com",
	})

	_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "domain names not found in site '132'")
	assert.Contains(t, err.Error(), "not-found.example.com")
	assert.Contains(t, err.Error(), "lf3-ips.zstaticcdn.com")
	assert.Empty(t, fakeServer.uploadedCertIds)
}

func TestDeployWithInvalidConfig(t *testing.T) {
	certPEM, privkeyPEM := generateTestCertificate(t, "lf3-ips.zstaticcdn.com", []string{"lf3-ips.zstaticcdn.com"})

	t.Run("invalidSiteId", func(t *testing.T) {
		deployer := newTestDeployer(t, &DeployerConfig{
			Username: "test-user",
			Password: "test-pass",
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid site id")
	})

	t.Run("invalidCredentials", func(t *testing.T) {
		fakeServer := newFakeVeilXServer(t, 132, []siteDomain{})
		deployer := newTestDeployer(t, &DeployerConfig{
			BaseUrl:  fakeServer.baseUrl(),
			Username: "test-user",
			Password: "wrong-pass",
			SiteId:   132,
		})

		_, err := deployer.Deploy(t.Context(), certPEM, privkeyPEM)
		require.Error(t, err)
		assert.True(t, strings.HasPrefix(err.Error(), "failed to login:"), "unexpected error: %v", err)
	})
}
