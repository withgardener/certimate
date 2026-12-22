package certawsacm

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/acm/types"
	"github.com/youmark/pkcs8"

	"github.com/certimate-go/certimate/internal/domain"
	xcert "github.com/certimate-go/certimate/pkg/utils/cert"
	xcertkey "github.com/certimate-go/certimate/pkg/utils/cert/key"
)

const (
	testCertificateArn = "arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"
)

// 仅用于测试的假 AWS ACM 服务端点。
type fakeACMServer struct {
	mu sync.Mutex

	// 第几次 DescribeCertificate 开始返回 ISSUED，从 1 开始计数
	issuedAfterNthDescribe int
	// DescribeCertificate 返回的证书状态覆盖值（如 FAILED、VALIDATION_TIMED_OUT）
	failStatus string
	// 域名验证记录
	recordName  string
	recordValue string
	// 域名验证状态，可取值 "PENDING_VALIDATION"、"SUCCESS"、"FAILED"
	validationStatus string
	// 是否不返回 DomainValidationOptions
	omitDomainValidationOptions bool
	// 前 N 次 DescribeCertificate 不返回 DomainValidationOptions（模拟 ACM 尚未填充验证信息）
	omitValidationOptionsBeforeDescribe int
	// ExportCertificate 返回的证书与证书链
	certificatePEM      string
	certificateChainPEM string

	describeCount       int
	describeStatuses    []string
	requestInput        map[string]any
	exportedPassphrase  string
	requestCount        int
	exportCount         int
	deletedCertificates []string
	server              *httptest.Server
}

func newFakeACMServer(t *testing.T) *fakeACMServer {
	t.Helper()

	f := &fakeACMServer{
		issuedAfterNthDescribe: 2,
		recordName:             "_0123456789abcdef.example.com.",
		recordValue:            "_abcdef0123456789.acm-validations.aws.",
		validationStatus:       "PENDING_VALIDATION",
		certificatePEM:         "-----BEGIN CERTIFICATE-----\nLEAF\n-----END CERTIFICATE-----",
		certificateChainPEM:    "-----BEGIN CERTIFICATE-----\nINTERMEDIATE\n-----END CERTIFICATE-----",
		requestInput:           make(map[string]any),
		describeStatuses:       make([]string, 0),
		deletedCertificates:    make([]string, 0),
	}

	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		payload := make(map[string]any)
		if len(body) > 0 {
			_ = json.Unmarshal(body, &payload)
		}

		target := r.Header.Get("X-Amz-Target")
		switch {
		case strings.HasSuffix(target, ".RequestCertificate"):
			f.mu.Lock()
			f.requestInput = payload
			f.requestCount++
			f.mu.Unlock()
			writeJSON(w, map[string]any{"CertificateArn": testCertificateArn})

		case strings.HasSuffix(target, ".DescribeCertificate"):
			f.mu.Lock()
			f.describeCount++
			count := f.describeCount
			issuedAfter := f.issuedAfterNthDescribe
			failStatus := f.failStatus
			status := "PENDING_VALIDATION"
			if count >= issuedAfter {
				status = "ISSUED"
			}
			if failStatus != "" {
				status = failStatus
			}
			f.describeStatuses = append(f.describeStatuses, status)
			f.mu.Unlock()

			detail := map[string]any{
				"CertificateArn":   testCertificateArn,
				"Status":           status,
				"DomainName":       "example.com",
				"KeyAlgorithm":     "RSA_2048",
				"ValidationMethod": "DNS",
			}
			if failStatus != "" {
				detail["FailureReason"] = "CAA_ERROR"
			}
			if !f.omitDomainValidationOptions && count > f.omitValidationOptionsBeforeDescribe {
				detail["DomainValidationOptions"] = []map[string]any{
					{
						"DomainName":       "example.com",
						"ValidationMethod": "DNS",
						"ValidationStatus": f.validationStatus,
						"ResourceRecord": map[string]any{
							"Name":  f.recordName,
							"Type":  "CNAME",
							"Value": f.recordValue,
						},
					},
				}
			}
			writeJSON(w, map[string]any{"Certificate": detail})

		case strings.HasSuffix(target, ".ExportCertificate"):
			f.mu.Lock()
			f.exportCount++
			f.mu.Unlock()

			// AWS ACM 要求导出时携带口令，并用该口令加密私钥（PKCS#8）
			passphrase := ""
			if raw, ok := payload["Passphrase"].(string); ok {
				if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil {
					passphrase = string(decoded)
				}
			}
			f.mu.Lock()
			f.exportedPassphrase = passphrase
			f.mu.Unlock()

			encryptedPrivateKeyPEM, err := encryptTestPrivateKey(passphrase)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			writeJSON(w, map[string]any{
				"Certificate":      f.certificatePEM,
				"CertificateChain": f.certificateChainPEM,
				"PrivateKey":       encryptedPrivateKeyPEM,
			})

		case strings.HasSuffix(target, ".DeleteCertificate"):
			f.mu.Lock()
			if arn, ok := payload["CertificateArn"].(string); ok {
				f.deletedCertificates = append(f.deletedCertificates, arn)
			}
			f.mu.Unlock()
			writeJSON(w, map[string]any{})

		default:
			http.Error(w, "unsupported operation: "+target, http.StatusBadRequest)
		}
	}))
	t.Cleanup(f.server.Close)

	return f
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// 模拟 AWS ACM 导出的加密私钥（PKCS#8，使用导出请求中的口令加密）。
func encryptTestPrivateKey(passphrase string) (string, error) {
	privkey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}

	der, err := pkcs8.MarshalPrivateKey(privkey, []byte(passphrase), nil)
	if err != nil {
		return "", err
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: der})), nil
}

func newTestClient(t *testing.T, acmServer *fakeACMServer) *Client {
	t.Helper()

	client, err := NewClient(&Options{
		CAProviderAccessConfig: map[string]any{
			"authMethod":      "accesskey",
			"accessKeyId":     "test-access-key-id",
			"secretAccessKey": "test-secret-access-key",
		},
		CAProviderExtendedConfig: map[string]any{
			"region": "us-east-1",
		},
		endpointOfAWS: acmServer.server.URL,
	})
	if err != nil {
		t.Fatalf("failed to create client: %v", err)
	}

	client.SetPollInterval(time.Millisecond)
	// 默认不访问真实 DNS：视为验证记录尚未发布
	client.lookupCNAME = func(ctx context.Context, fqdn string) (string, error) {
		return "", fmt.Errorf("no such host: %s", fqdn)
	}
	return client
}

func TestToACMKeyAlgorithm(t *testing.T) {
	testcases := []struct {
		name         string
		keyAlgorithm domain.CertificateKeyAlgorithmType
		want         string
		wantErr      bool
	}{
		{name: "RSA2048", keyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048, want: "RSA_2048"},
		{name: "EC256", keyAlgorithm: domain.CertificateKeyAlgorithmTypeEC256, want: "EC_prime256v1"},
		{name: "EC384", keyAlgorithm: domain.CertificateKeyAlgorithmTypeEC384, want: "EC_secp384r1"},
		{name: "RSA3072", keyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA3072, wantErr: true},
		{name: "RSA4096", keyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA4096, wantErr: true},
		{name: "RSA8192", keyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA8192, wantErr: true},
		{name: "EC521", keyAlgorithm: domain.CertificateKeyAlgorithmType("EC521"), wantErr: true},
		{name: "empty", keyAlgorithm: domain.CertificateKeyAlgorithmType(""), wantErr: true},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := toACMKeyAlgorithm(tc.keyAlgorithm)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, got key algorithm '%s'", got)
				}
				if !strings.Contains(err.Error(), "RSA2048, EC256 (P-256) and EC384 (P-384)") {
					t.Fatalf("unexpected error message: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("expected '%s', got '%s'", tc.want, string(got))
			}
		})
	}
}

func TestGeneratePassphrase(t *testing.T) {
	passphrase, err := generatePassphrase(exportPassphraseLength)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(passphrase) != exportPassphraseLength {
		t.Fatalf("expected length %d, got %d", exportPassphraseLength, len(passphrase))
	}
	for _, c := range passphrase {
		if c == '#' || c == '$' || c == '%' {
			t.Fatalf("passphrase contains invalid character '%c'", c)
		}
		if c > 127 {
			t.Fatalf("passphrase contains non-ascii character '%c'", c)
		}
	}

	another, err := generatePassphrase(exportPassphraseLength)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if passphrase == another {
		t.Fatal("expected different passphrases")
	}
}

func TestDecryptPrivateKeyPEMWithOpenSSLPKCS8(t *testing.T) {
	// 校验可以直接解密由 openssl 生成的 PKCS#8 加密私钥（与 AWS ACM 导出的私钥格式一致）
	privkeyPEM, err := decryptPrivateKeyPEM(testEncryptedPrivateKeyPEM, testEncryptedPrivateKeyPassphrase)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(privkeyPEM, "ENCRYPTED") {
		t.Fatal("expected private key to be decrypted")
	}

	privkey, err := xcert.ParsePrivateKeyFromPEM(privkeyPEM)
	if err != nil {
		t.Fatalf("could not parse decrypted private key: %v", err)
	}
	if _, _, err := xcertkey.GetPrivateKeyAlgorithm(privkey); err != nil {
		t.Fatalf("could not get private key algorithm: %v", err)
	}

	if _, err := decryptPrivateKeyPEM(testEncryptedPrivateKeyPEM, "wrong-passphrase"); err == nil {
		t.Fatal("expected error when decrypting with wrong passphrase")
	}

	if _, err := decryptPrivateKeyPEM("not a pem", testEncryptedPrivateKeyPassphrase); err == nil {
		t.Fatal("expected error when decoding invalid pem")
	}
}

func TestObtainCertificateWithValidatedDomain(t *testing.T) {
	acmServer := newFakeACMServer(t)
	// 域名验证已通过（例如用户已手动添加验证记录）
	acmServer.validationStatus = "SUCCESS"
	client := newTestClient(t, acmServer)

	resp, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:  []string{"example.com", "www.example.com"},
		KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
		KeySource:    "auto",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// 校验签发结果
	if resp.CAProvider != domain.CAProviderTypeAWSCertificateManager {
		t.Fatalf("expected ca provider '%s', got '%s'", domain.CAProviderTypeAWSCertificateManager, resp.CAProvider)
	}
	if resp.ACMEAccountUrl != "" {
		t.Fatalf("expected empty acme account url, got '%s'", resp.ACMEAccountUrl)
	}
	if resp.ACMECertificateUrl != "" {
		t.Fatalf("expected empty acme certificate url, got '%s'", resp.ACMECertificateUrl)
	}
	if resp.IssuerCertificate != acmServer.certificateChainPEM {
		t.Fatal("expected issuer certificate to be the certificate chain")
	}
	wantFullChain := acmServer.certificatePEM + "\n" + acmServer.certificateChainPEM
	if resp.FullChainCertificate != wantFullChain {
		t.Fatalf("expected full chain certificate '%s', got '%s'", wantFullChain, resp.FullChainCertificate)
	}
	if resp.ARIReplaced {
		t.Fatal("expected ari replaced to be false")
	}

	// 校验导出的私钥已被解密为未加密的 PEM
	privkey, err := xcert.ParsePrivateKeyFromPEM(resp.PrivateKey)
	if err != nil {
		t.Fatalf("could not parse private key: %v", err)
	}
	if _, ok := privkey.(*rsa.PrivateKey); !ok {
		t.Fatalf("expected rsa private key, got %T", privkey)
	}
	if strings.Contains(resp.PrivateKey, "ENCRYPTED") {
		t.Fatal("expected private key to be decrypted")
	}

	// 校验导出请求携带的口令
	if acmServer.exportedPassphrase == "" {
		t.Fatal("expected passphrase to be sent when exporting certificate")
	}
	if strings.ContainsAny(acmServer.exportedPassphrase, "#$%") {
		t.Fatalf("passphrase '%s' contains invalid character", acmServer.exportedPassphrase)
	}

	// 校验 RequestCertificate 请求参数
	if got := acmServer.requestInput["DomainName"]; got != "example.com" {
		t.Fatalf("expected DomainName 'example.com', got '%v'", got)
	}
	sans, _ := acmServer.requestInput["SubjectAlternativeNames"].([]any)
	if len(sans) != 1 || sans[0] != "www.example.com" {
		t.Fatalf("expected SubjectAlternativeNames ['www.example.com'], got %v", acmServer.requestInput["SubjectAlternativeNames"])
	}
	if got := acmServer.requestInput["KeyAlgorithm"]; got != "RSA_2048" {
		t.Fatalf("expected KeyAlgorithm 'RSA_2048', got '%v'", got)
	}
	if token, _ := acmServer.requestInput["IdempotencyToken"].(string); len(token) != idempotencyTokenLength {
		t.Fatalf("expected IdempotencyToken of length %d, got '%s'", idempotencyTokenLength, token)
	}
	if got := acmServer.requestInput["ValidationMethod"]; got != "DNS" {
		t.Fatalf("expected ValidationMethod 'DNS', got '%v'", got)
	}
	options, _ := acmServer.requestInput["Options"].(map[string]any)
	if options["Export"] != "ENABLED" {
		t.Fatalf("expected Options.Export 'ENABLED', got '%v'", options["Export"])
	}
	if options["ValidationMethod"] != "DNS" {
		t.Fatalf("expected Options.ValidationMethod 'DNS', got '%v'", options["ValidationMethod"])
	}

	// 校验轮询过程：先 PENDING_VALIDATION（域名已通过验证），再 ISSUED
	if acmServer.describeCount < 2 {
		t.Fatalf("expected polling until issued, got %d describe call(s)", acmServer.describeCount)
	}
	if acmServer.describeStatuses[0] != "PENDING_VALIDATION" || acmServer.describeStatuses[len(acmServer.describeStatuses)-1] != "ISSUED" {
		t.Fatalf("unexpected describe statuses: %v", acmServer.describeStatuses)
	}
}

func TestObtainCertificateWithSingleDomainAndNoIssuerChain(t *testing.T) {
	acmServer := newFakeACMServer(t)
	acmServer.validationStatus = "SUCCESS"
	acmServer.certificateChainPEM = ""
	client := newTestClient(t, acmServer)

	resp, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:  []string{"example.com"},
		KeyAlgorithm: domain.CertificateKeyAlgorithmTypeEC256,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, found := acmServer.requestInput["SubjectAlternativeNames"]; found {
		t.Fatalf("expected no SubjectAlternativeNames, got %v", acmServer.requestInput["SubjectAlternativeNames"])
	}
	if got := acmServer.requestInput["KeyAlgorithm"]; got != "EC_prime256v1" {
		t.Fatalf("expected KeyAlgorithm 'EC_prime256v1', got '%v'", got)
	}
	if resp.FullChainCertificate != acmServer.certificatePEM {
		t.Fatal("expected full chain certificate to be the leaf certificate")
	}
	if resp.IssuerCertificate != "" {
		t.Fatalf("expected empty issuer certificate, got '%s'", resp.IssuerCertificate)
	}
}

func TestObtainCertificateWithPendingValidation(t *testing.T) {
	acmServer := newFakeACMServer(t)
	client := newTestClient(t, acmServer)

	_, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:  []string{"example.com"},
		KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
	})
	if err == nil {
		t.Fatal("expected error")
	}

	errText := err.Error()
	for _, want := range []string{
		"_0123456789abcdef.example.com. CNAME _abcdef0123456789.acm-validations.aws.",
		"zone file:",
		"$ORIGIN example.com.",
		"$TTL 3600",
		"re-run",
	} {
		if !strings.Contains(errText, want) {
			t.Fatalf("expected error containing '%s', got:\n%s", want, errText)
		}
	}

	// 不做轮询等待，也不会导出证书
	if acmServer.describeCount != 1 {
		t.Fatalf("expected exactly 1 describe call, got %d", acmServer.describeCount)
	}
	if acmServer.exportCount != 0 {
		t.Fatalf("expected no export call, got %d", acmServer.exportCount)
	}
}

func TestObtainCertificateWithoutValidationOptions(t *testing.T) {
	acmServer := newFakeACMServer(t)
	acmServer.omitDomainValidationOptions = true
	acmServer.issuedAfterNthDescribe = 1 << 30 // 不会签发完成
	client := newTestClient(t, acmServer)
	client.validationInfoTimeout = 20 * time.Millisecond

	_, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:  []string{"example.com"},
		KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "no domain validation options") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestObtainCertificateWithDisableCommonName(t *testing.T) {
	acmServer := newFakeACMServer(t)
	acmServer.validationStatus = "SUCCESS"
	client := newTestClient(t, acmServer)

	// AWS ACM 无法关闭 CommonName，该选项应被忽略而不是报错
	if _, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:       []string{"*.example.com"},
		KeyAlgorithm:      domain.CertificateKeyAlgorithmTypeRSA2048,
		DisableCommonName: true,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if got := acmServer.requestInput["DomainName"]; got != "*.example.com" {
		t.Fatalf("expected DomainName '*.example.com', got '%v'", got)
	}
}

func TestObtainCertificateWithInvalidRequest(t *testing.T) {
	acmServer := newFakeACMServer(t)
	acmServer.validationStatus = "SUCCESS"
	client := newTestClient(t, acmServer)

	testcases := []struct {
		name    string
		request *ObtainCertificateRequest
	}{
		{
			name:    "nil request",
			request: nil,
		},
		{
			name: "empty domains",
			request: &ObtainCertificateRequest{
				KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
			},
		},
		{
			name: "ip address",
			request: &ObtainCertificateRequest{
				DomainOrIPs:  []string{"1.2.3.4"},
				KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
			},
		},
		{
			name: "unsupported key algorithm",
			request: &ObtainCertificateRequest{
				DomainOrIPs:  []string{"example.com"},
				KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA4096,
			},
		},
		{
			name: "key source reuse",
			request: &ObtainCertificateRequest{
				DomainOrIPs:  []string{"example.com"},
				KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
				KeySource:    "reuse",
			},
		},
		{
			name: "key source custom",
			request: &ObtainCertificateRequest{
				DomainOrIPs:  []string{"example.com"},
				KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
				KeySource:    "custom",
			},
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := client.ObtainCertificate(context.Background(), tc.request); err == nil {
				t.Fatal("expected error")
			}
		})
	}

	if acmServer.requestCount != 0 {
		t.Fatalf("expected no certificate requested, got %d", acmServer.requestCount)
	}
}

func TestObtainCertificateWithFailureStatus(t *testing.T) {
	testcases := []struct {
		name       string
		failStatus string
	}{
		{name: "failed", failStatus: "FAILED"},
		{name: "validation timed out", failStatus: "VALIDATION_TIMED_OUT"},
		{name: "revoked", failStatus: "REVOKED"},
		{name: "expired", failStatus: "EXPIRED"},
		{name: "inactive", failStatus: "INACTIVE"},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			acmServer := newFakeACMServer(t)
			acmServer.failStatus = tc.failStatus
			acmServer.validationStatus = "SUCCESS"
			client := newTestClient(t, acmServer)

			_, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
				DomainOrIPs:  []string{"example.com"},
				KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
			})
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), "certificate issuance failed") {
				t.Fatalf("unexpected error: %v", err)
			}
			if !strings.Contains(err.Error(), tc.failStatus) {
				t.Fatalf("expected error to contain status '%s', got '%v'", tc.failStatus, err)
			}
		})
	}
}

func TestObtainCertificateWithValidationFailure(t *testing.T) {
	acmServer := newFakeACMServer(t)
	acmServer.validationStatus = "FAILED"
	client := newTestClient(t, acmServer)

	_, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:  []string{"example.com"},
		KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "domain validation failed") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestObtainCertificateWithTimeout(t *testing.T) {
	acmServer := newFakeACMServer(t)
	acmServer.issuedAfterNthDescribe = 1 << 30 // 永远不会签发完成
	acmServer.validationStatus = "SUCCESS"
	client := newTestClient(t, acmServer)
	client.pollTimeout = 20 * time.Millisecond
	client.pollInterval = 5 * time.Millisecond

	_, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:  []string{"example.com"},
		KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got '%v'", err)
	}
	if !strings.Contains(err.Error(), "PENDING_VALIDATION") {
		t.Fatalf("expected error to contain last status, got '%v'", err)
	}
}

func TestNewClientWithInvalidOptions(t *testing.T) {
	testcases := []struct {
		name    string
		options *Options
		wantErr string
	}{
		{
			name:    "nil options",
			options: nil,
			wantErr: "the options is nil",
		},
		{
			name: "missing region",
			options: &Options{
				CAProviderAccessConfig: map[string]any{
					"authMethod":      "accesskey",
					"accessKeyId":     "test-access-key-id",
					"secretAccessKey": "test-secret-access-key",
				},
			},
			wantErr: "'region' is required",
		},
		{
			name: "unsupported auth method",
			options: &Options{
				CAProviderAccessConfig: map[string]any{
					"authMethod": "unsupported",
				},
				CAProviderExtendedConfig: map[string]any{
					"region": "us-east-1",
				},
			},
			wantErr: "unsupported auth method",
		},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(tc.options)
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("expected error containing '%s', got '%v'", tc.wantErr, err)
			}
		})
	}
}

func TestNewClientWithDefaultPollParameters(t *testing.T) {
	client, err := NewClient(&Options{
		CAProviderAccessConfig: map[string]any{
			"authMethod":      "accesskey",
			"accessKeyId":     "test-access-key-id",
			"secretAccessKey": "test-secret-access-key",
		},
		CAProviderExtendedConfig: map[string]any{
			"region": "us-east-1",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if client.pollInterval != defaultPollInterval || client.pollTimeout != defaultPollTimeout || client.validationInfoTimeout != defaultValidationInfoTimeout {
		t.Fatal("expected default poll parameters")
	}
}

func TestManualValidationErrorMessage(t *testing.T) {
	err := newManualValidationError([]cnameRecord{
		{Name: "_0123456789abcdef.example.com.", Value: "_abcdef0123456789.acm-validations.aws."},
		{Name: "_fedcba9876543210.www.example.com.", Value: "_0123456789abcdef.acm-validations.aws."},
	})

	wantLines := []string{
		"_0123456789abcdef.example.com. CNAME _abcdef0123456789.acm-validations.aws.",
		"_fedcba9876543210.www.example.com. CNAME _0123456789abcdef.acm-validations.aws.",
		"zone file:",
		"$ORIGIN example.com.",
		"$TTL 3600",
		"_fedcba9876543210.www.example.com. CNAME _0123456789abcdef.acm-validations.aws.",
	}
	for _, want := range wantLines {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("expected error message to contain '%s', got:\n%s", want, err.Error())
		}
	}
}

func TestGuessZoneNameAndEnsureTrailingDot(t *testing.T) {
	testcases := []struct {
		give string
		want string
	}{
		{give: "_0123456789abcdef.example.com.", want: "example.com"},
		{give: "_0123456789abcdef.sub.example.com.", want: "example.com"},
		{give: "_0123456789abcdef.example.co.uk.", want: "example.co.uk"},
	}
	for _, tc := range testcases {
		if got := guessZoneName(tc.give); got != tc.want {
			t.Fatalf("guessZoneName('%s') = '%s', want '%s'", tc.give, got, tc.want)
		}
	}

	if got := ensureTrailingDot("_x.example.com"); got != "_x.example.com." {
		t.Fatalf("ensureTrailingDot('_x.example.com') = '%s'", got)
	}
	if got := ensureTrailingDot("_x.example.com."); got != "_x.example.com." {
		t.Fatalf("ensureTrailingDot('_x.example.com.') = '%s'", got)
	}
}

func TestObtainCertificateWithPublishedValidationRecords(t *testing.T) {
	acmServer := newFakeACMServer(t)
	client := newTestClient(t, acmServer)

	// 用户已添加验证记录，只是 ACM 还没把域名标记为已验证
	lookupCalls := 0
	client.lookupCNAME = func(ctx context.Context, fqdn string) (string, error) {
		lookupCalls++
		if fqdn != "_0123456789abcdef.example.com" {
			return "", fmt.Errorf("unexpected lookup: %s", fqdn)
		}
		return "_abcdef0123456789.acm-validations.aws.", nil
	}

	resp, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:  []string{"example.com"},
		KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if lookupCalls != 1 {
		t.Fatalf("expected exactly 1 dns lookup, got %d", lookupCalls)
	}
	if resp.ACMECertificateUrl != "" {
		t.Fatalf("expected empty acme certificate url, got '%s'", resp.ACMECertificateUrl)
	}
	if acmServer.exportCount != 1 {
		t.Fatalf("expected 1 export call, got %d", acmServer.exportCount)
	}
	if acmServer.describeCount < 2 {
		t.Fatalf("expected polling until issued, got %d describe call(s)", acmServer.describeCount)
	}
}

func TestObtainCertificateWithMismatchedValidationRecord(t *testing.T) {
	testcases := []struct {
		name   string
		target string
	}{
		{name: "different target", target: "_somethingelse.acm-validations.aws."},
		{name: "empty target", target: ""},
	}

	for _, tc := range testcases {
		t.Run(tc.name, func(t *testing.T) {
			acmServer := newFakeACMServer(t)
			client := newTestClient(t, acmServer)
			client.lookupCNAME = func(ctx context.Context, fqdn string) (string, error) {
				return tc.target, nil
			}

			_, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
				DomainOrIPs:  []string{"example.com"},
				KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
			})
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(err.Error(), "_0123456789abcdef.example.com. CNAME _abcdef0123456789.acm-validations.aws.") {
				t.Fatalf("expected error to contain the pending cname record, got:\n%s", err.Error())
			}
			if acmServer.exportCount != 0 {
				t.Fatalf("expected no export call, got %d", acmServer.exportCount)
			}
		})
	}
}

func TestObtainCertificateWithPublishedValidationRecordsTimeout(t *testing.T) {
	acmServer := newFakeACMServer(t)
	acmServer.issuedAfterNthDescribe = 1 << 30 // 永远不会签发完成
	client := newTestClient(t, acmServer)
	client.lookupCNAME = func(ctx context.Context, fqdn string) (string, error) {
		return "_abcdef0123456789.acm-validations.aws.", nil
	}
	client.pollTimeout = 20 * time.Millisecond
	client.pollInterval = 5 * time.Millisecond

	_, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:  []string{"example.com"},
		KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
	})
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timeout error, got '%v'", err)
	}
}

func TestNewIdempotencyToken(t *testing.T) {
	token := newIdempotencyToken([]string{"example.com", "www.example.com"}, types.KeyAlgorithmRsa2048)

	if len(token) != idempotencyTokenLength {
		t.Fatalf("expected token length %d, got %d", idempotencyTokenLength, len(token))
	}
	for _, c := range token {
		if !strings.ContainsRune("0123456789abcdef", c) {
			t.Fatalf("expected token to only contain \\w characters, got '%c'", c)
		}
	}

	// 相同输入必须得到相同令牌（幂等）
	again := newIdempotencyToken([]string{"Example.com.", "www.example.com"}, types.KeyAlgorithmRsa2048)
	if token != again {
		t.Fatalf("expected token to be stable, got '%s' and '%s'", token, again)
	}

	// 域名顺序、域名集合或密钥算法变化时应得到不同令牌
	for _, other := range []string{
		newIdempotencyToken([]string{"www.example.com", "example.com"}, types.KeyAlgorithmRsa2048),
		newIdempotencyToken([]string{"example.com"}, types.KeyAlgorithmRsa2048),
		newIdempotencyToken([]string{"example.com", "www.example.com"}, types.KeyAlgorithmEcPrime256v1),
		newIdempotencyToken([]string{"example.com", "www.example.com", "a.example.com"}, types.KeyAlgorithmRsa2048),
	} {
		if token == other {
			t.Fatalf("expected different token, got '%s'", other)
		}
	}
}

func TestObtainCertificateWithDelayedValidationOptions(t *testing.T) {
	acmServer := newFakeACMServer(t)
	acmServer.issuedAfterNthDescribe = 3
	acmServer.omitValidationOptionsBeforeDescribe = 1
	acmServer.validationStatus = "SUCCESS"
	client := newTestClient(t, acmServer)

	resp, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{
		DomainOrIPs:  []string{"example.com"},
		KeyAlgorithm: domain.CertificateKeyAlgorithmTypeRSA2048,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp == nil {
		t.Fatal("expected response")
	}
	if acmServer.describeCount < 3 {
		t.Fatalf("expected polling to continue after empty validation options, got %d describe call(s)", acmServer.describeCount)
	}
}
