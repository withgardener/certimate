package domain_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/certimate-go/certimate/internal/domain"
)

func TestWorkflowNodeConfigAsBizApplyDNSPersist01(t *testing.T) {
	cfg := domain.WorkflowNodeConfig{
		"identifier":                 "domain",
		"domains":                    "example.com;*.example.com",
		"contactEmail":               "user@example.com",
		"challengeType":              "dns-persist-01",
		"provider":                   "",
		"providerAccessId":           "",
		"nameservers":                "1.1.1.1;8.8.8.8",
		"dnsPropagationWait":         float64(5),
		"dnsPropagationTimeout":      30,
		"dnsTTL":                     600,
		"httpDelayWait":              3,
		"dnsPersistIssuerDomainName": "pki.goog",
		"dnsPersistUntil":            float64(4102444800),
		"dnsPersistWait":             15,
		"caProvider":                 "googletrustservices",
		"keyAlgorithm":               "EC384",
	}

	got := cfg.AsBizApply()

	assert.Equal(t, "dns-persist-01", got.ChallengeType)
	assert.Equal(t, "pki.goog", got.DnsPersistIssuerDomainName)
	assert.Equal(t, 4102444800, got.DnsPersistUntil)
	assert.Equal(t, 15, got.DnsPersistWait)
	// Existing fields must be parsed as before.
	assert.Equal(t, []string{"example.com", "*.example.com"}, got.Domains)
	assert.Equal(t, []string{"1.1.1.1", "8.8.8.8"}, got.Nameservers)
	assert.Equal(t, 5, got.DnsPropagationWait)
	assert.Equal(t, 30, got.DnsPropagationTimeout)
	assert.Equal(t, 600, got.DnsTTL)
	assert.Equal(t, 3, got.HttpDelayWait)
	assert.Equal(t, "googletrustservices", got.CAProvider)
	assert.Equal(t, "EC384", got.KeyAlgorithm)
}

func TestWorkflowNodeConfigAsBizApplyWithoutDNSPersistFields(t *testing.T) {
	// Legacy node configs have no new fields: they stay zero, dns-01 / http-01 parsing is unchanged.
	dnsCfg := domain.WorkflowNodeConfig{
		"domains":          "example.com",
		"challengeType":    "dns-01",
		"provider":         "aliyun",
		"providerAccessId": "access-1",
		"providerConfig":   map[string]any{"accessKeyId": "ki"},
	}

	gotDNS := dnsCfg.AsBizApply()

	assert.Equal(t, "dns-01", gotDNS.ChallengeType)
	assert.Equal(t, "aliyun", gotDNS.Provider)
	assert.Equal(t, "access-1", gotDNS.ProviderAccessId)
	assert.Equal(t, map[string]any{"accessKeyId": "ki"}, gotDNS.ProviderConfig)
	assert.Empty(t, gotDNS.DnsPersistIssuerDomainName)
	assert.Zero(t, gotDNS.DnsPersistUntil)
	assert.Zero(t, gotDNS.DnsPersistWait)

	httpCfg := domain.WorkflowNodeConfig{
		"domains":       "example.com",
		"challengeType": "http-01",
		"provider":      "local",
		"httpDelayWait": 7,
	}

	gotHTTP := httpCfg.AsBizApply()

	assert.Equal(t, "http-01", gotHTTP.ChallengeType)
	assert.Equal(t, "local", gotHTTP.Provider)
	assert.Equal(t, 7, gotHTTP.HttpDelayWait)
}

func TestWorkflowNodeConfigAsBizApplyAWSCertificateManager(t *testing.T) {
	// AWS ACM mode: caProvider and caProviderConfig pass through unchanged,
	// ACME challenge fields (including the new dns-persist-01 ones) stay empty.
	cfg := domain.WorkflowNodeConfig{
		"identifier":         "domain",
		"domains":            "example.com",
		"contactEmail":       "user@example.com",
		"caProvider":         "aws-acm",
		"caProviderAccessId": "access-aws",
		"caProviderConfig":   map[string]any{"region": "us-east-1"},
		"keySource":          "auto",
		"keyAlgorithm":       "RSA2048",
	}

	got := cfg.AsBizApply()

	assert.Equal(t, "aws-acm", got.CAProvider)
	assert.Equal(t, "access-aws", got.CAProviderAccessId)
	assert.Equal(t, map[string]any{"region": "us-east-1"}, got.CAProviderConfig)
	assert.Empty(t, got.ChallengeType)
	assert.Empty(t, got.Provider)
	assert.Empty(t, got.ProviderAccessId)
	assert.Empty(t, got.DnsPersistIssuerDomainName)
	assert.Zero(t, got.DnsPersistUntil)
	assert.Zero(t, got.DnsPersistWait)
}
