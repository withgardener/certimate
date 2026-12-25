package certacme

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/challenge/dnspersist01"
	"github.com/go-acme/lego/v5/challenge/http01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type fakeChallengeManager struct {
	dnsCalls     int
	httpCalls    int
	persistCalls int
	dnsOptions   []dns01.ChallengeOption
	httpOptions  []http01.ChallengeOption
	persistOpts  []dnspersist01.ChallengeOption
	err          error
}

func (f *fakeChallengeManager) SetDNS01Provider(_ challenge.Provider, opts ...dns01.ChallengeOption) error {
	f.dnsCalls++
	f.dnsOptions = opts
	return f.err
}

func (f *fakeChallengeManager) SetHTTP01Provider(_ challenge.Provider, opts ...http01.ChallengeOption) error {
	f.httpCalls++
	f.httpOptions = opts
	return f.err
}

func (f *fakeChallengeManager) SetDNSPersist01(opts ...dnspersist01.ChallengeOption) error {
	f.persistCalls++
	f.persistOpts = opts
	return f.err
}

func unsetDNSPersistEnvs(t *testing.T) {
	t.Helper()

	for _, k := range []string{ENV_DNSPERSIST_MANUAL_MODE, ENV_DNSPERSIST_MANUAL_WAIT, ENV_DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT} {
		if err := os.Unsetenv(k); err != nil {
			t.Fatalf("failed to unset env '%s': %v", k, err)
		}
	}
}

func TestChallengeTypeConstants(t *testing.T) {
	assert.Equal(t, "dns-01", CHALLENGE_TYPE_DNS01)
	assert.Equal(t, "http-01", CHALLENGE_TYPE_HTTP01)
	assert.Equal(t, "dns-persist-01", CHALLENGE_TYPE_DNSPERSIST01)
}

func TestConfigureChallengeUnsupportedType(t *testing.T) {
	mgr := &fakeChallengeManager{}

	err := configureChallenge(mgr, &ObtainCertificateRequest{ChallengeType: "acme-unknown"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported challenge type: 'acme-unknown'")
	assert.Zero(t, mgr.dnsCalls)
	assert.Zero(t, mgr.httpCalls)
	assert.Zero(t, mgr.persistCalls)
}

func TestConfigureChallengeDNSPersist01(t *testing.T) {
	origClient := dnspersist01.DefaultClient()
	t.Cleanup(func() { dnspersist01.SetDefaultClient(origClient) })
	t.Cleanup(func() { unsetDNSPersistEnvs(t) })

	mgr := &fakeChallengeManager{}
	req := &ObtainCertificateRequest{
		ChallengeType:              "dns-persist-01",
		DnsPersistIssuerDomainName: "pki.goog",
		DnsPersistUntil:            4102444800,
		DnsPersistWait:             15,
		DnsPropagationWait:         10,
		DnsPropagationTimeout:      30,
		Nameservers:                []string{"1.1.1.1"},
		// 以下字段在 dns-persist-01 模式下不使用，且允许为空
		Provider:               "",
		ProviderAccessConfig:   map[string]any{"foo": "bar"},
		ProviderExtendedConfig: map[string]any{"baz": 1},
		DnsTTL:                 600,
	}

	require.NoError(t, configureChallenge(mgr, req))

	assert.Equal(t, 1, mgr.persistCalls)
	assert.Zero(t, mgr.dnsCalls)
	assert.Zero(t, mgr.httpCalls)
	// WithIssuerDomainName + WithPersistUntil + CondOptions(PropagationWait) + CondOptions(DisableAuthoritativeNss)
	assert.Len(t, mgr.persistOpts, 4)

	// 选项本身应能被 lego 接受（无错误选项）
	_, err := dnspersist01.NewChallenge(nil, nil, nil, mgr.persistOpts...)
	require.NoError(t, err)

	// 环境变量在 SetDNSPersist01 之前设置，且模式固定为非交互的 wait
	assert.Equal(t, "wait", os.Getenv(ENV_DNSPERSIST_MANUAL_MODE))
	assert.Equal(t, "15", os.Getenv(ENV_DNSPERSIST_MANUAL_WAIT))
	assert.Equal(t, "30", os.Getenv(ENV_DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT))

	// 默认 DNS 客户端已替换（使用 request.Nameservers）
	assert.NotSame(t, origClient, dnspersist01.DefaultClient())
}

func TestConfigureChallengeDNSPersist01CaseInsensitive(t *testing.T) {
	origClient := dnspersist01.DefaultClient()
	t.Cleanup(func() { dnspersist01.SetDefaultClient(origClient) })
	t.Cleanup(func() { unsetDNSPersistEnvs(t) })

	mgr := &fakeChallengeManager{}
	require.NoError(t, configureChallenge(mgr, &ObtainCertificateRequest{ChallengeType: "DNS-Persist-01"}))
	assert.Equal(t, 1, mgr.persistCalls)
}

func TestConfigureChallengeDNSPersist01Defaults(t *testing.T) {
	origClient := dnspersist01.DefaultClient()
	t.Cleanup(func() { dnspersist01.SetDefaultClient(origClient) })
	t.Cleanup(func() { unsetDNSPersistEnvs(t) })

	mgr := &fakeChallengeManager{}
	req := &ObtainCertificateRequest{ChallengeType: "dns-persist-01"}

	require.NoError(t, configureChallenge(mgr, req))

	assert.Equal(t, 1, mgr.persistCalls)
	// WithIssuerDomainName(空值无操作) + 两个条件选项
	assert.Len(t, mgr.persistOpts, 3)

	assert.Equal(t, "wait", os.Getenv(ENV_DNSPERSIST_MANUAL_MODE))
	assert.Empty(t, os.Getenv(ENV_DNSPERSIST_MANUAL_WAIT))
	assert.Empty(t, os.Getenv(ENV_DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT))
}

func TestConfigureChallengeDNSPersist01SetterError(t *testing.T) {
	origClient := dnspersist01.DefaultClient()
	t.Cleanup(func() { dnspersist01.SetDefaultClient(origClient) })
	t.Cleanup(func() { unsetDNSPersistEnvs(t) })

	wantErr := errors.New("solver manager error")
	mgr := &fakeChallengeManager{err: wantErr}

	err := configureChallenge(mgr, &ObtainCertificateRequest{ChallengeType: "dns-persist-01"})

	require.ErrorIs(t, err, wantErr)
}

func TestBuildDNSPersist01Envs(t *testing.T) {
	assert.Equal(t,
		map[string]string{ENV_DNSPERSIST_MANUAL_MODE: "wait"},
		buildDNSPersist01Envs(&ObtainCertificateRequest{}),
	)

	assert.Equal(t,
		map[string]string{
			ENV_DNSPERSIST_MANUAL_MODE:                "wait",
			ENV_DNSPERSIST_MANUAL_WAIT:                "120",
			ENV_DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT: "45",
		},
		buildDNSPersist01Envs(&ObtainCertificateRequest{DnsPersistWait: 120, DnsPropagationTimeout: 45}),
	)

	assert.Equal(t,
		map[string]string{
			ENV_DNSPERSIST_MANUAL_MODE:                "wait",
			ENV_DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT: "1",
		},
		buildDNSPersist01Envs(&ObtainCertificateRequest{DnsPropagationTimeout: 1}),
	)
}

func TestConfigureChallengeDNS01UnregisteredProvider(t *testing.T) {
	mgr := &fakeChallengeManager{}

	err := configureChallenge(mgr, &ObtainCertificateRequest{ChallengeType: "dns-01", Provider: "not-exists"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "not registered")
	assert.Zero(t, mgr.dnsCalls)
}

func TestConfigureChallengeHTTP01UnregisteredProvider(t *testing.T) {
	mgr := &fakeChallengeManager{}

	err := configureChallenge(mgr, &ObtainCertificateRequest{ChallengeType: "http-01", Provider: "not-exists"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "not registered")
	assert.Zero(t, mgr.httpCalls)
}

func TestObtainCertificateNilRequest(t *testing.T) {
	_, err := (&ACMEClient{}).ObtainCertificate(context.Background(), nil)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "the request is nil")
}

func TestObtainCertificateUnsupportedChallengeType(t *testing.T) {
	// 未知质询方式应在触碰 ACME 客户端之前报错（返回的错误信息与既有行为一致）
	client := &ACMEClient{client: &lego.Client{}}

	_, err := client.ObtainCertificate(context.Background(), &ObtainCertificateRequest{ChallengeType: "unknown-01"})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported challenge type: 'unknown-01'")
}
