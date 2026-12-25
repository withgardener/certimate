package certacme

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/challenge"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/challenge/dnspersist01"
	"github.com/go-acme/lego/v5/challenge/http01"

	"github.com/certimate-go/certimate/internal/certacme/certifiers"
	"github.com/certimate-go/certimate/internal/domain"
)

const (
	CHALLENGE_TYPE_DNS01        = "dns-01"
	CHALLENGE_TYPE_HTTP01       = "http-01"
	CHALLENGE_TYPE_DNSPERSIST01 = "dns-persist-01"
)

// Environment variables used by lego's internal dns-persist-01 manual provider.
// Names must match lego v5.3.1 internal/dnspersist/manual.go.
// lego reads them when the provider is created inside SetDNSPersist01,
// so they must be set before calling it.
const (
	ENV_DNSPERSIST_MANUAL_MODE                = "DNSPERSIST_MANUAL_MODE"
	ENV_DNSPERSIST_MANUAL_WAIT                = "DNSPERSIST_MANUAL_WAIT"
	ENV_DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT = "DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT"

	// wait mode: lego does not read stdin, it only waits and polls for the TXT record.
	DNSPERSIST_MANUAL_MODE_WAIT = "wait"
)

// acmeChallengeManager abstracts lego's challenge solver manager
// (*resolver.SolverManager implements it), so it can be tested without a real ACME client.
type acmeChallengeManager interface {
	SetDNS01Provider(p challenge.Provider, opts ...dns01.ChallengeOption) error
	SetHTTP01Provider(p challenge.Provider, opts ...http01.ChallengeOption) error
	SetDNSPersist01(opts ...dnspersist01.ChallengeOption) error
}

// configureChallenge configures lego challenge solvers according to the requested challenge type.
func configureChallenge(mgr acmeChallengeManager, request *ObtainCertificateRequest) error {
	switch strings.ToLower(request.ChallengeType) {
	case CHALLENGE_TYPE_DNS01:
		{
			providerFactory, err := certifiers.ACMEDns01Registries.Get(domain.ACMEDns01ProviderType(request.Provider))
			if err != nil {
				return err
			}

			provider, err := providerFactory(&certifiers.ProviderFactoryOptions{
				ProviderAccessConfig:   request.ProviderAccessConfig,
				ProviderExtendedConfig: request.ProviderExtendedConfig,
				DnsPropagationTimeout:  request.DnsPropagationTimeout,
				DnsTTL:                 request.DnsTTL,
			})
			if err != nil {
				return fmt.Errorf("failed to initialize dns-01 provider '%s': %w", request.Provider, err)
			}

			opts := &dns01.Options{}
			opts.RecursiveNameservers = request.Nameservers
			dns01.SetDefaultClient(dns01.NewClient(opts))

			return mgr.SetDNS01Provider(provider,
				dns01.CondOptions(
					request.DnsPropagationWait > 0,
					dns01.PropagationWait(time.Duration(request.DnsPropagationWait)*time.Second, true),
				),
				dns01.CondOptions(
					len(request.Nameservers) > 0 || request.DnsPropagationWait > 0,
					dns01.DisableAuthoritativeNssPropagationRequirement(),
				),
			)
		}

	case CHALLENGE_TYPE_HTTP01:
		{
			providerFactory, err := certifiers.ACMEHttp01Registries.Get(domain.ACMEHttp01ProviderType(request.Provider))
			if err != nil {
				return err
			}

			provider, err := providerFactory(&certifiers.ProviderFactoryOptions{
				ProviderAccessConfig:   request.ProviderAccessConfig,
				ProviderExtendedConfig: request.ProviderExtendedConfig,
			})
			if err != nil {
				return fmt.Errorf("failed to initialize http-01 provider '%s': %w", request.Provider, err)
			}

			return mgr.SetHTTP01Provider(provider,
				http01.SetDelay(time.Duration(request.HttpDelayWait)*time.Second),
			)
		}

	case CHALLENGE_TYPE_DNSPERSIST01:
		{
			// dns-persist-01 records are persistent, so no DNS API provider is required;
			// lego uses its built-in manual (non-interactive) provider instead.
			// request.Provider / ProviderAccessConfig / ProviderExtendedConfig are not used in this mode.
			return configureDNSPersist01Challenge(mgr, request)
		}

	default:
		return fmt.Errorf("unsupported challenge type: '%s'", request.ChallengeType)
	}
}

// configureDNSPersist01Challenge configures the dns-persist-01 challenge solver.
func configureDNSPersist01Challenge(mgr acmeChallengeManager, request *ObtainCertificateRequest) error {
	// Environment variables must be set before SetDNSPersist01, because lego creates
	// its provider (and reads them) inside that call.
	for k, v := range buildDNSPersist01Envs(request) {
		if err := os.Setenv(k, v); err != nil {
			return fmt.Errorf("failed to set environment variable '%s': %w", k, err)
		}
	}

	opts := &dnspersist01.Options{}
	opts.RecursiveNameservers = request.Nameservers
	dnspersist01.SetDefaultClient(dnspersist01.NewClient(opts))

	return mgr.SetDNSPersist01(newDNSPersist01ChallengeOptions(request)...)
}

// buildDNSPersist01Envs builds the manual provider environment variables for dns-persist-01.
// Certimate runs without an interactive terminal, so the mode is always "wait"
// (lego defaults to "stdin", which would try to read standard input).
func buildDNSPersist01Envs(request *ObtainCertificateRequest) map[string]string {
	envs := map[string]string{
		ENV_DNSPERSIST_MANUAL_MODE: DNSPERSIST_MANUAL_MODE_WAIT,
	}

	if request.DnsPersistWait > 0 {
		envs[ENV_DNSPERSIST_MANUAL_WAIT] = strconv.Itoa(request.DnsPersistWait)
	}

	if request.DnsPropagationTimeout > 0 {
		envs[ENV_DNSPERSIST_MANUAL_PROPAGATION_TIMEOUT] = strconv.Itoa(request.DnsPropagationTimeout)
	}

	return envs
}

// newDNSPersist01ChallengeOptions builds the dns-persist-01 challenge options.
func newDNSPersist01ChallengeOptions(request *ObtainCertificateRequest) []dnspersist01.ChallengeOption {
	opts := []dnspersist01.ChallengeOption{
		dnspersist01.WithIssuerDomainName(request.DnsPersistIssuerDomainName),
	}

	if request.DnsPersistUntil > 0 {
		opts = append(opts, dnspersist01.WithPersistUntil(time.Unix(int64(request.DnsPersistUntil), 0)))
	}

	opts = append(opts,
		dnspersist01.CondOptions(
			request.DnsPropagationWait > 0,
			dnspersist01.PropagationWait(time.Duration(request.DnsPropagationWait)*time.Second, true),
		),
		dnspersist01.CondOptions(
			len(request.Nameservers) > 0 || request.DnsPropagationWait > 0,
			dnspersist01.DisableAuthoritativeNssPropagationRequirement(),
		),
	)

	return opts
}
