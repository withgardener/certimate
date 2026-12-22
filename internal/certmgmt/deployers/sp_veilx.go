package deployers

import (
	"fmt"

	"github.com/certimate-go/certimate/internal/domain"
	"github.com/certimate-go/certimate/pkg/core"
	dplyimpl "github.com/certimate-go/certimate/pkg/core/deployer/providers/veilx"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	Registries.MustRegister(domain.DeploymentProviderTypeVeilX, func(options *ProviderFactoryOptions) (core.Deployer, error) {
		credentials := domain.AccessConfigForVeilX{}
		if err := xmaps.Populate(options.ProviderAccessConfig, &credentials); err != nil {
			return nil, fmt.Errorf("failed to populate provider access config: %w", err)
		}

		provider, err := dplyimpl.NewDeployer(&dplyimpl.DeployerConfig{
			BaseUrl:                  xmaps.GetString(options.ProviderExtendedConfig, "baseUrl"),
			Username:                 credentials.Username,
			Password:                 credentials.Password,
			SiteId:                   xmaps.GetInt64(options.ProviderExtendedConfig, "siteId"),
			DomainNames:              xmaps.GetString(options.ProviderExtendedConfig, "domainNames"),
			CertificateName:          xmaps.GetString(options.ProviderExtendedConfig, "certificateName"),
			DeleteOldCertificate:     xmaps.GetBool(options.ProviderExtendedConfig, "deleteOldCertificate"),
			Timeout:                  xmaps.GetInt(options.ProviderExtendedConfig, "timeout"),
			AllowInsecureConnections: xmaps.GetBool(options.ProviderExtendedConfig, "allowInsecureConnections"),
		})
		return provider, err
	})
}
