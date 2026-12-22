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

		// 站点 ID 支持单个数字（JSON number，兼容旧配置）或以分隔符分隔的多个数字字符串，
		// 故这里取原始值交由 provider 解析，不用 xmaps.GetInt64（字符串形式会拿不到）。
		siteIds, err := dplyimpl.ParseSiteIds(options.ProviderExtendedConfig["siteId"])
		if err != nil {
			return nil, fmt.Errorf("failed to parse site id: %w", err)
		}

		provider, err := dplyimpl.NewDeployer(&dplyimpl.DeployerConfig{
			BaseUrl:                  xmaps.GetString(options.ProviderExtendedConfig, "baseUrl"),
			Username:                 credentials.Username,
			Password:                 credentials.Password,
			SiteIds:                  siteIds,
			DomainNames:              xmaps.GetString(options.ProviderExtendedConfig, "domainNames"),
			CertificateName:          xmaps.GetString(options.ProviderExtendedConfig, "certificateName"),
			DeleteOldCertificate:     xmaps.GetBool(options.ProviderExtendedConfig, "deleteOldCertificate"),
			Timeout:                  xmaps.GetInt(options.ProviderExtendedConfig, "timeout"),
			AllowInsecureConnections: xmaps.GetBool(options.ProviderExtendedConfig, "allowInsecureConnections"),
		})
		return provider, err
	})
}
