package certawsacm

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	aws "github.com/aws/aws-sdk-go-v2/aws"
	awscfg "github.com/aws/aws-sdk-go-v2/config"
	awscred "github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/service/acm"

	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

const (
	AUTH_METHOD_ACCESSKEY = "accesskey"
	AUTH_METHOD_IMDS      = "imds"
)

// 云服务（AWS Certificate Manager）客户端所需的最小接口集，便于在单元测试中替换。
type acmAPI interface {
	RequestCertificate(ctx context.Context, params *acm.RequestCertificateInput, optFns ...func(*acm.Options)) (*acm.RequestCertificateOutput, error)
	DescribeCertificate(ctx context.Context, params *acm.DescribeCertificateInput, optFns ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error)
	ExportCertificate(ctx context.Context, params *acm.ExportCertificateInput, optFns ...func(*acm.Options)) (*acm.ExportCertificateOutput, error)
}

type Options struct {
	Logger *slog.Logger

	// CA 提供商（AWS Certificate Manager）相关配置。
	// CAProviderAccessConfig 对应授权记录中的配置（[domain.AccessConfigForAWS]）。
	CAProviderAccessConfig map[string]any
	// CAProviderExtendedConfig 对应节点配置中的额外配置，其中必须包含 region。
	CAProviderExtendedConfig map[string]any

	// 以下字段仅用于单元测试，生产代码中保持为空。
	// endpointOfAWS 覆盖 AWS SDK 的服务端点（等同于 BaseEndpoint）。
	endpointOfAWS string
}

type Client struct {
	logger    *slog.Logger
	sdkClient acmAPI

	// 查询公共 DNS 中验证记录的函数，默认使用系统解析器，可在单元测试中替换。
	lookupCNAME cnameLookupFunc

	// 证书签发状态轮询参数。
	pollInterval time.Duration
	pollTimeout  time.Duration

	// 等待 ACM 填充域名验证信息（DomainValidationOptions）的最长时间。
	validationInfoTimeout time.Duration
}

func NewClient(options *Options) (*Client, error) {
	if options == nil {
		return nil, fmt.Errorf("the options is nil")
	}

	logger := options.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	accessCfg := domain.AccessConfigForAWS{}
	if err := xmaps.Populate(options.CAProviderAccessConfig, &accessCfg); err != nil {
		return nil, fmt.Errorf("failed to populate access config of aws: %w", err)
	}

	region, _ := options.CAProviderExtendedConfig["region"].(string)
	region = strings.TrimSpace(region)
	if region == "" {
		return nil, fmt.Errorf("could not create aws client: the 'region' is required")
	}

	sdkClient, err := createSDKClient(accessCfg.AuthMethod, accessCfg.AccessKeyId, accessCfg.SecretAccessKey, region, options.endpointOfAWS)
	if err != nil {
		return nil, fmt.Errorf("could not create aws client: %w", err)
	}

	return &Client{
		logger:                logger,
		sdkClient:             sdkClient,
		lookupCNAME:           lookupCNAMEByDefault,
		pollInterval:          defaultPollInterval,
		pollTimeout:           defaultPollTimeout,
		validationInfoTimeout: defaultValidationInfoTimeout,
	}, nil
}

func (c *Client) SetPollInterval(interval time.Duration) {
	if interval > 0 {
		c.pollInterval = interval
	}
}

func createSDKClient(authMethod, accessKeyId, secretAccessKey, region, endpoint string) (acmAPI, error) {
	opts := []func(options *awscfg.LoadOptions) error{
		awscfg.WithRegion(region),
	}

	staticCredsProvider := awscred.NewStaticCredentialsProvider(accessKeyId, secretAccessKey, "")
	imdsCredsProvider := aws.NewCredentialsCache(ec2rolecreds.New())
	switch authMethod {
	case "":
		if accessKeyId != "" && secretAccessKey != "" {
			opts = append(opts, awscfg.WithCredentialsProvider(staticCredsProvider))
		}
	case AUTH_METHOD_ACCESSKEY:
		opts = append(opts, awscfg.WithCredentialsProvider(staticCredsProvider))
	case AUTH_METHOD_IMDS:
		opts = append(opts, awscfg.WithCredentialsProvider(imdsCredsProvider))
	default:
		return nil, fmt.Errorf("unsupported auth method '%s'", authMethod)
	}

	cfg, err := awscfg.LoadDefaultConfig(context.Background(), opts...)
	if err != nil {
		return nil, err
	}

	client := acm.NewFromConfig(cfg, func(o *acm.Options) {
		if endpoint != "" {
			// 仅用于单元测试时指向假的服务端点
			o.BaseEndpoint = aws.String(endpoint)
		}
	})
	return client, nil
}
