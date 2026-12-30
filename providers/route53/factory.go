package route53

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/config"
	sdk "github.com/aws/aws-sdk-go-v2/service/route53"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// Factory constructs a client using the AWS SDK's default credential chain.
// ZONE and ZONE_ID select the hosted zone explicitly without enumeration.
func Factory() provider.Factory {
	return func(cfg provider.FactoryConfig) (provider.Provider, error) {
		p, err := configuredProvider(cfg.Name, cfg.ProviderConfig["ZONE_ID"], cfg.ProviderConfig["ZONE"], cfg.InstanceID, cfg.OwnershipStorage)
		if err != nil {
			return nil, err
		}

		if cfg.HTTP.TLS != nil || cfg.HTTP.TLSSkipVerify {
			return nil, errors.New("route53 uses AWS SDK TLS settings and does not support provider TLS overrides")
		}

		// The commercial Route 53 control plane signs global requests with
		// us-east-1. An explicit SDK region still selects its AWS partition.
		// Every request gets an overall deadline, as the other HTTP providers
		// do: without one, an endpoint that accepts the connection and never
		// answers blocks a zone walk or change submission indefinitely while
		// the reconciler holds the ownership lock.
		options := []func(*config.LoadOptions) error{
			config.WithDefaultRegion("us-east-1"),
			config.WithHTTPClient(awshttp.NewBuildableClient().WithTimeout(requestTimeout(cfg.HTTP.Timeout))),
		}
		if cfg.Offline {
			// AWS_DEFAULTS_MODE=auto asks the EC2 metadata service where it runs.
			options = append(options, config.WithDefaultsMode(aws.DefaultsModeStandard))
		}
		awsConfig, err := config.LoadDefaultConfig(context.Background(), options...)
		if err != nil {
			return nil, errors.New("route53 could not load AWS SDK configuration")
		}
		p.client = sdk.NewFromConfig(awsConfig)
		return p, nil
	}
}

// requestTimeout returns the configured HTTP timeout, or httputil's default
// when none is set.
func requestTimeout(configured time.Duration) time.Duration {
	if configured > 0 {
		return configured
	}
	return httputil.DefaultTimeout
}
