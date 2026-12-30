package config

import (
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/providers/route53"
)

// validateRoute53 checks the selected instance and its effective global settings
// without loading AWS credentials or constructing a client.
func validateRoute53(inst *ProviderInstanceConfig, global *GlobalConfig) []*ConfigError {
	var errs []*ConfigError
	prefix := envPrefix(inst.Name)
	if err := route53.ValidateHostedZoneID(inst.ProviderConfig["ZONE_ID"]); err != nil {
		errs = append(errs, configErrHelp(prefix+"ZONE_ID", err.Error(), "Set the Route 53 hosted zone ID, for example Z123 or /hostedzone/Z123"))
	}
	if err := route53.ValidateZoneName(inst.ProviderConfig["ZONE"]); err != nil {
		errs = append(errs, configErrHelp(prefix+"ZONE", err.Error(), "Set the hosted zone apex, for example example.com."))
	}
	if strings.TrimSpace(inst.Name) != inst.Name {
		errs = append(errs, configErr("providers[].name", "Route 53 requires a provider name without surrounding whitespace"))
	}
	if inst.Mode != "" && inst.Mode != provider.ModeManaged {
		errs = append(errs, configErrHelp(prefix+"MODE", "unsupported for Route 53", "Set managed mode to require exact ownership claims"))
	}
	if !global.OwnershipTracking {
		errs = append(errs, configErr(settings.OwnershipTracking.Name, "Route 53 requires ownership tracking"))
	}
	if global.OwnershipStorage != "legacy" {
		errs = append(errs, configErr("DNSWEAVER_OWNERSHIP_STORAGE", "Route 53 requires legacy ownership storage"))
	}
	if global.InstanceID == "" || validateInstanceID(global.InstanceID) != nil {
		errs = append(errs, configErrHelp("DNSWEAVER_INSTANCE_ID", "Route 53 requires a valid, stable instance ID", "Set instance_id in YAML or DNSWEAVER_INSTANCE_ID in the environment"))
	}

	adopt := global.AdoptExisting
	if inst.AdoptExisting != nil {
		adopt = *inst.AdoptExisting
	}
	if adopt {
		errs = append(errs, configErrHelp(prefix+"ADOPT_EXISTING", "unsupported for Route 53", "Set this provider's adopt_existing to false to override global adoption"))
	}
	if inst.AdoptExistingAllowOverrides {
		errs = append(errs, configErr(prefix+"ADOPT_EXISTING_ALLOW_OVERRIDES", "Route 53 does not allow workloads to enable adoption"))
	}

	const tlsError = "Route 53 uses AWS SDK TLS settings and does not support provider TLS overrides"
	for _, key := range []string{"TLS_CA_FILE", "TLS_CERT_FILE", "TLS_KEY_FILE", "TLS_SERVER_NAME"} {
		if inst.ProviderConfig[key] != "" {
			errs = append(errs, configErr(prefix+key, tlsError))
		}
	}
	if version, err := httputil.ParseTLSMinVersion(inst.ProviderConfig["TLS_MIN_VERSION"]); err != nil || version != 0 {
		errs = append(errs, configErr(prefix+"TLS_MIN_VERSION", tlsError))
	}
	// The loader already validates the boolean and folds the legacy alias into
	// TLS_SKIP_VERIFY. A false value leaves the SDK's TLS defaults in effect.
	skipVerifyVar := settings.TLSSkipVerify.EnvName(prefix)
	if skip, err := settings.TLSSkipVerify.ReadStrict(skipVerifyVar, inst.ProviderConfig[settings.TLSSkipVerify.Name], false); err == nil && skip {
		errs = append(errs, configErr(skipVerifyVar, tlsError))
	}
	return errs
}
