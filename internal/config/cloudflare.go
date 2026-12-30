package config

import (
	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/providers/cloudflare"
)

// validateCloudflare checks what keeping ownership in record comments needs from
// the global settings. A comment names its owner, so there must be a name.
func validateCloudflare(inst *ProviderInstanceConfig, global *GlobalConfig) []*ConfigError {
	field := envPrefix(inst.Name) + "OWNERSHIP_MARKER"
	marker, err := cloudflare.ParseOwnershipMarker(inst.ProviderConfig["OWNERSHIP_MARKER"])
	if err != nil {
		return []*ConfigError{configErr(field, err.Error())}
	}
	if marker != cloudflare.OwnershipMarkerComment {
		return nil
	}
	var errs []*ConfigError
	if global.InstanceID == "" {
		errs = append(errs, configErrHelp("DNSWEAVER_INSTANCE_ID", field+"=comment requires a stable instance ID", "Set instance_id in YAML or DNSWEAVER_INSTANCE_ID in the environment"))
	}
	if !global.OwnershipTracking {
		errs = append(errs, configErr(settings.OwnershipTracking.Name, field+"=comment requires ownership tracking"))
	}
	return errs
}
