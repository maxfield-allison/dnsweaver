package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// ResolveHealthEndpoint returns the address and port used by the health and
// metrics server. It follows the same precedence as Load: environment, config
// file, defaults. Only server settings are resolved so container health checks
// do not need to read provider credentials or validate unrelated configuration.
func ResolveHealthEndpoint(configPath string) (string, int, error) {
	address := DefaultHealthAddress
	allowNetwork := DefaultHealthAllowNetwork
	port := DefaultHealthPort

	if configPath != "" {
		fileAddress, fileAllowNetwork, filePort, err := healthEndpointFromFile(configPath)
		if err != nil {
			return "", 0, err
		}
		address = fileAddress
		allowNetwork = fileAllowNetwork
		port = filePort
	}

	resolvedAddress, _, listenerErrs := healthListenerFromEnvironment(address, allowNetwork)
	if len(listenerErrs) > 0 {
		return "", 0, listenerErrs[0]
	}
	address = resolvedAddress

	port, configErr := healthPortFromEnvironment(port)
	if configErr != nil {
		return "", 0, configErr
	}

	return address, port, nil
}

// ResolveHealthPort returns the port used by the health and metrics server.
// It remains available for callers that only need the configured port.
func ResolveHealthPort(configPath string) (int, error) {
	_, port, err := ResolveHealthEndpoint(configPath)
	return port, err
}

func healthEndpointFromFile(path string) (string, bool, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false, 0, fmt.Errorf("reading config file: %w", err)
	}

	var fileCfg struct {
		Server *FileServerConfig `yaml:"server,omitempty"`
	}
	if err := yaml.Unmarshal(data, &fileCfg); err != nil {
		return "", false, 0, fmt.Errorf("parsing YAML config: %w", err)
	}

	address := DefaultHealthAddress
	allowNetwork := DefaultHealthAllowNetwork
	port := DefaultHealthPort
	if fileCfg.Server == nil {
		return address, allowNetwork, port, nil
	}
	if fileCfg.Server.Address != "" {
		address = strings.TrimSpace(InterpolateEnvVars(fileCfg.Server.Address))
	}
	if fileCfg.Server.AllowNetwork != nil {
		allowNetwork = *fileCfg.Server.AllowNetwork
	}
	if fileCfg.Server != nil && fileCfg.Server.Port > 0 && fileCfg.Server.Port <= 65535 {
		port = fileCfg.Server.Port
	}
	return address, allowNetwork, port, nil
}

func healthPortFromEnvironment(fallback int) (int, *ConfigError) {
	portStr := getEnv("DNSWEAVER_HEALTH_PORT")
	if portStr == "" {
		return fallback, nil
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fallback, configErrFull(
			"DNSWEAVER_HEALTH_PORT",
			fmt.Sprintf("invalid integer %q", portStr),
			"Must be a valid TCP port number",
			"DNSWEAVER_HEALTH_PORT=8080",
		)
	}
	if port < 1 || port > 65535 {
		return fallback, configErrFull(
			"DNSWEAVER_HEALTH_PORT",
			fmt.Sprintf("must be between 1 and 65535, got %d", port),
			"Choose an unprivileged port (1024-65535)",
			"DNSWEAVER_HEALTH_PORT=8080",
		)
	}

	return port, nil
}

// healthTimingFromEnvironment applies DNSWEAVER_HEALTH_TIMEOUT and
// DNSWEAVER_HEALTH_INTERVAL over the supplied values, then checks that the
// effective pair is usable: both positive and the timeout shorter than the
// interval. Checks run one after another, so a round can take up to N×timeout
// for N components, which may exceed the interval; rounds never overlap
// because the ticker drops ticks the loop is too busy to receive.
func healthTimingFromEnvironment(timeout, interval time.Duration) (time.Duration, time.Duration, []*ConfigError) {
	return healthTimingFromEnvironmentChecked(timeout, interval, true)
}

// healthTimingFromEnvironmentChecked is healthTimingFromEnvironment with the
// timeout-versus-interval comparison optional. The comparison is skipped when a
// YAML value was unusable and fell back to its default: that value already has
// its own error, and comparing against the stand-in would add a second,
// misleading one.
func healthTimingFromEnvironmentChecked(timeout, interval time.Duration, comparePair bool) (time.Duration, time.Duration, []*ConfigError) {
	var errs []*ConfigError
	timeout, err := healthDurationFromEnvironment("DNSWEAVER_HEALTH_TIMEOUT", timeout)
	if err != nil {
		errs = append(errs, err)
	}
	interval, err = healthDurationFromEnvironment("DNSWEAVER_HEALTH_INTERVAL", interval)
	if err != nil {
		errs = append(errs, err)
	}
	if len(errs) == 0 && comparePair {
		if err := validateHealthTiming(timeout, interval); err != nil {
			errs = append(errs, err)
		}
	}
	return timeout, interval, errs
}

func healthDurationFromEnvironment(name string, fallback time.Duration) (time.Duration, *ConfigError) {
	value := getEnv(name)
	if value == "" {
		return fallback, nil
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return fallback, configErrFull(name, fmt.Sprintf("invalid duration %q", value), "Use Go duration format: 5s, 30s, 1m", name+"=5s")
	}
	if parsed <= 0 {
		return fallback, configErrFull(name, "must be greater than 0", "Use Go duration format: 5s, 30s, 1m", name+"=5s")
	}
	return parsed, nil
}

// validateHealthTiming rejects a timeout or interval the checks cannot use.
// The values may come from the environment or the YAML file, so errors name
// both settings.
func validateHealthTiming(timeout, interval time.Duration) *ConfigError {
	const field = "DNSWEAVER_HEALTH_TIMEOUT / server.timeout"
	if timeout <= 0 || interval <= 0 {
		return configErrFull(field, "timeout and interval must be greater than 0", "Defaults are a 5s timeout and a 30s interval", "DNSWEAVER_HEALTH_TIMEOUT=5s")
	}
	if timeout >= interval {
		return configErrFull(
			field,
			fmt.Sprintf("timeout %s must be shorter than interval %s (DNSWEAVER_HEALTH_INTERVAL / server.interval)", timeout, interval),
			"Lower the timeout or raise the interval; set either in the environment or in the YAML server block",
			"DNSWEAVER_HEALTH_TIMEOUT=5s DNSWEAVER_HEALTH_INTERVAL=30s",
		)
	}
	return nil
}

// healthTimingFileErrors reports server.timeout and server.interval values in
// the YAML file that cannot be used. The merged values are validated again
// after environment overrides.
func (c *FileConfig) healthTimingFileErrors() []*ConfigError {
	if c.Server == nil {
		return nil
	}
	var errs []*ConfigError
	for _, setting := range []struct{ field, value string }{
		{"server.timeout", c.Server.Timeout},
		{"server.interval", c.Server.Interval},
	} {
		if setting.value == "" {
			continue
		}
		if parsed, err := time.ParseDuration(setting.value); err != nil {
			errs = append(errs, configErrFull(setting.field, fmt.Sprintf("invalid duration %q", setting.value), "Use Go duration format: 5s, 30s, 1m", setting.field+": 5s"))
		} else if parsed <= 0 {
			errs = append(errs, configErrFull(setting.field, "must be greater than 0", "Use Go duration format: 5s, 30s, 1m", setting.field+": 5s"))
		}
	}
	return errs
}
