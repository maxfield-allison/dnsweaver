// Package config handles loading and validation of DNSWeaver configuration.
package config

import (
	"fmt"
	"os"
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
)

// getEnv retrieves an environment variable value.
func getEnv(key string) string {
	return os.Getenv(key)
}

// readEnvOrFile returns the selected value, whether an override was explicitly
// configured, and any file-read error. The configured bit distinguishes an
// intentionally empty secret file from no override at all.
func readEnvOrFile(directKey, fileKey string) (string, bool, error) {
	if filePath := os.Getenv(fileKey); filePath != "" {
		content, err := os.ReadFile(filePath)
		if err != nil {
			return "", true, fmt.Errorf("reading %s path %q: %w", fileKey, filePath, err)
		}
		return strings.TrimSpace(string(content)), true, nil
	}
	value, configured := os.LookupEnv(directKey)
	return value, configured, nil
}

// getEnvWithFileFallback retrieves a value supporting the _FILE suffix pattern.
// Given a base key like "TOKEN", it checks:
//  1. TOKEN_FILE - reads file contents if set
//  2. TOKEN - returns direct value if set
func getEnvWithFileFallback(prefix, key string) (string, bool, error) {
	return readEnvOrFile(prefix+key, prefix+key+"_FILE")
}

// globalBoolSetting keeps current when the environment value is empty.
func globalBoolSetting(spec *settings.Spec, value string, current bool) (bool, *ConfigError) {
	parsed, err := spec.ReadStrict(spec.Name, value, current)
	if err != nil {
		return current, invalidBoolean(spec.Name)
	}
	return parsed, nil
}

func invalidBoolean(field string) *ConfigError {
	return configErrHelp(field, "invalid boolean", "Use one of: true, false, 1, 0, yes, no, on, off")
}

// splitCommaList splits a comma-separated string into a trimmed, non-empty
// slice. Returns nil for an empty or all-whitespace input.
func splitCommaList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// normalizeInstanceName converts an instance name to environment variable format.
// Example: "internal-dns" → "INTERNAL_DNS"
func normalizeInstanceName(name string) string {
	normalized := strings.ToUpper(name)
	normalized = strings.ReplaceAll(normalized, "-", "_")
	return normalized
}

// envPrefix creates the full environment variable prefix for a provider instance.
// Example: "internal-dns" → "DNSWEAVER_INTERNAL_DNS_"
func envPrefix(instanceName string) string {
	return "DNSWEAVER_" + normalizeInstanceName(instanceName) + "_"
}
