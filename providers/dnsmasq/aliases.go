package dnsmasq

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// checkAliases runs under the managed file lock. Even an identical second
// cname= directive prevents dnsmasq from starting. The old 3.x writer must
// be stopped: it does not participate in this lock.
func (c *Client) checkAliases(path string, existing []byte, additions []dnsmasqRecord) error {
	if !c.Owned() {
		return nil
	}
	names := make(map[string]bool)
	for _, r := range additions {
		if r.Type == provider.RecordTypeCNAME {
			name := aliasName(r.Hostname)
			if names[name] {
				return fmt.Errorf("duplicate CNAME %q in proposed records", name)
			}
			names[name] = true
		}
	}
	if len(names) == 0 {
		return nil
	}
	if err := c.checkAliasFile(path, existing, names); err != nil {
		return err
	}

	legacy := filepath.Join(c.configDir, LegacyConfigFile)
	if legacy == path {
		return nil
	}
	info, err := c.fs.Stat(legacy)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking legacy dnsmasq file %q: %w", legacy, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("legacy dnsmasq file %q must be a regular file", legacy)
	}
	data, err := c.fs.ReadFile(legacy)
	if err != nil {
		return fmt.Errorf("reading legacy dnsmasq file %q: %w", legacy, err)
	}
	return c.checkAliasFile(legacy, data, names)
}

func aliasName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// dnsmasq accepts cname=alias[,alias...],target[,ttl]. Only alias positions
// conflict. An alias may itself be the target of another directive.
func (c *Client) checkAliasFile(path string, data []byte, names map[string]bool) error {
	for line := range strings.Lines(string(data)) {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value, _, _ = strings.Cut(value, "#")
		switch strings.TrimSpace(key) {
		case "address":
			// Recheck after locking. An address could have appeared since
			// discovery. The final field is the IP, not a hostname.
			parts := strings.Split(strings.TrimSpace(value), "/")
			if len(parts) > 2 && parts[0] == "" {
				for _, host := range parts[1 : len(parts)-1] {
					if name := aliasName(host); names[name] {
						return fmt.Errorf("address for %q already appears in %q: refusing a conflicting CNAME", name, path)
					}
				}
			}
			continue
		case "cname":
			// Check the aliases below.
		default:
			continue
		}
		fields := strings.Split(value, ",")
		last := len(fields) - 1
		if last >= 2 {
			if _, err := strconv.ParseUint(strings.TrimSpace(fields[last]), 10, 32); err == nil {
				last--
			}
		}
		for _, alias := range fields[:last] {
			if name := aliasName(alias); names[name] {
				c.logger.Warn("dnsmasq CNAME already exists, check the included files before retrying",
					slog.String("hostname", name), slog.String("path", path))
				return fmt.Errorf("CNAME %q already appears in %q: review the alias before writing a duplicate", name, path)
			}
		}
	}
	return nil
}
