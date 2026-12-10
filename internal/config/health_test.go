package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveHealthPort(t *testing.T) {
	t.Run("compiled default", func(t *testing.T) {
		t.Setenv("DNSWEAVER_HEALTH_PORT", "")
		t.Setenv("DNSWEAVER_HEALTH_ADDRESS", "")
		t.Setenv("DNSWEAVER_HEALTH_ALLOW_NETWORK", "")

		port, err := ResolveHealthPort("")
		if err != nil {
			t.Fatalf("ResolveHealthPort() error = %v", err)
		}
		if port != DefaultHealthPort {
			t.Errorf("ResolveHealthPort() = %d, want %d", port, DefaultHealthPort)
		}
	})

	t.Run("YAML value", func(t *testing.T) {
		t.Setenv("DNSWEAVER_HEALTH_PORT", "")
		t.Setenv("DNSWEAVER_HEALTH_ADDRESS", "")
		t.Setenv("DNSWEAVER_HEALTH_ALLOW_NETWORK", "")
		path := writeHealthConfig(t, "server:\n  port: 18080\n")

		port, err := ResolveHealthPort(path)
		if err != nil {
			t.Fatalf("ResolveHealthPort() error = %v", err)
		}
		if port != 18080 {
			t.Errorf("ResolveHealthPort() = %d, want 18080", port)
		}
	})

	t.Run("environment overrides YAML", func(t *testing.T) {
		t.Setenv("DNSWEAVER_HEALTH_PORT", "19090")
		t.Setenv("DNSWEAVER_HEALTH_ADDRESS", "")
		t.Setenv("DNSWEAVER_HEALTH_ALLOW_NETWORK", "")
		path := writeHealthConfig(t, "server:\n  port: 18080\n")

		port, err := ResolveHealthPort(path)
		if err != nil {
			t.Fatalf("ResolveHealthPort() error = %v", err)
		}
		if port != 19090 {
			t.Errorf("ResolveHealthPort() = %d, want 19090", port)
		}
	})

	t.Run("invalid environment value", func(t *testing.T) {
		t.Setenv("DNSWEAVER_HEALTH_PORT", "not-a-port")
		t.Setenv("DNSWEAVER_HEALTH_ADDRESS", "")
		t.Setenv("DNSWEAVER_HEALTH_ALLOW_NETWORK", "")

		_, err := ResolveHealthPort("")
		if err == nil {
			t.Fatal("ResolveHealthPort() error = nil, want an error")
		}
		if !strings.Contains(err.Error(), "DNSWEAVER_HEALTH_PORT") {
			t.Errorf("ResolveHealthPort() error = %q, want field name", err)
		}
	})

	t.Run("missing YAML file", func(t *testing.T) {
		t.Setenv("DNSWEAVER_HEALTH_PORT", "")
		t.Setenv("DNSWEAVER_HEALTH_ADDRESS", "")
		t.Setenv("DNSWEAVER_HEALTH_ALLOW_NETWORK", "")

		_, err := ResolveHealthPort(filepath.Join(t.TempDir(), "missing.yml"))
		if err == nil {
			t.Fatal("ResolveHealthPort() error = nil, want an error")
		}
	})
}

func TestResolveHealthEndpoint(t *testing.T) {
	t.Setenv("DNSWEAVER_HEALTH_PORT", "")
	t.Setenv("DNSWEAVER_HEALTH_ADDRESS", "")
	t.Setenv("DNSWEAVER_HEALTH_ALLOW_NETWORK", "")

	t.Run("YAML loopback", func(t *testing.T) {
		path := writeHealthConfig(t, "server:\n  address: ::1\n  port: 18080\n")
		address, port, err := ResolveHealthEndpoint(path)
		if err != nil {
			t.Fatalf("ResolveHealthEndpoint() error = %v", err)
		}
		if address != "::1" || port != 18080 {
			t.Fatalf("ResolveHealthEndpoint() = (%q, %d), want (::1, 18080)", address, port)
		}
	})

	t.Run("YAML address interpolation", func(t *testing.T) {
		t.Setenv("MANAGEMENT_ADDRESS", "::1")
		path := writeHealthConfig(t, "server:\n  address: ${MANAGEMENT_ADDRESS}\n")
		address, _, err := ResolveHealthEndpoint(path)
		if err != nil {
			t.Fatalf("ResolveHealthEndpoint() error = %v", err)
		}
		if address != "::1" {
			t.Fatalf("ResolveHealthEndpoint() address = %q, want ::1", address)
		}
	})

	t.Run("YAML network listener denied", func(t *testing.T) {
		path := writeHealthConfig(t, "server:\n  address: 0.0.0.0\n")
		_, _, err := ResolveHealthEndpoint(path)
		if err == nil || !strings.Contains(err.Error(), "DNSWEAVER_HEALTH_ALLOW_NETWORK") {
			t.Fatalf("ResolveHealthEndpoint() error = %v, want network opt-in error", err)
		}
	})

	t.Run("YAML network listener enabled", func(t *testing.T) {
		path := writeHealthConfig(t, "server:\n  address: 0.0.0.0\n  allow_network: true\n")
		address, _, err := ResolveHealthEndpoint(path)
		if err != nil {
			t.Fatalf("ResolveHealthEndpoint() error = %v", err)
		}
		if address != "0.0.0.0" {
			t.Fatalf("ResolveHealthEndpoint() address = %q, want 0.0.0.0", address)
		}
	})
}

func TestHealthListenerConfiguration(t *testing.T) {
	tests := []struct {
		name         string
		address      string
		allowNetwork string
		wantAddress  string
		wantAllow    bool
		wantErr      string
	}{
		{name: "loopback default", wantAddress: DefaultHealthAddress},
		{name: "IPv6 loopback", address: "::1", wantAddress: "::1"},
		{name: "network address denied without opt-in", address: "0.0.0.0", wantAddress: "0.0.0.0", wantErr: "DNSWEAVER_HEALTH_ALLOW_NETWORK"},
		{name: "network address explicitly enabled", address: "0.0.0.0", allowNetwork: "true", wantAddress: "0.0.0.0", wantAllow: true},
		{name: "unicast address explicitly enabled", address: "192.0.2.10", allowNetwork: "true", wantAddress: "192.0.2.10", wantAllow: true},
		{name: "hostname rejected", address: "localhost", wantAddress: "localhost", wantErr: "DNSWEAVER_HEALTH_ADDRESS"},
		{name: "address with port rejected", address: "127.0.0.1:8080", wantAddress: "127.0.0.1:8080", wantErr: "DNSWEAVER_HEALTH_ADDRESS"},
		{name: "invalid opt-in boolean rejected", allowNetwork: "sometimes", wantAddress: DefaultHealthAddress, wantErr: "DNSWEAVER_HEALTH_ALLOW_NETWORK"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DNSWEAVER_HEALTH_ADDRESS", tt.address)
			t.Setenv("DNSWEAVER_HEALTH_ALLOW_NETWORK", tt.allowNetwork)
			address, allow, errs := healthListenerFromEnvironment(DefaultHealthAddress, DefaultHealthAllowNetwork)
			if address != tt.wantAddress || allow != tt.wantAllow {
				t.Fatalf("healthListenerFromEnvironment() = (%q, %v), want (%q, %v)", address, allow, tt.wantAddress, tt.wantAllow)
			}
			if tt.wantErr == "" {
				if len(errs) != 0 {
					t.Fatalf("errors = %v, want none", errs)
				}
				return
			}
			if len(errs) == 0 || !strings.Contains(errs[0].Error(), tt.wantErr) {
				t.Fatalf("errors = %v, want %s", errs, tt.wantErr)
			}
		})
	}
}

func TestHealthTimingFromEnvironment(t *testing.T) {
	tests := []struct {
		name         string
		timeout      string
		interval     string
		wantTimeout  time.Duration
		wantInterval time.Duration
		wantErr      string
	}{
		{name: "defaults when unset", wantTimeout: DefaultHealthTimeout, wantInterval: DefaultHealthInterval},
		{name: "both set", timeout: "10s", interval: "1m", wantTimeout: 10 * time.Second, wantInterval: time.Minute},
		{name: "timeout only", timeout: "20s", wantTimeout: 20 * time.Second, wantInterval: DefaultHealthInterval},
		{name: "interval only", interval: "10s", wantTimeout: DefaultHealthTimeout, wantInterval: 10 * time.Second},
		{name: "timeout equal to interval rejected", timeout: "30s", wantTimeout: 30 * time.Second, wantInterval: DefaultHealthInterval, wantErr: "DNSWEAVER_HEALTH_TIMEOUT"},
		{name: "timeout above interval rejected", timeout: "45s", interval: "30s", wantTimeout: 45 * time.Second, wantInterval: 30 * time.Second, wantErr: "must be shorter"},
		{name: "interval below default timeout rejected", interval: "3s", wantTimeout: DefaultHealthTimeout, wantInterval: 3 * time.Second, wantErr: "must be shorter"},
		{name: "zero timeout rejected", timeout: "0s", wantTimeout: DefaultHealthTimeout, wantInterval: DefaultHealthInterval, wantErr: "DNSWEAVER_HEALTH_TIMEOUT"},
		{name: "negative interval rejected", interval: "-5s", wantTimeout: DefaultHealthTimeout, wantInterval: DefaultHealthInterval, wantErr: "DNSWEAVER_HEALTH_INTERVAL"},
		{name: "unparseable timeout rejected", timeout: "soon", wantTimeout: DefaultHealthTimeout, wantInterval: DefaultHealthInterval, wantErr: "invalid duration"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DNSWEAVER_HEALTH_TIMEOUT", tt.timeout)
			t.Setenv("DNSWEAVER_HEALTH_INTERVAL", tt.interval)

			timeout, interval, errs := healthTimingFromEnvironment(DefaultHealthTimeout, DefaultHealthInterval)

			if timeout != tt.wantTimeout || interval != tt.wantInterval {
				t.Errorf("healthTimingFromEnvironment() = (%s, %s), want (%s, %s)", timeout, interval, tt.wantTimeout, tt.wantInterval)
			}
			if tt.wantErr == "" {
				if len(errs) != 0 {
					t.Fatalf("errors = %v, want none", errs)
				}
				return
			}
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), tt.wantErr) {
				t.Fatalf("errors = %v, want one containing %q", errs, tt.wantErr)
			}
		})
	}
}

func TestGlobalConfigHealthTiming(t *testing.T) {
	t.Run("defaults are 5s and 30s", func(t *testing.T) {
		clearAllEnv(t)
		cfg, errs := mergeGlobalConfig(nil)
		if len(errs) != 0 {
			t.Fatalf("errors = %v, want none", errs)
		}
		if cfg.HealthTimeout != 5*time.Second || cfg.HealthInterval != 30*time.Second {
			t.Errorf("health timing = (%s, %s), want (5s, 30s)", cfg.HealthTimeout, cfg.HealthInterval)
		}
	})

	t.Run("YAML values", func(t *testing.T) {
		clearAllEnv(t)
		file := &FileConfig{Server: &FileServerConfig{Timeout: "12s", Interval: "45s"}}
		cfg, errs := mergeGlobalConfig(file.ToGlobalConfig())
		if len(errs) != 0 {
			t.Fatalf("errors = %v, want none", errs)
		}
		if cfg.HealthTimeout != 12*time.Second || cfg.HealthInterval != 45*time.Second {
			t.Errorf("health timing = (%s, %s), want (12s, 45s)", cfg.HealthTimeout, cfg.HealthInterval)
		}
	})

	t.Run("environment overrides YAML", func(t *testing.T) {
		clearAllEnv(t)
		t.Setenv("DNSWEAVER_HEALTH_TIMEOUT", "8s")
		file := &FileConfig{Server: &FileServerConfig{Timeout: "12s", Interval: "45s"}}
		cfg, errs := mergeGlobalConfig(file.ToGlobalConfig())
		if len(errs) != 0 {
			t.Fatalf("errors = %v, want none", errs)
		}
		if cfg.HealthTimeout != 8*time.Second || cfg.HealthInterval != 45*time.Second {
			t.Errorf("health timing = (%s, %s), want (8s, 45s)", cfg.HealthTimeout, cfg.HealthInterval)
		}
	})

	t.Run("environment timeout above YAML interval rejected", func(t *testing.T) {
		clearAllEnv(t)
		t.Setenv("DNSWEAVER_HEALTH_TIMEOUT", "60s")
		file := &FileConfig{Server: &FileServerConfig{Interval: "45s"}}
		_, errs := mergeGlobalConfig(file.ToGlobalConfig())
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "must be shorter") {
			t.Fatalf("errors = %v, want one timing error", errs)
		}
	})

	t.Run("Load applies environment settings", func(t *testing.T) {
		clearAllEnv(t)
		t.Setenv("DNSWEAVER_INSTANCES", "internal-dns")
		t.Setenv("DNSWEAVER_INTERNAL_DNS_TYPE", "technitium")
		t.Setenv("DNSWEAVER_INTERNAL_DNS_TARGET", "10.0.0.100")
		t.Setenv("DNSWEAVER_INTERNAL_DNS_DOMAINS", "*.example.com")
		t.Setenv("DNSWEAVER_HEALTH_TIMEOUT", "15s")
		t.Setenv("DNSWEAVER_HEALTH_INTERVAL", "1m")
		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load() error = %v", err)
		}
		if cfg.HealthTimeout() != 15*time.Second || cfg.HealthInterval() != time.Minute {
			t.Errorf("health timing = (%s, %s), want (15s, 1m0s)", cfg.HealthTimeout(), cfg.HealthInterval())
		}
	})
}

func TestHealthTimingFileErrors(t *testing.T) {
	tests := []struct {
		name    string
		server  *FileServerConfig
		wantErr string
	}{
		{name: "no server block"},
		{name: "valid values", server: &FileServerConfig{Timeout: "5s", Interval: "30s"}},
		{name: "unparseable timeout", server: &FileServerConfig{Timeout: "five"}, wantErr: "server.timeout"},
		{name: "zero interval", server: &FileServerConfig{Interval: "0s"}, wantErr: "server.interval"},
		{name: "negative timeout", server: &FileServerConfig{Timeout: "-1s"}, wantErr: "server.timeout"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			errs := (&FileConfig{Server: tt.server}).healthTimingFileErrors()
			if tt.wantErr == "" {
				if len(errs) != 0 {
					t.Fatalf("errors = %v, want none", errs)
				}
				return
			}
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), tt.wantErr) {
				t.Fatalf("errors = %v, want one containing %q", errs, tt.wantErr)
			}
		})
	}
}

func TestLoadRejectsUnusableHealthTimingInYAML(t *testing.T) {
	clearAllEnv(t)
	path := writeHealthConfig(t, "platform: none\nserver:\n  timeout: soon\nproviders:\n  - name: dns\n    type: technitium\n    target: 10.0.0.1\n    domains: ['*.example.com']\n")
	t.Setenv("DNSWEAVER_CONFIG", path)

	_, err := Load()

	if err == nil || !strings.Contains(err.Error(), "server.timeout") {
		t.Fatalf("Load() error = %v, want one naming server.timeout", err)
	}
}

func TestUnusableYAMLTimingReportsOneError(t *testing.T) {
	tests := []struct {
		name   string
		server string
		env    map[string]string
		want   string
	}{
		{name: "bad timeout, valid short interval", server: "  timeout: soon\n  interval: 3s\n", want: "server.timeout"},
		{name: "bad interval, valid long timeout", server: "  timeout: 40s\n  interval: nope\n", want: "server.interval"},
		{name: "bad timeout, env interval below default", server: "  timeout: soon\n", env: map[string]string{"DNSWEAVER_HEALTH_INTERVAL": "3s"}, want: "server.timeout"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearAllEnv(t)
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			path := writeHealthConfig(t, "platform: none\nserver:\n"+tt.server+"providers:\n  - name: dns\n    type: technitium\n    target: 10.0.0.1\n    domains: ['*.example.com']\n")
			t.Setenv("DNSWEAVER_CONFIG", path)

			_, err := Load()

			var verr *ValidationError
			if !errors.As(err, &verr) {
				t.Fatalf("Load() error = %v, want a ValidationError", err)
			}
			if len(verr.Errors) != 1 || !strings.Contains(verr.Errors[0].Error(), tt.want) {
				t.Fatalf("errors = %v, want exactly one naming %s", verr.Errors, tt.want)
			}
		})
	}
}

func TestHealthTimingMismatchNamesBothSources(t *testing.T) {
	clearAllEnv(t)
	t.Setenv("DNSWEAVER_HEALTH_TIMEOUT", "60s")
	file := &FileConfig{Server: &FileServerConfig{Interval: "45s"}}

	_, errs := mergeGlobalConfig(file.ToGlobalConfig())

	if len(errs) != 1 {
		t.Fatalf("errors = %v, want one", errs)
	}
	msg := errs[0].Error()
	for _, want := range []string{"DNSWEAVER_HEALTH_TIMEOUT", "server.timeout", "DNSWEAVER_HEALTH_INTERVAL", "server.interval"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not name %s", msg, want)
		}
	}
}

func writeHealthConfig(t *testing.T, contents string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}
