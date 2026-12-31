package adguard

import (
	"os"
	"testing"
)

func TestEnvPrefix(t *testing.T) {
	tests := []struct {
		name     string
		instance string
		want     string
	}{
		{"simple", "adguard", "DNSWEAVER_ADGUARD_"},
		{"with-hyphen", "adguard-dns", "DNSWEAVER_ADGUARD_DNS_"},
		{"multiple-hyphens", "my-adguard-home", "DNSWEAVER_MY_ADGUARD_HOME_"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := envPrefix(tt.instance)
			if got != tt.want {
				t.Errorf("envPrefix(%q) = %q, want %q", tt.instance, got, tt.want)
			}
		})
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		config  Config
		wantErr bool
	}{
		{
			name: "valid config",
			config: Config{
				URL:      "http://adguard.local:3000",
				Username: "admin",
				Password: "secret",
				TTL:      300,
			},
			wantErr: false,
		},
		{
			name: "valid config with https",
			config: Config{
				URL:      "https://adguard.example.com",
				Username: "admin",
				Password: "secret",
				TTL:      300,
			},
			wantErr: false,
		},
		{
			name: "missing URL",
			config: Config{
				Username: "admin",
				Password: "secret",
			},
			wantErr: true,
		},
		{
			name: "missing username",
			config: Config{
				URL:      "http://adguard.local:3000",
				Password: "secret",
			},
			wantErr: true,
		},
		{
			name: "missing password",
			config: Config{
				URL:      "http://adguard.local:3000",
				Username: "admin",
			},
			wantErr: true,
		},
		{
			name: "invalid URL scheme",
			config: Config{
				URL:      "ftp://adguard.local:3000",
				Username: "admin",
				Password: "secret",
			},
			wantErr: true,
		},
		{
			name: "URL with embedded credentials",
			config: Config{
				URL:      "http://admin:pass@adguard.local:3000",
				Username: "admin",
				Password: "secret",
			},
			wantErr: true,
		},
		{
			name: "negative TTL",
			config: Config{
				URL:      "http://adguard.local:3000",
				Username: "admin",
				Password: "secret",
				TTL:      -1,
			},
			wantErr: true,
		},
		{
			name: "zero TTL is valid",
			config: Config{
				URL:      "http://adguard.local:3000",
				Username: "admin",
				Password: "secret",
				TTL:      0,
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.config.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestLoadConfig(t *testing.T) {
	prefix := "DNSWEAVER_TESTADGUARD_"

	t.Run("valid from env", func(t *testing.T) {
		t.Setenv(prefix+"URL", "http://adguard.local:3000")
		t.Setenv(prefix+"USERNAME", "admin")
		t.Setenv(prefix+"PASSWORD", "secret")
		t.Setenv(prefix+"ZONE", "home.local")
		t.Setenv(prefix+"TTL", "600")

		cfg, err := LoadConfig("testadguard")
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}

		if cfg.URL != "http://adguard.local:3000" {
			t.Errorf("URL = %q, want %q", cfg.URL, "http://adguard.local:3000")
		}
		if cfg.Username != "admin" {
			t.Errorf("Username = %q, want %q", cfg.Username, "admin")
		}
		if cfg.Password != "secret" {
			t.Errorf("Password = %q, want %q", cfg.Password, "secret")
		}
		if cfg.Zone != "home.local" {
			t.Errorf("Zone = %q, want %q", cfg.Zone, "home.local")
		}
		if cfg.TTL != 600 {
			t.Errorf("TTL = %d, want %d", cfg.TTL, 600)
		}
	})

	t.Run("default TTL", func(t *testing.T) {
		t.Setenv(prefix+"URL", "http://adguard.local:3000")
		t.Setenv(prefix+"USERNAME", "admin")
		t.Setenv(prefix+"PASSWORD", "secret")

		cfg, err := LoadConfig("testadguard")
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}

		if cfg.TTL != DefaultTTL {
			t.Errorf("TTL = %d, want default %d", cfg.TTL, DefaultTTL)
		}
	})

	t.Run("invalid TTL", func(t *testing.T) {
		t.Setenv(prefix+"URL", "http://adguard.local:3000")
		t.Setenv(prefix+"USERNAME", "admin")
		t.Setenv(prefix+"PASSWORD", "secret")
		t.Setenv(prefix+"TTL", "not-a-number")

		_, err := LoadConfig("testadguard")
		if err == nil {
			t.Fatal("LoadConfig() expected error for invalid TTL")
		}
	})

	t.Run("missing required fields", func(t *testing.T) {
		// Only set URL, missing username and password
		t.Setenv(prefix+"URL", "http://adguard.local:3000")

		_, err := LoadConfig("testadguard")
		if err == nil {
			t.Fatal("LoadConfig() expected error for missing fields")
		}
	})

	t.Run("password from file", func(t *testing.T) {
		tmpFile, err := os.CreateTemp("", "adguard-password-*")
		if err != nil {
			t.Fatal(err)
		}
		defer os.Remove(tmpFile.Name())

		if _, err := tmpFile.WriteString("  file-secret  \n"); err != nil {
			t.Fatal(err)
		}
		tmpFile.Close()

		t.Setenv(prefix+"URL", "http://adguard.local:3000")
		t.Setenv(prefix+"USERNAME", "admin")
		t.Setenv(prefix+"PASSWORD_FILE", tmpFile.Name())

		cfg, err := LoadConfig("testadguard")
		if err != nil {
			t.Fatalf("LoadConfig() unexpected error: %v", err)
		}

		if cfg.Password != "file-secret" {
			t.Errorf("Password = %q, want %q (from file, trimmed)", cfg.Password, "file-secret")
		}
	})
}

func TestLoadConfigFromMap(t *testing.T) {
	tests := []struct {
		name    string
		m       map[string]string
		wantErr bool
	}{
		{
			name: "valid map",
			m: map[string]string{
				"url":      "http://adguard.local:3000",
				"username": "admin",
				"password": "secret",
				"zone":     "home.local",
				"ttl":      "600",
			},
			wantErr: false,
		},
		{
			name: "uppercase keys",
			m: map[string]string{
				"URL":      "http://adguard.local:3000",
				"USERNAME": "admin",
				"PASSWORD": "secret",
			},
			wantErr: false,
		},
		{
			name: "missing required fields",
			m: map[string]string{
				"url": "http://adguard.local:3000",
			},
			wantErr: true,
		},
		{
			name: "invalid TTL",
			m: map[string]string{
				"url":      "http://adguard.local:3000",
				"username": "admin",
				"password": "secret",
				"ttl":      "invalid",
			},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := LoadConfigFromMap("test", tt.m)
			if (err != nil) != tt.wantErr {
				t.Errorf("LoadConfigFromMap() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestConfig_FilterListPaths(t *testing.T) {
	tests := []struct {
		name           string
		config         Config
		wantPath       string
		wantRegistered string
	}{
		{
			name:           "defaults write where AdGuard Home reads user lists",
			config:         Config{},
			wantPath:       "/opt/adguardhome/work/userfilters/dnsweaver-default.txt",
			wantRegistered: "/opt/adguardhome/work/userfilters/dnsweaver-default.txt",
		},
		{
			name:           "the instance ID names the file",
			config:         Config{InstanceID: "prod-01"},
			wantPath:       "/opt/adguardhome/work/userfilters/dnsweaver-prod-01.txt",
			wantRegistered: "/opt/adguardhome/work/userfilters/dnsweaver-prod-01.txt",
		},
		{
			name:           "a shared volume mounted at different paths",
			config:         Config{FilterDir: "/lists", AdGuardDir: "/opt/adguardhome/work/userfilters", FilterFile: "mine.txt"},
			wantPath:       "/lists/mine.txt",
			wantRegistered: "/opt/adguardhome/work/userfilters/mine.txt",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.config.ListPath(); got != tt.wantPath {
				t.Errorf("ListPath() = %q, want %q", got, tt.wantPath)
			}
			if got := tt.config.RegisteredPath(); got != tt.wantRegistered {
				t.Errorf("RegisteredPath() = %q, want %q", got, tt.wantRegistered)
			}
		})
	}
}

func TestConfig_FilterListSettingsAreValidated(t *testing.T) {
	base := Config{URL: "http://adguard.local:3000", Username: "admin", Password: "secret"}
	for name, mutate := range map[string]func(*Config){
		"file with a directory":    func(c *Config) { c.FilterFile = "../x.txt" },
		"file that is a directory": func(c *Config) { c.FilterFile = ".." },
		"relative directory":       func(c *Config) { c.FilterDir = "lists" },
		"relative AdGuard path":    func(c *Config) { c.AdGuardDir = "lists" },
	} {
		cfg := base
		mutate(&cfg)
		if err := cfg.Validate(); err == nil {
			t.Errorf("%s: Validate() succeeded, want an error", name)
		}
	}
	if err := base.Validate(); err != nil {
		t.Errorf("a config without list settings is valid: %v", err)
	}
}

func TestLoadConfigFromMap_FilterListSettings(t *testing.T) {
	cfg, err := LoadConfigFromMap("adguard", map[string]string{
		"URL": "http://adguard.local:3000", "USERNAME": "admin", "PASSWORD": "secret",
		"FILTER_DIR": "/lists", "FILTER_FILE": "mine.txt", "FILTER_ADGUARD_DIR": "/opt/adguardhome/work/userfilters",
	})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ListPath() != "/lists/mine.txt" || cfg.RegisteredPath() != "/opt/adguardhome/work/userfilters/mine.txt" {
		t.Errorf("paths = %q, %q", cfg.ListPath(), cfg.RegisteredPath())
	}
}
