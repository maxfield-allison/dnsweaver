package traefik

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestParser_DiscoverFromFiles_SingleFile(t *testing.T) {
	// Create a temporary directory with a test file
	tmpDir := t.TempDir()

	yamlContent := "http:\n" +
		"  routers:\n" +
		"    myapp:\n" +
		"      rule: \"Host(`app.example.com`)\"\n" +
		"      service: myapp\n" +
		"    api:\n" +
		"      rule: \"Host(`api.example.com`) && PathPrefix(`/v1`)\"\n" +
		"      service: api\n"

	testFile := filepath.Join(tmpDir, "routers.yml")
	if err := os.WriteFile(testFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{testFile},
		"*.yml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	if len(extractions) != 2 {
		t.Errorf("expected 2 extractions, got %d", len(extractions))
	}

	// Check that both hostnames are found
	found := make(map[string]string)
	for _, e := range extractions {
		found[e.Hostname] = e.Router
	}

	if found["app.example.com"] != "myapp" {
		t.Errorf("expected app.example.com with router myapp, got %v", found)
	}
	if found["api.example.com"] != "api" {
		t.Errorf("expected api.example.com with router api, got %v", found)
	}
}

func TestParser_DiscoverFromFiles_RejectsMalformedPattern(t *testing.T) {
	withRouter := t.TempDir()
	if err := os.WriteFile(filepath.Join(withRouter, "routers.yml"),
		[]byte("http:\n  routers:\n    app:\n      rule: \"Host(`app.example.com`)\"\n      service: app\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ name, dir, pattern string }{
		{"no file matches", withRouter, "[broken"},
		{"an earlier pattern matches", withRouter, "*.yml,[broken"},
		{"the directory is empty", t.TempDir(), "[broken"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			extractions, err := NewParser().DiscoverFromFiles(t.Context(), []string{tt.dir}, tt.pattern)

			if !errors.Is(err, filepath.ErrBadPattern) || len(extractions) != 0 {
				t.Fatalf("DiscoverFromFiles() = %v, %v, want a bad pattern error and no names", extractions, err)
			}
		})
	}
}

func TestParser_DiscoverFromFiles_Directory(t *testing.T) {
	tmpDir := t.TempDir()

	// Create multiple YAML files
	files := map[string]string{
		"app.yml": `
http:
  routers:
    app:
      rule: "Host(` + "`app.example.com`" + `)"
`,
		"web.yaml": `
http:
  routers:
    web:
      rule: "Host(` + "`web.example.com`" + `)"
`,
		"middleware.yml": `
http:
  middlewares:
    auth:
      basicAuth:
        users:
          - "admin:password"
`,
	}

	for name, content := range files {
		path := filepath.Join(tmpDir, name)
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{tmpDir},
		"*.yml,*.yaml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	// Should find 2 hostnames (app.example.com, web.example.com)
	// middleware.yml has no routers, so it contributes nothing
	if len(extractions) != 2 {
		t.Errorf("expected 2 extractions, got %d: %v", len(extractions), extractions)
	}

	found := make(map[string]bool)
	for _, e := range extractions {
		found[e.Hostname] = true
	}

	if !found["app.example.com"] {
		t.Error("expected to find app.example.com")
	}
	if !found["web.example.com"] {
		t.Error("expected to find web.example.com")
	}
}

func TestParser_DiscoverFromFiles_IgnoresMiddleware(t *testing.T) {
	tmpDir := t.TempDir()

	// This file has middlewares but no routers - should find nothing
	yamlContent := `
http:
  middlewares:
    strip-prefix:
      stripPrefix:
        prefixes:
          - "/api"
    rate-limit:
      rateLimit:
        average: 100
        burst: 200
`
	testFile := filepath.Join(tmpDir, "middleware.yml")
	if err := os.WriteFile(testFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{testFile},
		"*.yml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	if len(extractions) != 0 {
		t.Errorf("expected 0 extractions from middleware file, got %d: %v", len(extractions), extractions)
	}
}

func TestParser_DiscoverFromFiles_NonExistentPath(t *testing.T) {
	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{"/nonexistent/path"},
		"*.yml",
	)

	// A missing configured root cannot establish authoritative absence.
	if err == nil {
		t.Fatal("missing discovery root was reported as a successful empty snapshot")
	}

	if len(extractions) != 0 {
		t.Errorf("expected 0 extractions from nonexistent path, got %d", len(extractions))
	}
}

func TestParser_DiscoverFromFiles_MultipleHostsInRule(t *testing.T) {
	tmpDir := t.TempDir()

	yamlContent := `
http:
  routers:
    multi:
      rule: "Host(` + "`app.example.com`" + `) || Host(` + "`www.example.com`" + `)"
`
	testFile := filepath.Join(tmpDir, "multi.yml")
	if err := os.WriteFile(testFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{testFile},
		"*.yml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	if len(extractions) != 2 {
		t.Errorf("expected 2 extractions, got %d", len(extractions))
	}

	found := make(map[string]bool)
	for _, e := range extractions {
		found[e.Hostname] = true
	}

	if !found["app.example.com"] {
		t.Error("expected to find app.example.com")
	}
	if !found["www.example.com"] {
		t.Error("expected to find www.example.com")
	}
}

func TestParser_DiscoverFromFiles_PatternMatching(t *testing.T) {
	tmpDir := t.TempDir()

	// Create files with different extensions
	files := map[string]string{
		"config.yml":  `http: {routers: {a: {rule: "Host(` + "`a.example.com`" + `)"}}}`,
		"config.yaml": `http: {routers: {b: {rule: "Host(` + "`b.example.com`" + `)"}}}`,
		"config.json": `{"this": "is ignored"}`,
		"config.toml": `[this.is.also.ignored]`,
	}

	for name, content := range files {
		path := filepath.Join(tmpDir, name)
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{tmpDir},
		"*.yml,*.yaml", // Only yml and yaml
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	// Should find exactly 2 (from .yml and .yaml files)
	if len(extractions) != 2 {
		t.Errorf("expected 2 extractions, got %d: %v", len(extractions), extractions)
	}
}

func TestParser_DiscoverFromFiles_Deduplication(t *testing.T) {
	tmpDir := t.TempDir()

	// Create two files with the same hostname
	files := map[string]string{
		"file1.yml": `http: {routers: {a: {rule: "Host(` + "`shared.example.com`" + `)"}}}`,
		"file2.yml": `http: {routers: {b: {rule: "Host(` + "`shared.example.com`" + `)"}}}`,
	}

	for name, content := range files {
		path := filepath.Join(tmpDir, name)
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{tmpDir},
		"*.yml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	// Should deduplicate - only 1 unique hostname
	if len(extractions) != 1 {
		t.Errorf("expected 1 extraction (deduplicated), got %d: %v", len(extractions), extractions)
	}
}

func TestParser_DiscoverFromFiles_EmptyPaths(t *testing.T) {
	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{},
		"*.yml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	if len(extractions) != 0 {
		t.Errorf("expected 0 extractions from empty paths, got %d", len(extractions))
	}
}

func TestParser_DiscoverFromFiles_ContextCancellation(t *testing.T) {
	tmpDir := t.TempDir()

	yamlContent := `http: {routers: {a: {rule: "Host(` + "`a.example.com`" + `)"}}}`
	testFile := filepath.Join(tmpDir, "config.yml")
	if err := os.WriteFile(testFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	parser := NewParser()
	_, err := parser.DiscoverFromFiles(
		ctx,
		[]string{testFile},
		"*.yml",
	)

	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected context.Canceled error, got: %v", err)
	}
}

// TOML Format Tests

func TestParser_DiscoverFromFiles_TOMLSingleRouter(t *testing.T) {
	tmpDir := t.TempDir()

	tomlContent := `
[http.routers.myapp]
rule = "Host(` + "`" + `app.example.com` + "`" + `)"
service = "myapp"
`
	testFile := filepath.Join(tmpDir, "routers.toml")
	if err := os.WriteFile(testFile, []byte(tomlContent), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{testFile},
		"*.toml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	if len(extractions) != 1 {
		t.Fatalf("expected 1 extraction, got %d: %v", len(extractions), extractions)
	}

	if extractions[0].Hostname != "app.example.com" {
		t.Errorf("expected hostname app.example.com, got %s", extractions[0].Hostname)
	}
	if extractions[0].Router != "myapp" {
		t.Errorf("expected router myapp, got %s", extractions[0].Router)
	}
}

func TestParser_DiscoverFromFiles_TOMLMultipleRouters(t *testing.T) {
	tmpDir := t.TempDir()

	tomlContent := `
[http.routers.app]
rule = "Host(` + "`" + `app.example.com` + "`" + `)"
service = "app"

[http.routers.api]
rule = "Host(` + "`" + `api.example.com` + "`" + `) && PathPrefix(` + "`" + `/v1` + "`" + `)"
service = "api"

[http.routers.web]
rule = "Host(` + "`" + `web.example.com` + "`" + `)"
service = "web"
`
	testFile := filepath.Join(tmpDir, "routers.toml")
	if err := os.WriteFile(testFile, []byte(tomlContent), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{testFile},
		"*.toml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	if len(extractions) != 3 {
		t.Fatalf("expected 3 extractions, got %d: %v", len(extractions), extractions)
	}

	found := make(map[string]string)
	for _, e := range extractions {
		found[e.Hostname] = e.Router
	}

	if found["app.example.com"] != "app" {
		t.Errorf("expected app.example.com with router app, got %v", found)
	}
	if found["api.example.com"] != "api" {
		t.Errorf("expected api.example.com with router api, got %v", found)
	}
	if found["web.example.com"] != "web" {
		t.Errorf("expected web.example.com with router web, got %v", found)
	}
}

func TestParser_DiscoverFromFiles_TOMLMiddlewareIgnored(t *testing.T) {
	tmpDir := t.TempDir()

	// TOML file with middlewares but no routers - should find nothing
	tomlContent := `
[http.middlewares.strip-prefix]
[http.middlewares.strip-prefix.stripPrefix]
prefixes = ["/api"]

[http.middlewares.rate-limit]
[http.middlewares.rate-limit.rateLimit]
average = 100
burst = 200
`
	testFile := filepath.Join(tmpDir, "middleware.toml")
	if err := os.WriteFile(testFile, []byte(tomlContent), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{testFile},
		"*.toml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	if len(extractions) != 0 {
		t.Errorf("expected 0 extractions from middleware file, got %d: %v", len(extractions), extractions)
	}
}

func TestParser_DiscoverFromFiles_TOMLMultipleHostsInRule(t *testing.T) {
	tmpDir := t.TempDir()

	tomlContent := `
[http.routers.multi]
rule = "Host(` + "`" + `app.example.com` + "`" + `) || Host(` + "`" + `www.example.com` + "`" + `)"
`
	testFile := filepath.Join(tmpDir, "multi.toml")
	if err := os.WriteFile(testFile, []byte(tomlContent), 0644); err != nil {
		t.Fatalf("failed to write test file: %v", err)
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{testFile},
		"*.toml",
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	if len(extractions) != 2 {
		t.Errorf("expected 2 extractions, got %d: %v", len(extractions), extractions)
	}

	found := make(map[string]bool)
	for _, e := range extractions {
		found[e.Hostname] = true
	}

	if !found["app.example.com"] {
		t.Error("expected to find app.example.com")
	}
	if !found["www.example.com"] {
		t.Error("expected to find www.example.com")
	}
}

func TestParser_DiscoverFromFiles_MixedYAMLAndTOML(t *testing.T) {
	tmpDir := t.TempDir()

	// Create both YAML and TOML files
	yamlContent := `
http:
  routers:
    yaml-app:
      rule: "Host(` + "`yaml.example.com`" + `)"
`
	tomlContent := `
[http.routers.toml-app]
rule = "Host(` + "`" + `toml.example.com` + "`" + `)"
`
	yamlFile := filepath.Join(tmpDir, "config.yml")
	tomlFile := filepath.Join(tmpDir, "config.toml")

	if err := os.WriteFile(yamlFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("failed to write YAML file: %v", err)
	}
	if err := os.WriteFile(tomlFile, []byte(tomlContent), 0644); err != nil {
		t.Fatalf("failed to write TOML file: %v", err)
	}

	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{tmpDir},
		"*.yml,*.yaml,*.toml", // Mixed pattern
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	if len(extractions) != 2 {
		t.Fatalf("expected 2 extractions (one YAML, one TOML), got %d: %v", len(extractions), extractions)
	}

	found := make(map[string]string)
	for _, e := range extractions {
		found[e.Hostname] = e.Router
	}

	if found["yaml.example.com"] != "yaml-app" {
		t.Errorf("expected yaml.example.com with router yaml-app, got %v", found)
	}
	if found["toml.example.com"] != "toml-app" {
		t.Errorf("expected toml.example.com with router toml-app, got %v", found)
	}
}

func TestParser_DiscoverFromFiles_TOMLPatternMatching(t *testing.T) {
	tmpDir := t.TempDir()

	// Create files with different extensions
	files := map[string]string{
		"config.yml":  `http: {routers: {a: {rule: "Host(` + "`a.example.com`" + `)"}}}`,
		"config.toml": `[http.routers.b]` + "\n" + `rule = "Host(` + "`" + `b.example.com` + "`" + `)"`,
	}

	for name, content := range files {
		path := filepath.Join(tmpDir, name)
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("failed to write %s: %v", name, err)
		}
	}

	// Test with only TOML pattern
	parser := NewParser()
	extractions, err := parser.DiscoverFromFiles(
		context.Background(),
		[]string{tmpDir},
		"*.toml", // Only TOML
	)

	if err != nil {
		t.Fatalf("DiscoverFromFiles returned error: %v", err)
	}

	// Should find exactly 1 (from .toml file only)
	if len(extractions) != 1 {
		t.Errorf("expected 1 extraction (TOML only), got %d: %v", len(extractions), extractions)
	}

	if len(extractions) > 0 && extractions[0].Hostname != "b.example.com" {
		t.Errorf("expected hostname b.example.com, got %s", extractions[0].Hostname)
	}
}

// --- entrypoint extraction (#178) ---

func TestParser_DiscoverFromFiles_YAML_NoEntrypoints_IsWildcard(t *testing.T) {
	tmpDir := t.TempDir()
	yamlContent := "http:\n" +
		"  routers:\n" +
		"    myapp:\n" +
		"      rule: \"Host(`app.example.com`)\"\n"
	testFile := filepath.Join(tmpDir, "routers.yml")
	if err := os.WriteFile(testFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	extractions, err := NewParser().DiscoverFromFiles(context.Background(), []string{testFile}, "*.yml")
	if err != nil {
		t.Fatalf("DiscoverFromFiles: %v", err)
	}
	if len(extractions) != 1 {
		t.Fatalf("expected 1 extraction, got %d", len(extractions))
	}
	if extractions[0].EntryPoint != "" {
		t.Errorf("expected wildcard entrypoint, got %q", extractions[0].EntryPoint)
	}
}

func TestParser_DiscoverFromFiles_YAML_EntrypointsFanOut(t *testing.T) {
	tmpDir := t.TempDir()
	yamlContent := "http:\n" +
		"  routers:\n" +
		"    myapp:\n" +
		"      rule: \"Host(`app.example.com`)\"\n" +
		"      entryPoints:\n" +
		"        - webA\n" +
		"        - webB\n"
	testFile := filepath.Join(tmpDir, "routers.yml")
	if err := os.WriteFile(testFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	extractions, err := NewParser().DiscoverFromFiles(context.Background(), []string{testFile}, "*.yml")
	if err != nil {
		t.Fatalf("DiscoverFromFiles: %v", err)
	}
	if len(extractions) != 2 {
		t.Fatalf("expected 2 extractions (one per entrypoint), got %d", len(extractions))
	}

	got := make(map[string]bool)
	for _, e := range extractions {
		got[e.EntryPoint] = true
	}
	if !got["webA"] || !got["webB"] {
		t.Errorf("expected both webA and webB, got %+v", got)
	}
}

func TestParser_DiscoverFromFiles_TOML_EntrypointsFanOut(t *testing.T) {
	tmpDir := t.TempDir()
	tomlContent := `[http.routers.myapp]
rule = "Host(` + "`" + `app.example.com` + "`" + `)"
entryPoints = ["webA", "webB"]
`
	testFile := filepath.Join(tmpDir, "routers.toml")
	if err := os.WriteFile(testFile, []byte(tomlContent), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	extractions, err := NewParser().DiscoverFromFiles(context.Background(), []string{testFile}, "*.toml")
	if err != nil {
		t.Fatalf("DiscoverFromFiles: %v", err)
	}
	if len(extractions) != 2 {
		t.Fatalf("expected 2 extractions, got %d", len(extractions))
	}
}

func TestParser_DiscoverFromFiles_DedupePerEntrypoint(t *testing.T) {
	// Two files declaring the same (host, entrypoint) pair should dedupe
	// to one extraction; same host on a different entrypoint must survive.
	tmpDir := t.TempDir()
	yamlA := "http:\n  routers:\n    a:\n      rule: \"Host(`app.example.com`)\"\n      entryPoints: [webA]\n"
	yamlB := "http:\n  routers:\n    b:\n      rule: \"Host(`app.example.com`)\"\n      entryPoints: [webA, webB]\n"

	if err := os.WriteFile(filepath.Join(tmpDir, "a.yml"), []byte(yamlA), 0644); err != nil {
		t.Fatalf("write a: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "b.yml"), []byte(yamlB), 0644); err != nil {
		t.Fatalf("write b: %v", err)
	}

	extractions, err := NewParser().DiscoverFromFiles(context.Background(), []string{tmpDir}, "*.yml")
	if err != nil {
		t.Fatalf("DiscoverFromFiles: %v", err)
	}
	// Expected unique pairs: (app, webA), (app, webB) — webA appears in
	// both files but should dedupe.
	if len(extractions) != 2 {
		t.Fatalf("expected 2 unique (host,entrypoint) pairs, got %d: %+v", len(extractions), extractions)
	}
}

// --- DefaultEntryPoints in static config (#180) ---

func TestParser_DiscoverFromFiles_DefaultEntryPoints_FansOut(t *testing.T) {
	tmpDir := t.TempDir()
	yamlContent := "http:\n" +
		"  routers:\n" +
		"    myapp:\n" +
		"      rule: \"Host(`app.example.com`)\"\n" // no entryPoints
	testFile := filepath.Join(tmpDir, "routers.yml")
	if err := os.WriteFile(testFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	parser := NewParser(WithParserDefaultEntryPoints([]string{"webA", "webC"}))
	extractions, err := parser.DiscoverFromFiles(context.Background(), []string{testFile}, "*.yml")
	if err != nil {
		t.Fatalf("DiscoverFromFiles: %v", err)
	}
	if len(extractions) != 2 {
		t.Fatalf("expected 2 extractions (one per default entrypoint), got %d: %+v", len(extractions), extractions)
	}
	got := make(map[string]bool)
	for _, e := range extractions {
		got[e.EntryPoint] = true
	}
	if !got["webA"] || !got["webC"] {
		t.Errorf("expected both webA and webC, got %+v", got)
	}
}

func TestParser_DiscoverFromFiles_DefaultEntryPoints_ExplicitWins(t *testing.T) {
	tmpDir := t.TempDir()
	yamlContent := "http:\n" +
		"  routers:\n" +
		"    myapp:\n" +
		"      rule: \"Host(`app.example.com`)\"\n" +
		"      entryPoints: [webB]\n"
	testFile := filepath.Join(tmpDir, "routers.yml")
	if err := os.WriteFile(testFile, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("write: %v", err)
	}

	parser := NewParser(WithParserDefaultEntryPoints([]string{"webA", "webC"}))
	extractions, err := parser.DiscoverFromFiles(context.Background(), []string{testFile}, "*.yml")
	if err != nil {
		t.Fatalf("DiscoverFromFiles: %v", err)
	}
	if len(extractions) != 1 {
		t.Fatalf("expected 1 extraction (explicit webB), got %d", len(extractions))
	}
	if extractions[0].EntryPoint != "webB" {
		t.Errorf("expected webB, got %q", extractions[0].EntryPoint)
	}
}
