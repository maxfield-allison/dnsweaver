package main

import (
	"context"
	"flag"
	"io"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/providers/webhook"
)

const (
	authValueEnvName         = "DNSWEAVER_WEBHOOK_AUTH_TOKEN"
	webhookConformanceBudget = 2 * time.Minute
)

const webhookUsage = `Usage: dnsweaver webhook conformance --url URL [flags]

Runs the protocol 2 checks against a webhook receiver and prints pass or fail
for each. It writes four reserved names and deletes them again. Run it against
a test receiver or a name the receiver keeps out of published DNS.

The credential is the complete value of --auth-header, as in the provider
settings. Put it in --auth-token-file, or in ` + authValueEnvName + `.

Exit status: 0 when every check passes, 1 when one fails or is skipped, 2 for a
usage error.

Flags:
`

// runWebhookCommand dispatches "dnsweaver webhook <command>" and returns the
// process exit code.
func runWebhookCommand(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "conformance" {
		say(stderr, "Usage: dnsweaver webhook conformance --url URL [flags]\n")
		if len(args) != 0 && (args[0] == "-h" || args[0] == "--help") {
			return exitClean
		}
		return exitUsage
	}
	return runWebhookConformance(ctx, args[1:], environ, stdout, stderr)
}

func runWebhookConformance(ctx context.Context, args, environ []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("webhook conformance", flag.ContinueOnError)
	fs.SetOutput(stderr)
	url := fs.String("url", "", "Base URL of the receiver, as in the provider's URL setting (required)")
	authHeader := fs.String("auth-header", "", "Header that carries the credential, as in AUTH_HEADER")
	authTokenFile := fs.String("auth-token-file", "", "File holding the complete header value, as in AUTH_TOKEN_FILE")
	instanceID := fs.String("instance-id", "", "Instance ID to write under; empty uses the default instance")
	probeName := fs.String("probe-name", webhook.DefaultProbeName, "Hostname the checks write, as in PROBE_NAME")
	writers := fs.Int("writers", webhook.DefaultConformanceWriters, "Concurrent writers in the race check")
	timeout := fs.Duration("timeout", 10*time.Second, "Timeout of each request")
	caFile := fs.String("tls-ca-file", "", "PEM bundle of a private CA to trust")
	skipVerify := fs.Bool("tls-skip-verify", false, "Skip certificate verification (testing only)")
	fs.Usage = func() {
		say(stderr, "%s", webhookUsage)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	if err := checkWebhookConformanceMode(environ); err != nil {
		say(stderr, "%v\n", err)
		return exitUsage
	}
	if fs.NArg() > 0 || strings.TrimSpace(*url) == "" || *writers < 2 {
		say(stderr, "--url is required, --writers must be at least 2 and no other arguments are accepted\n")
		return exitUsage
	}
	if !strings.HasPrefix(*url, "http://") && !strings.HasPrefix(*url, "https://") {
		say(stderr, "--url must start with http:// or https://\n")
		return exitUsage
	}
	token, err := webhookToken(*authHeader, *authTokenFile, environ)
	if err != nil {
		// The message names a flag or file, never the value.
		say(stderr, "%v\n", err)
		return exitUsage
	}

	httpClient := httputil.NewClient(&httputil.ClientConfig{
		Timeout: *timeout,
		TLS:     &httputil.TLSConfig{CAFile: *caFile, InsecureSkip: *skipVerify},
		Logger:  slog.New(slog.DiscardHandler),
	})
	client := webhook.NewClient(*url, *timeout, *authHeader, token,
		webhook.WithHTTPClient(httpClient),
		webhook.WithLogger(slog.New(slog.DiscardHandler)),
		webhook.WithRetries(0),
	)

	runCtx, cancel := context.WithTimeout(ctx, webhookConformanceBudget)
	defer cancel()
	results := client.Conformance(runCtx, webhook.ConformanceOptions{
		Owner:     ownedfile.Owner(*instanceID),
		ProbeName: *probeName,
		Writers:   *writers,
	})
	return printConformance(stdout, results)
}

func checkWebhookConformanceMode(environ []string) error {
	for _, spec := range []*settings.Spec{settings.ValidateOnly, settings.DryRun} {
		for _, entry := range environ {
			raw, ok := strings.CutPrefix(entry, spec.Name+"=")
			if !ok {
				continue
			}
			enabled, err := spec.ReadStrict(spec.Name, raw, spec.Default)
			if err != nil {
				return err
			}
			if enabled {
				return errUsage("webhook conformance writes DNS records and is disabled by " + spec.Name)
			}
			break
		}
	}
	return nil
}

// webhookToken returns the credential for --auth-header, read from the file or
// the environment so that it never appears in the process list.
func webhookToken(header, file string, environ []string) (string, error) {
	switch {
	case header == "" && file == "":
		return "", nil
	case header == "":
		return "", errUsage("--auth-token-file needs --auth-header")
	case file != "":
		content, err := os.ReadFile(file)
		if err != nil {
			return "", errUsage("cannot read the file named by --auth-token-file")
		}
		return strings.TrimSpace(string(content)), nil
	}
	for _, entry := range environ {
		if value, ok := strings.CutPrefix(entry, authValueEnvName+"="); ok && strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value), nil
		}
	}
	return "", errUsage("--auth-header needs --auth-token-file or " + authValueEnvName)
}

type errUsage string

func (e errUsage) Error() string { return string(e) }

func printConformance(stdout io.Writer, results []webhook.CheckResult) int {
	passed := 0
	for _, result := range results {
		switch {
		case result.Skipped:
			say(stdout, "SKIP  %s (an earlier check failed)\n", result.Name)
		case result.Err != nil:
			say(stdout, "FAIL  %s: %v\n", result.Name, result.Err)
		default:
			passed++
			say(stdout, "PASS  %s\n", result.Name)
		}
	}
	say(stdout, "%d of %d checks passed\n", passed, len(results))
	if passed != len(results) {
		return exitFindings
	}
	return exitClean
}
