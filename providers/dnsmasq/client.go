// Package dnsmasq implements the DNSWeaver provider interface for dnsmasq DNS server.
package dnsmasq

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
	"github.com/maxfield-allison/dnsweaver/pkg/source"
)

// dnsmasqRecord represents a parsed dnsmasq DNS record.
type dnsmasqRecord struct {
	Hostname string
	Type     provider.RecordType
	Target   string
}

// Client handles file operations and reload commands for dnsmasq.
type Client struct {
	configDir     string
	configFile    string
	reloadCommand string
	zone          string
	logger        *slog.Logger
	mu            sync.RWMutex

	// owner is the dnsweaver instance that owns the managed file. When it is
	// set the file is an owned container: its first line names the owner,
	// writes take the cross-process lock and refuse a file that is not ours,
	// and ListOwned lists the file's records. When it is empty the file is a
	// shared legacy file and none of that applies.
	owner string
	// warnedUnowned remembers which not-ours state was last logged, so a file
	// that stays foreign logs once and not on every cycle.
	warnedUnowned atomic.Int32

	// FileSystem abstraction for testing and remote (SFTP) operation.
	fs FileSystem

	// CommandRunner executes the reload command. Defaults to local exec,
	// but is replaced with an SSH-backed runner when SSH mode is enabled.
	runner CommandRunner
}

// FileSystem is the file access of an owned file: local, or over SFTP in SSH
// mode. See ownedfile.FileSystem.
type FileSystem = ownedfile.FileSystem

// osFileSystem is the FileSystem for files this process can reach directly.
type osFileSystem = ownedfile.OS

// CommandRunner abstracts command execution for testing.
type CommandRunner interface {
	Run(ctx context.Context, command string) error
}

// osCommandRunner implements CommandRunner using the real OS.
// Commands are split on whitespace and executed directly (no shell).
// This prevents command injection via the reload_command config field.
type osCommandRunner struct {
	logger *slog.Logger
}

func (r *osCommandRunner) Run(ctx context.Context, command string) error {
	r.logger.Debug("executing command", slog.String("command", command))
	args := strings.Fields(command)
	if len(args) == 0 {
		return fmt.Errorf("empty command")
	}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...) //nolint:gosec // Intentional: reload_command is operator-configured, not user input
	output, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("command failed: %w, output: %s", err, string(output))
	}
	return nil
}

// ClientOption is a functional option for configuring the Client.
type ClientOption func(*Client)

// WithLogger sets a custom logger.
func WithLogger(logger *slog.Logger) ClientOption {
	return func(c *Client) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// WithFileSystem sets a custom file system (for testing).
func WithFileSystem(fs FileSystem) ClientOption {
	return func(c *Client) {
		if fs != nil {
			c.fs = fs
		}
	}
}

// WithOwner makes the managed file an owned container for the dnsweaver
// instance with this ID: the file starts with a header naming the instance,
// writes take the cross-process lock and are refused when the header names
// anyone else or has gone, and ListOwned lists the records inside. An empty ID
// means the instance is the default one.
func WithOwner(instanceID string) ClientOption {
	return func(c *Client) {
		c.owner = ownedfile.Owner(instanceID)
	}
}

// WithCommandRunner sets a custom command runner for executing the reload
// command. When SSH mode is enabled, this is an SSH-backed runner so the
// reload executes on the remote host instead of inside the dnsweaver container.
func WithCommandRunner(runner CommandRunner) ClientOption {
	return func(c *Client) {
		if runner != nil {
			c.runner = runner
		}
	}
}

// NewClient creates a new dnsmasq client.
func NewClient(configDir, configFile, reloadCommand, zone string, opts ...ClientOption) *Client {
	c := &Client{
		configDir:     configDir,
		configFile:    configFile,
		reloadCommand: reloadCommand,
		zone:          zone,
		logger:        slog.Default(),
		fs:            osFileSystem{},
	}

	for _, opt := range opts {
		opt(c)
	}

	// Default to local command execution unless an explicit runner was provided.
	if c.runner == nil {
		c.runner = &osCommandRunner{logger: c.logger}
	}

	return c
}

// Owned reports whether the managed file is an owned container, that is,
// whether the client was given an owner.
func (c *Client) Owned() bool {
	return c.owner != ""
}

// ConfigFilePath returns the full path to the dnsweaver config file.
// The result is validated to ensure configFile doesn't escape configDir
// via path traversal (e.g., "../../etc/passwd").
func (c *Client) ConfigFilePath() string {
	fullPath := filepath.Join(c.configDir, c.configFile)
	cleanPath := filepath.Clean(fullPath)
	cleanDir := filepath.Clean(c.configDir)

	// Ensure the resolved path stays within configDir
	if !strings.HasPrefix(cleanPath, cleanDir+string(filepath.Separator)) && cleanPath != cleanDir {
		// Path traversal detected — fall back to safe default
		c.logger.Error("path traversal detected in config file path, using safe default",
			slog.String("config_dir", c.configDir),
			slog.String("config_file", c.configFile),
			slog.String("resolved", cleanPath),
		)
		return filepath.Join(cleanDir, "dnsweaver.conf")
	}

	return cleanPath
}

// Ping checks if the config directory exists and is writable.
func (c *Client) Ping(ctx context.Context) error {
	info, err := c.fs.Stat(c.configDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("config directory does not exist: %s", c.configDir)
		}
		return fmt.Errorf("checking config directory: %w", err)
	}

	if !info.IsDir() {
		return fmt.Errorf("config path is not a directory: %s", c.configDir)
	}

	return nil
}

// List reads all DNS records from the dnsweaver config file.
func (c *Client) List(ctx context.Context) ([]dnsmasqRecord, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	configPath := c.ConfigFilePath()
	content, err := c.fs.ReadFile(configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// No config file yet, return empty list
			c.logger.Debug("config file does not exist, returning empty list",
				slog.String("path", configPath))
			return nil, nil
		}
		return nil, fmt.Errorf("reading config file: %w", err)
	}

	return c.parseConfigContent(string(content))
}

// ListOwned reads the records this instance owns: those in the managed file,
// when its header names this instance. A file that is absent has none. A file
// with another instance's header, with no header (written by dnsweaver 3.x or
// by hand) or with an edited header is not this instance's, so nothing in it is
// listed and the reason is logged. An unreadable file is an error, because
// ownership is then unknown. Without an owner there is no owned set.
func (c *Client) ListOwned(ctx context.Context) ([]dnsmasqRecord, error) {
	if c.owner == "" {
		return nil, nil
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.RLock()
	defer c.mu.RUnlock()

	configPath := c.ConfigFilePath()
	content, err := c.fs.ReadFile(configPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading config file: %w", err)
	}
	inspection := ownedfile.Inspect(content, headerComment, c.owner)
	switch inspection.Status {
	case ownedfile.Ours:
		c.warnedUnowned.Store(int32(ownedfile.Ours))
		return c.parseConfigContent(string(content))
	case ownedfile.Absent:
		return nil, nil
	case ownedfile.Foreign, ownedfile.Unmarked:
	}
	if c.warnedUnowned.Swap(int32(inspection.Status)) != int32(inspection.Status) {
		c.logger.Warn("the managed file is not owned by this instance, so none of its records are treated as dnsweaver's",
			slog.String("reason", inspection.Check(configPath, c.owner).Error()))
	}
	return nil, nil
}

// parseConfigContent parses dnsmasq config content into records.
func (c *Client) parseConfigContent(content string) ([]dnsmasqRecord, error) {
	var records []dnsmasqRecord

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		record, err := c.parseLine(line)
		if err != nil {
			c.logger.Warn("failed to parse line",
				slog.String("line", line),
				slog.String("error", err.Error()))
			continue
		}

		if record != nil {
			// Filter by zone if configured
			if _, inZone := provider.ZoneRelativeName(c.zone, record.Hostname); c.zone != "" && !inZone {
				continue
			}
			records = append(records, *record)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scanning config content: %w", err)
	}

	return records, nil
}

// addressPattern matches dnsmasq address= directive.
// Format: address=/hostname/ip
var addressPattern = regexp.MustCompile(`^address=/([^/]+)/(.+)$`)

// cnamePattern matches dnsmasq cname= directive.
// Format: cname=alias,target
var cnamePattern = regexp.MustCompile(`^cname=([^,]+),(.+)$`)

// parseLine parses a single dnsmasq config line into a record.
func (c *Client) parseLine(line string) (*dnsmasqRecord, error) {
	// Try address= directive (A/AAAA records)
	if matches := addressPattern.FindStringSubmatch(line); matches != nil {
		hostname := matches[1]
		target := matches[2]

		// Determine record type from IP address format
		ip := net.ParseIP(target)
		if ip == nil {
			return nil, fmt.Errorf("invalid IP address: %s", target)
		}

		recordType := provider.RecordTypeA
		if ip.To4() == nil && ip.To16() != nil {
			recordType = provider.RecordTypeAAAA
		}

		return &dnsmasqRecord{
			Hostname: hostname,
			Type:     recordType,
			Target:   target,
		}, nil
	}

	// Try cname= directive (CNAME records)
	if matches := cnamePattern.FindStringSubmatch(line); matches != nil {
		return &dnsmasqRecord{
			Hostname: matches[1],
			Type:     provider.RecordTypeCNAME,
			Target:   matches[2],
		}, nil
	}

	// Unknown directive, skip
	return nil, nil
}

// Create adds a DNS record to the config file.
func (c *Client) Create(ctx context.Context, record dnsmasqRecord) error {
	_, err := c.createWithOutcome(ctx, record)
	return err
}

func (c *Client) createWithOutcome(ctx context.Context, record dnsmasqRecord) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if err := ctx.Err(); err != nil {
		return false, err
	}

	// Generate the new line
	newLine, err := c.formatRecord(record)
	if err != nil {
		return false, fmt.Errorf("formatting record: %w", err)
	}

	configPath := c.ConfigFilePath()
	existingContent, release, err := c.openForWrite(ctx, configPath)
	if err != nil {
		return false, err
	}
	defer release()

	// Match the same whole directives Delete would remove.
	for line := range strings.Lines(string(existingContent)) {
		if strings.TrimSpace(line) == newLine {
			c.logger.Debug("record already exists, skipping", slog.String("hostname", record.Hostname))
			return false, nil
		}
	}

	if err := c.checkAliases(configPath, existingContent, []dnsmasqRecord{record}); err != nil {
		return false, err
	}

	// Append the new record
	var newContent string
	if len(strings.TrimSpace(string(existingContent))) > 0 {
		// Ensure existing content ends with newline
		existing := string(existingContent)
		if !strings.HasSuffix(existing, "\n") {
			existing += "\n"
		}
		newContent = existing + newLine + "\n"
	} else {
		// New file, add header comment
		newContent = c.fileHeader() + newLine + "\n"
	}

	if err := ctx.Err(); err != nil {
		return false, err
	}

	// Write updated content
	provider.ReportWrite(ctx)
	if err := c.fs.WriteFileAtomic(configPath, []byte(newContent), 0644); err != nil {
		return false, &uncertainWrite{before: existingContent, after: []byte(newContent), cause: err}
	}

	c.logger.Debug("created record",
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)),
		slog.String("target", record.Target))

	return true, nil
}

// Delete removes a DNS record from the config file.
func (c *Client) Delete(ctx context.Context, record dnsmasqRecord) error {
	_, err := c.deleteWithOutcome(ctx, record)
	return err
}

func (c *Client) deleteWithOutcome(ctx context.Context, record dnsmasqRecord) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	configPath := c.ConfigFilePath()
	// A file that does not exist has nothing to delete, and needs no lock.
	if _, err := c.fs.ReadFile(configPath); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("reading config file: %w", err)
	}

	// Generate the line to remove
	targetLine, err := c.formatRecord(record)
	if err != nil {
		return false, fmt.Errorf("formatting record: %w", err)
	}

	content, release, err := c.openForWrite(ctx, configPath)
	if err != nil {
		return false, err
	}
	defer release()

	// Remove matching lines
	var newLines []string
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	removed := false
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == targetLine {
			removed = true
			continue
		}
		newLines = append(newLines, line)
	}

	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("scanning config content: %w", err)
	}

	if !removed {
		c.logger.Debug("record not found, nothing to delete",
			slog.String("hostname", record.Hostname))
		return false, nil
	}

	// Write updated content
	newContent := strings.Join(newLines, "\n")
	if len(newLines) > 0 && !strings.HasSuffix(newContent, "\n") {
		newContent += "\n"
	}

	provider.ReportWrite(ctx)
	if err := c.fs.WriteFileAtomic(configPath, []byte(newContent), 0644); err != nil {
		return false, &uncertainWrite{before: content, after: []byte(newContent), cause: err}
	}

	c.logger.Debug("deleted record",
		slog.String("hostname", record.Hostname),
		slog.String("type", string(record.Type)))

	return true, nil
}

// openForWrite starts one read-modify-write of the managed file. It creates the
// directory, takes the cross-process lock when the file is owned, reads the
// file, and refuses one that this instance does not own. The caller writes
// while holding the lock and calls release when finished. A file that does not
// exist yet reads as empty.
func (c *Client) openForWrite(ctx context.Context, configPath string) (content []byte, release func(), err error) {
	if mkdirErr := c.fs.MkdirAll(c.configDir, 0755); mkdirErr != nil {
		return nil, nil, fmt.Errorf("creating config directory: %w", mkdirErr)
	}
	release = func() {}
	if c.owner != "" {
		unlock, lockErr := c.fs.Lock(ctx, configPath)
		if lockErr != nil {
			return nil, nil, fmt.Errorf("locking config file: %w", lockErr)
		}
		release = func() {
			if unlockErr := unlock(); unlockErr != nil {
				c.logger.Warn("could not release the config file lock", slog.String("error", unlockErr.Error()))
			}
		}
	}
	content, err = c.fs.ReadFile(configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		release()
		return nil, nil, fmt.Errorf("reading config file: %w", err)
	}
	if c.owner != "" {
		if checkErr := ownedfile.Inspect(content, headerComment, c.owner).Check(configPath, c.owner); checkErr != nil {
			release()
			return nil, nil, checkErr
		}
	}
	return content, release, nil
}

// formatRecord formats a record as a dnsmasq config line.
func (c *Client) formatRecord(record dnsmasqRecord) (string, error) {
	if err := source.ValidateHostname(record.Hostname); err != nil {
		return "", fmt.Errorf("invalid record hostname: %w", err)
	}

	switch record.Type {
	case provider.RecordTypeA:
		ip := net.ParseIP(record.Target)
		if ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("record type A target must be an IPv4 address")
		}
		// address=/hostname/ip
		return fmt.Sprintf("address=/%s/%s", record.Hostname, record.Target), nil
	case provider.RecordTypeAAAA:
		ip := net.ParseIP(record.Target)
		if ip == nil || ip.To4() != nil {
			return "", fmt.Errorf("record type AAAA target must be an IPv6 address")
		}
		// address=/hostname/ip
		return fmt.Sprintf("address=/%s/%s", record.Hostname, record.Target), nil
	case provider.RecordTypeCNAME:
		if record.Target == "*" || strings.HasPrefix(record.Target, "*.") {
			return "", fmt.Errorf("record type CNAME target must not be a wildcard")
		}
		if err := source.ValidateHostname(record.Target); err != nil {
			return "", fmt.Errorf("record type CNAME target must be a hostname: %w", err)
		}
		// cname=alias,target
		return fmt.Sprintf("cname=%s,%s", record.Hostname, record.Target), nil
	default:
		return "", fmt.Errorf("unsupported record type: %s", record.Type)
	}
}

// headerComment is the comment marker of a dnsmasq config file.
const headerComment = "#"

// fileHeader returns the header comment for the config file. An owned file
// starts with the line that names its owner.
func (c *Client) fileHeader() string {
	var owner string
	if c.owner != "" {
		owner = ownedfile.HeaderLine(headerComment, c.owner) + "\n"
	}
	return owner + `# Managed by dnsweaver - DO NOT EDIT MANUALLY
# This file is automatically generated and any manual changes will be overwritten.
# See https://github.com/maxfield-allison/dnsweaver for more information.

`
}

// Reload signals dnsmasq to reload its configuration.
// The reload command runs via the configured CommandRunner: locally by
// default, or on the remote host over SSH when SSH mode is enabled.
func (c *Client) Reload(ctx context.Context) error {
	return c.runner.Run(ctx, c.reloadCommand)
}

// ReloadWithRunner signals dnsmasq to reload using a custom runner.
func (c *Client) ReloadWithRunner(ctx context.Context, runner CommandRunner) error {
	return runner.Run(ctx, c.reloadCommand)
}

// WriteRecords writes multiple records to the config file, replacing existing content.
func (c *Client) WriteRecords(ctx context.Context, records []dnsmasqRecord) error {
	c.mu.Lock()
	defer c.mu.Unlock()

	var lines []string
	for _, record := range records {
		line, err := c.formatRecord(record)
		if err != nil {
			return fmt.Errorf("formatting record %q: %w", record.Hostname, err)
		}
		lines = append(lines, line)
	}

	content := c.fileHeader() + strings.Join(lines, "\n")
	if len(lines) > 0 {
		content += "\n"
	}

	configPath := c.ConfigFilePath()
	_, release, err := c.openForWrite(ctx, configPath)
	if err != nil {
		return err
	}
	defer release()

	if err := c.checkAliases(configPath, nil, records); err != nil {
		return err
	}

	provider.ReportWrite(ctx)
	if err := c.fs.WriteFileAtomic(configPath, []byte(content), 0644); err != nil {
		return fmt.Errorf("writing config file: %w", err)
	}

	c.logger.Debug("wrote records",
		slog.String("path", configPath),
		slog.Int("count", len(records)))

	return nil
}

// ReadAll reads the entire config file content.
func (c *Client) ReadAll(ctx context.Context) (io.Reader, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()

	content, err := c.fs.ReadFile(c.ConfigFilePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return strings.NewReader(""), nil
		}
		return nil, err
	}

	return strings.NewReader(string(content)), nil
}
