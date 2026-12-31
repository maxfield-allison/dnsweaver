package dnsmasq

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const fixtureActivationCommand = "fixture-activate"

func TestSSHActivationRecoversAfterMidCommandDisconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	cfg := &Config{ConfigDir: dir, ConfigFile: "managed.conf", ReloadCommand: fixtureActivationCommand}
	if err := os.WriteFile(cfg.ConfigFilePath(), []byte("address=/app.example.test/192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	addr, key, attempts, connections := serveActivationSSH(t, dir)
	cfg.SSHHost = addr.IP.String()
	cfg.SSHPort = addr.Port
	cfg.SSHUser = "fixture"
	cfg.SSHPassword = "test-password"
	cfg.SSHStrictHostKey = true
	cfg.SSHKnownHostsFile = filepath.Join(dir, "known_hosts")
	if err := os.WriteFile(cfg.SSHKnownHostsFile, []byte(knownhosts.Line([]string{addr.String()}, key)+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.DiscardHandler)
	transport, err := newSSHTransport(ctx, cfg, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = transport.Close() }()
	client := NewClient(cfg.ConfigDir, cfg.ConfigFile, cfg.ReloadCommand, "", WithFileSystem(transport), WithCommandRunner(transport))
	backend, err := New("fixture", cfg, WithClient(client), WithProviderLogger(logger))
	if err != nil {
		t.Fatal(err)
	}

	err = backend.RetryPendingPublishWithOutcome(ctx)
	if err == nil || !strings.Contains(err.Error(), "command failed with exit code 1: fixture command started") || !backend.PublishPending() {
		t.Fatalf("lost command exit reply = %v, pending = %t", err, backend.PublishPending())
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("SSH commands before the next retry = %d, want 1", got)
	}
	if got := connections.Load(); got != 1 {
		t.Fatalf("SSH connections before the next retry = %d, want 1", got)
	}
	if err := backend.RetryPendingPublishWithOutcome(ctx); err != nil || backend.PublishPending() {
		t.Fatalf("activation on fresh connection = %v, pending = %t", err, backend.PublishPending())
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("SSH commands after recovery = %d, want 2", got)
	}
	if got := connections.Load(); got != 2 {
		t.Fatalf("SSH connections after recovery = %d, want 2", got)
	}
}

func serveActivationSSH(t *testing.T, dir string) (*net.TCPAddr, ssh.PublicKey, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if conn.User() == "fixture" && string(password) == "test-password" {
			return nil, nil
		}
		return nil, errors.New("fixture authentication failed")
	}}
	server.AddHostKey(signer)
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	var attempts, connections atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		var clients sync.WaitGroup
		defer clients.Wait()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			clients.Go(func() { handleActivationSSH(conn, server, dir, &attempts) })
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return listener.Addr().(*net.TCPAddr), signer.PublicKey(), &attempts, &connections
}

func handleActivationSSH(conn net.Conn, server *ssh.ServerConfig, dir string, attempts *atomic.Int32) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	session, channels, requests, err := ssh.NewServerConn(conn, server)
	if err != nil {
		return
	}
	defer func() { _ = session.Close() }()
	go ssh.DiscardRequests(requests)
	var handlers sync.WaitGroup
	defer handlers.Wait()
	for channel := range channels {
		if channel.ChannelType() != "session" {
			_ = channel.Reject(ssh.UnknownChannelType, "fixture accepts only session channels")
			continue
		}
		stream, incoming, err := channel.Accept()
		if err != nil {
			return
		}
		handlers.Go(func() { serveActivationChannel(conn, stream, incoming, dir, attempts) })
	}
}

func serveActivationChannel(conn io.Closer, stream ssh.Channel, incoming <-chan *ssh.Request, dir string, attempts *atomic.Int32) {
	defer func() { _ = stream.Close() }()
	for request := range incoming {
		var argument struct{ Value string }
		if err := ssh.Unmarshal(request.Payload, &argument); err != nil {
			_ = request.Reply(false, nil)
			continue
		}
		switch {
		case request.Type == "subsystem" && argument.Value == "sftp":
			server, err := sftp.NewServer(stream, sftp.ReadOnly(), sftp.WithServerWorkingDirectory(dir))
			_ = request.Reply(err == nil, nil)
			if err == nil {
				_ = server.Serve()
				_ = server.Close()
			}
			return
		case request.Type == "exec" && argument.Value == fixtureActivationCommand:
			first := attempts.Add(1) == 1
			if err := request.Reply(true, nil); err != nil {
				return
			}
			if first {
				// The exec request reached the server, but the client never gets
				// an exit status. Closing the TCP connection also drops SFTP.
				_, _ = io.WriteString(stream, "fixture command started\n")
				_ = conn.Close()
				return
			}
			_, _ = stream.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return
		default:
			_ = request.Reply(false, nil)
		}
	}
}
