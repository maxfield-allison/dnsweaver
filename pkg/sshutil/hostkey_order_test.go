package sshutil

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// newTestHostSigners returns one host key of each type a stock OpenSSH server
// generates.
func newTestHostSigners(t *testing.T) map[string]ssh.Signer {
	t.Helper()
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating Ed25519 key: %v", err)
	}
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating ECDSA key: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generating RSA key: %v", err)
	}

	signers := make(map[string]ssh.Signer)
	for name, key := range map[string]crypto.Signer{"Ed25519": ed25519Key, "ECDSA": ecdsaKey, "RSA": rsaKey} {
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatalf("creating %s signer: %v", name, err)
		}
		signers[name] = signer
	}
	return signers
}

// startTestSSHServer accepts password logins on a loopback port, presenting all
// the given host keys, and returns the port. A command that is a number exits
// with that status, and any other command ends without reporting one.
func startTestSSHServer(t *testing.T, hostKeys map[string]ssh.Signer) int {
	t.Helper()
	serverConfig := &ssh.ServerConfig{
		PasswordCallback: func(ssh.ConnMetadata, []byte) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	for _, signer := range hostKeys {
		serverConfig.AddHostKey(signer)
	}

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listening: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })

	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return // The test closed the listener.
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_, channels, requests, err := ssh.NewServerConn(conn, serverConfig)
				if err != nil {
					return // The client refused the host key.
				}
				go ssh.DiscardRequests(requests)
				for channel := range channels {
					go serveTestSSHCommand(channel)
				}
			}()
		}
	}()

	return listener.Addr().(*net.TCPAddr).Port
}

func serveTestSSHCommand(channel ssh.NewChannel) {
	stream, requests, err := channel.Accept()
	if err != nil {
		return // The client disconnected.
	}
	defer func() { _ = stream.Close() }()
	for request := range requests {
		var command struct{ Value string }
		if request.Type != "exec" || ssh.Unmarshal(request.Payload, &command) != nil {
			_ = request.Reply(false, nil)
			continue
		}
		_ = request.Reply(true, nil)
		if status, err := strconv.ParseUint(command.Value, 10, 32); err == nil {
			_, _ = stream.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
		}
		return
	}
}

// newTestClient returns a client for a loopback server whose known_hosts file
// holds only the given key.
func newTestClient(t *testing.T, port int, known ssh.PublicKey) *Client {
	t.Helper()
	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	client, err := NewClient(&Config{
		Host:                  "127.0.0.1",
		Port:                  port,
		User:                  "test",
		Password:              "test",
		StrictHostKeyChecking: true,
		HostKeyCallback:       writeKnownHosts(t, map[string]ssh.PublicKey{address: known}),
	})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func connectWithKnownHost(t *testing.T, port int, known ssh.PublicKey) error {
	t.Helper()
	client := newTestClient(t, port, known)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	return client.Connect(ctx)
}

// A server with several host keys must be accepted whichever one of them
// known_hosts holds.
func TestConnect_KnownHostsListsOneOfSeveralKeys(t *testing.T) {
	signers := newTestHostSigners(t)
	port := startTestSSHServer(t, signers)

	for name, signer := range signers {
		t.Run(name, func(t *testing.T) {
			if err := connectWithKnownHost(t, port, signer.PublicKey()); err != nil {
				t.Errorf("Connect() with only the %s key listed: %v", name, err)
			}
		})
	}
}

func TestConnect_ChangedHostKeyIsRefused(t *testing.T) {
	port := startTestSSHServer(t, newTestHostSigners(t))

	for name, signer := range newTestHostSigners(t) {
		t.Run(name, func(t *testing.T) {
			err := connectWithKnownHost(t, port, signer.PublicKey())
			if err == nil {
				t.Fatal("Connect() accepted a host key that is not in known_hosts")
			}
			if !strings.Contains(err.Error(), "presented key does not match known_hosts") {
				t.Errorf("Connect() error = %v, want a key mismatch", err)
			}
		})
	}
}

func TestHostKeyAlgorithms(t *testing.T) {
	signers := newTestHostSigners(t)
	verify, err := knownhosts.New(writeKnownHosts(t, map[string]ssh.PublicKey{
		"dns.example.com:22": signers["RSA"].PublicKey(),
	}))
	if err != nil {
		t.Fatalf("knownhosts.New() error = %v", err)
	}

	if got := hostKeyAlgorithms(verify, "other.example.com:22"); got != nil {
		t.Errorf("unlisted host: got %v, want nil for the library's order", got)
	}

	got := hostKeyAlgorithms(verify, "dns.example.com:22")
	firstPlain := slices.IndexFunc(got, func(a string) bool { return !strings.Contains(a, "-cert-") })
	if firstPlain < 1 {
		t.Fatalf("got %v, want certificates first", got)
	}
	plain := got[firstPlain:]
	if slices.ContainsFunc(plain, func(a string) bool { return strings.Contains(a, "-cert-") }) {
		t.Errorf("got %v, want every certificate ahead of the plain keys", got)
	}
	want := []string{ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSA}
	if len(plain) < len(want) || !slices.Equal(plain[:len(want)], want) {
		t.Errorf("plain keys start with %v, want %v", plain, want)
	}
	if !slices.Contains(plain, ssh.KeyAlgoED25519) {
		t.Errorf("got %v, want the unlisted types kept", got)
	}
}
