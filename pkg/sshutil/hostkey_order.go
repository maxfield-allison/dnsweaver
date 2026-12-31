package sshutil

import (
	"errors"
	"net"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// errProbeKey is returned if anything tries to verify a signature with probeKey.
var errProbeKey = errors.New("probe key cannot verify signatures")

// probeKey is a public key that matches no known_hosts line. Checking it makes
// knownhosts return every key it holds for the host.
type probeKey struct{}

func (probeKey) Type() string                        { return "probe" }
func (probeKey) Marshal() []byte                     { return nil }
func (probeKey) Verify([]byte, *ssh.Signature) error { return errProbeKey }

// hostKeyAlgorithms returns the host key algorithms to offer the server, with
// the key types known_hosts lists for address ahead of the ones it does not.
//
// A server with several host keys presents the first type the client asks for.
// The library asks for ECDSA and RSA before Ed25519, so a known_hosts file that
// holds only the Ed25519 key would otherwise look like a changed key. OpenSSH
// orders its request the same way.
//
// The result only reorders the library's algorithms. Certificates stay first,
// where the library puts them, because a listed key can be a certificate
// authority. It returns nil, the library's own order, for a host that is not
// listed.
func hostKeyAlgorithms(verify ssh.HostKeyCallback, address string) []string {
	var keyErr *knownhosts.KeyError
	if !errors.As(verify(address, &net.TCPAddr{}, probeKey{}), &keyErr) || len(keyErr.Want) == 0 {
		return nil
	}

	listed := make(map[string]bool)
	for _, known := range keyErr.Want {
		keyType := known.Key.Type()
		listed[keyType] = true
		if keyType == ssh.KeyAlgoRSA {
			// One RSA key serves all three signature algorithms.
			listed[ssh.KeyAlgoRSASHA256] = true
			listed[ssh.KeyAlgoRSASHA512] = true
		}
	}

	rank := func(algorithm string) int {
		switch {
		case strings.Contains(algorithm, "-cert-"):
			return 0
		case listed[algorithm]:
			return 1
		default:
			return 2
		}
	}

	algorithms := slices.Concat(ssh.SupportedAlgorithms().HostKeys, ssh.InsecureAlgorithms().HostKeys)
	slices.SortStableFunc(algorithms, func(a, b string) int { return rank(a) - rank(b) })
	return algorithms
}
