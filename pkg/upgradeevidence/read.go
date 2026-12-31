package upgradeevidence

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/ownedfile"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// ReadSnapshot validates and reads one atomically published ledger snapshot.
// It creates no file or directory and takes no writer lock. Use Verify for
// adoption so evidence and its checkpoint are rechecked under the lock.
func ReadSnapshot(path, instanceID string, identity provider.ProviderIdentity) (Snapshot, error) {
	if strings.TrimSpace(path) == "" || !validLabel(instanceID) || !validIdentity(identity) {
		return Snapshot{}, errors.New("invalid upgrade evidence path, instance ID or provider identity")
	}
	ledger := &Ledger{path: filepath.Clean(path), instanceID: instanceID, identity: identity, fs: ownedfile.OS{}}
	doc, err := ledger.read()
	return doc.Snapshot, err
}
