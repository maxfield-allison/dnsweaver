package powerdns

import (
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestPowerDNSOwnershipMigrationConformance(t *testing.T) {
	f := newFakePDNS(t)
	testutil.RunOwnershipMigrationConformance(t, func(t *testing.T, owner, storage string) provider.Provider {
		return testutil.OwnershipRegistryProvider(t, owner, storage, "powerdns", Factory(),
			map[string]string{
				"URL": f.httpURL, "API_KEY": "api-key", "ZONE": "example.com",
				"DNSUPDATE_SERVER": f.dnsAddr,
			})
	})
}
