package technitium

import (
	"testing"

	"github.com/maxfield-allison/dnsweaver/internal/testutil"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

func TestTechnitiumOwnershipMigrationConformance(t *testing.T) {
	f := newFakeTechnitium(t)
	testutil.RunOwnershipMigrationConformance(t, func(t *testing.T, owner, storage string) provider.Provider {
		return testutil.OwnershipRegistryProvider(t, owner, storage, "technitium", Factory(),
			map[string]string{
				"URL": f.httpURL, "TOKEN": fakeToken, "ZONE": "example.com",
				"DNSUPDATE_SERVER": f.dnsAddr,
			})
	})
}
