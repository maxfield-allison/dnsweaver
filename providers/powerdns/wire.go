package powerdns

import (
	"fmt"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// toWireRecord converts a record to the form a DNS UPDATE carries. The name is
// absolute within the zone, and a record without a TTL takes the instance TTL.
func (p *Provider) toWireRecord(record provider.Record) (dnsupdate.Record, error) {
	if err := p.ReservedWorkloadName(record.Hostname); err != nil {
		return dnsupdate.Record{}, err
	}
	return dnsupdate.WireRecord(record, p.zone, p.ttl)
}

// ReservedWorkloadName keeps the startup check separate from workload records.
func (p *Provider) ReservedWorkloadName(name string) error {
	if strings.EqualFold(p.absoluteName(name), p.absoluteName(probeName)) {
		return fmt.Errorf("hostname %s is reserved for the PowerDNS startup check", name)
	}
	return nil
}

// absoluteName returns the fully qualified name of a record in this zone.
func (p *Provider) absoluteName(hostname string) string {
	return dnsupdate.AbsoluteName(p.zone, hostname)
}
