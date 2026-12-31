package powerdns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

// The calls below read and prepare what a signed DNS UPDATE needs: the server's
// dnsupdate switch, a TSIG key, and the zone's update metadata. Record data is
// only read here; every record write is a DNS UPDATE.

// Zone metadata kinds PowerDNS consults before it accepts an UPDATE.
const (
	// metaTSIGAllowUpdate lists the TSIG key names allowed to update the zone.
	metaTSIGAllowUpdate = "TSIG-ALLOW-DNSUPDATE"
	// metaAllowUpdateFrom lists the source networks allowed to update the zone.
	// PowerDNS requires it beside the key: the source has to match this list or
	// the server-wide one.
	metaAllowUpdateFrom = "ALLOW-DNSUPDATE-FROM"
)

// serverAllowUpdateFrom is the server-wide source list in pdns.conf. Its
// default is loopback only.
const serverAllowUpdateFrom = "allow-dnsupdate-from"

// anySource lists every IPv4 and IPv6 address. It is set only on a zone that
// has no source list, while the server-wide list admits loopback only, and only
// beside a TSIG key requirement, so the signature is what decides who may update.
var anySource = []string{"0.0.0.0/0", "::/0"}

// tsigKey is a TSIG key as the API returns it. Key is empty in list responses.
type tsigKey struct {
	Name      string `json:"name"`
	ID        string `json:"id,omitempty"`
	Algorithm string `json:"algorithm"`
	Key       string `json:"key,omitempty"`
}

// metadataEntry is one zone metadata item.
type metadataEntry struct {
	Kind     string   `json:"kind"`
	Metadata []string `json:"metadata"`
}

type serverSetting struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

func (c *Client) serverPath() string {
	return fmt.Sprintf("/api/%s/servers/%s", apiVersion, url.PathEscape(c.serverID))
}

// ServerSetting returns one setting of the running server. found is false when
// the server does not list it; the caller treats an error as "cannot tell".
func (c *Client) ServerSetting(ctx context.Context, name string) (value string, found bool, err error) {
	body, err := c.doRequest(ctx, http.MethodGet, c.serverPath()+"/config", nil)
	if err != nil {
		return "", false, err
	}
	var all []serverSetting
	if err := json.Unmarshal(body, &all); err != nil {
		return "", false, fmt.Errorf("parsing server config: %w", err)
	}
	for _, s := range all {
		if s.Name == name {
			return s.Value, true, nil
		}
	}
	return "", false, nil
}

// GetTSIGKey returns the named key with its secret, or nil when PowerDNS has no
// such key. The API returns a key's secret only to an authorized client, which
// is how dnsweaver finds it again after a restart.
func (c *Client) GetTSIGKey(ctx context.Context, name string) (*tsigKey, error) {
	body, err := c.doRequest(ctx, http.MethodGet, c.serverPath()+"/tsigkeys/"+url.PathEscape(name), nil)
	if errors.Is(err, errZoneNotFound) {
		// mapError reads every 404 as a missing zone; on this path it is a missing key.
		return nil, nil //nolint:nilnil // an absent key is an answer, not a failure
	}
	if err != nil {
		return nil, err
	}
	var key tsigKey
	if err := json.Unmarshal(body, &key); err != nil {
		return nil, fmt.Errorf("parsing TSIG key: %w", err)
	}
	return &key, nil
}

// CreateTSIGKey creates a key. An empty secret lets PowerDNS generate one.
func (c *Client) CreateTSIGKey(ctx context.Context, name, algorithm, secret string) (*tsigKey, error) {
	payload, err := json.Marshal(tsigKey{Name: strings.TrimSuffix(name, "."), Algorithm: algorithm, Key: secret})
	if err != nil {
		return nil, fmt.Errorf("marshaling TSIG key: %w", err)
	}
	body, err := c.doRequest(ctx, http.MethodPost, c.serverPath()+"/tsigkeys", bytes.NewReader(payload))
	if err != nil {
		// The answer to a rejected create can repeat the secret that was sent.
		return nil, httputil.RedactRequestError(err, secret)
	}
	var key tsigKey
	if err := json.Unmarshal(body, &key); err != nil {
		return nil, fmt.Errorf("parsing created TSIG key: %w", err)
	}
	return &key, nil
}

// GetZoneMetadata returns the values of one metadata kind; none means unset.
func (c *Client) GetZoneMetadata(ctx context.Context, zone, kind string) ([]string, error) {
	body, err := c.doRequest(ctx, http.MethodGet, c.zonePath(zone)+"/metadata/"+url.PathEscape(kind), nil)
	if err != nil {
		return nil, err
	}
	var entry metadataEntry
	if err := json.Unmarshal(body, &entry); err != nil {
		return nil, fmt.Errorf("parsing zone metadata: %w", err)
	}
	return entry.Metadata, nil
}

// SetZoneMetadata replaces all values of one metadata kind.
func (c *Client) SetZoneMetadata(ctx context.Context, zone, kind string, values []string) error {
	payload, err := json.Marshal(metadataEntry{Kind: kind, Metadata: values})
	if err != nil {
		return fmt.Errorf("marshaling zone metadata: %w", err)
	}
	_, err = c.doRequest(ctx, http.MethodPut, c.zonePath(zone)+"/metadata/"+url.PathEscape(kind), bytes.NewReader(payload))
	return err
}

// GetRRset filters locally. PowerDNS 4.9.20 omits disabled records from
// name-filtered responses, including disabled siblings of an enabled record.
func (c *Client) GetRRset(ctx context.Context, zone, name, rtype string) (*rrset, error) {
	z, err := c.GetZone(ctx, zone)
	if err != nil {
		return nil, err
	}
	return z.findRRset(name, rtype), nil
}

func (z *zoneResponse) findRRset(name, rtype string) *rrset {
	for i := range z.RRsets {
		if strings.EqualFold(z.RRsets[i].Name, name) && strings.EqualFold(z.RRsets[i].Type, rtype) {
			return &z.RRsets[i]
		}
	}
	return nil
}
