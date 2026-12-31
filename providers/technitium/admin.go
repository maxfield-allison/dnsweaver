package technitium

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

// The calls below read and prepare what a signed DNS UPDATE needs: the server's
// TSIG keys, its cluster role and the zone's dynamic-update policy. Record data
// is only read through the API; every record write is a DNS UPDATE.

// tsigKey is a TSIG key as settings/get lists it.
type tsigKey struct {
	Name         string `json:"keyName"`
	SharedSecret string `json:"sharedSecret"`
	Algorithm    string `json:"algorithmName"`
}

// clusterNode is one member of a Technitium cluster, as settings/get lists it.
type clusterNode struct {
	Name        string   `json:"name"`
	URL         string   `json:"url"`
	IPAddresses []string `json:"ipAddresses"`
	// Type is "Primary" or "Secondary".
	Type string `json:"type"`
	// State is "Self" for the node that answered, and its link state otherwise.
	State string `json:"state"`
}

// serverSettings is the part of settings/get that update setup reads.
type serverSettings struct {
	Version            string        `json:"version"`
	TSIGKeys           []tsigKey     `json:"tsigKeys"`
	ClusterInitialized bool          `json:"clusterInitialized"`
	ClusterNodes       []clusterNode `json:"clusterNodes"`
}

// Dynamic-update modes of a zone, as zones/options/get spells them.
const (
	updateModeDeny = "Deny"
	// updateModeAllow lets any client update, subject to the zone's security
	// policies. A zone with policies refuses an update that is not signed by a
	// key a policy allows (checked on 15.6).
	updateModeAllow = "Allow"
)

// updatePolicy is one row of a zone's update security policy: a key may change
// the listed record types at a name, or below it with a leading "*.".
type updatePolicy struct {
	KeyName      string   `json:"tsigKeyName"`
	Domain       string   `json:"domain"`
	AllowedTypes []string `json:"allowedTypes"`
}

// zoneOptions is the part of zones/options/get that update setup reads.
type zoneOptions struct {
	Name             string         `json:"name"`
	Type             string         `json:"type"`
	Disabled         bool           `json:"disabled"`
	Update           string         `json:"update"`
	UpdateNetworkACL []string       `json:"updateNetworkACL"`
	UpdatePolicies   []updatePolicy `json:"updateSecurityPolicies"`
}

// GetSettings returns the server settings that update setup reads.
func (c *Client) GetSettings(ctx context.Context) (*serverSettings, error) {
	resp, err := c.doRequest(ctx, "/api/settings/get", nil)
	if err != nil {
		return nil, fmt.Errorf("reading server settings: %w", err)
	}
	var settings serverSettings
	if err := json.Unmarshal(resp.Response, &settings); err != nil {
		return nil, fmt.Errorf("parsing server settings: %w", err)
	}
	return &settings, nil
}

// SetTSIGKeys replaces the server's whole TSIG key list. settings/set takes the
// full list and drops any key it does not carry (checked on 15.6), so a caller
// that adds a key must send every key it read.
func (c *Client) SetTSIGKeys(ctx context.Context, keys []tsigKey) error {
	rows := make([]string, 0, len(keys)*3)
	secrets := make([]string, 0, len(keys))
	for _, key := range keys {
		rows = append(rows, key.Name, key.SharedSecret, key.Algorithm)
		secrets = append(secrets, key.SharedSecret)
	}
	params := url.Values{}
	params.Set("tsigKeys", strings.Join(rows, "|"))
	if _, err := c.doForm(ctx, "/api/settings/set", params); err != nil {
		// The answer to a rejected write can repeat the secrets that were sent.
		return fmt.Errorf("setting TSIG keys: %w", httputil.RedactRequestError(err, secrets...))
	}
	return nil
}

// GetZoneOptions returns the zone's dynamic-update settings.
func (c *Client) GetZoneOptions(ctx context.Context, zone string) (*zoneOptions, error) {
	params := url.Values{}
	params.Set("zone", zone)
	resp, err := c.doRequest(ctx, "/api/zones/options/get", params)
	if err != nil {
		return nil, fmt.Errorf("reading options of zone %s: %w", zone, err)
	}
	var options zoneOptions
	if err := json.Unmarshal(resp.Response, &options); err != nil {
		return nil, fmt.Errorf("parsing options of zone %s: %w", zone, err)
	}
	return &options, nil
}

// SetZoneUpdatePolicies replaces the zone's update security policy rows. When
// mode is not empty it sets the update mode too. zones/options/set leaves every
// option it is not given as it was.
func (c *Client) SetZoneUpdatePolicies(ctx context.Context, zone, mode string, policies []updatePolicy) error {
	rows := make([]string, 0, len(policies)*3)
	for _, policy := range policies {
		rows = append(rows, policy.KeyName, policy.Domain, strings.Join(policy.AllowedTypes, ","))
	}
	params := url.Values{}
	params.Set("zone", zone)
	params.Set("updateSecurityPolicies", strings.Join(rows, "|"))
	if mode != "" {
		params.Set("update", mode)
	}
	if _, err := c.doForm(ctx, "/api/zones/options/set", params); err != nil {
		return fmt.Errorf("setting the update policy of zone %s: %w", zone, err)
	}
	return nil
}
