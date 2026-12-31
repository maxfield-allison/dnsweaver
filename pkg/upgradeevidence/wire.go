package upgradeevidence

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// These types define the v1 document and digest input. Keep their JSON shape
// stable across releases, independent of additions to provider.Record.
type wireDocument struct {
	wireCapture
	CaptureID string `json:"capture_id"`
	Verified  []int  `json:"verified"`
	// Earlier decoders refuse unknown fields, so a ledger without skips must
	// keep the exact bytes it had before this field existed.
	Skipped  []int `json:"skipped,omitempty"`
	Finished bool  `json:"finished"`
}

type wireCapture struct {
	Format          string          `json:"format"`
	ProducerVersion string          `json:"producer_version"`
	InstanceID      string          `json:"instance_id"`
	Identity        wireIdentity    `json:"provider"`
	Candidates      []wireCandidate `json:"candidates"`
}

type wireIdentity struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
	Zone     string `json:"zone"`
}

type wireCandidate struct {
	Section string     `json:"section"`
	Raw     []byte     `json:"raw"`
	Member  wireMember `json:"member"`
}

type wireMember struct {
	Hostname string     `json:"hostname"`
	Type     string     `json:"type"`
	Target   string     `json:"target"`
	TTL      int        `json:"ttl"`
	SRV      *wireSRV   `json:"srv,omitempty"`
	HTTPS    *wireHTTPS `json:"https,omitempty"`
	MX       *wireMX    `json:"mx,omitempty"`
}

type wireSRV struct {
	Priority uint16 `json:"priority"`
	Weight   uint16 `json:"weight"`
	Port     uint16 `json:"port"`
}

type wireHTTPS struct {
	Priority   uint16 `json:"priority"`
	TargetName string `json:"target_name"`
	ALPN       string `json:"alpn"`
}

type wireMX struct {
	Preference uint16 `json:"preference"`
}

// encoding/json accepts duplicate keys and decodes null integer array items
// as zero. Inspect progress before unmarshaling it into the v1 wire types.
func validateWireProgress(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	start, err := decoder.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("invalid upgrade evidence JSON")
	}
	var seenVerified, seenSkipped, seenFinished bool
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return errors.New("invalid upgrade evidence JSON field")
		}
		key, ok := token.(string)
		if !ok {
			return errors.New("invalid upgrade evidence JSON field")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return errors.New("invalid upgrade evidence JSON value")
		}
		switch {
		case strings.EqualFold(key, "verified"):
			if key != "verified" || seenVerified || !validWireIndices(raw) {
				return errors.New("invalid upgrade evidence verified field")
			}
			seenVerified = true
		case strings.EqualFold(key, "skipped"):
			if key != "skipped" || seenSkipped || !validWireIndices(raw) {
				return errors.New("invalid upgrade evidence skipped field")
			}
			seenSkipped = true
		case strings.EqualFold(key, "finished"):
			if key != "finished" || seenFinished || (!bytes.Equal(raw, []byte("true")) && !bytes.Equal(raw, []byte("false"))) {
				return errors.New("invalid upgrade evidence finished field")
			}
			seenFinished = true
		}
	}
	if !seenVerified || !seenFinished {
		return errors.New("missing upgrade evidence progress")
	}
	return nil
}

func validWireIndices(data []byte) bool {
	var indices []*int
	if err := json.Unmarshal(data, &indices); err != nil || indices == nil {
		return false
	}
	for _, index := range indices {
		if index == nil {
			return false
		}
	}
	return true
}

func (d document) wire() wireDocument {
	candidates := make([]wireCandidate, len(d.Candidates))
	for i, c := range d.Candidates {
		m := c.Member
		candidates[i] = wireCandidate{Section: c.Section, Raw: c.Raw, Member: wireMember{
			Hostname: m.Hostname, Type: string(m.Type), Target: m.Target, TTL: m.TTL,
			SRV: (*wireSRV)(m.SRV), HTTPS: (*wireHTTPS)(m.HTTPS), MX: (*wireMX)(m.MX),
		}}
	}
	return wireDocument{
		wireCapture: wireCapture{
			Format: d.Format, ProducerVersion: d.ProducerVersion, InstanceID: d.InstanceID,
			Identity: wireIdentity(d.Identity), Candidates: candidates,
		},
		CaptureID: d.CaptureID, Verified: d.Verified, Skipped: d.Skipped, Finished: d.Finished,
	}
}

func (w wireDocument) document() document {
	var candidates []Candidate
	if w.Candidates != nil {
		candidates = make([]Candidate, len(w.Candidates))
	}
	for i, c := range w.Candidates {
		m := c.Member
		candidates[i] = Candidate{Section: c.Section, Raw: c.Raw, Member: provider.Record{
			Hostname: m.Hostname, Type: provider.RecordType(m.Type), Target: m.Target, TTL: m.TTL,
			SRV: (*provider.SRVData)(m.SRV), HTTPS: (*provider.HTTPSData)(m.HTTPS), MX: (*provider.MXData)(m.MX),
		}}
	}
	return document{Format: w.Format, Snapshot: Snapshot{
		CaptureID: w.CaptureID, ProducerVersion: w.ProducerVersion, InstanceID: w.InstanceID,
		Identity: provider.ProviderIdentity(w.Identity), Candidates: candidates,
		Verified: w.Verified, Skipped: w.Skipped, Finished: w.Finished,
	}}
}
