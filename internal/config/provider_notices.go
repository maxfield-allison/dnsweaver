package config

import (
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"

	"github.com/maxfield-allison/dnsweaver/internal/settings"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

// providerGuideURL is the upgrade guide's table of provider changes.
const providerGuideURL = settings.GuideURL + "#provider-changes-in-40"

// ProviderNotice says what one provider instance needs before dnsweaver 4.0.
type ProviderNotice struct {
	// Provider is the instance name and Type is its provider type.
	Provider string
	Type     string

	// Action is the preparation, written as an instruction.
	Action string
}

// Message is the one-line form that --validate prints.
func (n ProviderNotice) Message() string {
	return fmt.Sprintf("%s (type: %s): %s See %s.", n.Provider, n.Type, n.Action, providerGuideURL)
}

// ProviderNotices returns one notice for each provider instance that needs
// setup before dnsweaver 4.0, in configuration order.
func (c *Config) ProviderNotices() []ProviderNotice {
	var notices []ProviderNotice
	for _, inst := range c.ProviderInstances {
		if action := upgradeAction(inst); action != "" {
			notices = append(notices, ProviderNotice{Provider: inst.Name, Type: inst.TypeName, Action: action})
		}
	}
	return notices
}

// LogProviderNotices writes one warning per notice, with the facts as
// attributes so JSON logs stay searchable.
func LogProviderNotices(logger *slog.Logger, notices []ProviderNotice) {
	for _, n := range notices {
		logger.Warn("provider needs setup before dnsweaver 4.0",
			slog.String("provider", n.Provider),
			slog.String("type", n.Type),
			slog.String("action", n.Action),
			slog.String("guide_url", providerGuideURL),
		)
	}
}

// upgradeAction returns the preparation an instance needs before 4.0, or an
// empty string when the loaded configuration shows that it needs none.
func upgradeAction(inst *ProviderInstanceConfig) string {
	stateDir := envPrefix(inst.Name) + "STATE_DIR"
	switch strings.ToLower(inst.TypeName) {
	case "powerdns":
		return "Set dnsupdate=yes in pdns.conf and let dnsweaver reach TCP port 53 on the zone's primary server."
	case "technitium":
		return "Let dnsweaver reach TCP port 53 on the Primary. Unless you set up the signing key yourself, the API token needs permission to change server settings and zone options."
	case "rfc2136":
		return rfc2136Action(inst)
	case "dnsmasq":
		return "Plan the move to a new record file: 4.0 leaves the file that 3.x wrote in place, and duplicate records can stop dnsmasq from starting."
	case "pihole":
		return piholeAction(inst, stateDir)
	case "adguard":
		return adguardAction(inst, stateDir)
	case "unifi", "ovh":
		if filepath.IsAbs(inst.ProviderConfig["STATE_DIR"]) {
			return ""
		}
		return fmt.Sprintf("Set %s to an absolute path on a persistent volume. Without it, 4.0 adds no new records to this provider.", stateDir)
	case "webhook":
		return "Update the webhook receiver before upgrading dnsweaver. With an older receiver, 4.0 can still remove records but can't add them back."
	default:
		return ""
	}
}

func rfc2136Action(inst *ProviderInstanceConfig) string {
	prefix := envPrefix(inst.Name)
	// A value this release cannot read already has its own warning.
	useTCP, err := settings.UseTCP.Read(settings.UseTCP.Name, inst.ProviderConfig[settings.UseTCP.Name], settings.UseTCP.Default)
	needsTCP := err != nil || !useTCP
	needsKey := inst.ProviderConfig["TSIG_KEY_NAME"] == ""

	var step string
	switch {
	case needsKey && needsTCP:
		step = fmt.Sprintf("Set a TSIG key and %sUSE_TCP=true.", prefix)
	case needsKey:
		step = "Set a TSIG key."
	case needsTCP:
		step = fmt.Sprintf("Set %sUSE_TCP=true.", prefix)
	default:
		return ""
	}
	return step + " Without signed updates over TCP or TLS, 4.0 adds no new records to this provider."
}

func adguardAction(inst *ProviderInstanceConfig, stateDir string) string {
	action := fmt.Sprintf("Save upgrade evidence (needs %s), and prepare one directory that both dnsweaver and AdGuard Home can reach.", stateDir)
	if inst.RecordType == provider.RecordTypeCNAME {
		action += " 4.0 cannot create a CNAME whose target is a DNS rewrite in AdGuard Home. If yours is, set RECORD_TYPE=A and set TARGET to the IP address when you move to 4.0."
	}
	return action
}

func piholeAction(inst *ProviderInstanceConfig, stateDir string) string {
	// ACCESS_MODE replaced MODE, which a YAML file may still use.
	mode := inst.ProviderConfig["ACCESS_MODE"]
	if mode == "" {
		mode = inst.ProviderConfig["MODE"]
	}
	if strings.EqualFold(mode, "file") {
		return "Plan the move to a new record file: 4.0 leaves the file that 3.x wrote in place, and Pi-hole needs a conf-file include for the new one."
	}
	// The provider itself warns that v5 API mode is going away.
	if strings.EqualFold(inst.ProviderConfig["API_VERSION"], "v5") {
		return ""
	}
	return fmt.Sprintf("If you're using the Pi-hole v6 API, save upgrade evidence (needs %s) and plan a time when nothing else writes to this Pi-hole.", stateDir)
}
