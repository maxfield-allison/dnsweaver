package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/maxfield-allison/dnsweaver/pkg/dnsupdate"
	"github.com/maxfield-allison/dnsweaver/pkg/provider"
)

const (
	ownershipFixtureHost  = "app.example.test"
	ownershipFixtureOwner = "preview-owner"
	ownershipFixtureZone  = "example.test."
	ownershipFixtureKey   = "preview-key."
)

func TestOwnershipPreviewUsesFreshDiscoveryAndReadOnlyDNS(t *testing.T) {
	var changed, unselectedWorkload, providerNotReady, slowReadiness atomic.Bool
	var dockerRequests atomic.Int32
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		dockerRequests.Add(1)
		if req.Method != http.MethodGet && req.Method != http.MethodHead {
			t.Errorf("unexpected Docker method %s", req.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case req.URL.Path == "/_ping":
			w.Header().Set("API-Version", "1.52")
		case strings.HasSuffix(req.URL.Path, "/info"):
			id := "verified-daemon"
			if changed.Load() {
				id = "new-daemon"
			}
			_, _ = fmt.Fprintf(w, `{"ID":%q,"Swarm":{"LocalNodeState":"inactive"}}`, id)
		case strings.HasSuffix(req.URL.Path, "/containers/json"):
			_, _ = fmt.Fprint(w, `[{"Id":"fixture-container","Names":["/app"],"State":"running","Labels":{"dnsweaver.records.selected.hostname":"app.example.test","dnsweaver.records.selected.type":"A","dnsweaver.records.selected.target":"192.0.2.10","dnsweaver.instances":"preview"}}`)
			if unselectedWorkload.Load() {
				_, _ = fmt.Fprint(w, `,{"Id":"unselected-container","Names":["/other"],"State":"running","Labels":{"dnsweaver.hostname":"app.example.test"}}`)
			}
			_, _ = fmt.Fprint(w, "]")
		default:
			t.Errorf("unexpected Docker request %s", req.URL.Path)
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(fixture.Close)

	marker := provider.MakeMemberOwnershipValue(ownershipFixtureOwner, provider.Record{Type: "A", Target: "192.0.2.10"}, nil)
	markerName := dns.Fqdn(provider.OwnershipRecordName(ownershipFixtureHost))
	secret := base64.StdEncoding.EncodeToString([]byte("local preview fixture key"))
	markerSet := markerName + "/TXT"
	rows := map[string][]dns.RR{
		markerSet: {
			&dns.TXT{Hdr: ownershipFixtureHeader(markerName, dns.TypeTXT, 127), Txt: []string{"heritage=dnsweaver,", strings.TrimPrefix(marker, "heritage=dnsweaver,")}},
			&dns.TXT{Hdr: ownershipFixtureHeader(markerName, dns.TypeTXT, 127), Txt: []string{"unchanged ", "sibling"}},
		},
		dns.Fqdn(ownershipFixtureHost) + "/A": {
			&dns.A{Hdr: ownershipFixtureHeader(dns.Fqdn(ownershipFixtureHost), dns.TypeA, 111), A: net.ParseIP("192.0.2.10")},
			&dns.A{Hdr: ownershipFixtureHeader(dns.Fqdn(ownershipFixtureHost), dns.TypeA, 111), A: net.ParseIP("192.0.2.50")},
		},
		"_dnsweaver-catalog-0." + ownershipFixtureZone + "/TXT": {
			&dns.TXT{Hdr: ownershipFixtureHeader("_dnsweaver-catalog-0."+ownershipFixtureZone, dns.TypeTXT, 300), Txt: []string{ownershipFixtureHost}},
		},
	}
	var allowBinding atomic.Bool
	var updates atomic.Int32
	readiness := func() (int, time.Duration) {
		switch {
		case providerNotReady.Load():
			return dns.RcodeRefused, 0
		case slowReadiness.Load():
			return dns.RcodeSuccess, 12 * time.Second
		default:
			return dns.RcodeSuccess, 0
		}
	}
	server, dnsRequests := serveOwnershipPreviewDNS(t, secret, rows, "", readiness, func(req *dns.Msg) int {
		updates.Add(1)
		if !allowBinding.Load() {
			t.Error("preview or stale binding attempted a DNS update")
			return dns.RcodeRefused
		}
		if len(req.Ns) != 2 || req.Ns[0].Header().Class != dns.ClassNONE || req.Ns[1].Header().Class != dns.ClassINET ||
			req.Ns[0].Header().Name != markerName || req.Ns[1].Header().Name != markerName {
			t.Error("binding did not replace one selected marker")
			return dns.RcodeRefused
		}
		rows[markerSet][0] = req.Ns[1]
		return dns.RcodeSuccess
	})
	configPath := filepath.Join(t.TempDir(), "preview.yaml")
	if err := os.WriteFile(configPath, []byte("global: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for key, value := range map[string]string{
		"DNSWEAVER_CONFIG": configPath + ".missing", "DNSWEAVER_INSTANCES": "preview", "DNSWEAVER_PLATFORM": "docker",
		"DNSWEAVER_DOCKER_HOST": fixture.URL, "DNSWEAVER_DOCKER_MODE": "auto", "DNSWEAVER_SOURCES": "dnsweaver",
		"DNSWEAVER_INSTANCE_ID": ownershipFixtureOwner, "DNSWEAVER_OWNERSHIP_TRACKING": "true", "DNSWEAVER_OWNERSHIP_STORAGE": "legacy",
		"DNSWEAVER_DRY_RUN": "false", "DNSWEAVER_VALIDATE_ONLY": "",
		"DNSWEAVER_PREVIEW_TYPE": "rfc2136", "DNSWEAVER_PREVIEW_RECORD_TYPE": "A",
		"DNSWEAVER_PREVIEW_TARGET": "192.0.2.10", "DNSWEAVER_PREVIEW_DOMAINS": "*.example.test",
		"DNSWEAVER_PREVIEW_SERVER": server, "DNSWEAVER_PREVIEW_ZONE": ownershipFixtureZone, "DNSWEAVER_PREVIEW_TRANSPORT": "tcp",
		"DNSWEAVER_PREVIEW_REQUIRE_SELECTION": "true",
		"DNSWEAVER_PREVIEW_TSIG_KEY_NAME":     ownershipFixtureKey, "DNSWEAVER_PREVIEW_TSIG_SECRET": secret,
		"DOCKER_HOST": "", "DOCKER_TLS_VERIFY": "", "DOCKER_CERT_PATH": "", "DOCKER_API_VERSION": "",
	} {
		t.Setenv(key, value)
	}
	first := runFixtureOwnershipPreview(t, configPath)
	if first.DNSStatus != stateComplete || first.DiscoveryStatus != stateComplete || first.Endpoint != server || first.Docker == nil ||
		first.Docker.Daemon != "verified-daemon" || len(first.Markers) != 1 || first.Markers[0].Selection == "" {
		t.Fatalf("expected one verified preview candidate: %+v", first)
	}
	if got := first.Markers[0].RR; len(got.Strings) != 2 || got.Strings[0] != "heritage=dnsweaver," || got.TTL != 127 {
		t.Fatalf("preview lost TXT boundaries or TTL: %+v", got)
	}
	if first.ConfigPath != configPath || !strings.Contains(first.Markers[0].Verification, "synthesized by a wildcard") ||
		!strings.Contains(first.Markers[0].Verification, "Physical ownership is unverified") {
		t.Fatalf("preview lacks effective config path or wildcard qualification: %+v", first)
	}
	var readable bytes.Buffer
	if err := writeOwnershipPreview(&readable, first); err != nil {
		t.Fatal(err)
	}
	for _, phrase := range []string{"Provisional selection:", "Physical ownership is unverified", configPath} {
		if !strings.Contains(readable.String(), phrase) {
			t.Errorf("readable preview is missing %q", phrase)
		}
	}
	if !strings.Contains(first.Markers[0].ProposedTXT, "docker-scope=v1-") || !strings.Contains(first.Markers[0].ProposedTXT, "docker-ids=") {
		t.Fatal("preview did not identify the proposed scope and contributor")
	}
	if len(first.Contributors) != 1 || first.Contributors[0].Source != "dnsweaver" || first.Contributors[0].WorkloadID != "fixture-container" {
		t.Fatalf("preview lost Docker contributor identity: %+v", first.Contributors)
	}
	var markerSiblings, answerSiblings int
	for _, rrset := range first.RRsets {
		switch {
		case rrset.Name == markerName && rrset.Type == "TXT":
			markerSiblings = len(rrset.Records)
		case rrset.Name == dns.Fqdn(ownershipFixtureHost) && rrset.Type == "A":
			answerSiblings = len(rrset.Records)
		}
	}
	if markerSiblings != 2 || answerSiblings != 2 {
		t.Fatalf("siblings = %d TXT, %d A, want both of each", markerSiblings, answerSiblings)
	}

	changed.Store(true)
	second := runFixtureOwnershipPreview(t, configPath)
	if second.Docker == nil || second.Docker.Daemon != "new-daemon" || len(second.Markers) != 1 || second.Markers[0].Selection == first.Markers[0].Selection || second.Markers[0].Selection == "" {
		t.Fatalf("new process preview did not bind its evidence to the current Docker identity: %+v", second)
	}

	var bindOut, bindErr bytes.Buffer
	args := []string{"bind", "--provider", "preview", "--hostname", ownershipFixtureHost, "--config", configPath, "--selection", first.Markers[0].Selection}
	if code := runOwnershipCommand(t.Context(), args, &bindOut, &bindErr); code != 1 || bindOut.Len() != 0 ||
		!strings.Contains(bindErr.String(), "Selection is stale or held") {
		t.Fatalf("stale selection exit %d, stdout %q, stderr %q", code, &bindOut, &bindErr)
	}

	bindErr.Reset()
	args[len(args)-1] = second.Markers[0].Selection
	unselectedWorkload.Store(true)
	held := runFixtureOwnershipPreview(t, configPath)
	if len(held.Markers) != 1 || held.Markers[0].Selection != "" || len(held.Holds) != 1 ||
		!strings.Contains(held.Holds[0], "requires explicit selection") {
		t.Fatalf("preview accepted a second workload that lost provider selection: %+v", held)
	}
	if code := runOwnershipCommand(t.Context(), args, &bindOut, &bindErr); code != 1 || bindOut.Len() != 0 ||
		!strings.Contains(bindErr.String(), "Selection is stale or held") || updates.Load() != 0 {
		t.Fatalf("held binding exit %d, stdout %q, stderr %q, updates %d", code, &bindOut, &bindErr, updates.Load())
	}
	unselectedWorkload.Store(false)
	bindErr.Reset()
	t.Run("TXT default is rejected even with an A override", func(t *testing.T) {
		t.Setenv("DNSWEAVER_PREVIEW_RECORD_TYPE", "TXT")
		previewArgs := append([]string{"preview"}, args[1:len(args)-2]...)
		beforeDocker, beforeDNS := dockerRequests.Load(), dnsRequests.Load()
		for _, command := range [][]string{previewArgs, args} {
			var stdout, stderr bytes.Buffer
			if code := runOwnershipCommand(t.Context(), command, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
				!strings.Contains(stderr.String(), "Must be one of: A, AAAA, CNAME") {
				t.Fatalf("invalid default: %s exit %d, stdout %q, stderr %q", command[0], code, &stdout, &stderr)
			}
		}
		if dockerRequests.Load() != beforeDocker || dnsRequests.Load() != beforeDNS {
			t.Fatal("invalid default reached Docker or DNS")
		}
	})
	t.Run("provider unavailable to startup", func(t *testing.T) {
		providerNotReady.Store(true)
		t.Cleanup(func() { providerNotReady.Store(false) })
		assertReadinessHold(t, runFixtureOwnershipPreview(t, configPath))
		var stdout, stderr bytes.Buffer
		if code := runOwnershipCommand(t.Context(), args, &stdout, &stderr); code != 1 || stdout.Len() != 0 ||
			!strings.Contains(stderr.String(), "Selection is stale or held") || updates.Load() != 0 {
			t.Fatalf("held binding exit %d, stdout %q, stderr %q, updates %d", code, &stdout, &stderr, updates.Load())
		}
	})
	t.Run("slow provider readiness uses the daemon deadline", func(t *testing.T) {
		t.Setenv("DNSWEAVER_PREVIEW_TIMEOUT", "30")
		slowReadiness.Store(true)
		t.Cleanup(func() { slowReadiness.Store(false) })
		assertReadinessHold(t, runFixtureOwnershipPreview(t, configPath))
		if updates.Load() != 0 {
			t.Fatalf("preview sent %d updates", updates.Load())
		}
	})
	assertOwnershipValidationOnly(t, args, &dockerRequests, dnsRequests)

	allowBinding.Store(true)
	if code := runOwnershipCommand(t.Context(), args, &bindOut, &bindErr); code != 0 || bindErr.Len() != 0 ||
		!strings.Contains(bindOut.String(), "Bound ownership") || updates.Load() != 1 {
		t.Fatalf("selected binding exit %d, stdout %q, stderr %q, updates %d", code, &bindOut, &bindErr, updates.Load())
	}
	bindOut.Reset()
	if code := runOwnershipCommand(t.Context(), args, &bindOut, &bindErr); code != 1 || bindOut.Len() != 0 || updates.Load() != 1 {
		t.Fatalf("restarted binding exit %d, stdout %q, stderr %q, updates %d", code, &bindOut, &bindErr, updates.Load())
	}
}

func assertReadinessHold(t *testing.T, held ownershipPreview) {
	t.Helper()
	if held.DNSStatus != stateComplete || held.DiscoveryStatus != stateComplete ||
		len(held.Contributors) != 1 || held.Contributors[0].Type != provider.RecordTypeA ||
		held.Docker == nil || !strings.HasPrefix(held.Docker.ID, "legacy-v1-") ||
		len(held.Markers) != 1 || held.Markers[0].Selection != "" ||
		len(held.Holds) != 1 || !strings.Contains(held.Holds[0], "verify readiness and restart") {
		t.Fatalf("preview did not preserve evidence and hold binding in the daemon's compatibility inventory: %+v", held)
	}
}

func assertOwnershipValidationOnly(t *testing.T, bindArgs []string, dockerRequests, dnsRequests *atomic.Int32) {
	t.Helper()
	const invalid = "not-a-valid-boolean"
	for _, tc := range []struct {
		name, value, diagnostic string
	}{
		{name: "enabled", value: "true", diagnostic: "Ownership commands are disabled while DNSWEAVER_VALIDATE_ONLY is enabled"},
		{name: "invalid", value: invalid, diagnostic: "Configuration error: DNSWEAVER_VALIDATE_ONLY: invalid boolean"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("DNSWEAVER_VALIDATE_ONLY", tc.value)
			previewArgs := append([]string{"preview"}, bindArgs[1:len(bindArgs)-2]...)
			for _, args := range [][]string{previewArgs, bindArgs} {
				beforeDocker, beforeDNS := dockerRequests.Load(), dnsRequests.Load()
				var stdout, stderr bytes.Buffer
				exit := runOwnershipCommand(t.Context(), args, &stdout, &stderr)
				if exit != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.diagnostic) ||
					strings.Contains(stderr.String(), invalid) {
					t.Fatalf("%s exit = %d, stdout %q, stderr %q", args[0], exit, &stdout, &stderr)
				}
				if dockerRequests.Load() != beforeDocker || dnsRequests.Load() != beforeDNS {
					t.Errorf("%s contacted Docker or DNS during validation-only", args[0])
				}
			}
		})
	}
}

func runFixtureOwnershipPreview(t *testing.T, configPath string) ownershipPreview {
	t.Helper()
	var output, diagnostics bytes.Buffer
	args := []string{"preview", "--provider", "preview", "--hostname", ownershipFixtureHost, "--config", configPath, "--json"}
	if code := runOwnershipCommand(t.Context(), args, &output, &diagnostics); code != 0 {
		t.Fatalf("preview exit %d: %s\n%s", code, diagnostics.String(), output.String())
	}
	var result ownershipPreview
	if err := json.Unmarshal(output.Bytes(), &result); err != nil {
		t.Fatalf("decode preview: %v", err)
	}
	return result
}

func serveOwnershipPreviewDNS(t *testing.T, secret string, rows map[string][]dns.RR, refusedName string, readiness func() (int, time.Duration), update func(*dns.Msg) int) (string, *atomic.Int32) {
	t.Helper()
	listenCfg := &net.ListenConfig{}
	socket, err := listenCfg.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	stopped := make(chan error, 1)
	var state sync.Mutex
	requests := new(atomic.Int32)
	server := &dns.Server{
		Listener: socket, TsigSecret: map[string]string{ownershipFixtureKey: secret},
		MsgAcceptFunc:     func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
		NotifyStartedFunc: func() { close(ready) },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			requests.Add(1)
			if len(req.Question) != 1 {
				t.Error("expected one DNS question")
				return
			}
			q := req.Question[0]
			ping := req.Opcode == dns.OpcodeQuery && q.Name == ownershipFixtureZone && q.Qtype == dns.TypeSOA
			if req.IsTsig() == nil || w.TsigStatus() != nil {
				t.Error("expected a signed request for ownership evidence")
				return
			}
			if ping && readiness != nil {
				rcode, delay := readiness()
				reply := new(dns.Msg).SetRcode(req, rcode)
				reply.Authoritative = true
				reply.SetTsig(ownershipFixtureKey, dns.HmacSHA256, 300, time.Now().Unix())
				if delay == 0 {
					if err := w.WriteMsg(reply); err != nil {
						t.Error(err)
					}
					return
				}
				timer := time.NewTimer(delay)
				defer timer.Stop()
				select {
				case <-t.Context().Done():
				case <-timer.C:
					// The client may have already closed its timed-out connection.
					_ = w.WriteMsg(reply)
				}
				return
			}
			state.Lock()
			defer state.Unlock()
			reply := new(dns.Msg).SetReply(req)
			reply.Authoritative = true
			switch {
			case req.Opcode == dns.OpcodeUpdate && update != nil:
				reply.Rcode = update(req)
			case req.Opcode == dns.OpcodeQuery:
				reply.Answer = rows[q.Name+"/"+dns.TypeToString[q.Qtype]]
				if q.Name == refusedName {
					reply.Rcode = dns.RcodeRefused
				} else if len(reply.Answer) == 0 {
					reply.Ns = []dns.RR{&dns.SOA{
						Hdr: ownershipFixtureHeader(ownershipFixtureZone, dns.TypeSOA, 300),
						Ns:  "dns.example.test.", Mbox: "root.example.test.",
					}}
				}
			default:
				t.Error("unexpected unsigned or mutating DNS request")
				return
			}
			reply.SetTsig(ownershipFixtureKey, dns.HmacSHA256, 300, time.Now().Unix())
			if err := w.WriteMsg(reply); err != nil {
				t.Error(err)
			}
		}),
	}
	go func() { stopped <- server.ActivateAndServe() }()
	select {
	case <-ready:
	case err := <-stopped:
		t.Fatalf("start DNS fixture: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.ShutdownContext(ctx); err != nil {
			t.Error(err)
		}
		if err := <-stopped; err != nil {
			t.Error(err)
		}
	})
	return socket.Addr().String(), requests
}

func ownershipFixtureHeader(name string, typ uint16, ttl uint32) dns.RR_Header {
	return dns.RR_Header{Name: name, Rrtype: typ, Class: dns.ClassINET, Ttl: ttl}
}

func TestOwnershipPreviewDistinguishesReadFailureAndEmptyRRset(t *testing.T) {
	for _, tc := range []struct {
		name        string
		refusedName string
		want        string
	}{
		{name: "empty", want: stateComplete},
		{name: "refused", refusedName: dns.Fqdn(provider.OwnershipRecordName(ownershipFixtureHost)), want: stateUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			secret := base64.StdEncoding.EncodeToString([]byte("local preview fixture key"))
			endpoint, _ := serveOwnershipPreviewDNS(t, secret, nil, tc.refusedName, nil, nil)
			client, err := dnsupdate.NewClient(&dnsupdate.Config{
				Server: endpoint, Zone: ownershipFixtureZone, UseTCP: true,
				TSIGKeyName: ownershipFixtureKey, TSIGSecret: secret,
			})
			if err != nil {
				t.Fatal(err)
			}

			p := newOwnershipPreview("internal", "rfc2136", ownershipFixtureHost, ownershipFixtureOwner)
			p.Zone = ownershipFixtureZone
			p.inspectDNS(t.Context(), client)
			markerName := dns.Fqdn(provider.OwnershipRecordName(ownershipFixtureHost))
			if p.DNSStatus != tc.want || len(p.Markers) != 0 || len(p.RRsets) < 3 ||
				p.RRsets[2].Name != markerName || p.RRsets[2].Status != tc.want {
				t.Fatalf("preview did not reflect exact marker read status %q: %+v", tc.want, p)
			}
		})
	}
}
