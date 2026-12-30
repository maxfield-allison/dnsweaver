// Package rfc2136 implements the DNSWeaver provider interface for RFC 2136 Dynamic DNS updates.
//
// Reconciliation requires shared-secret HMAC TSIG over TCP or verified TLS
// to insert a new address or CNAME on the authoritative DNS server.
// Secure-only Active Directory zones require GSS-TSIG, which this provider does not implement.
//
// # Features
//
//   - Native RFC 2136 Dynamic DNS support
//   - TSIG authentication (HMAC-SHA256, HMAC-SHA512, HMAC-MD5)
//   - Record types: A, AAAA, CNAME, TXT, SRV
//   - Atomic update operations via native DNS UPDATE
//   - UDP, TCP or verified DNS over TLS
//   - Ownership tracking via TXT records
//
// # Limitations
//
//   - [Provider.List] queries the dnsweaver catalog and ownership TXT records. It does
//     not enumerate the entire zone and does not use AXFR.
//   - Secure-only Active Directory DNS zones require GSS-TSIG, which this provider
//     does not implement.
//   - NSD does not implement RFC 2136 updates.
//
// # Configuration
//
// The provider is configured via environment variables:
//
//	# Required
//	DNSWEAVER_BIND_TYPE=rfc2136
//	DNSWEAVER_BIND_SERVER=ns1.example.com:53
//	DNSWEAVER_BIND_ZONE=example.com.
//	DNSWEAVER_BIND_DOMAINS=*.example.com
//
//	# New A, AAAA and CNAME records
//	DNSWEAVER_BIND_TRANSPORT=tcp
//	DNSWEAVER_BIND_TSIG_KEY_NAME=dnsweaver.
//	DNSWEAVER_BIND_TSIG_SECRET_FILE=/run/secrets/tsig-key  # Docker secrets pattern
//	DNSWEAVER_BIND_TSIG_ALGORITHM=hmac-sha256
//
//	# Optional
//	DNSWEAVER_BIND_TTL=300
//	DNSWEAVER_BIND_TIMEOUT=10
//
// # Usage
//
// The provider is registered with the provider registry using the Factory function:
//
//	registry.RegisterFactory("rfc2136", rfc2136.Factory())
//
// # When to Use RFC 2136 vs API Providers
//
// Choose RFC 2136 when:
//   - Your DNS server supports RFC 2136 with compatible authentication
//   - You want a single provider configuration for multiple RFC 2136 servers
//   - You prefer using the industry-standard DNS protocol
//   - You need fine-grained TSIG-based authentication
//
// Choose dedicated API providers when:
//   - The provider offers richer features (Cloudflare proxy mode, etc.)
//   - Your server uses an API for updates
//   - You prefer REST/HTTP over the DNS protocol
package rfc2136
