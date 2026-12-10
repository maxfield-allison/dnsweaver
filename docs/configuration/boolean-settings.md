# Boolean settings

The tables list each environment setting, its default and how 3.x handles an
unrecognized value. For settings such as `DNSWEAVER_DRY_RUN`, a typo leaves the configured
value in effect.

dnsweaver 4.0 reads every boolean the same way: `true`, `false`, `1`, `0`, `yes`, `no`,
`on` and `off`, in any case, and a value it does not recognize stops startup. The last column
shows how 3.x reads each setting. From 3.7.0, check the startup or validation warnings for values
that 4.0 will read differently or reject. An error that prevents configuration loading appears
before the warning list. Use [`dnsweaver config check`](../upgrading/4.0.md#check-your-configuration)
to check `.env` and Compose files.

## Reference

<!-- BEGIN GENERATED: boolean settings (go test ./internal/settings -run TestDocsTableIsCurrent -update) -->

#### Global settings

| Variable | Default | What it does | dnsweaver 3.x reads |
|---|---|---|---|
| `DNSWEAVER_LOG_COMPRESS` | `true` | Compress rotated log files. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_DRY_RUN` | `false` | Log the changes dnsweaver would make without writing any DNS record. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_CLEANUP_ORPHANS` | `true` | Delete DNS records when their workloads are removed. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_CLEANUP_ON_STOP` | `true` | Docker: delete DNS records when a container stops, not only when it is removed. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_OWNERSHIP_TRACKING` | `true` | Track record ownership with TXT records. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_ADOPT_EXISTING` | `false` | Global default for adopting existing DNS records that dnsweaver did not create. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_K8S_WATCH_INGRESS` | `true` | Kubernetes: watch Ingress resources. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_K8S_WATCH_INGRESSROUTE` | `true` | Kubernetes: watch Traefik IngressRoute resources. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_K8S_WATCH_HTTPROUTE` | `true` | Kubernetes: watch Gateway API HTTPRoute resources. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_K8S_WATCH_SERVICES` | `false` | Kubernetes: watch Service resources (opt-in, can be noisy). | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY` | `false` | Proxmox VE: skip TLS certificate verification. Prefer a CA file. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_PROXMOX_VERIFY_TLS` | `true` | Deprecated, inverted alias of DNSWEAVER_PROXMOX_TLS_SKIP_VERIFY: false skips verification. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_INCUS_ALL_PROJECTS` | `false` | Incus: watch every project. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_INCUS_TLS_SKIP_VERIFY` | `false` | Incus: skip TLS certificate verification. Prefer a CA file or a pinned fingerprint. | Same spellings as 4.0. An unrecognized value leaves the current setting in effect. See the Default column if you haven't configured it elsewhere. |
| `DNSWEAVER_HEALTH_ALLOW_NETWORK` | `false` | Allow the management listener to bind a non-loopback address. | Same as 4.0 |
| `DNSWEAVER_VALIDATE_ONLY` | `false` | Validate the configuration and exit instead of running. | True for `1`, `true`, `yes`; any other value is false |

#### Per-provider settings

Write each as `DNSWEAVER_{NAME}_` followed by the key, where `{NAME}` is the instance name in upper case with dashes turned into underscores.

| Variable | Default | What it does | dnsweaver 3.x reads |
|---|---|---|---|
| `DNSWEAVER_{NAME}_ADOPT_EXISTING` | Inherits `DNSWEAVER_ADOPT_EXISTING` | Adopt existing DNS records for this provider instance; overrides the global setting. | Same as 4.0 |
| `DNSWEAVER_{NAME}_ADOPT_EXISTING_ALLOW_OVERRIDES` | `false` | Let workload labels turn adoption on for this provider instance. | Same as 4.0 |
| `DNSWEAVER_{NAME}_TLS_SKIP_VERIFY` | `false` | Skip TLS certificate verification for this provider. Prefer a CA file. | Accepts the 4.0 spellings. If the effective value is invalid, `--validate` warns and can succeed. At startup, dnsweaver queues the affected provider for retry. |
| `DNSWEAVER_{NAME}_INSECURE_SKIP_VERIFY` | `false` | Deprecated alias of TLS_SKIP_VERIFY. | Accepts the 4.0 spellings. If the effective value is invalid, `--validate` warns and can succeed. At startup, dnsweaver queues the affected provider for retry. |
| `DNSWEAVER_{NAME}_PROXIED` | `true` | Cloudflare: proxy new records through Cloudflare. | True for `true`, `1`, `yes`, `on`; any other value is false |
| `DNSWEAVER_{NAME}_AUTO_HTTPS_RECORDS` | `true` | Technitium: create a companion HTTPS record next to each address record. | True for `true`, `1`; any other value is false |
| `DNSWEAVER_{NAME}_USE_TCP` | `false` | RFC 2136: send updates over TCP instead of UDP. | True for `true`, `1`; any other value is false |
| `DNSWEAVER_{NAME}_SSH_STRICT_HOST_KEY_CHECKING` | `true` | Require a known-hosts file for dnsmasq SSH connections | True for `true`; false for `false`; any other value is ignored and the default stays |

<!-- END GENERATED: boolean settings -->
