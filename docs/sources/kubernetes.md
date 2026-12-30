---
title: Kubernetes Source
description: Automatic hostname extraction from Kubernetes Ingress, IngressRoute, HTTPRoute, and Service resources
icon: material/kubernetes
---

# Kubernetes Source

The Kubernetes source extracts hostnames from Kubernetes networking resources. It works with the Kubernetes watcher to automatically detect DNS-relevant hostnames from your cluster workloads.

## How It Works

```mermaid
flowchart LR
    A["Kubernetes API"] -->|"Watch (informer)"| B["Resource Watcher"]
    B -->|"Ingress / IngressRoute /<br/>HTTPRoute / Service"| C["Extract Hostnames"]
    C -->|"Apply annotations<br/>(record type, target, etc.)"| D["Kubernetes Source"]
    D --> E["Reconciler → DNS"]
```

1. **Informer-based watcher** monitors K8s resources via the API server
2. **Resource converters** extract hostnames from each resource type's spec
3. **K8s source** reads the pre-extracted hostnames and applies annotation-based RecordHints
4. **Reconciler** matches hostnames to DNS providers and creates/updates records

## Supported Resources

| Resource | API Group | Version | Hostname Source |
| :------- | :-------- | :------ | :-------------- |
| Ingress | `networking.k8s.io` | `v1` | `.spec.rules[].host` and `.spec.tls[].hosts[]` |
| IngressRoute | `traefik.io` | `v1alpha1` | `Host()` matcher in `.spec.routes[].match` |
| HTTPRoute | `gateway.networking.k8s.io` | `v1` | `.spec.hostnames[]` |
| Service | _(core)_ | `v1` | `external-dns.alpha.kubernetes.io/hostname`, `dnsweaver.dev/hostname`, `dnsweaver.dev/hostnames` annotations |

Ingress, IngressRoute and HTTPRoute are watched by default. Service watching is off by default: set `DNSWEAVER_K8S_WATCH_SERVICES=true` or `kubernetes.watch_services: true`.

## Configuration

Enable the Kubernetes source in your config:

```yaml
platform: kubernetes  # or "both" for Docker + K8s

sources:
  - name: dnsweaver    # Native dnsweaver.dev/* annotation labels
  - name: kubernetes   # K8s hostname extraction from resource specs
```

Or via environment variables:

```bash
DNSWEAVER_PLATFORM=kubernetes
DNSWEAVER_SOURCES=dnsweaver,kubernetes
```

!!! tip "Auto-registration"
    When `platform` is set to `kubernetes` or `both`, the kubernetes source is
    **automatically registered** even if not listed in `sources` or `DNSWEAVER_SOURCES`.
    You only need to list it explicitly if you want to control source ordering.

## Annotations

The Kubernetes source reads `dnsweaver.dev/*` annotations from resources to override DNS record behavior:

### Reference

| Annotation | Type | Default | Description |
| :--------- | :--- | :------ | :---------- |
| `dnsweaver.dev/enabled` | `bool` | `true` | Set to `"false"` to skip this resource entirely |
| `dnsweaver.dev/record-type` | `string` | _(from provider)_ | Override record type: `A`, `AAAA`, `CNAME`, `TXT`. For SRV or MX, use `dnsweaver.dev/records.<name>.*` with the `dnsweaver` source |
| `dnsweaver.dev/target` | `string` | _(from provider)_ | Override DNS target (IP or hostname) |
| `dnsweaver.dev/ttl` | `int` | _(from provider)_ | Override TTL in seconds |
| `dnsweaver.dev/provider` | `string` | _(auto-matched)_ | Route to a specific DNS provider by name |
| `dnsweaver.dev/instances` | `string` | _(all eligible)_ | Comma-separated provider instances that receive the resource's hostnames. See [Multiple Instances](../configuration/multi-instance.md) |
| `dnsweaver.dev/proxied` | `bool` | _(from provider)_ | Enable Cloudflare proxy for this record |
| `dnsweaver.dev/adopt` | `bool` | _(from provider/global policy)_ | Enable or disable existing-record adoption for every hostname on this resource. Enabling requires the matching provider's `ADOPT_EXISTING_ALLOW_OVERRIDES` gate. Disabling is always honored. |

### Behavior

- **Annotations are optional** — resources without annotations are processed normally using provider defaults
- **`dnsweaver.dev/enabled`** defaults to `true` when absent; explicitly set `"false"` to exclude a resource
- **RecordHints are per-hostname** — all hostnames from a resource inherit the same annotations
- **Provider matching** — if `dnsweaver.dev/provider` is set, only that provider handles the record; otherwise, normal domain-matching applies
- **Multiple sources** — the `kubernetes` source reads hostnames from Kubernetes resources and applies the override annotations above. The `dnsweaver` source reads `dnsweaver.dev/hostname`, `dnsweaver.dev/hostnames` and named records under `dnsweaver.dev/records.*`. On its own, the native source supports `ttl` and `proxied` on simple hostnames and uses per-record settings for named records. When both sources discover the same simple hostname on the same Kubernetes resource, an explicit `dnsweaver.dev/provider` annotation governs the duplicate regardless of source order. Named records keep their own routing. This rule applies only to Kubernetes resources discovered by both sources.
- **`dnsweaver.dev/proxied` applies to existing records too**: changing the annotation (or the Cloudflare instance's `PROXIED` default) updates a record that already exists on the next reconciliation, rather than only taking effect on creation

### Upgrading with both sources enabled

Before upgrading, inventory the existing DNS records and their ownership markers on each provider. Run the new version with `DNSWEAVER_DRY_RUN=true` against your configuration and review the planned changes for names restricted by `dnsweaver.dev/provider`. Use the inventory to check the actual answer and ownership at the intended provider.

If an earlier version wrote the same hostname to another provider, orphan cleanup may retire the exact record it owns there and its ownership marker once DNSweaver verifies the intended destination. Ownership and provider checks still apply, and incomplete discovery can hold cleanup. With `DNSWEAVER_CLEANUP_ORPHANS=false`, the old record and marker remain. See [Multiple Instances](../configuration/multi-instance.md) for ownership and route change limits.

### Examples

#### Standard Ingress (no annotations needed)

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: my-app
spec:
  rules:
    - host: app.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: my-app
                port:
                  number: 80
```

dnsweaver automatically extracts `app.example.com` and creates a DNS record using the matching provider's defaults.

#### Override Target and Provider

```yaml
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: internal-app
  annotations:
    dnsweaver.dev/target: "192.0.2.100"
    dnsweaver.dev/provider: "internal-dns"
    dnsweaver.dev/record-type: "A"
spec:
  entryPoints:
    - websecure
  routes:
    - match: Host(`app.internal.home.example.com`)
      kind: Rule
      services:
        - name: internal-app
          port: 80
```

#### Disable for a Specific Resource

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: excluded-app
  annotations:
    dnsweaver.dev/enabled: "false"
spec:
  rules:
    - host: skip.example.com
      # ...
```

#### Cloudflare Proxy

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: public-app
  annotations:
    dnsweaver.dev/provider: "cloudflare"
    dnsweaver.dev/proxied: "true"
    dnsweaver.dev/record-type: "CNAME"
    dnsweaver.dev/target: "lb.example.com"
spec:
  rules:
    - host: public.example.com
      # ...
```

## Router Attribution

Each extracted hostname includes a router identifier for debugging:

| Resource Type | Router Format | Example |
| :------------ | :------------ | :------ |
| Ingress | `ingress:namespace/name` | `ingress:default/my-app` |
| IngressRoute | `ingressroute:namespace/name` | `ingressroute:traefik/dashboard` |
| HTTPRoute | `httproute:namespace/name` | `httproute:gateway/api-route` |
| Service | `k8s-service:namespace/name` | `k8s-service:default/my-svc` |

## Filtering

### Namespace Filter

Limit watching to specific namespaces:

```yaml
kubernetes:
  namespaces:
    - production
    - staging
```

### Label Selector

Only process resources matching a label selector:

```yaml
kubernetes:
  label_selector: "app.kubernetes.io/managed-by=helm"
```

### Annotation Filter

Only process resources with a specific annotation:

```yaml
kubernetes:
  annotation_filter: "dnsweaver.dev/enabled=true"
```

!!! note "Annotation filter vs dnsweaver.dev/enabled"
    The `annotation_filter` config filters at the **watcher level** (resources without the annotation are never seen). The `dnsweaver.dev/enabled` annotation filters at the **source level** (resources are watched but skipped during extraction). Use `annotation_filter` for hard opt-in; use `dnsweaver.dev/enabled: "false"` for selective opt-out.
