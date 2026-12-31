---
title: Automatic DNS records for containers, VMs & clusters
description: Configure hostname discovery, DNS providers and split-horizon routing in dnsweaver.
---

# dnsweaver

**Automatic DNS records for containers, VMs & clusters.**

dnsweaver reads hostnames from eight source types, including separate Caddy label and API sources. A container label or a Proxmox VM can declare a DNS record. Its creation and cleanup depend on the provider’s write and ownership rules. The same labels can route a name to internal and external DNS for **split-horizon** deployments.

![Hostnames from several sources flow through dnsweaver to DNS providers](assets/brand/flow-light.svg#only-light){ .dnsw-flow }
![Hostnames from several sources flow through dnsweaver to DNS providers](assets/brand/flow-dark.svg#only-dark){ .dnsw-flow }

[Route 53](providers/route53.md) is new in 4.0 and has not yet been tested against a live hosted zone.

---

## Key Features

<div class="grid cards" markdown>

-   :material-dns:{ .lg .middle } **Multi-Provider Support**

    ---

    Route different domains to different DNS providers. Twelve established providers: Technitium, Cloudflare, OVHcloud, AdGuard Home, RFC 2136, PowerDNS, OPNsense, pfSense, UniFi Network, Pi-hole, dnsmasq, and webhook. 4.0 adds [Route 53](providers/route53.md).

    [:octicons-arrow-right-24: Providers](providers/index.md)

-   :material-sync:{ .lg .middle } **Split-Horizon DNS**

    ---

    Create internal and external records from the same container labels automatically. One label, multiple zones.

    [:octicons-arrow-right-24: Split-Horizon Guide](deployment/split-horizon.md)

-   :material-source-branch:{ .lg .middle } **Eight Sources**

    ---

    Traefik, Caddy labels, the Caddy Admin API, nginx-proxy, native labels, Kubernetes, Proxmox VE, and Incus. Configure discovery with `DNSWEAVER_SOURCES`.

    [:octicons-arrow-right-24: Sources Overview](sources/index.md)

-   :material-server:{ .lg .middle } **Proxmox VE**

    ---

    Auto-creates A records for VMs and LXC containers by polling the PVE API. Filter by node, tag, or VM state.

    [:octicons-arrow-right-24: Proxmox Source](sources/proxmox.md)

-   :material-cube-outline:{ .lg .middle } **Incus**

    ---

    Auto-creates A records for Incus system containers and VMs over a local socket or remote HTTPS.

    [:octicons-arrow-right-24: Incus Source](sources/incus.md)

-   :material-chart-line:{ .lg .middle } **Observable**

    ---

    Prometheus metrics, health endpoints, and structured logging built-in. Know what's happening.

    [:octicons-arrow-right-24: Observability](observability.md)

</div>

## How It Works

```mermaid
flowchart LR
    subgraph sources["Sources"]
        direction TB
        A["Docker / Swarm<br/>Traefik · Caddy · nginx labels"]
        D["Kubernetes<br/>Ingress · HTTPRoute · Service"]
        P["Proxmox VE · Incus<br/>VMs · LXC"]
    end

    subgraph engine["dnsweaver"]
        direction TB
        W["Watch<br/>events"] --> M["Match hostname<br/>to domain patterns"] --> R["Reconcile<br/>desired vs. live"]
    end

    subgraph providers["DNS providers · split-horizon"]
        direction TB
        INT["Internal<br/>Technitium · Pi-hole · AdGuard"]
        EXT["External<br/>Cloudflare · OVH · RFC 2136"]
    end

    A --> W
    D --> W
    P --> W
    R -->|create / update / delete| INT
    R -->|create / update / delete| EXT
```

=== "Docker / Swarm"

    1. A container starts with a Traefik label:

        ```yaml
        labels:
          - "traefik.http.routers.myapp.rule=Host(`myapp.home.example.com`)" # (1)!
        ```

        1. dnsweaver extracts hostnames from Traefik router labels and native `dnsweaver.*` labels

    2. dnsweaver extracts the hostname and matches it against configured provider domain patterns

    3. With the required write permissions and insertion support, the matching provider creates the record:
        - **A record**: `myapp.home.example.com → 192.0.2.100`
        - **CNAME in a separate DNS view**: `myapp.home.example.com → proxy.example.com`

    4. When the container stops, the DNS record is automatically cleaned up

=== "Kubernetes"

    1. An Ingress, IngressRoute, HTTPRoute, or annotated Service is created:

        ```yaml
        apiVersion: networking.k8s.io/v1
        kind: Ingress
        metadata:
          name: myapp
        spec:
          rules:
            - host: myapp.home.example.com # (1)!
        ```

        1. dnsweaver watches Ingress, IngressRoute (Traefik CRD), HTTPRoute (Gateway API) resources, and Services with `DNSWEAVER_K8S_WATCH_SERVICES=true` (off by default)

    2. dnsweaver extracts the hostname and matches it against configured provider domain patterns

    3. With the required write permissions and insertion support, the matching provider creates the record:
        - **A record**: `myapp.home.example.com → 192.0.2.100`
        - **CNAME in a separate DNS view**: `myapp.home.example.com → proxy.example.com`

    4. When the resource is deleted, the DNS record is automatically cleaned up

=== "Proxmox VE"

    1. A VM or LXC container is running with a QEMU guest agent (or LXC network configured):

        ```bash
        # VM example: qm set 100 --name myvm --tags web # (1)!
        ```

        1. dnsweaver polls the PVE API and discovers VMs via QEMU guest agent IPs or LXC container IPs from net0 config

    2. dnsweaver extracts the VM or LXC hostname and IP, then matches against configured provider domain patterns

    3. With the required write permissions and insertion support, the matching provider creates the record:
        - **A record**: `myvm.home.example.com → 192.0.2.10`

    4. When the VM or LXC is stopped or deleted, the DNS record is automatically cleaned up

=== "Incus"

    1. An Incus system container or VM is running with a resolvable IP:

        ```bash
        # Example: incus launch images:debian/12 myinstance # (1)!
        ```

        1. dnsweaver polls the Incus API (local socket or remote HTTPS) and discovers instances via their network state

    2. dnsweaver extracts the instance hostname and IP, then matches against configured provider domain patterns

    3. With the required write permissions and insertion support, the matching provider creates the record:
        - **A record**: `myinstance.home.example.com → 192.0.2.20`

    4. When the instance is stopped or deleted, the DNS record is automatically cleaned up

## Quick Start

=== "Docker Compose"

    ```yaml
    services:
      dnsweaver:
        image: ${DNSWEAVER_IMAGE:?Set the dnsweaver 4.0 image}
        environment:
          - DNSWEAVER_INSTANCES=internal-dns # (1)!
          - DNSWEAVER_INTERNAL_DNS_TYPE=technitium # (2)!
          - DNSWEAVER_INTERNAL_DNS_URL=http://dns.internal:5380
          - DNSWEAVER_INTERNAL_DNS_TOKEN_FILE=/run/secrets/technitium_token
          - DNSWEAVER_INTERNAL_DNS_ZONE=home.example.com
          - DNSWEAVER_INTERNAL_DNS_RECORD_TYPE=A
          - DNSWEAVER_INTERNAL_DNS_TARGET=192.0.2.100 # (3)!
          - DNSWEAVER_INTERNAL_DNS_DOMAINS=*.home.example.com # (4)!
        volumes:
          - /var/run/docker.sock:/var/run/docker.sock:ro
        secrets:
          - technitium_token
    secrets:
      technitium_token:
        file: ./technitium_token.txt
    ```

    1. Comma-separated list of provider instance names
    2. Choose a [provider type](providers/index.md#provider-comparison) that can create the requested records.
    3. Target IP for A records (or CNAME target hostname)
    4. Domain patterns to match—wildcards supported

    Configure [Technitium’s DNS UPDATE prerequisites](providers/technitium.md) before starting dnsweaver.

=== "Kubernetes (Helm)"

    Save the example as `values.yaml`. Leave `image.tag` empty to use the image pinned by
    the published chart.

    ```yaml
    config:
      providers:
        - name: internal-dns
          type: technitium
          record_type: A
          target: 192.0.2.100
          domains: ["*.home.example.com"]
          config:
            url: http://dns.internal:5380
            zone: home.example.com
    extraEnv:
      - name: DNSWEAVER_INTERNAL_DNS_TOKEN
        valueFrom:
          secretKeyRef:
            name: dnsweaver-credentials
            key: technitium-token
    ```

    Create the namespace and Secret as shown in the [Kubernetes deployment guide](deployment/kubernetes.md#credentials), then install the published 3.7.1 chart.

    ```bash
    helm install dnsweaver oci://ghcr.io/maxfield-allison/charts/dnsweaver \
      --version 3.7.1 --namespace dnsweaver -f values.yaml
    ```

    To try a chart from a candidate checkout, follow [Test a release candidate](upgrading/4.0.md#test-a-release-candidate).

=== "Kubernetes (Kustomize)"

    Create an overlay that uses
    `https://github.com/maxfield-allison/dnsweaver/deploy/kustomize/base?ref=v3.7.1` and pin the image to
    `maxamill/dnsweaver:v3.7.1`. Configure a provider in the ConfigMap and its credentials in a Secret
    before applying the overlay.

    ```bash
    kubectl apply -k ./my-overlay
    ```

    See the [Kubernetes deployment guide](deployment/kubernetes.md).

[:octicons-arrow-right-24: Getting Started](getting-started.md){ .md-button .md-button--primary }
[:octicons-arrow-right-24: Configuration](configuration/environment.md){ .md-button }

## Supported Providers

See the [provider comparison](providers/index.md#provider-comparison) for write
prerequisites and the workload record types each provider can create.

---

## Why dnsweaver?

| | dnsweaver | external-dns | docker-dns-gen |
| :--- | :---: | :---: | :---: |
| Docker support | :material-check: | :material-close: | :material-check: |
| Kubernetes support | :material-check: | :material-check: | :material-close: |
| Proxmox VE support | :material-check: | :material-close: | :material-close: |
| Incus support | :material-check: | :material-close: | :material-close: |
| Multiple providers | :material-check: | :material-close: | :material-close: |
| Split-horizon DNS | :material-check: | :material-close: | :material-close: |
| Self-hosted DNS focus | :material-check: | :material-close: | :material-close: |
| No CRDs required | :material-check: | :material-close: | N/A |

## Next Steps

<div class="grid cards" markdown>

-   :material-rocket-launch:{ .lg .middle } **Getting Started**

    ---

    Install and configure dnsweaver in minutes — Docker or Kubernetes.

    [:octicons-arrow-right-24: Quick Start Guide](getting-started.md)

-   :material-cog:{ .lg .middle } **Configuration**

    ---

    Environment variables, YAML config, and secrets reference.

    [:octicons-arrow-right-24: Configuration Docs](configuration/environment.md)

-   :material-server:{ .lg .middle } **Deployment Guides**

    ---

    Production-ready configs for Docker Compose, Swarm, and Kubernetes.

    [:octicons-arrow-right-24: Deployment](deployment/index.md)

-   :material-transit-connection-variant:{ .lg .middle } **Split-Horizon DNS**

    ---

    Internal + external records from one config.

    [:octicons-arrow-right-24: Split-Horizon Guide](deployment/split-horizon.md)

</div>
