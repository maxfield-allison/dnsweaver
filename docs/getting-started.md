---
title: Getting Started
description: Install dnsweaver and set up automatic DNS records for containers, VMs and clusters in minutes. First provider configuration and your first auto-created record.
---

# Getting Started

This guide walks you through installing dnsweaver and setting up your first DNS provider on Docker or Kubernetes.

## Prerequisites

=== "Docker"

    - Docker (standalone or Swarm mode)
    - A supported DNS provider with API access
    - Container labels using Traefik-style `Host()` rules (or [native dnsweaver labels](sources/native-labels.md))

=== "Kubernetes"

    - Kubernetes 1.26+ cluster
    - Helm 3+ or kubectl with Kustomize
    - A supported DNS provider with API access
    - Ingress, IngressRoute (Traefik CRD), HTTPRoute (Gateway API), or annotated Service resources

## Installation

=== "Docker"

    ### Docker Hub

    ```bash
    docker pull maxamill/dnsweaver:v3
    ```

    ### GitHub Container Registry

    ```bash
    docker pull ghcr.io/maxfield-allison/dnsweaver:v3
    ```

    !!! tip "Pin the version"
        `v3` follows the newest 3.x release and stays on 3.x after dnsweaver 4.0 ships, while
        `latest` moves to 4.0. For production, pin an exact version tag such as `v3.7.1`, or its
        digest, and update on purpose. To test a particular release
        candidate, pull its exact tag, such as `v4.0.0-rc.2`. See
        [Pin the version](upgrading/4.0.md#pin-the-version).

=== "Homebrew"

    ```bash
    brew install dnsweaver
    ```

    This installs the `dnsweaver` program on macOS or Linux. You start it yourself, with the same
    environment variables or a [YAML file](configuration/index.md).

    !!! tip "Pin the version"
        `brew upgrade` installs the newest version, also across major versions. Run
        `brew pin dnsweaver` to keep the one you have.

=== "Kubernetes (Helm)"

    Create the namespace and Secret as shown in the [Kubernetes deployment guide](deployment/kubernetes.md#credentials). Save the Helm values from [Minimal Example](#minimal-example) as `values.yaml`.

    Install the published 3.7.1 chart. Leave `image.tag` empty to use the chart's `appVersion`.

    ```bash
    helm install dnsweaver oci://ghcr.io/maxfield-allison/charts/dnsweaver \
      --version 3.7.1 --namespace dnsweaver -f values.yaml
    ```

    To try a chart from a candidate checkout, follow [Test a release candidate](upgrading/4.0.md#test-a-release-candidate).

=== "Kubernetes (Kustomize)"

    Follow [Quick Start (Kustomize)](deployment/kubernetes.md#quick-start-kustomize) to configure your provider and add the Secret reference before applying the base.

### Supported Architectures

- `linux/amd64`
- `linux/arm64`

## Basic Configuration

dnsweaver is configured via environment variables (Docker) or a combination of environment variables, ConfigMaps, and Secrets (Kubernetes). The key concepts:

1. **Instances** - Named configurations that connect to DNS providers
2. **Domain patterns** - Which hostnames each instance manages
3. **Record types** - What DNS records to create (A, AAAA, CNAME)

### Minimal Example

=== "Docker Compose"

    ```yaml
    services:
      dnsweaver:
        image: maxamill/dnsweaver:v3
        restart: unless-stopped
        environment:
          # Define your instance name
          - DNSWEAVER_INSTANCES=my-dns

          # Configure the instance
          - DNSWEAVER_MY_DNS_TYPE=technitium
          - DNSWEAVER_MY_DNS_URL=http://dns-server:5380
          - DNSWEAVER_MY_DNS_TOKEN=your-api-token
          - DNSWEAVER_MY_DNS_ZONE=example.com
          - DNSWEAVER_MY_DNS_RECORD_TYPE=A
          - DNSWEAVER_MY_DNS_TARGET=192.0.2.100
          - DNSWEAVER_MY_DNS_DOMAINS=*.example.com

          # Uncomment the next line to preview DNS changes on the first run.
          # - DNSWEAVER_DRY_RUN=true
        volumes:
          - /var/run/docker.sock:/var/run/docker.sock:ro
    ```

    With dnsweaver 4.0, configure [Technitium's DNS UPDATE prerequisites](providers/technitium.md) before you start it.

=== "Kubernetes (Helm values)"

    ```yaml
    # values.yaml
    config:
      providers:
        - name: my-dns
          type: technitium
          domains:
            - "*.example.com"
          record_type: A
          target: "192.0.2.100"
          config:
            url: http://dns-server.dns.svc:5380
            zone: example.com

    extraEnv:
      - name: DNSWEAVER_MY_DNS_TOKEN
        valueFrom:
          secretKeyRef:
            name: dnsweaver-credentials
            key: technitium-token
    ```

=== "Kubernetes (raw manifest)"

    Create the namespace, ServiceAccount, RBAC binding, and credentials Secret before applying this Deployment. See the [Kubernetes deployment guide](deployment/kubernetes.md).

    ```yaml
    apiVersion: apps/v1
    kind: Deployment
    metadata:
      name: dnsweaver
      namespace: dnsweaver
    spec:
      replicas: 1
      strategy:
        type: Recreate
      selector:
        matchLabels:
          app: dnsweaver
      template:
        metadata:
          labels:
            app: dnsweaver
        spec:
          serviceAccountName: dnsweaver
          containers:
            - name: dnsweaver
              image: maxamill/dnsweaver:v3
              env:
                - name: DNSWEAVER_PLATFORM
                  value: kubernetes
                - name: DNSWEAVER_INSTANCES
                  value: "my-dns"
                - name: DNSWEAVER_MY_DNS_TYPE
                  value: "technitium"
                - name: DNSWEAVER_MY_DNS_URL
                  value: "http://dns-server.dns.svc:5380"
                - name: DNSWEAVER_MY_DNS_ZONE
                  value: "example.com"
                - name: DNSWEAVER_MY_DNS_RECORD_TYPE
                  value: "A"
                - name: DNSWEAVER_MY_DNS_TARGET
                  value: "192.0.2.100"
                - name: DNSWEAVER_MY_DNS_DOMAINS
                  value: "*.example.com"
                - name: DNSWEAVER_MY_DNS_TOKEN
                  valueFrom:
                    secretKeyRef:
                      name: dnsweaver-credentials
                      key: technitium-token
    ```

### How Instance Names Work

Instance names are arbitrary identifiers you choose. They become environment variable prefixes:

| Instance Name | Environment Variable Prefix |
|---------------|----------------------------|
| `internal-dns` | `DNSWEAVER_INTERNAL_DNS_*` |
| `cloudflare` | `DNSWEAVER_CLOUDFLARE_*` |
| `my-dns` | `DNSWEAVER_MY_DNS_*` |

!!! note
    Dashes (`-`) in instance names become underscores (`_`) in environment variables.

## Using Secrets

For production deployments, avoid passing credentials as plain environment variables.

=== "Docker Secrets"

    Use the `_FILE` suffix to read credentials from Docker secrets:

    ```yaml
    services:
      dnsweaver:
        image: maxamill/dnsweaver:v3
        environment:
          - DNSWEAVER_INSTANCES=internal-dns
          - DNSWEAVER_INTERNAL_DNS_TYPE=technitium
          - DNSWEAVER_INTERNAL_DNS_URL=http://dns-server:5380
          - DNSWEAVER_INTERNAL_DNS_TOKEN_FILE=/run/secrets/dns_token  # Note: _FILE suffix
          - DNSWEAVER_INTERNAL_DNS_ZONE=example.com
          - DNSWEAVER_INTERNAL_DNS_RECORD_TYPE=A
          - DNSWEAVER_INTERNAL_DNS_TARGET=192.0.2.100
          - DNSWEAVER_INTERNAL_DNS_DOMAINS=*.example.com
        volumes:
          - /var/run/docker.sock:/var/run/docker.sock:ro
        secrets:
          - dns_token

    secrets:
      dns_token:
        file: ./secrets/dns_token
    ```

=== "Kubernetes Secrets"

    Reference Kubernetes Secrets via `secretKeyRef`:

    ```yaml
    env:
      - name: DNSWEAVER_INTERNAL_DNS_TOKEN
        valueFrom:
          secretKeyRef:
            name: dnsweaver-credentials
            key: technitium-token
    ```

    Or mount as a file and use the `_FILE` suffix:

    ```yaml
    env:
      - name: DNSWEAVER_INTERNAL_DNS_TOKEN_FILE
        value: /etc/dnsweaver/secrets/technitium-token
    volumeMounts:
      - name: credentials
        mountPath: /etc/dnsweaver/secrets
        readOnly: true
    ```

See [Secrets Management](configuration/secrets.md) for more details.

## How It Works

Once dnsweaver is running, DNS records track the lifecycle of your workloads
automatically:

```mermaid
sequenceDiagram
    participant C as Container / Resource
    participant D as dnsweaver
    participant P as DNS provider
    C->>D: starts with a hostname label / annotation
    D->>D: extract hostname, match domain patterns
    D->>P: create record (A / CNAME / ...)
    Note over D,P: record stays in sync while the workload runs
    C->>D: stops or is deleted
    D->>P: delete record (ownership-tracked)
```

Records that dnsweaver created are tracked so it only ever modifies or removes
its own entries by default. [Existing-record adoption](configuration/environment.md#existing-record-adoption) is an opt-in.

## Verify It's Working

=== "Docker"

    1. **Start the Compose service and check logs:**
       ```bash
       docker compose up -d dnsweaver
       docker compose logs dnsweaver
       ```

    2. **Check health endpoint:**
       ```bash
       docker compose exec -T dnsweaver /usr/local/bin/dnsweaver --healthcheck
       ```

    3. **View metrics:** Metrics are local to the container by default. See
       [Network access](observability.md#network-access) before publishing the
       management port for a restricted monitoring client.

    4. **Start a container with Traefik labels:**
       ```bash
       docker run -d \
         --label 'traefik.http.routers.test.rule=Host(`test.example.com`)' \
         nginx
       ```

    5. **Verify the DNS record was created in your provider**

=== "Kubernetes"

    1. **Check pod status:**
       ```bash
       kubectl get pods -n dnsweaver
       ```

    2. **Check logs:**
       ```bash
       kubectl logs -n dnsweaver deploy/dnsweaver --tail=50
       ```

    3. **Check health endpoint:**
       ```bash
       kubectl exec -n dnsweaver deploy/dnsweaver -- \
         /usr/local/bin/dnsweaver --healthcheck
       ```

    4. **Create a test Ingress:**
       ```yaml
       apiVersion: networking.k8s.io/v1
       kind: Ingress
       metadata:
         name: test-dns
       spec:
         rules:
           - host: test.example.com
             http:
               paths:
                 - path: /
                   pathType: Prefix
                   backend:
                     service:
                       name: nginx
                       port:
                         number: 80
       ```

    5. **Verify the DNS record was created in your provider**

## Next Steps

- **[Environment Variables](configuration/environment.md)** — Complete configuration reference
- **[Domain Matching](configuration/domains.md)** — Wildcards, regex, and exclusions
- **[Provider Setup](providers/index.md)** — Detailed provider configuration
- **[Kubernetes Deployment](deployment/kubernetes.md)** — Full Kubernetes guide with Helm, Kustomize, and RBAC
- **[Docker Swarm Deployment](deployment/swarm.md)** — Swarm-specific deployment patterns
- **[Split-Horizon DNS](deployment/split-horizon.md)** — Internal + external records
