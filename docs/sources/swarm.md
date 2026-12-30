---
title: Docker Swarm Source
description: Automate DNS records for Docker Swarm services with dnsweaver — cluster-wide service discovery with multi-instance-safe ownership tracking.
---

# Docker Swarm

Docker Swarm mode provides service discovery across a cluster. dnsweaver integrates with Swarm to manage DNS for services.

## How Swarm Mode Differs

| Aspect | Standalone Docker | Docker Swarm |
|--------|-------------------|--------------|
| Labels on | Containers | Services |
| Watch events | Container start/stop | Service create/update/remove |
| Replicas | 1 container | Multiple tasks |
| DNS target | Provider `TARGET`, or a native label override | Provider `TARGET`, or a native label override |

## Enabling Swarm Mode

dnsweaver auto-detects Swarm mode, but you can force it:

```yaml
environment:
  - DNSWEAVER_DOCKER_MODE=swarm
```

## Swarm Service Labels

Put hostname labels under `deploy.labels` in a Swarm stack. dnsweaver reads
the service's `Spec.Labels`. Top-level `labels` under a Compose service
apply to its task containers.

```yaml
services:
  myapp:
    image: myapp:latest
    deploy:
      labels:
        - "traefik.http.routers.myapp.rule=Host(`app.example.com`)"
```

## Target Configuration

For Swarm, `TARGET` typically points to your reverse proxy or Swarm ingress:

### VIP Mode (Recommended)

Point to the Swarm VIP for your reverse proxy:

```yaml
- DNSWEAVER_INTERNAL_TARGET=192.0.2.100  # Traefik service VIP
```

### Ingress Mode

Point to the Swarm ingress network gateway:

```yaml
- DNSWEAVER_INTERNAL_TARGET=192.0.2.1  # Swarm ingress gateway
```

### CNAME to Proxy

Point to the proxy's DNS name:

```yaml
- DNSWEAVER_INTERNAL_RECORD_TYPE=CNAME
- DNSWEAVER_INTERNAL_TARGET=traefik.example.com
```

## Deployment Example

Complete Swarm stack with dnsweaver:

```yaml
version: "3.8"

services:
  dnsweaver:
    image: maxamill/dnsweaver:v3
    environment:
      - DNSWEAVER_INSTANCES=internal
      - DNSWEAVER_INTERNAL_TYPE=technitium
      - DNSWEAVER_INTERNAL_URL=http://dns:5380
      - DNSWEAVER_INTERNAL_TOKEN_FILE=/run/secrets/dns_token
      - DNSWEAVER_INTERNAL_ZONE=home.example.com
      - DNSWEAVER_INTERNAL_RECORD_TYPE=A
      - DNSWEAVER_INTERNAL_TARGET=192.0.2.100
      - DNSWEAVER_INTERNAL_DOMAINS=*.home.example.com
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    deploy:
      mode: replicated
      replicas: 1
      placement:
        constraints:
          - node.role == manager
    secrets:
      - dns_token

secrets:
  dns_token:
    external: true
```

!!! important
    dnsweaver must run on a **manager node** to access the Swarm API.

## Manager Node Constraint

dnsweaver needs access to the Swarm manager API. Always include:

```yaml
deploy:
  placement:
    constraints:
      - node.role == manager
```

## High Availability

For HA, run dnsweaver with a single replica:

```yaml
deploy:
  mode: replicated
  replicas: 1  # Only one instance should manage DNS
  update_config:
    parallelism: 1
    delay: 10s
  restart_policy:
    condition: any
```

Running multiple instances could cause duplicate record creation or deletion race conditions.

## Service Updates

When a Swarm service is updated:

1. dnsweaver detects the update event
2. After a short debounce, runs a full reconciliation
3. Creates records for new hostnames and updates records whose target changed
4. Removes records for deleted hostnames if orphan cleanup is on and ownership allows it

## Per-Entrypoint Routing

Set `DNSWEAVER_{NAME}_ENTRYPOINTS` to restrict a provider instance to
specific Traefik entrypoints. For example, set
`DNSWEAVER_LAN_ENTRYPOINTS=webA` to match claims carrying `webA`. Configure
the provider's DNS zone, credentials and domains as usual.

```yaml
services:
  myapp:
    image: myapp:latest
    deploy:
      labels:
        - "traefik.http.routers.myapp.rule=Host(`web.example.com`)"
        - "traefik.http.routers.myapp.entrypoints=webA"
```

### Matching Semantics

- The provider setting accepts a comma-separated allowlist such as
  `webA,webB`. Whitespace is trimmed and empty values are ignored.
- Traefik extraction can return a claim for each entrypoint. For multiple
  bare claims for the same hostname on one workload, reconciliation
  keeps the first entrypoint before evaluating provider filters. For a
  single router with `entrypoints=webA,webB`, a provider restricted to
  `webB` does not match that claim.
- A claim without entrypoint metadata passes any entrypoint allowlist.
  Domain filters and other provider conditions still apply.

### Traefik `asDefault` Entrypoints

Traefik binds routers with no explicit entrypoints to the entrypoints
marked [`asDefault = true`](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/#opt-asdefault)
when any are configured. Set the corresponding dnsweaver defaults for
routers that omit their entrypoints:

```yaml
environment:
  - DNSWEAVER_SOURCE_TRAEFIK_DEFAULT_ENTRYPOINTS=webA,webC
```

These defaults supply entrypoint metadata during extraction. The same
first-entrypoint rule applies during reconciliation. Without configured
defaults, routers that omit entrypoints are treated as wildcards.

## Troubleshooting

### Labels Not Detected

Check that the labels from `deploy.labels` appear in the service metadata. `docker stack deploy` puts the stack name before each service name; replace `mystack` with yours.

```bash
docker service inspect mystack_myapp --format '{{json .Spec.Labels}}'
```

### Socket Connection Failed

Ensure dnsweaver is on a manager node:

```bash
docker node ls  # Run from manager
```

### Records Not Creating

Check dnsweaver logs:

```bash
docker service logs mystack_dnsweaver 2>&1 | grep -i "myapp"
```
