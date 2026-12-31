---
title: Docker Swarm Deployment
description: Production deployment guide for running dnsweaver on Docker Swarm clusters with automatic DNS records.
---

# Docker Swarm Deployment

Production deployment for Docker Swarm clusters.

## Basic Stack

```yaml
version: "3.8"

services:
  dnsweaver:
    image: maxamill/dnsweaver:v3
    environment:
      - DNSWEAVER_INSTANCES=internal
      - DNSWEAVER_INTERNAL_TYPE=technitium
      - DNSWEAVER_INTERNAL_URL=http://dns-server:5380
      - DNSWEAVER_INTERNAL_TOKEN_FILE=/run/secrets/dns_token
      - DNSWEAVER_INTERNAL_ZONE=home.example.com
      - DNSWEAVER_INTERNAL_RECORD_TYPE=A
      - DNSWEAVER_INTERNAL_TARGET=192.0.2.100
      - DNSWEAVER_INTERNAL_DOMAINS=*.home.example.com
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks:
      - internal
    deploy:
      mode: replicated
      replicas: 1
      placement:
        constraints:
          - node.role == manager
      restart_policy:
        condition: any
        delay: 5s
        max_attempts: 3
      update_config:
        parallelism: 1
        delay: 10s
        order: stop-first
    secrets:
      - dns_token

secrets:
  dns_token:
    external: true

networks:
  internal:
    external: true
```

## Creating Secrets

Before deploying, create the required secrets:

```bash
# Create from file
docker secret create dns_token ./secrets/dns_token.txt

# Or create from stdin
echo "your-api-token" | docker secret create dns_token -

# Verify
docker secret ls
```

## Socket Proxy

If you already operate a Docker socket proxy, set `DNSWEAVER_DOCKER_HOST` to its reachable address and attach dnsweaver to the same private network. See [Socket Proxy](../sources/docker.md#socket-proxy-recommended-for-security) for the Docker API access that discovery requires. Swarm needs a manager endpoint for service discovery. Keep the proxy on a private network, without a published port.

## Deployment Commands

```bash
# Deploy the stack
docker stack deploy -c docker-stack-dnsweaver.yml dnsweaver

# Check service status
docker service ls | grep dnsweaver

# View logs
docker service logs dnsweaver_dnsweaver --follow

# Update the service
docker service update --image maxamill/dnsweaver:v3 dnsweaver_dnsweaver

# Remove the stack
docker stack rm dnsweaver
```

## Multi-Provider Swarm Stack

Extend the basic stack with the provider environment variables from the [split-horizon guide](split-horizon.md). Add each provider's required external secret to the service and top-level `secrets` lists.

## High Availability Considerations

dnsweaver should run as a **single replica** to avoid race conditions:

- Multiple instances might create duplicate records
- Cleanup could race between instances
- Use `replicas: 1` with a restart policy and `order: stop-first` for updates

The Swarm scheduler will automatically reschedule if the node fails.

## Monitoring Integration

Expose metrics for Prometheus:

```yaml
services:
  dnsweaver:
    # ... other config ...
    environment:
      - DNSWEAVER_HEALTH_ADDRESS=0.0.0.0
      - DNSWEAVER_HEALTH_ALLOW_NETWORK=true
    ports:
      - target: 8080
        published: 8080
        mode: host
    deploy:
      labels:
        - "prometheus.scrape=true"
        - "prometheus.port=8080"
        - "prometheus.path=/metrics"
```

The two health settings are an explicit network-listener opt-in, not authentication. Restrict port 8080 to the Prometheus nodes with the host firewall, Swarm network controls, or an equivalent network-layer policy. Keep the local `--healthcheck` for container health even when metrics are not published.
