---
title: Deployment
description: Deploy dnsweaver on Docker, Swarm, Kubernetes, Proxmox VE, Incus, or hybrid environments
icon: material/server
---

# Deployment

Run dnsweaver in Docker, Kubernetes, or as a standalone Linux service. The standalone installation can discover Proxmox VE guests through the PVE API without a container runtime.

## Deployment Options

<div class="grid cards" markdown>

-   :material-docker:{ .lg .middle } **Docker Compose**

    ---

    The simplest deployment for single-host environments. Recommended for getting started.

    [:octicons-arrow-right-24: Docker Compose](docker-compose.md)

-   :fontawesome-brands-docker:{ .lg .middle } **Docker Swarm**

    ---

    Production deployment for multi-node Docker clusters with high availability.

    [:octicons-arrow-right-24: Docker Swarm](swarm.md)

-   :material-kubernetes:{ .lg .middle } **Kubernetes**

    ---

    Deploy with Helm or Kustomize. Watches Ingress, IngressRoute, HTTPRoute, and Service resources.

    [:octicons-arrow-right-24: Kubernetes](kubernetes.md)

-   :material-server:{ .lg .middle } **Proxmox VE LXC**

    ---

    Create an unprivileged Debian LXC with the helper script, or install the Linux binary yourself, and run it with systemd.

    [:octicons-arrow-right-24: Proxmox VE LXC](proxmox-lxc.md)

-   :material-transit-connection-variant:{ .lg .middle } **Split-Horizon DNS**

    ---

    Configure internal and external DNS records from the same container labels.

    [:octicons-arrow-right-24: Split-Horizon](split-horizon.md)

</div>

## Quick Comparison

| Feature | Docker Compose | Docker Swarm | Kubernetes |
| :------ | :------------- | :----------- | :--------- |
| Complexity | Simple | Moderate | Moderate |
| High availability | :material-close: | :material-check: | :material-check: |
| Secrets management | File-based | Native secrets | K8s Secrets |
| RBAC | Docker socket | Docker socket | ClusterRole |
| Best for | Development | Multi-node Docker | K8s clusters |

## Common Requirements

Regardless of deployment method, dnsweaver needs:

1. **Source access** — For example, a Docker socket, a Kubernetes ServiceAccount, or a Proxmox API token
2. **Network connectivity** — To reach DNS provider APIs
3. **Credentials** — API tokens for your DNS providers

!!! warning "Docker socket security"
    The Docker socket provides root-level access to your host. For production deployments, consider using a [socket proxy](https://github.com/Tecnativa/docker-socket-proxy) to limit dnsweaver's API access.

## Next Steps

Choose the deployment guide that matches your environment, then configure your DNS providers.
