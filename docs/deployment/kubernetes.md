---
title: Kubernetes
description: Deploy dnsweaver in Kubernetes with RBAC, Helm, or Kustomize
icon: material/kubernetes
---

# Kubernetes Deployment

dnsweaver runs as a single-replica Deployment in Kubernetes, watching Ingress, IngressRoute and HTTPRoute resources for hostnames. Service watching is optional. It uses in-cluster authentication and requires read-only RBAC permissions.

## Prerequisites

- Kubernetes 1.26+
- `kubectl` access to the cluster
- DNS provider credentials
- For 4.0 trials and upgrades with Technitium, complete the [Technitium DNS UPDATE prerequisites](../providers/technitium.md).

## Credentials

Create the namespace and a Secret before installing. This example reads the token from an existing local file:

```bash
kubectl create namespace dnsweaver
kubectl -n dnsweaver create secret generic dnsweaver-credentials \
  --from-file=technitium-token=/path/to/technitium-token
```

## Quick Start (Kustomize)

Use the manifests from the `v3.7.1` release checkout for this example. If you're testing a release candidate, use the [isolated trial procedure](../upgrading/4.0.md#kustomize-or-static-kubernetes-manifests). Create the Secret as shown above, then configure the base:

1. In `deploy/kustomize/base/configmap.yaml`, replace `providers: []` inside `data.config.yaml` with the following provider list. Set the URL, zone, domain pattern, and target for your deployment.

    ```yaml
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
    ```

2. In `deploy/kustomize/base/deployment.yaml`, add the following entry under the dnsweaver container's existing `env` list. Keep the existing `DNSWEAVER_PLATFORM=kubernetes` entry.

    ```yaml
    - name: DNSWEAVER_MY_DNS_TOKEN
      valueFrom:
        secretKeyRef:
          name: dnsweaver-credentials
          key: technitium-token
    ```

3. Pin the Deployment container image to `maxamill/dnsweaver:v3.7.1`. The base uses `maxamill/dnsweaver:v3`, which follows stable 3.x releases. Check the image and provider settings with `kubectl kustomize deploy/kustomize/base/` before applying the configured base.

    ```bash
    kubectl apply -k deploy/kustomize/base/
    ```

## Helm

Save the following as `my-values.yaml`. Set the URL, zone, domain pattern, and target for your deployment. The chart writes the provider list into the ConfigMap and uses `extraEnv` to reference the Secret in the Deployment.

```yaml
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

After creating the namespace and Secret, install the published 3.7.1 chart. Leave `image.tag` empty to use the image tag from the chart's `appVersion`.

```bash
helm install dnsweaver oci://ghcr.io/maxfield-allison/charts/dnsweaver \
  --version 3.7.1 --namespace dnsweaver -f my-values.yaml
```

For a local chart from a checkout, `appVersion` can select a release candidate with writes enabled by default. Use the [release candidate trial procedure](../upgrading/4.0.md#helm) before installing a candidate.

See [`deploy/helm/dnsweaver/values.yaml`](https://github.com/maxfield-allison/dnsweaver/blob/main/deploy/helm/dnsweaver/values.yaml) for all options.

### Use an existing Secret with the 4.0 chart

Set `existingSecret` in the 4.0 chart values to load a Secret that already exists in the release namespace.

```yaml
existingSecret: dnsweaver-provider-env
```

The chart adds an `envFrom` reference. Kubernetes uses each Secret key as the environment variable name. For the `my-dns` provider above, use the key `DNSWEAVER_MY_DNS_TOKEN`. To keep a generic key such as `technitium-token`, use the explicit `extraEnv` mapping in the 3.7.1 example. If both methods supply the same environment variable, the `extraEnv` entry takes precedence.

## RBAC

Grant `get`, `list`, and `watch` for each enabled resource type and bind the ClusterRole to the dnsweaver ServiceAccount. This example covers all four resource types:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: dnsweaver
rules:
  - apiGroups: ["networking.k8s.io"]
    resources: ["ingresses"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["traefik.io"]
    resources: ["ingressroutes"]
    verbs: ["get", "list", "watch"]
  - apiGroups: ["gateway.networking.k8s.io"]
    resources: ["httproutes"]
    verbs: ["get", "list", "watch"]
  - apiGroups: [""]
    resources: ["services"]
    verbs: ["get", "list", "watch"]
```

!!! tip "Minimal RBAC"
    Match `rbac` rules to `config.kubernetes` watchers. For example, set `watchIngress`, `watchHTTPRoute`, and `watchServices` to `false` in both sections when watching only Traefik IngressRoutes. Use `rbac.watchIngressRoute: true` and `config.kubernetes.watchIngressRoute: true`. For Kustomize, change the ConfigMap's watch settings and the matching rules in the ClusterRole together.

## Configuration

### Platform Mode

Set `platform: kubernetes` in your config or use the `DNSWEAVER_PLATFORM` environment variable:

| Value | Behavior |
| :---- | :------- |
| `docker` | Watch Docker events only (default) |
| `kubernetes` | Watch Kubernetes resources only |
| `both` | Watch both Docker and Kubernetes simultaneously |
| `none` | No Docker or Kubernetes discovery (for example Proxmox or Incus only) |

### Kubernetes Settings

All settings can be configured via YAML config file or environment variables:

| YAML Key | Environment Variable | Default | Description |
| :------- | :------------------- | :------ | :---------- |
| `kubernetes.kubeconfig` | `DNSWEAVER_K8S_KUBECONFIG` | _(empty)_ | Path to kubeconfig; empty = in-cluster |
| `kubernetes.namespaces` | `DNSWEAVER_K8S_NAMESPACES` | _(empty)_ | YAML list or comma-separated environment variable; empty = all |
| `kubernetes.watch_ingress` | `DNSWEAVER_K8S_WATCH_INGRESS` | `true` | Watch `networking.k8s.io/v1` Ingress |
| `kubernetes.watch_ingressroute` | `DNSWEAVER_K8S_WATCH_INGRESSROUTE` | `true` | Watch `traefik.io/v1alpha1` IngressRoute |
| `kubernetes.watch_httproute` | `DNSWEAVER_K8S_WATCH_HTTPROUTE` | `true` | Watch `gateway.networking.k8s.io/v1` HTTPRoute |
| `kubernetes.watch_services` | `DNSWEAVER_K8S_WATCH_SERVICES` | `false` | Watch `v1` Service (opt-in) |
| `kubernetes.label_selector` | `DNSWEAVER_K8S_LABEL_SELECTOR` | _(empty)_ | Label selector filter |
| `kubernetes.annotation_filter` | `DNSWEAVER_K8S_ANNOTATION_FILTER` | _(empty)_ | Annotation key=value filter |

With the 3.7.1 chart, leave `config.kubernetes.namespaces` empty and use `extraEnv` as shown below. With the 4.0 chart, you can set `config.kubernetes.namespaces` to `[apps, media]` or `apps,media`.

```yaml
extraEnv:
  - name: DNSWEAVER_K8S_NAMESPACES
    value: "production,staging"
```

### Resource Types

| Resource | API Group | Hostname Source |
| :------- | :-------- | :-------------- |
| Ingress | `networking.k8s.io/v1` | `.spec.rules[].host` and `.spec.tls[].hosts[]` |
| IngressRoute | `traefik.io/v1alpha1` | Parsed from `Host()` matcher in `.spec.routes[].match` |
| HTTPRoute | `gateway.networking.k8s.io/v1` | `.spec.hostnames[]` |
| Service | `v1` | `dnsweaver.dev/hostname`, `dnsweaver.dev/hostnames`, or `external-dns.alpha.kubernetes.io/hostname` annotations |

## Annotations

dnsweaver supports per-resource annotation overrides using the `dnsweaver.dev/` prefix:

| Annotation | Values | Description |
| :--------- | :----- | :---------- |
| `dnsweaver.dev/enabled` | `true` / `false` | Enable/disable DNS management for this resource |
| `dnsweaver.dev/record-type` | e.g. `A`, `AAAA`, `CNAME` | Override the record type when the provider supports it |
| `dnsweaver.dev/target` | IP or hostname | Override the DNS target |
| `dnsweaver.dev/ttl` | seconds (e.g., `300`) | Override the TTL |
| `dnsweaver.dev/provider` | provider instance name | Select a matching instance for this record. This overrides the workload’s `dnsweaver.dev/instances` list, even if that list omits the selected instance. |
| `dnsweaver.dev/instances` | comma-separated instance names | Select matching instances for records without an explicit provider override |
| `dnsweaver.dev/proxied` | `true` / `false` | Enable Cloudflare proxy |
| `dnsweaver.dev/adopt` | `true` / `false` | Enable or disable existing-record adoption. Enabling requires the matching provider's `ADOPT_EXISTING_ALLOW_OVERRIDES` gate. Disabling is always honored. |

### Example: Ingress with Annotations

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: my-app
  annotations:
    dnsweaver.dev/enabled: "true"
    dnsweaver.dev/record-type: "A"
    dnsweaver.dev/target: "192.0.2.100"
    dnsweaver.dev/ttl: "300"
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

### Example: Traefik IngressRoute

```yaml
apiVersion: traefik.io/v1alpha1
kind: IngressRoute
metadata:
  name: my-app
  annotations:
    dnsweaver.dev/provider: "my-dns"
    dnsweaver.dev/target: "192.0.2.100"
spec:
  entryPoints:
    - websecure
  routes:
    - match: Host(`app.internal.example.com`)
      kind: Rule
      services:
        - name: my-app
          port: 80
```

## Health Endpoints

The Helm chart and Kustomize base bind the management listener to pod loopback and use local exec probes. No network listener is needed for normal liveness or readiness checks.

| Path | Description |
| :--- | :---------- |
| `/health` | Liveness probe — returns 200 when the process is running |
| `/ready` | Cached provider readiness. Returns 200 when ready or degraded (providers pending), and 503 when not ready |
| `/metrics` | Prometheus metrics (local-only by default) |

## Monitoring

Enable the ServiceMonitor for Prometheus scraping:

```yaml
# Helm values
config:
  server:
    address: 0.0.0.0
    allowNetwork: true
serviceMonitor:
  enabled: true
  interval: 60s
```

This explicit opt-in is not authentication. Apply a NetworkPolicy that permits port 8080 only from the monitoring namespace (or an equivalent network restriction). The chart rejects a ServiceMonitor with its managed loopback configuration. With `existingConfigMap`, set `server.address` and `server.allow_network` in that ConfigMap because Helm cannot validate it.

For Kustomize, make the same two server changes in the ConfigMap and add a restrictive NetworkPolicy overlay. Keep the default exec probes; they remain compatible with either listener mode.

## Troubleshooting

### Pod not starting

```bash
kubectl -n dnsweaver logs deploy/dnsweaver
kubectl -n dnsweaver describe pod -l app.kubernetes.io/name=dnsweaver
```

### RBAC errors

Look for `403 Forbidden` in logs. Verify the ClusterRoleBinding references the correct namespace:

```bash
kubectl get clusterrolebinding dnsweaver -o yaml
```

### No hostnames detected

1. Verify the resource type is being watched (`watch_ingress`, `watch_ingressroute`, etc.)
2. Check namespace filters — empty means all namespaces
3. Verify annotations: `dnsweaver.dev/enabled` defaults to `true` if absent
4. Check label/annotation selectors if configured
5. Run with `logging.level: debug` for detailed extraction logs
