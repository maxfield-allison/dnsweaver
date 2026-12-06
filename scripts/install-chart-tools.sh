#!/bin/sh
# Install the pinned Helm and ORAS clients that publish the Helm chart.
# Each archive is checked against the SHA-256 recorded here before extraction.
# To upgrade, change the version and both architectures' checksums together,
# taking the sums from the project's published release checksum files.
#
# Usage: install-chart-tools.sh <directory>
set -eu

HELM_VERSION=4.2.4
ORAS_VERSION=1.4.0

dest=${1:?usage: install-chart-tools.sh <directory>}

case "$(uname -m)" in
  x86_64 | amd64)
    arch=amd64
    helm_sha256=c306b46f719b0a4da32d0f78ee21bf90ce8d602f15b22ab753f0674d1670a7f3
    oras_sha256=d8e1dce2fd8ce996f1d901845b688eb0cf505a6082897606f053825bb47935d1
    ;;
  aarch64 | arm64)
    arch=arm64
    helm_sha256=564de2191b881e9f71b5606b25345821ea1682f06ab90499d3ab22b530176da1
    oras_sha256=0791fc200831563e498638d30e8ee8aac20ad1da2610760120fe3f770e12a8a4
    ;;
  *)
    echo "unsupported architecture for the chart tools" >&2
    exit 1
    ;;
esac

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# fetch <url> <file> <sha256>: download over HTTPS and verify before use.
fetch() {
  curl --fail --silent --show-error --location --retry 3 \
    --proto '=https' --proto-redir '=https' --output "$work/$2" "$1"
  echo "$3  $work/$2" | sha256sum -c - >/dev/null
}

fetch "https://get.helm.sh/helm-v${HELM_VERSION}-linux-${arch}.tar.gz" helm.tar.gz "$helm_sha256"
tar -xzf "$work/helm.tar.gz" -C "$work" "linux-${arch}/helm"
install -m 0755 "$work/linux-${arch}/helm" "$dest/helm"

fetch "https://github.com/oras-project/oras/releases/download/v${ORAS_VERSION}/oras_${ORAS_VERSION}_linux_${arch}.tar.gz" oras.tar.gz "$oras_sha256"
tar -xzf "$work/oras.tar.gz" -C "$work" oras
install -m 0755 "$work/oras" "$dest/oras"

"$dest/helm" version --short
"$dest/oras" version
