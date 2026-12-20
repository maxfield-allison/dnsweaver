#!/usr/bin/env bash
_CS_DEFAULT_URL="https://raw.githubusercontent.com/maxfield-allison/dnsweaver/main/proxmox"
_cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR:-$(dirname "${BASH_SOURCE[0]}")/../../core}/core/build.func"
source "$_cs_boot" 2>/dev/null || source <(curl -fsSL "${COMMUNITY_SCRIPTS_CORE_URL:-https://raw.githubusercontent.com/community-scripts/core/main}/core/build.func")

# Copyright (c) 2021-2026 community-scripts ORG
# Author: itwormz
# License: MIT | https://github.com/community-scripts/DevScripts/raw/main/LICENSE
# Source: https://github.com/maxfield-allison/dnsweaver

APP="DNSweaver"
var_tags="${var_tags:-dns;network}"
var_cpu="${var_cpu:-1}"
var_ram="${var_ram:-512}"
var_disk="${var_disk:-2}"
var_os="${var_os:-debian}"
var_version="${var_version:-13}"
var_unprivileged="${var_unprivileged:-1}"

# The engine draws headers only for catalog apps; seed its cache with ours.
_cs_header="$(declare -f community_scripts_dir >/dev/null 2>&1 && community_scripts_dir || echo /usr/local/community-scripts)/headers/ct/dnsweaver"
_cs_banner="$(_cs_fetch_text "headers/ct/dnsweaver" 2>/dev/null)" || true
if [[ -n "$_cs_banner" ]] && mkdir -p "${_cs_header%/*}" 2>/dev/null; then
  printf '%s\n' "$_cs_banner" 2>/dev/null >"$_cs_header" || true
fi

header_info "$APP"
variables
color
catch_errors

function update_script() {
  header_info
  check_container_storage
  check_container_resources

  if [[ ! -x /opt/dnsweaver/dnsweaver ]]; then
    msg_error "No DNSweaver Installation Found!"
    exit
  fi

  # Start from the version that actually runs, even after a manual upgrade.
  if DNSWEAVER_RUNNING=$(/opt/dnsweaver/dnsweaver --version 2>/dev/null); then
    DNSWEAVER_RUNNING=$(awk '{sub(/^v/, "", $2); print $2}' <<<"$DNSWEAVER_RUNNING")
    [[ "$DNSWEAVER_RUNNING" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]] && echo "$DNSWEAVER_RUNNING" >~/.dnsweaver
  fi

  if check_for_gh_release "dnsweaver" "maxfield-allison/dnsweaver"; then
    RELEASE="${CHECK_UPDATE_RELEASE#v}"
    ASSET="dnsweaver-v${RELEASE}-linux-$(arch_resolve amd64 arm64).tar.gz"
    DNSWEAVER_TMP=$(mktemp -d)

    msg_info "Downloading DNSweaver v${RELEASE}"
    if ! curl -fsSL --retry 3 -o "$DNSWEAVER_TMP/$ASSET" "https://github.com/maxfield-allison/dnsweaver/releases/download/v${RELEASE}/$ASSET" ||
      ! curl -fsSL --retry 3 -o "$DNSWEAVER_TMP/SHA256SUMS" "https://github.com/maxfield-allison/dnsweaver/releases/download/v${RELEASE}/SHA256SUMS"; then
      rm -rf "$DNSWEAVER_TMP"
      msg_error "Could not download DNSweaver v${RELEASE}"
      exit 1
    fi
    msg_ok "Downloaded DNSweaver v${RELEASE}"

    msg_info "Verifying DNSweaver"
    if ! (cd "$DNSWEAVER_TMP" &&
      awk -v asset="$ASSET" '$2 == asset {print; found++} END {exit found != 1}' SHA256SUMS >"$ASSET.sha256" &&
      sha256sum --check --strict --status "$ASSET.sha256" &&
      tar -xzf "$ASSET" dnsweaver); then
      rm -rf "$DNSWEAVER_TMP"
      msg_error "The DNSweaver archive does not match SHA256SUMS of its release"
      exit 1
    fi
    install -m 0755 "$DNSWEAVER_TMP/dnsweaver" /opt/dnsweaver/dnsweaver.new
    rm -rf "$DNSWEAVER_TMP"
    msg_ok "Verified DNSweaver"

    # A configured service must accept its settings under the new version before the swap.
    if systemctl is-enabled -q dnsweaver 2>/dev/null || systemctl is-active -q dnsweaver; then
      msg_info "Validating configuration with v${RELEASE}"
      if ! systemd-run --quiet --wait --pipe --collect -p User=dnsweaver -p Group=dnsweaver \
        -p EnvironmentFile=/etc/dnsweaver/dnsweaver.env /opt/dnsweaver/dnsweaver.new --validate; then
        rm -f /opt/dnsweaver/dnsweaver.new
        msg_error "v${RELEASE} rejects /etc/dnsweaver/dnsweaver.env; the installed version stays. See https://maxfield-allison.github.io/dnsweaver/upgrading/"
        exit 1
      fi
      msg_ok "Validated configuration"
    fi

    # The rename keeps the running binary intact; dnsweaver.previous allows a rollback.
    msg_info "Installing DNSweaver v${RELEASE}"
    cp -p /opt/dnsweaver/dnsweaver /opt/dnsweaver/dnsweaver.previous
    mv -T /opt/dnsweaver/dnsweaver.new /opt/dnsweaver/dnsweaver
    echo "$RELEASE" >~/.dnsweaver
    msg_ok "Installed DNSweaver v${RELEASE}"

    if systemctl is-active -q dnsweaver; then
      msg_info "Restarting Service"
      systemctl restart dnsweaver
      msg_ok "Restarted Service"
    fi
    msg_ok "Updated successfully!"
  fi
  exit
}

start
build_container
description

msg_ok "Completed successfully!\n"
echo -e "${CREATING}${GN}${APP} setup has been successfully initialized!${CL}"
echo -e "${INFO}${YW}Configure it in the container, then start the service:${CL}"
echo -e "${TAB}${BGN}nano /etc/dnsweaver/dnsweaver.env${CL}"
echo -e "${TAB}${BGN}systemctl enable --now dnsweaver${CL}"
echo -e "${INFO}${YW}Check health inside the container:${CL} ${BGN}dnsweaver --healthcheck${CL}"
