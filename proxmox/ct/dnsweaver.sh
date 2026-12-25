#!/usr/bin/env bash
_CS_DEFAULT_URL="https://raw.githubusercontent.com/maxfield-allison/dnsweaver/main/proxmox"
# The engine runs as root on the Proxmox host, so it loads from a reviewed commit
# of community-scripts/core, not from main. To move to a newer engine, review the
# changes since this commit and replace the hash.
_cs_core_pin="https://raw.githubusercontent.com/community-scripts/core/079776e8192b01544181d2673f008746c26c68bb"
# /usr/bin/update passes on the engine URL of the previous run: main from older
# installs, or an older pin. Both give way to the pin above; any other URL, such
# as a fork under test, is kept.
if [[ -z "${COMMUNITY_SCRIPTS_CORE_URL:-}" ||
  "$COMMUNITY_SCRIPTS_CORE_URL" =~ ^https://raw\.githubusercontent\.com/community-scripts/core/(main|[0-9a-f]{40})/?$ ]]; then
  COMMUNITY_SCRIPTS_CORE_URL="$_cs_core_pin"
fi
export COMMUNITY_SCRIPTS_CORE_URL
_cs_boot="${COMMUNITY_SCRIPTS_CORE_DIR:-$(dirname "${BASH_SOURCE[0]}")/../../core}/core/build.func"
source "$_cs_boot" 2>/dev/null || source <(curl -fsSL "${COMMUNITY_SCRIPTS_CORE_URL}/core/build.func")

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

DNSWEAVER_ENV=/etc/dnsweaver/dnsweaver.env
DNSWEAVER_DOCS=https://maxfield-allison.github.io/dnsweaver

# Runs a dnsweaver binary the way the service does: same user, same settings.
function dnsweaver_as_service() {
  systemd-run --quiet --wait --pipe --collect -p User=dnsweaver -p Group=dnsweaver \
    -p EnvironmentFile="$DNSWEAVER_ENV" "$@" </dev/null 2>&1
}

# Restarts the service and succeeds only if that same start is still up 10 seconds later.
function dnsweaver_restart() {
  local start
  systemctl restart dnsweaver || return 1
  start=$(systemctl show -p InvocationID --value dnsweaver)
  sleep 10
  systemctl is-active -q dnsweaver && [[ "$(systemctl show -p InvocationID --value dnsweaver)" == "$start" ]]
}

# Installs one release (version without the v). Any failure keeps or restores the installed version.
function dnsweaver_install() {
  local release="$1" asset tmp output previous
  asset="dnsweaver-v${release}-linux-$(arch_resolve amd64 arm64).tar.gz"
  previous=$(cat ~/.dnsweaver)
  tmp=$(mktemp -d)

  msg_info "Downloading DNSweaver v${release}"
  if ! curl -fsSL --retry 3 -o "$tmp/$asset" "https://github.com/maxfield-allison/dnsweaver/releases/download/v${release}/$asset" ||
    ! curl -fsSL --retry 3 -o "$tmp/SHA256SUMS" "https://github.com/maxfield-allison/dnsweaver/releases/download/v${release}/SHA256SUMS"; then
    rm -rf "$tmp"
    msg_error "Could not download DNSweaver v${release}"
    exit 1
  fi
  msg_ok "Downloaded DNSweaver v${release}"

  msg_info "Verifying DNSweaver"
  if ! (cd "$tmp" &&
    awk -v asset="$asset" '$2 == asset {print; found++} END {exit found != 1}' SHA256SUMS >"$asset.sha256" &&
    sha256sum --check --strict --status "$asset.sha256" &&
    tar -xzf "$asset" dnsweaver); then
    rm -rf "$tmp"
    msg_error "The DNSweaver archive does not match SHA256SUMS of its release"
    exit 1
  fi
  install -m 0755 "$tmp/dnsweaver" /opt/dnsweaver/dnsweaver.new
  rm -rf "$tmp"
  msg_ok "Verified DNSweaver"

  # A configured service must accept its settings under the new version before the swap.
  if systemctl is-enabled -q dnsweaver 2>/dev/null || systemctl is-active -q dnsweaver; then
    msg_info "Validating configuration with v${release}"
    if ! output=$(dnsweaver_as_service /opt/dnsweaver/dnsweaver.new --validate); then
      rm -f /opt/dnsweaver/dnsweaver.new
      msg_error "v${release} rejects ${DNSWEAVER_ENV}; v${previous} stays installed"
      echo "$output"
      exit 1
    fi
    msg_ok "Validated configuration"
  fi

  # The rename keeps the running binary intact; dnsweaver.previous allows a rollback.
  msg_info "Installing DNSweaver v${release}"
  cp -p /opt/dnsweaver/dnsweaver /opt/dnsweaver/dnsweaver.previous
  mv -T /opt/dnsweaver/dnsweaver.new /opt/dnsweaver/dnsweaver
  echo "$release" >~/.dnsweaver
  msg_ok "Installed DNSweaver v${release}"

  if systemctl is-active -q dnsweaver; then
    msg_info "Restarting Service"
    if ! dnsweaver_restart; then
      output=$(journalctl -u dnsweaver -n 15 --no-pager -o cat 2>/dev/null) || true
      cp -p /opt/dnsweaver/dnsweaver.previous /opt/dnsweaver/dnsweaver.new
      mv -T /opt/dnsweaver/dnsweaver.new /opt/dnsweaver/dnsweaver
      echo "$previous" >~/.dnsweaver
      msg_error "The service did not stay up on v${release}; v${previous} is back"
      echo "$output"
      if dnsweaver_restart; then
        msg_ok "Restarted Service on v${previous}"
      else
        msg_error "The service does not start on v${previous} either; see: journalctl -u dnsweaver"
      fi
      exit 1
    fi
    msg_ok "Restarted Service"
  fi
}

# 4.0 reads some true/false settings differently and drops Pi-hole v5 API mode.
# Runs on the installed 3.x, which still knows how it reads each value.
function dnsweaver_prepare_v4() {
  local bin=/opt/dnsweaver/dnsweaver output

  # Older releases have no "config check" and would start the daemon instead.
  if dpkg --compare-versions "$(cat ~/.dnsweaver)" lt 3.7.0; then
    msg_error "Moving to v4 needs DNSweaver 3.7.0 or later, which checks the settings first"
    exit 1
  fi

  msg_info "Checking settings for v4"
  if output=$("$bin" config check --no-env --env-file "$DNSWEAVER_ENV" 2>&1); then
    msg_ok "Checked settings for v4"
  else
    msg_warn "v4 reads some settings in ${DNSWEAVER_ENV} differently:"
    echo "$output"
    if ! prompt_confirm "Rewrite them to keep today's behavior? A backup is saved first." "n" 120; then
      msg_error "Settings need changes before v4; v$(cat ~/.dnsweaver) stays installed"
      exit 1
    fi
    if ! output=$("$bin" config check --no-env --env-file "$DNSWEAVER_ENV" --write 2>&1); then
      msg_error "Some settings need a decision from you; v$(cat ~/.dnsweaver) stays installed"
      echo "$output"
      exit 1
    fi
    echo "$output"
    msg_ok "Rewrote settings for v4"
  fi

  # systemd parses the file its own way, so check the values the service really gets.
  if ! output=$(dnsweaver_as_service "$bin" config check); then
    msg_error "v4 reads some values the service gets differently; v$(cat ~/.dnsweaver) stays installed"
    echo "$output"
    exit 1
  fi

  # config check does not cover Pi-hole; 3.7.0 and later log a warning at startup.
  if systemctl is-active -q dnsweaver &&
    journalctl --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value dnsweaver)" 2>/dev/null |
    grep "Pi-hole v5 API mode is deprecated"; then
    msg_error "v4 has no Pi-hole v5 API mode. Move to Pi-hole v6 or file mode first; v$(cat ~/.dnsweaver) stays installed"
    exit 1
  fi
  if grep -Eiq '^[^#]*_TYPE=.?pihole' "$DNSWEAVER_ENV"; then
    msg_warn "v4 has no Pi-hole v5 API mode. Make sure your Pi-hole runs v6 or the instance uses file mode."
  fi
}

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
  CURRENT=$(cat ~/.dnsweaver 2>/dev/null) || true
  if [[ ! "$CURRENT" =~ ^[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    msg_error "Could not determine the installed DNSweaver version"
    exit 1
  fi
  MAJOR="${CURRENT%%.*}"

  ensure_dependencies jq
  RELEASES_JSON=$(mktemp)
  if ! github_api_call "https://api.github.com/repos/maxfield-allison/dnsweaver/releases?per_page=100" "$RELEASES_JSON"; then
    rm -f "$RELEASES_JSON"
    msg_error "Could not list DNSweaver releases"
    exit 1
  fi
  # Stable releases only, newest first.
  RELEASES=$(jq -r '.[] | select((.draft or .prerelease) | not) | .tag_name' "$RELEASES_JSON" |
    grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -Vr) || true
  rm -f "$RELEASES_JSON"
  SAME=$(grep -m1 "^v${MAJOR}\." <<<"$RELEASES") || true
  # The next major, not the newest: each one has its own upgrade guide.
  NEXT_MAJOR=$(awk -F'[v.]' -v major="$MAJOR" '$2 > major + 0 {next_major = $2} END {print next_major}' <<<"$RELEASES")
  NEXT=""
  [[ -n "$NEXT_MAJOR" ]] && NEXT=$(grep -m1 "^v${NEXT_MAJOR}\." <<<"$RELEASES")

  # A new major can need setup that --validate does not check, so update moves to
  # it only on request: DNSWEAVER_MAJOR=<n>, or the menu. Without a terminal, stay.
  MOVE=no
  if [[ -n "${DNSWEAVER_MAJOR:-}" && "$DNSWEAVER_MAJOR" != "$MAJOR" ]]; then
    if [[ -z "$NEXT" || "$DNSWEAVER_MAJOR" != "$NEXT_MAJOR" ]]; then
      msg_error "Cannot move from v${MAJOR} to DNSWEAVER_MAJOR=${DNSWEAVER_MAJOR}; next major with a stable release: ${NEXT:-none}"
      exit 1
    fi
    MOVE=yes
  elif [[ -n "$NEXT" ]]; then
    msg_warn "DNSweaver ${NEXT} is out. You run v${CURRENT}."
    msg_warn "Upgrade guide: ${DNSWEAVER_DOCS}/upgrading/${NEXT_MAJOR}.0/"
    if [[ -z "${DNSWEAVER_MAJOR:-}" ]]; then
      STAY_OPTION="Stay on v${MAJOR} (newest: ${SAME:-v$CURRENT})"
      MOVE_OPTION="Move to ${NEXT}"
      [[ "$(prompt_select "Which version do you want?" 1 60 "$STAY_OPTION" "$MOVE_OPTION")" == "$MOVE_OPTION" ]] && MOVE=ask
    fi
    [[ "$MOVE" == "no" ]] && msg_warn "Staying on v${MAJOR}. To move later, run: DNSWEAVER_MAJOR=${NEXT_MAJOR} update"
  fi

  if [[ "$MOVE" == "no" ]]; then
    if [[ -z "$SAME" ]]; then
      msg_error "No stable v${MAJOR} release of DNSweaver found"
      exit 1
    fi
    # Pin the release only when a newer major exists; otherwise the newest release is the target.
    PIN=()
    [[ -n "$NEXT" ]] && PIN=("$SAME" "staying on v${MAJOR}")
    if check_for_gh_release "dnsweaver" "maxfield-allison/dnsweaver" "${PIN[@]}"; then
      dnsweaver_install "${CHECK_UPDATE_RELEASE#v}"
      msg_ok "Updated successfully!"
    fi
    exit
  fi

  # Go through the newest release of the installed major: it has the latest checks
  # for the move, and it is what stays if the move stops.
  if [[ -n "$SAME" ]] && dpkg --compare-versions "$CURRENT" lt "${SAME#v}"; then
    dnsweaver_install "${SAME#v}"
  fi
  ((MAJOR == 3)) && dnsweaver_prepare_v4
  if [[ "$MOVE" == "ask" ]] &&
    ! prompt_confirm "Have you read the upgrade guide, and install ${NEXT} now?" "n" 120; then
    msg_ok "Stayed on v$(cat ~/.dnsweaver)"
    exit
  fi
  dnsweaver_install "${NEXT#v}"
  msg_ok "Updated successfully!"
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
