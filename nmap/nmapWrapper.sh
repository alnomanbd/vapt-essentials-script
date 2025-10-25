#!/usr/bin/env bash
# by 21y4d — revised 2025-10-25 (improvements by ChatGPT)
set -o errexit
set -o nounset
set -o pipefail

RED='\033[0;31m'
YELLOW='\033[0;33m'
GREEN='\033[0;32m'
NC='\033[0m'

SECONDS=0
TMPFILES=()

cleanup() {
  for f in "${TMPFILES[@]:-}"; do
    [[ -f "$f" ]] && rm -f "$f"
  done
}
trap cleanup EXIT

# ---------- helpers ----------
err() { echo -e "${RED}$*${NC}" >&2; }
info() { echo -e "${GREEN}$*${NC}"; }
warn() { echo -e "${YELLOW}$*${NC}"; }

usage() {
  cat <<EOF
Usage: $0 <TARGET-IP> <TYPE>

Scan Types:
  Quick   : Shows all open ports quickly (~15s)
  Basic   : Quick + service/script scan on found ports (~5m)
  UDP     : Basic + UDP checks (~5m)
  Full    : Full range scan then scripts on new ports (~5-10m)
  Vulns   : CVE (vulners) + nmap vuln scripts (~5-15m)
  Recon   : Suggest recon commands and optionally run them
  All     : Run everything (~20-30m)
EOF
  exit 1
}

require_bin() {
  for cmd in "$@"; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      err "Required command not found: $cmd"
      exit 1
    fi
  done
}

# ---------- argument checks ----------
if (( $# != 2 )); then
  usage
fi

TARGET="$1"
TYPE="$2"

if ! [[ $TARGET =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  err "Invalid IP address: $TARGET"
  usage
fi

if ! [[ "$TYPE" =~ ^(Quick|Basic|UDP|Full|Vulns|Recon|All|quick|basic|udp|full|vulns|recon|all)$ ]]; then
  err "Invalid scan type: $TYPE"
  usage
fi

require_bin nmap xmllint ping

# choose nmap base (we always append flags later)
NMAP_BASE="nmap -Pn"

# ensure output directories
OUTDIR="$TARGET"
NMAPDIR="$OUTDIR/nmap"
RECONDIR="$OUTDIR/recon"
mkdir -p "$NMAPDIR" "$RECONDIR"

# ---------- utility functions for parsing nmap XML ----------
# returns comma-separated open TCP ports (e.g. "22,80,443")
extract_open_tcp_ports() {
  local xmlfile="$1"
  if [[ ! -f "$xmlfile" ]]; then
    echo ""
    return
  fi
  # xmllint + xpath: find all ports with state 'open' and protocol tcp
  xmllint --xpath "string-join(//host/ports/port[@protocol='tcp'][state/@state='open']/@portid, ',')" "$xmlfile" 2>/dev/null || echo ""
}

extract_open_udp_ports() {
  local xmlfile="$1"
  if [[ ! -f "$xmlfile" ]]; then
    echo ""
    return
  fi
  xmllint --xpath "string-join(//host/ports/port[@protocol='udp'][state/@state='open']/@portid, ',')" "$xmlfile" 2>/dev/null || echo ""
}

# ---------- ping & os guess ----------
check_ping_and_ttl() {
  local ip="$1"
  # send single ping with timeout; try both ping variants (linux/busybox)
  if ping -c1 -W3 "$ip" >/dev/null 2>&1; then
    # extract ttl from ping output (attempt)
    ttl=$(ping -c1 -W3 "$ip" | awk -F'ttl=' '/ttl=/ {print $2+0; exit}' || true)
    echo "nmap"
    echo "${ttl:-unknown}"
  else
    echo "nmap -Pn"
  fi
}

guess_os_from_ttl() {
  local ttl="$1"
  case "$ttl" in
    256|255|254) echo "OpenBSD/Cisco/Oracle";;
    128|127) echo "Windows";;
    64|63) echo "Linux";;
    *) echo "Unknown OS";;
  esac
}

# ---------- scans ----------
quick_scan() {
  info "--------------------- Starting Nmap Quick Scan ---------------------"
  local outN="$NMAPDIR/Quick_${TARGET}.nmap"
  local outXML="$NMAPDIR/Quick_${TARGET}.xml"
  # use -T4, faster settings (as original); keep -Pn decision handled earlier
  $NMAP_BASE -T4 --max-retries 1 --max-scan-delay 20 --defeat-rst-ratelimit --open -oN "$outN" -oX "$outXML" "$TARGET"
  TMPFILES+=("$outXML")
}

basic_scan() {
  info "--------------------- Starting Nmap Basic Scan ---------------------"
  # extract ports from previous Quick scan
  local quick_xml="$NMAPDIR/Quick_${TARGET}.xml"
  local basic_n="$NMAPDIR/Basic_${TARGET}.nmap"
  local basic_xml="$NMAPDIR/Basic_${TARGET}.xml"
  local ports
  ports=$(extract_open_tcp_ports "$quick_xml")
  if [[ -z "$ports" ]]; then
    warn "No open TCP ports found in quick scan. Skipping Basic scan."
    return
  fi
  $NMAP_BASE -sCV -p"$ports" -oN "$basic_n" -oX "$basic_xml" "$TARGET"
  TMPFILES+=("$basic_xml")
}

udp_scan() {
  info "--------------------- Starting Nmap UDP Scan ---------------------"
  local udp_n="$NMAPDIR/UDP_${TARGET}.nmap"
  local udp_xml="$NMAPDIR/UDP_${TARGET}.xml"
  $NMAP_BASE -sU --max-retries 1 --open -oN "$udp_n" -oX "$udp_xml" "$TARGET"
  TMPFILES+=("$udp_xml")
  # if udp open ports found, run -sCVU with scripts (vulners if present)
  local udp_ports
  udp_ports=$(extract_open_udp_ports "$udp_xml")
  if [[ -n "$udp_ports" ]]; then
    warn "Running scripts on UDP ports: ${udp_ports}"
    if [[ -f /usr/share/nmap/scripts/vulners.nse ]]; then
      $NMAP_BASE -sCVU --script vulners --script-args mincvss=7.0 -p"$udp_ports" -oN "$udp_n" -oX "$udp_xml" "$TARGET"
    else
      $NMAP_BASE -sCVU -p"$udp_ports" -oN "$udp_n" -oX "$udp_xml" "$TARGET"
    fi
  fi
}

full_scan() {
  info "--------------------- Starting Nmap Full Scan ----------------------"
  local full_n="$NMAPDIR/Full_${TARGET}.nmap"
  local full_xml="$NMAPDIR/Full_${TARGET}.xml"
  $NMAP_BASE -p- --max-retries 1 --max-rate 500 --max-scan-delay 20 -T4 -v -oN "$full_n" -oX "$full_xml" "$TARGET"
  TMPFILES+=("$full_xml")

  # compute new ports not in Quick
  local quick_xml="$NMAPDIR/Quick_${TARGET}.xml"
  local all_ports
  all_ports=$(extract_open_tcp_ports "$full_xml")
  local basic_ports
  basic_ports=$(extract_open_tcp_ports "$quick_xml")
  # find difference (basic_ports may be empty)
  if [[ -n "$basic_ports" ]]; then
    # convert to arrays for diff
    IFS=',' read -r -a a_all <<<"$all_ports"
    IFS=',' read -r -a a_basic <<<"$basic_ports"
    new_ports=""
    for p in "${a_all[@]:-}"; do
      skip=
      for q in "${a_basic[@]:-}"; do [[ "$p" == "$q" ]] && skip=1 && break; done
      [[ -z "$skip" ]] && new_ports+="$p,"
    done
    new_ports="${new_ports%,}"
  else
    new_ports="$all_ports"
  fi

  if [[ -z "${new_ports:-}" ]]; then
    warn "No new ports discovered in full scan."
    rm -f "$full_n" || true
  else
    info "Running service/script scan on new ports: ${new_ports}"
    $NMAP_BASE -sCV -p"$new_ports" -oN "$full_n" -oX "$full_xml" "$TARGET"
  fi
}

vulns_scan() {
  info "--------------------- Starting Nmap Vulns Scan ---------------------"
  # choose ports from Full if exists else Quick
  local full_xml="$NMAPDIR/Full_${TARGET}.xml"
  local quick_xml="$NMAPDIR/Quick_${TARGET}.xml"
  local ports
  if [[ -f "$full_xml" ]]; then
    ports=$(extract_open_tcp_ports "$full_xml")
  else
    ports=$(extract_open_tcp_ports "$quick_xml")
  fi
  if [[ -z "$ports" ]]; then
    warn "No ports to scan for vulns; skipping."
    return
  fi

  if [[ ! -f /usr/share/nmap/scripts/vulners.nse ]]; then
    err "vulners.nse not installed. Install from https://github.com/vulnersCom/nmap-vulners to enable CVE scanning."
  else
    info "Running CVE (vulners) scan on ports: $ports"
    $NMAP_BASE -sV --script vulners --script-args mincvss=7.0 -p"$ports" -oN "$NMAPDIR/CVEs_${TARGET}.nmap" -oX "$NMAPDIR/CVEs_${TARGET}.xml" "$TARGET"
  fi
  info "Running 'vuln' script on ports: $ports"
  $NMAP_BASE -sV --script vuln -p"$ports" -oN "$NMAPDIR/Vulns_${TARGET}.nmap" -oX "$NMAPDIR/Vulns_${TARGET}.xml" "$TARGET"
}

# reconRecommend: produce recon commands (simple, similar to original)
recon_recommend() {
  # combine Basic + Full or Quick as source
  local file=""
  if [[ -f "$NMAPDIR/Full_${TARGET}.nmap" && -f "$NMAPDIR/Basic_${TARGET}.nmap" ]]; then
    file=$(cat "$NMAPDIR/Basic_${TARGET}.nmap" "$NMAPDIR/Full_${TARGET}.nmap")
  elif [[ -f "$NMAPDIR/Full_${TARGET}.nmap" ]]; then
    file=$(cat "$NMAPDIR/Quick_${TARGET}.nmap" "$NMAPDIR/Full_${TARGET}.nmap")
  elif [[ -f "$NMAPDIR/Basic_${TARGET}.nmap" ]]; then
    file=$(cat "$NMAPDIR/Basic_${TARGET}.nmap")
  else
    file=$(cat "$NMAPDIR/Quick_${TARGET}.nmap" 2>/dev/null || true)
  fi

  # simple heuristics: detect http lines, smb, dns, snmp, oracle
  echo "$file" | grep -i http >/dev/null 2>&1 && {
    warn "Web Servers Recon:"
    # rely on discovered http ports (crude extraction)
    echo "sslscan $TARGET | tee $RECONDIR/sslscan_${TARGET}.txt"
    echo "gobuster dir -w /usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt -l -t 30 -e -k -x .html,.php -u https://$TARGET:PORT -o $RECONDIR/gobuster_${TARGET}_PORT.txt"
    echo "nikto -host https://$TARGET:PORT -ssl | tee $RECONDIR/nikto_${TARGET}_PORT.txt"
    echo ""
  }

  if echo "$file" | grep -w "445/tcp" >/dev/null 2>&1 || echo "$file" | grep -w "139/tcp" >/dev/null 2>&1; then
    warn "SMB Recon:"
    echo "smbmap -H $TARGET | tee $RECONDIR/smbmap_${TARGET}.txt"
    echo "smbclient -L //$TARGET/ -U guest% | tee $RECONDIR/smbclient_${TARGET}.txt"
    echo "enum4linux -a $TARGET | tee $RECONDIR/enum4linux_${TARGET}.txt"
    echo ""
  fi

  if [[ -f "$NMAPDIR/UDP_${TARGET}.nmap" ]] && grep -w "161/udp" "$NMAPDIR/UDP_${TARGET}.nmap" >/dev/null 2>&1; then
    warn "SNMP Recon:"
    echo "snmp-check $TARGET -c public | tee $RECONDIR/snmpcheck_${TARGET}.txt"
    echo "snmpwalk -Os -c public -v $TARGET | tee $RECONDIR/snmpwalk_${TARGET}.txt"
  fi

  if echo "$file" | grep -w "53/tcp" >/dev/null 2>&1; then
    warn "DNS Recon:"
    echo "host -l $TARGET $TARGET | tee $RECONDIR/hostname_${TARGET}.txt"
    echo "dnsrecon -r $(echo $TARGET | awk -F. '{print $1"."$2"."$3".0/24"}') -n $TARGET | tee $RECONDIR/dnsrecon_${TARGET}.txt"
    echo ""
  fi

  if echo "$file" | grep -w "1521/tcp" >/dev/null 2>&1; then
    warn "Oracle Recon:"
    echo "cd /opt/odat/; ./odat.py sidguesser -s $TARGET -p 1521"
    echo "cd /opt/odat/; ./odat.py passwordguesser -s $TARGET -p 1521 -d XE --accounts-file accounts/accounts-multiple.txt"
    echo ""
  fi
}

run_recon_commands() {
  # simple interactive prompt: show commands, ask to run all or none
  recon_recommend | tee "$NMAPDIR/Recon_${TARGET}.txt"
  echo ""
  info "Recon commands saved to $NMAPDIR/Recon_${TARGET}.txt"
  read -rp "Run recon commands? [y/N]: " ans
  if [[ "${ans,,}" == "y" ]]; then
    while IFS= read -r cmd; do
      [[ -z "$cmd" ]] && continue
      info "Running: $cmd"
      # replace placeholder PORT token if present (user must edit manually)
      # run in a subshell to avoid cd side effects
      ( eval "$cmd" ) || warn "Command failed: $cmd"
    done <"$NMAPDIR/Recon_${TARGET}.txt"
  fi
}

# ---------- header & pre-checks ----------
info ""
info "Running $TYPE scan on $TARGET"

# ping check and os detection
mapfile -t pinginfo < <(check_ping_and_ttl "$TARGET")
if [[ "${pinginfo[0]}" == "nmap -Pn" ]]; then
  NMAP_BASE="nmap -Pn"
  warn "No ping detected: using -Pn"
else
  NMAP_BASE="nmap"
  ttl="${pinginfo[1]:-unknown}"
  osguess=$(guess_os_from_ttl "$ttl")
  info "Host TTL suggests: $osguess"
fi

# ---------- main flow ----------
case "${TYPE}" in
  Quick|quick)
    quick_scan
    ;;
  Basic|basic)
    # ensure quick exists
    if [[ ! -f "$NMAPDIR/Quick_${TARGET}.xml" ]]; then quick_scan; fi
    basic_scan
    ;;
  UDP|udp)
    if [[ ! -f "$NMAPDIR/Quick_${TARGET}.xml" ]]; then quick_scan; fi
    basic_scan
    udp_scan
    ;;
  Full|full)
    if [[ ! -f "$NMAPDIR/Quick_${TARGET}.xml" ]]; then quick_scan; fi
    full_scan
    ;;
  Vulns|vulns)
    if [[ ! -f "$NMAPDIR/Quick_${TARGET}.xml" ]]; then quick_scan; fi
    vulns_scan
    ;;
  Recon|recon)
    if [[ ! -f "$NMAPDIR/Quick_${TARGET}.xml" ]]; then quick_scan; fi
    if [[ ! -f "$NMAPDIR/Basic_${TARGET}.xml" ]]; then basic_scan; fi
    run_recon_commands
    ;;
  All|all)
    quick_scan
    basic_scan
    udp_scan
    full_scan
    vulns_scan
    run_recon_commands
    ;;
esac

# footer / timing
if (( SECONDS > 3600 )); then
  printf "${YELLOW}Completed in %d hour(s), %d minute(s) and %d second(s)\n${NC}" $((SECONDS/3600)) $(((SECONDS%3600)/60)) $((SECONDS%60))
elif (( SECONDS > 60 )); then
  printf "${YELLOW}Completed in %d minute(s) and %d second(s)\n${NC}" $((SECONDS/60)) $((SECONDS%60))
else
  printf "${YELLOW}Completed in %d second(s)\n${NC}" "$SECONDS"
fi

info "Nmap outputs in: $NMAPDIR"
