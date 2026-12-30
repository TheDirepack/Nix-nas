#!/usr/bin/env bash
# Test NetBird against a local control server and a peer in a network namespace.
# No VM test runs Tailscale; docs/development/dependencies.md says what covers it.
# usage: remote-access.sh servers | key | connected ORIGIN | management ORIGIN ZONE ADMINISTRATOR |
#   locked | recovered
set -Eeuo pipefail

space=nasvpntest
server=10.252.0.2
work=/var/lib/nas-test/remote-access
tls=${NAS_VPN_TEST_TLS:-/etc/nas-test/vpn-tls}
umask 077

fail() { printf 'remote-access: %s\n' "$*" >&2; exit 1; }
trap 'printf "remote-access: line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
within() { ip netns exec "$space" "$@"; }
wait_until() {
  local text=$1 deadline=$((SECONDS + 180))
  shift
  until "$@" >/dev/null 2>&1; do
    if (( SECONDS >= deadline )); then
      journalctl --no-pager -b -n 40 -u 'vm-vpn-*' >&2 || true
      journalctl --no-pager -b -n 40 -u netbird.service -u netbird-login.service >&2 || true
      fail "$text"
    fi
    sleep 1
  done
}
# A program of the other side. It ends with the VM.
serve() {
  local name=$1
  shift
  local options=()
  while [[ "$1" == --setenv=* ]]; do options+=("$1"); shift; done
  # Unlike systemd, ip gives the program the devices of the namespace in /sys.
  systemd-run --quiet --collect --unit="vm-vpn-$name" "${options[@]}" "$(command -v ip)" netns exec "$space" "$@"
}
netbird_api() {
  local path=$1
  shift
  within curl --silent --show-error --fail --cacert "$tls/cert.pem" --max-time 20 \
    --header "Authorization: Token $(<"$work/netbird-token")" --header 'Content-Type: application/json' \
    "https://$server:8443/api/$path" "$@"
}
peer_netbird() { within env NB_DAEMON_ADDR="unix://$work/peer-netbird.sock" netbird "$@"; }
address() { ip -4 -o address show dev "$1" 2>/dev/null | awk '{ sub("/.*", "", $4); print $4 }' | grep .; }
reaches() {
  within python3 -c \
    'import socket,sys; s=socket.socket(); s.settimeout(3.0); raise SystemExit(0 if s.connect_ex((sys.argv[1], int(sys.argv[2]))) == 0 else 1)' \
    "$1" "$2"
}
# Where the NAS sends a browser that is not signed in. The certificate has to be
# the usual one for the usual name.
location() {
  within curl --silent --show-error --cacert /run/nas-caddy-ca/ca-bundle.crt --max-time 20 --output /dev/null \
    --write-out '%{redirect_url}' --resolve "$1:443:$2" "https://$1$3"
}
code() {
  within curl --silent --show-error --cacert /run/nas-caddy-ca/ca-bundle.crt --max-time 20 --output /dev/null \
    --write-out '%{http_code}' --resolve "$1:443:$2" "https://$1$3"
}

unreachable() { ! reaches "$1" 443; }

case "${1:?missing step}" in
servers)
  install -d -m 0700 "$work" "$work/netbird"
  ip netns add "$space"
  ip link add nvpn-host type veth peer name nvpn-peer netns "$space"
  # The peer would keep the MAC address from before udev sets the lasting one.
  udevadm settle
  ip address add 10.252.0.1/30 dev nvpn-host
  ip link set nvpn-host up
  ip -n "$space" link set lo up
  ip -n "$space" address add "$server/30" dev nvpn-peer
  ip -n "$space" link set nvpn-peer up

  cat >"$work/netbird.yaml" <<YAML
server:
  listenAddress: ":8443"
  exposedAddress: "https://$server:8443"
  healthcheckAddress: "127.0.0.1:9000"
  metricsPort: 9090
  logFile: console
  authSecret: vm-relay-secret
  dataDir: $work/netbird
  disableAnonymousMetrics: true
  disableGeoliteUpdate: true
  tls: {certFile: $tls/cert.pem, keyFile: $tls/key.pem}
  auth: {issuer: "https://$server:8443/oauth2"}
  store: {engine: sqlite, encryptionKey: MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE=}
YAML
  serve netbird --setenv=NB_SETUP_PAT_ENABLED=true --setenv=NB_DISABLE_GEOLOCATION=true \
    "$(command -v netbird-server)" --config "$work/netbird.yaml"
  wait_until "the NetBird server does not start" curl --silent --fail --cacert "$tls/cert.pem" "https://$server:8443/api/instance"

  within curl --silent --show-error --fail --cacert "$tls/cert.pem" --header 'Content-Type: application/json' \
    "https://$server:8443/api/setup" \
    --data '{"email":"vm@example.test","password":"Vm-netbird-passw0rd!","name":"VM","create_pat":true,"pat_expire_in":1}' |
    jq -er .personal_access_token >"$work/netbird-token"
  netbird_api setup-keys --data '{"name":"vm","type":"reusable","expires_in":86400,"auto_groups":[],"usage_limit":0,"ephemeral":false}' |
    jq -er .key >"$work/netbird-key"

  install -d -m 0700 "$work/peer-netbird"
  # The program sets the socket of the NAS unless the environment has another.
  serve peer-netbird --setenv=NB_DAEMON_ADDR="unix://$work/peer-netbird.sock" \
    --setenv=NB_STATE_DIR="$work/peer-netbird" --setenv=NB_CONFIG="$work/peer-netbird/config.json" \
    --setenv=NB_INTERFACE_NAME=vmnetbird --setenv=NB_WIREGUARD_PORT=51821 --setenv=NB_LOG_FILE=console \
    --setenv=NB_WG_KERNEL_DISABLED=true --setenv=NB_DISABLE_NAT_MAPPER=true \
    "$(command -v netbird)" service run
  wait_until "the second NetBird device does not start" test -S "$work/peer-netbird.sock"
  peer_netbird up --management-url "https://$server:8443" --setup-key-file "$work/netbird-key" --hostname vm-peer --disable-dns
  ;;
key)
  cat "$work/netbird-key"
  ;;
connected)
  host=${2:?missing host}
  wait_until "NetBird does not connect" address wt0
  nas=$(address wt0)
  wait_until "the peer does not reach the web interface" reaches "$nas" 443
  start=$(location "$host" "$nas" /)
  [[ "$start" == "https://$host/identity/"* ]] || fail "the start page through NetBird leads to $start"
  [[ "$(location "$host" "$nas" /vm-oci-probe/)" != "$start" ]] || fail "an application is missing on NetBird"
  [[ "$(location "$host" "$nas" /vm-oci-twin/)" == "$start" ]] || fail "an application is open on NetBird that does not name it"
  reaches "$nas" 18999 || fail "a listener is closed on NetBird, which it names"
  for port in 80 1021 9092 18998; do
    ! reaches "$nas" "$port" || fail "port $port is open on NetBird"
  done
  reaches "$nas" 22 || fail "SSH is closed on NetBird"
  [[ "$(location "$host" "$nas" /cockpit/)" != "$start" ]] || fail "Cockpit is closed on NetBird"

  # NetBird asks firewalld to trust its interface and edits the tables of others.
  [[ "$(firewall-cmd --get-zone-of-interface=wt0)" == nas-net* ]] || fail "wt0 left the zone of the NAS"
  ! nft list table inet nas-published | grep -Fi wt0 || fail "NetBird changed the rules for published ports"
  [[ "$(ps -o user= -p "$(systemctl show -p MainPID --value netbird.service)")" == netbird ]] || fail "NetBird runs as root"
  ! pgrep --full -- "$(<"$work/netbird-key")" >/dev/null || fail "the NetBird key is on a command line"
  ! journalctl -b --no-pager -o cat | grep -F -- "$(<"$work/netbird-key")" >/dev/null || fail "the NetBird key is in the journal"
  printf '%s\n' "$nas" >"$work/address"
  ;;
management)
  # The administration only over the VPN that has it. The namespace is a device of
  # the LAN here as well.
  host=${2:?missing host} zone=${3:?missing zone} administrator=${4:?missing administrator}
  lan=10.252.0.1
  vpn=$(address wt0)
  home=$(getent passwd "$administrator" | cut -d: -f6)
  ssh-keygen -q -t ed25519 -N '' -f "$work/ssh-key"
  install -d -m 0700 -o "$administrator" -g "$(id -g "$administrator")" "$home/.ssh"
  install -m 0600 -o "$administrator" -g "$(id -g "$administrator")" "$work/ssh-key.pub" "$home/.ssh/authorized_keys"
  firewall-cmd --zone="$zone" --add-interface=nvpn-host >/dev/null
  open_on_lan() { reaches "$lan" 22 && [[ "$(code "$host" "$lan" /cockpit/)" != 403 ]]; }
  closed_on_lan() {
    ! reaches "$lan" 22 || fail "SSH is open on the LAN"
    [[ "$(code "$host" "$lan" /cockpit/)" == 403 ]] || fail "Cockpit is open on the LAN"
    [[ "$(location "$host" "$lan" /)" == "https://$host/identity/"* ]] || fail "the closure reaches the start page"
    reaches "$vpn" 22 || fail "the closure reaches SSH on the VPN"
    [[ "$(code "$host" "$vpn" /cockpit/)" != 403 ]] || fail "the closure reaches Cockpit on the VPN"
  }

  open_on_lan || fail "the administration is closed on the LAN from the start"
  nas-lan-management close
  closed_on_lan
  systemctl is-active --quiet nas-lan-management.timer || fail "nothing ends the closure"
  ! nas-lan-management keep || fail "the closure was kept without a session over the VPN"
  # What the timer starts.
  systemctl start nas-lan-management.service
  open_on_lan || fail "a closure that nobody kept did not end"

  nas-lan-management close
  within ssh -i "$work/ssh-key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    "$administrator@$vpn" /run/wrappers/bin/sudo -S -p "''" /run/current-system/sw/bin/nas-lan-management keep \
    </var/lib/nas-test/setup/nasadmin.password || fail "a session over the VPN cannot keep the closure"
  ! systemctl is-active --quiet nas-lan-management.timer || fail "the timer would end a kept closure"
  systemctl start nas-lan-management.service
  closed_on_lan
  nas-lan-management open
  open_on_lan || fail "the administration does not open again"
  firewall-cmd --zone="$zone" --remove-interface=nvpn-host >/dev/null
  rm -f "$home/.ssh/authorized_keys"
  ;;
locked)
  ! address wt0 || fail "wt0 exists while the NAS is locked"
  for port in 22 443; do
    ! reaches "$(<"$work/address")" "$port" || fail "the locked NAS answers on NetBird"
  done
  ! systemctl start netbird.service 2>/dev/null || fail "NetBird started while the NAS was locked"
  systemctl reset-failed netbird.service
  ;;
recovered)
  wait_until "NetBird does not come back" address wt0
  nas=$(address wt0)
  [[ "$nas" == "$(<"$work/address")" ]] || fail "the NAS registered as a new device"
  wait_until "NetBird does not carry connections again" reaches "$nas" 443
  netbird_api peers | jq -er --arg ip "$nas" '.[] | select(.ip == $ip) | .id' |
    while read -r id; do netbird_api "peers/$id" --request DELETE >/dev/null; done
  wait_until "a NAS removed from NetBird is still reachable" unreachable "$nas"
  systemctl stop 'vm-vpn-*'
  ip netns del "$space"
  ;;
*) fail "unknown step $1" ;;
esac
