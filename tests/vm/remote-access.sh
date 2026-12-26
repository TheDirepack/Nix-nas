#!/usr/bin/env bash
# The VPN clients of the NAS against control servers of their own, so that no
# outside service is needed. A network namespace holds both servers and one
# other device of each VPN.
# usage: remote-access.sh servers | keys | connected ORIGIN | management ORIGIN ZONE ADMINISTRATOR |
#   locked | recovered
#
# In the test configuration only NetBird has the management of the NAS. Both VPNs
# are named by the application vm-oci-probe.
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
      journalctl --no-pager -b -n 40 -u tailscaled.service -u tailscaled-autoconnect.service \
        -u netbird.service -u netbird-login.service >&2 || true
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
headscale() { command headscale --config "$work/headscale.yaml" "$@"; }
netbird_api() {
  local path=$1
  shift
  within curl --silent --show-error --fail --cacert "$tls/cert.pem" --max-time 20 \
    --header "Authorization: Token $(<"$work/netbird-token")" --header 'Content-Type: application/json' \
    "https://$server:8443/api/$path" "$@"
}
peer_tailscale() { within tailscale --socket="$work/peer-tailscale.sock" "$@"; }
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

# Works without an application on the network.
answers() {
  case "$1" in
    tailscale0) peer_tailscale ping --c 3 --timeout 3s --until-direct=false "$2" ;;
    wt0) reaches "$2" 443 ;;
  esac
}
loses() { ! answers "$@"; }

case "${1:?missing step}" in
servers)
  install -d -m 0700 "$work" "$work/headscale" "$work/netbird"
  ip netns add "$space"
  ip link add nvpn-host type veth peer name nvpn-peer netns "$space"
  # The peer would keep the MAC address from before udev sets the lasting one.
  udevadm settle
  ip address add 10.252.0.1/30 dev nvpn-host
  ip link set nvpn-host up
  ip -n "$space" link set lo up
  ip -n "$space" address add "$server/30" dev nvpn-peer
  ip -n "$space" link set nvpn-peer up

  cat >"$work/headscale.yaml" <<YAML
server_url: https://$server:8085
listen_addr: 0.0.0.0:8085
metrics_listen_addr: 127.0.0.1:9091
grpc_listen_addr: 127.0.0.1:50443
noise: {private_key_path: $work/headscale/noise.key}
prefixes: {v4: 100.64.0.0/10, allocation: sequential}
derp:
  server:
    enabled: true
    region_id: 999
    region_code: vm
    region_name: VM
    verify_clients: true
    stun_listen_addr: 0.0.0.0:3479
    private_key_path: $work/headscale/derp.key
    automatically_add_embedded_derp_region: true
    ipv4: $server
  urls: []
  paths: []
  auto_update_enabled: false
disable_check_updates: true
database: {type: sqlite, sqlite: {path: $work/headscale/db.sqlite}}
tls_cert_path: $tls/cert.pem
tls_key_path: $tls/key.pem
dns: {magic_dns: false, override_local_dns: false, base_domain: vpn.test}
unix_socket: $work/headscale/headscale.sock
logtail: {enabled: false}
YAML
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
  # The function of the same name hides the program from command -v.
  serve headscale "$(type -P headscale)" --config "$work/headscale.yaml" serve
  serve netbird --setenv=NB_SETUP_PAT_ENABLED=true --setenv=NB_DISABLE_GEOLOCATION=true \
    "$(command -v netbird-server)" --config "$work/netbird.yaml"
  wait_until "Headscale does not start" curl --silent --fail --cacert "$tls/cert.pem" "https://$server:8085/health"
  wait_until "the NetBird server does not start" curl --silent --fail --cacert "$tls/cert.pem" "https://$server:8443/api/instance"

  headscale users create vm >/dev/null
  headscale preauthkeys create --user 1 --reusable --output json | jq -er .key >"$work/tailscale-key"
  within curl --silent --show-error --fail --cacert "$tls/cert.pem" --header 'Content-Type: application/json' \
    "https://$server:8443/api/setup" \
    --data '{"email":"vm@example.test","password":"Vm-netbird-passw0rd!","name":"VM","create_pat":true,"pat_expire_in":1}' |
    jq -er .personal_access_token >"$work/netbird-token"
  netbird_api setup-keys --data '{"name":"vm","type":"reusable","expires_in":86400,"auto_groups":[],"usage_limit":0,"ephemeral":false}' |
    jq -er .key >"$work/netbird-key"

  # The other device of each VPN.
  install -d -m 0700 "$work/peer-tailscale" "$work/peer-netbird"
  serve peer-tailscale --setenv=TS_DISABLE_PORTMAPPER=true --setenv=TS_NO_LOGS_NO_SUPPORT=true \
    "$(command -v tailscaled)" --tun=vmtailscale --statedir="$work/peer-tailscale" --socket="$work/peer-tailscale.sock" --port=41642
  # The program sets the socket of the NAS unless the environment has another.
  serve peer-netbird --setenv=NB_DAEMON_ADDR="unix://$work/peer-netbird.sock" \
    --setenv=NB_STATE_DIR="$work/peer-netbird" --setenv=NB_CONFIG="$work/peer-netbird/config.json" \
    --setenv=NB_INTERFACE_NAME=vmnetbird --setenv=NB_WIREGUARD_PORT=51821 --setenv=NB_LOG_FILE=console \
    --setenv=NB_WG_KERNEL_DISABLED=true --setenv=NB_DISABLE_NAT_MAPPER=true \
    "$(command -v netbird)" service run
  wait_until "the second Tailscale device does not start" test -S "$work/peer-tailscale.sock"
  wait_until "the second NetBird device does not start" test -S "$work/peer-netbird.sock"
  timeout 60 ip netns exec "$space" tailscale --socket="$work/peer-tailscale.sock" up --hostname=vm-peer \
    --login-server="https://$server:8085" --auth-key="file:$work/tailscale-key" --netfilter-mode=off --accept-dns=false
  peer_netbird up --management-url "https://$server:8443" --setup-key-file "$work/netbird-key" --hostname vm-peer --disable-dns
  ;;
keys)
  # The lines for nas-secrets set-tailscale-auth-key and set-netbird-setup-key.
  cat "$work/tailscale-key" "$work/netbird-key"
  ;;
connected)
  host=${2:?missing host}
  wait_until "Tailscale does not connect" address tailscale0
  wait_until "NetBird does not connect" address wt0
  for interface in tailscale0 wt0; do
    nas=$(address "$interface")
    wait_until "the other device does not reach the web interface through $interface" reaches "$nas" 443
    start=$(location "$host" "$nas" /)
    [[ "$start" == "https://$host/identity/"* ]] || fail "the start page through $interface leads to $start"
    [[ "$(location "$host" "$nas" /vm-oci-probe/)" != "$start" ]] || fail "an application is missing on $interface"
    [[ "$(location "$host" "$nas" /vm-oci-twin/)" == "$start" ]] || fail "an application is open on $interface that does not name it"
    reaches "$nas" 18999 || fail "a listener is closed on $interface, which it names"
    for port in 80 1021 9092 18998; do
      ! reaches "$nas" "$port" || fail "port $port is open on $interface"
    done
  done
  ! reaches "$(address tailscale0)" 22 || fail "SSH is open on a VPN without management"
  [[ "$(location "$host" "$(address tailscale0)" /cockpit/)" == "$(location "$host" "$(address tailscale0)" /)" ]] ||
    fail "Cockpit is open on a VPN without management"
  reaches "$(address wt0)" 22 || fail "SSH is closed on a VPN with management"
  [[ "$(location "$host" "$(address wt0)" /cockpit/)" != "$(location "$host" "$(address wt0)" /)" ]] ||
    fail "Cockpit is closed on a VPN with management"

  # NetBird asks firewalld to trust its interface and edits the tables of others.
  for interface in tailscale0 wt0; do
    [[ "$(firewall-cmd --get-zone-of-interface="$interface")" == nas-net* ]] || fail "$interface left the zone of the NAS"
  done
  ! nft list table inet nas-published | grep -Ei 'wt0|tailscale0' || fail "a VPN client changed the rules for published ports"
  [[ "$(ps -o user= -p "$(systemctl show -p MainPID --value netbird.service)")" == netbird ]] || fail "NetBird runs as root"
  # The keys stay between the vault, the staged files and the clients.
  for key in tailscale-key netbird-key; do
    ! pgrep --full -- "$(<"$work/$key")" >/dev/null || fail "a key is on a command line"
    ! journalctl -b --no-pager -o cat | grep -F -- "$(<"$work/$key")" >/dev/null || fail "a key is in the journal"
  done
  { address tailscale0; address wt0; } >"$work/addresses"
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
  for interface in tailscale0 wt0; do
    ! address "$interface" || fail "$interface exists while the NAS is locked"
  done
  while read -r nas; do
    for port in 22 443; do
      ! reaches "$nas" "$port" || fail "the locked NAS answers on a VPN"
    done
  done <"$work/addresses"
  ! systemctl start tailscaled.service 2>/dev/null || fail "Tailscale started while the NAS was locked"
  ! systemctl start netbird.service 2>/dev/null || fail "NetBird started while the NAS was locked"
  systemctl reset-failed tailscaled.service netbird.service
  ;;
recovered)
  wait_until "Tailscale does not come back" address tailscale0
  wait_until "NetBird does not come back" address wt0
  [[ "$({ address tailscale0; address wt0; })" == "$(<"$work/addresses")" ]] || fail "the NAS registered as a new device"
  tailscale_address=$(address tailscale0)
  netbird_address=$(address wt0)
  wait_until "Tailscale does not carry connections again" answers tailscale0 "$tailscale_address"
  wait_until "NetBird does not carry connections again" answers wt0 "$netbird_address"
  # Without the NAS in its list a server lets no other device reach it.
  headscale nodes list --output json | jq -er '.[] | select(.name != "vm-peer") | .id' |
    while read -r id; do headscale nodes delete --identifier "$id" --force >/dev/null; done
  netbird_api peers | jq -er --arg ip "$netbird_address" '.[] | select(.ip == $ip) | .id' |
    while read -r id; do netbird_api "peers/$id" --request DELETE >/dev/null; done
  wait_until "a NAS removed from Tailscale is still reachable" loses tailscale0 "$tailscale_address"
  wait_until "a NAS removed from NetBird is still reachable" loses wt0 "$netbird_address"
  systemctl stop 'vm-vpn-*'
  ip netns del "$space"
  ;;
*) fail "unknown step $1" ;;
esac
