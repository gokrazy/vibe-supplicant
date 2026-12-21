#!/bin/sh
# Runs one scenario of NetworkManager with the supplicant behind it,
# against hostapd on simulated WiFi radios (mac80211_hwsim).
# NetworkManager talks to its supplicant on D-Bus (fi.w1.wpa_supplicant1):
# vibesup -dbus takes wpa_supplicant's place there.
# Needs sudo, and Nix for NetworkManager, hostapd, dbus, dnsmasq and iw.
#
#   radio 1, network namespace nm-ap:   hostapd (the AP) and dnsmasq (DHCP),
#                                        10.77.0.1
#   radio 2, network namespace nm-sta:  the supplicant and NetworkManager,
#                                        10.77.0.100 to 150 by DHCP
#   a D-Bus system bus of its own:      dbus-daemon, socket in the log directory.
#                                        The machine's system bus is not touched.
#
# Every scenario starts the AP, the supplicant and NetworkManager,
# waits until NetworkManager offers the station's interface
# ("disconnected": without a supplicant, it stays "unavailable"),
# and but for MODE=offer, checks that "nmcli dev wifi list" shows the AP:
# the supplicant's scan results.
# The scenarios that connect then wait for "connected"
# with an address from DHCP, ping the AP, disconnect with nmcli,
# and check that NetworkManager and the AP agree that we left.
#
# NetworkManager runs in a mount namespace of its own (ip netns exec makes it),
# in which
#   - /sys is read-only.
#     With a writable /sys, NetworkManager waits for udev to announce a link
#     (nm_linux_platform_new), which the host's udev never does
#     for a link in another network namespace:
#     the device would stay unmanaged.
#   - /run is an empty tmpfs, so its PID file and runtime state are its own.
#   - /var/lib is in the log directory.
# Its configuration manages only the station's interface,
# keeps profiles in the log directory,
# and leaves DNS, the host name and polkit alone.
#
# It changes the host:
# it loads and unloads mac80211_hwsim
# and creates the network namespaces nm-ap and nm-sta.
#
# Exit status: 0 = PASS, 1 = FAIL, 77 = hostapd could not start the AP.
#
# The scenario is in the environment:
#
#   MODE=           offer        only until NetworkManager offers the interface
#                   list         only up to the list of networks (default)
#                   wpa2         WPA2-Personal, nmcli dev wifi connect
#                   wpa2-wrong   the same with a wrong passphrase:
#                                no connection, and the supplicant
#                                must have sent the PskMismatch signal,
#                                for which NetworkManager asks for the passphrase
#                   sae          WPA3-Personal
#                   open         no encryption
#                   pmf          WPA2-Personal, management frame protection
#                                required in the profile (wifi-sec.pmf required)
#                                and at the AP.
#                                Once connected, somebody sends
#                                an unprotected deauthentication:
#                                the station must ask the AP (SA query),
#                                get its answer and stay.
#                                The D-Bus front end's scanner has
#                                nl80211 sockets of its own open meanwhile.
#                   pmf-unprotected  the same profile,
#                                an AP without management frame protection:
#                                no connection, and the supplicant's log
#                                must say that it skipped the AP for that
#                   peap         WPA2-Enterprise, PEAP with EAP-MSCHAPv2,
#                                hostapd's EAP server;
#                                a profile with CA certificate, server name,
#                                identity, anonymous identity and password
#                   sleep        WPA2-Personal, then three times
#                                what a suspend does to NetworkManager
#                                (its Sleep method): it removes the interface
#                                from the supplicant, and on waking adds it
#                                again, scans and reconnects.
#                                Prints how long each reconnect took.
#                                Before the third wake, the AP moves
#                                from channel 6 to 11: the channel that
#                                the supplicant remembers is wrong.
#   SUPPLICANT=     vibesup (default), or wpa_supplicant as the reference
#   EAP_CA=system   with MODE=peap and SUPPLICANT=vibesup:
#                   the profile takes the system's CAs (802-1x.system-ca-certs)
#                   and names the server exactly (802-1x.domain-match).
#                   vibesup's system CAs are only the run's CA (SSL_CERT_FILE)
#   SWAP=1          with MODE=wpa2: what a laptop's owner does to try vibesup.
#                   Connect with wpa_supplicant behind NetworkManager,
#                   start vibesup -dbus, which waits for the bus name,
#                   then stop wpa_supplicant:
#                   NetworkManager must reconnect through vibesup by itself
#   SCAN_RAND=      NetworkManager's wifi.scan-rand-mac-address:
#                   yes (its default) or no.
#                   With yes, it gives the interface a random address
#                   for its scans while disconnected
#                   (and takes the link down and up to set it and to restore it);
#                   with no, only the supplicant can randomize them
#   CAPTURE=1       capture all frames on the air (hwsim0).
#                   With SUPPLICANT=vibesup (and not SWAP=1):
#                   no probe request may come from the station's own address
#                   while NetworkManager is not connected,
#                   and once it is, a scan that it asks for must succeed
#                   (from the station's own address:
#                   the kernel refuses a random one while connected)
#   SSID=, PASSPHRASE=  network name and passphrase
#   HOSTAPD_EXTRA=  more lines for hostapd.conf (later lines win)
#   NIXPKGS=        see run.sh
set -eu
. "$(dirname "$0")/lock.sh"

here=$(cd "$(dirname "$0")" && pwd)
MODE=${MODE:-list}
case "$MODE" in
offer | list) ;;
wpa2 | wpa2-wrong | sae | open | pmf | pmf-unprotected) ;;
peap | sleep) ;;
*)
	echo "unknown MODE=$MODE"
	exit 1
	;;
esac
SUPPLICANT=${SUPPLICANT:-vibesup}
SWAP=${SWAP:-0}
CAPTURE=${CAPTURE:-0}
case "${SCAN_RAND:-yes}" in
yes | no) ;;
*)
	echo "SCAN_RAND=$SCAN_RAND: want yes or no"
	exit 1
	;;
esac
if [ "$SWAP" = 1 ] && { [ "$MODE" != wpa2 ] || [ "$SUPPLICANT" != vibesup ]; }; then
	echo "SWAP=1 needs MODE=wpa2 and SUPPLICANT=vibesup"
	exit 1
fi
EAP_CA=${EAP_CA:-}
if [ -n "$EAP_CA" ] && { [ "$EAP_CA" != system ] || [ "$MODE" != peap ] || [ "$SUPPLICANT" != vibesup ]; }; then
	echo "EAP_CA=system needs MODE=peap and SUPPLICANT=vibesup"
	exit 1
fi
# Test the code in this checkout, not whatever binary is installed.
(cd "$here/.." && go install ./cmd/vibesup)
GOBIN=$(go env GOBIN)
GOBIN=${GOBIN:-$(go env GOPATH)/bin}
SSID=${SSID:-vibe-hwsim}
PASSPHRASE=${PASSPHRASE:-correct-horse-battery}
TRY_PASSPHRASE=$PASSPHRASE
[ "$MODE" = wpa2-wrong ] && TRY_PASSPHRASE=wrong-horse-battery
LOGS=$(mktemp -d)
TRACE=$LOGS/supplicant.dbus.txt
NMSTATE=$LOGS/nm-state

# Like run.sh. NetworkManager 1.58.1.
NIXPKGS=${NIXPKGS:-github:NixOS/nixpkgs/dd3cfcafd3168dacca0c76edcb40f60247041ade}
nixpkg() { nix build --no-link --print-out-paths "$NIXPKGS#$1" | grep -v -- -man; }
HOSTAPD=$(nixpkg hostapd)/bin/hostapd
IW=$(nixpkg iw)/bin/iw
DNSMASQ=$(nixpkg dnsmasq)/bin/dnsmasq
DBUS=$(nixpkg dbus)/bin
NM=$(nixpkg networkmanager)/bin
WPA_SUPPLICANT=$(nixpkg wpa_supplicant)/bin/wpa_supplicant
TCPDUMP=$(nixpkg tcpdump)/bin/tcpdump

mkdir "$NMSTATE" "$NMSTATE/var-lib" "$NMSTATE/system-connections" "$LOGS/nm" "$LOGS/nm/conf.d" "$LOGS/nm/system-conf.d" "$LOGS/vibesup-state"

ap_ns() { sudo ip netns exec nm-ap "$@"; }
sta_ns() { sudo ip netns exec nm-sta "$@"; }
BUS_ADDRESS=unix:path=$LOGS/system_bus_socket
on_bus() { sudo env DBUS_SYSTEM_BUS_ADDRESS="$BUS_ADDRESS" "$@"; }
nmcli() { on_bus "$NM/nmcli" "$@"; }
OK=1
fail() {
	echo "$1"
	OK=0
}

cleanup() {
	set +e
	# NetworkManager first: the trace then ends with how it lets go of the supplicant.
	[ -n "${NM_PID:-}" ] && sudo kill "$NM_PID" && sleep 1
	for ns in nm-sta nm-ap; do
		sudo ip netns pids "$ns" 2>/dev/null | xargs -r sudo kill
	done
	sleep 0.5
	[ -n "${TCPDUMP_PID:-}" ] && sudo kill "$TCPDUMP_PID"
	[ -n "${MONITOR_PID:-}" ] && sudo kill "$MONITOR_PID"
	[ -n "${BUS_PID:-}" ] && sudo kill "$BUS_PID"
	for ns in nm-sta nm-ap; do
		sudo ip netns del "$ns" 2>/dev/null
	done
	sudo rmmod mac80211_hwsim
	# What root wrote: readable without sudo.
	sudo chown -R "$(id -u):$(id -g)" "$LOGS"
}
trap cleanup EXIT

# --- The bus, and a trace of what goes to and comes from the supplicant

cat > "$LOGS/bus.conf" <<END
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>system</type>
  <listen>$BUS_ADDRESS</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_type="method_call"/>
    <allow send_destination="*" eavesdrop="true"/>
    <allow receive_sender="*"/>
    <allow eavesdrop="true"/>
  </policy>
</busconfig>
END
# shellcheck disable=SC2024 # the log is the user's, like all of them
sudo "$DBUS/dbus-daemon" --config-file="$LOGS/bus.conf" --nofork --nosyslog > "$LOGS/dbus-daemon.log" 2>&1 &
BUS_PID=$!
for _ in $(seq 50); do
	[ -S "$LOGS/system_bus_socket" ] && break
	sleep 0.1
done
[ -S "$LOGS/system_bus_socket" ] || { echo "dbus-daemon did not start:"; cat "$LOGS/dbus-daemon.log"; exit 1; }
on_bus "$DBUS/dbus-monitor" --system \
	"sender='fi.w1.wpa_supplicant1'" \
	"destination='fi.w1.wpa_supplicant1'" \
	"type='signal',sender='org.freedesktop.DBus',arg0='fi.w1.wpa_supplicant1'" \
	"type='method_call',destination='org.freedesktop.DBus',arg0='fi.w1.wpa_supplicant1'" \
	> "$TRACE" 2> "$LOGS/dbus-monitor.log" &
MONITOR_PID=$!
# A connection loses its name when it becomes a monitor.
for _ in $(seq 50); do
	grep -q NameLost "$TRACE" && break
	sleep 0.1
done
grep -q NameLost "$TRACE" || { echo "dbus-monitor did not start:"; cat "$LOGS/dbus-monitor.log"; exit 1; }

# --- Two simulated radios, each in its network namespace

sudo modprobe mac80211_hwsim radios=2
for _ in $(seq 50); do
	[ -d /sys/devices/virtual/mac80211_hwsim/hwsim1/ieee80211 ] && break
	sleep 0.1
done
# The radios of mac80211_hwsim, not those of real WiFi cards:
AP_PHY=$(basename /sys/devices/virtual/mac80211_hwsim/hwsim0/ieee80211/phy*)
STA_PHY=$(basename /sys/devices/virtual/mac80211_hwsim/hwsim1/ieee80211/phy*)
sudo ip netns add nm-ap
sudo ip netns add nm-sta
sudo "$IW" phy "$AP_PHY" set netns name nm-ap
sudo "$IW" phy "$STA_PHY" set netns name nm-sta
AP_DEV=$(ap_ns ls /sys/class/net | grep -v '^lo$')
STA_DEV=$(sta_ns ls /sys/class/net | grep -v '^lo$')
# Before NetworkManager can change it.
STA_ADDR=$(sta_ns cat "/sys/class/net/$STA_DEV/address")
# The times (seconds since the epoch) from which and until which
# NetworkManager was not connected, one line each: "<from> <until>".
UNCONNECTED=$LOGS/unconnected.txt
unconnected_from() { printf '%s' "$(date +%s.%N)" >> "$UNCONNECTED"; }
unconnected_until() { echo " $(date +%s.%N)" >> "$UNCONNECTED"; }
if [ "$CAPTURE" = 1 ]; then
	# hwsim0 sees all frames of all simulated radios.
	sudo ip link set hwsim0 up
	sudo "$TCPDUMP" -i hwsim0 -w "$LOGS/air.pcap" 2>/dev/null &
	TCPDUMP_PID=$!
fi
unconnected_from
ap_ns ip link set lo up
sta_ns ip link set lo up

# --- The AP

if [ "$MODE" = peap ]; then
	EAP_CERTS=$LOGS/certs
	EAP_IDENTITY=alice@hwsim.example
	EAP_SERVER_NAME=radius.hwsim.example
	mkdir "$EAP_CERTS"
	nix shell "$NIXPKGS#openssl" -c sh -eu "$here/certs.sh" "$EAP_CERTS" "$EAP_SERVER_NAME" "$EAP_IDENTITY" > "$LOGS/certs.log" 2>&1 ||
		{ cat "$LOGS/certs.log"; exit 1; }
	printf '* PEAP\n"%s" MSCHAPV2 "%s" [2]\n' "$EAP_IDENTITY" "$PASSPHRASE" > "$LOGS/eap_users"
fi
cat > "$LOGS/hostapd.conf" <<END
interface=$AP_DEV
driver=nl80211
ssid=$SSID
hw_mode=g
channel=6
ctrl_interface=$LOGS/hostapd-ctrl
END
case "$MODE" in
offer | list)
	printf 'wpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=%s\n' "$PASSPHRASE"
	;;
wpa2 | wpa2-wrong | sleep)
	printf 'wpa=2\nwpa_key_mgmt=WPA-PSK\nrsn_pairwise=CCMP\nwpa_passphrase=%s\n' "$PASSPHRASE"
	;;
pmf)
	printf 'wpa=2\nwpa_key_mgmt=WPA-PSK WPA-PSK-SHA256\nrsn_pairwise=CCMP\nieee80211w=2\nwpa_passphrase=%s\n' "$PASSPHRASE"
	;;
pmf-unprotected)
	# PSK-SHA256 too: only management frame protection is missing.
	printf 'wpa=2\nwpa_key_mgmt=WPA-PSK WPA-PSK-SHA256\nrsn_pairwise=CCMP\nieee80211w=0\nwpa_passphrase=%s\n' "$PASSPHRASE"
	;;
sae)
	printf 'wpa=2\nwpa_key_mgmt=SAE\nrsn_pairwise=CCMP\nieee80211w=2\nsae_pwe=2\nwpa_passphrase=%s\n' "$PASSPHRASE"
	;;
peap)
	cat <<END
wpa=2
wpa_key_mgmt=WPA-EAP
rsn_pairwise=CCMP
ieee8021x=1
eap_server=1
eap_user_file=$LOGS/eap_users
ca_cert=$EAP_CERTS/ca.pem
server_cert=$EAP_CERTS/server.pem
private_key=$EAP_CERTS/server.key
END
	;;
esac >> "$LOGS/hostapd.conf"
printf '%s\n' "${HOSTAPD_EXTRA:-}" >> "$LOGS/hostapd.conf"

ap_ns "$HOSTAPD" -t -d "$LOGS/hostapd.conf" > "$LOGS/hostapd.log" 2>&1 &
HOSTAPD_PID=$!
for _ in $(seq 100); do
	grep -q AP-ENABLED "$LOGS/hostapd.log" && break
	# hostapd exits if it cannot create the AP.
	sudo kill -0 "$HOSTAPD_PID" || break
	sleep 0.1
done
if ! grep -q AP-ENABLED "$LOGS/hostapd.log"; then
	echo "hostapd could not start the AP:"
	tail -5 "$LOGS/hostapd.log"
	exit 77
fi
ap_ns ip addr add 10.77.0.1/24 dev "$AP_DEV"
ap_ns "$DNSMASQ" --keep-in-foreground --conf-file=/dev/null --user=root --port=0 \
	--interface="$AP_DEV" --bind-interfaces --dhcp-range=10.77.0.100,10.77.0.150,1h \
	--dhcp-leasefile="$LOGS/dnsmasq.leases" --pid-file="$LOGS/dnsmasq.pid" --log-dhcp \
	> "$LOGS/dnsmasq.log" 2>&1 &

# --- The supplicant

start_vibesup() { # <log file>
	# Empty: crypto/x509's own places for the system's CAs.
	cert_file=
	cert_dir=
	if [ "$EAP_CA" = system ]; then
		cert_file=$EAP_CERTS/ca.pem
		cert_dir=$LOGS/no-cas
		mkdir -p "$cert_dir"
	fi
	sta_ns env DBUS_SYSTEM_BUS_ADDRESS="$BUS_ADDRESS" SSL_CERT_FILE="$cert_file" SSL_CERT_DIR="$cert_dir" "$GOBIN/vibesup" -dbus -dbus-state-dir="$LOGS/vibesup-state" > "$1" 2>&1 &
}
start_wpa_supplicant() {
	# -u: the D-Bus API, and no interfaces of its own.
	sta_ns env DBUS_SYSTEM_BUS_ADDRESS="$BUS_ADDRESS" "$WPA_SUPPLICANT" -u -dd -t > "$LOGS/supplicant.log" 2>&1 &
}
first=$SUPPLICANT
[ "$SWAP" = 1 ] && first=wpa_supplicant
case "$first" in
vibesup) start_vibesup "$LOGS/supplicant.log" ;;
wpa_supplicant) start_wpa_supplicant ;;
*)
	echo "unknown SUPPLICANT=$SUPPLICANT"
	exit 1
	;;
esac
SUPPLICANT_PID=$!
has_owner() {
	on_bus "$DBUS/dbus-send" --system --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus \
		org.freedesktop.DBus.NameHasOwner "string:$1" | grep -q 'boolean true'
}
for _ in $(seq 100); do
	has_owner fi.w1.wpa_supplicant1 && break
	sudo kill -0 "$SUPPLICANT_PID" || break
	sleep 0.1
done
if ! has_owner fi.w1.wpa_supplicant1; then
	echo "the supplicant did not take the name fi.w1.wpa_supplicant1:"
	tail -20 "$LOGS/supplicant.log"
	exit 1
fi

# --- NetworkManager

cat > "$LOGS/nm/NetworkManager.conf" <<END
[main]
plugins=keyfile
dhcp=internal
dns=none
rc-manager=unmanaged
systemd-resolved=false
hostname-mode=none
auth-polkit=root-only
no-auto-default=*

[logging]
level=DEBUG
domains=ALL,SUPPLICANT:TRACE,WIFI:TRACE,WIFI_SCAN:TRACE

[keyfile]
path=$NMSTATE/system-connections
unmanaged-devices=except:interface-name:$STA_DEV

[device]
wifi.backend=wpa_supplicant
wifi.scan-rand-mac-address=${SCAN_RAND:-yes}

[connectivity]
enabled=false
END
# The mount namespace, see the header.
# Its root mount is a slave of the host's: nothing mounted here shows outside.
cat > "$LOGS/nm/nm-ns.sh" <<END
set -eu
mount -o remount,bind,ro /sys
current_system=\$(readlink /run/current-system)
# mount, ln and mkdir live under /run/current-system too.
PATH=\$(readlink -f /run/current-system/sw/bin):\$PATH
mount -t tmpfs -o mode=0755 nm-run /run
ln -s "\$current_system" /run/current-system
mount --bind "$NMSTATE/var-lib" /var/lib
mkdir /var/lib/NetworkManager
exec env DBUS_SYSTEM_BUS_ADDRESS="$BUS_ADDRESS" "$NM/NetworkManager" --debug \\
	--config="$LOGS/nm/NetworkManager.conf" \\
	--config-dir="$LOGS/nm/conf.d" \\
	--system-config-dir="$LOGS/nm/system-conf.d"
END
sta_ns sh "$LOGS/nm/nm-ns.sh" > "$LOGS/NetworkManager.log" 2>&1 &
NM_PID=$!

current_auth_mode() {
	path=$(on_bus "$DBUS/dbus-send" --system --print-reply --dest=fi.w1.wpa_supplicant1 /fi/w1/wpa_supplicant1 \
		fi.w1.wpa_supplicant1.GetInterface "string:$STA_DEV" | sed -n 's/.*object path "\(.*\)"/\1/p')
	on_bus "$DBUS/dbus-send" --system --print-reply --dest=fi.w1.wpa_supplicant1 "$path" \
		org.freedesktop.DBus.Properties.Get string:fi.w1.wpa_supplicant1.Interface string:CurrentAuthMode |
		sed -n 's/.*string "\(.*\)"/\1/p'
}
dev_state() { nmcli -g GENERAL.STATE dev show "$STA_DEV"; }
wait_state() { # <seconds> <state, e.g. "30 (disconnected)">
	for _ in $(seq $(($1 * 5))); do
		[ "$(dev_state)" = "$2" ] && return
		sleep 0.2
	done
	return 1
}

echo "=== waiting for NetworkManager to offer $STA_DEV"
for _ in $(seq 150); do
	nmcli -t -f DEVICE,STATE dev 2>&1 | grep -qx "$STA_DEV:disconnected" && break
	sudo kill -0 "$NM_PID" || break
	sleep 0.2
done
nmcli dev
if ! nmcli -t -f DEVICE,STATE dev | grep -qx "$STA_DEV:disconnected"; then
	echo "NetworkManager does not offer $STA_DEV"
	nmcli dev show "$STA_DEV" || true
	tail -30 "$LOGS/NetworkManager.log"
	exit 1
fi

if [ "$MODE" != offer ]; then
	echo "=== nmcli dev wifi list: the supplicant's scan results must have $SSID"
	seen=0
	for _ in $(seq 10); do
		if nmcli -t -f SSID dev wifi list ifname "$STA_DEV" --rescan yes | grep -qx "$SSID"; then
			seen=1
			break
		fi
		sleep 1
	done
	nmcli dev wifi list ifname "$STA_DEV" --rescan no
	[ "$seen" = 1 ] || { echo "NetworkManager does not list $SSID"; exit 1; }
fi

CONNECT=0
case "$MODE" in
open)
	echo "=== connecting"
	nmcli -w 60 dev wifi connect "$SSID" ifname "$STA_DEV" || CONNECT=$?
	;;
wpa2 | wpa2-wrong | sae | sleep)
	echo "=== connecting"
	nmcli -w 60 dev wifi connect "$SSID" password "$TRY_PASSPHRASE" ifname "$STA_DEV" || CONNECT=$?
	;;
pmf | pmf-unprotected)
	echo "=== connecting"
	# autoconnect no: one activation, that of nmcli con up.
	nmcli con add type wifi con-name "$SSID" ifname "$STA_DEV" ssid "$SSID" \
		connection.autoconnect no \
		wifi-sec.key-mgmt wpa-psk wifi-sec.psk "$TRY_PASSPHRASE" wifi-sec.pmf required
	nmcli -w 60 con up "$SSID" ifname "$STA_DEV" || CONNECT=$?
	;;
peap)
	echo "=== connecting"
	if [ "$EAP_CA" = system ]; then
		set -- 802-1x.system-ca-certs yes 802-1x.domain-match "$EAP_SERVER_NAME"
	else
		set -- 802-1x.ca-cert "$EAP_CERTS/ca.pem" 802-1x.domain-suffix-match "$EAP_SERVER_NAME"
	fi
	nmcli con add type wifi con-name "$SSID" ifname "$STA_DEV" ssid "$SSID" \
		connection.autoconnect no \
		wifi-sec.key-mgmt wpa-eap \
		802-1x.eap peap 802-1x.phase2-auth mschapv2 \
		802-1x.identity "$EAP_IDENTITY" 802-1x.anonymous-identity "anonymous@${EAP_IDENTITY#*@}" \
		802-1x.password "$TRY_PASSPHRASE" "$@"
	nmcli -w 60 con up "$SSID" ifname "$STA_DEV" || CONNECT=$?
	;;
esac
[ "$MODE" = offer ] || [ "$MODE" = list ] || nmcli -f GENERAL.STATE,GENERAL.REASON,GENERAL.CONNECTION,IP4.ADDRESS dev show "$STA_DEV" || true

# Every ping must be answered:
# ping exits with 0 as long as one is.
ping_ap() {
	sta_ns ping -c 3 -W 2 10.77.0.1 > "$LOGS/ping.txt" 2>&1 || true
	cat "$LOGS/ping.txt"
	grep -q '^3 packets transmitted, 3 received' "$LOGS/ping.txt"
}
unprotected_deauth() {
	echo "=== an unprotected deauthentication (as anyone could send)"
	sta=$(ap_ns "$IW" dev "$AP_DEV" station dump | awk '/^Station/ { print $2 }')
	ap=$(ap_ns cat "/sys/class/net/$AP_DEV/address")
	# A radiotap header and the frame (IEEE 802.11-2020, 9.3.3.12),
	# on a monitor interface of the AP's radio.
	ap_ns "$IW" phy "$AP_PHY" interface add spoof0 type monitor
	ap_ns ip link set spoof0 up
	ap_ns "$(nixpkg python3)/bin/python3" -I -c '
import socket, sys
mac = lambda s: bytes.fromhex(s.replace(":", ""))
dst, src = mac(sys.argv[1]), mac(sys.argv[2])
radiotap = bytes([0, 0, 8, 0, 0, 0, 0, 0])
reason = (7).to_bytes(2, "little") # class 3 frame from a station the AP does not know
deauth = bytes([0xc0, 0, 0, 0]) + dst + src + src + bytes(2) + reason
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("spoof0", 0))
s.send(radiotap + deauth)
' "$sta" "$ap"
	sleep 2
	grep -q 'Received SA Query Request' "$LOGS/hostapd.log" || fail "the station did not send an SA query"
	if [ "$SUPPLICANT" = vibesup ]; then
		grep -q 'the AP answered our SA query' "$LOGS/supplicant.log" || fail "the station did not get the AP's SA query response"
	fi
	[ "$(grep -c AP-STA-CONNECTED "$LOGS/hostapd.log")" = 1 ] || fail "the station reconnected after an unprotected deauthentication"
	[ "$(dev_state)" = "100 (connected)" ] || fail "NetworkManager does not report connected after the deauthentication: $(dev_state)"
	ping_ap || fail "pings were lost after the deauthentication"
}
nm_sleep() { # true or false
	on_bus "$DBUS/dbus-send" --system --print-reply --dest=org.freedesktop.NetworkManager /org/freedesktop/NetworkManager \
		org.freedesktop.NetworkManager.Sleep "boolean:$1" > /dev/null
}
sleep_wake() {
	for n in 1 2 3; do
		echo "=== sleep $n"
		unconnected_from
		nm_sleep true
		wait_state 10 "10 (unmanaged)" || fail "NetworkManager did not go to sleep: $(dev_state)"
		if [ "$n" = 3 ]; then
			echo "moving the AP to channel 11"
			ap_ns "$(dirname "$HOSTAPD")/hostapd_cli" -p "$LOGS/hostapd-ctrl" chan_switch 5 2462 > /dev/null
			for _ in $(seq 50); do
				grep -q 'AP-CSA-FINISHED freq=2462' "$LOGS/hostapd.log" && break
				sleep 0.1
			done
			grep -q 'AP-CSA-FINISHED freq=2462' "$LOGS/hostapd.log" || { fail "the AP did not move to channel 11"; return; }
		fi
		sleep 1
		start=$(date +%s%N)
		nm_sleep false
		# Every 50 ms, for the time it took.
		connected=0
		for _ in $(seq 600); do
			if [ "$(dev_state)" = "100 (connected)" ]; then
				connected=1
				break
			fi
			sleep 0.05
		done
		end=$(date +%s%N)
		[ "$connected" = 1 ] || { fail "NetworkManager did not reconnect after waking: $(dev_state)"; return; }
		unconnected_until
		echo "reconnected $(((end - start) / 1000000)) ms after waking"
	done
	ping_ap || fail "pings were lost after waking"
}
# A scan that NetworkManager asks for while connected,
# as it does every few minutes, and when somebody wants the list of networks.
scan_connected() {
	echo "=== a scan while connected"
	done_before=$(grep -c 'member=ScanDone' "$TRACE" || true)
	start=$(date +%s%N)
	# NetworkManager refuses a scan right after the last one.
	for _ in $(seq 20); do
		nmcli dev wifi rescan ifname "$STA_DEV" 2> /dev/null && break
		sleep 1
	done
	# Up to vibesup's scanTimeout.
	for _ in $(seq 150); do
		[ "$(grep -c 'member=ScanDone' "$TRACE" || true)" -gt "$done_before" ] && break
		sleep 0.1
	done
	end=$(date +%s%N)
	[ "$(grep -c 'member=ScanDone' "$TRACE" || true)" -gt "$done_before" ] || { fail "no ScanDone signal after a scan while connected"; return; }
	# The signal's argument (success) is on the line after it.
	ok=$(grep -A1 'member=ScanDone' "$TRACE" | tail -1 | awk '{ print $2 }')
	echo "ScanDone ($ok) $(((end - start) / 1000000)) ms after asking"
	[ "$ok" = true ] || fail "the scan while connected failed"
	[ "$(dev_state)" = "100 (connected)" ] || fail "NetworkManager does not report connected after the scan: $(dev_state)"
}
swap() {
	echo "=== starting vibesup, then stopping wpa_supplicant"
	start_vibesup "$LOGS/vibesup.log"
	swap_pid=$!
	sleep 1
	sudo kill -0 "$swap_pid" || { echo "vibesup exited:"; cat "$LOGS/vibesup.log"; exit 1; }
	# wpa_supplicant itself: $SUPPLICANT_PID is sudo's.
	for pid in $(sudo ip netns pids nm-sta); do
		[ "$(cat "/proc/$pid/comm")" = wpa_supplicant ] && sudo kill "$pid"
	done
	for _ in $(seq 50); do
		grep -q 'serving fi.w1.wpa_supplicant1' "$LOGS/vibesup.log" && break
		sleep 0.1
	done
	grep -q 'serving fi.w1.wpa_supplicant1' "$LOGS/vibesup.log" || { echo "vibesup did not get the name:"; cat "$LOGS/vibesup.log"; exit 1; }
	echo "=== waiting for NetworkManager to reconnect through vibesup"
	wait_state 60 "100 (connected)" || fail "NetworkManager did not reconnect: $(dev_state)"
	nmcli -f GENERAL.STATE,GENERAL.CONNECTION,IP4.ADDRESS dev show "$STA_DEV" || true
	grep -q 'connection authorized' "$LOGS/vibesup.log" || fail "vibesup did not connect"
	if [ "$OK" = 1 ]; then
		echo "=== pinging the AP through vibesup"
		ping_ap || fail "pings were lost"
	fi
}

case "$MODE" in
offer | list) ;;
wpa2-wrong | pmf-unprotected)
	[ "$CONNECT" != 0 ] || fail "nmcli connected"
	sleep 2
	[ "$(dev_state)" != "100 (connected)" ] || fail "NetworkManager reports connected"
	if [ "$MODE" = wpa2-wrong ]; then
		grep -q 'member=PskMismatch' "$TRACE" || fail "no PskMismatch signal from the supplicant"
	else
		# vibesup's reason to skip the AP, and wpa_supplicant's.
		grep -qE 'does not offer management frame protection, which the configuration requires|skip RSN IE - no mgmt frame protection' "$LOGS/supplicant.log" ||
			fail "the supplicant's log does not say that it skipped the AP for want of management frame protection"
	fi
	! grep -q AP-STA-CONNECTED "$LOGS/hostapd.log" || fail "hostapd let the station in"
	;;
*)
	[ "$CONNECT" = 0 ] || fail "nmcli could not connect (exit status $CONNECT)"
	wait_state 30 "100 (connected)" || fail "NetworkManager does not report connected"
	unconnected_until
	# What the connection negotiated, in wpa_supplicant's words.
	case "$MODE" in
	open) want=NONE ;;
	sae) want=SAE ;;
	pmf) want=WPA2-PSK-SHA256 ;;
	peap) want=EAP-PEAP ;;
	# The profiles do not restrict wifi-sec.proto: WPA and RSN.
	*) want=WPA2-PSK+WPA-PSK ;;
	esac
	mode=$(current_auth_mode)
	[ "$mode" = "$want" ] || fail "CurrentAuthMode is \"$mode\", want \"$want\""
	if [ "$OK" = 1 ]; then
		echo "=== pinging the AP"
		ping_ap || fail "pings were lost"
	fi
	[ "$CAPTURE" = 1 ] && [ "$OK" = 1 ] && scan_connected
	[ "$MODE" = pmf ] && [ "$OK" = 1 ] && unprotected_deauth
	[ "$SWAP" = 1 ] && [ "$OK" = 1 ] && swap
	[ "$MODE" = sleep ] && [ "$OK" = 1 ] && sleep_wake
	echo "=== disconnecting"
	nmcli dev disconnect "$STA_DEV" || fail "nmcli dev disconnect failed"
	wait_state 10 "30 (disconnected)" || fail "NetworkManager does not report disconnected: $(dev_state)"
	! ap_ns "$IW" dev "$AP_DEV" station dump | grep -q Station || fail "the AP still has the station"
	;;
esac
# Let the last signals arrive.
sleep 1
# Still not connected at the end (or never): until now.
[ "$(tail -c 1 "$UNCONNECTED")" = "" ] || unconnected_until

if [ -n "${TCPDUMP_PID:-}" ]; then
	sudo kill "$TCPDUMP_PID"
	TCPDUMP_PID=
	sleep 1
	# The time and source address of each probe request
	# (the station's alone: APs do not send any).
	sudo "$TCPDUMP" -r "$LOGS/air.pcap" -tt -nn -e 'type mgt subtype probe-req' 2>/dev/null |
		sed -n 's/^\([0-9.]*\) .* SA:\([0-9a-f:]*\) .*/\1 \2/p' > "$LOGS/probes.txt"
	echo "=== probe requests on the air, by source address (the station's own: $STA_ADDR)"
	awk '{ print $2 }' "$LOGS/probes.txt" | sort | uniq -c
	# Those from the station's own address while not connected.
	awk -v own="$STA_ADDR" 'NR == FNR { from[NR] = $1; until[NR] = $2; n = NR; next }
		$2 == own { for (i = 1; i <= n; i++) if ($1 >= from[i] && $1 <= until[i]) print }' \
		"$UNCONNECTED" "$LOGS/probes.txt" > "$LOGS/probes-own.txt"
	if [ "$SUPPLICANT" = vibesup ] && [ "$SWAP" = 0 ]; then
		[ -s "$LOGS/probes.txt" ] || fail "no probe requests on the air"
		[ -s "$LOGS/probes-own.txt" ] &&
			fail "$(wc -l < "$LOGS/probes-own.txt") probe requests from the station's own address while not connected (in $LOGS/probes-own.txt)"
	fi
fi

echo "=== D-Bus method calls to the supplicant"
grep '^method call' "$TRACE" | grep -v 'destination=org.freedesktop.DBus ' | sed -n 's/.*interface=\([^;]*\); member=\(.*\)/\1.\2/p' | uniq -c || true
echo "=== the supplicant's State, in order"
awk '/string "State"/ { getline; if (match($0, /string "[^"]*"/)) print substr($0, RSTART + 8, RLENGTH - 9) }' "$TRACE" | uniq | tr '\n' ' '
echo
echo "=== supplicant log"
tail -40 "$LOGS"/supplicant.log
echo "=== hostapd log (excerpt)"
grep -E 'AP-STA|PSK-MISMATCH|SAE: Confirm mismatch|CTRL-EVENT-EAP-(SUCCESS|FAILURE)' "$LOGS/hostapd.log" || true
echo "(all logs in $LOGS, the D-Bus trace in $TRACE)"
if [ "$OK" = 1 ]; then echo PASS; else echo FAIL; exit 1; fi
