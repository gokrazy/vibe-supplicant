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
#   SUPPLICANT=     vibesup (default), or wpa_supplicant as the reference
#   SSID=, PASSPHRASE=  network name and passphrase
#   HOSTAPD_EXTRA=  more lines for hostapd.conf (later lines win)
#   NIXPKGS=        see run.sh
set -eu
. "$(dirname "$0")/lock.sh"

here=$(cd "$(dirname "$0")" && pwd)
MODE=${MODE:-list}
case "$MODE" in
offer | list) ;;
*)
	echo "unknown MODE=$MODE"
	exit 1
	;;
esac
SUPPLICANT=${SUPPLICANT:-vibesup}
# Test the code in this checkout, not whatever binary is installed.
(cd "$here/.." && go install ./cmd/vibesup)
GOBIN=$(go env GOBIN)
GOBIN=${GOBIN:-$(go env GOPATH)/bin}
SSID=${SSID:-vibe-hwsim}
PASSPHRASE=${PASSPHRASE:-correct-horse-battery}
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

mkdir "$NMSTATE" "$NMSTATE/var-lib" "$NMSTATE/system-connections" "$LOGS/nm" "$LOGS/nm/conf.d" "$LOGS/nm/system-conf.d"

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
ap_ns ip link set lo up
sta_ns ip link set lo up

# --- The AP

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
	sta_ns env DBUS_SYSTEM_BUS_ADDRESS="$BUS_ADDRESS" "$GOBIN/vibesup" -dbus > "$1" 2>&1 &
}
start_wpa_supplicant() {
	# -u: the D-Bus API, and no interfaces of its own.
	sta_ns env DBUS_SYSTEM_BUS_ADDRESS="$BUS_ADDRESS" "$WPA_SUPPLICANT" -u -dd -t > "$LOGS/supplicant.log" 2>&1 &
}
first=$SUPPLICANT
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

# Let the last signals arrive.
sleep 1

echo "=== D-Bus method calls to the supplicant"
grep '^method call' "$TRACE" | grep -v 'destination=org.freedesktop.DBus ' | sed -n 's/.*interface=\([^;]*\); member=\(.*\)/\1.\2/p' | uniq -c || true
echo "=== supplicant log"
tail -40 "$LOGS"/supplicant.log
echo "=== hostapd log (excerpt)"
grep -E 'AP-STA|PSK-MISMATCH|SAE: Confirm mismatch|CTRL-EVENT-EAP-(SUCCESS|FAILURE)' "$LOGS/hostapd.log" || true
echo "(all logs in $LOGS, the D-Bus trace in $TRACE)"
if [ "$OK" = 1 ]; then echo PASS; else echo FAIL; exit 1; fi
