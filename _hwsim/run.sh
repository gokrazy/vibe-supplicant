#!/bin/sh
# Runs one scenario: a station against hostapd,
# on simulated WiFi radios (mac80211_hwsim).
# Needs sudo, and Nix for hostapd, wpa_supplicant, iw and tcpdump.
#
#   radio 1, root network namespace:     hostapd (the AP), 10.77.0.1
#   radio 2, network namespace vibesup:  the station, 10.77.0.2
#
# The scenario passes
# if station and AP can ping each other without loss,
# unicast (pairwise key) and broadcast (group key),
# if the station connected exactly as often as the scenario calls for
# (a reconnect that nobody asked for is a failure),
# and if the keys the kernel holds for the station
# are ones hostapd derived or chose, none of them all zeros.
#
# It changes the host:
# it loads and unloads mac80211_hwsim
# and creates the network namespace vibesup.
# Do not run it while a real WiFi station on this machine is associated:
# the simulated radio's scans then take too long for the roaming scenarios.
#
# Exit status: 0 = PASS, 1 = FAIL, 77 = hostapd could not start the AP
# (not 2, with which the tools of a run that broke exit).
#
# The scenario is in the environment:
#
#   STATION=        what runs on the station radio:
#                     vibesup         the supplicant of this repository (default)
#                     wpa_supplicant  as the reference
#   WPAS_NETWORK=   extra lines for wpa_supplicant's network block
#   WPAS_REFERENCE= the same, but only used if WPAS_NETWORK is not set
#                   (what a user would configure, e.g. key_mgmt=SAE)
#   HOSTAPD_EXTRA=  extra hostapd.conf lines (later lines override earlier ones)
#   SSID=, PASSPHRASE=  network name and passphrase
#   WRONG=1         give the station a wrong passphrase
#   PSK_HEX=1       give the station the PSK as 64 hexadecimal digits
#   HIDDEN=1        make the station probe for the SSID
#                   (for an AP with ignore_broadcast_ssid=1)
#   OPEN=1          the AP has no encryption,
#                   and the station is configured for an open network
#   NETWORKS=<n>    vibesup knows n+1 networks:
#                   first n hidden ones that are not around, then the AP's;
#                   it must scan for all and connect to the last.
#                   With 4 or more, that takes two scans:
#                   the radio probes for 4 SSIDs in one
#   SOAK=<seconds>  keep pinging for this long,
#                   and expect the rekeys hostapd does in that time
#                   (pairwise every 15 s, group every 10 s) to complete
#   EAPOL=nl80211|packet  with STATION=vibesup: how to exchange EAPOL frames
#   WANT_AKM=<name> with STATION=vibesup: the AKM of every connection,
#                   as vibesup and hostapd log it (e.g. SAE)
#   NO_PTK_REKEY=1  with STATION=vibesup: behave as with a driver
#                   that cannot replace the pairwise key safely
#                   (most real ones; mac80211_hwsim can):
#                   expect a reconnect when the AP renews the pairwise key
#   RESTART_AP=1    restart hostapd, expect a reconnect
#   TRANSITION_DISABLE=1  with RESTART_AP=1, STATION=vibesup and an AP
#                   that disables WPA3 transition mode:
#                   expect the station to remember that in its state file,
#                   also after a restart of its own
#   RFKILL=1        switch the station's radio off (rfkill) for 8 s,
#                   expect a reconnect.
#                   Not for wpa_supplicant, which does not find
#                   its radio's rfkill switch in a network namespace
#   KICK=1          let the connection last (35 s),
#                   then make the AP drop the station: expect a reconnect
#   KICK=move       the same, but the AP comes back on another channel
#   ZOMBIE=1        let the connection last (35 s),
#                   then make the AP forget the station without telling it,
#                   and leave the station idle:
#                   expect it to notice and reconnect
#   ZOMBIE=twice    the same, and again right after the reconnect
#   PROBE=1         with EAPOL=packet: expect the AP to get the station's probe
#                   within 35 s, and to keep the station.
#                   Whether the probe gets a station out that the AP forgot
#                   shows only on brcmfmac: here, mac80211 probes the AP itself
#   SAQUERY=1       with management frame protection required:
#                   inject an unprotected deauthentication,
#                   which the station must ignore
#                   after the AP answers its SA query;
#                   then make the AP forget the station,
#                   which must notice and reconnect
#   FORGE_BEACON=1  with beacon_prot=1 in HOSTAPD_EXTRA:
#                   forge a beacon of the AP that announces a channel switch,
#                   which the station must ignore.
#                   With STATION=vibesup, also expect it to install the BIGTK,
#                   the kernel to report no beacons of the AP itself
#                   (not even across SOAK's rekeys), but the forged one
#   NO_BEACON_PROT=1  with STATION=vibesup: turn beacon protection off
#                   (-no-beacon-protection); expect no BIGTK installed
#   KRACK=1         make hostapd (built with CONFIG_TESTING_OPTIONS)
#                   retransmit handshake messages, like the KRACK attacks:
#                   the station must stay connected
#   ROAM=1          a second AP of the network on channel 11,
#                   in the same hostapd, bridged with the first one:
#                   the first one's signal fades, the second one's rises,
#                   and the station must roam
#   UP=1            like ROAM=1, but the second AP is on 5 GHz (channel 36),
#                   and the first one's signal stays good (-30 dBm):
#                   once the second one is at -65 dBm,
#                   the station must move there with its first scan
#                   for an AP on 5 GHz, 30 s after connecting
#   STEER=1         like ROAM=1, but the second AP is the weaker one,
#                   and the first one asks the station to move there
#                   (BTM request): the station must,
#                   and must answer that it does.
#                   Then the second AP fades: the station must not
#                   roam back to the AP that asked it to leave
#   STEER=nowhere   the same, but the first AP asks the station to move
#                   to an AP that is not there:
#                   the station must decline, and stay
#   MLO=1           the AP is an AP MLD (Wi-Fi 7) with two links,
#                   on 2.4 GHz (channel 6) and 5 GHz (channel 36):
#                   with STATION=vibesup, expect a connection over both
#   PARTIAL_SCAN=1  with MLO=1: the scan results have only the link on 2.4 GHz
#                   when the station starts
#   EAP=peap|ttls|ttls-pap|tls|tls12
#                   WPA2-Enterprise with hostapd's own EAP server
#                   and certificates made for the run.
#                   The password is the passphrase;
#                   tls is EAP-TLS over TLS 1.3, tls12 over TLS 1.2.
#                   With KICK=1, the station must reconnect
#                   with the PMK of the first connection, without EAP;
#                   with ROAM=1, the second AP must take that PMK as well (OKC)
#   EAP_KEY_MGMT=   hostapd's wpa_key_mgmt with EAP (default: WPA-EAP)
#   EAP_CA=system   with EAP and STATION=vibesup: no CA file,
#                   but the server's name exactly (server_names_exact):
#                   vibesup checks the certificate against the system's CAs,
#                   which for this run are only the run's CA (SSL_CERT_FILE)
#   REAUTH=<n>      with EAP and SOAK: expect n reauthentications in that time
#                   (eap_reauth_period in HOSTAPD_EXTRA says how often)
#   RADIUS_DIR=     with EAP: a RADIUS server on 127.0.0.1:1812
#                   is the EAP server instead (FreeRADIUS, say).
#                   The directory holds its shared secret (secret),
#                   the password of alice@vibe.lab (alice.password)
#                   and certs/ with ca.pem, alice.pem and alice.key;
#                   the server's certificate is for radius.vibe.lab
#   CAPTURE=1       capture all frames on the air,
#                   check that data frames are encrypted,
#                   and with STATION=vibesup (but not ROAM=1,
#                   whose scans are while connected),
#                   that its probe requests come from a random address,
#                   not from the station's own
#   NIXPKGS=        the nixpkgs flake to take hostapd and the other tools from
#                   (default: a pinned revision,
#                   so that results do not change with the host's nixpkgs)
set -eu
. "$(dirname "$0")/lock.sh"

here=$(cd "$(dirname "$0")" && pwd)
SSID=${SSID:-vibe-hwsim}
PASSPHRASE=${PASSPHRASE:-correct-horse-battery}
TRY_PASSPHRASE=$PASSPHRASE
[ "${WRONG:-0}" = 1 ] && TRY_PASSPHRASE=wrong-passphrase
HIDDEN=${HIDDEN:-0}
STATION=${STATION:-vibesup}
if [ "$STATION" = vibesup ]; then
	# Test the code in this checkout, not whatever binary is installed.
	# (Under the lock: every checkout installs to the same place.)
	(cd "$here/.." && go install ./cmd/vibesup)
	GOBIN=$(go env GOBIN)
	GOBIN=${GOBIN:-$(go env GOPATH)/bin}
fi
ROAM=${ROAM:-0}
STEER=${STEER:-}
UP=${UP:-0}
if [ -n "$STEER" ] || [ "$UP" = 1 ]; then ROAM=1; fi
MLO=${MLO:-0}
PARTIAL_SCAN=${PARTIAL_SCAN:-0}
EAP=${EAP:-}
# The name is how lock.sh tells the hostapd of a run from any other.
LOGS=$(mktemp -d --tmpdir vibe-hwsim.XXXXXXXXXX)

# nixos-26.11 as of 2026-12-01: hostapd and wpa_supplicant 2.12.
NIXPKGS=${NIXPKGS:-github:NixOS/nixpkgs/dd3cfcafd3168dacca0c76edcb40f60247041ade}
nixbin() { echo "$(nix build --no-link --print-out-paths "$NIXPKGS#$1" | grep -v -- -man)/bin/$2"; }
HOSTAPD=$(nixbin hostapd hostapd)
if [ "${KRACK:-0}" = 1 ]; then
	HOSTAPD=$(nix build --no-link --print-out-paths --impure --expr '
		let pkgs = (builtins.getFlake "'"$NIXPKGS"'").legacyPackages.${builtins.currentSystem};
		in pkgs.hostapd.overrideAttrs (o: { extraConfig = o.extraConfig + "\nCONFIG_TESTING_OPTIONS=y\n"; })' |
		grep -v -- -man)/bin/hostapd
fi
IW=$(nixbin iw iw)
ARPING=$(nixbin iputils arping)
TCPDUMP=$(nixbin tcpdump tcpdump)
in_ns() { sudo ip netns exec vibesup "$@"; }
hostapd_cli() { sudo "$(dirname "$HOSTAPD")/hostapd_cli" -p "$LOGS/hostapd-ctrl" -i "$AP_DEV" "$@"; }

if [ -n "$EAP" ] && [ -n "${RADIUS_DIR:-}" ]; then
	EAP_CERTS=$RADIUS_DIR/certs
	EAP_IDENTITY=alice@vibe.lab
	EAP_SERVER_NAME=radius.vibe.lab
	[ "${WRONG:-0}" = 1 ] || TRY_PASSPHRASE=$(cat "$RADIUS_DIR/alice.password")
elif [ -n "$EAP" ]; then
	EAP_CERTS=$LOGS/certs
	EAP_IDENTITY=alice@hwsim.example
	EAP_SERVER_NAME=radius.hwsim.example
	mkdir "$EAP_CERTS"
	nix shell "$NIXPKGS#openssl" -c sh -eu "$here/certs.sh" "$EAP_CERTS" "$EAP_SERVER_NAME" "$EAP_IDENTITY" > "$LOGS/certs.log" 2>&1 ||
		{ cat "$LOGS/certs.log"; exit 1; }
	# EAP-TLS for the user, the tunneled methods for any outer identity
	# (hostapd proposes the first method: the others must ask with a Nak),
	# and the user inside the tunnel.
	printf '"%s" TLS,PEAP,TTLS\n* PEAP,TTLS\n"%s" MSCHAPV2,TTLS-MSCHAPV2,TTLS-PAP "%s" [2]\n' \
		"$EAP_IDENTITY" "$EAP_IDENTITY" "$PASSPHRASE" > "$LOGS/eap_users"
fi
if [ "${PSK_HEX:-0}" = 1 ]; then
	TRY_PASSPHRASE=$("$(nixbin wpa_supplicant wpa_passphrase)" "$SSID" "$TRY_PASSPHRASE" | sed -n 's/^\tpsk=//p')
fi

# --- Two simulated radios, the station's in its own network namespace

cleanup() {
	set +e
	# It has the password of the RADIUS server's user.
	[ -n "${RADIUS_DIR:-}" ] && rm -f "$LOGS/eap.json"
	sudo ip netns pids vibesup 2>/dev/null | xargs -r sudo kill
	[ -n "${HOSTAPD_PID:-}" ] && sudo kill "$HOSTAPD_PID"
	[ -n "${TCPDUMP_PID:-}" ] && sudo kill "$TCPDUMP_PID"
	sudo ip netns del vibesup 2>/dev/null
	[ "$ROAM" = 1 ] && sudo ip link del brhwsim
	sudo rmmod mac80211_hwsim
	# The copies of the RADIUS server's secret and of the user's password.
	[ -n "${RADIUS_DIR:-}" ] && rm -f "$LOGS/hostapd.conf" "$LOGS/hostapd2.conf" "$LOGS/wpa_supplicant.conf"
}
trap cleanup EXIT

STA_RADIO=hwsim1
[ "$((ROAM + MLO))" = 1 ] && STA_RADIO=hwsim2
AP_RADIO=hwsim0
AP2_RADIO=hwsim1
REGTEST=0
if [ "$UP" = 1 ]; then
	# The rules of the machine's country may let no AP start on 5 GHz.
	# HWSIM_REGTEST_CUSTOM_WORLD_2 gives the first radio rules that do,
	# and leaves those of the station's radio alone:
	# with 6 GHz, its scans would take more than the 15 s that vibesup waits.
	# Do not set the country instead: it is for the whole machine,
	# and the next run's scans took more than 15 s after setting it back.
	REGTEST=6
	AP_RADIO=hwsim1
	AP2_RADIO=hwsim0
fi
# For the AP's link on 5 GHz, see above.
# The second radio's rules have no 5 GHz: the station is the third one.
[ "$MLO" = 1 ] && REGTEST=6
sudo modprobe mac80211_hwsim radios=$((2 + ROAM + MLO)) regtest=$REGTEST mlo=$MLO
for _ in $(seq 50); do
	[ -d "/sys/devices/virtual/mac80211_hwsim/$STA_RADIO/ieee80211" ] && break
	sleep 0.1
done
# The radios of mac80211_hwsim, not those of real WiFi cards:
AP_PHY=$(basename "/sys/devices/virtual/mac80211_hwsim/$AP_RADIO/ieee80211/phy"*)
STA_PHY=$(basename "/sys/devices/virtual/mac80211_hwsim/$STA_RADIO/ieee80211/phy"*)
AP_DEV=$(ls "/sys/class/ieee80211/$AP_PHY/device/net/")
AP_DEVS=$AP_DEV
AP_NET=$AP_DEV # where the AP's address goes
if [ "$ROAM" = 1 ]; then
	AP2_PHY=$(basename "/sys/devices/virtual/mac80211_hwsim/$AP2_RADIO/ieee80211/phy"*)
	AP2_DEV=$(ls "/sys/class/ieee80211/$AP2_PHY/device/net/")
	AP_DEVS="$AP_DEV $AP2_DEV"
	AP_NET=brhwsim
	sudo ip link add brhwsim type bridge
	sudo ip link set brhwsim up
	# What the station sees of a radio's frames:
	# its rx_rssi plus the transmit power (20 dBm).
	# The file takes an unsigned number, which hwsim casts to int.
	rx_rssi() { printf '%u\n' "$2" | sudo tee "/sys/kernel/debug/ieee80211/$1/hwsim/rx_rssi" >/dev/null; }
	rx_rssi "$AP2_PHY" -95 # the second AP starts far away
fi
sudo ip netns add vibesup
sudo "$IW" phy "$STA_PHY" set netns name vibesup
STA_DEV=$(in_ns ls /sys/class/net | grep -v '^lo$')
STA_ADDR=$(in_ns cat "/sys/class/net/$STA_DEV/address")

if [ "${CAPTURE:-0}" = 1 ]; then
	# hwsim0 sees all frames of all simulated radios.
	sudo ip link set hwsim0 up
	sudo "$TCPDUMP" -i hwsim0 -w "$LOGS/air.pcap" 2>/dev/null &
	TCPDUMP_PID=$!
fi

# --- The AP

# The log of all hostapd runs is one file:
# count what a restarted hostapd is expected to log again.
count() { grep -c -- "$1" "$2" || true; }
start_ap() {
	enabled=$(count AP-ENABLED "$LOGS/hostapd.log")
	# -d -K: log the keys hostapd derives and chooses, for the check of the keys below.
	# With ROAM=1, both APs in one hostapd: only then do they share PMKs.
	# With MLO=1, the second configuration is the second link.
	sudo "$HOSTAPD" -t -d -K "$LOGS/hostapd.conf" $([ "$((ROAM + MLO))" = 1 ] && echo "$LOGS/hostapd2.conf") >> "$LOGS/hostapd.log" 2>&1 &
	HOSTAPD_PID=$!
	for _ in $(seq 100); do
		[ "$(count AP-ENABLED "$LOGS/hostapd.log")" -gt "$((enabled + ROAM + MLO))" ] && return
		# hostapd exits if it cannot create the AP.
		sudo kill -0 "$HOSTAPD_PID" 2>/dev/null || break
		sleep 0.1
	done
	echo "hostapd could not start the AP:"
	tail -5 "$LOGS/hostapd.log"
	exit 77
}
: > "$LOGS/hostapd.log"

cat > "$LOGS/hostapd.conf" <<EOF
interface=$AP_DEV
driver=nl80211
ssid=$SSID
hw_mode=g
channel=6
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=$PASSPHRASE
ctrl_interface=$LOGS/hostapd-ctrl
# Renew keys often, to see the group key handshake and repeated 4-way handshakes:
wpa_group_rekey=10
wpa_ptk_rekey=15
EOF
if [ "${KRACK:-0}" = 1 ]; then
	# Only the retransmissions should install keys (or rather, not).
	printf 'wpa_group_rekey=0\nwpa_ptk_rekey=0\n' >> "$LOGS/hostapd.conf"
fi
if [ -n "$EAP" ]; then
	printf 'wpa_key_mgmt=%s\nieee8021x=1\n' "${EAP_KEY_MGMT:-WPA-EAP}" >> "$LOGS/hostapd.conf"
	if [ -n "${RADIUS_DIR:-}" ]; then
		cat >> "$LOGS/hostapd.conf" <<EOF
own_ip_addr=127.0.0.1
nas_identifier=hwsim
auth_server_addr=127.0.0.1
auth_server_port=1812
auth_server_shared_secret=$(cat "$RADIUS_DIR/secret")
EOF
	else
		cat >> "$LOGS/hostapd.conf" <<EOF
eap_server=1
eap_user_file=$LOGS/eap_users
ca_cert=$EAP_CERTS/ca.pem
server_cert=$EAP_CERTS/server.pem
private_key=$EAP_CERTS/server.key
EOF
		# hostapd's EAP server does TLS 1.3 only when asked to.
		[ "$EAP" = tls ] && echo 'tls_flags=[ENABLE-TLSv1.3]' >> "$LOGS/hostapd.conf"
	fi
fi
[ "${OPEN:-0}" = 1 ] && echo wpa=0 >> "$LOGS/hostapd.conf"
printf '%s\n' "${HOSTAPD_EXTRA:-}" >> "$LOGS/hostapd.conf"
if [ "$ROAM" = 1 ]; then
	printf 'bridge=brhwsim\nokc=1\n' >> "$LOGS/hostapd.conf"
	[ -n "$STEER" ] && echo bss_transition=1 >> "$LOGS/hostapd.conf"
	sed -e "s/^interface=.*/interface=$AP2_DEV/" -e 's/^channel=.*/channel=11/' "$LOGS/hostapd.conf" > "$LOGS/hostapd2.conf"
	if [ "$UP" = 1 ]; then
		printf 'hw_mode=a\nchannel=36\n' >> "$LOGS/hostapd2.conf"
	fi
fi
if [ "$MLO" = 1 ]; then
	printf 'ieee80211n=1\nieee80211ac=1\nieee80211ax=1\nieee80211be=1\nmld_ap=1\n' >> "$LOGS/hostapd.conf"
	{ cat "$LOGS/hostapd.conf"; printf 'hw_mode=a\nchannel=36\n'; } > "$LOGS/hostapd2.conf"
fi
start_ap
# On 5 GHz, it would transmit with 30 dBm.
[ "$UP" = 1 ] && sudo "$IW" dev "$AP2_DEV" set txpower fixed 2000
sudo ip addr add 10.77.0.1/24 dev "$AP_NET"

# --- The station

# The station brings the interface up itself.
in_ns ip addr add 10.77.0.2/24 dev "$STA_DEV"
wpa_supplicant_conf() {
	WPAS_NETWORK=${WPAS_NETWORK:-${WPAS_REFERENCE:-}}
	[ "$HIDDEN" = 1 ] && WPAS_NETWORK="$WPAS_NETWORK
	scan_ssid=1"
	if [ "${OPEN:-0}" = 1 ]; then
		# Nothing of WPAS_NETWORK applies: it is about keys.
		printf 'network={\n\tssid="%s"\n\tkey_mgmt=NONE\n}\n' "$SSID"
		return
	fi
	if [ -z "$EAP" ]; then
		psk="\"$TRY_PASSPHRASE\""
		[ "${PSK_HEX:-0}" = 1 ] && psk=$TRY_PASSPHRASE # unquoted: hexadecimal digits
		# sae_pwe=2: both ways to derive SAE's password element.
		printf 'sae_pwe=2\nnetwork={\n\tssid="%s"\n\tpsk=%s\n%s\n}\n' "$SSID" "$psk" "$WPAS_NETWORK"
		return
	fi
	printf 'network={\n\tssid="%s"\n\tkey_mgmt=WPA-EAP WPA-EAP-SHA256\n' "$SSID"
	case $EAP in
	peap) printf '\teap=PEAP\n\tphase2="auth=MSCHAPV2"\n' ;;
	ttls) printf '\teap=TTLS\n\tphase2="autheap=MSCHAPV2"\n' ;;
	ttls-pap) printf '\teap=TTLS\n\tphase2="auth=PAP"\n' ;;
	tls*) printf '\teap=TLS\n\tclient_cert="%s"\n\tprivate_key="%s"\n' "$EAP_CERTS/alice.pem" "$EAP_CERTS/alice.key" ;;
	esac
	# Only the realm outside the tunnel.
	case $EAP in tls*) ;; *) printf '\tanonymous_identity="anonymous@%s"\n' "${EAP_IDENTITY#*@}" ;; esac
	printf '\tidentity="%s"\n\tpassword="%s"\n\tca_cert="%s"\n\tdomain_suffix_match="%s"\n%s\n}\n' \
		"$EAP_IDENTITY" "$TRY_PASSPHRASE" "$EAP_CERTS/ca.pem" "$EAP_SERVER_NAME" "$WPAS_NETWORK"
}
# vibesup_eap prints the EAP settings of vibesup (see eap.Config).
vibesup_eap() {
	case $EAP in
	peap) method=peap phase2= ;;
	ttls) method=ttls phase2=mschapv2 ;;
	ttls-pap) method=ttls phase2=pap ;;
	tls*) method=tls phase2= ;;
	esac
	printf '{"method": "%s", "phase2": "%s", "identity": "%s", "password": "%s",\n' "$method" "$phase2" "$EAP_IDENTITY" "$TRY_PASSPHRASE"
	if [ "${EAP_CA:-}" = system ]; then
		printf ' "server_names_exact": ["%s"],\n' "$EAP_SERVER_NAME"
	else
		printf ' "ca_file": "%s", "server_names": ["%s"],\n' "$EAP_CERTS/ca.pem" "$EAP_SERVER_NAME"
	fi
	printf ' "client_cert_file": "%s", "client_key_file": "%s"}\n' "$EAP_CERTS/alice.pem" "$EAP_CERTS/alice.key"
}
start_station() {
	case "$STATION" in
	vibesup)
		flags=
		[ "$HIDDEN" = 1 ] && flags="$flags -hidden"
		[ "${NO_PTK_REKEY:-0}" = 1 ] && flags="$flags -no-ptk-rekey"
		[ "${NO_BEACON_PROT:-0}" = 1 ] && flags="$flags -no-beacon-protection"
		[ -n "${EAPOL:-}" ] && flags="$flags -eapol=$EAPOL"
		passphrase=$TRY_PASSPHRASE
		# Empty: crypto/x509's own places for the system's CAs.
		cert_file=
		cert_dir=
		if [ -n "$EAP" ]; then
			vibesup_eap > "$LOGS/eap.json"
			flags="$flags -eap=$LOGS/eap.json"
			passphrase=
			if [ "${EAP_CA:-}" = system ]; then
				cert_file=$EAP_CERTS/ca.pem
				cert_dir=$LOGS/no-cas
				mkdir "$cert_dir"
			fi
		fi
		network=-ssid=$SSID
		if [ "${NETWORKS:-0}" != 0 ]; then
			hidden=false
			[ "$HIDDEN" = 1 ] && hidden=true
			(
				umask 077
				exec > "$LOGS/networks.json"
				echo '{"networks": ['
				for i in $(seq "$NETWORKS"); do
					printf ' {"ssid": "vibe-elsewhere-%s", "psk": "%s", "hidden": true},\n' "$i" "$TRY_PASSPHRASE"
				done
				printf ' {"ssid": "%s", "psk": "%s", "hidden": %s}]}\n' "$SSID" "$TRY_PASSPHRASE" "$hidden"
			)
			network=-config=$LOGS/networks.json
			flags=${flags# -hidden}
			passphrase=
		fi
		if [ "${OPEN:-0}" = 1 ]; then
			printf '{"ssid": "%s"}\n' "$SSID" > "$LOGS/open.json"
			network=-config=$LOGS/open.json
			passphrase=
		fi
		in_ns env PASSPHRASE="$passphrase" SSL_CERT_FILE="$cert_file" SSL_CERT_DIR="$cert_dir" "$GOBIN/vibesup" -interface="$STA_DEV" "$network" -state-file="$LOGS/state.json" $flags >> "$LOGS/station.log" 2>&1 &
		;;
	wpa_supplicant)
		wpa_supplicant_conf > "$LOGS/wpa_supplicant.conf"
		in_ns "$(nixbin wpa_supplicant wpa_supplicant)" -D nl80211 -i "$STA_DEV" -c "$LOGS/wpa_supplicant.conf" >> "$LOGS/station.log" 2>&1 &
		;;
	*)
		echo "unknown STATION=$STATION"
		exit 1
		;;
	esac
}
if [ "$PARTIAL_SCAN" = 1 ]; then
	echo "=== a scan of 2437 MHz only: the station finds one link of the AP in the fresh results"
	in_ns ip link set "$STA_DEV" up
	in_ns "$IW" dev "$STA_DEV" scan freq 2437 | grep -E '^BSS|freq:'
fi
start_station

# --- Checks

wait_authorized() { # <seconds>
	echo "=== waiting (up to $1 s) for the AP to authorize the station"
	for _ in $(seq $(($1 * 2))); do
		for d in $AP_DEVS; do
			sudo "$IW" dev "$d" station dump | grep -q 'authorized:.*yes' && return
		done
		sleep 0.5
	done
}
# Pings from the station are unicast frames, which use the pairwise key.
# ARP requests from the AP are broadcast frames, which use the group key:
# the station can only answer if it can decrypt them.
# Every request must be answered.
# We count, because ping and arping exit with 0 as long as some replies arrive.
ping_both() { # <seconds>
	echo "=== unicast pings from the station, broadcast ARP requests from the AP"
	in_ns ping -q -i 0.2 -c $(($1 * 5)) 10.77.0.1 > "$LOGS/ping.txt" 2>&1 &
	unicast=$!
	# -b: broadcast every request.
	# arping otherwise sends all but the first to the address it learned,
	# i.e. with the pairwise key.
	sudo "$ARPING" -b -I "$AP_NET" -c "$1" 10.77.0.2 > "$LOGS/arping.txt" 2>&1 || true
	wait "$unicast" || true
	grep -E 'transmitted|rtt' "$LOGS/ping.txt" || true
	grep -E '^(Sent|Received)' "$LOGS/arping.txt" || true
	grep -q "^$(($1 * 5)) packets transmitted, $(($1 * 5)) received" "$LOGS/ping.txt" || fail "pings were lost"
	grep -q "^Sent $1 probes ($1 broadcast" "$LOGS/arping.txt" || fail "arping did not send $1 broadcasts"
	# At least: the station's own ARP traffic can add a reply.
	answered=$(sed -n 's/^Received \([0-9]*\) response.*/\1/p' "$LOGS/arping.txt")
	[ "${answered:-0}" -ge "$1" ] || fail "ARP requests were not answered"
}
fail() {
	echo "$1"
	OK=0
}
sta_addr() { sudo "$IW" dev "$AP_DEV" station dump | awk '/^Station/ { print $2 }'; }

OK=1
CONNECTIONS=1
wait_authorized 30
ping_both 3
if [ "${NETWORKS:-0}" != 0 ]; then
	grep -q 'scanning for SSIDs \["vibe-elsewhere-1" .*"'"$SSID"'"\]' "$LOGS/station.log" || fail "the station did not scan for all its networks"
fi
# What e.g. a DHCP client waits for:
# "dormant" while associated, "up" only once the connection is authorized.
operstate=$(in_ns cat "/sys/class/net/$STA_DEV/operstate")
echo "operational state of the station's interface: $operstate"
[ "$OK" = 0 ] || [ "$operstate" = up ] || fail "the station's interface is not up"
# The link mode says who decides that:
# with "DORMANT" the supplicant does, otherwise the kernel, with the association.
linkmode=$(in_ns ip -o link show dev "$STA_DEV" | sed -n 's/.* mode \([A-Z]*\) .*/\1/p')
echo "link mode of the station's interface: $linkmode"
[ "$OK" = 0 ] || [ "$linkmode" = DORMANT ] || fail "the station's interface is not in link mode dormant"

if [ "$MLO" = 1 ]; then
	echo "=== the links of the connection"
	in_ns "$IW" dev "$STA_DEV" link | grep -E 'Link [0-9]+ BSSID|freq:' || true
	links() { in_ns "$IW" dev "$STA_DEV" link | grep -cE 'Link [0-9]+ BSSID' || true; }
	if [ "$PARTIAL_SCAN" = 1 ]; then
		# The scan 30 s after connecting must find the other link.
		for _ in $(seq 90); do
			[ "$(links)" = 2 ] && break
			sleep 0.5
		done
		wait_authorized 10
		ping_both 3
	fi
	links=$(links)
	[ "$STATION" != vibesup ] || [ "$links" = 2 ] || fail "$links links, want 2"
fi
if [ "$OK" = 1 ] && [ "$UP" = 1 ]; then
	sudo "$IW" dev "$AP_DEV" station dump | grep -q 'authorized:.*yes' || fail "the station did not connect on 2.4 GHz first"
	echo "=== the AP on 5 GHz comes near (-65 dBm), the one on 2.4 GHz stays at -30 dBm: the station must move up"
	rx_rssi "$AP2_PHY" -85
	roamed=0
	# The rest of the 30 s, and the scan.
	for _ in $(seq 90); do
		sudo "$IW" dev "$AP2_DEV" station dump | grep -q 'authorized:.*yes' && roamed=1 && break
		sleep 0.5
	done
	[ "$roamed" = 1 ] || fail "the station did not move to the AP on 5 GHz"
	ping_both 3
	CONNECTIONS=2
fi
if [ "$OK" = 1 ] && [ "$ROAM" = 1 ] && [ "$UP" = 0 ] && [ -z "$STEER" ]; then
	echo "=== the first AP fades (-80 dBm), the second one comes near (-30 dBm): the station must roam"
	rx_rssi "$AP_PHY" -100
	rx_rssi "$AP2_PHY" -50
	roamed=0
	for _ in $(seq 120); do
		sudo "$IW" dev "$AP2_DEV" station dump | grep -q 'authorized:.*yes' && roamed=1 && break
		sleep 0.5
	done
	[ "$roamed" = 1 ] || fail "the station did not roam to the second AP"
	ping_both 3
	CONNECTIONS=2
	if [ -n "$EAP" ]; then
		grep -E 'OKC match|PMKID found from PMKSA cache|CTRL-EVENT-EAP-STARTED' "$LOGS/hostapd.log" || true
		[ "$(count 'OKC match for PMKID' "$LOGS/hostapd.log")" -ge 1 ] || fail "the second AP did not take the first one's PMK (OKC)"
		[ "$(count CTRL-EVENT-EAP-STARTED "$LOGS/hostapd.log")" = 1 ] || fail "EAP more than once"
	fi
fi
if [ "$OK" = 1 ] && [ "${RESTART_AP:-0}" = 1 ]; then
	echo "=== restarting the AP"
	sudo kill "$HOSTAPD_PID"
	sleep 3
	start_ap
	wait_authorized 60
	ping_both 3
	CONNECTIONS=2
	if [ "${TRANSITION_DISABLE:-0}" = 1 ] && [ "$STATION" = vibesup ]; then
		echo "=== restarting the station: it must remember that the network disabled WPA3 transition mode"
		grep -q 'disabled WPA3 transition mode: using only SAE' "$LOGS/station.log" ||
			{ echo "the station did not notice"; OK=0; }
		sudo cat "$LOGS/state.json" || { echo "no state file"; OK=0; }
		sudo ip netns pids vibesup | xargs -r sudo kill
		sleep 2
		start_station
		wait_authorized 60
		ping_both 3
		grep -q 'disabled WPA3 transition mode earlier' "$LOGS/station.log" ||
			{ echo "the station did not remember"; OK=0; }
		CONNECTIONS=3
	fi
fi
if [ "$OK" = 1 ] && [ "${RFKILL:-0}" = 1 ]; then
	echo "=== the station's radio is switched off (rfkill) for 8 s, as by a laptop's airplane mode"
	rfkill() { in_ns sh -c "for f in /sys/class/ieee80211/$STA_PHY/rfkill*/soft; do echo $1 > \$f; done"; }
	addr=$(sta_addr)
	rfkill 1
	# The AP may not have heard the station leave.
	hostapd_cli deauthenticate "$addr" > /dev/null || true
	# Longer than the station waits before it tries again (5 s).
	sleep 8
	[ -n "$(sudo ip netns pids vibesup)" ] || fail "the station gave up while the radio was off"
	[ "$STATION" != vibesup ] || grep -q 'waiting for it to be switched on' "$LOGS/station.log" || fail "the station did not say that it waits for the radio"
	rfkill 0
	wait_authorized 30
	ping_both 3
	CONNECTIONS=2
fi
if [ "$OK" = 1 ] && [ "${KICK:-0}" != 0 ]; then
	echo "=== letting the connection last, then the AP drops the station"
	sleep 35
	if [ "$KICK" = move ]; then
		sudo kill "$HOSTAPD_PID"
		sleep 1
		sed -i 's/^channel=.*/channel=11/' "$LOGS/hostapd.conf"
		since=$(date +%s%N)
		start_ap
	else
		hostapd_cli deauthenticate "$(sta_addr)"
		since=$(date +%s%N)
	fi
	sleep 0.5
	wait_authorized 30
	echo "reconnected after $((($(date +%s%N) - since) / 1000000)) ms (to within 500 ms)"
	ping_both 3
	CONNECTIONS=$((CONNECTIONS + 1))
	if [ "$STATION" = vibesup ]; then
		grep -q 'the channel of the last connection' "$LOGS/station.log" || fail "the station did not scan the last connection's channel first"
		all=$(count 'scanning all channels' "$LOGS/station.log")
		if [ "$KICK" = move ] && [ "$all" = 0 ]; then
			fail "the station did not scan all channels for the AP that moved"
		elif [ "$KICK" != move ] && [ "$all" != 0 ]; then
			fail "the station did not find the AP on the last connection's channel"
		fi
	fi
fi
forget_silently() {
	hostapd_cli deauthenticate "$(sta_addr)" tx=0
	since=$(date +%s%N)
	sleep 0.5
	# No pings meanwhile: the station must notice on its own.
	wait_authorized 60
	echo "reconnected after $((($(date +%s%N) - since) / 1000000)) ms (to within 500 ms)"
	ping_both 3
	CONNECTIONS=$((CONNECTIONS + 1))
}
if [ "$OK" = 1 ] && [ "${ZOMBIE:-0}" != 0 ]; then
	# Any frame from the station gets it out:
	# the AP answers with a deauthentication (reason 7).
	# Keep the station quiet, like an idle appliance:
	# no IPv6 (autoconfiguration on each new association),
	# and no ARP probes for the AP's address (5 s after the pings).
	in_ns sh -c 'echo 1 > /proc/sys/net/ipv6/conf/all/disable_ipv6'
	in_ns ip neigh replace 10.77.0.1 lladdr "$(cat "/sys/class/net/$AP_DEV/address")" dev "$STA_DEV" nud permanent
	echo "=== letting the connection last, then the AP forgets the station silently"
	sleep 35
	forget_silently
	if [ "$ZOMBIE" = twice ]; then
		echo "=== the AP forgets the station again"
		forget_silently
	fi
fi
if [ "$OK" = 1 ] && [ "${PROBE:-0}" = 1 ]; then
	# The AP's interface sees the station's probe decrypted.
	sudo "$TCPDUMP" -i "$AP_DEV" -n -e -l ether proto 0x88b5 > "$LOGS/probes.txt" 2>&1 &
	PROBE_PID=$!
	echo "=== letting the connection last: the AP gets the station's probe and keeps the station"
	sleep 35
	sudo kill "$PROBE_PID"
	grep -q 'ethertype Unknown (0x88b5)' "$LOGS/probes.txt" || { echo "the AP got no probe from the station in 35 s"; cat "$LOGS/probes.txt"; OK=0; }
fi
if [ "$OK" = 1 ] && [ "${SAQUERY:-0}" = 1 ]; then
	echo "=== an unprotected deauthentication (as anyone could send)"
	# hostapd cannot send one (mac80211 protects it anyway),
	# so inject it like an attacker:
	# a radiotap header and the frame (IEEE 802.11-2020, 9.3.3.12),
	# on a monitor interface of the AP's radio.
	# With MLO=1, that radio is busy on two channels: use the second one, which is idle.
	SPOOF_PHY=$AP_PHY
	[ "$MLO" = 1 ] && SPOOF_PHY=$(basename /sys/devices/virtual/mac80211_hwsim/hwsim1/ieee80211/phy*)
	sudo "$IW" phy "$SPOOF_PHY" interface add spoof0 type monitor
	sudo ip link set spoof0 up
	spoof_from=$(cat "/sys/class/net/$AP_DEV/address")
	spoof_to=$(sta_addr)
	if [ "$MLO" = 1 ]; then
		# On the air, the addresses are those of a link: 0, on 2.4 GHz.
		sudo "$IW" dev spoof0 set freq 2437
		spoof_from=$(in_ns "$IW" dev "$STA_DEV" link | sed -n 's/.*Link 0 BSSID //p')
		spoof_to=$(in_ns "$IW" dev "$STA_DEV" info | sed -n 's/.*link ID  *0 link addr //p')
		echo "from $spoof_from to $spoof_to"
	fi
	sudo "$(nixbin python3 python3)" -I -c '
import socket, sys
mac = lambda s: bytes.fromhex(s.replace(":", ""))
dst, src = mac(sys.argv[1]), mac(sys.argv[2])
radiotap = bytes([0, 0, 8, 0, 0, 0, 0, 0])
reason = (7).to_bytes(2, "little") # class 3 frame from a station the AP does not know
deauth = bytes([0xc0, 0, 0, 0]) + dst + src + src + bytes(2) + reason
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("spoof0", 0))
s.send(radiotap + deauth)
' "$spoof_to" "$spoof_from"
	sleep 2
	grep -q 'Received SA Query Request' "$LOGS/hostapd.log" || fail "the station did not send an SA query"
	ping_both 3
	[ "$(count AP-STA-CONNECTED "$LOGS/hostapd.log")" = "$((1 + MLO))" ] || fail "the station reconnected after an unprotected deauthentication"
	echo "=== the AP forgets the station"
	hostapd_cli deauthenticate "$(sta_addr)" tx=0
	in_ns ping -q -c 3 10.77.0.1 >/dev/null || true # provokes the AP's deauthentication
	# With MLO, hostapd sends none: the station asks every 30 s.
	wait_authorized $((30 + 30 * MLO))
	ping_both 3
	CONNECTIONS=2
fi
if [ -n "${WANT_AKM:-}" ] && [ "$STATION" = vibesup ]; then
	echo "=== the AKM of every connection must be $WANT_AKM"
	grep 'connecting to .* MHz, ' "$LOGS/station.log" | sed 's/.* MHz, //' | sort | uniq -c
	attempts=$(count 'connecting to .* MHz, ' "$LOGS/station.log")
	[ "$attempts" -gt 0 ] && [ "$(count "connecting to .* MHz, $WANT_AKM[ ,)]" "$LOGS/station.log")" = "$attempts" ] ||
		{ echo "the station did not always connect with $WANT_AKM"; OK=0; }
	grep -o 'EAPOL-Key MIC using .*' "$LOGS/hostapd.log" | sort | uniq -c
	mics=$(count 'EAPOL-Key MIC using' "$LOGS/hostapd.log")
	[ "$mics" -gt 0 ] && [ "$(count "EAPOL-Key MIC using .*(AKM-defined - $WANT_AKM)" "$LOGS/hostapd.log")" = "$mics" ] ||
		{ echo "hostapd did not always use $WANT_AKM"; OK=0; }
fi

if [ "$OK" = 1 ] && [ "${NO_PTK_REKEY:-0}" = 1 ]; then
	echo "=== waiting for the AP to renew the pairwise key (every 15 s): the station must reconnect"
	sleep 16
	wait_authorized 30
	grep -q 'the AP renews the pairwise key' "$LOGS/station.log" || fail "the station did not refuse to renew the pairwise key"
	ping_both 3
	CONNECTIONS=2
fi
if [ "$OK" = 1 ] && [ "${KRACK:-0}" = 1 ]; then
	echo "=== retransmitting handshake messages (KRACK)"
	addr=$(sta_addr)
	before=$(count 'installed .* key' "$LOGS/station.log")
	# Without any, the comparison below would pass for a log that says nothing.
	[ "$STATION" != vibesup ] || [ "$before" -gt 0 ] || fail "the station's log has no key installation to count"
	# Each command makes hostapd send the message again,
	# with the current keys and a new replay counter:
	# what an attacker who delays and replays the AP's messages achieves.
	for cmd in "RESEND_M3 $addr" "RESEND_GROUP_M1 $addr" \
		"RESEND_M1 $addr" "RESEND_M3 $addr" \
		"RESEND_M1 $addr change-anonce" "RESEND_M1 $addr" "RESEND_M3 $addr"; do
		reply=$(hostapd_cli raw $cmd)
		echo "hostapd_cli raw $cmd: $reply"
		[ "$reply" = OK ] || OK=0
		sleep 0.5
	done
	after=$(count 'installed .* key' "$LOGS/station.log")
	if [ "$STATION" = vibesup ] && [ "$after" != "$before" ]; then
		fail "the station installed keys again ($before installs before, $after after)"
	fi
	ping_both 3
fi
if [ "${SOAK:-0}" -gt 0 ]; then
	echo "=== pinging for $SOAK seconds (spanning rekeys)"
	ping_both "$SOAK"
	pairwise=$(count 'pairwise key handshake completed' "$LOGS/hostapd.log")
	group=$(count 'group key handshake completed' "$LOGS/hostapd.log")
	echo "=== completed handshakes: $pairwise pairwise, $group group"
	[ "$pairwise" -ge $((1 + SOAK / 15)) ] || fail "expected at least $((1 + SOAK / 15)) pairwise handshakes"
	[ "$group" -ge $((SOAK / 10 - 1)) ] || fail "expected at least $((SOAK / 10 - 1)) group handshakes"
	if [ "${REAUTH:-0}" -gt 0 ]; then
		# Each one is EAP from the start, on the connection that is there.
		eaps=$(count CTRL-EVENT-EAP-SUCCESS "$LOGS/hostapd.log")
		echo "=== EAP succeeded $eaps times"
		[ "$eaps" -ge $((1 + REAUTH)) ] || fail "expected at least $REAUTH reauthentications"
	fi
fi

if [ "$STATION" = vibesup ] && [ "${NO_BEACON_PROT:-0}" = 1 ]; then
	grep -q 'installed beacon integrity key' "$LOGS/station.log" && fail "the station installed a BIGTK, although told not to"
fi
if [ "$OK" = 1 ] && [ "${FORGE_BEACON:-0}" = 1 ]; then
	unprotected="the kernel dropped a beacon in the AP's name"
	if [ "$STATION" = vibesup ]; then
		grep -q 'installed beacon integrity key' "$LOGS/station.log" || fail "the station installed no BIGTK"
		grep -q "$unprotected" "$LOGS/station.log" && fail "the kernel dropped beacons of the AP itself"
	fi
	echo "=== a forged beacon announces a channel switch (as anyone could send)"
	# Take one of the AP's beacons off the air (hwsim0 sees all frames),
	# drop its signature (the Management MIC element),
	# add a Channel Switch Announcement (IEEE 802.11-2024, 9.4.2.18)
	# and send it on a monitor interface of the AP's radio, as in SAQUERY.
	# Believed, it sends the station to channel 11, away from the AP.
	sudo ip link set hwsim0 up
	sudo "$IW" phy "$AP_PHY" interface add spoof0 type monitor
	sudo ip link set spoof0 up
	sudo "$(nixbin python3 python3)" -I -c '
import socket, sys, time
bssid = bytes.fromhex(sys.argv[1].replace(":", ""))
r = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) # ETH_P_ALL
r.bind(("hwsim0", 0))
r.settimeout(5)
while True:
	f = r.recv(4096)
	f = f[int.from_bytes(f[2:4], "little"):] # after the radiotap header
	if len(f) > 36 and f[0] == 0x80 and f[16:22] == bssid:
		break
# The elements follow the header (24 bytes), timestamp, interval and capabilities (12).
forged, elems = f[:36], f[36:]
mmie = False
while len(elems) >= 2:
	n = 2 + elems[1]
	if elems[0] == 76:
		mmie = True
	else:
		forged += elems[:n]
	elems = elems[n:]
print("the beacon had a Management MIC element:", mmie)
csa = bytes([37, 3, 1, 11, 3]) # stop transmitting, switch to channel 11 in 3 beacon intervals
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind(("spoof0", 0))
for _ in range(3):
	s.send(bytes([0, 0, 8, 0, 0, 0, 0, 0]) + forged + csa)
	time.sleep(0.1)
' "$(cat "/sys/class/net/$AP_DEV/address")" | tee "$LOGS/forged.txt"
	grep -q 'Management MIC element: True' "$LOGS/forged.txt" || fail "the AP's beacon was not protected"
	# Long enough for a station that believed it
	# to switch, lose the AP and connect again,
	# which the count of connections below catches.
	sleep 10
	ping_both 3
	if [ "$STATION" = vibesup ]; then
		grep -q "$unprotected" "$LOGS/station.log" || fail "the station did not report the forged beacon"
	fi
fi

if [ "$OK" = 1 ] && [ -n "$STEER" ]; then
	# The second AP at -50 dBm, the first one at -30 dBm (see rx_rssi):
	# the station would not roam on its own.
	rx_rssi "$AP2_PHY" -70
	target=$(cat "/sys/class/net/$AP2_DEV/address")
	want_status=0
	if [ "$STEER" = nowhere ]; then
		target=02:00:00:00:99:99
		want_status=7
	fi
	echo "=== the first AP asks the station to move to $target"
	sleep 2 # for a scan that sees the second AP at its new signal
	# The candidate: BSSID, BSSID Information, operating class 81 (2.4 GHz),
	# channel 11, PHY type 7 (HT), preference 255.
	hostapd_cli BSS_TM_REQ "$(sta_addr)" pref=1 "neighbor=$target,0x0000,81,11,7,0301ff"
	# A scan takes about 12 s, and starts again
	# if the AP renews the pairwise key meanwhile (every 15 s).
	for _ in $(seq 60); do
		grep -q 'BSS-TM-RESP' "$LOGS/hostapd.log" && break
		sleep 0.5
	done
	grep 'BSS-TM-RESP' "$LOGS/hostapd.log" || true
	grep -q "BSS-TM-RESP .*status_code=$want_status " "$LOGS/hostapd.log" || fail "the station did not answer with status $want_status"
	if [ "$STEER" = 1 ]; then
		roamed=0
		for _ in $(seq 40); do
			sudo "$IW" dev "$AP2_DEV" station dump | grep -q 'authorized:.*yes' && roamed=1 && break
			sleep 0.5
		done
		[ "$roamed" = 1 ] || fail "the station did not move to the second AP"
		CONNECTIONS=2
		echo "=== the second AP fades (-75 dBm): the station must stay, not roam back"
		rx_rssi "$AP2_PHY" -95
		# Long enough for the signal to fall below the threshold,
		# and for a roaming scan (every 30 s) to find the first AP.
		sleep 40
		sudo "$IW" dev "$AP2_DEV" station dump | grep -q 'authorized:.*yes' || fail "the station left the second AP"
	fi
	ping_both 3
fi

# hostapd reports each link of an MLO connection.
n=$(($(count AP-STA-CONNECTED "$LOGS/hostapd.log") / (1 + MLO)))
[ "$n" = "$CONNECTIONS" ] || fail "$n connections, want $CONNECTIONS: the station must connect once, and again only where the scenario makes it"
if [ -n "$EAP" ] && [ "${KICK:-0}" = 1 ]; then
	# hostapd keeps the PMK when it drops the station.
	echo "=== PMKSA caching"
	grep -E 'PMKID found from PMKSA cache|CTRL-EVENT-EAP-STARTED' "$LOGS/hostapd.log" || true
	[ "$(count 'PMKID found from PMKSA cache' "$LOGS/hostapd.log")" -ge 1 ] || fail "the station did not offer the cached PMK"
	[ "$(count CTRL-EVENT-EAP-STARTED "$LOGS/hostapd.log")" = 1 ] || fail "EAP more than once"
fi

# mac80211 shows the keys installed on a radio in debugfs.
# Every key of the station's radio
# must be a pairwise or group key that hostapd logged,
# and none may be all zeros, whatever the station did to get there.
echo "=== keys installed on the station's radio"
ap_keys=$(grep -oE 'TK - hexdump\(len=(16|32)\):( [0-9a-f]{2})+' "$LOGS/hostapd.log" |
	sed -e 's/.*://' -e 's/ //g' | sort -u)
n=0
for f in $(sudo sh -c "ls /sys/kernel/debug/ieee80211/$STA_PHY/keys/*/key 2>/dev/null"); do
	key=$(sudo cat "$f")
	n=$((n + 1))
	if [ -z "$(echo "$key" | tr -d 0)" ]; then
		fail "all-zero key in $f"
	elif ! echo "$ap_keys" | grep -qx "$key"; then
		fail "key in $f is not one that hostapd logged"
	fi
done
echo "$n keys installed"
if [ "${OPEN:-0}" = 1 ]; then
	[ "$n" = 0 ] || fail "keys on an open network"
else
	[ "$n" -ge 2 ] || fail "expected at least a pairwise and a group key"
fi

if [ -n "${TCPDUMP_PID:-}" ]; then
	sudo kill "$TCPDUMP_PID"
	TCPDUMP_PID=
	sleep 1
	# tcpdump prints encrypted data frames as "Data IV: … KeyID n"
	# (KeyID 0: pairwise key, 1–3: group key).
	# Anything else is plaintext, but for null frames:
	# they have no data, only the power management bit.
	echo "=== data frames on the air"
	sudo "$TCPDUMP" -r "$LOGS/air.pcap" -nn 'type data and not subtype null and not subtype qos' 2>/dev/null |
		sed -e 's/.*Data IV:.*\(KeyID [0-9]\).*/encrypted, \1/' \
			-e 's/.*EAPOL key.*/unencrypted: EAPOL/' \
			-e '/^encrypted\|^unencrypted/!s/.* MHz [0-9a-z]* /UNENCRYPTED: /' \
			> "$LOGS/air.txt"
	sort "$LOGS/air.txt" | uniq -c
	grep -q '^UNENCRYPTED' "$LOGS/air.txt" && fail "unencrypted data frames on the air"
	# Only the 4-way handshake of each connection goes out in the clear.
	clear=$(count '^unencrypted: EAPOL' "$LOGS/air.txt")
	[ "$clear" = $((4 * CONNECTIONS)) ] || fail "$clear unencrypted EAPOL frames, want $((4 * CONNECTIONS))"
	# The source address of each probe request (the station's alone:
	# APs do not send any), and how many came from it.
	echo "=== probe requests on the air, by source address (the station's own: $STA_ADDR)"
	sudo "$TCPDUMP" -r "$LOGS/air.pcap" -nn -e 'type mgt subtype probe-req' 2>/dev/null |
		grep -o 'SA:[0-9a-f:]*' | sed 's/^SA://' | sort | uniq -c > "$LOGS/probes-sa.txt"
	cat "$LOGS/probes-sa.txt"
	if [ "$STATION" = vibesup ] && [ "${ROAM:-0}" != 1 ]; then
		[ -s "$LOGS/probes-sa.txt" ] || fail "no probe requests on the air"
		grep -q " $STA_ADDR\$" "$LOGS/probes-sa.txt" && fail "probe requests from the station's own address"
		# Locally administered unicast: bits 1 and 0 of the first octet are 1 and 0.
		awk '{ print $2 }' "$LOGS/probes-sa.txt" | grep -qv '^.[26ae]:' &&
			fail "probe requests from an address that is not locally administered unicast"
	fi
fi

echo "=== AP's view of the station"
for d in $AP_DEVS; do sudo "$IW" dev "$d" station dump | grep -E 'Station|authorized' || true; done
echo "=== station log"
cat "$LOGS/station.log"
echo "=== hostapd log (excerpt)"
grep -E 'AP-STA|handshake completed|PSK-MISMATCH|SAE: Confirm mismatch|CTRL-EVENT-EAP-(SUCCESS|FAILURE)' "$LOGS/hostapd.log" || true
echo "(all logs in $LOGS)"
if [ "$OK" = 1 ]; then echo PASS; else echo FAIL; exit 1; fi
