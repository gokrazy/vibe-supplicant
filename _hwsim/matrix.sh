#!/bin/sh
# Runs the scenarios of run.sh against each station
# and prints which ones pass, as a table:
#
#   vibesup         the supplicant of this repository
#   firmware-like   wpa_supplicant restricted to what a WiFi chip does
#                   when its firmware runs the 4-way handshake
#                   (WPA2, AKM PSK, CCMP-128, no management frame protection):
#                   a stand-in for brcmfmac, which mac80211_hwsim cannot emulate
#   wpa_supplicant  wpa_supplicant with default settings
#
# Each cell is PASS, FAIL, or "no AP" (this hostapd cannot create the AP).
# matrix.sh fails if a cell is not what its scenario expects.
# With a wrong passphrase, FAIL is expected,
# and hostapd must have reported the mismatch:
# failing for another reason does not count.
#
# Usage: matrix.sh [scenario...]   (default: all scenarios)
# Naming a scenario that does not exist, or that cannot run, is a failure.
#
#   STATIONS=       the columns to run (default: all)
#   RADIUS_DIR=     see run.sh; without it, the RADIUS scenarios are skipped,
#                   which the line below the table says
set -u

here=$(dirname "$0")
logdir=$(mktemp -d)
only="$*"
stations=${STATIONS:-vibesup firmware-like wpa_supplicant}
failed=0
known=
skipped=
# Only the RADIUS scenarios get it.
radius=${RADIUS_DIR:-}
unset RADIUS_DIR

FIRMWARE_LIKE='	key_mgmt=WPA-PSK
	proto=RSN
	pairwise=CCMP
	group=CCMP
	ieee80211w=0
	scan_ssid=1'

unexpected() {
	echo "UNEXPECTED: $1" >&2
	failed=1
}

# scenario <name> <description> <environment of run.sh...>
#
# Among the environment, for matrix.sh itself:
# ONLY=<station> names the one station the scenario is for
# (the others' cells are "-"),
# CANNOT=<station> names a station that cannot use the network at all,
# EXPECT=<cell> is what every other cell must be, with - for spaces
# (default: PASS, or FAIL with WRONG=1).
scenario() {
	name=$1
	desc=$2
	shift 2
	known="$known $name"
	if [ -n "$only" ] && ! echo " $only " | grep -q " $name "; then
		return
	fi
	cannot=
	onlyfor=
	expect=PASS
	wrong=0
	for a in "$@"; do
		case $a in
		CANNOT=*) cannot="$cannot ${a#CANNOT=}" ;;
		ONLY=*) onlyfor=${a#ONLY=} ;;
		EXPECT=*) expect=${a#EXPECT=} ;;
		WRONG=1) wrong=1 expect=FAIL ;;
		esac
	done
	row="| $name | $desc |"
	for station in $stations; do
		log="$logdir/$name-$station.log"
		if [ -n "$onlyfor" ] && [ "$station" != "$onlyfor" ]; then
			row="$row - |"
			continue
		fi
		case $station in
		firmware-like) env STATION=wpa_supplicant WPAS_NETWORK="$FIRMWARE_LIKE" "$@" "$here/run.sh" > "$log" 2>&1 ;;
		*) env STATION="$station" "$@" "$here/run.sh" > "$log" 2>&1 ;;
		esac
		case $? in
		0) cell=PASS ;;
		77) cell="no AP" ;;
		*) cell=FAIL ;;
		esac
		row="$row $cell |"
		echo "$name / $station: $cell ($log)" >&2
		want=$expect
		can=1
		case " $cannot " in *" $station "*) can=0 ;; esac
		[ "$can" = 0 ] && [ "$expect" = PASS ] && want=FAIL
		[ "$(echo "$cell" | tr ' ' -)" = "$want" ] || unexpected "$name / $station: $cell, want $want"
		if [ "$wrong" = 1 ] && [ "$can" = 1 ] && [ "$cell" = FAIL ] &&
			! grep -qE 'PSK-MISMATCH|SAE: Confirm mismatch|CTRL-EVENT-EAP-FAILURE' "$log"; then
			unexpected "$name / $station: failed without a passphrase mismatch"
		fi
	done
	echo "$row" >> "$logdir/table.md"
}

{
	echo "| Scenario | AP configuration |$(printf ' %s |' $stations)"
	echo "| --- | --- |$(for _ in $stations; do printf ' --- |'; done)"
} > "$logdir/table.md"

PMF="$(printf 'wpa_key_mgmt=WPA-PSK WPA-PSK-SHA256\nieee80211w=2')"
PMF_REFERENCE="$(printf 'key_mgmt=WPA-PSK WPA-PSK-SHA256\nieee80211w=2')"
WPA3="$(printf 'wpa_key_mgmt=SAE\nieee80211w=2')"
SAE_REFERENCE="$(printf 'key_mgmt=SAE\nieee80211w=2')"
EXTKEY="$(printf 'wpa_key_mgmt=SAE-EXT-KEY\nsae_pwe=1\nieee80211w=2\nrsn_pairwise=GCMP-256\ngroup_mgmt_cipher=BIP-GMAC-256')"
EXTKEY_REFERENCE="$(printf 'key_mgmt=SAE-EXT-KEY\nieee80211w=2\npairwise=GCMP-256\ngroup=GCMP-256\ngroup_mgmt=BIP-GMAC-256')"
# wpa_supplicant roams only with a background scan configured,
# and uses OKC only when told to.
BGSCAN='bgscan="simple:30:-70:3600"'
# The firmware does PSK only.
EAP_ROW="CANNOT=firmware-like"

scenario wpa2 "WPA2-PSK, CCMP"
scenario capture "WPA2-PSK; all data frames on the air must be encrypted, and vibesup's probe requests come from a random address" CAPTURE=1
scenario rekey "WPA2-PSK, 20 s of pings across 1 pairwise and 2 group rekeys" SOAK=20
scenario krack "WPA2-PSK, the AP retransmits handshake messages (KRACK)" KRACK=1
scenario no-ptk-rekey "WPA2-PSK, the station reconnects instead of renewing the pairwise key, as with most drivers" \
	NO_PTK_REKEY=1 ONLY=vibesup
scenario packet "WPA2-PSK, 20 s of rekeys, EAPOL via a packet socket, as with brcmfmac" \
	EAPOL=packet SOAK=20 ONLY=vibesup
scenario probe "WPA2-PSK, 35 s idle with EAPOL via a packet socket: the AP gets the station's probe and keeps the station" \
	EAPOL=packet PROBE=1 ONLY=vibesup
scenario hidden "WPA2-PSK, hidden SSID, station configured to probe for it" \
	HOSTAPD_EXTRA="ignore_broadcast_ssid=1" HIDDEN=1
scenario networks "WPA2-PSK; the station knows two networks, first a hidden one that is not around" \
	NETWORKS=1 ONLY=vibesup
scenario networks-hidden "WPA2-PSK, hidden SSID; the station knows six hidden networks, the first five not around: two scans" \
	HOSTAPD_EXTRA="ignore_broadcast_ssid=1" HIDDEN=1 NETWORKS=5 ONLY=vibesup
scenario open "no encryption" OPEN=1
scenario hex-psk "WPA2-PSK, station given the PSK as 64 hexadecimal digits" PSK_HEX=1
scenario unicode "UTF-8 SSID, 63-character passphrase with symbols" \
	SSID="Café ☕ gokrazy" \
	PASSPHRASE='The quick brown fox jumps over 13 lazy dogs! #$%&()*+,-./:;<=>?'
# hostapd in nixpkgs is built without TKIP, so it refuses this configuration.
scenario wpa1-wpa2 "WPA1+WPA2 mixed mode, TKIP group cipher" \
	HOSTAPD_EXTRA="$(printf 'wpa=3\nwpa_pairwise=TKIP CCMP\nrsn_pairwise=CCMP')" EXPECT=no-AP
scenario ap-restart "WPA2-PSK, AP restarts after connecting" RESTART_AP=1
scenario rfkill "WPA2-PSK, the station's radio is switched off (rfkill) for 8 s" RFKILL=1 ONLY=vibesup
scenario kick "WPA2-PSK, the AP drops the station after 35 s; it reconnects on the same channel" KICK=1
scenario kick-move "WPA2-PSK, the AP restarts on another channel after 35 s" KICK=move
scenario zombie "WPA2-PSK, the AP forgets the station after 35 s without telling it" ZOMBIE=1
scenario zombie-twice "WPA2-PSK, the same, and again right after the reconnect" ZOMBIE=twice
scenario pmf-required "WPA2-PSK with MFP required (PSK and PSK-SHA256)" \
	HOSTAPD_EXTRA="$PMF" WPAS_REFERENCE="$PMF_REFERENCE" CANNOT=firmware-like
scenario pmf-saquery "MFP required; a spoofed deauthentication, then the AP forgets the station" \
	HOSTAPD_EXTRA="$PMF" WPAS_REFERENCE="$PMF_REFERENCE" SAQUERY=1 CANNOT=firmware-like
scenario transition "WPA2/WPA3 transition mode (PSK and SAE, MFP optional)" \
	HOSTAPD_EXTRA="$(printf 'wpa_key_mgmt=WPA-PSK SAE\nieee80211w=1')" WANT_AKM=SAE
scenario transition-disable "WPA2/WPA3 transition mode, the AP disables transition mode; AP and station restart" \
	HOSTAPD_EXTRA="$(printf 'wpa_key_mgmt=WPA-PSK SAE\nieee80211w=1\ntransition_disable=0x01')" RESTART_AP=1 \
	TRANSITION_DISABLE=1 WANT_AKM=SAE
scenario wpa3 "WPA3-Personal (SAE, hunting and pecking), MFP required" \
	HOSTAPD_EXTRA="$(printf '%s\nsae_pwe=0' "$WPA3")" WPAS_REFERENCE="$SAE_REFERENCE" CANNOT=firmware-like
scenario wpa3-h2e "WPA3-Personal, hash to element only, 20 s of rekeys" \
	HOSTAPD_EXTRA="$(printf '%s\nsae_pwe=1' "$WPA3")" WPAS_REFERENCE="$SAE_REFERENCE" SOAK=20 CANNOT=firmware-like
scenario wpa3-saquery "WPA3-Personal; a spoofed deauthentication, then the AP forgets the station" \
	HOSTAPD_EXTRA="$(printf '%s\nsae_pwe=2' "$WPA3")" WPAS_REFERENCE="$SAE_REFERENCE" SAQUERY=1 CANNOT=firmware-like
scenario wpa3-token "WPA3-Personal, hunting and pecking, the AP demands an anti-clogging token" \
	HOSTAPD_EXTRA="$(printf '%s\nsae_pwe=0\nsae_anti_clogging_threshold=0' "$WPA3")" WPAS_REFERENCE="$SAE_REFERENCE" CANNOT=firmware-like
scenario wpa3-h2e-token "WPA3-Personal, hash to element, the AP demands an anti-clogging token" \
	HOSTAPD_EXTRA="$(printf '%s\nsae_pwe=1\nsae_anti_clogging_threshold=0' "$WPA3")" WPAS_REFERENCE="$SAE_REFERENCE" CANNOT=firmware-like
# Wi-Fi 7 APs: other ciphers, SAE-EXT-KEY (AKM 24) and RSN overriding.
# wpa_supplicant allows only CCMP-128 unless told otherwise.
scenario gcmp256 "WPA2-PSK, GCMP-256 and BIP-GMAC-256 (MFP required), 20 s of rekeys" \
	HOSTAPD_EXTRA="$(printf 'rsn_pairwise=GCMP-256\nieee80211w=2\ngroup_mgmt_cipher=BIP-GMAC-256')" SOAK=20 \
	WPAS_REFERENCE="$(printf 'pairwise=GCMP-256\ngroup=GCMP-256\ngroup_mgmt=BIP-GMAC-256\nieee80211w=2')" CANNOT=firmware-like
scenario ccmp256-saquery "WPA2-PSK, CCMP-256 and BIP-CMAC-256; a spoofed deauthentication, then the AP forgets the station" \
	HOSTAPD_EXTRA="$(printf 'rsn_pairwise=CCMP-256\nieee80211w=2\ngroup_mgmt_cipher=BIP-CMAC-256')" SAQUERY=1 \
	WPAS_REFERENCE="$(printf 'pairwise=CCMP-256\ngroup=CCMP-256\ngroup_mgmt=BIP-CMAC-256\nieee80211w=2')" CANNOT=firmware-like
scenario gcmp "WPA2-PSK, GCMP-128 and BIP-GMAC-128 (MFP required)" \
	HOSTAPD_EXTRA="$(printf 'rsn_pairwise=GCMP\nieee80211w=2\ngroup_mgmt_cipher=BIP-GMAC-128')" \
	WPAS_REFERENCE="$(printf 'pairwise=GCMP\ngroup=GCMP\ngroup_mgmt=BIP-GMAC-128\nieee80211w=2')" CANNOT=firmware-like
scenario wpa3-ext-key "WPA3 with SAE-EXT-KEY (AKM 24), GCMP-256; a spoofed deauthentication, then the AP forgets the station" \
	HOSTAPD_EXTRA="$EXTKEY" WPAS_REFERENCE="$EXTKEY_REFERENCE" SAQUERY=1 CANNOT=firmware-like
scenario beacon-prot "WPA3 with SAE-EXT-KEY, GCMP-256 and beacon protection, 20 s of rekeys; a forged beacon announces a channel switch" \
	HOSTAPD_EXTRA="$(printf '%s\nbeacon_prot=1' "$EXTKEY")" WPAS_REFERENCE="$(printf '%s\nbeacon_prot=1' "$EXTKEY_REFERENCE")" \
	SOAK=20 FORGE_BEACON=1 CANNOT=firmware-like
scenario beacon-prot-off "the same AP, 20 s of rekeys, the station told not to use beacon protection" \
	HOSTAPD_EXTRA="$(printf '%s\nbeacon_prot=1' "$EXTKEY")" SOAK=20 NO_BEACON_PROT=1 ONLY=vibesup
scenario mlo "Wi-Fi 7 AP MLD with links on 2.4 and 5 GHz, SAE-EXT-KEY, GCMP-256 and beacon protection, 20 s of rekeys" \
	MLO=1 HOSTAPD_EXTRA="$(printf '%s\nbeacon_prot=1' "$EXTKEY")" SOAK=20 ONLY=vibesup
scenario mlo-partial-scan "the same AP; when the station starts, the scan results have only the link on 2.4 GHz" \
	MLO=1 HOSTAPD_EXTRA="$EXTKEY" PARTIAL_SCAN=1 ONLY=vibesup
scenario mlo-saquery "the same AP; a spoofed deauthentication on one link, then the AP forgets the station" \
	MLO=1 HOSTAPD_EXTRA="$EXTKEY" SAQUERY=1 ONLY=vibesup
scenario rsn-override "Wi-Fi 7 AP: PSK in the RSN element, SAE in RSN Override, SAE-EXT-KEY with GCMP-256 in RSN Override 2; 20 s of rekeys" \
	HOSTAPD_EXTRA="$(printf 'wpa_key_mgmt=WPA-PSK\nsae_pwe=2\nrsn_override_key_mgmt=SAE\nrsn_override_pairwise=CCMP\nrsn_override_mfp=2\nrsn_override_key_mgmt_2=SAE-EXT-KEY\nrsn_override_pairwise_2=GCMP-256\nrsn_override_mfp_2=2')" SOAK=20
scenario roam "WPA2-PSK, two APs: the first one fades, the second one comes near" \
	ROAM=1 WPAS_REFERENCE="$BGSCAN" CANNOT=firmware-like
scenario up "WPA2-PSK, an AP on 2.4 GHz with a strong signal, and one on 5 GHz that comes near: the station moves up" \
	UP=1 ONLY=vibesup
scenario steer "WPA2-PSK, two APs: the first one asks the station to move to the second, weaker one (BTM), which then fades" \
	STEER=1 ONLY=vibesup
scenario steer-nowhere "WPA2-PSK, two APs: the first one asks the station to move to an AP that is not there (BTM)" \
	STEER=nowhere ONLY=vibesup
# WPA2/WPA3-Enterprise, with hostapd's EAP server.
# The TTLS station has to Nak hostapd's first proposal, PEAP.
scenario eap-peap "WPA2-Enterprise, PEAP with EAP-MSCHAPv2" EAP=peap $EAP_ROW
scenario eap-ttls "WPA2-Enterprise, TTLS with MS-CHAPv2 (after a Nak of PEAP)" EAP=ttls $EAP_ROW
scenario eap-ttls-pap "WPA2-Enterprise, TTLS with PAP" EAP=ttls-pap $EAP_ROW
scenario eap-tls "WPA2-Enterprise, EAP-TLS over TLS 1.3" EAP=tls $EAP_ROW
scenario eap-tls12 "WPA2-Enterprise, EAP-TLS over TLS 1.2" EAP=tls12 $EAP_ROW
scenario eap-system-ca "WPA2-Enterprise, TTLS with PAP, no CA file: the server's CA is one of the system's, its name exact" \
	EAP=ttls-pap EAP_CA=system ONLY=vibesup
scenario eap3 "WPA3-Enterprise only mode (802.1X-SHA256, MFP required), TTLS; a spoofed deauthentication, then the AP forgets the station" \
	EAP=ttls EAP_KEY_MGMT=WPA-EAP-SHA256 HOSTAPD_EXTRA=ieee80211w=2 WPAS_REFERENCE=ieee80211w=2 SAQUERY=1 $EAP_ROW
scenario eap-reauth "WPA2-Enterprise, PEAP, 45 s of pings across 2 reauthentications and the rekeys" \
	EAP=peap HOSTAPD_EXTRA=eap_reauth_period=20 SOAK=45 REAUTH=2 $EAP_ROW
scenario eap-pmksa "WPA2-Enterprise, PEAP, the AP drops the station after 35 s: it reconnects with the cached PMK, without EAP" \
	EAP=peap KICK=1 $EAP_ROW
scenario eap-roam "WPA2-Enterprise, PEAP, two APs (OKC): the first one fades, the second one comes near" \
	EAP=peap ROAM=1 WPAS_REFERENCE="$(printf '%s\nproactive_key_caching=1' "$BGSCAN")" $EAP_ROW
if [ -n "$radius" ]; then
	scenario radius-peap "WPA2-Enterprise, PEAP, RADIUS server" EAP=peap RADIUS_DIR="$radius" $EAP_ROW
	scenario radius-ttls "WPA2-Enterprise, TTLS with MS-CHAPv2, RADIUS server" EAP=ttls RADIUS_DIR="$radius" $EAP_ROW
	scenario radius-tls "WPA2-Enterprise, EAP-TLS over TLS 1.3, RADIUS server" EAP=tls RADIUS_DIR="$radius" $EAP_ROW
else
	for name in radius-peap radius-ttls radius-tls; do
		known="$known $name"
		case " $only " in *" $name "*) unexpected "$name needs RADIUS_DIR" ;; esac
	done
	[ -n "$only" ] || skipped="radius-peap, radius-ttls and radius-tls (RADIUS_DIR is not set)"
fi
scenario wrong-passphrase "WPA2-PSK, station uses a wrong passphrase" WRONG=1
scenario wpa3-wrong-password "WPA3-Personal, station uses a wrong password" \
	HOSTAPD_EXTRA="$(printf '%s\nsae_pwe=2' "$WPA3")" WPAS_REFERENCE="$SAE_REFERENCE" WRONG=1 CANNOT=firmware-like
scenario wpa3-ext-key-wrong-password "WPA3 with SAE-EXT-KEY, station uses a wrong password" \
	HOSTAPD_EXTRA="$EXTKEY" WPAS_REFERENCE="$EXTKEY_REFERENCE" WRONG=1 CANNOT=firmware-like
scenario eap-wrong-password "WPA2-Enterprise, PEAP, station uses a wrong password" EAP=peap WRONG=1 $EAP_ROW

for name in $only; do
	case " $known " in *" $name "*) ;; *) unexpected "there is no scenario $name" ;; esac
done

echo
cat "$logdir/table.md"
[ -z "$skipped" ] || echo "skipped: $skipped"
echo
echo "(logs in $logdir)"
exit $failed
