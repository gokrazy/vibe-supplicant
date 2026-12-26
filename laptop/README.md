# vibesup on a Linux laptop

vibesup runs on any Linux machine with a mac80211 WiFi driver
(iwlwifi, ath9k to ath12k, mt76, rtw88, rtw89, …).
It only connects:
addresses come from NetworkManager or systemd-networkd,
which start DHCP once vibesup reports the connection authorized.

There are two ways to use it:

- With NetworkManager:
  vibesup takes wpa_supplicant's place on D-Bus.
  NetworkManager, its applet, its profiles and its secrets stay as they are.
- Standalone:
  a systemd unit per interface, the networks in a JSON file,
  and systemd-networkd for the addresses.

## With NetworkManager

NetworkManager talks to wpa_supplicant on D-Bus (`fi.w1.wpa_supplicant1`).
`vibesup -dbus` serves the part of that API
that NetworkManager uses to list and join networks.
Nothing in NetworkManager changes
(`wifi.backend=wpa_supplicant`, the default):
connect in nm-applet or with `nmcli`, as before.

Build the tool as yourself, in the repository:

```
CGO_ENABLED=0 go install ./cmd/vibesup
```

Swap it in for wpa_supplicant, and back:

```
sudo laptop/nm-swap on       # takes ~/go/bin/vibesup
journalctl -u vibesup-nm -f
sudo laptop/nm-swap off      # wpa_supplicant again
```

`on` starts vibesup as a transient systemd unit (`vibesup-nm`),
which waits for the D-Bus name,
and then stops wpa_supplicant:
the name goes straight to vibesup, and NetworkManager starts over with it.
Nothing is installed or masked: after a reboot, wpa_supplicant is back.
If vibesup crashes,
D-Bus starts wpa_supplicant again the next time NetworkManager asks for it.
So if anything goes wrong: `nm-swap off`, or reboot.

What NetworkManager's profiles can ask for:

- WPA2-Personal, WPA3-Personal and transition mode.
  A profile with "WPA3 Personal" connects only with SAE.
- Open networks.
- Protected management frames (`wifi-sec.pmf`):
  `required` connects only to APs with management frame protection.
  `optional` (the default) and `disable` both use it whenever the AP offers it:
  vibesup does not turn it off.
- WPA2/WPA3-Enterprise:
  PEAP (with MSCHAPv2 inside),
  TTLS with MSCHAPv2 or PAP inside
  (in nm-applet "MSCHAPv2 (no EAP)" or "PAP", in nmcli `802-1x.phase2-auth`),
  and TLS with an unencrypted key.
  The profile must name the CA certificate and the server's domain
  (`802-1x.ca-cert` and `802-1x.domain-suffix-match`,
  in nm-applet "CA certificate" and "Domain"):
  vibesup refuses Enterprise networks without them,
  unlike wpa_supplicant, which accepts any server if told to.
  eduroam's CAT installer for NetworkManager sets both.
  For a server with a certificate from a public CA,
  the system's CAs (`802-1x.system-ca-certs yes`) do instead of the CA certificate,
  but then the profile must name the server exactly
  (`802-1x.domain-match`, or `altsubject-matches` with `DNS:`):
  public CAs issue certificates for every web server below a domain.
- Hidden networks, roaming between the APs of a network,
  PMKSA caching and OKC.

Not: WEP, OWE, WPS, hotspot (AP mode), Wi-Fi Direct, mesh,
a profile bound to one AP (`802-11-wireless.bssid`),
fast transition (802.11r),
a CA directory instead of the CA certificate,
`subject_match`, `altsubject_match` without a DNS name,
an EAP method inside TTLS (`802-1x.phase2-autheap`),
PEAP version 1 and the other `802-1x.phase1-*` settings
that change what vibesup does,
encrypted private keys.
NetworkManager reports such a profile as failed,
and vibesup's log says why.

One difference in what a profile accepts:
a server certificate without DNS names matches
a `DNS:` name of `802-1x.altsubject-matches` with its common name,
which wpa_supplicant does not accept.

vibesup keeps its state in `/var/lib/vibe-supplicant`:
the networks that disabled WPA3 transition mode,
and the certificates that NetworkManager hands over as blobs.

### Scans from random addresses

While not connected, vibesup scans from a random address,
new for every scan,
if the driver can
(`iw phy` says "Device supports randomizing MAC-addr in scans":
iwlwifi and rtw88 can, brcmfmac cannot;
vibesup's log says so when an interface's driver cannot).
While connected, its scans
(the ones NetworkManager asks for every few minutes, and roaming's)
come from the interface's own address:
the kernel refuses a random one then,
and the AP knows the address anyway.

NetworkManager randomizes the scans as well, by default:
it gives the interface a random address,
and the real one back before it connects.
Each change takes the link down and up,
0.5 s each with an Intel BE211 (iwlmld),
about half of the time from waking up to the 4-way handshake.
Where the driver can randomize, turn NetworkManager's off:

```
# /etc/NetworkManager/conf.d/vibesup.conf
[device]
wifi.scan-rand-mac-address=no
```

On NixOS: `networking.networkmanager.wifi.scanRandMacAddress = false;`.

### Beacon protection

Where the AP offers beacon protection
and the driver can check beacons (iwlwifi can, rtw88 and brcmfmac cannot),
vibesup hands the kernel the AP's beacon key,
and the kernel drops beacons that the AP did not sign:
a forged one cannot announce a channel switch, say.
wpa_supplicant does that only with `beacon_prot=1`,
which NetworkManager never sets.
The log says when the kernel dropped a beacon
("the kernel dropped a beacon in the AP's name…", at most every 10 s).

An AP whose beacon protection is broken
loses you its beacons, and with them the connection.
For such an AP, turn beacon protection off:

```
sudo laptop/nm-swap on -no-beacon-protection
```

## Standalone

This is for a machine on which NetworkManager does not run,
or does not manage any WiFi interface
(`unmanaged-devices=type:wifi` in the `[keyfile]` section of its configuration).
Otherwise NetworkManager has D-Bus start wpa_supplicant
as soon as it has a WiFi interface to use,
and since the unit below conflicts with `wpa_supplicant.service`,
that start stops vibesup:
without an error, and nothing starts it again.
With NetworkManager, use `nm-swap` (above).

Build and install the tool.
Build in a directory of your own,
not under a fixed name in `/tmp`,
where another user can put the program that `sudo install` then installs:

```
dir=$(mktemp -d)
CGO_ENABLED=0 GOBIN=$dir go install ./cmd/vibesup
sudo install -m 755 "$dir/vibesup" /usr/local/bin/vibesup
rm -r "$dir"
```

The networks go into `/etc/vibe-supplicant/<interface>.json`
(mode 600: it holds the passwords), the preferred one first:

```json
{"networks": [
  {"ssid": "home", "psk": "correct horse battery staple"},
  {"ssid": "eduroam", "eap": {
    "method": "peap",
    "identity": "jdoe@uni.example",
    "anonymous_identity": "anonymous@uni.example",
    "password": "…",
    "ca_file": "/etc/vibe-supplicant/uni-ca.pem",
    "server_names": ["radius.uni.example"]}}
]}
```

`ca_file` and `server_names`
(or `server_names_exact`, for names that must match exactly) are required:
without them, anyone with an AP called eduroam gets the password
(PEAP and TTLS with MS-CHAPv2 give away a hash that can be guessed offline).
Your institution's eduroam page names its CA and its RADIUS server's name.
Without `ca_file`, vibesup checks the server's certificate
against the system's CAs, for a server with a certificate from a public CA:
then `server_names_exact` must name the server,
since public CAs issue certificates for every web server below a domain.
The methods are `peap`, `ttls` (`"phase2": "mschapv2"` or `"pap"`)
and `tls` (`client_cert_file`, `client_key_file`).
`"hidden": true` asks for a network that does not announce its SSID,
`"require_wpa3": true` never uses WPA2 with it,
and `"require_mfp": true` never connects to an AP
without management frame protection.
A network without `psk` and `eap` is an open one.

Then the unit and the network configuration:

```
sudo install -m 644 laptop/vibe-supplicant@.service /etc/systemd/system/
sudo install -m 644 laptop/wlan.network /etc/systemd/network/50-wlan0.network   # edit Name= to your interface
sudo networkctl reload
sudo systemctl enable --now vibe-supplicant@wlan0
```

The unit runs the tool as root
with only `CAP_NET_ADMIN` and `CAP_NET_RAW`, and with `ProtectHome=yes`:
certificates must be outside `/home`.
It conflicts with wpa_supplicant's units and with iwd:
starting one stops the other.
The tool warns about a configuration or key file
that group or others can read,
and refuses a configuration with a key that it does not know.

## What to look at

- `journalctl -u vibe-supplicant@wlan0`:
  every scan, the APs it found and why it skipped any,
  every connection attempt, roam and failure.
- `iw dev wlan0 link`: the AP, the signal and the bit rates.
- `networkctl status wlan0`:
  the operational state
  (dormant while not connected, routable with an address)
  and the DHCP lease.

## How it behaves

- Several networks:
  each scan looks for all of them,
  and vibesup joins the first network in the list
  that has an AP it can use.
  An AP that failed in the last two minutes counts
  only if no other network has one.
  It stays on that network until the connection is lost,
  even if a network earlier in the list comes in range.
- Roaming:
  when the signal falls below -70 dBm (-76 dBm on 5 and 6 GHz), vibesup scans in the background,
  again after 30 s to 5 minutes while it stays weak and there is no better AP,
  and at once when it falls by another 4 dB,
  and moves to an AP of the same network that is clearly better.
  On 2.4 GHz, it also scans while the signal is good,
  30 s after connecting and then less and less often, down to every 5 minutes,
  and moves to an AP on 5 or 6 GHz from -72 dBm.
  It leaves the old AP before it joins the new one;
  `IgnoreCarrierLoss=3s` in the `.network` keeps the address over that.
- Airplane mode (rfkill):
  vibesup waits for the radio, and reconnects when it is back.
- The operational state:
  dormant until the connection is authorized, up while it is,
  which is what networkd needs to start DHCP at the right time.
