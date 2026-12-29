# gokrazy/vibe-supplicant

`vibe-supplicant` is a pure-Go Wi-Fi (IEEE 802.11) supplicant for Linux and [gokrazy](https://gokrazy.org/). It authenticates to Wi-Fi access points, runs key handshakes in userspace over Linux's `nl80211` interface, and installs encryption keys into the kernel so DHCP clients (`NetworkManager`, `systemd-networkd`, or `/gokrazy/dhcp`) can configure IP addresses once the link is authorized.

The repository builds two static (`CGO_ENABLED=0`) binaries with no C dependencies, licensed under `0BSD`:

- **`vibe-supplicant`** (root package): drop-in replacement for [gokrazy/wifi](https://github.com/gokrazy/wifi) on gokrazy appliances.
- **`vibesup`** (`cmd/vibesup`): general-purpose Linux binary for use behind NetworkManager (`-dbus`) or standalone with `systemd-networkd`.

## Why it exists

`gokrazy/wifi` has no supplicant of its own: it asks the Wi-Fi chip's firmware to run the WPA2 4-way handshake. Starting with Raspberry Pi Linux kernel `6.18.65`, the kernel no longer lets the Pi Zero 2 W's chip firmware perform that handshake, which breaks WPA2-PSK with `gokrazy/wifi`. Running the supplicant on the host removes that firmware dependency, adds WPA3 and Enterprise (802.1X) authentication, and supports standard Linux host-driven (SoftMAC) drivers without any firmware offload.

## Supported features and non-goals

| Area | Supported |
|---|---|
| Personal Wi-Fi | WPA2-Personal (Pre-Shared Key `PSK`, `PSK-SHA256`), WPA3-Personal (Simultaneous Authentication of Equals `SAE` on NIST P-256, `SAE-EXT-KEY`), WPA2/WPA3 transition mode, 64-hex-digit raw keys, open networks |
| Enterprise Wi-Fi (802.1X) | WPA2-Enterprise and WPA3-Enterprise via Extensible Authentication Protocol: `EAP-TLS` (TLS 1.2 and 1.3), `PEAPv0` with `MS-CHAPv2`, and `EAP-TTLS` with `MS-CHAPv2` or `PAP` |
| Ciphers | Data: `GCMP-256`, `CCMP-256`, `CCMP-128`, `GCMP-128`. Management: `BIP-CMAC-128`, `BIP-GMAC-128`, `BIP-GMAC-256`, `BIP-CMAC-256` |
| Link protection | Management Frame Protection (MFP, IEEE 802.11w), beacon protection on drivers that check beacons (`iwlwifi`, `ath12k`, `mac80211_hwsim`; not `mt7925e`, `rtw88` or `brcmfmac`; tested only with `mac80211_hwsim`), Security Association (SA) Queries, Wi-Fi 7 Robust Security Network (RSN) Override elements, WPA3 Transition Disable persistence |
| Wi-Fi 7 | Multi-Link Operation (MLO): one WPA3-Personal connection over all links of an access point, on `mac80211` drivers that support it (tested with `mac80211_hwsim`, `iwlwifi` and `mt7925e`); WPA2 and Enterprise connections use one link, without MLO |
| Roaming and multi-network | Priority-ordered network lists, hidden Service Set Identifiers (SSIDs), single-channel fast rescans, break-before-make roaming below `-70 dBm` (`-76 dBm` on 5 and 6 GHz), moving up from 2.4 GHz to an access point on 5 or 6 GHz with a good signal, 802.11v BSS Transition Management (moving where the access point asks), 802.1X Pairwise Master Key Security Association (PMKSA) and Opportunistic Key Caching (OKC) |
| Privacy | Scans from a random address while not connected, on drivers that support it (`iwlwifi`, `mt7925e`, `rtw88`, `mac80211_hwsim`; not `brcmfmac`), so NetworkManager can keep the interface's address (`wifi.scan-rand-mac-address=no`, see [laptop/README.md](laptop/README.md)) |
| Drivers | Host-driven SoftMAC (any `mac80211` driver; tested with `mac80211_hwsim`, `iwlwifi` (Intel BE211), `mt7925e` (MediaTek MT7925) and `rtw88_8812au` (Alfa AWUS036ACH-C)) and firmware-driven FullMAC (`brcmfmac`; tested on the Raspberry Pi 4B's BCM43455 and on both chips of the Pi Zero 2 W: the 43430b0, and the BCM43430/1, whose firmware fails at WPA3, so WPA2 only) |

**Deliberately unsupported:**

- Legacy or unverified security: Wired Equivalent Privacy (WEP), WPA1, Temporal Key Integrity Protocol (TKIP), TLS 1.0/1.1, Enterprise profiles without a server name, the system's Certificate Authorities (CAs) with only a name suffix (`server_names`) rather than the server's exact name, and custom `openssl_ciphers`.
- Non-client radio modes: access point (hotspot) mode, ad-hoc (IBSS), Wi-Fi Direct (P2P), 802.11s mesh, and Wi-Fi Protected Setup (WPS).
- Fast roaming and Opportunistic Wireless Encryption (OWE): IEEE 802.11r Fast Transition, 802.11k neighbor reports, and OWE.
- Extended authentication options: SAE elliptic curves other than NIST P-256, SAE Password Identifiers, SAE Public Key (SAE-PK), WPA3-Enterprise 192-bit (Suite-B-192), PEAPv1, `EAP` inside `TTLS`, encrypted client private keys, hardware tokens (PKCS#11/TPM), and Online Certificate Status Protocol (OCSP) or Certificate Revocation List (CRL) checks.

See [`internal/supplicant/supplicant.go`](internal/supplicant/supplicant.go) for the canonical list of open gaps.

## On gokrazy

The root binary reads `/perm/wifi.json`, or `/etc/wifi.json` if `/perm/wifi.json` does not exist. Keep `github.com/gokrazy/wifi` in your instance with `"DontStart": true`: `vibe-supplicant` does not bundle the Raspberry Pi Wi-Fi firmware blobs or regulatory database, so `gokrazy/wifi` supplies them.

1. Add `vibe-supplicant` to your gokrazy instance:
   ```sh
   gok add github.com/gokrazy/vibe-supplicant
   ```
2. Configure `PackageConfig` in your instance `config.json`:
   ```json
   "PackageConfig": {
     "github.com/gokrazy/wifi": {
       "DontStart": true
     },
     "github.com/gokrazy/vibe-supplicant": {
       "ExtraFilePaths": {
         "/etc/wifi.json": "wifi.json"
       }
     }
   }
   ```
3. Create `wifi.json` with your SSID, passphrase, and two-letter ISO country code:
   ```json
   {
     "ssid": "My Network",
     "psk": "correct horse battery staple",
     "region": "CH"
   }
   ```

At boot, `vibe-supplicant` loads the `brcmfmac` kernel modules, configures the regulatory region (default `"00"`), connects on `wlan0`, and runs `/gokrazy/dhcp -interface=wlan0` while authorized. Pass `-watch-config` to reload `/perm/wifi.json` or `/etc/wifi.json` on file changes (200 ms debounce; invalid JSON is logged and ignored while keeping the current connection). If no config file exists and `-watch-config` is false, `vibe-supplicant` exits with status `125` so gokrazy stops restarting it.

### `wifi.json` fields

`internal/wifijson` rejects unknown fields and trailing JSON tokens so typos fail loudly. Write either a single network at the top level or a `"networks"` array (in preference order), not both.

| Field | Scope | Meaning |
|---|---|---|
| `ssid` | Per network (required) | Wi-Fi SSID, 1 to 32 bytes |
| `psk` | Per network (optional) | Passphrase, or the PSK as 64 hex digits; omit both `psk` and `eap` for an open network. WPA2 needs a passphrase of 8 to 63 bytes; WPA3 (`SAE`) takes a passphrase of any length, but not the hex PSK |
| `hidden` | Per network (optional) | `true` to send directed probe requests for an unbroadcast SSID |
| `require_wpa3` | Per network (optional) | `true` to connect only with WPA3 (`SAE`), never WPA2 |
| `require_mfp` | Per network (optional) | `true` to refuse access points without Management Frame Protection |
| `eap` | Per network (optional) | Enterprise config: `method` (`peap`, `ttls`, `tls`), `phase2` (`mschapv2` or `pap`), `identity`, `anonymous_identity`, `password`, `ca_file` (default: the system's CAs, which need `server_names_exact`), `server_names` or `server_names_exact`, `client_cert_file`, `client_key_file` |
| `region` | Top level (optional) | Two-letter ISO regulatory country code (gokrazy only; `vibesup` logs a notice and ignores it) |

To join an open network, omit `psk` rather than setting it to an empty string (`wifijson` rejects `"psk": ""` and `"psk": null` so a missing secret cannot silently downgrade a network):

Rejected:

```json
{"ssid": "CafeWiFi", "psk": ""}
```

An open network:

```json
{"ssid": "CafeWiFi"}
```

## On a Linux laptop

`cmd/vibesup` runs on any Linux machine with a `mac80211` or `brcmfmac` Wi-Fi driver, either taking `wpa_supplicant`'s place on D-Bus (`fi.w1.wpa_supplicant1`) under NetworkManager or running standalone with `systemd-networkd`. See [laptop/README.md](laptop/README.md) for full NetworkManager (`laptop/nm-swap`) and standalone (`laptop/vibe-supplicant@.service`) setup instructions.

For quick one-off testing from the command line, pass the passphrase in `PASSPHRASE` so `/proc` does not expose it:

```sh
PASSPHRASE="correct horse battery staple" sudo -E vibesup -interface wlan0 -ssid home
```

## On NixOS

The flake provides the package (`packages.<system>.vibesup`, `overlays.default`) and a NixOS module (`nixosModules.default`), which turns off `networking.wireless` (wpa_supplicant) and runs `vibesup` instead:

```nix
# flake.nix
inputs.vibe-supplicant = {
  url = "github:gokrazy/vibe-supplicant";
  inputs.nixpkgs.follows = "nixpkgs";
};
# in nixosSystem's modules:
vibe-supplicant.nixosModules.default
```

With NetworkManager, `vibesup` takes wpa_supplicant's place on D-Bus (keep `networking.networkmanager.wifi.backend` at its default, `"wpa_supplicant"`):

```nix
services.vibesup.enable = true;
```

Standalone, with `systemd-networkd` for the addresses, give each interface a `wifi.json` outside the Nix store (it holds passwords; for example a sops-nix or agenix secret):

```nix
services.vibesup = {
  enable = true;
  interfaces.wlan0.configFile = "/run/secrets/wlan0.json";
};
```

`nix flake check` runs NixOS VM tests of both modes on `mac80211_hwsim` radios (`make check`). After changing `go.mod` or `go.sum`, run `make vendorhash` to update `vendorHash` in `nix/package.nix`, or install the pre-commit hook that does it (`make hooks`).

## Verifying and troubleshooting

- `vibesup -version` (or `vibe-supplicant -version`): the git revision the binary was built from; both also log it when they start. Builds with Nix say `<no VCS info>`: there, the store path has the revision.
- `journalctl -u vibe-supplicant@wlan0 -f` (or `journalctl -u vibesup-nm -f` under NetworkManager): scan results, access point selection, handshakes, and roam events.
- `iw dev wlan0 link`: active access point Basic Service Set Identifier (BSSID), SSID, signal in `dBm`, and bit rate.
- `networkctl status wlan0`: operational state (`dormant` until the handshake authorizes the link, `routable` once DHCP finishes).

On failure, `vibe-supplicant` and `vibesup` try another access point of the network right away if the scan found one, else retry with exponential backoff (5 seconds to 5 minutes for credential errors; 5 seconds to 30 seconds for scan or access-point errors). Ten consecutive local errors exit non-zero so the service supervisor restarts the binary.

## Running tests

```sh
make test                                                        # go vet, go test -race, staticcheck
go test -fuzz=FuzzParseRSNE -fuzztime=30s ./internal/supplicant  # run a single fuzz target
NO_RADIUS=1 _hwsim/parity.sh                                     # mac80211_hwsim radio + NetworkManager suite
```

`_hwsim/parity.sh` takes about 25 minutes. Run it as yourself, not with `sudo`: its scripts call `sudo` for each step that needs root, and they take `hostapd`, `wpa_supplicant` and the other tools from Nix.

Do not run `_hwsim/` scripts while a real Wi-Fi interface on the same host is associated.

## Further documentation

- [laptop/README.md](laptop/README.md) — Running `vibesup` with NetworkManager (`nm-swap`) or standalone with `systemd-networkd`.
- [docs/architecture.md](docs/architecture.md) — Package layout, `nl80211` sockets, SoftMAC vs. FullMAC driver handling, state machine, handshake flows, D-Bus frontend, and `_hwsim` testing.
- [docs/security.md](docs/security.md) — Cryptographic suites, WPA3 SAE, 4-way handshake defenses, Enterprise 802.1X verification, sandboxing, and known limitations.
- [docs/comparison.md](docs/comparison.md) — How `vibe-supplicant` compares to `wpa_supplicant`, `iwd`, and `gokrazy/wifi`.
