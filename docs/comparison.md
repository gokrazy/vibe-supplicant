# Comparison with other Linux Wi-Fi supplicants

This page compares `gokrazy/vibe-supplicant` against `wpa_supplicant`, `iwd`, and `gokrazy/wifi` across the axes that usually decide which supplicant fits a system.

## Key differences

| Axis | `vibe-supplicant` | `wpa_supplicant` | `iwd` | `gokrazy/wifi` |
|---|---|---|---|---|
| Implementation | Pure Go (`CGO_ENABLED=0`), static binary | C with OpenSSL or GnuTLS | C with Embedded Linux Library (ELL) and kernel crypto API | Pure Go; delegates handshakes to chip firmware |
| WPA2 / WPA3 Personal | Pre-Shared Key (`PSK`, `PSK-SHA256`), Simultaneous Authentication of Equals (`SAE` on P-256, H&P + Hash-to-Element), `SAE-EXT-KEY` | `PSK`, `SAE` (all groups, SAE-PK, PMKSA) | `PSK`, `SAE` | `PSK` via firmware (broken on Pi Zero 2 W since kernel `6.18.65`) |
| Management Frame Protection (MFP, 802.11w) | Always used when offered on SoftMAC; Security Association (SA) Queries | Configurable per profile (can be disabled) | Supported | No |
| Enterprise (802.1X) | Extensible Authentication Protocol: `EAP-TLS` (1.2/1.3), `PEAPv0/MS-CHAPv2`, `EAP-TTLS` (`MS-CHAPv2`/`PAP`); server name required, exact with the system's CAs; `anonymous@realm` default | Broad EAP suite, Suite-B-192, PKCS#11/TPM, OCSP/CRL; allows unverified profiles if configured | Broad EAP suite; configurable CA/domain checks | No |
| Boards without a real-time clock (RTC) | Bootstraps Enterprise certificates against a floor time (the build time, or the last time it saw a correct clock), then re-verifies after Network Time Protocol (NTP) sync | Fails without a valid clock unless time checks are disabled | Not checked | Not applicable |
| Roaming | Break-before-make (`-70 dBm`, on 5 and 6 GHz `-76 dBm`, Connection Quality Monitor, 802.11v BSS Transition Management, EAP Pairwise Master Key Security Association / Opportunistic Key Caching) | 802.11r Fast Transition, 802.11k, 802.11v, OKC, PMKSA | 802.11r Fast Transition, 802.11k, 802.11v, PMKSA | Firmware only |
| Other modes | Client (station) only | Access point, ad-hoc (IBSS), Wi-Fi Direct (P2P), mesh, Wi-Fi Protected Setup (WPS), Opportunistic Wireless Encryption (OWE) | Access point, Wi-Fi Direct, Device Provisioning Protocol (DPP), Wi-Fi Simple Configuration (WSC), OWE | Client only |
| NetworkManager integration | Implements `fi.w1.wpa_supplicant1` (`laptop/nm-swap`, no NetworkManager config changes) | Default backend (`wifi.backend=wpa_supplicant`) | Separate backend (`wifi.backend=iwd`) | No |
| Interactive CLI | None (JSON config or D-Bus) | `wpa_cli` | `iwctl` | None |
| License | `0BSD` | `BSD-3-Clause` | `LGPL-2.1` | `BSD-3-Clause` |

## Trade-offs in practice

- **Userspace memory safety and deployment:** `wpa_supplicant` and `iwd` parse untrusted 802.11 frames, Extensible Authentication Protocol over LAN (EAPOL) packets, and TLS records in C with `CAP_NET_ADMIN` privileges. `vibe-supplicant` parses them in pure Go (`CGO_ENABLED=0`) and ships as a single static binary with no C libraries, though kernel `mac80211` and `brcmfmac` firmware remain C.
- **Enterprise defaults and RTC-less hardware:** `wpa_supplicant` accepts Enterprise profiles that omit `ca_cert` or `domain_suffix_match` (exposing `MS-CHAPv2`'s offline-crackable DES challenge-response to an evil-twin access point) and sends the real username in cleartext unless `anonymous_identity` is set. `vibe-supplicant` always verifies the server's name (exactly, when it checks against the system's CAs rather than the network's own CA, since public CAs issue certificates for every web server), defaults to `anonymous@<realm>`, enforces CA DNS Name Constraints on Common-Name-only certificates, and handles RTC-less boots via post-NTP re-verification.
- **gokrazy and `brcmfmac`:** Because Raspberry Pi Linux kernel `6.18.65` dropped the firmware 4-way handshake on the Pi Zero 2 W (`43430b0`), `gokrazy/wifi` cannot join WPA2-PSK there. `vibe-supplicant` runs the handshake on the host, adds WPA3 and Enterprise support, and adds liveness checks (`GET_STATION` and `0x88b5` probes) while relying on `gokrazy/wifi` (`DontStart: true`) for chip firmware files.
- **Roaming speed:** `vibe-supplicant` uses break-before-make roaming (disconnecting from the old access point before joining the new one) and caches Pairwise Master Keys (PMKs) only for Enterprise, not SAE. Without 802.11r or 802.11k, `iwd` and `wpa_supplicant` roam with less packet loss on dense multi-access-point networks.
- **Protocol breadth and field mileage:** `vibe-supplicant` intentionally omits OWE, hotspot/AP/P2P/mesh/WPS modes, SAE groups beyond P-256, Suite-B-192, OCSP/CRL revocation checks, encrypted client keys, PKCS#11/TPM tokens, and legacy WPA1/TKIP/WEP. It also has far less field mileage across eccentric consumer routers and legacy Remote Authentication Dial-In User Service (RADIUS) servers than `wpa_supplicant`, and over TLS 1.2 it needs a RADIUS server with Extended Master Secret (RFC 7627).
- **D-Bus and runtime tooling:** Standalone `vibesup` has no interactive shell like `iwctl` or `wpa_cli`. Over D-Bus, `SignalPoll()` returns `{}` (NetworkManager relies on 10-second Basic Service Set refreshes), `FlushBSS(age)` ignores `age`, and `bssid`-pinned profiles are refused.

## When to pick which

- **gokrazy appliances** (especially Pi Zero 2 W on kernel `6.18.65` or newer): `vibe-supplicant` (keeping `gokrazy/wifi` with `"DontStart": true` for firmware).
- **Linux laptops with NetworkManager** on standard WPA2, WPA3, or `eduroam` networks where pure-Go userspace parsing and fail-closed defaults matter: `vibesup` via `laptop/nm-swap`.
- **Linux desktops/laptops** needing fast 802.11r/k roaming, OWE, hotspot mode, or `iwctl`: `iwd`.
- **Environments requiring Suite-B-192, EAP-SIM/AKA, PKCS#11/TPM, OCSP/CRL, WPS, mesh, or WPA1/TKIP**: `wpa_supplicant`.
- **gokrazy devices** whose kernel and firmware still do the WPA2-PSK handshake, on networks that need nothing beyond WPA2-PSK: `gokrazy/wifi`.
