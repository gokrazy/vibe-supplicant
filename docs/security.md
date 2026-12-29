# Security and cryptography

`gokrazy/vibe-supplicant` reduces Wi-Fi attack surface through three design choices: pure-Go memory safety (`CGO_ENABLED=0`) in the userspace supplicant, fail-closed configuration defaults, and protocol-level defenses against downgrade, key-reinstallation, and spoofing attacks. Untrusted radio frames, certificate chains, and handshake packets are parsed in Go rather than C while running with `CAP_NET_ADMIN` and `CAP_NET_RAW` (kernel `mac80211` and `brcmfmac` firmware remain C).

## Cryptographic suites

`vibe-supplicant` supports modern WPA2, WPA3, and Wi-Fi 7 authentication and encryption suites while rejecting legacy Temporal Key Integrity Protocol (TKIP) and Wired Equivalent Privacy (WEP) ciphers. Suite constants live in [`internal/supplicant/suites.go`](../internal/supplicant/suites.go).

| Authentication and Key Management (AKM) suite | Selector | Key Desc Ver | Key derivation function | Message Integrity Code (MIC) | Notes |
|---|---|---|---|---|---|
| `SAE-EXT-KEY` | `00-0F-AC:24` | `0` | `KDF-SHA256` | `HMAC-SHA256-128` | Wi-Fi 7 / WPA3-Personal; requires Hash-to-Element (H2E) |
| `SAE` | `00-0F-AC:8` | `0` | `KDF-SHA256` | `AES-CMAC-128` | WPA3-Personal on NIST P-256 |
| `PSK-SHA256` | `00-0F-AC:6` | `3` | `KDF-SHA256` | `AES-CMAC-128` | WPA2-Personal with SHA-256 |
| `PSK` | `00-0F-AC:2` | `2` | `PRF-384/512` (HMAC-SHA1) | `HMAC-SHA1-128` | WPA2-Personal |
| `802.1X-SHA256` | `00-0F-AC:5` | `3` | `KDF-SHA256` | `AES-CMAC-128` | WPA3-Enterprise 128-bit |
| `802.1X` | `00-0F-AC:1` | `2` | `PRF-384/512` (HMAC-SHA1) | `HMAC-SHA1-128` | WPA2-Enterprise |

For data encryption, `vibe-supplicant` prefers 32-byte `GCMP-256` and `CCMP-256`, then 16-byte `CCMP-128` and `GCMP-128`. For Management Frame Protection (MFP, IEEE 802.11w), it supports `BIP-CMAC-128` (default when omitted in the beacon), `BIP-GMAC-128`, `BIP-GMAC-256`, and `BIP-CMAC-256`.

### Primitives and test vectors

Most cryptographic operations come from the Go standard library or Filippo Valsorda's constant-time elliptic-curve packages. Only `AES-CMAC-128` and `AES Key Unwrap` are implemented in-tree, and both are verified against C2SP/Wycheproof test vectors.

| Primitive | Implementation | Verification |
|---|---|---|
| Passphrase to Pairwise Master Key (PMK) | Go `crypto/pbkdf2` (HMAC-SHA1, 4,096 iterations, 32 bytes); all-zero 64-hex raw keys rejected | Recorded real handshakes (`crypto_test.go`) |
| HKDF-Expand-SHA256 | Go `crypto/hkdf` for WPA3 Hash-to-Element | Unit tests (`internal/sae/sae_test.go`) |
| NIST P-256 curve and modular math | `filippo.io/nistec` and `filippo.io/bigmod` (constant-time) | Unit tests and `FuzzHandle` (`internal/sae/`) |
| TLS 1.2, TLS 1.3, and X.509 | Go `crypto/tls` and `crypto/x509` | In-memory RADIUS server tests and fuzz targets (`internal/eap/`) |
| `AES-CMAC-128` (RFC 4493) | [`internal/supplicant/cmac.go`](../internal/supplicant/cmac.go) using `subtle.ConstantTimeSelect` | RFC 4493 and C2SP/Wycheproof `aes_cmac_test.json` |
| `AES Key Unwrap` (RFC 3394) | [`internal/supplicant/keywrap.go`](../internal/supplicant/keywrap.go) using `subtle.ConstantTimeCompare` | RFC 3394 and C2SP/Wycheproof `aes_wrap_test.json` (valid vectors unwrap, invalid ones fail) |
| MD4 and DES (`MS-CHAPv2`) | `golang.org/x/crypto/md4` and Go `crypto/des` | RFC 2759 test vectors (`mschapv2_test.go`) |

## WPA3-Personal (SAE)

WPA3-Personal uses Simultaneous Authentication of Equals (SAE), a password-authenticated key exchange on NIST P-256 (Group 19) implemented in [`internal/sae/`](../internal/sae/sae.go):

- **Constant-time Hunting-and-Pecking:** `huntAndPeck` in [`internal/sae/pwe.go`](../internal/sae/pwe.go) always executes at least 40 iterations regardless of when a valid curve point first hits, using `filippo.io/bigmod` and `crypto/subtle` for range checks, square tests, latching, and parity selection (Dragonblood timing-channel mitigation).
- **Hash-to-Element (H2E):** On host-driven SoftMAC drivers and `SAE-EXT-KEY`, `internal/sae/pwe.go` uses IEEE 802.11-2020 §12.4.4.2.3 and RFC 9380 Simplified Shallue-van de Woestijne-Ulas (`SWU`, `z = -10`), eliminating Hunting-and-Pecking's iteration-count timing channel.
- **Strict commit validation:** `parseCommit` and `side.process` in [`internal/sae/sae.go`](../internal/sae/sae.go) enforce an exact 96-byte commit payload, reject scalars `0` and `1` for both sides, validate on-curve points via `nistec.P256Point.SetBytes`, reject reflected own commits, and reject shared secrets at infinity.
- **Downgrade and hijack blocking:** [`internal/sae/exchange.go`](../internal/sae/exchange.go) rejects H2E-to-Hunting-and-Pecking status mismatches, pins the first valid access-point commit so forged follow-up commits cannot derail the exchange, verifies `SAE-EXT-KEY` AKM Suite Selector elements (`255/114`), and compares Confirm MACs with `hmac.Equal`.
- **Bounded anti-clogging tokens:** `exchange.go` accepts at most 3 token requests per exchange and enforces token lengths from 1 to 254 bytes.

## 4-way handshake and link protection

After SAE, Pre-Shared Key (PSK), or Enterprise authentication produces a PMK, [`internal/supplicant/handshake.go`](../internal/supplicant/handshake.go) runs the 4-way handshake to derive and install session keys:

| Attack | Mitigation |
|---|---|
| **Key Reinstallation Attacks (KRACK)** (CVE-2017-13077..13081) | `handshake` tracks `installedTK`, `installedGTK`, and `installedIGTK`. Retransmitted Message 3/4 or Group Message 1/2 frames receive replies without reinstalling identical keys; all-zero keys are rejected in both Key Data Element parsing and `session.apply`. |
| **Pairwise Transient Key (`PTK0`) rekey cleartext leak** | `newLabor` checks `NL80211_EXT_FEATURE_CAN_REPLACE_PTK0` in [`internal/supplicant/driver.go`](../internal/supplicant/driver.go). If the driver lacks safe in-place replacement, pairwise key renewal disconnects and reconnects cleanly. |
| **He-Mitchell Denial of Service (forged Message 1/4)** | `authenticate` updates `h.counter` only after MIC verification, keeps `h.snonce` stable across retries, and drops unencrypted Message 1/4 after key installation on `nl80211` control port. |
| **Beacon or Wi-Fi 7 override stripping** | `checkRSNEs` compares Message 3/4's Robust Security Network Elements (`RSNE`, `RSNXE`, and SoftMAC RSN Override) byte-for-byte against beacon elements. Every SoftMAC `SNonce` includes the 6-byte Wi-Fi Alliance cookie (`50:6f:9a:00:00:29`) so override-capable access points echo their override elements. With MLO, this holds for every link, and for its BSSID. |
| **WPA3-to-WPA2 downgrade** | `Transition Disable` (`50-6F-9A:20`) is honored only on SAE connections and atomically persists the Service Set Identifier (SSID) to `StateFile` (`0600`) so WPA2 stays disabled across restarts. |
| **Spoofed unprotected disconnects** | On SoftMAC with MFP, unprotected deauthentication or disassociation frames trigger a protected Security Association (SA) Query instead of dropping the link ([`internal/supplicant/saquery.go`](../internal/supplicant/saquery.go)), rate-limited to 1 per 10 seconds with random 2-byte transaction IDs every 201 TU up to 1000 TU (1 TU is 1024 microseconds). |
| **Silent group-key rotation failure** | `rekeyWatch` learns the access point's periodic Group Temporal Key (GTK) interval and disconnects if 2 consecutive renewals are missed ([`internal/supplicant/rekeywatch.go`](../internal/supplicant/rekeywatch.go)), storing only `sha256(gtk)` in memory. |

`groupMessage1` intentionally omits an encryption-flag check because its MIC authenticates the frame under `h.ptk`: an attacker who can forge that MIC can also encrypt frames.

## Enterprise (802.1X / EAP)

[`internal/eap`](../internal/eap/eap.go) refuses insecure Enterprise configurations instead of falling back silently:

- **Mandatory server identity:** `Config.Validate` refuses any Enterprise profile missing both `server_names` and `server_names_exact`. Without `ca_file` (or with one of the places of the system's CAs, as NetworkManager's `802-1x.system-ca-certs` sends), `verifyServer` in [`internal/eap/cert.go`](../internal/eap/cert.go) checks the certificate against the system's CAs (`x509.SystemCertPool`); public CAs issue certificates for every web server, so `Config.Validate` then requires `server_names_exact`: a suffix such as `uni.example` would accept the certificate of any web server below it. Names must be valid ASCII DNS names.
- **Common Name constraints enforcement:** Because Go's `crypto/x509` does not apply CA DNS name constraints to `Subject.CommonName`, `verifyServer` explicitly verifies that at least one validated certificate chain permits the Common Name when a server certificate has no Subject Alternative Name (SAN) DNS entries.
- **Anonymous outer identity by default:** On `PEAP` and `EAP-TTLS`, omitting `anonymous_identity` automatically sends `anonymous@<realm>` (or `anonymous`) in the cleartext outer EAP identity exchange so the real username stays inside TLS ([`internal/eap/config.go`](../internal/eap/config.go)).
- **Modern TLS and strict framing:** `internal/eap` rejects TLS 1.0 and 1.1. `PEAP` and `EAP-TTLS` use TLS 1.2. Over TLS 1.2, Go's `crypto/tls` exports keys only with Extended Master Secret (RFC 7627), so the server must support it; `EAP-TLS` enables TLS 1.3 and enforces RFC 9190 §2.5's 1-byte `0x00` commitment. TLS session tickets are disabled, reassembly is capped at 64 KiB, unknown mandatory Type-Length-Value (TLV) fields or Attribute-Value Pairs (AVPs) fail the handshake, and stray `EAP-Request/Notification` packets do not start a conversation.
- **PEAP Crypto-Binding and mutual proof:** [`internal/eap/peap.go`](../internal/eap/peap.go) verifies `[MS-PEAP]` Crypto-Binding whenever the server sends it, and refuses a PEAP Result Success TLV unless the server proved knowledge of the password hash via `MS-CHAPv2` `authenticatorResponse`.
- **Safe wrong-clock bootstrap on boards without a real-time clock (RTC):** Raspberry Pi boards boot in 1970 and cannot reach Network Time Protocol (NTP) before Wi-Fi connects. If `time.Now()` precedes `max(BuildFloor, StateFile.KnownTime)` (where `BuildFloor` is the later of `vcs.time` or a compiled-in floor date), `vibe-supplicant` validates the certificate at that floor—allowing a 30-day window for newly issued certificates—and polls the clock every 10 seconds once connected ([`internal/eap/cert.go`](../internal/eap/cert.go), [`internal/supplicant/session.go`](../internal/supplicant/session.go)). Once NTP sets the real clock, `recheckCert` re-verifies the certificate chain and disconnects (invalidating cached Pairwise Master Key Security Associations, PMKSA) if the certificate is invalid.

## Process sandboxing and secret hygiene

In standalone Linux mode, [`laptop/vibe-supplicant@.service`](../laptop/vibe-supplicant@.service) drops all Linux capabilities except `CAP_NET_ADMIN` and `CAP_NET_RAW`, and enables `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `MemoryDenyWriteExecute=yes`, `SystemCallFilter=@system-service`, and `RestrictAddressFamilies=AF_NETLINK AF_PACKET AF_INET AF_UNIX`.

`Config.String()`, `Network.String()`, and `eap.Config.String()` redact passphrases and passwords. `wpasdbus` redacts `Network.Properties` secrets to `"[removed]"`, cleans stale `blobs/` files on startup, and writes `StateFile` and certificate blobs with mode `0600`. `vibesup` logs a warning if a config or private-key file is readable by group or others (`&0o044 != 0`), and `main.go` rejects `-psk=""` on the command line.

## Known limitations

These limitations are also recorded in [`internal/supplicant/supplicant.go`](../internal/supplicant/supplicant.go):

- **SAE-to-WPA2 fallback on transition-mode networks:** Before an access point sends `Transition Disable`, 3 consecutive pre-authorization SAE failures cause `vibe-supplicant` to try WPA2-PSK first for 1 hour unless `require_wpa3` is set. Set `"require_wpa3": true` on networks known to support WPA3 to prevent active jamming downgrades.
- **Forged SAE confirm rejections:** An unauthenticated forged SAE rejection sent after our Confirm frame is reported as a wrong password, triggering credential backoff.
- **NIST P-256 only for SAE:** SAE Groups 20 and 21, Password Identifiers, SAE Public Key (SAE-PK), and SAE PMKSA caching are not implemented.
- **Reduced guarantees on firmware-driven FullMAC (`brcmfmac`) chips:** `AF_PACKET` fallback lacks per-frame encryption flags and cannot distinguish EAPOL frames from the access point from Ethernet frames spoofed with the access point's MAC on the wired LAN ([`internal/supplicant/packet.go`](../internal/supplicant/packet.go)). On `43430b0` firmware `9.88.4.77`, H2E and `SAE-EXT-KEY` are disabled; on `BCM43455` firmware `7.45.234`, chip firmware runs SAE itself for passwords up to 128 bytes. Optional MFP, RSN Overriding, and userspace SA Queries are disabled on FullMAC.
- **Unbounded saved `KnownTime`:** `StateFile.KnownTime` has no upper bound; a clock jump far into the future persisted to disk would raise the wrong-clock floor on later RTC-less boots.
- **TLS 1.2 needs Extended Master Secret:** A RADIUS server without Extended Master Secret (RFC 7627) fails with `PEAP`, `EAP-TTLS`, and `EAP-TLS` over TLS 1.2, because Go's `crypto/tls` exports keys over TLS 1.2 only with it.
- **No certificate revocation checks:** Online Certificate Status Protocol (OCSP), OCSP stapling, and Certificate Revocation Lists (CRLs) are not checked.
- **Unencrypted EAP-TLS private keys:** Client private keys must be unencrypted Privacy-Enhanced Mail (PEM) files on disk (no passphrases, PKCS#12, PKCS#11, or Trusted Platform Module, TPM, keys).
- **Opportunistic PEAP Crypto-Binding:** Verified when the server offers it and skipped when omitted (matching `wpa_supplicant`'s default), with no setting to require it.
- **WPA3-Enterprise Transition Disable bit ignored:** Only bit 0 (WPA3-Personal) is honored ([`internal/supplicant/eapol.go`](../internal/supplicant/eapol.go)); bit 2 (WPA3-Enterprise) is ignored.
- **No explicit key zeroization:** Go heap buffers holding PMK, Pairwise Transient Key (PTK), GTK, Integrity Group Temporal Key (IGTK), and SAE scalars rely on garbage collection rather than explicit `clear()` calls.
- **Unhardened `laptop/nm-swap` transient unit:** `nm-swap on` runs `vibesup-nm` via `systemd-run` without the capability or filesystem sandboxing of `vibe-supplicant@.service`, as it is intended for temporary testing.
