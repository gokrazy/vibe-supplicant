# Architecture

`gokrazy/vibe-supplicant` runs a state machine in `internal/supplicant`, on the caller's goroutine (one more goroutine per socket forwards its events), that talks directly to the Linux kernel over netlink sockets, negotiates encryption keys in pure Go, and signals DHCP clients when the link is authorized. Two thin entry points—the root `vibe-supplicant` binary for gokrazy and `cmd/vibesup` for general Linux—share that core engine.

## Package layout

All protocol code lives under `internal/` so the repository exports no unstable Go library API.

```mermaid
flowchart TD
    GOK["main.go (gokrazy)\nbrcmfmac, fsnotify, /gokrazy/dhcp"]
    CLI["cmd/vibesup (Linux)\nCLI flags, -config, -dbus"]
    WJ["internal/wifijson\nStrict wifi.json parser"]
    DBUS["internal/wpasdbus\nfi.w1.wpa_supplicant1 D-Bus"]
    SUP["internal/supplicant\nState machine, scan, roam, 4-way, RSN, PMKSA, SA Query"]
    SAE["internal/sae\nConstant-time P-256 SAE (H&P + H2E)"]
    EAP["internal/eap\nEAP-TLS, PEAPv0/MS-CHAPv2, TTLS/MS-CHAPv2+PAP"]
    NL["Linux Kernel: nl80211 (genetlink)\nevents (SOCKET_OWNER) + commands"]
    PKT["Linux Kernel: AF_PACKET\nEAPOL fallback + 0x88b5 AP probe"]
    RT["Linux Kernel: rtnetlink + ioctl\nIFF_UP + IF_OPER_DORMANT / IF_OPER_UP"]

    GOK --> WJ
    GOK --> SUP
    WJ --> SUP
    WJ --> EAP
    CLI --> WJ
    CLI --> DBUS
    CLI --> SUP
    CLI --> EAP
    DBUS --> SUP
    DBUS --> EAP
    SUP --> SAE
    SUP --> EAP
    SUP --> NL
    SUP --> PKT
    SUP --> RT
```

*Both binaries share `internal/supplicant`, which delegates WPA3 math to `internal/sae`, Enterprise authentication to `internal/eap`, and kernel I/O to `nl80211`, `AF_PACKET`, and `rtnetlink`.*

| Package | Role |
|---|---|
| `.` (`main.go`) | Loads `brcmfmac` modules, sets the regulatory region, watches `/perm/wifi.json`, and runs `/gokrazy/dhcp` |
| `cmd/vibesup` | Parses `-dbus`, `-config`, or CLI flags and delegates IP configuration to NetworkManager or `systemd-networkd` |
| `internal/wifijson` | Parses single-network and multi-network `wifi.json` files with strict field validation |
| `internal/wpasdbus` | Serves the `fi.w1.wpa_supplicant1` D-Bus interface for NetworkManager |
| `internal/supplicant` | Runs scanning, access point selection, roaming, 4-way/group handshakes, Robust Security Network (RSN) validation, Security Association (SA) Queries, and kernel I/O |
| `internal/sae` | Implements constant-time NIST P-256 Simultaneous Authentication of Equals (SAE) for WPA3-Personal |
| `internal/eap` | Implements Extensible Authentication Protocol (EAP) methods and strict X.509 certificate verification |

## Linux kernel interfaces

`internal/supplicant` uses three kernel interfaces directly without shelling out to external tools.

### Two-socket `nl80211` transport

`nl80211` is the Linux Generic Netlink API for configuring Wi-Fi hardware. Every connection attempt in [`internal/supplicant/nl80211.go`](../internal/supplicant/nl80211.go) opens two dedicated `nl80211` sockets so asynchronous radio events never collide with synchronous request/reply calls:

- **Event socket (`nl.events`):** Subscribes to the kernel's `mlme` multicast group, registers for management frames, and sends connection-owning commands (`CONNECT`, `ASSOCIATE`, `DEAUTHENTICATE`, `DISCONNECT`) with `NL80211_ATTR_SOCKET_OWNER`. Because `nl.events` owns the connection, the kernel tears down the Wi-Fi link automatically if the supplicant exits or crashes.
- **Command socket (`nl.commands`):** Serializes synchronous requests (`GET_WIPHY`, `TRIGGER_SCAN`, `ABORT_SCAN`, `GET_SCAN`, `AUTHENTICATE`, `FRAME`, `EXTERNAL_AUTH`, `NEW_KEY`, `SET_STATION`, `GET_STATION`, `CONTROL_PORT_FRAME`, `SET_CQM`). When the kernel marks a dump (`GET_WIPHY`, `GET_SCAN`) as interrupted (`NLM_F_DUMP_INTR`), the dump is retried, up to 3 tries in all.

### `AF_PACKET` fallback and access point probing

Some FullMAC drivers, notably Broadcom's `brcmfmac`, do not support sending EAPOL (Extensible Authentication Protocol over LAN) handshake frames through `nl80211`. When a driver lacks `NL80211_EXT_FEATURE_CONTROL_PORT_OVER_NL80211`, [`internal/supplicant/packet.go`](../internal/supplicant/packet.go) opens a raw `AF_PACKET` socket for EtherType `0x888e`, filters frames addressed to the interface's MAC address, and forwards them into the same event channel.

On FullMAC and packet-socket drivers, `apProbe` sends a raw Ethernet frame with Local Experimental EtherType `0x88b5` every 30 seconds while connected. If an access point silently forgot the station, it replies with an 802.11 deauthentication frame (reason 7), triggering an immediate reconnect instead of a silent hang.

### Operational state (`IF_OPER_DORMANT` to `IF_OPER_UP`)

When a Wi-Fi card associates with an access point, the radio link comes up before the 4-way handshake installs encryption keys. [`internal/supplicant/operstate.go`](../internal/supplicant/operstate.go) prevents `systemd-networkd` from starting DHCP during that gap using RFC 2863 operational states over `NETLINK_ROUTE` (`RTM_SETLINK`):

- **Before connecting:** Sets `IFLA_LINKMODE` to `DORMANT` and `IFLA_OPERSTATE` to `DORMANT`.
- **After authorization:** Sets `IFLA_OPERSTATE` to `UP`, signaling `systemd-networkd` to start DHCP.
- **Before `supplicant.Run` exits:** Restores `IFLA_LINKMODE` to `DEFAULT` and `IFLA_OPERSTATE` to `UP`.

## SoftMAC vs. FullMAC drivers (`labor`)

Linux Wi-Fi drivers fall into two families: **SoftMAC** (`mac80211` drivers such as `iwlwifi`, `ath9k`–`ath12k`, `mt76` and `rtw88`; tested with `mac80211_hwsim`, `iwlwifi`, `mt7925e` and `rtw88_8812au`), where host software drives authentication, association, roaming, and management frames; and **FullMAC** (such as `brcmfmac` on Raspberry Pi), where chip firmware owns parts of that state machine.

All driver-specific adaptations live in `labor` in [`internal/supplicant/driver.go`](../internal/supplicant/driver.go). `newLabor` decides from the driver's capability flags (SAE offload, external authentication, control port over `nl80211`), not from the chip: the chips in the table are where the behavior was observed.

| Behavior | SoftMAC (`AUTHENTICATE` + `ASSOCIATE`) | FullMAC (`brcmfmac` on Raspberry Pi) |
|---|---|---|
| Join command | `CONNECT` for open, Pre-Shared Key (`PSK`), and EAP; `AUTHENTICATE` then `ASSOCIATE` for SAE | Single-shot `CONNECT` for all networks |
| WPA3 SAE path | Userspace SAE with Hash-to-Element (H2E) and `SAE-EXT-KEY` | Firmware offload (e.g. `BCM43455` fw `7.45.234`; not used if the password exceeds 128 bytes) or external-auth Hunting-and-Pecking (e.g. `43430b0` fw `9.88.4.77`, which drops H2E status 126) |
| EAPOL frames | `NL80211_CMD_CONTROL_PORT_FRAME` with per-frame encryption flags | `AF_PACKET` (`0x888e`) when control-port-over-nl80211 is absent |
| Optional Management Frame Protection (MFP) | Enabled whenever the access point and driver support it | Enabled only when required by the access point, `RequireMFP`, or SAE |
| Wi-Fi 7 Multi-Link Operation (MLO) | With SAE, if the driver advertises `NL80211_ATTR_MLO_SUPPORT`: one connection over all links of the access point | Not used |
| Wi-Fi 7 RSN Override and SA Query | Enabled (RSN Overriding, SNonce cookies, userspace SA Queries) | Disabled |
| Beacon protection | Installs the AP's Beacon Integrity Group Temporal Key (BIGTK) with Management Frame Protection, if the driver advertises `NL80211_EXT_FEATURE_BEACON_PROTECTION` or `_CLIENT` (`iwlwifi`, `ath12k`, `mac80211_hwsim`; not `mt7925e` or `rtw88`); the kernel then drops beacons without a valid signature and reports them (`NL80211_CMD_UNPROT_BEACON`, at most every 10 seconds), which the log shows; `-no-beacon-protection` (`Config.NoBeaconProtection`) turns it off, for access points whose beacon protection is broken | Same feature check (`brcmfmac` advertises neither) |
| Roaming and Pairwise Master Key Security Association (PMKSA) caching | Userspace Connection Quality Monitor (CQM) roaming (`-70 dBm`, on 5 and 6 GHz `-76 dBm`), BSS Transition Management requests answered (and advertised in the association request), and 12-hour EAP PMKSA / Opportunistic Key Caching (OKC) | Firmware roaming (`NL80211_CMD_ROAM` triggers a clean reconnect); PMKSA caching disabled |
| Connection liveness | Kernel `mlme` disconnect events; with MLO, also an SA Query every 30 seconds | Adds 10-second `GET_STATION` poll and 30-second `0x88b5` access point probe |
| Pairwise key renewal | Rekeys in place if the driver advertises `CAN_REPLACE_PTK0`; otherwise reconnects cleanly. Aborts a running scan before message 4/4, which would otherwise wait in the kernel's queue and go out encrypted with the new key | Same `CAN_REPLACE_PTK0` check |

## Connection and roaming state machine

`supplicant.Run` executes on the caller's goroutine and starts a fresh `session` ([`internal/supplicant/session.go`](../internal/supplicant/session.go)) for each attempt. Each attempt creates fresh sockets, an unbuffered `events` channel, and last-in, first-out deferred cleanups so no goroutine outlives an attempt.

```mermaid
stateDiagram-v2
    [*] --> Disconnected
    Disconnected --> RFKillWait: "linkUp ERFKILL"
    RFKillWait --> Disconnected: "poll 2s"
    Disconnected --> Scanning: "no roamTarget"
    Disconnected --> Authenticating: "roamTarget (SAE)"
    Disconnected --> Associating: "roamTarget (non-SAE)"
    Scanning --> Disconnected: "no AP (5s..30s)"
    Scanning --> Authenticating: "SAE (SoftMAC / ext-auth)"
    Scanning --> Associating: "PSK / EAP / Open / offload"
    Authenticating --> Associating: "SAE Commit + Confirm ok"
    Authenticating --> Disconnected: "SAE error / deadline"
    Associating --> Associated: "CONNECT status 0"
    Associating --> Disconnected: "deadline / wrong BSSID"
    Associated --> Completed: "Open or SAE offload"
    Associated --> FourWay: "PSK / SAE / EAP ok"
    Associated --> Disconnected: "EAP error / 70s deadline"
    FourWay --> Completed: "keys installed, operstate UP"
    FourWay --> Disconnected: "MIC / RSN / creds / deadline"
    Completed --> Completed: "rekey, EAP reauth, SA Query, CQM"
    Completed --> Disconnected: "deauth / roam / rekey miss / recheck"
```

*Each attempt runs through linear phases under one shared handshake deadline (15 seconds for Personal, 70 seconds for Enterprise) and returns to `Disconnected` on any fatal error or roam decision.*

Key behavioral rules:

- **Takeover of stale links:** If another program left the interface associated, `nl.takeOver` sends `DISCONNECT`, polls `GET_INTERFACE` every 50 ms up to 2 seconds, and sleeps 1 second (`takeoverSettle`) before starting a fresh attempt.
- **Fresh scan results:** Unless a session that lasted just ended, `conn.findAP` first chooses among the kernel's scan results of the last 15 seconds (the longest a scan may take), whoever scanned: when NetworkManager selects a network, it has just scanned and found it. It scans only if those results have no access point of the first configured network, only a recently failed one, or not all links that the access point's Reduced Neighbor Report lists for its MLD: NetworkManager can ask to connect while its scan is still running. An entry on 5 GHz whose DSSS Parameter Set names a 2.4 GHz channel is skipped (`parseBSS`): `rtw88` files frames of 2.4 GHz access points there when it scans while connected on 2.4 GHz.
- **Multi-Link Operation (MLO):** A Wi-Fi 7 access point can be a multi-link device (MLD): one access point per link, each with its own BSSID, channel and group keys, and one MLD address for all of them. `chooseAP` first chooses the best access point as always, then adds those other links of its MLD on which it would negotiate the same security (`linksWith` in [`internal/supplicant/mlo.go`](../internal/supplicant/mlo.go)). SAE, the pairwise key and the session use the MLD address; message 3/4 must repeat the BSSID and RSN elements of every accepted link's beacon and carry a group key for each. The other links are not access points to roam to, and the connection is as good as its strongest link. The exception: a connection on 2.4 GHz only is renewed over all links once a background scan finds one of them on 5 or 6 GHz with a good signal. If joining the MLD fails, the next attempt joins its best access point alone, without MLO, for the 2 minutes of failure avoidance. WPA2 and EAP connections use the kernel's one-step `CONNECT`, and so no MLO. The links are fixed when associating: links that the access point adds later are not used. Every 30 seconds, the supplicant asks the access point with an SA Query whether it still knows it, and reconnects after 5 seconds without an answer: `hostapd` 2.12 forgets a station on one link only, and then does not answer its frames with a deauthentication.
- **Fast rescans:** After a session lasts at least 30 seconds, `conn.findAP` scans only the previous channel first (with MLO: the channels of all links). If that scan fails, finds a different network, finds only a recently failed access point, or finds a weaker authentication method than before, it falls back to a full-channel scan.
- **Known channels:** The state file remembers the networks connected to, the last one first, each with the channels on which the scan that found it saw its access points, up to 8 channels in all. Under NetworkManager, the first `Scan` after an interface is added (at boot and after every suspend) scans only those channels, which takes about a tenth of a second instead of seconds; if that finds none of those networks, it scans all channels.
- **Random scan addresses:** When the driver advertises `NL80211_FEATURE_SCAN_RANDOM_MAC_ADDR`, scans set `NL80211_SCAN_FLAG_RANDOM_ADDR` without an address or mask, so the kernel or driver picks a locally administered unicast address, new for every scan (`get_random_mask_addr`). The kernel refuses the flag while the interface is connected (`EOPNOTSUPP`, `nl80211_check_scan_flags`): roaming scans never ask for it, and `Scanner.Scan`, which cannot know whether a `Run` is connected, scans again from the interface's own address. NetworkManager does not ask the supplicant for randomization; with `wifi.scan-rand-mac-address=no` it no longer changes the interface's address for its scans, which saves two link down/up cycles on every resume.
- **6 GHz scans:** Access points on 2.4 and 5 GHz name the ones next to them on 6 GHz (Reduced Neighbor Report). A scan that covers 2.4 or 5 GHz therefore sets `NL80211_SCAN_FLAG_COLOCATED_6GHZ`: the kernel scans 6 GHz last and has the driver probe for the reported access points, besides the preferred scanning channels. Without the flag, `iwlwifi` misses most access points on 6 GHz. A scan of 6 GHz channels alone hears no such report and leaves the flag out.
- **Scan coordination and cancellation:** When `TRIGGER_SCAN` returns `EBUSY`, `scanWait` piggybacks on the other program's in-flight scan. When a scan context is canceled, `nl.scan` aborts the kernel scan only if `vibe-supplicant` started it, and `Scanner.Scan` drains stale buffered events before the next scan.
- **Access point ranking:** `candidate.better` ranks matching access points in order: SAE over non-SAE, not in the 2-minute failure avoidance map, 5 or 6 GHz with a signal that roaming would not leave (`-72 dBm` or better: the roaming threshold for 5 and 6 GHz plus its hysteresis) over 2.4 GHz, strongest signal in `mBm` (hundredths of a `dBm`), and strongest Authentication and Key Management (AKM) preference. Of the kernel's entries for one BSSID on several channels (an access point that moved), only the one seen last counts. After 3 pre-authorization SAE failures on a transition-mode network, it temporarily prefers WPA2-PSK for 1 hour unless `RequireSAE` or persisted `saeOnly` is set.
- **Break-before-make roaming:** On SoftMAC drivers, `SET_CQM` monitors signal strength with a threshold of `-70 dBm` on 2.4 GHz and `-76 dBm` on 5 and 6 GHz, and `4 dB` hysteresis ([`internal/supplicant/roam.go`](../internal/supplicant/roam.go)). `-roam-threshold` sets the 2.4 GHz threshold, and the other one stays 6 dB below it. While the signal stays weak, background scans back off from 30 seconds to 5 minutes, whether or not they find another access point, as long as the supplicant stays; a signal that falls by another `4 dB` starts one at once. If another access point of the same network is stronger than the current one by a margin that shrinks as the current signal weakens (`5 dB` at `-70 dBm` or better, down to `1 dB` below `-85 dBm`) and does not downgrade SAE to PSK, the supplicant disconnects and reconnects immediately without rescanning.
- **Moving up from 2.4 GHz:** The scan before a connection may have covered only the known channels, and so have missed an access point on 5 or 6 GHz. On 2.4 GHz, the supplicant therefore also scans all channels in the background while the signal is good: 30 seconds after connecting, then backing off to every 5 minutes. It moves to an access point that ranks higher for being on 5 or 6 GHz with a good signal (`-72 dBm` or better), without the minimum gain in signal: the band is the gain. After a roam to 2.4 GHz, the interval keeps growing where it left off (`conn.upInterval`), also across connections on 5 or 6 GHz in between, so that a signal at the edge does not move the client back and forth every 30 seconds; a connection that does not come from a roam starts over at 30 seconds. On 5 and 6 GHz, nothing is scanned while the signal is good.
- **BSS Transition Management (802.11v):** Access points that steer clients to another band or away from load send BTM requests, and some disconnect a client that does not follow (one sent a request every 30 seconds and disconnected after the third). The association request advertises BSS Transition in an Extended Capabilities element that also carries the driver's bits (`NL80211_ATTR_EXT_CAPA`): cfg80211 sends a supplied element instead of the driver's, not merged. A request from the current access point starts a scan of all channels ([`internal/supplicant/btm.go`](../internal/supplicant/btm.go), `roaming.steered`); of the candidates with the highest preference that the network's checks allow (fresh, no SAE-to-PSK downgrade, not in the failure avoidance map), the best by `candidate.better` gets an accepting BTM response, and the supplicant roams there. With none, it declines (status 7) and stays. There is no signal floor: the access point measures the client too. While connected to the access point it was steered to, roaming does not go back to the one that asked it to leave, which would ask again. Without MFP, anyone can forge a request; that moves the client only between access points of its network, as a forged deauthentication can.
- **Backoff and crash-loop protection:** When an access point fails before the connection is authorized (e.g. one that steers clients to another band refuses the association with status 37) and the scan found other access points of the network that did not fail recently, the next attempt starts right away, with one of those. Otherwise, credential errors back off from 5 seconds to 5 minutes; scan and access-point errors back off from 5 seconds to 30 seconds. A session lasting 30 seconds resets all backoffs. Ten consecutive non-`ENOBUFS` local errors return from `Run` so the supervisor restarts the binary; `ENOBUFS` is excluded so radio-frame floods cannot force the daemon to exit.

## Handshake flows

### WPA3-Personal (SAE and 4-way handshake)

On SoftMAC drivers, `internal/sae` runs the P-256 Commit and Confirm exchange before association, and `internal/supplicant` then runs the 4-way handshake to derive and install traffic keys. On FullMAC external-auth drivers (`43430b0`), `joinWithSAEForFirmware` restarts the SAE exchange once if the access point's Confirm frame is lost.

```mermaid
sequenceDiagram
    participant STA as vibe-supplicant
    participant K as Kernel (nl80211)
    participant AP as Access Point

    STA->>K: AUTHENTICATE (SAE Commit, H2E or H&P)
    K->>AP: 802.11 Auth (SAE Commit)
    AP-->>K: 802.11 Auth (SAE Commit)
    K-->>STA: AUTHENTICATE (AP Commit)
    Note over STA: Check scalar/point, derive K, KCK, PMK
    STA->>K: AUTHENTICATE (SAE Confirm)
    K->>AP: 802.11 Auth (SAE Confirm)
    K-->>STA: AUTHENTICATE (AP Confirm)
    Note over STA: Verify AP Confirm MAC (constant-time)
    STA->>K: ASSOCIATE (RSNE + RSN Selection)
    K->>AP: 802.11 Assoc Request
    AP-->>K: 802.11 Assoc Response (status 0)
    K-->>STA: NL80211_CMD_CONNECT (status 0)
    AP-->>STA: EAPOL-Key M1/4 (ANonce)
    Note over STA: Derive PTK (KDF-SHA256) + SNonce cookie
    STA->>AP: EAPOL-Key M2/4 (SNonce, RSNE, MIC)
    AP-->>STA: EAPOL-Key M3/4 (RSNE/Override, GTK, IGTK, BIGTK, TD)
    Note over STA: Verify MIC, raw RSNE/Override, non-zero keys
    STA->>AP: EAPOL-Key M4/4 (MIC)
    STA->>K: NEW_KEY (PTK, GTK, IGTK, BIGTK) + SET_STATION (AUTH)
    STA->>K: rtnetlink RTM_SETLINK (IF_OPER_UP)
```

*SAE proves the shared passphrase before association and produces the Pairwise Master Key (PMK), which the 4-way handshake turns into kernel traffic keys.*

### WPA2/WPA3-Enterprise (802.1X and OKC)

On Enterprise networks, `internal/eap` runs a TLS tunnel inside EAPOL frames to verify the Remote Authentication Dial-In User Service (RADIUS) server certificate and authenticate the user, then exports the first 32 bytes of the Master Session Key (`MSK`) as the PMK. On SoftMAC drivers, `internal/supplicant/pmksa.go` caches that PMK in memory for 12 hours and offers an OKC Pairwise Master Key Identifier (`PMKID`) on reconnects and roams to skip the full EAP exchange.

```mermaid
sequenceDiagram
    participant STA as vibe-supplicant
    participant AP as AP / RADIUS

    Note over STA: SoftMAC + valid 12h PMK: embed OKC PMKID in RSNE
    STA->>AP: 802.11 Associate
    alt AP accepts PMKID (fast roam / reconnect)
        AP-->>STA: EAPOL-Key M1/4 (matching PMKID KDE)
        Note over STA: Skip EAP; run 4-way with cached PMK
    else Full EAP Authentication (70s shared deadline)
        opt AP silent for 2s (up to 3x)
            STA->>AP: EAPOL-Start
        end
        AP-->>STA: EAP-Request / Identity
        STA->>AP: EAP-Response / Identity (anonymous@realm)
        AP-->>STA: EAP-Request / TLS or PEAP or TTLS Start
        Note over STA,AP: Fragmented TLS 1.2/1.3 (1300B frags, 64KiB cap)
        Note over STA: Verify CA (own or system's), server_names, CN Name Constraints
        opt PEAPv0 or EAP-TTLS
            Note over STA,AP: Inner MS-CHAPv2 (or PAP) + PEAP Crypto-Binding
        end
        AP-->>STA: EAP-Success (or inferred from M1/4)
        Note over STA: PMK = MSK[:32]; cache PMKSA; start 4-way
    end
```

*Cached PMKs let SoftMAC clients skip the full TLS/RADIUS handshake when reconnecting or roaming between access points on the same Enterprise network.*

## NetworkManager D-Bus frontend

[`internal/wpasdbus`](../internal/wpasdbus/wpasdbus.go) implements the subset of `fi.w1.wpa_supplicant1` that NetworkManager uses, allowing `vibesup -dbus` to take over from `wpa_supplicant` without changing NetworkManager configuration:

- **Zero-gap live swap:** `vibesup -dbus` requests `fi.w1.wpa_supplicant1` with `Queue: true`, waiting behind `wpa_supplicant`. When `laptop/nm-swap on` stops `wpa_supplicant.service`, D-Bus hands the bus name directly to `vibesup` without triggering D-Bus activation.
- **Negotiated `CurrentAuthMode` and live Basic Service Set (BSS) `Age`:** `wpasdbus` updates `CurrentAuthMode` on every `supplicant.Status` transition to match `wpa_supplicant`'s strings (`NONE`, `WPA2-PSK+WPA-PSK` or `WPA2-PSK` depending on `proto`, `WPA2-PSK-SHA256`, `SAE`, `SAE-EXT-KEY`, `EAP-<METHOD>`, or `WPA2-EAP-SHA256`). `BSS.Age` is computed live on `Get`/`GetAll` and signals `PropertiesChanged` only when a scan sees the access point again.
- **Hidden access point deduplication and certificate blobs:** `wpasdbus` deduplicates dual hidden and non-hidden kernel scan entries for the same Basic Service Set Identifier (BSSID), removes stale `<StateDir>/blobs/` files on startup, writes `blob://` certificates on demand with mode `0600`, and redacts secrets in `Network.Properties` to `"[removed]"`.

## Testing architecture

Testing runs in three layers:

- **Unit tests (`make test`):** Pure-Go tests using fake drivers, an in-memory RADIUS/EAP server, an in-process `net.Pipe()` D-Bus peer, and `testing/synctest` fake clocks so timer, rekey, and timeout tests finish in seconds. Custom `AES-CMAC-128` and `AES Key Unwrap` implementations are verified against C2SP/Wycheproof vectors.
- **Fuzz targets:** Go fuzz targets cover SAE (`internal/sae`), EAP framing and inner methods (`internal/eap`), EAPOL/RSN/key-data parsing, and full `synctest` session event handling (`internal/supplicant`).
- **Virtual radio parity suite (`_hwsim/`):** Runs real Linux `mac80211_hwsim` virtual radios in isolated network namespaces against `hostapd`, `wpa_supplicant`, and `NetworkManager`:

| Script | Scope | Key assertions |
|---|---|---|
| [`_hwsim/matrix.sh`](../_hwsim/matrix.sh) | Radio scenario matrix (WPA2, WPA3, KRACK, SA Query, Wi-Fi 7 RSN Override, beacon protection and MLO, roaming, moving up to 5 GHz, BTM steering, EAP, optional FreeRADIUS) comparing `vibesup`, `firmware-like`, and `wpa_supplicant` | 100% unicast `ping` and broadcast `arping`, exact connection counts, `operstate`, and kernel debugfs keys matching `hostapd` |
| [`_hwsim/nm.sh`](../_hwsim/nm.sh) | NetworkManager end-to-end modes (`offer`, `list`, `wpa2`, `wpa2-wrong`, `sae`, `open`, `peap`, `pmf`, `pmf-unprotected`, `swap`) | `nmcli` connect and DHCP, `CurrentAuthMode`, `PskMismatch`, spoofed-deauth SA Queries, and live D-Bus swap |
| [`_hwsim/parity.sh`](../_hwsim/parity.sh) | Regression gate running all `matrix.sh` scenarios and all `nm.sh` modes against `vibesup` | Fails on any scenario mismatch or dropped packet |
