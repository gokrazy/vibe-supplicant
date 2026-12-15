# gokrazy/vibe-supplicant

vibe-supplicant is a WPA supplicant written in Go,
for [gokrazy](https://gokrazy.org/).

gokrazy/wifi has no supplicant of its own:
it asks the WiFi chip's firmware to do the 4-way handshake.
Since kernel 6.18.65, the Raspberry Pi kernel no longer lets the firmware
of the Pi Zero 2 W's chip do that,
so gokrazy/wifi can no longer join a WPA2-PSK network there.
A supplicant on the host does not depend on the firmware for that,
and also opens the door to WPA3
and to drivers that leave the handshake to the host entirely.

## On gokrazy

The program at the root of this repository takes the place
of [gokrazy/wifi](https://github.com/gokrazy/wifi)
and reads the same configuration file,
/perm/wifi.json, or /etc/wifi.json if that does not exist:

```json
{"ssid": "My Network", "psk": "secret passphrase", "region": "CH"}
```

Package [internal/wifijson](internal/wifijson/wifijson.go) describes
the rest: several networks, WPA3 only, WPA2/WPA3-Enterprise.

Add it to an instance with `gok add github.com/gokrazy/vibe-supplicant`,
and keep gokrazy/wifi in the instance without starting it:
it carries the firmware of the Raspberry Pi's WiFi chips
and the regulatory database.
To put the file into the image as /etc/wifi.json,
the instance's config.json has, for example:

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

The program loads the Raspberry Pi's WiFi driver (brcmfmac),
joins with the interface wlan0,
and runs gokrazy's DHCP client while it is connected.
With the flag `-watch-config`, it follows changes of the file.

## On a Linux laptop

[laptop/README.md](laptop/README.md) shows how vibesup takes the place
of wpa_supplicant under NetworkManager,
or runs on its own, with systemd-networkd.
