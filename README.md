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

## On a Linux laptop

[laptop/README.md](laptop/README.md) shows how vibesup takes the place
of wpa_supplicant under NetworkManager,
or runs on its own, with systemd-networkd.
