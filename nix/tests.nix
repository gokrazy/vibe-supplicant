# NixOS VM tests: mac80211_hwsim gives the VM two radios. The access point
# (hostapd, and dnsmasq for DHCP) gets wlan0, moved into a network namespace
# of its own as in _hwsim/run.sh, so that its traffic with wlan1 goes over
# the simulated air rather than through the machine's own network stack.
# vibesup runs on wlan1 as on any machine: a DHCP lease on wlan1 means the
# data path works, encrypted with the keys vibesup installed.
{ pkgs, module }:

let
  lib = pkgs.lib;
  passphrase = "correct horse battery staple";

  # An access point for one network; security is the hostapd.conf part.
  accessPoint =
    { ssid, security }:
    let
      hostapdConf = pkgs.writeText "hostapd.conf" ''
        interface=wlan0
        driver=nl80211
        ssid=${ssid}
        hw_mode=g
        channel=6
        country_code=CH
        wpa=2
        rsn_pairwise=CCMP
        ${security}
      '';
      inNetns = {
        after = [ "ap-netns.service" ];
        requires = [ "ap-netns.service" ];
        wantedBy = [ "multi-user.target" ];
      };
    in
    {
      boot.kernelModules = [ "mac80211_hwsim" ];

      systemd.services.ap-netns = {
        description = "network namespace with wlan0 for the access point";
        after = [ "sys-subsystem-net-devices-wlan0.device" ];
        requires = [ "sys-subsystem-net-devices-wlan0.device" ];
        wantedBy = [ "multi-user.target" ];
        path = [
          pkgs.iproute2
          pkgs.iw
        ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
        };
        script = ''
          ip netns add ap
          iw phy "$(cat /sys/class/net/wlan0/phy80211/name)" set netns name ap
          ip -n ap link set lo up
          ip -n ap addr add 192.168.10.1/24 dev wlan0
        '';
      };

      systemd.services.ap-hostapd = inNetns // {
        serviceConfig = {
          NetworkNamespacePath = "/run/netns/ap";
          ExecStart = "${pkgs.hostapd}/bin/hostapd ${hostapdConf}";
        };
      };

      systemd.services.ap-dhcp = inNetns // {
        after = [ "ap-hostapd.service" ];
        serviceConfig = {
          NetworkNamespacePath = "/run/netns/ap";
          ExecStart = lib.escapeShellArgs [
            "${pkgs.dnsmasq}/bin/dnsmasq"
            "--keep-in-foreground"
            "--conf-file=/dev/null"
            "--user=root"
            "--port=0"
            "--interface=wlan0"
            "--bind-dynamic"
            "--dhcp-range=192.168.10.100,192.168.10.199,1h"
            "--dhcp-authoritative"
            "--dhcp-leasefile=/run/ap-dhcp.leases"
          ];
        };
      };
    };
in
{
  # vibesup behind NetworkManager, joining a WPA3 (SAE) network
  # with a profile as nm-applet would write it.
  vibesup-networkmanager = pkgs.testers.runNixOSTest {
    name = "vibesup-networkmanager";
    nodes.machine = {
      imports = [
        module
        (accessPoint {
          ssid = "vibe-test-sae";
          security = ''
            wpa_key_mgmt=SAE
            ieee80211w=2
            sae_password=${passphrase}
          '';
        })
      ];
      services.vibesup.enable = true;
      networking.networkmanager = {
        enable = true;
        unmanaged = [ "interface-name:eth*" ];
        ensureProfiles.profiles.vibe-test-sae = {
          connection = {
            id = "vibe-test-sae";
            type = "wifi";
            interface-name = "wlan1";
          };
          wifi = {
            ssid = "vibe-test-sae";
            mode = "infrastructure";
          };
          wifi-security = {
            key-mgmt = "sae";
            psk = passphrase;
          };
          ipv4.method = "auto";
          ipv6.method = "disabled";
        };
      };
    };
    testScript = ''
      machine.wait_for_unit("ap-hostapd.service")
      machine.wait_for_unit("NetworkManager.service")

      with subtest("vibesup owns wpa_supplicant's D-Bus name"):
          machine.fail("systemctl cat wpa_supplicant.service")
          machine.wait_for_unit("vibesup-nm.service")
          machine.succeed("busctl status fi.w1.wpa_supplicant1 | grep -q 'Unit=vibesup-nm.service'")

      with subtest("NetworkManager connects through vibesup and gets a lease"):
          machine.wait_until_succeeds(
              "nmcli -g GENERAL.STATE device show wlan1 | grep -q '^100'", timeout=60
          )
          machine.succeed("ip -4 addr show wlan1 | grep -q 'inet 192.168.10.'")
          addr = machine.succeed("ip -4 -o addr show wlan1 | awk '{print $4}' | cut -d/ -f1").strip()
          machine.succeed(f"ip netns exec ap ping -c 3 -W 2 {addr}")

      with subtest("vibesup logs the revision it was built from"):
          machine.succeed("journalctl -u vibesup-nm --no-pager | grep -qE 'vibesup version [0-9a-f]{12}'")

      print(machine.succeed("journalctl -u vibesup-nm --no-pager"))
    '';
  };

  # vibesup standalone on wlan1, with systemd-networkd for the address,
  # joining a WPA2 network from a wifi.json outside the Nix store.
  vibesup-networkd = pkgs.testers.runNixOSTest {
    name = "vibesup-networkd";
    nodes.machine = {
      imports = [
        module
        (accessPoint {
          ssid = "vibe-test-wpa2";
          security = ''
            wpa_key_mgmt=WPA-PSK
            wpa_passphrase=${passphrase}
          '';
        })
      ];
      networking.useNetworkd = true;
      services.vibesup = {
        enable = true;
        interfaces.wlan1.configFile = "/var/lib/secrets/wlan1.json";
      };

      # As a secrets manager would: mode 600, outside the Nix store.
      systemd.services.wifi-secrets = {
        wantedBy = [ "multi-user.target" ];
        before = [ "vibesup-wlan1.service" ];
        requiredBy = [ "vibesup-wlan1.service" ];
        serviceConfig.Type = "oneshot";
        script = ''
          install -D -m 600 ${
            pkgs.writeText "wlan1.json" (
              builtins.toJSON {
                ssid = "vibe-test-wpa2";
                psk = passphrase;
              }
            )
          } /var/lib/secrets/wlan1.json
        '';
      };
    };
    testScript = ''
      machine.wait_for_unit("ap-hostapd.service")

      with subtest("vibesup runs on wlan1, wpa_supplicant does not"):
          machine.fail("systemctl cat wpa_supplicant.service")
          machine.wait_for_unit("vibesup-wlan1.service")

      with subtest("vibesup connects and networkd gets a lease"):
          machine.wait_until_succeeds(
              "ip -4 addr show wlan1 | grep -q 'inet 192.168.10.'", timeout=60
          )
          addr = machine.succeed("ip -4 -o addr show wlan1 | awk '{print $4}' | cut -d/ -f1").strip()
          machine.succeed(f"ip netns exec ap ping -c 3 -W 2 {addr}")

      with subtest("vibesup logs the revision it was built from"):
          machine.succeed("journalctl -u vibesup-wlan1 --no-pager | grep -qE 'vibesup version [0-9a-f]{12}'")

      print(machine.succeed("journalctl -u vibesup-wlan1 --no-pager"))
    '';
  };
}
