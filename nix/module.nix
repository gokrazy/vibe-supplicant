# services.vibesup: vibesup in wpa_supplicant's place, in two modes
# (see laptop/README.md):
#
# - networkmanager: vibesup serves wpa_supplicant's D-Bus API
#   (fi.w1.wpa_supplicant1), so NetworkManager, its applet and its profiles
#   stay as they are. NetworkManager keeps wifi.backend = "wpa_supplicant".
# - interfaces.<name>: one vibesup per interface, with the networks in a
#   wifi.json file, and systemd-networkd for the addresses.
#
# Both modes turn off networking.wireless (wpa_supplicant).
{
  config,
  lib,
  pkgs,
  utils,
  ...
}:

let
  cfg = config.services.vibesup;
  nmCfg = config.networking.networkmanager;
  busName = "fi.w1.wpa_supplicant1";

  # Keep in sync with laptop/vibe-supplicant@.service.
  hardening = {
    # nl80211, the operational state and the packet socket
    # (for EAPOL with drivers without control port frames) need these.
    # Nothing else does.
    CapabilityBoundingSet = [
      "CAP_NET_ADMIN"
      "CAP_NET_RAW"
    ];
    # AF_INET: the socket for the ioctl that brings the interface up.
    # AF_UNIX: D-Bus.
    RestrictAddressFamilies = [
      "AF_NETLINK"
      "AF_PACKET"
      "AF_INET"
      "AF_UNIX"
    ];
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    PrivateTmp = true;
    PrivateDevices = true;
    ProtectKernelTunables = true;
    ProtectKernelModules = true;
    ProtectKernelLogs = true;
    ProtectControlGroups = true;
    ProtectClock = true;
    ProtectHostname = true;
    RestrictNamespaces = true;
    RestrictRealtime = true;
    LockPersonality = true;
    MemoryDenyWriteExecute = true;
    SystemCallArchitectures = "native";
    SystemCallFilter = "@system-service";

    # vibesup exits when attempts keep failing on its side
    # (the driver, the kernel): a fresh start is its recovery.
    Restart = "always";
    RestartSec = "2s";
    StateDirectory = "vibe-supplicant";
  };

  # The D-Bus policy (root may own the name, as for wpa_supplicant) and the
  # activation file: when NetworkManager asks for the name, D-Bus has systemd
  # start vibesup-nm.service.
  dbusFiles = pkgs.runCommand "vibesup-dbus" { } ''
    mkdir -p $out/share/dbus-1/system.d $out/share/dbus-1/system-services
    cat > $out/share/dbus-1/system.d/vibesup.conf <<'EOF'
    <!DOCTYPE busconfig PUBLIC
     "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
     "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
    <busconfig>
      <policy user="root">
        <allow own="${busName}"/>
        <allow send_destination="${busName}"/>
        <allow send_interface="${busName}"/>
        <allow receive_sender="${busName}" receive_type="signal"/>
      </policy>
      <policy context="default">
        <deny own="${busName}"/>
        <deny send_destination="${busName}"/>
        <deny receive_sender="${busName}" receive_type="signal"/>
      </policy>
    </busconfig>
    EOF
    cat > $out/share/dbus-1/system-services/${busName}.service <<'EOF'
    [D-BUS Service]
    Name=${busName}
    Exec=${pkgs.coreutils}/bin/false
    User=root
    SystemdService=vibesup-nm.service
    EOF
  '';

  interfaceOpts = {
    options = {
      configFile = lib.mkOption {
        type = lib.types.str;
        example = "/run/secrets/wlan0.json";
        description = ''
          The wifi.json file with the networks to join on this interface
          (see the README). It holds passwords: give a path outside the
          Nix store (e.g. a sops-nix or agenix secret), readable only by
          root. Certificate files it names must be outside /home.
        '';
      };
      networkd = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Whether to configure the interface in systemd-networkd:
          DHCP once vibesup has connected, and IgnoreCarrierLoss=3s to keep
          the addresses while vibesup roams to another access point.
          Turn this off to write your own systemd.network.networks entry.
        '';
      };
    };
  };
in
{
  options.services.vibesup = {
    enable = lib.mkEnableOption "vibesup, a pure-Go Wi-Fi supplicant, in place of wpa_supplicant";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The vibesup package to use.";
    };

    networkmanager.enable = lib.mkOption {
      type = lib.types.bool;
      default = nmCfg.enable;
      defaultText = lib.literalExpression "config.networking.networkmanager.enable";
      description = ''
        Whether to serve wpa_supplicant's D-Bus API for NetworkManager.
      '';
    };

    interfaces = lib.mkOption {
      type = lib.types.attrsOf (lib.types.submodule interfaceOpts);
      default = { };
      example = lib.literalExpression ''
        { wlan0.configFile = "/run/secrets/wlan0.json"; }
      '';
      description = ''
        Interfaces on which vibesup runs standalone, without NetworkManager.
        NetworkManager, if enabled, leaves them alone.
      '';
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        assertions = [
          {
            assertion = !config.networking.wireless.iwd.enable;
            message = "services.vibesup and networking.wireless.iwd cannot both run: two supplicants on one interface disconnect each other.";
          }
          {
            assertion = config.networking.wireless.networks == { };
            message = "services.vibesup turns off networking.wireless (wpa_supplicant): put the networks into a services.vibesup.interfaces.<name>.configFile instead.";
          }
          {
            assertion = cfg.networkmanager.enable || cfg.interfaces != { };
            message = "services.vibesup: enable networkmanager (it follows networking.networkmanager.enable) or configure at least one of services.vibesup.interfaces.";
          }
        ];

        # Turn off wpa_supplicant: its unit and its D-Bus files would compete
        # for the interfaces and the D-Bus name. The NetworkManager module
        # turns it on, hence mkForce.
        networking.wireless.enable = lib.mkForce false;

        hardware.wirelessRegulatoryDatabase = lib.mkDefault true;

        environment.systemPackages = [ cfg.package ];
      }

      (lib.mkIf cfg.networkmanager.enable {
        assertions = [
          {
            assertion = nmCfg.enable;
            message = "services.vibesup.networkmanager.enable needs networking.networkmanager.enable.";
          }
          {
            assertion = nmCfg.wifi.backend == "wpa_supplicant";
            message = "services.vibesup.networkmanager.enable needs networking.networkmanager.wifi.backend = \"wpa_supplicant\": vibesup takes wpa_supplicant's place.";
          }
        ];

        services.dbus.packages = [ dbusFiles ];

        systemd.services.vibesup-nm = {
          description = "vibesup for NetworkManager";
          # Started by D-Bus activation when NetworkManager asks for the name;
          # also at boot, so that it is there before NetworkManager looks.
          wantedBy = [ "multi-user.target" ];
          before = [ "NetworkManager.service" ];
          # Restart after switch-to-configuration reloaded systemd, instead
          # of stopping before and starting after: NetworkManager asks for
          # the name again right after the stop, and D-Bus activation would
          # start the old unit (the old vibesup), which the switch then
          # leaves running.
          stopIfChanged = false;
          serviceConfig = hardening // {
            Type = "dbus";
            BusName = busName;
            ExecStart = "${lib.getExe cfg.package} -dbus -dbus-state-dir=/var/lib/vibe-supplicant";
            # read-only, not yes: NetworkManager profiles may name
            # certificate files in a home directory.
            ProtectHome = "read-only";
          };
        };
      })

      (lib.mkIf (cfg.interfaces != { }) {
        assertions = [
          {
            assertion = config.systemd.network.enable;
            message = "services.vibesup.interfaces needs systemd-networkd (systemd.network.enable) for the addresses.";
          }
        ];

        networking.networkmanager.unmanaged = lib.mkIf nmCfg.enable (
          map (name: "interface-name:${name}") (lib.attrNames cfg.interfaces)
        );

        systemd.services = lib.mapAttrs' (
          name: icfg:
          let
            device = "sys-subsystem-net-devices-${utils.escapeSystemdPath name}.device";
          in
          lib.nameValuePair "vibesup-${name}" {
            description = "vibesup on ${name}";
            # Start with the interface, and stop when it goes away
            # (e.g. a USB stick).
            bindsTo = [ device ];
            after = [ device ];
            wantedBy = [ "multi-user.target" ];
            before = [ "network.target" ];
            wants = [ "network.target" ];
            serviceConfig = hardening // {
              ExecStart = lib.escapeShellArgs [
                (lib.getExe cfg.package)
                "-interface=${name}"
                "-config=${icfg.configFile}"
                "-state-file=/var/lib/vibe-supplicant/${name}-state.json"
              ];
              ProtectHome = true;
            };
          }
        ) cfg.interfaces;

        systemd.network.networks = lib.mapAttrs' (
          name: icfg:
          lib.nameValuePair "50-vibesup-${name}" {
            matchConfig.Name = name;
            networkConfig = {
              DHCP = "yes";
              # Roaming to another AP of the network takes the connection
              # down for a moment (vibesup leaves the old AP before it
              # joins the new one). Keep the addresses across that,
              # instead of starting DHCP over.
              IgnoreCarrierLoss = "3s";
            };
          }
        ) (lib.filterAttrs (name: icfg: icfg.networkd) cfg.interfaces);
      })
    ]
  );
}
