self:
{
  lib,
  pkgs,
  config,
  ...
}:

let
  inherit (lib) types;

  cfg = config.services.desk;
  format = pkgs.formats.toml { };

  typedTokenSettings =
    lib.optionalAttrs (cfg.jwksUrl != null) {
      "jwks-url" = cfg.jwksUrl;
    }
    // lib.optionalAttrs (cfg.revocationsUrl != null) {
      "revocations-url" = cfg.revocationsUrl;
    }
    // lib.optionalAttrs (cfg.revocationWebhookSecretFile != null) {
      "revocation-webhook-secret-file" = "/run/credentials/desk.service/revocation-webhook-secret";
    };

  typedSettings =
    lib.optionalAttrs (typedTokenSettings != { }) {
      auth.token = typedTokenSettings;
    };

  effectiveSettings = lib.recursiveUpdate {
    listen = "127.0.0.1:8070";
    database.url = "sqlite:///var/lib/desk/desk.db?mode=rwc";
    storage.local-dir = "/var/lib/desk/attachments";
  } (lib.recursiveUpdate typedSettings cfg.settings);

  effectiveCredentials =
    lib.optionalAttrs (cfg.revocationWebhookSecretFile != null) {
      "revocation-webhook-secret" = cfg.revocationWebhookSecretFile;
    }
    // cfg.credentials;

  generatedConfigFile = format.generate "server.toml" effectiveSettings;
  usingGeneratedConfig = cfg.configFile == generatedConfigFile;

  isSafeRuntimePath =
    p:
    let
      s = toString p;
    in
    (lib.hasPrefix "/" s || lib.hasPrefix "$CREDENTIALS_DIRECTORY/" s)
    && !lib.hasPrefix "/nix/store/" s;

  secretFilePaths =
    let
      auth = effectiveSettings.auth or { };
      token = auth.token or { };
      proxy = auth.proxy or { };
      tls = effectiveSettings.tls or { };
      storageS3 = (effectiveSettings.storage or { }).s3 or { };
      backupS3 = (effectiveSettings.backup or { }).s3 or { };
      webhooks = effectiveSettings.webhooks or { };
      integrations = effectiveSettings.integrations or { };
      gitCfg = integrations.git or { };
      veco = integrations.veco or { };
      cast = integrations.cast or { };
      bank = integrations.bank or { };
      pick = attrs: keys: lib.filter (v: v != null) (map (k: attrs.${k} or null) keys);
    in
    (pick token [
      "hs512-secret-file"
      "hs512_secret_file"
      "mldsa65-secret-file"
      "mldsa65_secret_file"
      "hs256-secret-file"
      "hs256_secret_file"
      "revocation-webhook-secret-file"
      "revocation_webhook_secret_file"
      "revocations-bearer-token-file"
      "revocations_bearer_token_file"
    ])
    ++ (pick proxy [
      "proxy-secret-file"
      "proxy_secret_file"
    ])
    ++ (pick tls [
      "key-file"
      "key_file"
    ])
    ++ (pick storageS3 [
      "access-key-file"
      "secret-key-file"
      "token-file"
      "encryption-key-file"
    ])
    ++ (pick backupS3 [
      "access-key-file"
      "secret-key-file"
      "token-file"
      "encryption-key-file"
    ])
    ++ (pick webhooks [
      "git-secret-file"
      "cast-secret-file"
    ])
    ++ (pick gitCfg [
      "ssh-key-file"
      "ssh_key_file"
    ])
    ++ (pick veco [
      "token-file"
      "ssh-key-file"
      "ssh_key_file"
    ])
    ++ (pick cast [ "token-file" ])
    ++ (pick bank [ "token-file" ]);

  checkedConfigFile =
    if usingGeneratedConfig then
      pkgs.runCommand "checked-desk-server.toml"
        {
          configFile = cfg.configFile;
        }
        ''
          ${cfg.package}/bin/desk serve --mode check-config -f "$configFile"
          cp "$configFile" "$out"
        ''
    else
      cfg.configFile;

  isLocalDefault = p: p == "/var/lib/desk" || lib.hasPrefix "/var/lib/desk/" p;

  extraStoragePaths =
    let
      storage = effectiveSettings.storage or { };
      localDir = storage.local-dir or storage.local_dir or null;
      dirStr = if localDir != null then toString localDir else "";
    in
    lib.optionals (localDir != null && lib.hasPrefix "/" dirStr && !isLocalDefault dirStr) [ dirStr ];

  extraDbPaths =
    let
      url = effectiveSettings.database.url or "";
      withoutScheme =
        if lib.hasPrefix "sqlite://" url then
          lib.removePrefix "sqlite://" url
        else if lib.hasPrefix "sqlite:" url then
          lib.removePrefix "sqlite:" url
        else
          "";
      dbFile = builtins.head (lib.splitString "?" withoutScheme);
      dbDir = builtins.dirOf dbFile;
    in
    lib.optionals (lib.hasPrefix "/" dbFile && dbDir != "/" && !isLocalDefault dbDir) [ dbDir ];

  extraReadWritePaths = lib.unique (extraStoragePaths ++ extraDbPaths);

  deskAdminShim = pkgs.writeShellScript "desk-admin-shim" ''
    if [ -n "''${DESK_ADMIN_PWD:-}" ]; then
      cd -- "$DESK_ADMIN_PWD" || >&2 printf 'Warning: Failed to change directory to %s\n' "$DESK_ADMIN_PWD"
    fi

    exec ${lib.escapeShellArg "${cfg.package}/bin/desk"} admin -f ${lib.escapeShellArg "${checkedConfigFile}"} "$@"
  '';

  deskAdminRunArgs =
    [
      "--quiet"
      "--wait"
      "--collect"
      "--service-type=exec"
    ]
    ++ lib.optionals (cfg.environmentFile != null) [
      "--property=EnvironmentFile=${cfg.environmentFile}"
    ]
    ++ lib.mapAttrsToList (name: path: "--property=LoadCredential=${name}:${path}") effectiveCredentials
    ++ [
      "--property=StateDirectory=desk"
      "--property=StateDirectoryMode=0750"
      "--property=User=${cfg.user}"
      "--property=Group=${cfg.group}"
      "--property=UMask=0077"
    ]
    ++ map (p: "--property=ReadWritePaths=${p}") extraReadWritePaths
    ++ [
      "--working-directory=/"
    ];

  deskAdminWrapper = pkgs.writeShellScriptBin "desk-admin" ''
    io_flag="--pipe"
    if [ -t 0 ] && [ -t 1 ]; then
      io_flag="--pty"
    fi
    exec systemd-run \
      "$io_flag" \
      ${lib.escapeShellArgs deskAdminRunArgs} \
      "--setenv=DESK_ADMIN_PWD=$PWD" \
      -- \
      ${lib.escapeShellArg "${deskAdminShim}"} "$@"
  '';
in
{
  options.services.desk = {
    enable = lib.mkEnableOption "desk, the Servworks project management and ticketing server";

    package = lib.mkOption {
      type = types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.desk;
      description = "Package containing the unified desk binary.";
    };

    environmentFile = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional EnvironmentFile loaded into desk.service.";
    };

    credentials = lib.mkOption {
      type = types.attrsOf types.str;
      default = { };
      description = "systemd LoadCredential entries exposed under /run/credentials/desk.service/<name>.";
    };

    user = lib.mkOption {
      type = types.str;
      default = "desk";
      description = "System user under which desk runs.";
    };

    group = lib.mkOption {
      type = types.str;
      default = "desk";
      description = "System group under which desk runs.";
    };

    settings = lib.mkOption {
      type = format.type;
      default = { };
      description = "Structured TOML configuration of desk.";
    };

    configFile = lib.mkOption {
      type = types.path;
      default = generatedConfigFile;
      defaultText = "generated from `services.desk.settings`";
      description = "Path to an existing desk configuration file.";
    };

    jwksUrl = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional PQ JWKS URL for ML-DSA-65 verification key discovery.";
    };

    revocationsUrl = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional revocation feed URL polled for revoked token JTIs.";
    };

    revocationWebhookSecretFile = lib.mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Optional host path to HMAC-SHA256 secret for revocation webhooks.";
    };

    logFormat = lib.mkOption {
      type = types.enum [
        "pretty"
        "json"
      ];
      default = "pretty";
      description = "Log output format for desk serve (sets DESK_LOG_FORMAT).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.environmentFile == null || isSafeRuntimePath cfg.environmentFile;
        message = "services.desk.environmentFile must be an absolute path outside the Nix store.";
      }
      {
        assertion = lib.all isSafeRuntimePath (builtins.attrValues effectiveCredentials);
        message = "services.desk.credentials and revocationWebhookSecretFile must be absolute runtime paths outside the Nix store.";
      }
      {
        assertion = lib.all isSafeRuntimePath secretFilePaths;
        message = "Secret file paths in services.desk.settings must be absolute runtime paths outside the Nix store.";
      }
    ];

    users.users = lib.mkIf (cfg.user == "desk") {
      desk = {
        isSystemUser = true;
        group = cfg.group;
        home = "/var/lib/desk";
      };
    };

    users.groups = lib.mkIf (cfg.group == "desk") {
      desk = { };
    };

    systemd.tmpfiles.rules = map (
      dir: "d ${dir} 0750 ${cfg.user} ${cfg.group} -"
    ) extraReadWritePaths;

    systemd.services.desk = {
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      path = [
        pkgs.gitMinimal
        pkgs.openssh
      ];

      environment = {
        DESK_LOG_FORMAT = cfg.logFormat;
      };

      serviceConfig = {
        ExecStart = "${lib.escapeShellArg "${cfg.package}/bin/desk"} serve -f ${lib.escapeShellArg "${checkedConfigFile}"}";
        EnvironmentFile = lib.mkIf (cfg.environmentFile != null) cfg.environmentFile;
        LoadCredential = lib.mkIf (effectiveCredentials != { }) (
          lib.mapAttrsToList (name: path: "${name}:${path}") effectiveCredentials
        );
        StateDirectory = "desk";
        StateDirectoryMode = "0750";
        User = cfg.user;
        Group = cfg.group;
        Restart = "on-failure";
        RestartSec = 5;

        CapabilityBoundingSet = [ "" ];
        DeviceAllow = "";
        DevicePolicy = "closed";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        PrivateUsers = true;
        ProcSubset = "pid";
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        ReadWritePaths = extraReadWritePaths;
        RemoveIPC = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@resources"
          "~@privileged"
        ];
        UMask = "0077";
      };
    };

    environment.systemPackages = [
      cfg.package
      deskAdminWrapper
    ];
  };
}
