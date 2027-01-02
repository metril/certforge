# Delivery

Delivery is how a certificate reaches the place that uses it. A **deploy target** says what to do with a certificate besides writing files, such as updating Traefik or storing the files in Vault. A **grant** links one certificate to one target or client. Open **Delivery** in the sidebar to manage targets, file layouts, hooks and saved credentials.

Three target types ship with CertForge:

| Type | Runs on | Private key |
|---|---|---|
| Traefik (`traefik`) | Agent | Always sent |
| Vault KV (`vault-kv`) | CertForge server | Only if you switch on **Include private key** |
| Authentik (`authentik`) | CertForge server | Always sent |
| SSH (`ssh`) | CertForge server | Only when a file uses `key` or `bundle` |
| pfSense Plus (`pfsense`) | CertForge server | Always sent |
| TrueNAS SCALE (`truenas`) | CertForge server | Always sent |
| MikroTik RouterOS (`routeros`) | CertForge server | Always sent |
| REST API (`rest`) | CertForge server | Always sent |

## Before you start

- You need the `delivery:write` permission to add or edit targets. Viewers can open a target read-only.
- Delivery belongs to one org, so it is not offered under **All orgs**.
- A Traefik target needs an enrolled agent. See [Clients](clients.md) and [Agents](agents.md).
- A Vault KV target needs Vault configured first. See [Vault](vault.md#integrations).

## Add a deploy target

1. Open **Delivery → Deploy targets** and select **Add target**.
2. Enter a **Name**.
3. Pick a **Type**. Each choice carries a chip for where it runs.
4. For SSH, pfSense Plus, TrueNAS SCALE, MikroTik RouterOS, Authentik and REST API, pick a **Credential**: **Enter manually**, or a [saved credential](#saved-credentials) of a kind the type accepts.
5. Fill in the **Settings** the type shows. The fields are listed under [Traefik](#traefik) and [Vault KV](#vault-kv).
6. Select **Save**.

The list shows each target as its name over a muted line: the type, where it writes (a directory, path or URL), and either the saved credential it uses or "secrets stored" if it holds its own. The **Runs on** column shows CertForge server or Agent. **Used by** shows how many grants use it.

To change a target, select the pencil on its row. To delete one, select the bin and type its name. A target that grants still use cannot be deleted. Remove those grants first. Actions never block a target's deletion.

## Runs on

Every type runs in one place, and that place is fixed once the target exists.

- **CertForge server**: CertForge pushes each new version itself. This is agentless: CertForge deploys straight to the target, with no agent or client.
- **Agent**: an enrolled agent on the host writes the files.

**Runs on** is locked after you create the target, and so is **Type**. To change either, create a new target. A type that supports both modes lets you pick **CertForge server** or **Agent** when you add the target. Neither shipped type does, so the control is fixed for both.

A client grant needs an agent target. A server grant needs a server target.

## Traefik

A Traefik target writes certificates where Traefik's [file provider](https://doc.traefik.io/traefik/providers/file/) watches. Traefik reloads them without a restart. CertForge does not use Traefik's own ACME. Start Traefik with `providers.file.directory` set and `providers.file.watch=true`, and mount that directory into the agent container.

| Field | What it does | Default |
|---|---|---|
| **Directory on the agent** (`dir`) | Traefik's file-provider directory as the agent sees it. Must be an absolute path. | Required |
| **Directory as Traefik sees it** (`pathPrefix`) | The same directory as Traefik sees it, when the two containers mount it at different paths. Used for `certFile` and `keyFile` in the YAML. | Same as the directory |
| **TLS stores** (`stores`) | Traefik TLS stores the certificate joins. Each is 1 to 64 letters, digits, `-` or `_`. | `default` |
| **ACME service URL** (`acmeServiceUrl`) | An absolute `http://` or `https://` URL of the agent's http-01 listener. Also routes ACME challenges through Traefik. See [Agents](agents.md#challenge-serving). | Empty |

For each grant the agent writes these files, each atomically:

1. `<certsDir>/fullchain.pem` (mode 0644)
2. `<certsDir>/privkey.pem` (mode 0600)
3. `certforge-<name>.yml` (mode 0644)
4. `certforge-acme-<name>.yml` (mode 0644), only when **ACME service URL** is set

`<certsDir>` is the grant's **Certificate directory on the agent**, `<dir>/certs/<name>` by default. `<name>` is the certificate name in lower case, with every run of other characters turned into `-`. On renewal the same paths are overwritten, and rewriting the YAML makes Traefik reload. Removing the grant deletes the files in reverse order, so Traefik never points at a missing file.

### Per-grant options

Each grant on a Traefik target has its own **Target options**, shown under the target picker in the grant sheet. The server validates them against the target type's grant schema (`grantSchema` in `GET /meta/schemas`).

| Field | What it does | Default |
|---|---|---|
| **Default certificate** (`defaultCert`) | Also serve this certificate when no SNI matches. Only one grant per client, directory and store may set it, otherwise the save fails with 409. | Off |
| **Certificate directory on the agent** (`certsDir`) | Absolute directory for `fullchain.pem` and `privkey.pem`. Setting it needs the `delivery:write` permission. Must not equal the target's **Directory on the agent**. | `<dir>/certs/<name>` |
| **Certificate directory as Traefik sees it** (`certsDirTraefik`) | The same directory as Traefik sees it. | Derived from `dir` and `pathPrefix` when `certsDir` is under `dir`, else the same as `certsDir` |
| **TLS stores** (`stores`) | Overrides the target's stores for this certificate. | The target's |

On upgrade, a target's Default certificate moves to one grant per client, directory and store set (the same key the 409 rule uses): the certificate whose name sorts first, which is what Traefik was serving. Change it in the grant if another certificate should be the default.

The target no longer has a `defaultCert` field. Migration 00026 moved it onto the grants of each target that had it on. An agent older than this change ignores the options: on the default grant's next deploy it writes the YAML without `defaultCertificate`, and Traefik stops serving the default certificate. Upgrade agents right after the server. A new agent fails to parse a stale target-level `defaultCert` from an old server, so upgrade the server first.

Example YAML for `dir: /data/traefik`, `pathPrefix: /etc/traefik/dynamic` and **Default certificate** on for the grant:

```yaml
tls:
  certificates:
    - certFile: "/etc/traefik/dynamic/certs/web/fullchain.pem"
      keyFile: "/etc/traefik/dynamic/certs/web/privkey.pem"
      stores:
        - "default"
  stores:
    "default":
      defaultCertificate:
        certFile: "/etc/traefik/dynamic/certs/web/fullchain.pem"
        keyFile: "/etc/traefik/dynamic/certs/web/privkey.pem"
```

### Route ACME challenges through Traefik

Set **ACME service URL** so a rule that proves names over http-01 through an agent can work behind Traefik. The agent then writes `certforge-acme-<name>.yml`. It routes `/.well-known/acme-challenge/` for the certificate's names to the agent. The agent writes this file even before the certificate has its first version, so the very first issuance works.

- The rule lists one `Host()` per name of the certificate. Wildcard names are left out. A certificate whose names are all wildcards gets no such file.
- The router sets no `entryPoints`, so it listens on every entrypoint in Traefik's static config.

```yaml
http:
  routers:
    certforge-acme-web:
      rule: Host(`web.example.com`) && PathPrefix(`/.well-known/acme-challenge/`)
      service: certforge-acme-web
      priority: 1000
  services:
    certforge-acme-web:
      loadBalancer:
        servers:
          - url: "http://agent:8080"
```

### Run Traefik and the agent together

Share the directory between both containers. Use the same path in both, so **Directory as Traefik sees it** stays empty.

```yaml
services:
  traefik:
    image: traefik:v3.1
    command:
      - --providers.file.directory=/etc/traefik/dynamic
      - --providers.file.watch=true
    volumes:
      - traefik-dynamic:/etc/traefik/dynamic:ro
  certforge-agent:
    image: ghcr.io/metril/certforge-agent:<version>
    environment:
      CF_AGENT_TOKEN_FILE: /run/secrets/cf_agent_token
      CF_WRITE_ALLOW: /etc/traefik/dynamic
    secrets: [cf_agent_token]
    volumes:
      - certforge-agent:/data
      - traefik-dynamic:/etc/traefik/dynamic
volumes:
  traefik-dynamic:
  certforge-agent:
secrets:
  cf_agent_token:
    file: ./cf_agent_token
```

Set **Directory on the agent** to `/etc/traefik/dynamic`. No Docker socket and no reload command are needed. Pin the agent image to a release version so an agent upgrade is a choice. The agent also needs a token and a server URL. See [Agents](agents.md#running-with-docker) and [the agent reference](../reference/agent.md).

### Replacing traefik-cert-watcher

Move to CertForge without serving a gap. Mount one directory in both containers, for example `/opt/docker/certs:/certs`:

```yaml
services:
  traefik:
    command:
      - --providers.file.directory=/certs
      - --providers.file.watch=true
    volumes:
      - /opt/docker/certs:/certs:ro
  certforge-agent:
    environment:
      CF_WRITE_ALLOW: /certs
    volumes:
      - /opt/docker/certs:/certs
```

1. Enroll the agent. See [Clients](clients.md).
2. Create a Traefik target with `dir: /certs` and an empty `pathPrefix`.
3. Grant each certificate to the target. Turn **Default certificate** on for exactly one. Set **Certificate directory on the agent** only when a certificate must keep a legacy location.
4. Confirm `certforge-*.yml` files appear in `/certs` and Traefik serves the certificates.
5. Stop traefik-cert-watcher.
6. Delete its `tls.yaml` and the legacy `<name>.crt` and `<name>.key` files.

While both run, `certforge-*.yml` sorts before `tls.yaml`, so CertForge's default certificate wins. Duplicate certificate entries only log warnings in Traefik.

## Vault KV

A Vault KV target stores a certificate's files as one document in a [KV v2](https://developer.hashicorp.com/vault/docs/secrets/kv/kv-v2) secrets engine on Vault or OpenBao. It runs on the server, so its grants have no client. Configure **Settings → Integrations → Vault** first. See [Vault](vault.md#integrations). Every write uses that connection. The target holds no credential of its own.

| Field | What it does | Default |
|---|---|---|
| **Mount** (`mount`) | KV v2 mount path. | `secret` |
| **Path** (`path`) | Secret path inside the mount. May use `{org}` (the org slug), `{cert}` (the certificate id) and `{name}` (the certificate name). No other placeholder is allowed. The rendered path cannot start with `/` or contain `..`. | `certforge/{org}/{name}` |
| **Fullchain field** (`keys.fullchain`) | Document field for the full chain. | `fullchain.pem` |
| **Certificate field** (`keys.cert`) | Document field for the leaf. | `cert.pem` |
| **Chain field** (`keys.chain`) | Document field for the intermediates. | `chain.pem` |
| **Private key field** (`keys.key`) | Document field for the private key. Used only with **Include private key**. | `privkey.pem` |
| **Include private key** (`includeKey`) | Also write the private key. Needs the `keys:export` permission. | Off |

The four field names must be different from each other.

Each deploy replaces the whole document at `<mount>/data/<path>`. Nothing is merged with what was there. With a layout on the grant, each of the layout's files is written under its own file name instead. A server grant can use PEM layouts only. A layout part of `key` or `combined` is refused unless **Include private key** is on.

**Two grants cannot share one path.** If two grants of a target would render the same mount and path, the second is refused. Names that clean to the same string collide, such as `Web.One` and `web.one`. A path with neither `{name}` nor `{cert}` allows one grant per target.

**Org isolation.** One Vault serves every org. Without the global `delivery:write` permission, you can only use a path that starts with `certforge/<your org slug>/`, and **Mount** must be a single segment with no `/`. A global admin can use any path.

## Authentik

An Authentik target pushes a certificate and its private key into Authentik's certificate-keypair store, so Authentik's own TLS or signing uses it. It runs on the server, so its grants have no client.

| Field | What it does | Default |
|---|---|---|
| **URL** (`url`) | The `https` URL of the Authentik instance. | None |
| **API token** (`token`) | An Authentik API token that can view, add and change certificate-key pairs. Stored encrypted. | None |
| **Keypair name** (`name`) | Name of the keypair in Authentik, letters, digits, space, `.`, `_` and `-`. | The certificate's name |
| **CA certificate** (`caPem`) | PEM to trust for Authentik's TLS certificate, on top of the system roots. | None |
| **Timeout** (`timeoutSeconds`) | Seconds per request, 5 to 120. | 30 |

Each deploy looks the keypair up by exact name. If it exists it is updated in place, so brands, providers and outposts keep pointing at it. Otherwise it is created. If two keypairs share the name the deploy fails. When Authentik already holds the same certificate, nothing is written.

## SSH

An SSH target writes certificate files to a remote host and runs optional commands before and after. Use it for devices with no certificate API. For a PiKVM use the [PiKVM](#pikvm) type, and for a GL.iNet Comet KVM the [GL.iNet Comet KVM](#glinet-comet-kvm) type. It runs on the server, so its grants have no client.

| Field | What it does | Default |
|---|---|---|
| **Host**, **Port** (`host`, `port`) | The SSH server. | Port 22 |
| **Username** (`username`) | Login name. | None |
| **Password**, **Private key**, **Key passphrase** (`password`, `privateKey`, `privateKeyPassphrase`) | A password or a key, or both. The key is PEM (OpenSSH, PKCS#1 or PKCS#8). Paste it, or use **Upload** or drag a key file onto the field. Enter **Key passphrase** if the key is protected. The key is checked when you save: an unreadable key or a wrong passphrase is refused on the field. Encrypted PKCS#8 keys are not supported; convert with `ssh-keygen -p` or use an OpenSSH or PKCS#1 key. Stored encrypted. | None |
| **Host key** (`hostKey`) | The pinned server key, a `known_hosts` line or `<type> <base64>`. Required: there is no trust on first use, and a mismatch fails before anything runs. | None |
| **Files** (`files`) | 1 to 16 rows, edited with **Add file** and **Remove**: **Remote path** (absolute), **Content** and **Mode**. A key badge marks a row whose file needs the private key. **Content** is `fullchain`, `cert`, `chain`, `key`, `bundle` (fullchain plus key, as HAProxy and lighttpd want) or the name of a file from the grant's layout. | Mode `0644` |
| **Command before writing** (`preCommand`) | Run first. A non-zero exit aborts the deploy. | None |
| **Command after writing** (`postCommand`) | Always run when set, even after a failed write, so state is restored. | None |
| **Timeout** (`timeoutSeconds`) | Seconds for the whole deploy, 5 to 300. | 60 |

Click **Fetch from server** next to the host key to read it from the device, or run `ssh-keyscan -t ed25519 <host>` and paste the key line it prints. The form shows the fingerprint and warns that this is trust on first use: anything between CertForge and the host could present its own key, so compare the fingerprint with the device's own before you save. CertForge connects from its own server under the same address policy as targets, so a host only an agent can reach will not answer. It needs `delivery:write`, allows two fetches at once, and is audited as `ssh.peek` with the host and port.

The private key is sent only when a file uses `key`, `bundle` or a layout file name (a layout file may hold it), and needs the `keys:export` permission. Files are written atomically with a restrictive umask, then set to the chosen mode.

Every command the SSH target runs, before or after the files, is recorded as a hook run. Open the target and pick the **Hook runs** tab to see the command, exit status, duration and output (8 KiB each).

## PiKVM

A PiKVM target installs the certificate on a PiKVM. It runs on the server over SSH, so its grants have no client. The files and commands are fixed, so there is nothing else to set.

| Field | What it does | Default |
|---|---|---|
| **Host**, **Port** (`host`, `port`) | The device's SSH server. | Port 22 |
| **Username** (`username`) | Must be `root`. | `root` |
| **Password**, **Private key**, **Key passphrase** | As for [SSH](#ssh): a password or a key, or both; keys are checked on save; encrypted PKCS#8 is not supported. | None |
| **Host key** (`hostKey`) | The pinned server key. **Fetch from server** reads it, as for SSH. Required. | None |
| **Timeout** (`timeoutSeconds`) | Seconds for the whole deploy, 5 to 300. | 60 |

Each deploy runs `rw` (the root filesystem is read-only), writes `/etc/kvmd/nginx/ssl/server.crt` (`fullchain`, `0644`) and `server.key` (`key`, `0600`), then runs `ro`. It does not restart anything: add a **Restart PiKVM service** (`pikvm_restart`) step (the grant form's **Add restart step** button does it in one click) to restart `kvmd-nginx` or `kvmd-vnc`. The grant needs the private key, so it needs `keys:export`. Commands are recorded as hook runs, as for SSH.

Existing SSH targets set up for PiKVM keep working; no migration is needed.

## GL.iNet Comet KVM

A GL.iNet Comet KVM target installs the certificate on a Comet. It runs on the server over SSH, so its grants have no client. It takes the same fields as [PiKVM](#pikvm): **Host**, **Port**, **Username** (`root`), **Password** or **Private key** with its **Key passphrase**, the pinned **Host key** and **Timeout**.

Each deploy writes `/etc/kvmd/user/ssl/server.crt` (`fullchain`, `0644`) and `server.key` (`key`, `0600`). The root filesystem is writable, so there is no remount. It does not restart anything: add a **Restart GL.iNet nginx** (`glkvm_restart`) step (the grant form's **Add restart step** button does it in one click). The init script's `restart` races on firmware 1.5.0: its `stop` does not wait for nginx to exit, so the new nginx cannot bind port 443 and the old certificate stays until a reboot. The step instead sends SIGHUP to the nginx master (PID from `/run/kvmd/nginx.pid`; it starts nginx through `/etc/init.d/S99kvmd-nginx` if it is not running), then checks that the certificate served on `127.0.0.1:443` has the same fingerprint as `server.crt`. It fails the step after 15 seconds if not. The grant needs the private key, so it needs `keys:export`.

A Comet that was set up as a PiKVM target writes to the wrong path. Recreate it as a GL.iNet Comet KVM target and move its grants and steps over.

## pfSense Plus

A pfSense Plus target pushes a certificate into pfSense through the Netgate Nexus REST API (pfSense Plus 25.03 or later). It runs on the server, so its grants have no client. The API is new and its details may change between releases.

| Field | What it does | Default |
|---|---|---|
| **API URL** (`url`) | https URL of the Nexus API, for example `https://fw.example.net:8443/api`. | None |
| **Username**, **Password** (`username`, `password`) | A pfSense user allowed to manage certificates. The password is stored encrypted. | None |
| **Device** (`device`) | Name, alias or ID of the firewall in Nexus. | The only managed device |
| **Certificate name** (`certName`) | Description of the certificate in pfSense, letters, digits, space, `.`, `_` and `-`. | The certificate's name |
| **Use for the WebGUI** (`setWebGuiCert`) | Also select this certificate for the pfSense web interface. | Off |
| **CA certificate** (`caPem`) | PEM to trust for pfSense's TLS certificate, on top of the system roots. | None |
| **Timeout** (`timeoutSeconds`) | Seconds per request, 5 to 120. | 30 |

Each deploy logs in, then looks the certificate up by its description. If it exists it is updated in place, so WebGUI, OpenVPN and HAProxy references keep pointing at it. Otherwise it is created. If two certificates share the name the deploy fails. When pfSense already holds the same certificate, nothing is written.

A pfSense deploy only writes the certificate; it restarts nothing, and Nexus restarts nothing itself. Add a post-deploy **pfSense restart** step to the grant to restart the services that use it: see [pfSense restart](#pfsense-restart). The pfSense user needs the privileges to run PHP and shell commands through the device API (the diag command privileges). If a restart step fails the deploy reports an error, although the certificate is already in place.
## TrueNAS SCALE

A TrueNAS target imports the certificate into TrueNAS SCALE 25.10 or later over its WebSocket API and can make it the web UI certificate. It runs on the server.

| Field | What it does | Default |
|---|---|---|
| **URL** (`url`) | https URL of the TrueNAS web UI. | None |
| **Username** (`username`) | The user the API key belongs to. | `root` |
| **API key** (`apiKey`) | A TrueNAS API key (Credentials, Local Users). Stored encrypted. | None |
| **Certificate name prefix** (`certPrefix`) | Imports are named `<prefix>-<8 hex of the fingerprint>`. | `certforge` |
| **Use as web UI certificate** (`setUiCert`) | Set the UI certificate and restart the UI. | On |
| **CA certificate** (`caPem`) | PEM to trust for TrueNAS's TLS certificate. | None |
| **Timeout** (`timeoutSeconds`) | Seconds for the whole deploy, 10 to 300. | 120 |

A certificate already on the box with the same fingerprint is reused, not imported again. Older certificates with the prefix are deleted after the switch; one still in use is left alone, and any other failure shows as a warning in the result.

## MikroTik RouterOS

A RouterOS target installs a certificate on RouterOS 7.x. It runs on the server. RouterOS has no POSIX shell, so the certificate and key are uploaded over SCP and then imported and bound through the REST API.

| Field | What it does | Default |
|---|---|---|
| **REST URL** (`url`) | https URL of the router, for example `https://router.example.net`. The REST API is served by `www-ssl`. | None |
| **Username**, **Password** (`username`, `password`) | A user allowed to use SSH and REST and to manage certificates. The password is used for both and stored encrypted. | None |
| **SSH port** (`sshPort`) | Port for the SCP upload. | 22 |
| **SSH host key** (`hostKey`) | The router's pinned SSH public key. Click **Fetch from server** to read it (trust on first use, as for [SSH](#ssh)), or use `ssh-keyscan -t ed25519 <host>`. | None |
| **Certificate name prefix** (`certName`) | Certificates are named `<prefix>-<fingerprint>`. | `certforge` |
| **Services** (`services`) | Where to bind it: `www-ssl`, `api-ssl`, `sstp`, `ovpn`. | `www-ssl`, `api-ssl` |
| **CA certificate** (`caPem`) | PEM to trust for the router's REST TLS certificate, on top of the system roots. | None |
| **Timeout** (`timeoutSeconds`) | Seconds per request, 10 to 300. | 90 |

Each deploy checks whether the router already holds the certificate by fingerprint. If not, it uploads `cf-<id>.crt` and `cf-<id>.key`, imports them, renames the certificate and removes the uploaded files. It then binds the certificate to each chosen service and removes older certificates named `<prefix>-<fingerprint>`. Cleanup failures are reported as warnings. Binding `www-ssl` restarts the REST service, so a deploy to a router you reach through that service may drop its own connection after the last step.

## REST API

A REST API target drives any HTTP API through an ordered list of steps: log in, upload the certificate, check that it took. Use it for a device or service with no dedicated target type. It runs on the server, so its grants have no client, and it always receives the private key.

| Field | What it does | Default |
|---|---|---|
| **URL** (`url`) | The `https` base URL of the API, with no credentials, query or fragment. Step paths are joined to it. | None |
| **Username** (`username`) | Available to steps as `{{username}}`. | None |
| **Secret** (`secret`) | A token or password, available as `{{secret}}`. Stored encrypted. A saved Token or Password credential fills it. | None |
| **Headers** (`headers`) | Sent on every step. Values may use `{{username}}`, `{{secret}}` and `{{cert.*}}` (not the multi-line ones). `Host`, `Content-Length`, `Transfer-Encoding` and `Cookie` are not allowed. | None |
| **Steps** (`steps`) | 1 to 10 steps, run in order. | None |
| **CA certificate** (`caPem`) | PEM to trust for the API's TLS certificate, on top of the system roots. | None |
| **Timeout** (`timeoutSeconds`) | Seconds per request, 5 to 120. | 30 |

For a device that has a password but no username, save a **Token** credential and attach it to the target. Its value fills **Secret**, and `{{username}}` stays empty.

### Steps

Each step is one request. Its fields are `name` (up to 80 characters), `role`, `method` (`GET`, `POST`, `PUT`, `PATCH` or `DELETE`), `path`, and optionally `query`, `headers`, `bodyType` with its body fields, `expectedStatus`, `successPointer` and `extract`. A `path` starts with a single `/` and has no query, fragment, space or `.` segments; put query values in `query`. A step's `role` is one of:

| Role | What it is for |
|---|---|
| `call` | A plain request, such as logging in. It runs wherever it sits in the list. |
| `deploy` | The request that uploads the certificate. The only role that may use `{{cert.key}}`. At least one is required. |
| `check` | Reads back the installed certificate. It needs `certificatePointer` (a JSON pointer to a PEM) or `fingerprintPointer` (a pointer to a SHA-256 or SHA-1 fingerprint). A check step must come after the last deploy step. |

A response passes when its status is in `expectedStatus` (`min` to `max`, default 200 to 299) and, if set, the boolean at `successPointer` is `true`.

**Flow.**

1. Steps run in order. Check steps before the first deploy step are a pre-check: if every one of them shows the certificate already installed, the deploy is skipped and the result is **unchanged**. A pre-check that fails or returns nothing usable just means the deploy runs.
2. The deploy runs. If a deploy step's connection is reset (the service restarted to load the certificate), CertForge skips the remaining non-check steps and moves on to the check.
3. Each check step after the deploy is polled up to 5 times, 3 seconds apart. The deploy fails if the installed certificate never matches.

### Body types

| `bodyType` | Fields | Sent as |
|---|---|---|
| `none` | None | No body. |
| `json` | `body`, which must be valid JSON | `application/json`. |
| `form` | `form`, a map of field to value | `application/x-www-form-urlencoded`. |
| `multipart` | `parts`, each with `name`, `value`, and optionally `filename` and `contentType` | `multipart/form-data`. A part with a `filename` is sent as a file and defaults to `application/octet-stream`. |
| `raw` | `body`, sent as is | No `Content-Type` unless you set one in `headers`. |

Fields that do not belong to the step's role or body type are ignored.

### Extract and cookies

`extract` maps a variable name to a place in the response: `{"token": {"from": "json", "path": "/data/token"}}`. `from` is `json` (a JSON pointer to a string, number or boolean), `header` (a header name) or `cookie` (a cookie name). The value is used by later steps as `{{var.token}}`. A step cannot use its own extractions, and the step fails if a value is missing. Cookies the API sets are kept for the rest of the deploy and sent back automatically, so a session cookie needs no extract. The jar is not shared between deploys.

### Variables

| Variable | Value |
|---|---|
| `{{username}}`, `{{secret}}` | The target's username and secret. |
| `{{var.NAME}}` | A value an earlier step extracted. |
| `{{cert.name}}` | The certificate's name. |
| `{{cert.fingerprint}}` | SHA-256 of the leaf, lowercase hex. |
| `{{cert.notAfter}}` | Expiry, RFC 3339 in UTC. |
| `{{cert.leaf}}`, `{{cert.chain}}`, `{{cert.fullchain}}` | PEM, multi-line. |
| `{{cert.key}}` | The private key PEM, multi-line. |

Where they are allowed:

- `{{cert.key}}` only in a `deploy` step's `body`, `form` values and `parts` values.
- `{{var.NAME}}` only after the step that extracts it. The global `headers` cannot use it.
- The multi-line variables (`cert.leaf`, `cert.chain`, `cert.fullchain`, `cert.key`) are refused in headers, `query`, `path` and part filenames.
- A variable with no value fails the step. Saving fails on an unknown name.

Each value is encoded for where it lands: URL-escaped in a `path` segment, `query` and `form`, inserted into JSON string values only (so the body stays valid JSON), and verbatim in raw bodies and multipart values. Header values are verbatim but a line break is rejected.

### Security

- The URL must be `https`. Redirects are not followed.
- The private key and secret are redacted from errors. A deploy step's response never appears in an error or log; other steps show up to 200 characters of the response, redacted.
- Responses are read up to 1 MiB.
- Verification cannot be switched off. For a device with a private-CA or self-signed certificate, put its certificate in **CA certificate**.

### Examples

These are starting points. Match the paths and field names to your device's API.

**Kiosk Satellite** (Android kiosk app). The response pointers have not been checked against a live device; confirm them against its real replies before relying on the check.

```json
{
  "url": "https://kiosk.example.net:2323",
  "secret": "<admin password>",
  "steps": [
    {"name": "Check", "role": "check", "method": "GET", "path": "/api/commands/tlsCertificate",
     "certificatePointer": "/certificate"},
    {"name": "Log in", "role": "call", "method": "POST", "path": "/api/login",
     "bodyType": "json", "body": "{\"password\": \"{{secret}}\"}",
     "extract": {"token": {"from": "json", "path": "/token"}}},
    {"name": "Import", "role": "deploy", "method": "POST", "path": "/api/commands/importTlsCertificate",
     "headers": {"Authorization": "Bearer {{var.token}}"},
     "bodyType": "json", "body": "{\"certificate\": \"{{cert.fullchain}}\", \"privateKey\": \"{{cert.key}}\"}"},
    {"name": "Verify", "role": "check", "method": "GET", "path": "/api/commands/tlsCertificate",
     "headers": {"Authorization": "Bearer {{var.token}}"},
     "certificatePointer": "/certificate"}
  ]
}
```

The first check runs before the login, so it normally fails and the deploy proceeds. Remove it if the API needs the token to read the certificate.

**Proxmox VE** (not verified on a device). Use an API token (`root@pam!certforge`) as the **Username** and its value as the **Secret**.

```json
{
  "url": "https://pve.example.net:8006",
  "headers": {"Authorization": "PVEAPIToken={{username}}={{secret}}"},
  "steps": [
    {"name": "Upload", "role": "deploy", "method": "POST", "path": "/api2/json/nodes/pve/certificates/custom",
     "bodyType": "form",
     "form": {"certificates": "{{cert.fullchain}}", "key": "{{cert.key}}", "force": "1", "restart": "1"}},
    {"name": "Verify", "role": "check", "method": "GET", "path": "/api2/json/nodes/pve/certificates/info",
     "fingerprintPointer": "/data/0/fingerprint"}
  ]
}
```

**Synology DSM** (not verified on a device). Log in for a session id, then upload with a multipart request.

```json
{
  "url": "https://nas.example.net:5001",
  "username": "certforge",
  "secret": "<password>",
  "steps": [
    {"name": "Log in", "role": "call", "method": "GET", "path": "/webapi/auth.cgi",
     "query": {"api": "SYNO.API.Auth", "version": "6", "method": "login",
               "account": "{{username}}", "passwd": "{{secret}}", "format": "sid"},
     "successPointer": "/success",
     "extract": {"sid": {"from": "json", "path": "/data/sid"}}},
    {"name": "Import", "role": "deploy", "method": "POST", "path": "/webapi/entry.cgi",
     "query": {"api": "SYNO.Core.Certificate", "method": "import", "version": "1", "_sid": "{{var.sid}}"},
     "bodyType": "multipart",
     "parts": [
       {"name": "key", "value": "{{cert.key}}", "filename": "privkey.pem"},
       {"name": "cert", "value": "{{cert.leaf}}", "filename": "cert.pem"},
       {"name": "inter_cert", "value": "{{cert.chain}}", "filename": "chain.pem"},
       {"name": "id", "value": ""},
       {"name": "desc", "value": "{{cert.name}}"}
     ],
     "successPointer": "/success"}
  ]
}
```

Add a `check` step with a `fingerprintPointer` for the device's certificate list once you know the response shape.

## Grant a certificate to a server target

A server target has no client, so you grant from the target.

1. On **Deploy targets**, select the **Grants** action (the paper-plane icon) on the target's row.
2. In the target's sheet, select **New server grant**.
3. Pick a **Certificate**. Only certificates with a current version are listed.
4. Optionally pick a **Layout**. Without one, the target's own field names are used. Layouts that hold a PKCS#12, JKS or DER file are disabled with the hint "PEM layouts only".
5. Select **Grant**.

You need `clients:write` to add, edit, redeploy or remove server grants. You also need `keys:export` when the target sends the private key.

The sheet header repeats the target's type, a "CertForge server" chip, an "Includes key" chip when the key is sent, and a "Stored secrets" chip when it holds any. **Edit** opens the target's settings.

Each grant shows a status:

| Status | Meaning |
|---|---|
| Pending | A deploy is queued or running. |
| Deployed | The current version is in Vault. The time of the deploy is shown. |
| Failed | The last attempt failed. Hover for the error. CertForge retries up to 5 times. |

The certificate's **Deployments** tab lists the same grant with its status and **Redeploy**, and the certificate page counts it under **Used by**.

A new certificate version, **Redeploy** and a changed layout all mark the grant Pending and start a new deploy. A grant on a certificate with no version yet stays Pending until one exists.

Per grant, three icon buttons sit on the row:

- **Redeploy** pushes the current version again, even if nothing changed.
- **Edit layout** changes the grant's layout and steps.
- **Remove** stops CertForge pushing this certificate. What is already in Vault stays. You confirm by typing the certificate name.

### Drift and auto-remediation

A server grant can check the TLS endpoint a device serves and redeploy when it serves a different certificate. This catches a deploy that reported success but did not take effect, or a certificate someone replaced by hand.

**Set up.** In the grant form, open **Verify**, switch on **Verify the endpoint** and enter **Host** and **Port** (and **SNI** if the server name differs). **Check every** sets how often the endpoint is checked (5 minutes to 24 hours, default 1 hour), so how quickly drift is noticed. **Check after deploy** sets how long to wait after a successful deploy before the endpoint is checked (0 seconds to 10 minutes, default 15 seconds); raise it for a service that is slow to reload. For pfSense, TrueNAS, RouterOS and Authentik targets the host and port start from the target URL. PiKVM and GL.iNet Comet KVM targets start from the target's host with port `443`. For other targets, such as SSH, enter them yourself. Switch on **Auto-remediate** to redeploy on drift. Vault KV grants have no endpoint to verify.

**How it works.** The grant owns an external monitor whose expected certificate is the grant's certificate (see [Alerts](alerts.md#external-monitors)). Drift is found when the monitor sees a different leaf, so detection runs at the monitor's check interval. A successful deploy schedules a check after the grant's **Check after deploy** delay. Mismatches are ignored while a newer version is still pending.

**Check hook.** A device that can run a command when its certificate changes can ask for an immediate check instead of waiting for the interval. On the target's **Grants** tab, open a grant's **Check hook** and generate a token; it is shown once, with the URL and a `curl` example. Call `POST /hooks/v1/grants/{grantId}/check` with `Authorization: Bearer <token>` and the endpoint is checked right away (see [API](../reference/api.md#routes-outside-the-api)). Generating again rotates the token; **Revoke** removes it. The hook only queues a check, so a leaked token cannot read or change anything. It needs a verify endpoint.

| Status | Meaning |
|---|---|
| **Deployed** | The endpoint serves the grant's certificate. |
| **Drift** | The endpoint serves a different certificate. One `deployment.drift` audit event is recorded per episode. |
| **Failed** | A deploy failed, or auto-remediation gave up. |

With **Auto-remediate**, CertForge re-queues the deploy on drift, but not while one is pending. If the endpoint still serves the wrong certificate after the attempt cap on the same fingerprint (**Settings → Agents → Auto-remediation attempts**, 1 to 10, default 3), the grant fails with `auto-remediation did not take effect after N attempts` (N being the cap), and retries stop until the served certificate changes. Choose **Redeploy** to try again by hand.

**Permissions.** Adding, moving or removing the verify endpoint also needs `alerts:write`; other grant edits do not. The grant's monitor is read-only on the **Monitors** page (it shows a **Grant** badge) but can be deleted there. Removing the grant deletes the monitor.

Redeploy also exists for client grants. See [Clients](clients.md).

## Grant a certificate to a client

Agent targets are granted from the client, in its grant editor, together with a file layout and steps. A server target cannot be picked there. See [Clients](clients.md) and [Agents](agents.md#grants-and-reconcile).

## Layouts

The **Layouts** tab of **Delivery** shapes what an agent writes for a grant. **File layouts** (**New layout**) describe the files: path, format (PEM, DER, PKCS#12 or JKS), owner, group and mode. See [Agents](agents.md#file-layouts). Commands and restarts around a deploy are [Actions](#actions). A layout that grants use cannot be deleted.

## Actions

An **action** is one reusable step a grant runs around a deploy: reload a service, restart a firewall's services, call a webhook, check the served certificate. Define them under **Delivery → Actions**, then add them to a grant's **Steps** in the order you want. Actions replace the old hooks, the server grant post action and the per-grant pfSense restart setting.

The **Actions** tab is a library: an action is defined once and any number of grants can use it. A grant does not hold actions itself; its **Steps** pick from the library. Device actions (SSH, pfSense, PiKVM, GL.iNet, TrueNAS and RouterOS) have no target of their own: they run on the deploy target of the grant that uses them, so one action serves every grant of that target type. The step picker offers only the kinds that fit the grant. For PiKVM and GL.iNet Comet KVM grants, the grant form shows **Add restart step** while no restart step is set. It reuses any restart action of that kind, or creates one, and adds it as a post-deploy step in one click.

| Kind | What it does | Runs on | Accepts |
|---|---|---|---|
| **Command** (`exec`) | Runs an executable with arguments, no shell, if the agent's `CF_HOOK_ALLOW` lists it. The **Run once per host** switch makes it a merged step (see [Merging](#merging-steps-across-certificates)). | Agent | None |
| **Restart** (`restart`) | Restarts `docker:<container>` or `systemd:<unit>` if `CF_RESTART_ALLOW` lists it. | Agent | None |
| **SSH** (`ssh`) | Runs one command (up to 512 characters) over SSH, reusing the target's host, login and pinned host key. | CertForge server | SSH, PiKVM or GL.iNet Comet KVM target |
| **pfSense shell** (`pfsense_shell`) | Runs a shell command through the firewall's API. The API reports no exit status, so it counts as done once accepted. The user needs the diag command privilege. | CertForge server | pfSense target |
| **Restart PiKVM service** (`pikvm_restart`) | Restarts `kvmd-nginx` (default) or `kvmd-vnc` over SSH so the device serves the new certificate. | CertForge server | PiKVM target |
| **Restart GL.iNet nginx** (`glkvm_restart`) | Sends SIGHUP to nginx and waits until port 443 serves the deployed certificate. | CertForge server | GL.iNet Comet KVM target |
| **pfSense restart** (`pfsense_restart`) | Restarts the services that use the certificate: all, only the ones you list, or none. | CertForge server | pfSense target |
| **TrueNAS restart** (`truenas_restart`) | Restarts the TrueNAS web UI. | CertForge server | TrueNAS target |
| **RouterOS restart** (`routeros_restart`) | Re-binds the certificate to the configured RouterOS services. | CertForge server | RouterOS target |
| **HTTP** (`http`) | Sends a request. Method, URL, headers, secret headers, body and expected status (default 200 to 299). | CertForge server | None |
| **Notify** (`notify`) | Sends a message through a notification channel. | CertForge server | None |
| **Verify TLS** (`verify_tls`) | Connects to a host and port (SNI optional) and checks it serves the deployed certificate. | CertForge server | None |
| **Wait** (`wait`) | Pauses 1 to 300 seconds, for example while a service restarts. | CertForge server | None |

A device action reuses the grant's deploy target for its connection settings; the target's files and own commands are not used. A grant's steps must all run where the grant does: agent actions on a client grant, server actions on a server grant (a client grant with a deploy target runs agent actions only). A device action fits only grants whose target type is in its **Accepts** column. The API refuses an incompatible step, a group edit or a kind change that would leave a grant with one (422).

### Phases, timeout and optional

- **Pre-deploy** steps run before the certificate is written. A failure stops the deploy and nothing is installed.
- **Post-deploy** steps run after. A failure marks the deployment Failed with the files in place, and CertForge retries.
- **Timeout** is 1 to 3600 seconds.
- **Optional** records a failure but does not fail the deploy. It applies to server-run kinds only; agent kinds (Command, Restart) cannot be optional.

### Groups

A **group** (the **Groups** tab) is an ordered list of actions that a grant adds as one step. Groups cannot contain groups. A grant has at most 32 steps after groups are expanded, and the order is the run order within each phase. You cannot remove an action from a group, or delete it, in a way that leaves a grant with a step its client or target cannot run. Deleting an action or group that a grant or group uses is refused (409), and the message lists what uses it. Remove those references first.

### Merging steps across certificates

When several certificates deploy to the same host together, steps that do not depend on the certificate run once instead of once per certificate. A restart of the same service, for example, happens once after all the new files are in place. The action sheet shows a read-only **Runs once per host** badge (`batched` in the API) for actions that merge.

| Runs once per host (batched) | Runs per certificate |
|---|---|
| PiKVM, GL.iNet and TrueNAS restart, **Wait**, **SSH**, **pfSense shell**, agent **Restart** | **pfSense restart**, **RouterOS restart**, **Notify**, **Verify TLS** |
| **HTTP** with no `{{cert.*}}` or `{{grant.id}}` in the URL, headers or body | **HTTP** that uses those placeholders |
| **Command** with **Run once per host** on | **Command** without it |

A batched command gets no per-certificate `CF_*` variables, only those of the first grant that contributed. Turn the switch on only for scripts that do not need them. Pre-deploy steps never merge.

Each grant runs its post-deploy steps one by one until its first batched step. That step and everything after it form the grant's *tail*. Tails of grants on the same host are merged in grant-id order: a batched step whose action is already in the merged list is shared, and anything else goes in after the last shared step. Every grant keeps its own order. For example, grants A (wait, restart, verify) and B (restart, verify) run wait, restart, verify for A, verify for B.

- **Failure:** if a merged step fails, it fails every grant that contributed it, and their later tail steps are skipped. For a contributor where the step is optional, it is recorded as a warning and the tail continues. A failing per-certificate step affects only its own grant.
- **History:** a merged run is recorded once per contributing grant.
- **Completion:** a grant is marked deployed after its tail finishes.
- **Window:** for server-run targets, a job per target runs the merged tails within about 30 seconds of the first deploy in a window; grants that deploy later wait for the next window. An agent merges the grants it applies in one reconcile run.

### HTTP actions

The URL and body may contain `{{cert.name}}`, `{{cert.fingerprint}}`, `{{cert.notAfter}}` and `{{grant.id}}`; nothing else is expanded. The body is capped at 8 KiB. Values in **Secret headers**, such as `Authorization`, are stored encrypted and show **Stored** after saving. The request follows the same address policy as server-run targets: loopback and link-local hosts are refused unless **Allow loopback and link-local** is on (see [Options](#options)), and cloud-metadata addresses are always refused. Redirects are not followed.

### pfSense restart

A pfSense deploy never restarts services: add a **post-deploy pfSense restart** step to the grant, in the mode you want. Service keys are `webgui`, `openvpn:server:<id>`, `openvpn:client:<id>`, `ipsec`, `captiveportal:<zone>` and `package:<name>`. **Check usage** on a pfSense grant (`GET /orgs/{orgId}/grants/{id}/pfsense-usage`) asks the firewall which services use the certificate without changing anything.

### Run history

Every step is recorded: what ran, its phase, exit code or status, output (8 KiB) and duration. Client grants show them on the client's **Hooks** tab. Server grants show them on the target's **Hook runs** tab. A step that never ran, because an earlier pre-deploy step failed, is not recorded.

### Upgrading

This release removes the `/hooks` API: use `/actions` and `/action-groups`, and send a grant's `steps` (`[{"action": id}, {"group": id}]`) instead of `hookIds`, `postAction` and `targetOptions.pfsenseRestart`. Migration 00033 converts existing hooks (ids kept), post actions and pfSense restart settings into actions and steps. Backups taken before migration 00033 still restore.

Migration 00034 makes restarts explicit actions. The pfSense target's `restartServices` field is gone and PiKVM deploys no longer run `systemctl restart kvmd-nginx`. Existing pfSense and PiKVM grants get a post-deploy restart step added automatically, so nothing changes at first; edit or remove those steps as you like.

Migration 00040 removes the `targetId` from device actions, because they now run on the grant's own target. A grant step whose action named a different host than the grant's target is removed, and each removal is logged as an `action.step_removed` audit event. Review those grants and add the step back if you still want it. Create PiKVM and GL.iNet restart steps with **Add restart step**. Clients that use `targetId` in API calls must drop it.

## Saved credentials

A saved credential holds a login once so many targets can use it. When the same SSH key or router password is on ten hosts, you rotate it in one place.

1. Open **Delivery → Credentials** and select **Add credential**.
2. Enter a **Name** and pick a **Kind**. The kind is fixed once the credential exists.
3. Fill in its fields and select **Save credential**.

| Kind | Fields | Accepted by |
|---|---|---|
| SSH | Username, plus a password, a private key (pasted or uploaded) with its key passphrase if protected, or both. Keys are checked on save | SSH, PiKVM, GL.iNet Comet KVM |
| Password | Username and password | SSH, PiKVM, GL.iNet Comet KVM, pfSense Plus, MikroTik RouterOS, REST API |
| API key | API key, optional username | TrueNAS SCALE |
| Token | A single secret (a token, or a password for a device with no username) | Authentik, REST API |

In a target, pick the credential under **Credential**. The fields it supplies are hidden and come from the credential at deploy time. Attaching a credential removes the target's own stored secrets. Pick **Enter manually** to detach it and type the login again. A target's detail sheet links to the credential it uses.

**What the credential supplies.** While a credential is attached, the fields it supplies (username, password, private key, key passphrase, API key or token, depending on the kind) stay on the target form but are shown disabled and read-only. Edit them on the credential, or detach it.

Editing a credential redeploys nothing. Server targets use the new value on their next deploy, and agents that use it get it on their next sync. **Used by** counts the targets that use a credential. A credential in use cannot be deleted; detach it from those targets first.

Permissions:

- `deploycreds:read` lists credentials. Viewers and up have it.
- `deploycreds:write` adds, edits and deletes them. Org admins and admins have it; operators do not.
- Attaching a credential to a target, or changing the URL, host, port or pinned host key of a target that uses one, also needs `deploycreds:write`. Without it the **Credential** select and **Save** are disabled.
- A global admin can show a stored value with the eye button (`deploycreds:reveal`). This is audited.

## Secrets

A type can mark some settings as secret. Secret settings are stored encrypted and are never shown again. The form shows **Stored** with Replace and Remove once one is set. Leave it untouched to keep it. Neither shipped type has a secret setting today.

If you change a URL while keeping a stored secret, the save is refused with "re-enter the secret". A stored credential never moves to a new destination on its own.

## Options

| Setting | What it does | Default |
|---|---|---|
| **Allow loopback and link-local** (`notifications.allowLoopbackUrls`) | Lets server-run targets use loopback and link-local URLs. Cloud-metadata addresses are always refused. | Off |

Agent-run targets may always use loopback and link-local addresses. The setting is under **Settings → Integrations → Notifications**. See [the configuration reference](../reference/configuration.md#notifications-section).

## Trusting a private CA

Some forms have a CA certificate field for a server whose HTTPS certificate does not chain to a public root: pfSense, TrueNAS, RouterOS, Authentik and REST API targets, AD CS and custom ACME CAs, Vault, and ntfy, Home Assistant and webhook channels. The field holds one or more PEM certificates, added to the system roots. Each way below adds the certificates the field does not already hold, so a root and an intermediate can come from different places. Clear the field to start over.

- **Paste** the PEM text. The summary under the field lists each certificate's common name and expiry, and warns about text that is not a certificate. The server checks the field again on save.
- **Upload** a `.pem`, `.crt`, `.cer` or `.der` file. A DER file is converted to PEM in the browser.
- **Fetch from server** reads the chain the server presents and lets you pick the certificates to add; the topmost CA is picked by default. It uses the form's URL, or a `host:port` you type. CertForge connects from its own server under the same address policy as server-run targets (see [Options](#options)), so a host only an agent can reach will not answer. It needs `delivery:write` or `cas:write`. This is trust on first use: anything between CertForge and the server could present its own chain, so compare the SHA-256 fingerprint with the one the server shows on its own console or web UI before you save.
- **From saved CA** copies the certificate of a CA in this organization, such as a Built-in CA, a Vault PKI CA or an AD CS CA. It is a copy: pick the CA again after it rotates to a new root.

## Common problems

**The Save button on a target is disabled.** The target would send the private key and you lack `keys:export`. Ask a global admin, or turn **Include private key** off.

**A server grant stays Pending.** The certificate has no version yet, or a deploy is queued or being retried. Issue the certificate first. If it stays Pending, hover the status for an error.

**A server grant shows Failed.** Hover the chip for the reason. Common causes are an unreachable Vault, a token without `create` and `update` on `<mount>/data/<path>`, or a wrong **Mount**. Fix the cause, then select **Redeploy**. See [Vault](vault.md#policy-needs).

**"Deploy target not found."** The link points at a target that was deleted. Reload the list.

**A grant is refused with a path conflict (409).** Another grant of this target renders the same Vault path. Add `{name}` or `{cert}` to **Path**.

**Layout choice is grayed out on a server grant.** It holds a non-PEM file. Pick a PEM-only layout.

**Delete is disabled on a target.** Grants still use it. The tooltip gives the count.

## See also

- [Agents](agents.md) for the agent side of Traefik, layouts and actions
- [Vault](vault.md) for the connection a Vault KV target uses
- [Alerts](alerts.md) for `deploy.failed` and `deploy.drift` events
- [Certificates](certificates.md)
