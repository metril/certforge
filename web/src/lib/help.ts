export type Help = { text: string; learnMore?: `${string}.md#${string}` };

export const DOCS_BASE: string =
  (import.meta.env.VITE_DOCS_BASE as string | undefined) ?? 'https://github.com/metril/certforge/blob/main/docs/';

export function docsHref(ref: string): string {
  return DOCS_BASE + ref;
}

export function firstSentences(text: string, n: number): string {
  // Split only where punctuation is followed by whitespace, so "Zone.DNS" stays one word.
  return text.trim().split(/(?<=[.!?])\s+/).slice(0, n).join(' ');
}

// One entry per field id. At most two short sentences. Later tasks add entries here.
export const help = {
  'login.password': { text: 'The local admin password set during first-run setup.' },
  'login.sso': {
    text: 'Signs you in through your organization’s identity provider.',
    learnMore: 'reference/configuration.md#authentication',
  },
  'login.breakGlass': { text: 'The local admin password, for when single sign-on is unavailable.' },
  'setup.adminPassword': { text: 'Break-glass login for the local admin. Use at least 12 characters.' },
  'setup.token': { text: 'This server was started with a setup token (CF_SETUP_TOKEN or CF_SETUP_TOKEN_FILE). Enter it to claim the server.', learnMore: 'guide/getting-started.md#first-run-setup-wizard' },
  'setup.baseUrl': { text: 'The address people and agents use to reach CertForge. Links in notifications use it.' },
  'setup.kek': {
    text: 'CertForge encrypts private keys with a key from its environment. It must load before setup can finish.',
    // Adaptation (preflight D7): docs/reference/configuration.md already has a
    // "## First-run setup wizard" heading; point at it instead of adding a
    // near-duplicate "## First-run setup" heading (GitHub would slug the
    // second one "-1" and break this anchor).
    learnMore: 'guide/getting-started.md#first-run-setup-wizard',
  },
  'setup.orgSlug': { text: 'Short name used in URLs. Lowercase letters, digits, and hyphens.' },
  'flow.lane.issuers': { text: 'CAs, ACME accounts and DNS credentials that sign or prove control for certificates.' },
  'flow.lane.certificates': { text: 'Certificates, problems first. Select one to trace it to its issuer, delivery and clients.' },
  'flow.lane.delivery': { text: 'Layouts, targets and hooks that write a certificate to its destination.' },
  'flow.lane.clients': { text: 'Hosts that receive certificates through an agent.' },
  'flow.lane.alerts': { text: 'Channels that hear about certificate events.' },
  'flow.map': { text: 'Follows each certificate from its issuers through delivery to its clients. Select a node for its path, details, Renew and Redeploy.' },
  'status.pending': { text: 'Waiting for its first certificate, or for a manual DNS step.' },
  'status.active': { text: 'Holds a valid certificate and renews on schedule.' },
  'status.failed': { text: 'The last attempt failed. CertForge retries with backoff.' },
  'status.expired': { text: 'The current certificate is past its expiry date.' },
  'status.revoked': { text: 'The certificate was revoked and will not renew.' },
  'cert.validity': { text: 'Bar spans issue to expiry. Hatching marks the renewal window; the notch is now.' },
  'ca.type': {
    text: 'ACME proves control to a CA; Built-in CA and Vault PKI sign directly. EAB stored: the CA requires an external account binding.',
    learnMore: 'guide/issuers.md#model',
  },
  'ca.typeLocked': { text: 'The type cannot change after creation.' },
  'ca.import': {
    text: 'Use an existing issuing certificate and key instead of generating a root. Imported CAs cannot rotate.',
    learnMore: 'guide/issuers.md#import',
  },
  'ca.vaultPki': {
    text: 'Vault signs with this mount and role. The connection is set in Settings → Integrations.',
    learnMore: 'guide/vault.md#pki',
  },
  'ca.adcs': {
    text: 'Enrolls leaves from Microsoft AD CS through the Certificate Enrollment Policy and Enrollment web services with a service account. Revocation is manual in AD CS.',
    learnMore: 'guide/issuers.md#active-directory-certificate-services',
  },
  'ca.adcsLoad': { text: 'Reads the templates the policy publishes, with the settings above. Ones the account cannot use are disabled.' },
  'ca.adcsTest': {
    text: 'Reads the enrollment policy with these settings and checks the template by the rules used on save.',
    learnMore: 'guide/issuers.md#load-templates-and-test',
  },
  'ca.preset': { text: 'Presets fill in the directory URL. Custom takes any ACME server.' },
  'ca.directoryUrl': { text: 'The ACME directory endpoint of the CA.' },
  // Renamed from 'ca.trustBundle' (task 3): that key now names the private
  // CA detail sheet's own trust-bundle download, a different field.
  'ca.importTrustBundle': { text: 'PEM roots for a private ACME server, such as step-ca or Pebble.' },
  // CA bundle input (every pem-bundle field).
  'sshFiles.content': { text: "Which bytes go in the file: a certificate part or a file name from the grant's layout." },
  'sshFiles.needsKey': { text: 'This file includes the private key, so the target must be allowed the key.' },
  'secret.privateKeyUpload': { text: 'A PEM private key file (id_ed25519, .pem, .key), not passphrase-protected. It replaces what is here.' },
  'caBundle.upload': { text: 'A PEM or DER certificate file (.pem, .crt, .cer, .der). It is added below what is already here.' },
  'caBundle.fetch': { text: 'Reads the chain the server presents. CertForge connects from its own server, so a host only an agent can reach will not answer.' },
  'caBundle.tofu': {
    text: "Trust on first use: anything in between could present its own chain. Compare each SHA-256 fingerprint with the server's own before adding it.",
    learnMore: 'guide/delivery.md#trusting-a-private-ca',
  },
  'caBundle.saved': { text: "Copies the CA's current certificate here. Pick it again after the CA rotates." },
  'hostKey.fetch': { text: 'Reads the key the SSH server presents. CertForge connects from its own server, so a host only an agent can reach will not answer.' },
  'hostKey.tofu': {
    text: "Trust on first use: anything in between could present its own key. Compare the fingerprint on the device with ssh-keygen -lf on its host key.",
  },
  'ca.eab': { text: 'External account binding ties orders to your account at the CA. Some CAs require it.' },
  'ca.resolvers': { text: 'Propagation-check DNS servers: host[:port] or a DoH URL (https://cloudflare-dns.com/dns-query) for networks that intercept port 53. Empty uses system resolvers.' },
  // Task 3: private CA detail sheet.
  'ca.expiry': { text: 'When the issuing certificate expires. Leaf certificates never outlive it.', learnMore: 'guide/issuers.md#model' },
  'ca.trustBundle': { text: 'Install on clients so they trust certificates from this CA.', learnMore: 'guide/issuers.md#trust' },
  'ca.retiredNoCrl': { text: 'No CRL for this issuer. CRL is off or the base URL is unset.', learnMore: 'guide/issuers.md#crl' },
  'ca.crl': { text: "Revocation list served without sign-in. Each leaf points at its own issuer's list.", learnMore: 'guide/issuers.md#crl' },
  'ca.retired': {
    text: "Earlier issuing certificates, kept until their last leaf expires. Click to copy that issuer's CRL URL.",
    learnMore: 'guide/issuers.md#rotation',
  },
  'ca.rotate': { text: 'Issues a new intermediate from the held root. Existing certificates stay valid.', learnMore: 'guide/issuers.md#rotation' },
  'ca.rotateImported': { text: 'Imported CAs have no root key here, so they cannot rotate.', learnMore: 'guide/issuers.md#import' },
  'account.email': { text: 'The CA sends expiry and policy notices here.' },
  'account.status': { text: 'Status is reported by the CA; only valid accounts can order certificates. The CA sends expiry and policy notices to the account email.' },
  'dns.provider': { text: 'The DNS host serving your zone; TXT records are written there. Used by counts certificates and defaults using it.' },
  'dns.authMethod': { text: 'Some providers accept more than one kind of credential. Pick the one you have; only its fields are shown.' },
  'dns.usedBy': { text: 'Certificates and issuance defaults whose verification rules use this credential.' },
  'dns.test': { text: 'Creates and removes a test TXT record in the zone.' },
  'settings.orgs': {
    text: 'Organizations separate certificates, credentials and access. Sites are filters inside an org.',
    learnMore: 'reference/configuration.md#general',
  },
  'settings.issuanceChecks': {
    text: 'Apply to every org. Staging CAs are counted but never blocked.',
    learnMore: 'reference/configuration.md#issuance',
  },
  'settings.vault': {
    text: 'Connection used by Vault PKI CAs and Vault KV targets. OpenBao speaks the same API but is untested.',
    learnMore: 'guide/vault.md#openbao',
  },
  'vault.test': {
    text: "Logs in with the values in the form and reports the token's lifetime. Nothing is saved.",
    learnMore: 'guide/vault.md#integrations',
  },
  'vault.approle': {
    text: 'Role ID and secret ID from an AppRole with the policies in the docs.',
    learnMore: 'guide/vault.md#approle',
  },
  'vault.transitKek': {
    text: "The encryption key lives in this Vault's Transit engine. Set by environment variables.",
    learnMore: 'guide/vault.md#transit-kek',
  },
  'org.slugPermanent': { text: 'Slugs are part of every URL, so they never change.' },
  'org.deleteCascade': { text: 'Its issuance defaults and revoked-key history are removed with it.' },
  // Task 7: the Encryption key card. Replaces the now-deleted KekStatus and
  // its own 'backup.kek' entry (no longer referenced by any component).
  'keys.kind': {
    text: 'Static: a key from the environment. Vault Transit: the key never leaves Vault.',
    learnMore: 'operations/key-management.md#encryption-key-rotation',
  },
  'keys.canary': {
    text: 'Proves the active key decrypts a known value.',
    learnMore: 'operations/key-management.md#encryption-key-rotation',
  },
  'keys.previous': {
    text: 'Older keys still accepted for reading. Re-encrypt, then remove them from the environment.',
    learnMore: 'operations/key-management.md#encryption-key-rotation',
  },
  'keys.rewrap': {
    text: 'Re-encrypts every secret with the active key. Resumes where it stopped.',
    learnMore: 'operations/key-management.md#re-encryption',
  },
  'keys.rewrapNoPrevious': {
    text: 'Nothing to re-encrypt: no older key is set.',
    learnMore: 'operations/key-management.md#re-encryption',
  },
  'keys.removeOld': { text: 'Delete CF_KEK_PREVIOUS from the environment and restart.', learnMore: 'operations/key-management.md#encryption-key-rotation' },
  'defaults.caId': { text: 'CA used when a certificate does not pick one.' },
  'defaults.accountId': { text: 'ACME account used to order from that CA.' },
  // Task 4: the account field is disabled for a private effective CA.
  'defaults.accountPrivate': { text: 'ACME accounts do not apply to private CAs.', learnMore: 'guide/certificates.md#private-ca-issuance' },
  'defaults.keyType': { text: 'Key algorithm for new certificates. EC P-256 is small and widely supported.' },
  'defaults.renewPolicy': {
    text: 'Days: renew this many days before expiry. Percent: renew once this share remains, never before half the lifetime.',
    learnMore: 'reference/configuration.md#issuance-defaults',
  },
  'defaults.useAri': { text: 'Let the CA suggest the renewal window (ACME Renewal Information).' },
  'defaults.preferredChain': { text: 'Common name of the root to prefer when the CA offers several chains.' },
  'defaults.reuseKey': { text: 'Keep the same private key across renewals. Needed for key pinning.' },
  'defaults.mustStaple': { text: 'Ask the CA to set OCSP Must-Staple. Only use it if every server staples.' },
  'defaults.propagationSeconds': { text: 'How long to wait for TXT records to reach every nameserver.' },
  'defaults.resolvers': { text: 'Propagation-check DNS servers: host[:port] or a DoH URL (https://cloudflare-dns.com/dns-query) for networks that intercept port 53. Empty uses system resolvers.' },
  'defaults.inherit': {
    text: 'Most specific wins: Certificate > Organization > Global. Changes apply at each certificate’s next renewal.',
    learnMore: 'reference/configuration.md#issuance-defaults',
  },
  'cert.names': {
    text: 'Paste names separated by commas, spaces, semicolons, or new lines. Wildcards need DNS verification.',
    learnMore: 'guide/certificates.md#names',
  },
  'cert.cn': { text: 'Shown as the subject of the certificate. Drag a name here or use its crown button.', learnMore: 'guide/certificates.md#names' },
  'cert.wildcardMarker': {
    text: 'A wildcard can only be proven with DNS verification (dns-01 or manual-dns), never HTTP-01.',
    learnMore: 'guide/certificates.md#names',
  },
  'cert.ipMarker': {
    text: 'IP address names cannot be validated yet: DNS verification cannot prove an IP, so a certificate that lists one is refused.',
    learnMore: 'guide/certificates.md#names',
  },
  // Fix round 1 (review): the list column needs its own key — `cert.names`
  // is wizard copy about pasting names into the create-certificate step
  // (Task 12), not what a read-only SANs column means.
  'cert.nextRenew': { text: 'When CertForge next tries to renew. ARI can move it earlier.' },
  'cert.managed': {
    text: 'Renewed outside CertForge. Upload each new version yourself.',
    learnMore: 'guide/certificates.md#unmanaged-certificates',
  },
  'cert.renewUnmanaged': { text: "Managed externally, so CertForge doesn't renew or edit it. Upload a new version instead." },
  'cert.allowOlder': { text: 'The uploaded certificate expires before the current version. Turn this on to replace it anyway, for example to roll back.' },
  'cert.uploadVersion': { text: 'Becomes the current version. Grants deploy it on their next sync.' },
  'cert.ari': {
    text: "The CA's suggested renewal window. CertForge renews inside it when that is earlier.",
    learnMore: 'guide/certificates.md#ari',
  },
  'status.column': {
    text: 'Status is the certificate\'s own state. Under each name: common name, CA, grants and other names.',
  },
  'rules.method': { text: 'How each rule proves control of its names. One certificate can mix methods.', learnMore: 'guide/challenges.md#mixing-methods' },
  'rules.match': { text: 'Name pattern. The first matching rule wins; * matches everything.' },
  'rules.credential': { text: 'DNS credential that writes the _acme-challenge TXT record.' },
  'rules.propagation': { text: 'Seconds to wait for the TXT record to spread. Empty uses the default.' },
  'rules.cnameAlias': { text: 'Zone that _acme-challenge is delegated to by CNAME.', learnMore: 'guide/challenges.md#cname-delegation' },
  'rules.coverage': { text: 'Which rule and method prove each name. Names without one block issuing.' },
  'rules.http01': { text: 'The CA fetches a token over port 80. Wildcard names need a DNS method.', learnMore: 'guide/challenges.md#http-01' },
  'rules.tlsalpn01': { text: 'The CA connects on port 443 and an agent answers. Wildcard names need a DNS method.', learnMore: 'guide/challenges.md#tls-alpn-01' },
  'flow.issuer': { text: 'Keep only certificates from these issuers and everything downstream.' },
  'flow.client': { text: 'Keep only the paths that reach these clients.' },
  'rules.via': { text: 'CertForge server: it answers on /.well-known/acme-challenge/. Agent: a client answers on its host.', learnMore: 'guide/challenges.md#http-01' },
  'rules.client': { text: 'Agent that answers the challenge. Only clients that serve this method are listed, unless a webroot is set.', learnMore: 'guide/agents.md#challenge-serving' },
  'rules.webroot': { text: 'Absolute directory on the client. The agent writes the token there instead of serving it.', learnMore: 'guide/agents.md#challenge-serving' },
  'rules.globalAgentDisabled': { text: "Agent methods need an org's own clients, which global defaults don't have. Set this per certificate or org instead." },
  'rules.catchAll': { text: 'Rules that certificates fall back to when none of their own match.' },
  // Task 4: the wizard's Verification step, when the effective CA is private.
  'wizard.verificationNotNeeded': {
    text: 'Private CAs sign without proving control of the names.',
    learnMore: 'guide/certificates.md#private-ca-issuance',
  },
  'wizard.verificationNeeded': { text: 'ACME CAs need each name proved. The CA chosen in Options decides this.' },
  'attempt.retry': { text: 'Failed attempts back off from 5 minutes up to 24 hours. Rate limits use the CA’s retry time.' },
  'attempt.caa': {
    text: 'CertForge checks that CAA records allow this CA before ordering. The CA checks again.',
    learnMore: 'guide/certificates.md#caa',
  },
  'attempt.rateLedger': {
    text: 'Local counts per CA, so a limit is caught before the CA refuses.',
    learnMore: 'guide/certificates.md#rate-limits',
  },
  'rateLedger.enforced': { text: 'Staging CAs are counted but never blocked.' },
  'manual.records': { text: 'Add these TXT records at your DNS host, then confirm. CertForge checks them before asking the CA.', learnMore: 'guide/challenges.md#manual-dns' },
  'download.format': {
    text: 'PEM and DER suit most servers; PKCS#12 and JKS bundle the key for Windows and Java.',
    learnMore: 'guide/certificates.md#downloads',
  },
  'download.parts': { text: 'fullchain is the certificate plus intermediates, which most servers want.' },
  'download.derParts': { text: 'DER holds one item per file. fullchain and combined exist only as PEM.' },
  'download.key': { text: 'Private key downloads are recorded in the audit log.' },
  'download.password': {
    text: 'Protects the file. It is never stored or logged, so copy it before downloading.',
    learnMore: 'guide/certificates.md#export-passwords',
  },
  'download.ownPassword': { text: 'Off generates a 24-character password. JKS needs at least 6 characters.' },
  'download.encoding': { text: 'Modern uses AES and SHA-256. Legacy uses 3DES for old Windows and Java.' },
  'download.alias': { text: 'Name of the key entry in the keystore. Empty uses the certificate name.' },
  'download.noKey': { text: 'This version has no stored private key, so only certificate parts are available.' },
  'cert.versions': { text: 'Every certificate issued for this entry. The dashed segment is the successor.' },
  // Task 5: revoking a private-CA certificate version.
  'version.revoke': { text: "Adds this version to the CA's revocation list. It cannot be undone.", learnMore: 'guide/issuers.md#revocation' },
  'version.revokeReason': {
    text: 'Recorded in the CRL entry. Use Key compromise if the private key leaked.',
    learnMore: 'guide/issuers.md#revocation',
  },
  'overview.horizon': {
    text: 'One tick per certificate at its expiry, colored by state. Drag across the strip to list a range.',
    learnMore: 'guide/overview.md#overview',
  },
  'overview.page': { text: 'Certificate health at a glance: status counts, what needs attention, upcoming expiries and recent activity.', learnMore: 'guide/overview.md#overview' },
  'overview.attention': { text: 'Expired, waiting on you, failing, overdue, not deployed or offline, most urgent first.', learnMore: 'guide/overview.md#overview' },
  'attention.monitor': { text: 'An external monitor sees the wrong certificate or cannot connect.', learnMore: 'guide/alerts.md#states' },
  'cert.deployments': { text: 'One row per client or agentless target holding this certificate, with the version installed there.', learnMore: 'guide/agents.md#grants-and-reconcile' },
  'overview.activity': { text: 'The last 20 audit events here. Open one to see what changed.', learnMore: 'guide/audit.md#audit-log' },
  'user.source': { text: 'The identity provider that signed the user in, or Local for the break-glass admin.' },
  'user.groups': { text: 'Groups from the user’s last single sign-on. Group bindings match these.' },
  'user.status': { text: 'Disabling signs the user out everywhere and stops their API keys.', learnMore: 'reference/configuration.md#access' },
  'user.self': { text: 'You can’t disable your own account.' },
  'binding.subjectType': { text: 'Who gets the role: a user, a group from single sign-on, or an API key.' },
  'binding.group': { text: 'The group name exactly as the identity provider sends it in the groups claim.', learnMore: 'reference/configuration.md#authentication' },
  'binding.role': { text: 'Viewer reads, auditor also reads the audit log, operator issues and edits certificates. Org admin runs one org; admin runs everything.' },
  'binding.scope': { text: 'One org, or All orgs for a global role. Changes apply on the next request.' },
  'binding.userDisabled': { text: 'You need bindings:write to add user bindings.' },
  'binding.groupDisabled': { text: 'Only a global admin can add group mappings.' },
  'binding.apikeyDisabled': { text: 'You need apikeys:write to add API key bindings.' },
  'binding.apikey': { text: 'Narrows what the key can do; it never goes beyond its creator.' },
  'auth.redirectUri': { text: 'Register this exact URI for the CertForge client at your identity provider.', learnMore: 'reference/configuration.md#authentication' },
  'auth.groupMappings': { text: 'Give every member of an identity provider group a role. Same as a group binding in Access.' },
  'apikey.scopes': {
    text: 'What the key may do; never more than you can do in its scope. Greyed-out permissions are outside your role.',
    learnMore: 'guide/access.md#api-keys',
  },
  'apikey.org': { text: 'Limit the key to one org, or All orgs for a key that follows your global role.' },
  'apikey.expiry': { text: 'The key stops working after this. Revoke it any time.' },
  'apikey.prefix': { text: 'The public part of the token. Match it against logs and scripts.' },
  'apikey.status': { text: 'Keys also stop working when their creator is disabled.' },
  'apikey.secretOnce': { text: 'Copy it now; it is never shown again. Only its hash is kept, so a lost key needs a new one.' },
  'orgs.allOrgs': { text: 'Every org you can read, in one view. Switch to one org to make changes.' },
  'audit.chain': { text: 'Every event is linked to the previous one with a keyed hash. Verified means nothing was edited or removed.', learnMore: 'guide/audit.md#audit-log' },
  'audit.chainBroken': { text: 'An event no longer matches its hash: the log was altered outside CertForge.', learnMore: 'guide/audit.md#audit-log' },
  'audit.actor': { text: 'The user or API key that acted; system for scheduled work.' },
  'audit.ip': { text: 'Client address, taken from X-Forwarded-For only behind a trusted proxy.' },
  'audit.exportError': { text: 'A query failed partway through the export; the downloaded file is missing events after that point. Try again, or narrow the filters.' },
  'audit.missingEvent': { text: "The linked event doesn't exist, or your role can't read it." },
  'audit.exportTruncated': { text: 'The export hit the 100,000-row cap; narrow the filters to get every matching event.' },
  'client.connection': { text: 'Online means the agent is connected or pulled within the offline threshold. Offline clients catch up when they reconnect or pull.', learnMore: 'guide/agents.md#common-problems' },
  'client.status': { text: 'Pending is not yet enrolled or waits on a new token; Active holds an agent certificate. Revoked is refused but kept for its history.' },
  'deploy.pending': { text: 'Waiting for the agent to install the current version.' },
  'deploy.ok': { text: 'The agent installed the current version and the files still match.' },
  'deploy.failed': { text: 'The agent reported an error. It tries again on the next change or redeploy.' },
  'deploy.drift': { text: 'Files on the host changed or went missing after the deploy.', learnMore: 'guide/agents.md#drift' },
  'client.name': { text: 'Unique in this org. Shown in lists and audit events.' },
  'client.site': { text: 'Sites group clients for filtering. They never limit access.' },
  'client.agentVersion': { text: 'certforge-agent version the host reported when it last connected.' },
  'client.drift': { text: 'Grants whose files on the host no longer match, and grants whose last deploy failed.', learnMore: 'guide/agents.md#drift' },
  'client.lastSeen': { text: 'Last connection, heartbeat or report from the agent.' },
  'client.token': { text: 'Single use and shown only now. Start the agent with it before it expires.', learnMore: 'guide/clients.md#enrollment' },
  'client.snippet': { text: 'Runs the agent with a volume for its identity. Edit CF_WRITE_ALLOW and the mount to match your deploy directory.', learnMore: 'guide/agents.md#running-with-docker' },
  'client.waiting': { text: 'The agent enrolls with the token, then connects once an administrator approves it, if approval is required. This updates by itself.', learnMore: 'guide/clients.md#approval' },
  'client.agentCert': { text: 'The agent’s own identity certificate. It renews itself at two thirds of its lifetime.', learnMore: 'guide/clients.md#enrollment' },
  'client.capabilities': { text: 'Features the agent reported, such as traefik and hooks.' },
  'client.reenroll': { text: 'Issues a new token and disconnects the agent until it enrolls again. Use it after rebuilding the host.', learnMore: 'guide/clients.md#enrollment' },
  'client.revoke': { text: 'Refuses the agent’s certificate and closes its connection. Files already on the host stay; grants still waiting for removal are dropped.' },
  'client.delete': { text: 'Only revoked clients, or clients that never enrolled, can be deleted.' },
  'grant.certificates': { text: 'Pick one or more certificates. Each becomes its own grant with the settings below.', learnMore: 'guide/agents.md#grants-and-reconcile' },
  'grant.delivery': {
    text: 'Push sends changes at once over the connection. Pull waits for the agent’s schedule or a manual certforge-agent pull, and shows a warning for the delay.',
    learnMore: 'guide/agents.md#pull-mode',
  },
  'grant.pullWarning': {
    text: 'Pull grants get no push from the server. With CF_AGENT_PULL_INTERVAL=0 they deploy only when the agent reconnects or runs pull.',
    learnMore: 'guide/agents.md#pull-mode',
  },
  'grant.restartStep': { text: 'A deploy only writes the certificate, so a restart step must follow it. For PiKVM and Comet, Add restart step creates and adds it.', learnMore: 'guide/delivery.md#actions' },
  'grant.layout': { text: 'Files the agent writes, built from PEM parts.', learnMore: 'guide/agents.md#file-layouts' },
  'grant.target': { text: 'What the agent does besides writing files, such as updating Traefik.', learnMore: 'guide/delivery.md#traefik' },
  'grant.targetOptions': { text: "Per-grant settings for this target type, e.g. Traefik's default certificate." },
  'grant.defaultCert': { text: 'Serves when no SNI matches.' },
  'grant.autoRemediate': { text: 'On drift, reinstall the files automatically instead of only reporting it.', learnMore: 'guide/agents.md#drift' },
  'grant.verifyInterval': { text: 'How often CertForge checks the endpoint, so how fast drift is noticed.', learnMore: 'guide/delivery.md#drift-and-auto-remediation' },
  'grant.checkHook': { text: 'A device can POST to this URL with the token to have the endpoint checked right away, instead of at the next interval. It cannot read or change anything.', learnMore: 'guide/delivery.md#drift-and-auto-remediation' },
  'grant.verifyDelay': { text: 'How long to wait after a deploy before checking the endpoint. Raise it for a service that is slow to reload; too early a check reports drift.', learnMore: 'guide/delivery.md#drift-and-auto-remediation' },
  'grant.verify': { text: 'CertForge checks on the chosen interval that this TLS endpoint serves the deployed certificate.', learnMore: 'guide/delivery.md#drift-and-auto-remediation' },
  'grant.autoRemediateServer': { text: 'When the endpoint serves a different certificate, redeploy automatically; stops after the attempt cap in Settings → Agents.', learnMore: 'guide/delivery.md#drift-and-auto-remediation' },
  'grant.files': { text: 'Expected digests come from the server; installed ones from the agent’s last report.', learnMore: 'guide/agents.md#drift' },
  'grant.forceRemove': { text: 'Deletes the grant now and leaves any files on the host for the agent to clean up later. Use it when the agent is gone for good.' },
  // Task 8: agentless targets and their grants (grant.serverTarget disables
  // an agentless target in the client grant sheet; serverDeployment.status
  // covers ServerDeploymentChip).
  'grant.serverTarget': { text: 'Agentless targets need no client. Grant them from the target’s detail.', learnMore: 'guide/delivery.md#runs-on' },
  'serverDeployment.status': {
    text: 'Pending is queued and Deployed is written. Failed shows the error, and Redeploy retries.',
    learnMore: 'guide/delivery.md#vault-kv',
  },
  'deploy.agentless': { text: 'No agent or client. The CertForge server deploys straight to the target.', learnMore: 'guide/delivery.md#runs-on' },
  'deploy.installed': { text: 'Whether the newest issued version of this certificate is installed there. For agents, also how many files match.' },
  'deploy.redeploy': { text: 'Asks the agent to reinstall the current version and report again.' },
  'target.type': { text: 'What the target updates. Its fields come from the type’s schema.', learnMore: 'guide/delivery.md#add-a-deploy-target' },
  'target.runsOn': { text: 'CertForge server: it pushes each version itself. Agent: a client on the host does it.', learnMore: 'guide/delivery.md#runs-on' },
  // 7B Task 1 (R12): the type segment's own disabled hint when a type can
  // only run one way, and the runs-on control's hint once a target exists
  // (immutable after create — Shared contracts, R3).
  'target.runsOnForced': { text: 'This type can only run here.', learnMore: 'guide/delivery.md#runs-on' },
  'target.runsOnLocked': { text: 'Fixed once the target exists. Create a new target to change it.', learnMore: 'guide/delivery.md#runs-on' },
  'target.secrets': { text: 'Secret fields are stored encrypted and never shown again. Leave one untouched to keep it.', learnMore: 'guide/delivery.md#secrets' },
  'target.vaultKv': { text: 'CertForge writes the files to Vault KV itself. No client is involved.', learnMore: 'guide/delivery.md#vault-kv' },
  'target.authentik': { text: 'CertForge pushes the certificate and key into Authentik’s keypair store itself. No client is involved.', learnMore: 'guide/delivery.md#authentik' },
  'target.ssh': { text: 'CertForge connects over SSH, writes the files and runs your commands itself. The host key is pinned; get it with ssh-keyscan.', learnMore: 'guide/delivery.md#ssh' },
  'target.pikvm': { text: "CertForge logs in over SSH and writes kvmd's nginx certificate and key; rw/ro is handled. A restart step restarts kvmd-nginx.", learnMore: 'guide/delivery.md#pikvm' },
  'target.glkvm': { text: "CertForge logs in over SSH and writes the GL.iNet Comet KVM's certificate and key; no remount is needed. A restart step restarts its nginx.", learnMore: 'guide/delivery.md#glinet-comet-kvm' },
  'target.pfsense': { text: 'CertForge logs in to the pfSense Plus REST API and updates the named certificate in place, so WebGUI and VPN references keep working.', learnMore: 'guide/delivery.md#pfsense-plus' },
  'target.truenas': { text: 'CertForge imports the certificate into TrueNAS SCALE 25.10+ over its API and can make it the web UI certificate. Older CertForge certificates are removed.', learnMore: 'guide/delivery.md#truenas-scale' },
  'target.routeros': { text: 'CertForge uploads the certificate over SCP, imports it through the REST API and binds it to the chosen services. The SSH host key is pinned.', learnMore: 'guide/delivery.md#mikrotik-routeros' },
  'target.rest': { text: 'CertForge runs your ordered HTTP steps: log in, upload the certificate, verify. A Token credential fills the secret, so a password-only device works.', learnMore: 'guide/delivery.md#rest-api' },
  'target.includeKey': { text: 'Also send the private key. On the CertForge server this needs the keys:export permission.', learnMore: 'guide/delivery.md#vault-kv' },
  'deployCred.kind': { text: 'What the credential holds. A target type accepts only the kinds that fit its login.', learnMore: 'guide/delivery.md#saved-credentials' },
  'deployCred.usedBy': { text: 'Deploy targets that use this credential. Detach them before deleting.', learnMore: 'guide/delivery.md#saved-credentials' },
  'target.credential': { text: 'Use a saved credential instead of typing the login here. Rotating it updates every target that uses it.', learnMore: 'guide/delivery.md#saved-credentials' },
  'target.usedBy': { text: 'Grants that use it. Remove those grants before deleting.' },
  // Task 9: the deploy-target detail sheet's own Grants section and its
  // server grant form's Layout field.
  'grant.server': { text: 'CertForge pushes each new version to this target itself.', learnMore: 'guide/delivery.md#runs-on' },
  'grant.serverLayout': {
    text: "Optional; without one, the target's own key names are used. Only PEM layouts work here.",
    learnMore: 'guide/delivery.md#vault-kv',
  },
  'grant.pfsenseRestart': { text: 'Which pfSense services restart after each deploy. Unless you choose, a grant follows the target’s Restart services option.', learnMore: 'guide/delivery.md#pfsense-plus' },
  'grant.pfsenseUsage': { text: 'The pfSense services that use this certificate. After each deploy the grant restarts them, or only the ones it selected.', learnMore: 'guide/delivery.md#pfsense-plus' },
  'layout.path': { text: 'Absolute path on the client host, one per file.', learnMore: 'guide/agents.md#file-layouts' },
  'layout.parts': { text: "Joined in the order picked. extra adds each extra certificate's leaf and chain." },
  'layout.format': {
    text: 'PEM joins parts. DER holds one part; PKCS#12 and JKS hold the certificate, chain and key.',
    learnMore: 'guide/agents.md#file-layouts',
  },
  'layout.derPart': { text: 'A DER file holds exactly one item: the certificate or the key.' },
  'layout.password': {
    text: 'Protects PKCS#12 and JKS files. Stored encrypted and never shown again.',
    learnMore: 'guide/certificates.md#export-passwords',
  },
  'layout.passwordNeeded': { text: 'A PKCS#12 or JKS file in this layout still needs it. Change that file to PEM or DER first.' },
  'layout.extraCerts': {
    text: "Other certificates added to this layout's files, such as a partner CA. Up to 10.",
    learnMore: 'guide/agents.md#file-layouts',
  },
  'layout.owner': { text: 'User name or uid. Applied only when the agent runs as root.' },
  'layout.group': { text: 'Group name or gid. Applied only when the agent runs as root.' },
  'layout.mode': { text: 'Octal permissions, such as 0640.' },
  'layout.keyMode': { text: 'This file holds a private key and every user on the host can read it. Use 0640 or tighter.' },
  'hook.phase': { text: 'Pre-deploy runs before files are written, and a failure stops the deploy. Post-deploy runs after.' },
  'action.kind': { text: 'What the step does. Exec and restart run on an agent; every other kind runs on the CertForge server.', learnMore: 'guide/delivery.md#actions' },
  'action.phase': { text: 'Pre-deploy runs before the certificate is written, and a failure stops the deploy. Post-deploy runs after.', learnMore: 'guide/delivery.md#actions' },
  'action.oncePerHost': { text: 'Run once per host when several certificates deploy together; the script must not rely on per-certificate variables.', learnMore: 'guide/delivery.md#actions' },
  'action.batched': { text: 'When several grants on one host deploy together, this step runs once and is shared.', learnMore: 'guide/delivery.md#actions' },
  'action.optional': { text: 'A failure is recorded, but the deploy still succeeds.', learnMore: 'guide/delivery.md#actions' },
  'action.group': { text: 'An ordered list of actions a grant runs as one step. Groups cannot contain groups.', learnMore: 'guide/delivery.md#actions' },
  'hook.timeout': { text: 'The hook and its child processes are stopped after this long.' },
  'enroll.approve': { text: 'The agent proved it holds the token. Approve only if its logged code matches the one shown here.', learnMore: 'guide/clients.md#enrollment' },
  'enroll.code': { text: 'Derived from the agent’s key and this server’s CA. A different code means another host used the token, or traffic was intercepted.' },
  'enroll.codeMatches': { text: 'Read the code from the agent log (docker logs <agent>). Switch on only when all 8 characters match.' },
  'enroll.reject': { text: 'Refuses the agent and spends its token.' },
  'enroll.awaiting': { text: 'The agent holds the token and waits for an administrator to compare its verification code.', learnMore: 'guide/clients.md#enrollment' },
  'agents.requireApproval': { text: 'New agents wait for an admin to compare codes and approve them. Off: any valid token enrolls at once.', learnMore: 'reference/configuration.md#agents' },
  'settings.serverRemediationAttempts': { text: 'Redeploys tried for a server grant that keeps drifting on the same certificate before it fails.', learnMore: 'guide/delivery.md#drift-and-auto-remediation' },
  'agents.fileWatch': { text: 'Agents report a changed installed file within seconds, not at the next heartbeat. Applies on next connect; CF_AGENT_WATCH_FILES=false opts a host out.', learnMore: 'guide/agents.md#file-watching' },
  'client.fileWatch': { text: 'Whether the agent watches its installed files, so drift shows up within seconds rather than at the next heartbeat.', learnMore: 'guide/agents.md#file-watching' },
  'agents.pendingTtlHours': { text: 'How long a request waits for approval before it expires. Its token expires with it.' },
  'agents.agentUrl': { text: 'Only new enrollments pick up a changed URL. Already-enrolled agents keep the URL they enrolled with; re-enroll them to move them.', learnMore: 'reference/configuration.md#agents' },
  'agents.listener': { text: 'The certificate agents see on the agent port, signed by the oldest agent CA not yet retired. It renews itself.', learnMore: 'reference/configuration.md#agents' },
  'agents.listenerNotRunning': { text: 'Restart the server after fixing the cause.', learnMore: 'reference/configuration.md#agents' },
  'agents.ca': { text: 'Signs every agent’s identity certificate. After a rotation the old CA stays trusted until you retire it.', learnMore: 'operations/key-management.md#agent-ca-rotation' },
  'agents.activeCerts': { text: 'Unexpired certificates of active clients signed by this CA.' },
  'agents.rotate': { text: 'New agent certificates and renewals come from the new CA. Unused tokens keep working until the old CA is retired.', learnMore: 'operations/key-management.md#agent-ca-rotation' },
  'agents.retire': { text: 'Stops trusting this CA. Allowed once no agent certificate from it is still in use.', learnMore: 'operations/key-management.md#agent-ca-rotation' },
  'import.menu': {
    text: 'Import takes over renewal from acme.sh or certbot. Upload stores a certificate renewed elsewhere.',
    learnMore: 'guide/certificates.md#import',
  },
  'upload.certificate': { text: 'The leaf certificate first, then its chain, as PEM.' },
  'upload.key': {
    text: 'Optional. Without it the certificate can go only to layouts without key files.',
    learnMore: 'guide/certificates.md#upload',
  },
  'upload.pkcs12': { text: 'A .p12 or .pfx file with the certificate, chain and usually the key. Up to 768 KiB.' },
  'upload.password': { text: 'The password the PKCS#12 file was exported with.' },
  'import.archive': {
    text: 'A zip or tar.gz of ~/.acme.sh or /etc/letsencrypt, up to 32 MiB.',
    learnMore: 'guide/certificates.md#import',
  },
  'import.ca': { text: 'The CA that renews these certificates from now on. It needs an ACME account in this org.' },
  'import.action': { text: 'Create adds the certificate. Skip gives the reason, such as a name already in use.' },
  'import.hasKey': { text: "Without a key the certificate can't be deployed with key files until its first renewal." },
  // Task 2 (Phase 6B): the Alerts area — tabs, channels table.
  'alerts.channels': {
    text: 'Where events go: webhooks, email, chat, push. Last delivery includes tests; All orgs channels get events from every org.',
    learnMore: 'guide/alerts.md#channels',
  },
  'channel.allOrgs': {
    text: 'Receives events from every organization. Only a global admin can set it.',
    learnMore: 'guide/alerts.md#channels',
  },
  'channel.lastDelivery': {
    text: 'Result of the most recent delivery to this channel, tests included.',
    learnMore: 'reference/events.md#events',
  },
  'channel.limit': { text: 'An organization can have at most 50 channels.' },
  'alerts.monitors': {
    text: 'Checks which certificate a TLS endpoint serves and alerts on change. The state comes from the last check.',
    learnMore: 'guide/alerts.md#external-monitors',
  },
  'alerts.events': {
    text: 'Events from the last 90 days and where each one was delivered.',
    learnMore: 'reference/events.md#events',
  },
  // Task 3 (Phase 6B): the channel sheet and Send test.
  'channel.type': {
    text: 'How the channel delivers events. The type is fixed once the channel exists.',
    learnMore: 'guide/alerts.md#channels',
  },
  'channel.events': {
    text: 'Only these events are sent. With none selected, every event is sent.',
    learnMore: 'reference/events.md#events',
  },
  'channel.minSeverity': {
    text: 'Events below this severity are not sent to this channel.',
    learnMore: 'reference/events.md#events',
  },
  'channel.enabled': { text: 'A disabled channel gets no events. Send test still works.' },
  'channel.test': {
    text: 'Sends a test event to the saved channel now and shows the result.',
    learnMore: 'guide/alerts.md#channels',
  },
  'channel.testSaved': { text: 'Tests the saved channel. Save your changes first.' },
  'notifier.webhook': {
    text: 'Posts each event as JSON. A signing secret lets the receiver verify it.',
    learnMore: 'reference/events.md#signature',
  },
  'notifier.smtp': {
    text: 'Sends plain-text email through the SMTP server in Settings → Integrations.',
    learnMore: 'guide/alerts.md#smtp',
  },
  'notifier.discord': {
    text: 'Posts one embed per event to a Discord channel webhook.',
    learnMore: 'guide/alerts.md#discord',
  },
  'notifier.ntfy': {
    text: 'Publishes to an ntfy topic, with priority set by severity.',
    learnMore: 'guide/alerts.md#ntfy',
  },
  'notifier.homeassistant': {
    text: 'Triggers a Home Assistant webhook automation with the event JSON.',
    learnMore: 'guide/alerts.md#home-assistant',
  },
  // Task 4 (Phase 6B): external monitors.
  'monitor.state': {
    text: 'From the last check: OK, Mismatch, Expiring (soon) or Unreachable.',
    learnMore: 'guide/alerts.md#states',
  },
  'monitor.expected': {
    text: 'The certificate this endpoint should serve. Without one, any CertForge certificate matches.',
    learnMore: 'guide/alerts.md#states',
  },
  'monitor.sni': { text: 'Server name sent in the TLS handshake. Empty means the host.' },
  'monitor.interval': { text: 'How often CertForge checks the endpoint.', learnMore: 'guide/alerts.md#external-monitors' },
  'monitor.check': { text: 'Checks the endpoint now and updates its state.', learnMore: 'guide/alerts.md#external-monitors' },
  'monitor.limit': { text: 'An organization can have at most 500 monitors.' },
  // Task 5 (Phase 6B): the events log.
  'event.severity': { text: 'Shows events at or above this severity.', learnMore: 'reference/events.md#events' },
  // Task 6 (Phase 6B): Settings → Integrations' Email, Notifications and
  // Prometheus sections.
  'settings.smtp': { text: 'Mail server used by email channels and the test email.', learnMore: 'reference/configuration.md#smtp-section' },
  'smtp.testSaved': { text: 'Sends one message using the saved settings. Save your changes first.', learnMore: 'guide/alerts.md#smtp' },
  'smtp.needsHost': { text: 'Save an SMTP host first.', learnMore: 'reference/configuration.md#smtp-section' },
  'settings.notifications': { text: 'Applies to every channel: URL policy, expiry warning and failure threshold.', learnMore: 'reference/configuration.md#notifications-section' },
  'settings.prometheus': { text: 'Serves /metrics for Prometheus behind a bearer token.', learnMore: 'reference/configuration.md#prometheus-section' },
  'prometheus.scrape': { text: 'Scrape this URL with the token as a bearer credential. The token never goes in the URL.', learnMore: 'operations/monitoring.md#metrics-reference' },
  // Task 7 (Phase 6B): Settings → Backups' status card, actions and schema.
  'backup.status': {
    text: 'Result of the last backup the server wrote on its schedule.',
    learnMore: 'guide/backup.md#backup-schedule',
  },
  'backup.now': {
    text: 'Downloads an encrypted copy of the database. Restoring it needs the same encryption key.',
    learnMore: 'guide/backup.md#backup',
  },
  'backup.keyReminder': {
    text: "Restoring a backup needs the encryption key from the server's environment. Keep a copy somewhere safe.",
    learnMore: 'guide/backup.md#backup',
  },
  'backup.restore': {
    text: 'Restore runs offline with certforge restore while the server is stopped.',
    learnMore: 'guide/backup.md#restore',
  },
  'hook.exit': { text: 'Exit status. -1 means the agent refused it, it failed to start, or it timed out.', learnMore: 'guide/agents.md#command-actions-and-the-allowlist' },
  'hook.kind': { text: 'Exec runs an allowlisted command. Restart restarts a Docker container or systemd unit the agent lists.', learnMore: 'guide/agents.md#restart-actions' },
  'hook.target': { text: 'docker:<container> or systemd:<unit>. The agent must list it in CF_RESTART_ALLOW.', learnMore: 'guide/agents.md#restart-actions' },
  'hook.argv': { text: 'The executable, then one argument per row. It never runs through a shell.', learnMore: 'guide/agents.md#command-actions-and-the-allowlist' },
  'hook.allowlist': { text: 'Agents run a hook only when this exact path is in their CF_HOOK_ALLOW. Otherwise the run is refused.', learnMore: 'guide/agents.md#command-actions-and-the-allowlist' },
  'grant.steps': { text: 'Actions that run around the deploy, in this order; a group runs its actions in place. Pre-deploy runs before the write, post-deploy after.', learnMore: 'guide/delivery.md#actions' },
} satisfies Record<string, Help>;

export type HelpKey = keyof typeof help;
