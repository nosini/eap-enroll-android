# Enrollment and renewal: the app's side

The app gets its certificates from an enrollment server instead of manual
signing, and renews them before they expire.

The server is a separate project,
[eap-enroll-server](https://github.com/nosini/eap-enroll-server). Its
`docs/protocol.md` is the reference for the requests; this file describes
what the app does with them. For automated client-server tests, see
[e2e/README.md](../e2e/README.md).

## Credentials on the phone

1. **Wi-Fi certificate**: CN = username, from the network's EAP CA. Its key
   is a new EC key for each certificate, on the strongest curve that both
   the server's `wifi_key_curves` in `wifi/profile` and the app accept:
   P-521, then P-384 (P-384 for a server that doesn't send the list).
   P-521 only counts where Wi-Fi can be held to EAP-TLS 1.3 (Android 14 or
   later, `WifiManager.isTlsV13Supported()`): in TLS 1.2 the RADIUS server
   checks the client key's curve against the client's key exchange groups,
   and Android offers no P-521 group. A P-521 key sets the network's
   minimum TLS version to 1.3. If there is no curve in common, the app
   requests no certificate, logs which curves the server wants, and leaves
   it to the daily check. In a work profile whose owner app
   delegates certificate installation and selection, the key is generated
   in the KeyChain, non-exportable and in the phone's TEE, and Wi-Fi uses
   it by alias; a curve the KeyChain refuses falls back to the next one,
   and after the last to a software key on the strongest curve.
   Otherwise the key is generated in software and handed to Wi-Fi in a
   network suggestion, which imports it into its own keystore (see
   [key handover](key-handover.md)). After either path the app keeps no
   copy of the key.
2. **Device credential**: a client certificate for the enrollment server
   only. Its key is an EC P-384 key in the app's Android Keystore
   (non-exportable, in the TEE), or in StrongBox EC P-384 where StrongBox
   can make it and otherwise EC P-256 (many StrongBox implementations only
   have P-256), and never leaves it. RADIUS never trusts it.
3. **ML-DSA key**: one ML-DSA-87 key per device credential, in the app's
   Android Keystore (TEE; StrongBox has no ML-DSA) and never exported. It
   signs every request made with the credential, binds the signature to
   the TLS connection, and is deleted with its credential.
4. **SLH-DSA key**: one SLH-DSA-SHA2-256f key per device credential, if the
   server has an SLH-DSA key itself. It signs the same requests. It is a
   software key, stored encrypted with a Keystore key, and is deleted with
   its credential.

The app also stores the fingerprints of the server's SLH-DSA keys, if it
has any (see [Server proof](#server-proof)).

The device credential is how the app authenticates renewals: the server
accepts only client certificates from its device CA, not the Wi-Fi
certificate from the network's EAP CA, and the app holds no CA
credentials or reusable secrets.

The device key allows the digests NONE and SHA-384 for a P-384 key (in the
TEE, or in StrongBox where StrongBox can make one), or NONE and SHA-256
for a P-256 key in StrongBox: the CSR picks its digest from the key's
curve (SHA-384 for P-384, SHA-256 for P-256) and is signed with
`SHA384withECDSA` or `SHA256withECDSA` to match, while the platform TLS
stack (Conscrypt) hashes the handshake itself and signs the digest with
`NONEwithECDSA`.

### ML-DSA keys and request signatures

The device key is EC because Android's TLS stack can't use ML-DSA for
client certificates and StrongBox has no ML-DSA. Each device credential
therefore has a second, post-quantum key: ML-DSA-87, generated in the
Keystore TEE with purpose SIGN and digest NONE, on Android 17 QPR1 (API
37) or later. The app checks that the generated key's SubjectPublicKeyInfo
is the ML-DSA-87 OID (`2.16.840.1.101.3.4.3.19`); a platform that silently
makes another key type gets `MlDsaUnavailableException` instead.

- `device/simpleenroll` and `device/simplereenroll` carry the new
  credential's key in `ML-DSA-Key` (standard base64 of the Keystore chain,
  leaf first, like `Key-Attestation`) and its proof in
  `ML-DSA-Key-Proof`. Both are optional only while the server doesn't
  require them; once a credential has a key, every renewal must send a
  new one.
- Every request made with a credential that has a key carries
  `ML-DSA-Signature`, including `wifi/profile`, `wifi/simpleenroll`,
  `wifi/confirm` and `device/simplereenroll`.
- For a credential without an SLH-DSA key, a signature is pure ML-DSA-87
  with an empty context over: the ASCII
  `eap-enroll request signature v1` and a zero byte, 32 bytes from the TLS
  exporter with label `EXPORTER-eap-enroll-request-signature`, SHA-256 of
  the client certificate presented in the handshake (32 zero bytes for
  setup), SHA-256 of the body exactly as sent, then `METHOD /path`. With an
  SLH-DSA key it signs [another message](#slh-dsa-keys).
- The app opens its own TLS socket for each request, so the exporter can
  be read after the handshake and the signature added before the request
  is written. This is why it doesn't use `HttpsURLConnection`.
- On a renewal, `ML-DSA-Signature` is made with the old credential's key
  and `ML-DSA-Key-Proof` with the new key; without SLH-DSA keys, both over
  the same message. The new
  credential is used only with its new key; the old key is deleted with
  the old credential once the server has seen the new one.
- A credential without a key is renewed early to add one, before a server
  starts requiring it. If making the key fails, or the server refuses the
  renewal for good (`403 attestation_refused` or `400 bad_ml_dsa_key`), the
  app records the OS build (`ml_dsa_unavailable_on` in the stored state)
  and tries again only on another one, after an OS update. Temporary
  failures are retried normally.
- The status screen shows the key as `TEE, attested`, `TEE, not attested`,
  `none` when the credential has no ML-DSA key, or `unknown: ...` when the
  key's description can't be read.

On older Android, or when the platform's ML-DSA feature is off, making the
key fails and the app enrolls or renews without one. It logs
"This phone can't make an ML-DSA key (needs Android 17 QPR1 or later)" and
records the OS build. Such a credential works while the server doesn't
require ML-DSA keys; a server that does answers `403 ml_dsa_key_required`,
and only a new setup link on a phone that can make the key helps.

### Server proof

A server can have an SLH-DSA-SHA2-256f key with which it proves itself to
the phones, in addition to its TLS certificate. The app stores the SHA-256
fingerprints of the server's keys: the active one and usually a standby
key. While it has any, every connection starts with the proof, also those
for requests without a credential:

1. After the TLS handshake the app sends `POST server/proof` without a
   body. The answer has the server's public key and a signature over the
   version 2 message below, with the purpose `server`: it covers a value
   exported from this connection and the certificate the server presented.
2. The app checks that it knows the key and that the signature is valid.
3. Only then does it send the request, on the same connection. The app never
   reconnects in between: if the server closes the connection or announces
   that it will, the request fails unsent.

Until the proof has been checked, nothing the server answers counts,
whatever its status or reason: the app sends no code, credential signature
or CSR, doesn't stop or mark the device disabled, and ignores
`Retry-After`. It logs the failure and tries again with the usual backoff.
A server that answers `404` because it no longer has a key gets no
exception, or an attacker could answer the same.

Where the fingerprints come from:

- **Setup link**: its `slh` parameter is the fingerprint of the active key.
  It applies to all of the setup's connections and replaces the stored
  fingerprints once the new device credential is stored. A setup with a link
  without `slh` ends with none stored. A failed setup leaves the current
  enrollment's fingerprints as they were.
- **`wifi/profile`**: `server_slh_dsa_keys` lists the current fingerprints.
  The app takes the list over only if it has the key that proved this very
  connection. That way a key rotation reaches the phone with the next Wi-Fi
  renewal.
- **First fingerprints of an enrolled phone**: an app that has none asks for
  a proof on the connection the list came over, and stores the list only if
  one of its keys made a valid proof. So a mistake in the server's
  configuration can't lock the phone out. **Check now** does this right
  away; otherwise it happens with the next Wi-Fi renewal.
- A missing, empty or malformed list never changes anything.

A phone that misses two rotations, or whose server lost its keys, needs a
new setup link.

### SLH-DSA keys

A device credential gets an SLH-DSA-SHA2-256f key of its own if the app has
a fingerprint of the server's key. A server without a key is never sent
one.

- The app implements SLH-DSA itself (`SlhDsa.kt`), since neither the
  Keystore nor Android's crypto provider has it. Signatures are pure SLH-DSA
  with an empty context, and hedged: made with fresh randomness. The app
  checks each one before it is sent.
- The private key is stored encrypted (AES-256-GCM) in the app's no-backup
  directory, under a Keystore key made for that credential, in StrongBox if
  possible and otherwise in the TEE. The app decrypts it for each signature
  and overwrites the copy afterwards. The wrapping key doesn't require an
  unlocked phone, since renewals run in the background.
- `device/simpleenroll` and `device/simplereenroll` carry the new key in
  `SLH-DSA-Key` (the 64-byte public key) and its proof in
  `SLH-DSA-Key-Proof`. Requests with a credential that has a key carry
  `SLH-DSA-Signature`, besides `ML-DSA-Signature`. All are standard base64.
- With SLH-DSA, all keys sign the version 2 message (`SignedMessage.kt`):
  the ASCII `eap-enroll signature v2` and a zero byte, the purpose
  (`request`, `new-key` or `server`) padded to 16 bytes, 64 bytes from the
  TLS exporter, SHA-512 of the signer's TLS certificate, SHA-512 of the new
  keys in the request, SHA-512 of the body, then `METHOD /path`. The
  exporter label is `EXPORTER-eap-enroll-signature-v2`, or
  `EXPORTER-eap-enroll-server-proof` for the server.
- The current credential's keys sign version 2 if that credential has an
  SLH-DSA key, and new keys sign it if the request registers one. When a
  credential gets its first SLH-DSA key, the old ML-DSA key therefore still
  signs version 1, and the new keys version 2.
- The status screen shows the key as `software, encrypted with a StrongBox
  key` (or `TEE`), or `none`.

### Key attestation

The server can require Android hardware key attestation for the device
key, proving that it was generated in the phone's TEE or StrongBox. The
setup link doesn't say whether it does, so the app always attests: it
generates every device key with an attestation challenge and sends the
key's attestation chain in a `Key-Attestation` header (standard base64 of
the concatenated DER certificates, leaf first). A server that doesn't
require attestation ignores the header.

- Setup: the challenge is SHA-256 of the one-time code as sent in
  `Authorization: Bearer`.
- Renewal: SHA-256 of the DER of the device credential the request is
  authenticated with. The challenge is fixed when the key is generated,
  which is why every renewal uses a new key.
- Order of attempts: StrongBox with attestation (EC P-384 first, falling
  back to EC P-256 in the same attempt when StrongBox has no P-384 key),
  TEE with attestation, then without attestation (StrongBox, TEE).
  Attestation can fail for a while,
  for example before the phone has remotely provisioned attestation keys. A
  server that requires attestation then refuses the request (400,
  `bad_attestation`) and the app tries again later; a refused attestation
  doesn't use up the one-time code.
- The app's status shows where the key is and whether it is attested.

## Setup

The administrator runs `eap-enroll code` on the server, which prints a
setup link, shown as a QR code:

```
eapenroll://setup?ca=<SHA-256 hex>&code=<one-time code>&slh=<SHA-256 hex>&url=https://enroll.example.org:8443&v=1
```

`slh` is there only if the server has an SLH-DSA key.

- Scanning the QR code with the camera opens the link in the app (the app
  handles `eapenroll://setup`). The link only fills in the form; enrolling
  needs a tap on "Set up", so a link opened from elsewhere
  can't enroll the phone by itself.
- The link can also be pasted.
- Tapping "Set up" while an enrollment is active asks to confirm replacing
  it first, showing the new link's server URL and CA fingerprint and
  whether either differs from the current enrollment's. A stopped
  enrollment (a new setup link is needed, or the device disabled) is
  replaced without that dialog, as is a first setup, and the local network
  permission request still comes only after the confirmation.
- The app trusts only the CA with that fingerprint for the server, taken
  from the server's own chain; no trust on first use. The code is never
  logged.
- Connections to the server are TLS 1.3 only. The client refuses the
  session tickets a server may send, which stops TLS 1.2 ticket
  resumption; a TLS 1.3 PSK may still be resumed from the same client's
  session cache. What isolates one credential's sessions from another's
  is that each credential gets its own client (and SSLContext), closed
  when the credential is replaced. The pinned CA must be
  within its validity period, and the server's own certificate must not
  be a CA certificate. The server's certificate must name the host from
  the link (subject alternative names only, a wildcard for one label at
  most). The app checks this within the handshake, so a server with
  another name under the same CA never sees the device credential.
  One request takes at most 90 seconds in total, from connecting to the
  finished answer and including the server's proof, so a proxy or server
  answering very slowly fails the request instead of holding it (and the
  lock around renewals) open.
- Setup never offers the device credential, even when the phone is
  already enrolled: the server checks a client certificate in the TLS
  handshake, and an expired one would fail the handshake before the code
  is looked at.

Then the app:

1. generates the device key (with an attestation for the code), when the
   phone can an ML-DSA key with the same challenge, and for a link with
   `slh` an SLH-DSA key, then sends a CSR and the new keys and their proofs
   with the code (`device/simpleenroll`);
2. fetches the Wi-Fi profile (`wifi/profile`: SSID, RADIUS server name, CA
   certificates and the accepted Wi-Fi key curves), so no network settings
   have to be typed in;
3. gets the first Wi-Fi certificate (`wifi/simpleenroll`) and installs it
   as a network suggestion with identity = the certificate's CN.

If the first step fails, the app says whether the same link can be tried
again. The server checks the code first, then the request and the key
attestation, and only then uses the code up:

| Answer to `device/simpleenroll` | The link |
| --- | --- |
| None: the server didn't prove itself | Not used up; can be tried again. The code wasn't sent. |
| 401 (`bad_code`, `code_used`, `code_expired`) | Not valid; a new one is needed. |
| 400, 413, 403 `attestation_refused`, 502 `attestation_status_unavailable` | Not used up; can be tried again. |
| 403 `ml_dsa_key_required` | Not used up, but this phone or app couldn't make the required ML-DSA key (Android 17 QPR1 or later). A new link is needed once it can. |
| 403 `slh_dsa_key_required` | Not used up, but the app sent no SLH-DSA key, because it couldn't make one or the link has no `slh`. |
| 403 `pq_key_exchange_required` | Not used up; can be tried again. The connection used no ML-KEM. |
| 403 `user_disabled`, 429 | Used up; a new one is needed. |
| Other 5xx | May have been used up: try again, and a 401 then means it was. |

Only the WPA2/WPA3 choice is made in the app, because the profile
doesn't say whether the network is WPA3-Enterprise only (see
[Proposals for the server](#proposals-for-the-server)). It is chosen at
setup and stored with the enrollment, so every renewal uses it; manual
setup has its own switch, which doesn't affect it. An enrollment stored
before the choice was kept with it takes manual setup's switch once and
stores that value, so changing the switch afterwards doesn't affect it
either.

## Renewal

A daily background job (the platform JobScheduler, persisted across
restarts, needs a network) does whatever is due:

- At 2/3 of the Wi-Fi certificate's lifetime (40 of 60 days): a new key,
  a new certificate, and the suggestion is replaced. In a work profile
  whose owner app delegates certificate installation and selection, the
  new key is made in the KeyChain, gets the issued certificate and a
  grant to Wi-Fi, and Wi-Fi uses it by alias. Without both scopes, or
  when the KeyChain can't make the key, a software key is used: adding a
  suggestion with the same SSID and security type replaces the old one
  and its key in Wi-Fi's keystore (AOSP
  `WifiNetworkSuggestionsManager.add()`).
- KeyChain keys are only known from the state, since the app can't list
  them, so the state keeps every alias:
  - A new key's alias is stored as pending before the key is generated.
    Pending keys are never deleted: a renewal that stops between
    installing the suggestion and storing the state leaves Wi-Fi using
    one. The next successful install marks them old.
  - A key that never reaches Wi-Fi (generating it, the request, storing
    its certificate or the install failed) is deleted at once, or marked
    old if that fails.
  - The key of a replaced suggestion is marked old.
  - Old keys are deleted on each check while the current certificate is
    confirmed; a key that can't be deleted (for example while the
    certificate installation scope is withdrawn) stays old and is tried
    again on the next check. The current key is never deleted.
  - Setting up with a new link keeps the previous enrollment's aliases:
    its current and pending keys become pending, its old keys stay old.
  - Removing the enrollment deletes them all.
- At 2/3 of the device credential's lifetime: a new Keystore key (attested
  for the current credential) and, with the same challenge, a new ML-DSA
  key, a new SLH-DSA key if the server has one itself, then
  `device/simplereenroll` with the new keys and their proofs. The app
  stores the new credential and then uses it once (`wifi/profile`), which
  makes the server revoke the old one, and deletes the old keys. A server
  without a Wi-Fi profile answers `wifi/profile` with 404 before
  authenticating, so that doesn't count; the app then confirms the
  current, already confirmed Wi-Fi certificate again instead. If there is
  none, the old key stays until a later request gets through.
- A credential without an ML-DSA key is renewed early, even when not due,
  once a check runs on an OS build other than the one on which making a key
  failed. The key is made before any device key; if that fails, the OS
  build is recorded and the check continues without an error, so it isn't
  retried on every check. A lasting refusal of the renewal over the new
  key (`403 attestation_refused` or `400 bad_ml_dsa_key`) records the OS
  build too. Temporary failures (`400 bad_attestation`, a 5xx, an
  unavailable attestation status list, or a new device key the phone
  couldn't make) are retried with the usual backoff, and the prepared
  ML-DSA key is deleted.
- A credential without an SLH-DSA key is also renewed early, as soon as the
  app has a fingerprint of the server's key. If the key can't be made, the
  check continues without an error and the next one tries again. A lasting
  refusal (`400 bad_slh_dsa_key` or `403 attestation_refused`) records the
  OS build (`slh_dsa_refused_on`), like above. If a renewal adds both keys
  and the server refuses one of them, only that one waits, and the next
  check adds the other.
- A key that waits for the next OS build is left out of every other renewal
  too, so it can't make those fail.
- A credential that has an ML-DSA or SLH-DSA key can't renew without a new
  one: if the phone can't make it, the current credential is kept and the
  renewal's failure decides what happens next.
- If the renewal fails, its answer is lost or storing the new credential
  fails, the app keeps the current one, deletes the new keys, and the next
  check renews again with the same credential (and new keys). The
  server retires a credential it issued but never saw used, so only the
  credential from an answer that actually arrived is ever stored and used.
- A renewal that fails over the new keys (`400 bad_attestation`, `403
  attestation_refused`, `502 attestation_status_unavailable`, `400
  bad_ml_dsa_key`, `400 bad_slh_dsa_key`), or because the phone can't make
  them, doesn't hold up the Wi-Fi certificate. The current credential
  still works and `wifi/simpleenroll` isn't attested, so a Wi-Fi
  certificate that is due is renewed in the same check.
- Once the new credential is stored, the old one is never used again: the
  server treats a replaced credential that comes back as copied, disables
  the device and revokes its certificates. So:
  - All requests run one at a time under one lock; nothing else runs
    during a renewal.
  - Each credential gets its own HTTP client with its own TLS context
    (and session cache). Right after storing the new credential the app
    closes the old client: its TLS sessions are invalidated and it
    refuses further requests.
  - The app opens a new TLS socket for every request and closes it after
    the answer. Only the request for the [server's proof](#server-proof)
    shares the socket. So no connection opened with the old certificate
    stays open.
  - Should a request still come over a connection opened with a replaced
    credential, the server answers `401 credential_superseded` and leaves
    the device enabled. The app then closes its client and runs the check
    once more from the stored state with a new client for the current
    credential; a second `credential_superseded` is retried later.
- The device credential is offered only on the requests that need it
  (`wifi/*`, `device/simplereenroll`), never on `cacerts` or
  `device/simpleenroll`. Such a request checks after the handshake that
  the server took the client certificate; if it presented none, the
  request fails before anything is sent.
- The app checks the device credential's expiry itself before using it.
  The server refuses an expired one in the TLS handshake, which would
  otherwise look like a network error and be retried forever; an expired
  credential needs a new setup link.
- The same goes for a stored enrollment the app can't read and for a
  device credential whose EC, ML-DSA or SLH-DSA key is gone: the app stops
  and asks for a new setup link. A setup replaces the stored state, even an
  unreadable one, and deletes all other device, ML-DSA and SLH-DSA keys.
  Every check also deletes keys left behind by a setup or renewal
  that was interrupted before its state was stored.
- A failed request is retried by the next daily run, and a run started
  from the app, after a connection or after the server's wait is retried
  with backoff.
- When the app stops (a new setup link is needed, or the device or the
  account is disabled), it cancels its background jobs, so neither checks
  nor the notification come back every day. A check by the user that gets
  through, or a new setup, schedules them again. Every check that ends with
  no problem also makes sure the daily job is scheduled, so a check that
  cleared a problem while no activity was open isn't left without it.
- A Wi-Fi certificate that Android refuses to install is left to the
  daily check, since the server has issued it and requesting another soon
  would most likely only add another unconfirmed certificate. Before
  requesting one, the app checks that it may add networks: Wi-Fi refuses
  suggestions while the user has turned off the app's "Wi-Fi control"
  (Settings > Apps > Special app access) and, from Android 13, while an
  administrator forbids adding networks.
- On each check, the app also checks whether its suggestion for the
  enrolled network is still in Wi-Fi. Turning off Wi-Fi control makes
  Android delete the suggestion (and a software key, which only ever
  lived in Wi-Fi; a KeyChain key stays and is marked old with the next
  install). If it is missing and adding networks is allowed, the app
  requests and installs a new Wi-Fi certificate, but only while the
  current certificate is confirmed (the same rule as "Renew certificate"),
  so repeated removals can't pile up unconfirmed certificates on the
  server; otherwise it waits until the certificate is due for renewal.
- "Renew certificate" refuses while the current certificate
  isn't confirmed yet (and isn't due). Unconfirmed certificates stay valid,
  and the server allows only a few valid ones per phone (5 on
  eap-enroll-server); past that it refuses renewals, the automatic ones
  included, until older certificates expire.

What the app does with the server's refusals. The server names the reason
in an `Enroll-Error` response header; without it, a 403 counts as a
disabled device. If the app has a fingerprint of the server's SLH-DSA key,
this applies only to answers after the server's proof.

| Answer | App |
| --- | --- |
| 401 | The server doesn't know the device credential, or none came with the request: stops; needs a new setup link. (A disabled device or a reused replaced credential gets 403, below; an expired credential fails the TLS handshake, so the app doesn't offer it.) |
| 401 `credential_superseded` | The connection was opened with a replaced credential: reconnects with the current one and retries once; if that gets it again, retried later. |
| (no valid server proof) | Sends nothing else and changes nothing. Retried soon, with backoff. |
| 401 `bad_signature` | The `ML-DSA-Signature` or `SLH-DSA-Signature` was missing, malformed or wrong for this request and connection. The device isn't disabled; the daily check tries again, and if it persists the phone needs a new setup link (a bug or a lost key). |
| 403 `ml_dsa_key_required` | The server requires an ML-DSA key and this credential has none: stops; needs a new setup link on a phone that can make one (Android 17 QPR1 or later). |
| 400 `bad_ml_dsa_key` | At a renewal, the new key or its proof was refused. The current credential still works; the daily check tries again with another key. |
| 403 `slh_dsa_key_required` | The server requires an SLH-DSA key and this credential has none: stops; needs a new setup link. |
| 400 `bad_slh_dsa_key` | The same as `bad_ml_dsa_key`, for the SLH-DSA key. |
| 403 `pq_key_exchange_required` | The TLS key exchange used no ML-KEM. This is about the connection, not the device, so nothing stops: the daily check tries again. |
| (no request) | The device credential has expired: stops without contacting the server; needs a new setup link. |
| 403 `device_disabled`, `credential_reuse` | The device is disabled: stops; needs a new setup link. |
| 403 `user_disabled` | The account is disabled: stops background checks. "Check now" tries again, since the account can be enabled again: it asks for `wifi/profile` first, and counts the account as enabled once the server has answered an authenticated request past its account check, even if the rest of the check fails. That includes a renewed device credential (the server issued it) and a confirmation that retires the previous credential when the server has no profile. Until then, a check that fails before getting through schedules nothing, and the app says so: the background checks stay stopped until the user asks again. |
| 403 `attestation_refused` | Only on device credential requests (for example an OS the server doesn't accept, or a security patch level that is too old). At setup the app shows it; at renewal the current credential still works, so the app keeps it and the daily check tries again with a new key, which passes once the phone is updated. |
| 429 | Stores the time from `Retry-After` (15 minutes without one, or with a zero or negative one; at most a day) and sends nothing before it, not even for a check started by the user. A one-off job runs when the wait is over. |
| 400 `bad_attestation`, 5xx, network errors | Retried soon, with backoff. |
| 400 `bad_csr`, 413 `body_too_large`, other 4xx | The request itself is wrong, so a retry soon would fail the same way: the daily check tries again. |

- A notification warns when less than a sixth of a certificate's lifetime
  is left (10 of 60 days) and renewal hasn't worked, and when the server
  refused the phone. On Android 13 and later this needs the notification
  permission.

## Confirming a new Wi-Fi certificate

The server keeps older Wi-Fi certificates valid until the app confirms
(`wifi/confirm`) that the new one works; then it revokes them. The app
confirms only after Wi-Fi has connected through its suggestion after the
new certificate was installed:

- The suggestion is built with `setIsAppInteractionRequired(true)`, so
  Wi-Fi sends the app `ACTION_WIFI_NETWORK_SUGGESTION_POST_CONNECTION`
  after each connection through it.
- Wi-Fi sends that broadcast only if the app may read scan results at that
  moment: precise location granted and location on. With "Allow only while
  using the app" that means while the app is open; with "Allow all the
  time" also in the background (AOSP
  `WifiNetworkSuggestionsManager.handleConnectionSuccess()` checks the
  location app-op).
- Updating a suggestion doesn't reconnect: Wi-Fi keeps the current
  connection and only clears its cached keys (AOSP
  `ClientModeImpl.onNetworkUpdated()`). The new certificate is used on the
  next connection. So a broadcast in the first 10 seconds after the update
  isn't counted. The app measures those 10 seconds on the phone's
  monotonic clock (`elapsedRealtime`), so a clock change doesn't make a
  connection count too soon or hold back a real one. The state also keeps
  the boot count: a broadcast from another boot counts only if that boot
  is later than the install's, since the connection then came after the
  install; an earlier boot doesn't count. Without both (a state stored
  before they were kept, or a phone that won't say), the wall clock
  decides.
- Without location permission, or if the phone never reconnects while the
  app may hear it, nothing is confirmed and the older certificates simply
  expire. Turning Wi-Fi off and on (quick settings) with the app open
  confirms within a minute or so, or at once with "Check now".
- The broadcast itself only reads the suggestion and hands its SSID, wall
  time, elapsed time and boot count to a one-off job, which doesn't need a
  network.
  The job passes the connection to the enroller, which records it under
  its lock only if it is for the stored network and the enrollment isn't
  stopped; a broadcast that arrives while a check holds the lock therefore
  doesn't make the receiver wait, and the check and the recording can't
  interleave. The confirmation itself runs as a background job at least 30
  seconds later (JobScheduler treats the delay as a minimum). Right after
  Wi-Fi connects, the network and any always-on VPN may still be switching
  over, so sending a confirmation immediately can stall in its TLS
  handshake.

A connection through the server proves nothing: the phone may reach it
over mobile data or a VPN.

If the server answers `400` with one of these reasons, the certificate
isn't a current Wi-Fi certificate of this phone (`expired_serial`, `revoked_serial` or
`unknown_serial`), for example because it expired before the phone got to
confirm it. Confirming it again can't work, so the check doesn't stop
there: it requests a new Wi-Fi certificate right away, whether or not the
old one is due. The confirmation stays pending until the new certificate
is installed, so if that renewal fails, the next check does the same.
Network errors and `5xx` are retried as before; other answers are left to
the daily check, since a `400` without one of these reasons means the
request itself was wrong.

Known gap: if Wi-Fi fails to install a new suggestion's keys (importing a
software key, or for a KeyChain key, for example looking up its grant or
installing the CA certificates), `addNetworkSuggestions()` still returns
success and keeps the old suggestion (AOSP logs `Enterprise network install
failure`). The app can't tell, and a
later connection with the old certificate would confirm the new one. The
old certificate is then revoked and the phone needs a renewal over another
network.

A Wi-Fi certificate revoked outside the enrollment server (for example
directly in OpenBao) still counts as valid on the server; the app recovers
with a renewal as long as it can reach the server, through the existing
connection or another network.

## Requirements on the server

All met by eap-enroll-server:

- It decides the certificate subject (the username for the device),
  lifetime and profile, and ignores the CSR's subject and extensions.
- One-time codes are single-use and expire after minutes.
- The device credential comes from a CA that RADIUS doesn't trust.
- Disabling a device stops it from getting certificates at once, and
  revokes the device's Wi-Fi certificates.
- It accepts EC Wi-Fi keys on the curves in its `wifi_key_curves`
  (P-384, P-521 or both; P-384 by default) and EC P-256 or P-384 device
  keys.
- It can require hardware key attestation for device keys
  (`key_attestation`), checked offline against Google's attestation roots.
  It accepts `SelfSigned` verified boot (such as GrapheneOS) only for OS
  keys it has pinned, and it can refuse a phone whose security patch
  level is older than a set age.
- If it has an SLH-DSA key, it keeps a standby key too, and leaves at least
  one Wi-Fi certificate lifetime between two rotations, so every phone
  learns the new fingerprints in time.
- Refusal answers name their reason in an `Enroll-Error` response header
  (`user_disabled`, `device_disabled`, `credential_reuse`,
  `attestation_refused`, ...), so the app can tell them apart.

## Proposals for the server

- Wait longer than 30 seconds for the request after `server/proof`, for
  example 90 seconds, the most the app spends on one connection. The app
  makes its SLH-DSA signatures in that time. On a locked Pixel 10 Pro XL
  the two for a renewal take about 5 seconds, but a much slower phone could
  run out of time.
- `wifi/profile` could say whether the network is WPA3-Enterprise only
  (for example `"security": "wpa3-enterprise"` or `"wpa2-enterprise"`).
  Until then the app has a local setting for it.
- Register `GET wifi/profile` behind `authenticated()` even when no
  profile is configured, and answer 404 after authenticating. Today the
  route doesn't exist then, so the 404 comes before authentication: it
  doesn't retire a superseded device credential, and it can't tell a
  phone whether its account is enabled again. The app works around it
  with a repeated `wifi/confirm`, which needs a confirmed Wi-Fi
  certificate.
