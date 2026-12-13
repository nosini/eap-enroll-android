# Design

EAP Enroll puts an EAP-TLS client certificate on an unmanaged Android 12+
phone without device management or PKCS#12 imports, and renews it
automatically before it expires.

## Goal

On an unmanaged Android 12+ phone:

1. generate the EAP-TLS key on the phone so it never leaves the device and
   ends up in hardware-backed storage;
2. get a certificate for it from the network's private CA;
3. configure Wi-Fi without importing a PKCS#12 file;
4. renew the certificate before it expires, without losing Wi-Fi in
   between.

Not in scope: device management (MDM), a general-purpose EST client for
the Play Store, and running an EST or SCEP server inside this project.

Generating the Wi-Fi key directly in hardware needs a device or profile
owner. In a work profile whose owner app delegates certificate
installation and selection, the app generates the key in the KeyChain and
Wi-Fi uses it by alias. Otherwise the app generates the Wi-Fi key in
software and hands it to Wi-Fi, which imports it into Wi-Fi's own
hardware-backed keystore. See [key handover](key-handover.md) for the
Android platform details.

## Network settings

The app isn't tied to one network. In automatic enrollment, the network's
settings come from the enrollment server's `wifi/profile` endpoint; in
manual setup, they are entered in the app:

- SSID (kept verbatim, including leading or trailing spaces)
- EAP identity (the username)
- RADIUS server domain, matched against the server certificate
- CA certificate(s) for validating the RADIUS server
- WPA3-Enterprise only vs WPA2/WPA3-Enterprise
- enrollment server URL and pinned CA fingerprint (for automatic enrollment)

Real network values never go into tracked source, resources or tests;
tests and docs use placeholders like `radius.example.org`.

## Reference RADIUS and PKI setup

Tested with FreeRADIUS and client certificates from an OpenBao PKI:

| Item | Value |
| --- | --- |
| Server domain | the RADIUS server certificate name |
| Trust anchor | one private root CA for both server and client certificates |
| Client issuing CA | an EAP intermediate under that root |
| TLS versions | 1.2 and 1.3; 1.3 only with a P-521 client key |
| Client key type | EC P-521 or P-384, as the enrollment server accepts (manual setup offers P-521 only where Wi-Fi can be held to TLS 1.3, otherwise P-384) |
| Client certificate | CN = FreeRADIUS username, no SANs (SANs in the CSR are ignored) |
| Revocation | OpenBao CRL, fetched by FreeRADIUS periodically |

FreeRADIUS checks two things after authentication: the EAP identity
(`User-Name`) selects the user and VLAN from the users file, and the
certificate CN must match that identity (case-insensitive).

What that means for the app:

- No anonymous outer identity. With `anonymous` as outer identity both the
  VLAN lookup and the CN check fail, so Android's anonymous identity is
  left empty.
- The CN is the username, not a device ID. A user can have several
  devices, each with its own key and certificate under the same CN. Each
  phone gets its own certificate, so a lost one can be revoked by serial
  number.

## Key handover to Wi-Fi

In automatic enrollment, the app generates a fresh EC key for each
certificate, on the strongest curve the server accepts and the phone can
make (P-521, then P-384). In a work profile whose owner app delegates certificate
installation and selection, the key is generated in the KeyChain,
non-exportable and in the phone's secure hardware (the TEE; StrongBox
usually only has P-256). The app stores the issued certificate chain with the
key and grants the key to Wi-Fi, which uses it by alias
(`WifiEnterpriseConfig.setClientKeyPairAlias()`). The state records
every alias, from before the key is generated, since the app can't list
KeyChain keys; keys that no suggestion uses are deleted once the current
certificate is confirmed (see [enrollment](enrollment.md)).

Without both delegated scopes, the key is generated in software. The app
hands the key and issued certificate chain directly to Wi-Fi in a
`WifiNetworkSuggestion` via
`WifiEnterpriseConfig.setClientKeyEntryWithCertificateChain()`. The key is
never written to disk and the app keeps no copy. The next Wi-Fi
certificate switches to the KeyChain path once both scopes are delegated,
and back when they are not.

In manual setup, the key must survive while the user has the CSR signed:

1. Generate an EC key pair in software (P-384, or P-521 where Wi-Fi can be
   held to TLS 1.3).
2. Encrypt the PKCS#8 private key with AES-GCM under a non-exportable
   Android Keystore key (new wrapping keys require an unlocked device;
   manual setup is interactive only) and store only the ciphertext.
3. Build a PKCS#10 CSR with CN = the EAP identity and export it.
4. Import the signed certificate (PEM, leaf first, optionally followed by
   the issuing CA) and verify that its public key matches the stored key.
5. Add the network as a `WifiNetworkSuggestion` or through
   `Settings.ACTION_WIFI_ADD_NETWORKS`. Wi-Fi imports the key into its own
   Android Keystore.
6. Delete the encrypted key and its Android Keystore wrapping key once the
   phone has connected.

Manual setup always uses the software path, with and without delegated
certificate scopes.

## Enrollment and renewal

See [enrollment](enrollment.md) for the full state machine and protocol
handling. In summary:

1. **Setup**: authorized with a short-lived, single-use code (typically
   from a QR code), never a reusable CA token. The server decides the CN,
   lifetime and role and ignores what the app puts in the CSR.
2. **Renewal authentication**: the app generates a separate EC P-384
   device key in its own Android Keystore (non-exportable, in the TEE),
   or EC P-384 in StrongBox where StrongBox can make it and otherwise
   EC P-256 in StrongBox, with hardware
   key attestation, and uses its
   device certificate for mutual TLS to the enrollment server only. RADIUS
   never trusts it. Each device credential also has an ML-DSA-87 key that
   signs every authenticated request.
3. **Renewal**: a daily JobScheduler job starts renewing at 2/3 of each
   certificate's lifetime. Every Wi-Fi renewal generates a new key: a
   software key can't be reused after Wi-Fi imports it, and the KeyChain
   path also uses a new key for each certificate. The app installs the new
   certificate in the suggestion and confirms it once Wi-Fi connects with
   it, so the server can revoke older certificates.
4. **Expiry warnings**: a notification warns when less than 1/6 of a
   certificate's lifetime remains and renewal hasn't succeeded, or when
   the server has refused the phone.

Certificate lifetimes stay long (months, not days). A phone with an
expired certificate can only renew over another network, and revocation is
handled by the CRL and the users file.

## ML-DSA request signatures

A device credential is an EC client certificate, because Android's TLS
stack can't present an ML-DSA client certificate and StrongBox has no
ML-DSA. To keep a copied EC key from being enough to use the credential,
every credential also gets a second, post-quantum key: ML-DSA-87 in the
Keystore TEE (Android 17 QPR1, API 37). It has purpose SIGN and digest
NONE, and its Keystore chain is registered with the credential in
`ML-DSA-Key`, with a proof in `ML-DSA-Key-Proof`.

Every authenticated request carries an `ML-DSA-Signature` over the method,
path, body, the client certificate and a value exported from the TLS
connection ([RFC 8446, section 7.5](https://www.rfc-editor.org/rfc/rfc8446#section-7.5)).
The exporter makes the signature specific to that connection: it can't be
replayed on another one, and a forged server certificate gets a different
value. A renewal signs with the old credential's key and proves the new
key over the same message, so the renewed credential works only with the
new key; the app keeps each credential and its key together and deletes
them together.

The app uses a small HTTP/1.1 client over an `SSLSocket` it opens itself
(`EstHttp`), not `HttpsURLConnection` or the platform's pooled client.
Headers must be final before `HttpsURLConnection` connects, but the
exporter exists only after the handshake and the signature must be written
after it. The client still opens one connection per request and asks for
`Connection: close`, so no connection from an old credential can be
reused. Proxy handling is explicit: `ProxySelector` is asked for the
server URI, an HTTP proxy gets a `CONNECT` tunnel, a SOCKS proxy gets a
SOCKS connection (the proxy resolves the target host), and a direct or no
proxy connects directly.

The JVM unit tests can't export TLS keying material, so they inject a fixed
exporter and a fake ML-DSA implementation and check the message layout,
headers and server-side proof. The real binding to a TLS connection and
the Keystore algorithm are covered by testing on a phone.

## Server side

The enrollment server is a separate project,
[eap-enroll-server](https://github.com/nosini/eap-enroll-server), running
in front of OpenBao. The app speaks EST-style endpoints
(`/.well-known/est/...`) against a configurable server URL with a pinned
CA fingerprint. Without an enrollment server, manual setup works with any
CA.

## Security requirements

- The Wi-Fi private key never leaves the device. With delegated
  certificate scopes it is non-exportable in the KeyChain. Otherwise, in
  automatic enrollment it exists in memory only during the request and
  handover; in manual setup it is encrypted at rest under a non-exportable
  Android Keystore key.
- Server validation is strict: only the configured CA certificate(s) are
  trusted and the configured server domain must match. The app won't save
  a network without both. No trust on first use, no "don't validate".
- Connections to the enrollment server use TLS 1.3 only, with a pinned CA
  fingerprint and hostname verification inside the handshake. The client
  refuses TLS session tickets, which stops TLS 1.2 ticket resumption (a
  TLS 1.3 PSK may still be resumed from the same client's cache); each
  credential gets its own client and SSLContext, closed on renewal, which
  is what isolates credentials from each other.
- The app holds no CA/OpenBao credentials and no long-lived secrets other
  than its hardware-backed device and ML-DSA keys.
- The enrollment server and Wi-Fi are separate trust domains: RADIUS never
  trusts the device credential, and a Wi-Fi certificate cannot enroll a
  new device.
- Logs, notifications and exception messages never contain private keys or
  one-time setup codes.

## References

- Android: `KeyChain`, `DevicePolicyManager`, `WifiEnterpriseConfig`,
  `WifiNetworkSuggestion`, `Settings.ACTION_WIFI_ADD_NETWORKS`, Android
  Keystore and StrongBox.
- RFC 7030 (EST).
