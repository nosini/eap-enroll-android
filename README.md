# EAP Enroll

EAP Enroll puts an EAP-TLS client certificate for WPA2/WPA3-Enterprise
Wi-Fi on an Android phone and renews it before it expires. The private key
is made on the phone and stays there: Wi-Fi uses it from the phone's
keystore, and it is never exported, copied or typed in.

It's meant for personal phones on self-hosted networks. It doesn't
need device management, a work profile or Google Play services.

- One-step setup from a QR code or link from
  [eap-enroll-server](https://github.com/nosini/eap-enroll-server), which
  issues the certificates from an [OpenBao](https://openbao.org) PKI.
- Automatic renewal in the background. Old certificates are revoked once
  the new one has connected.
- The phone authenticates to the server with a key in its secure hardware
  (StrongBox or the TEE), with hardware key attestation.
- A second, post-quantum key per device credential (ML-DSA-87), in the
  phone's TEE, signs every request to the server. It needs Android 17 QPR1
  or later.
- If the server has an SLH-DSA key, it proves itself to the phone with that
  key on every connection, and a third key per device credential
  (SLH-DSA-SHA2-256f) also signs every request. This works on every
  supported Android version.
- A manual mode for any CA: the app makes the key and a certificate
  request (CSR) to be signed by the CA, and imports the certificate.

## Requirements

- Android 12 or later.
- For the ML-DSA request key: Android 17 QPR1 or later. On older Android
  the app still enrolls and renews while the server doesn't require it.
- A Wi-Fi network with EAP-TLS (WPA2-Enterprise or WPA3-Enterprise).
- For enrollment and renewal: an eap-enroll-server for the network.
  Without one, use [manual setup](#manual-setup).

Tested on a Pixel 10 Pro XL with GrapheneOS (Android 17). Other phones
should work but haven't been tried.

## Install

Download `eap-enroll-<version>.apk` from the
[releases](https://github.com/nosini/eap-enroll-android/releases) and open
it on the phone, or install it with `adb install`.

Releases are signed with this certificate (check with
`apksigner verify --print-certs`):

    CN=EAP Enroll
    SHA-256 13:F8:8F:4D:76:22:54:BA:A4:32:A9:44:29:E2:85:C2:B0:C0:84:33:E4:28:E3:1C:92:62:9A:4E:14:94:75:05

For releases with `SHA256SUMS`, [verify the three signatures and the
APK checksum](docs/releases.md#verifying-a-download) with OpenSSL 3.5 or
newer.

Releases after 0.5.0 also have a build provenance attestation, a
Sigstore signature that ties the APK's SHA-256 to the commit and the
GitHub Actions run that built it. Check it with the GitHub CLI:

    gh attestation verify eap-enroll-<version>.apk \
        --repo nosini/eap-enroll-android \
        --signer-workflow nosini/eap-enroll-android/.github/workflows/sign.yml \
        --source-ref refs/tags/v<version> --deny-self-hosted-runners

For versions 0.5.1 through 0.9.0, use `build.yml` in place of `sign.yml`.

Releases after 0.5.0 are also immutable: once published, their APK and tag
can't be changed. This checks a download against GitHub's attestation
of the release:

    gh release verify-asset v<version> eap-enroll-<version>.apk \
        --repo nosini/eap-enroll-android

## Set up

1. Ask the network's administrator for a setup code. They run
   `eap-enroll code` on the server, which shows a QR code with an
   `eapenroll://setup?...` link. The code works once and expires after a
   few minutes. If setup fails, the app says whether the same link can be
   tried again or a new one is needed. If the server has an SLH-DSA key,
   the link also carries that key's fingerprint, and the app sends the
   code only after the server has proven that it has the key.
2. Scan the QR code. If the camera app opens the link, EAP Enroll opens
   with it filled in. Otherwise copy the link, open EAP Enroll and tap
   **Paste link**.
3. If the network is WPA3-Enterprise only, turn on **WPA3-Enterprise only
   network**. The server doesn't tell the app this. The choice stays with
   the enrollment; changing it takes a new setup.
4. Tap **Set up**. If the phone is already enrolled, the app first asks to
   confirm replacing the current enrollment: the dialog shows the new
   link's server and CA fingerprint and says whether either differs from
   the current enrollment's. Tap **Replace** to continue. Then the app
   gets its device credential, the network's settings and the first Wi-Fi
   certificate, and adds the network to Wi-Fi.
5. Android asks whether to allow the suggested network. Allow it. The phone
   then connects to the network on its own; Wi-Fi settings show it as
   "Connected via EAP Enroll".
6. The app then lists what's still missing, such as location for
   confirming renewals and notifications for warnings. Both are optional;
   see [Permissions](#permissions).

## Renewal

The app checks once a day whether anything is due. A Wi-Fi certificate is
renewed at two thirds of its lifetime (40 days for a 60-day certificate).
The new certificate is used from the next connection.

After the phone has connected with the new certificate, the app tells the
server, which revokes the older ones. Until then, the older certificates
stay valid until they expire.

The app's own credential for the server is renewed the same way, at two
thirds of its lifetime (for example after eight months of a year). If the phone
misses that, for example because it was off for months, the credential
expires and the phone needs a new setup link.

Each device credential also has an ML-DSA-87 key, kept with it in the
phone's TEE. Every request that uses the credential is signed with that
key. A renewal makes a new one, and a credential issued without one is
renewed early to add it once the phone can make it. The same goes for an
SLH-DSA key, with a server that has one itself.

The main screen shows whether everything is in order, the details of both
certificates, and where the device's ML-DSA key lives (`TEE, attested`)
or `none` on a phone or app that can't make one. **SLH-DSA key** says how
that key is stored, and **Server proof** whether the server has to prove
itself with its SLH-DSA key as well as its TLS certificate. A notification
warns if a certificate is close to expiring and renewal hasn't worked, or
if the server has refused the phone.

- **Check now** runs the daily check straight away. On a phone that doesn't
  require server proofs yet, it also asks whether the server has an SLH-DSA
  key, instead of waiting for the next Wi-Fi renewal.
- **Renew certificate** gets a new Wi-Fi certificate even if nothing is
  due. It refuses while the current certificate hasn't been confirmed.
- **Remove enrollment** (in the menu) deletes the app's keys and
  certificates and removes the network from Wi-Fi. It doesn't revoke
  anything on the server; ask the administrator to disable the device.
- **Activity log** (in the menu) shows what the app did, including
  background checks and connection handling, for bug reports.

## Permissions

| Permission | Why |
| --- | --- |
| Wi-Fi and network state | Adding the network, and running the daily check only when online. |
| Network (GrapheneOS) | Reaching the enrollment server. |
| Nearby devices (Android 17) | Reaching an enrollment server on the local network. The app asks only for local network access (`ACCESS_LOCAL_NETWORK`), which Android lists under Nearby devices; it has no Bluetooth or Wi-Fi device scanning permissions. Asked for when setting up; without it, Android drops connections to local addresses and they time out. Not needed for a server on the internet. |
| Location, "all the time" (optional) | Android only tells an app that a connection through its network worked if the app may read Wi-Fi scan results, which needs location. With "only while using the app", renewals are confirmed only while the app is open. Without it, they're not confirmed at all. |
| Notifications (optional) | Warnings about failing renewals. |
| Run at startup | Keeping the daily check scheduled after a restart. |

The first denial of a permission, or cancelling its prompt, only leaves the
card in place: Android would ask again. Once Android won't ask any more,
because the permission was denied for good, tapping its card opens the
app's settings.

## Manual setup

Without an enrollment server, open **Manual setup** (on the setup screen
or in the menu) and follow its steps:

1. Enter the SSID exactly as broadcast (including any spaces), the EAP
   identity and the RADIUS server's domain, choose the security type, and
   tap **Import CA certificate**: the CA that signed the RADIUS server's
   certificate.
2. Choose the key curve (P-384, or P-521 where the phone's Wi-Fi can be
   held to EAP-TLS 1.3; P-521 is disabled and P-384 used otherwise), then
   **Generate key and CSR**, then share, save or copy the CSR and have it
   signed by the network's CA.
3. **Import file** or **Paste** the signed certificate.
4. **Add network**, or **Save through Settings** to add it as a normal
   saved network.
5. Once the phone has connected, **Delete key and certificate**. Wi-Fi
   keeps its own copy.

Manual certificates aren't renewed; repeat the steps before they expire.

## Troubleshooting

- **Setup fails with "connection closed".** A VPN app may be taking the
  connection and unable to reach the server. Let the VPN reach the server,
  or exclude EAP Enroll from the VPN.
- **Setup or renewal times out.** On Android 17, an enrollment server on
  the local network needs the **Nearby devices** permission. Allow it in
  the app's settings; tapping **Allow nearby devices** on the main screen
  opens them if Android won't ask any more.
- **"The server didn't prove itself" or "proved itself with an unknown
  key".** The server answered, but not with an SLH-DSA key the phone knows.
  Something may be intercepting the connection, or the server's key was
  removed, or replaced twice since the phone's last Wi-Fi renewal. The app
  sent nothing else and keeps the enrollment. It tries again on its own; if
  the server's keys really changed, the phone needs a new setup link.
- **The camera shows the link but doesn't open the app.** Some camera
  apps, including GrapheneOS Camera, don't open `eapenroll://` links. Paste
  the link instead.
- **"The app isn't allowed to use the network".** On GrapheneOS, network
  access is a permission that can be turned off. Allow **Network** in the app's
  settings.
- **The phone doesn't connect after the network was disconnected or
  forgotten.** Android then stops connecting to the app's network on its own.
  Select the network in Wi-Fi settings once, or turn Wi-Fi off and on.
- **The Wi-Fi network disappeared after turning off Wi-Fi control.** Turning
  off **Wi-Fi control** (Settings > Apps > Special app access) makes Android
  delete the app's suggested network and its key. Turn Wi-Fi control back on
  and tap **Check now** (or wait for the daily check): the app reinstalls
  the network with a new certificate once the current one is confirmed, and
  Android asks to allow the suggested network again.
- **Renewals aren't confirmed.** Check the location permission. With the
  app open, turning Wi-Fi off and on confirms within a minute or so
  (or tap **Check now** once it has reconnected).

## How it works

Without device management, EAP Enroll generates the Wi-Fi key in software
for each certificate and hands the key and certificate to Wi-Fi in a
network suggestion. Wi-Fi stores them in its own keystore; the app keeps
no copy.

In a work profile whose owner app delegates certificate installation and
selection to EAP Enroll, the Wi-Fi key is generated in the KeyChain
instead, in the phone's secure hardware, and can't be exported. Wi-Fi uses
the key by alias. The app switches to that path with the next Wi-Fi
certificate, at the next renewal or with **Renew certificate**. The main
screen says which kind of key the current certificate uses.

The enrollment server says which curves it accepts for the Wi-Fi key, and
the app uses the strongest one the phone can use: EC P-521 or P-384. A
P-521 key works only over EAP-TLS 1.3, so the app uses P-521 only on
Android 14 or later with Wi-Fi TLS 1.3 support, and then sets TLS 1.3 as
the network's minimum; the RADIUS server needs EAP-TLS 1.3 too. Other
phones get P-384, or no certificate if the server accepts only P-521.

The app authenticates to the enrollment server with a separate device
credential, whose key stays in the phone's StrongBox or TEE. RADIUS never
accepts that credential, and the server can require proof by hardware key
attestation that the key is really in secure hardware.

A device credential also has an ML-DSA-87 key in the phone's TEE, and every
request made with the credential carries a signature from it. The
signature also covers a value exported from that TLS connection, so it
can't be replayed, and a stolen EC key alone isn't enough to use the
credential. ML-DSA keys need Android 17 QPR1 or later. A server can require
them; a phone that can't make one then needs a new setup link once it can.
A server that doesn't require them yet accepts the credential and the app
adds the key at an early renewal.

A server can also have an SLH-DSA-SHA2-256f key. SLH-DSA rests on nothing
but a hash function, so it stays safe even if both elliptic curves and
lattices (which ML-DSA is built on) are broken. The phone gets the key's
fingerprint from the setup link, or from the server once it's enrolled.
From then on the server has to sign a value from each new TLS connection
before the app sends its request, so a forged TLS certificate isn't enough
to pose as the server. Device credentials get an SLH-DSA key of their own
in return, which signs every request besides the ML-DSA key. Android's
secure hardware has no SLH-DSA, so the app does the signing itself; the key
is stored encrypted with a key that stays in the phone's StrongBox or TEE.

More detail:

- [docs/enrollment.md](docs/enrollment.md): setup, renewal, confirmation,
  and how the app handles the server's answers.
- [docs/design.md](docs/design.md): the design and the reasoning behind it.
- [docs/key-handover.md](docs/key-handover.md): the proof of concept
  and the Android behaviour it found.
- [docs/development.md](docs/development.md): building, tests and
  release signing.

## License

EAP Enroll is licensed under the [Mozilla Public License 2.0](LICENSE).
