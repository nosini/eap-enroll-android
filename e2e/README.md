# End-to-end test

Runs the app's enrollment client (`Enroller`, on the JVM) against a real
eap-enroll server. Only OpenBao is faked: `harness/` is a small Go program
that makes a throwaway PKI, answers the OpenBao calls the server makes,
writes the server's configuration and starts `eap-enroll serve`.

What it covers: setup with a one-time code, the first Wi-Fi certificate
and profile, confirming a new certificate (older ones revoked in OpenBao),
device credential renewal (old credential revoked) with the attestation
challenges the app uses, a replaced credential used again (device
disabled), too many certificates (429 `too_many_certificates`, the app
waits), single-use codes, a wrong CA fingerprint in the setup link, and a
disabled device or user. The
Android parts (Keystore key and its attestation, network suggestion,
broadcast, background job) are replaced by in-memory fakes; they need the
phone. Key attestation is off in this test: only a real phone can make an
attestation the server accepts.

Needs Go 1.27 and an `eap-enroll` binary built from eap-enroll-server:

```sh
e2e/run.sh /path/to/eap-enroll
```

The script builds the harness into `build/e2e/`, starts it, runs
`EndToEndTest` and stops it. The server's log ends up in
`build/e2e/run/server.log`. Without a running harness, `EndToEndTest` is
skipped in the normal unit test run.

For a phone test, run the harness by hand and reach it through
`adb reverse`:

```sh
build/e2e/e2e-harness -dir build/e2e/phone -eap-enroll /path/to/eap-enroll \
  -public-port 8443 [-device-ttl 1h] [-wifi-ttl 2h] [-wifi-key-curves P-384,P-521] \
  [-require-ml-dsa-key] [-server-key [-require-slh-dsa-key]] [-require-pq-key-exchange] \
  [-attestation-roots /path/to/attestation-roots.pem -app-signing-cert SHA256
   [-verified-boot-key HEX]]
```

- `-attestation-roots`: the server requires Android key attestation,
  trusting these roots (eap-enroll-server's
  `deploy/attestation-roots.pem`). The harness serves the server's
  revocation list itself, with one made-up entry, so Google's list isn't
  fetched and no real attestation key counts as revoked.
- `-app-signing-cert` (required with `-attestation-roots`, repeatable):
  the SHA-256 of the certificate the installed APK is signed with, which
  the attestation must name. For a debug build it's the
  `Signer #1 certificate SHA-256 digest` from
  `apksigner verify --print-certs app/build/outputs/apk/debug/app-debug.apk`.
  `-app-package` (default `eu.appwerf.eapenroll`; a debug build is
  `eu.appwerf.eapenroll.debug`) is the package name the
  attestation must name.
- `-verified-boot-key` (with `-attestation-roots`, repeatable): a hex
  verified-boot key the server accepts with `SelfSigned` boot, such as
  GrapheneOS's for the phone. Without it, such a phone gets `403
  attestation_refused`; the server log names the phone's key.
- `-device-ttl`: device credential lifetime (default `8760h`, at least
  `1h`), so a renewal comes due within the test.
- `-wifi-ttl`: Wi-Fi certificate lifetime (default `1440h`, at least `1h`).
- `-wifi-key-curves`: the server's `wifi_key_curves`, comma-separated
  (default: the server's own, P-384). `run.sh` uses `P-384,P-521`.
- `-require-ml-dsa-key`: the server refuses device credentials without an
  ML-DSA key (`403 ml_dsa_key_required`). Without it, the server accepts
  them with or without one. `EndToEndTest` runs without it: a JVM can't
  export TLS keying material, so it can't sign requests.
- `-server-key`: the server has an SLH-DSA key (called `a`) and a standby
  key (`b`), so its setup links have `slh` and it proves itself to the app.
  `EndToEndTest` runs without it, for the same reason.
- `-require-slh-dsa-key` (with `-server-key`): the server refuses device
  credentials without an SLH-DSA key (`403 slh_dsa_key_required`).
- `-require-pq-key-exchange`: the server refuses connections whose key
  exchange has no ML-KEM (`403 pq_key_exchange_required`).
- `POST …/server-key?active=A&standby=B` restarts the server with other
  SLH-DSA keys, called `A` and `B`; a new name makes a new key. For example
  `active=b&standby=c` rotates the keys. Without parameters the server has
  no key. Enrolled phones stay enrolled.
- A debug build signs with SLH-DSA far too slowly while the phone is locked
  (about 18 seconds per signature instead of 2.5), so the server closes the
  connection before a background renewal is sent. Set `isDebuggable = false`
  for the debug build type to test those.
- `POST …/code` (control URL in `build/e2e/phone/control`) runs the
  `eap-enroll` binary, which answers `exit status 1: <its stderr>` on
  failure. The fake OpenBao has only `alice` enabled (`bob` is
  disabled); other users need `POST …/group?user=U&group=staff` before
  `/code` works for them.

The harness puts a TCP proxy in front of the server that connects from a
different 127.x.y.z address for each connection, so the server's
per-address rate limits don't get in the way.
