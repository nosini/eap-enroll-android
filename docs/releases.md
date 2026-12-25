# Releases

Bump `versionCode` and `versionName` together in `app/build.gradle.kts`.
Push the commit to `main` first, then push a signed tag matching
`v` followed by the exact `versionName`. For example, for version 1.2.3:

```sh
git tag -s v1.2.3 -m "EAP Enroll 1.2.3"
git push origin v1.2.3
```

Versions such as `1.2.3` and `1.2.3-1` are stable. Other suffixes such as
`-rc1` mark prereleases. A stable release becomes Latest unless a newer
version is already out.

## Verifying a download

Put the APK, `SHA256SUMS` and its three `.sig` files in a directory with
the public keys from `keys/` at the release tag. With OpenSSL 3.5 or newer,
check that all three signatures verify and the APK name and checksum
match the intended version:

```sh
openssl pkeyutl -verify -pubin -inkey release-mldsa87.pub -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.mldsa87.sig
openssl pkeyutl -verify -pubin -inkey release-slhdsa256s.pub -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.slhdsa256s.sig
openssl pkeyutl -verify -pubin -inkey release-ed448.pub -rawin \
    -in SHA256SUMS -sigfile SHA256SUMS.ed448.sig
sha256sum -c SHA256SUMS
```

ML-DSA-87 and SLH-DSA-SHA2-256s provide post-quantum signatures over the
checksum file. Ed448 provides a classical signature. Android checks the
separate signature inside the APK when installing an update. The
[installation instructions](../README.md) give the certificate fingerprint
and the GitHub CLI commands for checking build provenance and the immutable
release.

## Workflows

`checks.yml` runs ShellCheck, actionlint, the JVM unit tests and release
lint on pushes to `main`, pull requests and manual runs. A manual run of
`build.yml` produces an unsigned APK.

Only a `v*` tag triggers `release.yml`. It checks the version, the tagged
commit's reachability from the default branch and the presence of the three
public keys before running these steps:

1. Run `checks.yml`. Only the checks use a shared Gradle cache.
2. Run `build.yml` on a fresh runner to build and hash the unsigned APK.
3. Run `sign-apk.yml` without a checkout or Gradle. It checks the hash,
   aligns and signs the APK, verifies the certificate and v2 or v3 signature,
   and rejects JAR signature files. It hashes the signed `eap-enroll-VERSION.apk`.
4. Run `sign.yml` with that checksum. One job signs `SHA256SUMS` and verifies
   each signature against the public keys. A separate job creates the GitHub
   provenance attestation. Only that job can request an OIDC token.
5. Verify the three signatures and compare the signed checksums with the
   downloaded files before publishing. Only this job has write access to
   the repository.

A re-run can finish a draft left by a failed upload. Extra files in the
draft block publication. Published releases are immutable and a fix needs
a new version.

## Release keys

The `release` environment must allow only `v*` tags. Restrict creation,
updates and deletion of those tags with a ruleset. Keep release immutability
enabled under **Settings → General → Releases**.

### Checksum signing

Generate a separate set of keys for this project on a trusted host outside
any checkout. Use OpenSSL 3.5 or newer. Keep a backup of the private keys
outside GitHub.

```sh
(
    set -eu
    umask 077
    mkdir eap-enroll-android-release-keys
    cd eap-enroll-android-release-keys
    openssl genpkey -algorithm ML-DSA-87 -out release-mldsa87.key
    openssl genpkey -algorithm SLH-DSA-SHA2-256s -out release-slhdsa256s.key
    openssl genpkey -algorithm ED448 -out release-ed448.key
    for alg in mldsa87 slhdsa256s ed448; do
        openssl pkey -in "release-$alg.key" -pubout -out "release-$alg.pub"
    done
)
```

From the same directory, upload the three private PEM files to the existing
`release` environment with the GitHub CLI:

```sh
(
    set -eu
    cd eap-enroll-android-release-keys
    repo=nosini/eap-enroll-android
    test -s release-mldsa87.key
    test -s release-slhdsa256s.key
    test -s release-ed448.key
    gh secret set RELEASE_SIGNING_KEY_MLDSA87 --repo "$repo" --env release < release-mldsa87.key
    gh secret set RELEASE_SIGNING_KEY_SLHDSA256S --repo "$repo" --env release < release-slhdsa256s.key
    gh secret set RELEASE_SIGNING_KEY_ED448 --repo "$repo" --env release < release-ed448.key
)
```

Copy only `release-mldsa87.pub`, `release-slhdsa256s.pub` and
`release-ed448.pub` into `keys/` in the repository and commit them before
tagging. When rotating the keys, update all three secrets and public files
together. Older releases verify with their own tags' public keys.

### Android keystore

Keep the existing PKCS12 keystore and its backup. Android requires the same
signing identity for updates. Uninstalling deletes the app's keys and Wi-Fi
network. The key alias is `eapenroll`. The `release` environment holds
`SIGNING_KEYSTORE_BASE64` (the base64-encoded keystore) and
`SIGNING_STORE_PASSWORD` (the store and key password). The repository
variable `SIGNING_CERT_SHA256` holds the certificate fingerprint from
`keytool -list -v`.

For a new, independent app only, create its keystore outside the checkout:

```sh
keytool -genkeypair -keystore release.jks -storetype PKCS12 \
    -alias eapenroll -keyalg EC -groupname secp384r1 \
    -sigalg SHA384withECDSA -validity 10000 -dname "CN=EAP Enroll"
```
