# Development

## Building

Building needs JDK 17 and an Android SDK with platform 37.2 and
build-tools 37.0.0.

    ./gradlew testDebugUnitTest assembleDebug

The debug APK ends up in `app/build/outputs/apk/debug/`.
[e2e/README.md](../e2e/README.md) describes the end-to-end test against
eap-enroll-server.

## Dependencies

Gradle checks every downloaded artifact (plugins included) against the
SHA-256 in `gradle/verification-metadata.xml`, locally and in CI. After
changing a dependency or a plugin version, regenerate the file with the
tasks that resolve them, from an empty Gradle home as CI starts with (a
warm cache skips metadata files such as BOMs that a cold one fetches),
then review the diff (new entries only for the changed dependencies):

    GRADLE_USER_HOME=$(mktemp -d) ./gradlew --no-daemon --no-configuration-cache \
      --write-verification-metadata sha256 \
      help :app:testDebugUnitTest :app:lintDebug :app:lintRelease \
      :app:assembleDebug :app:assembleRelease

Keep `buildToolsVersion` in `app/build.gradle.kts` in sync with
`.github/actions/setup-android/action.yml` and the APK signing job in
`.github/workflows/release.yml`. The setup action also pins the JDK and
SDK platform. The signing job's `min-sdk` must match the app's `minSdk`.

## Release builds

[Releases](releases.md) covers the GitHub workflows, signing keys and
verification. CI runs Gradle without signing credentials and signs the
resulting APK in a separate job.

For local release builds, put the signing details in a gitignored
`keystore.properties` next to `settings.gradle.kts`. `SIGNING_*`
environment variables take precedence, and a relative `storeFile` is
relative to the checkout. Without signing details, `assembleRelease`
writes an unsigned APK.

```properties
storeFile=/path/to/release.jks
storePassword=...
keyAlias=eapenroll
```

## Debug and release builds side by side

A debug build has its own package, `eu.appwerf.eapenroll.debug`, and is
called "EAP Enroll (debug)", so it installs next to a release build: the
two are signed with different keys and Android won't update one with the
other. They are separate apps with separate enrollments, keys and network
suggestions. Both open `eapenroll://setup` links, so Android asks which one
to use. A server that requires key attestation must name the debug
package for the debug build (the e2e harness's `-app-package`).

Android's key rotation would allow an in-place update, but a rotated
app's key attestation names the oldest certificate in its signing history
(`KeyAttestationApplicationIdProviderService` reads `GET_SIGNATURES`).
That would make the debug key the app's attested identity for good.
