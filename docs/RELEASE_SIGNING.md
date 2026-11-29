# Nipto release signing runbook

This runbook is for the repository owner. It prepares reproducible Android
release signing without committing a keystore, a password, or a production
bundle. No APK/AAB is built by the setup step, and no AAB has been produced by
the agent workflow. CI builds only debug APK/AAB artifacts.

## 1. Create and store the keystore outside the repository

Create a dedicated release keystore on an owner-controlled machine. Keep the
`.jks`/`.keystore` file in a password manager or hardware-backed secret store,
outside `C:\Nipto`. The repository ignores keystore files and `key.properties`,
but the script also refuses a keystore path inside the repository so an
accidental local copy cannot become part of the release process.

Example keystore generation (run once, outside the repository):

~~~powershell
keytool -genkeypair -v -keystore C:\Secure\Nipto\release.jks -alias nipto -keyalg RSA -keysize 2048 -validity 10000
~~~

Record the store password, key password and alias in the same secret store. Do
not paste them into chat, source files, CI logs or issue comments.

## 2. Generate the Android project and apply Nipto configuration

The Android platform tree is generated and gitignored. On the release machine:

~~~powershell
cd C:\Nipto\mobile\app
flutter clean
flutter pub get
C:\src\flutter\bin\flutter.bat create --platforms=android,web --org com.nipto --project-name nipto .
cd C:\Nipto
python scripts/configure_android_platform.py
python scripts/setup_nipto_credentials.py import-google-services C:\Secure\Nipto\google-services.json
~~~

`configure_android_platform.py` pins the Gradle plugin, SDK levels, manifest
permissions, OAuth callback and signed-media desugaring. Never hand-edit the
generated Gradle files as the only record of the release configuration.

## 3. Configure release signing

Set the four owner-held values as environment variables for the setup command
only:

~~~powershell
$env:NIPTO_RELEASE_KEYSTORE = 'C:\Secure\Nipto\release.jks'
$env:NIPTO_RELEASE_STORE_PASSWORD = '<from secret store>'
$env:NIPTO_RELEASE_KEY_PASSWORD = '<from secret store>'
$env:NIPTO_RELEASE_KEY_ALIAS = 'nipto'
python scripts/configure_android_release_signing.py
Remove-Item Env:NIPTO_RELEASE_STORE_PASSWORD, Env:NIPTO_RELEASE_KEY_PASSWORD
~~~

The script writes the ignored `mobile/app/android/key.properties` and patches
the generated `mobile/app/android/app/build.gradle.kts` so the `release` build
uses the named signing config instead of the debug key. It prints no secret
material and creates no build artifact. Re-run it after any
`flutter create`/`configure_android_platform.py` regeneration; it is
idempotent.

## 4. Verify before building

Run the same checks that CI runs, plus the credential gate:

~~~powershell
python -m unittest discover -s scripts -p 'test_*.py'
python scripts/test_nipto_production_readiness.py
python scripts/setup_nipto_credentials.py check
cd C:\Nipto\mobile\app
C:\src\flutter\bin\flutter.bat analyze --no-fatal-infos
C:\src\flutter\bin\flutter.bat test
C:\src\flutter\bin\flutter.bat build apk --debug
~~~

`setup_nipto_credentials.py check` exits non-zero until TURN secrets are
configured. Do not bypass that gate.

## 5. Owner-controlled release build and upload

Only after all production gates in `README.md` are satisfied, on the release
machine with the keystore available:

~~~powershell
cd C:\Nipto\mobile\app
C:\src\flutter\bin\flutter.bat build appbundle --release
~~~

Upload the resulting signed AAB through the owner's Play Console account and
complete policy declarations, Data safety, permission justifications and staged
rollout there. The agent workflow must not perform this step, must not create a
production AAB locally, and must never receive the keystore or its passwords.

## 6. Rotation

If a release key or password is exposed, generate a new keystore, update the
four environment variables, re-run step 3, and coordinate the app-signing
certificate change with Play Console enrollment before the next upload. Do not
reuse a key that has appeared in chat, a screenshot or a CI log.
