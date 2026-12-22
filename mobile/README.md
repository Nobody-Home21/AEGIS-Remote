# AEGIS Assist on a phone or tablet

M61 is for an isolated lab. The phone acts as a helper on an attended session. The native clients run the same touch workspace as the private hub and provide certificate handling and printing. They need a reachable M61 **/assist/** listener. They do not take control of the phone, expose it as an OS host, use accessibility services or run unattended.

## Prepare a private test

1. Use the **two-device** procedure in the full project's docs/M61-OPERATIONS.md. Create a dedicated technician certificate. Retain a distinct host identity on the Windows or Linux computer. Do not place a CA private key, host key or administrator bundle on the phone.
2. Use a dedicated test profile. Verify the server CA fingerprint out of band. Install and trust only the verified lab CA in this profile. Use a DNS name in the server certificate and the exact HTTPS port. Choose the **system browser before pairing** for downloads, file offers and calls. It needs its own installed client identity. Browser support for client certificates, camera, display capture, storage quotas and printing varies.
3. Open the HTTPS hub, for example `https://assist.example.test:8443/assist/`. Enter the desktop host ID and select **Connect**. Compare all five fingerprint groups in a trusted conversation before accepting the one-time code. The host must separately approve any requested remote input. For print previews choose a browser partner in a view-only session. Tap **Print** in the app toolbar with the received preview open. End the session before closing the client.
4. Check rotation, screen lock, background return, network loss, wrong identities, device revocation and print cancellation in a physical-device trial. Remove test app data, certificates, downloaded files and the test trust anchor afterwards. Screen previews and the print system can hold sensitive data. Keep test material non-sensitive.

## Android

Use a test device with Android 9 or later and an up-to-date Android System WebView. Install the private CA in the test profile, then import the password-protected technician identity.pfx as a client certificate. Enter the hub in the app and select the matching KeyChain identity. The evaluation build permits installed user trust anchors as well as the system trust store. Certificate errors must be resolved at the source. Use a clean managed profile with no unrelated user CAs.

The APK is compiled against API 35 and signed with a disposable local evaluation key. No key is distributed. Rebuilds and future publisher-signed versions require uninstalling this evaluation build and clearing its data. This is not a store release. To build on Linux, use JDK 21, Android platform 35, SDK Build Tools 35, OpenSSL and zip. Run from the parent of the android folder.

```bash
export ANDROID_JAR="$ANDROID_HOME/platforms/android-35/android.jar"
export ANDROID_BUILD_TOOLS="$ANDROID_HOME/build-tools/35.0.0"
bash android/build.sh "$PWD/AEGIS-M61-Android-Evaluation.apk"
```

The build needs a new output path. It tests origin handling, compiles the Java app, aligns and signs the APK and verifies the signature. Keep a separate publisher signing process for any release.

## iOS and iPadOS

The SwiftUI and WKWebView project targets iOS 16 and later. It is source only. The project and Swift grammar were parsed on Linux. An Xcode build, signing, real-device test, app icon set and store review remain outstanding.

Open `ios/AEGIS.xcodeproj` in Xcode on macOS. Select a development team, set a unique bundle identifier and choose a test device. The project uses the system frameworks. Build and run the AEGIS target. The app prompts for a password-protected technician PFX or P12 on each connection. Select one local file under 1 MiB containing one identity. The app uses a nonpersistent web data store and can remember the hub address separately. Delete the imported file from Files and any synced location after the test. Using Safari instead requires installing the client identity into the test profile. On iPad also verify the print presentation and page layout.

## Limits

The clients connect to AEGIS only. They depend on the hub for the web workspace. Neither client has passed a hardware run. A mobile-sized Chromium viewport tests layout and browser behavior only. A connection from another device cannot use a desktop loopback practice address. Do not expose practice mode to the network.
