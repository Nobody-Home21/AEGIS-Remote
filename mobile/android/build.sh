#!/usr/bin/env bash
# Android 9+, API 35. Generates a disposable signing identity only for local testing.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
dist=$1
[[ "$dist" = /* && ! -e "$dist" && ! -L "$dist" ]]
bt="${ANDROID_BUILD_TOOLS:?Set ANDROID_BUILD_TOOLS to the Android 35 build-tools folder}"
jar="${ANDROID_JAR:?Set ANDROID_JAR to android-35/android.jar}"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp"/{classes,dex,tests}
javac --release 11 -d "$tmp/tests" src/lab/aegis/assist/Hub.java test/HubTest.java
java -cp "$tmp/tests" lab.aegis.assist.HubTest
"$bt/aapt2" compile --dir res -o "$tmp/res.zip"
"$bt/aapt2" link -I "$jar" --manifest AndroidManifest.xml -o "$tmp/base.apk" "$tmp/res.zip"
javac -encoding UTF-8 --release 11 -cp "$jar" -d "$tmp/classes" src/lab/aegis/assist/*.java
"$bt/d8" --min-api 28 --release --lib "$jar" --output "$tmp/dex" "$tmp"/classes/lab/aegis/assist/*.class
(cd "$tmp/dex" && zip -q -0 "$tmp/base.apk" classes.dex)
"$bt/zipalign" -p -f 4 "$tmp/base.apk" "$tmp/aligned.apk"
export LAB_PASS
LAB_PASS=$(openssl rand -hex 32)
keytool -genkeypair -alias test61 -storetype PKCS12 -keyalg RSA -keysize 3072 -validity 90 -dname "CN=AEGIS M61 Disposable Evaluation" -keystore "$tmp/lab.p12" -storepass:env LAB_PASS
"$bt/apksigner" sign --ks "$tmp/lab.p12" --ks-pass env:LAB_PASS --out "$tmp/evaluation.apk" "$tmp/aligned.apk"
"$bt/apksigner" verify --verbose --print-certs "$tmp/evaluation.apk"
"$bt/zipalign" -c 4 "$tmp/evaluation.apk"
cp -n "$tmp/evaluation.apk" "$dist"
