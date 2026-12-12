#!/usr/bin/env bash
set -euo pipefail

src=$(cd "$(dirname "$0")" && pwd)
out="$VALIDATION_DIR/host.apk"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tools="$ANDROID_HOME/build-tools/35.0.0"
platform="$ANDROID_HOME/platforms/android-28/android.jar"
if [[ ! -f "$platform" || ! -x "$tools/aapt2" ]]; then
  sdkmanager --install 'platforms;android-28' 'build-tools;35.0.0'
fi

mkdir -p "$work/classes" "$work/dex" "$work/apk"
javac --release 8 -encoding UTF-8 -classpath "$platform" \
  -d "$work/classes" "$src/Runner.java"
jar cf "$work/host.jar" -C "$work/classes" .
"$tools/d8" --min-api 28 --lib "$platform" --output "$work/dex" \
  "$work/host.jar"
"$tools/aapt2" link -I "$platform" --manifest "$src/AndroidManifest.xml" \
  -o "$work/unsigned.apk"
cp "$work/dex"/classes*.dex "$work/apk/"
mkdir -p "$work/apk/lib/x86_64"
cp "$VALIDATION_DIR/librealexe.so" "$work/apk/lib/x86_64/librealexe.so"
cp "$VALIDATION_DIR/librealexe_probe.so" "$work/apk/lib/x86_64/librealexe_probe.so"
(cd "$work/apk" && zip -q -r "$work/unsigned.apk" .)
"$tools/zipalign" -f -p 4 "$work/unsigned.apk" "$work/aligned.apk"
keytool -genkeypair -keystore "$work/debug.jks" -storepass android -keypass android \
  -alias androiddebugkey -keyalg RSA -keysize 2048 -validity 10000 \
  -dname 'CN=Android Debug,O=Android,C=US'
"$tools/apksigner" sign --ks "$work/debug.jks" --ks-pass pass:android \
  --key-pass pass:android --out "$out" "$work/aligned.apk"
"$tools/apksigner" verify "$out"
