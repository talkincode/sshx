#!/bin/sh
# Rebuild the embedded helper with Android SDK Platform 36 and Build Tools 36.0.0.
set -eu
cd "$(dirname "$0")"
dest=$PWD
sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-"$HOME/Library/Android/sdk"}}
jar="$sdk/platforms/android-36/android.jar"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
javac -g:none -source 8 -target 8 -bootclasspath "$jar" -d "$tmp" SshxUi.java
cd "$tmp"
"$sdk/build-tools/36.0.0/d8" --release --min-api 26 --lib "$jar" ./*.class
base64 <classes.dex | tr -d '\r\n' | fold -w 76 >"$dest/classes.dex.b64"
