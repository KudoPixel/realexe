#!/usr/bin/env bash
set -euo pipefail

NDK="${ANDROID_NDK_HOME:-${NDK:-}}"
if [[ -z "$NDK" ]]; then
    echo "Error: Set ANDROID_NDK_HOME or NDK environment variable."
    exit 1
fi

TOOLCHAIN="$NDK/build/cmake/android.toolchain.cmake"
ABIS=("arm64-v8a" "armeabi-v7a" "x86_64")
API_LEVEL=24

rm -rf build dist
mkdir -p dist

for ABI in "${ABIS[@]}"; do
    echo "=== Building for $ABI ==="
    cmake -B "build/$ABI" -S . \
        -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
        -DANDROID_ABI="$ABI" \
        -DANDROID_PLATFORM="android-$API_LEVEL" \
        -DCMAKE_BUILD_TYPE=Release

    cmake --build "build/$ABI" -j"$(nproc)"

    mkdir -p "dist/$ABI"
    cp "build/$ABI/librealexe.so" "dist/$ABI/librealexe.so"
done

echo "Done! Output files in dist/:"
find dist -name "*.so"
