#!/bin/bash
# 仓库内构建：产物落在 build/，签名用环境变量里的 keystore
set -euo pipefail
SDK="${ANDROID_JAR:-/usr/lib/android-sdk/platforms/android-23/android.jar}"
DX="${DX:-/usr/lib/android-sdk/build-tools/debian/dx}"
OUT=build
VER=$(grep -o 'android:versionName="[^"]*"' AndroidManifest.xml | head -1 | cut -d'"' -f2)

rm -rf "$OUT" && mkdir -p "$OUT/gen" "$OUT/cls" "$OUT/dex"

aapt2 compile --dir res -o "$OUT/res.zip"
aapt2 link -o "$OUT/base.apk" -I "$SDK" --manifest AndroidManifest.xml \
  --java "$OUT/gen" --min-sdk-version 24 --target-sdk-version 28 "$OUT/res.zip"

javac -source 8 -target 8 -bootclasspath "$SDK" -d "$OUT/cls" -nowarn \
  $(find "$OUT/gen" -name '*.java') $(find src -name '*.java')

"$DX" --dex --output="$OUT/dex/classes.dex" "$OUT/cls"
cp "$OUT/base.apk" "$OUT/unsigned.apk"
(cd "$OUT/dex" && zip -qj ../unsigned.apk classes.dex)
zipalign -p -f 4 "$OUT/unsigned.apk" "$OUT/aligned.apk"

KS="${KS:-$HOME/secbox.keystore}"
if [ -f "$KS" ]; then
  apksigner sign --ks "$KS" --ks-pass "pass:${KSPASS:-android}" \
    --out "$OUT/SecBox-$VER.apk" "$OUT/aligned.apk"
  apksigner verify --print-certs "$OUT/SecBox-$VER.apk" | head -3
else
  echo "没有 keystore：$KS（用 KS=... 指定），先出未签名包 $OUT/aligned.apk"
fi
