#!/bin/sh
# Builds weir.jar. Needs JDK 16 or newer.
set -e
cd "$(dirname "$0")"
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
LIB=$(ls "$PWD"/lib/flatlaf-*.jar)
javac --release 16 -encoding UTF-8 -Xlint:all,-options,-serial,-this-escape -cp "$LIB" -d "$B" src/weir/*.java
(cd "$B" && jar xf "$LIB" && rm -f META-INF/MANIFEST.MF && find . -name module-info.class -delete)
jar --create --file weir.jar --main-class weir.Main -C "$B" .
echo "OK: $PWD/weir.jar"
