#!/bin/sh
# Build, tests and output of the Java port (Linux, macOS, or Git Bash on Windows).
# Usage: sh build.sh [output folder]   (default: hua-proof/java-out in the temporary directory)
set -eu
cd "$(dirname "$0")"
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) SEP=';'; OUT="${1:-$(cygpath -m "${TMP:-/tmp}")/hua-proof/java-out}"; export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' ;;
  *) SEP=':'; OUT="${1:-/tmp/hua-proof/java-out}" ;;
esac
JAR=lib/bcprov-jdk18on-1.87.jar
EXPECTED=12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa
[ -f "$JAR" ] || { echo "Bouncy Castle missing: $JAR (see README.md, Installation section)"; exit 1; }
if command -v sha256sum >/dev/null 2>&1; then ACTUAL=$(sha256sum "$JAR" | cut -d' ' -f1 | tr -d '*\\'); else ACTUAL=$(shasum -a 256 "$JAR" | cut -d' ' -f1); fi
[ "$ACTUAL" = "$EXPECTED" ] || { echo "Unexpected SHA-256 fingerprint for $JAR: $ACTUAL"; exit 1; }
echo "Bouncy Castle 1.87: SHA-256 fingerprint verified ($ACTUAL)"

rm -rf "$OUT"; mkdir -p "$OUT/main" "$OUT/test"
javac --release 11 -Xlint:all -Werror -encoding UTF-8 -cp "$JAR" -d "$OUT/main" src/main/java/org/huaproof/*.java
javac --release 11 -Xlint:all -Werror -encoding UTF-8 -cp "$JAR$SEP$OUT/main" -d "$OUT/test" src/test/java/org/huaproof/*.java
jar --create --file "$OUT/huaproof.jar" -C "$OUT/main" .

CP="$JAR$SEP$OUT/main$SEP$OUT/test"
VECTORS=../../library/vectors/conformance-v1.json
if command -v node >/dev/null 2>&1; then
  node --no-warnings tools/differential.mjs "$OUT/differential.json"
  java -Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -cp "$CP" org.huaproof.TestRunner "$VECTORS" "$OUT/differential.json"
else
  java -Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -cp "$CP" org.huaproof.TestRunner "$VECTORS"
fi
java -Dfile.encoding=UTF-8 -Dsun.stdout.encoding=UTF-8 -cp "$CP" org.huaproof.PortOutput "$VECTORS" out/port-output.json
if command -v node >/dev/null 2>&1; then
  (cd ../../library && node --no-warnings tools/verify-port-output.mjs ../ports/java/out/port-output.json)
fi
echo 'Java port: all green.'
