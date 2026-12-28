#!/bin/bash
# Runs inside the Swift container, without network. Usage: read.sh <repository> <work folder holding codeql/>
# What the tool could not read goes into its logs only: it is collected, and ../reading/report.mjs refuses it.
set -euo pipefail
repository=$1
work=$2
here=$repository/.github/swift-reading

mkdir -p "$work/modules" "$work/results"
for module in CryptoKit DeviceCheck; do
  swiftc -parse-as-library -emit-module -module-name $module -o "$work/modules/$module.swiftmodule" "$here/$module.swift"
done

source=$work/helper
mkdir "$source"
cp "$repository"/library/native/apple/*.swift "$source/"
files=$(cd "$source" && ls ./*.swift | tr '\n' ' ')
"$work/codeql/codeql" database create "$work/helper.database" --language=swift --source-root="$source" \
  --command="swiftc -parse-as-library -emit-module -module-name Reading -I $work/modules -o $work/helper.swiftmodule $files"
find "$work/helper.database/log" -type f -name '*.log' -exec grep -hE 'ERRO|error:' {} + | sort -u > "$work/results/helper.errors" || true
"$work/codeql/codeql" database analyze "$work/helper.database" codeql/swift-queries:codeql-suites/swift-security-extended.qls \
  --format=sarif-latest --output="$work/results/helper.sarif"
chmod -R a+rX "$work/results"
