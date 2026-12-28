#!/bin/bash
# Runs inside the Swift container, without network. Usage: read.sh <repository> <work folder holding codeql/>
# Two databases: the shipped helper alone, then the helper with a file of planted faults that the analysis has to catch.
set -euo pipefail
repository=$1
work=$2
here=$repository/.github/swift-reading

mkdir -p "$work/modules" "$work/results"
for module in CryptoKit DeviceCheck; do
  swiftc -parse-as-library -emit-module -module-name $module -o "$work/modules/$module.swiftmodule" "$here/$module.swift"
done

for name in helper planted; do
  source=$work/$name
  mkdir "$source"
  cp "$repository"/library/native/apple/*.swift "$source/"
  if [ $name = planted ]; then cp "$here/Planted.swift" "$source/"; fi
  files=$(cd "$source" && ls ./*.swift | tr '\n' ' ')
  "$work/codeql/codeql" database create "$work/$name.database" --language=swift --source-root="$source" \
    --command="swiftc -parse-as-library -emit-module -module-name Reading -I $work/modules -o $work/$name.swiftmodule $files"
  # What the tool could not read goes into its logs only: it is collected, and ../reading/report.mjs refuses it.
  find "$work/$name.database/log" -type f -name '*.log' -exec grep -hE 'ERRO|error:' {} + | sort -u > "$work/results/$name.errors" || true
  "$work/codeql/codeql" database analyze "$work/$name.database" codeql/swift-queries:codeql-suites/swift-security-extended.qls \
    --format=sarif-latest --output="$work/results/$name.sarif"
done
chmod -R a+rX "$work/results"
