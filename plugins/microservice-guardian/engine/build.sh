#!/usr/bin/env sh
# Builds engine/guardian.jar from engine/src with JDK 17+ (no other dependencies).
set -eu
ENGINE="$(cd "$(dirname "$0")" && pwd)"
BIN="${JAVA_HOME:+$JAVA_HOME/bin/}"
rm -rf "$ENGINE/classes"
"${BIN}javac" --release 17 -encoding UTF-8 -Xlint:all -d "$ENGINE/classes" "$ENGINE"/src/guardian/*.java
"${BIN}jar" --create --file "$ENGINE/guardian.jar" --main-class guardian.Guardian -C "$ENGINE/classes" .
rm -rf "$ENGINE/classes"
echo "built $ENGINE/guardian.jar"
