#!/usr/bin/env sh
# Builds engine/guardian.jar from engine/src with JDK 17+ (no other dependencies).
set -eu
ENGINE="$(cd "$(dirname "$0")" && pwd)"

# JAVA_HOME first, then PATH, then the JDK that `java` belongs to (on Windows the Oracle
# javapath shim puts java and javac on PATH but not jar).
find_tool() {
    if [ -n "${JAVA_HOME:-}" ] && { [ -x "$JAVA_HOME/bin/$1" ] || [ -x "$JAVA_HOME/bin/$1.exe" ]; }; then echo "$JAVA_HOME/bin/$1"; return; fi
    if command -v "$1" >/dev/null 2>&1; then echo "$1"; return; fi
    home="$(java -XshowSettings:properties -version 2>&1 | sed -n 's/^ *java\.home = //p' | tr -d '\r')"
    if [ -n "$home" ]; then echo "$home/bin/$1"; return; fi
    echo "$1"
}

JAVAC="$(find_tool javac)"
JAR="$(find_tool jar)"
rm -rf "$ENGINE/classes"
"$JAVAC" --release 17 -encoding UTF-8 -Xlint:all -d "$ENGINE/classes" "$ENGINE"/src/guardian/*.java
"$JAR" --create --file "$ENGINE/guardian.jar" --main-class guardian.Guardian -C "$ENGINE/classes" .
rm -rf "$ENGINE/classes"
echo "built $ENGINE/guardian.jar"
