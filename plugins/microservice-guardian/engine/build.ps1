# Builds engine\guardian.jar from engine\src with JDK 17+ (no other dependencies).
# Usage (from any folder):  powershell -ExecutionPolicy Bypass -File <plugin>\engine\build.ps1
$ErrorActionPreference = 'Stop'
$engine = $PSScriptRoot

function Find-JdkTool([string]$name) {
    if ($env:JAVA_HOME -and (Test-Path (Join-Path $env:JAVA_HOME "bin\$name.exe"))) { return (Join-Path $env:JAVA_HOME "bin\$name.exe") }
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $found = Get-ChildItem 'C:\Program Files\Java', 'C:\Program Files\Eclipse Adoptium', 'C:\Program Files\Microsoft' -Recurse -Filter "$name.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if ($found) { return $found.FullName }
    throw "$name not found: install a JDK 17+ or set JAVA_HOME"
}

$javac = Find-JdkTool 'javac'
$jar = Find-JdkTool 'jar'
$classes = Join-Path $engine 'classes'
if (Test-Path $classes) { Remove-Item -Recurse -Force $classes }
$sources = (Get-ChildItem (Join-Path $engine 'src\guardian') -Filter *.java).FullName
& $javac --release 17 -encoding UTF-8 -Xlint:all -d $classes $sources
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }
& $jar --create --file (Join-Path $engine 'guardian.jar') --main-class guardian.Guardian -C $classes .
if ($LASTEXITCODE -ne 0) { throw 'jar failed' }
Remove-Item -Recurse -Force $classes
Write-Output "built $(Join-Path $engine 'guardian.jar')"
