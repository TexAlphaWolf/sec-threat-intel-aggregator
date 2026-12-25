# End to end inside the image, from PowerShell: the demo feeds are stored, measured and exported, the measurement is
# rebuilt from its JSON, downloads fail cleanly without a network or a key, and the HTTP service answers (read-only
# root, no capabilities, no network). Needs Docker Desktop. Usage: .\tools\docker_e2e.ps1 [-Image intelagg]
param([string]$Image = "intelagg")
$ErrorActionPreference = "Stop"

$vol = "intelagg-e2e-$(Get-Random)"
$name = "intelagg-e2e-$(Get-Random)"
$base = @("--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--network", "none")
$secure = $base + @("-v", "${vol}:/data")
$now = @("--now", "2026-12-02T06:00:00Z")

# Windows PowerShell 5.1 turns a program's message on stderr into an error under "Stop": every command runs with
# errors not terminating, and only its exit code and standard output are looked at.
function Invoke-Code([int[]]$Allowed, [string[]]$ToolArgs) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = docker run --rm @secure $Image @ToolArgs 2>$null
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($Allowed -notcontains $code) { throw "intelagg $ToolArgs exited with $code : $out" }
    ($out | Out-String)
}
function Invoke-Tool([string[]]$ToolArgs) { Invoke-Code @(0) $ToolArgs }
function Read-File([string]$Path) {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = docker run --rm --entrypoint cat -v "${vol}:/data" $Image $Path 2>$null
    $ErrorActionPreference = $old
    ($out | Out-String)
}
function Assert-Contains($text, $needle) { if ($text -notmatch [regex]::Escape($needle)) { throw "expected '$needle' in: $text" } }

try {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $uid = (docker run --rm --entrypoint id $Image -u | Out-String).Trim()
    $ErrorActionPreference = $old
    if ($uid -eq "0") { throw "the image runs as root" }
    docker volume create $vol | Out-Null
    docker run --rm --user 0 -v "${vol}:/data" --entrypoint chown $Image 10001 /data
    if ($LASTEXITCODE -ne 0) { throw "could not prepare the volume" }

    Invoke-Tool @("demo", "/data/demo") | Out-Null
    $out = Invoke-Tool @("--data", "/data/demo", "rebuild")
    Assert-Contains $out "feodo             ingested: 3 rows, 3 indicators, +1 -1"
    Assert-Contains $out "threatfox         confirmed: same file as last time"
    Assert-Contains (Invoke-Tool @("--data", "/data/demo", "measure", "--out", "/data/m")) "12 feeds, 45 rows, 36 accepted, 33 indicators listed now (6 by two feeds or more)"
    Invoke-Tool @("render", "/data/m/measure.json", "-o", "/data/m/again.md") | Out-Null
    if ((Read-File "/data/m/measure.md") -ne (Read-File "/data/m/again.md")) { throw "the report rebuilt from the JSON is not identical" }

    foreach ($pair in @("stix:32", "csv:32", "jsonl:32", "suricata:13", "ipset:12", "rpz:1")) {
        $fmt, $want = $pair.Split(":")
        Assert-Contains (Invoke-Tool (@("--data", "/data/demo", "export", "-f", $fmt) + $now + @("-o", "/data/x/intel.$fmt"))) "$want indicators -> /data/x/intel.$fmt"
    }
    $ips = @((Invoke-Tool (@("--data", "/data/demo", "export", "-f", "txt", "-t", "ipv4") + $now)).Trim() -split "`r?`n")
    if ($ips.Count -ne 8) { throw "expected 8 IPv4 addresses, got $($ips.Count)" }
    Assert-Contains (Invoke-Tool (@("--data", "/data/demo", "lookup", "hxxp://45.95.147[.]10/bins/mozi.m") + $now)) "url http://45.95.147.10/bins/mozi.m: score 91"

    Assert-Contains (Invoke-Code @(1) @("--data", "/data/demo", "fetch", "--source", "cins", "--force")) "cins              error "
    Assert-Contains (Invoke-Tool @("--data", "/data/demo", "fetch", "--source", "urlhaus")) "no-key needs a free abuse.ch Auth-Key"
    Invoke-Code @(2) @("--data", "/data/none", "measure") | Out-Null

    docker run -d --name $name @secure --health-interval 1s $Image --data /data/demo serve --host 0.0.0.0 --port 8080 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "the service did not start" }
    $health = ""
    foreach ($i in 1..60) {
        $health = (docker inspect -f "{{.State.Health.Status}}" $name | Out-String).Trim()
        if ($health -eq "healthy") { break }
        Start-Sleep -Seconds 1
    }
    if ($health -ne "healthy") { throw "the service is $health" }
    # single quotes only: Windows PowerShell 5.1 mangles double quotes inside an argument to a native program
    $check = 'import json, urllib.request; get = lambda p: urllib.request.urlopen(''http://127.0.0.1:8080'' + p).read().decode(); assert json.loads(get(''/v1/lookup?value=45.95.147.10''))[''score''] > 0; assert ''45.95.147.10'' in get(''/blocklist/ipv4.txt'').splitlines(); assert json.loads(get(''/v1/export/stix''))[''type''] == ''bundle''; print(''service ok'')'
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $out = docker exec $name python -c $check 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ErrorActionPreference = $old
    if ($code -ne 0) { throw "the service check failed: $out" }
    Write-Host "docker end-to-end (PowerShell): OK (12 demo feeds stored, measured and exported; service healthy)"
}
finally {
    $old = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    docker rm -f $name 2>$null | Out-Null
    docker volume rm -f $vol 2>$null | Out-Null
    $ErrorActionPreference = $old
}
