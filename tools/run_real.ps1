# The real measurement: every feed downloaded and stored (in Docker), measured, exported, and the exports read by
# the tools that consume them (the OASIS STIX validator, Suricata, BIND's named-checkzone), each in its own container.
# Run it twice, some hours apart (the next day is best): the second run adds how much each feed changed.
#
# The feeds and the database live in the Docker volume `intelagg-data` (SQLite wants a real Linux filesystem, not a
# folder shared from Windows), so the second run continues from the first. The abuse.ch feeds need the free key in
# the ABUSECH_AUTH_KEY environment variable; it is passed to the container by name, so it never appears on a command
# line, in a file or in the results.
# Usage: .\tools\run_real.ps1 [-Out results]
param(
    [string]$Out = "results",
    [string]$Volume = "intelagg-data",
    [string]$Suricata = "8.0",
    [string]$Bind = "9.20",
    [string]$Validator = "3.3.2"
)
$ErrorActionPreference = "Continue"

function Write-Text($path, $text) {
    [IO.File]::WriteAllText($path, ((($text | Out-String) -replace "`r`n", "`n").TrimEnd() + "`n"), (New-Object System.Text.UTF8Encoding $false))
}

if (-not $env:ABUSECH_AUTH_KEY) {
    Write-Host "ABUSECH_AUTH_KEY is not set: URLhaus, ThreatFox and MalwareBazaar will be skipped (see the README, 'abuse.ch key')."
}
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Force -Path $Out, "$Out\samples" | Out-Null
$outFull = (Resolve-Path -LiteralPath $Out).Path

Write-Host "== image and volume =="
docker build -t intelagg .
if ($LASTEXITCODE -ne 0) { Write-Host "docker build failed"; exit 1 }
docker volume create $Volume | Out-Null
docker run --rm --user 0 -v "${Volume}:/data" --entrypoint sh intelagg -c "chown 10001 /data && mkdir -p /data/logs /data/exports && chown 10001 /data/logs /data/exports"
$secure = @("--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges")
$run = @("run", "--rm") + $secure + @("-v", "${Volume}:/data")

Write-Host "== rebuild: store the snapshots already downloaded again, with this version's parsers =="
docker @run --network none intelagg rebuild 2>&1 | Out-Host

Write-Host "== update: download what is due and store it =="
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$t = Measure-Command { $script:updateLog = docker @run -e ABUSECH_AUTH_KEY intelagg update 2>&1 | Out-String }
Write-Host $updateLog
$seconds = [math]::Round($t.TotalSeconds, 1)
Write-Host "update took $seconds s"
$logText = "update at $stamp, $seconds s`n$updateLog"
$logText | docker run --rm -i -v "${Volume}:/data" --entrypoint sh intelagg -c "cat > /data/logs/update-$stamp.log"

Write-Host "== measure =="
docker @run --network none -v "${outFull}:/out" intelagg measure --out /out 2>&1 | Out-Host
if ($LASTEXITCODE -ne 0) { Write-Host "measure failed"; exit 1 }
docker @run --network none -v "${outFull}:/out" --entrypoint sh intelagg -c "cp /data/fetch-log.jsonl /data/logs/*.log /out/ && intelagg sources > /out/sources.txt"

Write-Host "== exports (score >= 50) =="
foreach ($fmt in @("stix", "suricata", "rpz", "ipset", "csv")) {
    docker @run --network none intelagg export -f $fmt --min-score 50 -o "/data/exports/intel.$fmt" 2>&1 | Out-Host
}

Write-Host "== exports read by the tools that consume them =="
$validation = @()
docker pull -q python:3.13-slim | Out-Null
$stix = docker run --rm -v "${Volume}:/data:ro" python:3.13-slim sh -c "pip install -q --root-user-action=ignore stix2-validator==$Validator >/dev/null 2>&1 && cp /data/exports/intel.stix /tmp/intel.json && stix2_validator --strict /tmp/intel.json | tail -1" 2>&1 | Out-String
$validation += "STIX (stix2-validator $Validator --strict): $($stix.Trim() -replace '\s+', ' ')"
docker pull -q "jasonish/suricata:$Suricata" | Out-Null
$suri = docker run --rm --entrypoint sh -v "${Volume}:/data:ro" "jasonish/suricata:$Suricata" -c "mkdir -p /tmp/l && suricata -T --init-errors-fatal -S /data/exports/intel.suricata -l /tmp/l >/tmp/out 2>&1; code=`$?; suricata -V | head -1; echo exit code `$code; tail -3 /tmp/out; echo rules: `$(grep -c '^alert ' /data/exports/intel.suricata)" 2>&1 | Out-String
$validation += "Suricata (-T --init-errors-fatal): $($suri.Trim() -replace '\s+', ' ')"
docker pull -q "internetsystemsconsortium/bind9:$Bind" | Out-Null
$zone = docker run --rm --entrypoint named-checkzone -v "${Volume}:/data:ro" "internetsystemsconsortium/bind9:$Bind" rpz.intelagg /data/exports/intel.rpz 2>&1 | Out-String
$validation += "RPZ (named-checkzone, BIND $Bind): $($zone.Trim() -replace '\s+', ' ')"
$validation | ForEach-Object { Write-Host $_ }
Write-Text (Join-Path $outFull "validation.txt") ($validation -join "`n")
docker run --rm -v "${Volume}:/data:ro" --entrypoint sh intelagg -c "ls -l /data/exports" | Out-File -Encoding utf8 (Join-Path $outFull "exports.txt")

Write-Host "== samples of each feed's latest file (first 40 lines, to check the formats) =="
# no double quotes in it: Windows PowerShell 5.1 mangles them inside an argument to a native program
$samples = 'for d in /data/raw/*/; do s=$(basename $d); f=$(ls $d | grep -E ^[0-9]{8}T[0-9]{6}Z | tail -1); [ -n $f ] || continue; case $f in *.gz|*.zip) printf ''(compressed: %s, %s bytes)\n'' $f $(wc -c < $d$f) > /out/samples/$s.txt;; *) head -n 40 $d$f > /out/samples/$s.txt;; esac; done; ls /data/raw/*/ | grep -cE ^[0-9]{8}T'
$count = docker run --rm -v "${Volume}:/data:ro" -v "${outFull}:/out" --entrypoint sh intelagg -c $samples | Out-String

Write-Host ""
Write-Host "Done: $($count.Trim()) snapshots in the Docker volume $Volume; results in $Out."
Write-Host "Run it again in some hours (or tomorrow) to measure how the feeds change, then send the $Out folder as a zip."
