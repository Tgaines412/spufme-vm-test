param(
  [string]$ResultsDir = 'results',
  [string]$Plan = 'plan\probe_plan.json',
  [string]$OutDir = 'artifacts'
)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force $OutDir | Out-Null
$planObj = Get-Content $Plan -Raw | ConvertFrom-Json
$drivers = @($planObj.drivers | Sort-Object idx)

$all = New-Object System.Collections.Generic.List[string]
$summary = New-Object System.Collections.Generic.List[string]
$missing = New-Object System.Collections.Generic.List[string]
$loaded = New-Object System.Collections.Generic.List[string]
$opened = New-Object System.Collections.Generic.List[string]
$interesting = New-Object System.Collections.Generic.List[string]
$successIoctl = New-Object System.Collections.Generic.List[string]

foreach ($d in $drivers) {
  $idx = [int]$d.idx; $name = [string]$d.name
  $tag = "res_{0:d2}_" -f $idx
  $f = $null
  if (Test-Path $ResultsDir) { $f = @(Get-ChildItem $ResultsDir -Filter "$tag*.txt" -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -First 1) }
  if (-not $f -or $f.Count -eq 0) {
    $missing.Add($name)
    $line = "MISSING idx=$idx name=$name -- no result artifact (possible VM crash / runner loss / job failure)"
    $summary.Add($line); $all.Add($line)
    continue
  }
  $p = $f[0].FullName
  Copy-Item $p (Join-Path $OutDir $f[0].Name) -Force
  $lines = @(Get-Content $p -ErrorAction SilentlyContinue)
  $all.AddRange([string[]]$lines)
  $rl = @($lines | Where-Object { $_ -like "RESULT $name *" } | Select-Object -Last 1)
  $sl = @($lines | Where-Object { $_ -like "IOCTL_SUMMARY $name *" } | Select-Object -Last 1)
  $done = @($lines | Where-Object { $_ -like "DONE $name *" }).Count -gt 0
  if ($rl.Count -gt 0) {
    $summary.Add($rl[0] + " done=$done")
    if ($rl[0] -match 'loaded=True') { $loaded.Add($name) }
  } else {
    $summary.Add("INCOMPLETE idx=$idx name=$name done=$done (no RESULT line)")
  }
  if ($sl.Count -gt 0) { $summary.Add($sl[0]) }
  foreach ($l in $lines) {
    if ($l -like "OPEN $name *" -and $l -match '\bOK\b') { $opened.Add("$name :: $l") }
    if ($l -like "IOCTL $name *") {
      if ($l -match 'rc=1 ') { $successIoctl.Add($l); $interesting.Add($l) }
      elseif ($l -match 'err=(\d+)') {
        $e = [int]$Matches[1]
        if ($e -ne 1 -and $e -ne 87 -and $e -ne 50 -and $e -ne 0) { $interesting.Add($l) }
      }
    }
    if ($l -match '^(ERROR|CLEANUP) ') { if ($l -like "ERROR *") { $summary.Add($l) } }
  }
}

$hdr = New-Object System.Collections.Generic.List[string]
$hdr.Add("==== CAND-TEST SUMMARY $(Get-Date -Format o) ====")
$hdr.Add("drivers_total=$($drivers.Count) result_artifacts=$($drivers.Count - $missing.Count) missing=$($missing.Count) loaded_running=$($loaded.Count) opened_handle_lines=$($opened.Count) ioctl_success=$($successIoctl.Count) interesting=$($interesting.Count)")
$hdr.Add("---- PER DRIVER ----")
foreach ($s in $summary) { $hdr.Add($s) }
$hdr.Add("---- MISSING / SUSPECTED VM CRASH ----")
if ($missing.Count -eq 0) { $hdr.Add("(none)") } else { foreach ($m in $missing) { $hdr.Add($m) } }
$hdr.Add("---- LOADED (state=RUNNING) ----")
if ($loaded.Count -eq 0) { $hdr.Add("(none)") } else { foreach ($m in $loaded) { $hdr.Add($m) } }
$hdr.Add("---- DEVICES OPENED OK ----")
if ($opened.Count -eq 0) { $hdr.Add("(none)") } else { foreach ($m in $opened) { $hdr.Add($m) } }
$hdr.Add("---- INTERESTING IOCTLS (rc=1 success, or err not in 1/50/87) ----")
if ($interesting.Count -eq 0) { $hdr.Add("(none)") } else { foreach ($m in $interesting) { $hdr.Add($m) } }

$hdr | Set-Content -Path (Join-Path $OutDir 'summary.txt') -Encoding utf8
$all | Set-Content -Path (Join-Path $OutDir 'all_results.txt') -Encoding utf8
$hdr | ForEach-Object { Write-Host $_ }
Write-Host "---- FULL RESULTS (tail 400) ----"
$all | Select-Object -Last 400 | ForEach-Object { Write-Host $_ }
exit 0
