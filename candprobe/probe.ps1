param(
  [string]$Plan = 'plan\probe_plan.json',
  [int]$Idx = 0,
  [string]$Name = '',
  [int]$MaxIoctls = 60,
  [string]$OutDir = 'out'
)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

Add-Type @"
using System; using System.Runtime.InteropServices;
public static class KProbe {
  [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)]
  static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool DeviceIoControl(IntPtr hDevice, uint dwIoControlCode, byte[] lpInBuffer, int nInBufferSize, byte[] lpOutBuffer, int nOutBufferSize, out int lpBytesReturned, IntPtr lpOverlapped);
  [DllImport("kernel32.dll", SetLastError=true)]
  static extern bool CloseHandle(IntPtr hObject);
  public static int Open(string path, uint access, out IntPtr handle) {
    IntPtr h = CreateFileW(path, access, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
    if (h == (IntPtr)(-1)) { int e = Marshal.GetLastWin32Error(); handle = IntPtr.Zero; return e; }
    handle = h; return 0;
  }
  public static int Ioctl(IntPtr h, uint code, int inLen, int outCap, out int outLen) {
    byte[] inBuf = new byte[Math.Max(1, inLen)];
    byte[] outBuf = new byte[Math.Max(1, outCap)];
    int ret = 0;
    bool ok = DeviceIoControl(h, code, inBuf, inLen, outBuf, outCap, out ret, IntPtr.Zero);
    outLen = ret;
    if (ok) return 0;
    return Marshal.GetLastWin32Error();
  }
  public static void Close(IntPtr h) { if (h != IntPtr.Zero) CloseHandle(h); }
}
"@

New-Item -ItemType Directory -Force $OutDir | Out-Null
New-Item -ItemType Directory -Force "$env:WINDIR\Temp\cand" | Out-Null
$resFile = "$env:WINDIR\Temp\cand_results.txt"
$safe = ($Name -replace '[^A-Za-z0-9_.-]', '_')
$outFile = Join-Path $OutDir ("res_{0:d2}_{1}.txt" -f $Idx, $safe)
Remove-Item $resFile -Force -ErrorAction SilentlyContinue
$fs = [System.IO.FileStream]::new($resFile, [System.IO.FileMode]::Append, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite, 4096, [System.IO.FileOptions]::WriteThrough)
$sw = [System.IO.StreamWriter]::new($fs, [System.Text.UTF8Encoding]::new($false))
$sw.AutoFlush = $true
function Log($s) {
  $t = [string]$s
  try { $sw.WriteLine($t) } catch {}
  Write-Host $t
}

$svc = "cx$Idx"
$created = $false
$handles = New-Object System.Collections.Generic.List[object]
$opened = New-Object System.Collections.Generic.List[string]

try {
  $planObj = Get-Content $Plan -Raw | ConvertFrom-Json
  $d = @($planObj.drivers | Where-Object { $_.idx -eq $Idx })[0]
  if (-not $d) { throw "driver idx $Idx not found in plan" }
  if (-not $Name) { $Name = [string]$d.name }
  $os = Get-CimInstance Win32_OperatingSystem
  $sb = 'unknown'; try { $sb = [string](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $sb = 'unknown' }
  $hvci = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' -ErrorAction SilentlyContinue).Enabled
  Log ("=== CAND idx=$Idx name=$Name time=$(Get-Date -Format o) os=$($os.Caption) build=$($os.BuildNumber) secureboot=$sb hvci=$hvci ===")

  $src = Join-Path 'cands' $Name
  $dest = Join-Path "$env:WINDIR\Temp\cand" $Name
  Copy-Item $src $dest -Force
  $sha = (Get-FileHash $dest -Algorithm SHA256).Hash.ToLower()
  Log ("STAGE $Name dest=$dest bytes=$((Get-Item $dest).Length) sha256=$sha")

  $devs = @($d.devices); $paths = @($d.open_paths); $codes = @($d.ioctls | ForEach-Object { [uint32]$_ })
  Log ("PLAN devices=$($devs.Count) paths=$($paths.Count) ioctls=$($codes.Count) src=$($d.sources | ConvertTo-Json -Compress)")
  foreach ($dv in $devs) { Log ("STATIC_DEV $dv") }
  foreach ($p in $paths) { Log ("STATIC_PATH $p") }
  if ($codes.Count -gt 0) { Log ("STATIC_IOCTLS " + (($codes | Select-Object -First 20 | ForEach-Object { '0x{0:X8}' -f $_ }) -join ' ')) }

  # make sure no stale service with this name
  & cmd.exe /c "sc.exe delete $svc >nul 2>&1" | Out-Null

  $out = (& cmd.exe /c "sc.exe create $svc type= kernel start= demand error= normal binPath= $dest 2>&1" | Out-String).Trim()
  $createRc = $LASTEXITCODE
  $created = ($createRc -eq 0)
  Log ("LOAD $Name svc=$svc create=$createRc out=$($out -replace '\s+',' ')")

  $startRc = -1; $state = 'NONE'
  if ($created) {
    $out = (& cmd.exe /c "sc.exe start $svc 2>&1" | Out-String).Trim()
    $startRc = $LASTEXITCODE
    Start-Sleep -Milliseconds 1500
    $q = (& cmd.exe /c "sc.exe query $svc 2>&1" | Out-String)
    if ($q -match 'STATE\s*:\s*\d+\s+(\w+)') { $state = $Matches[1] }
    Log ("LOAD $Name svc=$svc start=$startRc state=$state out=$($out -replace '\s+',' ')")
  }
  $loaded = ($state -eq 'RUNNING')
  Log ("RESULT $Name loaded=$loaded state=$state create=$createRc start=$startRc")

  if ($loaded) {
    foreach ($p in $paths) {
      $h = [IntPtr]::Zero; $err = 0; $usedAcc = 0
      foreach ($acc in @([uint32]3221225472, [uint32]2147483648, [uint32]0)) {
        try { $err = [KProbe]::Open([string]$p, $acc, [ref]$h) } catch { $err = -999 }
        if ($err -eq 0) { $usedAcc = $acc; break }
        if ($acc -eq [uint32]3221225472 -or $err -eq 5) {
          Log ("OPEN $Name path=$p access=0x{0:X8} err=$err" -f $acc)
        }
        if ($err -eq 2 -or $err -eq 3 -or $err -eq 53 -or $err -eq 123) { break } # not found: no point retrying
        $h = [IntPtr]::Zero
      }
      if ($err -eq 0 -and $h -ne [IntPtr]::Zero) {
        Log ("OPEN $Name path=$p OK access=0x{0:X8}" -f $usedAcc)
        $handles.Add(@{ Path = [string]$p; Handle = $h })
        $opened.Add([string]$p)
      } elseif ($err -ne 0 -and $err -ne 2 -and $err -ne 3 -and $err -ne 53 -and $err -ne 123) {
        Log ("OPEN $Name path=$p FAIL err=$err")
      }
    }
  } else {
    Log ("OPEN $Name skipped (not loaded)")
  }

  # IOCTL probing over opened handles (shared budget)
  $budget = $MaxIoctls
  $nSuccess = 0; $nTry = 0
  foreach ($hh in $handles) {
    if ($budget -le 0) { break }
    foreach ($code in $codes) {
      if ($budget -le 0) { break }
      $budget--
      $ret = 0; $ok = $false; $err = 0
      try {
        $err = [KProbe]::Ioctl($hh.Handle, [uint32]$code, 64, 4096, [ref]$ret)
        $ok = ($err -eq 0)
      } catch {
        $err = -998
      }
      $nTry++
      if ($ok) { $nSuccess++ }
      $line = ("IOCTL $Name dev=$($hh.Path) code=0x{0:X8} rc={1} err={2} outlen={3}" -f ([uint32]$code), [int]$ok, $err, $ret)
      try { $sw.WriteLine($line) } catch {}
      if ($ok -or ($err -ne 1 -and $err -ne 87 -and $err -ne 50)) { Write-Host $line }
    }
  }
  Log ("IOCTL_SUMMARY $Name opened=$($opened.Count) tried=$nTry success=$nSuccess opens=$($opened -join ';')")
}
catch {
  Log ("ERROR $Name $($_.Exception.Message)")
}
finally {
  foreach ($hh in $handles) { try { [KProbe]::Close($hh.Handle) } catch {} }
  if ($created) {
    $stopOut = (& cmd.exe /c "sc.exe stop $svc 2>&1" | Out-String).Trim()
    $stopRc = $LASTEXITCODE
    for ($i = 0; $i -lt 10; $i++) {
      $q = (& cmd.exe /c "sc.exe query $svc 2>&1" | Out-String)
      if ($q -match 'STATE\s*:\s*\d+\s+(\w+)') { if ($Matches[1] -eq 'STOPPED') { break } }
      Start-Sleep -Milliseconds 500
    }
    $delOut = (& cmd.exe /c "sc.exe delete $svc 2>&1" | Out-String).Trim()
    $delRc = $LASTEXITCODE
    Log ("CLEANUP $Name svc=$svc stop=$stopRc delete=$delRc stopout=$($stopOut -replace '\s+',' ') delout=$($delOut -replace '\s+',' ')")
  }
  Log ("DONE $Name idx=$Idx time=$(Get-Date -Format o)")
  try { $sw.Flush(); $sw.Dispose(); $fs.Dispose() } catch {}
  try { Copy-Item $resFile $outFile -Force } catch { Write-Host "copy failed: $($_.Exception.Message)" }
}
exit 0
