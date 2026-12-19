[CmdletBinding()]
param(
    [switch]$Dot,
    [switch]$NoDot,
    [switch]$Json,
    [switch]$NoStart,
    [switch]$NoModel,
    [switch]$NoBrowser,
    [switch]$NoService,
    [switch]$NoTunnel,
    [int]$Port = 0,
    [string]$DataDir = "",
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$ExtraArgs
)

$ErrorActionPreference = 'Stop'

# `irm ... | iex` runs in the caller's interactive session: calling `exit` there would
# close the user's PowerShell window and hide the result. Only exit the process when
# running as a script file or in Agent mode (-Json); otherwise set $LASTEXITCODE.
$useProcessExit = (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) -or [bool]$Json

# Force UTF-8 output so CJK paths and symbols never trigger Windows GBK encoding errors.
try {
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
} catch {
    # Ignore when running in hosts without an attached console handle.
}
$OutputEncoding = [System.Text.Encoding]::UTF8

# Ensure TLS 1.2 on Windows PowerShell 5.1 before any HTTPS downloads.
try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
} catch {
    # PowerShell 7+ negotiates TLS automatically.
}

function Write-Log {
    param([string]$Message)
    [Console]::Error.WriteLine("[let-dot-watch] $Message")
}

function Fail-Install {
    param(
        [int]$ExitCode,
        [string]$Message
    )
    [Console]::Error.WriteLine("[let-dot-watch] ERROR: $Message")
    if ($useProcessExit) {
        exit $ExitCode
    }
    $global:LASTEXITCODE = $ExitCode
    throw "let-dot-watch install failed (exit code $ExitCode): $Message"
}

function Add-PathEntry {
    param(
        [string]$Dir,
        [switch]$Append
    )
    if ([string]::IsNullOrWhiteSpace($Dir) -or -not (Test-Path -LiteralPath $Dir)) {
        return
    }
    $entries = @()
    if ($env:PATH) {
        $entries = $env:PATH -split ';'
    }
    $exists = $false
    foreach ($entry in $entries) {
        if ($entry.TrimEnd('\') -ieq $Dir.TrimEnd('\')) {
            $exists = $true
            break
        }
    }
    if (-not $exists) {
        if ($Append) {
            $env:PATH = if ($env:PATH) { "$env:PATH;$Dir" } else { $Dir }
        } else {
            $env:PATH = if ($env:PATH) { "$Dir;$env:PATH" } else { $Dir }
        }
    }
}

function Refresh-ProcessPath {
    param([string]$LocalAppDataDir)
    foreach ($scope in @("User", "Machine")) {
        try {
            $scopePath = [Environment]::GetEnvironmentVariable("Path", $scope)
            if ($scopePath) {
                foreach ($part in ($scopePath -split ';')) {
                    if (-not [string]::IsNullOrWhiteSpace($part)) {
                        Add-PathEntry -Dir $part -Append
                    }
                }
            }
        } catch {
            # Ignore restricted registry read failures.
        }
    }
    Add-PathEntry -Dir (Join-Path $LocalAppDataDir "Microsoft\WinGet\Links") -Append
    Add-PathEntry -Dir (Join-Path $env:USERPROFILE "scoop\shims") -Append
    Add-PathEntry -Dir "C:\ProgramData\chocolatey\bin" -Append
    Add-PathEntry -Dir "C:\ffmpeg\bin" -Append
    Add-PathEntry -Dir (Join-Path $env:USERPROFILE ".cargo\bin")
    Add-PathEntry -Dir (Join-Path $env:USERPROFILE ".local\bin")
}

function Test-LetDotWatchRepo {
    param([string]$Dir)
    if ([string]::IsNullOrWhiteSpace($Dir)) {
        return $false
    }
    $toml = Join-Path $Dir "pyproject.toml"
    if (-not (Test-Path -LiteralPath $toml -PathType Leaf)) {
        return $false
    }
    return [bool](Select-String -LiteralPath $toml -Pattern '^\s*name\s*=\s*"let-dot-watch"' -Quiet)
}

function Invoke-NativeToStderr {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$ArgumentList = @(),
        [switch]$AllowFailure
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $code = 0
    try {
        & $FilePath @ArgumentList 2>&1 | ForEach-Object {
            [Console]::Error.WriteLine($_.ToString())
        }
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevEap
    }
    if (-not $AllowFailure -and $code -ne 0) {
        throw "Command exited with code ${code}: $FilePath $($ArgumentList -join ' ')"
    }
    return $code
}

function Find-Ffmpeg {
    param([string]$LocalAppDataDir)
    $cmd = Get-Command ffmpeg -ErrorAction SilentlyContinue
    if ($cmd) {
        return $cmd.Source
    }
    $candidates = @(
        (Join-Path $LocalAppDataDir "Microsoft\WinGet\Links\ffmpeg.exe"),
        (Join-Path $env:USERPROFILE "scoop\shims\ffmpeg.exe"),
        "C:\ProgramData\chocolatey\bin\ffmpeg.exe",
        "C:\ffmpeg\bin\ffmpeg.exe"
    )
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            return $candidate
        }
    }
    return $null
}

$localAppData = if ($env:LOCALAPPDATA) { $env:LOCALAPPDATA } else { Join-Path $env:USERPROFILE "AppData\Local" }
Refresh-ProcessPath -LocalAppDataDir $localAppData

$repoUrl = if ($env:LET_DOT_WATCH_REPO_URL) { $env:LET_DOT_WATCH_REPO_URL } else { "https://github.com/x9ggg/let-dot-watch.git" }
$zipUrl = if ($env:LET_DOT_WATCH_ZIP_URL) { $env:LET_DOT_WATCH_ZIP_URL } else { "https://github.com/x9ggg/let-dot-watch/archive/refs/heads/main.zip" }
$defaultSrcDir = if ($env:LET_DOT_WATCH_SRC_DIR) { $env:LET_DOT_WATCH_SRC_DIR } else { Join-Path $localAppData "let-dot-watch\src" }

# 1. Detect local repo or download standalone source (works with or without Git).
$srcDir = ""
if (Test-LetDotWatchRepo -Dir $PWD.Path) {
    $srcDir = $PWD.Path
    Write-Log "Using local repository: $srcDir"
} elseif (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $scriptParent = Split-Path -Parent $PSScriptRoot
    if (Test-LetDotWatchRepo -Dir $scriptParent) {
        $srcDir = $scriptParent
        Write-Log "Using repository from script path: $srcDir"
    }
}

if ([string]::IsNullOrWhiteSpace($srcDir)) {
    $srcDir = $defaultSrcDir
    $srcParent = Split-Path -Parent $srcDir
    if (-not (Test-Path -LiteralPath $srcParent)) {
        New-Item -ItemType Directory -Path $srcParent -Force | Out-Null
    }

    $gitCmd = Get-Command git -ErrorAction SilentlyContinue
    if ($gitCmd) {
        try {
            if (Test-Path -LiteralPath (Join-Path $srcDir ".git")) {
                Write-Log "Updating cached repository in $srcDir..."
                Invoke-NativeToStderr -FilePath $gitCmd.Source -ArgumentList @("-C", $srcDir, "fetch", "--depth", "1", "origin", "main") | Out-Null
                Invoke-NativeToStderr -FilePath $gitCmd.Source -ArgumentList @("-C", $srcDir, "reset", "--hard", "FETCH_HEAD") | Out-Null
            } else {
                Write-Log "Cloning $repoUrl into $srcDir..."
                if (Test-Path -LiteralPath $srcDir) {
                    Remove-Item -LiteralPath $srcDir -Recurse -Force
                }
                Invoke-NativeToStderr -FilePath $gitCmd.Source -ArgumentList @("clone", "--depth", "1", $repoUrl, $srcDir) | Out-Null
            }
        } catch {
            Fail-Install -ExitCode 20 -Message "Failed to fetch repository via git ($($_.Exception.Message)). Check network or HTTP_PROXY/HTTPS_PROXY."
        }
    } else {
        Write-Log "git not found; downloading source ZIP from $zipUrl..."
        $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("let-dot-watch-dl-" + [Guid]::NewGuid().ToString("N"))
        $tmpZip = Join-Path $tmpRoot "main.zip"
        $tmpExtract = Join-Path $tmpRoot "extract"
        try {
            New-Item -ItemType Directory -Path $tmpExtract -Force | Out-Null
            Invoke-WebRequest -Uri $zipUrl -OutFile $tmpZip -UseBasicParsing
            Expand-Archive -LiteralPath $tmpZip -DestinationPath $tmpExtract -Force
            $extractedRoot = $null
            foreach ($child in (Get-ChildItem -LiteralPath $tmpExtract -Directory)) {
                if (Test-LetDotWatchRepo -Dir $child.FullName) {
                    $extractedRoot = $child.FullName
                    break
                }
            }
            if (-not $extractedRoot) {
                throw "ZIP archive did not contain a valid let-dot-watch pyproject.toml."
            }
            if (Test-Path -LiteralPath $srcDir) {
                Remove-Item -LiteralPath $srcDir -Recurse -Force
            }
            Move-Item -LiteralPath $extractedRoot -Destination $srcDir
        } catch {
            Fail-Install -ExitCode 20 -Message "Failed to download/extract $zipUrl ($($_.Exception.Message)). Check network or proxy."
        } finally {
            if (Test-Path -LiteralPath $tmpRoot) {
                Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

# 2. Ensure uv is installed.
$uvCmd = Get-Command uv -ErrorAction SilentlyContinue
if (-not $uvCmd) {
    Write-Log "uv not found; installing uv from https://astral.sh/uv/install.ps1..."
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $uvInstaller = Invoke-RestMethod -Uri "https://astral.sh/uv/install.ps1" -UseBasicParsing
        & ([scriptblock]::Create($uvInstaller)) *>&1 | ForEach-Object {
            [Console]::Error.WriteLine($_.ToString())
        }
    } catch {
        Fail-Install -ExitCode 20 -Message "Failed to install uv ($($_.Exception.Message)). Check network or HTTP_PROXY/HTTPS_PROXY."
    } finally {
        $ErrorActionPreference = $prevEap
    }
    Add-PathEntry (Join-Path $env:USERPROFILE ".cargo\bin")
    Add-PathEntry (Join-Path $env:USERPROFILE ".local\bin")
    $uvCmd = Get-Command uv -ErrorAction SilentlyContinue
    if (-not $uvCmd) {
        $fallbackUv = Join-Path $env:USERPROFILE ".local\bin\uv.exe"
        if (Test-Path -LiteralPath $fallbackUv -PathType Leaf) {
            $uvCmd = Get-Command $fallbackUv -ErrorAction SilentlyContinue
        }
    }
    if (-not $uvCmd) {
        Fail-Install -ExitCode 20 -Message "uv installed but could not be located in PATH."
    }
}

# 3. Ensure ffmpeg is installed (non-fatal winget attempt; bootstrap reports exact health).
$ffmpegExe = Find-Ffmpeg -LocalAppDataDir $localAppData
if (-not $ffmpegExe) {
    $wingetCmd = Get-Command winget -ErrorAction SilentlyContinue
    if ($wingetCmd) {
        Write-Log "ffmpeg not found; attempting silent install via winget (Gyan.FFmpeg)..."
        $wgCode = Invoke-NativeToStderr -FilePath $wingetCmd.Source -ArgumentList @(
            "install", "-e", "--id", "Gyan.FFmpeg",
            "--accept-source-agreements", "--accept-package-agreements", "--silent"
        ) -AllowFailure
        if ($wgCode -ne 0) {
            Write-Log "Warning: winget install Gyan.FFmpeg exited with $wgCode; bootstrap will report exact status."
        }
        Refresh-ProcessPath -LocalAppDataDir $localAppData
    } else {
        Write-Log "Hint: ffmpeg not found and winget is unavailable. Install FFmpeg manually (e.g. winget install -e --id Gyan.FFmpeg)."
    }
}

# 4. Install or upgrade let-dot-watch via uv tool install.
$extras = New-Object System.Collections.Generic.List[string]
if ($env:LET_DOT_WATCH_INSTALL_ASR -ne "0") {
    $extras.Add("asr")
}
if ($env:LET_DOT_WATCH_INSTALL_LOGIN -ne "0") {
    $extras.Add("login")
}

$spec = $srcDir
if ($extras.Count -gt 0) {
    $spec = "${srcDir}[$($extras -join ',')]"
}

Write-Log "Installing let-dot-watch via uv tool install ($spec)..."
try {
    Invoke-NativeToStderr -FilePath $uvCmd.Source -ArgumentList @("tool", "install", "--force", "--python", "3.12", $spec) | Out-Null
} catch {
    Fail-Install -ExitCode 20 -Message "uv tool install failed ($($_.Exception.Message)). Set UV_DEFAULT_INDEX or HTTP_PROXY/HTTPS_PROXY if needed."
}

# 5. Locate installed let-dot-watch binary and hand off to bootstrap.
# Prefer the executable that `uv tool install` just produced over any stale copy on PATH.
Add-PathEntry (Join-Path $env:USERPROFILE ".local\bin")
$letDotWatchExe = $null
$prevEap = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
try {
    $uvBinDir = (& $uvCmd.Source tool dir --bin 2>$null | Select-Object -First 1)
    if ($uvBinDir) {
        $candidate = Join-Path ([string]$uvBinDir).Trim() "let-dot-watch.exe"
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $letDotWatchExe = $candidate
        }
    }
} finally {
    $ErrorActionPreference = $prevEap
}
if (-not $letDotWatchExe) {
    $cliCmd = Get-Command let-dot-watch -ErrorAction SilentlyContinue
    if ($cliCmd) {
        $letDotWatchExe = $cliCmd.Source
    }
}
if (-not $letDotWatchExe) {
    $fallbackCli = Join-Path $env:USERPROFILE ".local\bin\let-dot-watch.exe"
    if (Test-Path -LiteralPath $fallbackCli -PathType Leaf) {
        $letDotWatchExe = $fallbackCli
    }
}
if (-not $letDotWatchExe) {
    Fail-Install -ExitCode 20 -Message "let-dot-watch.exe not found after uv tool install."
}

$bootstrapArgs = New-Object System.Collections.Generic.List[string]
$bootstrapArgs.Add("bootstrap")
$bootstrapArgs.Add("--non-interactive")

if (-not [string]::IsNullOrWhiteSpace($DataDir)) {
    $bootstrapArgs.Add("--data-dir")
    $bootstrapArgs.Add($DataDir)
}
$hasExplicitNoDot = [bool]$NoDot -or ($ExtraArgs -and ($ExtraArgs -contains "--no-dot"))
if ($hasExplicitNoDot -and -not $Dot) {
    $bootstrapArgs.Add("--no-dot")
} else {
    $bootstrapArgs.Add("--dot")
}
if ($Json) { $bootstrapArgs.Add("--json") }
if ($NoStart) { $bootstrapArgs.Add("--no-start") }
if ($NoModel -or $env:LET_DOT_WATCH_INSTALL_ASR -eq "0") { $bootstrapArgs.Add("--no-install-model") }
if ($NoBrowser -or $env:LET_DOT_WATCH_INSTALL_LOGIN -eq "0") { $bootstrapArgs.Add("--no-install-browser") }
if ($NoService) { $bootstrapArgs.Add("--no-install-service") }
if ($NoTunnel) { $bootstrapArgs.Add("--no-install-tunnel") }
if ($Port -gt 0) {
    $bootstrapArgs.Add("--port")
    $bootstrapArgs.Add([string]$Port)
}

if ($ExtraArgs) {
    foreach ($extra in $ExtraArgs) {
        if (-not [string]::IsNullOrWhiteSpace($extra)) {
            $bootstrapArgs.Add($extra)
        }
    }
}

Write-Log "Handing off to: $letDotWatchExe $($bootstrapArgs -join ' ')"
$ErrorActionPreference = 'Continue'
& $letDotWatchExe @bootstrapArgs
$bootstrapExit = $LASTEXITCODE
if ($useProcessExit) {
    exit $bootstrapExit
}
$global:LASTEXITCODE = $bootstrapExit
if ($bootstrapExit -ne 0) {
    Write-Log "bootstrap finished with exit code $bootstrapExit (10 = local install ready, finish the listed next steps; see INSTALL.md)."
}
