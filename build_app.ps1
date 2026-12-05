$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot

Write-Host "=== ZetaCore changer Native Nuitka Build Pipeline ===" -ForegroundColor Cyan

# 0. Auto-increment BUILD_NUMBER in version.py (zero manual version edits)
$VersionFile = Join-Path $ProjectRoot "version.py"
if (-not (Test-Path $VersionFile)) {
    throw "version.py not found at $VersionFile"
}
$VerContent = Get-Content -Path $VersionFile -Raw -Encoding UTF8
$VerMatch = [regex]::Match($VerContent, '(?m)^BUILD_NUMBER\s*=\s*(\d+)')
if (-not $VerMatch.Success) {
    throw "Could not parse BUILD_NUMBER in version.py"
}
$OldBuild = [int]$VerMatch.Groups[1].Value
$NewBuild = $OldBuild + 1
$UpdatedVerContent = [regex]::Replace(
    $VerContent,
    '(?m)^BUILD_NUMBER\s*=\s*\d+',
    "BUILD_NUMBER = $NewBuild"
)
[System.IO.File]::WriteAllText(
    $VersionFile,
    $UpdatedVerContent,
    (New-Object System.Text.UTF8Encoding($false))
)
$AppVersion = "1.0.$NewBuild"
Write-Host "[0/4] Auto-incremented BUILD_NUMBER: $OldBuild -> $NewBuild (v$AppVersion)" -ForegroundColor Cyan

# Sync MyAppVersion fallback inside installer.iss as well
$IssFile = Join-Path $ProjectRoot "installer.iss"
if (Test-Path $IssFile) {
    $IssContent = Get-Content -Path $IssFile -Raw -Encoding UTF8
    $IssUpdated = [regex]::Replace(
        $IssContent,
        '#define\s+MyAppVersion\s+"[^"]*"',
        "#define MyAppVersion `"$AppVersion`""
    )
    [System.IO.File]::WriteAllText(
        $IssFile,
        $IssUpdated,
        (New-Object System.Text.UTF8Encoding($false))
    )
}

# 1. Ensure bundled Playwright Chromium exists in .\browsers
$BrowsersDir = Join-Path $ProjectRoot "browsers"
if (-not (Test-Path $BrowsersDir)) {
    New-Item -ItemType Directory -Force -Path $BrowsersDir | Out-Null
}

$HasChromium = Get-ChildItem -Path $BrowsersDir -Directory -Filter "chromium-*" -ErrorAction SilentlyContinue
if (-not $HasChromium) {
    Write-Host "[1/4] Downloading Playwright Chromium into .\browsers ..." -ForegroundColor Yellow
    $env:PLAYWRIGHT_BROWSERS_PATH = $BrowsersDir
    python -m playwright install chromium
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to install Playwright Chromium runtime into $BrowsersDir"
    }
} else {
    Write-Host "[1/4] Bundled Chromium detected in .\browsers" -ForegroundColor Green
}

# 2. Clean previous build outputs & legacy PyInstaller artifacts
Write-Host "[2/4] Cleaning previous build outputs..." -ForegroundColor Yellow
foreach ($p in @(
    "build",
    "dist_nuitka",
    "dist\ZetaCore_changer",
    "dist\ZIHAD_Gmail_pw_changer",
    "dist\installer\Setup.exe",
    "dist\installer\ZetaCore_changer_Setup.exe",
    "ZetaCore_changer_Setup.exe",
    "Setup.exe",
    "ZetaCore_changer.spec",
    "ZIHAD_Gmail_pw_changer.spec"
)) {
    if (Test-Path $p) {
        Remove-Item -Recurse -Force $p
    }
}

# 3. Compile natively to C machine code with Nuitka
Write-Host "[3/4] Running Nuitka native C compilation (Build $NewBuild / v$AppVersion)..." -ForegroundColor Yellow
python -m nuitka `
    --standalone `
    --assume-yes-for-downloads `
    --lto=yes `
    --python-flag=no_docstrings `
    --python-flag=no_asserts `
    --windows-console-mode=disable `
    --enable-plugin=tk-inter `
    --include-package=customtkinter `
    --include-package-data=customtkinter `
    --include-package=playwright `
    --include-package-data=playwright `
    --include-data-dir=browsers=browsers `
    --output-dir=dist_nuitka `
    --output-filename=ZetaCore_changer.exe `
    main.py

if ($LASTEXITCODE -ne 0) {
    throw "Nuitka compilation failed with exit code $LASTEXITCODE"
}

$NuitkaDist = Join-Path $ProjectRoot "dist_nuitka\main.dist"
$ExeOut     = Join-Path $NuitkaDist "ZetaCore_changer.exe"
if (-not (Test-Path $ExeOut)) {
    throw "Expected Nuitka binary not found at $ExeOut"
}

# Ensure complete Playwright browsers runtime (including chrome.exe / DLLs that Nuitka data-dir filters)
$TargetBrowsers = Join-Path $NuitkaDist "browsers"
Copy-Item -Path (Join-Path $BrowsersDir "*") -Destination $TargetBrowsers -Recurse -Force

# Remove any accidental CSV artifacts before packaging installer
Get-ChildItem -Path $NuitkaDist -Filter "*.csv" -ErrorAction SilentlyContinue | Remove-Item -Force

# 4. Build single standalone ZetaCore_changer_Setup.exe with Inno Setup
Write-Host "[4/4] Compiling Inno Setup installer (ZetaCore_changer_Setup.exe v$AppVersion)..." -ForegroundColor Yellow
$IsccCandidates = @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
)
$IsccPath = $IsccCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $IsccPath) {
    throw "Inno Setup 6 (ISCC.exe) not found. Install Inno Setup 6 and retry."
}

& $IsccPath "/DMyAppVersion=$AppVersion" "installer.iss"
if ($LASTEXITCODE -ne 0) {
    throw "Inno Setup compilation failed with exit code $LASTEXITCODE"
}

$InstallerOut = Join-Path $ProjectRoot "dist\installer\ZetaCore_changer_Setup.exe"
if (Test-Path $InstallerOut) {
    Copy-Item -Force $InstallerOut (Join-Path $ProjectRoot "ZetaCore_changer_Setup.exe")
    Write-Host "Build complete! Release v$AppVersion (Build $NewBuild) ready at: $ProjectRoot\ZetaCore_changer_Setup.exe" -ForegroundColor Green
} else {
    throw "Expected installer output not found at $InstallerOut"
}
