<#
.SYNOPSIS
    Launches the BugBounty-Hunter operator GUI (the Campaign Studio lives in it).

.DESCRIPTION
    One canonical, reproducible Windows launch path.  This script is a thin
    delegator, NOT a second server: it resolves the project root, checks the
    interpreter can import the package, then runs the application's own entry
    point -- the same one `python -m bugbounty gui` runs -- with every
    argument passed through untouched.

    Why a launcher exists: the repository is not packaged as an installed
    distribution, so there is no `bbh` console script in this environment,
    and `python -m bugbounty` only resolves from the repository root.  This
    script fixes both without adding an implementation of its own.

.PARAMETER Args
    Every argument is forwarded to `python -m bugbounty gui`
    (e.g. --port 8080 --no-browser --data-dir D:\evidence).

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\gui.ps1
.EXAMPLE
    .\gui.ps1 --port 8080 --no-browser
.NOTES
    Stop the server with Ctrl+C in this window, or close it.
#>
[CmdletBinding()]
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$Args)

$ErrorActionPreference = "Stop"

# --- 1. The project root, derived from this script's own location -----------
$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $ProjectRoot
Write-Host "project root : $ProjectRoot"

# --- 2. The interpreter: the project venv if one exists, else PATH ----------
$VenvPython = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (Test-Path $VenvPython) {
    $Python = $VenvPython
    Write-Host "interpreter  : $Python (project virtualenv)"
} else {
    $Python = "python"
    Write-Host "interpreter  : python (PATH)"
}

# --- 3. Fail clearly if the package is not importable here -----------------
& $Python -c "import bugbounty" 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "ERROR: this interpreter cannot import the BugBounty-Hunter package." -ForegroundColor Red
    Write-Host "  interpreter : $(& $Python -c 'import sys; print(sys.executable)' 2>$null)"
    Write-Host "  project root: $ProjectRoot"
    Write-Host "  The launch requires either:"
    Write-Host "    (a) running this script from the repository root (this script does that for you), or"
    Write-Host "    (b) a virtualenv in .venv\ whose interpreter can see the repository, e.g."
    Write-Host "        py -3.12 -m venv .venv ; .\.venv\Scripts\python.exe -m pip install -r requirements.txt"
    Write-Host "  The application's supported entry point is: python -m bugbounty gui"
    exit 3
}

# --- 3b. The port: a conflict is a diagnostic, not a stack trace ------------
$RequestedPort = 7431
for ($i = 0; $i -lt $Args.Count; $i++) {
    if ($Args[$i] -eq "--port" -and $Args[$i + 1]) { $RequestedPort = [int]$Args[$i + 1] }
}
& $Python "tools/check_gui_port.py" --port $RequestedPort
if ($LASTEXITCODE -ne 0) {
    Write-Host ""
    Write-Host "ERROR: the GUI cannot listen on port $RequestedPort." -ForegroundColor Red
    Write-Host "  Stop whatever holds it (another GUI window?), or launch on another port:"
    Write-Host "      .\gui.ps1 --port 8080"
    exit 4
}

# --- 4. What the operator is about to get ----------------------------------
$Settings = Join-Path $ProjectRoot "config\settings.json"
$DataDir = "data"
if (Test-Path $Settings) {
    try {
        $Parsed = Get-Content $Settings -Raw | ConvertFrom-Json
        if ($Parsed.data_dir) { $DataDir = $Parsed.data_dir }
    } catch { <# a malformed settings file is reported by the application itself #> }
}
for ($i = 0; $i -lt $Args.Count; $i++) {
    if ($Args[$i] -eq "--data-dir" -and $Args[$i + 1]) { $DataDir = $Args[$i + 1] }
}
Write-Host "data dir     : $(Join-Path $ProjectRoot $DataDir)"
Write-Host "GUI URL      : http://127.0.0.1:7431/  (override with --port)"
Write-Host "studio route : http://127.0.0.1:7431/#/studio  (Operations -> Campaign Studio)"
Write-Host ""

# --- 5. Delegate to the application's own entry point ----------------------
& $Python -m bugbounty gui @Args
exit $LASTEXITCODE
