# Start Digital Immune MT-1 on the same computer; does not expose the API to the LAN.
# The CLIXML is created by the Backend owner on Windows, not included in Git.
$ErrorActionPreference = "Stop"
$settingsPath = Join-Path $HOME "DigitalImmune-keys\integration_settings.clixml"
if (-not (Test-Path -LiteralPath $settingsPath -PathType Leaf)) {
    throw "Encrypted integration settings missing. Configure them on this Windows user first."
}

$expected = @(
    "DIGITAL_IMMUNE_DB_MODE", "DIGITAL_IMMUNE_JWT_SECRET",
    "DIGITAL_IMMUNE_DETECTION_TOKEN", "DIGITAL_IMMUNE_DETECTION_COMPANY_IDS",
    "DIGITAL_IMMUNE_PROVISIONING_TOKEN", "DIGITAL_IMMUNE_PROVISIONING_COMPANY_IDS",
    "DIGITAL_IMMUNE_CONTROLLER_TOKEN", "DIGITAL_IMMUNE_CONTROLLER_COMPANY_IDS",
    "DIGITAL_IMMUNE_CONTROLLER_PRIVATE_KEY_FILE", "DIGITAL_IMMUNE_CONTROLLER_COMMAND_TTL_SECONDS",
    "DIGITAL_IMMUNE_SMTP_HOST", "DIGITAL_IMMUNE_SMTP_PORT", "DIGITAL_IMMUNE_SMTP_SECURITY",
    "DIGITAL_IMMUNE_SMTP_USERNAME", "DIGITAL_IMMUNE_SMTP_PASSWORD", "DIGITAL_IMMUNE_SMTP_FROM",
    "DIGITAL_IMMUNE_PUBLIC_ORIGIN", "DIGITAL_IMMUNE_INVITATION_TTL_HOURS"
)
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    throw "This launcher uses Windows-protected credentials."
}
$records = @(Import-Clixml -LiteralPath $settingsPath)
$values = @{}
$prior = @{}
foreach ($record in $records) {
    if ($record -isnot [PSCredential] -or $expected -notcontains $record.UserName -or $values.ContainsKey($record.UserName)) {
        throw "Unexpected or duplicate integration setting."
    }
    $values[$record.UserName] = $record.GetNetworkCredential().Password
}
foreach ($name in $expected) {
    if (-not $values.ContainsKey($name) -or [string]::IsNullOrWhiteSpace($values[$name])) {
        throw "Missing integration setting: $name"
    }
}
if ($values["DIGITAL_IMMUNE_DB_MODE"] -ne "integration") {
    throw "Integration DB mode required."
}
if (-not (Test-Path -LiteralPath $values["DIGITAL_IMMUNE_CONTROLLER_PRIVATE_KEY_FILE"] -PathType Leaf)) {
    throw "Private signing key file missing."
}
$auth = @(
    $values["DIGITAL_IMMUNE_JWT_SECRET"],
    $values["DIGITAL_IMMUNE_DETECTION_TOKEN"],
    $values["DIGITAL_IMMUNE_PROVISIONING_TOKEN"],
    $values["DIGITAL_IMMUNE_CONTROLLER_TOKEN"]
)
if (@($auth | Where-Object { $_.Length -lt 32 }).Count -gt 0 -or @($auth | Select-Object -Unique).Count -ne 4) {
    throw "Credentials must be strong and separate."
}
$python = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw "Project venv Python missing." }
$locationPushed = $false
try {
    foreach ($name in $expected) {
        $prior[$name] = [Environment]::GetEnvironmentVariable($name, "Process")
        [Environment]::SetEnvironmentVariable($name, $values[$name], "Process")
    }
    Push-Location $PSScriptRoot
    $locationPushed = $true
    Write-Host "18 protected settings loaded. Starting integration backend locally."
    & $python -m uvicorn main:app --host 127.0.0.1 --port 8000
    if ($LASTEXITCODE -ne 0) { throw "Uvicorn exited with code $LASTEXITCODE" }
}
finally {
    if ($locationPushed) { Pop-Location }
    foreach ($name in $prior.Keys) {
        [Environment]::SetEnvironmentVariable($name, $prior[$name], "Process")
    }
    Remove-Variable values,auth,record,records,prior -ErrorAction SilentlyContinue
}
