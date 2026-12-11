<# Starts MailVantas in personal local mode without requiring Gmail credentials. #>
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Web = Join-Path $Root 'apps\web'
$EnvFile = Join-Path $Root '.env'

function New-EncryptionKey {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $rng.GetBytes($bytes)
    $rng.Dispose()
    return [Convert]::ToBase64String($bytes).TrimEnd('=').Replace('+','-').Replace('/','_')
}

$defaults = [ordered]@{
    MAILVANTAS_ENV='development'; ENVIRONMENT='development'; MAILVANTAS_ACCESS_MODE='local'
    DEFAULT_TENANT_ID='tenant-dev'; MAILVANTAS_DB_PATH='data/mailvantas.db'
    MAILVANTAS_LOCAL_ORIGINS='http://127.0.0.1:3000,http://localhost:3000'
    MAILVANTAS_CORS_ORIGINS='http://127.0.0.1:3000,http://localhost:3000'
    MAILVANTAS_ALLOW_EXTERNAL_URL_INTEL='false'; GOOGLE_CLIENT_ID=''; GOOGLE_CLIENT_SECRET=''
    GMAIL_REDIRECT_URI='http://localhost:8000/api/v1/mailboxes/gmail/callback'
    MAILVANTAS_TOKEN_ENCRYPTION_KEY=(New-EncryptionKey)
}
if (-not (Test-Path $EnvFile)) {
    $lines = @('# Generated local configuration. Keep this file private.')
    foreach ($entry in $defaults.GetEnumerator()) { $lines += "$($entry.Key)=$($entry.Value)" }
    Set-Content -LiteralPath $EnvFile -Value $lines -Encoding utf8
} else {
    $existing = Get-Content -LiteralPath $EnvFile
    $present = @{}
    foreach ($line in $existing) { if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') { $present[$Matches[1]] = $Matches[2].Trim().Trim('"').Trim("'") } }
    $add = @()
    foreach ($entry in $defaults.GetEnumerator()) {
        if (-not $present.ContainsKey($entry.Key) -or ($entry.Key -eq 'MAILVANTAS_TOKEN_ENCRYPTION_KEY' -and -not $present[$entry.Key])) {
            $add += "$($entry.Key)=$($entry.Value)"
        }
    }
    if ($add.Count) { Add-Content -LiteralPath $EnvFile -Value "`n# Added missing local defaults; existing settings preserved."; Add-Content -LiteralPath $EnvFile -Value $add }
}

if (-not (Test-Path (Join-Path $Root '.venv\Scripts\python.exe'))) {
    python -m venv (Join-Path $Root '.venv')
}
$Py = Join-Path $Root '.venv\Scripts\python.exe'
& $Py -m pip install -r (Join-Path $Root 'requirements-dev.txt')
if (-not (Test-Path (Join-Path $Web 'node_modules\next'))) { Push-Location $Web; npm ci --no-audit --no-fund; Pop-Location }
New-Item -ItemType Directory -Force (Join-Path $Root 'data') | Out-Null
if (-not (Test-Path (Join-Path $Web '.env.local'))) {
    Set-Content -LiteralPath (Join-Path $Web '.env.local') -Value "NEXT_PUBLIC_MAILVANTAS_ACCESS_MODE=local`nNEXT_PUBLIC_DEFAULT_TENANT_ID=tenant-dev" -Encoding utf8
}

# Report optional features without revealing credentials.
$envText = Get-Content -LiteralPath $EnvFile -Raw
if ($envText -notmatch '(?m)^GOOGLE_CLIENT_ID=\s*\S' -or $envText -notmatch '(?m)^GOOGLE_CLIENT_SECRET=\s*\S') { Write-Host 'Optional feature not configured: Gmail OAuth.' }
if ($envText -notmatch '(?m)^OPENROUTER_API_KEY=\s*\S') { Write-Host 'Optional feature not configured: OpenRouter LLM (rule planner will be used).' }
if ($envText -notmatch '(?m)^URLHAUS_AUTH_KEY=\s*\S') { Write-Host 'Optional feature not configured: authenticated URLhaus feed.' }

# Restrict the local .env ACL to the current user.
try {
    $acl = Get-Acl -LiteralPath $EnvFile
    $acl.SetAccessRuleProtection($true, $false)
    $acl.Access | ForEach-Object { [void]$acl.RemoveAccessRule($_) }
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule([System.Security.Principal.WindowsIdentity]::GetCurrent().Name,'FullControl','Allow')
    $acl.AddAccessRule($rule); Set-Acl -LiteralPath $EnvFile -AclObject $acl
} catch { Write-Warning 'Could not restrict .env ACL automatically; restrict it to your Windows user before use.' }

$backend = "Set-Location -LiteralPath '$Root'; & '$Py' -m uvicorn apps.server:app --host 127.0.0.1 --port 8000"
$frontend = "Set-Location -LiteralPath '$Web'; npm run dev -- --hostname 127.0.0.1"
Start-Process powershell -ArgumentList '-NoExit','-NoProfile','-Command',$backend
Start-Process powershell -ArgumentList '-NoExit','-NoProfile','-Command',$frontend
if ($env:MAILVANTAS_DEMO_MODE -eq 'true') {
    for ($i = 0; $i -lt 60; $i++) {
        try { Invoke-RestMethod 'http://127.0.0.1:8000/healthz' -TimeoutSec 1 | Out-Null; break } catch { Start-Sleep -Seconds 1 }
    }
    & $Py (Join-Path $Root 'scripts\seed_demo.py')
}
Write-Host 'MailVantas API: http://127.0.0.1:8000'
Write-Host 'MailVantas inbox: http://127.0.0.1:3000/inbox'
Write-Host 'Gmail is optional. Configure OAuth in .env only if you choose to connect it.'
