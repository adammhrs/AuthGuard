<#
  AuthGuard: recreate the EVALUATION database (authguard_eval) from schema.sql.

  - Only ever drops and recreates the database named authguard_eval.
  - Never touches auth_monitoring: it records auth_monitoring's row counts
    before and after, and reports a failure if they differ.
  - Leaves the backend running in EVALUATION mode, connected to the empty database.

  Run from the project folder:
    powershell -ExecutionPolicy Bypass -File .\evaluation\reset-eval-db.ps1
#>

$EvalDb       = 'authguard_eval'
$ProtectedDb  = 'auth_monitoring'
$DbContainer  = 'auth-monitoring-db'
$Backend      = 'monitoring-platform-backend'

if ($EvalDb -eq $ProtectedDb -or $EvalDb -ne 'authguard_eval') {
    throw "Safety check failed: this script may only recreate 'authguard_eval'."
}

$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot
foreach ($f in 'docker-compose.yml', 'docker-compose.eval.yml') {
    if (-not (Test-Path $f)) { throw "Cannot find $f in $ProjectRoot. Run this script from the evaluation folder of the project." }
}

function Invoke-Step([string]$Description, [scriptblock]$Command) {
    Write-Host "-> $Description"
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "Step failed: $Description (exit code $LASTEXITCODE). Nothing after this step was run." }
}

function Get-Counts([string]$Db) {
    $sql = "SELECT (SELECT count(*) FROM authentication_events)||'/'||(SELECT count(*) FROM detected_threats)||'/'||(SELECT count(*) FROM threat_events)||'/'||(SELECT count(*) FROM alerts)||'/'||(SELECT count(*) FROM alert_modifiers);"
    $out = docker exec $DbContainer psql -U postgres -d $Db -tAc $sql
    if ($LASTEXITCODE -ne 0) { throw "Could not read row counts from $Db" }
    return ($out | Out-String).Trim()
}

Write-Host ""
Write-Host "=== Reset of $EvalDb (the development database $ProtectedDb is not modified) ===" -ForegroundColor Cyan

$devBefore = Get-Counts $ProtectedDb
Write-Host "   $ProtectedDb counts before (events/threats/links/alerts/modifiers): $devBefore"

Invoke-Step "Stopping the backend so nothing is connected to $EvalDb" {
    docker compose stop monitoring-backend
}

Invoke-Step "Dropping $EvalDb" {
    docker exec $DbContainer psql -U postgres -d postgres -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS authguard_eval WITH (FORCE);"
}

Invoke-Step "Creating an empty $EvalDb" {
    docker exec $DbContainer createdb -U postgres authguard_eval
}

Invoke-Step "Applying 01_init.sql" {
    docker exec $DbContainer psql -U postgres -d authguard_eval -q -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/01_init.sql
}

Invoke-Step "Applying 02_schema.sql" {
    docker exec $DbContainer psql -U postgres -d authguard_eval -q -v ON_ERROR_STOP=1 -f /docker-entrypoint-initdb.d/02_schema.sql
}

Invoke-Step "Starting the backend in EVALUATION mode" {
    docker compose -f docker-compose.yml -f docker-compose.eval.yml up -d monitoring-backend
}

Write-Host "-> Waiting for the backend to answer on port 5000"
$ready = $false
for ($i = 0; $i -lt 30 -and -not $ready; $i++) {
    try {
        $r = Invoke-WebRequest -Uri 'http://localhost:5000/api/risk-modifiers' -UseBasicParsing -TimeoutSec 2
        if ($r.StatusCode -eq 200) { $ready = $true }
    } catch { Start-Sleep -Seconds 1 }
}
if (-not $ready) { throw "The backend did not respond within 30 seconds. Check: docker logs $Backend --tail 30" }

$mode = (docker exec $Backend printenv DB_NAME | Out-String).Trim()
if ($mode -ne $EvalDb) { throw "Backend reports DB_NAME='$mode', expected '$EvalDb'." }

$evalCounts = Get-Counts $EvalDb
$modifiers  = (docker exec $DbContainer psql -U postgres -d $EvalDb -tAc "SELECT count(*) FROM risk_modifiers;" | Out-String).Trim()
$devAfter   = Get-Counts $ProtectedDb

Write-Host ""
Write-Host "=== Result ===" -ForegroundColor Cyan
Write-Host "   Backend mode:                 $mode"
Write-Host "   $EvalDb counts:          $evalCounts   (expected 0/0/0/0/0)"
Write-Host "   $EvalDb risk modifiers:  $modifiers   (expected 5)"
Write-Host "   $ProtectedDb counts after: $devAfter"

$ok = ($evalCounts -eq '0/0/0/0/0') -and ($modifiers -eq '5') -and ($devAfter -eq $devBefore)
if ($ok) {
    Write-Host "   RESET OK: evaluation database is empty and $ProtectedDb is unchanged." -ForegroundColor Green
} else {
    Write-Host "   RESET CHECK FAILED: review the values above before running the evaluation." -ForegroundColor Red
    exit 1
}
