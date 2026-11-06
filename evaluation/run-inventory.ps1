<#
  AuthGuard: READ-ONLY inventory of the development database (auth_monitoring).

  Connects as the read-only role authguard_reader, whose sessions cannot write,
  and exports CSV files describing every event, user, threat and alert.
  Works in either backend mode; it always reads auth_monitoring.

  Run from the project folder:
    powershell -ExecutionPolicy Bypass -File .\evaluation\run-inventory.ps1
#>

$DbContainer = 'auth-monitoring-db'
$SqlFile     = Join-Path $PSScriptRoot 'inventory\inventory_auth_monitoring.sql'
$OutDir      = Join-Path $PSScriptRoot ('inventory\output_' + (Get-Date -Format 'yyyyMMdd_HHmm'))

if (-not (Test-Path $SqlFile)) { throw "Cannot find $SqlFile" }

Write-Host "-> Preparing /tmp/inventory in the database container"
docker exec $DbContainer sh -c 'rm -rf /tmp/inventory && mkdir -p /tmp/inventory'
if ($LASTEXITCODE -ne 0) { throw "Could not prepare /tmp/inventory in $DbContainer" }
docker cp "$SqlFile" "${DbContainer}:/tmp/inventory/inventory_auth_monitoring.sql"
if ($LASTEXITCODE -ne 0) { throw "Could not copy the SQL file into the container" }

Write-Host "-> Running the inventory as the read-only role authguard_reader"
docker exec $DbContainer psql -U authguard_reader -d auth_monitoring --csv -f /tmp/inventory/inventory_auth_monitoring.sql
if ($LASTEXITCODE -ne 0) { throw "The inventory query failed (see the message above)." }

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
docker exec $DbContainer rm -f /tmp/inventory/inventory_auth_monitoring.sql
docker cp "${DbContainer}:/tmp/inventory/." "$OutDir"
if ($LASTEXITCODE -ne 0) { throw "Could not copy the inventory files out of the container" }

Write-Host ""
Write-Host "Run context (session_read_only must be 'on'):" -ForegroundColor Cyan
Import-Csv (Join-Path $OutDir '00_run_context.csv') | Format-List | Out-String -Width 200 | Write-Host

Write-Host "Users:" -ForegroundColor Cyan
Import-Csv (Join-Path $OutDir '02_users.csv') |
    Select-Object username, roles, events, failed, success, scripted_timestamp_events, threats_linked, first_received_myt, origin_hint |
    Format-Table -AutoSize | Out-String -Width 250 | Write-Host

Write-Host "Files written to: $OutDir" -ForegroundColor Green
