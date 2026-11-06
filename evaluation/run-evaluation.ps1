<#
  AuthGuard: run the controlled evaluation scenarios against authguard_eval.

  - Refuses to run unless the backend is in EVALUATION mode.
  - Copies this evaluation folder into the backend container, runs
    run-scenarios.js there, then copies the results back to evaluation\results.
  - The runner itself also refuses to run unless the database is authguard_eval and empty.

  Run from the project folder, after reset-eval-db.ps1:
    powershell -ExecutionPolicy Bypass -File .\evaluation\run-evaluation.ps1 -Label run1
    powershell -ExecutionPolicy Bypass -File .\evaluation\run-evaluation.ps1 -Label run2 -Compare run1
#>
param(
    [Parameter(Mandatory = $true)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Label,
    [ValidatePattern('^[A-Za-z0-9_-]+$')][string]$Compare,
    [switch]$Overwrite
)

$Backend    = 'monitoring-platform-backend'
$EvalDir    = $PSScriptRoot
$ResultsDir = Join-Path $EvalDir 'results'

$mode = (docker exec $Backend printenv DB_NAME | Out-String).Trim()
if ($LASTEXITCODE -ne 0) { throw "Cannot reach the backend container '$Backend'. Is it running?" }
if ($mode -ne 'authguard_eval') {
    Write-Host "STOPPED: the backend is connected to '$mode', not authguard_eval." -ForegroundColor Red
    Write-Host "Run .\evaluation\reset-eval-db.ps1 first; it switches the backend to evaluation mode."
    exit 1
}

if ((Test-Path (Join-Path $ResultsDir "results_$Label.csv")) -and -not $Overwrite) {
    Write-Host "STOPPED: results for '$Label' already exist in evaluation\results. Use another -Label, or add -Overwrite." -ForegroundColor Red
    exit 1
}

Write-Host "-> Copying the evaluation files into the backend container"
docker exec -u root $Backend rm -rf /tmp/evaluation
if ($LASTEXITCODE -ne 0) { throw "Could not clear /tmp/evaluation in the container." }
docker cp "$EvalDir" "${Backend}:/tmp/evaluation"
if ($LASTEXITCODE -ne 0) { throw "Could not copy the evaluation folder into the container." }

Write-Host "-> Running the scenarios (label: $Label)"
$runnerArgs = @('/tmp/evaluation/run-scenarios.js', '--label', $Label)
if ($Compare) { $runnerArgs += @('--compare', $Compare) }
docker exec -u root $Backend node @runnerArgs
$runnerExit = $LASTEXITCODE

if ($runnerExit -eq 1) {
    Write-Host "The runner stopped before producing results (see the message above)." -ForegroundColor Red
    exit 1
}

Write-Host "-> Copying the results back to evaluation\results"
New-Item -ItemType Directory -Force -Path $ResultsDir | Out-Null
docker cp "${Backend}:/tmp/evaluation/results/." "$ResultsDir"
if ($LASTEXITCODE -ne 0) { throw "Could not copy the results out of the container." }

if ($runnerExit -eq 0) {
    Write-Host "EVALUATION PASSED: all scenarios and integrity checks passed. Results: evaluation\results\" -ForegroundColor Green
} else {
    Write-Host "EVALUATION FINISHED WITH FAILURES: see evaluation\results\summary_$Label.txt" -ForegroundColor Yellow
    exit 2
}
