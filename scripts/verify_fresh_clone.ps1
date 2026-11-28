param(
    [string]$SourceRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
    [string]$PythonLauncher = 'py'
)

$ErrorActionPreference = 'Stop'
$runId = [guid]::NewGuid().ToString('N')
$freshRoot = Join-Path ([System.IO.Path]::GetTempPath()) "cosigner-fresh-$runId"
$checkout = Join-Path $freshRoot 'checkout'
$venv = Join-Path $freshRoot '.venv'
$runtime = Join-Path $freshRoot 'runtime'
New-Item -ItemType Directory -Path $checkout, $runtime | Out-Null

foreach ($entry in @('src', 'tests', 'fixtures', 'scripts', 'pyproject.toml', '.gitignore')) {
    $source = Join-Path $SourceRoot $entry
    if (Test-Path -LiteralPath $source) {
        Copy-Item -LiteralPath $source -Destination $checkout -Recurse
    }
}

& $PythonLauncher -3.13 -m venv $venv
if ($LASTEXITCODE -ne 0) { throw 'Could not create Python 3.13 virtual environment.' }
$python = Join-Path $venv 'Scripts\python.exe'
& $python -m pip install -e "$checkout[dev]"
if ($LASTEXITCODE -ne 0) { throw 'Fresh source install failed.' }
$env:COSIGNER_HOME = $runtime
Push-Location $checkout
try {
    & $python -m pytest -q
    if ($LASTEXITCODE -ne 0) { throw 'Fresh-copy test suite failed.' }
    $probe = @'
from fastapi.testclient import TestClient
from cosigner.api import create_app
with TestClient(create_app()) as client:
    response = client.get('/api/health')
    assert response.status_code == 200 and response.json()['status'] == 'healthy'
print('Fresh API health probe passed.')
'@
    & $python -c $probe
    if ($LASTEXITCODE -ne 0) { throw 'Fresh API startup probe failed.' }
}
finally {
    Pop-Location
}
Write-Output "Fresh verification completed. Isolated workspace: $freshRoot"
