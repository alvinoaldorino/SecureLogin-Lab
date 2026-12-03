$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$vulnDir = Join-Path $root "vulnerable"
$secDir = Join-Path $root "secure"

Write-Host "Menyalakan SecureLogin Lab..." -ForegroundColor Cyan
Write-Host "  - Versi Vulnerable : http://127.0.0.1:8001" -ForegroundColor Red
Write-Host "  - Versi Secure     : http://127.0.0.1:8002" -ForegroundColor Green
Write-Host "Tekan Ctrl+C atau tutup jendela proses untuk menghentikan server.`n"

$vulnProc = Start-Process -FilePath "php" -ArgumentList "-S", "127.0.0.1:8001", "-t", $vulnDir -PassThru
$secProc  = Start-Process -FilePath "php" -ArgumentList "-S", "127.0.0.1:8002", "-t", $secDir -PassThru

try {
    Wait-Process -Id $vulnProc.Id, $secProc.Id
} finally {
    if (!$vulnProc.HasExited) { Stop-Process -Id $vulnProc.Id -Force }
    if (!$secProc.HasExited)  { Stop-Process -Id $secProc.Id -Force }
}
