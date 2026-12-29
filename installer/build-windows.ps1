param(
    [string]$Python = 'python',
    [switch]$PortableOnly,
    [string]$InnoCompiler = "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe"
)

$ErrorActionPreference = 'Stop'
if (-not $PortableOnly -and -not (Test-Path -LiteralPath $InnoCompiler -PathType Leaf)) {
    throw 'Inno Setup 6 was not found. Supply the path to ISCC.exe with -InnoCompiler.'
}

Push-Location (Join-Path $PSScriptRoot '..')
try {
    & $Python -m PyInstaller --noconfirm --clean --noupx --onefile --windowed `
        --specpath build --name SecureVault secusb_usb.py
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller exited with code $LASTEXITCODE." }

    $portable = Get-Item -LiteralPath 'dist/SecureVault.exe'
    $smoke = Start-Process -FilePath $portable.FullName -ArgumentList '--smoke-test' `
        -WindowStyle Hidden -PassThru
    if (-not $smoke.WaitForExit(60000) -or $smoke.ExitCode -ne 0) {
        throw 'Portable application smoke test failed or timed out.'
    }
    Get-FileHash -LiteralPath $portable.FullName
    if ($PortableOnly) { return }

    & $InnoCompiler (Join-Path $PSScriptRoot 'SecureVault.iss')
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup exited with code $LASTEXITCODE." }

    Get-FileHash -LiteralPath 'installer/output/SecureVault-Setup.exe'
}
finally {
    Pop-Location
}
