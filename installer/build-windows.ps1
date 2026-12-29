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
    $icon = (Resolve-Path -LiteralPath "secusb/sec-usb.ico").Path
    $mark = (Resolve-Path -LiteralPath "secusb/sec-usb.png").Path
    & $Python -m PyInstaller --noconfirm --clean --noupx --onefile --windowed `
        --specpath build --name Sec-USB --icon $icon `
        --add-data "${mark}:secusb" secusb_usb.py
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller exited with code $LASTEXITCODE." }

    $portable = Get-Item -LiteralPath 'dist/Sec-USB.exe'
    $smoke = Start-Process -FilePath $portable.FullName -ArgumentList '--smoke-test' `
        -WindowStyle Hidden -PassThru
    if (-not $smoke.WaitForExit(60000) -or $smoke.ExitCode -ne 0) {
        throw 'Portable application smoke test failed or timed out.'
    }
    Get-FileHash -LiteralPath $portable.FullName
    if ($PortableOnly) { return }

    & $InnoCompiler (Join-Path $PSScriptRoot 'Sec-USB.iss')
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup exited with code $LASTEXITCODE." }

    Get-FileHash -LiteralPath 'installer/output/Sec-USB-Setup.exe'
}
finally {
    Pop-Location
}
