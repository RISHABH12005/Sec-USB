# Compare the installed file with the exact payload used by Inno Setup.
# An optional SHA-256 publisher certificate pin also requires trusted timestamped signatures.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Portable,
    [Parameter(Mandatory)][string]$Setup,
    [string]$Installed = '',
    [string]$PublisherSha256 = ''
)

$ErrorActionPreference = 'Stop'
$artifacts = @($Portable, $Setup)
if ($Installed) { $artifacts += $Installed }
foreach ($path in $artifacts) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw 'A required Windows artifact is missing.'
    }
    if ($PublisherSha256 -ne '') {
        if ($PublisherSha256 -notmatch '^[0-9a-fA-F]{64}$') {
            throw 'Expected a SHA-256 certificate digest.'
        }
        $signature = Get-AuthenticodeSignature -LiteralPath $path
        if ($signature.Status -ne 'Valid' -or $signature.SignatureType -ne 'Authenticode' -or
            -not $signature.TimeStamperCertificate -or -not $signature.SignerCertificate) {
            throw 'A trusted, timestamped Authenticode signature is required.'
        }
        $digest = $signature.SignerCertificate.GetCertHashString(
            [System.Security.Cryptography.HashAlgorithmName]::SHA256
        )
        if ($digest -ne $PublisherSha256) { throw 'Unexpected publisher certificate.' }
    }
}
if ($Installed -and (Get-FileHash -LiteralPath $Portable).Hash -ne (Get-FileHash -LiteralPath $Installed).Hash) {
    throw 'Installed Sec-USB differs from the packaged payload.'
}
