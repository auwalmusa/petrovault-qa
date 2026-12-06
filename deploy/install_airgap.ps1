#Requires -Version 7.2
<#
.SYNOPSIS
    Verifies and installs a PetroVault-QA air-gap bundle on an offline Windows host
    (docs/SPEC.md 6.3 install-side contract).

.DESCRIPTION
    1. Verifies the archive checksum (<archive>.tar.sha256) when present.
    2. Extracts the archive into an empty directory.
    3. Verifies release-manifest.json.sig against the release public key delivered
       out-of-band, then the SHA-256 of every listed file, and rejects any unlisted file -
       all BEFORE `docker load`, `helm install` or any wheel import.
    4. `docker load`s every image and confirms each digest in images.lock.json resolves.
    5. Prepares .env (pinned digests) and, if missing, generates the local PKI/secrets
       with the API image itself (no host Python dependencies needed for that step).
    6. Starts the stack: docker compose up -d --no-build --pull never (unless -NoStart).

.PARAMETER Archive
    petrovault-airgap-<version>.tar

.PARAMETER ReleasePublicKey
    Trusted Ed25519 release public key (PEM), delivered out-of-band.

.PARAMETER InstallDir
    Target directory (must not exist or be empty).

.PARAMETER Python
    Python with `cryptography` for signature verification. If absent, OpenSSL 3
    (`openssl pkeyutl -rawin`) is used for the signature and PowerShell for the hashes.

.PARAMETER NoStart
    Verify, load and prepare only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$Archive,
    [Parameter(Mandatory = $true)] [string]$ReleasePublicKey,
    [Parameter(Mandatory = $true)] [string]$InstallDir,
    [string]$Python = "python",
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Assert-LastExit([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "Step failed ($Step) with exit code $LASTEXITCODE" }
}

$Archive = (Resolve-Path -LiteralPath $Archive).Path
$ReleasePublicKey = (Resolve-Path -LiteralPath $ReleasePublicKey).Path
$InstallDir = [IO.Path]::GetFullPath($InstallDir)

# 1. archive checksum
$ShaFile = "$Archive.sha256"
if (Test-Path -LiteralPath $ShaFile) {
    $expected = ((Get-Content -Raw -LiteralPath $ShaFile).Trim() -split '\s+')[0].ToLower()
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $Archive).Hash.ToLower()
    if ($expected -ne $actual) { throw "Archive checksum mismatch: $Archive" }
    Write-Host "archive checksum OK"
}

# 2. extract into a clean directory
if ((Test-Path -LiteralPath $InstallDir) -and (Get-ChildItem -Force -LiteralPath $InstallDir | Select-Object -First 1)) {
    throw "Install directory is not empty: $InstallDir"
}
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
tar -xf $Archive -C $InstallDir;                              Assert-LastExit "tar -x"
$Bundle = @(Get-ChildItem -Directory -LiteralPath $InstallDir)
if ($Bundle.Count -ne 1) { throw "Unexpected archive layout" }
$Bundle = $Bundle[0].FullName
$Manifest = Join-Path $Bundle "release-manifest.json"

# 3. signature + every hash, before anything is imported
$HavePython = $false
if (Get-Command $Python -ErrorAction SilentlyContinue) {
    & $Python -c "import cryptography" 2>$null
    $HavePython = ($LASTEXITCODE -eq 0)
}
if ($HavePython) {
    & $Python (Join-Path $Bundle "scripts/airgap_bundle.py") check --bundle $Bundle --pub $ReleasePublicKey
    Assert-LastExit "bundle verification"
} else {
    openssl pkeyutl -verify -pubin -inkey $ReleasePublicKey -rawin -in $Manifest -sigfile "$Manifest.sig"
    Assert-LastExit "release manifest signature (openssl)"
    $doc = Get-Content -Raw -LiteralPath $Manifest | ConvertFrom-Json
    $listed = @{}
    foreach ($f in $doc.files) { $listed[$f.path] = $f.sha256 }
    foreach ($file in Get-ChildItem -Recurse -File -Force -LiteralPath $Bundle) {
        $rel = [IO.Path]::GetRelativePath($Bundle, $file.FullName).Replace("\", "/")
        if ($rel -in @("release-manifest.json", "release-manifest.json.sig")) { continue }
        if (-not $listed.ContainsKey($rel)) { throw "Unlisted file in bundle: $rel" }
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath $file.FullName).Hash.ToLower() -ne $listed[$rel]) {
            throw "Hash mismatch: $rel"
        }
        $listed.Remove($rel)
    }
    if ($listed.Count -gt 0) { throw "Missing files: $($listed.Keys -join ', ')" }
    Write-Host "bundle OK ($($doc.files.Count) files)"
}

# 4. load images and confirm every pinned digest resolves locally
foreach ($tarFile in Get-ChildItem -LiteralPath (Join-Path $Bundle "images") -Filter *.tar) {
    docker load -i $tarFile.FullName;                         Assert-LastExit "docker load $($tarFile.Name)"
}
$Lock = Get-Content -Raw -LiteralPath (Join-Path $Bundle "images.lock.json") | ConvertFrom-Json
foreach ($Image in $Lock.images) {
    docker image inspect $Image *> $null
    if ($LASTEXITCODE -ne 0) { throw "Loaded images do not provide pinned digest $Image" }
}
Write-Host "all $(@($Lock.images).Count) pinned images present"

# 5. .env + local PKI/secrets
$EnvFile = Join-Path $Bundle ".env"
Copy-Item -LiteralPath (Join-Path $Bundle ".env.example") -Destination $EnvFile
$EnvText = Get-Content -Raw -LiteralPath $EnvFile
foreach ($line in (Get-Content -LiteralPath (Join-Path $Bundle "release.env") | Where-Object { $_ -match '^[A-Z_]+=' })) {
    $var = $line.Split("=")[0]
    if ($EnvText -match "(?m)^#?$var=.*$") { $EnvText = [regex]::Replace($EnvText, "(?m)^#?$var=.*$", $line) }
    else { $EnvText = $EnvText.TrimEnd() + "`n$line`n" }
}
Set-Content -LiteralPath $EnvFile -Value $EnvText -Encoding utf8NoBOM -NoNewline

if (-not (Test-Path -LiteralPath (Join-Path $Bundle "secrets/db_api_dsn"))) {
    $ApiImage = $Lock.services.api
    docker run --rm --network none -v "${Bundle}:/work" -w /work --entrypoint python $ApiImage scripts/init_secrets.py --out /work
    Assert-LastExit "generate local PKI and secrets"
}

# 6. start (no build, no pull)
if ($NoStart) {
    Write-Host "Prepared $Bundle (not started)." -ForegroundColor Green
    return
}
docker compose -f (Join-Path $Bundle "docker-compose.prod.yml") --env-file $EnvFile up -d --no-build --pull never
Assert-LastExit "docker compose up"
Write-Host "PetroVault-QA started from $Bundle" -ForegroundColor Green
Write-Host "Check: docker compose -f `"$Bundle\docker-compose.prod.yml`" --env-file `"$EnvFile`" ps"
