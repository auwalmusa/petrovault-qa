#Requires -Version 7.2
<#
.SYNOPSIS
    Exports PetroVault-QA for air-gapped deployment (docs/SPEC.md 6.3).

.DESCRIPTION
    Creates one reproducible, self-contained .tar archive with:
      - every digest-pinned Docker image (first- and third-party), one `docker save` each
      - the Helm chart, packaged offline (no chart repositories, no dependency fetch)
      - the production Compose profile (+ .env template with the pinned digests)
      - the hash-locked offline Python wheelhouse (taken from the worker image)
      - CycloneDX SBOMs per image and for the wheelhouse (syft)
      - a SHA-256 release manifest over every file, signed with the offline Ed25519
        release key (release-manifest.json + .sig)
      - offline install scripts that verify the signature and every hash BEFORE
        `docker load`, `helm install` or wheel import (install_airgap.ps1 / .sh)
    plus <archive>.tar.sha256 next to the archive.

    Script contract: $ErrorActionPreference = "Stop" and Set-StrictMode -Version Latest;
    every native command is followed by a $LASTEXITCODE check that throws; the export
    directory must not exist or be empty and an existing archive is never overwritten.

.PARAMETER OutputPath
    Directory for the export archive.

.PARAMETER ImageLock
    images.lock.json mapping logical names to repository@sha256 digests
    (written by deploy/scripts/build_images.ps1). Default: deploy/images.lock.json.

.PARAMETER ReleaseSigningKey
    Offline Ed25519 release signing key (PKCS#8 PEM). Its public half is what installers
    must be given out-of-band; the bundle never carries a key it would trust itself.

.PARAMETER Version
    Release version (archive name: petrovault-airgap-<Version>.tar).

.PARAMETER Build
    Build the first-party images and refresh ImageLock first (connected build host).

.PARAMETER SbomTool
    auto (syft on PATH, else the digest-pinned syft container), syft, docker, or none
    (SBOMs are a release requirement; `none` is for local smoke tests and is recorded in
    the manifest).

.PARAMETER Python
    Python interpreter with `cryptography` (signing, chart packaging, deterministic tar).

.PARAMETER KeepStaging
    Keep the unpacked export directory next to the archive.

.PARAMETER DryRun
    Validate inputs and print the plan; no Docker calls, nothing written.

.EXAMPLE
    pwsh deploy/export_airgap.ps1 -OutputPath D:\releases -ReleaseSigningKey D:\keys\release.pem -Version 0.5.0 -Build
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$OutputPath,

    [string]$ImageLock,

    [Parameter(Mandatory = $true)]
    [string]$ReleaseSigningKey,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$')]
    [string]$Version,

    [switch]$Build,

    [ValidateSet("auto", "syft", "docker", "none")]
    [string]$SbomTool = "auto",

    [string]$Python = "python",

    [switch]$KeepStaging,

    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Assert-LastExit([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "Step failed ($Step) with exit code $LASTEXITCODE" }
}

$SyftImage = "anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"  # v1.57.2
$DigestRef = '^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*@sha256:[0-9a-f]{64}$'

$DeployDir = $PSScriptRoot
$RepoRoot = Split-Path -Parent $DeployDir
$ChartDir = Join-Path $DeployDir "helm/petrovault-qa"
$Helper = Join-Path $DeployDir "scripts/airgap_bundle.py"
if (-not $ImageLock) { $ImageLock = Join-Path $DeployDir "images.lock.json" }

# ------------------------------------------------------------------ preflight
foreach ($required in @($ChartDir, $Helper, $ReleaseSigningKey,
                        (Join-Path $RepoRoot "backend/requirements.lock"),
                        (Join-Path $DeployDir "docker-compose.prod.yml"))) {
    if (-not (Test-Path -LiteralPath $required)) { throw "Required input missing: $required" }
}
$ReleaseSigningKey = (Resolve-Path -LiteralPath $ReleaseSigningKey).Path
$OutputPath = [IO.Path]::GetFullPath($OutputPath)

if ($Build -and -not $DryRun) {
    & (Join-Path $DeployDir "scripts/build_images.ps1") -Version $Version
}
if (-not (Test-Path -LiteralPath $ImageLock)) {
    throw "Image lock not found: $ImageLock (run deploy/scripts/build_images.ps1 or pass -Build)"
}

# Digest-pinned images only
$Lock = Get-Content -Raw -LiteralPath $ImageLock | ConvertFrom-Json
$Images = @($Lock.images)
if ($Images.Count -eq 0) { throw "No images in $ImageLock" }
foreach ($Image in $Images) {
    if ($Image -notmatch $DigestRef) { throw "Image not digest-pinned: $Image" }
}

$ExportName = "petrovault-airgap-$Version"
$ExportDir = Join-Path $OutputPath $ExportName
$ImagesDir = Join-Path $ExportDir "images"
$ChartsDir = Join-Path $ExportDir "charts"
$WheelsDir = Join-Path $ExportDir "wheelhouse"
$SbomDir = Join-Path $ExportDir "sbom"
$ManifestPath = Join-Path $ExportDir "release-manifest.json"
$ArchivePath = "$ExportDir.tar"

# Clean-dir check: refuse to reuse a non-empty export directory or overwrite an archive
if (Test-Path -LiteralPath $ExportDir) {
    if (Get-ChildItem -Force -LiteralPath $ExportDir | Select-Object -First 1) {
        throw "Export directory is not empty: $ExportDir"
    }
}
if (Test-Path -LiteralPath $ArchivePath) { throw "Archive already exists: $ArchivePath" }

if ($SbomTool -eq "auto") {
    $SbomTool = if (Get-Command syft -ErrorAction SilentlyContinue) { "syft" } else { "docker" }
}

if ($DryRun) {
    Write-Host "DRY RUN - nothing will be pulled, saved or written." -ForegroundColor Yellow
    Write-Host "Archive : $ArchivePath"
    Write-Host "Images  :"; $Images | ForEach-Object { Write-Host "  $_" }
    Write-Host "Chart   : $ChartDir"
    Write-Host "SBOMs   : $SbomTool"
    & $Python $Helper pubkey --key $ReleaseSigningKey --out ([IO.Path]::GetTempFileName()) | Out-Null
    Assert-LastExit "release key check"
    Write-Host "Inputs valid." -ForegroundColor Green
    return
}

$StartedAt = Get-Date
foreach ($Dir in @($ExportDir, $ImagesDir, $ChartsDir, $WheelsDir, $SbomDir)) {
    New-Item -ItemType Directory -Path $Dir -Force | Out-Null
}

Write-Host "Exporting PetroVault-QA $Version for air-gapped deployment..." -ForegroundColor Cyan

function Get-SafeName([string]$Image) { return ($Image -replace "[:/@]", "_") }

function Invoke-Sbom([string]$Source, [string]$OutFile, [string]$MountDir) {
    switch ($SbomTool) {
        "syft" {
            syft $Source -o "cyclonedx-json=$OutFile" -q
            Assert-LastExit "syft $Source"
        }
        "docker" {
            $leaf = Split-Path -Leaf $OutFile
            $src = $Source -replace [regex]::Escape($MountDir), "/in"
            $src = $src -replace "\\", "/"
            docker run --rm --network none -v "${MountDir}:/in:ro" -v "${SbomDir}:/out" `
                $SyftImage $src -o "cyclonedx-json=/out/$leaf" -q
            Assert-LastExit "syft (container) $Source"
        }
        "none" { }
    }
}

# ------------------------------------------------- images (saved by digest)
foreach ($Image in $Images) {
    $SafeName = Get-SafeName $Image
    docker image inspect $Image *> $null
    if ($LASTEXITCODE -ne 0) {
        docker pull $Image;                                  Assert-LastExit "docker pull $Image"
    }
    $Tar = Join-Path $ImagesDir "$SafeName.tar"
    docker save -o $Tar $Image;                              Assert-LastExit "docker save $Image"
    Invoke-Sbom "docker-archive:$Tar" (Join-Path $SbomDir "sbom_$SafeName.json") $ImagesDir
    Write-Host "  image  $Image"
}

# ----------------------------------------------- Helm chart (offline package)
# No chart dependencies are fetched: postgres/redis/minio are first-party templates.
& $Python $Helper chart --src $ChartDir --out $ChartsDir; Assert-LastExit "package chart"

# ------------------------------------------ offline wheelhouse (hash-locked)
# Exactly the Linux wheels baked into the worker image (PV_WHEELHOUSE_PATH).
$WorkerImage = @($Images | Where-Object { $_ -like "*petrovault/worker@*" })
if ($WorkerImage.Count -ne 1) { throw "images.lock.json must contain exactly one petrovault/worker image" }
$Cid = (docker create $WorkerImage[0]);                      Assert-LastExit "docker create worker"
try {
    docker cp "${Cid}:/opt/petrovault/wheelhouse/." $WheelsDir; Assert-LastExit "docker cp wheelhouse"
} finally {
    docker rm $Cid *> $null
}
Copy-Item -LiteralPath (Join-Path $RepoRoot "backend/requirements.lock") -Destination $ExportDir
& $Python $Helper wheelhouse --dir $WheelsDir --lock (Join-Path $ExportDir "requirements.lock")
Assert-LastExit "wheelhouse hash check"
Invoke-Sbom "dir:$WheelsDir" (Join-Path $SbomDir "sbom_wheelhouse.json") $WheelsDir

# -------------------- Compose (production profile only), bootstrap, scripts
Copy-Item -LiteralPath (Join-Path $DeployDir "docker-compose.prod.yml") -Destination $ExportDir
Copy-Item -LiteralPath (Join-Path $DeployDir ".env.example") -Destination $ExportDir
Copy-Item -Recurse -LiteralPath (Join-Path $DeployDir "postgres") -Destination $ExportDir
Copy-Item -Recurse -LiteralPath (Join-Path $DeployDir "minio-bootstrap") -Destination $ExportDir
New-Item -ItemType Directory -Path (Join-Path $ExportDir "scripts") | Out-Null
foreach ($Script in @("init_secrets.py", "airgap_bundle.py")) {
    Copy-Item -LiteralPath (Join-Path $DeployDir "scripts/$Script") -Destination (Join-Path $ExportDir "scripts")
}
foreach ($Doc in @("install_airgap.ps1", "install_airgap.sh", "AIRGAP_INSTALL.md")) {
    Copy-Item -LiteralPath (Join-Path $DeployDir $Doc) -Destination $ExportDir
}
Copy-Item -LiteralPath $ImageLock -Destination (Join-Path $ExportDir "images.lock.json")

# release.env: the digest-pinned image variables for deploy/.env on the target.
$EnvLines = @("# PetroVault-QA $Version - digest-pinned images (append to .env)")
foreach ($p in $Lock.services.PSObject.Properties) {
    $var = switch ($p.Name) {
        "api" { "PV_API_IMAGE" } "worker" { "PV_WORKER_IMAGE" } "frontend" { "PV_FRONTEND_IMAGE" }
        "minio-bootstrap" { "PV_MINIO_BOOTSTRAP_IMAGE" } "postgres" { "PV_POSTGRES_IMAGE" }
        "redis" { "PV_REDIS_IMAGE" } "minio" { "PV_MINIO_IMAGE" } default { $null }
    }
    if ($var) { $EnvLines += "$var=$($p.Value)" }
}
Set-Content -LiteralPath (Join-Path $ExportDir "release.env") -Value ($EnvLines -join "`n") -Encoding ascii -NoNewline

# ------------------- signed SHA-256 release manifest over every bundle file
$Entries = Get-ChildItem -Recurse -File -LiteralPath $ExportDir |
    Where-Object { $_.FullName -ne $ManifestPath } |
    Sort-Object { [IO.Path]::GetRelativePath($ExportDir, $_.FullName).Replace("\", "/") } -CaseSensitive |
    ForEach-Object {
        [ordered]@{
            path   = [IO.Path]::GetRelativePath($ExportDir, $_.FullName).Replace("\", "/")
            sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash.ToLower()
            bytes  = $_.Length
        }
    }
[ordered]@{
    version    = $Version
    product    = "petrovault-qa"
    images     = $Images
    sbom       = $SbomTool
    files      = @($Entries)
} | ConvertTo-Json -Depth 5 | Out-File -FilePath $ManifestPath -Encoding ascii
& $Python $Helper sign --key $ReleaseSigningKey --in $ManifestPath --out "$ManifestPath.sig"
Assert-LastExit "sign release manifest"
& $Python $Helper check --bundle $ExportDir;                 Assert-LastExit "self-check bundle"

# -------------------------------------------- final archive (deterministic)
if (-not $env:SOURCE_DATE_EPOCH) {
    $env:SOURCE_DATE_EPOCH = (git -C $RepoRoot log -1 --format=%ct)
    Assert-LastExit "git log (SOURCE_DATE_EPOCH)"
}
# Without -KeepStaging the staged files are deleted as they are archived, so peak disk
# use is ~1x the bundle (plus its largest file) instead of 2x.
$TarArgs = @("tar", "--src", $ExportDir, "--out", $ArchivePath)
if (-not $KeepStaging) { $TarArgs += "--consume" }
& $Python $Helper @TarArgs;                                   Assert-LastExit "tar"

$ArchiveHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $ArchivePath).Hash.ToLower()
"$ArchiveHash  $ExportName.tar" | Out-File -FilePath "$ArchivePath.sha256" -Encoding ascii
$Fingerprint = & $Python $Helper pubkey --key $ReleaseSigningKey --out (Join-Path $OutputPath "$ExportName.release-signing.pub.pem")
Assert-LastExit "export release public key"

if (-not $KeepStaging) { Remove-Item -Recurse -Force -LiteralPath $ExportDir }

Write-Host "`nExport complete! ($([int]((Get-Date) - $StartedAt).TotalSeconds)s)" -ForegroundColor Green
Write-Host "Archive : $ArchivePath" -ForegroundColor Cyan
Write-Host "SHA-256 : $ArchiveHash" -ForegroundColor Cyan
Write-Host "Signer  : $Fingerprint (deliver $ExportName.release-signing.pub.pem out-of-band)" -ForegroundColor Cyan
