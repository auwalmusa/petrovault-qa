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
      - CycloneDX SBOMs per image and for the wheelhouse (syft) - REQUIRED: the export
        fails closed, and nothing is signed, unless every SBOM exists and is CycloneDX
        JSON; MANIFEST policy lists them so installers re-check them
      - a SHA-256 release manifest over every file, signed with the offline Ed25519
        release key (release-manifest.json + .sig; airgap_bundle.py seal)
    and next to the archive, for out-of-band delivery with the public key:
      <archive>.tar.sha256, <name>.release-signing.pub.pem and the offline installers
      <name>.install_airgap.ps1 / .sh, which embed their own verifier and check the
      signature and every hash BEFORE anything is extracted or run (the copies inside the
      bundle are for reference only and are never executed by an installer).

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
    auto (syft on PATH, else the digest-pinned syft container), syft or docker.
    SBOMs are a release requirement: there is no way to export without them.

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

    [ValidateSet("auto", "syft", "docker")]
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

# LF only: a lock written on Windows (or checked out with core.autocrlf) may carry CRLF,
# which the POSIX installer reads line-wise. Normalize it in place before it is read,
# copied into the bundle and sealed; `seal` refuses to sign one that still has a CR.
$ImageLock = (Resolve-Path -LiteralPath $ImageLock).Path   # [IO.File] ignores Set-Location
$LockBytes = [IO.File]::ReadAllBytes($ImageLock)
if ([Array]::IndexOf($LockBytes, [byte]13) -ge 0 -and $DryRun) {
    Write-Host "  CRLF line endings in $ImageLock - a real export normalizes it to LF"
} elseif ([Array]::IndexOf($LockBytes, [byte]13) -ge 0) {
    $LockText = [Text.UTF8Encoding]::new($false, $true).GetString($LockBytes).TrimStart([char]0xFEFF)
    [IO.File]::WriteAllText($ImageLock, ($LockText -replace "`r`n?", "`n"), [Text.UTF8Encoding]::new($false))
    Write-Host "  normalized CRLF -> LF: $ImageLock"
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
# Fail closed before any work: a release is never produced without its SBOMs.
$SbomCommand = if ($SbomTool -eq "syft") { "syft" } else { "docker" }
if (-not (Get-Command $SbomCommand -ErrorAction SilentlyContinue)) {
    throw "SBOM generator unavailable ($SbomTool needs '$SbomCommand' on PATH); CycloneDX SBOMs are required"
}
$SbomLabel = if ($SbomTool -eq "syft") { "syft" } else { "syft-container" }

if ($DryRun) {
    Write-Host "DRY RUN - nothing will be pulled, saved or written." -ForegroundColor Yellow
    Write-Host "Archive : $ArchivePath"
    Write-Host "Images  :"; $Images | ForEach-Object { Write-Host "  $_" }
    Write-Host "Chart   : $ChartDir"
    Write-Host "SBOMs   : $SbomTool (CycloneDX JSON, required)"
    $TempPub = [IO.Path]::GetTempFileName()
    try {
        & $Python $Helper pubkey --key $ReleaseSigningKey --out $TempPub | Out-Null
        Assert-LastExit "release key check"
    } finally {
        Remove-Item -LiteralPath $TempPub -Force -ErrorAction SilentlyContinue
    }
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
        default { throw "Unknown SBOM tool: $SbomTool" }
    }
    if (-not (Test-Path -LiteralPath $OutFile) -or (Get-Item -LiteralPath $OutFile).Length -eq 0) {
        throw "SBOM was not produced: $OutFile"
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
# syft does not catalog .whl archives in a directory scan (it reads installed
# *.dist-info metadata), so it scans each wheel's dist-info/METADATA, extracted into a
# scratch directory that is never shipped; then every wheel must be in the SBOM.
$WheelScanDir = "$ExportDir.wheel-scan"
if (Test-Path -LiteralPath $WheelScanDir) { Remove-Item -Recurse -Force -LiteralPath $WheelScanDir }
try {
    & $Python $Helper wheel-metadata --dir $WheelsDir --out $WheelScanDir
    Assert-LastExit "extract wheel metadata"
    Invoke-Sbom "dir:$WheelScanDir" (Join-Path $SbomDir "sbom_wheelhouse.json") $WheelScanDir
} finally {
    if (Test-Path -LiteralPath $WheelScanDir) { Remove-Item -Recurse -Force -LiteralPath $WheelScanDir }
}
& $Python $Helper wheel-sbom-check --dir $WheelsDir --sbom (Join-Path $SbomDir "sbom_wheelhouse.json")
Assert-LastExit "wheelhouse SBOM completeness"

# -------------------- Compose (production profile only), bootstrap, scripts
Copy-Item -LiteralPath (Join-Path $DeployDir "docker-compose.prod.yml") -Destination $ExportDir
Copy-Item -LiteralPath (Join-Path $DeployDir ".env.example") -Destination $ExportDir
Copy-Item -Recurse -LiteralPath (Join-Path $DeployDir "postgres") -Destination $ExportDir
Copy-Item -Recurse -LiteralPath (Join-Path $DeployDir "minio-bootstrap") -Destination $ExportDir
New-Item -ItemType Directory -Path (Join-Path $ExportDir "scripts") | Out-Null
# init_secrets.py runs inside the API image, only after the bundle has been verified.
# airgap_bundle.py is build-host tooling and is deliberately NOT shipped: installers
# never trust a verifier that arrives inside the archive they are verifying.
Copy-Item -LiteralPath (Join-Path $DeployDir "scripts/init_secrets.py") -Destination (Join-Path $ExportDir "scripts")
foreach ($Doc in @("install_airgap.ps1", "install_airgap.sh", "AIRGAP_INSTALL.md")) {
    Copy-Item -LiteralPath (Join-Path $DeployDir $Doc) -Destination $ExportDir
}
Copy-Item -LiteralPath $ImageLock -Destination (Join-Path $ExportDir "images.lock.json")

# release.env: the digest-pinned image variables for deploy/.env on the target
# (PV_<NAME>_IMAGE_REPO + PV_<NAME>_IMAGE_DIGEST; Compose appends @sha256: itself).
$EnvLines = @("# PetroVault-QA $Version - digest-pinned images (merged into .env by the installer)")
foreach ($p in $Lock.services.PSObject.Properties) {
    $var = switch ($p.Name) {
        "api" { "PV_API_IMAGE" } "worker" { "PV_WORKER_IMAGE" } "frontend" { "PV_FRONTEND_IMAGE" }
        "minio-bootstrap" { "PV_MINIO_BOOTSTRAP_IMAGE" } "postgres" { "PV_POSTGRES_IMAGE" }
        "redis" { "PV_REDIS_IMAGE" } "minio" { "PV_MINIO_IMAGE" } default { $null }
    }
    if (-not $var) { continue }
    if ($p.Value -cnotmatch $DigestRef) { throw "Image not digest-pinned: $($p.Value)" }
    $at = $p.Value.LastIndexOf("@sha256:")
    $EnvLines += "${var}_REPO=$($p.Value.Substring(0, $at))"
    $EnvLines += "${var}_DIGEST=$($p.Value.Substring($at + 8))"
}
Set-Content -LiteralPath (Join-Path $ExportDir "release.env") -Value ($EnvLines -join "`n") -Encoding ascii -NoNewline

# ------------------- signed SHA-256 release manifest over every bundle file
# `seal` refuses to sign unless the CycloneDX SBOM of every image and of the wheelhouse
# is present and valid, writes the canonical manifest, signs it and self-checks.
& $Python $Helper seal --bundle $ExportDir --key $ReleaseSigningKey --version $Version --sbom-tool $SbomLabel
Assert-LastExit "seal (SBOM gate + sign + self-check) release manifest"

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
[IO.File]::WriteAllText("$ArchivePath.sha256", "$ArchiveHash  $ExportName.tar`n", [Text.Encoding]::ASCII)  # LF: sha256sum -c
$Fingerprint = & $Python $Helper pubkey --key $ReleaseSigningKey --out (Join-Path $OutputPath "$ExportName.release-signing.pub.pem")
Assert-LastExit "export release public key"
# The trusted installers travel out-of-band with the key (never run from the archive).
foreach ($Installer in @("install_airgap.ps1", "install_airgap.sh")) {
    Copy-Item -LiteralPath (Join-Path $DeployDir $Installer) -Destination (Join-Path $OutputPath "$ExportName.$Installer")
}

if (-not $KeepStaging) { Remove-Item -Recurse -Force -LiteralPath $ExportDir }

Write-Host "`nExport complete! ($([int]((Get-Date) - $StartedAt).TotalSeconds)s)" -ForegroundColor Green
Write-Host "Archive : $ArchivePath" -ForegroundColor Cyan
Write-Host "SHA-256 : $ArchiveHash" -ForegroundColor Cyan
Write-Host "Signer  : $Fingerprint" -ForegroundColor Cyan
Write-Host "Deliver out-of-band: $ExportName.release-signing.pub.pem, $ExportName.install_airgap.ps1/.sh" -ForegroundColor Cyan
