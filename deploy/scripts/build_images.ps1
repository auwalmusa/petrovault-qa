#Requires -Version 7.2
<#
.SYNOPSIS
    Builds the PetroVault-QA first-party images and pins every image by digest.

.DESCRIPTION
    Connected build host only (docs/SPEC.md 6.0). Builds api, worker, frontend and
    minio-bootstrap with deploy/docker-compose.build.yml, resolves each image (and the
    third-party postgres/redis/minio images used by docker-compose.prod.yml) to
    repository@sha256:<digest>, and writes:

      deploy/images.lock.json   logical name -> digest reference (input of export_airgap.ps1)
      deploy/.env               copied from .env.example on first run; the first-party
                                PV_<NAME>_IMAGE_REPO / PV_<NAME>_IMAGE_DIGEST lines are
                                rewritten with the resolved digests (legacy PV_<NAME>_IMAGE
                                lines are removed: Compose no longer reads them)

    Requires Docker with the containerd image store (Docker Desktop default), so locally
    built images carry a manifest digest that `image@sha256:...` references resolve to.

.PARAMETER Version
    Image tag / OCI version label (default: dev).

.PARAMETER NoBuild
    Only resolve digests of already-built images.
#>
[CmdletBinding()]
param(
    [string]$Version = "dev",
    [switch]$NoBuild
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Assert-LastExit([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "Step failed ($Step) with exit code $LASTEXITCODE" }
}

$DeployDir = Split-Path -Parent $PSScriptRoot
$BuildFile = Join-Path $DeployDir "docker-compose.build.yml"
$ProdFile = Join-Path $DeployDir "docker-compose.prod.yml"
$EnvFile = Join-Path $DeployDir ".env"
$LockFile = Join-Path $DeployDir "images.lock.json"
$DigestRef = '^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*@sha256:[0-9a-f]{64}$'

$FirstParty = [ordered]@{
    api               = @{ Repo = "petrovault/api";             EnvVar = "PV_API_IMAGE" }
    worker            = @{ Repo = "petrovault/worker";          EnvVar = "PV_WORKER_IMAGE" }
    frontend          = @{ Repo = "petrovault/frontend";        EnvVar = "PV_FRONTEND_IMAGE" }
    "minio-bootstrap" = @{ Repo = "petrovault/minio-bootstrap"; EnvVar = "PV_MINIO_BOOTSTRAP_IMAGE" }
}   # EnvVar is the prefix of the <prefix>_REPO / <prefix>_DIGEST pair in deploy/.env

function Split-DigestRef([string]$Ref) {
    if ($Ref -cnotmatch $DigestRef) { throw "Image not digest-pinned: $Ref" }
    $at = $Ref.LastIndexOf("@sha256:")
    return @{ Repo = $Ref.Substring(0, $at); Digest = $Ref.Substring($at + 8) }
}

if (-not $NoBuild) {
    $env:PV_VERSION = $Version
    docker compose -f $BuildFile build
    Assert-LastExit "docker compose build"
}

function Resolve-LocalDigest([string]$Repo, [string]$Tag) {
    $ref = "${Repo}:${Tag}"
    $digests = docker image inspect $ref --format '{{json .RepoDigests}}'
    Assert-LastExit "docker image inspect $ref"
    $match = @(($digests | ConvertFrom-Json) | Where-Object { $_ -like "${Repo}@sha256:*" })
    if ($match.Count -lt 1) {
        throw "$ref has no manifest digest (enable the containerd image store or push to the internal registry)"
    }
    return $match[0]
}

$Images = [ordered]@{}
foreach ($name in $FirstParty.Keys) {
    $Images[$name] = Resolve-LocalDigest $FirstParty[$name].Repo $Version
}

# Third-party defaults straight from the prod compose file (already digest-pinned).
$Compose = Get-Content -Raw -LiteralPath $ProdFile
foreach ($pair in @(@("postgres", "PV_POSTGRES_IMAGE"), @("redis", "PV_REDIS_IMAGE"), @("minio", "PV_MINIO_IMAGE"))) {
    $p = $pair[1]
    $m = [regex]::Match($Compose, '\$\{' + $p + '_REPO:-([^}]+)\}@sha256:\$\{' + $p + '_DIGEST:-([0-9a-f]{64})\}')
    if (-not $m.Success) { throw "No pinned default for ${p}_REPO/_DIGEST in $ProdFile" }
    $Images[$pair[0]] = "$($m.Groups[1].Value)@sha256:$($m.Groups[2].Value)"
}

foreach ($name in $Images.Keys) {
    if ($Images[$name] -notmatch $DigestRef) { throw "Image not digest-pinned: $name -> $($Images[$name])" }
}

# Pre-pull the pinned third-party images (connected host), so the stack can start with
# `--pull never` and export_airgap.ps1 can save them without touching a registry.
foreach ($name in @("postgres", "redis", "minio")) {
    docker image inspect $Images[$name] *> $null
    if ($LASTEXITCODE -ne 0) {
        docker pull $Images[$name]
        Assert-LastExit "docker pull $($Images[$name])"
    }
}

# LF only: the lock is sealed into the air-gap bundle and parsed line-wise by the POSIX
# installer, so Set-Content's CRLF on Windows must never reach it.
$LockJson = [ordered]@{
    version  = $Version
    images   = @($Images.Values)
    services = $Images
} | ConvertTo-Json -Depth 4
[IO.File]::WriteAllText($LockFile, (($LockJson -replace "`r`n", "`n") + "`n"), [Text.UTF8Encoding]::new($false))

if (-not (Test-Path -LiteralPath $EnvFile)) {
    Copy-Item -LiteralPath (Join-Path $DeployDir ".env.example") -Destination $EnvFile
}
$EnvText = Get-Content -Raw -LiteralPath $EnvFile
foreach ($name in $FirstParty.Keys) {
    $prefix = $FirstParty[$name].EnvVar
    $ref = Split-DigestRef $Images[$name]
    $EnvText = [regex]::Replace($EnvText, "(?m)^$prefix=.*(\r?\n|$)", "")   # legacy full-ref line
    foreach ($kv in @(@("${prefix}_REPO", $ref.Repo), @("${prefix}_DIGEST", $ref.Digest))) {
        $line = "$($kv[0])=$($kv[1])"
        if ($EnvText -match "(?m)^$($kv[0])=.*$") {
            $EnvText = [regex]::Replace($EnvText, "(?m)^$($kv[0])=.*$", $line)
        } else {
            $EnvText = $EnvText.TrimEnd() + "`n$line`n"
        }
    }
}
Set-Content -LiteralPath $EnvFile -Value $EnvText -Encoding utf8NoBOM -NoNewline

Write-Host "Pinned images ($Version):" -ForegroundColor Cyan
$Images.GetEnumerator() | ForEach-Object { Write-Host ("  {0,-16} {1}" -f $_.Key, $_.Value) }
Write-Host "Wrote $LockFile and $EnvFile" -ForegroundColor Green
