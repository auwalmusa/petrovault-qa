#Requires -Version 7.4
<#
.SYNOPSIS
    Verifies and installs a PetroVault-QA air-gap bundle on an offline Windows host
    (docs/SPEC.md 6.3 install-side contract, amendment A-T20 / SPEC 6.5).

.DESCRIPTION
    TRUST BOUNDARY: the archive is untrusted until verified. This script and the release
    public key reach the operator out-of-band (next to the archive; compare the key
    fingerprint with the exporter's). The copies inside the bundle are never executed.
    Nothing from the archive is extracted, loaded or run before it has been verified
    here, with the verifier embedded below and the operator's key only.

    SINGLE LOCKED HANDLE (no TOCTOU): the archive is opened exactly once, as one
    FileStream with FileShare.None (no other process can write, rename or delete it while
    it is open). The checksum, the verification pass and - after Seek(0) on the same
    stream - the extraction all read that stream; every extracted byte is hash-checked
    against the signed manifest as it is written. The pathname is never reopened.

    1. Archive checksum (<archive>.tar.sha256) when present.
    2. PRE-EXTRACTION, reading the stream as data (.NET TarReader): the release
       manifest's Ed25519 signature (Python `cryptography` or OpenSSL 3); the release
       policy (product, version, digest-pinned images, safe paths, the CycloneDX SBOM of
       every image and of the wheelhouse listed); the member list (one top directory
       petrovault-airgap-<version>, regular files and directories only, no duplicates,
       exactly the listed files); the SHA-256 and size of every member.
       This pass is strictly streaming (O(1) memory per member): nothing but the manifest
       and its signature is buffered, and no SBOM is parsed, before the signature holds.
    3. Extraction from the same stream into an empty directory (exclusive creates).
    4. POST-EXTRACTION, before any use: every file's SHA-256 on disk again, no unlisted or
       missing files, no reparse points; every required SBOM (now signed, hash-verified
       and of signed size) passes the strict, per-specVersion CycloneDX schema gate;
       images.lock.json pins exactly the signed images.
    5. docker load -> every pinned digest resolves -> .env + local secrets -> no ambient
       *_IMAGE/_REPO/_DIGEST override differs from the signed release.env ->
       `docker compose config --images` equals the signed image set exactly ->
       docker compose up -d --no-build --pull never (unless -NoStart).

    CLEANUP (SPEC 6.5): on ANY failure - before or after verification, including
    docker load or Compose errors - the extracted tree is deleted (try/catch/finally),
    and so is the install directory if this run created it.

.PARAMETER Archive
    petrovault-airgap-<version>.tar

.PARAMETER ReleasePublicKey
    Trusted Ed25519 release public key (PEM), delivered out-of-band.

.PARAMETER InstallDir
    Target directory (must not exist or be empty).

.PARAMETER Verifier
    auto (Python with `cryptography` if present, else OpenSSL), python or openssl.
    Only the signature check differs; members, hashes and SBOMs are always checked in .NET.

.PARAMETER Python
    Python interpreter used for the embedded signature check.

.PARAMETER NoStart
    Verify, load and prepare only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$Archive,
    [Parameter(Mandatory = $true)] [string]$ReleasePublicKey,
    [Parameter(Mandatory = $true)] [string]$InstallDir,
    [ValidateSet("auto", "python", "openssl")] [string]$Verifier = "auto",
    [string]$Python = "python",
    [switch]$NoStart
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$ManifestName = "release-manifest.json"
$SigName = "release-manifest.json.sig"
$DigestRef = '^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$'
$Segment = '^[A-Za-z0-9._-]+$'
# Component types are allowed per specVersion (a 1.6-only type in a 1.4 BOM is rejected).
$CdxTypes14 = @("application", "framework", "library", "container", "operating-system",
    "device", "firmware", "file")
$CdxTypes15 = $CdxTypes14 + @("platform", "device-driver", "machine-learning-model", "data")
$CdxTypes16 = $CdxTypes15 + @("cryptographic-asset")
$CycloneDxComponentTypes = [Collections.Generic.Dictionary[string, string[]]]::new([StringComparer]::Ordinal)
$CycloneDxComponentTypes["1.4"] = $CdxTypes14
$CycloneDxComponentTypes["1.5"] = $CdxTypes15
$CycloneDxComponentTypes["1.6"] = $CdxTypes16
$CycloneDxComponentTypes["1.7"] = $CdxTypes16
$CycloneDxSpecVersions = @("1.4", "1.5", "1.6", "1.7")
$script:Extracted = $null
$script:CreatedInstallDir = $null
$script:Work = $null
$script:Completed = $false

function Assert-LastExit([string]$Step) {
    if ($LASTEXITCODE -ne 0) { throw "Step failed ($Step) with exit code $LASTEXITCODE" }
}

function Test-SafePath([string]$Rel) {
    foreach ($part in $Rel.Split("/")) {
        if ($part -cnotmatch $Segment -or $part -eq "." -or $part -eq "..") { return $false }
    }
    return $true
}

function Get-RequiredSbom([string[]]$Images) {
    $names = @($Images | ForEach-Object { "sbom/sbom_" + ($_ -replace "[:/@]", "_") + ".json" })
    $names += "sbom/sbom_wheelhouse.json"
    return [string[]]@($names | Sort-Object -CaseSensitive)
}

# SHA-256 + length of a stream; optionally copies every block to $Sink as it is hashed.
function Get-StreamHash([IO.Stream]$Stream, [IO.Stream]$Sink = $null) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $buffer = New-Object byte[] (1MB)
        $total = [long]0
        while (($n = $Stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
            [void]$sha.TransformBlock($buffer, 0, $n, $null, 0)
            if ($null -ne $Sink) { $Sink.Write($buffer, 0, $n) }
            $total += $n
        }
        [void]$sha.TransformFinalBlock([byte[]]::new(0), 0, 0)
        return @{ Hash = [Convert]::ToHexString($sha.Hash).ToLowerInvariant(); Bytes = $total }
    } finally { $sha.Dispose() }
}

# Strict structural CycloneDX JSON gate (same rules as deploy/scripts/airgap_bundle.py),
# on System.Text.Json so JSON types are exact (no number/boolean/date coercion).
function Get-CycloneDxProblem([byte[]]$Bytes) {
    try {
        $text = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes)   # strict UTF-8
        $docu = [Text.Json.JsonDocument]::Parse($text, [Text.Json.JsonDocumentOptions]::new())
    } catch { return "not JSON" }
    try {
        $root = $docu.RootElement
        $Kind = [Text.Json.JsonValueKind]
        if ($root.ValueKind -ne $Kind::Object) { return "bomFormat is not CycloneDX" }
        $p = [Text.Json.JsonElement]::new()
        if (-not $root.TryGetProperty("bomFormat", [ref]$p) -or $p.ValueKind -ne $Kind::String -or
            $p.GetString() -cne "CycloneDX") { return "bomFormat is not CycloneDX" }
        if (-not $root.TryGetProperty("specVersion", [ref]$p) -or $p.ValueKind -ne $Kind::String -or
            -not $CycloneDxComponentTypes.ContainsKey($p.GetString())) {
            return "specVersion is not one of $($CycloneDxSpecVersions -join ', ')"
        }
        $spec = $p.GetString()
        $allowed = $CycloneDxComponentTypes[$spec]
        $n = [long]0
        if (-not $root.TryGetProperty("version", [ref]$p) -or $p.ValueKind -ne $Kind::Number -or
            $p.GetRawText() -cnotmatch '^[0-9]+$' -or -not $p.TryGetInt64([ref]$n) -or $n -lt 1) {
            return "version is not an integer >= 1"
        }
        if (-not $root.TryGetProperty("metadata", [ref]$p) -or $p.ValueKind -ne $Kind::Object) {
            return "metadata is not an object"
        }
        if (-not $root.TryGetProperty("components", [ref]$p) -or $p.ValueKind -ne $Kind::Array) {
            return "components is not an array"
        }
        foreach ($c in $p.EnumerateArray()) {
            if ($c.ValueKind -ne $Kind::Object) { return "a component is not an object" }
            $f = [Text.Json.JsonElement]::new()
            if (-not $c.TryGetProperty("name", [ref]$f) -or $f.ValueKind -ne $Kind::String -or
                $f.GetString().Length -eq 0) { return "a component has no name" }
            if (-not $c.TryGetProperty("type", [ref]$f) -or $f.ValueKind -ne $Kind::String -or
                $f.GetString() -cnotin $allowed) { return "a component has an invalid type for specVersion $spec" }
        }
        return $null
    } finally { $docu.Dispose() }
}

# Ed25519 signature over the exact manifest bytes, with the operator's key only.
function Confirm-Signature([string]$ManifestFile, [string]$SigFile) {
    if ($script:SigTool -eq "python") {
        $code = "import sys; from cryptography.hazmat.primitives.serialization import load_pem_public_key as L; " +
                "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as E; " +
                "k = L(open(sys.argv[1], 'rb').read()); sys.exit(3) if not isinstance(k, E) else None; " +
                "k.verify(open(sys.argv[3], 'rb').read(), open(sys.argv[2], 'rb').read())"
        & $Python -I -c $code $ReleasePublicKey $ManifestFile $SigFile 2>$null | Out-Null
    } else {
        $text = (openssl pkey -pubin -in $ReleasePublicKey -noout -text 2>$null) -join "`n"
        if ($LASTEXITCODE -ne 0 -or $text -notmatch "ED25519") { throw "trusted public key is not Ed25519" }
        openssl pkeyutl -verify -pubin -inkey $ReleasePublicKey -rawin -in $ManifestFile -sigfile $SigFile 2>$null | Out-Null
    }
    if ($LASTEXITCODE -ne 0) { throw "release manifest signature INVALID - do not import" }
}

# Release policy over the signed manifest (mirrors deploy/scripts/airgap_bundle.py).
function Read-VerifiedManifest([byte[]]$Data) {
    foreach ($b in $Data) { if ($b -gt 127) { throw "release manifest is not ASCII JSON" } }
    $m = [Text.Encoding]::ASCII.GetString($Data) | ConvertFrom-Json -AsHashtable
    if ($m -isnot [hashtable] -or $m["product"] -cne "petrovault-qa") { throw "not a petrovault-qa manifest" }
    if ($m["version"] -isnot [string] -or $m["version"] -cnotmatch '^[0-9A-Za-z][0-9A-Za-z._-]{0,63}$') {
        throw "release manifest version is invalid"
    }
    $images = @($m["images"])
    if ($images.Count -eq 0 -or @($images | Where-Object { $_ -isnot [string] -or $_ -cnotmatch $DigestRef }).Count) {
        throw "release manifest images are not all repository@sha256 references"
    }
    $listed = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($e in @($m["files"])) {
        if ($e -isnot [hashtable] -or (@($e.Keys | Sort-Object) -join ",") -ne "bytes,path,sha256") {
            throw "malformed file entry in release manifest"
        }
        $rel = $e["path"]
        if ($rel -isnot [string] -or -not (Test-SafePath $rel) -or $rel -in @($ManifestName, $SigName) -or $listed.ContainsKey($rel)) {
            throw "unsafe, reserved or duplicate path in release manifest: $rel"
        }
        if ($e["sha256"] -isnot [string] -or $e["sha256"] -cnotmatch '^[0-9a-f]{64}$' -or
            ($e["bytes"] -isnot [long] -and $e["bytes"] -isnot [int]) -or $e["bytes"] -lt 0) {
            throw "bad hash/size for $rel"
        }
        $listed[$rel] = @{ Hash = $e["sha256"]; Bytes = [long]$e["bytes"] }
    }
    if ($listed.Count -eq 0) { throw "release manifest lists no files" }
    $required = Get-RequiredSbom $images
    $sbom = $m["sbom"]
    if ($sbom -isnot [hashtable] -or $sbom["format"] -cne "CycloneDX" -or
        ((@($sbom["required"]) -join "|") -cne ($required -join "|"))) {
        throw "release manifest does not declare the required CycloneDX SBOMs"
    }
    foreach ($rel in $required) {
        if (-not $listed.ContainsKey($rel)) { throw "required SBOM missing from release manifest: $rel" }
    }
    return @{ Manifest = $m; Listed = $listed; Images = [string[]]$images; Sboms = $required }
}

function Assert-SameSet([string[]]$Actual, [string[]]$Expected, [string]$What) {
    $extra = @($Actual | Where-Object { $_ -cnotin $Expected })
    $missing = @($Expected | Where-Object { $_ -cnotin $Actual })
    if ($extra.Count -or $missing.Count) {
        throw "$What differ from the signed manifest (unlisted: $($extra -join ', '); missing: $($missing -join ', '))"
    }
}

$ExitCode = 1
$ArchiveStream = $null
try {
    $ReleasePublicKey = (Resolve-Path -LiteralPath $ReleasePublicKey).Path
    $InstallDir = [IO.Path]::GetFullPath($InstallDir)
    $ShaFile = "$((Resolve-Path -LiteralPath $Archive).Path).sha256"

    # ---------------------------------------------------------- choose the verifier
    $HavePython = $false
    if ($Verifier -ne "openssl" -and (Get-Command $Python -ErrorAction SilentlyContinue)) {
        & $Python -I -c "import cryptography.hazmat.primitives.asymmetric.ed25519" 2>$null | Out-Null
        $HavePython = ($LASTEXITCODE -eq 0)
    }
    $script:SigTool = switch ($Verifier) {
        "python" { if (-not $HavePython) { throw "-Verifier python needs $Python with cryptography" }; "python" }
        "openssl" { "openssl" }
        default { if ($HavePython) { "python" } else { "openssl" } }
    }
    if ($script:SigTool -eq "openssl" -and -not (Get-Command openssl -ErrorAction SilentlyContinue)) {
        throw "need Python with cryptography or OpenSSL >= 3.0"
    }
    Write-Host "verifier: $($script:SigTool) (trusted key: $ReleasePublicKey)"
    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ("pv-airgap-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $script:Work | Out-Null

    # The ONLY open of the archive: one stream, no concurrent writers/renames/deletes.
    $ArchiveStream = [IO.FileStream]::new((Resolve-Path -LiteralPath $Archive).Path,
        [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)

    # ------------------------------------------- 1. archive checksum (when shipped)
    if (Test-Path -LiteralPath $ShaFile) {
        $expected = ((Get-Content -Raw -LiteralPath $ShaFile).Trim() -split '\s+')[0].ToLower()
        $actual = (Get-StreamHash $ArchiveStream).Hash
        if ($expected -ne $actual) { throw "archive checksum mismatch" }
        Write-Host "archive checksum OK"
    }

    # -------------------- 2. pre-extraction verification (stream read as data only)
    [void]$ArchiveStream.Seek(0, [IO.SeekOrigin]::Begin)
    $Top = $null
    $Members = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $Seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $ManifestBytes = $null; $SigBytes = $null
    $reader = [Formats.Tar.TarReader]::new($ArchiveStream, $true)
    try {
        while ($null -ne ($entry = $reader.GetNextEntry())) {
            $name = $entry.Name.TrimEnd("/")
            if ($null -eq $Top) {
                $Top = $name
                if ($Top.Contains("/") -or -not (Test-SafePath $Top)) { throw "unexpected archive layout" }
            }
            if (-not $Seen.Add($name)) { throw "duplicate archive member: $name" }
            if ($name -ne $Top -and -not ($name.StartsWith("$Top/") -and (Test-SafePath $name.Substring($Top.Length + 1)))) {
                throw "unsafe archive member: $($entry.Name)"
            }
            if ($entry.EntryType -eq [Formats.Tar.TarEntryType]::Directory) { continue }
            if ($entry.EntryType -notin @([Formats.Tar.TarEntryType]::RegularFile, [Formats.Tar.TarEntryType]::V7RegularFile) -or $name -eq $Top) {
                throw "archive member is not a regular file or directory: $name"
            }
            $rel = $name.Substring($Top.Length + 1)
            $data = if ($null -ne $entry.DataStream) { $entry.DataStream } else { [IO.MemoryStream]::new() }
            if ($rel -in @($ManifestName, $SigName)) {
                if ($entry.Length -gt 64MB) { throw "release manifest has an unexpected size" }
                $buffer = [IO.MemoryStream]::new(); $data.CopyTo($buffer)
                if ($rel -eq $ManifestName) { $ManifestBytes = $buffer.ToArray() } else { $SigBytes = $buffer.ToArray() }
            } else {
                # streamed: SHA-256 + byte count only (SBOMs included), compared - and the
                # SBOMs parsed - only once the signature holds
                $Members[$rel] = Get-StreamHash $data
            }
        }
    } finally { $reader.Dispose() }
    if ($null -eq $Top) { throw "archive is empty" }
    if ($null -eq $ManifestBytes -or $null -eq $SigBytes -or $SigBytes.Length -ne 64) {
        throw "release manifest or signature missing from archive"
    }
    $VerifiedManifest = Join-Path $script:Work "manifest"
    $VerifiedSig = Join-Path $script:Work "sig"
    [IO.File]::WriteAllBytes($VerifiedManifest, $ManifestBytes)
    [IO.File]::WriteAllBytes($VerifiedSig, $SigBytes)
    Confirm-Signature $VerifiedManifest $VerifiedSig
    Write-Host "signature OK"
    $Policy = Read-VerifiedManifest $ManifestBytes
    if ($Top -cne "petrovault-airgap-$($Policy.Manifest['version'])") {
        throw "archive top directory does not match the signed version"
    }
    Assert-SameSet ([string[]]@($Members.Keys)) ([string[]]@($Policy.Listed.Keys)) "archive members"
    foreach ($rel in $Policy.Listed.Keys) {
        $want = $Policy.Listed[$rel]; $got = $Members[$rel]
        if ($got.Hash -cne $want.Hash -or $got.Bytes -ne $want.Bytes) { throw "hash mismatch (in archive): $rel" }
    }
    Write-Host "archive OK before extraction: $($Policy.Listed.Count) files hash-verified"

    # ---------------- 3. extract from the SAME locked stream into a clean directory
    if ((Test-Path -LiteralPath $InstallDir) -and (Get-ChildItem -Force -LiteralPath $InstallDir | Select-Object -First 1)) {
        throw "Install directory is not empty: $InstallDir"
    }
    if (-not (Test-Path -LiteralPath $InstallDir)) {
        New-Item -ItemType Directory -Path $InstallDir | Out-Null
        $script:CreatedInstallDir = $InstallDir   # removed again by finally on failure
    }
    $Bundle = Join-Path $InstallDir $Top
    [void][IO.Directory]::CreateDirectory($Bundle)
    $script:Extracted = $Bundle
    $Expected = [Collections.Generic.Dictionary[string, object]]::new($Policy.Listed, [StringComparer]::Ordinal)
    foreach ($pair in @(@($ManifestName, $ManifestBytes), @($SigName, $SigBytes))) {
        $Expected[$pair[0]] = @{ Hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([byte[]]$pair[1])).ToLowerInvariant()
                                 Bytes = [long]$pair[1].Length }
    }
    $Written = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    [void]$ArchiveStream.Seek(0, [IO.SeekOrigin]::Begin)
    $reader = [Formats.Tar.TarReader]::new($ArchiveStream, $true)
    try {
        while ($null -ne ($entry = $reader.GetNextEntry())) {
            $name = $entry.Name.TrimEnd("/")
            if ($name -eq $Top -and $entry.EntryType -eq [Formats.Tar.TarEntryType]::Directory) { continue }
            if (-not $name.StartsWith("$Top/") -or -not (Test-SafePath $name.Substring($Top.Length + 1))) {
                throw "archive changed after verification: unsafe member $($entry.Name)"
            }
            $rel = $name.Substring($Top.Length + 1)
            $dest = Join-Path $Bundle ($rel.Replace("/", [IO.Path]::DirectorySeparatorChar))
            if ($entry.EntryType -eq [Formats.Tar.TarEntryType]::Directory) {
                [void][IO.Directory]::CreateDirectory($dest); continue
            }
            if ($entry.EntryType -notin @([Formats.Tar.TarEntryType]::RegularFile, [Formats.Tar.TarEntryType]::V7RegularFile) -or
                $Written.Contains($rel) -or -not $Expected.ContainsKey($rel)) {
                throw "archive changed after verification: $rel"
            }
            [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($dest))
            $out = [IO.FileStream]::new($dest, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try {
                $data = if ($null -ne $entry.DataStream) { $entry.DataStream } else { [IO.MemoryStream]::new() }
                $got = Get-StreamHash $data $out
            } finally { $out.Dispose() }
            if ($got.Hash -cne $Expected[$rel].Hash -or $got.Bytes -ne $Expected[$rel].Bytes) {
                throw "hash mismatch (while extracting): $rel"
            }
            [void]$Written.Add($rel)
        }
    } finally { $reader.Dispose() }
    if ($Written.Count -ne $Expected.Count) { throw "archive changed after verification: members missing" }
    $ArchiveStream.Dispose(); $ArchiveStream = $null

    # ----------------------- 4. post-extraction verification (before anything is used)
    foreach ($pair in @(@($ManifestName, $ManifestBytes), @($SigName, $SigBytes))) {
        $onDisk = [IO.File]::ReadAllBytes((Join-Path $Bundle $pair[0]))
        if (-not [Linq.Enumerable]::SequenceEqual($onDisk, [byte[]]$pair[1])) { throw "extracted $($pair[0]) differs from the verified one" }
    }
    $present = @()
    foreach ($item in Get-ChildItem -Recurse -Force -LiteralPath $Bundle) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "link or reparse point in extracted bundle: $($item.Name)" }
        if (-not $item.PSIsContainer) { $present += [IO.Path]::GetRelativePath($Bundle, $item.FullName).Replace("\", "/") }
    }
    $present = [string[]]@($present | Where-Object { $_ -notin @($ManifestName, $SigName) })
    Assert-SameSet $present ([string[]]@($Policy.Listed.Keys)) "extracted files"
    foreach ($rel in $present) {
        $fs = [IO.File]::OpenRead((Join-Path $Bundle $rel))
        try { $got = Get-StreamHash $fs } finally { $fs.Dispose() }
        if ($got.Hash -cne $Policy.Listed[$rel].Hash) { throw "hash mismatch (on disk): $rel" }
    }
    # Strict CycloneDX gate, only now that the signature holds: each required SBOM is read
    # once (its size is signed), its SHA-256 is re-checked over exactly the bytes that are
    # parsed, and any failure leaves through finally (tree and created directory removed).
    foreach ($rel in $Policy.Sboms) {
        $sbomBytes = [IO.File]::ReadAllBytes((Join-Path $Bundle $rel))
        $sbomHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($sbomBytes)).ToLowerInvariant()
        if ($sbomHash -cne $Policy.Listed[$rel].Hash) { throw "hash mismatch (on disk): $rel" }
        $problem = Get-CycloneDxProblem $sbomBytes
        if ($problem) { throw "SBOM is not CycloneDX JSON ($problem): $rel" }
    }
    $Lock = Get-Content -Raw -LiteralPath (Join-Path $Bundle "images.lock.json") | ConvertFrom-Json
    $SignedImages = [string[]]@($Policy.Images | Sort-Object -Unique -CaseSensitive)
    $lockImages = [string[]]@($Lock.images | Sort-Object -Unique -CaseSensitive)
    if (($lockImages -join "|") -cne ($SignedImages -join "|")) {
        throw "images.lock.json does not pin exactly the signed images"
    }
    Write-Host "bundle OK after extraction: $($present.Count) files hash-verified, $($Policy.Sboms.Count) SBOMs CycloneDX-valid"

    # ------------------------ 5. load images and confirm every pinned digest resolves
    # (any failure from here on still removes the extracted tree: see finally)
    foreach ($tarFile in Get-ChildItem -LiteralPath (Join-Path $Bundle "images") -Filter *.tar) {
        docker load -i $tarFile.FullName;                         Assert-LastExit "docker load $($tarFile.Name)"
    }
    foreach ($Image in $SignedImages) {
        docker image inspect $Image *> $null
        if ($LASTEXITCODE -ne 0) { throw "Loaded images do not provide pinned digest $Image" }
    }
    Write-Host "all $($SignedImages.Count) pinned images present"

    # .env (pinned digests) + local PKI/secrets
    $EnvFile = Join-Path $Bundle ".env"
    # LF only (as install_airgap.sh): a CRLF .env.example must not yield a mixed-ending .env
    $EnvText = (Get-Content -Raw -LiteralPath (Join-Path $Bundle ".env.example")) -replace "`r`n?", "`n"
    $SignedEnv = @{}
    foreach ($line in (Get-Content -LiteralPath (Join-Path $Bundle "release.env") | Where-Object { $_ -match '^[A-Z_]+=' })) {
        $var = $line.Split("=")[0]
        $SignedEnv[$var] = $line.Substring($var.Length + 1)
        if ($EnvText -match "(?m)^#?$var=.*$") { $EnvText = [regex]::Replace($EnvText, "(?m)^#?$var=.*$", $line) }
        else { $EnvText = $EnvText.TrimEnd() + "`n$line`n" }
    }
    Set-Content -LiteralPath $EnvFile -Value $EnvText -Encoding utf8NoBOM -NoNewline

    if (-not (Test-Path -LiteralPath (Join-Path $Bundle "secrets/db_api_dsn"))) {
        # Fail closed (as install_airgap.sh): never hand docker an empty or unsigned reference.
        $ApiImage = $null
        if ($Lock.PSObject.Properties["services"] -and $Lock.services -and
            $Lock.services.PSObject.Properties["api"]) { $ApiImage = $Lock.services.api }
        if ($ApiImage -isnot [string] -or [string]::IsNullOrWhiteSpace($ApiImage)) {
            throw "api image not found in images.lock.json"
        }
        if ($ApiImage -cnotin $SignedImages) { throw "api image is not a signed release image: $ApiImage" }
        docker run --rm --network none -v "${Bundle}:/work" -w /work --entrypoint python $ApiImage scripts/init_secrets.py --out /work
        Assert-LastExit "generate local PKI and secrets"
    }

    # Process environment variables take precedence over --env-file in Compose, so an
    # ambient *_IMAGE / *_IMAGE_REPO / *_IMAGE_DIGEST could swap a signed image for another,
    # validly formatted one. Any that differs from the signed release.env is rejected; the
    # rest are cleared so Compose sees only the signed values.
    foreach ($item in @(Get-ChildItem Env: | Where-Object { $_.Name -match '^[A-Za-z_][A-Za-z0-9_]*_IMAGE(_REPO|_DIGEST)?$' })) {
        $signed = if ($SignedEnv.ContainsKey($item.Name)) { $SignedEnv[$item.Name] } else { $null }
        if ($item.Value -cne $signed) {
            throw "environment variable $($item.Name) overrides the signed release image (remove it and retry)"
        }
        Remove-Item -LiteralPath "Env:$($item.Name)"
    }

    # Every image Compose will run must be EXACTLY one of the signed repository@sha256 refs,
    # and together they must be exactly the signed set.
    $ComposeFile = Join-Path $Bundle "docker-compose.prod.yml"
    $ComposeOut = @(docker compose -f $ComposeFile --env-file $EnvFile config --images)
    Assert-LastExit "docker compose config (image digest variables unset?)"
    $ComposeImages = [string[]]@($ComposeOut | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Sort-Object -Unique -CaseSensitive)
    if ($ComposeImages.Count -eq 0) { throw "docker compose reported no images" }
    foreach ($Image in $ComposeImages) {
        if ($Image -cnotmatch $DigestRef) { throw "Compose image is not digest-pinned: $Image" }
        if ($Image -cnotin $SignedImages) { throw "Compose resolves an image outside the signed release: $Image" }
    }
    if (($ComposeImages -join "|") -cne ($SignedImages -join "|")) {
        throw "Compose images differ from the signed release image set"
    }
    Write-Host "compose images match the signed release"

    # ------------------------------------------------- 6. start (no build, no pull)
    if ($NoStart) {
        Write-Host "Prepared $Bundle (not started)." -ForegroundColor Green
    } else {
        docker compose -f $ComposeFile --env-file $EnvFile up -d --no-build --pull never
        Assert-LastExit "docker compose up"
        Write-Host "PetroVault-QA started from $Bundle" -ForegroundColor Green
        Write-Host "Check: docker compose -f `"$ComposeFile`" --env-file `"$EnvFile`" ps"
    }
    $script:Completed = $true
    $ExitCode = 0
} catch {
    Write-Host "install_airgap: $($_.Exception.Message)" -ForegroundColor Red
    $ExitCode = 1
} finally {
    if ($null -ne $ArchiveStream) { $ArchiveStream.Dispose() }
    if (-not $script:Completed -and $script:Extracted -and (Test-Path -LiteralPath $script:Extracted)) {
        Remove-Item -Recurse -Force -LiteralPath $script:Extracted
        Write-Host "removed incomplete install $($script:Extracted)" -ForegroundColor Yellow
    }
    if (-not $script:Completed -and $script:CreatedInstallDir -and (Test-Path -LiteralPath $script:CreatedInstallDir) -and
        -not (Get-ChildItem -Force -LiteralPath $script:CreatedInstallDir | Select-Object -First 1)) {
        Remove-Item -Force -LiteralPath $script:CreatedInstallDir
    }
    if ($script:Work -and (Test-Path -LiteralPath $script:Work)) { Remove-Item -Recurse -Force -LiteralPath $script:Work }
}
exit $ExitCode
