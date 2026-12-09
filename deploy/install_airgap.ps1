#Requires -Version 7.4
<#
.SYNOPSIS
    Verifies and installs a PetroVault-QA air-gap bundle on an offline Windows host
    (docs/SPEC.md 6.3 install-side contract, amendment A-T20 / SPEC 6.5).

.DESCRIPTION
    TRUST BOUNDARY: the archive is untrusted until verified. This script and the release
    public key reach the operator out-of-band (next to the archive; compare the key
    fingerprint with the exporter's). The copies inside the bundle are never executed.

    The same six phases as install_airgap.sh, with ONE cleanup owner (try/finally):

    Phase 0  open the archive once, as one FileStream with FileShare.None (no other process
             can write, rename or delete it while it is open); the path is never reopened.
    Phase 1  checksum (<archive>.sha256) when present; scan the tar stream (.NET TarReader:
             one top directory, regular files and directories only, safe paths, no links),
             hashing every member in constant memory and buffering ONLY
             release-manifest.json (<= 16 MiB) and its 64-byte signature; verify the Ed25519
             signature (Python `cryptography`, else one `openssl pkeyutl -verify -rawin`),
             the release policy (digest-pinned images, required SBOMs) and the exact member
             set, sizes and SHA-256. No SBOM is parsed before the signature holds.
    Phase 2  InstallDir must be absent or empty (created if absent). A private staging
             directory InstallDir\.pv-stage-<random> (ACL: current user, SYSTEM and
             Administrators only) is created on the same volume; the same stream is rewound
             and only allowlisted members are extracted into it (exclusive creates), each
             SHA-256-checked as it is written.
    Phase 3  inside staging only: exact file/directory set, no reparse points, every file
             re-hashed, every required SBOM through the strict per-specVersion CycloneDX
             gate (System.Text.Json; duplicate keys and trailing data rejected),
             images.lock.json `images` equal to the signed set and `services.api` signed.
    Phase 4  atomic promotion: [IO.Directory]::Move of staging\<top> onto InstallDir\<top>
             (same volume, fails with IOException if it exists - never nests or replaces);
             the empty staging directory is then removed.
    Phase 5  docker load -> every pinned digest resolves -> .env + local secrets (API image,
             --network none) -> no ambient *_IMAGE/_REPO/_DIGEST override differs from the
             signed release.env -> `docker compose config --images` equals the signed set
             -> docker compose up -d --no-build --pull never (unless -NoStart).

    CLEANUP (one finally): before promotion only the staging directory is deleted
    (InstallDir\<top> is never touched); after promotion a failure deletes only
    InstallDir\<top>; an InstallDir this run created is removed again if it is empty.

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
$ManifestMaxBytes = 16MB
$SigBytesExact = 64
$SidecarMaxBytes = 4096          # optional <archive>.sha256
$MaxArchiveMembers = 10000       # tar entries per archive
# \z, not $: a trailing newline inside a JSON string must never satisfy a pattern.
$DigestRef = '^[a-z0-9][a-z0-9._/-]*(:[0-9]+)?[a-z0-9._/-]*(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}\z'
$Segment = '^[A-Za-z0-9._-]+\z'
# SubjectPublicKeyInfo DER prefix of an Ed25519 key (RFC 8410): 12 bytes + 32-byte key.
$Ed25519Spki = [Convert]::FromHexString("302a300506032b6570032100")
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
$Kind = [Text.Json.JsonValueKind]

# Cleanup state: owned by the single finally block at the end of this script.
$script:Work = $null
$script:CreatedInstallDir = $false
$script:Stage = $null
$script:FinalDest = $null
$script:Promoted = $false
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

# Parent directories of the listed files (relative, "/"-separated): the only directories
# an archive or the staged tree may contain.
function Get-ExpectedDir([string[]]$Paths) {
    $dirs = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($rel in $Paths) {
        $parts = $rel.Split("/")
        for ($i = 1; $i -lt $parts.Count; $i++) { [void]$dirs.Add(($parts[0..($i - 1)] -join "/")) }
    }
    return , $dirs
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

function Get-BytesHash([byte[]]$Bytes) {
    return @{ Hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
              Bytes = [long]$Bytes.Length }
}

# Throws on a duplicate property name anywhere in the document.
function Assert-NoDuplicateKey([Text.Json.JsonElement]$Element) {
    if ($Element.ValueKind -eq $Kind::Object) {
        $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($p in $Element.EnumerateObject()) {
            if (-not $names.Add($p.Name)) { throw "duplicate key $($p.Name)" }
            Assert-NoDuplicateKey $p.Value
        }
    } elseif ($Element.ValueKind -eq $Kind::Array) {
        foreach ($item in $Element.EnumerateArray()) { Assert-NoDuplicateKey $item }
    }
}

# Exactly one strict RFC 8259 document (strict UTF-8, no UTF-8/UTF-16 BOM, no trailing
# data, no duplicate keys, no comments, trailing commas or NaN/Infinity). The caller
# disposes the returned JsonDocument.
function Read-StrictJson([byte[]]$Bytes) {
    if (($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) -or
        ($Bytes.Length -ge 2 -and (($Bytes[0] -eq 0xFF -and $Bytes[1] -eq 0xFE) -or ($Bytes[0] -eq 0xFE -and $Bytes[1] -eq 0xFF)))) {
        throw "byte order mark"
    }
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($Bytes)
    $docu = [Text.Json.JsonDocument]::Parse($text, [Text.Json.JsonDocumentOptions]::new())
    try { Assert-NoDuplicateKey $docu.RootElement } catch { $docu.Dispose(); throw }
    return $docu
}

function Get-JsonProperty([Text.Json.JsonElement]$Element, [string]$Name, [Text.Json.JsonValueKind]$Want) {
    $p = [Text.Json.JsonElement]::new()
    if ($Element.ValueKind -ne $Kind::Object -or -not $Element.TryGetProperty($Name, [ref]$p) -or
        $p.ValueKind -ne $Want) { return $null }
    return $p
}

# Strict structural CycloneDX JSON gate (same rules as deploy/scripts/airgap_bundle.py and
# install_airgap.sh), on System.Text.Json so JSON types are exact (no coercion).
function Get-CycloneDxProblem([byte[]]$Bytes) {
    try { $docu = Read-StrictJson $Bytes } catch { return "not JSON" }
    try {
        $root = $docu.RootElement
        $p = Get-JsonProperty $root "bomFormat" $Kind::String
        if ($null -eq $p -or $p.GetString() -cne "CycloneDX") { return "bomFormat is not CycloneDX" }
        $p = Get-JsonProperty $root "specVersion" $Kind::String
        if ($null -eq $p -or -not $CycloneDxComponentTypes.ContainsKey($p.GetString())) {
            return "specVersion is not one of $($CycloneDxSpecVersions -join ', ')"
        }
        $spec = $p.GetString()
        $allowed = $CycloneDxComponentTypes[$spec]
        $n = [long]0
        # integer 1..Int64.MaxValue (9223372036854775807): TryGetInt64 fails above it
        $p = Get-JsonProperty $root "version" $Kind::Number
        if ($null -eq $p -or $p.GetRawText() -cnotmatch '^[0-9]+\z' -or -not $p.TryGetInt64([ref]$n) -or $n -lt 1) {
            return "version is not an integer >= 1"
        }
        if ($null -eq (Get-JsonProperty $root "metadata" $Kind::Object)) { return "metadata is not an object" }
        $p = Get-JsonProperty $root "components" $Kind::Array
        if ($null -eq $p) { return "components is not an array" }
        foreach ($c in $p.EnumerateArray()) {
            if ($c.ValueKind -ne $Kind::Object) { return "a component is not an object" }
            $f = Get-JsonProperty $c "name" $Kind::String
            if ($null -eq $f -or $f.GetString().Length -eq 0) { return "a component has no name" }
            $f = Get-JsonProperty $c "type" $Kind::String
            if ($null -eq $f -or $f.GetString() -cnotin $allowed) { return "a component has an invalid type for specVersion $spec" }
        }
        return $null
    } finally { $docu.Dispose() }
}

# images.lock.json: one JSON object whose top-level `images` is exactly the signed set and
# whose `services.api` is a non-empty string in that set. Returns the api image.
function Get-VerifiedApiImage([byte[]]$Bytes, [string[]]$SignedImages) {
    try { $docu = Read-StrictJson $Bytes } catch { throw "images.lock.json is not strict JSON" }
    try {
        $root = $docu.RootElement
        if ($root.ValueKind -ne $Kind::Object) { throw "images.lock.json is not a JSON object" }
        $images = Get-JsonProperty $root "images" $Kind::Array
        $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $ok = $null -ne $images
        if ($ok) {
            foreach ($i in $images.EnumerateArray()) {
                if ($i.ValueKind -ne $Kind::String -or $i.GetString() -cnotmatch $DigestRef -or
                    -not $seen.Add($i.GetString())) { $ok = $false; break }
            }
        }
        if (-not $ok -or $seen.Count -eq 0 -or -not $seen.SetEquals([string[]]$SignedImages)) {
            throw "images.lock.json does not pin exactly the signed images"
        }
        $services = Get-JsonProperty $root "services" $Kind::Object
        $api = if ($null -ne $services) { Get-JsonProperty $services "api" $Kind::String } else { $null }
        if ($null -eq $api -or [string]::IsNullOrWhiteSpace($api.GetString())) {
            throw "api image not found in images.lock.json"
        }
        if ($api.GetString() -cnotin $SignedImages) { throw "api image is not a signed release image: $($api.GetString())" }
        return $api.GetString()
    } finally { $docu.Dispose() }
}

# The raw DER of the trusted PEM key, which must be an Ed25519 SubjectPublicKeyInfo.
function Read-Ed25519PublicKey([string]$Path) {
    $pem = [IO.File]::ReadAllText($Path, [Text.Encoding]::ASCII)
    $m = [regex]::Match($pem, '-----BEGIN PUBLIC KEY-----([A-Za-z0-9+/=\s]+)-----END PUBLIC KEY-----')
    if (-not $m.Success) { throw "trusted public key is not a PEM public key" }
    try { $der = [Convert]::FromBase64String(($m.Groups[1].Value -replace '\s', '')) }
    catch { throw "trusted public key is not a PEM public key" }
    if ($der.Length -ne 44 -or -not [Linq.Enumerable]::SequenceEqual([byte[]]$der[0..11], [byte[]]$Ed25519Spki)) {
        throw "trusted public key is not Ed25519"
    }
    return , $der
}

# Ed25519 signature over the exact manifest bytes, with the operator's key only.
function Confirm-Signature([byte[]]$KeyDer, [byte[]]$Manifest, [byte[]]$Sig) {
    $keyFile = Join-Path $script:Work "key.pem"
    $manifestFile = Join-Path $script:Work "manifest"
    $sigFile = Join-Path $script:Work "sig"
    $pemText = "-----BEGIN PUBLIC KEY-----`n" + [Convert]::ToBase64String($KeyDer) + "`n-----END PUBLIC KEY-----`n"
    [IO.File]::WriteAllText($keyFile, $pemText, [Text.Encoding]::ASCII)
    [IO.File]::WriteAllBytes($manifestFile, $Manifest)
    [IO.File]::WriteAllBytes($sigFile, $Sig)
    if ($script:SigTool -eq "python") {
        $code = "import sys; from cryptography.hazmat.primitives.serialization import load_pem_public_key as L; " +
                "from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as E; " +
                "k = L(open(sys.argv[1], 'rb').read()); sys.exit(3) if not isinstance(k, E) else None; " +
                "k.verify(open(sys.argv[3], 'rb').read(), open(sys.argv[2], 'rb').read())"
        & $Python -I -c $code $keyFile $manifestFile $sigFile 2>$null | Out-Null
    } else {
        openssl pkeyutl -verify -pubin -inkey $keyFile -rawin -in $manifestFile -sigfile $sigFile 2>$null | Out-Null
    }
    if ($LASTEXITCODE -ne 0) { throw "release manifest signature INVALID - do not import" }
}

# Release policy over the signed manifest (mirrors deploy/scripts/airgap_bundle.py).
function Read-VerifiedManifest([byte[]]$Data) {
    foreach ($b in $Data) { if ($b -gt 127) { throw "release manifest is not strict ASCII JSON" } }
    try { $docu = Read-StrictJson $Data } catch { throw "release manifest is not strict ASCII JSON" }
    try {
        $root = $docu.RootElement
        $p = Get-JsonProperty $root "product" $Kind::String
        if ($null -eq $p -or $p.GetString() -cne "petrovault-qa") { throw "not a petrovault-qa manifest" }
        $p = Get-JsonProperty $root "version" $Kind::String
        if ($null -eq $p -or $p.GetString() -cnotmatch '^[0-9A-Za-z][0-9A-Za-z._-]{0,63}\z') {
            throw "release manifest version is invalid"
        }
        $version = $p.GetString()
        $p = Get-JsonProperty $root "images" $Kind::Array
        $images = [Collections.Generic.List[string]]::new()
        if ($null -ne $p) {
            foreach ($i in $p.EnumerateArray()) {
                if ($i.ValueKind -ne $Kind::String -or $i.GetString() -cnotmatch $DigestRef -or $images.Contains($i.GetString())) {
                    $images.Clear(); break
                }
                $images.Add($i.GetString())
            }
        }
        if ($images.Count -eq 0) { throw "release manifest images are not all distinct repository@sha256 references" }
        $listed = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
        $files = Get-JsonProperty $root "files" $Kind::Array
        if ($null -eq $files) { throw "release manifest lists no files" }
        foreach ($e in $files.EnumerateArray()) {
            if ($e.ValueKind -ne $Kind::Object -or
                (@($e.EnumerateObject() | ForEach-Object Name | Sort-Object) -join ",") -cne "bytes,path,sha256") {
                throw "malformed file entry in release manifest"
            }
            $relEl = Get-JsonProperty $e "path" $Kind::String
            $rel = if ($null -ne $relEl) { $relEl.GetString() } else { $null }
            if ($null -eq $rel -or -not (Test-SafePath $rel) -or $rel -in @($ManifestName, $SigName) -or $listed.ContainsKey($rel)) {
                throw "unsafe, reserved or duplicate path in release manifest: $rel"
            }
            $hash = Get-JsonProperty $e "sha256" $Kind::String
            $size = Get-JsonProperty $e "bytes" $Kind::Number
            $n = [long]0
            if ($null -eq $hash -or $hash.GetString() -cnotmatch '^[0-9a-f]{64}\z' -or $null -eq $size -or
                $size.GetRawText() -cnotmatch '^[0-9]+\z' -or -not $size.TryGetInt64([ref]$n)) {
                throw "bad hash/size for $rel"
            }
            $listed[$rel] = @{ Hash = $hash.GetString(); Bytes = $n }
        }
        if ($listed.Count -eq 0) { throw "release manifest lists no files" }
        $required = Get-RequiredSbom $images.ToArray()
        $sbom = Get-JsonProperty $root "sbom" $Kind::Object
        $format = if ($null -ne $sbom) { Get-JsonProperty $sbom "format" $Kind::String } else { $null }
        $declared = if ($null -ne $sbom) { Get-JsonProperty $sbom "required" $Kind::Array } else { $null }
        $declaredList = if ($null -ne $declared) {
            @($declared.EnumerateArray() | ForEach-Object { if ($_.ValueKind -eq $Kind::String) { $_.GetString() } else { "<non-string>" } })
        } else { @() }
        if ($null -eq $format -or $format.GetString() -cne "CycloneDX" -or (($declaredList -join "|") -cne ($required -join "|"))) {
            throw "release manifest does not declare the required CycloneDX SBOMs"
        }
        foreach ($rel in $required) {
            if (-not $listed.ContainsKey($rel)) { throw "required SBOM missing from release manifest: $rel" }
        }
        if (-not $listed.ContainsKey("images.lock.json")) { throw "images.lock.json missing from release manifest" }
        return @{ Version = $version; Listed = $listed; Images = [string[]]$images.ToArray(); Sboms = $required }
    } finally { $docu.Dispose() }
}

function Assert-SameSet([string[]]$Actual, [string[]]$Expected, [string]$What) {
    $extra = @($Actual | Where-Object { $_ -cnotin $Expected })
    $missing = @($Expected | Where-Object { $_ -cnotin $Actual })
    if ($extra.Count -or $missing.Count) {
        throw "$What differ from the signed manifest (unlisted: $($extra -join ', '); missing: $($missing -join ', '))"
    }
}

function Test-RegularEntry($Entry) {
    return $Entry.EntryType -in @([Formats.Tar.TarEntryType]::RegularFile, [Formats.Tar.TarEntryType]::V7RegularFile)
}

# Private staging directory: current user, SYSTEM and Administrators only, inherited by
# everything created inside it.
function New-PrivateDirectory([string]$Path) {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    foreach ($sid in @([Security.Principal.WindowsIdentity]::GetCurrent().User,
                       [Security.Principal.SecurityIdentifier]::new("S-1-5-18"),
                       [Security.Principal.SecurityIdentifier]::new("S-1-5-32-544"))) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($sid, "FullControl", $inherit,
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow))
    }
    [void][IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Path), $acl)
}

# Phase 4: atomic, same-volume rename that never nests into or replaces an existing path.
function Move-StagedBundle([string]$Source, [string]$Destination) {
    try {
        [IO.Directory]::Move($Source, $Destination)
    } catch [IO.IOException] {
        if (Test-Path -LiteralPath $Destination) {
            throw "$Destination already exists (created by another process?) - it was left untouched"
        }
        throw "could not promote the verified bundle into ${Destination}: $($_.Exception.Message)"
    }
}

$ExitCode = 1
$ArchiveStream = $null
try {
    $ReleasePublicKey = (Resolve-Path -LiteralPath $ReleasePublicKey).Path
    $InstallDir = [IO.Path]::GetFullPath($InstallDir)
    $ArchivePath = (Resolve-Path -LiteralPath $Archive).Path
    $ShaFile = "$ArchivePath.sha256"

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
    $KeyDer = Read-Ed25519PublicKey $ReleasePublicKey
    Write-Host "verifier: .NET; signature: $($script:SigTool) (trusted key: $ReleasePublicKey)"
    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ("pv-airgap-sig-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $script:Work | Out-Null

    # ---------------------------------- Phase 0: the ONLY open of the archive (locked)
    $ArchiveStream = [IO.FileStream]::new($ArchivePath,
        [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)

    # -------------------------------------- Phase 1: verify the stream as data only
    if (Test-Path -LiteralPath $ShaFile) {
        # bounded read: at most 4 KiB (+1 byte to detect a larger file) ever reaches memory
        $shaBuf = [byte[]]::new($SidecarMaxBytes + 1); $shaLen = 0
        $shaStream = [IO.File]::OpenRead($ShaFile)
        try {
            while ($shaLen -lt $shaBuf.Length -and ($n = $shaStream.Read($shaBuf, $shaLen, $shaBuf.Length - $shaLen)) -gt 0) { $shaLen += $n }
        } finally { $shaStream.Dispose() }
        if ($shaLen -gt $SidecarMaxBytes) { throw "archive checksum file is larger than 4 KiB" }
        $expected = (([Text.Encoding]::ASCII.GetString($shaBuf, 0, $shaLen).Trim() -split '\s+')[0]).ToLower()
        $actual = (Get-StreamHash $ArchiveStream).Hash
        if ($expected -ne $actual) { throw "archive checksum mismatch" }
        Write-Host "archive checksum OK"
    }
    [void]$ArchiveStream.Seek(0, [IO.SeekOrigin]::Begin)
    $Top = $null
    $Members = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $ArchiveDirs = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $Seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $ManifestBytes = $null; $SigBytes = $null
    $MemberCount = 0
    $reader = [Formats.Tar.TarReader]::new($ArchiveStream, $true)
    try {
        while ($null -ne ($entry = $reader.GetNextEntry())) {
            if (++$MemberCount -gt $MaxArchiveMembers) { throw "archive has more than $MaxArchiveMembers members" }
            $name = $entry.Name.TrimEnd("/")
            if ($null -eq $Top) {
                if ($entry.EntryType -ne [Formats.Tar.TarEntryType]::Directory -or $name.Contains("/") -or
                    -not (Test-SafePath $name)) { throw "unexpected archive layout" }
                $Top = $name
            }
            if (-not $Seen.Add($name)) { throw "duplicate archive member: $name" }
            if ($name -ceq $Top) {
                if ($entry.EntryType -ne [Formats.Tar.TarEntryType]::Directory) { throw "unexpected archive layout" }
                continue
            }
            if (-not ($name.StartsWith("$Top/", [StringComparison]::Ordinal) -and (Test-SafePath $name.Substring($Top.Length + 1)))) {
                throw "unsafe archive member: $($entry.Name)"
            }
            $rel = $name.Substring($Top.Length + 1)
            if ($entry.EntryType -eq [Formats.Tar.TarEntryType]::Directory) { [void]$ArchiveDirs.Add($rel); continue }
            if (-not (Test-RegularEntry $entry)) { throw "archive member is not a regular file or directory: $name" }
            $data = if ($null -ne $entry.DataStream) { $entry.DataStream } else { [IO.MemoryStream]::new() }
            if ($rel -ceq $ManifestName -or $rel -ceq $SigName) {
                if (($rel -ceq $ManifestName -and $entry.Length -gt $ManifestMaxBytes) -or
                    ($rel -ceq $SigName -and $entry.Length -ne $SigBytesExact)) {
                    throw "release manifest or signature has an unexpected size"
                }
                $buffer = [IO.MemoryStream]::new(); $data.CopyTo($buffer)
                if ($rel -ceq $ManifestName) { $ManifestBytes = $buffer.ToArray() } else { $SigBytes = $buffer.ToArray() }
            } else {
                # streamed: SHA-256 + byte count only (SBOMs included); compared - and the
                # SBOMs parsed - only once the signature holds
                $Members[$rel] = Get-StreamHash $data
            }
        }
    } finally { $reader.Dispose() }
    if ($null -eq $Top) { throw "archive is empty" }
    if ($null -eq $ManifestBytes -or $null -eq $SigBytes -or $SigBytes.Length -ne $SigBytesExact) {
        throw "release manifest or signature missing from archive"
    }
    Confirm-Signature $KeyDer $ManifestBytes $SigBytes
    Write-Host "signature OK ($($script:SigTool))"
    $Policy = Read-VerifiedManifest $ManifestBytes
    if ($Top -cne "petrovault-airgap-$($Policy.Version)") {
        throw "archive top directory does not match the signed version"
    }
    Assert-SameSet ([string[]]@($Members.Keys)) ([string[]]@($Policy.Listed.Keys)) "archive members"
    foreach ($rel in $Policy.Listed.Keys) {
        $want = $Policy.Listed[$rel]; $got = $Members[$rel]
        if ($got.Hash -cne $want.Hash -or $got.Bytes -ne $want.Bytes) { throw "hash mismatch (in archive): $rel" }
    }
    $AllowedDirs = Get-ExpectedDir ([string[]]@($Policy.Listed.Keys))
    foreach ($dir in $ArchiveDirs) {
        if (-not $AllowedDirs.Contains($dir)) { throw "archive contains unlisted directories: $dir" }
    }
    Write-Host "archive OK before extraction: $($Policy.Listed.Count) files hash-verified"

    # --------------- Phase 2: private staging inside InstallDir, extract from the SAME stream
    if (Test-Path -LiteralPath $InstallDir) {
        if (-not (Test-Path -LiteralPath $InstallDir -PathType Container) -or
            ((Get-Item -Force -LiteralPath $InstallDir).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Install directory is not a directory: $InstallDir"
        }
        if (Get-ChildItem -Force -LiteralPath $InstallDir | Select-Object -First 1) {
            throw "Install directory is not empty: $InstallDir"
        }
    } else {
        $parent = [IO.Path]::GetDirectoryName($InstallDir)
        if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
        New-Item -ItemType Directory -Path $InstallDir | Out-Null
        $script:CreatedInstallDir = $true
    }
    # never stage through a symlink, junction or other reparse point (pre-existing or raced)
    if ([IO.DirectoryInfo]::new($InstallDir).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Install directory is a symlink or reparse point: $InstallDir"
    }
    $script:Stage = Join-Path $InstallDir (".pv-stage-" + [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(8)).ToLowerInvariant())
    New-PrivateDirectory $script:Stage
    $StagedTop = Join-Path $script:Stage $Top
    [void][IO.Directory]::CreateDirectory($StagedTop)
    $Expected = [Collections.Generic.Dictionary[string, object]]::new($Policy.Listed, [StringComparer]::Ordinal)
    $Expected[$ManifestName] = Get-BytesHash $ManifestBytes
    $Expected[$SigName] = Get-BytesHash $SigBytes
    $Written = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    [void]$ArchiveStream.Seek(0, [IO.SeekOrigin]::Begin)
    $reader = [Formats.Tar.TarReader]::new($ArchiveStream, $true)
    try {
        while ($null -ne ($entry = $reader.GetNextEntry())) {
            $name = $entry.Name.TrimEnd("/")
            if ($name -ceq $Top -and $entry.EntryType -eq [Formats.Tar.TarEntryType]::Directory) { continue }
            if (-not $name.StartsWith("$Top/", [StringComparison]::Ordinal) -or -not (Test-SafePath $name.Substring($Top.Length + 1))) {
                throw "archive changed after verification: unsafe member $($entry.Name)"
            }
            $rel = $name.Substring($Top.Length + 1)
            $dest = Join-Path $StagedTop ($rel.Replace("/", [IO.Path]::DirectorySeparatorChar))
            if ($entry.EntryType -eq [Formats.Tar.TarEntryType]::Directory) {
                if (-not $AllowedDirs.Contains($rel)) { throw "archive changed after verification: $rel" }
                [void][IO.Directory]::CreateDirectory($dest); continue
            }
            if (-not (Test-RegularEntry $entry) -or $Written.Contains($rel) -or -not $Expected.ContainsKey($rel)) {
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

    # --------------------------------------------- Phase 3: inside staging ONLY
    $Want = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    [void]$Want.Add($Top)
    foreach ($dir in $AllowedDirs) { [void]$Want.Add("$Top/$dir") }
    foreach ($rel in $Expected.Keys) { [void]$Want.Add("$Top/$rel") }
    $Present = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($item in Get-ChildItem -Recurse -Force -LiteralPath $script:Stage) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "link or reparse point in staging: $($item.Name)" }
        [void]$Present.Add([IO.Path]::GetRelativePath($script:Stage, $item.FullName).Replace("\", "/"))
    }
    if (-not $Present.SetEquals($Want)) {
        $unexpected = @($Present | Where-Object { -not $Want.Contains($_) } | Sort-Object)
        $absent = @($Want | Where-Object { -not $Present.Contains($_) } | Sort-Object)
        throw "staged paths differ from the signed manifest (unexpected: $($unexpected -join ', '); missing: $($absent -join ', '))"
    }
    foreach ($pair in @(@($ManifestName, $ManifestBytes), @($SigName, $SigBytes))) {
        $onDisk = [IO.File]::ReadAllBytes((Join-Path $StagedTop $pair[0]))
        if (-not [Linq.Enumerable]::SequenceEqual($onDisk, [byte[]]$pair[1])) { throw "staged $($pair[0]) differs from the verified one" }
    }
    # Files that are parsed are read once: the bytes that are hashed are the bytes parsed.
    $Parsed = [Collections.Generic.Dictionary[string, byte[]]]::new([StringComparer]::Ordinal)
    foreach ($rel in $Policy.Listed.Keys) {
        $path = Join-Path $StagedTop ($rel.Replace("/", [IO.Path]::DirectorySeparatorChar))
        if ($rel -cin $Policy.Sboms -or $rel -ceq "images.lock.json") {
            $Parsed[$rel] = [IO.File]::ReadAllBytes($path)
            $got = Get-BytesHash $Parsed[$rel]
        } else {
            $fs = [IO.File]::OpenRead($path)
            try { $got = Get-StreamHash $fs } finally { $fs.Dispose() }
        }
        if ($got.Hash -cne $Policy.Listed[$rel].Hash -or $got.Bytes -ne $Policy.Listed[$rel].Bytes) { throw "hash mismatch (on disk): $rel" }
    }
    foreach ($rel in $Policy.Sboms) {
        $problem = Get-CycloneDxProblem $Parsed[$rel]
        if ($problem) { throw "SBOM is not CycloneDX JSON ($problem): $rel" }
    }
    $SignedImages = [string[]]@($Policy.Images | Sort-Object -Unique -CaseSensitive)
    $ApiImage = Get-VerifiedApiImage $Parsed["images.lock.json"] $SignedImages
    Write-Host "bundle OK after extraction: $($Policy.Listed.Count) files hash-verified, $($Policy.Sboms.Count) SBOMs CycloneDX-valid"

    # ------------------------------------------------- Phase 4: atomic promotion
    $Bundle = Join-Path $InstallDir $Top
    Move-StagedBundle $StagedTop $Bundle
    $script:FinalDest = $Bundle
    $script:Promoted = $true
    [IO.Directory]::Delete($script:Stage, $false)
    $script:Stage = $null   # finally can never revisit a deleted staging path
    Write-Host "promoted the verified bundle to $Bundle"

    # ------------------------------ Phase 5: load images, confirm every digest resolves
    foreach ($rel in @($Policy.Listed.Keys | Where-Object { $_ -clike "images/*.tar" } | Sort-Object -CaseSensitive)) {
        docker load -i (Join-Path $Bundle ($rel.Replace("/", [IO.Path]::DirectorySeparatorChar)))
        Assert-LastExit "docker load $rel"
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
    foreach ($line in (Get-Content -LiteralPath (Join-Path $Bundle "release.env") | Where-Object { $_ -cmatch '^[A-Z_]+=' })) {
        $var = $line.Split("=")[0]
        $SignedEnv[$var] = $line.Substring($var.Length + 1)
        if ($EnvText -cmatch "(?m)^#?$var=.*$") { $EnvText = [regex]::Replace($EnvText, "(?m)^#?$var=.*$", $line) }
        else { $EnvText = $EnvText.TrimEnd() + "`n$line`n" }
    }
    [IO.File]::WriteAllText($EnvFile, $EnvText, [Text.UTF8Encoding]::new($false))

    if (-not (Test-Path -LiteralPath (Join-Path $Bundle "secrets/db_api_dsn"))) {
        # $ApiImage: services.api of images.lock.json, verified signed in Phase 3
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
    # The ONLY cleanup: staging before promotion, the promoted tree after it.
    if ($null -ne $ArchiveStream) { $ArchiveStream.Dispose() }
    if (-not $script:Completed) {
        if ($script:Promoted) {
            if (Test-Path -LiteralPath $script:FinalDest) {
                Remove-Item -Recurse -Force -LiteralPath $script:FinalDest -ErrorAction SilentlyContinue
                Write-Host "removed incomplete install $($script:FinalDest)" -ForegroundColor Yellow
            }
            if ($script:Stage -and (Test-Path -LiteralPath $script:Stage)) {
                try { [IO.Directory]::Delete($script:Stage, $false) } catch { Write-Verbose "staging not empty" }
            }
        } elseif ($script:Stage -and (Test-Path -LiteralPath $script:Stage)) {
            Remove-Item -Recurse -Force -LiteralPath $script:Stage -ErrorAction SilentlyContinue
        }
        if ($script:CreatedInstallDir) {
            try { [IO.Directory]::Delete($InstallDir, $false) } catch { Write-Verbose "install directory not empty" }
        }
        Write-Host "install_airgap: FAILED ($(if ($script:Promoted) { 'promoted tree removed' } else { 'nothing installed' }))" -ForegroundColor Red
    }
    if ($script:Work -and (Test-Path -LiteralPath $script:Work)) { Remove-Item -Recurse -Force -LiteralPath $script:Work }
}
exit $ExitCode
