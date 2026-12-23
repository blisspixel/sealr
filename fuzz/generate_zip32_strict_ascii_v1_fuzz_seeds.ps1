[CmdletBinding()]
param(
    [string]$OutputDirectory
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$fuzzRoot = [IO.Path]::GetFullPath($PSScriptRoot)
$expectedCorpus = [IO.Path]::Combine(
    $fuzzRoot,
    'corpus',
    'zip32_strict_ascii_v1'
)
$temporaryBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd(
    [IO.Path]::DirectorySeparatorChar,
    [IO.Path]::AltDirectorySeparatorChar
)
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $corpus = $expectedCorpus
} else {
    $corpus = [IO.Path]::GetFullPath($OutputDirectory)
    $leaf = [IO.Path]::GetFileName($corpus)
    if ([IO.Path]::GetDirectoryName($corpus) -cne $temporaryBase -or
        $leaf -notmatch '^sealr-zip32-strict-ascii-v1-fuzz-seeds-[0-9a-f]{32}$') {
        throw "refusing to generate strict ASCII ZIP32 seeds outside an exact temporary corpus: $corpus"
    }
}
[IO.Directory]::CreateDirectory($corpus) | Out-Null

function Get-Crc32 {
    param([Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes)

    [uint64]$crc = 0xffffffffuL
    foreach ($b in $Bytes) {
        $crc = $crc -bxor [uint64]$b
        for ($bit = 0; $bit -lt 8; $bit++) {
            if (($crc -band 1uL) -ne 0uL) {
                $crc = ($crc -shr 1) -bxor 0xedb88320uL
            } else {
                $crc = $crc -shr 1
            }
        }
    }
    return [uint32]($crc -bxor 0xffffffffuL)
}

function Add-U16LE {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][Collections.Generic.List[byte]]$Bytes,
        [Parameter(Mandatory)][uint16]$Value
    )
    $Bytes.Add([byte]($Value -band 0xff))
    $Bytes.Add([byte](($Value -shr 8) -band 0xff))
}

function Add-U32LE {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][Collections.Generic.List[byte]]$Bytes,
        [Parameter(Mandatory)][uint32]$Value
    )
    for ($shift = 0; $shift -lt 32; $shift += 8) {
        $Bytes.Add([byte](($Value -shr $shift) -band 0xff))
    }
}

function Add-RangeBytes {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][Collections.Generic.List[byte]]$Target,
        [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Source
    )
    foreach ($b in $Source) { $Target.Add($b) }
}

function New-ZipArchive {
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Entries
    )

    $archive = [Collections.Generic.List[byte]]::new()
    $cd = [Collections.Generic.List[byte]]::new()
    foreach ($entry in $Entries) {
        $lfhOffset = [uint32]$archive.Count
        $lfhName = [byte[]]$entry.LfhName
        if ($null -ne $entry.CdhName) {
            $cdhName = [byte[]]$entry.CdhName
        } else {
            $cdhName = $lfhName
        }
        if ($null -ne $entry.Extra) {
            $extra = [byte[]]$entry.Extra
        } else {
            $extra = [byte[]]::new(0)
        }
        $storedPayload = [byte[]]$entry.StoredPayload
        [uint16]$flags = if ($null -ne $entry.Flags) { [uint16]$entry.Flags } else { [uint16]0 }
        [uint16]$method = if ($null -ne $entry.Method) { [uint16]$entry.Method } else { [uint16]0 }
        [uint32]$crc = if ($null -ne $entry.Crc) { [uint32]$entry.Crc } else { Get-Crc32 -Bytes $storedPayload }
        [uint32]$usize = if ($null -ne $entry.UncompressedSize) { [uint32]$entry.UncompressedSize } else { [uint32]$storedPayload.Length }
        [uint32]$csize = [uint32]$storedPayload.Length
        [bool]$useDesc = ($flags -band 8) -ne 0
        [uint32]$lfhCrc = if ($useDesc) { 0 } else { $crc }
        [uint32]$lfhCsize = if ($useDesc) { 0 } else { $csize }
        [uint32]$lfhUsize = if ($useDesc) { 0 } else { $usize }
        [uint32]$extAttrs = if ($null -ne $entry.ExternalAttrs) { [uint32]$entry.ExternalAttrs } else { [uint32]0 }

        # LFH
        Add-U32LE -Bytes $archive -Value 0x04034b50
        Add-U16LE -Bytes $archive -Value 20
        Add-U16LE -Bytes $archive -Value $flags
        Add-U16LE -Bytes $archive -Value $method
        Add-U16LE -Bytes $archive -Value 0
        Add-U16LE -Bytes $archive -Value 0x4321
        Add-U32LE -Bytes $archive -Value $lfhCrc
        Add-U32LE -Bytes $archive -Value $lfhCsize
        Add-U32LE -Bytes $archive -Value $lfhUsize
        Add-U16LE -Bytes $archive -Value ([uint16]$lfhName.Length)
        Add-U16LE -Bytes $archive -Value ([uint16]$extra.Length)
        Add-RangeBytes -Target $archive -Source $lfhName
        Add-RangeBytes -Target $archive -Source $extra
        Add-RangeBytes -Target $archive -Source $storedPayload
        if ($useDesc) {
            Add-U32LE -Bytes $archive -Value 0x08074b50
            Add-U32LE -Bytes $archive -Value $crc
            Add-U32LE -Bytes $archive -Value $csize
            Add-U32LE -Bytes $archive -Value $usize
        }

        # CDH
        Add-U32LE -Bytes $cd -Value 0x02014b50
        Add-U16LE -Bytes $cd -Value 0x031e
        Add-U16LE -Bytes $cd -Value 20
        Add-U16LE -Bytes $cd -Value $flags
        Add-U16LE -Bytes $cd -Value $method
        Add-U16LE -Bytes $cd -Value 0
        Add-U16LE -Bytes $cd -Value 0x4321
        Add-U32LE -Bytes $cd -Value $crc
        Add-U32LE -Bytes $cd -Value $csize
        Add-U32LE -Bytes $cd -Value $usize
        Add-U16LE -Bytes $cd -Value ([uint16]$cdhName.Length)
        Add-U16LE -Bytes $cd -Value ([uint16]$extra.Length)
        Add-U16LE -Bytes $cd -Value 0
        Add-U16LE -Bytes $cd -Value 0
        Add-U16LE -Bytes $cd -Value 0
        Add-U32LE -Bytes $cd -Value $extAttrs
        Add-U32LE -Bytes $cd -Value $lfhOffset
        Add-RangeBytes -Target $cd -Source $cdhName
        Add-RangeBytes -Target $cd -Source $extra
    }

    $cdOffset = [uint32]$archive.Count
    $cdSize = [uint32]$cd.Count
    Add-RangeBytes -Target $archive -Source $cd.ToArray()

    # EOCD
    Add-U32LE -Bytes $archive -Value 0x06054b50
    Add-U16LE -Bytes $archive -Value 0
    Add-U16LE -Bytes $archive -Value 0
    Add-U16LE -Bytes $archive -Value ([uint16]$Entries.Count)
    Add-U16LE -Bytes $archive -Value ([uint16]$Entries.Count)
    Add-U32LE -Bytes $archive -Value $cdSize
    Add-U32LE -Bytes $archive -Value $cdOffset
    Add-U16LE -Bytes $archive -Value 0

    return ,$archive.ToArray()
}

function Write-Seed {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][AllowEmptyCollection()][byte[]]$Bytes
    )
    [IO.File]::WriteAllBytes((Join-Path $corpus $Name), $Bytes)
}

$hello = [Text.Encoding]::ASCII.GetBytes("hello`n")
$helloCrc = Get-Crc32 -Bytes $hello
$deflateHello = [byte[]]@(0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0xe7, 0x02, 0x00)
$utf8Cafe = [byte[]]@(0x63, 0x61, 0x66, 0xc3, 0xa9, 0x2e, 0x74, 0x78, 0x74)
$zip64Extra = [byte[]]@(
    0x01, 0x00, 0x10, 0x00,
    0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
)

$validEmpty = New-ZipArchive -Entries @()
$validStored = New-ZipArchive -Entries @(
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('a.txt')
        CdhName = $null; Extra = $null; Flags = 0; Method = 0
        StoredPayload = $hello; Crc = $helloCrc; UncompressedSize = 6; ExternalAttrs = 0
    }
)
$validDeflate = New-ZipArchive -Entries @(
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('a.txt')
        CdhName = $null; Extra = $null; Flags = 0; Method = 8
        StoredPayload = $deflateHello; Crc = $helloCrc; UncompressedSize = 6; ExternalAttrs = 0
    }
)
$validNested = New-ZipArchive -Entries @(
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('dir/')
        CdhName = $null; Extra = $null; Flags = 0; Method = 0
        StoredPayload = [byte[]]::new(0); Crc = 0; UncompressedSize = 0; ExternalAttrs = 0x10
    },
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('dir/file.txt')
        CdhName = $null; Extra = $null; Flags = 0; Method = 0
        StoredPayload = $hello; Crc = $helloCrc; UncompressedSize = 6; ExternalAttrs = 0
    }
)
$validDesc = New-ZipArchive -Entries @(
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('stream.txt')
        CdhName = $null; Extra = $null; Flags = 8; Method = 0
        StoredPayload = $hello; Crc = $helloCrc; UncompressedSize = 6; ExternalAttrs = 0
    }
)

$invalidTrailing = [byte[]]::new($validEmpty.Length + 1)
[Array]::Copy($validEmpty, $invalidTrailing, $validEmpty.Length)
$invalidTrailing[$validEmpty.Length] = 0x00

$invalidTruncatedCd = [byte[]]::new($validStored.Length - 24)
[Array]::Copy($validStored, $invalidTruncatedCd, $invalidTruncatedCd.Length)

$invalidNameMismatch = New-ZipArchive -Entries @(
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('a.txt')
        CdhName = [Text.Encoding]::ASCII.GetBytes('b.txt')
        Extra = $null; Flags = 0; Method = 0
        StoredPayload = $hello; Crc = $helloCrc; UncompressedSize = 6; ExternalAttrs = 0
    }
)
$invalidDuplicate = New-ZipArchive -Entries @(
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('dup.txt')
        CdhName = $null; Extra = $null; Flags = 0; Method = 0
        StoredPayload = $hello; Crc = $helloCrc; UncompressedSize = 6; ExternalAttrs = 0
    },
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('dup.txt')
        CdhName = $null; Extra = $null; Flags = 0; Method = 0
        StoredPayload = [byte[]]@(0x78); Crc = (Get-Crc32 -Bytes ([byte[]]@(0x78))); UncompressedSize = 1; ExternalAttrs = 0
    }
)
$invalidTraversal = New-ZipArchive -Entries @(
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('../escape.txt')
        CdhName = $null; Extra = $null; Flags = 0; Method = 0
        StoredPayload = $hello; Crc = $helloCrc; UncompressedSize = 6; ExternalAttrs = 0
    }
)
$unsupportedUtf8 = New-ZipArchive -Entries @(
    [pscustomobject]@{
        LfhName = $utf8Cafe
        CdhName = $null; Extra = $null; Flags = 0x0800; Method = 0
        StoredPayload = $hello; Crc = $helloCrc; UncompressedSize = 6; ExternalAttrs = 0
    }
)
$unsupportedZip64Extra = New-ZipArchive -Entries @(
    [pscustomobject]@{
        LfhName = [Text.Encoding]::ASCII.GetBytes('a.txt')
        CdhName = $null; Extra = $zip64Extra; Flags = 0; Method = 0
        StoredPayload = $hello; Crc = $helloCrc; UncompressedSize = 6; ExternalAttrs = 0
    }
)

Write-Seed -Name 'raw-short' -Bytes ([byte[]]@(0x50, 0x4b))
Write-Seed -Name 'valid-empty' -Bytes $validEmpty
Write-Seed -Name 'valid-stored-file' -Bytes $validStored
Write-Seed -Name 'valid-deflate-file' -Bytes $validDeflate
Write-Seed -Name 'valid-dir-and-nested-file' -Bytes $validNested
Write-Seed -Name 'valid-data-descriptor' -Bytes $validDesc
Write-Seed -Name 'invalid-trailing-byte' -Bytes $invalidTrailing
Write-Seed -Name 'invalid-truncated-cd' -Bytes $invalidTruncatedCd
Write-Seed -Name 'invalid-lfh-cd-name-mismatch' -Bytes $invalidNameMismatch
Write-Seed -Name 'invalid-duplicate-path' -Bytes $invalidDuplicate
Write-Seed -Name 'invalid-traversal-path' -Bytes $invalidTraversal
Write-Seed -Name 'unsupported-non-ascii-utf8' -Bytes $unsupportedUtf8
Write-Seed -Name 'unsupported-zip64-extra' -Bytes $unsupportedZip64Extra
