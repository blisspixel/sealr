[CmdletBinding()]
param(
    [string]$RepositoryRoot = (Split-Path -Parent $PSScriptRoot),

    # After workflows resolve and select the pin, require the active env and rustc
    # to match rust-toolchain.toml. Structural checks always run.
    [switch]$RequireActiveToolchain
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-True {
    param(
        [bool]$Condition,
        [string]$Message
    )

    if (-not $Condition) {
        throw $Message
    }
}

function Get-PropertyNames {
    param([object]$Object)

    if ($null -eq $Object) {
        return @()
    }

    return @($Object.PSObject.Properties | ForEach-Object { [string]$_.Name })
}

$toolchainPath = Join-Path $RepositoryRoot 'rust-toolchain.toml'
Assert-True -Condition (Test-Path -LiteralPath $toolchainPath -PathType Leaf) -Message 'rust-toolchain.toml is missing'
$toolchain = Get-Content -LiteralPath $toolchainPath -Raw
$channelMatch = [regex]::Match($toolchain, '(?m)^channel = "(?<value>[^"]+)"\r?$')
Assert-True -Condition $channelMatch.Success -Message 'rust-toolchain.toml is missing a channel value'
$channel = $channelMatch.Groups['value'].Value
Assert-True -Condition (-not [string]::IsNullOrWhiteSpace($channel)) -Message 'rust-toolchain.toml channel is empty'

$resolveScriptRel = 'scripts/ci_resolve_rust_version.sh'
$resolveScriptPath = Join-Path $RepositoryRoot $resolveScriptRel
Assert-True -Condition (Test-Path -LiteralPath $resolveScriptPath -PathType Leaf) -Message "$resolveScriptRel is missing"
$resolveScript = Get-Content -LiteralPath $resolveScriptPath -Raw
Assert-True -Condition $resolveScript.Contains('RUST_VERSION=') -Message "$resolveScriptRel must export RUST_VERSION"
Assert-True -Condition $resolveScript.Contains('rust-toolchain.toml') -Message "$resolveScriptRel must read rust-toolchain.toml"

$workflowNames = @(
    'ci.yml',
    'release.yml',
    'assurance.yml',
    'resource-evidence.yml',
    'power-loss-replay.yml'
)

$hardcodedPattern = '(?m)^[ \t]*RUST_VERSION:[ \t]*[0-9]'
$resolveInvocation = "bash $resolveScriptRel"

foreach ($workflowName in $workflowNames) {
    $workflowPath = Join-Path $RepositoryRoot (Join-Path '.github/workflows' $workflowName)
    Assert-True -Condition (Test-Path -LiteralPath $workflowPath -PathType Leaf) -Message "missing workflow: $workflowName"
    $workflow = Get-Content -LiteralPath $workflowPath -Raw
    Assert-True -Condition (-not [regex]::IsMatch($workflow, $hardcodedPattern)) `
        -Message "$workflowName hard-codes RUST_VERSION; resolve it from rust-toolchain.toml via $resolveScriptRel"
    Assert-True -Condition $workflow.Contains($resolveInvocation) `
        -Message "$workflowName must call $resolveInvocation after checkout"
    Assert-True -Condition $workflow.Contains('Resolve pinned Rust from rust-toolchain.toml') `
        -Message "$workflowName is missing the resolve step name"
}

$manifestPath = Join-Path $RepositoryRoot 'tests/assurance/manifest.json'
Assert-True -Condition (Test-Path -LiteralPath $manifestPath -PathType Leaf) -Message 'assurance manifest is missing'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$toolNames = Get-PropertyNames -Object $manifest.tools
Assert-True -Condition (-not ($toolNames -contains 'rust')) `
    -Message 'assurance manifest tools.rust must not duplicate rust-toolchain.toml; derive the channel from that file'
Assert-True -Condition ([string]$manifest.kani_compatibility_assumption).Contains('rust-toolchain.toml') `
    -Message 'kani_compatibility_assumption must bind required CI to rust-toolchain.toml rather than a second version pin'
Assert-True -Condition (-not [regex]::IsMatch([string]$manifest.kani_compatibility_assumption, 'Rust 1\.\d+\.\d+')) `
    -Message 'kani_compatibility_assumption must not hard-code a Rust x.y.z pin'
$semverReport = @($manifest.discovery_reports) |
    Where-Object { [string]$_.id -eq 'semver.public-api-source-baseline-20260913.v1' } |
    Select-Object -First 1
Assert-True -Condition ($null -ne $semverReport) -Message 'semver discovery report is missing from the assurance manifest'
Assert-True -Condition ([string]$semverReport.bounded_by).Contains('rust-toolchain.toml') `
    -Message 'semver discovery bound must reference rust-toolchain.toml rather than a second version pin'
Assert-True -Condition (-not [regex]::IsMatch([string]$semverReport.bounded_by, 'Rust 1\.\d+\.\d+')) `
    -Message 'semver discovery bound must not hard-code a Rust x.y.z pin'

if ($RequireActiveToolchain) {
    $resolvedEnv = [string]$env:RUST_VERSION
    Assert-True -Condition (-not [string]::IsNullOrWhiteSpace($resolvedEnv)) `
        -Message 'RequireActiveToolchain needs RUST_VERSION from scripts/ci_resolve_rust_version.sh'
    Assert-True -Condition ($resolvedEnv -eq $channel) `
        -Message "RUST_VERSION env ($resolvedEnv) drifted from rust-toolchain.toml ($channel)"
    $rustc = Get-Command rustc -ErrorAction SilentlyContinue
    Assert-True -Condition ($null -ne $rustc) -Message 'RequireActiveToolchain needs rustc on PATH'
    $rustcVersion = (& rustc --version).Trim()
    Assert-True -Condition ($rustcVersion -match ('^rustc ' + [regex]::Escape($channel) + '(?:\s|$)')) `
        -Message "active rustc ($rustcVersion) drifted from rust-toolchain.toml ($channel)"
}

Write-Output "Rust toolchain pin is consistent with channel $channel"
