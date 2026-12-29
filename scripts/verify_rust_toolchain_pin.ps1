[CmdletBinding()]
param(
    [string]$RepositoryRoot = (Split-Path -Parent $PSScriptRoot)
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

$toolchainPath = Join-Path $RepositoryRoot 'rust-toolchain.toml'
Assert-True -Condition (Test-Path -LiteralPath $toolchainPath -PathType Leaf) -Message 'rust-toolchain.toml is missing'
$toolchain = Get-Content -LiteralPath $toolchainPath -Raw
$channelMatch = [regex]::Match($toolchain, '(?m)^channel = "(?<value>[^"]+)"\r?$')
Assert-True -Condition $channelMatch.Success -Message 'rust-toolchain.toml is missing a channel value'
$channel = $channelMatch.Groups['value'].Value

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
Assert-True -Condition ($manifest.tools.rust -eq $channel) `
    -Message "assurance manifest tools.rust ($($manifest.tools.rust)) drifted from rust-toolchain.toml ($channel)"

Write-Output "Rust toolchain pin is consistent with channel $channel"
