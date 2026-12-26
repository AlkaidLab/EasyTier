[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [string]$Destination,

  [Parameter(Mandatory)]
  [ValidateSet('windows-x64', 'android-arm64', 'macos-arm64', 'macos-x86_64')]
  [string]$Target
)

$ErrorActionPreference = 'Stop'
$upstream = 'https://github.com/EasyTier/EasyTier.git'
$base = '0e5b90b1033237cb314c68d2a1424338e909af06'
$source = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Destination)
if (Test-Path -LiteralPath $source) {
  throw "Choose a new source directory. Path already exists at $source"
}

function Invoke-Git {
  param([string[]]$GitArguments)
  & git -C $source @GitArguments
  if ($LASTEXITCODE -ne 0) {
    throw "git failed with exit code $LASTEXITCODE"
  }
}

# An unpacked source archive can use the same producer at its exact fork commit.
$archiveOrigin = Join-Path $PSScriptRoot 'source-origin.json'
if (Test-Path -LiteralPath $archiveOrigin) {
  $origin = Get-Content -Raw -LiteralPath $archiveOrigin | ConvertFrom-Json
  $repository = $origin.repository
  $revision = $origin.revision
  $fork = "https://github.com/$repository.git"
} else {
  $fork = Split-Path -Parent $PSScriptRoot
  $revision = & git -C $fork rev-parse --verify HEAD
  if ($LASTEXITCODE -ne 0) { throw 'Could not read the producer commit' }
  $repository = $env:GITHUB_REPOSITORY
  if (!$repository) {
    $repository = 'AlkaidLab/EasyTier'
    $remote = & git -C $fork config --get remote.origin.url
    if ($remote -match '^(?:https://github\.com/|git@github\.com:)([\w.-]+/[\w.-]+?)(?:\.git)?/?$') {
      $repository = $Matches[1]
    }
  }
}
if ($repository -notmatch '^[a-z0-9][a-z0-9-]*/[a-z0-9][a-z0-9._-]*\z' -or
    $revision -notmatch '^[0-9a-f]{40}\z') {
  throw 'Expected a GitHub owner/repository and an exact producer commit'
}

New-Item -ItemType Directory -Path $source | Out-Null
Invoke-Git -GitArguments @('init', '--quiet')
Invoke-Git -GitArguments @('config', 'core.autocrlf', 'false')
Invoke-Git -GitArguments @('fetch', '--quiet', '--no-tags', '--depth=1', $upstream, $base)
Invoke-Git -GitArguments @('checkout', '--quiet', '--detach', 'FETCH_HEAD')
if ((Invoke-Git -GitArguments @('rev-parse', 'HEAD')) -ne $base) { throw 'Unexpected upstream base' }

# Use the committed fork source even in shallow Actions checkouts. Keep the upstream
# HEAD for version metadata and restore its .github tree so fork CI stays out of the source.
Invoke-Git -GitArguments @('fetch', '--quiet', '--no-tags', '--depth=1', $fork, $revision)
if ((Invoke-Git -GitArguments @('rev-parse', 'FETCH_HEAD')) -ne $revision) { throw 'Unexpected producer commit' }
Invoke-Git -GitArguments @('read-tree', '--reset', '-u', $revision)
# Both macOS architectures share one patch.
$patch = if ($Target -like 'macos-*') { 'macos.patch' } else { "$Target.patch" }
Invoke-Git -GitArguments @('apply', '--index', (Join-Path $source "strict-easytier/$patch"))
Invoke-Git -GitArguments @('rm', '--quiet', '-rf', '--ignore-unmatch', '--', '.github', 'strict-easytier')
Invoke-Git -GitArguments @('restore', '--source=HEAD', '--staged', '--worktree', '--', '.github')
Invoke-Git -GitArguments @('diff', '--cached', '--check')
[ordered]@{ repository = $repository; revision = $revision } | ConvertTo-Json -Compress |
  Set-Content -LiteralPath (Join-Path $source '.git/source-origin.json') -Encoding ascii
Invoke-Git -GitArguments @('write-tree')
