[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [string]$Workspace
)

$ErrorActionPreference = 'Stop'
$workspacePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Workspace)
if (Test-Path -LiteralPath $workspacePath) {
  throw "Choose a new workspace. Path already exists at $workspacePath"
}
New-Item -ItemType Directory -Path $workspacePath | Out-Null

function Get-PinnedArchive {
  param([string]$Url, [string]$Name, [string]$Sha256)
  $zip = Join-Path $workspacePath "$Name.zip"
  Invoke-WebRequest -Uri $Url -OutFile $zip
  if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $Sha256) {
    throw "SHA-256 verification failed for $Name"
  }
  $extracted = Join-Path $workspacePath $Name
  Expand-Archive -LiteralPath $zip -DestinationPath $extracted
  return $extracted
}

$protoc = Get-PinnedArchive `
  -Url 'https://github.com/protocolbuffers/protobuf/releases/download/v32.1/protoc-32.1-win64.zip' `
  -Name 'protoc' `
  -Sha256 '69569cbc178cd5785ecb7d93569913110677eafeb4b8f82970c361fad4c7cd66'
$wintun = Get-PinnedArchive `
  -Url 'https://www.wintun.net/builds/wintun-0.14.1.zip' `
  -Name 'wintun-sdk' `
  -Sha256 '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
$wintunDll = Join-Path $wintun 'wintun/bin/amd64/wintun.dll'
if ((Get-AuthenticodeSignature -LiteralPath $wintunDll).Status -ne 'Valid') {
  throw 'The official x64 Wintun DLL did not pass Authenticode verification'
}

$source = Join-Path $workspacePath 'source'
$sourceTree = & (Join-Path $PSScriptRoot 'prepare-source.ps1') -Destination $source -Target windows-x64
$targetDir = Join-Path $source 'target'
$buildPaths = [ordered]@{
  '/build/user-profile' = $env:USERPROFILE
  '/build/home' = $env:HOME
  '/build/cargo' = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
  '/build/rustup' = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
  '/build/producer' = Split-Path -Parent $PSScriptRoot
  '/build/workspace' = $workspacePath
  '/build/source' = $source
}
# Put specific directories last and handle both Windows path separators.
$pathRemaps = foreach ($mapping in $buildPaths.GetEnumerator()) {
  if ($mapping.Value) {
    $from = $mapping.Value.TrimEnd('\', '/')
    $spellings = ($from.Replace('/', '\'), $from.Replace('\', '/') | Select-Object -Unique)
    foreach ($spelling in $spellings) {
      "$spelling=$($mapping.Key)"
    }
  }
}
# Encoded flags replace the pinned source's .cargo/config.toml target flags.
$rustFlags = @('-C', 'target-feature=+crt-static') + @($pathRemaps | ForEach-Object { "--remap-path-prefix=$_" })
# MSVC also records wide source strings in assertion diagnostics. cc parses
# these quoted arguments with shlex, preserving spaces and backslashes.
$nativeFlags = @('/experimental:deterministic') + @($pathRemaps | ForEach-Object { "'/pathmap:$($_.Replace("'", "'\''"))'" })
$buildEnvironment = @{
  CARGO_TARGET_DIR = $targetDir
  CARGO_ENCODED_RUSTFLAGS = $rustFlags -join [char]31
  CARGO_NET_GIT_FETCH_WITH_CLI = 'true'
  PROTOC = Join-Path $protoc 'bin/protoc.exe'
  CC_SHELL_ESCAPED_FLAGS = '1'
  CFLAGS_x86_64_pc_windows_msvc = $nativeFlags -join ' '
  CXXFLAGS_x86_64_pc_windows_msvc = $nativeFlags -join ' '
}
$previousEnvironment = @{}
$features = 'wireguard,websocket,smoltcp,tun,socks5,kcp,quic,magic-dns,zstd,upnp,icmp-proxy,management,rpc-disabled-by-default,endpoint-discovery,extended-services,tcp-hole-punch'
Push-Location -LiteralPath $source
try {
  foreach ($key in $buildEnvironment.Keys) {
    $previousEnvironment[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
    [Environment]::SetEnvironmentVariable($key, $buildEnvironment[$key], 'Process')
  }
  & cargo +1.95.0 build --locked --release -p easytier --bin easytier-core `
    --target x86_64-pc-windows-msvc --no-default-features --features $features
  if ($LASTEXITCODE -ne 0) {
    throw "Building the strict core failed with exit code $LASTEXITCODE"
  }
} finally {
  Pop-Location
  foreach ($key in $previousEnvironment.Keys) {
    [Environment]::SetEnvironmentVariable($key, $previousEnvironment[$key], 'Process')
  }
}

$core = Join-Path $targetDir 'x86_64-pc-windows-msvc/release/easytier-core.exe'
$coreBytes = [IO.File]::ReadAllBytes($core)
$separatorPattern = '[\\/]+'
$scanPaths = $buildPaths + @{
  '/build/msvc' = $env:VSINSTALLDIR
  '/build/sdk' = $env:WindowsSdkDir
  '/build/temp' = $env:TEMP
}
# Check UTF-16LE at both offsets for native wide strings.
$coreTexts = @(
  [Text.Encoding]::UTF8.GetString($coreBytes)
  [Text.Encoding]::Unicode.GetString($coreBytes)
  [Text.Encoding]::Unicode.GetString($coreBytes, 1, $coreBytes.Length - 1)
) | ForEach-Object { $_ -replace $separatorPattern, '/' }
foreach ($mapping in $scanPaths.GetEnumerator()) {
  if ($mapping.Value) {
    $prefix = ($mapping.Value -replace $separatorPattern, '/').TrimEnd('/') + '/'
    foreach ($text in $coreTexts) {
      if ($text.IndexOf($prefix, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
        throw "The strict Windows EasyTier core exposes a build path under $($mapping.Key)"
      }
    }
  }
}
$imports = & dumpbin /nologo /dependents $core
if ($LASTEXITCODE -ne 0 -or !$imports) {
  throw 'Could not check the strict core Windows imports'
}
if ($imports -match '(?i)\b(packet|wpcap|windivert)\.dll\b') {
  throw 'The strict core imports a packet-capture or WinDivert DLL'
}
if ($imports -match '(?i)\b(?:api-ms-win-crt-[\w-]+|ucrtbase|vcruntime[\w-]*|msvc[pr]\d[\w-]*|concrt\d[\w-]*)\.dll\b') {
  throw 'The strict core imports a Visual C++ runtime DLL'
}

$bundle = Join-Path $workspacePath 'windows-x64'
New-Item -ItemType Directory -Path $bundle | Out-Null
Copy-Item -LiteralPath $core, $wintunDll -Destination $bundle
Copy-Item -LiteralPath (Join-Path $wintun 'wintun/LICENSE.txt') -Destination (Join-Path $bundle 'Wintun-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $source 'LICENSE') -Destination (Join-Path $bundle 'EasyTier-LICENSE.txt')
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'GPL-3.0.txt') -Destination $bundle
$bundleFiles = (Get-ChildItem -LiteralPath $bundle -File).FullName
$bundleZip = Join-Path $workspacePath 'strict-easytier-windows-x64.zip'
Compress-Archive -LiteralPath $bundleFiles -DestinationPath $bundleZip
$sourceZip = Join-Path $workspacePath 'strict-easytier-windows-source.zip'
$archiveArgs = @(
  'archive', '--format=zip', '--prefix=easytier-strict/', "--output=$sourceZip",
  "--add-file=$PSCommandPath",
  "--add-file=$(Join-Path $PSScriptRoot 'prepare-source.ps1')",
  "--add-file=$(Join-Path $source '.git/source-origin.json')",
  "--add-file=$(Join-Path $PSScriptRoot 'windows-x64.patch')",
  "--add-file=$(Join-Path $PSScriptRoot 'GPL-3.0.txt')",
  $sourceTree, '--', '.', ':(exclude)easytier/third_party'
)
& git -C $source @archiveArgs
if ($LASTEXITCODE -ne 0) {
  throw 'Could not archive the corresponding Windows source'
}
Get-FileHash -LiteralPath $core, $wintunDll, $bundleZip, $sourceZip -Algorithm SHA256
