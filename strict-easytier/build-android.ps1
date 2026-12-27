[CmdletBinding()]
param(
  [Parameter(Mandatory)]
  [string]$Workspace,

  [Parameter(Mandatory)]
  [string]$NdkRoot,

  [string]$LlvmBin = (Join-Path $env:ProgramFiles 'LLVM/bin')
)

$ErrorActionPreference = 'Stop'
$workspacePath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Workspace)
if (Test-Path -LiteralPath $workspacePath) {
  throw "Choose a new workspace. Path already exists at $workspacePath"
}

$ndk = (Resolve-Path -LiteralPath $NdkRoot).Path
$ndkVersion = Get-Content -LiteralPath (Join-Path $ndk 'source.properties') -Raw
if ($ndkVersion -notmatch '(?m)^Pkg\.Revision\s*=\s*28\.2\.13676358\s*$') {
  throw 'The strict Android producer requires Android NDK 28.2.13676358'
}

$hostClang = Join-Path $LlvmBin 'clang.exe'
$clangVersion = @(& $hostClang --version)
if ($LASTEXITCODE -ne 0 -or $clangVersion[0] -notmatch '^clang version 21\.1\.8\b' -or
    !(Test-Path -LiteralPath (Join-Path $LlvmBin 'libclang.dll') -PathType Leaf)) {
  throw 'The strict Android producer requires LLVM 21.1.8 clang and libclang'
}

$cargo = Join-Path $env:USERPROFILE '.cargo/bin/cargo.exe'
$ndkToolchain = Join-Path $ndk 'toolchains/llvm/prebuilt/windows-x86_64'
$ndkBin = Join-Path $ndkToolchain 'bin'
$sysroot = (Join-Path $ndkToolchain 'sysroot').Replace('\', '/')
$readElf = Join-Path $ndkBin 'llvm-readelf.exe'
$soname = 'libeasytier_ffi.so'

New-Item -ItemType Directory -Path $workspacePath | Out-Null
$protocZip = Join-Path $workspacePath 'protoc-32.1-win64.zip'
Invoke-WebRequest -Uri 'https://github.com/protocolbuffers/protobuf/releases/download/v32.1/protoc-32.1-win64.zip' -OutFile $protocZip
if ((Get-FileHash -LiteralPath $protocZip -Algorithm SHA256).Hash -ne '69569cbc178cd5785ecb7d93569913110677eafeb4b8f82970c361fad4c7cd66') {
  throw 'SHA-256 verification failed for protoc 32.1'
}
$protocRoot = Join-Path $workspacePath 'protoc'
Expand-Archive -LiteralPath $protocZip -DestinationPath $protocRoot

$source = Join-Path $workspacePath 'source'
$sourceTree = & (Join-Path $PSScriptRoot 'prepare-source.ps1') -Destination $source -Target android-arm64
$targetDir = Join-Path $workspacePath 'target'
$buildPaths = [ordered]@{
  '/build/user-profile' = $env:USERPROFILE
  '/build/home' = $env:HOME
  '/build/cargo' = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $env:USERPROFILE '.cargo' }
  '/build/rustup' = if ($env:RUSTUP_HOME) { $env:RUSTUP_HOME } else { Join-Path $env:USERPROFILE '.rustup' }
  '/build/producer' = Split-Path -Parent $PSScriptRoot
  '/build/workspace' = $workspacePath
  '/build/source' = $source
}
$rustFlags = @(
  '-C', 'link-arg=--target=aarch64-linux-android22',
  '-C', 'link-arg=-Wl,-z,max-page-size=16384'
)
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
$rustFlags += $pathRemaps | ForEach-Object { "--remap-path-prefix=$_" }
# cc parses these Android Clang flags with shlex. Quoting each argument keeps
# the backslashes and spaces in native source paths intact.
$nativeFlags = $pathRemaps | ForEach-Object { "'-ffile-prefix-map=$($_.Replace("'", "'\''"))'" }
$buildEnvironment = @{
  CARGO_TARGET_DIR = $targetDir
  CARGO_ENCODED_RUSTFLAGS = $rustFlags -join [char]31
  CARGO_NET_GIT_FETCH_WITH_CLI = 'true'
  PROTOC = Join-Path $protocRoot 'bin/protoc.exe'
  PROTOC_INCLUDE = Join-Path $protocRoot 'include'
  LIBCLANG_PATH = (Resolve-Path -LiteralPath $LlvmBin).Path
  CLANG_PATH = Join-Path $ndkBin 'clang.exe'
  CC_aarch64_linux_android = Join-Path $ndkBin 'aarch64-linux-android22-clang.cmd'
  CC_SHELL_ESCAPED_FLAGS = '1'
  CFLAGS_aarch64_linux_android = $nativeFlags -join ' '
  AR_aarch64_linux_android = Join-Path $ndkBin 'llvm-ar.exe'
  BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android = "--sysroot=$sysroot -I$sysroot/usr/include/aarch64-linux-android"
  CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = Join-Path $ndkBin 'clang.exe'
}
$previousEnvironment = @{}
Push-Location -LiteralPath $source
try {
  foreach ($key in $buildEnvironment.Keys) {
    $previousEnvironment[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
    [Environment]::SetEnvironmentVariable($key, $buildEnvironment[$key], 'Process')
  }
  $cargoArgs = @(
    '+1.95.0', 'rustc', '--locked', '--release', '--jobs', '1',
    '-p', 'easytier-ffi', '--no-default-features', '--features', 'android-shared-jni',
    '--lib', '--target', 'aarch64-linux-android',
    '--', '-C', "link-arg=-Wl,-soname,$soname"
  )
  & $cargo @cargoArgs
  if ($LASTEXITCODE -ne 0) {
    throw "Building the shared Android EasyTier library failed with exit code $LASTEXITCODE"
  }
} finally {
  Pop-Location
  foreach ($key in $previousEnvironment.Keys) {
    [Environment]::SetEnvironmentVariable($key, $previousEnvironment[$key], 'Process')
  }
}

$binary = Join-Path $targetDir "aarch64-linux-android/release/$soname"
$separatorPattern = '[\\/]+'
$binaryText = [IO.File]::ReadAllText($binary) -replace $separatorPattern, '/'
$scanPaths = $buildPaths + @{
  '/build/ndk' = $ndk
  '/build/llvm' = $buildEnvironment.LIBCLANG_PATH
  '/build/temp' = $env:TEMP
}
foreach ($mapping in $scanPaths.GetEnumerator()) {
  if ($mapping.Value) {
    $prefix = ($mapping.Value -replace $separatorPattern, '/').TrimEnd('/') + '/'
    if ($binaryText.IndexOf($prefix, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
      throw "The shared Android EasyTier library exposes a build path under $($mapping.Key)"
    }
  }
}
$elfHeader = (& $readElf -h $binary) -join [Environment]::NewLine
if ($LASTEXITCODE -ne 0 -or $elfHeader -notmatch 'Class:\s+ELF64\b' -or
    $elfHeader -notmatch 'Machine:\s+AArch64\b' -or $elfHeader -notmatch 'Type:\s+DYN\b') {
  throw 'The shared Android EasyTier build did not create an ARM64 ELF64 library'
}
$dynamic = (& $readElf -d $binary) -join [Environment]::NewLine
if ($LASTEXITCODE -ne 0 -or $dynamic -notmatch "\bSONAME\b.*\[$([regex]::Escape($soname))\]" -or
    $dynamic -match '\bNEEDED\b.*\[libeasytier[^]]*\.so\]') {
  throw 'The shared library has an incorrect SONAME or links another EasyTier library'
}

$symbols = & $readElf --dyn-syms --wide $binary
if ($LASTEXITCODE -ne 0) {
  throw 'Could not read the shared Android EasyTier dynamic symbol table'
}
$manualExports = @(
  'parse_config', 'run_network_instance', 'retain_network_instance', 'set_tun_fd',
  'collect_network_infos', 'get_error_msg', 'free_string'
)
$strictExports = @(
  'localPolicyVersion', 'runNetworkInstance', 'deleteNetworkInstance', 'collectNetworkInfos', 'listInstances'
) | ForEach-Object { "Java_com_easytier_jni_StrictEasyTierJNI_$_" }
$expectedExports = @($manualExports) + @($strictExports)
$apiExports = @($symbols | ForEach-Object {
  if ($_ -match '\bGLOBAL\s+DEFAULT\s+(?!UND\b)\S+\s+([A-Za-z][A-Za-z0-9_]+)$') {
    $Matches[1]
  }
})
if ($apiExports.Count -ne $expectedExports.Count -or (Compare-Object $expectedExports $apiExports)) {
  throw 'The EasyTier library exports differ from the manual C ABI and strict JNI contract'
}

$programHeaders = & $readElf -lW $binary
if ($LASTEXITCODE -ne 0) {
  throw 'Could not read the shared Android EasyTier program headers'
}
$loadSegments = @($programHeaders | Where-Object { $_ -match '^\s*LOAD\s' })
if (!$loadSegments) {
  throw 'The shared library has no load segments'
}
foreach ($segment in $loadSegments) {
  if ($segment -notmatch '^\s*LOAD\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+).*?\s+(0x[0-9a-f]+)\s*$') {
    throw "Unexpected load segment format: $segment"
  }
  $offset = [Convert]::ToUInt64($Matches[1].Substring(2), 16)
  $virtualAddress = [Convert]::ToUInt64($Matches[2].Substring(2), 16)
  $alignment = [Convert]::ToUInt64($Matches[3].Substring(2), 16)
  if ($alignment -lt 16384 -or ($offset % 16384) -ne ($virtualAddress % 16384)) {
    throw 'A shared library load segment is incompatible with 16 KiB pages'
  }
}

$stagedLibrary = Join-Path $workspacePath $soname
Copy-Item -LiteralPath $binary -Destination $stagedLibrary
$sourceZip = Join-Path $workspacePath 'strict-easytier-android-source.zip'
$sourceTimestamp = & git -C $source show -s --format=%cI HEAD
if ($LASTEXITCODE -ne 0 -or !$sourceTimestamp) {
  throw 'Could not read the pinned upstream source timestamp'
}
$archiveArgs = @(
  'archive', '--format=zip', '--prefix=easytier-strict/', "--mtime=$sourceTimestamp", "--output=$sourceZip",
  "--add-file=$PSCommandPath",
  "--add-file=$(Join-Path $PSScriptRoot 'prepare-source.ps1')",
  "--add-file=$(Join-Path $source '.git/source-origin.json')",
  "--add-file=$(Join-Path $PSScriptRoot 'android-arm64.patch')",
  "--add-file=$(Join-Path $PSScriptRoot 'GPL-3.0.txt')",
  $sourceTree, '--', '.', ':(exclude)easytier/third_party'
)
& git -C $source @archiveArgs
if ($LASTEXITCODE -ne 0) {
  throw 'Could not archive the corresponding Android source'
}
$archive = [IO.Compression.ZipFile]::OpenRead($sourceZip)
try {
  if ($archive.Entries.FullName -match '(?i)/easytier/third_party/|(^|/)(Packet\.dll|Packet\.lib|WinDivert[^/]*\.sys)$') {
    throw 'The source archive contains unnecessary Windows packet-capture libraries'
  }
  if ('easytier-strict/LICENSE' -notin $archive.Entries.FullName -or
      'easytier-strict/GPL-3.0.txt' -notin $archive.Entries.FullName) {
    throw 'The source archive is missing the LGPLv3 or GPLv3 license text'
  }
} finally {
  $archive.Dispose()
}

$checksums = foreach ($file in $stagedLibrary, $sourceZip) {
  $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
  "$hash  $(Split-Path -Leaf $file)"
}
$checksums | Set-Content -LiteralPath (Join-Path $workspacePath 'SHA256SUMS') -Encoding ascii
$checksums
