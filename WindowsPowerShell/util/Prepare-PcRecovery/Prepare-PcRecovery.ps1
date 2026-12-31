#Requires -Version 5.1
<#
.SYNOPSIS
    Downloads and verifies the PC recovery USB file set.
.DESCRIPTION
    Builds the download tree for a Ventoy-based recovery USB under a single
    root folder. Ventoy itself goes to ventoy\, Rufus portable plus the Fido
    download script go to tools\, and the ISO catalog (netboot.xyz, rescue
    images, installer images) goes to content\. An official Windows 11 ISO is
    resolved through Fido and downloaded like any other entry, and a Tiny11
    build can run on top of it when elevation is available. Firefox ESR
    (en-US, x64) is resolved live for Tiny11/Windows 11 where Edge is removed;
    a pinned release is the fallback when the live lookup fails.

    content\04-etc\llamafile\ carries an offline local LLM: the stock
    llamafile engine plus a patched engine for the large model, a small
    default model bundle (Bonsai-8B), a small vision model (LFM3-VL-2B),
    a mid-size one (Gemma 4 E4B), a 27B
    ternary one (Ternary Bonsai 2.5 27B), a large one (Qwen4-35B-A3B), and
    the standalone GPU backends. content\04-etc\pi\ carries the pi coding
    agent for Windows x64 and Linux x64 plus generated helpers (pi-local.ps1,
    pi-local.cmd, pi-local.sh) that find or start an OpenAI-compatible server
    and run pi offline against it.
    content\04-etc\libarchive\ carries bsdtar, bsdcpio, bsdunzip, and bsdcat for
    Windows, built by the libarchive project's own CI.
    content\04-etc\curl\ carries static cURL for Windows (x64, ARM64) and
    Linux (x64, arm64) as .tar.xz archives; content\04-etc\busybox\ carries
    static BusyBox .tar.gz bundles for Linux x64 and arm64. Their built-in
    tar reads .tar.xz without a system xz.
    content\04-etc\edit\ carries Microsoft Edit for Windows x64 and Linux
    x86-64 from its official GitHub release; content\04-etc\tmux\ carries the
    official static Linux x86-64 tmux binary from tmux/tmux-builds.
    content\04-etc\btop\ carries the official static Linux x86-64 btop binary
    from aristocratos/btop. content\04-etc\eza\ carries eza for Windows x64
    (ZIP) and Linux x86-64 (static musl tar.gz); content\04-etc\ripgrep\
    carries ripgrep for Windows x64 (MSVC ZIP) and Linux x86-64 (static musl
    tar.gz), with each archive's .sha256 sidecar. content\04-etc\bat\ carries
    bat for Windows x64 (MSVC ZIP) and Linux x86-64 (static musl tar.gz).
    content\04-etc\aria2\ carries aria2 1.37.0: the official Windows x64 ZIP
    and the static Linux x86-64 musl build from thejjw/aria2-static
    (upstream publishes no Linux binary). content\04-etc\aria2-next\ carries
    AnInsomniacy/aria2-next for Windows and Linux (x64 and ARM64) with
    the release SHA-256 list. content\04-etc\jq\ carries jq 1.8.2
    official Windows and static Linux binaries with the release
    sha256sum.txt sidecar; content\04-etc\shellcheck\ carries ShellCheck
    0.12.0 official Windows ZIP and static Linux tar.gz; content\04-etc\lynx\
    carries the static Linux x86-64 musl lynx 2.9.3 build from
    thejjw/lynx-static (upstream is source-only); content\04-etc\cmatrix\
    carries a third-party StaticHub static cmatrix 2.0; content\04-etc\bwrap\
    carries the static Linux x86-64 musl bubblewrap 0.13.1 build from
    thejjw/bubblewrap-static (upstream is source-only). content\04-etc\zstd\
    carries zstd 1.6.0: the official Windows x64 ZIP and a static Linux
    x86-64 musl build from thejjw/zstd-static (upstream publishes no Linux
    binary).
    content\04-etc\sysinternals\ carries Microsoft's Sysinternals Suite ZIP
    for Windows diagnostics.
    content\04-etc\vcredist\ carries the latest Microsoft Visual C++ v14
    Redistributable (x64 and x86), verified against the SHA-256 that
    Microsoft's own permalink redirect publishes and its Authenticode signature.
    Every step is independent: a failed download or build records a failure
    with manual retry directions and the run continues with the next entry.
    The run ends with a summary table plus a consolidated manual-retry block.
    The exit code is 1 when any failure was recorded, else 0. Re-running is
    safe: files that already match their expected hash are skipped.

    Nothing is written under -WhatIf; the planned table is printed instead.
    Without -Elevate the run never elevates: privileged steps record
    skip-failures instead of prompting. -Elevate enables nothing itself;
    inline sudo must already be enabled before the run.
.PARAMETER Root
    Download root. Defaults to Tools\pc-recovery under the user profile.
    -Destination is an alias for the same folder, handy for dev/test runs.
.PARAMETER NetbootArch
    Which netboot.xyz image to fetch: x64, or multi for the combined
    x86_64 + ARM64 image.
.PARAMETER MintHwe
    Always downloads Mint 27 Xfce (kernel 7.0). Choose 6.17 or 7.0 to
    also download Mint 22.3 Xfce with that HWE kernel if you need the
    older Ubuntu 24.04 base. Default: None.
.PARAMETER CleanDownloads
    Delete tool ZIPs after extraction instead of keeping them for offline
    reuse.
.PARAMETER Prune
    After a successful refresh, remove obsolete managed downloads whose
    SHA-256 still matches tools\managed-files.json. Each run records its
    verified downloads, even if another step fails. The first run only
    establishes a baseline; failed or incomplete runs never prune.
    Use only on a trusted, private tree. -WhatIf previews catalog removals
    offline; live releases are decided only during a real run.
.PARAMETER SkipTiny11
    Skip the Tiny11 build even when an official ISO and elevation are ready.
.PARAMETER Elevate
    Allow privileged steps through sudo.exe inline mode. Without it the run
    never elevates. Already-elevated shells do not call sudo.exe.
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Prepare-PcRecovery.ps1
.EXAMPLE
    powershell -NoProfile -ExecutionPolicy Bypass -File .\Prepare-PcRecovery.ps1 -Destination C:\Temp\pc-recovery-test -Elevate -WhatIf
.NOTES
    Copyright (c) 2026 @thejjw. All rights reserved.
    Last Updated: December 25, 2026

    Catalog: per-row About / Released / SizeNote / Hash / Check entries in
    Get-RecoveryCatalog. Re-pin Pinned rows only, using the checklist in the
    Get-RecoveryCatalog header and each row's Check text; Rolling rows resolve
    live, Redirect rows take the SHA-256 from the permalink's final URL, Manual
    rows are handled by dedicated functions. Dates come from
    checksum headers, SourceForge file dates, or the project page -- never guess.
    Mint rows (regular and HWE) use mirrors.kernel.org with a Princeton
    AlternateUrl fallback (kernel.org stalls large ISOs).
    Sentinel may refuse Fido per IP: "Sentinel marked this request as
    rejected" is transient (retried 3x), then place the ISO by hand.
    GitHub lookups: anonymous API calls are limited to 60 per hour per IP
    (403 without a token). Set GH_TOKEN or GITHUB_TOKEN first (in PowerShell:
    $env:GH_TOKEN = gh auth token) to raise the limit; a token GitHub rejects
    is dropped and the call is retried anonymously.
    libarchive: upstream ships no binaries, so the Windows (msvc) artifact
    of the project's own CI is used. Resolution: latest release tag ->
    commit (annotated tags are dereferenced; releases are cut on patch/*
    branches, not master) -> that commit's CI run -> artifact. When the
    release artifact has expired (artifacts live 90 days) and nothing usable
    is installed, the latest fully green master CI run is used instead; an
    installed build is never replaced by a newer master snapshot. Artifacts
    need GH_TOKEN (an anonymous download answers 403) and are unsigned; the
    integrity check is the artifact digest GitHub publishes (a platform
    digest, not a publisher checksum). The .build marker records the commit
    and per-file hashes so re-runs skip without the artifact. The msvc build
    links libarchive statically but needs vcruntime140.dll (Visual C++
    2015-2022 x64 runtime); the mingw builds need MSYS2 DLLs the artifact
    does not carry, so they are not used.
    Elevation: sudo.exe inline mode raises a UAC consent dialog and waits;
    unattended -Elevate runs need elevate-without-prompting
    (ConsentPromptBehaviorAdmin 0) or they hang there with no output.
    Partials: keep on transport failure (curl 18/28/33/52/55/56), delete
    only on server reject (22/36), so -C - resumes.
    Tiny11: scripted build is maker (28 KB) + oscdimg (140 KB) + answer
    file (2 KB), staged per run; the 95 MB WinUI zip is hash context
    only and never runs. Child uses 'Continue', shadowed Read-Host,
    unloaded HKLM\z* hives.
    Python rows: 3.16+ stop shipping the traditional Windows installer
    (PEP 773 / Python install manager), so drop the installer row then; the
    embeddable zip stays.
    Go/Node rows: Windows ZIP plus Linux tar.gz. Node's tar.gz avoids an xz
    extractor.
    Edit rows: microsoft/edit v2.1.0 publishes no checksum file, so the hashes
    are GitHub release asset digests (platform digests, not publisher-signed
    checksums). The Windows ZIP carries edit.exe plus edit.pdb; the Linux GNU
    tarball is dynamically linked (glibc, optional ICU), not static.
    tmux rows: tmux/tmux releases remain source-only; tmux/tmux-builds is the
    tmux organization's binary channel. The Linux x86_64 build is static musl
    and its hash is the GitHub asset digest (no checksum file published).
    btop rows: aristocratos/btop v1.4.8 publishes static musl Linux archives
    and no checksum file, so the x86_64 hash is the GitHub asset digest. The
    static release has no GPU monitoring support and no native Windows build.
    eza rows: eza v0.23.5 publishes Windows x64 GNU ZIP and static musl Linux
    x86_64 tar.gz assets. The release notes include a sha256sum list and
    GitHub exposes asset digests, but there is no separate checksum asset.
    The Windows executable is unsigned; the Linux executable is static-pie.
    ripgrep rows: BurntSushi/ripgrep publishes official .sha256 sidecars for
    both archives; the script saves them next to the files. Pinned hashes
    match the sidecars and GitHub asset digests. Windows rg.exe is unsigned;
    the Linux binary is static-pie.
    bat rows: sharkdp/bat v0.27.0 publishes Windows MSVC ZIP and static musl
    Linux tar.gz assets and no checksum file; the x86_64 hashes are GitHub
    asset digests. The MSVC build statically links the CRT; the Linux binary
    is static-pie, and the Windows bat.exe is unsigned.
    aria2 rows: aria2/aria2 release-1.37.0 publishes Windows and Android
    binaries but no Linux binary. The Windows x64 ZIP is the official asset;
    because that 2023 release predates GitHub asset digests and publishes no
    checksum file, its pin is a first-download SHA-256 that matches the hash
    published on aria2.org/install/windows (from the winget manifest). The
    Linux x86-64 tarball is the static musl build from thejjw/aria2-static
    v1.37.0, built from the pinned upstream source tarball and published via
    GitHub Actions, with the release asset digest as its pin. The official
    Windows build uses native Windows TLS/system certificate validation
    (HTTPS works without a CA bundle); its bundled README.mingw notes that
    TLSv1.3 does not work, --daemon does not work, and a second Ctrl-C kills
    it immediately. The Linux build links OpenSSL 3.5.10, libssh2 1.11.1,
    c-ares 1.34.9, SQLite 3.54.1, expat 2.11.0, and zlib 1.4; the source
    tarball SHA-256 is 60a420ad7085eb616cb6e2bdf0a7206d68ff3d37fb5a956dc44242eb2f79b66b.
    A minimal patch makes a missing OpenSSL legacy provider non-fatal, so
    RC4-based BitTorrent MSE is unavailable; HTTPS, SFTP, Metalink, and
    normal downloads work. Neither archive is signed.
    jq rows: jqlang/jq jq-1.8.2 publishes official Windows x64 and static
    Linux x86-64 binaries plus sha256sum.txt (shared sidecar saved as
    sha256sum-jq-1.8.2.txt); both hashes match the sidecar and GitHub asset
    digests. Both executables are unsigned.
    shellcheck rows: koalaman/shellcheck v0.12.0 publishes an official
    Windows ZIP and a static Linux x86-64 .tar.gz (chosen over .tar.xz);
    no checksum file accompanies the release, so hashes are GitHub asset
    digests. Both are unsigned.
    lynx/cmatrix/bwrap rows: upstream publishes source only (lynx stable
    2.9.3, cmatrix v2.0 source tar, bubblewrap 0.13.1 source tar.xz).
    cmatrix remains the third-party ALPack static Linux x86-64 build from
    LinuxProativo/StaticHub with its .sha256 sidecar. lynx is the static musl
    build from thejjw/lynx-static v2.9.3 and bwrap is the static musl build
    from thejjw/bubblewrap-static v0.13.1, both built from pinned upstream
    source tarballs via GitHub Actions, with GitHub asset digest pins and no
    sidecars. lynx is not fully standalone via the raw binary: without
    -cfg=<file> or LYNX_CFG it exits 1 looking for /etc/lynx/lynx.cfg; the
    archive includes lynx.cfg, ca-certificates.crt, and a run-lynx wrapper
    that sets LYNX_CFG and SSL_CERT_FILE, while interactive use also needs
    TERM and terminfo. bwrap 0.13.1 needs unprivileged user namespaces;
    upstream removed setuid mode in v0.12.0 and this build uses no setuid or
    file capabilities; prefer distro packages for security-sensitive
    sandboxing.
    zstd rows: official Windows x64 ZIP from meta/zstd v1.6.0 plus a static
    musl Linux x86-64 build from thejjw/zstd-static, because upstream
    publishes no Linux binary. The Windows ZIP carries zstd.exe plus libzstd
    DLL/static libraries, headers, examples, and supports .zst/.gz/.lz4 (no
    .xz); the Linux static build adds .xz. Hashes are GitHub asset digests
    (platform digests, not publisher-signed checksums); the upstream source
    tarball's own .sha256/.sig assets cover only the source. Both binaries
    are unsigned. zstd 1.6.0 is a security release (CVE-2026-124851).
    static cURL rows: one stunnel/static-curl release tag (a tag with an -N
    suffix is a rebuild that supersedes the plain tag) for Windows x64/ARM64 and
    Linux x64/arm64, all .tar.xz. Hashes are the GitHub asset digest, a
    platform digest and not a publisher-signed checksum; the release
    publishes no separate checksum file. Nothing is extracted on the prep
    host: the built-in tar.exe opens .tar.xz only where "tar --version"
    lists liblzma (Windows 11 22H2 and later); Windows 10 and Windows 11
    21H2 use 7za from content\04-etc\7zip\ (7zr unpacks the extra package,
    then 7za runs twice; both are 32-bit, so a 64-bit Windows PE without
    32-bit support cannot start them), Linux live images use tar with xz,
    and Linux systems without xz can use the matching BusyBox build.
    BusyBox rows: thejjw/busybox-static builds static musl binaries for
    Linux x86_64 and aarch64 from signature-verified upstream source.
    Keep both .tar.gz archives intact. Pins match the release SHA256SUMS
    (shared unsigned sidecar) and GitHub asset digests.
    VNC rows: TigerVNC viewer + Linux X11 server; UltraVNC Windows server/
    viewer.
    Firefox ESR: resolves FIREFOX_ESR live from product-details.mozilla.org
    and verifies the release SHA256SUMS (publisher checksum). The pinned
    153.9.0esr release is the fallback ONLY when the metadata or checksum
    lookup fails; refresh that pin when ESR 153 leaves support. The EXE is
    about 86 MB; -Prune can retire tracked installers after live verification.
    llamafile rows: four Hugging Face repos pinned to commits
    (mozilla-ai/llamafile_0.10 for the stock engine, backends, Bonsai-8B,
    and Gemma 4 E4B; jjwsl/lfm3-vl-2b-llamafile for LFM3-VL-2B (pin matches
    unsigned SHA256SUMS and lfs.oid); jjwsl/qwen4-35b-a3b-llamafile for the large Qwen4
    bundle and its patched engine; jjwsl/ternary-bonsai-2.5-27b-llamafile
    for the Ternary Bonsai 2.5 27B bundle). The Mozilla and Qwen4 repos
    publish no checksum file, so their Hash is the platform LFS digest
    (lfs.oid), not a publisher-signed checksum. The Ternary Bonsai 2.5 repo's
    model-card README publishes the bundle SHA-256, and the pin matches that
    value and its LFS lfs.oid. Files may change in place; never point a
    row at main. Windows executes a llamafile directly only under 4 GB:
    Bonsai-8B and LFM3-VL-2B qualify; Gemma, Ternary Bonsai 2.5 and Qwen4
    need an engine -m with the GGUF member named as bundle@gguf-name (each
    bundle holds more than one GGUF file). Stock llamafile 0.10.7 runs
    Ternary Bonsai 2.5 27B unmodified; it cannot run Qwen4 (unknown
    pre-tokenizer type qwen4), so the large bundle uses the patched
    llamafile-qwen4.exe on Windows. The Ternary Bonsai repo also ships
    llamafile-0.10.7.exe, byte-identical to the existing stock engine, so no
    duplicate engine row is cataloged.
    GPU libraries are found by exact name next to the executable first, so
    their file names never change.
    pi rows: earendil-works/pi publishes standalone Windows x64 ZIP and Linux
    x64 tar.gz builds with a SHA256SUMS release asset (unsigned; saved as the
    sidecar); the pins match it and the GitHub asset digests. Asset names
    carry no version, so local file names add it. The helpers and
    models.example.json are generated text (Get-PiLocal*Text) rewritten every
    run; after changing them run tests\Prepare-PcRecovery.PiSmoke.ps1 against
    a prepared tree (stand-in server; -WithLlamafile adds a slow real-model
    check).
    Suite: Invoke-Pester .\tests\Prepare-PcRecovery.Tests.ps1 (offline).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Alias('Destination')]
    [string]$Root = (Join-Path $env:USERPROFILE 'Tools\pc-recovery'),
    [ValidateSet('x64', 'multi')]
    [string]$NetbootArch = 'x64',
    [ValidateSet('None', '6.17', '7.0')]
    [string]$MintHwe = 'None',
    [switch]$CleanDownloads,
    [switch]$Prune,
    [switch]$SkipTiny11,
    [switch]$Elevate
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.SecurityProtocolType]::Tls13

$script:CurlExe = Join-Path $env:SystemRoot 'System32\curl.exe'
$script:FidoUrl = 'https://raw.githubusercontent.com/pbatard/Fido/master/Fido.ps1'
$script:Tiny11MakerUrl = 'https://raw.githubusercontent.com/ntdevlabs/tiny11builder/winui-preview/tiny11maker.ps1'
$script:Tiny11AnswerUrl = 'https://raw.githubusercontent.com/ntdevlabs/tiny11builder/winui-preview/autounattend.xml'
$script:OscdimgUrl = 'https://msdl.microsoft.com/download/symbols/oscdimg.exe/3D44737265000/oscdimg.exe'
# Shared names: one edit point when Microsoft renames files or the tree layout
# changes. Folder names are bare (no slashes); file names are exact leaves.
$script:DirTools = 'tools'
$script:DirVentoy = 'ventoy'
$script:DirContent = 'content'
$script:DirInstallers = '03-Installers'
$script:DirTiny11 = 'tiny11'
$script:DirBuilder = 'tiny11builder'
$script:DirCopyparty = 'copyparty'
$script:DirPython = 'python'
$script:DirSevenZip = '7zip'
$script:DirSysinternals = 'sysinternals'
$script:FileSysinternals = 'SysinternalsSuite.zip'
$script:FileSysinternalsSha256 = 'a5efcaa6bed325554d53d859ffa07acf1a8a151adb19f32f8cb1920a1472a6b0'
$script:DirPutty = 'putty'
$script:DirWinScp = 'winscp'
$script:DirCyberduck = 'cyberduck'
$script:DirTabby = 'tabby'
$script:DirMotty = 'motty'
$script:PyVersion = '3.15.3'
$script:PyUrlBase = 'https://www.python.org/ftp/python/' + $script:PyVersion + '/'
$script:FilePythonInstaller = 'python-' + $script:PyVersion + '-amd64.exe'
$script:FilePythonEmbed = 'python-' + $script:PyVersion + '-embed-amd64.zip'
$script:SevenZipVersion = '26.07'
$script:SevenZipUrlBase = 'https://github.com/ip7z/7zip/releases/download/' + $script:SevenZipVersion + '/'
$script:FileSevenZipInstaller = '7z' + $script:SevenZipVersion.Replace('.', '') + '-x64.exe'
$script:FileSevenZipExtra = '7z' + $script:SevenZipVersion.Replace('.', '') + '-extra.7z'
$script:FileSevenZipBootstrap = '7zr-' + $script:SevenZipVersion.Replace('.', '') + '.exe'
$script:PuttyVersion = '0.85'
$script:PuttyUrlBase = 'https://the.earth.li/~sgtatham/putty/' + $script:PuttyVersion + '/w64/'
$script:FilePuttyZip = 'putty-' + $script:PuttyVersion + '.zip'
$script:FilePuttySums = 'putty-' + $script:PuttyVersion + '-sha256sums.txt'
$script:WinScpVersion = '6.7.2'
$script:WinScpUrlBase = 'https://sourceforge.net/projects/winscp/files/WinSCP/' + $script:WinScpVersion + '/'
$script:FileWinScpPortable = 'WinSCP-' + $script:WinScpVersion + '-Portable.zip'
$script:CyberduckVersion = '9.7.0.46636'
$script:CyberduckUrlBase = 'https://update.cyberduck.io/windows/'
$script:CyberduckGitHubUrlBase = 'https://github.com/iterate-ch/cyberduck/releases/download/release-9-7-0/'
$script:FileCyberduckInstaller = 'Cyberduck-Installer-' + $script:CyberduckVersion + '.exe'
$script:FileCyberduckDuck = 'duck_' + $script:CyberduckVersion + '_amd64.deb'
$script:FileCyberduckDuckRpm = 'duck-' + $script:CyberduckVersion + '-1.x86_64.rpm'
$script:CyberduckDownloadPage = 'https://cyberduck.io/download/'
$script:TabbyVersion = '1.0.238'
$script:TabbyUrlBase = 'https://github.com/Eugeny/tabby/releases/download/v' + $script:TabbyVersion + '/'
$script:FileTabbyZip = 'tabby-' + $script:TabbyVersion + '-portable-x64.zip'
$script:FileTabbyDeb = 'tabby-' + $script:TabbyVersion + '-linux-x64.deb'
$script:FileTabbyRpm = 'tabby-' + $script:TabbyVersion + '-linux-x64.rpm'
$script:MottyVersion = '0.5.21'
$script:MottyUrlBase = 'https://github.com/t8y2/motty/releases/download/v' + $script:MottyVersion + '/'
$script:FileMottyZip = 'motty-' + $script:MottyVersion + '-windows-amd64.zip'
$script:FileMottyDeb = 'motty_' + $script:MottyVersion + '_amd64.deb'
$script:FileMottyRpm = 'motty-' + $script:MottyVersion + '-1.x86_64.rpm'
# Go and Node.js LTS: portable x64 toolchains for Windows and Linux. Linux
# artifacts are .tar.gz (Node also publishes .tar.xz) so extraction needs only
# tar/gzip, not xz.
$script:DirGolang = 'golang'
$script:GoVersion = '1.27.5'
$script:GoReleased = '2026-12-08'
$script:GoUrlBase = 'https://go.dev/dl/'
$script:FileGoWindows = 'go' + $script:GoVersion + '.windows-amd64.zip'
$script:FileGoLinux = 'go' + $script:GoVersion + '.linux-amd64.tar.gz'
$script:GoWindowsSha256 = 'd32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847'
$script:GoLinuxSha256 = '174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91'
$script:DirNodeJs = 'nodejs'
$script:NodeVersion = '26.15.1'
$script:NodeLtsName = 'Lithium'
$script:NodeReleased = '2026-12-17'
$script:NodeUrlBase = 'https://nodejs.org/dist/v' + $script:NodeVersion + '/'
$script:FileNodeWindows = 'node-v' + $script:NodeVersion + '-win-x64.zip'
$script:FileNodeLinux = 'node-v' + $script:NodeVersion + '-linux-x64.tar.gz'
$script:FileNodeSums = 'SHASUMS256-node-v' + $script:NodeVersion + '.txt'
$script:NodeSumsUrl = $script:NodeUrlBase + 'SHASUMS256.txt'
$script:NodeWindowsSha256 = 'd2547f11d5f9b9d227c73ae32ce7c47ea9acfdf1fe77421268909c5e0c37de1e'
$script:NodeLinuxSha256 = '1866b4e5a0116e006cdffd40c32980429760613406df18fa5e8900efd0a662cd'
# static cURL: one stunnel/static-curl release tag for Windows (x64, ARM64)
# and Linux (x64, arm64), all .tar.xz archives. A tag with an -N suffix is a
# rebuild that supersedes the plain tag: re-pin to the newest tag. Linux uses
# the musl builds, upstream's recommendation for static binaries. Hashes
# are the GitHub asset digest (upstream publishes no checksum file).
# Nothing is extracted on the prep host; the sheets show how tar.exe, 7za,
# tar with xz, and BusyBox open the archives.
$script:DirCurl = 'curl'
$script:StaticCurlVersion = '8.24.0'
$script:StaticCurlTag = '8.24.0'
$script:StaticCurlReleased = '2026-12-09'
$script:StaticCurlUrlBase = 'https://github.com/stunnel/static-curl/releases/download/' + $script:StaticCurlTag + '/'
$script:StaticCurlReleasesUrl = 'https://github.com/stunnel/static-curl/releases/tag/' + $script:StaticCurlTag
# SHA-256 of the curl.se cacert.pem embedded in every 8.24.0 build (release notes).
$script:StaticCurlCaBundleSha256 = 'e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12'
$script:FileCurlWinX64 = 'curl-windows-x86_64-' + $script:StaticCurlTag + '.tar.xz'
$script:FileCurlWinArm64 = 'curl-windows-aarch64-' + $script:StaticCurlTag + '.tar.xz'
$script:FileCurlLinuxX64 = 'curl-linux-x86_64-musl-' + $script:StaticCurlTag + '.tar.xz'
$script:FileCurlLinuxArm64 = 'curl-linux-aarch64-musl-' + $script:StaticCurlTag + '.tar.xz'
$script:StaticCurlWinX64Sha256 = 'a152cd48890aedf4a4671186732a37b6720d8033f4304f5c8c38986223e5cba4'
$script:StaticCurlWinArm64Sha256 = '6b8726c7cc9d7d0c4c9fd501310fff41e3b8b0fd41359e0b32db88f24c644ae9'
$script:StaticCurlLinuxX64Sha256 = 'baedef270fcafd7aa5cbf45a53848ac50d8ad26478a205bc1eb5c0c79155b7a6'
$script:StaticCurlLinuxArm64Sha256 = '1ff775b469c890c308c60aa00ce4f1cd418540087ec505ddf3b918515b9c1fe0'
# BusyBox: pin the published archives, not the binaries inside them.
$script:DirBusybox = 'busybox'
$script:BusyboxVersion = '1.38.0'
$script:BusyboxReleased = '2026-12-01'
$script:BusyboxSourceUrl = 'https://github.com/thejjw/busybox-static/releases/tag/v' + $script:BusyboxVersion
$script:BusyboxUrlBase = 'https://github.com/thejjw/busybox-static/releases/download/v' + $script:BusyboxVersion + '/'
$script:BusyboxSumsUrl = $script:BusyboxUrlBase + 'SHA256SUMS'
$script:FileBusyboxSums = 'SHA256SUMS-busybox-' + $script:BusyboxVersion
$script:FileBusyboxLinuxX64 = 'busybox-' + $script:BusyboxVersion + '-x86_64-linux-musl.tar.gz'
$script:FileBusyboxLinuxArm64 = 'busybox-' + $script:BusyboxVersion + '-aarch64-linux-musl.tar.gz'
$script:BusyboxLinuxX64Sha256 = '9fa1ebd17c4080400d25c2aa53a7ae7ad88e12c97b35dd9ece7ba321654563f2'
$script:BusyboxLinuxArm64Sha256 = '9ecc36970a720c54e92b69e770c375cbdc51b5247a6147efe6759ce3bac4857d'
# Microsoft Edit: official terminal editor (MIT) for Windows and Linux. The
# Linux x86-64 GNU tarball is dynamically linked (glibc, optional ICU), not
# static; the Windows ZIP carries edit.exe plus edit.pdb debug symbols. The
# release publishes no checksum file, so hashes are GitHub asset digests.
$script:DirEdit = 'edit'
$script:EditVersion = '2.1.0'
$script:EditTag = 'v2.1.0'
$script:EditReleased = '2026-12-24'
$script:EditUrlBase = 'https://github.com/microsoft/edit/releases/download/' + $script:EditTag + '/'
$script:EditReleasesUrl = 'https://github.com/microsoft/edit/releases/tag/' + $script:EditTag
$script:FileEditWindows = 'edit-' + $script:EditVersion + '-x86_64-windows.zip'
$script:FileEditLinuxX64 = 'edit-' + $script:EditVersion + '-x86_64-linux-gnu.tar.gz'
$script:EditWindowsSha256 = '2e3b14025766ca920d4cc88525002bcb451b97746a41d652a5fa2868abc35b9a'
$script:EditLinuxX64Sha256 = '2dcc47c60c4abfea0bc341a589340814253e08a5a58b886e11a20f5e9264a9d9'
# tmux: tmux/tmux releases are source-only; tmux/tmux-builds is the tmux
# organization's static binary channel. The Linux build is static musl. The
# release publishes no checksum file, so the hash is a GitHub asset digest.
$script:DirTmux = 'tmux'
$script:TmuxVersion = '3.8a'
$script:TmuxTag = 'v3.8a'
$script:TmuxReleased = '2026-12-10'
$script:TmuxUrlBase = 'https://github.com/tmux/tmux-builds/releases/download/' + $script:TmuxTag + '/'
$script:TmuxReleasesUrl = 'https://github.com/tmux/tmux-builds/releases/tag/' + $script:TmuxTag
$script:FileTmuxLinuxX64 = 'tmux-' + $script:TmuxVersion + '-linux-x86_64.tar.gz'
$script:TmuxLinuxX64Sha256 = '246a351ab97115f5ed73b76e34cf483e7fdfbee36ba0b1d2ccac6b3210b59c20'
# btop: aristocratos/btop publishes static musl Linux archives for several
# architectures, including x86_64. No checksum file accompanies the release,
# so the hash is a GitHub asset digest. The static build has no GPU monitoring
# support and upstream offers no native Windows build.
$script:DirBtop = 'btop'
$script:BtopVersion = '1.4.8'
$script:BtopTag = 'v1.4.8'
$script:BtopReleased = '2026-10-25'
$script:BtopUrlBase = 'https://github.com/aristocratos/btop/releases/download/' + $script:BtopTag + '/'
$script:BtopReleasesUrl = 'https://github.com/aristocratos/btop/releases/tag/' + $script:BtopTag
$script:FileBtopLinuxX64 = 'btop-x86_64-unknown-linux-musl.tar.gz'
$script:BtopLinuxX64Sha256 = 'af589cf82cc9ea9c29ce050b9239a13bef2d1492256d476156e1054a42ce89ad'
# eza: modern replacement for ls. The Windows x64 GNU build is published as a
# ZIP, and the Linux x86_64 musl build is a static-pie tar.gz; both archives
# contain one executable. Release notes include a sha256sum list and GitHub
# exposes asset digests, but there is no separate checksum asset file.
$script:DirEza = 'eza'
$script:EzaVersion = '0.23.5'
$script:EzaTag = 'v0.23.5'
$script:EzaReleased = '2026-07-09'
$script:EzaUrlBase = 'https://github.com/eza-community/eza/releases/download/' + $script:EzaTag + '/'
$script:EzaReleasesUrl = 'https://github.com/eza-community/eza/releases/tag/' + $script:EzaTag
$script:FileEzaWindows = 'eza.exe_x86_64-pc-windows-gnu.zip'
$script:FileEzaLinuxX64 = 'eza_x86_64-unknown-linux-musl.tar.gz'
$script:EzaWindowsSha256 = 'c830638c844a5b89d39ba662b5549903a71fa539018e813880f5b8afa77bac2e'
$script:EzaLinuxX64Sha256 = 'e06eebab74b73d6b7d51a796a353824b001bea82df077706382e100815d28904'
# ripgrep: recursive regex search tool. Official Windows x64 MSVC ZIP and
# static musl Linux x86_64 tar.gz; each archive has an official .sha256
# sidecar asset that the script downloads and saves alongside it.
$script:DirRipgrep = 'ripgrep'
$script:RipgrepVersion = '16.0.0'
$script:RipgrepTag = '16.0.0'
$script:RipgrepReleased = '2026-11-22'
$script:RipgrepUrlBase = 'https://github.com/BurntSushi/ripgrep/releases/download/' + $script:RipgrepTag + '/'
$script:RipgrepReleasesUrl = 'https://github.com/BurntSushi/ripgrep/releases/tag/' + $script:RipgrepTag
$script:FileRipgrepWindows = 'ripgrep-' + $script:RipgrepVersion + '-x86_64-pc-windows-msvc.zip'
$script:FileRipgrepLinuxX64 = 'ripgrep-' + $script:RipgrepVersion + '-x86_64-unknown-linux-musl.tar.gz'
$script:FileRipgrepWindowsSha256 = $script:FileRipgrepWindows + '.sha256'
$script:FileRipgrepLinuxX64Sha256 = $script:FileRipgrepLinuxX64 + '.sha256'
$script:RipgrepWindowsSha256 = 'f418ae83e63046a94a7b5f3a44bf3a169f66e689164856ecee02547131c73931'
$script:RipgrepLinuxX64Sha256 = '54268ab4643c00a290a29b0086066d64b3f56236dd805ec64629a86f9bd29fd0'
# bat: a cat(1) clone with syntax highlighting. The Windows MSVC ZIP and the
# Linux x86_64 static musl tar.gz are official release assets; no checksum
# file accompanies the release, so hashes are GitHub asset digests.
$script:DirBat = 'bat'
$script:BatVersion = '0.27.0'
$script:BatTag = 'v0.27.0'
$script:BatReleased = '2026-11-28'
$script:BatUrlBase = 'https://github.com/sharkdp/bat/releases/download/' + $script:BatTag + '/'
$script:BatReleasesUrl = 'https://github.com/sharkdp/bat/releases/tag/' + $script:BatTag
$script:FileBatWindows = 'bat-' + $script:BatTag + '-x86_64-pc-windows-msvc.zip'
$script:FileBatLinuxX64 = 'bat-' + $script:BatTag + '-x86_64-unknown-linux-musl.tar.gz'
$script:BatWindowsSha256 = '3c0b0a9765bd4679de82a1f2772c522025eea5a1de5f7b97c6fa119c25721b1b'
$script:BatLinuxX64Sha256 = '350b244087c555d316f82c3c2ee45e3273b4dac2530890be892452eb8aa3d22c'
# aria2: multi-protocol download utility. Upstream aria2/aria2 release-1.37.0
# ships an official Windows x64 ZIP (and Android/source, no Linux binary).
# The Linux x86-64 row is the static musl build from thejjw/aria2-static
# v1.37.0, built from the pinned upstream source tarball with OpenSSL 3. The
# Windows release predates GitHub asset digests and has no checksum file, so
# its first-download pin is corroborated by the hash published on
# aria2.org/install/windows.
$script:DirAria2 = 'aria2'
$script:Aria2Version = '1.37.0'
$script:Aria2Tag = 'release-1.37.0'
$script:Aria2Released = '2023-11-15'
$script:Aria2UrlBase = 'https://github.com/aria2/aria2/releases/download/' + $script:Aria2Tag + '/'
$script:Aria2ReleasesUrl = 'https://github.com/aria2/aria2/releases/tag/' + $script:Aria2Tag
$script:FileAria2Windows = 'aria2-' + $script:Aria2Version + '-win-64bit-build1.zip'
$script:Aria2WindowsSha256 = '67d015301eef0b612191212d564c5bb0a14b5b9c4796b76454276a4d28d9b288'
$script:Aria2LinuxBuildTag = 'v1.37.0'
$script:Aria2LinuxBuildReleased = '2026-12-15'
$script:Aria2LinuxBuildUrlBase = 'https://github.com/thejjw/aria2-static/releases/download/' + $script:Aria2LinuxBuildTag + '/'
$script:Aria2LinuxBuildReleasesUrl = 'https://github.com/thejjw/aria2-static/releases/tag/' + $script:Aria2LinuxBuildTag
$script:FileAria2LinuxX64 = 'aria2-' + $script:Aria2Version + '-x86_64-linux-musl.tar.gz'
$script:Aria2LinuxX64Sha256 = 'c1f143fe3b933e97bef39d3748646f4b8276e2c308a1fd5d08d54cbdc3277d0f'

# aria2-next ships loose executables. Pins match both the release checksum
# list and GitHub asset digests. Keep the original aria2 archives separately.
$script:DirAria2Next = 'aria2-next'
$script:Aria2NextVersion = '3.1.5'
$script:Aria2NextReleased = '2026-12-15'
$script:Aria2NextUrlBase = 'https://github.com/AnInsomniacy/aria2-next/releases/download/v' + $script:Aria2NextVersion + '/'
$script:Aria2NextReleasesUrl = 'https://github.com/AnInsomniacy/aria2-next/releases/tag/v' + $script:Aria2NextVersion
$script:Aria2NextPrefix = 'aria2-next-' + $script:Aria2NextVersion + '-'
$script:FileAria2NextSums = $script:Aria2NextPrefix + 'checksums.sha256'
$script:Aria2NextBuilds = @(
    @{ Platform = 'Windows x64'; FileName = $script:Aria2NextPrefix + 'windows-x86_64.exe'; Size = '18,385,920 bytes'; Hash = 'd75ad2c0df54f55bfbbac368b891328e4d5cedafce2b7f78ce58663474b5b9ca' }
    @{ Platform = 'Windows ARM64'; FileName = $script:Aria2NextPrefix + 'windows-arm64.exe'; Size = '16,199,168 bytes'; Hash = 'b76095d5485cfde81c761dc1acbc75018d97172b35a8f545a705a39294d6366a' }
    @{ Platform = 'Linux x64'; FileName = $script:Aria2NextPrefix + 'linux-x86_64'; Size = '19,248,656 bytes'; Hash = '628dc97a0b467e108050e8a454b88ec9e94014605bbc1145a458a9a2de64f119' }
    @{ Platform = 'Linux ARM64'; FileName = $script:Aria2NextPrefix + 'linux-aarch64'; Size = '18,295,512 bytes'; Hash = '726910b2a0d40579e47bbdfb3223d29d2d64c15c0f41fa6cd1eca28eaa779416' }
)
# jq: official Windows x64 and static Linux x86_64 executables plus the
# release's shared sha256sum.txt sidecar. No archives to extract.
$script:DirJq = 'jq'
$script:JqVersion = '1.8.2'
$script:JqTag = 'jq-1.8.2'
$script:JqReleased = '2026-06-20'
$script:JqUrlBase = 'https://github.com/jqlang/jq/releases/download/' + $script:JqTag + '/'
$script:JqReleasesUrl = 'https://github.com/jqlang/jq/releases/tag/' + $script:JqTag
$script:FileJqWindows = 'jq-windows-amd64.exe'
$script:FileJqLinuxX64 = 'jq-linux-amd64'
$script:JqWindowsSha256 = 'a6fc67fedaf9128a3309a1e2ebb8b986aeccf70122ee46d2cb4849e423f0c627'
$script:JqLinuxX64Sha256 = 'b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f'
$script:JqSumsUrl = $script:JqUrlBase + 'sha256sum.txt'
$script:FileJqSums = 'sha256sum-jq-' + $script:JqVersion + '.txt'
# ShellCheck: official Windows ZIP and static Linux x86_64 tar.gz. The tar.gz
# avoids requiring xz on the Linux host; no checksum file accompanies it.
$script:DirShellCheck = 'shellcheck'
$script:ShellCheckVersion = '0.12.0'
$script:ShellCheckTag = 'v0.12.0'
$script:ShellCheckReleased = '2026-12-03'
$script:ShellCheckUrlBase = 'https://github.com/koalaman/shellcheck/releases/download/' + $script:ShellCheckTag + '/'
$script:ShellCheckReleasesUrl = 'https://github.com/koalaman/shellcheck/releases/tag/' + $script:ShellCheckTag
$script:FileShellCheckWindows = 'shellcheck-' + $script:ShellCheckTag + '.zip'
$script:FileShellCheckLinuxX64 = 'shellcheck-' + $script:ShellCheckTag + '.linux.x86_64.tar.gz'
$script:ShellCheckWindowsSha256 = '42c9b96f4fe8a066c2895af28eb6ddfc95cc90ec17d0b7ddb8ced40237418507'
$script:ShellCheckLinuxX64Sha256 = '11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e'
# lynx: upstream invisible-island publishes stable 2.9.3 source tarballs only
# and no current Linux or Windows binary. The Linux row is the static musl
# build from thejjw/lynx-static v2.9.3, built from the pinned upstream source.
$script:DirLynx = 'lynx'
$script:LynxVersion = '2.9.3'
$script:LynxBuildTag = 'v2.9.3'
$script:LynxReleased = '2026-12-15'
$script:LynxUrlBase = 'https://github.com/thejjw/lynx-static/releases/download/' + $script:LynxBuildTag + '/'
$script:LynxReleasesUrl = 'https://github.com/thejjw/lynx-static/releases/tag/' + $script:LynxBuildTag
$script:FileLynxLinuxX64 = 'lynx-' + $script:LynxVersion + '-x86_64-linux-musl.tar.gz'
$script:LynxLinuxX64Sha256 = '3f2829b4eadcd9793bbb282bfba84e09c1c9bc55f3d9e2c6a9a5b678cef8816f'
# cmatrix: upstream abishekvashok/cmatrix v2.0 publishes a source tarball only.
# The Linux row is the third-party ALPack static build from StaticHub.
$script:DirCMatrix = 'cmatrix'
$script:CMatrixVersion = '2.0'
$script:CMatrixBuildTag = 'cmatrix'
$script:CMatrixReleased = '2026-08-08'
$script:CMatrixUrlBase = 'https://github.com/LinuxProativo/StaticHub/releases/download/' + $script:CMatrixBuildTag + '/'
$script:CMatrixReleasesUrl = 'https://github.com/LinuxProativo/StaticHub/releases/tag/' + $script:CMatrixBuildTag
$script:FileCMatrixLinuxX64 = 'cmatrix'
$script:FileCMatrixSidecar = 'cmatrix.sha256'
$script:CMatrixLinuxX64Sha256 = 'e84940fab10e2d8c4955b48a9b4575c0fd1568273b22ade18e0a692706f2b728'
# bubblewrap: upstream containers/bubblewrap v0.13.1 publishes a source tar.xz
# only. The Linux row is the static musl build from thejjw/bubblewrap-static
# v0.13.1, built from the pinned upstream source.
$script:DirBwrap = 'bwrap'
$script:BwrapVersion = '0.13.1'
$script:BwrapBuildTag = 'v0.13.1'
$script:BwrapReleased = '2026-12-15'
$script:BwrapUrlBase = 'https://github.com/thejjw/bubblewrap-static/releases/download/' + $script:BwrapBuildTag + '/'
$script:BwrapReleasesUrl = 'https://github.com/thejjw/bubblewrap-static/releases/tag/' + $script:BwrapBuildTag
$script:FileBwrapLinuxX64 = 'bubblewrap-' + $script:BwrapVersion + '-x86_64-linux-musl.tar.gz'
$script:BwrapLinuxX64Sha256 = 'f6d359b3fa525616cb0309eae2ed6a31145b8a1ddc28bc1080681bfbc86eabfc'
# zstd: meta/zstd publishes Windows binaries and source tarballs only, so the
# Windows row uses the official ZIP and the Linux row is the static musl
# thejjw/zstd-static build. Hashes are GitHub asset digests (no checksum file
# accompanies the binary assets); both archives are unsigned.
$script:DirZstd = 'zstd'
$script:ZstdVersion = '1.6.0'
$script:ZstdTag = 'v1.6.0'
$script:ZstdReleased = '2026-11-23'
$script:ZstdUrlBase = 'https://github.com/meta/zstd/releases/download/' + $script:ZstdTag + '/'
$script:ZstdReleasesUrl = 'https://github.com/meta/zstd/releases/tag/' + $script:ZstdTag
$script:FileZstdWindows = 'zstd-v1.6.0-win64.zip'
$script:ZstdWindowsSha256 = 'd1b4337932739f4dca65c9e98517d1dc6724d6f378dfff2ebb0ead81b9e6d4f2'
$script:ZstdLinuxBuildTag = 'v1.6.0'
$script:ZstdLinuxBuildReleased = '2026-12-16'
$script:ZstdLinuxBuildUrlBase = 'https://github.com/thejjw/zstd-static/releases/download/' + $script:ZstdLinuxBuildTag + '/'
$script:ZstdLinuxBuildReleasesUrl = 'https://github.com/thejjw/zstd-static/releases/tag/' + $script:ZstdLinuxBuildTag
$script:FileZstdLinuxX64 = 'zstd-1.6.0-x86_64-linux-musl.tar.gz'
$script:ZstdLinuxX64Sha256 = '089c3157b395e48d8e4f1a181ee7ff19346bb6718315a01661bfd2597cb82d36'
# VNC: TigerVNC viewer on both platforms plus the Linux X11 server; UltraVNC
# supplies the Windows server/viewer. The generic TigerVNC archive has no
# w0vncserver, so Wayland stays with distro packages or built-in sharing.
$script:DirTigerVnc = 'tigervnc'
$script:TigerVncVersion = '1.16.2'
$script:TigerVncReleased = '2026-03-26'
$script:TigerVncUrlBase = 'https://sourceforge.net/projects/tigervnc/files/stable/' + $script:TigerVncVersion + '/'
$script:FileTigerVncWindows = 'vncviewer64-' + $script:TigerVncVersion + '.exe'
$script:FileTigerVncLinux = 'tigervnc-' + $script:TigerVncVersion + '.x86_64.tar.gz'
$script:TigerVncViewerSha256 = '58396d99556026da6b906c9ed51ad6cb5c840cc3fb65e53653c52ca5a80bfad9'
$script:TigerVncLinuxSha256 = '5b70c84baefc09a030cfc78315c34ccb55b2a0dde4092b7da67a1962c5f0dea6'
$script:DirUltraVnc = 'ultravnc'
$script:UltraVncVersion = '1.8.3.4'
$script:UltraVncReleased = '2026-11-24'
$script:UltraVncUrlBase = 'https://uvnc.eu/download/1800/'
$script:FileUltraVncZip = 'UltraVNC_' + $script:UltraVncVersion.Replace('.', '') + '.zip'
$script:FileUltraVncInstaller = 'UltraVNC_' + $script:UltraVncVersion.Replace('.', '') + '_x64_Setup.exe'
$script:UltraVncZipSha256 = '9d38bde8c23af5950809948c06910e05fbfc908bd9593118dea060e74470a323'
$script:UltraVncInstallerSha256 = '3efc59a8ceb362813869d27f7839a580e4f18b5297eeb3c95452dcd31d8eedab'
# CJK display font: one Regular OTF for Linux and Windows; the KR variant is
# the user-selected face. Pinned to a commit because upstream has no checksum.
# The font and its license live under Sans/ at the pinned commit.
$script:DirFonts = 'fonts'
$script:FileFont = 'NotoSansMonoCJKkr-Regular.otf'
$script:FileFontLicense = 'OFL.txt'
$script:FontCommit = 'f8d157532fbfaeda587e826d4cd5b21a49186f7c'
$script:FontVersion = '2.004'
$script:FontReleased = '2021-04-30'
$script:FontSha256 = 'd5afed9988a28ae96afb0f4791754d3c9f4f08d08477eb1a7d6e2d905679a472'
$script:FontLicenseSha256 = '6a73f9541c2de74158c0e7cf6b0a58ef774f5a780bf191f2d7ec9cc53efe2bf2'
$script:FontRawUrl = 'https://raw.githubusercontent.com/notofonts/noto-cjk/' + $script:FontCommit + '/Sans/Mono/' + $script:FileFont
$script:FontLicenseUrl = 'https://raw.githubusercontent.com/notofonts/noto-cjk/' + $script:FontCommit + '/Sans/LICENSE'
$script:FontSourceUrl = 'https://github.com/notofonts/noto-cjk/blob/' + $script:FontCommit + '/Sans/Mono/' + $script:FileFont
# ImgBurn: the official host is the only first-party source; its installer
# carries OpenCandy, so it is extracted with 7-Zip and never executed or
# shipped. Hashes are pinned locally; the installer also matches the
# CRC32/MD5/SHA-1 published on imgburn.com.
$script:ImgBurnVersion = '2.5.8.0'
$script:ImgBurnReleased = '2013-06-16'
$script:ImgBurnUrl = 'https://download.imgburn.com/SetupImgBurn_' + $script:ImgBurnVersion + '.exe'
$script:FileImgBurnInstaller = 'SetupImgBurn_' + $script:ImgBurnVersion + '.exe'
$script:ImgBurnInstallerSha256 = '49aa06eaffe431f05687109fee25f66781abbe1108f3f8ca78c79bdec8753420'
$script:DirImgBurn = 'imgburn'
$script:FileImgBurnExe = 'ImgBurn.exe'
$script:FileImgBurnLauncher = 'ImgBurn Portable.cmd'
$script:FileImgBurnIni = 'ImgBurn.ini'
$script:ImgBurnPayload = [ordered]@{
    'ImgBurn.exe' = '02c74678128a9dfef58eab5abe269382c6b4862440c26c22cde7b83868f478f1'
    'ImgBurnPreview.exe' = '363f61889adaf3ee4bb95bda5f6d7cb1d7c906b61c310c8e98ad02717c5203f9'
    'ReadMe.txt' = '8b9d97c137459a495936af47f5140fe75f795728a30e9ec3d8ac9c1cb2e5c65f'
    'Sounds\Error.wav' = 'acad74b9bb57809e1b35bc06f357941986ebdc547ba33fc618f07e6e7bdc49bd'
    'Sounds\Success.wav' = '8dae19fc9c722a7fb169f37b5881e74551a8d3b8b43ec6f52b6d5d46e885ed6c'
}
# Firefox ESR: the version moves every few weeks. The flow resolves
# FIREFOX_ESR live and verifies the release SHA256SUMS; this pinned release is
# only the fallback when the metadata or checksum lookup fails.
$script:DirFirefox = 'firefox'
$script:FirefoxVersionsUrl = 'https://product-details.mozilla.org/1.0/firefox_versions.json'
$script:FirefoxReleasesUrl = 'https://ftp.mozilla.org/pub/firefox/releases/'
$script:FirefoxFallbackVersion = '153.9.0esr'
$script:FirefoxFallbackSha256 = '7d63bd167a5bd61fb3a2b3ce2e49f56c6f56a1a28472bb4284d63bfbefa002c0'
$script:FirefoxFallbackReleased = '2026-12-08'
$script:FirefoxJsonUrl = 'https://product-details.mozilla.org/1.0/firefox.json'
# llamafile: single-file local LLM runtime (llama.cpp + Cosmopolitan Libc,
# Apache-2.0) for airgapped use. Stock 0.10.7 and its backends/models come
# from mozilla-ai/llamafile_0.10 pinned to a commit; the large Qwen4 bundle
# and its patched engine come from jjwsl/qwen4-35b-a3b-llamafile pinned to
# its own commit. Both repos replace files in place on every release, so a
# moving main URL would change the bytes behind a pinned hash. Windows
# executes a llamafile directly only under 4 GB, so the Gemma and Qwen4
# bundles always need an engine. The ggml-*.dll/.so names are fixed:
# llamafile looks for ggml-(cuda|rocm|vulkan).(so|dll) next to the executable
# first.
$script:DirLlamaFile = 'llamafile'
$script:LlamaFileVersion = '0.10.7'
$script:LlamaFileReleased = '2026-12-04'
$script:LlamaFileRepo = 'mozilla-ai/llamafile_0.10'
$script:LlamaFileRevision = '63665790973b3c12a799a450b1b9570be72f1eba'
$script:LlamaFileUrlBase = 'https://huggingface.co/' + $script:LlamaFileRepo + '/resolve/' + $script:LlamaFileRevision + '/'
$script:LlamaFileTreeUrl = 'https://huggingface.co/api/models/' + $script:LlamaFileRepo + '/tree/' + $script:LlamaFileRevision
$script:LlamaFileDocUrl = 'https://docs.mozilla.ai/llamafile'
$script:FileLlamaFileExe = 'llamafile.exe'
$script:FileLlamaFileEngine = 'llamafile-' + $script:LlamaFileVersion
$script:FileLlamaFileBonsai = 'Bonsai-8B.llamafile'
$script:LlamaFileLfmRepo = 'jjwsl/lfm3-vl-2b-llamafile'
$script:LlamaFileLfmRevision = 'ee98de515ede6cc6f99d79982e3d7b404f9352ca'
$script:LlamaFileLfmUrlBase = 'https://huggingface.co/' + $script:LlamaFileLfmRepo + '/resolve/' + $script:LlamaFileLfmRevision + '/'
$script:LlamaFileLfmTreeUrl = 'https://huggingface.co/api/models/' + $script:LlamaFileLfmRepo + '/tree/' + $script:LlamaFileLfmRevision
$script:FileLlamaFileLfm = 'LFM3-VL-2B-Q8_0.llamafile'
$script:FileLlamaFileLfmSums = 'SHA256SUMS-lfm3-vl-2b-' + $script:LlamaFileLfmRevision.Substring(0, 7)
# Qwen4-35B-A3B large model: unofficial llamafile build pinned to its own
# Hugging Face repo revision. Stock 0.10.7 cannot decode qwen4; the patched
# engine (thejjw/llamafile fork) is required on Windows for the >4 GB bundle.
$script:LlamaFileQwen4Repo = 'jjwsl/qwen4-35b-a3b-llamafile'
$script:LlamaFileQwen4Revision = '1d541d039ed05505ff5270522916d9da670947ff'
$script:LlamaFileQwen4Released = '2026-12-07'
$script:LlamaFileQwen4UrlBase = 'https://huggingface.co/' + $script:LlamaFileQwen4Repo + '/resolve/' + $script:LlamaFileQwen4Revision + '/'
$script:LlamaFileQwen4TreeUrl = 'https://huggingface.co/api/models/' + $script:LlamaFileQwen4Repo + '/tree/' + $script:LlamaFileQwen4Revision
$script:FileLlamaFileQwen4Exe = 'llamafile-qwen4.exe'
$script:FileLlamaFileQwen4 = 'Qwen4-35B-A3B-UD-Q4_K_M.llamafile'
# The Qwen4 and Gemma bundles each hold more than one GGUF member; an engine
# needs the model member name: bundle@gguf-name. The Qwen4 projector must be
# a plain file for --mmproj (see the sheet).
$script:FileLlamaFileQwen4Gguf = 'Qwen4-35B-A3B-UD-Q4_K_M-00001-of-00002.gguf'
$script:FileLlamaFileQwen4Mmproj = 'mmproj-Qwen4-35B-A3B-F16.gguf'
$script:FileLlamaFileGemma = 'gemma-4-E4B-it-Q5_K_M.llamafile'
$script:FileLlamaFileGemmaGguf = 'gemma-4-E4B-it-Q5_K_M.gguf'
$script:FileLlamaFileGemmaMmproj = '6d521435bed84c9aade3685f4bc3bce5898dec2b1f1d17f7452ebfaeedc375fb.gguf'
# Ternary Bonsai 2.5 27B: unofficial llamafile build pinned to its own
# Hugging Face commit. Stock 0.10.7 runs it unmodified. The repo also ships
# llamafile-0.10.7.exe, byte-identical to FileLlamaFileExe (fc6c53...), so
# this kit keeps only the existing stock engine. Both model and projector
# are loaded from the bundle with @ member names on Windows; Linux runs the
# bundle directly.
$script:LlamaFileBonsai25Repo = 'jjwsl/ternary-bonsai-2.5-27b-llamafile'
$script:LlamaFileBonsai25Revision = 'f0941040f99a5db45dbc0d80ef9c6990368c0137'
$script:LlamaFileBonsai25Released = '2026-12-15'
$script:LlamaFileBonsai25UrlBase = 'https://huggingface.co/' + $script:LlamaFileBonsai25Repo + '/resolve/' + $script:LlamaFileBonsai25Revision + '/'
$script:LlamaFileBonsai25TreeUrl = 'https://huggingface.co/api/models/' + $script:LlamaFileBonsai25Repo + '/tree/' + $script:LlamaFileBonsai25Revision
$script:FileLlamaFileBonsai25 = 'Ternary-Bonsai-2.5-27B-Q2_0.llamafile'
$script:FileLlamaFileBonsai25Gguf = 'Ternary-Bonsai-2.5-27B-Q2_0.gguf'
$script:FileLlamaFileBonsai25Mmproj = 'Ternary-Bonsai-2.5-27B-mmproj-Q8_0.gguf'
# pi: terminal coding agent (earendil-works/pi, MIT) that drives the llamafile
# models, or any OpenAI-compatible server, offline. Standalone Windows x64 ZIP
# and Linux x64 tar.gz with the release SHA256SUMS sidecar. The release asset
# names carry no version, so local names add it to avoid overwriting old
# archives during refresh. The helpers (pi-local.ps1/.cmd/.sh) and
# models.example.json are generated by this script and rewritten every run.
$script:DirPi = 'pi'
$script:PiVersion = '1.12.0'
$script:PiTag = 'v1.12.0'
$script:PiReleased = '2026-12-25'
$script:PiUrlBase = 'https://github.com/earendil-works/pi/releases/download/' + $script:PiTag + '/'
$script:PiReleasesUrl = 'https://github.com/earendil-works/pi/releases/tag/' + $script:PiTag
$script:PiDocUrl = 'https://pi.dev/docs/latest'
$script:PiSumsUrl = $script:PiUrlBase + 'SHA256SUMS'
$script:FilePiSums = 'SHA256SUMS-pi-' + $script:PiVersion + '.txt'
$script:PiWindowsAsset = 'pi-windows-x64.zip'
$script:PiLinuxAsset = 'pi-linux-x64.tar.gz'
$script:FilePiWindows = 'pi-' + $script:PiVersion + '-windows-x64.zip'
$script:FilePiLinux = 'pi-' + $script:PiVersion + '-linux-x64.tar.gz'
$script:PiWindowsSha256 = 'e5a6085dabaeb534bf3893efab2976c56513dc14b61434e8e70c62af624950ee'
$script:PiLinuxSha256 = '993e539ef8b49a0b90e6ea2bf343521af1f340917e4bbeef66c30b71711a0966'
$script:FilePiHelperPs1 = 'pi-local.ps1'
$script:FilePiHelperCmd = 'pi-local.cmd'
$script:FilePiHelperSh = 'pi-local.sh'
$script:FilePiModelsExample = 'models.example.json'
# libarchive: bsdtar, bsdcpio, bsdunzip, and bsdcat for Windows. Upstream
# publishes source only, so the Windows (msvc) artifact of the project's own
# CI is used: the release commit's while its 90-day artifact is alive, else
# the latest green master run. Artifacts need a GitHub token (GH_TOKEN) and
# expire, so later runs verify the installed files against the .build marker.
$script:DirLibarchive = 'libarchive'
$script:LibarchiveRepo = 'libarchive/libarchive'
$script:LibarchiveArtifactFormat = 'libarchive-windows-msvc-{0}'
$script:FileLibarchiveBuild = '.build'
$script:LibarchiveTools = @('bsdtar.exe', 'bsdcpio.exe', 'bsdunzip.exe', 'bsdcat.exe')
$script:FileBsdtarExe = 'bsdtar.exe'
# VC++ Redistributable: the permalinks on the Microsoft Learn page roll to
# the latest v14 build, and the final download URL carries the file's SHA-256.
$script:DirVcRedist = 'vcredist'
$script:VcRedistPage = 'https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist'
$script:VcRedistUrlBase = 'https://aka.ms/vc14/'
$script:FileVcRedistX64 = 'vc_redist.x64.exe'
$script:FileVcRedistX86 = 'vc_redist.x86.exe'
$script:FileVentoyExe = 'Ventoy2Disk.exe'
$script:FileFido = 'Fido.ps1'
$script:FileRufusPatternNote = 'rufus-.*p\.exe'
$script:FileTiny11Iso = 'tiny11.iso'
$script:FileMaker = 'tiny11maker.ps1'
$script:FileAnswer = 'autounattend.xml'
$script:FileOscdimg = 'oscdimg.exe'
$script:FileFacts = 'filefacts.json'
$script:FileReadme = 'README.txt'
$script:FileCopypartySfx = 'copyparty-sfx.py'
$script:FileCopypartyExe = 'copyparty.exe'
$script:FileCopypartyTag = '.release'
# User-facing pointers: the official download page, the third-party fallback,
# and the accepted Windows ISO naming, shared by readmes and failure text.
$script:MsDownloadPage = 'https://www.microsoft.com/en-US/software-download/Windows11'
$script:ThirdPartyTip = 'TIP: visit https://massgrave.dev/ for third party downloads'
$script:WinIsoNaming = 'Win11_*.iso or en-us_windows_11_*.iso'
$script:RufusUrl = 'https://rufus.ie/'
$script:RufusReleasesHint = 'Download portable Rufus from https://rufus.ie/ into tools\ by hand.'
$script:VentoyReleasesUrl = 'https://github.com/ventoy/Ventoy/releases/latest'
$script:Tiny11BuilderReleasesUrl = 'https://github.com/ntdevlabs/tiny11builder/releases/latest'
$script:CopypartyApiUrl = 'https://api.github.com/repos/9001/copyparty/releases/latest'
$script:CopypartyReleasesUrl = 'https://github.com/9001/copyparty/releases/latest'
$script:CopypartyTagUrlBase = 'https://github.com/9001/copyparty/releases/tag/'
# Manual-retry text for the Tiny11 build. MakerHintManual takes the official
# ISO file name (or a placeholder) through -f.
$script:MakerHintAdmin = 'Run Enable-WindowsSudo in an elevated shell, then re-run with -Elevate; or mount the official ISO, save ' + $script:Tiny11AnswerUrl + ' as autounattend.xml next to tiny11maker.ps1, run it with -ISO <letter> -SCRATCH <letter> from an elevated shell, then move tiny11.iso into content\03-Installers\tiny11\.'
$script:MakerHintSudo = 'Re-run with -Elevate from a normal shell after running Enable-WindowsSudo in an elevated one.'
$script:MakerHintManual = 'Save ' + $script:Tiny11MakerUrl + ' as tools\tiny11builder\tiny11maker.ps1 (skip if already there), mount {0}, save ' + $script:Tiny11AnswerUrl + ' as autounattend.xml next to it, run it with -ISO <letter> -SCRATCH <letter> from an elevated shell, then move tiny11.iso into content\03-Installers\tiny11\.'
$script:Failures = @()
$script:Results = @()
$script:UseSudo = $false
$script:FirefoxRelease = $null
$script:FirefoxResolved = $null
$script:LibarchiveBuild = $null

# -----------------------------------------------------------------------------
# Maintained text blocks. These readmes are written into the download tree
# (root README.txt, content\README.txt, content\04-etc\<topic>\README.txt) on every
# run; edit the text inside these functions, not in the tree, so a re-run never
# loses the update. Functions are the loadable unit (tests dot-source functions
# only), so the text lives here instead of in top-level assignments. Keep ASCII,
# no BOM.
# -----------------------------------------------------------------------------


# Returns the current UTC time as the shared readme stamp.
function Get-UtcStamp {
    return [DateTime]::UtcNow.ToString('yyyy-MM-dd HH:mm', [Globalization.CultureInfo]::InvariantCulture) + ' UTC'
}

# Builds the fixed metadata header used by the 04-etc topic sheets.
function Get-ReadmeHeader {
    param(
        [string]$RunStartedUtc,
        [string]$WrittenUtc,
        [string]$Package,
        [string]$Version,
        [string]$Released,
        [string]$Source,
        [string]$Trust,
        [string]$Note = ''
    )
    if (-not $RunStartedUtc -or -not $WrittenUtc) { throw 'Readme header requires RunStartedUtc and WrittenUtc.' }
    if (-not $Package -or -not $Version -or -not $Released -or -not $Source -or -not $Trust) {
        throw 'Readme header requires Package, Version, Released, Source, and Trust.'
    }
    $lines = @(
        "Run started: $RunStartedUtc",
        "Written:     $WrittenUtc",
        "Package:     $Package",
        "Version:     $Version",
        "Released:    $Released",
        "Source:      $Source",
        "Trust:       $Trust",
        'Hashes:      ..\..\README.txt (when the run completes)'
    )
    if ($Note) { $lines += "Note:        $Note" }
    $lines += ''
    $lines += 'Re-runs replace this file.'
    return ($lines -join "`r`n")
}

# Reads the short release date from the first catalog row in a category.
function Find-CatalogReleasedDate([string]$Category) {
    $row = Get-RecoveryCatalog | Where-Object { $_.Category -eq $Category } | Select-Object -First 1
    if (-not $row -or -not $row.Released) { return '' }
    if ($row.Released -match '(?i)Version\s+[^,]+,\s*([A-Za-z]+ \d{4})') { return $Matches[1] }
    return ''
}

# Returns the metadata for a pinned 04-etc topic.
function Get-TopicReadmeMeta([string]$Topic) {
    switch ($Topic) {
        'python' {
            $released = Find-CatalogReleasedDate '04-etc\python'
            if (-not $released) { $released = 'see catalog' }
            [pscustomobject]@{ Package = 'Python for Windows'; Version = $script:PyVersion; Released = $released; Source = $script:PyUrlBase; Trust = 'python.org SPDX SHA-256 pin + Authenticode (Python Software Foundation); see INTEGRITY'; Note = '' }
        }
        '7zip' {
            $released = Find-CatalogReleasedDate '04-etc\7zip'
            if (-not $released) { $released = 'see catalog' }
            [pscustomobject]@{ Package = '7-Zip for Windows'; Version = $script:SevenZipVersion; Released = $released; Source = ('https://github.com/ip7z/7zip/releases/tag/' + $script:SevenZipVersion); Trust = 'GitHub asset SHA-256; see INTEGRITY'; Note = '' }
        }
        'sysinternals' {
            [pscustomobject]@{ Package = 'Microsoft Sysinternals Suite'; Version = 'Unversioned ZIP'; Released = '2026-12-15 (Last-Modified)'; Source = 'https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite'; Trust = 'First-download SHA-256 pin, not a publisher checksum; see INTEGRITY'; Note = '' }
        }
        'putty' {
            $released = Find-CatalogReleasedDate '04-etc\putty'
            if (-not $released) { $released = 'see catalog' }
            [pscustomobject]@{ Package = 'PuTTY for Windows'; Version = $script:PuttyVersion; Released = $released; Source = $script:PuttyUrlBase; Trust = 'official sha256sums; see INTEGRITY'; Note = '' }
        }
        'winscp' {
            $released = Find-CatalogReleasedDate '04-etc\winscp'
            if (-not $released) { $released = 'see catalog' }
            [pscustomobject]@{ Package = 'WinSCP'; Version = $script:WinScpVersion; Released = $released; Source = $script:WinScpUrlBase; Trust = 'release ReadMe SHA-256; see INTEGRITY'; Note = '' }
        }
        'cyberduck' {
            $released = Find-CatalogReleasedDate '04-etc\cyberduck'
            if (-not $released) { $released = 'see catalog' }
            [pscustomobject]@{ Package = 'Cyberduck and duck'; Version = $script:CyberduckVersion; Released = $released; Source = $script:CyberduckDownloadPage; Trust = 'cyberduck.io pin + GitHub asset digests; see INTEGRITY'; Note = '' }
        }
        'tabby' {
            $released = Find-CatalogReleasedDate '04-etc\tabby'
            if (-not $released) { $released = 'see catalog' }
            [pscustomobject]@{ Package = 'Tabby'; Version = $script:TabbyVersion; Released = $released; Source = ('https://github.com/Eugeny/tabby/releases/tag/v' + $script:TabbyVersion); Trust = 'GitHub asset SHA-256; see INTEGRITY'; Note = '' }
        }
        'motty' {
            $released = Find-CatalogReleasedDate '04-etc\motty'
            if (-not $released) { $released = 'see catalog' }
            [pscustomobject]@{ Package = 'Motty'; Version = $script:MottyVersion; Released = $released; Source = ('https://github.com/t8y2/motty/releases/tag/v' + $script:MottyVersion); Trust = 'GitHub asset SHA-256; see INTEGRITY'; Note = '' }
        }
        'golang' {
            [pscustomobject]@{ Package = 'Go'; Version = $script:GoVersion; Released = $script:GoReleased; Source = $script:GoUrlBase; Trust = 'pinned SHA-256 from go.dev/dl; see INTEGRITY'; Note = '' }
        }
        'nodejs' {
            [pscustomobject]@{ Package = 'Node.js LTS'; Version = ($script:NodeVersion + ' (' + $script:NodeLtsName + ')'); Released = $script:NodeReleased; Source = $script:NodeUrlBase; Trust = 'pinned SHA-256 from SHASUMS256.txt; see INTEGRITY'; Note = '' }
        }
        'curl' {
            [pscustomobject]@{ Package = 'static cURL for Windows and Linux'; Version = ('cURL ' + $script:StaticCurlVersion + ', build ' + $script:StaticCurlTag); Released = $script:StaticCurlReleased; Source = $script:StaticCurlReleasesUrl; Trust = 'GitHub asset digest for the archives, a platform digest and not a publisher-signed checksum; see INTEGRITY'; Note = 'Windows: tar.exe on Windows 11 22H2 and later, otherwise 7za from ..\7zip\. Linux: tar with xz, or the matching BusyBox in ..\busybox\ (x86_64 or aarch64).' }
        }
        'busybox' {
            [pscustomobject]@{ Package = 'BusyBox (static, Linux x64 and arm64)'; Version = $script:BusyboxVersion; Released = $script:BusyboxReleased; Source = $script:BusyboxSourceUrl; Trust = 'Unsigned release SHA256SUMS from thejjw/busybox-static, checked against GitHub asset digests'; Note = 'Unpack the matching .tar.gz with tar and gzip. BusyBox tar then opens .tar.xz without system xz.' }
        }
        'edit' {
            [pscustomobject]@{ Package = 'Microsoft Edit'; Version = $script:EditVersion; Released = $script:EditReleased; Source = $script:EditReleasesUrl; Trust = 'GitHub asset digest (platform digest, not a publisher-signed checksum); see INTEGRITY'; Note = 'Windows x64 ZIP and Linux x86-64 GNU tarball; no publisher checksum file accompanies the release.' }
        }
        'tmux' {
            [pscustomobject]@{ Package = 'tmux (static Linux build)'; Version = $script:TmuxVersion; Released = $script:TmuxReleased; Source = $script:TmuxReleasesUrl; Trust = 'GitHub asset digest (platform digest, not a publisher-signed checksum); see INTEGRITY'; Note = 'Official static musl Linux x86_64 binary from tmux/tmux-builds; the main tmux/tmux releases are source-only.' }
        }
        'btop' {
            [pscustomobject]@{ Package = 'btop (static Linux build)'; Version = $script:BtopVersion; Released = $script:BtopReleased; Source = $script:BtopReleasesUrl; Trust = 'GitHub asset digest (platform digest, not a publisher-signed checksum); see INTEGRITY'; Note = 'Official static musl Linux x86_64 archive; the static build has no GPU monitoring and upstream has no native Windows build.' }
        }
        'eza' {
            [pscustomobject]@{ Package = 'eza'; Version = $script:EzaVersion; Released = $script:EzaReleased; Source = $script:EzaReleasesUrl; Trust = 'GitHub asset digest and release-notes sha256sum list, not a publisher-signed checksum; see INTEGRITY'; Note = 'Windows x64 GNU ZIP and Linux x86-64 static musl tarball; both contain one eza executable and no installer.' }
        }
        'ripgrep' {
            [pscustomobject]@{ Package = 'ripgrep'; Version = $script:RipgrepVersion; Released = $script:RipgrepReleased; Source = $script:RipgrepReleasesUrl; Trust = 'GitHub release .sha256 sidecar (saved next to the archive) plus GitHub asset digest; see INTEGRITY'; Note = 'Windows x64 MSVC ZIP and Linux x86-64 static musl tarball with .sha256 sidecars; archives contain rg, docs, completions, and license files.' }
        }
        'bat' {
            [pscustomobject]@{ Package = 'bat'; Version = $script:BatVersion; Released = $script:BatReleased; Source = $script:BatReleasesUrl; Trust = 'GitHub asset digest (platform digest, not a publisher-signed checksum); see INTEGRITY'; Note = 'Windows x64 MSVC ZIP and Linux x86-64 static musl tarball; both contain bat, docs, completions, and dual license files.' }
        }
        'aria2' {
            [pscustomobject]@{ Package = 'aria2 (download utility)'; Version = $script:Aria2Version; Released = $script:Aria2Released; Source = ($script:Aria2ReleasesUrl + ' (Windows; upstream) and ' + $script:Aria2LinuxBuildReleasesUrl + ' (Linux static musl build; thejjw/aria2-static)'); Trust = 'first-download SHA-256 pin matching aria2.org for Windows, plus GitHub asset digest for the thejjw Linux static build; see INTEGRITY'; Note = 'Official Windows x64 ZIP is upstream''s only x86 binary and uses native Windows TLS/system certificate validation (no CA bundle needed; TLSv1.3 does not work). Upstream publishes no Linux binary, so Linux uses the static musl thejjw/aria2-static v1.37.0 build linked with OpenSSL 3.5.10, libssh2, c-ares, sqlite3, expat, and zlib, with ca-certificates.crt and licenses included. A patch makes a missing OpenSSL legacy provider non-fatal, so RC4-based BitTorrent MSE is unavailable; prefer a distro package for HTTPS when available.' }
        }
        'aria2-next' {
            [pscustomobject]@{ Package = 'aria2-next'; Version = $script:Aria2NextVersion; Released = $script:Aria2NextReleased; Source = $script:Aria2NextReleasesUrl; Trust = 'Release SHA-256 list and GitHub asset digests; see INTEGRITY'; Note = 'Separate from aria2. Linux requires glibc 2.35 or newer.' }
        }
        'jq' {
            [pscustomobject]@{ Package = 'jq'; Version = $script:JqVersion; Released = $script:JqReleased; Source = $script:JqReleasesUrl; Trust = 'release sha256sum.txt sidecar (saved beside the binaries) plus GitHub asset digest; see INTEGRITY'; Note = 'Official Windows x64 and static Linux x86_64 executables; no extraction; both unsigned.' }
        }
        'shellcheck' {
            [pscustomobject]@{ Package = 'ShellCheck'; Version = $script:ShellCheckVersion; Released = $script:ShellCheckReleased; Source = $script:ShellCheckReleasesUrl; Trust = 'GitHub asset digest (platform digest, not a publisher-signed checksum); see INTEGRITY'; Note = 'Official Windows x64 ZIP and static Linux x86_64 tar.gz; no checksum file accompanies the release.' }
        }
        'lynx' {
            [pscustomobject]@{ Package = 'lynx (static Linux build)'; Version = $script:LynxVersion; Released = $script:LynxReleased; Source = $script:LynxReleasesUrl; Trust = 'GitHub asset digest for the thejjw/lynx-static build (not an upstream checksum); source tarball pinned in the build repo; see INTEGRITY'; Note = 'Static musl Linux x86_64 build by thejjw/lynx-static from upstream lynx 2.9.3 source; archive includes lynx, lynx.cfg, lynx.lss, ca-certificates.crt, and run-lynx. Not fully standalone via raw binary: requires -cfg=<file> or LYNX_CFG; wrapper sets LYNX_CFG and SSL_CERT_FILE. Interactive use also needs TERM/terminfo; English-only (NLS disabled).' }
        }
        'cmatrix' {
            [pscustomobject]@{ Package = 'cmatrix (static Linux build)'; Version = $script:CMatrixVersion; Released = $script:CMatrixReleased; Source = $script:CMatrixReleasesUrl; Trust = 'StaticHub .sha256 sidecar (saved beside the binary) plus GitHub asset digest; third-party build, not an upstream checksum; see INTEGRITY'; Note = 'Third-party ALPack static Linux x86_64 build by LinuxProativo/StaticHub; upstream cmatrix v2.0 publishes source only.' }
        }
        'bwrap' {
            [pscustomobject]@{ Package = 'bubblewrap (static Linux build)'; Version = $script:BwrapVersion; Released = $script:BwrapReleased; Source = $script:BwrapReleasesUrl; Trust = 'GitHub asset digest for the thejjw/bubblewrap-static build (not an upstream checksum); source tarball pinned in the build repo; see INTEGRITY'; Note = 'Static musl Linux x86_64 build of bubblewrap 0.13.1 by thejjw/bubblewrap-static from upstream source; libcap linked statically and SELinux disabled. Requires unprivileged user namespaces; upstream removed setuid mode in v0.12.0. Prefer a distro package for security-sensitive sandboxing.' }
        }
        'zstd' {
            [pscustomobject]@{ Package = 'zstd'; Version = $script:ZstdVersion; Released = $script:ZstdReleased; Source = ($script:ZstdReleasesUrl + ' (Windows; upstream) and ' + $script:ZstdLinuxBuildReleasesUrl + ' (Linux static musl build; thejjw/zstd-static)'); Trust = 'GitHub asset digest for the official Windows ZIP (platform digest, not a publisher-signed checksum) plus GitHub asset digest for the thejjw Linux static build; source tarball pinned in the build repo; see INTEGRITY'; Note = 'Official Windows x64 ZIP (zstd.exe plus libzstd DLL/static libraries, headers, examples; supports .zst, .gz, and .lz4; no .xz) and a static musl Linux x86-64 build from thejjw/zstd-static (supports .zst, .gz, .xz, and .lz4). Upstream publishes no Linux binary; dual BSD-3-Clause/GPL-2.0; v1.6.0 is a security release.' }
        }
        'tigervnc' {
            [pscustomobject]@{ Package = 'TigerVNC'; Version = $script:TigerVncVersion; Released = $script:TigerVncReleased; Source = $script:TigerVncUrlBase; Trust = 'EXE first-download SHA-256 pin + Authenticode (Brian Hinz); tarball first-download pin; no publisher checksum; see INTEGRITY'; Note = 'Windows viewer and Linux X11 viewer/server; no Windows server.' }
        }
        'ultravnc' {
            [pscustomobject]@{ Package = 'UltraVNC'; Version = $script:UltraVncVersion; Released = $script:UltraVncReleased; Source = 'https://uvnc.eu/download/1800/'; Trust = 'first-download SHA-256 + Authenticode; see INTEGRITY'; Note = 'Windows server/viewer; use UltraVNC viewer for DSM, MS Logon, Repeater, or SC.' }
        }
        'fonts' {
            [pscustomobject]@{ Package = 'Noto Sans Mono CJK KR'; Version = $script:FontVersion; Released = $script:FontReleased; Source = $script:FontSourceUrl; Trust = ('pinned SHA-256 at noto-cjk commit ' + $script:FontCommit.Substring(0, 7) + ' (no upstream checksum); see INTEGRITY'); Note = '' }
        }
        'imgburn' {
            [pscustomobject]@{ Package = 'ImgBurn'; Version = $script:ImgBurnVersion; Released = $script:ImgBurnReleased; Source = $script:ImgBurnUrl; Trust = 'payload SHA-256 pin; see INTEGRITY'; Note = '' }
        }
        'llamafile' {
            [pscustomobject]@{
                Package = 'llamafile (offline local LLM)'; Version = $script:LlamaFileVersion; Released = $script:LlamaFileReleased
                Source = ('https://huggingface.co/' + $script:LlamaFileRepo + '/tree/' + $script:LlamaFileRevision + ', https://huggingface.co/' + $script:LlamaFileLfmRepo + '/tree/' + $script:LlamaFileLfmRevision + ', https://huggingface.co/' + $script:LlamaFileQwen4Repo + '/tree/' + $script:LlamaFileQwen4Revision + ', and https://huggingface.co/' + $script:LlamaFileBonsai25Repo + '/tree/' + $script:LlamaFileBonsai25Revision)
                Trust = 'Hugging Face LFS SHA-256 (lfs.oid) platform digests, not publisher-signed checksums. LFM3-VL also matches the packager''s unsigned SHA256SUMS and Ternary Bonsai 2.5 its model-card README; see INTEGRITY.'
                Note = 'Bonsai-8B is the default model; LFM3-VL-2B is the small vision model; Gemma 4 E4B is the mid-size model and needs about 8 GB of RAM or VRAM; Ternary Bonsai 2.5 27B (Q2_0) is another option and needs about 10 GB of RAM or RAM + VRAM; Qwen4-35B-A3B is the large model (patched engine required on Windows) and needs about 40 GB of RAM or RAM + VRAM.'
            }
        }
        'pi' {
            [pscustomobject]@{ Package = 'pi (offline coding agent)'; Version = $script:PiVersion; Released = $script:PiReleased; Source = $script:PiReleasesUrl; Trust = 'release SHA256SUMS sidecar (unsigned, saved beside the archives) plus matching GitHub asset digests; see INTEGRITY'; Note = 'Standalone Windows x64 and Linux x86-64 builds; pi-local.ps1, pi-local.cmd, and pi-local.sh connect them to ..\llamafile\ or any OpenAI-compatible server.' }
        }
        'libarchive' { Get-LibarchiveReadmeMeta }
        'vcredist' { Get-VcRedistReadmeMeta }
        default { throw "Unknown readme topic: $Topic" }
    }
}

# Parses a GitHub published_at value into yyyy-MM-dd, accepting string or datetime.
function Format-ReleaseDate($Value) {
    if ($null -eq $Value -or "$Value" -eq '') { return '' }
    if ($Value -is [datetime]) {
        return $Value.ToUniversalTime().ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    }
    $parsed = [datetime]::MinValue
    $styles = [Globalization.DateTimeStyles]::AdjustToUniversal -bor [Globalization.DateTimeStyles]::AssumeUniversal
    if ([datetime]::TryParse([string]$Value, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$parsed)) {
        return $parsed.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    }
    return [string]$Value
}

# Builds copyparty metadata from the verified rows, not the lookup tag.
function Get-CopypartyReadmeMeta {
    $rows = @($script:CopypartyRows)
    $tag = ''
    $published = ''
    if ($rows.Count -gt 0) {
        $tag = [string]$rows[0].Tag
        $published = Format-ReleaseDate $rows[0].PublishedAt
    }
    if (-not $tag) {
        return [pscustomobject]@{
            Package = 'copyparty'
            Version = 'not verified this run'
            Released = 'unknown (not verified this run)'
            Source = $script:CopypartyReleasesUrl
            Trust = 'GitHub asset digest; see INTEGRITY'
            Note = 'No copyparty files verified this run; re-run online. Files from earlier runs may remain in this folder.'
        }
    }
    $missing = @()
    foreach ($name in @($script:FileCopypartySfx, $script:FileCopypartyExe)) {
        $verified = @($rows | Where-Object { $_.FileName -eq $name })
        if ($verified.Count -eq 0) { $missing += $name }
    }
    $note = ''
    if ($missing.Count -gt 0) { $note = 'not verified this run: ' + ($missing -join ', ') }
    if (-not $published) { $published = 'see GitHub release' }
    return [pscustomobject]@{
        Package = 'copyparty'
        Version = $tag
        Released = $published
        Source = $script:CopypartyTagUrlBase + $tag
        Trust = 'GitHub asset digest; see INTEGRITY'
        Note = $note
    }
}

# Builds Firefox metadata for staged, resolved-but-not-staged, or unresolved.
function Get-FirefoxReadmeMeta {
    $staged = $script:FirefoxRelease
    $resolved = $script:FirefoxResolved
    if ($staged) {
        $version = $staged.Version
        $released = $staged.Released
        $source = $staged.Url
        $note = ''
        if ($staged.Source -eq 'fallback') { $note = 'pinned fallback; live lookup failed' }
    } elseif ($resolved) {
        $version = $resolved.Version
        $released = $resolved.Released
        $source = $resolved.Url
        $note = 'resolved but not staged this run; re-run online to download it. Installers from earlier runs may remain in this folder; see ..\..\README.txt.'
        if ($resolved.Source -eq 'fallback') { $note = 'pinned fallback; live lookup failed; ' + $note }
    } else {
        $version = 'unresolved this run'
        $released = 'unknown (not resolved this run)'
        $source = $script:FirefoxReleasesUrl
        $note = 'no Firefox ESR version resolved this run; re-run online. Installers from earlier runs may remain in this folder; see ..\..\README.txt.'
    }
    if (-not $released) { $released = 'see Mozilla release notes' }
    return [pscustomobject]@{
        Package = 'Firefox ESR'
        Version = $version
        Released = $released
        Source = $source
        Trust = 'Mozilla SHA256SUMS; see INTEGRITY'
        Note = $note
    }
}

# Prepends the standard header to a topic template.
function Add-TopicReadmeHeader([string]$Text, $Meta, [string]$RunStartedUtc, [string]$WrittenUtc) {
    $header = Get-ReadmeHeader -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc -Package $Meta.Package -Version $Meta.Version -Released $Meta.Released -Source $Meta.Source -Trust $Meta.Trust -Note $Meta.Note
    return $Text.Replace('{HEADER}', $header)
}

# What the destination root is and how to use it.

function Get-RootReadmeText {
    param([string]$WrittenUtc, [string]$RunStartedUtc = '')
    @"
PC RECOVERY USB - download tree
================================
Run started: $RunStartedUtc
This file was written $WrittenUtc.
Built by util/Prepare-PcRecovery/Prepare-PcRecovery.ps1. Re-running the script is safe: files
that already match their expected hash are skipped, interrupted downloads
resume from their .partial file.

CLEANUP
  Each run records verified catalog downloads, checksum files, Firefox
  installers and verified Ventoy and Tiny11 builder ZIPs in tools\managed-files.json.
  The first run establishes a baseline. Later, use -Prune -WhatIf for an
  offline preview or -Prune to remove unchanged, obsolete downloads after a
  successful refresh. Live releases need an online run. Other netboot and
  Mint HWE selections are retained. Manual files, extracted folders, Rufus
  and locally built images are not tracked. Keep this tree and its manifest
  private and trusted; do not run multiple updates at once.

STRUCTURE
  ventoy\               Ventoy media tool (Ventoy2Disk.exe lives here).
                        Run Ventoy2Disk.exe, pick the USB stick, Install, then
                        copy content\ below onto the USB drive.
  tools\                Rufus portable, Fido.ps1, and tiny11builder\.
  content\01-Network\   netboot.xyz network-boot image (needs internet
                        to use).
  content\02-Rescue\    Hiren's BootCD PE, SystemRescue, Clonezilla.
  content\03-Installers\ Ubuntu Server, Rocky, Debian netinst, Mint, antiX,
                        Fedora, the Windows 11 ISO (Fido's Win11_*.iso name or
                        the official en-us_windows_11_*.iso name), tiny11\.
  content\04-etc\       Post-boot utilities by topic: copyparty\ (portable file
                        server), imgburn\ (portable optical media burner and
                        imager), firefox\ (offline ESR browser for Tiny11),
                        fonts\ (one CJK display font for Linux/Windows),
                        cyberduck\ (cloud/SFTP GUI and duck CLI),
                        python\ (Windows x64), golang\ (Go), nodejs\
                        (Node.js LTS), tigervnc\ (VNC), ultravnc\ (VNC),
                        7zip\ (extractor), putty\, tabby\, motty\,
                        winscp\ (terminals and transfer clients),
                        llamafile\ (offline local LLM: Bonsai-8B default,
                        LFM3-VL-2B small vision,
                        Gemma 4 E4B mid-size, Ternary Bonsai 2.5 27B,
                        Qwen4-35B-A3B large, stock and patched engines, GPU
                        backends), pi\ (offline coding agent for those
                        models or any OpenAI-compatible server),
                        sysinternals\ (Windows diagnostics),
                        libarchive\ (bsdtar, bsdcpio, bsdunzip, bsdcat for
                        Windows), vcredist\ (Microsoft Visual C++
                        Redistributable x64 and x86), curl\ (static cURL for
                        Windows and Linux), busybox\ (static BusyBox for Linux
                        x64 and arm64; its tar reads .tar.xz without system xz),
                        edit\ (Microsoft Edit for Windows and Linux), tmux\
                        (static tmux for Linux x64), btop\ (static btop for
                        Linux x64), eza\ (Windows and static Linux x64),
                        ripgrep\ (Windows and static Linux x64), bat\ (Windows
                        and static Linux x64), aria2\ (download utility for
                        Windows and static Linux x64), aria2-next\ (Windows
                        and Linux x64 and ARM64), jq\ (JSON processor),
                        shellcheck\ (shell linter), lynx\ (static text
                        browser), cmatrix\ (static terminal animation), bwrap\
                        (static sandbox helper), zstd\ (compressor for Windows
                        and static Linux x64), mtr\, nmap\, and testssl\
                        (network diagnostics).
  content\README.txt    Per-folder contents, sizes, SHA-256 hashes, and
                        re-verify notes.

CHECKSUMS
  content\README.txt is the verification sheet for the downloaded and
  locally built payloads. Each catalog entry records its SHA-256 (verified
  this run, or the catalog pin for pinned files; netboot.xyz and the VC++
  Redistributable entries have no pin and show a hash only when they were
  resolved and verified this run), the bytes on disk, and a Re-verify note
  naming the upstream source; entries for hand-placed or locally built
  files record the on-disk SHA-256 and size. Missing files are marked not
  present, and topic READMEs list hashes for multi-file payloads (for
  example, ImgBurn). Hash a file by hand and compare:
    powershell -NoProfile -Command "Get-FileHash <file> -Algorithm SHA256"
    sha256sum <file>                         (Linux)
  Topic READMEs under content\04-etc\ repeat their file names and explain
  whether the hash is a publisher checksum, a GitHub asset digest, or a
  first-download pin.
  Tools:
  - ventoy\ventoy-*-windows.zip (kept unless -CleanDownloads) is checked
    against the sha256.txt asset on the Ventoy GitHub release before
    Ventoy2Disk.exe is extracted.
  - tools\Tiny11Builder-*-win-x64.zip is checked against its published
    .sha256 sidecar before extraction.
  - tools\rufus-*.exe, tools\Fido.ps1, tiny11maker.ps1, autounattend.xml,
    and oscdimg.exe have no published checksum in the script; review them
    before running them elevated and compare with the upstream release or
    publisher page when available.
  - content\03-Installers\Win11_*.iso or en-us_windows_11_*.iso is not
    hash-verified in the catalog because Microsoft links expire;
    content\README.txt records its on-disk SHA-256 at write time.
    tiny11.iso is built locally and gets the same on-disk hash entry.

WINDOWS 11 ISO
  Resolved in English (en-US) through Fido headless. Microsoft links expire,
  so it is kept without hash verification. If Fido is blocked, download from
  https://www.microsoft.com/en-US/software-download/Windows11 by hand and
  place the file (Win11_*.iso or en-us_windows_11_*.iso) into
  content\03-Installers\.
  TIP: visit https://massgrave.dev/ for third party download

TINY11 BUILD
  Produces content\03-Installers\tiny11\tiny11.iso from the official ISO.
  (iso filename is always tiny11.iso. the base image comes from Windows iso in ..\)
  Needs -Elevate (inline sudo pre-enabled) or an elevated shell.
  See tools\tiny11builder\ for the builder files used.

IMGBURN (OPTICAL MEDIA)
  content\04-etc\imgburn\bin\ImgBurn.exe burns ISO images to CD/DVD/BD and
  creates images from discs. Start it through "ImgBurn Portable.cmd": that
  keeps settings in bin\ImgBurn.ini and writes nothing to the PC. The vendor
  installer is not shipped; its OpenCandy offer never runs.

FIREFOX ESR (OFFLINE)
  content\04-etc\firefox\Firefox Setup <version>.exe is the en-US x64 ESR
  installer. Tiny11 removes Edge and WebView2; Firefox ESR supplies the
  browser (but not WebView2). The script resolves the current ESR live and
  verifies Mozilla's SHA256SUMS; a pinned ESR release is the fallback when
  that metadata or checksum lookup fails. Re-run online for a newer ESR.

PROGRAMMING ENVIRONMENTS
  content\04-etc\golang\ and nodejs\ carry portable x64 Go and Node.js LTS
  toolchains for Windows and Linux. Extract the archive and add its bin
  folder to PATH; each README has the exact commands.

CURL (STATIC BUILDS) AND BUSYBOX
  content\04-etc\curl\ carries static cURL 8.24.0 for Windows x64/ARM64 and
  Linux x64/arm64 as .tar.xz archives (scp/sftp, HTTP/2, HTTP/3, an
  embedded CA bundle). Windows 11 22H2 and later open them with the
  built-in tar.exe (tar --version lists liblzma); Windows 10 and Windows 11
  21H2 use 7za from content\04-etc\7zip\ (32-bit tools: not on a 64-bit Windows PE
  without 32-bit support; see content\04-etc\curl\README.txt).
  Linux uses tar with xz. If xz is missing, use tar and gzip to unpack
  the matching static BusyBox (x86_64 or aarch64) in content\04-etc\busybox\,
  then use BusyBox tar to extract curl. See also mtr\,
  testssl\ (Linux Bash), and nmap\ under content\04-etc\. Each README has the
  exact commands.

TERMINAL EDITOR AND MULTIPLEXER
  content\04-etc\edit\ carries Microsoft Edit $($script:EditVersion) as a Windows x64 ZIP
  (edit.exe plus debug symbols) and a Linux x86-64 GNU tarball (one
  dynamically linked edit binary; ICU is optional at runtime). No installer
  is needed. content\04-etc\tmux\ carries tmux 3.8a as an official static
  Linux x86-64 binary from tmux/tmux-builds. Each README has the exact
  commands and SHA-256 values.

RESOURCE MONITOR (BTOP)
  content\04-etc\btop\ carries btop++ 1.4.8 as an official static musl Linux
  x86-64 tarball from aristocratos/btop. It extracts btop/bin/btop, the
  themes, README.md, and LICENSE (Apache-2.0); no installer is needed. The
  static release has no GPU monitoring support, and btop has no native
  Windows build. See its README for commands and the SHA-256 value.

FILE LISTER (EZA)
  content\04-etc\eza\ carries eza 0.23.5 as a Windows x64 ZIP (one eza.exe,
  GNU build) and a Linux x86-64 static musl tarball (one eza executable).
  It is a modern replacement for ls with colors, icons, Git status, and
  tree views; no installer is needed. See its README for commands and the
  SHA-256 values.

RECURSIVE SEARCH (RIPGREP)
  content\04-etc\ripgrep\ carries ripgrep 16.0.0 as a Windows x64 MSVC ZIP
  and a Linux x86-64 static musl tarball, with the release's .sha256
  sidecars saved beside them. Each archive extracts rg, README/docs, shell
  completions, and license files. The tool recursively searches for regex
  patterns while respecting .gitignore; no installer is needed. See its
  README for commands and the SHA-256 values.

FILE VIEWER (BAT)
  content\04-etc\bat\ carries bat 0.27.0 as a Windows x64 MSVC ZIP and a
  Linux x86-64 static musl tarball. Each archive extracts bat, README/docs,
  a man page, shell completions, and dual license files. It is a cat(1)
  clone with syntax highlighting, Git integration, line numbers, and
  automatic paging. The MSVC build statically links the CRT. See its README
  for commands and the SHA-256 values.

COMPRESSOR (ZSTD)
  content\04-etc\zstd\ carries zstd 1.6.0: the official Windows x64 ZIP
  (zstd.exe plus libzstd DLL/static libraries, headers, and examples) and a
  static musl Linux x86-64 build from thejjw/zstd-static because upstream
  publishes no Linux binary. zstd compresses and decompresses .zst; the
  Windows build supports .zst, .gz, and .lz4 (no .xz), and the Linux build
  adds .xz. Upstream is dual-licensed BSD-3-Clause/GPL-2.0, and v1.6.0 is a
  security release. See its README for commands and the SHA-256 values.

REMOTE DESKTOP (VNC)
  content\04-etc\tigervnc\ has the cross-platform viewer and Linux X11 server.
  content\04-etc\ultravnc\ has the Windows server and viewer, portable ZIP plus
  x64 installer. Use the UltraVNC viewer for UltraVNC/DSM/Repeater; use
  TigerVNC viewer for Linux/TLS. VNC is unencrypted unless TLS, DSM, or a
  tunnel is used. Prefer built-in RDP (mstsc) when the target edition supports it.

LOCAL LLM (OFFLINE)
  content\04-etc\llamafile\ runs a language model on the PC with no install and
  no network: llamafile.exe -m Bonsai-8B.llamafile is the default (about
  1.2 GB, any AVX x86-64 PC with 4 GB of RAM). Use LFM3-VL-2B (2.42 GB)
  for screenshots and OCR. Gemma 4 E4B is the mid-size
  option (about 6.7 GB, about 8 GB of RAM or VRAM); Ternary Bonsai 2.5 27B is
  a 27B ternary reasoning/vision model (about 8.1 GB, about 10 GB of RAM or
  RAM + VRAM; stock llamafile 0.10.7 runs it, and Windows uses llamafile.exe
  with bundle@gguf members); Qwen4-35B-A3B is the large option (about
  36.1 GB, about 40 GB of RAM or RAM + VRAM; Windows runs it through
  llamafile-qwen4.exe). The topic README has the Windows and Linux commands,
  the Vulkan notes, and the antivirus caveat.

CODING AGENT (PI, OFFLINE)
  content\04-etc\pi\ carries the pi coding agent for Windows x64 and Linux
  x86-64 plus helper scripts that find or start a local OpenAI-compatible
  server (llamafile from content\04-etc\llamafile\, llama.cpp, Ollama, LM
  Studio, or a LAN server), write pi's model settings into a portable
  pi-data folder, and run pi with its startup network requests turned off:
    .\pi-local.ps1 -StartLlamafile Bonsai-8B.llamafile   (Windows)
    bash ./pi-local.sh --start-llamafile Bonsai-8B.llamafile   (Linux)
  pi runs the shell commands the model asks for. Agent work needs a strong
  model and a fast prompt path (Qwen4-35B-A3B with a GPU); Bonsai-8B on a
  CPU only proves the setup. The topic README has the details.

DOWNLOAD UTILITY (ARIA2)
  content\04-etc\aria2\ carries aria2 1.37.0: the official Windows x64 ZIP
  (aria2c.exe plus docs) and the static Linux x86-64 musl build from
  thejjw/aria2-static, because upstream aria2/aria2 publishes no Linux
  binary. aria2 handles HTTP/HTTPS, FTP, SFTP, BitTorrent, and Metalink with
  segmented resumable downloads. The official Windows build uses native
  Windows TLS/system roots (no CA bundle needed; TLSv1.3 does not work); the
  Linux static archive links OpenSSL 3.5.10, includes ca-certificates.crt,
  licenses, and build notes, and makes a missing legacy provider non-fatal
  (RC4 BitTorrent MSE unavailable). Prefer a distro aria2 package for HTTPS
  when available. The topic README has the commands and integrity notes.

ARIA2-NEXT
  content\04-etc\aria2-next\ carries separate Windows and Linux executables
  for x64 and ARM64 from AnInsomniacy/aria2-next. Linux needs glibc 2.35
  or newer. On older x64 rescue systems use the static build in aria2\.

JSON PROCESSOR (JQ)
  content\04-etc\jq\ carries official jq 1.8.2 Windows x64 and static Linux
  x64 executables with the release's sha256sum.txt sidecar. Run jq.exe or
  chmod +x jq-linux-amd64; filter JSON from files or pipes; MIT license.

SHELL LINTER (SHELLCHECK)
  content\04-etc\shellcheck\ carries official ShellCheck 0.12.0 as a Windows
  x64 ZIP and a static Linux x86-64 tar.gz. Use shellcheck script.sh to
  analyze shell scripts; GPL-3.0 license; no installer.

TEXT BROWSER (LYNX)
  content\04-etc\lynx\ carries the static Linux x86-64 musl lynx 2.9.3 build
  from thejjw/lynx-static. Upstream lynx stable 2.9.3 publishes source
  tarballs only and the official site has no current Linux or Windows
  binary. The archive includes lynx, lynx.cfg, lynx.lss, ca-certificates.crt,
  and run-lynx; the wrapper sets LYNX_CFG and SSL_CERT_FILE. The raw binary
  still needs -cfg=<file> or LYNX_CFG or it exits 1 looking for
  /etc/lynx/lynx.cfg; interactive use also needs TERM and terminfo. Verify
  the hash or prefer a distro package for regular use.

TERMINAL TOOLS (CMATRIX, BUBBLEWRAP)
  content\04-etc\cmatrix\ carries the third-party StaticHub static cmatrix
  2.0 (upstream publishes source only) for the terminal Matrix animation.
  content\04-etc\bwrap\ carries the static Linux x86-64 musl bubblewrap
  0.13.1 build from thejjw/bubblewrap-static. Upstream bubblewrap is
  0.13.1 and source-only; setuid mode was removed in v0.12.0, so bwrap
  needs unprivileged user namespaces and this build uses no setuid or file
  capabilities. A distro package is preferable for security-sensitive use.

ARCHIVE TOOL (BSDTAR)
  content\04-etc\libarchive\ carries bsdtar, bsdcpio, bsdunzip, and bsdcat for
  Windows, built by the libarchive project's own CI. bsdtar reads tar, zip,
  cpio, rar, iso, cab, lha, and more, and writes tar, zip, cpio, and plain
  iso. Windows 10 1803+ also ships bsdtar as C:\Windows\System32\tar.exe.
  The topic README has the commands and the Visual C++ runtime caveat.

VISUAL C++ RUNTIME (OFFLINE)
  content\04-etc\vcredist\ carries the latest Microsoft Visual C++ v14
  Redistributable for x64 and x86: the runtime (vcruntime140.dll,
  msvcp140.dll) that MSVC-built tools need, content\04-etc\libarchive\ included. Each
  file is verified against the SHA-256 in Microsoft's own permalink redirect
  and its Microsoft signature. Install with the sheet's /install /quiet
  /norestart command (needs admin).
"@
}

# Contents of content\. {0} is replaced with one block per catalog row:
# project blurb, release, size, the SHA-256 known at write time, and how
# to re-verify. Hashes recorded here are a cheap local integrity check:
# compare with Get-FileHash before trusting a file, and re-check against
# the upstream source (the Re-verify line) when freshness matters.
function Get-ContentReadmeTemplate {
    param([string]$WrittenUtc, [string]$RunStartedUtc = '')
    @"
RECOVERY CONTENT SET
=====================
Run started: $RunStartedUtc
Grouped for a Ventoy USB: copy these files onto the Ventoy drive and boot.
This file was written $WrittenUtc.
Each entry below names the file, what it is, and the SHA-256 recorded when
this file was written. To verify a file cheaply, hash it locally:

  powershell -NoProfile -Command "Get-FileHash <file> -Algorithm SHA256"

and compare with the SHA-256 below. To confirm it is still current,
follow the Re-verify note for that entry.

{0}

FOLDERS
  01-Network\    Small network-boot images and bootloaders.
  02-Rescue\     Offline-capable rescue and imaging environments.
  03-Installers\ Installer ISOs, including Windows 11 and tiny11\.
  04-etc\        Post-boot utilities by topic: copyparty\, cyberduck\,
                 firefox\, fonts\, golang\, imgburn\, llamafile\, nodejs\,
                 pi\, python\, tigervnc\, ultravnc\, 7zip\, putty\, tabby\,
                 motty\, winscp\, sysinternals\, libarchive\, vcredist\, curl\, busybox\,
                 edit\, tmux\, btop\, eza\, ripgrep\, bat\, aria2\, aria2-next\, jq\,
                 shellcheck\, lynx\, cmatrix\, bwrap\, zstd\, mtr\, nmap\,
                 testssl\.

NOTES
  - Ventoy itself is a tool, not an ISO: see ..\ventoy\Ventoy2Disk.exe.
  - Windows and Tiny11 ISOs usually need Secure Boot off (or Ventoy's key
    enrolled); test before relying on them.
  - netboot.xyz needs a working network connection to be useful.
"@
}

# Usage sheet for content\04-etc\copyparty\. Commands show the safe form: account,
# explicit bind address, read-only source, separate writable folder, and the
# index moved off read-only media.
function Get-CopypartyReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
COPYPARTY - portable file server
================================
{HEADER}

FILES
  copyparty-sfx.py  Linux / macOS. Needs Python 2 or 3 (live images usually
                    have python3).
  copyparty.exe     Windows 8+ x64. Unsigned; Windows 8 also needs the Visual
                    C++ 2015 redistributable, Windows 10/11 do not.
  .release          Tag of the last release lookup; used to discard stale
                    .partial files when the release changes.

SAFE START (replace the address, paths, and password)
  Linux/macOS (sh/bash):
    python3 copyparty-sfx.py -p 3923 -i 192.168.1.10 -a admin:change-me \
      -v /mnt/data:data:r,admin -v /mnt/incoming:incoming:w,admin --hist /tmp/copyparty
  Windows (cmd.exe):
    copyparty.exe -p 3923 -i 192.168.1.10 -a admin:change-me ^
      -v C:\data:data:r,admin -v C:\incoming:incoming:w,admin --hist "%TEMP%\copyparty"
  Windows (PowerShell):
    .\copyparty.exe -p 3923 -i 192.168.1.10 -a admin:change-me `
      -v 'C:\data:data:r,admin' -v 'C:\incoming:incoming:w,admin' --hist "$env:TEMP\copyparty"

  Then browse to http://192.168.1.10:3923/data/ or /incoming/ and log in.

  Windows without Python: extract PYEMBED from ..\python\ into a writable
  folder such as $env:TEMP\pyembed, then run from this folder with the same
  safe arguments as above, only the interpreter differs:
    & "$env:TEMP\pyembed\python.exe" .\copyparty-sfx.py -p 3923 -i 192.168.1.10 `
      -a admin:change-me -v 'C:\data:data:r,admin' `
      -v 'C:\incoming:incoming:w,admin' --hist "$env:TEMP\copyparty"
  That runtime is a PSF-signed binary, unlike this unsigned copyparty.exe, so
  SmartScreen may treat it better. The embeddable build has no pip, venv, or
  tkinter.

INTEGRITY
  SHA-256 comes from the GitHub release asset digest; the content README records
  the verified hash. Check a file with:
    Get-FileHash .\copyparty.exe -Algorithm SHA256
    Get-FileHash .\copyparty-sfx.py -Algorithm SHA256
  and compare with ..\..\README.txt or the GitHub release digest.

WARNING
  Starting it with no arguments shares the current folder read/write with
  everyone on every interface, port 3923. Always pass -a, -v, and -i.
  copyparty.exe has no code signature; expect SmartScreen and Windows
  Firewall prompts. Windows PE (Hiren's BootCD PE) is not supported.

NOTES
  - Volume syntax is -v SRC:DST:PERMS; each folder needs a distinct DST.
    r=read, w=write, m=move, d=delete; add a user to restrict, e.g. r,admin.
  - .hist holds the index and thumbnails; --hist keeps it off the USB.
  - Keep the USB mount read-only in -v unless you intend to write to it.
'@
    return Add-TopicReadmeHeader -Text $text.Replace('PYEMBED', $script:FilePythonEmbed) -Meta (Get-CopypartyReadmeMeta) -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline Python sheet for content\04-etc\python\. Filenames come from the shared
# constants so a version bump is one edit point; the commands are the safe
# per-user form (no Store alias, no file associations, no shortcuts).
function Get-PythonReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
PYTHON FOR WINDOWS (offline)
============================
{HEADER}

FILES
  PYINST          Full installer for Windows 10/11 x64.
  PYEMBED         Extract-and-run runtime, no installation.
  Linux live images normally ship python3; nothing here is needed there.

INSTALL (per-user, no admin; explicit target keeps the path predictable)
  cmd.exe:
    start "" /wait PYINST /quiet /log "%TEMP%\py-install.log" ^
      InstallAllUsers=0 TargetDir="%LOCALAPPDATA%\Programs\Python\Python315" ^
      Include_launcher=0 PrependPath=0 Include_test=0 AssociateFiles=0 Shortcuts=0
    echo %ERRORLEVEL%
  PowerShell:
    $installArgs = "/quiet /log `"$env:TEMP\py-install.log`" InstallAllUsers=0 " +
      "TargetDir=`"$env:LOCALAPPDATA\Programs\Python\Python315`" " +
      "Include_launcher=0 PrependPath=0 Include_test=0 AssociateFiles=0 Shortcuts=0"
    (Start-Process -Wait -PassThru -FilePath .\PYINST -ArgumentList $installArgs).ExitCode
  Run the result as %LOCALAPPDATA%\Programs\Python\Python315\python.exe, or add
  that folder to PATH yourself. With PrependPath=0 and Include_launcher=0, a
  bare "python" still opens the Microsoft Store alias.
  All-users install: from an elevated shell, InstallAllUsers=1 and a TargetDir
  under Program Files. Uninstall the same scope with PYINST /quiet /uninstall.

EMBEDDABLE (no installer)
  The zip cannot run in place. Extract PYEMBED into a writable folder (for
  example %TEMP%\pyembed, or a folder on the stick), then from that folder run:
    .\python.exe C:\path\to\yourscript.py
  PowerShell does not look in the current folder for python.exe, and a bare
  "python" still opens the Store alias. The build includes sqlite3 and ssl but
  no pip, venv, or tkinter. Its ._pth file keeps the script's own folder off
  sys.path, so use the full installer for anything that imports modules stored
  beside it. It does run copyparty-sfx.py from ..\copyparty\, which is a
  PSF-signed-binary alternative to the unsigned copyparty.exe.

INTEGRITY
  The prep script pins SHA-256 for both files and ..\..\README.txt records
  the verified values. Check by hand:
    Get-FileHash .\PYINST -Algorithm SHA256
    Get-FileHash .\PYEMBED -Algorithm SHA256
  python.org publishes SPDX sidecars (PYINST.spdx.json and
  PYEMBED.spdx.json); their CPython package entry carries the same hash.
  The independent check is Authenticode:
  Get-AuthenticodeSignature on the installer, and on python.exe inside the zip,
  should report Valid with the Python Software Foundation as signer. Sigstore
  bundles are published next to each artifact. Use -Prune to remove
  obsolete tracked Python downloads after a version bump.

NOTES
  - x64 builds run on Windows 11 ARM through emulation; 32-bit Windows is out
    of scope. Python 3.15 supports Windows 10 and newer; use 3.12 for 8.1.
  - WinPE is not supported (untested).
'@
    return Add-TopicReadmeHeader -Text $text.Replace('PYINST', $script:FilePythonInstaller).Replace('PYEMBED', $script:FilePythonEmbed).Replace('PYVER', $script:PyVersion) -Meta (Get-TopicReadmeMeta -Topic 'python') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline 7-Zip sheet for content\04-etc\7zip\. Filenames come from the shared
# constants so a version bump is one edit point; the install form needs admin,
# so the portable 7za path is documented next to it.
function Get-SevenZipReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
7-ZIP FOR WINDOWS (offline)
===========================
{HEADER}

FILES
  7ZINST    x64 installer, about 1.6 MB. Installs and elevates itself.
  7ZEXTRA   portable extras archive, about 1.7 MB; contains 7za.exe.
  7ZR       bootstrap extractor, about 600 KB; reads .7z only.

INSTALL (needs admin; /S does not suppress UAC)
  cmd.exe:
    start "" /wait 7ZINST /S
    echo %ERRORLEVEL%
  PowerShell:
    (Start-Process -Wait -PassThru .\7ZINST '/S').ExitCode
  Default target is C:\Program Files\7-Zip. From a normal shell the installer
  raises a UAC prompt, and a standard user needs admin credentials. To change
  the target, append /D=<dir> as the last parameter (see the 7-Zip FAQ).
  Uninstall from an elevated shell:
    cmd.exe:    "%ProgramFiles%\7-Zip\Uninstall.exe" /S
    PowerShell: & "$env:ProgramFiles\7-Zip\Uninstall.exe" /S

PORTABLE (no admin; no install)
  cmd.exe:
    7ZR x 7ZEXTRA "-o%TEMP%\7za"
    "%TEMP%\7za\7za.exe" x archive.zip
  PowerShell:
    .\7ZR x .\7ZEXTRA "-o$env:TEMP\7za"
    & "$env:TEMP\7za\7za.exe" x archive.zip
  7za handles 7z, xz, bzip2, gzip, tar, and zip; no RAR, no ISO, and no
  Explorer context menu.

INTEGRITY
  SHA-256 is pinned in the prep script from the GitHub release digest. For the
  installer, that digest also equals the winget 7zip.7zip InstallerSha256 and
  the bytes served by 7-zip.org. The installer and the portables are unsigned:
  Authenticode reports NotSigned, which is expected; the hash is the check.
  7ZEXTRA and 7ZR are GitHub-only. ..\..\README.txt records the verified
  values. Check by hand:
    Get-FileHash .\7ZINST -Algorithm SHA256
    Get-FileHash .\7ZEXTRA -Algorithm SHA256
    Get-FileHash .\7ZR -Algorithm SHA256

NOTES
  - Check 7-zip.org for a newer build before installing on a networked PC; the
    hash is pinned to 7ZVER. Use -Prune to remove obsolete tracked downloads
    after re-pinning.
  - x64 runs on Windows 11 ARM through emulation, but the Explorer context menu
    may not appear in ARM64 Explorer.
  - License: LGPL-2.1-or-later with the unRAR restriction, plus BSD 3-clause
    parts. The installer carries the license text.
  - winget alternative (needs App Installer and network):
    winget install --id 7zip.7zip -e --accept-package-agreements --accept-source-agreements
'@
    return Add-TopicReadmeHeader -Text $text.Replace('7ZINST', $script:FileSevenZipInstaller).Replace('7ZEXTRA', $script:FileSevenZipExtra).Replace('7ZR', $script:FileSevenZipBootstrap).Replace('7ZVER', $script:SevenZipVersion) -Meta (Get-TopicReadmeMeta -Topic '7zip') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline extraction and integrity checks for the Sysinternals bundle.
function Get-SysinternalsReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @"
SYSINTERNALS SUITE FOR WINDOWS (offline)
========================================
{HEADER}

INTEGRITY
  Get-FileHash .\$script:FileSysinternals -Algorithm SHA256
  Expected: $script:FileSysinternalsSha256
  Microsoft updates this URL in place. The hash identifies this snapshot.

QUICK START (PowerShell, Windows x64)
  Expand-Archive .\$script:FileSysinternals -DestinationPath .\bin
  Run the commands below from this folder, not from bin. Review the license
  prompt on first use. Approve elevation only for tools you intend to run.
  These steps inspect the running Windows system, not a mounted Windows disk.

FIND WHAT IS LOCKING A FILE (Process Explorer)
  .\bin\procexp64.exe
  Press Ctrl+F, enter a distinctive part of the file path, and click Search.
  Select a result to locate the owning process. Save work and close that
  application normally, then retry the file operation. Do not force-close
  handles: the application may lose data.

TROUBLESHOOT A SLOW SIGN-IN (Autoruns)
  .\bin\Autoruns64.exe
  Wait for scanning to finish. Use File > Save to keep a baseline, then
  open Logon. Check the image path and publisher before changing anything.
  Clear the checkbox for one known nonessential app, sign out and back in,
  and retest. Check the box again to undo. Do not delete entries or disable
  drivers, security software, or unfamiliar services.

TRACE A FAILING APPLICATION (Process Monitor)
  .\bin\Procmon64.exe
  Press Ctrl+E to stop capture, then Ctrl+X to clear old events. Press Ctrl+L,
  set Process Name is your-app.exe (use the actual executable name), choose
  Include, click Add, then OK. Press Ctrl+E to start, reproduce the failure
  once, then press Ctrl+E to stop. Inspect Path and Result near the failure.
  ACCESS DENIED can indicate a permissions issue; NAME NOT FOUND alone is
  often a normal lookup. Use File > Save to save displayed events as PML.
  Keep captures short and private: logs can contain user names and paths.
"@
    return Add-TopicReadmeHeader -Text $text -Meta (Get-TopicReadmeMeta -Topic 'sysinternals') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline PuTTY sheet for content\04-etc\putty\. One portable zip keeps the tools
# together with no install, PATH, or Start-menu changes; PuTTY still writes its
# own HKCU settings and seed file, and -cleanup removes them.
function Get-PuttyReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
PUTTY FOR WINDOWS (offline)
===========================
{HEADER}

FILES
  PUTTYZIP   portable bundle, about 3.9 MB; all tools, no installer.
  PUTTYSUMS  official checksums; GPG-signed upstream.

USE (no install, no admin)
  Extract beside this file:
    PowerShell:  Expand-Archive .\PUTTYZIP -DestinationPath .\bin
    Explorer:    right-click PUTTYZIP, choose Extract All, target .\bin
  Then run:
    .\bin\PUTTY.EXE
    .\bin\PLINK.EXE -V
  No install, PATH, or Start-menu changes. PuTTY still writes host keys and
  saved sessions to HKCU\Software\SimonTatham\PuTTY and a seed file to
  %LOCALAPPDATA%\PUTTY.RND by default. If PuTTY was never installed or used on
  this machine, run this before deleting bin:
    .\bin\PUTTY.EXE -cleanup
  It removes ALL of the current user's PuTTY settings, including saved
  sessions and known host keys from any installed copy (after a confirmation
  prompt). Skip it if PuTTY was already in use here.

TOOLS
  PUTTY.EXE    SSH, telnet, and serial GUI client (saved sessions).
  PLINK.EXE    Scripted SSH, suitable for batch files.
  PSCP.EXE     SCP file copy; PSFTP.EXE is the SFTP counterpart.
  PUTTYGEN.EXE Key generation; PAGEANT.EXE holds keys for the session.
  PUTTY.CHM    Built-in help.

INTEGRITY
  SHA-256 is pinned from the official sha256sums. Check by hand with
    Get-FileHash .\PUTTYZIP -Algorithm SHA256
  and compare with the w64/putty.zip line in PUTTYSUMS (the file is stored as
  PUTTYZIP, so the saved name will not match the line). The executables are
  Authenticode-valid with Simon Tatham as signer. The sums file's GPG signature
  and the release key are not staged; fetch both from the release page online
  if you need that check. On the first connection, compare the host-key
  fingerprint through a second channel.

NOTES
  - Telnet is plaintext; prefer SSH when the peer supports it.
  - Serial mode needs the COM port number (Device Manager, or the adapter's
    documentation); 115200 8N1 is a common default.
  - x64 runs on Windows 11 ARM through emulation; WinPE is untested.
  - MIT licensed. Use -Prune to remove obsolete tracked PuTTY downloads.
  - For GUI transfers and synchronize, see the WinSCP sheet in ..\winscp\;
    PuTTY stays the terminal, serial, and key tool.

'@
    return Add-TopicReadmeHeader -Text $text.Replace('PUTTYSUMS', $script:FilePuttySums).Replace('PUTTYZIP', $script:FilePuttyZip) -Meta (Get-TopicReadmeMeta -Topic 'putty') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline WinSCP sheet for content\04-etc\winscp\. Portable GUI plus scripting for
# SFTP/SCP/FTP/FTPS/WebDAV/S3; no install, and the INI keeps settings on the
# stick instead of the host registry.
function Get-WinScpReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
WINSCP FOR WINDOWS (offline)
============================
{HEADER}

FILES
  WINSZIP   portable package, about 8.4 MB; extracts to about 20 MB.

USE (no install, no admin)
  Extract beside this file:
    PowerShell:  Expand-Archive .\WINSZIP -DestinationPath .\bin
    Explorer:    right-click WINSZIP, choose Extract All, target .\bin
  Write the portable settings before the first run (edit the INI only while
  WinSCP is closed):
    $ini = @(
      '[Configuration\Interface]'
      'RandomSeedFile=%WINSCP_PATH%\winscp.rnd'
      'DDTemporaryDirectory=%WINSCP_PATH%\temp\'
    )
    Set-Content .\bin\WinSCP.ini $ini
  Then start the GUI or the scriptable console:
    .\bin\WinSCP.exe
    .\bin\WinSCP.com /ini=nul /log=%TEMP%\winscp.log /script=job.txt
  WinSCP uses /ini=, /log=, and /script= with an equals sign. With /ini=nul
  there is no host-key cache, so an open command needs
  -hostkey="ssh-ed25519 255 <fingerprint>" in the script.

PROTOCOLS
  SFTP, SCP, FTP, FTPS, WebDAV, and S3; synchronize, resumable transfer queue,
  remote file editing, and drag-and-drop.

PUTTY INTEGRATION
  Import existing PuTTY sessions with Tools > Import Sites. For "Open in PuTTY",
  set Preferences > Integration > Applications > PuTTY/Terminal Client Path to
  %WINSCP_PATH%\..\..\putty\bin\PUTTY.EXE.
  PuTTY remains the terminal/serial/key tool; WinSCP is the file manager.

STORAGE AND CLEANUP
  The INI written in USE keeps the seed and temp files under bin, so the setup
  stays on the stick. Without those settings WinSCP writes winscp.rnd to
  %USERPROFILE% and temporary files to %TEMP%. Relative paths resolve against
  the startup folder, while %WINSCP_PATH% always means the folder holding
  WinSCP.exe.
  If bin is read-only, WinSCP falls back to the registry; create the INI on a
  writable copy instead. Saved sessions, including passwords if you save them,
  live in .\bin\WinSCP.ini on the stick: do not save passwords on shared media,
  and delete bin before handing the stick over. WinSCP.com runs with
  /ini=nul ignore those settings, and /log=%TEMP%\winscp.log writes a session
  log (host names, user names, remote paths) to the host: delete it after
  scripted runs. On the host, Tools > Clean Up
  on the Login dialog removes selected data (INI, registry configuration,
  sites, caches, seed file, temp folders); if WinSCP was already installed on
  this PC, untick the registry entries.

INTEGRITY
  SHA-256 is pinned from the official WinSCP-WINSVER-ReadMe.txt. The zip itself
  is unsigned; WinSCP.exe and WinSCP.com inside are Authenticode-valid with
  Martin Prikryl as signer. Check by hand with
    Get-FileHash .\WINSZIP -Algorithm SHA256
  and compare with the release ReadMe at winscp.net or ..\..\README.txt.

NOTES
  - GPLv3. The x86 portable build runs on x64 and on Windows 11 ARM through
    emulation; WinPE is untested.
  - Check winscp.net for a newer build. Use -Prune to remove obsolete
    tracked WinSCP archives after a version bump.

'@
    return Add-TopicReadmeHeader -Text $text.Replace('WINSZIP', $script:FileWinScpPortable).Replace('WINSVER', $script:WinScpVersion) -Meta (Get-TopicReadmeMeta -Topic 'winscp') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline Cyberduck sheet for content\04-etc\cyberduck\. Windows needs an installer
# (no portable build); macOS builds and the Windows/macOS duck CLI exist
# upstream but are not stored here; the Linux x86_64 deb/rpm packages are.
function Get-CyberduckReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
CYBERDUCK AND DUCK (offline)
============================
{HEADER}

FILES
  CYBERINSTALLER   Windows x64 GUI installer, about 169 MB.
  CYBERDEB         Linux x86_64 Debian/Ubuntu package, about 108 MB.
  CYBERRPM         Linux x86_64 Fedora/Rocky package, about 108 MB.

INSTALL
  Double-click CYBERINSTALLER and follow the wizard. For an unattended
  install, run:
    .\CYBERINSTALLER /s
  Windows 10 64-bit or later. Uninstall from Settings > Apps.
  Cyberduck publishes no portable Windows build: this is an installer, not an
  extract-and-run tool. A macOS build and the Windows/macOS duck CLI are on
  the download page; Linux uses the packages below.

LINUX CLI
  Both packages bundle their own Java runtime and require glibc. Install on
  Debian or Ubuntu:
    sudo apt install ./CYBERDEB
    duck --version
  Install on Fedora or Rocky (repos off so it works offline):
    sudo dnf install --disablerepo='*' ./CYBERRPM
    duck --version
  If dnf is unavailable or fails, use rpm directly:
    sudo rpm -ivh ./CYBERRPM
    duck --version
  To run the deb without installing on any x86_64 Linux (binutils provides
  ar; tar needs zstd only when the member is data.tar.zst):
    d=$(mktemp -d "$HOME/duck.XXXXXX"); cd "$d"
    ar x /path/to/CYBERDEB
    tar -xf data.tar.*
    ./opt/duck/bin/duck --version
  The launcher finds its libraries relative to bin/duck, so the extracted
  opt/duck tree is relocatable. These packages are x86_64 only; arm64 builds
  are on the GitHub release page.

PROTOCOLS
  SFTP, FTP/FTPS, WebDAV, S3, Azure Blob, Backblaze B2, Google Drive, Dropbox,
  OneDrive, SharePoint, and OpenStack Swift; bookmarks, synchronize, and a
  transfer queue.

COMPARED WITH WINSCP
  WinSCP in ..\winscp\ is portable and Windows-only, with WinSCP.com scripting.
  Cyberduck's GUI needs an install but adds cloud backends and runs on macOS;
  the bundled duck CLI covers Linux. Use WinSCP for a no-install Windows
  transfer; use Cyberduck when you need the cloud services.

INTEGRITY
  The Windows installer's SHA-256 is pinned from the official cyberduck.io
  download page and matches the GitHub release asset digest; the installer is
  Authenticode-valid with iterate GmbH as signer. Check it with
    Get-FileHash .\CYBERINSTALLER -Algorithm SHA256
    Get-AuthenticodeSignature .\CYBERINSTALLER
  and compare with CYBERPAGE.
  The two duck packages are pinned from the GitHub release asset digests,
  which are also recorded in content\README.txt. Check them on Linux with
    sha256sum CYBERDEB CYBERRPM

NOTES
  - GPLv3. The app shows a donation prompt; a contributor key or a store
    purchase disables it.
  - The Microsoft Store build is not an offline file; this installer is.
  - Use -Prune to remove obsolete tracked Cyberduck and duck packages.

'@
    return Add-TopicReadmeHeader -Text $text.Replace('CYBERINSTALLER', $script:FileCyberduckInstaller).Replace('CYBERDEB', $script:FileCyberduckDuck).Replace('CYBERRPM', $script:FileCyberduckDuckRpm).Replace('CYBERPAGE', $script:CyberduckDownloadPage) -Meta (Get-TopicReadmeMeta -Topic 'cyberduck') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline Tabby sheet for content\04-etc\tabby\. Windows portable zip plus Linux
# deb/rpm; the Linux tarball and AppImage are deliberately not stored.
function Get-TabbyReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
TABBY TERMINAL (offline)
========================
{HEADER}

FILES
  TABBYZIP   Windows x64 portable zip, about 177 MB; extracts to about 481 MB.
  TABBYDEB   Debian/Ubuntu x64 package, about 124 MB.
  TABBYRPM   Fedora/RHEL/Rocky x64 package, about 108 MB.

WINDOWS PORTABLE
  Extract into .\bin:
    PowerShell:  Expand-Archive .\TABBYZIP -DestinationPath .\bin
    Explorer:    right-click TABBYZIP, choose Extract All, target .\bin
  Create the portable data folder before the first run:
    New-Item .\bin\data -ItemType Directory
  Then start:
    .\bin\Tabby.exe
  Without data, Tabby writes configuration under %APPDATA%. With it,
  configuration and host lists stay on the stick. Remembered passwords go to
  Windows Credential Manager unless Tabby's encrypted vault is enabled: do
  not save passwords on shared media, and delete data before handing the
  stick over. The setup .exe is not stored here; this zip is the portable
  build.

LINUX
  Debian/Ubuntu:
    sudo apt install ./TABBYDEB
    tabby --no-sandbox
  Fedora/Rocky (repos off so a local install works offline):
    sudo dnf install --disablerepo='*' ./TABBYRPM
    tabby --no-sandbox
  If dnf is unavailable and gnome-keyring is already installed:
    sudo rpm -ivh ./TABBYRPM
  With no offline gnome-keyring, rpm -ivh --nodeps installs anyway, but
  Tabby's encrypted secret storage may not work. Do not treat rpm as a
  generic rescue for missing dependencies.
  The deb writes /usr/bin/tabby as a wrapper that adds --no-sandbox; the RPM
  links /usr/bin/tabby straight to /opt/Tabby/tabby, so pass --no-sandbox
  yourself on a live root session. The desktop entry already uses the flag.
  Runtime needs GTK3, NSS/NSPR, GBM, ALSA, ATK, CUPS, D-Bus, and xkbcommon.
  On Debian/Ubuntu the declared dependencies omit libgbm1 and the ALSA
  library; when Tabby reports a missing library, install:
    sudo apt install libgbm1 libasound2t64 libgtk-3-0t64
  (Debian 12 / Ubuntu 22.04 and older use libasound2 and libgtk-3-0.)
  Fedora/Rocky equivalents are mesa-libgbm, alsa-lib, and gtk3.
  A minimal live system may install the package but still need these from
  the distro media before Tabby starts.

SCOPE
  SSH, telnet, serial, and local shells, with split panes and saved sessions.
  SSH tabs include an interactive SFTP panel. Zmodem works in SSH, telnet,
  and serial tabs when the remote side has lrzsz (sz/rz). Not a replacement
  for scripted transfer (PuTTY's pscp/psftp, WinSCP.com) or for puttygen and
  Pageant; see ..\putty\ and ..\winscp\.

INTEGRITY
  SHA-256 values come from the GitHub release asset digests and are also
  recorded in content\README.txt. Check on Windows:
    Get-FileHash .\TABBYZIP -Algorithm SHA256
    Get-AuthenticodeSignature .\bin\Tabby.exe
  and on Linux:
    sha256sum TABBYDEB TABBYRPM
  The zip itself is unsigned; Tabby.exe inside is Authenticode-valid with
  Eugen Pankov Softwareentwicklung as signer. The Linux packages are
  unsigned.

NOTES
  - MIT licensed. Electron app: needs a desktop session, not WinPE or a
    text-only console.
  - The Linux .tar.gz and AppImage builds are not stored here; the deb and
    rpm cover the intended package managers.
  - Use -Prune to remove obsolete tracked Tabby downloads.

'@
    return Add-TopicReadmeHeader -Text $text.Replace('TABBYZIP', $script:FileTabbyZip).Replace('TABBYDEB', $script:FileTabbyDeb).Replace('TABBYRPM', $script:FileTabbyRpm) -Meta (Get-TopicReadmeMeta -Topic 'tabby') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline Motty sheet for content\04-etc\motty\. Windows portable zip plus Linux
# deb/rpm packages; the portable vault key sits beside the vault, so say so.
function Get-MottyReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
MOTTY SSH CLIENT (offline)
==========================
{HEADER}

FILES
  MOTTYZIP   Windows x64 portable zip, about 31 MB; extracts to about 83 MB.
  MOTTYDEB   Debian/Ubuntu x64 package, about 30 MB.
  MOTTYRPM   Fedora/RHEL/Rocky x64 package, about 30 MB.

WINDOWS PORTABLE
  Extract into .\bin:
    PowerShell:  Expand-Archive .\MOTTYZIP -DestinationPath .\bin
    Explorer:    right-click MOTTYZIP, choose Extract All, target .\bin
  Then start:
    .\bin\motty.exe
  Keep motty.exe, conpty, and motty-data together. The motty-data folder
  ships in the zip and is what makes this copy portable: hosts, settings,
  known hosts, and saved passwords stay in it. Without it, Motty uses
  %APPDATA%\motty.
  The key to saved passwords is motty-data\vault.key, right beside them, so
  anyone who can copy the folder can read the passwords. Do not save
  passwords on shared media, and delete motty-data\ contents before handing
  the stick over (keep the empty folder so the copy stays portable).
  Needs Windows 8 / Server 2012 or later; local shells need Windows 10 1809
  or later. If the window fails to draw, skip the graphics driver:
    $env:VIVA_SOFTWARE_RENDERING = '1'; .\bin\motty.exe

LINUX
  Debian/Ubuntu:
    sudo apt install ./MOTTYDEB
  Fedora/Rocky (repos off so a local install works offline):
    sudo dnf install --disablerepo='*' ./MOTTYRPM
  Then start:
    motty
  Both need GTK3, Pango, Cairo, Fontconfig, and libxcb; a desktop install
  normally has them, a minimal live system may need them from distro media.
  Settings live in ~/.config/motty, not on the stick.

SCOPE
  SSH with tabs and split panes, an SFTP panel, port forwarding, and VNC and
  RDP viewers in one window. Imports hosts from OpenSSH config, PuTTY,
  WinSCP, and Tabby. The AI assistant is optional and needs a provider you
  configure. Young project with frequent releases: keep ..\putty\ and
  ..\tabby\ as the fallback.

INTEGRITY
  SHA-256 values come from the GitHub release asset digests and are also
  recorded in content\README.txt. Check on Windows:
    Get-FileHash .\MOTTYZIP -Algorithm SHA256
    Get-AuthenticodeSignature .\bin\motty.exe
  and on Linux:
    sha256sum MOTTYDEB MOTTYRPM
  The zip itself is unsigned; motty.exe inside is Authenticode-valid. The
  signer is a small studio in Wuhan, China, shown in Chinese; the certificate
  is issued by GlobalSign, thumbprint
    9BDEBC3639F18B123C62F2AD24266486B3334508
  The Linux packages are unsigned.

NOTES
  - Apache-2.0 licensed. Needs a desktop session, not WinPE or a text-only
    console.
  - Motty checks dl.motty.page for updates by default, and a portable copy
    can update itself. To stay on the pinned version, turn off Check
    automatically under Settings > About.
  - The setup .exe, ARM64, macOS, .tar.gz, and AppImage builds are not stored
    here.
  - Use -Prune to remove obsolete tracked Motty downloads.

'@
    return Add-TopicReadmeHeader -Text $text.Replace('MOTTYZIP', $script:FileMottyZip).Replace('MOTTYDEB', $script:FileMottyDeb).Replace('MOTTYRPM', $script:FileMottyRpm) -Meta (Get-TopicReadmeMeta -Topic 'motty') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline Go sheet for content\04-etc\golang\. Windows and Linux x64 archives;
# extraction is user-local and the offline toolchain switches are explicit.
function Get-GoReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
GO FOR WINDOWS AND LINUX (offline)
==================================
{HEADER}

FILES
  GOZIP   Windows 10/11 x64 portable toolchain, about 75 MB.
  GOTAR   Linux x64 portable toolchain, about 67 MB.

WINDOWS (no admin)
  Extract into a writable folder, for example C:\Tools (create it first):
    tar -xf .\GOZIP -C C:\Tools
  That creates C:\Tools\go. Add C:\Tools\go\bin to PATH (user), or call
  C:\Tools\go\bin\go.exe directly. Then:
    go version
  Expand-Archive .\GOZIP -DestinationPath C:\Tools is a fallback, but it is
  much slower for the many files in the toolchain. 7za.exe from ..\7zip\ can
  also extract the zip. Remove an old go\ folder before extracting a new
  version; extracting over an existing toolchain can leave a broken mix.

LINUX (no admin for a user-local tree)
    mkdir -p ~/.local
    tar -xzf ./GOTAR -C ~/.local
  That creates ~/.local/go. Add ~/.local/go/bin to PATH, then:
    export PATH="$HOME/.local/go/bin:$PATH"
    go version
  For a system-wide tree, run as root:
    sudo tar -xzf ./GOTAR -C /usr/local
  and add /usr/local/go/bin to PATH.

OFFLINE USE
  The toolchain and standard library build without a network. Modules need
  a proxy or a populated module cache; for vendored source use:
    GOTOOLCHAIN=local GOPROXY=off go build -mod=vendor
  GOTOOLCHAIN=local stops Go from trying to download a newer toolchain named
  by a go.mod; GOPROXY=off makes a missing module fail instead of hanging.

INTEGRITY
  Go publishes SHA-256 for every file at https://go.dev/dl/.
  Windows:
    Get-FileHash .\GOZIP -Algorithm SHA256
  Linux:
    sha256sum ./GOTAR
  Pinned values:
    GOZIP  GOWINHASH
    GOTAR  GOLINHASH
  The archives include LICENSE (BSD-3-Clause).

NOTES
  - x64 only. Windows 11 ARM runs the x64 toolchain through emulation.
  - A live Linux session keeps the extracted tree in RAM; Go needs a few
    hundred MB.
  - Use -Prune to remove obsolete tracked Go archives.
'@
    return Add-TopicReadmeHeader -Text $text.Replace('GOZIP', $script:FileGoWindows).Replace('GOTAR', $script:FileGoLinux).Replace('GOWINHASH', $script:GoWindowsSha256).Replace('GOLINHASH', $script:GoLinuxSha256) -Meta (Get-TopicReadmeMeta -Topic 'golang') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline Node.js LTS sheet for content\04-etc\nodejs\. Windows and Linux x64
# archives; the Linux archive is tar.gz so no xz decompressor is needed.
function Get-NodeReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
NODE.JS LTS FOR WINDOWS AND LINUX (offline)
===========================================
{HEADER}

FILES
  NODEZIP   Windows 10/11 x64 runtime with npm, about 39 MB.
  NODETAR   Linux x64 runtime with npm, about 60 MB.
  NODESUMS  Publisher SHASUMS256.txt for the Linux and Windows files.

The Linux file is .tar.gz on purpose: extraction needs only tar and gzip,
with no separate decompressor.

WINDOWS (no admin)
  Extract into a writable folder, for example C:\Tools (create it first):
    tar -xf .\NODEZIP -C C:\Tools
  That creates C:\Tools\node-vNODEVER-win-x64. Add that folder to PATH, then:
    node --version
    npm --version
  Expand-Archive .\NODEZIP -DestinationPath C:\Tools is a fallback, but it
  is slower for npm's many files. Remove an old node-* folder before
  extracting a new version.

LINUX (no admin for a user-local tree)
  Extract to a writable Linux filesystem, not onto the USB stick:
    mkdir -p ~/.local
    tar -xzf ./NODETAR -C ~/.local
  The archive contains symlinks (bin/npm, bin/npx); extracting onto exFAT or
  FAT can fail or break them. Add the resulting
  ~/.local/node-vNODEVER-linux-x64/bin folder to PATH, then:
    export PATH="$HOME/.local/node-vNODEVER-linux-x64/bin:$PATH"
    node --version
    npm --version
  For a system-wide tree, use /usr/local as root and add its bin folder.
  The official build needs glibc 2.28 or newer; it does not run on musl or
  Alpine.

OFFLINE USE
  The runtime works without a network. npm install still needs a registry
  unless the package cache is already populated:
    npm install --offline
  or carry npm pack tarballs and install from those files.

INTEGRITY
  Node publishes SHASUMS256.txt at https://nodejs.org/dist/vNODEVER/.
  The publisher file is stored here as NODESUMS.
  Windows:
    Get-FileHash .\NODEZIP -Algorithm SHA256
  Linux:
    grep 'NODETAR' NODESUMS
    sha256sum ./NODETAR
  Pinned values:
    NODEZIP  NODEWINHASH
    NODETAR  NODELINHASH
  The archives include LICENSE (MIT); npm is included.

NOTES
  - x64 only. Windows 11 ARM runs the x64 runtime through emulation.
  - Node.js LTS NODELTS. A live Linux session keeps the extracted tree in
    RAM; Node is modest but not zero.
  - Use -Prune to remove obsolete tracked Node.js archives and checksums.
'@
    return Add-TopicReadmeHeader -Text $text.Replace('NODEZIP', $script:FileNodeWindows).Replace('NODETAR', $script:FileNodeLinux).Replace('NODESUMS', $script:FileNodeSums).Replace('NODEVER', $script:NodeVersion).Replace('NODELTS', $script:NodeLtsName).Replace('NODEWINHASH', $script:NodeWindowsSha256).Replace('NODELINHASH', $script:NodeLinuxSha256) -Meta (Get-TopicReadmeMeta -Topic 'nodejs') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline static cURL sheet for content\04-etc\curl\. Tokens keep the archive
# names, hashes, tag, and dates in one edit point. The extraction guides
# name the tools this kit carries: tar.exe and 7za on Windows, tar with xz
# or the BusyBox in ..\busybox\ on Linux.
function Get-CurlReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
STATIC CURL FOR WINDOWS AND LINUX (OFFLINE)
===========================================
{HEADER}

FILES
{FILES}
  Each archive also carries SHA256SUMS for the binaries inside it.
  Nothing is installed and the prep script extracts nothing: every
  archive is opened by hand, and the ways to do that are below.

WHAT IT ADDS
  Windows 10 1803+ ships C:\Windows\System32\curl.exe, a Schannel build
  without HTTP/2 and without scp or sftp. These static builds add scp,
  sftp, HTTP/2, HTTP/3, ECH, brotli, and zstd; need no install and no
  DLLs; and run where System32\curl.exe is absent. The Linux builds are
  fully static (musl); most live images already ship their own curl.

HOW TO EXTRACT ON WINDOWS 11 22H2 AND LATER (built-in tar.exe)
  Run "tar --version" first: it must list liblzma. Then extract beside
  this file and run:
    tar -xf WINX64FILE
    .\curl.exe --version
  On Windows 11 ARM use the ARM64 archive the same way. The archive
  extracts curl.exe (about 8.7 MB), trurl.exe, and SHA256SUMS.

HOW TO EXTRACT WHEN tar.exe LACKS xz: WINDOWS 10, WINDOWS 11 21H2 (7za)
  There "tar --version" lists no liblzma and tar stops with "Can't
  initialize filter; unable to run program". The 7za.exe from ..\7zip\
  opens the xz layer and the tar layer, one pass each. 7zr.exe only opens
  .7z, so unpack the 7-Zip extra package first (cmd.exe, from this
  folder):
    ..\7zip\SEVENZR x ..\7zip\SEVENZEXTRA "-o%TEMP%\7za"
    "%TEMP%\7za\7za.exe" x WINX64FILE "-o%TEMP%\curl"
    "%TEMP%\7za\7za.exe" x "%TEMP%\curl\WINX64TAR" "-o%TEMP%\curl"
    "%TEMP%\curl\curl.exe" --version
  The first line gives 7za.exe, the second line produces the plain tar
  named in the third line, and the third line extracts curl.exe,
  trurl.exe, and SHA256SUMS beside it. 7zr.exe and this 7za.exe are
  32-bit programs: Windows 10 and 11 run them, but a 64-bit Windows PE
  without 32-bit support cannot start them. There use Hiren's BootCD PE,
  which ships 7-Zip, or unpack on another PC.
  On Windows ARM use the ARM64 archive the same way: replace both x64
  names (the .tar.xz and the .tar) with WINARM64FILE and WINARM64TAR.

HOW TO EXTRACT ON LINUX (tar with xz: standard on live images)
  Run uname -m and choose the Linux .tar.xz for x86_64 (AMD64) or
  aarch64 (ARM64). Replace CURL_ARCHIVE with its full path:
    tar -xf CURL_ARCHIVE
    chmod +x curl
    ./curl --version
  GNU tar calls the xz program. If you see "xz: Cannot exec", use
  BusyBox as described below.
  Extract to a Linux filesystem when you can: on exFAT or FAT the
  archive's permission bits are not kept and chmod has no effect, and
  whether curl runs straight from the stick depends on how it is mounted.

HOW TO EXTRACT ON LINUX WITHOUT XZ
  Find the .tar.gz in ../busybox/ matching the same architecture as curl.
  Start in an empty, writable Linux directory that allows execution.
  Replace BUSYBOX_ARCHIVE and CURL_ARCHIVE with the full archive paths.
  First use system tar and gzip:
    tar -xzf BUSYBOX_ARCHIVE
  Enter the directory just extracted. Its static BusyBox handles .tar.xz
  internally, without installing xz:
    ./busybox tar -xf CURL_ARCHIVE
    ./curl --version
  If needed, run chmod +x busybox before extraction or chmod +x curl after.

QUICK USE
  The commands below say curl for short. On Windows call the extracted
  binary by its path instead (.\curl.exe, or "%TEMP%\curl\curl.exe" after
  the 7za route): in cmd.exe a bare curl runs System32\curl.exe, which
  has no scp or sftp, unless the current folder holds the extracted
  curl.exe, and in Windows PowerShell 5.1 it is Invoke-WebRequest.
  Download, follow redirects, fail on HTTP errors, resume:
    curl -fL -C - -o file.iso https://example.com/file.iso
  Upload over SFTP, or fetch over SCP (the password is prompted):
    curl -u user -T file.bin sftp://host/path/
    curl -u user -O scp://host/path/file.bin
  Show the libraries and protocols of the build:
    curl --version

SSH HOST KEYS (scp AND sftp)
  curl checks the server's SSH host key against ~/.ssh/known_hosts
  (Windows: %USERPROFILE%\.ssh\known_hosts) and stops with "SSH remote
  key was not OK" (curl exit 60) when that file is missing, when the
  host is not listed, or when its key differs. On a new machine record
  the key first: connect once with ssh, or pass --hostpubsha256 with the
  Base64 SHA-256 of the host key: the part after "SHA256:" in
  "ssh-keygen -lf /etc/ssh/ssh_host_<type>_key.pub" on the server, for
  the key type the server presents to curl. A server holds several types
  (ed25519, ecdsa, rsa); when the type differs, the (60) message names
  the fingerprint of the key the server presented. -k skips this check:
  do not use it on a recovery network.

TLS TRUST (EMBEDDED CA BUNDLE)
  Every build embeds the curl.se CA bundle of its build day through
  --with-ca-embed, so HTTPS works offline on any system. The bundle is
  fixed at build time: a root added to Mozilla's list later is missing,
  and a company TLS-inspection root is not trusted (Windows' own
  curl.exe uses the Windows certificate store instead). Override it with
  --cacert corp-root.pem, or with the CURL_CA_BUNDLE or SSL_CERT_FILE
  environment variable. SSPI supplies Kerberos and NTLM authentication on
  Windows; TLS trust still comes from the bundle.
  cacert.pem SHA-256 of this build:
    CABUNDLEHASH

INTEGRITY
  Each archive is checked against its pinned SHA-256, which is the GitHub
  asset digest of the stunnel/static-curl release: a platform digest of
  the upload, not a publisher-signed checksum. Upstream publishes no
  separate checksum file; the release notes and the SHA256SUMS inside
  each archive list the SHA-256 of the binaries.
  Pinned archive values:
{HASHES}
  Windows:
    Get-FileHash .\WINX64FILE -Algorithm SHA256   (WINARM64FILE on ARM64)
  Linux:
    sha256sum CURL_ARCHIVE   (use the matching Linux .tar.xz path)
    cat SHA256SUMS                  (after extraction)
  The binaries are unsigned (Authenticode NotSigned); the hash is the
  check. Re-verify against the GitHub release page:
    CURLSRC

NOTES
  - Build CURLTAG carries cURL CURLVER (released CURLREL). A tag with an
    -N suffix is a rebuild that supersedes the plain tag; re-pin the
    catalog to the newest tag when upstream rebuilds.
  - Linux builds: musl, because upstream reports that the static glibc
    builds can crash when /etc/nsswitch.conf asks for compat lookups.
  - SMB was removed from cURL 8.23.0; LDAP is not in these builds.
  - License: cURL (MIT-style), OpenSSL 4.1.1 (Apache-2.0), and the
    bundled libraries; the license texts ship in the -dev packages on the
    release page.
  - The Windows builds need the Universal CRT (part of Windows 10 and
    11). Windows PE is untested.
  - Use -Prune to remove obsolete tracked curl archives after a version bump.
'@
    # One line per archive: the file name padded to the longest one, then
    # the description or the pinned hash, so the columns line up once the
    # names are filled in.
    $curlWidth = (@($script:FileCurlWinX64, $script:FileCurlWinArm64, $script:FileCurlLinuxX64, $script:FileCurlLinuxArm64) | ForEach-Object { $_.Length } | Measure-Object -Maximum).Maximum + 2
    $curlFiles = (@(
        ('  ' + $script:FileCurlWinX64.PadRight($curlWidth) + 'Windows x64: curl.exe and trurl.exe, about 3.5 MB.')
        ('  ' + $script:FileCurlWinArm64.PadRight($curlWidth) + 'Windows ARM64: curl.exe and trurl.exe, about 3.4 MB.')
        ('  ' + $script:FileCurlLinuxX64.PadRight($curlWidth) + 'Linux x64 (musl): curl and trurl, about 4.1 MB.')
        ('  ' + $script:FileCurlLinuxArm64.PadRight($curlWidth) + 'Linux arm64 (musl): curl and trurl, about 4.2 MB.')
    ) -join "`n")
    $curlHashes = (@(
        ('    ' + $script:FileCurlWinX64.PadRight($curlWidth) + $script:StaticCurlWinX64Sha256)
        ('    ' + $script:FileCurlWinArm64.PadRight($curlWidth) + $script:StaticCurlWinArm64Sha256)
        ('    ' + $script:FileCurlLinuxX64.PadRight($curlWidth) + $script:StaticCurlLinuxX64Sha256)
        ('    ' + $script:FileCurlLinuxArm64.PadRight($curlWidth) + $script:StaticCurlLinuxArm64Sha256)
    ) -join "`n")
    return Add-TopicReadmeHeader -Text $text.Replace('{FILES}', $curlFiles).Replace('{HASHES}', $curlHashes).Replace('WINX64TAR', ($script:FileCurlWinX64 -replace '\.xz$', '')).Replace('WINX64FILE', $script:FileCurlWinX64).Replace('WINARM64TAR', ($script:FileCurlWinArm64 -replace '\.xz$', '')).Replace('WINARM64FILE', $script:FileCurlWinArm64).Replace('CABUNDLEHASH', $script:StaticCurlCaBundleSha256).Replace('CURLSRC', $script:StaticCurlReleasesUrl).Replace('CURLTAG', $script:StaticCurlTag).Replace('CURLVER', $script:StaticCurlVersion).Replace('CURLREL', $script:StaticCurlReleased).Replace('SEVENZR', $script:FileSevenZipBootstrap).Replace('SEVENZEXTRA', $script:FileSevenZipExtra) -Meta (Get-TopicReadmeMeta -Topic 'curl') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline static BusyBox sheet for content\04-etc\busybox\. Tokens keep the
# file name, hash, version, and build date in one edit point.
function Get-BusyboxReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
BUSYBOX (STATIC, LINUX X64 AND ARM64)
=====================================
{HEADER}

GET STARTED
  Run uname -m. Choose the .tar.gz for x86_64 (AMD64) or aarch64 (ARM64).
  In an empty, writable Linux directory that allows execution, use system
  tar and gzip. Replace BUSYBOX_ARCHIVE with the full path to that file:
    tar -xzf BUSYBOX_ARCHIVE
  Enter the directory just extracted. No installation is needed.
  If the execute bit is missing, run chmod +x busybox.
    ./busybox --list
    ./busybox --help tar

EXTRACT ARCHIVES
  BusyBox tar reads .tar.xz without a system xz. To unpack curl, replace
  CURL_ARCHIVE with the full path to the matching Linux .tar.xz in ../curl/
  (next to the original busybox folder):
    ./busybox tar -xf CURL_ARCHIVE
    ./curl --version
  Other examples (substitute the actual paths):
    ./busybox tar -xf archive.tar.gz
    ./busybox tar -xf archive.tar.bz2
    ./busybox unzip archive.zip
    ./busybox unxz -c file.xz > file

INTEGRITY
  Archive SHA-256 values from the release SHA256SUMS:
    BBXHASH  BBXFILE
    BBAHASH  BBAFILE
  In content/04-etc/busybox/, use the checksum file BBSUMS
  if present. Replace CHECKSUM_FILE with its name to verify both archives:
    sha256sum -c CHECKSUM_FILE
  Use -Prune to remove obsolete tracked BusyBox archives and checksum
  files. After verifying both archives, remove untracked old downloads
  and extracted binaries by hand.
  The build verifies the upstream source signature, not a signature
  on the finished archives. The release checksums are unsigned.

REFERENCE
  See README.md for limitations, BusyBox.txt for applet usage, and
  build-info.txt and config for build details. LICENSE covers BusyBox
  (GPLv2); LICENSE.musl covers musl. The release includes BusyBox source.
  Do not rely on BusyBox's internal TLS for certificate verification.
  Use curl for HTTPS downloads and check published hashes.
'@
    return Add-TopicReadmeHeader -Text $text.Replace('BBXHASH', $script:BusyboxLinuxX64Sha256).Replace('BBAHASH', $script:BusyboxLinuxArm64Sha256).Replace('BBXFILE', $script:FileBusyboxLinuxX64).Replace('BBAFILE', $script:FileBusyboxLinuxArm64).Replace('BBSUMS', $script:FileBusyboxSums) -Meta (Get-TopicReadmeMeta -Topic 'busybox') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline Microsoft Edit sheet for content\04-etc\edit\. The Windows ZIP and
# Linux GNU tarball are official release assets; both hashes are GitHub asset
# digests because the release publishes no checksum file.
function Get-EditReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
MICROSOFT EDIT (WINDOWS AND LINUX)
==================================
{HEADER}

FILES
  EDFILEWIN   Microsoft Edit EDVER for Windows x64 (ZIP, 1,245,636 bytes):
              edit.exe and edit.pdb (debug symbols, not needed to run).
  EDFILELNX   Microsoft Edit EDVER for Linux x86-64 (GNU tar.gz, 168,177
              bytes): one edit executable (379,208 bytes uncompressed),
              dynamically linked, not static.

WINDOWS
    Expand-Archive .\EDFILEWIN -DestinationPath .\edit
    .\edit\edit-EDVER-x86_64-windows\edit.exe .\README.txt
  Use 7za from ..\7zip\ to open the ZIP when PowerShell is unavailable.
  The canonical executable name is edit; msedit is the alternative name
  upstream recommends when edit conflicts with an existing command.

LINUX
    tar -xzf EDFILELNX
    chmod +x edit
    ./edit --version
    ./edit file.txt
  Copy the archive or binary to a Linux filesystem before running it when
  the USB stick is exFAT or FAT: those filesystems cannot store the
  executable bit, so chmod +x cannot make it runnable there. For a
  user-local install, put edit (or a symlink) in ~/.local/bin; for all
  users, copy it to /usr/local/bin.

REQUIREMENTS AND NOTES
  - The Linux release is a GNU/glibc build, not static. The binary
    references glibc symbols through GLIBC_2.34, so a distribution older
    than that can fail to start it.
  - ICU is optional and loaded at runtime. Without libicuuc.so and
    libicui18n.so, operations that need ICU report that the ICU library is
    required; basic editing starts without them.
  - The Windows ZIP also contains a multi-megabyte edit.pdb debug-symbol
    file; it is not required to run edit.exe.
  - Upstream is MIT-licensed: https://github.com/microsoft/edit

INTEGRITY
  The GitHub release publishes no separate checksum file, so the pinned
  SHA-256 values are the GitHub release asset digests (platform-computed
  digests, not publisher-signed checksums):
    EDFILEWIN  EDWINHASH
    EDFILELNX  EDLNXHASH
  Verify the archives by hand:
    Get-FileHash .\EDFILEWIN -Algorithm SHA256
    sha256sum ./EDFILELNX
  Release page: EDSOURCE
'@
    return Add-TopicReadmeHeader -Text $text.Replace('EDFILEWIN', $script:FileEditWindows).Replace('EDFILELNX', $script:FileEditLinuxX64).Replace('EDVER', $script:EditVersion).Replace('EDWINHASH', $script:EditWindowsSha256).Replace('EDLNXHASH', $script:EditLinuxX64Sha256).Replace('EDSOURCE', $script:EditReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'edit') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline tmux sheet for content\04-etc\tmux\. The archive is the official
# static musl Linux x86_64 build from tmux/tmux-builds; the hash is the GitHub
# asset digest because the release publishes no checksum file.
function Get-TmuxReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
TMUX (STATIC LINUX X64)
=======================
{HEADER}

FILES
  TMFILE   tmux TMVER for Linux x86_64 (static musl tar.gz, 1,156,604
           bytes): one tmux binary (2,792,752 bytes uncompressed). No
           install and no shared libraries.

WHY IT IS HERE
  The main tmux/tmux release is source-only. The tmux/tmux-builds repository
  is the tmux organization's binary release channel; this Linux x86_64
  archive is its official static musl build of tmux TMVER. The same release
  also publishes Linux arm64 and macOS archives; this kit carries the
  x86_64 Linux one.

HOW TO RUN (copy to a Linux filesystem first)
    tar -xzf TMFILE
    chmod +x tmux
    ./tmux -V
    ./tmux new -s work
  On exFAT or FAT the executable bit cannot be set; copy the binary to a
  writable Linux filesystem first. To install it for all users:
    sudo install -m 0755 tmux /usr/local/bin/tmux
  A user-local install can put it in ~/.local/bin instead. The binary is
  statically linked, so it does not need ncurses, libevent, or utf8proc
  installed on the target.

INTEGRITY
  tmux/tmux-builds publishes no separate checksum file with the release,
  so the pinned SHA-256 is the GitHub asset digest for TMFILE (a
  platform-computed digest, not a publisher-signed checksum):
    TMFILE  TMHASH
    sha256sum TMFILE
  Verify the version with ./tmux -V after extraction (expect tmux TMVER).
  The archive is unsigned. The release also carries LICENSES.tar.gz with
  the license texts for tmux and its bundled libraries (musl, ncurses,
  libevent, and utf8proc).
  Release page: TMSOURCE
'@
    return Add-TopicReadmeHeader -Text $text.Replace('TMFILE', $script:FileTmuxLinuxX64).Replace('TMVER', $script:TmuxVersion).Replace('TMHASH', $script:TmuxLinuxX64Sha256).Replace('TMSOURCE', $script:TmuxReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'tmux') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline btop sheet for content\04-etc\btop\. The archive is the official
# static musl Linux x86_64 build from aristocratos/btop; the hash is the GitHub
# asset digest because the release publishes no checksum file.
function Get-BtopReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
BTOP++ (STATIC LINUX X64)
=========================
{HEADER}

FILES
  BTFILE   btop++ BTVER for Linux x86_64 (static musl tar.gz, 1,068,255
           bytes): extracts btop/bin/btop (2,392,136 bytes uncompressed),
           btop/themes/*.theme, btop/README.md, btop/LICENSE (Apache-2.0),
           and btop/install.sh plus Makefile. No installer is required.

HOW TO RUN (copy to a Linux filesystem first)
    tar -xzf BTFILE
    chmod +x btop/bin/btop
    ./btop/bin/btop --version
    ./btop/bin/btop
  On exFAT or FAT the executable bit cannot be stored, so copy the extracted
  tree to a Linux filesystem before running it. To use the themes shipped in
  the archive:
    ./btop/bin/btop --themes-dir ./btop/themes
  The archive's install.sh runs "sudo make install" from the extracted tree;
  running btop/bin/btop directly is simpler when only the monitor is needed.

REQUIREMENTS AND NOTES
  - The release asset is a static musl Linux x86_64 build that works on
    kernel 2.6.39 and newer. It is x86_64 only; the release also publishes
    aarch64, arm, armv7, i586, i686, m68k, mips64, powerpc64, riscv64, and
    s390x Linux archives, which this kit does not carry.
  - The statically linked release has no GPU monitoring support: Nvidia/AMD
    GPU stats require a dynamically linked build or a distribution package.
  - Upstream does not provide a native Windows build; use the Linux binary
    in a Linux environment.
  - Upstream is Apache-2.0 licensed; see LICENSE in the extracted archive.

INTEGRITY
  The GitHub release publishes no separate checksum file, so the pinned
  SHA-256 is the GitHub release asset digest for BTFILE (a platform-computed
  digest, not a publisher-signed checksum):
    BTFILE  BTHASH
    sha256sum BTFILE
  Verify the version with ./btop/bin/btop --version after extraction (expect
  btop version BTVER).
  The archive is unsigned.
  Release page: BTSOURCE
'@
    return Add-TopicReadmeHeader -Text $text.Replace('BTFILE', $script:FileBtopLinuxX64).Replace('BTVER', $script:BtopVersion).Replace('BTHASH', $script:BtopLinuxX64Sha256).Replace('BTSOURCE', $script:BtopReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'btop') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline eza sheet for content\04-etc\eza\. Both archives are official release
# assets and contain one executable; hashes are pinned from the GitHub asset
# digests and the release-notes sha256sum list.
function Get-EzaReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
EZA (WINDOWS AND LINUX)
=======================
{HEADER}

FILES
  EZAWIN   eza EZVER for Windows x64 (GNU ZIP, 1,491,797 bytes): extracts
           one eza.exe (3,245,056 bytes, unsigned).
  EZALNX   eza EZVER for Linux x86-64 (static musl tar.gz, 1,412,332
           bytes): extracts one eza executable (2,968,992 bytes, static-pie
           linked, stripped).

WINDOWS
    Expand-Archive .\EZAWIN -DestinationPath .\eza
    .\eza\eza.exe --version
    .\eza\eza.exe --long --grid .
  Use 7za from ..\7zip\ to open the ZIP when PowerShell is unavailable.
  The upstream asset name starts with eza.exe_ (EZAWIN); the extracted
  binary is simply eza.exe. The executable is a GNU-target build; this
  release has no MSVC asset.

LINUX
    tar -xzf EZALNX
    chmod +x eza
    ./eza --version
    ./eza --long --grid .
  The Linux archive is the static musl build (static-pie, stripped), so it
  does not need glibc or shared libraries. Copy the archive or binary to a
  Linux filesystem before running it when the USB stick is exFAT or FAT:
  those filesystems cannot store the executable bit, so chmod +x cannot
  make it runnable there. For a user-local install, put eza (or a symlink)
  in ~/.local/bin; for all users, copy it to /usr/local/bin. The release
  also publishes GNU, aarch64, arm, and no_libgit Linux assets, which this
  kit does not carry.

NOTES
  - Both archives above contain exactly one executable and no installer.
  - eza is a modern replacement for ls with colors, icons, Git status, and
    tree views. Run eza --help for the full option set.
  - Upstream is EUPL-1.2 licensed. The release notes publish a sha256sum
    list for all assets, but no separate checksum asset file.
  - The Windows ZIP's eza.exe is unsigned; verify its SHA-256.

INTEGRITY
  The GitHub release provides no separate checksum file, but the release
  notes include a sha256sum list covering every asset. The pinned SHA-256
  values below are also the GitHub release asset digests (platform-computed
  digests, not publisher-signed checksums):
    EZAWIN  EZWINHASH
    EZALNX  EZLNXHASH
  Verify the archives by hand:
    Get-FileHash .\EZAWIN -Algorithm SHA256
    sha256sum ./EZALNX
  Release page: EZASOURCE
'@
    return Add-TopicReadmeHeader -Text $text.Replace('EZAWIN', $script:FileEzaWindows).Replace('EZALNX', $script:FileEzaLinuxX64).Replace('EZVER', $script:EzaVersion).Replace('EZWINHASH', $script:EzaWindowsSha256).Replace('EZLNXHASH', $script:EzaLinuxX64Sha256).Replace('EZASOURCE', $script:EzaReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'eza') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline ripgrep sheet for content\04-etc\ripgrep\. Both archives are official
# release assets with official .sha256 sidecars; each archive contains rg,
# docs, shell completions, and license files.
function Get-RipgrepReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
RIPGREP (WINDOWS AND LINUX)
===========================
{HEADER}

FILES
  WINFILE   ripgrep RGVER for Windows x64 (MSVC ZIP, 1,782,487 bytes):
            extracts ripgrep-RGVER-x86_64-pc-windows-msvc\rg.exe
            (4,074,496 bytes, unsigned), README.md, docs, shell
            completions, and COPYING / LICENSE-MIT / UNLICENSE.
  LINFILE   ripgrep RGVER for Linux x86-64 (static musl tar.gz, 2,230,229
            bytes): extracts ripgrep-RGVER-x86_64-unknown-linux-musl/rg
            (5,220,648 bytes, static-pie linked, stripped), README.md, docs,
            shell completions, and COPYING / LICENSE-MIT / UNLICENSE.
  WINSHA    Windows archive .sha256 sidecar (178 bytes, CertUtil-style).
  LINSHA    Linux archive .sha256 sidecar (114 bytes, sha256sum-style).

WINDOWS
    Expand-Archive .\WINFILE -DestinationPath .\ripgrep
    .\ripgrep\ripgrep-RGVER-x86_64-pc-windows-msvc\rg.exe --version
    .\ripgrep\ripgrep-RGVER-x86_64-pc-windows-msvc\rg.exe pattern .
  Use 7za from ..\7zip\ to open the ZIP when PowerShell is unavailable.
  The executable is named rg.exe. Add its folder to PATH or call rg.exe by
  full path.

LINUX
    tar -xzf LINFILE
    chmod +x ripgrep-RGVER-x86_64-unknown-linux-musl/rg
    ./ripgrep-RGVER-x86_64-unknown-linux-musl/rg --version
    ./ripgrep-RGVER-x86_64-unknown-linux-musl/rg pattern .
  The Linux build is static-pie linked and stripped, so it does not need
  glibc or shared libraries. Copy the archive or binary to a Linux
  filesystem before running it when the USB stick is exFAT or FAT: those
  filesystems cannot store the executable bit, so chmod +x cannot make it
  runnable there. For a user-local install, copy rg to ~/.local/bin; for
  all users, copy it to /usr/local/bin. The release also publishes GNU
  Linux, aarch64, armv7, i686, riscv64, s390x, and macOS assets, which this
  kit does not carry.

NOTES
  - Both archives contain rg plus README, docs, shell completions, and
    license files; no installer is needed.
  - ripgrep recursively searches directories for a regex pattern while
    respecting .gitignore by default. The Windows build reports PCRE2
    10.45 support in --version.
  - Upstream is dual-licensed under the Unlicense and MIT (COPYING,
    LICENSE-MIT, UNLICENSE in each archive).
  - The Windows rg.exe is unsigned; verify the archive SHA-256.

INTEGRITY
  The GitHub release publishes a .sha256 sidecar for each archive, and
  the script downloads and saves those sidecars next to the archives. The
  pinned SHA-256 values below match both the sidecars and the GitHub asset
  digests:
    WINFILE  WINHASH
    LINFILE  LINHASH
  The saved sidecar files are WINSHA (CertUtil-style) and LINSHA
  (sha256sum-style). Verify the archives by hand:
    Get-FileHash .\WINFILE -Algorithm SHA256
    sha256sum ./LINFILE
  The archives are unsigned; the Windows rg.exe is unsigned.
  Release page: RGRELEASE
'@
    return Add-TopicReadmeHeader -Text $text.Replace('WINFILE', $script:FileRipgrepWindows).Replace('LINFILE', $script:FileRipgrepLinuxX64).Replace('WINSHA', $script:FileRipgrepWindowsSha256).Replace('LINSHA', $script:FileRipgrepLinuxX64Sha256).Replace('WINHASH', $script:RipgrepWindowsSha256).Replace('LINHASH', $script:RipgrepLinuxX64Sha256).Replace('RGVER', $script:RipgrepVersion).Replace('RGRELEASE', $script:RipgrepReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'ripgrep') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline bat sheet for content\04-etc\bat\. Both archives are official release
# assets containing bat, docs, completions, and dual license files; the
# release publishes no checksum file, so hashes are GitHub asset digests.
function Get-BatReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
BAT (WINDOWS AND LINUX)
=======================
{HEADER}

FILES
  WINFILE   bat BATVER for Windows x64 (MSVC ZIP, 4,014,447 bytes): extracts
            bat-BATVER-x86_64-pc-windows-msvc\bat.exe (8,411,136 bytes,
            unsigned), README.md, bat.1, CHANGELOG.md, LICENSE-APACHE,
            LICENSE-MIT, and autocomplete\.
  LINFILE   bat BATVER for Linux x86-64 (static musl tar.gz, 4,053,773
            bytes): extracts bat-BATVER-x86_64-unknown-linux-musl/bat
            (7,969,080 bytes, static-pie linked, stripped), README.md, bat.1,
            CHANGELOG.md, LICENSE-APACHE, LICENSE-MIT, and autocomplete/.

WINDOWS
    Expand-Archive .\WINFILE -DestinationPath .\bat
    .\bat\bat-BATVER-x86_64-pc-windows-msvc\bat.exe --version
    .\bat\bat-BATVER-x86_64-pc-windows-msvc\bat.exe .\README.txt
  Use 7za from ..\7zip\ to open the ZIP when PowerShell is unavailable.
  The release notes for v0.27.0 state the MSVC builds statically link the
  CRT, so no separate Visual C++ Redistributable is needed.

LINUX
    tar -xzf LINFILE
    chmod +x bat-BATVER-x86_64-unknown-linux-musl/bat
    ./bat-BATVER-x86_64-unknown-linux-musl/bat --version
    ./bat-BATVER-x86_64-unknown-linux-musl/bat README.md
  The Linux build is static-pie linked and stripped, so it does not need
  glibc or shared libraries. Copy the archive or binary to a Linux
  filesystem before running it when the USB stick is exFAT or FAT: those
  filesystems cannot store the executable bit, so chmod +x cannot make it
  runnable there. For a user-local install, copy bat to ~/.local/bin; for
  all users, copy it to /usr/local/bin. The release also publishes GNU
  Linux, aarch64, arm, i686, and macOS assets, which this kit does not
  carry.

NOTES
  - Both archives contain bat plus README, man page, changelog, shell
    completions, and dual license files; no installer is needed.
  - bat is a cat(1) clone with syntax highlighting, Git integration, line
    numbers, and automatic paging. Run bat --help for the full options and
    bat --list-themes for available themes.
  - Upstream is dual-licensed under the MIT and Apache-2.0 licenses
    (LICENSE-MIT and LICENSE-APACHE in each archive).
  - The Windows bat.exe is unsigned; verify the archive SHA-256.

INTEGRITY
  The GitHub release publishes no separate checksum file, so the pinned
  SHA-256 values are the GitHub release asset digests (platform-computed
  digests, not publisher-signed checksums):
    WINFILE  WINHASH
    LINFILE  LINHASH
  Verify the archives by hand:
    Get-FileHash .\WINFILE -Algorithm SHA256
    sha256sum ./LINFILE
  The archives are unsigned; the Windows bat.exe is unsigned.
  Release page: BATRELEASE
'@
    return Add-TopicReadmeHeader -Text $text.Replace('WINFILE', $script:FileBatWindows).Replace('LINFILE', $script:FileBatLinuxX64).Replace('WINHASH', $script:BatWindowsSha256).Replace('LINHASH', $script:BatLinuxX64Sha256).Replace('BATVER', $script:BatVersion).Replace('BATRELEASE', $script:BatReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'bat') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline aria2 sheet for content\04-etc\aria2\. The Windows ZIP is the
# official aria2/aria2 asset; upstream publishes no Linux binary, so the
# Linux tarball is the static musl build from thejjw/aria2-static.
function Get-Aria2ReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
ARIA2 - MULTI-PROTOCOL DOWNLOAD UTILITY (WINDOWS AND LINUX)
==========================================================
{HEADER}

FILES
  AZWINFILE
              Official aria2 AZVERSION Windows x64 ZIP (2,475,379 bytes):
              extracts aria2-AZVERSION-win-64bit-build1\aria2c.exe
              (5,649,408 bytes, unsigned) plus AUTHORS, ChangeLog, COPYING,
              LICENSE.OpenSSL, NEWS, README.html, and README.mingw.
  AZLNFILE
              Static musl Linux x86-64 build from thejjw/aria2-static
              v1.37.0 (5,179,522 bytes): extracts
              aria2-AZVERSION-x86_64-linux-musl/aria2c (static-pie linked,
              stripped), ca-certificates.crt, COPYING, LICENSE.OpenSSL,
              README.rst, README.txt, version.txt, build-packages.txt, and
              licenses/. Upstream aria2 AZVERSION publishes no Linux binary;
              this build is made from the upstream source tarball in the
              build repository and is not an upstream artifact.

WINDOWS
    Expand-Archive .\AZWINFILE -DestinationPath .\aria2
    .\aria2\aria2-AZVERSION-win-64bit-build1\aria2c.exe --version
    .\aria2\aria2-AZVERSION-win-64bit-build1\aria2c.exe -x 8 -s 8 -k 1M https://example.com/file.iso
  Use 7za from ..\7zip\ to open the ZIP when PowerShell is unavailable.
  HTTPS uses native Windows TLS and the Windows system certificate store;
  no CA bundle flag is needed for this official build. From the bundled
  README.mingw: TLSv1.3 does not work, --daemon does not work, and a second
  Ctrl-C kills aria2 immediately (press Ctrl-C only once; it can lose
  data). The Windows aria2c.exe is unsigned; verify the ZIP SHA-256. aria2
  AZVERSION (upstream published 2023-11-15) is still the latest upstream
  release.

LINUX
    tar -xzf AZLNFILE
    chmod +x aria2-AZVERSION-x86_64-linux-musl/aria2c
    ./aria2-AZVERSION-x86_64-linux-musl/aria2c --version
    ./aria2-AZVERSION-x86_64-linux-musl/aria2c -x 8 -s 8 -k 1M https://example.com/file.iso
  The Linux binary is a static-pie linked, stripped ELF (no shared
  libraries, built on linux-musl with OpenSSL 3.5.10, libssh2 1.11.1,
  c-ares 1.34.9, SQLite 3.54.1, expat 2.11.0, and zlib 1.4). The archive
  includes ca-certificates.crt; if a minimal Linux live image lacks system
  certificates, pass
  --ca-certificate=./aria2-AZVERSION-x86_64-linux-musl/ca-certificates.crt.
  PATCH NOTE: the build makes a missing OpenSSL legacy provider non-fatal.
  Static OpenSSL does not include the loadable legacy.so module, so
  RC4-based BitTorrent MSE encryption is unavailable; HTTPS, SFTP, Metalink,
  and normal downloads work. Prefer a distro aria2 package for HTTPS when
  one is available; this static archive is useful for live media.
  Copy the archive or binary to a Linux filesystem first on exFAT or FAT
  USB media because those filesystems cannot store the executable bit.

NOTES
  - The Windows ZIP is the official aria2/aria2 release artifact: a
    mingw-w64 static build whose README.mingw lists gmp, expat, sqlite,
    zlib, c-ares, and libssh2 and no OpenSSL/GnuTLS; it uses native Windows
    TLS. The Linux tarball is the static musl build from thejjw/aria2-static
    v1.37.0, built from the pinned upstream source tarball on GitHub Actions
    with OpenSSL 3.5.10, libssh2, c-ares, sqlite3, expat, and zlib. The
    upstream project publishes no Linux binary at all.
  - The Linux archive also carries the dependency license texts under
    licenses/, COPYING, LICENSE.OpenSSL, build-packages.txt, and version.txt.
  - aria2 supports HTTP/HTTPS, FTP, SFTP, BitTorrent, and Metalink. -x/-s
    set parallel connections, -k sets a split size, and --dir sets the
    output folder; run aria2c --help for the full options.
  - License: GPL-2.0-or-later (COPYING); OpenSSL components carry
    LICENSE.OpenSSL in both archives.
  - Both archives are unsigned; verify their SHA-256 values.

INTEGRITY
  AZWINFILE  AZWINHASH
  AZLNFILE  AZLNHASH
  Verify the archives by hand:
    Get-FileHash .\AZWINFILE -Algorithm SHA256
    sha256sum ./AZLNFILE
  The upstream GitHub release predates GitHub asset digests and ships no
  checksum file; the Windows pin is a first-download SHA-256 (2026-12-15)
  that matches the hash published by aria2.org/install/windows (from the
  winget package manifest). The Linux pin is the GitHub asset digest of the
  thejjw/aria2-static v1.37.0 release; it is not an aria2 upstream checksum
  or signature. The build release also carries SHA256SUMS and the upstream
  source tarball.
  Official release page: AZRELEASEURL
  Linux static build page: AZBUILDURL
'@
    return Add-TopicReadmeHeader -Text $text.Replace('AZWINFILE', $script:FileAria2Windows).Replace('AZLNFILE', $script:FileAria2LinuxX64).Replace('AZWINHASH', $script:Aria2WindowsSha256).Replace('AZLNHASH', $script:Aria2LinuxX64Sha256).Replace('AZVERSION', $script:Aria2Version).Replace('AZRELEASEURL', $script:Aria2ReleasesUrl).Replace('AZBUILDURL', $script:Aria2LinuxBuildReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'aria2') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Generate the offline platform guide and reference hashes from the same pins.
function Get-Aria2NextReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $files = foreach ($build in $script:Aria2NextBuilds) {
        "  $($build.Platform): $($build.FileName) ($($build.Size))`r`n    SHA-256: $($build.Hash)"
    }
    $text = @"
ARIA2-NEXT - DOWNLOAD UTILITY (WINDOWS AND LINUX)
=================================================
{HEADER}

USAGE
  Choose the executable for your OS and CPU below. No extraction is needed.
  On Linux, copy it to a writable filesystem that allows execution and set
  the executable bit. For x64 systems without glibc 2.35 or newer, use the
  static aria2 archive in ..\aria2\ instead.

INTEGRITY
$($files -join "`r`n")

  Compare the SHA-256 of the executable you use with the pin above.
  The release list ($script:FileAria2NextSums), when available,
  also lists platforms not included on this USB. The pins match that list
  and the GitHub asset digests; these are not cryptographic signatures.
"@
    return Add-TopicReadmeHeader -Text $text -Meta (Get-TopicReadmeMeta -Topic 'aria2-next') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline jq sheet for content\04-etc\jq\: official Windows and static Linux
# executables plus the release's shared sha256sum.txt sidecar.
function Get-JqReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
JQ - COMMAND-LINE JSON PROCESSOR (WINDOWS AND LINUX)
====================================================
{HEADER}

FILES
  JQWINFILE
              Official jq JQVER for Windows x64 (1,035,264 bytes,
              unsigned): a single executable; no archive and no installer.
  JQLINFILE
              Official jq JQVER for Linux x86-64 (2,267,912 bytes,
              statically linked, stripped): a single executable; no archive
              and no installer.
  JQSUMSFILE
              Shared sidecar saved from the release's sha256sum.txt (2,302
              bytes); lists JQWINFILE and JQLINFILE (and the jq-win64.exe
              and jq-linux64 aliases) with their SHA-256 values.

WINDOWS
    .\JQWINFILE --version
    '{"a":1}' | .\JQWINFILE .a
  Copy or rename it to jq.exe and put it on PATH if desired. The Windows
  executable is unsigned; verify its SHA-256.

LINUX
    chmod +x JQLINFILE
    ./JQLINFILE --version
    echo '{"a":1}' | ./JQLINFILE .a
  The Linux binary is statically linked and stripped, so it needs no shared
  libraries. Copy it to ~/.local/bin/jq or /usr/local/bin/jq on a Linux
  filesystem; exFAT or FAT cannot store the executable bit.

NOTES
  - jq is a lightweight command-line JSON processor; it reads JSON from
    files or stdin and filters, transforms, and formats values.
  - License: MIT (COPYING in the jq source repository).
  - Both executables are unsigned; verify the hashes below.

INTEGRITY
    JQWINFILE  JQWINSHA
    JQLINFILE  JQLINSHA
  The release publishes sha256sum.txt; the script saves it as JQSUMSFILE
  next to the binaries and the pinned values match both it and the GitHub
  asset digests. Verify by hand:
    Get-FileHash .\JQWINFILE -Algorithm SHA256
    sha256sum ./JQLINFILE
  Sidecar: JQSUMSURL
  Release page: JQRELEASEURL
'@
    return Add-TopicReadmeHeader -Text $text.Replace('JQWINFILE', $script:FileJqWindows).Replace('JQLINFILE', $script:FileJqLinuxX64).Replace('JQWINSHA', $script:JqWindowsSha256).Replace('JQLINSHA', $script:JqLinuxX64Sha256).Replace('JQSUMSFILE', $script:FileJqSums).Replace('JQSUMSURL', $script:JqSumsUrl).Replace('JQVER', $script:JqVersion).Replace('JQRELEASEURL', $script:JqReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'jq') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline ShellCheck sheet for content\04-etc\shellcheck\: official Windows
# ZIP and static Linux tar.gz.
function Get-ShellCheckReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
SHELLCHECK - SHELL SCRIPT STATIC ANALYZER (WINDOWS AND LINUX)
=============================================================
{HEADER}

FILES
  SCWINFILE
              Official ShellCheck SCVER Windows x64 ZIP (2,061,605 bytes):
              extracts shellcheck.exe (7,815,168 bytes, unsigned),
              README.txt, LICENSE.txt, and shellcheck.1 at the archive root.
  SCLINFILE
              Official ShellCheck SCVER Linux x86-64 .tar.gz (2,030,480
              bytes): extracts shellcheck-SCVER/shellcheck (8,360,400 bytes,
              statically linked, stripped), README.txt, LICENSE.txt, and
              shellcheck.1.

WINDOWS
    Expand-Archive .\SCWINFILE -DestinationPath .\shellcheck
    .\shellcheck\shellcheck.exe --version
    .\shellcheck\shellcheck.exe script.sh
  Use 7za from ..\7zip\ if PowerShell is unavailable. The executable is
  named shellcheck.exe; no installer.

LINUX
    tar -xzf SCLINFILE
    chmod +x shellcheck-SCVER/shellcheck
    ./shellcheck-SCVER/shellcheck --version
    ./shellcheck-SCVER/shellcheck script.sh
  The Linux binary is statically linked and stripped; copy it to
  ~/.local/bin/shellcheck or /usr/local/bin/shellcheck on a Linux
  filesystem; exFAT or FAT cannot store the executable bit.

NOTES
  - ShellCheck gives static analysis for bash, sh, dash, and ksh scripts
    and points out common bugs; run shellcheck --help for options.
  - License: GNU General Public License version 3 (LICENSE.txt).
  - The Windows executable is unsigned; verify the archive SHA-256.
  - The release publishes no separate checksum file; hashes are GitHub
    asset digests (platform digests, not publisher-signed checksums).

INTEGRITY
    SCWINFILE  SCWINSHA
    SCLINFILE  SCLINSHA
  Verify the archives by hand:
    Get-FileHash .\SCWINFILE -Algorithm SHA256
    sha256sum ./SCLINFILE
  Release page: SCRELEASEURL
'@
    return Add-TopicReadmeHeader -Text $text.Replace('SCWINFILE', $script:FileShellCheckWindows).Replace('SCLINFILE', $script:FileShellCheckLinuxX64).Replace('SCWINSHA', $script:ShellCheckWindowsSha256).Replace('SCLINSHA', $script:ShellCheckLinuxX64Sha256).Replace('SCVER', $script:ShellCheckVersion).Replace('SCRELEASEURL', $script:ShellCheckReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'shellcheck') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline lynx sheet for content\04-etc\lynx\: the static musl build from
# thejjw/lynx-static (upstream publishes source only).
function Get-LynxReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
LYNX - TEXT-MODE WEB BROWSER (STATIC LINUX BUILD)
=================================================
{HEADER}

FILE
  LYNXFILE
              Static musl Linux x86-64 lynx LYNXVER build from
              thejjw/lynx-static (3,388,711 bytes; tar.gz). It extracts
              lynx-LYNXVER-x86_64-linux-musl/ containing lynx (static-pie
              linked, stripped), lynx.cfg, lynx.lss, ca-certificates.crt,
              run-lynx, COPYING, licenses/, build-packages.txt, and
              version.txt. Built on linux-musl with OpenSSL 3.5.10 and
              ncursesw 6.6.

UPSTREAM AND TRUST
  The official Lynx site (lynx.invisible-island.net) publishes stable
  upstream 2.9.3 as source tarballs only and has no current Linux or
  Windows binary; the Win32 builds it mentions are external or archived.
  This archive is the static musl build by thejjw/lynx-static from that
  upstream source tarball, published on LYNXRELEASEURL. It is not an
  upstream artifact or checksum; verify the SHA-256 before running it, and
  prefer a distro package for regular use. The release also carries
  SHA256SUMS and the upstream source tarball.

CONFIG REQUIREMENT
  The raw LYNXFILE binary is not fully standalone: without -cfg=<file> or
  LYNX_CFG it exits 1 with:
    Configuration file "/etc/lynx/lynx.cfg" is not available.
  The archive includes lynx.cfg and ca-certificates.crt. Use the run-lynx
  wrapper, which sets LYNX_CFG and SSL_CERT_FILE from this directory when
  those variables are unset:
    tar -xzf LYNXFILE
    cd lynx-LYNXVER-x86_64-linux-musl
    chmod +x lynx run-lynx
    printf '<html><body><p>local-dump-ok</p></body></html>\n' > test.html
    ./run-lynx -dump test.html
    ./run-lynx -dump https://example.com/
  Or call the raw binary with an explicit config:
    ./lynx -cfg=./lynx.cfg -dump https://example.com/
    LYNX_CFG=./lynx.cfg ./lynx -dump https://example.com/
  Verified locally on 2026-12-15 with the built archive: the wrapper
  dumped a local HTML file and https://example.com/ successfully; the raw
  binary without a config exits 1 as shown. Interactive browsing also needs
  TERM and terminfo; use a real lynx.cfg or a distro package if needed.

LINUX
    cd lynx-LYNXVER-x86_64-linux-musl
    ./run-lynx -version
    ./run-lynx https://example.com/
  Copy the archive or binaries to a Linux filesystem first; exFAT or FAT
  cannot store the executable bit. The build disables NLS (English messages
  only) and uses wide-character ncurses; lynx -help lists options.

NOTES
  - Lynx is a text-mode web browser; it supports HTTP/HTTPS, FTP, gopher,
    local files, and keyboard navigation.
  - Upstream license: GNU General Public License version 2; the static
    build links OpenSSL 3.5.10 (Apache-2.0) and ncursesw 6.6. License
    texts are included in COPYING and licenses/.
  - The binary is unsigned; verify the hash below.

INTEGRITY
    LYNXFILE  LYNXHASH
  The pinned value is the GitHub release asset digest for the
  thejjw/lynx-static build (there is no sidecar file):
    Get-FileHash .\LYNXFILE -Algorithm SHA256
    sha256sum ./LYNXFILE
  The release also carries SHA256SUMS and the upstream source tarball
  (SHA-256 174b7f2866a60f3247ba75f5c7dbb10b124aede4a1359312de15f3bfebd2050f).
  Release page: LYNXRELEASEURL
'@
    return Add-TopicReadmeHeader -Text $text.Replace('LYNXFILE', $script:FileLynxLinuxX64).Replace('LYNXHASH', $script:LynxLinuxX64Sha256).Replace('LYNXVER', $script:LynxVersion).Replace('LYNXRELEASEURL', $script:LynxReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'lynx') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline cmatrix sheet for content\04-etc\cmatrix\: the third-party StaticHub
# static Linux build (upstream publishes source only).
function Get-CMatrixReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
CMATRIX - TERMINAL MATRIX ANIMATION (STATIC LINUX BUILD)
=======================================================
{HEADER}

FILE
  CMFILE
              Third-party statically linked Linux x86-64 cmatrix CMVER
              (314,920 bytes, stripped; compiled 2026-04-22). The release
              also ships CMSIDECAR, saved beside it.

UPSTREAM AND TRUST
  Upstream abishekvashok/cmatrix v2.0 publishes a source tarball only (no
  official binary). This executable is the third-party ALPack static build
  published by LinuxProativo/StaticHub on CMRELEASEURL; it is not an
  upstream artifact or checksum. Verify the SHA-256 before running it, and
  prefer a distro package for regular use.

LINUX
    chmod +x CMFILE
    ./CMFILE -V
    ./CMFILE
  Press q to quit. Copy it to ~/.local/bin/cmatrix or /usr/local/bin/cmatrix
  on a Linux filesystem; exFAT or FAT cannot store the executable bit. It
  needs a terminal with TERM set correctly.

NOTES
  - cmatrix is the classic scrolling Matrix-style terminal animation;
    run cmatrix -h for options such as -a, -b, -B, -c, -C color, -u delay,
    -l, -s, and -x.
  - Upstream license: GNU General Public License version 3.
  - The binary is unsigned; verify the hash below.

INTEGRITY
    CMFILE  CMHASH
    CMSIDECAR
  The sidecar is a sha256sum-style line for CMFILE; the pinned value
  matches both it and the GitHub asset digest:
    Get-FileHash .\CMFILE -Algorithm SHA256
    sha256sum ./CMFILE
  Release page: CMRELEASEURL
'@
    return Add-TopicReadmeHeader -Text $text.Replace('CMFILE', $script:FileCMatrixLinuxX64).Replace('CMHASH', $script:CMatrixLinuxX64Sha256).Replace('CMSIDECAR', $script:FileCMatrixSidecar).Replace('CMVER', $script:CMatrixVersion).Replace('CMRELEASEURL', $script:CMatrixReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'cmatrix') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline bubblewrap sheet for content\04-etc\bwrap\: the static musl build
# from thejjw/bubblewrap-static (upstream publishes source only).
function Get-BwrapReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
BUBBLEWRAP - UNPRIVILEGED SANDBOX HELPER (STATIC LINUX BUILD)
============================================================
{HEADER}

FILE
  BWPFILE
              Static musl Linux x86-64 bubblewrap BWPVER build from
              thejjw/bubblewrap-static (101,620 bytes; tar.gz). It extracts
              bubblewrap-BWPVER-x86_64-linux-musl/ containing bwrap
              (static-pie linked, stripped), COPYING, COPYING.LIB, licenses/,
              build-packages.txt, and version.txt. Built with libcap 2.78
              linked statically and SELinux disabled.

UPSTREAM AND SECURITY CAVEAT
  Upstream containers/bubblewrap releases BWPVER as source only (no
  official binary). This executable is the static musl build made by
  thejjw/bubblewrap-static from that upstream source tarball and published
  on BWPRELEASEURL; it is not an upstream artifact or checksum. bubblewrap
  is security-sensitive: prefer a distro package, and verify the SHA-256
  before trusting this binary. The release also carries SHA256SUMS and the
  upstream source tarball.

RUNNING BWRAP
  Running bwrap requires unprivileged user namespaces enabled in the
  kernel. Upstream removed setuid mode in v0.12.0, and this build uses no
  setuid bit or file capabilities. For a quick check:
    tar -xzf BWPFILE
    cd bubblewrap-BWPVER-x86_64-linux-musl
    chmod +x bwrap
    ./bwrap --version
    ./bwrap --unshare-user --unshare-pid --unshare-uts --unshare-ipc --ro-bind / / /bin/true
  Where user namespaces are disabled, bwrap fails with Operation not
  permitted or a uid-map permission error; use a distro package or enable
  user namespaces as appropriate. A full --unshare-all also tries to bring
  up a network namespace, which some restricted environments reject; drop
  network isolation for the basic smoke test if needed. Copy the binary to
  a Linux filesystem before running it.

NOTES
  - bubblewrap runs commands in a sandbox using Linux namespaces and
    common sandbox filesystem bindings; run bwrap --help for the command
    line. This archive is bubblewrap BWPVER, the current upstream release.
  - Upstream license: GNU Lesser General Public License version 2.1 or
    later (LGPL-2.1-or-later); COPYING and COPYING.LIB are included.
  - The binary is unsigned; verify the hash below.

INTEGRITY
    BWPFILE  BWPHASH
  The pinned value is the GitHub release asset digest for the
  thejjw/bubblewrap-static build (there is no sidecar file):
    Get-FileHash .\BWPFILE -Algorithm SHA256
    sha256sum ./BWPFILE
  The release also carries SHA256SUMS and the upstream source tarball
  (SHA-256 b5cdc362b4bbe8906318ec68418de1fb050a8c6701534a81c0e94088ad74c22e).
  Release page: BWPRELEASEURL
'@
    return Add-TopicReadmeHeader -Text $text.Replace('BWPFILE', $script:FileBwrapLinuxX64).Replace('BWPHASH', $script:BwrapLinuxX64Sha256).Replace('BWPVER', $script:BwrapVersion).Replace('BWPRELEASEURL', $script:BwrapReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'bwrap') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline zstd sheet for content\04-etc\zstd\. The Windows ZIP is the
# official meta/zstd release; the Linux archive is the static musl build from
# thejjw/zstd-static because upstream publishes no Linux binary. Hashes are
# GitHub asset digests (platform digests, not publisher-signed checksums).
function Get-ZstdReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
ZSTD (WINDOWS AND STATIC LINUX X64)
===================================
{HEADER}

FILES
  ZSTWINFILE   zstd ZSTVER for Windows x64 (official GitHub ZIP, 1,560,495
               bytes): extracts zstd-vZSTVER-win64\zstd.exe (1,548,299
               bytes, unsigned, runs standalone), README.md,
               dll\libzstd.dll, dll\libzstd.dll.a, dll\libzstd.lib,
               static\libzstd_static.lib, include\*.h, and example\. No
               LICENSE/COPYING is inside the ZIP.
  ZSTLNFILE   zstd ZSTVER for Linux x86-64 (static musl tar.gz, 681,608
               bytes): extracts zstd-ZSTVER-x86_64-linux-musl/zstd
               (1,464,008 bytes, static-pie linked, stripped), LICENSE,
               COPYING, README.txt, version.txt, build-packages.txt, and
               licenses/ (musl, zlib, xz, lz4). Built by thejjw/zstd-static
               from the pinned upstream source tarball zstd-ZSTVER.tar.gz
               (SHA-256 ZSTSRC).

WINDOWS
    Expand-Archive .\ZSTWINFILE -DestinationPath .\zstd
    .\zstd\zstd-vZSTVER-win64\zstd.exe --version
    .\zstd\zstd-vZSTVER-win64\zstd.exe file.txt
    .\zstd\zstd-vZSTVER-win64\zstd.exe -d file.txt.zst
  Use 7za from ..\7zip\ to open the ZIP when PowerShell is unavailable.
  The Windows binary supports .zst (default), .gz, and .lz4; .xz is not
  available in this build. Select other formats with --format=gzip or
  --format=lz4. zstd.exe needs no DLL beside it.

LINUX
    tar -xzf ZSTLNFILE
    chmod +x zstd-ZSTVER-x86_64-linux-musl/zstd
    ./zstd-ZSTVER-x86_64-linux-musl/zstd --version
    ./zstd-ZSTVER-x86_64-linux-musl/zstd file.txt
    ./zstd-ZSTVER-x86_64-linux-musl/zstd -d file.txt.zst
  The Linux build is static-pie linked and stripped, so it needs no shared
  libraries or musl loader. Copy the archive or binary to a Linux filesystem
  before running it when the USB stick is exFAT or FAT: those filesystems
  cannot store the executable bit, so chmod +x cannot make it runnable there.
  For a user-local install, copy zstd to ~/.local/bin; for all users, copy
  it to /usr/local/bin. It supports .zst (default), .gz, .xz, and .lz4
  (select with --format=...).

REQUIREMENTS AND NOTES
  - Upstream meta/zstd publishes Windows binaries and source tarballs only,
    no Linux binary or package. The Linux row is the static musl build from
    thejjw/zstd-static made from the pinned upstream source tarball.
  - The Windows ZIP omits LICENSE/COPYING; upstream is dual-licensed under
    BSD-3-Clause (LICENSE) or GPL-2.0 (COPYING):
    https://github.com/meta/zstd/blob/vZSTVER/LICENSE
    https://github.com/meta/zstd/blob/vZSTVER/COPYING
    The Linux archive carries both plus notices for musl, zlib, liblzma, and
    lz4 in licenses/.
  - Version ZSTVER is a security release fixing CVE-2026-124851; upgrading
    is recommended.
  - Both executables are unsigned; verify the archive SHA-256.

INTEGRITY
  The GitHub releases publish no separate checksum file for the binary
  archives; the pins are GitHub release asset digests (platform-computed
  digests, not publisher-signed checksums):
    ZSTWINFILE  ZSTWINHASH
    ZSTLNFILE  ZSTLNHASH
  The upstream source tarball publishes zstd-ZSTVER.tar.gz.sha256 and .sig;
  the Linux build repository records the pinned source SHA-256 ZSTSRC.
  Verify the archives by hand:
    Get-FileHash .\ZSTWINFILE -Algorithm SHA256
    sha256sum ./ZSTLNFILE
  Release pages:
    ZSTWINPAGE
    ZSTLNPAGE
'@
    return Add-TopicReadmeHeader -Text $text.Replace('ZSTWINFILE', $script:FileZstdWindows).Replace('ZSTLNFILE', $script:FileZstdLinuxX64).Replace('ZSTVER', $script:ZstdVersion).Replace('ZSTWINHASH', $script:ZstdWindowsSha256).Replace('ZSTLNHASH', $script:ZstdLinuxX64Sha256).Replace('ZSTSRC', '2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8').Replace('ZSTWINPAGE', $script:ZstdReleasesUrl).Replace('ZSTLNPAGE', $script:ZstdLinuxBuildReleasesUrl) -Meta (Get-TopicReadmeMeta -Topic 'zstd') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline TigerVNC sheet for content\04-etc\tigervnc\.
function Get-TigerVncReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
TIGERVNC VIEWER AND LINUX SERVER (offline)
==========================================
{HEADER}

FILES
  TVWIN   Windows x64 standalone viewer, no installer.
  TVTAR   Linux x86_64 generic archive: viewer and X11 servers.

WINDOWS VIEWER (no install)
  Run .\TVWIN, enter the host and display (host:1) or host::5901.
  The viewer supports TLS/VeNCrypt when the server offers it. For general
  VNC and TigerVNC Linux servers, this is the preferred client.
  It may write per-user connection settings; it does not install a service.

LINUX (extract on a Linux filesystem, not the exFAT USB stick)
    mkdir -p ~/.local/tigervnc
    tar -xzf ./TVTAR -C ~/.local/tigervnc
    export TVROOT="$HOME/.local/tigervnc/tigervnc-TVVER.x86_64"
    export PATH="$TVROOT/usr/bin:$PATH"
  Check dependencies before relying on it:
    ldd "$TVROOT/usr/bin/x0vncserver" | grep 'not found'
  If libraries are missing, use the distribution's tigervnc package instead.

SHARE THE EXISTING X11 DESKTOP (recommended for rescue images)
  The generic tarball has x0vncserver but no w0vncserver. This works only on
  X11, not Wayland.
    rm -f /tmp/vnc.pass
    (umask 077; "$TVROOT/usr/bin/vncpasswd" /tmp/vnc.pass)
    "$TVROOT/usr/bin/x0vncserver" -display :0 -rfbauth /tmp/vnc.pass -localhost yes
  On the helper, in a second terminal, open a tunnel. The target must be
  running sshd; most live images do not start it by default.
    ssh -N -L 5900:localhost:5900 user@host
  Then connect from the helper with its own viewer:
    Windows: .\TVWIN localhost::5900
    Linux:   vncviewer localhost::5900
  On Linux, use vncviewer from the tarball or the distribution package.

DIRECT VIRTUAL X SESSION (X11 only)
  Using /tmp/vnc.pass from above, start Xvnc and a desktop on display :1:
    "$TVROOT/usr/bin/Xvnc" :1 -geometry 1920x1080 -depth 24 \
      -rfbauth /tmp/vnc.pass -localhost yes &
    DISPLAY=:1 startxfce4 &
  Tunnel 5901 and connect to localhost:1 or localhost::5901.
  Do not rely on the relocated usr/libexec/vncserver or usr/sbin/vncsession
  from an extracted tree: they expect /usr/bin/Xvnc, /etc/tigervnc, and PAM
  paths. Use the distribution package when you need its service wrapper.

SECURITY
  The default VNC password is weak and VNC Authentication truncates it to
  eight characters. x0vncserver on localhost plus an SSH tunnel is the safe
  recovery default.
  Direct TLS:
    -SecurityTypes TLSVnc with -rfbauth encrypts the session, but TLSVnc is
    anonymous TLS and does not prove the server identity.
    -SecurityTypes X509Vnc with -rfbauth uses a certificate for identity;
    also pass -X509Cert <cert> and -X509Key <key>, and make the viewer trust
    that certificate.
  Avoid X509Plain as a default: Plain authentication depends on the
  tigervnc PAM service, which may be absent on live images.

WAYLAND
  The generic tarball does not include w0vncserver. Mint Xfce, antiX, and
  SystemRescue use X11 and work with x0vncserver. Fedora GNOME is Wayland;
  use GNOME Remote Desktop (RDP) there, not this archive.

ULTRAVNC WINDOWS SERVERS
  TigerVNC viewer can use UltraVNC's classic VNC password. For UltraVNC
  MS Logon, DSM encryption, Repeater, or SC, use the UltraVNC viewer.

INTEGRITY
  Windows:
    Get-FileHash .\TVWIN -Algorithm SHA256
    Get-AuthenticodeSignature .\TVWIN
  Linux:
    sha256sum ./TVTAR
  Pinned values:
    TVWIN  TVWINHASH
    TVTAR  TVLINHASH
  TigerVNC publishes no checksum for either file; both SHA-256 values are
  first-download pins. The EXE is also Authenticode-valid, signer
  "Open Source Developer, Brian Hinz". If a file here stops matching its
  pinned value, treat it as damaged or tampered with and re-run the prep
  script to download it again.
  TigerVNC is GPL-2.0; source: https://github.com/TigerVNC/tigervnc

NOTES
  - x64 only. Windows 11 ARM runs the x64 viewer through emulation.
  - No Windows server is included; use UltraVNC for that.
  - Use -Prune to remove obsolete tracked TigerVNC downloads.
'@
    return Add-TopicReadmeHeader -Text $text.Replace('TVWINHASH', $script:TigerVncViewerSha256).Replace('TVLINHASH', $script:TigerVncLinuxSha256).Replace('TVWIN', $script:FileTigerVncWindows).Replace('TVTAR', $script:FileTigerVncLinux).Replace('TVVER', $script:TigerVncVersion) -Meta (Get-TopicReadmeMeta -Topic 'tigervnc') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline UltraVNC sheet for content\04-etc\ultravnc\. Windows server and viewer;
# the ZIP is the portable/WinPE path, the x64 installer the service path.
function Get-UltraVncReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
ULTRAVNC SERVER AND VIEWER FOR WINDOWS (offline)
================================================
{HEADER}

FILES
  UVZIP   Portable ZIP, x86 and x64 server/viewer, SecureVNC DSM plugin.
  UVINST  x64 installer for service-mode use.

PORTABLE (no install; use a local writable folder)
  Extract UVZIP to C:\Tools\UltraVNC, not directly on the USB stick.
    x64\vncviewer.exe   viewer
    x64\winvnc.exe      server
    x64\SecureVNCPlugin64.dsm
  Run the server elevated; otherwise UAC prompts can be black and
  Ctrl-Alt-Del may not reach the target. Set a password before the first
  connection; with no password the server refuses connections.
  Keep configuration and logs on the local disk, not on shared media.
  If you must run from the stick, delete the generated ultravnc.ini and logs
  before handing it over.
  Firewall rule (admin; replace the helper address):
    netsh advfirewall firewall add rule name="UltraVNC 5900" dir=in action=allow protocol=TCP localport=5900 remoteip=<helper-ip>
    netsh advfirewall firewall delete rule name="UltraVNC 5900"

WINPE
  Use the ZIP in portable mode; the server can run headless without Explorer.
  Base WinPE has no Expand-Archive. Extract on a working PC, or use 7za:
  7zr only opens .7z, so unpack the 7-Zip extra package first; then use
  "7za.exe x UVZIP -oC:\Tools\UltraVNC".
  In WinPE:
    wpeutil InitializeNetwork
    wpeutil DisableFirewall
  Test network drivers and the exact PE build before relying on it. HBCD PE
  is the WinPE in this kit.

INSTALLER / SERVICE MODE (normal Windows)
  Run UVINST, install Server and Viewer. Use service mode when you need the
  logon screen or unattended access. Open TCP 5900 to the helper only.
  Do not run the installed server and the portable server at the same time.

AUTHENTICATION AND ENCRYPTION
  - 1.8.3.2 and later retired MS-Logon II. Use the classic VNC password or the
    remaining MS Logon. Classic VNC passwords are cut to eight characters
    and are weak.
  - TigerVNC viewer can connect with the classic VNC password. For UltraVNC
    MS Logon, DSM encryption, Repeater, or SC, use UltraVNC viewer.
  - SecureVNC DSM: enable the plugin on both server and viewer. Non-DSM
    viewers, including TigerVNC, cannot connect to a DSM-only server.
  - Otherwise use an SSH/VPN tunnel. Windows has no sshd by default, and
    WinPE never does. With PuTTY:
      plink -R 5900:localhost:5900 user@linuxhost
    then on the Linux host:
      vncviewer localhost::5900
    A tunnel arrives from 127.0.0.1. If the server refuses it, enable
    "Allow Loopback Connections" in the server settings (portable or service
    mode), or set AllowLoopback=1 in the applicable ultravnc.ini, then
    restart the server.
    Optional reverse connect, where the target initiates:
      winvnc -connect helper.example:5500
      vncviewer -listen
    Reverse connect is unencrypted unless DSM or a tunnel is used, and TCP
    5500 must be reachable on the helper. Verify the exact syntax on the
    build you deploy.
  - Do not install the UVncVirtualDisplay driver unless a headless display is
    required.

INTEGRITY
  Get-FileHash .\UVZIP -Algorithm SHA256
  Get-FileHash .\UVINST -Algorithm SHA256
  Get-AuthenticodeSignature .\UVINST
  Pinned values:
    UVZIP   UVZIPHASH
    UVINST  UVINSTHASH
  No official SHA-256 is published for this release (uvnc.com release
  pages stop at 1.8.3.2); the pins are first-download values from uvnc.eu.
  The installer and the x64 viewer/server binaries are Authenticode-valid,
  signer "Open Source Developer Rudi De Vos". If a file here stops matching
  its pinned value, treat it as damaged or tampered with and re-run the
  prep script to download it again. UltraVNC is GPL-3.0;
  source: https://github.com/ultravnc/UltraVNC

NOTES
  - Windows-only. The ZIP includes x86 and x64; use x64 on current Windows.
  - Use -Prune to remove obsolete tracked UltraVNC downloads.
  - Prefer built-in RDP (mstsc) when the target edition supports it.
'@
    return Add-TopicReadmeHeader -Text $text.Replace('UVZIPHASH', $script:UltraVncZipSha256).Replace('UVINSTHASH', $script:UltraVncInstallerSha256).Replace('UVZIP', $script:FileUltraVncZip).Replace('UVINST', $script:FileUltraVncInstaller) -Meta (Get-TopicReadmeMeta -Topic 'ultravnc') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# CJK display font sheet for content\04-etc\fonts\. One Regular OTF plus its
# OFL license; install steps stay general and display-only.
function Get-FontsReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
CJK DISPLAY FONT
================
{HEADER}

FILES
  FONTFILE  Noto Sans Mono CJK KR Regular, version FONTVER; one
                       Regular weight, monospaced.
  FONTLICENSE        Upstream SIL OFL 1.1 license, byte-for-byte.

INSTALL - LINUX (no admin)
  mkdir -p ~/.local/share/fonts
  cp FONTFILE ~/.local/share/fonts/
  fc-cache -fv
  fc-list :lang=ko | grep -i "Noto Sans Mono CJK"
  fc-match "Noto Sans Mono CJK KR"
  Select "Noto Sans Mono CJK KR" in the terminal or editor and restart the app.
  System-wide: copy to /usr/local/share/fonts/ and run fc-cache -fv.
  A live session loses the install at reboot. Many desktop ISOs already ship
  Noto CJK; check fc-list first. If the Ventoy partition is busy, copy the
  file with copyparty or from a second stick.

INSTALL - WINDOWS (usually not needed)
  Full Windows already has CJK fonts (Malgun Gothic, Yu Gothic, Microsoft
  YaHei, JhengHei). Install this only if text shows boxes.
  Right-click the OTF > Install for all users (needs admin; may be under
  Show more options), or Settings > Personalization > Fonts.
  A command-line copy to %WINDIR%\Fonts does not register the font.
  Select "Noto Sans Mono CJK KR" explicitly in Windows Terminal: Settings >
  profile > Appearance > Font face. Classic conhost does not offer this
  CFF-based OTF. An added font is not used by automatic fallback.
  Optional fallback list: Cascadia Mono, Noto Sans Mono CJK KR.
  In WinPE, use the Install button if offered; otherwise prefer SSH or Linux.

USE
  Display only; no IME. Linux fontconfig usually falls back to the family;
  Windows requires selecting it. A bare Linux text console needs a GUI
  terminal or fbterm/kmscon; SSH from Tabby/PuTTY is simpler and renders CJK
  with the client font. Keep a UTF-8 locale.

INTEGRITY
  SHA-256:
    sha256sum FONTFILE
    Get-FileHash .\FONTFILE -Algorithm SHA256
  Pinned value: FONTHASH
  Source commit: FONTCOMMIT
  FONTLICENSE is the upstream Sans/LICENSE renamed byte-for-byte; the font is
  unmodified, so the Reserved Font Name "Source" does not apply. If an editor
  rewrites FONTLICENSE line endings, the next run re-downloads it.

LICENSE
  SIL Open Font License 1.1; see FONTLICENSE.
'@
    $body = $text.Replace('FONTFILE', $script:FileFont).Replace('FONTLICENSE', $script:FileFontLicense).Replace('FONTHASH', $script:FontSha256).Replace('FONTCOMMIT', $script:FontCommit).Replace('FONTVER', $script:FontVersion)
    return Add-TopicReadmeHeader -Text $body -Meta (Get-TopicReadmeMeta -Topic 'fonts') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Portable ImgBurn sheet for content\04-etc\imgburn\. Placeholders keep the
# version, payload file names, and hash in one edit point.
function Get-ImgBurnReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
IMGBURN (PORTABLE)
==================
{HEADER}

FILES
  bin/{IBEXE}             Portable disc burner/imager, version {IBVER}.
  bin/ImgBurnPreview.exe  Image preview helper used by Write mode.
  bin/ReadMe.txt          Official vendor readme (command-line switches).
  bin/{IBINI}             Settings; created on first close, stays on the stick.
  {IBLAUNCH}              Launcher; use it for portable mode.

START (no install, no registry writes)
  Double-click {IBLAUNCH}, or run:
    bin/{IBEXE} /PORTABLE /SETTINGS "bin/{IBINI}"
  /PORTABLE stops the file-association, autoplay, and shell-extension writes;
  /SETTINGS keeps settings in bin/{IBINI} instead of the registry. Starting
  bin/{IBEXE} directly still loads bin/{IBINI}, but may also write registry
  entries, so prefer the launcher.

BURN AN ISO TO CD/DVD/BD
  1. Start through the launcher, choose Write image file to disc.
  2. Source: browse for the .iso. Destination: the optical drive.
  3. Pick a safe Write Speed (4x-8x on old media), enable Verify, click Write.
  Without ImgBurn, Windows 11 can burn a plain ISO through the signed
  C:\Windows\System32\isoburn.exe (right-click the ISO > Burn disc image).

IMAGE A DISC OR BUILD ONE
  Read mode copies a CD/DVD/BD to an image file (ISO/MDS/CUE) for archiving.
  Build mode writes a folder tree or files to an ISO, including bootable
  discs. Verify mode re-reads a burned disc against its image.

SETTINGS AND CLEANUP
  bin/{IBINI} holds settings, recent paths, and window state; delete it to
  reset. It travels with the stick: do not leave private paths or credentials
  on shared media. ImgBurn writes logs to the folder chosen under
  Tools > Settings > General (by default the current user's Documents).
  No install or uninstall is needed: delete this folder to remove it.

INTEGRITY
  The files were extracted from the official {IBINST} installer and
  verified against these SHA-256 values:
{IBHASHES}
  The installer's SHA-256 is pinned in the prep script; it also matches the
  CRC32/MD5/SHA-1 published on imgburn.com. The extracted binaries are
  unsigned (Authenticode NotSigned), so the hash is the check. The installer
  itself is not shipped: its OpenCandy offer never runs.

NOTES
  - 2013 freeware, 32-bit x86, asInvoker (the app does not request admin).
  - Smart App Control or an AV policy may block unsigned binaries; allow the
    file, or use the signed isoburn.exe for a simple ISO burn.
  - Windows-only; WinPE is untested. x86 runs on x64 and on Windows 11 ARM
    through emulation.
'@
    $ibHashes = (@($script:ImgBurnPayload.Keys | ForEach-Object { '    ' + $_ + ': ' + $script:ImgBurnPayload[$_] }) -join "`r`n")
    return Add-TopicReadmeHeader -Text $text.Replace('{IBVER}', $script:ImgBurnVersion).Replace('{IBEXE}', $script:FileImgBurnExe).Replace('{IBINST}', $script:FileImgBurnInstaller).Replace('{IBLAUNCH}', $script:FileImgBurnLauncher).Replace('{IBINI}', $script:FileImgBurnIni).Replace('{IBHASHES}', $ibHashes) -Meta (Get-TopicReadmeMeta -Topic 'imgburn') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline Firefox ESR sheet for content\04-etc\firefox\. The live flow resolves
# the version; FBVER is only the fallback pinned in the script.
function Get-FirefoxReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
FIREFOX ESR (OFFLINE)
=====================
{HEADER}

FILES
  Firefox Setup <version>.exe  en-US x64 ESR installer, about 86 MB. The
                               exact resolved version and hash are recorded
                               in ..\..\README.txt.

INSTALL (machine-wide; needs an elevated shell)
  GUI: double-click the installer.
  cmd.exe:
    start "" /wait "Firefox Setup <version>.exe" /S
    start "" /wait "Firefox Setup <version>.exe" /S /MaintenanceService=false ^
      /DesktopShortcut=false /TaskbarShortcut=false /StartMenuShortcut=false
  PowerShell:
    Start-Process -Wait -FilePath ".\Firefox Setup <version>.exe" -ArgumentList '/S'
    Start-Process -Wait -FilePath ".\Firefox Setup <version>.exe" `
      -ArgumentList '/S','/MaintenanceService=false','/DesktopShortcut=false',`
      '/TaskbarShortcut=false','/StartMenuShortcut=false'
  All installer options imply silent mode; /S and -ms are equivalent.
  To inspect the payload without installing:
    cmd.exe: "Firefox Setup <version>.exe" /ExtractDir=<directory>
  (/ExtractDir must be the only option.)

UNINSTALL
  Settings > Apps > Mozilla Firefox, or from an elevated shell:
    cmd.exe:
      "%ProgramFiles%\Mozilla Firefox\uninstall\helper.exe" -ms
    PowerShell:
      & "$env:ProgramFiles\Mozilla Firefox\uninstall\helper.exe" -ms
  A per-user install uses the same helper under its install path.

PROFILE AND PRIVACY
  Profiles live in %APPDATA%\Mozilla\Firefox\Profiles. They hold history,
  bookmarks, saved passwords, and cookies; do not copy them to shared media,
  and delete the profile before handing the stick or PC to someone else.

VERSIONS AND UPDATES
  The prep script resolves FIREFOX_ESR from product-details.mozilla.org on
  every run and verifies the release SHA256SUMS. If that lookup or its
  checksum entry fails, it falls back to the pinned FBVER release and warns.
  -Prune removes older tracked installers after live verification, never
  on fallback. An offline PC does not update Firefox by itself: re-run the
  prep script and carry the newer installer.

INTEGRITY
  SHA-256 comes from the release SHA256SUMS published by Mozilla. The
  installer should be Authenticode-valid with Mozilla Corporation as signer;
  verify it with:
    Get-AuthenticodeSignature '.\Firefox Setup <version>.exe'
  The content README records the exact version, hash, and whether it was
  resolved live or from the pinned fallback.

NOTES
  - Tiny11 removes Edge and WebView2. Firefox ESR supplies the browser; it
    does not restore WebView2 for apps that embed it.
  - en-US, x64. ARM64 Windows runs this under emulation; language packs are
    not included.
  - Windows-only; WinPE is not supported. Firefox needs a full user session.
  - The MSI package exists upstream but is not stored here; this folder keeps
    the EXE full installer for a simple double-click or /S deployment.
'@
    return Add-TopicReadmeHeader -Text $text.Replace('FBVER', $script:FirefoxFallbackVersion) -Meta (Get-FirefoxReadmeMeta) -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Offline llamafile sheet for content\04-etc\llamafile\. Tokens keep the engine
# name, the model file names, and the pinned commit in one edit point.
function Get-LlamaFileReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
LLAMAFILE - OFFLINE LOCAL LLM (WINDOWS AND LINUX)
=================================================
{HEADER}

FILES
  LFEXE
              Stock standalone runtime, upstream name LFENGINE. Drives any
              compatible model bundle or GGUF, including files over 4 GB,
              and bundles the CUDA and Vulkan backends for Windows and Linux
              x86-64. Stock 0.10.7 cannot run the large Qwen4 model.
  QWEN4EXE
              Patched llamafile 0.10.7 engine for the large Qwen4 model;
              carries CUDA (untested) and Vulkan backends and is needed on
              Windows. Built by jjwsl from thejjw/llamafile fork commit
              7261a46 with Qwen4 support backported from llama.cpp PR
              #33626.
  BONSAI
              Default model: Bonsai-8B, about 1.2 GB. Prism ML's
              end-to-end 1-bit trained 8.19B-parameter model (Q1_0) bundled
              with the thin engine. Fits almost any AVX x86-64 PC with
              4 GB of RAM.
  VLFILE
              Small vision model: Liquid AI LFM3-VL-2B, 2.42 GB. Reads text
              and still images, including screenshots. Check transcribed
              codes and diagnoses against the original and trusted sources.
              Unofficial jjwsl build with stock llamafile 0.10.7, Q8_0
              weights and projector, CUDA and Vulkan. Default context:
              8192 tokens (model maximum 128000, not tested here).
  GEMMA
              Mid-size model: Gemma 4 E4B-it Q5_K_M, about 6.7 GB, text and
              image input. Needs about 8 GB of RAM or VRAM (0.10.6 used about 4 GB
              at -c 16384). The bundle holds two GGUF files: the model and a
              projector for its image and audio encoders.
  TB25
              Additional 27B model: Prism ML Ternary Bonsai 2.5 27B (Q2_0),
              about 8.1 GB, text and image input; a reasoning model derived
              from Qwen3.8-27B. Needs about 10 GB of RAM or RAM + VRAM. The
              unofficial jjwsl bundle holds a stock llamafile 0.10.7 engine,
              the model GGUF, and a Q8_0 image projector. Only Q2_0 works
              with stock llamafile; PTQ1_0 and PQ2_0 need Prism ML's fork,
              and the MTP draft head is unsupported. The repo also ships
              llamafile-0.10.7.exe, byte-identical to LFEXE, so this kit
              keeps only the existing stock engine.
  QWEN
              Large model: Qwen4-35B-A3B UD-Q4_K_M, about 36.1 GB, text and
              image input; a mixture-of-experts model with about 3B active
              parameters. Needs about 40 GB of RAM or RAM + VRAM. The
              unofficial jjwsl bundle holds the patched engine, two GGUF
              files (model and n-gram table), and an F16 image projector.
  ggml-cuda.dll  ggml-vulkan.dll  ggml-cuda.so  ggml-vulkan.so
              Standalone GPU backends: the same bytes LFEXE bundles. They
              serve a model bundle that runs directly (untested with the
              Qwen4 bundle on Linux), because llamafile looks for
              ggml-<backend>.dll or .so next to the executable before
              anything else.
  ggml-rocm.dll  ggml-rocm.so
              AMD HIP backend, experimental. Not bundled in any engine; it
              needs the ROCm runtime on the host (see GPU).

REQUIREMENTS
  Windows 10+ x64 or Linux x86-64, CPU with AVX. No install, no admin, no
  network. The files are unsigned executables: Hugging Face's scanner labels
  several of them Suspicious or Unsafe, and Microsoft Defender or
  SmartScreen may block or quarantine them. Compare the SHA-256 with
  ..\..\README.txt before allowing a file.

WINDOWS (PowerShell, from this folder)
    .\LFEXE -m .\BONSAI --cli -p "Your question"
      One answer to the prompt, then exit.
    .\LFEXE -m .\BONSAI
      Terminal chat plus the web UI on localhost:8080.
    $g = '.\GEMMA@GEMMAGGUF'
    .\LFEXE -m $g -c 16384 --cli -p "Your question"
      The mid-size model through the engine, the same way as the large
      model below. Gemma 4 thinks first and prints its thinking; add
      --nothink for the answer only.
    $b = '.\TB25@TB25GGUF'
    $bm = '.\TB25@TB25MM'
    .\LFEXE -m $b --mmproj $bm -c 32768 -fa on --temp 1.0 --top-p 0.95 --top-k 20 --min-p 0 --cli -p "Your question"
      Ternary Bonsai 2.5 27B through the stock engine. Through an engine
      the bundle's .args defaults are not read, so pass -c, -fa, and the
      sampling flags explicitly; min_p must be 0 (llama.cpp defaults it to
      0.05, which degrades the model in thinking mode). The model and
      projector are both loaded from inside the bundle with @ (reported
      tested with llamafile 0.10.7 by the packager). Leave out --cli -p ...
      for terminal chat plus the web UI, or add --server for the web UI and
      OpenAI-compatible API only.
    $q = '.\QWEN@QWENGGUF'
    .\QWEN4EXE -m $q -c 32768 --temp 1.0 --top-p 0.95 --top-k 20 --cli -p "Your question"
      The large model through its patched engine. Through an engine the
      bundle's .args defaults are not read, so pass -c and the sampling flags
      explicitly. The Qwen4 and Gemma bundles hold more than one GGUF file,
      so the engine needs the member name after the @; the bundle alone fails
      with "multiple .gguf files found in zip archive". Stock LFEXE cannot
      run the large model (unknown pre-tokenizer type: qwen4). IMAGE INPUT
      below covers pictures.
  The default bundle also runs by itself: copy BONSAI to a writable folder,
  rename the copy Bonsai-8B.exe, and double-click it. That path has no GPU
  backend unless the ggml-*.dll files sit next to it. The mid-size, Ternary
  Bonsai 2.5, and large bundles cannot run that way: Windows cannot execute a file over 4 GB,
  so they always go through an engine (LFEXE for Gemma and Ternary Bonsai
  2.5, QWEN4EXE for Qwen4).

LFM3-VL-2B (SMALL VISION, STILL IMAGES)
  On Windows, copy VLFILE to a writable folder and append .exe to the
  copy. Keep the original name here so the next run can verify it.
  In PowerShell from the copy's folder, with a screenshot named screen.png:
    .\VLFILE.exe --cli --gpu disable --image screen.png -p "Read the text."
  The bundle loads its own projector. On Linux use the original filename
  (packager tested WSL Ubuntu CPU; native Linux untested here).

IMAGE INPUT (THE MID-SIZE, TERNARY 2.5, AND LARGE MODELS, WINDOWS)
  For the Ternary Bonsai 2.5 bundle, the packager reports that both the
  model and the Q8_0 projector load from inside the bundle with @ (see the
  Windows command above). If --mmproj from the bundle does not work, or for
  the Gemma and Qwen4 bundles, extract the projector once with Windows
  tar.exe (about 630 MB for Ternary Bonsai 2.5, about 992 MB for Gemma,
  about 899 MB for Qwen4) and pass the plain file:
    tar -xf TB25 TB25MM
    $bm = '.\TB25MM'
    .\LFEXE -m $b --mmproj $bm -c 32768 -fa on --temp 1.0 --top-p 0.95 --top-k 20 --min-p 0 --image pic.png --cli -p "Describe this picture"
    tar -xf QWEN QWENMM
    $m = '.\QWENMM'
    .\QWEN4EXE -m $q --mmproj $m -c 32768 --temp 1.0 --top-p 0.95 --top-k 20 --image pic.png --cli -p "Describe this picture"
    tar -xf GEMMA GEMMAMM
    $gm = '.\GEMMAMM'
    .\LFEXE -m $g --mmproj $gm -c 16384 --image pic.jpg --cli -p "Describe this picture"
  On Linux the Gemma and Ternary Bonsai 2.5 bundles load their projectors
  by themselves when they run directly; the Qwen4 bundle should too, but its
  Linux direct run is untested (see NOTES).

LINUX
    chmod +x LFEXE BONSAI VLFILE GEMMA TB25 QWEN
    ./LFEXE -m ./BONSAI --cli -p "Your question"
    ./BONSAI --cli -p "Your question"
    sh ./VLFILE --cli --gpu disable --image screen.png -p "Read the text."
    ./GEMMA -c 16384 --cli -p "Your question"
    ./TB25 --cli -p "Your question"
    ./TB25 --cli --image pic.png -p "Describe this picture"
    ./QWEN --cli -p "Your question"
  Any bundle can run directly here, whatever its size; the Qwen4 direct run
  is untested (see NOTES). Qwen4's built-in defaults are --ctx-size 32768,
  --temp 1.0, --top-p 0.95, --top-k 20; Gemma's built-in context size is
  16384; Ternary Bonsai 2.5's built-in defaults are -fa on, context 32768,
  and --temp 1.0 --top-p 0.95 --top-k 20 --min-p 0 with presence penalty 0.
  On WSL, if direct execution fails with Invalid argument, run the bundle
  through sh: sh ./TB25 --cli -p "Your question". On some distributions an
  APE binary needs the ape loader registered in binfmt_misc; see
  Troubleshooting in LFDOC.

MODES AND FLAGS
  --cli      answer -p once and exit        --chat   terminal chat only
  --server   web UI and OpenAI-style API on localhost:8080 (no mode flag
             starts chat and server together)
  -n N       tokens to generate             --no-display-prompt
  -c N       context size                   --temp 0  deterministic output
  --nothink  CLI only: skip a reasoning model's thinking output

GPU
  llamafile loads ggml-(cuda|rocm|vulkan).(so|dll) from, in order: the
  folder of the executable, the engine bundle, ~/.llamafile/v/<version>,
  then the home folder. Standalone ggml-*.so or ggml-*.dll files in the
  executable's folder load before the engine's bundled backends. LFEXE
  and QWEN4EXE bundle CUDA and Vulkan for Windows and Linux. The Qwen4
  bundle's own Linux engine carries no GPU backends; the Ternary Bonsai 2.5
  bundle's embedded engine is the same stock 0.10.7 build as LFEXE. On
  Windows the Ternary Bonsai 2.5 GPU path goes through LFEXE with the
  bundle@gguf members, not by executing the >4 GB bundle directly.
  The stock 0.10.7 Linux .so files beside this README are untested with it.
  QWEN4EXE also bundles CUDA and Vulkan; with the stock .dll files in this
  folder they load first, and it also ran with Vulkan from a folder without
  them.
  NVIDIA needs compute capability 7.5 or newer (RTX 20, GTX 16) and only
  the driver.
  AMD without the HIP SDK: use Vulkan. Pass -ngl 999 to offload;
  --gpu nvidia, amd, or vulkan turns a silent CPU fallback into an error;
  --gpu disable forces CPU. On Windows, Qwen4 on AMD Vulkan also needs
  -ot per_layer_token_embd=CPU: the AMD driver limits one GPU buffer to
  2 GiB, so the 11.5 GB n-gram table stays in system RAM. CUDA is untested
  with the Qwen4 build; ROCm is never bundled: copy ggml-rocm.dll or
  ggml-rocm.so next to the executable. It needs the ROCm runtime on the
  host (Windows: amdhip64_7.dll and libhipblas.dll from the AMD HIP SDK)
  and a gfx906, gfx942, gfx1030-1032, or gfx1100-1103 GPU. Ternary Bonsai
  2.5 27B's GPU offload path is untested by its packager; local Vulkan
  testing on the prep PC succeeded, and the details are under NOTES below.

CODING AGENT
  ..\pi\ runs the pi coding agent against these models through --server
  mode: .\pi-local.ps1 -StartLlamafile BONSAI from that folder starts this
  folder's LFEXE on a free port and connects pi to it. See ..\pi\README.txt.

INTEGRITY
  SHA-256 values are the Hugging Face LFS digests (lfs.oid) of the files in
  mozilla-ai/llamafile_0.10 at commit
    LFREV
  (LFEXE, the GPU backends, BONSAI, and GEMMA),
  jjwsl/qwen4-35b-a3b-llamafile at commit
    QWEN4REV
  (QWEN and QWEN4EXE),
  jjwsl/lfm3-vl-2b-llamafile at commit
    VLREV
  (VLFILE), and
  jjwsl/ternary-bonsai-2.5-27b-llamafile at commit
    TB25REV
  (TB25), recorded in ..\..\README.txt. They are platform-computed digests
  of the uploads, not publisher-signed checksums. The GitHub release asset
  digest of LFENGINE is the same hash. The Ternary Bonsai 2.5 repository's
  model-card README publishes the SHA-256 of TB25; the pinned value matches
  both that published value and the Hugging Face lfs.oid. That repo also
  ships llamafile-0.10.7.exe, byte-identical to LFEXE, so this kit keeps
  only the existing stock engine. The LFM3-VL pin also matches the
  packager's unsigned SHA256SUMS (saved as VLSUMS when available).
  Check a file with:
    Get-FileHash .\VLFILE -Algorithm SHA256
    Get-FileHash .\BONSAI -Algorithm SHA256
    Get-FileHash .\TB25 -Algorithm SHA256
  To read the current values or to re-pin, open
    LFTREE
    QWEN4TREE
    TB25TREE
    VLTREE
  and update the files from each repo together. An in-place update needs
  free space for the largest replacement (about 36.1 GB) while keeping the
  current file; a newly named bundle (for example a new large model) needs
  its full size free in addition to any old files still in the folder.
  Never point the catalog at main: the repos replace their files in place
  on every release.

LICENSE
  llamafile: Apache-2.0; the Qwen4 backport is under MIT like llama.cpp.
  LFM3-VL-2B: Liquid AI LFM Open License v1.0. Commercial use is restricted
  to entities below USD 10 million annual revenue. See the embedded LICENSE
  for terms and definitions. Keep the license and notices when sharing.
  Bonsai-8B: Apache-2.0 (Prism ML). Gemma 4 E4B-it: Apache-2.0 (Google).
  Its GGUF names Unsloth as the quantizer, but the embedded file is not the
  one of that name in unsloth/gemma-4-E4B-it-GGUF, so the
  producer of the Q5_K_M quant is unconfirmed. Qwen4-35B-A3B:
  Apache-2.0 (Qwen); GGUF quantization by Unsloth; packaged as an unofficial
  llamafile build by jjwsl (not made or endorsed by Qwen or Mozilla).
  Ternary Bonsai 2.5 27B: Apache-2.0 (Prism ML; derived from Qwen3.8-27B
  by Qwen/Alibaba, Apache-2.0); LICENSE, NOTICE.txt, and PROVENANCE.txt are
  embedded in the bundle; packaged as an unofficial llamafile build by
  jjwsl (not made or endorsed by Prism ML, Qwen, or Mozilla).

NOTES
  - The Gemma bundle embeds the Linux ggml-cuda.so and ggml-vulkan.so; the
    Qwen4 bundle's own engine carries no GPU backends, and the stock 0.10.7
    Linux .so files beside this README were not tested with it. On Windows
    the GPU path is LFEXE for Gemma and QWEN4EXE for Qwen4; the stock .dll
    files in this folder take precedence over QWEN4EXE's bundled backends.
    The Qwen4 repo ships no ROCm backend; the standalone ggml-rocm.* files
    beside this README are untested with Qwen4.
  - By default re-runs do not delete files that left the catalog. Use
    -Prune to remove obsolete tracked bundles and engines. Files predating
    the first inventory and no longer in the catalog need manual cleanup.
  - The large model's native context is 1048576 tokens and the mid-size
    model's is 131072; an engine's default (-c 0) uses the model's own, so
    pass -c explicitly through an engine (32768 for Qwen4, 16384 for Gemma).
    Run directly, the Qwen4 bundle uses its built-in --ctx-size 32768 with
    --temp 1.0 --top-p 0.95 --top-k 20; Gemma's bundle uses 16384.
  - Qwen4 thinking is on by default (reasoning_effort high; levels xhigh,
    high, low, off). Add --nothink in the CLI or send "reasoning_effort":
    "off" in an API request; the server returns it as reasoning_content.
  - Ternary Bonsai 2.5 27B: the model supports up to 262144 tokens of
    context and the bundle defaults to 32768. Through LFEXE pass -c
    explicitly (the bundle's .args defaults are not read), and pass
    --temp 1.0 --top-p 0.95 --top-k 20 --min-p 0; min_p must be 0. The
    chat template defaults to reasoning_effort xhigh (medium is also
    supported). In server/API mode, --reasoning-budget 0 returned only the
    answer content; in --cli mode it did not suppress thinking, and neither
    did --chat-template-kwargs '{"enable_thinking":false}', so use server
    mode when thinking must be off. Only Q2_0 works with stock llamafile;
    PTQ1_0 and PQ2_0 require Prism ML's fork and the MTP draft head is not
    supported. The packager reports testing on Windows 11 and WSL Ubuntu on
    2026-12-15 (2,048-token smoke context, no image inference, GPU untested).
  - Local Vulkan test on Windows 11 (AMD Ryzen AI MAX+ 395 w/ Radeon
    8060S Graphics, AMD proprietary driver, 2026-12-15): worked. With LFEXE
    --gpu vulkan -ngl 999 and the bundle@model plus --mmproj bundle@member
    command at -c 2048 -n 16 --nothink --cli -p "2+2=?" (with --verbose to
    show the backend lines): exit 0, loaded ggml-vulkan.dll from this
    folder, found the AMD Radeon(TM) 8060S Graphics, assigned all 64 layers
    to Vulkan0 (compute buffer 262.50 MiB), and answered 4. No
    -ot per_layer_token_embd=CPU was needed for this model on the 8060S.
    Image inference was not tested (llamafile reported the vision model
    was not loaded because no --image was given).
  - Verified locally on Windows 11 (Ryzen AI MAX+ 395, 128 GB, 2026-12-15):
    text with -c 32768 --nothink, image input through the extracted
    projector, and Vulkan with --gpu vulkan -ngl 999 -ot
    per_layer_token_embd=CPU answered, both in this folder and with only
    the engine and bundle present. CUDA was not tested; the Linux direct
    run was not tested locally (WSL needed the APE loader).
  - Windows 11 ARM runs the x86-64 engines through emulation; WinPE is
    untested. Documentation: LFDOC
'@
    $text = $text.Replace('VLFILE', $script:FileLlamaFileLfm).Replace('VLSUMS', $script:FileLlamaFileLfmSums).Replace('VLREV', $script:LlamaFileLfmRevision).Replace('VLTREE', $script:LlamaFileLfmTreeUrl)
    return Add-TopicReadmeHeader -Text $text.Replace('LFTREE', $script:LlamaFileTreeUrl).Replace('LFDOC', $script:LlamaFileDocUrl).Replace('LFREV', $script:LlamaFileRevision).Replace('LFENGINE', $script:FileLlamaFileEngine).Replace('LFEXE', $script:FileLlamaFileExe).Replace('BONSAI', $script:FileLlamaFileBonsai).Replace('QWEN4TREE', $script:LlamaFileQwen4TreeUrl).Replace('QWEN4REV', $script:LlamaFileQwen4Revision).Replace('QWEN4EXE', $script:FileLlamaFileQwen4Exe).Replace('QWENGGUF', $script:FileLlamaFileQwen4Gguf).Replace('QWENMM', $script:FileLlamaFileQwen4Mmproj).Replace('QWEN', $script:FileLlamaFileQwen4).Replace('GEMMAGGUF', $script:FileLlamaFileGemmaGguf).Replace('GEMMAMM', $script:FileLlamaFileGemmaMmproj).Replace('TB25TREE', $script:LlamaFileBonsai25TreeUrl).Replace('TB25REV', $script:LlamaFileBonsai25Revision).Replace('TB25GGUF', $script:FileLlamaFileBonsai25Gguf).Replace('TB25MM', $script:FileLlamaFileBonsai25Mmproj).Replace('TB25', $script:FileLlamaFileBonsai25).Replace('GEMMA', $script:FileLlamaFileGemma) -Meta (Get-TopicReadmeMeta -Topic 'llamafile') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Usage sheet for content\04-etc\pi\. Braced tokens keep the version, archive
# names, hashes, and the llamafile model names in one edit point.
function Get-PiReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
PI - OFFLINE CODING AGENT (WINDOWS AND LINUX)
=============================================
{HEADER}

WHAT IT IS
  pi is a terminal coding agent: a language model plans the work and pi
  reads and edits files and runs shell commands for it. Here it runs with no
  network, against the models in ..\llamafile\ or any other OpenAI-compatible
  server you can reach (llama.cpp, Ollama, LM Studio, vLLM, a LAN machine).
  No install and no admin rights.

FILES
  {PIZIP}
              pi {PIVER} for Windows x64: one standalone pi.exe plus docs,
              about 59 MB.
  {PITAR}
              pi {PIVER} for Linux x86-64: one standalone pi binary plus
              docs, about 56 MB (glibc; see NOTES).
  {PISUMS}
              The release SHA256SUMS file for both archives.
  pi-local.ps1  Windows helper: finds or starts a server, writes pi's model
              settings, and runs pi (see QUICK START - WINDOWS).
  pi-local.cmd  The same helper for cmd.exe or a double-click.
  pi-local.sh   Linux helper (bash; needs curl or wget, tar, and sha256sum,
              shasum, or openssl).
  models.example.json
              Template for MANUAL SETUP.
  pi-data\    Created by the helpers on first use: pi settings (agent\),
              sessions, the extracted program, and llamafile logs.

QUICK START - WINDOWS (PowerShell, from this folder)
  Start a model and pi together:
    .\pi-local.ps1 -StartLlamafile {BONSAI}
  The first run checks the SHA-256 of the ZIP above and extracts it into
  pi-data\. The helper starts ..\llamafile\{LFEXE} on the first free
  port from 8080, waits until it answers, writes pi's models.json, and runs
  pi. Quitting pi stops that server; add -KeepServer to leave it running.

  Use a server that is already running (started by hand, Ollama, LM Studio):
    ..\llamafile\{LFEXE} -m ..\llamafile\{BONSAI} --server --port 8080 -c 16384 -a bonsai-8b
    .\pi-local.ps1          (in a second window)
  -a names the model; without it the server reports the model file's path
  as its id, which also works.
  Without -BaseUrl the helper probes 127.0.0.1: port 8080 first, then 8081,
  8000, 1234 (LM Studio), 9931 (llama.cpp router), 11434 (Ollama), 5000,
  5001, and 3000, then every other listening loopback port. A port counts
  only when GET /v1/models returns a model list; -Ports 8090,8091 replaces
  the fixed list. -ApiKey is used only with -BaseUrl or -StartLlamafile: a
  server that needs a key does not answer the scan, and the scan never sends
  one.

  A server on another machine:
    .\pi-local.ps1 -BaseUrl http://192.168.1.20:8080/v1 -ContextWindow 32768
  Add -ApiKey <key> when the server needs one. The key reaches pi through the
  PI_LOCAL_API_KEY environment variable and is never written to pi-data\.

  One question without the full-screen interface:
    .\pi-local.ps1 --print "List the files in this folder and say what they do"
  pi's own options pass through: long ones work anywhere (--print, --thinking
  off); in a PowerShell session put -- before short ones:
    .\pi-local.ps1 -- -p "Your question"
  When scripts are blocked, use pi-local.cmd with the same options (long pi
  options only; -LlamafileArgs works only from a PowerShell session), or:
    powershell -NoProfile -ExecutionPolicy Bypass -File .\pi-local.ps1
  -Model <id> picks one of several served models; -NoLaunch prepares
  everything and prints the pi command instead of running it.

  The larger models through their engines (commands as in
  ..\llamafile\README.txt; not tested with pi, see NOTES):
    .\pi-local.ps1 -StartLlamafile '{GEMMA}@{GEMMAGGUF}'
    .\pi-local.ps1 -StartLlamafile '{TB25}@{TB25GGUF}' -ContextWindow 32768 -LlamafileArgs '-fa','on','--temp','1.0','--top-p','0.95','--top-k','20','--min-p','0'
    .\pi-local.ps1 -StartLlamafile '{QWEN}@{QWENGGUF}' -Engine ..\llamafile\{QWEN4EXE} -ContextWindow 32768 -LlamafileArgs '--temp','1.0','--top-p','0.95','--top-k','20'
  Add '-ngl','999' to -LlamafileArgs to offload to a GPU (GPU section of the
  llamafile sheet). -StartTimeoutSec (default 900) bounds the model load.

QUICK START - LINUX (bash, from this folder)
    bash ./pi-local.sh --start-llamafile {BONSAI}
    bash ./pi-local.sh                       (use a running server)
    bash ./pi-local.sh --base-url http://192.168.1.20:8080/v1 --context 32768
    bash ./pi-local.sh --print "List the files in this folder"
  The options mirror the Windows helper and are listed at the top of
  pi-local.sh (--model, --api-key, --engine, --llamafile-arg, --keep-server,
  --data-dir, --ports, --no-launch); anything else goes to pi. Run it with
  bash so the stick needs no exec bit. The first run checks the SHA-256 of
  the tar.gz above, extracts it into pi-data/, and makes sure pi starts. The
  llamafile engine runs through sh when it has no exec bit or under WSL
  (where Windows interop would grab the .exe); that path unpacks a small
  loader into pi-data/tmp. A USB mount that refuses to run programs (noexec)
  stops pi itself: pass a data folder on a Linux filesystem,
  --data-dir ~/pi-data.

RUNNING FROM ANOTHER LOCATION
  The helpers find everything relative to their own folder, so pi\ and
  llamafile\ can be copied anywhere (a local disk loads models much faster
  than a USB stick) as long as they stay side by side:
    <somewhere>\pi\          this folder
    <somewhere>\llamafile\   engines and models, for -StartLlamafile
  - pi\ alone works with a running server, or with absolute paths for a
    llamafile kept elsewhere:
      .\pi-local.ps1 -Engine D:\llm\{LFEXE} -StartLlamafile D:\llm\{BONSAI}
  - -DataDir <folder> (Linux: --data-dir) moves settings, sessions, and the
    extracted program, for example off a read-only stick or to share one
    setup between copies. Without it the helper uses pi-data beside itself,
    and %TEMP%\pi-local-data (Linux: a private $TMPDIR/pi-local-data-<uid>,
    /tmp when TMPDIR is unset) when that folder is not writable.
  - pi already extracted somewhere? -PiExe C:\path\pi.exe (Linux: --pi).

MANUAL SETUP (without the helpers)
  Extract the archive, copy models.example.json to models.json in a settings
  folder, edit baseUrl, the model id (GET <baseUrl>/models lists them),
  contextWindow (the server's context size, -c for llamafile), and apiKey
  ("none" for a server without a key; "$NAME" reads the key from the
  environment variable NAME), then run pi with that folder:
    Windows:
      mkdir C:\Tools\pi; tar -xf .\{PIZIP} -C C:\Tools\pi
      $env:PI_OFFLINE = '1'; $env:PI_CODING_AGENT_DIR = 'C:\Tools\pi-agent'
      C:\Tools\pi\pi.exe --model local/bonsai-8b
    Linux:
      mkdir -p ~/pi && tar -xzf ./{PITAR} -C ~/pi --strip-components=1
      PI_OFFLINE=1 PI_CODING_AGENT_DIR=~/pi-agent ~/pi/pi --model local/bonsai-8b
  On a PC with HTTP_PROXY or HTTPS_PROXY set, also set
  NO_PROXY=127.0.0.1,localhost (plus a LAN server's address) or pi sends
  those requests to the proxy.
  Without PI_CODING_AGENT_DIR pi keeps its settings in ~/.pi/agent in the
  user profile. Hosted providers (OpenAI, Anthropic, ...) need the network;
  see the providers page under {PIDOC}.

OFFLINE BEHAVIOR
  PI_OFFLINE=1, which the helpers always set, turns off pi's automatic
  startup requests to pi.dev (the version check and the model catalog
  refresh) and keeps package installs and updates off, so pi extensions must
  be staged by hand. pi then talks only to the server named in models.json;
  the helpers also add 127.0.0.1, localhost, and a -BaseUrl host on the
  local network (a private or link-local address, a name without dots, or
  .local/.lan/.internal) to NO_PROXY, so a proxy set on the PC (HTTP_PROXY,
  HTTPS_PROXY) never sees that traffic. Other hosts follow the PC's proxy.
  On the prep PC a --print run sent no request anywhere else (checked by
  routing pi through a logging proxy); the full-screen interface was not
  checked that way.

MODEL CHOICE AND SPEED
  pi's first request in a session carries about 3,500 to 4,000 tokens of
  instructions and tool definitions, and every file it reads adds more, so
  prompt processing speed decides how usable it is:
  - Measured on the prep PC (Intel Core Ultra 7 258V, CPU only; llamafile
    found no usable GPU) with -StartLlamafile {BONSAI} and a
    --print task to read a file and repeat a word from it: pi's first
    request (3,670 tokens) took 8.5 minutes at about 7 tokens per second
    before Bonsai-8B answered with a correct read tool call; the follow-up
    reused the server's prompt cache and took 15 seconds. The whole task,
    model load included, took 9 minutes 10 seconds. On a CPU-only PC this
    proves the setup works; it is too slow for real work.
  - Qwen4-35B-A3B is the model for real agent work (best at multi-step tool
    use), on a PC with a GPU llamafile can use or plenty of RAM; see
    ..\llamafile\README.txt for its size and flags.
  - The context must hold those instructions plus the files pi reads. The
    helper starts llamafile with -c 16384 unless -ContextWindow says
    otherwise, and reads the size from a server it finds (llama.cpp and
    llamafile report it). When a server does not report it (Ollama, most
    hosted APIs), the helper assumes 8192 and warns: pass the real value.

INTEGRITY
  {PISUMS} is the release's own SHA256SUMS file
  (unsigned); both pinned values also match the GitHub asset digests. The
  helpers check the archive hash again before the first extraction.
    Get-FileHash .\{PIZIP} -Algorithm SHA256
    sha256sum ./{PITAR}
  Pinned values:
    {PIZIP}  {PIZIPHASH}
    {PITAR}  {PITARHASH}
  The release names the files {PIWINASSET} and
  {PILINASSET}; this kit adds the version to the local names.
  Release page: {PIREL}

LICENSE
  pi: MIT (Earendil Inc.), stated in the archives' package.json. The models
  keep their own licenses (..\llamafile\README.txt).

NOTES
  - pi runs the shell commands the model asks for, with your rights. Start
    it in a folder you are willing to have changed and read what it does.
  - After a version bump, -Prune can remove old tracked archives. Delete
    unused pi-data\pi-<old>-* program folders by hand.
  - Tested on the prep PC (Windows 11 x64, 2026-12-19): pi-local.ps1 found a
    server on a random port through the listening-port scan; started
    Bonsai-8B on port 8081 while 8080 was taken, with the alias and context
    size the server then reported; stopped it when pi exited; passed -ApiKey
    without writing it to disk; and rejected a bad -BaseUrl. pi-local.sh did
    the same under WSL 2 (Ubuntu, glibc 2.39), starting llamafile through
    sh. Those checks used a stand-in server that answers like an
    OpenAI-compatible API, plus one real end-to-end task with Bonsai-8B on
    Windows (MODEL CHOICE AND SPEED). MANUAL SETUP, the -DataDir, -PiExe,
    -Ports, -Model, and -KeepServer options (and their Linux forms), absolute
    engine and model paths, and model ids that are file paths were also run
    on both. Not tested: the Gemma, Ternary Bonsai 2.5, and Qwen4 commands
    above with pi, an https -BaseUrl, a server on another machine reached
    with a proxy set (the LAN bypass rules have unit tests only),
    bare-metal Linux, musl systems such as Alpine, and Windows on ARM.
    Documentation: {PIDOC}
'@
    $tokens = [ordered]@{
        '{PIZIPHASH}' = $script:PiWindowsSha256
        '{PITARHASH}' = $script:PiLinuxSha256
        '{PIZIP}' = $script:FilePiWindows
        '{PITAR}' = $script:FilePiLinux
        '{PISUMS}' = $script:FilePiSums
        '{PIVER}' = $script:PiVersion
        '{PIREL}' = $script:PiReleasesUrl
        '{PIDOC}' = $script:PiDocUrl
        '{PIWINASSET}' = $script:PiWindowsAsset
        '{PILINASSET}' = $script:PiLinuxAsset
        '{LFEXE}' = $script:FileLlamaFileExe
        '{BONSAI}' = $script:FileLlamaFileBonsai
        '{GEMMAGGUF}' = $script:FileLlamaFileGemmaGguf
        '{GEMMA}' = $script:FileLlamaFileGemma
        '{TB25GGUF}' = $script:FileLlamaFileBonsai25Gguf
        '{TB25}' = $script:FileLlamaFileBonsai25
        '{QWENGGUF}' = $script:FileLlamaFileQwen4Gguf
        '{QWEN4EXE}' = $script:FileLlamaFileQwen4Exe
        '{QWEN}' = $script:FileLlamaFileQwen4
    }
    foreach ($key in $tokens.Keys) { $text = $text.Replace($key, [string]$tokens[$key]) }
    return Add-TopicReadmeHeader -Text $text -Meta (Get-TopicReadmeMeta -Topic 'pi') -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Windows helper written as content\04-etc\pi\pi-local.ps1. The helper text is
# literal; only the __PI_*__ tokens are replaced. Test it with
# tests\Prepare-PcRecovery.PiSmoke.ps1 after a change.
function Get-PiLocalPs1Text {
    $text = @'
#Requires -Version 5.1
<#
.SYNOPSIS
    Runs the pi coding agent offline against a local OpenAI-compatible server.
.DESCRIPTION
    Finds an OpenAI-compatible API (llamafile, llama.cpp, Ollama, LM Studio,
    vLLM, or a LAN server), writes a pi models.json for it into a portable
    data folder, and starts pi with PI_OFFLINE=1 so pi makes no startup
    network calls. Nothing is written to the user profile: pi settings and
    sessions live in -DataDir (default: pi-data next to this script, or a
    temp folder when that is not writable).

    Without -BaseUrl the script probes 127.0.0.1: port 8080 first, then
    other common ports, then every other listening loopback port. A port
    counts only when GET /v1/models returns a model list.

    -StartLlamafile starts a llamafile server from ..\llamafile\ on the first
    free port from 8080 up, waits until it answers, and stops it when pi
    exits (unless -KeepServer).

    Arguments this script does not know are passed to pi. Long options pass
    through as is (--print "question", --thinking off); in a PowerShell
    session, put -- before short ones (-- -p "question").
.EXAMPLE
    .\pi-local.ps1 -StartLlamafile Bonsai-8B.llamafile
.EXAMPLE
    .\pi-local.ps1
.EXAMPLE
    .\pi-local.ps1 -BaseUrl http://192.168.1.20:8080/v1 -ContextWindow 32768
.EXAMPLE
    .\pi-local.ps1 -StartLlamafile 'Qwen4-35B-A3B-UD-Q4_K_M.llamafile@Qwen4-35B-A3B-UD-Q4_K_M-00001-of-00002.gguf' -Engine ..\llamafile\llamafile-qwen4.exe -ContextWindow 32768
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    # OpenAI-compatible base URL (http://host:port or http://host:port/v1). Skips port probing.
    [string]$BaseUrl = '',
    # Model id to use; default is the first id the server lists.
    [string]$Model = '',
    # API key for servers that need one. Passed to pi through an environment variable, never written to disk.
    [string]$ApiKey = '',
    # Context window in tokens. Read from the server when 0; also the -c value for -StartLlamafile.
    [int]$ContextWindow = 0,
    # Model file to serve with llamafile (bundle, GGUF, or bundle@member), relative to the llamafile folder.
    [string]$StartLlamafile = '',
    # llamafile engine to run; default ..\llamafile\llamafile.exe.
    [string]$Engine = '',
    # Extra arguments for the llamafile server (for example -ngl 999).
    [string[]]$LlamafileArgs = @(),
    # Seconds to wait for a started server to answer.
    [int]$StartTimeoutSec = 900,
    # Leave a server started by -StartLlamafile running after pi exits.
    [switch]$KeepServer,
    # Path to pi.exe; default: extract the pi ZIP from this folder on first use.
    [string]$PiExe = '',
    # Folder for pi settings, sessions, and the extracted program.
    [string]$DataDir = '',
    # Ports to probe instead of the built-in list (the listening-port scan still follows).
    # Strings, so "8090,8091" also works through pi-local.cmd (powershell -File).
    [string[]]$Ports = @(),
    # Set everything up and print the pi command instead of running it.
    [switch]$NoLaunch,
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$PiArgs = @()
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# PowerShell 5.1 may offer only TLS 1.0 by default; https servers need TLS 1.2.
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
$script:PiVersion = '__PI_VERSION__'
$script:PiZipName = '__PI_ZIP__'
$script:PiZipSha256 = '__PI_ZIP_SHA256__'
$script:DefaultPorts = @(8080, 8081, 8000, 1234, 9931, 11434, 5000, 5001, 3000)
# Windows service hosts never serve an LLM API; skipping them keeps the scan fast.
$script:SkipProcesses = @('System', 'svchost', 'lsass', 'wininit', 'services', 'spoolsv', 'smss', 'csrss')
$script:ProviderId = 'local'

# Strips a trailing slash and appends /v1 when the URL has no path.
function ConvertTo-ApiBaseUrl([string]$Url) {
    $u = $Url.Trim().TrimEnd('/')
    if ($u -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') { $u = 'http://' + $u }
    $uri = [Uri]$u
    if ($uri.AbsolutePath -eq '/' -or $uri.AbsolutePath -eq '') { $u = $u + '/v1' }
    return $u
}

# GETs a URL and returns the parsed JSON, or $null on any failure. Never throws.
# True for loopback and local-network hosts (private or link-local IPs, names
# without dots, .local/.lan/.internal/.home.arpa): these never go through a proxy.
function Test-LocalHost([string]$HostName) {
    $h = $HostName.Trim('[', ']').ToLowerInvariant()
    if ($h -eq 'localhost') { return $true }
    if ($h -match '\.(local|lan|internal|home\.arpa)$') { return $true }
    $ip = $null
    if ([Net.IPAddress]::TryParse($h, [ref]$ip)) {
        if ([Net.IPAddress]::IsLoopback($ip)) { return $true }
        $b = $ip.GetAddressBytes()
        if ($ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork) {
            return (($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254))
        }
        return ($ip.IsIPv6LinkLocal -or (($b[0] -band 0xfe) -eq 0xfc))
    }
    return (-not $h.Contains('.'))
}

# The proxy pi would use for $Url (HTTP(S)_PROXY unless the host is local or in
# NO_PROXY), so the helper's probe and pi reach the server the same way. $null = direct.
function Get-ProxyFor([string]$Url) {
    $uri = [Uri]$Url
    if (Test-LocalHost $uri.Host) { return $null }
    foreach ($entry in (([string]$env:NO_PROXY) -split ',')) {
        $e = $entry.Trim().TrimStart('.').ToLowerInvariant()
        if ($e -and ($e -eq '*' -or $uri.Host -eq $e -or $uri.Host.EndsWith('.' + $e))) { return $null }
    }
    $proxyUrl = $env:HTTP_PROXY
    if ($uri.Scheme -eq 'https' -and $env:HTTPS_PROXY) { $proxyUrl = $env:HTTPS_PROXY }
    if (-not $proxyUrl) { return $null }
    return (New-Object Net.WebProxy($proxyUrl))
}

function Get-JsonOrNull([string]$Url, [string]$Key = '', [int]$TimeoutMs = 2000) {
    try {
        $req = [Net.HttpWebRequest]::Create($Url)
        $req.Method = 'GET'
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        $req.Accept = 'application/json'
        $req.Proxy = Get-ProxyFor $Url
        if ($Key) { $req.Headers['Authorization'] = 'Bearer ' + $Key }
        $resp = $req.GetResponse()
        try {
            $reader = New-Object IO.StreamReader($resp.GetResponseStream(), [Text.Encoding]::UTF8)
            $body = $reader.ReadToEnd()
        } finally { $resp.Close() }
        return ($body | ConvertFrom-Json)
    } catch {
        return $null
    }
}

# Returns @{ BaseUrl; Models; Data } when $BaseUrl/models lists at least one model, else $null.
function Test-OpenAiEndpoint([string]$Base, [string]$Key = '', [int]$TimeoutMs = 2000) {
    $json = Get-JsonOrNull -Url ($Base + '/models') -Key $Key -TimeoutMs $TimeoutMs
    if ($null -eq $json -or $null -eq $json.PSObject.Properties['data']) { return $null }
    $items = @($json.data | Where-Object { $_ -and $_.PSObject.Properties['id'] -and $_.id })
    if ($items.Count -eq 0) { return $null }
    return [pscustomobject]@{ BaseUrl = $Base; Models = @($items | ForEach-Object { [string]$_.id }); Data = $items }
}

# Lists TCP ports listening on loopback or all addresses, minus Windows service hosts.
function Get-ListeningPorts {
    $result = @()
    try {
        $conns = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalAddress -in @('127.0.0.1', '0.0.0.0', '::', '::1') })
    } catch {
        return $result
    }
    foreach ($c in $conns) {
        $name = ''
        try { $name = (Get-Process -Id $c.OwningProcess -ErrorAction Stop).ProcessName } catch { $name = '' }
        if ($name -in $script:SkipProcesses) { continue }
        if ($result -notcontains [int]$c.LocalPort) { $result += [int]$c.LocalPort }
    }
    return ($result | Sort-Object)
}

# Probes candidate loopback ports in order and returns the first endpoint that answers.
# Parses -Ports values ("8090,8091", "8090 8091", or an array) into port numbers; throws on junk.
function ConvertTo-PortList([string[]]$Values) {
    $result = @()
    foreach ($part in (($Values -join ',') -split '[,;\s]+')) {
        if (-not $part) { continue }
        $n = 0
        if (-not [int]::TryParse($part, [ref]$n) -or $n -lt 1 -or $n -gt 65535) { throw "-Ports: '$part' is not a port number." }
        $result += $n
    }
    return ,$result
}

function Find-LocalEndpoint([int[]]$Candidates, [string]$Key = '') {
    $tried = @()
    $order = @($Candidates)
    foreach ($p in (Get-ListeningPorts)) { if ($order -notcontains $p) { $order += $p } }
    foreach ($port in $order) {
        if ($tried -contains $port) { continue }
        $tried += $port
        $found = Test-OpenAiEndpoint -Base ("http://127.0.0.1:{0}/v1" -f $port) -Key $Key -TimeoutMs 1500
        if ($found) { return $found }
    }
    return $null
}

# Reads the server context size: model meta.n_ctx (llama.cpp, llamafile), then /props; 0 when unknown.
function Get-EndpointContext($Endpoint, [string]$ModelId, [string]$Key = '') {
    $item = @($Endpoint.Data | Where-Object { [string]$_.id -eq $ModelId }) | Select-Object -First 1
    if ($item -and $item.PSObject.Properties['meta'] -and $item.meta -and $item.meta.PSObject.Properties['n_ctx']) {
        $n = 0
        if ([int]::TryParse([string]$item.meta.n_ctx, [ref]$n) -and $n -gt 0) { return $n }
    }
    $root = $Endpoint.BaseUrl -replace '/v1$', ''
    $props = Get-JsonOrNull -Url ($root + '/props') -Key $Key -TimeoutMs 3000
    if ($props -and $props.PSObject.Properties['default_generation_settings'] -and $props.default_generation_settings.PSObject.Properties['n_ctx']) {
        $n = 0
        if ([int]::TryParse([string]$props.default_generation_settings.n_ctx, [ref]$n) -and $n -gt 0) { return $n }
    }
    return 0
}

# Builds the pi models.json text for one OpenAI-compatible provider. The API key is an env reference.
function New-PiModelsJson([string]$Base, [string[]]$ModelIds, [int]$Context) {
    $maxTokens = [Math]::Min(8192, [Math]::Max(512, [int]($Context / 4)))
    $models = @($ModelIds | ForEach-Object { [ordered]@{ id = $_; name = $_; contextWindow = $Context; maxTokens = $maxTokens } })
    $doc = [ordered]@{
        providers = [ordered]@{
            local = [ordered]@{
                name = 'Local (pi-local)'
                baseUrl = $Base
                api = 'openai-completions'
                apiKey = '$PI_LOCAL_API_KEY'
                models = $models
            }
        }
    }
    return ($doc | ConvertTo-Json -Depth 8)
}

# Returns $Path when a file can be created in it (creating the folder), else ''.
function Test-WritableDir([string]$Path) {
    try {
        if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
        $probe = Join-Path $Path ('.write-test-' + [guid]::NewGuid().ToString('N'))
        [IO.File]::WriteAllText($probe, '')
        Remove-Item -LiteralPath $probe -Force
        return $Path
    } catch {
        return ''
    }
}

# Picks the data folder: -DataDir, else pi-data beside this script, else a temp folder.
function Resolve-DataDir([string]$Requested, [string]$ScriptDir) {
    if ($Requested) {
        # .NET resolves relative paths against the process directory, which
        # Set-Location does not change: anchor to the PowerShell location.
        $Requested = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Requested)
        $ok = Test-WritableDir $Requested
        if (-not $ok) { throw "DataDir $Requested is not writable." }
        return (Resolve-Path -LiteralPath $ok).ProviderPath
    }
    $ok = Test-WritableDir (Join-Path $ScriptDir 'pi-data')
    if ($ok) { return (Resolve-Path -LiteralPath $ok).ProviderPath }
    $tmp = Join-Path $env:TEMP 'pi-local-data'
    $ok = Test-WritableDir $tmp
    if (-not $ok) { throw "No writable data folder (tried $ScriptDir\pi-data and $tmp); pass -DataDir." }
    Write-Warning "$ScriptDir is read-only; pi settings and sessions go to $tmp for this run."
    return (Resolve-Path -LiteralPath $ok).ProviderPath
}

# Finds pi.exe, extracting the verified ZIP beside this script into the data folder on first use.
function Resolve-PiExe([string]$Requested, [string]$ScriptDir, [string]$Data) {
    if ($Requested) {
        if (-not (Test-Path -LiteralPath $Requested -PathType Leaf)) { throw "PiExe not found: $Requested" }
        return (Resolve-Path -LiteralPath $Requested).ProviderPath
    }
    $programDir = Join-Path $Data ('pi-' + $script:PiVersion + '-windows-x64')
    $exe = Join-Path $programDir 'pi.exe'
    if (Test-Path -LiteralPath $exe -PathType Leaf) { return $exe }
    $zip = Join-Path $ScriptDir $script:PiZipName
    if (-not (Test-Path -LiteralPath $zip -PathType Leaf)) { throw "Neither $exe nor $zip exists; copy $($script:PiZipName) next to this script or pass -PiExe." }
    Write-Host "Verifying $($script:PiZipName) ..."
    $hash = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -ne $script:PiZipSha256) { throw "$zip SHA-256 is $hash, expected $($script:PiZipSha256); replace the file." }
    Write-Host "Extracting pi into $programDir ..."
    $stage = $programDir + '.partial'
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
    Expand-Archive -LiteralPath $zip -DestinationPath $stage -Force
    if (-not (Test-Path -LiteralPath (Join-Path $stage 'pi.exe') -PathType Leaf)) { throw "$zip has no pi.exe at its top level." }
    # A folder without pi.exe (quarantined or deleted by hand) would swallow the move.
    if (Test-Path -LiteralPath $programDir) { Remove-Item -LiteralPath $programDir -Recurse -Force }
    Move-Item -LiteralPath $stage -Destination $programDir
    return $exe
}

# Returns true when nothing accepts a TCP connection on 127.0.0.1:$Port and the port can be bound.
function Test-PortFree([int]$Port) {
    $client = New-Object Net.Sockets.TcpClient
    try {
        $async = $client.BeginConnect('127.0.0.1', $Port, $null, $null)
        if ($async.AsyncWaitHandle.WaitOne(300) -and $client.Connected) { return $false }
    } catch { } finally { $client.Close() }
    try {
        $listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port)
        $listener.ExclusiveAddressUse = $true
        $listener.Start()
        $listener.Stop()
        return $true
    } catch {
        return $false
    }
}

# Returns the first free port from $Start up, or 0.
function Find-FreePort([int]$Start = 8080, [int]$Count = 100) {
    for ($p = $Start; $p -lt ($Start + $Count); $p++) {
        if (Test-PortFree $p) { return $p }
    }
    return 0
}

# Turns a model file name (bundle, GGUF, or bundle@member) into a short lowercase alias.
function Get-ModelAlias([string]$Spec) {
    $leaf = $Spec
    if ($leaf.Contains('@')) { $leaf = $leaf.Substring($leaf.IndexOf('@') + 1) }
    $leaf = [IO.Path]::GetFileName($leaf)
    $leaf = $leaf -replace '(?i)\.(llamafile|gguf|exe)$', ''
    $leaf = $leaf -replace '(?i)-0+1-of-0*\d+$', ''
    return $leaf.ToLowerInvariant()
}

# Resolves the file part of a model spec against the llamafile folder; keeps any @member suffix.
function Resolve-ModelSpec([string]$Spec, [string]$LlamafileDir) {
    $file = $Spec
    $member = ''
    if ($Spec.Contains('@')) {
        $file = $Spec.Substring(0, $Spec.IndexOf('@'))
        $member = $Spec.Substring($Spec.IndexOf('@'))
    }
    if (-not [IO.Path]::IsPathRooted($file)) { $file = Join-Path $LlamafileDir $file }
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Model file not found: $file" }
    return ((Resolve-Path -LiteralPath $file).ProviderPath + $member)
}

# Starts a llamafile server and waits for /v1/models. Returns @{ Process; Endpoint; Log }.
function Start-LlamafileServer([string]$EngineExe, [string]$ModelSpec, [int]$Context, [string[]]$Extra, [string]$LogDir, [int]$TimeoutSec, [string]$Key = '') {
    $port = Find-FreePort -Start 8080
    if ($port -eq 0) { throw 'No free port between 8080 and 8179.' }
    $alias = Get-ModelAlias $ModelSpec
    $log = Join-Path $LogDir ("llamafile-{0}.log" -f $port)
    # Start-Process joins arguments with spaces, so quote any that contain whitespace.
    $argList = @(@('-m', $ModelSpec, '--server', '--host', '127.0.0.1', '--port', [string]$port, '-c', [string]$Context, '-a', $alias) + @($Extra) |
        ForEach-Object { if ([string]$_ -match '\s') { '"' + $_ + '"' } else { [string]$_ } })
    Write-Host ("Starting {0} on 127.0.0.1:{1} (model {2}, context {3}); log: {4}" -f (Split-Path -Leaf $EngineExe), $port, $alias, $Context, $log)
    $proc = Start-Process -FilePath $EngineExe -ArgumentList $argList -WindowStyle Hidden -PassThru -RedirectStandardOutput ($log + '.out') -RedirectStandardError $log
    $null = $proc.Handle   # PowerShell 5.1 reports no ExitCode unless the handle was read
    $base = "http://127.0.0.1:{0}/v1" -f $port
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $ready = $false
    try {
        while ((Get-Date) -lt $deadline) {
            if ($proc.HasExited) {
                $tail = ''
                if (Test-Path -LiteralPath $log) { $tail = (Get-Content -LiteralPath $log -Tail 15) -join "`n" }
                throw "llamafile exited with code $($proc.ExitCode) before answering. Last log lines:`n$tail"
            }
            # The key matters when -LlamafileArgs adds --api-key (401 without it).
            $ep = Test-OpenAiEndpoint -Base $base -Key $Key -TimeoutMs 2000
            if ($ep) { $ready = $true; return [pscustomobject]@{ Process = $proc; Endpoint = $ep; Log = $log } }
            Start-Sleep -Seconds 2
        }
        throw "llamafile did not answer within $TimeoutSec seconds; see $log."
    } finally {
        # Timeout, error, or Ctrl+C during the load: the hidden server would outlive this script.
        if (-not $ready -and -not $proc.HasExited) { try { $proc.Kill(); $null = $proc.WaitForExit(10000) } catch { } }
    }
}

# Main flow; sets $script:PiExitCode. Throws on setup errors.
function Invoke-PiLocal {
    $scriptDir = Split-Path -Parent $PSCommandPath
    $data = Resolve-DataDir -Requested $DataDir -ScriptDir $scriptDir
    $agentDir = Join-Path $data 'agent'
    $sessionDir = Join-Path $data 'sessions'
    foreach ($d in @($agentDir, $sessionDir)) { if (-not (Test-Path -LiteralPath $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null } }
    $exe = Resolve-PiExe -Requested $PiExe -ScriptDir $scriptDir -Data $data
    $server = $null
    try {
        if ($StartLlamafile) {
            $lfDir = Join-Path (Split-Path -Parent $scriptDir) 'llamafile'
            $engineExe = $Engine
            if (-not $engineExe) { $engineExe = Join-Path $lfDir 'llamafile.exe' }
            if (-not (Test-Path -LiteralPath $engineExe -PathType Leaf)) { throw "llamafile engine not found: $engineExe (pass -Engine)." }
            $engineExe = (Resolve-Path -LiteralPath $engineExe).ProviderPath
            $spec = Resolve-ModelSpec -Spec $StartLlamafile -LlamafileDir $lfDir
            $ctx = $ContextWindow
            if ($ctx -le 0) { $ctx = 16384 }
            $server = Start-LlamafileServer -EngineExe $engineExe -ModelSpec $spec -Context $ctx -Extra $LlamafileArgs -LogDir $data -TimeoutSec $StartTimeoutSec -Key $ApiKey
            $endpoint = $server.Endpoint
        } elseif ($BaseUrl) {
            $base = ConvertTo-ApiBaseUrl $BaseUrl
            $endpoint = Test-OpenAiEndpoint -Base $base -Key $ApiKey -TimeoutMs 5000
            if (-not $endpoint) { throw "$base/models did not return a model list. Check the URL (it usually ends in /v1) and -ApiKey." }
        } else {
            $candidates = $script:DefaultPorts
            if ($Ports.Count -gt 0) { $candidates = ConvertTo-PortList $Ports }
            Write-Host ("Looking for an OpenAI-compatible server on 127.0.0.1 (ports {0}, then other listening ports) ..." -f ($candidates -join ', '))
            # The scan never sends -ApiKey: unrelated programs listen on these ports.
            $endpoint = Find-LocalEndpoint -Candidates $candidates -Key ''
            if (-not $endpoint) {
                throw 'No OpenAI-compatible server found on 127.0.0.1. Start one (for example: .\pi-local.ps1 -StartLlamafile Bonsai-8B.llamafile), or pass -BaseUrl for a server elsewhere or one that needs -ApiKey.'
            }
        }
        Write-Host ("Server: {0} (models: {1})" -f $endpoint.BaseUrl, ($endpoint.Models -join ', '))
        $modelId = $Model
        if (-not $modelId) { $modelId = $endpoint.Models[0] }
        elseif ($endpoint.Models -notcontains $modelId) { Write-Warning "The server does not list model '$modelId'; using it anyway." }
        $context = $ContextWindow
        $propsKey = ''
        if ($BaseUrl -or $StartLlamafile) { $propsKey = $ApiKey }
        if ($context -le 0) { $context = Get-EndpointContext -Endpoint $endpoint -ModelId $modelId -Key $propsKey }
        if ($context -le 0) {
            $context = 8192
            Write-Warning 'The server did not report its context size; assuming 8192 tokens. Pass -ContextWindow with the real value.'
        }
        $ids = @($endpoint.Models)
        if ($ids -notcontains $modelId) { $ids = @($modelId) + $ids }
        $json = New-PiModelsJson -Base $endpoint.BaseUrl -ModelIds $ids -Context $context
        [IO.File]::WriteAllText((Join-Path $agentDir 'models.json'), $json, (New-Object Text.UTF8Encoding $false))
        $piModel = $script:ProviderId + '/' + $modelId
        $keyValue = $ApiKey
        if ($keyValue -and -not $BaseUrl -and -not $StartLlamafile) {
            # A server the scan found answered without a key; do not hand it one.
            Write-Warning '-ApiKey is used only with -BaseUrl or -StartLlamafile; it is not sent to the server the scan found.'
            $keyValue = ''
        }
        if (-not $keyValue) { $keyValue = 'none' }
        Write-Host ("Model: {0} (context {1} tokens); pi data: {2}" -f $piModel, $context, $data)
        # Loopback and a local-network server skip any proxy (pi honors HTTP(S)_PROXY).
        $bypass = '127.0.0.1,localhost,::1'
        $serverHost = ([Uri]$endpoint.BaseUrl).Host
        if ((Test-LocalHost $serverHost) -and (($bypass -split ',') -notcontains $serverHost)) { $bypass = $bypass + ',' + $serverHost }
        $noProxyValue = $bypass
        if ($env:NO_PROXY) { $noProxyValue = $bypass + ',' + $env:NO_PROXY }
        if ($NoLaunch) {
            Write-Host 'Run pi with:'
            Write-Host ("  `$env:PI_OFFLINE='1'; `$env:NO_PROXY='{2}'; `$env:PI_CODING_AGENT_DIR='{0}'; `$env:PI_CODING_AGENT_SESSION_DIR='{1}'; `$env:PI_LOCAL_API_KEY='<key or none>'" -f $agentDir, $sessionDir, $noProxyValue)
            Write-Host ("  & '{0}' --model {1}" -f $exe, $piModel)
            if ($server) { Write-Host ("Server left running: Stop-Process -Id {0}" -f $server.Process.Id); $server = $null }
            $script:PiExitCode = 0
            return
        }
        $saved = @{}
        foreach ($name in @('PI_OFFLINE', 'PI_CODING_AGENT_DIR', 'PI_CODING_AGENT_SESSION_DIR', 'PI_LOCAL_API_KEY', 'NO_PROXY', 'no_proxy')) { $saved[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
        try {
            # pi honors HTTP(S)_PROXY: keep local servers (and their prompts) off any proxy.
            foreach ($name in @('NO_PROXY', 'no_proxy')) {
                $current = [Environment]::GetEnvironmentVariable($name, 'Process')
                $value = $bypass
                if ($current) { $value = $value + ',' + $current }
                [Environment]::SetEnvironmentVariable($name, $value, 'Process')
            }
            $env:PI_OFFLINE = '1'
            $env:PI_CODING_AGENT_DIR = $agentDir
            $env:PI_CODING_AGENT_SESSION_DIR = $sessionDir
            $env:PI_LOCAL_API_KEY = $keyValue
            # Not captured, so pi keeps the console (a captured pi loses its terminal UI).
            & $exe --model $piModel @PiArgs
            $script:PiExitCode = $LASTEXITCODE
        } finally {
            foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name], 'Process') }
        }
    } finally {
        if ($server -and -not $KeepServer) {
            try { if (-not $server.Process.HasExited) { $server.Process.Kill(); [void]$server.Process.WaitForExit(10000) } } catch { }
            Write-Host 'Stopped the llamafile server.'
        } elseif ($server) {
            Write-Host ("llamafile server left running: Stop-Process -Id {0}" -f $server.Process.Id)
        }
    }
}

$script:PiExitCode = 1
if ($MyInvocation.InvocationName -ne '.') {
    try {
        Invoke-PiLocal
    } catch {
        Write-Host ('pi-local: ' + $_.Exception.Message) -ForegroundColor Red
        exit 1
    }
    exit $script:PiExitCode
}
'@
    return $text.Replace('__PI_VERSION__', $script:PiVersion).Replace('__PI_ZIP_SHA256__', $script:PiWindowsSha256).Replace('__PI_ZIP__', $script:FilePiWindows)
}

# cmd.exe wrapper written as content\04-etc\pi\pi-local.cmd.
function Get-PiLocalCmdText {
    return @'
@echo off
rem Runs pi-local.ps1 from cmd.exe or a double-click; options pass through
rem (PowerShell-style helper options and long pi options such as --print).
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0pi-local.ps1" %*
set "PI_LOCAL_EXIT=%ERRORLEVEL%"
rem A double-click with no options keeps the window open on an error.
if "%~1"=="" if not "%PI_LOCAL_EXIT%"=="0" pause
exit /b %PI_LOCAL_EXIT%
'@
}

# Linux helper written as content\04-etc\pi\pi-local.sh (LF line endings).
function Get-PiLocalShText {
    $text = @'
#!/usr/bin/env bash
# pi-local.sh - run the pi coding agent offline against a local
# OpenAI-compatible server (llamafile, llama.cpp, Ollama, LM Studio, vLLM, or
# a LAN server). Writes a pi models.json into a portable data folder and
# starts pi with PI_OFFLINE=1; nothing is written to the home directory.
#
# Usage: ./pi-local.sh [options] [-- pi arguments]
#   --base-url URL         OpenAI-compatible base URL; skips port probing
#   --model ID             model id (default: first id the server lists)
#   --api-key KEY          API key (or set PI_LOCAL_API_KEY); never written to disk
#   --context N            context window in tokens (default: read from the
#                          server; also the -c value for --start-llamafile)
#   --start-llamafile M    serve model file M (bundle, GGUF, or bundle@member,
#                          relative to ../llamafile) on the first free port from 8080
#   --engine PATH          llamafile engine (default ../llamafile/llamafile.exe)
#   --llamafile-arg ARG    extra llamafile server argument (repeatable)
#   --start-timeout SEC    seconds to wait for a started server (default 900)
#   --keep-server          leave a started server running after pi exits
#   --pi PATH              pi binary (default: extract the tarball beside this script)
#   --data-dir DIR         pi settings, sessions, and program (default ./pi-data,
#                          else a private ${TMPDIR:-/tmp}/pi-local-data-<uid>)
#   --ports "P1 P2 ..."    ports to probe before the listening-port scan
#   --no-launch            set up and print the pi command instead of running it
# Unknown arguments are passed to pi.
set -u

PI_VERSION='__PI_VERSION__'
PI_TAR='__PI_TAR__'
PI_TAR_SHA256='__PI_TAR_SHA256__'
DEFAULT_PORTS='8080 8081 8000 1234 9931 11434 5000 5001 3000'

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd)
base_url=''; model=''; api_key="${PI_LOCAL_API_KEY:-}"; context=0
start_model=''; engine=''; start_timeout=900; keep_server=0
pi_bin=''; data_dir=''; ports="$DEFAULT_PORTS"; no_launch=0
lf_args=(); pi_args=()
server_pid=''; server_ready=0

# Prints an error and exits 1.
die() { printf 'pi-local: %s\n' "$*" >&2; exit 1; }

# Fails when option $1 has no value after it.
need() { [ $# -ge 2 ] || die "$1 needs a value"; }

# GETs a URL (2 s timeout by default) and prints the body; non-zero on failure.
http_get() {
    local url=$1 timeout=${2:-2}
    # The key goes through stdin or a private file, never argv (visible in ps).
    if command -v curl >/dev/null 2>&1; then
        if [ -n "$api_key" ]; then
            printf 'Authorization: Bearer %s\n' "$api_key" | curl -fsS --max-time "$timeout" -H @- "$url" 2>/dev/null
        else
            curl -fsS --max-time "$timeout" "$url" 2>/dev/null
        fi
    elif command -v wget >/dev/null 2>&1; then
        if [ -n "$api_key" ]; then
            local rc status
            rc=$(umask 077 && mktemp) || return 1
            printf 'header = Authorization: Bearer %s\n' "$api_key" >"$rc"
            WGETRC="$rc" wget -qO- --timeout="$timeout" --tries=1 "$url" 2>/dev/null
            status=$?
            rm -f "$rc"
            return "$status"
        else
            wget -qO- --timeout="$timeout" --tries=1 "$url" 2>/dev/null
        fi
    else
        die 'needs curl or wget to talk to the server'
    fi
}

# Prints the model ids found in a /v1/models response body, one per line.
# Only ids next to "object":"model" count, so nested ids (vLLM's
# permission entries) are skipped; bodies without "object" fall back to every id.
model_ids() {
    local s='[[:space:]]*' ids
    ids=$(printf '%s' "$1" | grep -oE "\"id\"$s:$s\"[^\"]*\"$s,$s\"object\"$s:$s\"model\"" | sed -E "s/^\"id\"$s:$s\"([^\"]*)\".*/\\1/")
    [ -n "$ids" ] || ids=$(printf '%s' "$1" | grep -oE "\"object\"$s:$s\"model\"$s,$s\"id\"$s:$s\"[^\"]*\"" | sed -E 's/.*"([^"]*)"$/\1/')
    [ -n "$ids" ] || ids=$(printf '%s' "$1" | grep -oE "\"id\"$s:$s\"[^\"]*\"" | sed -E 's/.*"([^"]*)"$/\1/')
    printf '%s' "$ids"
}

# Prints the first n_ctx value in a JSON body, or nothing.
first_n_ctx() {
    printf '%s' "$1" | grep -o '"n_ctx"[[:space:]]*:[[:space:]]*[0-9][0-9]*' | head -n 1 | sed 's/.*:[[:space:]]*//'
}

# Prints the n_ctx of model $2 in a /v1/models body (its own entry only), or nothing.
model_n_ctx() {
    local rest=${1#*\"id\":\""$2"\"}
    [ "$rest" != "$1" ] || rest=${1#*\"id\": \""$2"\"}
    [ "$rest" != "$1" ] || return 0
    first_n_ctx "${rest%%\{\"id\"*}"
}

# Succeeds and sets EP_BODY when BASE/models lists at least one model.
probe() {
    local body
    body=$(http_get "$1/models" "${2:-2}") || return 1
    case "$body" in *'"data"'*) ;; *) return 1 ;; esac
    [ -n "$(model_ids "$body")" ] || return 1
    EP_BODY=$body
    return 0
}

# Lists TCP ports listening on loopback or all addresses.
listening_ports() {
    if command -v ss >/dev/null 2>&1; then
        ss -ltnH 2>/dev/null | awk '{print $4}'
    elif command -v netstat >/dev/null 2>&1; then
        netstat -ltn 2>/dev/null | awk 'NR>2 {print $4}'
    fi | grep -E '^(127\.0\.0\.1|0\.0\.0\.0|\*|\[::\]|\[::1\]|::|::1):' | sed 's/.*://' | sort -n | uniq
}

# Normalizes a base URL: adds http:// when missing and /v1 when there is no path.
normalize_url() {
    local u=${1%/}
    case "$u" in *://*) ;; *) u="http://$u" ;; esac
    local rest=${u#*://}
    case "$rest" in */*) ;; *) u="$u/v1" ;; esac
    printf '%s' "$u"
}

# Succeeds when nothing accepts connections on 127.0.0.1:PORT.
port_free() {
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 1
    return 0
}

# Short lowercase alias from a model spec (bundle, GGUF, or bundle@member).
model_alias() {
    local leaf=${1##*@}
    leaf=${leaf##*/}
    leaf=$(printf '%s' "$leaf" | sed -E 's/\.(llamafile|gguf|exe)$//; s/-0+1-of-0*[0-9]+$//' | tr '[:upper:]' '[:lower:]')
    printf '%s' "$leaf"
}

# Succeeds for loopback and local-network hosts (private or link-local IPs,
# names without dots, .local/.lan/.internal/.home.arpa); these skip any proxy.
is_local_host() {
    if [[ $1 =~ ^[0-9]+(\.[0-9]+){3}$ ]]; then
        case "$1" in
            127.*|10.*|192.168.*|169.254.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
            *) return 1 ;;
        esac
    fi
    case "$1" in
        localhost) return 0 ;;
        *.local|*.lan|*.internal|*.home.arpa) return 0 ;;
        '[::1]'|'[fe80:'*|'[fc'*|'[fd'*) return 0 ;;
        *.*|*:*|'['*) return 1 ;;
        *) return 0 ;;
    esac
}

# Escapes a string for a JSON literal.
json_escape() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }

# Stops a server this script started, unless --keep-server and it answered
# (a server that never became ready is always stopped). Runs from trap EXIT.
# shellcheck disable=SC2329
cleanup() {
    if [ -n "$server_pid" ]; then
        if [ "$keep_server" = 1 ] && [ "$server_ready" = 1 ]; then
            printf 'llamafile server left running: kill %s\n' "$server_pid"
        else
            kill "$server_pid" 2>/dev/null && wait "$server_pid" 2>/dev/null
            printf 'Stopped the llamafile server.\n'
        fi
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --base-url) need "$@"; base_url=$2; shift 2 ;;
        --model) need "$@"; model=$2; shift 2 ;;
        --api-key) need "$@"; api_key=$2; shift 2 ;;
        --context) need "$@"; context=$2; shift 2 ;;
        --start-llamafile) need "$@"; start_model=$2; shift 2 ;;
        --engine) need "$@"; engine=$2; shift 2 ;;
        --llamafile-arg) need "$@"; lf_args+=("$2"); shift 2 ;;
        --start-timeout) need "$@"; start_timeout=$2; shift 2 ;;
        --keep-server) keep_server=1; shift ;;
        --pi) need "$@"; pi_bin=$2; shift 2 ;;
        --data-dir) need "$@"; data_dir=$2; shift 2 ;;
        --ports) need "$@"; ports=${2//[,;]/ }; shift 2 ;;
        --no-launch) no_launch=1; shift ;;
        --) shift; pi_args+=("$@"); break ;;
        *) pi_args+=("$1"); shift ;;
    esac
done

for p in $ports; do
    case "$p" in *[!0-9]*) die "--ports: '$p' is not a port number" ;; esac
done
command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 || die 'needs curl or wget to talk to the server'

# Keep loopback traffic (probes and pi's prompts) off any proxy in the environment.
export NO_PROXY="127.0.0.1,localhost,::1${NO_PROXY:+,$NO_PROXY}"
export no_proxy="127.0.0.1,localhost,::1${no_proxy:+,$no_proxy}"

# Data folder: --data-dir, else ./pi-data, else a temp folder.
if [ -n "$data_dir" ]; then
    mkdir -p "$data_dir" 2>/dev/null && [ -w "$data_dir" ] || die "data dir $data_dir is not writable"
elif mkdir -p "$SCRIPT_DIR/pi-data" 2>/dev/null && [ -w "$SCRIPT_DIR/pi-data" ]; then
    data_dir="$SCRIPT_DIR/pi-data"
else
    # Private per-user fallback: refuse a folder someone else created or can write.
    data_dir="${TMPDIR:-/tmp}/pi-local-data-$(id -u)"
    if [ -e "$data_dir" ] || [ -L "$data_dir" ]; then
        { [ -d "$data_dir" ] && [ ! -L "$data_dir" ] && [ -O "$data_dir" ] && chmod 700 "$data_dir"; } ||
            die "$data_dir exists but is not a private folder of yours; pass --data-dir"
    else
        (umask 077 && mkdir "$data_dir") || die "no writable data folder; pass --data-dir"
    fi
    printf 'pi-local: %s is read-only; pi settings and sessions go to %s for this run.\n' "$SCRIPT_DIR" "$data_dir" >&2
fi
data_dir=$(cd "$data_dir" && pwd)
agent_dir="$data_dir/agent"; session_dir="$data_dir/sessions"
mkdir -p "$agent_dir" "$session_dir" || die "cannot create folders under $data_dir"

# pi binary: --pi, else the program extracted into the data folder on first use.
if [ -z "$pi_bin" ]; then
    program_dir="$data_dir/pi-$PI_VERSION-linux-x64"
    pi_bin="$program_dir/pi"
    if [ ! -f "$pi_bin" ]; then
        tarball="$SCRIPT_DIR/$PI_TAR"
        [ -f "$tarball" ] || die "neither $pi_bin nor $tarball exists; copy $PI_TAR next to this script or pass --pi"
        printf 'Verifying %s ...\n' "$PI_TAR"
        if command -v sha256sum >/dev/null 2>&1; then
            actual=$(sha256sum "$tarball" | awk '{print $1}')
        elif command -v shasum >/dev/null 2>&1; then
            actual=$(shasum -a 256 "$tarball" | awk '{print $1}')
        elif command -v openssl >/dev/null 2>&1; then
            actual=$(openssl dgst -sha256 "$tarball" | awk '{print $NF}')
        else
            die "no sha256sum, shasum, or openssl to check $PI_TAR; check it by hand (README.txt, INTEGRITY) and pass --pi"
        fi
        [ "$actual" = "$PI_TAR_SHA256" ] || die "$tarball SHA-256 is $actual, expected $PI_TAR_SHA256; replace the file"
        printf 'Extracting pi into %s ...\n' "$program_dir"
        rm -rf "$program_dir.partial"
        mkdir -p "$program_dir.partial" || die "cannot create $program_dir.partial"
        tar -xzf "$tarball" -C "$program_dir.partial" --strip-components=1 || die "could not extract $tarball"
        rm -rf "$program_dir"   # a folder without pi would swallow the move
        mv "$program_dir.partial" "$program_dir" || die "could not move the extracted program into $program_dir"
    fi
fi
[ -f "$pi_bin" ] || die "pi binary not found: $pi_bin"
if ! "$pi_bin" --version >/dev/null 2>&1; then
    die "$pi_bin does not run here (a noexec or FAT/exFAT mount?). Pass --data-dir on a Linux filesystem, for example --data-dir ~/pi-data."
fi

trap cleanup EXIT
trap 'exit 130' INT TERM

if [ -n "$start_model" ]; then
    lf_dir=$(cd "$SCRIPT_DIR/.." && pwd)/llamafile
    [ -n "$engine" ] || engine="$lf_dir/llamafile.exe"
    [ -f "$engine" ] || die "llamafile engine not found: $engine (pass --engine)"
    file_part=${start_model%%@*}
    member=''
    case "$start_model" in *@*) member="@${start_model#*@}" ;; esac
    case "$file_part" in /*) ;; *) file_part="$lf_dir/$file_part" ;; esac
    [ -f "$file_part" ] || die "model file not found: $file_part"
    port=''
    for p in $(seq 8080 8179); do
        if port_free "$p"; then port=$p; break; fi
    done
    [ -n "$port" ] || die 'no free port between 8080 and 8179'
    ctx=$context; [ "$ctx" -gt 0 ] 2>/dev/null || ctx=16384
    alias_name=$(model_alias "$start_model")
    log="$data_dir/llamafile-$port.log"
    printf 'Starting %s on 127.0.0.1:%s (model %s, context %s); log: %s\n' "${engine##*/}" "$port" "$alias_name" "$ctx" "$log"
    # Run the APE engine through sh when it has no exec bit (FAT/exFAT, noexec)
    # or under WSL, where Windows interop would start it as a Windows program.
    # The sh path unpacks a small loader into TMPDIR, kept in the data folder.
    if [ -x "$engine" ] && ! grep -qi microsoft /proc/version 2>/dev/null; then
        runner=("$engine")
    else
        mkdir -p "$data_dir/tmp"
        runner=(env TMPDIR="$data_dir/tmp" sh "$engine")
    fi
    "${runner[@]}" -m "$file_part$member" --server --host 127.0.0.1 --port "$port" -c "$ctx" -a "$alias_name" ${lf_args[@]+"${lf_args[@]}"} >"$log" 2>&1 &
    server_pid=$!
    base_url="http://127.0.0.1:$port/v1"
    waited=0
    until probe "$base_url" 2; do
        kill -0 "$server_pid" 2>/dev/null || { tail -n 15 "$log" >&2; server_pid=''; die 'llamafile exited before answering (log above)'; }
        [ "$waited" -lt "$start_timeout" ] || die "llamafile did not answer within $start_timeout seconds; see $log"
        sleep 2; waited=$((waited + 2))
    done
    server_ready=1
elif [ -n "$base_url" ]; then
    base_url=$(normalize_url "$base_url")
    # A server on the local network skips any proxy too (pi and the probe alike).
    server_host=${base_url#*://}; server_host=${server_host%%/*}
    case "$server_host" in
        '['*']:'*|[!\[]*:*) server_host=${server_host%:*} ;;   # strip a port, keep bare [IPv6]
    esac
    if is_local_host "$server_host"; then
        export NO_PROXY="$server_host,$NO_PROXY" no_proxy="$server_host,$no_proxy"
    fi
    probe "$base_url" 5 || die "$base_url/models did not return a model list. Check the URL (it usually ends in /v1) and --api-key."
else
    printf 'Looking for an OpenAI-compatible server on 127.0.0.1 (ports %s, then other listening ports) ...\n' "$ports"
    found=''
    tried=' '
    # The scan never sends the API key: unrelated programs listen on these ports.
    key_saved=$api_key; api_key=''
    for p in $ports $(listening_ports); do
        case "$tried" in *" $p "*) continue ;; esac
        tried="$tried$p "
        if probe "http://127.0.0.1:$p/v1" 2; then found="http://127.0.0.1:$p/v1"; break; fi
    done
    # A server the scan found answered without a key; do not hand it one.
    [ -z "$key_saved" ] || printf 'pi-local: the API key is used only with --base-url or --start-llamafile; it is not sent to the server the scan found.\n' >&2
    [ -n "$found" ] || die 'no OpenAI-compatible server found on 127.0.0.1. Start one (for example: ./pi-local.sh --start-llamafile Bonsai-8B.llamafile), or pass --base-url for a server elsewhere or one that needs --api-key.'
    base_url=$found
fi

ids=$(model_ids "$EP_BODY")
printf 'Server: %s (models: %s)\n' "$base_url" "$(printf '%s' "$ids" | tr '\n' ' ')"
if [ -z "$model" ]; then
    model=$(printf '%s\n' "$ids" | head -n 1)
elif ! printf '%s\n' "$ids" | grep -qxF "$model"; then
    printf 'pi-local: the server does not list model %s; using it anyway.\n' "$model" >&2
    ids=$(printf '%s\n%s' "$model" "$ids")
fi
if ! [ "$context" -gt 0 ] 2>/dev/null; then
    context=$(model_n_ctx "$EP_BODY" "$model")
    if [ -z "$context" ]; then
        context=$(first_n_ctx "$(http_get "${base_url%/v1}/props" 3 || true)")
    fi
    if [ -z "$context" ]; then
        context=8192
        printf 'pi-local: the server did not report its context size; assuming 8192 tokens. Pass --context with the real value.\n' >&2
    fi
fi
max_tokens=$((context / 4)); [ "$max_tokens" -gt 8192 ] && max_tokens=8192; [ "$max_tokens" -lt 512 ] && max_tokens=512

{
    printf '{\n  "providers": {\n    "local": {\n'
    printf '      "name": "Local (pi-local)",\n'
    printf '      "baseUrl": "%s",\n' "$(json_escape "$base_url")"
    printf '      "api": "openai-completions",\n'
    # Literal on purpose: pi reads the key from this environment variable.
    # shellcheck disable=SC2016
    printf '      "apiKey": "$PI_LOCAL_API_KEY",\n'
    printf '      "models": ['
    sep=''
    while IFS= read -r id; do
        [ -n "$id" ] || continue
        e=$(json_escape "$id")
        printf '%s\n        { "id": "%s", "name": "%s", "contextWindow": %s, "maxTokens": %s }' "$sep" "$e" "$e" "$context" "$max_tokens"
        sep=','
    done <<EOF
$ids
EOF
    printf '\n      ]\n    }\n  }\n}\n'
} >"$agent_dir/models.json" || die "cannot write $agent_dir/models.json"

printf 'Model: local/%s (context %s tokens); pi data: %s\n' "$model" "$context" "$data_dir"
if [ "$no_launch" = 1 ]; then
    printf 'Run pi with:\n'
    printf "  PI_OFFLINE=1 NO_PROXY='%s' no_proxy='%s' PI_CODING_AGENT_DIR='%s' PI_CODING_AGENT_SESSION_DIR='%s' PI_LOCAL_API_KEY='<key or none>' '%s' --model 'local/%s'\n" "$NO_PROXY" "$no_proxy" "$agent_dir" "$session_dir" "$pi_bin" "$model"
    if [ -n "$server_pid" ]; then keep_server=1; fi
    exit 0
fi
PI_OFFLINE=1 PI_CODING_AGENT_DIR="$agent_dir" PI_CODING_AGENT_SESSION_DIR="$session_dir" PI_LOCAL_API_KEY="${api_key:-none}" \
    "$pi_bin" --model "local/$model" ${pi_args[@]+"${pi_args[@]}"}
status=$?
exit "$status"
'@
    return $text.Replace('__PI_VERSION__', $script:PiVersion).Replace('__PI_TAR_SHA256__', $script:PiLinuxSha256).Replace('__PI_TAR__', $script:FilePiLinux)
}

# Hand-edit template written as content\04-etc\pi\models.example.json.
function Get-PiModelsExampleText {
    return @'
{
  "providers": {
    "local": {
      "name": "Local OpenAI-compatible server",
      "baseUrl": "http://127.0.0.1:8080/v1",
      "api": "openai-completions",
      "apiKey": "none",
      "models": [
        { "id": "bonsai-8b", "name": "bonsai-8b", "contextWindow": 16384, "maxTokens": 4096 }
      ]
    }
  }
}
'@
}

# Writes the pi helpers and template into the topic folder: .ps1 and .cmd with
# CRLF, .sh and .json with LF, all BOMless UTF-8 (ASCII content). Runs under
# ShouldProcess. Returns true when every file was written; records one failure
# and returns false otherwise. Never throws.
function Write-PiHelperFiles {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$TopicDir)
    if (-not $PSCmdlet.ShouldProcess($TopicDir, 'Write the pi helper scripts')) { return $true }
    $files = @(
        @{ Name = $script:FilePiHelperPs1; Text = (Get-PiLocalPs1Text); Crlf = $true },
        @{ Name = $script:FilePiHelperCmd; Text = (Get-PiLocalCmdText); Crlf = $true },
        @{ Name = $script:FilePiHelperSh; Text = (Get-PiLocalShText); Crlf = $false },
        @{ Name = $script:FilePiModelsExample; Text = (Get-PiModelsExampleText); Crlf = $false }
    )
    $failed = @()
    foreach ($file in $files) {
        $text = ([string]$file.Text -replace "`r`n", "`n").TrimEnd("`n") + "`n"
        if ($file.Crlf) { $text = $text.Replace("`n", "`r`n") }
        try {
            [IO.File]::WriteAllText((Join-Path $TopicDir $file.Name), $text, [Text.UTF8Encoding]::new($false))
        } catch {
            $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
            $failed += ($file.Name + ': ' + $detail)
        }
    }
    if ($failed.Count -eq 0) { return $true }
    Write-Failure -Name 'pi helpers' -Detail ('Could not write ' + ($failed -join '; ')) -Manual @(
        "Make $TopicDir writable (close programs using its files), then re-run; the helpers are rewritten on every run.",
        'pi still runs without them: see MANUAL SETUP in that folder''s README.txt.'
    )
    return $false
}

# Returns this run's signature record for one redistributable file, or $null.
function Get-VcRedistFileFact([string]$Name) {
    if (-not $script:SignedFiles) { return $null }
    @($script:SignedFiles.Values | Where-Object { $_.Name -eq $Name }) | Select-Object -First 1
}

# Builds the VC++ Redistributable sheet header data: the version of the x64
# installer verified this run, or the not-verified state.
function Get-VcRedistReadmeMeta {
    $x64 = Get-VcRedistFileFact -Name $script:FileVcRedistX64
    $version = if ($x64 -and $x64.FileVersion) { $x64.FileVersion } elseif ($x64) { 'unknown' } else { 'not verified this run' }
    [pscustomobject]@{ Package = 'Microsoft Visual C++ Redistributable (x64 and x86)'; Version = $version; Released = 'Rolling: the latest v14 build, re-resolved every run'; Source = $script:VcRedistPage; Trust = 'SHA-256 from Microsoft''s permalink redirect + Authenticode (Microsoft Corporation); see INTEGRITY'; Note = 'Needs admin to install; the x64 package also installs the ARM64 runtime on ARM64 devices.' }
}

function Get-VcRedistReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
MICROSOFT VISUAL C++ REDISTRIBUTABLE (OFFLINE)
=============================================
{HEADER}

FILES
  VCREDISTX64  x64 installer, about 19 MB. File version {VERSIONX64}.
  VCREDISTX86  x86 installer, about 7 MB. File version {VERSIONX86}.
  Both are the latest v14 build: the permalink on the Microsoft Learn page
  rolls, so re-running the script refreshes them. Hashes are in
  ..\..\README.txt. The .resolved files hold the SHA-256 of the build in
  place; a .prev file is the previous build, kept only until a new build
  verifies (the script removes it then, or puts it back if that fails).
  A .resolved.prev file is the saved record of the .prev build: leave it,
  the next run uses it.

USE (needs admin; installs system-wide)
  .\VCREDISTX64 /install /quiet /norestart
  .\VCREDISTX86 /install /quiet /norestart
  /quiet shows nothing and needs no input; /passive shows a progress bar;
  without either the installer asks. /norestart suppresses the restart the
  installer may request; a pending restart can wait. Other options: /repair,
  /uninstall, /layout (copies the package instead of installing it), /log
  <file> (the default log lands in %TEMP%); run one with /? for the list.
  Exit code 0 means done; 3010 means done, restart wanted; 1638 means a
  newer runtime is already installed (nothing to do).
  The bsdtar tools in ..\libarchive\ need this runtime (vcruntime140.dll).

WHICH RUNTIME
  - The v14 runtime (14.x) serves everything built with Visual Studio 2017,
    2019, 2022, and 2026: the latest build is a superset of the older ones,
    so installing it never breaks an older program.
  - The latest build supports Windows 10 and 11 and Windows Server 2016,
    2019, 2022, and 2025. Older Windows needs an older build (Dev Essentials).
  - The Visual Studio 2015 runtime (14.0.24212) is no longer supported; apps
    built with it run on the v14 runtime above. The 2013, 2012, 2010, 2008,
    and 2005 runtimes are separate products that install side by side and
    are not in this kit; the source page links them.
  - Architecture must match the system: the x64 installer refuses 32-bit
    Windows; the x86 one serves 32-bit programs on any Windows. On Windows
    on ARM use the x64 installer: it installs the ARM64 runtime as well.

INTEGRITY
  Microsoft publishes no checksum file, but the permalink is the check: it
  redirects to a download URL whose path carries the file's SHA-256 as the
  64-hex segment before the file name. Check by hand:
    curl.exe -sIL https://aka.ms/vc14/vc_redist.x64.exe
    Get-FileHash .\VCREDISTX64 -Algorithm SHA256
  Both installers carry a valid Authenticode signature by Microsoft
  Corporation (issued by Microsoft Code Signing PCA, timestamped). This run saw:
{SIGNATURES}
  PowerShell: Get-AuthenticodeSignature .\VCREDISTX64
  Source page: https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist

'@
    $facts = @{ VCREDISTX64 = (Get-VcRedistFileFact -Name $script:FileVcRedistX64); VCREDISTX86 = (Get-VcRedistFileFact -Name $script:FileVcRedistX86) }
    $text = $text.Replace('{VERSIONX64}', $(if ($facts.VCREDISTX64 -and $facts.VCREDISTX64.FileVersion) { $facts.VCREDISTX64.FileVersion } elseif ($facts.VCREDISTX64) { 'unknown' } else { 'not verified this run' }))
    $text = $text.Replace('{VERSIONX86}', $(if ($facts.VCREDISTX86 -and $facts.VCREDISTX86.FileVersion) { $facts.VCREDISTX86.FileVersion } elseif ($facts.VCREDISTX86) { 'unknown' } else { 'not verified this run' }))
    $signatureLines = @(@($facts.VCREDISTX64, $facts.VCREDISTX86) | Where-Object { $_ } | ForEach-Object { '    ' + $_.Name + ': Authenticode ' + $_.Status + ', ' + $_.Subject + ', issued by ' + $_.Issuer + ', file version ' + $(if ($_.FileVersion) { $_.FileVersion } else { 'unknown' }) })
    if (-not $signatureLines.Count) { $signatureLines = @('    nothing verified this run (the step failed or has not run).') }
    $text = $text.Replace('{SIGNATURES}', ($signatureLines -join "`r`n"))
    $text = $text.Replace('VCREDISTX64', $script:FileVcRedistX64).Replace('VCREDISTX86', $script:FileVcRedistX86)
    return Add-TopicReadmeHeader -Text $text -Meta (Get-VcRedistReadmeMeta) -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# Builds the libarchive sheet header data: the build verified this run, or
# the not-verified state when the step failed or has not run yet.
function Get-LibarchiveReadmeMeta {
    $build = $script:LibarchiveBuild
    if ($build) {
        return [pscustomobject]@{
            Package = 'libarchive tools (bsdtar for Windows)'
            Version = [string]$build.Version
            Released = [string]$build.Released
            Source = [string]$build.RunUrl
            Trust = ('GitHub Actions artifact digest (' + $build.Source + ' CI build, unsigned); see INTEGRITY')
            Note = ('Commit ' + ([string]$build.Commit).Substring(0, 7) + '; needs the Visual C++ 2015-2022 x64 runtime (vcruntime140.dll).')
        }
    }
    return [pscustomobject]@{
        Package = 'libarchive tools (bsdtar for Windows)'
        Version = 'not verified this run'
        Released = 'unknown (not verified this run)'
        Source = "https://github.com/$($script:LibarchiveRepo)"
        Trust = 'GitHub Actions artifact digest (unsigned CI build); see INTEGRITY'
        Note = 'Files from an earlier run may remain in this folder; see ..\..\README.txt. Windows 10 1803+ ships bsdtar as tar.exe.'
    }
}

# Builds the content readme blocks for the libarchive tools: a verified entry
# per file verified this run, an on-disk-only entry for a file left by
# another run, and a not-present line when nothing is there. Never throws.
function Get-LibarchiveContentBlocks([string]$Root) {
    $blocks = @()
    $topicDir = Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirLibarchive
    $folder = Join-Path '04-etc' $script:DirLibarchive
    $build = $script:LibarchiveBuild
    $present = $false
    foreach ($name in $script:LibarchiveTools) {
        $path = Join-Path $topicDir $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $present = $true
        if ($build -and $script:VerifiedHashes.ContainsKey($path)) {
            $sizeMb = [math]::Round((Get-Item -LiteralPath $path).Length / 1MB, 1).ToString([Globalization.CultureInfo]::InvariantCulture)
            $row = [pscustomobject]@{
                Name = "libarchive $name"
                Category = $folder
                FileName = $name
                Url = [string]$build.RunUrl
                Hash = [string]$script:VerifiedHashes[$path]
                HashKind = 'GitHub Actions artifact digest'
                Released = ('libarchive ' + $build.Version + ', ' + $build.Source + ' CI build (' + $build.Released + ').')
                SizeNote = "About $sizeMb MB."
                About = 'Windows x64 build of a libarchive command-line tool (static libarchive; needs the Visual C++ 2015-2022 x64 runtime).'
                Check = 'GitHub publishes the CI artifact digest; the .build marker beside the file records the commit and per-file SHA-256. Re-verify with Get-FileHash against .build.'
            }
            $blocks += (Format-IsoReadmeEntry -Row $row -Root $Root)
        } else {
            $blocks += (Format-ManualIsoReadmeEntry -Title "libarchive $name (present, not verified this run)" -Path $path -Folder $folder -Note 'Left in this folder by another run; not verified this run. See the .build marker.' -Root $Root)
        }
    }
    if (-not $present) {
        $blocks += '== libarchive tools (not present) ==' + "`r`n" + 'Run the prep script with GH_TOKEN set; it installs the Windows (msvc) CI artifact of the latest libarchive release. Windows 10 1803+ ships bsdtar as tar.exe.'
    }
    return ($blocks -join "`r`n`r`n")
}

# Offline sheet for content\04-etc\libarchive\. {HEADER} carries the verified
# build (or the not-verified state); the commands are plain bsdtar usage.
function Get-LibarchiveReadmeText {
    param([string]$RunStartedUtc, [string]$WrittenUtc)
    $text = @'
LIBARCHIVE TOOLS - BSDTAR FOR WINDOWS (OFFLINE)
================================================
{HEADER}

FILES
  bsdtar.exe     tar with wide format support: reads tar, pax, cpio, zip,
                 xar, lha, ar, cab, mtree, rar, and iso; writes tar, pax,
                 cpio, zip, xar, ar, iso, mtree, and shar; opens gzip,
                 bzip2, xz, lzma, and zstd streams
  bsdcpio.exe    cpio with the same format support
  bsdunzip.exe   unzip for zip archives
  bsdcat.exe     decompresses gzip, bzip2, xz, lzma, and zstd streams to
                 stdout (zcat style)
  .build         JSON marker: source, commit, CI run, and the SHA-256 of
                 each file above. Re-runs verify against it.

USE (no install, no admin; PowerShell, from this folder)
    .\bsdtar.exe --version
    .\bsdtar.exe -tf archive.zip                  list any archive
    .\bsdtar.exe -xf archive.tar.gz -C out         extract
    .\bsdtar.exe -xf image.iso boot/grub/grub.cfg  one member of an ISO
    .\bsdtar.exe -xf bundle.llamafile member.gguf  one member of a zip64
    .\bsdtar.exe -czf backup.tar.gz folder         create tar.gz
    .\bsdtar.exe -a -cf backup.zip folder          create zip (suffix picks)
    .\bsdtar.exe --format iso -cf data.iso -C folder .
                                                  plain ISO image, not
                                                  bootable
  Member names inside an archive always use forward slashes
  (boot/grub/grub.cfg), also on Windows.
  bsdtar -h lists the options; the bsdtar manual at libarchive.org is the
  full reference.

REQUIREMENTS
  Windows 10 or newer, x64. The build is static except for the Visual C++
  2015-2022 x64 runtime (vcruntime140.dll): present on most Windows
  installs, not in a base WinPE. On full Windows, install
  ..\vcredist\vc_redist.x64.exe first; the installer cannot run in WinPE, so
  there copy vcruntime140.dll from an installed Windows' System32 next to
  the exe. Windows 10
  1803+ already ships bsdtar as C:\Windows\System32\tar.exe (without the
  other three tools). Linux live images ship bsdtar or GNU tar; nothing
  here is needed there.

SOURCE AND UPDATES
  libarchive publishes source only. These files come from the project's
  own GitHub Actions CI, Windows (msvc) job:
    1. The latest release tag, dereferenced to its commit (releases are
       cut on patch/* branches, not master).
    2. That commit's CI run and its libarchive-windows-msvc-<commit>
       artifact.
    3. Only when that artifact has expired and nothing usable is installed:
       the latest fully green master run.
  CI artifacts live 90 days, need a GitHub token to download (GH_TOKEN),
  and are unsigned. Once installed, a build stays until a newer release
  can be installed; a master snapshot is never refreshed just because
  master moved.

INTEGRITY
  The downloaded artifact is checked against the digest GitHub publishes
  for it: a platform digest of the uploaded artifact, not a
  publisher-signed checksum. The executables are unsigned (Authenticode
  NotSigned). Each file's SHA-256 is recorded in .build at install time:
    Get-FileHash .\bsdtar.exe -Algorithm SHA256
  and compare with .build. The matching source release is PGP-signed and
  listed at https://www.libarchive.org/downloads/ for auditing; these
  binaries were built by the project's CI, not from a local copy of it.

LICENSE
  New BSD license (libarchive). Source and CI:
  https://github.com/libarchive/libarchive
'@
    return Add-TopicReadmeHeader -Text $text -Meta (Get-LibarchiveReadmeMeta) -RunStartedUtc $RunStartedUtc -WrittenUtc $WrittenUtc
}

# -----------------------------------------------------------------------------
# Messaging helpers. All routine output goes through these two cmdlets only.
# -----------------------------------------------------------------------------

# Prints a section heading.
function Write-Section([string]$Title) {
    Write-Host ''
    Write-Host "== $Title ==" -ForegroundColor Cyan
}

# Prints a progress step.
function Write-Step([string]$Text) {
    Write-Host ''
    Write-Host "-> $Text" -ForegroundColor White
}

# Prints a success line.
function Write-Ok([string]$Text) {
    Write-Host "  ok: $Text" -ForegroundColor Green
}

# Prints a low-key detail line.
function Write-Detail([string]$Text) {
    Write-Host "  $Text" -ForegroundColor DarkGray
}

# Records a failure with manual retry directions and prints it immediately.
# Never throws: every product flow funnels here and the run continues.
function Write-Failure([string]$Name, [string]$Detail, [string[]]$Manual = @()) {
    $script:Failures += [pscustomobject]@{ Name = $Name; Detail = $Detail; Manual = ($Manual -join "`n") }
    $script:Results += [pscustomobject]@{ Name = $Name; Status = 'Failed'; Detail = $Detail }
    Write-Host ''
    Write-Host "FAILED: $Name" -ForegroundColor Red
    if ($Detail) { Write-Host "  $Detail" -ForegroundColor DarkGray }
    foreach ($line in $Manual) {
        if ($line) { Write-Host "  $line" -ForegroundColor Yellow }
    }
}

# Runs one product step; an unexpected throw becomes a recorded failure so
# later steps still run. Expected download failures are recorded by the
# download engine itself and return normally through here.
function Invoke-SafeStep([string]$Name, [scriptblock]$Body, [string[]]$Manual = @()) {
    try {
        &$Body
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name $Name -Detail $detail -Manual $Manual
    }
}

# Creates a directory when missing. Gated so -WhatIf writes nothing.
function Initialize-Directory {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Path)
    if (Test-Path -LiteralPath $Path) { return }
    if ($PSCmdlet.ShouldProcess($Path, 'Create directory')) {
        New-Item -ItemType Directory -Force -Path $Path | Out-Null
    }
}

# -----------------------------------------------------------------------------
# Elevation helpers. Copied from the profile in behavior (scriptblock branch
# only); this script never enables sudo itself, it only consumes inline mode.
# -----------------------------------------------------------------------------

# Returns true when the current session already runs elevated.
function Test-IsAdministrator {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Runs one PowerShell script block elevated through sudo.exe inline mode.
# Requires Windows 11 build 26100+ with sudo.exe present and Enabled -eq 3.
function Invoke-Elevated {
    [CmdletBinding()]
    param(
        [switch]$NoProfile,

        [Parameter(Mandatory = $true, Position = 0, ValueFromRemainingArguments = $true)]
        [object[]]$Command
    )

    $sudoPath = Join-Path $env:SystemRoot 'System32\sudo.exe'
    $windowsVersion = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
    $build = 0
    if ($windowsVersion -and -not [int]::TryParse([string]$windowsVersion.CurrentBuildNumber, [ref]$build)) {
        $build = 0
    }

    if ($build -lt 26100 -or -not (Test-Path -LiteralPath $sudoPath -PathType Leaf)) {
        Write-Error 'Invoke-Elevated requires Windows 11 version 24H2 (build 26100) or later.'
        return
    }

    $sudoConfig = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo' -ErrorAction SilentlyContinue
    if (-not $sudoConfig -or $sudoConfig.Enabled -ne 3) {
        Write-Error 'Windows Sudo is not enabled in inline mode. Run Enable-WindowsSudo first.'
        return
    }

    if ($Command.Count -eq 1 -and $Command[0] -is [scriptblock]) {
        $powerShellPath = (Get-Process -Id $PID -ErrorAction Stop).MainModule.FileName
        $location = $ExecutionContext.SessionState.Path.CurrentLocation.Path.Replace("'", "''")
        $scriptText = $Command[0].ToString()
        $wrappedCommand = @"
`$ProgressPreference = 'SilentlyContinue'
Set-Location -LiteralPath '$location'
`$global:LASTEXITCODE = `$null
& {
$scriptText
}
`$commandSucceeded = `$?
`$nativeExitCode = `$global:LASTEXITCODE
if (`$null -ne `$nativeExitCode) { exit `$nativeExitCode }
if (-not `$commandSucceeded) { exit 1 }
"@
        $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($wrappedCommand))
        $powerShellArguments = @('-NoLogo', '-OutputFormat', 'Text')
        if ($NoProfile) { $powerShellArguments += '-NoProfile' }
        $powerShellArguments += @('-EncodedCommand', $encodedCommand)

        & $sudoPath $powerShellPath @powerShellArguments
        return
    }

    Write-Error 'The command must be a single PowerShell script block.'
}

# Sets $script:UseSudo from the -Elevate intent. Records exactly one failure
# when elevation was requested but inline sudo is unavailable, then leaves
# the rest of the run unelevated. Never elevates and never enables sudo.
function Initialize-ElevationState([switch]$Elevate) {
    $script:UseSudo = $false
    if (-not $Elevate) { return }
    if (Test-IsAdministrator) {
        Write-Warning 'Already running elevated; sudo.exe will not be used.'
        return
    }
    $config = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo' -ErrorAction SilentlyContinue
    if ($config -and $config.Enabled -eq 3) {
        $script:UseSudo = $true
        return
    }
    Write-Failure -Name 'Inline sudo unavailable' -Detail 'Sudo Enabled is not 3.' -Manual @(
        'Run Enable-WindowsSudo in an elevated shell, then re-run with -Elevate.',
        'Or re-run without -Elevate; privileged steps record skip-failures and the rest continues.'
    )
}

# -----------------------------------------------------------------------------
# Download engine. Network access goes through Invoke-Cli (native curl) and
# the two thin REST wrappers so tests can stub the network edge.
# -----------------------------------------------------------------------------

# Runs a CLI command and returns its exit code with stdout/stderr kept apart.
function Invoke-Cli([string]$Command, [string[]]$Arguments) {
    # Native stderr must not become a terminating error under ErrorActionPreference=Stop.
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $records = & $Command @Arguments 2>&1
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $previous
    }
    $stdout = @($records | Where-Object { $_ -isnot [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
    $stderr = @($records | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { "$_" })
    [pscustomobject]@{ ExitCode = $code; StdOut = ($stdout -join "`n"); StdErr = ($stderr -join "`n") }
}

# Returns the HTTP status code carried by a failed web request, or 0 when
# the error has no response (offline, DNS, TLS). Never throws.
function Get-WebExceptionStatusCode($ErrorRecord) {
    try {
        $response = $ErrorRecord.Exception.Response
        if (-not $response) { return 0 }
        return [int]$response.StatusCode
    } catch {
        return 0
    }
}

# Returns the GitHub token from GH_TOKEN or GITHUB_TOKEN (first non-blank
# value, trimmed), or '' when neither is set. Never throws.
function Get-GitHubToken {
    $token = @($env:GH_TOKEN, $env:GITHUB_TOKEN) | ForEach-Object { "$_".Trim() } | Where-Object { $_ } | Select-Object -First 1
    return [string]$token
}

# Fetches a GitHub REST endpoint and returns the parsed response. Sends a
# bearer token from GH_TOKEN or GITHUB_TOKEN when one is set: anonymous calls
# are limited to 60 per hour per IP (403 without a token), which the
# latest-release lookups can hit on a shared address. The token goes to
# api.github.com only and is never written anywhere. A token GitHub rejects
# (401 or 403) is dropped and the call is retried once anonymously, so a
# stale token never breaks a lookup that works without one.
function Invoke-GitHubApiJson([string]$Uri) {
    $headers = @{ 'User-Agent' = 'pc-recovery' }
    $token = Get-GitHubToken
    if ($token -and $Uri -like 'https://api.github.com/*') { $headers['Authorization'] = 'Bearer ' + $token }
    try {
        Invoke-RestMethod -Uri $Uri -Headers $headers -UseBasicParsing
    } catch {
        $status = Get-WebExceptionStatusCode $_
        if (-not $headers.ContainsKey('Authorization') -or $status -notin @(401, 403)) { throw }
        Write-Detail "GitHub rejected the token (HTTP $status); retrying without it."
        $headers.Remove('Authorization')
        Invoke-RestMethod -Uri $Uri -Headers $headers -UseBasicParsing
    }
}

# Returns the short-lived signed URL that serves one GitHub Actions artifact
# (a zip of the files the workflow uploaded). The endpoint answers an
# authenticated HEAD with 303 and the signed Location; the token must not
# follow that redirect, so the caller hands the URL to the plain download
# engine. Throws when no token is set or GitHub did not redirect. CI
# artifacts cannot be fetched anonymously (403). -ErrorAction
# SilentlyContinue: Windows PowerShell 5.1 reports a 301/302 past
# -MaximumRedirection 0 as a non-terminating error while still returning the
# response; under the script's Stop preference that would abort a valid
# lookup. HTTP errors (401/403/404) are terminating and still throw.
function Get-GitHubArtifactUrl([string]$Repository, [long]$ArtifactId) {
    $token = Get-GitHubToken
    if (-not $token) { throw 'No GitHub token is set; CI artifacts need one (GH_TOKEN).' }
    $uri = "https://api.github.com/repos/$Repository/actions/artifacts/$ArtifactId/zip"
    $response = Invoke-WebRequest -Uri $uri -Method Head -Headers @{ 'User-Agent' = 'pc-recovery'; 'Authorization' = 'Bearer ' + $token } -UseBasicParsing -MaximumRedirection 0 -ErrorAction SilentlyContinue
    $location = [string]$response.Headers['Location']
    if (-not $location) { throw "GitHub gave no download location for artifact $ArtifactId (HTTP $($response.StatusCode))." }
    return $location
}

# Fetches a small text file (checksum lists) fresh on every call. GitHub
# serves release assets as application/octet-stream, for which 5.1 returns
# .Content as a byte array; decode those as UTF-8 instead of stringifying.
function Invoke-WebText([string]$Uri) {
    $content = (Invoke-WebRequest -Uri $Uri -Headers @{ 'User-Agent' = 'pc-recovery' } -UseBasicParsing).Content
    if ($content -is [byte[]]) { return [Text.Encoding]::UTF8.GetString($content) }
    return [string]$content
}

# Resolves the newest release asset of a GitHub repo. Logs the resolved tag
# plus the published hash; records one failure and returns $null when the
# release, asset, or hash reference cannot be resolved.
function Get-GitHubLatestAsset([string]$Repo, [string]$AssetPattern, [string]$HashAssetName = '', [string]$HashSuffix = '') {
    try {
        $release = Invoke-GitHubApiJson -Uri "https://api.github.com/repos/$Repo/releases/latest"
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name "$Repo release lookup" -Detail $detail -Manual @(
            'GitHub API may be rate-limited (403: 60 anonymous requests per hour per IP). Re-run later, or set a token first: $env:GH_TOKEN = gh auth token',
            "Or download the asset by hand from https://github.com/$Repo/releases/latest."
        )
        return $null
    }
    $asset = @($release.assets | Where-Object { $_.name -match $AssetPattern } | Where-Object { $_.name -notmatch 'arm64|x86' }) | Select-Object -First 1
    if (-not $asset) {
        Write-Failure -Name "$Repo asset lookup" -Detail "No asset matches $AssetPattern in $($release.tag_name)." -Manual @(
            "Open https://github.com/$Repo/releases/latest and download the Windows asset by hand."
        )
        return $null
    }
    $hashUrl = ''
    if ($HashAssetName) {
        $hashAsset = @($release.assets | Where-Object { $_.name -eq $HashAssetName }) | Select-Object -First 1
        if ($hashAsset) { $hashUrl = $hashAsset.browser_download_url }
    } elseif ($HashSuffix) {
        $hashAsset = @($release.assets | Where-Object { $_.name -eq ($asset.name + $HashSuffix) }) | Select-Object -First 1
        if ($hashAsset) { $hashUrl = $hashAsset.browser_download_url }
    }
    Write-Detail "Resolved $Repo $($release.tag_name): $($asset.name)"
    [pscustomobject]@{ Tag = $release.tag_name; Name = $asset.name; ZipUrl = $asset.browser_download_url; HashUrl = $hashUrl }
}

# Finds the SHA-256 for one file inside a checksum-list text (handles both
# "hash  file" and "hash *file" styles). Returns $null when absent.
function Find-HashInChecksumText([string]$Text, [string]$FileName) {
    foreach ($line in ($Text -split "`r?`n")) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+[\* ]?(.+?)\s*$') {
            $listed = $Matches[2]
            if ($listed -eq $FileName -or $listed.EndsWith('/' + $FileName)) {
                return $Matches[1].ToLowerInvariant()
            }
        }
    }
    return $null
}

# Resolves a rolling checksum: downloads the checksum file fresh and extracts
# the hash for the target file. Records a failure and returns '' on miss.
function Get-RollingExpectedHash([string]$Name, [string]$ChecksumUrl, [string]$FileName, [string[]]$Manual) {
    try {
        $text = Invoke-WebText -Uri $ChecksumUrl
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name $Name -Detail "Checksum list download failed: $detail" -Manual $Manual
        return ''
    }
    $hash = Find-HashInChecksumText -Text "$text" -FileName $FileName
    if (-not $hash) {
        Write-Failure -Name $Name -Detail "No checksum entry for $FileName." -Manual $Manual
        return ''
    }
    Write-Detail "Rolling hash for ${FileName}: $hash"
    return $hash
}

# Downloads one URL to $OutFile with curl.exe (resumable via .partial, then
# atomic move). Timeouts keep a stalled socket from hanging the run forever.
# Keeps the .partial on every transport failure so the next run resumes with
# -C -; deletes it only when the server rejects the request (22 HTTP error,
# 36 resume not supported). Returns $true on success, $false on failure.
function Invoke-FileDownload {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Url, [string]$OutFile)
    $partial = "$OutFile.partial"
    # Stalled-socket guard: bail after 30 s connect or 60 s under 1 KB/s, then
    # let curl retry within this attempt; ResumeFailed keeps the partial too.
    $result = Invoke-Cli -Command $script:CurlExe -Arguments @('-L', '--fail', '--retry', '3', '--retry-all-errors', '--retry-delay', '5', '--connect-timeout', '30', '--speed-limit', '1024', '--speed-time', '60', '--progress-bar', '-C', '-', '-o', $partial, $Url)
    if ($result.ExitCode -ne 0) {
        $code = "$($result.ExitCode)"
        if ($code -in @('22', '36')) {
            Remove-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue
        } else {
            Write-Detail "Transfer failed (curl exit $code); keeping $partial for resume."
        }
        return $false
    }
    if (-not (Test-Path -LiteralPath $partial)) { return $false }
    if ($PSCmdlet.ShouldProcess($OutFile, 'Move downloaded file into place')) {
        Move-Item -LiteralPath $partial -Destination $OutFile -Force
    }
    return $true
}

# Compares a local file against an expected SHA-256 (case-insensitive).
function Test-LocalFileHash([string]$Path, [string]$ExpectedHash) {
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    return ($actual -eq $ExpectedHash.ToLowerInvariant())
}

# Verify a staged download before replacing a versionless asset.
function Save-LlamafileAsset {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Url, [string]$OutFile, [string]$ExpectedHash, [string]$Name)

    $previous = "$OutFile.llamafile-prev"
    $staged = "$OutFile.$ExpectedHash.staged"
    if (-not $PSCmdlet.ShouldProcess($OutFile, 'Verify or update llamafile asset')) { return $false }
    $resultCount = $script:Results.Count
    try {
        # Resume only staging files tied to the current digest.
        Remove-Item -LiteralPath "$OutFile.partial" -Force -ErrorAction SilentlyContinue
        $leaf = [IO.Path]::GetFileName($OutFile)
        $stagingPattern = '^' + [regex]::Escape($leaf) + '\.([0-9a-f]{64})\.staged(\.partial)?$'
        foreach ($file in (Get-ChildItem -LiteralPath (Split-Path -Parent $OutFile) -File -Filter "$leaf.*.staged*")) {
            if ($file.Name -match $stagingPattern -and $Matches[1] -ne $ExpectedHash) {
                Remove-Item -LiteralPath $file.FullName -Force -ErrorAction SilentlyContinue
            }
        }
        if ([IO.File]::Exists($previous) -and -not [IO.File]::Exists($OutFile)) {
            [IO.File]::Move($previous, $OutFile)
        }
        if ([IO.File]::Exists($OutFile) -and (Test-LocalFileHash -Path $OutFile -ExpectedHash $ExpectedHash)) {
            Remove-Item -LiteralPath $previous -Force -ErrorAction SilentlyContinue
            Write-Ok "Skipped (verified): $Name"
            $script:Results += [pscustomobject]@{ Name = $Name; Status = 'Skipped'; Detail = 'hash matches' }
            return $true
        }
        if (-not (Save-VerifiedFile -Url $Url -OutFile $staged -ExpectedHash $ExpectedHash -Name $Name -Confirm:$false -Manual @("Download $Url to $staged, verify SHA-256 $ExpectedHash, then rerun."))) {
            return $false
        }
        if (-not [IO.File]::Exists($staged)) { throw 'The verified staging file is missing.' }
        if ([IO.File]::Exists($OutFile)) {
            [IO.File]::Delete($previous)
            [IO.File]::Replace($staged, $OutFile, $previous)
            Remove-Item -LiteralPath $previous -Force -ErrorAction SilentlyContinue
        } else {
            [IO.File]::Move($staged, $OutFile)
        }
        $script:Results[-1].Status = 'Downloaded'
        return $true
    } catch {
        $script:Results = @($script:Results | Select-Object -First $resultCount)
        Write-Failure -Name $Name -Detail $_.Exception.Message -Manual @("Close programs using $OutFile, then rerun.")
        return $false
    }
}


# Downloads $Url to $OutFile and verifies its SHA-256. Skips files that
# already verify. On hash mismatch the file is deleted, the download is
# retried once, and a failure is recorded only if it still mismatches.
# Returns $true on download-or-skip, $false on recorded failure. Never throws.
function Save-VerifiedFile {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Url, [string]$OutFile, [string]$ExpectedHash = '', [string]$AlternateUrl = '', [string]$Name = '', [string[]]$Manual = @())
    $label = if ($Name) { $Name } else { $OutFile }
    $downloadManual = @(
        "Download $Url by hand into $OutFile.",
        'Re-run the script; verified files are skipped.',
        'If the URL returns 404 on every run, upstream may have archived the release; update the pin or source.'
    )
    $mismatchManual = @()
    if ($Manual.Count -gt 0) {
        $downloadManual = $Manual
        $mismatchManual = $Manual
    }
    if (-not $PSCmdlet.ShouldProcess($OutFile, "Download $Url")) { return $true }
    if (Test-Path -LiteralPath $OutFile) {
        if ($ExpectedHash) {
            if (Test-LocalFileHash -Path $OutFile -ExpectedHash $ExpectedHash) {
                Write-Ok "Skipped (verified): $label"
                $script:Results += [pscustomobject]@{ Name = $label; Status = 'Skipped'; Detail = 'hash matches' }
                return $true
            }
            Write-Detail "Stale file fails verification, re-downloading: $label"
            Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
        } else {
            Write-Warning "Already present without a published hash, kept as-is: $label"
            $script:Results += [pscustomobject]@{ Name = $label; Status = 'Skipped'; Detail = 'present, no hash to check' }
            return $true
        }
    }
    $candidates = @($Url)
    if ($AlternateUrl) { $candidates += $AlternateUrl }
    $downloaded = $false
    $downloadedFrom = ''
    for ($n = 0; $n -lt $candidates.Count; $n++) {
        if ($n -gt 0) {
            # A stale .partial belongs to the previous host; resuming from its
            # byte offset would corrupt the alternate's bytes. Start that one clean.
            Write-Detail "Primary failed; retrying from alternate mirror: $label"
            Remove-Item -LiteralPath "$OutFile.partial" -Force -ErrorAction SilentlyContinue
        }
        if (Invoke-FileDownload -Url $candidates[$n] -OutFile $OutFile) {
            $downloaded = $true
            $downloadedFrom = $candidates[$n]
            break
        }
    }
    if (-not $downloaded) {
        $detail = if ($AlternateUrl) {
            "Download failed: $Url (alternate also failed: $AlternateUrl)"
        } else {
            "Download failed: $Url"
        }
        Write-Failure -Name $label -Detail $detail -Manual $downloadManual
        return $false
    }
    if ($ExpectedHash -and -not (Test-LocalFileHash -Path $OutFile -ExpectedHash $ExpectedHash)) {
        Write-Detail "Hash mismatch, retrying once: $label"
        Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
        if ((Invoke-FileDownload -Url $downloadedFrom -OutFile $OutFile) -and (Test-LocalFileHash -Path $OutFile -ExpectedHash $ExpectedHash)) {
            Write-Ok "Downloaded (verified on retry): $label"
            $script:Results += [pscustomobject]@{ Name = $label; Status = 'Downloaded'; Detail = 'verified on retry' }
            return $true
        }
        Remove-Item -LiteralPath $OutFile -Force -ErrorAction SilentlyContinue
        if ($mismatchManual.Count -eq 0) {
            if ($downloadedFrom -ne $Url) {
                $mismatchManual = @(
                    "Download $Url by hand into $OutFile and compare its SHA-256 with $ExpectedHash; the next run verifies it and skips.",
                    "The alternate $downloadedFrom served different bytes (a latest/current URL may point at a newer release); verify its version before changing the pin.",
                    "If $Url returns 404 on every run, upstream has archived this release; download the archived copy by hand or re-pin from the Re-verify line for this entry in content\README.txt."
                )
            } else {
                $cause = if ($downloadedFrom -match 'sourceforge\.net') {
                    'A proxy, captive portal, or SourceForge interstitial page served instead of the file is the usual one-off cause; retry later.'
                } else {
                    'A proxy, captive portal, or mirror page served instead of the file is the usual one-off cause; retry later.'
                }
                $mismatchManual = @(
                    "Download $Url by hand into $OutFile and compare its SHA-256 with $ExpectedHash.",
                    $cause,
                    'If it repeats on every run, the source no longer serves the expected file; verify the source before trusting or re-pinning it. For catalog rows, see the Re-verify line for this entry in content\README.txt.'
                )
            }
        }
        Write-Failure -Name $label -Detail "Hash mismatch after retry: $downloadedFrom" -Manual $mismatchManual
        return $false
    }
    Write-Ok "Downloaded: $label"
    $script:Results += [pscustomobject]@{ Name = $label; Status = 'Downloaded'; Detail = 'verified' }
    return $true
}

# -----------------------------------------------------------------------------
# ISO catalog. HashKind is Pinned (hash below), Rolling (checksum file fetched
# live every run), Redirect (SHA-256 read from the permalink's final URL on
# Microsoft's download host, downloaded from that URL, previous build kept as
# .prev until the new one verifies), or Manual (resolved by a dedicated
# function, never a URL). Signer/SignerIssuer name the Authenticode subject
# and issuer a downloaded file must carry, with a valid chain.
# MintHwe marks HWE rows fetched only when -MintHwe names them; NetbootVariant
# marks the x64/multi rows of which only the selected one is fetched.
#
# MAINTENANCE - re-pin checklist:
#   1. Open the upstream release/checksum page named in the row's Check text.
#   2. Update Name, FileName, Url, AlternateUrl, Hash, Released, SizeNote,
#      About, Check, and any SidecarUrl/SidecarName together. Also update every
#      shared $script: version/hash/URL-base constant the row uses, plus
#      Get-TopicReadmeMeta, comment-based help, Write-Detail strings, readme
#      examples, and tests that repeat the version. Search for dotted (1.2.3),
#      dashed (release-1-2-3), dotless (123), URL buckets (/1200/), and the
#      old hash; tests may hard-code all.
#   3. Run Invoke-Pester .\tests\Prepare-PcRecovery.Tests.ps1.
#   4. Run -WhatIf, then one real run. A second run must be all verified skips.
# Release channels checked 2026-12-31. Sidecars are
# best effort: a failed fetch skips the readme listing and never fails the row.
# SourceForge sidecars use the /download URL. A stale local copy is deleted and
# re-downloaded. HTML/interstitial -> retry later, never a re-pin signal. A
# Pinned row whose sidecar still lacks the hash after one re-run -> check Hash
# and SidecarUrl against Check; re-pin only when a moving sidecar URL shows a
# newer release. A Rolling row -> re-run later. A moving URL can hide upstream
# changes in an existing root; delete the staged SidecarName files to audit.
#
# For ISO rows, SidecarUrl/SidecarName name the publisher checksum file staged
# beside the artifact. Leave them empty only when upstream publishes none; say
# so in Check. For Pinned rows whose SidecarUrl moves with the next release
# (unversioned or shared), say so in Check; Rolling rows move by definition.
# Include a version in SidecarName when practical; shared sidecars and
# unversioned names are acceptable because the stale check handles reuse.
# Tool rows (04-etc) may omit a sidecar; their pinned hash and Check text are
# authoritative.
#
# Trust anchors, strongest first: publisher checksum/sidecar; official page or
# ReadMe value; GitHub asset digest; commit-pinned source; first-download or
# payload SHA-256 pin. An Authenticode signer adds to any tier and never
# replaces one -- except for Redirect rows, whose hash comes from the same
# redirect chain that serves the file: there the signature (chain Valid,
# subject Signer, issuer SignerIssuer) is the independent check. State the
# anchor in Check; mark first-download pins explicitly.
# A first-download pin that still mismatches on later runs, with no proxy,
# captive portal, or interstitial page involved, means a re-upload or
# tampering; re-pin only after an independent check (Authenticode signer for
# EXEs, an upstream release note or size, or a second source), and record it
# in Check. A second mirror of the same upload is supporting evidence only,
# never enough by itself.
# -----------------------------------------------------------------------------

function Get-RecoveryCatalog {
    # Shared text for the stock llamafile rows: no publisher checksum file
    # exists, so each hash is the Hugging Face LFS digest (lfs.oid) of the
    # Mozilla upload at the pinned commit. The hand-download hint names the
    # stored file, so the next run verifies it and skips it.
    $lfTrust = 'No publisher checksum file exists: the pin is the Hugging Face LFS SHA-256 (lfs.oid) of the file at commit ' + $script:LlamaFileRevision + ', a platform-computed digest of the Mozilla upload (not a publisher-signed checksum). Read it from ' + $script:LlamaFileTreeUrl + ' (lfs.oid for the path) and re-pin the Mozilla rows together; never point a row at main.'
    $lfHand = ' Download ' + $script:LlamaFileUrlBase
    # Shared text for the Qwen4 rows: a separate unofficial Hugging Face repo
    # pinned to its own commit; same LFS digest trust boundary.
    $q4Trust = 'No publisher checksum file exists: the pin is the Hugging Face LFS SHA-256 (lfs.oid) of the file at commit ' + $script:LlamaFileQwen4Revision + ', a platform-computed digest of the jjwsl upload (not a publisher-signed checksum). Read it from ' + $script:LlamaFileQwen4TreeUrl + ' (lfs.oid for the path) and re-pin both Qwen4 rows together; never point a row at main.'
    $q4Hand = ' Download ' + $script:LlamaFileQwen4UrlBase
    # Shared text for the Ternary Bonsai 2.5 row: a separate unofficial
    # Hugging Face repo pinned to its own commit. Its model-card README
    # publishes the bundle SHA-256; the pin matches that value and the HF
    # LFS digest (lfs.oid).
    $b25Trust = 'The Hugging Face model-card README publishes the SHA-256 of this bundle, and the pin matches both that published value and the Hugging Face LFS SHA-256 (lfs.oid) of the file at commit ' + $script:LlamaFileBonsai25Revision + '; these are unsigned uploader/model-card values, not a publisher-signed checksum. Read lfs.oid from ' + $script:LlamaFileBonsai25TreeUrl + ' (lfs.oid for the path) and re-pin this row when the repo changes; never point a row at main.'
    $b25Hand = ' Download ' + $script:LlamaFileBonsai25UrlBase
    $lfDir = ' into content\04-etc\' + $script:DirLlamaFile + '\ by hand'
    $lfKeep = ' under the same file name; the next run verifies it against the pinned hash and skips it.'
    # Shared text for the static cURL rows: the archive hash is the GitHub
    # asset digest (the release publishes no separate checksum file), a -N
    # tag is a rebuild, and nothing is extracted on the prep host.
    $scCheck = 'GitHub release asset digest (stunnel/static-curl ' + $script:StaticCurlTag + '), a platform digest and not a publisher-signed checksum; the release publishes no separate checksum file, and its notes and the SHA256SUMS inside each archive list the binary hashes. A tag with an -N suffix marks a rebuild that supersedes the plain tag: re-pin to the newest tag. Download '
    $scHand = ' into content\04-etc\' + $script:DirCurl + '\ by hand; the next run verifies it against the pinned hash and skips it.'
    @(
        foreach ($build in $script:Aria2NextBuilds) {
            $url = $script:Aria2NextUrlBase + $build.FileName
            [pscustomobject]@{
                Name = "aria2-next $script:Aria2NextVersion $($build.Platform)"
                Category = '04-etc\aria2-next'; FileName = $build.FileName; Url = $url; AlternateUrl = ''
                Hash = $build.Hash; HashKind = 'Pinned'; SidecarName = $script:FileAria2NextSums
                SidecarUrl = $script:Aria2NextUrlBase + $script:FileAria2NextSums
                ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''
                About = "AnInsomniacy/aria2-next download utility for $($build.Platform); single executable, no extraction."
                Released = "Version $script:Aria2NextVersion (GitHub release published $script:Aria2NextReleased)."
                SizeNote = $build.Size
                Check = "The release list $script:FileAria2NextSums and GitHub asset digest match this SHA-256. Download $url into content\04-etc\aria2-next\ by hand; the next run verifies it against the pinned hash and skips it."
            }
        }
        # jq: official Windows x64 and static Linux x86_64 executables with
        # the shared sha256sum.txt sidecar saved under a versioned name.
        [pscustomobject]@{ Name = ('jq ' + $script:JqVersion + ' Windows x64'); Category = '04-etc\jq'; FileName = $script:FileJqWindows; Url = ($script:JqUrlBase + $script:FileJqWindows); AlternateUrl = ''; Hash = $script:JqWindowsSha256; SidecarUrl = $script:JqSumsUrl; SidecarName = $script:FileJqSums; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'jq 1.8.2 command-line JSON processor for Windows x64: one official unsigned jq-windows-amd64.exe, no installer; filter and transform JSON from files or pipes; MIT license.'; Released = 'Version 1.8.2, June 2026 (GitHub release published 2026-06-20; 1,035,264 bytes; unsigned).'; SizeNote = 'About 1.0 MB (1,035,264 bytes).'; Check = ('Official jq-1.8.2 sha256sum.txt sidecar (saved as ' + $script:FileJqSums + ') lists this hash and it matches the GitHub asset digest. The executable is unsigned. Download ' + $script:JqUrlBase + $script:FileJqWindows + ' into content\04-etc\jq\ by hand; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = ('jq ' + $script:JqVersion + ' Linux x64 (static)'); Category = '04-etc\jq'; FileName = $script:FileJqLinuxX64; Url = ($script:JqUrlBase + $script:FileJqLinuxX64); AlternateUrl = ''; Hash = $script:JqLinuxX64Sha256; SidecarUrl = $script:JqSumsUrl; SidecarName = $script:FileJqSums; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'jq 1.8.2 command-line JSON processor for Linux x86-64: one official static ELF (statically linked, stripped), no shared libraries or installer; filter and transform JSON from files or pipes; MIT license.'; Released = 'Version 1.8.2, June 2026 (GitHub release published 2026-06-20; 2,267,912 bytes; unsigned).'; SizeNote = 'About 2.2 MB (2,267,912 bytes).'; Check = ('Official jq-1.8.2 sha256sum.txt sidecar (saved as ' + $script:FileJqSums + ') lists this hash and it matches the GitHub asset digest. The binary is unsigned. Download ' + $script:JqUrlBase + $script:FileJqLinuxX64 + ' into content\04-etc\jq\ by hand; the next run verifies it against the pinned hash and skips it.') },
        # shellcheck: official Windows ZIP and static Linux tar.gz.
        [pscustomobject]@{ Name = ('ShellCheck ' + $script:ShellCheckVersion + ' Windows x64'); Category = '04-etc\shellcheck'; FileName = $script:FileShellCheckWindows; Url = ($script:ShellCheckUrlBase + $script:FileShellCheckWindows); AlternateUrl = ''; Hash = $script:ShellCheckWindowsSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'ShellCheck 0.12.0 shell script static analyzer for Windows x64 (official ZIP): extracts shellcheck.exe (7,815,168 bytes, unsigned), README.txt, LICENSE.txt, and shellcheck.1 at the archive root; no installer; GPL-3.0.'; Released = 'Version 0.12.0, December 2026 (GitHub release published 2026-12-03; 2,061,605 bytes; unsigned).'; SizeNote = 'About 2.0 MB (shellcheck.exe 7,815,168 bytes uncompressed).'; Check = ('GitHub release asset digest (koalaman/shellcheck ' + $script:ShellCheckTag + '), a platform digest and not a publisher-signed checksum; the release publishes no checksum file. The executable is unsigned. Download ' + $script:ShellCheckUrlBase + $script:FileShellCheckWindows + ' into content\04-etc\shellcheck\ by hand; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = ('ShellCheck ' + $script:ShellCheckVersion + ' Linux x64 (static)'); Category = '04-etc\shellcheck'; FileName = $script:FileShellCheckLinuxX64; Url = ($script:ShellCheckUrlBase + $script:FileShellCheckLinuxX64); AlternateUrl = ''; Hash = $script:ShellCheckLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'ShellCheck 0.12.0 shell script static analyzer for Linux x86-64 (official .tar.gz): extracts a statically linked stripped shellcheck (8,360,400 bytes), README.txt, LICENSE.txt, and shellcheck.1 under shellcheck-v0.12.0/; no installer; GPL-3.0.'; Released = 'Version 0.12.0, December 2026 (GitHub release published 2026-12-03; 2,030,480 bytes; unsigned).'; SizeNote = 'About 1.9 MB (shellcheck 8,360,400 bytes uncompressed).'; Check = ('GitHub release asset digest (koalaman/shellcheck ' + $script:ShellCheckTag + '), a platform digest and not a publisher-signed checksum; the release publishes no checksum file. The binary is unsigned. Download ' + $script:ShellCheckUrlBase + $script:FileShellCheckLinuxX64 + ' into content\04-etc\shellcheck\ by hand; the next run verifies it against the pinned hash and skips it.') },
        # lynx/cmatrix/bwrap: upstreams publish source only. cmatrix is the
        # third-party StaticHub build; lynx and bwrap are thejjw static musl
        # builds made from pinned upstream source via GitHub Actions.
        [pscustomobject]@{ Name = ('lynx ' + $script:LynxVersion + ' Linux x64 (static musl; thejjw build)'); Category = '04-etc\lynx'; FileName = $script:FileLynxLinuxX64; Url = ($script:LynxUrlBase + $script:FileLynxLinuxX64); AlternateUrl = ''; Hash = $script:LynxLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'lynx 2.9.3 text-mode web browser for Linux x86-64 (static musl build by thejjw/lynx-static from the upstream source tarball): static-pie stripped ELF with OpenSSL 3.5.10 and ncursesw 6.6; archive contains lynx, lynx.cfg, lynx.lss, ca-certificates.crt, run-lynx wrapper, licenses, and build notes; GPL-2.0. Not fully standalone: the raw binary requires -cfg=<file> or LYNX_CFG (it exits 1 looking for /etc/lynx/lynx.cfg otherwise); run-lynx sets LYNX_CFG and SSL_CERT_FILE from the archive. Interactive use also needs TERM and terminfo; NLS is disabled (English messages only).'; Released = 'Version 2.9.3 (26 May 2026); thejjw/lynx-static build published 2026-12-15 (3,388,711 bytes; unsigned; built against Alpine 3.24).'; SizeNote = 'About 3.2 MB (3,388,711 bytes).'; Check = ('Official lynx/invisible-island stable 2.9.3 publishes source tarballs only, with no current Linux or Windows binary; this is the static musl build from thejjw/lynx-static v2.9.3, made from the pinned upstream source tarball (SHA-256 174b7f2866a60f3247ba75f5c7dbb10b124aede4a1359312de15f3bfebd2050f). Its GitHub release asset digest is the pinned SHA-256; the release carries SHA256SUMS and the upstream source tarball, and the binary is unsigned. It requires -cfg=<file> or LYNX_CFG: without it lynx exits 1 with Configuration file "/etc/lynx/lynx.cfg" is not available; the archive includes lynx.cfg, ca-certificates.crt, and run-lynx, which sets LYNX_CFG and SSL_CERT_FILE (verified with the built archive for local and HTTPS -dump). Interactive use needs TERM and terminfo. Download ' + $script:LynxUrlBase + $script:FileLynxLinuxX64 + ' into content\04-etc\lynx\ by hand as ' + $script:FileLynxLinuxX64 + '; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = ('cmatrix ' + $script:CMatrixVersion + ' Linux x64 (static; third-party build)'); Category = '04-etc\cmatrix'; FileName = $script:FileCMatrixLinuxX64; Url = ($script:CMatrixUrlBase + $script:FileCMatrixLinuxX64); AlternateUrl = ''; Hash = $script:CMatrixLinuxX64Sha256; SidecarUrl = ($script:CMatrixUrlBase + $script:FileCMatrixSidecar); SidecarName = $script:FileCMatrixSidecar; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'cmatrix 2.0 terminal Matrix animation for Linux x86-64 (third-party ALPack static build by LinuxProativo/StaticHub; upstream cmatrix v2.0 publishes source only): one statically linked stripped ELF compiled 2026-04-22; interactive ncurses animation; verify before trusting it; GPL-3.0.'; Released = 'Version 2.0 (binary compiled 2026-04-22); StaticHub release published 2026-08-08 (314,920 bytes; unsigned).'; SizeNote = 'About 315 KB (314,920 bytes).'; Check = ('Upstream abishekvashok/cmatrix v2.0 publishes a source tarball only; this is the third-party LinuxProativo/StaticHub static build (not an upstream artifact). Its ' + $script:FileCMatrixSidecar + ' sidecar lists the pinned SHA-256, which matches the GitHub asset digest; the binary is unsigned. Download ' + $script:CMatrixUrlBase + $script:FileCMatrixLinuxX64 + ' into content\04-etc\cmatrix\ by hand as cmatrix; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = ('bubblewrap ' + $script:BwrapVersion + ' Linux x64 (static musl; thejjw build)'); Category = '04-etc\bwrap'; FileName = $script:FileBwrapLinuxX64; Url = ($script:BwrapUrlBase + $script:FileBwrapLinuxX64); AlternateUrl = ''; Hash = $script:BwrapLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'bubblewrap 0.13.1 unprivileged sandbox helper for Linux x86-64 (static musl build by thejjw/bubblewrap-static from the upstream source tarball): static-pie stripped ELF with libcap 2.78 statically linked, SELinux disabled; archive contains bwrap, COPYING/COPYING.LIB, licenses, and build notes; LGPL-2.1-or-later. Running bwrap requires unprivileged user namespaces enabled in the kernel; upstream removed setuid mode in v0.12.0, so this build uses no setuid or file capabilities. Prefer a distro package for security-sensitive sandboxing.'; Released = 'Version 0.13.1 (upstream release 2026-10-14); thejjw/bubblewrap-static build published 2026-12-15 (101,620 bytes; unsigned; built against Alpine 3.24).'; SizeNote = 'About 99 KB (101,620 bytes).'; Check = ('Upstream containers/bubblewrap v0.13.1 publishes source only; this is the static musl build from thejjw/bubblewrap-static v0.13.1, made from the pinned upstream source tarball (SHA-256 b5cdc362b4bbe8906318ec68418de1fb050a8c6701534a81c0e94088ad74c22e). Its GitHub release asset digest is the pinned SHA-256; the release carries SHA256SUMS and the upstream source tarball, and the binary is unsigned. Requires unprivileged user namespaces; setuid mode was removed upstream in v0.12.0 and this build uses no setuid or file capabilities. Prefer a distro package for security-sensitive sandboxing. Download ' + $script:BwrapUrlBase + $script:FileBwrapLinuxX64 + ' into content\04-etc\bwrap\ by hand as ' + $script:FileBwrapLinuxX64 + '; the next run verifies it against the pinned hash and skips it.') },
        # zstd: official Windows x64 ZIP from meta/zstd; upstream has no
        # Linux binary, so the Linux row is the static musl thejjw/zstd-static build.
        [pscustomobject]@{ Name = ('zstd ' + $script:ZstdVersion + ' Windows x64'); Category = '04-etc\zstd'; FileName = $script:FileZstdWindows; Url = ($script:ZstdUrlBase + $script:FileZstdWindows); AlternateUrl = ''; Hash = $script:ZstdWindowsSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'zstd 1.6.0 fast lossless compressor for Windows x64 (official GitHub ZIP): zstd.exe plus libzstd DLL/static libraries, headers, and examples; compresses and decompresses .zst, .gz, and .lz4; dual BSD-3-Clause/GPL-2.0; no installer; unsigned.'; Released = 'Version 1.6.0, November 2026 (GitHub release published 2026-11-23; 1,560,495 bytes; unsigned).'; SizeNote = 'About 1.5 MB (1,560,495 bytes; zstd.exe 1,548,299 bytes).'; Check = ('GitHub release asset digest for the official Windows ZIP, a platform digest and not a publisher-signed checksum; no checksum file accompanies the Windows binaries (the source tarballs publish .sha256 and .sig). zstd.exe is unsigned and runs standalone; the ZIP also carries libzstd DLL/static libraries, headers, and examples, and supports .zst, .gz, and .lz4 (no .xz). Download ' + $script:ZstdUrlBase + $script:FileZstdWindows + ' into content\04-etc\zstd\ by hand; the next run verifies it against the pinned hash and skips it.') }
        [pscustomobject]@{ Name = ('zstd ' + $script:ZstdVersion + ' Linux x64 (static musl; thejjw build)'); Category = '04-etc\zstd'; FileName = $script:FileZstdLinuxX64; Url = ($script:ZstdLinuxBuildUrlBase + $script:FileZstdLinuxX64); AlternateUrl = ''; Hash = $script:ZstdLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'zstd 1.6.0 fast lossless compressor for Linux x86-64 (static musl build by thejjw/zstd-static from the upstream source tarball): static-pie stripped ELF built with static zlib, liblzma, and lz4; compresses and decompresses .zst, .gz, .xz, and .lz4; archive includes zstd, LICENSE, COPYING, licenses, version.txt, build-packages.txt, and README.txt; dual BSD-3-Clause/GPL-2.0.'; Released = 'Version 1.6.0, November 2026; Linux static build published 2026-12-16 (GitHub release; 681,608 bytes; unsigned).'; SizeNote = 'About 666 KB (681,608 bytes; binary 1,464,008 bytes uncompressed).'; Check = ('GitHub release asset digest for the thejjw/zstd-static v1.6.0 Linux static build (not an upstream checksum); built from the pinned upstream source tarball zstd-1.6.0.tar.gz (SHA-256 2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8); the release publishes SHA256SUMS and the source tarball. Download ' + $script:ZstdLinuxBuildUrlBase + $script:FileZstdLinuxX64 + ' into content\04-etc\zstd\ by hand; the next run verifies it against the pinned hash and skips it.') }
        # aria2: official Windows x64 ZIP from aria2/aria2; upstream has no
        # Linux binary, so the Linux row is the static musl thejjw/aria2-static build.
        [pscustomobject]@{ Name = ('aria2 ' + $script:Aria2Version + ' Windows x64 (official ZIP)'); Category = '04-etc\aria2'; FileName = $script:FileAria2Windows; Url = ($script:Aria2UrlBase + $script:FileAria2Windows); AlternateUrl = ''; Hash = $script:Aria2WindowsSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'aria2 1.37.0 multi-protocol download utility for Windows x64 (official GitHub ZIP): HTTP/HTTPS, FTP, SFTP, BitTorrent, and Metalink with resumable segmented downloads; one aria2c.exe plus documentation; unsigned. HTTPS uses native Windows TLS and system certificate validation (no CA bundle needed); the bundled README.mingw notes TLSv1.3 does not work, --daemon does not work, and a second Ctrl-C kills the process immediately.'; Released = 'Version 1.37.0, November 2023 (upstream GitHub release published 2023-11-15; 2,475,379 bytes; unsigned).'; SizeNote = 'About 2.4 MB (aria2c.exe 5,649,408 bytes uncompressed).'; Check = 'aria2/aria2 release-1.37.0 ships no checksum file and predates GitHub asset digests; this is a first-download SHA-256 pin (2026-12-15) that matches the hash published by aria2.org/install/windows from the winget package manifest. The official build needs no CA bundle for HTTPS (native Windows TLS; TLSv1.3 does not work). The ZIP is unsigned. Download https://github.com/aria2/aria2/releases/download/release-1.37.0/aria2-1.37.0-win-64bit-build1.zip into content\04-etc\aria2\ by hand as aria2-1.37.0-win-64bit-build1.zip; the next run verifies it against the pinned hash and skips it.' },
        [pscustomobject]@{ Name = ('aria2 ' + $script:Aria2Version + ' Linux x64 (static musl; thejjw build)'); Category = '04-etc\aria2'; FileName = $script:FileAria2LinuxX64; Url = ($script:Aria2LinuxBuildUrlBase + $script:FileAria2LinuxX64); AlternateUrl = ''; Hash = $script:Aria2LinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'aria2 1.37.0 multi-protocol download utility for Linux x86-64 (static musl build by thejjw/aria2-static from the upstream source tarball): HTTP/HTTPS, FTP, SFTP, BitTorrent, and Metalink; static-pie stripped ELF with OpenSSL 3.5.10, libssh2 1.11.1, c-ares 1.34.9, SQLite 3.54.1, expat 2.11.0, and zlib 1.4; archive includes ca-certificates.crt, licenses, and build notes. A minimal patch makes a missing OpenSSL legacy provider non-fatal, so RC4-based BitTorrent MSE is unavailable; HTTPS, SFTP, Metalink, and normal downloads work. Upstream aria2/aria2 publishes no Linux binary; prefer a distro aria2 package for HTTPS when available.'; Released = 'Version 1.37.0 (upstream source released 2023-11-15); thejjw/aria2-static build published 2026-12-15 (5,179,522 bytes; unsigned; built against Alpine 3.24).'; SizeNote = 'About 5.0 MB (5,179,522 bytes).'; Check = 'Upstream aria2/aria2 release-1.37.0 has no Linux binary; this is the static musl build from thejjw/aria2-static v1.37.0, made from the pinned upstream source tarball (SHA-256 60a420ad7085eb616cb6e2bdf0a7206d68ff3d37fb5a956dc44242eb2f79b66b). Its GitHub release asset digest is the pinned SHA-256; the release carries SHA256SUMS and the upstream source tarball, and the binary is unsigned. It links OpenSSL 3.5.10 (not the EOL OpenSSL 1.1.1w) and applies a minimal patch so a missing OpenSSL legacy provider is non-fatal (RC4 BitTorrent MSE unavailable). Prefer a distro aria2 package for HTTPS when available. Download ' + $script:Aria2LinuxBuildUrlBase + $script:FileAria2LinuxX64 + ' into content\04-etc\aria2\ by hand as ' + $script:FileAria2LinuxX64 + '; the next run verifies it against the pinned hash and skips it.' },
        # bat: official Windows x64 MSVC ZIP and static musl Linux x86_64
        # tarball; both contain bat, docs, completions, and dual licenses.
        [pscustomobject]@{ Name = ('bat ' + $script:BatVersion + ' Windows x64 (MSVC ZIP)'); Category = '04-etc\bat'; FileName = $script:FileBatWindows; Url = ($script:BatUrlBase + $script:FileBatWindows); AlternateUrl = ''; Hash = $script:BatWindowsSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'bat 0.27.0 cat(1) clone with syntax highlighting for Windows x64 (MSVC ZIP): Git integration, line numbers, and automatic paging; includes docs, completions, and dual license files; bat.exe is unsigned.'; Released = 'Version 0.27.0, November 2026 (GitHub release published 2026-11-28; 4,014,447 bytes; unsigned).'; SizeNote = 'About 4.0 MB (bat.exe 8,411,136 bytes uncompressed).'; Check = ('GitHub release asset digest (sharkdp/bat ' + $script:BatTag + '), a platform digest and not a publisher-signed checksum; the release publishes no separate checksum file. Download ' + $script:BatUrlBase + $script:FileBatWindows + ' into content\04-etc\bat\ by hand; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = ('bat ' + $script:BatVersion + ' Linux x64 (static musl)'); Category = '04-etc\bat'; FileName = $script:FileBatLinuxX64; Url = ($script:BatUrlBase + $script:FileBatLinuxX64); AlternateUrl = ''; Hash = $script:BatLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'bat 0.27.0 cat(1) clone with syntax highlighting for Linux x86-64 (static musl tar.gz): Git integration, line numbers, and automatic paging; includes docs, completions, and dual license files; bat is static-pie linked.'; Released = 'Version 0.27.0, November 2026 (GitHub release published 2026-11-28; 4,053,773 bytes; unsigned).'; SizeNote = 'About 4.1 MB (bat 7,969,080 bytes uncompressed).'; Check = ('GitHub release asset digest (sharkdp/bat ' + $script:BatTag + '), a platform digest and not a publisher-signed checksum; the release publishes no separate checksum file. Download ' + $script:BatUrlBase + $script:FileBatLinuxX64 + ' into content\04-etc\bat\ by hand; the next run verifies it against the pinned hash and skips it.') },
        # ripgrep: official Windows x64 MSVC ZIP and static musl Linux x86_64
        # tarball, each with an official .sha256 sidecar saved beside it.
        [pscustomobject]@{ Name = ('ripgrep ' + $script:RipgrepVersion + ' Windows x64 (MSVC ZIP)'); Category = '04-etc\ripgrep'; FileName = $script:FileRipgrepWindows; Url = ($script:RipgrepUrlBase + $script:FileRipgrepWindows); AlternateUrl = ''; Hash = $script:RipgrepWindowsSha256; SidecarUrl = ($script:RipgrepUrlBase + $script:FileRipgrepWindowsSha256); SidecarName = $script:FileRipgrepWindowsSha256; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'ripgrep 16.0.0 fast recursive regex search tool for Windows x64 (MSVC ZIP): respects .gitignore, includes PCRE2 support, README, docs, shell completions, and license files; rg.exe is unsigned.'; Released = 'Version 16.0.0, November 2026 (GitHub release published 2026-11-22; 1,782,487 bytes; unsigned).'; SizeNote = 'About 1.7 MB (rg.exe 4,074,496 bytes uncompressed).'; Check = ('GitHub release .sha256 sidecar (' + $script:FileRipgrepWindowsSha256 + ') lists the pinned SHA-256 and matches the GitHub asset digest, a checksum file and not a publisher signature. Download ' + $script:RipgrepUrlBase + $script:FileRipgrepWindows + ' into content\04-etc\ripgrep\ by hand; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = ('ripgrep ' + $script:RipgrepVersion + ' Linux x64 (static musl)'); Category = '04-etc\ripgrep'; FileName = $script:FileRipgrepLinuxX64; Url = ($script:RipgrepUrlBase + $script:FileRipgrepLinuxX64); AlternateUrl = ''; Hash = $script:RipgrepLinuxX64Sha256; SidecarUrl = ($script:RipgrepUrlBase + $script:FileRipgrepLinuxX64Sha256); SidecarName = $script:FileRipgrepLinuxX64Sha256; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'ripgrep 16.0.0 fast recursive regex search tool for Linux x86-64 (static musl tar.gz): respects .gitignore, includes README, docs, shell completions, and license files; rg is static-pie linked.'; Released = 'Version 16.0.0, November 2026 (GitHub release published 2026-11-22; 2,230,229 bytes; unsigned).'; SizeNote = 'About 2.2 MB (rg 5,220,648 bytes uncompressed).'; Check = ('GitHub release .sha256 sidecar (' + $script:FileRipgrepLinuxX64Sha256 + ') lists the pinned SHA-256 and matches the GitHub asset digest, a checksum file and not a publisher signature. Download ' + $script:RipgrepUrlBase + $script:FileRipgrepLinuxX64 + ' into content\04-etc\ripgrep\ by hand; the next run verifies it against the pinned hash and skips it.') },
        # eza: official Windows x64 GNU ZIP and Linux x86_64 static musl
        # tarball; both contain one executable. Pinned from GitHub asset
        # digests and the release-notes sha256sum list.
        [pscustomobject]@{ Name = ('eza ' + $script:EzaVersion + ' Windows x64 (GNU ZIP)'); Category = '04-etc\eza'; FileName = $script:FileEzaWindows; Url = ($script:EzaUrlBase + $script:FileEzaWindows); AlternateUrl = ''; Hash = $script:EzaWindowsSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'eza 0.23.5 modern replacement for ls for Windows x64 (GNU ZIP): one eza.exe with colors, icons, Git status, and tree views; portable, no installer; unsigned.'; Released = 'Version 0.23.5, July 2026 (GitHub release published 2026-07-09; 1,491,797 bytes; unsigned).'; SizeNote = 'About 1.4 MB (eza.exe 3,245,056 bytes uncompressed).'; Check = ('GitHub release asset digest and release-notes sha256sum list (eza-community/eza ' + $script:EzaTag + '), a platform digest and not a publisher-signed checksum; there is no separate checksum asset file. Download ' + $script:EzaUrlBase + $script:FileEzaWindows + ' into content\04-etc\eza\ by hand; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = ('eza ' + $script:EzaVersion + ' Linux x64 (static musl)'); Category = '04-etc\eza'; FileName = $script:FileEzaLinuxX64; Url = ($script:EzaUrlBase + $script:FileEzaLinuxX64); AlternateUrl = ''; Hash = $script:EzaLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'eza 0.23.5 modern replacement for ls for Linux x86-64 (static musl tar.gz): one static-pie eza executable with colors, icons, Git status, and tree views; no shared libraries or installer.'; Released = 'Version 0.23.5, July 2026 (GitHub release published 2026-07-09; 1,412,332 bytes; unsigned).'; SizeNote = 'About 1.4 MB (eza 2,968,992 bytes uncompressed).'; Check = ('GitHub release asset digest and release-notes sha256sum list (eza-community/eza ' + $script:EzaTag + '), a platform digest and not a publisher-signed checksum; there is no separate checksum asset file. Download ' + $script:EzaUrlBase + $script:FileEzaLinuxX64 + ' into content\04-etc\eza\ by hand; the next run verifies it against the pinned hash and skips it.') },
        # btop: official static musl Linux archives from aristocratos/btop.
        # The x86_64 asset is pinned by its GitHub asset digest; the release
        # publishes no checksum file. The static build has no GPU support.
        [pscustomobject]@{ Name = ('btop ' + $script:BtopVersion + ' Linux x64 (static musl)'); Category = '04-etc\btop'; FileName = $script:FileBtopLinuxX64; Url = ($script:BtopUrlBase + $script:FileBtopLinuxX64); AlternateUrl = ''; Hash = $script:BtopLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'btop++ 1.4.8 resource monitor for Linux x86-64 (static musl build): CPU, memory, disks, network, and process TUI; extracts btop/bin/btop plus themes and documentation; no installer required.'; Released = 'Version 1.4.8, October 2026 (GitHub release published 2026-10-25; 1,068,255 bytes; unsigned).'; SizeNote = 'About 1.0 MB (binary 2,392,136 bytes uncompressed).'; Check = ('GitHub release asset digest (aristocratos/btop ' + $script:BtopTag + '), a platform digest and not a publisher-signed checksum; the release publishes no separate checksum file. Download ' + $script:BtopUrlBase + $script:FileBtopLinuxX64 + ' into content\04-etc\btop\ by hand; the next run verifies it against the pinned hash and skips it.') },
        # Microsoft Edit: official GitHub binary release for Windows and Linux.
        # Hashes are GitHub asset digests; the release publishes no checksum
        # file. The Linux GNU tarball is dynamically linked, not static.
        [pscustomobject]@{ Name = ('Microsoft Edit ' + $script:EditVersion + ' Windows x64'); Category = '04-etc\edit'; FileName = $script:FileEditWindows; Url = ($script:EditUrlBase + $script:FileEditWindows); AlternateUrl = ''; Hash = $script:EditWindowsSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Microsoft Edit 2.1.0 terminal text editor for Windows x64: syntax highlighting, find and replace, and a file picker in a portable ZIP; includes edit.exe and edit.pdb debug symbols, with no installer.'; Released = 'Version 2.1.0, December 2026 (GitHub release published 2026-12-24; 1,245,636 bytes; edit.exe is Authenticode-signed).'; SizeNote = 'About 1.2 MiB (extracts to about 4.4 MiB with edit.pdb).'; Check = ('GitHub release asset digest (microsoft/edit ' + $script:EditTag + '), a platform digest and not a publisher-signed checksum; the release publishes no separate checksum file. Download ' + $script:EditUrlBase + $script:FileEditWindows + ' into content\04-etc\edit\ by hand; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = ('Microsoft Edit ' + $script:EditVersion + ' Linux x64 (GNU)'); Category = '04-etc\edit'; FileName = $script:FileEditLinuxX64; Url = ($script:EditUrlBase + $script:FileEditLinuxX64); AlternateUrl = ''; Hash = $script:EditLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Microsoft Edit 2.1.0 terminal text editor for Linux x86-64 (GNU build): one dynamically linked edit binary with syntax highlighting and find and replace; ICU is loaded at runtime when available.'; Released = 'Version 2.1.0, December 2026 (GitHub release published 2026-12-24; 168,177 bytes; unsigned).'; SizeNote = 'About 164 KiB (binary 379,208 bytes uncompressed).'; Check = ('GitHub release asset digest (microsoft/edit ' + $script:EditTag + '), a platform digest and not a publisher-signed checksum; the release publishes no separate checksum file. Download ' + $script:EditUrlBase + $script:FileEditLinuxX64 + ' into content\04-etc\edit\ by hand; the next run verifies it against the pinned hash and skips it.') },
        # tmux: tmux/tmux releases are source-only; tmux/tmux-builds is the
        # tmux organization's static binary channel. The Linux x86_64 archive
        # is static musl; the hash is the GitHub asset digest.
        [pscustomobject]@{ Name = ('tmux ' + $script:TmuxVersion + ' Linux x64 (static musl)'); Category = '04-etc\tmux'; FileName = $script:FileTmuxLinuxX64; Url = ($script:TmuxUrlBase + $script:FileTmuxLinuxX64); AlternateUrl = ''; Hash = $script:TmuxLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'tmux 3.8a static Linux x86-64 binary from tmux/tmux-builds: terminal multiplexer with sessions, windows, and panes; one self-contained executable, no shared libraries or install.'; Released = 'Version 3.8a, December 2026 (GitHub release published 2026-12-10; 1,156,604 bytes; unsigned).'; SizeNote = 'About 1.1 MB (binary 2,792,752 bytes uncompressed).'; Check = ('GitHub release asset digest (tmux/tmux-builds ' + $script:TmuxTag + '), a platform digest and not a publisher-signed checksum; the release publishes no separate checksum file. Download ' + $script:TmuxUrlBase + $script:FileTmuxLinuxX64 + ' into content\04-etc\tmux\ by hand; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = 'netboot.xyz'; Category = '01-Network'; FileName = 'netboot.xyz.iso'; Url = 'https://boot.netboot.xyz/ipxe/netboot.xyz.iso'; AlternateUrl = ''; Hash = ''; HashKind = 'Rolling'; ChecksumUrl = 'https://boot.netboot.xyz/ipxe/netboot.xyz-sha256-checksums.txt'; NetbootVariant = 'x64'; SidecarUrl = 'https://boot.netboot.xyz/ipxe/netboot.xyz-sha256-checksums.txt'; SidecarName = 'netboot.xyz-sha256-checksums.txt'; MintHwe = ''; About = 'Network-boot menu that loads installer and utility images over the internet (needs a working network connection).'; Released = 'Rolling release, re-resolved every run (checksum file dated 2026-12-18).'; SizeNote = 'About 3 MB.'; Check = 'Re-download netboot.xyz-sha256-checksums.txt and match the ISO filename.' },
        [pscustomobject]@{ Name = 'netboot.xyz multi-arch'; Category = '01-Network'; FileName = 'netboot.xyz-multiarch.iso'; Url = 'https://boot.netboot.xyz/ipxe/netboot.xyz-multiarch.iso'; AlternateUrl = ''; Hash = ''; HashKind = 'Rolling'; ChecksumUrl = 'https://boot.netboot.xyz/ipxe/netboot.xyz-sha256-checksums.txt'; NetbootVariant = 'multi'; SidecarUrl = 'https://boot.netboot.xyz/ipxe/netboot.xyz-sha256-checksums.txt'; SidecarName = 'netboot.xyz-sha256-checksums.txt'; MintHwe = ''; About = 'netboot.xyz combined image for x86_64 and ARM64 machines.'; Released = 'Rolling release, re-resolved every run (checksum file dated 2026-12-18).'; SizeNote = 'Combined x86_64 + ARM64 network-boot ISO.'; Check = 'Re-download netboot.xyz-sha256-checksums.txt and match the ISO filename.' },
        [pscustomobject]@{ Name = "Hiren's BootCD PE x64"; Category = '02-Rescue'; FileName = 'HBCD_PE_x64_v2.0.3.iso'; Url = 'https://www.hirensbootcd.org/files/HBCD_PE_x64_v2.0.3.iso'; AlternateUrl = ''; Hash = '063acf3d31be05581663d271504332cd1db310a6d8065f7bd76fcba3122c655d'; HashKind = 'Pinned'; ChecksumUrl = ''; SidecarUrl = ''; SidecarName = ''; NetbootVariant = ''; MintHwe = ''; About = 'Windows PE rescue environment with disk, partition, recovery, and antivirus tools (BootCD PE x64 v2.0.3).'; Released = 'BootCD PE x64 v2.0.3, December 2026 (download page and changelog, released 29 December 2026); the versioned URL and hash are pinned to that build.'; SizeNote = 'About 4.40 GB (4,728,356,864 bytes).'; Check = 'Versioned URL; the official download page publishes the SHA-256, and there is no upstream checksum file. Re-pin only after an official announcement.' },
        [pscustomobject]@{ Name = 'SystemRescue'; Category = '02-Rescue'; FileName = 'systemrescue-13.04-amd64.iso'; Url = 'https://fastly-cdn.system-rescue.org/releases/13.04/systemrescue-13.04-amd64.iso'; AlternateUrl = ''; Hash = '0bceef177de6a39b7088a2625ab9100b953470d02948a03fe81f5ee9dba68938'; SidecarUrl = 'https://www.system-rescue.org/releases/13.04/systemrescue-13.04-amd64.iso.sha256'; SidecarName = 'systemrescue-13.04-amd64.iso.sha256'; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Arch-based Linux rescue toolkit (disk tools, filesystem repair, network utilities).'; Released = 'Version 13.04, December 2026 (released 2026-12-19).'; SizeNote = 'About 1.4 GB.'; Check = 'Verify against the .sha256 sidecar linked at https://www.system-rescue.org/Download/.' },
        # The stable download shortcut can redirect through a testing directory.
        # Re-check stable vs testing before pinning.
        [pscustomobject]@{ Name = 'Clonezilla'; Category = '02-Rescue'; FileName = 'clonezilla-live-3.3.5-12-amd64.iso'; Url = 'https://downloads.sourceforge.net/clonezilla/clonezilla-live-3.3.5-12-amd64.iso'; AlternateUrl = ''; Hash = 'd8f41acfa1cd7c97e6f1d6a661aaa5cfe951066667f3913a326993d1640a4a1c'; HashKind = 'Pinned'; ChecksumUrl = ''; SidecarUrl = 'https://clonezilla.org/downloads/stable/data/CHECKSUMS.TXT'; SidecarName = 'CHECKSUMS-clonezilla-3.3.5-12.txt'; NetbootVariant = ''; MintHwe = ''; About = 'Disk imaging and cloning (device-to-device and device-to-image). UEFI and Secure Boot capable amd64 build.'; Released = 'Version 3.3.5-12, December 2026 (SourceForge file date 2026-12-19; official stable CHECKSUMS.TXT).'; SizeNote = 'About 503 MiB (527,433,728 bytes).'; Check = 'clonezilla.org stable CHECKSUMS.TXT (SHA-256 section) lists the pinned hash; the stable URL moves with the next stable release, so re-pin the row and sidecar name together.' },
        [pscustomobject]@{ Name = 'Ubuntu Server'; Category = '03-Installers'; FileName = 'ubuntu-26.04.1-live-server-amd64.iso'; Url = 'https://releases.ubuntu.com/26.04/ubuntu-26.04.1-live-server-amd64.iso'; AlternateUrl = ''; Hash = 'cc8a95cde20f6ced61a322420de00f10cc3c90ced545daa46cb9c1a117f1d927'; SidecarUrl = 'https://releases.ubuntu.com/26.04/SHA256SUMS'; SidecarName = 'SHA256SUMS-ubuntu-26.04'; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Ubuntu Server LTS installer (minimal CLI base; add ubuntu-desktop afterwards for a desktop).'; Released = 'Version 26.04.1, August 2026 (SHA256SUMS dated 2026-08-27).'; SizeNote = 'About 2.7 GB.'; Check = 'releases.ubuntu.com SHA256SUMS for 26.04.1; the sidecar URL moves with the next point release.' },
        [pscustomobject]@{ Name = 'Rocky Linux minimal'; Category = '03-Installers'; FileName = 'Rocky-10.3-x86_64-minimal.iso'; Url = 'https://download.rockylinux.org/pub/rocky/10/isos/x86_64/Rocky-10.3-x86_64-minimal.iso'; AlternateUrl = 'https://download.rockylinux.org/pub/rocky/10/isos/x86_64/Rocky-10-latest-x86_64-minimal.iso'; Hash = '878a3f92281d3eb91ca9d1a195794d47b5bce4e02a85f351c606709e98481cc4'; SidecarUrl = 'https://download.rockylinux.org/pub/rocky/10/isos/x86_64/CHECKSUM'; SidecarName = 'CHECKSUM-rocky-10'; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Minimal offline installer for a small RHEL-compatible server/CLI base (RHEL 10 generation, supported to roughly May 2035).'; Released = 'Version 10.3, November 2026 (ISO 2026-11-13, CHECKSUM dated 2026-11-16, 1592983552 bytes).'; SizeNote = 'About 1.6 GB.'; Check = 'Rocky-10.3-x86_64-minimal.iso CHECKSUM entry in the same directory; the sidecar URL moves with the next minor release.' },
        [pscustomobject]@{ Name = 'Debian netinst'; Category = '03-Installers'; FileName = 'debian-13.8.0-amd64-netinst.iso'; Url = 'https://cdimage.debian.org/debian-cd/13.8.0/amd64/iso-cd/debian-13.8.0-amd64-netinst.iso'; AlternateUrl = 'https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.8.0-amd64-netinst.iso'; Hash = '3770c7a54890f7574a68a8b402e553806a81d6bccfb379554caad3a9a857931e'; SidecarUrl = 'https://cdimage.debian.org/debian-cd/13.8.0/amd64/iso-cd/SHA256SUMS'; SidecarName = 'SHA256SUMS-debian-13.8.0'; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Small Debian network installer (Debian 13 includes non-free firmware for Wi-Fi/BT/GPU).'; Released = 'Version 13.8.0, November 2026 (SHA256SUMS dated 2026-11-21).'; SizeNote = 'About 800 MB.'; Check = 'Debian cdimage SHA256SUMS for 13.8.0; versioned path first, /current/ fallback.' },
        [pscustomobject]@{ Name = 'Linux Mint Xfce'; Category = '03-Installers'; FileName = 'linuxmint-27-xfce-64bit.iso'; Url = 'https://mirrors.kernel.org/linuxmint/stable/27/linuxmint-27-xfce-64bit.iso'; AlternateUrl = 'https://mirror.math.princeton.edu/pub/linuxmint/stable/27/linuxmint-27-xfce-64bit.iso'; Hash = 'fe25a1fd43be35ca11634d9c4f351900d5dabc31599d89924eada674b9b8ff25'; SidecarUrl = 'https://mirrors.kernel.org/linuxmint/stable/27/sha256sum.txt'; SidecarName = 'sha256sum-mint-27.txt'; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Live/installer ISO with the Xfce desktop (based on Ubuntu 26.04 LTS, kernel 7.0).'; Released = 'Version 27, December 2026 (sha256sum.txt dated 2026-12-16).'; SizeNote = 'About 3.0 GB.'; Check = 'mirrors.kernel.org/linuxmint stable/27 sha256sum.txt (Princeton mirror is a byte-identical fallback).' },
        [pscustomobject]@{ Name = 'Linux Mint Xfce HWE 6.17'; Category = '03-Installers'; FileName = 'linuxmint-22.3-xfce-64bit-hwe-6.17.iso'; Url = 'https://mirrors.kernel.org/linuxmint/hwe/linuxmint-22.3-xfce-64bit-hwe-6.17.iso'; AlternateUrl = 'https://mirror.math.princeton.edu/pub/linuxmint/hwe/linuxmint-22.3-xfce-64bit-hwe-6.17.iso'; Hash = '8c8eb200642bca2f34b7f22e812e4ac3d97483b06b188355cdff8ff98f03f550'; SidecarUrl = 'https://mirrors.kernel.org/linuxmint/hwe/sha256sum.txt'; SidecarName = 'sha256sum-mint-hwe.txt'; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = '6.17'; About = 'Optional Mint 22.3 Xfce image with HWE kernel 6.17.'; Released = 'Version 22.3 with HWE kernel 6.17 (hwe sha256sum.txt dated 2026-08-08).'; SizeNote = 'Fetch only with -MintHwe 6.17.'; Check = 'mirrors.kernel.org/linuxmint hwe/sha256sum.txt (Princeton mirror is a byte-identical fallback); the shared sidecar moves with the next HWE release.' },
        [pscustomobject]@{ Name = 'Linux Mint Xfce HWE 7.0'; Category = '03-Installers'; FileName = 'linuxmint-22.3-xfce-64bit-hwe-7.0.iso'; Url = 'https://mirrors.kernel.org/linuxmint/hwe/linuxmint-22.3-xfce-64bit-hwe-7.0.iso'; AlternateUrl = 'https://mirror.math.princeton.edu/pub/linuxmint/hwe/linuxmint-22.3-xfce-64bit-hwe-7.0.iso'; Hash = '17475774172776978f24677a847a62d7595c5bee34cb1f96ee3e26eedeca33c8'; SidecarUrl = 'https://mirrors.kernel.org/linuxmint/hwe/sha256sum.txt'; SidecarName = 'sha256sum-mint-hwe.txt'; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = '7.0'; About = 'Optional Mint 22.3 Xfce image with HWE kernel 7.0.'; Released = 'Version 22.3 with HWE kernel 7.0 (hwe sha256sum.txt dated 2026-08-08).'; SizeNote = 'Fetch only with -MintHwe 7.0.'; Check = 'mirrors.kernel.org/linuxmint hwe/sha256sum.txt (Princeton mirror is a byte-identical fallback); the shared sidecar moves with the next HWE release.' },
        [pscustomobject]@{ Name = 'antiX full'; Category = '03-Installers'; FileName = 'antiX-26.1_x64-full.iso'; Url = 'https://sourceforge.net/projects/antix-linux/files/Final/antiX-26.1/antiX-26.1_x64-full.iso/download'; AlternateUrl = ''; Hash = '293381af0b7c48399abe015da8f67d41fd34372b73c4aafcf53747fbaed22371'; SidecarUrl = 'https://sourceforge.net/projects/antix-linux/files/Final/antiX-26.1/antiX-26.1_x64-full.iso.sha256/download'; SidecarName = 'antiX-26.1_x64-full.iso.sha256'; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Debian 13-based, systemd-free live/installer with a desktop; suits modern and older PCs alike.'; Released = 'Version 26.1, September 2026 (SourceForge files dated 2026-09-28).'; SizeNote = 'About 2.5 GB.'; Check = 'SourceForge Final/antiX-26.1 file list plus the .sha256 sidecar.' },
        [pscustomobject]@{ Name = 'Fedora Workstation Live'; Category = '03-Installers'; FileName = 'Fedora-Workstation-Live-45-1.4.x86_64.iso'; Url = 'https://download.fedoraproject.org/pub/fedora/linux/releases/45/Workstation/x86_64/iso/Fedora-Workstation-Live-45-1.4.x86_64.iso'; AlternateUrl = ''; Hash = '68338c6bfe4f0d64151f2e47efe9f44a8855ad05b460e56b844fb3fa2c9a3beb'; SidecarUrl = 'https://download.fedoraproject.org/pub/fedora/linux/releases/45/Workstation/x86_64/iso/Fedora-Workstation-45-1.4-x86_64-CHECKSUM'; SidecarName = 'Fedora-Workstation-45-1.4-x86_64-CHECKSUM'; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Live desktop installer with GNOME.'; Released = 'Version 45-1.4, October 2026.'; SizeNote = 'About 2.72 GB.'; Check = 'Fedora-Workstation-45-1.4-x86_64-CHECKSUM in the same directory.' },
        [pscustomobject]@{ Name = 'Python 3.15 Windows installer'; Category = '04-etc\python'; FileName = $script:FilePythonInstaller; Url = ($script:PyUrlBase + $script:FilePythonInstaller); AlternateUrl = ''; Hash = 'fe13ff24929b14629d05df373260205465162c847e940ecd00afe7a30b182403'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Full offline CPython for Windows 10/11 x64: pip, venv, tkinter, and a normal per-user or all-users install.'; Released = 'Version 3.15.3, December 2026 (last line to ship the traditional Windows installer; 3.16+ use the Python install manager).'; SizeNote = 'About 34 MB.'; Check = 'python.org SPDX sidecar (CPython package SHA-256) matches the pinned hash; Authenticode signer is the Python Software Foundation. Download ' + $script:PyUrlBase + $script:FilePythonInstaller + ' into content\04-etc\python\ by hand; the next run verifies it against the pinned hash and skips it.' },
        [pscustomobject]@{ Name = 'Python 3.15 Windows embeddable'; Category = '04-etc\python'; FileName = $script:FilePythonEmbed; Url = ($script:PyUrlBase + $script:FilePythonEmbed); AlternateUrl = ''; Hash = '7a81e95e5d28752c0a22b3eb6511738ce22749c78d58785bcd41678477b1be50'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Extract-and-run CPython for Windows 10/11 x64: sqlite3 and ssl, no pip/venv/tkinter; runs copyparty-sfx.py without installation.'; Released = 'Version 3.15.3, December 2026.'; SizeNote = 'About 13 MB.'; Check = 'python.org SPDX sidecar (CPython package SHA-256) matches the pinned hash; python.exe inside the zip is signed by the Python Software Foundation. Download ' + $script:PyUrlBase + $script:FilePythonEmbed + ' into content\04-etc\python\ by hand; the next run verifies it against the pinned hash and skips it.' },
        [pscustomobject]@{ Name = 'Go 1.27.5 Windows x64'; Category = '04-etc\golang'; FileName = $script:FileGoWindows; Url = ($script:GoUrlBase + $script:FileGoWindows); AlternateUrl = ''; Hash = $script:GoWindowsSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Portable Go toolchain for Windows 10/11 x64; unzip and add go\bin to PATH, no installer or admin.'; Released = ('Version ' + $script:GoVersion + ', ' + $script:GoReleased + ' (go.dev/dl; 79,174,232 bytes).'); SizeNote = 'About 75 MB.'; Check = ('go.dev/dl SHA-256 for ' + $script:GoVersion + ' matches the pinned hash. Download ' + $script:GoUrlBase + $script:FileGoWindows + ' into content\04-etc\golang\ by hand; the next run verifies it and skips.') }
        [pscustomobject]@{ Name = 'Go 1.27.5 Linux x64'; Category = '04-etc\golang'; FileName = $script:FileGoLinux; Url = ($script:GoUrlBase + $script:FileGoLinux); AlternateUrl = ''; Hash = $script:GoLinuxSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Portable Go toolchain for Linux x64; extract with tar/gzip, no package manager or admin for a user-local tree.'; Released = ('Version ' + $script:GoVersion + ', ' + $script:GoReleased + ' (go.dev/dl; 70,771,336 bytes).'); SizeNote = 'About 67 MB.'; Check = ('go.dev/dl SHA-256 for ' + $script:GoVersion + ' matches the pinned hash. Download ' + $script:GoUrlBase + $script:FileGoLinux + ' into content\04-etc\golang\ by hand; the next run verifies it and skips.') }
        [pscustomobject]@{ Name = 'Node.js LTS 26.15.1 Windows x64'; Category = '04-etc\nodejs'; FileName = $script:FileNodeWindows; Url = ($script:NodeUrlBase + $script:FileNodeWindows); AlternateUrl = ''; Hash = $script:NodeWindowsSha256; SidecarUrl = $script:NodeSumsUrl; SidecarName = $script:FileNodeSums; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Portable Node.js LTS runtime with npm for Windows 10/11 x64; unzip and add the extracted folder to PATH, no installer or admin.'; Released = ('Version ' + $script:NodeVersion + ' (' + $script:NodeLtsName + '), ' + $script:NodeReleased + ' (nodejs.org; 41,382,715 bytes).'); SizeNote = 'About 39 MB.'; Check = ('nodejs.org SHASUMS256.txt matches the pinned hash; the sidecar is kept as ' + $script:FileNodeSums + '. Download ' + $script:NodeUrlBase + $script:FileNodeWindows + ' into content\04-etc\nodejs\ by hand; the next run verifies it and skips.') }
        [pscustomobject]@{ Name = 'Node.js LTS 26.15.1 Linux x64'; Category = '04-etc\nodejs'; FileName = $script:FileNodeLinux; Url = ($script:NodeUrlBase + $script:FileNodeLinux); AlternateUrl = ''; Hash = $script:NodeLinuxSha256; SidecarUrl = $script:NodeSumsUrl; SidecarName = $script:FileNodeSums; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Portable Node.js LTS runtime with npm for Linux x64; tar.gz avoids an xz extractor, and the official build needs glibc 2.28 or newer.'; Released = ('Version ' + $script:NodeVersion + ' (' + $script:NodeLtsName + '), ' + $script:NodeReleased + ' (nodejs.org; 64,168,271 bytes).'); SizeNote = 'About 61 MB.'; Check = ('nodejs.org SHASUMS256.txt matches the pinned hash; the sidecar is kept as ' + $script:FileNodeSums + '. Download ' + $script:NodeUrlBase + $script:FileNodeLinux + ' into content\04-etc\nodejs\ by hand; the next run verifies it and skips.') }
        [pscustomobject]@{ Name = ('pi ' + $script:PiVersion + ' coding agent Windows x64'); Category = ('04-etc\' + $script:DirPi); FileName = $script:FilePiWindows; Url = ($script:PiUrlBase + $script:PiWindowsAsset); AlternateUrl = ''; Hash = $script:PiWindowsSha256; SidecarUrl = $script:PiSumsUrl; SidecarName = $script:FilePiSums; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'pi terminal coding agent for Windows x64: one standalone pi.exe (no Node.js or installer needed) plus docs; pi-local.ps1 in the same folder runs it offline against a llamafile or other OpenAI-compatible server; MIT license.'; Released = ('Version ' + $script:PiVersion + ', ' + $script:PiReleased + ' (GitHub release ' + $script:PiTag + '; 62,104,500 bytes; unsigned).'); SizeNote = 'About 59 MB (62,104,500 bytes).'; Check = ('Release SHA256SUMS sidecar (saved as ' + $script:FilePiSums + ') lists this hash and it matches the GitHub asset digest; the release asset is named ' + $script:PiWindowsAsset + ' and is stored with the version in its name. Download ' + $script:PiUrlBase + $script:PiWindowsAsset + ' as content\04-etc\pi\' + $script:FilePiWindows + ' by hand; the next run verifies it against the pinned hash and skips it.') }
        [pscustomobject]@{ Name = ('pi ' + $script:PiVersion + ' coding agent Linux x64'); Category = ('04-etc\' + $script:DirPi); FileName = $script:FilePiLinux; Url = ($script:PiUrlBase + $script:PiLinuxAsset); AlternateUrl = ''; Hash = $script:PiLinuxSha256; SidecarUrl = $script:PiSumsUrl; SidecarName = $script:FilePiSums; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'pi terminal coding agent for Linux x86-64 (glibc): one standalone pi binary plus docs in a pi/ folder; pi-local.sh in the same folder runs it offline against a llamafile or other OpenAI-compatible server; MIT license.'; Released = ('Version ' + $script:PiVersion + ', ' + $script:PiReleased + ' (GitHub release ' + $script:PiTag + '; 59,087,655 bytes; unsigned).'); SizeNote = 'About 56 MB (59,087,655 bytes).'; Check = ('Release SHA256SUMS sidecar (saved as ' + $script:FilePiSums + ') lists this hash and it matches the GitHub asset digest; the release asset is named ' + $script:PiLinuxAsset + ' and is stored with the version in its name. Download ' + $script:PiUrlBase + $script:PiLinuxAsset + ' as content\04-etc\pi\' + $script:FilePiLinux + ' by hand; the next run verifies it against the pinned hash and skips it.') }
        # static cURL kit: one stunnel/static-curl tag for Windows and Linux.
        # Names share the "static cURL " prefix so the rows sort together.
        # Nothing is extracted on the prep host; see Get-CurlReadmeText.
        [pscustomobject]@{ Name = ('static cURL ' + $script:StaticCurlTag + ' Windows x64'); Category = '04-etc\curl'; FileName = $script:FileCurlWinX64; Url = ($script:StaticCurlUrlBase + $script:FileCurlWinX64); AlternateUrl = ''; Hash = $script:StaticCurlWinX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Static cURL 8.24.0 for Windows x64 (OpenSSL with an embedded CA bundle, scp/sftp, HTTP/2, HTTP/3): a .tar.xz archive holding curl.exe and trurl.exe, opened by tar.exe on Windows 11 22H2 and later, or by 7za.'; Released = ('Version ' + $script:StaticCurlVersion + ', build ' + $script:StaticCurlTag + ', ' + $script:StaticCurlReleased + ' (GitHub release; 3,635,776 bytes; unsigned, NotSigned is expected).'); SizeNote = 'About 3.5 MB (curl.exe is about 8.7 MB).'; Check = ($scCheck + $script:StaticCurlUrlBase + $script:FileCurlWinX64 + $scHand) }
        [pscustomobject]@{ Name = ('static cURL ' + $script:StaticCurlTag + ' Windows ARM64'); Category = '04-etc\curl'; FileName = $script:FileCurlWinArm64; Url = ($script:StaticCurlUrlBase + $script:FileCurlWinArm64); AlternateUrl = ''; Hash = $script:StaticCurlWinArm64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Static cURL 8.24.0 for Windows ARM64, the same build as the x64 archive and native on Windows 11 ARM: a .tar.xz archive holding curl.exe and trurl.exe, opened by tar.exe on Windows 11 22H2 and later, or by 7za.'; Released = ('Version ' + $script:StaticCurlVersion + ', build ' + $script:StaticCurlTag + ', ' + $script:StaticCurlReleased + ' (GitHub release; 3,570,736 bytes; unsigned, NotSigned is expected).'); SizeNote = 'About 3.4 MB (curl.exe is about 7.4 MB).'; Check = ($scCheck + $script:StaticCurlUrlBase + $script:FileCurlWinArm64 + $scHand) }
        [pscustomobject]@{ Name = ('static cURL ' + $script:StaticCurlTag + ' Linux x64 (musl)'); Category = '04-etc\curl'; FileName = $script:FileCurlLinuxX64; Url = ($script:StaticCurlUrlBase + $script:FileCurlLinuxX64); AlternateUrl = ''; Hash = $script:StaticCurlLinuxX64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Static cURL 8.24.0 for Linux x86-64, fully static (musl): a .tar.xz archive holding curl and trurl, opened by tar with xz or by the x86_64 BusyBox in 04-etc\busybox\.'; Released = ('Version ' + $script:StaticCurlVersion + ', build ' + $script:StaticCurlTag + ', ' + $script:StaticCurlReleased + ' (GitHub release; 4,263,948 bytes; unsigned).'); SizeNote = 'About 4.1 MB (curl is about 10.5 MB).'; Check = ($scCheck + $script:StaticCurlUrlBase + $script:FileCurlLinuxX64 + $scHand) }
        [pscustomobject]@{ Name = ('static cURL ' + $script:StaticCurlTag + ' Linux arm64 (musl)'); Category = '04-etc\curl'; FileName = $script:FileCurlLinuxArm64; Url = ($script:StaticCurlUrlBase + $script:FileCurlLinuxArm64); AlternateUrl = ''; Hash = $script:StaticCurlLinuxArm64Sha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Static cURL 8.24.0 for Linux aarch64, fully static (musl): a .tar.xz archive holding curl and trurl, opened by tar with xz or by the aarch64 BusyBox in 04-etc\busybox\.'; Released = ('Version ' + $script:StaticCurlVersion + ', build ' + $script:StaticCurlTag + ', ' + $script:StaticCurlReleased + ' (GitHub release; 4,364,088 bytes; unsigned).'); SizeNote = 'About 4.2 MB (curl is about 9.8 MB).'; Check = ($scCheck + $script:StaticCurlUrlBase + $script:FileCurlLinuxArm64 + $scHand) }
        [pscustomobject]@{ Name = 'MTR 0.97 Linux x64 (musl)'; Category = '04-etc\mtr'; FileName = 'mtr-0.97-x86_64-linux-musl.tar.gz'; Url = 'https://github.com/thejjw/mtr-static/releases/download/v0.97-1/mtr-0.97-x86_64-linux-musl.tar.gz'; AlternateUrl = ''; Hash = '0a593c2a981922664b96fd52952cf33f21262cacec38551e6ef0b3e9f0b3bb5b'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Static Linux x86-64 MTR CLI and packet helper built by thejjw from official MTR source. Extract and invoke run-mtr; the helper requires raw socket privileges.'; Released = 'Version 0.97 (thejjw build v0.97-1).'; SizeNote = '882,844 bytes.'; Check = 'Download the listed release asset into content\04-etc\mtr\ as mtr-0.97-x86_64-linux-musl.tar.gz; compare its SHA-256 with the GitHub release SHA256SUMS and rerun.' }
        [pscustomobject]@{ Name = 'MTR 0.97 Windows x64 CLI'; Category = '04-etc\mtr'; FileName = 'mtr-0.97-windows-x64.zip'; Url = 'https://github.com/thejjw/mtr-static/releases/download/v0.97-1-windows/mtr-0.97-windows-x64.zip'; AlternateUrl = ''; Hash = 'ecfae9e206f7e25fb09ed5643a52363496e0deb5c319b96a13bc579fac3ccca0'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Portable Windows x64 ICMP reporting CLI built by thejjw from official MTR source. Extract the entire ZIP and run run-mtr.cmd --report. Includes the Cygwin runtime and terminal library.'; Released = 'Version 0.97 (thejjw build v0.97-1-windows).'; SizeNote = '1,604,668 bytes.'; Check = 'Download the listed release asset into content\04-etc\mtr\ as mtr-0.97-windows-x64.zip; compare its SHA-256 with the GitHub release SHA256SUMS and rerun.' }
        [pscustomobject]@{ Name = 'testssl.sh 3.2.5 (Linux)'; Category = '04-etc\testssl'; FileName = 'testssl.sh-3.2.5.tar.gz'; Url = 'https://codeload.github.com/testssl/testssl.sh/tar.gz/4f17be931a9d60f3f987975aea8221f1a8eaf7aa'; AlternateUrl = ''; Hash = 'e1daa4b9136825d32e77a70cfc08faf95852a1862732e52b7bc1f6dd6d6f6c30'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Complete upstream Bash TLS diagnostics distribution for Linux. Extract the archive and run bash testssl.sh from the extracted directory. Keep the etc and bin directories with the script.'; Released = 'Version 3.2.5 (upstream release commit).'; SizeNote = '7,023,926 bytes.'; Check = 'First-download SHA-256 pin. Download the commit archive from the listed URL by hand into content\04-etc\testssl\ as testssl.sh-3.2.5.tar.gz; the next run verifies it.' }
        [pscustomobject]@{ Name = 'Nmap 7.993 Linux x64 (musl)'; Category = '04-etc\nmap'; FileName = 'nmap-7.993-x86_64-linux-musl.tar.gz'; Url = 'https://github.com/thejjw/nmap-static/releases/download/v7.993-1/nmap-7.993-x86_64-linux-musl.tar.gz'; AlternateUrl = ''; Hash = '8da0279a1ba071151fe0e65821573a67b6703b1fc9b734cb6886748a3805986f'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Static Linux x86-64 Nmap, Ncat, and Nping built by thejjw from official Nmap source. Includes the matching Nmap data files.'; Released = 'Version 7.993 (thejjw build v7.993-1).'; SizeNote = '17,158,759 bytes.'; Check = 'Download the listed release asset into content\04-etc\nmap\ as nmap-7.993-x86_64-linux-musl.tar.gz; compare its SHA-256 with the GitHub release SHA256SUMS and rerun.' }
        [pscustomobject]@{ Name = 'Nmap 7.993 Windows installer'; Category = '04-etc\nmap'; FileName = 'nmap-7.993-setup.exe'; Url = 'https://nmap.org/dist/nmap-7.993-setup.exe'; AlternateUrl = ''; Hash = '22e5928d1738a1b94ffd3643014f52cb87d467dbec4cff9e5f721fe0b3782f1b'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; Signer = 'CN=Nmap Software LLC'; SignerIssuer = 'CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1'; About = 'Official Windows installer with Npcap and Zenmap. Staged for manual installation. Upstream requires separate permission to redistribute its Windows package containing Npcap.'; Released = 'Version 7.993 (official Nmap release).'; SizeNote = '37,920,816 bytes.'; Check = 'Download https://nmap.org/dist/nmap-7.993-setup.exe by hand into content\04-etc\nmap\ and compare its SHA-256 with https://nmap.org/dist/sigs/nmap-7.993-setup.exe.digest.txt; the next run verifies it.' }
        foreach ($bb in @(
            @{ Arch = 'x86_64'; File = $script:FileBusyboxLinuxX64; Hash = $script:BusyboxLinuxX64Sha256; Size = '972,620 bytes.' }
            @{ Arch = 'aarch64'; File = $script:FileBusyboxLinuxArm64; Hash = $script:BusyboxLinuxArm64Sha256; Size = '997,718 bytes.' }
        )) {
            $bbUrl = $script:BusyboxUrlBase + $bb.File
            [pscustomobject]@{
                Name = "BusyBox $script:BusyboxVersion Linux $($bb.Arch)"
                Category = '04-etc\busybox'; FileName = $bb.File; Url = $bbUrl; AlternateUrl = ''
                Hash = $bb.Hash; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''
                SidecarUrl = $script:BusyboxSumsUrl; SidecarName = $script:FileBusyboxSums
                About = "Static BusyBox for Linux $($bb.Arch) (musl). Unpack with tar and gzip, then use BusyBox tar to open curl .tar.xz archives without system xz."
                Released = "Version $script:BusyboxVersion, $script:BusyboxReleased (thejjw/busybox-static, GitHub release UTC)."
                SizeNote = $bb.Size
                Check = "Compare the shared unsigned $script:BusyboxSumsUrl with the GitHub asset digest. Download $bbUrl into content\04-etc\busybox\ by hand as $($bb.File); the next run verifies the pinned hash."
            }
        }
        [pscustomobject]@{ Name = '7-Zip 26.07 Windows installer'; Category = '04-etc\7zip'; FileName = $script:FileSevenZipInstaller; Url = ($script:SevenZipUrlBase + $script:FileSevenZipInstaller); AlternateUrl = ('https://www.7-zip.org/a/' + $script:FileSevenZipInstaller); Hash = '8e060d5a418d7f546bfe731676c8eccf7955f529f17b15a33bf4059200c37e49'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'x64 Windows installer for the 7z/zip/iso extractor; installs to Program Files and elevates itself.'; Released = 'Version 26.07, December 2026 (1,662,272 bytes; unsigned, NotSigned is expected).'; SizeNote = 'About 1.6 MB.'; Check = 'GitHub asset digest (ip7z/7zip 26.07) equals the winget 7zip.7zip InstallerSha256 and the 7-zip.org copy; unsigned, so NotSigned is expected. Download ' + $script:SevenZipUrlBase + $script:FileSevenZipInstaller + ' into content\04-etc\7zip\ by hand; the next run verifies it against the pinned hash and skips it.' },
        [pscustomobject]@{ Name = '7-Zip 26.07 portable extras'; Category = '04-etc\7zip'; FileName = $script:FileSevenZipExtra; Url = ($script:SevenZipUrlBase + $script:FileSevenZipExtra); AlternateUrl = ''; Hash = '085ccc68e773f0ab98de0cd67460f1cc942c43302182e1c03f2b909de7886f4b'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = ('Portable archive with a standalone 7za.exe (zip/gz/tar/xz/bz2) that needs no admin install; unpack with ' + $script:FileSevenZipBootstrap + '.'); Released = 'Version 26.07, December 2026 (1,762,855 bytes; unsigned, NotSigned is expected).'; SizeNote = 'About 1.7 MB.'; Check = 'GitHub asset digest (ip7z/7zip 26.07); unsigned, so NotSigned is expected; GitHub-only (7-zip.org has no copy). Download ' + $script:SevenZipUrlBase + $script:FileSevenZipExtra + ' into content\04-etc\7zip\ by hand; the next run verifies it against the pinned hash and skips it.' },
        [pscustomobject]@{ Name = '7-Zip 26.07 bootstrap extractor'; Category = '04-etc\7zip'; FileName = $script:FileSevenZipBootstrap; Url = ($script:SevenZipUrlBase + '7zr.exe'); AlternateUrl = ''; Hash = '62eaefc9b69b9e9946438f552ba465521988c10611ed5e703e6bbb15747f2beb'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = '7zr.exe: .7z-only extractor used to unpack the extra package without installing 7-Zip.'; Released = 'Version 26.07, December 2026 (601,600 bytes; unsigned, NotSigned is expected).'; SizeNote = 'About 600 KB.'; Check = 'GitHub asset digest (ip7z/7zip 26.07); unsigned, so NotSigned is expected; GitHub-only (the 7-zip.org 7zr.exe is a different build). Download ' + $script:SevenZipUrlBase + '7zr.exe' + ' into content\04-etc\7zip\ by hand and save it as ' + $script:FileSevenZipBootstrap + '; the next run verifies it against the pinned hash and skips it.' },
        [pscustomobject]@{ Name = 'PuTTY 0.85 portable bundle'; Category = '04-etc\putty'; FileName = $script:FilePuttyZip; Url = ($script:PuttyUrlBase + 'putty.zip'); AlternateUrl = ''; Hash = 'e0b36e5381ecc78dd06a291bab25fb9d95bc991d0d864cf2741a5bde82816668'; SidecarUrl = ('https://the.earth.li/~sgtatham/putty/' + $script:PuttyVersion + '/sha256sums'); SidecarName = $script:FilePuttySums; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Portable SSH/telnet/serial bundle: putty, plink, pscp, psftp, puttygen, pageant.'; Released = 'Version 0.85, August 2026 (4,096,601 bytes; binaries signed by Simon Tatham).'; SizeNote = 'About 3.9 MB.'; Check = 'Official sha256sums (GPG-signed) matches; binaries Authenticode-valid, signer Simon Tatham. Download ' + $script:PuttyUrlBase + 'putty.zip' + ' into content\04-etc\putty\ by hand and save it as ' + $script:FilePuttyZip + '; the next run verifies it against the pinned hash and skips it.' },
        [pscustomobject]@{ Name = 'WinSCP 6.7.2 portable'; Category = '04-etc\winscp'; FileName = $script:FileWinScpPortable; Url = ($script:WinScpUrlBase + $script:FileWinScpPortable + '/download'); AlternateUrl = ''; Hash = '003abeb70e01674b3b817e0df748f5d431950cdc05c69f93908fa6ad5a716fd9'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'GUI SFTP/SCP/FTP/FTPS/WebDAV/S3 client with synchronize, a resumable transfer queue, remote editing, and WinSCP.com scripting.'; Released = 'Version 6.7.2, December 2026 (8,841,218 bytes; WinSCP.exe and WinSCP.com signed by Martin Prikryl).'; SizeNote = 'About 8.4 MB (extracts to about 20 MB).'; Check = 'SHA-256 matches WinSCP-6.7.2-ReadMe.txt (winscp.net); the zip is unsigned, and the executables inside are Authenticode-valid with Martin Prikryl as signer. Download ' + $script:WinScpUrlBase + $script:FileWinScpPortable + '/download' + ' into content\04-etc\winscp\ by hand; the next run verifies it against the pinned hash and skips it.' },
        [pscustomobject]@{ Name = 'Cyberduck 9.7.0 Windows installer'; Category = '04-etc\cyberduck'; FileName = $script:FileCyberduckInstaller; Url = ($script:CyberduckUrlBase + $script:FileCyberduckInstaller); AlternateUrl = ($script:CyberduckGitHubUrlBase + $script:FileCyberduckInstaller); Hash = '0d9dc9e9f45111f616f500d168adda9e1bfffe7db42d1a4b055bfe770acd4781'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'GUI browser for SFTP, FTP/FTPS, WebDAV, S3, Azure, Backblaze B2, Google Drive, Dropbox, OneDrive, and SharePoint; Windows installer, no portable build.'; Released = 'Version 9.7.0 (build 46636), December 2026 (176,979,640 bytes; Authenticode-valid, signed by iterate GmbH).'; SizeNote = 'About 169 MB.'; Check = 'SHA-256 matches the official cyberduck.io download page and the GitHub asset digest; the installer is Authenticode-valid with iterate GmbH as signer. Download ' + $script:CyberduckUrlBase + $script:FileCyberduckInstaller + ' into content\04-etc\cyberduck\ by hand; the next run verifies it against the pinned hash and skips it.' }
        [pscustomobject]@{ Name = 'Cyberduck CLI (duck) 9.7.0 Linux x64'; Category = '04-etc\cyberduck'; FileName = $script:FileCyberduckDuck; Url = ($script:CyberduckGitHubUrlBase + $script:FileCyberduckDuck); AlternateUrl = ''; Hash = 'e1d7e4510bc5329410f1def22f3cdbc99b603b140709ccd2f6f4c4d8401f21a7'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'duck command-line client for the same protocols; Debian/Ubuntu amd64 package that bundles its own Java runtime and declares no dependencies. Extracts and runs without installation.'; Released = 'Version 9.7.0 (build 46636), December 2026 (113,033,628 bytes).'; SizeNote = 'About 108 MB.'; Check = 'SHA-256 matches the GitHub release asset digest. Download ' + $script:CyberduckGitHubUrlBase + $script:FileCyberduckDuck + ' into content\04-etc\cyberduck\ by hand; the next run verifies it against the pinned hash and skips it.' }
        [pscustomobject]@{ Name = 'Cyberduck CLI (duck) 9.7.0 Linux x64 RPM'; Category = '04-etc\cyberduck'; FileName = $script:FileCyberduckDuckRpm; Url = ($script:CyberduckGitHubUrlBase + $script:FileCyberduckDuckRpm); AlternateUrl = ''; Hash = '1e6b8725ce0a009265e161f25f67db872dab5627eafb5dcb2e8b4bd3c71506d5'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'duck command-line client for Fedora/RHEL/Rocky; x86_64 RPM that bundles its own Java runtime and requires glibc and /bin/sh.'; Released = 'Version 9.7.0 (build 46636), December 2026 (113,121,094 bytes).'; SizeNote = 'About 108 MB.'; Check = 'SHA-256 matches the GitHub release asset digest. Download ' + $script:CyberduckGitHubUrlBase + $script:FileCyberduckDuckRpm + ' into content\04-etc\cyberduck\ by hand; the next run verifies it against the pinned hash and skips it.' }
        [pscustomobject]@{ Name = 'Tabby 1.0.238 Windows portable'; Category = '04-etc\tabby'; FileName = $script:FileTabbyZip; Url = ($script:TabbyUrlBase + $script:FileTabbyZip); AlternateUrl = ''; Hash = '56de045fbb5a74d586903367d3f7227276d538281b0068d8132de3318cdd5019'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Electron terminal with built-in SSH, telnet, serial, and local shells, an SSH SFTP panel, and Zmodem transfers; portable-mode zip that keeps configuration and host lists in a data folder beside Tabby.exe.'; Released = 'Version 1.0.238, October 2026 (185,884,613 bytes; Tabby.exe signed by Eugen Pankov Softwareentwicklung).'; SizeNote = 'About 177 MB (extracts to about 481 MB).'; Check = 'SHA-256 matches the GitHub release asset digest; the zip is unsigned, and Tabby.exe inside is Authenticode-valid with Eugen Pankov Softwareentwicklung as signer. Download ' + $script:TabbyUrlBase + $script:FileTabbyZip + ' into content\04-etc\tabby\ by hand; the next run verifies it against the pinned hash and skips it.' }
        [pscustomobject]@{ Name = 'Tabby 1.0.238 Linux x64 deb'; Category = '04-etc\tabby'; FileName = $script:FileTabbyDeb; Url = ($script:TabbyUrlBase + $script:FileTabbyDeb); AlternateUrl = ''; Hash = '5ea2b9aa84f2b5cdcb98cb7e94bd3d92de48c96254a98b52bf2d1f30a52d1d1c'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Debian/Ubuntu x64 package for the same terminal; installs /opt/Tabby and a /usr/bin/tabby wrapper that adds --no-sandbox.'; Released = 'Version 1.0.238, October 2026 (130,349,456 bytes; unsigned; needs gnome-keyring and GUI libraries).'; SizeNote = 'About 124 MB (installs to about 431 MB).'; Check = 'SHA-256 matches the GitHub release asset digest; the package is unsigned. Download ' + $script:TabbyUrlBase + $script:FileTabbyDeb + ' into content\04-etc\tabby\ by hand; the next run verifies it against the pinned hash and skips it.' }
        [pscustomobject]@{ Name = 'Tabby 1.0.238 Linux x64 rpm'; Category = '04-etc\tabby'; FileName = $script:FileTabbyRpm; Url = ($script:TabbyUrlBase + $script:FileTabbyRpm); AlternateUrl = ''; Hash = 'd5027a5f905edf40aaf1fd42ef5015abfaffbd96f5825b3622ef352dfc3136b3'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Fedora/RHEL/Rocky x64 package for the same terminal; requires gnome-keyring and links /usr/bin/tabby to /opt/Tabby/tabby.'; Released = 'Version 1.0.238, October 2026 (113,337,069 bytes; unsigned; requires gnome-keyring).'; SizeNote = 'About 108 MB (installs to about 431 MB).'; Check = 'SHA-256 matches the GitHub release asset digest; the package is unsigned. Download ' + $script:TabbyUrlBase + $script:FileTabbyRpm + ' into content\04-etc\tabby\ by hand; the next run verifies it against the pinned hash and skips it.' }
        [pscustomobject]@{ Name = 'Motty 0.5.21 Windows portable'; Category = '04-etc\motty'; FileName = $script:FileMottyZip; Url = ($script:MottyUrlBase + $script:FileMottyZip); AlternateUrl = ''; Hash = '904e92e7b5599b52b921216acc76aeee7b38269dcc8ae8ed0b5bb3a192ce3b1b'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Native (no Electron or webview) SSH client with an SFTP panel, port forwarding, VNC and RDP; portable zip that keeps hosts, settings, and saved passwords in motty-data beside motty.exe.'; Released = 'Version 0.5.21, December 2026 (32,465,582 bytes; motty.exe Authenticode-valid, GlobalSign-issued certificate).'; SizeNote = 'About 31 MB (extracts to about 83 MB).'; Check = 'SHA-256 matches the GitHub release asset digest and the release SHA256SUMS; the zip is unsigned, and motty.exe inside is Authenticode-valid. Download ' + $script:MottyUrlBase + $script:FileMottyZip + ' into content\04-etc\motty\ by hand; the next run verifies it against the pinned hash and skips it.' }
        [pscustomobject]@{ Name = 'Motty 0.5.21 Linux x64 deb'; Category = '04-etc\motty'; FileName = $script:FileMottyDeb; Url = ($script:MottyUrlBase + $script:FileMottyDeb); AlternateUrl = ''; Hash = '1519c7f0cbc26c05bd7f29618d0dd2230e2b92082196ad715f22d133a894364f'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Debian/Ubuntu x64 package for the same client; installs a single /usr/bin/motty binary.'; Released = 'Version 0.5.21, December 2026 (30,983,736 bytes; unsigned; needs GTK3 and X11 libraries).'; SizeNote = 'About 30 MB (installs to about 80 MB).'; Check = 'SHA-256 matches the GitHub release asset digest and the release SHA256SUMS; the package is unsigned. Download ' + $script:MottyUrlBase + $script:FileMottyDeb + ' into content\04-etc\motty\ by hand; the next run verifies it against the pinned hash and skips it.' }
        [pscustomobject]@{ Name = 'Motty 0.5.21 Linux x64 rpm'; Category = '04-etc\motty'; FileName = $script:FileMottyRpm; Url = ($script:MottyUrlBase + $script:FileMottyRpm); AlternateUrl = ''; Hash = '74f0fad9fbd0510e804687ffe199ca67643eebe32e887e710d3cc8dda0cd03b3'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Fedora/RHEL/Rocky x64 package for the same client; installs a single /usr/bin/motty binary.'; Released = 'Version 0.5.21, December 2026 (30,985,247 bytes; unsigned; needs GTK3 and X11 libraries).'; SizeNote = 'About 30 MB (installs to about 80 MB).'; Check = 'SHA-256 matches the GitHub release asset digest and the release SHA256SUMS; the package is unsigned. Download ' + $script:MottyUrlBase + $script:FileMottyRpm + ' into content\04-etc\motty\ by hand; the next run verifies it against the pinned hash and skips it.' }
        [pscustomobject]@{ Name = 'TigerVNC 1.16.2 Windows viewer'; Category = '04-etc\tigervnc'; FileName = $script:FileTigerVncWindows; Url = ($script:TigerVncUrlBase + $script:FileTigerVncWindows + '/download'); AlternateUrl = ''; Hash = $script:TigerVncViewerSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Standalone TigerVNC viewer for Windows x64; no installer or service, and TLS/VeNCrypt support when the server offers it.'; Released = ('Version ' + $script:TigerVncVersion + ', ' + $script:TigerVncReleased + ' (TigerVNC release page; 24,072,224 bytes; Authenticode-valid, signer Brian Hinz).'); SizeNote = 'About 23 MB.'; Check = ('TigerVNC publishes no checksum for this EXE; the SHA-256 is a first-download pin; the EXE is also Authenticode-valid, signer Brian Hinz. If it still mismatches on later runs with no proxy, captive portal, or SourceForge interstitial page involved, upstream re-uploaded or the file was tampered with; do not use it until the pin is re-checked independently (Authenticode signer, release-page size, or a second source; a second mirror of the same upload is not enough). Download ' + $script:TigerVncUrlBase + $script:FileTigerVncWindows + '/download into content\04-etc\tigervnc\ by hand; the next run verifies it and skips.') }
        [pscustomobject]@{ Name = 'TigerVNC 1.16.2 Linux x64'; Category = '04-etc\tigervnc'; FileName = $script:FileTigerVncLinux; Url = ($script:TigerVncUrlBase + $script:FileTigerVncLinux + '/download'); AlternateUrl = ''; Hash = $script:TigerVncLinuxSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Generic Linux x86_64 TigerVNC archive: vncviewer, Xvnc, x0vncserver, vncpasswd, and the X11 server pieces; no w0vncserver.'; Released = ('Version ' + $script:TigerVncVersion + ', ' + $script:TigerVncReleased + ' (TigerVNC release page; 15,042,988 bytes; no publisher checksum).'); SizeNote = 'About 14 MB.'; Check = ('TigerVNC publishes no checksum for this generic archive, so the first-download SHA-256 is pinned. If it still mismatches on later runs with no proxy, captive portal, or SourceForge interstitial page involved, upstream re-uploaded or the file was tampered with; do not use it until the pin is re-checked independently (release-page size or a second source; a second mirror of the same upload is not enough). Download ' + $script:TigerVncUrlBase + $script:FileTigerVncLinux + '/download into content\04-etc\tigervnc\ by hand; the next run verifies it and skips.') }
        [pscustomobject]@{ Name = 'UltraVNC 1.8.3.4 Windows portable'; Category = '04-etc\ultravnc'; FileName = $script:FileUltraVncZip; Url = ($script:UltraVncUrlBase + $script:FileUltraVncZip); AlternateUrl = ''; Hash = $script:UltraVncZipSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Portable x86/x64 UltraVNC ZIP with server, viewer, SecureVNC DSM plugin, and virtual display driver; the WinPE-friendly path.'; Released = ('Version ' + $script:UltraVncVersion + ', ' + $script:UltraVncReleased + ' (uvnc.eu directory listing; GitHub tag 1.8.3.4, security fixes; 17,295,267 bytes).'); SizeNote = 'About 16 MB.'; Check = ('First-download pin (2026-12-06): uvnc.com publishes no SHA-256 for 1.8.3.4 (its release pages stop at 1.8.3.2), so the hash is of the bytes served by uvnc.eu; the installer and the x86/x64 vncviewer, winvnc, and repeater inside the ZIP are Authenticode-valid, signer Open Source Developer Rudi De Vos (Certum Code Signing 2021 CA); the installer, vncviewer, and winvnc report file version 1.8.3.4 (repeater stays 1.6.0.0). Re-check against an official 1.8.3.4 page when one appears. If it still mismatches on later runs with no proxy, captive portal, or interstitial page involved, upstream re-uploaded or the file was tampered with; do not use it until the pin is re-checked independently (Authenticode signer, file size, or a second source; a second mirror of the same upload is not enough). Download ' + $script:UltraVncUrlBase + $script:FileUltraVncZip + ' into content\04-etc\ultravnc\ by hand; the next run verifies it and skips.') }
        [pscustomobject]@{ Name = 'UltraVNC 1.8.3.4 Windows x64 installer'; Category = '04-etc\ultravnc'; FileName = $script:FileUltraVncInstaller; Url = ($script:UltraVncUrlBase + $script:FileUltraVncInstaller); AlternateUrl = ''; Hash = $script:UltraVncInstallerSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'x64 UltraVNC installer for normal Windows service mode, logon-screen access, and unattended support; includes server and viewer.'; Released = ('Version ' + $script:UltraVncVersion + ', ' + $script:UltraVncReleased + ' (uvnc.eu directory listing; GitHub tag 1.8.3.4, security fixes; 6,263,360 bytes).'); SizeNote = 'About 6 MB.'; Check = ('First-download pin (2026-12-06): uvnc.com publishes no SHA-256 for 1.8.3.4 (its release pages stop at 1.8.3.2), so the hash is of the bytes served by uvnc.eu; the installer and the x86/x64 vncviewer, winvnc, and repeater inside the ZIP are Authenticode-valid, signer Open Source Developer Rudi De Vos (Certum Code Signing 2021 CA); the installer, vncviewer, and winvnc report file version 1.8.3.4 (repeater stays 1.6.0.0). Re-check against an official 1.8.3.4 page when one appears. If it still mismatches on later runs with no proxy, captive portal, or interstitial page involved, upstream re-uploaded or the file was tampered with; do not use it until the pin is re-checked independently (Authenticode signer, file size, or a second source; a second mirror of the same upload is not enough). Download ' + $script:UltraVncUrlBase + $script:FileUltraVncInstaller + ' into content\04-etc\ultravnc\ by hand; the next run verifies it and skips.') }
        [pscustomobject]@{ Name = 'Noto Sans Mono CJK KR'; Category = '04-etc\fonts'; FileName = $script:FileFont; Url = $script:FontRawUrl; AlternateUrl = ''; Hash = $script:FontSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Single Regular-weight OFL font for CJK display on Linux and Windows; covers Han, Kana, Hangul, and Bopomofo with KR-default glyph forms.'; Released = ('Version ' + $script:FontVersion + ', April 2021 (file date ' + $script:FontReleased + ' at commit ' + $script:FontCommit.Substring(0, 7) + '; 16,389,532 bytes).'); SizeNote = 'About 15.6 MB.'; Check = ('Download ' + $script:FontRawUrl + ' into content\04-etc\fonts\ by hand (commit-pinned source; no upstream checksum); the next run verifies SHA-256 and skips it.') }
        [pscustomobject]@{ Name = 'Noto CJK OFL license'; Category = '04-etc\fonts'; FileName = $script:FileFontLicense; Url = $script:FontLicenseUrl; AlternateUrl = ''; Hash = $script:FontLicenseSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'OFL 1.1 text for the bundled Noto CJK font; upstream Sans/LICENSE renamed byte-for-byte.'; Released = ('OFL 1.1 (upstream Sans/LICENSE at noto-cjk commit ' + $script:FontCommit.Substring(0, 7) + ').'); SizeNote = 'About 4 KB.'; Check = ('Download ' + $script:FontLicenseUrl + ' into content\04-etc\fonts\ by hand and save it as ' + $script:FileFontLicense + '; the next run verifies it against the pinned hash and skips it (commit-pinned source; no upstream checksum).') }
        # llamafile kit: stock rows come from the Mozilla repo pinned to
        # LlamaFileRevision; the large Qwen4 bundle and its patched engine
        # come from the jjwsl repo pinned to LlamaFileQwen4Revision. Names
        # share the "llamafile " prefix so the rows sort together and the
        # 6.7 GB and 36.1 GB bundles download after the small parts, smallest
        # first. Re-pin each repo's rows together.
        [pscustomobject]@{ Name = ('llamafile ' + $script:LlamaFileVersion + ' engine (Windows and Linux)'); Category = '04-etc\llamafile'; FileName = $script:FileLlamaFileExe; Url = ($script:LlamaFileUrlBase + $script:FileLlamaFileEngine); AlternateUrl = ''; Hash = 'fc6c53ebb362257d3a87df0c20e424381b16bf0d790e4e25aa64e32adfe3e9a5'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Standalone llamafile runtime for Windows 10+ and Linux x86-64 (AVX): drives any GGUF file or model bundle (a bundle holding several GGUF files is named as bundle@gguf-member), including files over 4 GB that Windows cannot execute directly, and bundles the CUDA and Vulkan backends for both systems (NVIDIA needs only the driver). Stored as llamafile.exe; the upstream name is llamafile-0.10.7. The GitHub release asset digest equals this hash.'; Released = ('Version ' + $script:LlamaFileVersion + ', ' + $script:LlamaFileReleased + ' (GitHub release date).'); SizeNote = 'About 367 MB (367,091,253 bytes).'; Check = ($lfTrust + $lfHand + $script:FileLlamaFileEngine + $lfDir + ' and save it as ' + $script:FileLlamaFileExe + '; the next run verifies it against the pinned hash and skips it.') },
        [pscustomobject]@{ Name = ('llamafile ' + $script:LlamaFileVersion + ' patched engine (Qwen4 large model)'); Category = '04-etc\llamafile'; FileName = $script:FileLlamaFileQwen4Exe; Url = ($script:LlamaFileQwen4UrlBase + $script:FileLlamaFileQwen4Exe); AlternateUrl = ''; Hash = '66fd2fb2b51bf7c2e64686e2a2900395b84ea58b742eed2747bccfc18f5be9ce'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Patched llamafile 0.10.7 runtime for the large Qwen4 model on Windows x86-64 (the Linux x86-64 run is untested): backports Qwen4 support from llama.cpp PR #33626 (thejjw/llamafile fork commit 7261a46) because stock 0.10.7 stops with unknown pre-tokenizer type: qwen4. Carries CUDA (untested) and Vulkan backends for both systems; Windows Vulkan was verified with and without the folder .dll files. Stored as llamafile-qwen4.exe; needed on Windows because the 36.1 GB bundle cannot execute directly.'; Released = ('Qwen4 backport for llamafile ' + $script:LlamaFileVersion + ', ' + $script:LlamaFileQwen4Released + ' (Hugging Face repo commit ' + $script:LlamaFileQwen4Revision.Substring(0, 7) + ').'); SizeNote = 'About 361 MB (360,537,653 bytes).'; Check = ($q4Trust + $q4Hand + $script:FileLlamaFileQwen4Exe + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'llamafile CUDA backend (Linux)'; Category = '04-etc\llamafile'; FileName = 'ggml-cuda.so'; Url = ($script:LlamaFileUrlBase + 'ggml-cuda.so'); AlternateUrl = ''; Hash = '749a4c91c341d2561753ecec4b601d1794e3a779de6128c77efb10327236badb'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Standalone CUDA backend for Linux x86-64: NVIDIA compute capability 7.5 or newer, driver only. The engine bundles the same bytes; this copy serves a model bundle that runs directly, which looks for ggml-cuda.so next to the executable first.'; Released = ('llamafile ' + $script:LlamaFileVersion + ', ' + $script:LlamaFileReleased + '.'); SizeNote = 'About 119 MB (118,741,016 bytes).'; Check = ($lfTrust + $lfHand + 'ggml-cuda.so' + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'llamafile CUDA backend (Windows)'; Category = '04-etc\llamafile'; FileName = 'ggml-cuda.dll'; Url = ($script:LlamaFileUrlBase + 'ggml-cuda.dll'); AlternateUrl = ''; Hash = '63191c3c525ec436b562d01faea4c68c3f69c185bcf786f6eb800e675c1fe45e'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Standalone CUDA backend for Windows x86-64: NVIDIA compute capability 7.5 or newer, driver only. The engine bundles the same bytes; this copy serves a model bundle that runs directly, which looks for ggml-cuda.dll next to the executable first.'; Released = ('llamafile ' + $script:LlamaFileVersion + ', ' + $script:LlamaFileReleased + '.'); SizeNote = 'About 113 MB (112,897,024 bytes).'; Check = ($lfTrust + $lfHand + 'ggml-cuda.dll' + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'llamafile ROCm backend (Linux)'; Category = '04-etc\llamafile'; FileName = 'ggml-rocm.so'; Url = ($script:LlamaFileUrlBase + 'ggml-rocm.so'); AlternateUrl = ''; Hash = 'fd4c1f78c42a14e69172563235115a23a2ffaa09d5ac8a6c423175d1a8c633db'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Standalone AMD HIP backend for Linux x86-64, experimental. Never bundled: copy it next to the executable. It needs the ROCm runtime on the host and a gfx906, gfx942, gfx1030-1032, or gfx1100-1103 GPU; Vulkan is the AMD path that needs only the driver.'; Released = ('llamafile ' + $script:LlamaFileVersion + ', ' + $script:LlamaFileReleased + '.'); SizeNote = 'About 53 MB (52,575,352 bytes).'; Check = ($lfTrust + $lfHand + 'ggml-rocm.so' + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'llamafile ROCm backend (Windows)'; Category = '04-etc\llamafile'; FileName = 'ggml-rocm.dll'; Url = ($script:LlamaFileUrlBase + 'ggml-rocm.dll'); AlternateUrl = ''; Hash = 'e2881ea3275a3e785d2267271224a9db5a2d8eff56ac261bb69334cd46d8064b'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Standalone AMD HIP backend for Windows x86-64, experimental. Never bundled: copy it next to the executable. It needs the ROCm runtime on the host (amdhip64_7.dll and libhipblas.dll from the AMD HIP SDK) and a gfx906, gfx942, gfx1030-1032, or gfx1100-1103 GPU; Vulkan is the AMD path that needs only the driver.'; Released = ('llamafile ' + $script:LlamaFileVersion + ', ' + $script:LlamaFileReleased + '.'); SizeNote = 'About 48 MB (48,236,544 bytes).'; Check = ($lfTrust + $lfHand + 'ggml-rocm.dll' + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'llamafile Vulkan backend (Linux)'; Category = '04-etc\llamafile'; FileName = 'ggml-vulkan.so'; Url = ($script:LlamaFileUrlBase + 'ggml-vulkan.so'); AlternateUrl = ''; Hash = '851b7c2910ec58231c8c3948c51e27514e7a4d897e15b84c8a6a5030b3d63cad'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Standalone Vulkan backend for Linux x86-64: any Vulkan-capable GPU from NVIDIA, AMD, or Intel, driver only. The engine bundles the same bytes; this copy serves a model bundle that runs directly, which looks for ggml-vulkan.so next to the executable first.'; Released = ('llamafile ' + $script:LlamaFileVersion + ', ' + $script:LlamaFileReleased + '.'); SizeNote = 'About 46 MB (45,572,688 bytes).'; Check = ($lfTrust + $lfHand + 'ggml-vulkan.so' + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'llamafile Vulkan backend (Windows)'; Category = '04-etc\llamafile'; FileName = 'ggml-vulkan.dll'; Url = ($script:LlamaFileUrlBase + 'ggml-vulkan.dll'); AlternateUrl = ''; Hash = '47630e1a6b204d5efa6f4691c084984aa725e28cce1d2ffa430161548fcc28b7'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Standalone Vulkan backend for Windows x86-64: any Vulkan-capable GPU from NVIDIA, AMD, or Intel, driver only. The engine bundles the same bytes; this copy serves a model bundle that runs directly, which looks for ggml-vulkan.dll next to the executable first.'; Released = ('llamafile ' + $script:LlamaFileVersion + ', ' + $script:LlamaFileReleased + '.'); SizeNote = 'About 43 MB (42,599,424 bytes).'; Check = ($lfTrust + $lfHand + 'ggml-vulkan.dll' + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'llamafile weights: Bonsai-8B (default model)'; Category = '04-etc\llamafile'; FileName = $script:FileLlamaFileBonsai; Url = ($script:LlamaFileUrlBase + $script:FileLlamaFileBonsai); AlternateUrl = ''; Hash = 'ac45f5c1aa6fb87af6214cd9a900e98e06dd6c1d96182730b80a50217c3723ab'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Default model: Prism ML Bonsai-8B, trained end-to-end at 1 bit (8.19B parameters, GGUF Q1_0, about 1.125 bits per weight), bundled with the thin llamafile engine. About 1.2 GB of weights, so it fits almost any AVX x86-64 PC with 4 GB of RAM; Prism ML reports a 70.5 average across six benchmarks. The bundle carries no GPU backend: run it directly for CPU, copy ggml-cuda or ggml-vulkan next to it for GPU, or drive it with llamafile.exe.'; Released = ('Bonsai-8B whitepaper March 2026 (Prism ML); bundled with llamafile ' + $script:LlamaFileVersion + ' (released ' + $script:LlamaFileReleased + ').'); SizeNote = 'About 1.2 GB (1,205,885,372 bytes).'; Check = ($lfTrust + $lfHand + $script:FileLlamaFileBonsai + $lfDir + $lfKeep) },
        [pscustomobject]@{
            Name = 'llamafile weights: LFM3-VL-2B (small vision model)'; Category = '04-etc\llamafile'
            FileName = $script:FileLlamaFileLfm; Url = ($script:LlamaFileLfmUrlBase + $script:FileLlamaFileLfm); AlternateUrl = ''
            Hash = 'b300e51a41c4efd3f67a4d8a8839a63fc9a456b5886eaf6e920167589dc71135'; HashKind = 'Pinned'
            SidecarUrl = ($script:LlamaFileLfmUrlBase + 'SHA256SUMS'); SidecarName = $script:FileLlamaFileLfmSums
            ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''
            About = 'Small vision model for screenshots and OCR. Liquid AI Q8_0 model and projector with stock llamafile 0.10.7 and embedded GPU backends. On Windows append .exe to a copy. LFM Open License v1.0 restricts commercial use.'
            Released = 'LFM3-VL-2B packaged 2026-12-22 by jjwsl (unofficial).'; SizeNote = 'About 2.42 GB (2,416,794,966 bytes).'
            Check = ('Match the unsigned SHA256SUMS to Hugging Face lfs.oid at ' + $script:LlamaFileLfmTreeUrl + ' (not a publisher-signed checksum); never point a row at main. Download ' + $script:LlamaFileLfmUrlBase + $script:FileLlamaFileLfm + $lfDir + $lfKeep)
        },
        [pscustomobject]@{ Name = 'llamafile weights: Gemma 4 E4B (mid-size model)'; Category = '04-etc\llamafile'; FileName = $script:FileLlamaFileGemma; Url = ($script:LlamaFileUrlBase + $script:FileLlamaFileGemma); AlternateUrl = ''; Hash = 'c787a03dbe52d81fd2bc31005d6aa878819cf77fbf8d1ece03d1f07f3f9beeda'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Mid-size model: Gemma 4 E4B-it (text and image input) as a Q5_K_M quant with a projector for its image and audio encoders, bundled with the thin engine plus the Linux CUDA and Vulkan backends. The GGUF names Unsloth as its quantizer, but the embedded file (5,481,791,872 bytes) is not the file of that name in unsloth/gemma-4-E4B-it-GGUF (5,481,798,784 bytes), so the producer of the quant is unconfirmed. Needs about 8 GB of RAM or VRAM: the engine memory-maps the weights, and about 4 GB were in use at -c 16384 with llamafile 0.10.6 on the test PC (4.7 GB with an image). Over 4 GB, so Windows cannot execute it directly: run it through llamafile.exe -m with the bundle member named as bundle@gguf-member (the topic README has the command); Linux can run it directly.'; Released = ('Gemma 4 E4B-it on Hugging Face since March 2026 (Google); bundled with llamafile ' + $script:LlamaFileVersion + ' (released ' + $script:LlamaFileReleased + ').'); SizeNote = 'About 6.7 GB (6,684,957,558 bytes).'; Check = ($lfTrust + $lfHand + $script:FileLlamaFileGemma + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'llamafile weights: Mid-large Ternary Bonsai 2.5 27B (Q2_0)'; Category = '04-etc\llamafile'; FileName = $script:FileLlamaFileBonsai25; Url = ($script:LlamaFileBonsai25UrlBase + $script:FileLlamaFileBonsai25); AlternateUrl = ''; Hash = 'ce1624173b06d08275d46339bdbb980d17488ce1558d6cd7d4edf6daf6026d51'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = '27B ternary reasoning/vision model: Prism ML Ternary Bonsai 2.5 27B (built from Qwen3.8-27B) as a Q2_0 quant, bundled with a stock llamafile 0.10.7 engine, model GGUF, and Q8_0 image projector. Needs about 10 GB of RAM or RAM + VRAM and an AVX x86-64 CPU. Supports up to 262144 tokens of context (bundle default 32768); thinking defaults to xhigh. Stock llamafile 0.10.7 runs it unmodified; only Q2_0 works, PTQ1_0 and PQ2_0 need Prism ML''s fork and the MTP draft head is unsupported. Over 4 GB, so Windows cannot execute it directly: run it through llamafile.exe -m with the model and projector named as bundle@gguf-member (the topic README has the command); Linux runs it directly. The bundle is an unofficial jjwsl build, not made or endorsed by Prism ML, Qwen, or Mozilla.'; Released = ('Ternary Bonsai 2.5 27B packaged ' + $script:LlamaFileBonsai25Released + ' by jjwsl (unofficial); weights from Prism ML via Qwen3.8-27B; pinned at commit ' + $script:LlamaFileBonsai25Revision.Substring(0, 7) + '.'); SizeNote = 'About 8.1 GB (8,669,847,805 bytes).'; Check = ($b25Trust + $b25Hand + $script:FileLlamaFileBonsai25 + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'llamafile weights: Qwen4-35B-A3B (large model)'; Category = '04-etc\llamafile'; FileName = $script:FileLlamaFileQwen4; Url = ($script:LlamaFileQwen4UrlBase + $script:FileLlamaFileQwen4); AlternateUrl = ''; Hash = '8b7175bb135942641c1f18aa472a9c54bfd119a3998164ca6c28db118504519b'; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Large model: Qwen4-35B-A3B (text and image input) as a UD-Q4_K_M quant, bundled with a patched llamafile engine, two GGUF files (model and n-gram table), and the F16 image projector. Qwen4-35B-A3B is a mixture-of-experts model with about 3B active parameters; needs about 40 GB of RAM or RAM + VRAM. The bundle is an unofficial jjwsl build, not made or endorsed by Qwen or Mozilla. Over 4 GB, so Windows cannot execute it directly: run it through llamafile-qwen4.exe -m with the bundle member named as bundle@gguf-member (the topic README has the command); Linux should run it directly (untested).'; Released = ('Qwen4-35B-A3B packaged ' + $script:LlamaFileQwen4Released + ' by jjwsl (unofficial); weights from Qwen (Alibaba) via Unsloth; pinned at commit ' + $script:LlamaFileQwen4Revision.Substring(0, 7) + '.'); SizeNote = 'About 36.1 GB (36,124,646,159 bytes).'; Check = ($q4Trust + $q4Hand + $script:FileLlamaFileQwen4 + $lfDir + $lfKeep) },
        [pscustomobject]@{ Name = 'Microsoft Sysinternals Suite'; Category = '04-etc\sysinternals'; FileName = $script:FileSysinternals; Url = ('https://download.sysinternals.com/files/' + $script:FileSysinternals); AlternateUrl = ''; Hash = $script:FileSysinternalsSha256; SidecarUrl = ''; SidecarName = ''; HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'Windows diagnostics including Process Explorer, Autoruns and Process Monitor. See the adjacent README.txt for offline troubleshooting steps.'; Released = '2026-12-15 (Last-Modified).'; SizeNote = 'About 378 MB (377,893,883 bytes).'; Check = 'First-download SHA-256 pin; no publisher checksum on https://learn.microsoft.com/sysinternals/downloads/sysinternals-suite. The URL moves: verify the Microsoft signatures of extracted tools before re-pinning the ZIP.' },
        [pscustomobject]@{ Name = 'VC++ Redistributable x64 (latest v14)'; Category = '04-etc\vcredist'; FileName = $script:FileVcRedistX64; Url = ($script:VcRedistUrlBase + $script:FileVcRedistX64); AlternateUrl = ''; Hash = ''; SidecarUrl = ''; SidecarName = ''; HashKind = 'Redirect'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; Signer = 'CN=Microsoft Corporation'; SignerIssuer = 'CN=Microsoft Code Signing PCA'; About = 'Microsoft Visual C++ v14 Redistributable for x64: the C and C++ runtime (vcruntime140.dll, msvcp140.dll, and friends) that tools built with MSVC need, 04-etc\libarchive\ included. One install covers everything built with Visual Studio 2017, 2019, 2022, and 2026; on an ARM64 device it also installs the ARM64 runtime.'; Released = 'Rolling permalink: the latest v14 build, re-resolved every run.'; SizeNote = 'About 19 MB.'; Check = 'Microsoft publishes the SHA-256 in the permalink redirect: curl.exe -sIL https://aka.ms/vc14/vc_redist.x64.exe, read the 64-hex segment before the file name in the final Location, and compare with Get-FileHash. The file must also carry a valid Microsoft Corporation signature.' },
        [pscustomobject]@{ Name = 'VC++ Redistributable x86 (latest v14)'; Category = '04-etc\vcredist'; FileName = $script:FileVcRedistX86; Url = ($script:VcRedistUrlBase + $script:FileVcRedistX86); AlternateUrl = ''; Hash = ''; SidecarUrl = ''; SidecarName = ''; HashKind = 'Redirect'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; Signer = 'CN=Microsoft Corporation'; SignerIssuer = 'CN=Microsoft Code Signing PCA'; About = 'Microsoft Visual C++ v14 Redistributable for x86: the same runtime for 32-bit programs, which need the x86 DLLs even on 64-bit Windows. Install it beside the x64 package.'; Released = 'Rolling permalink: the latest v14 build, re-resolved every run.'; SizeNote = 'About 7 MB.'; Check = 'Microsoft publishes the SHA-256 in the permalink redirect: curl.exe -sIL https://aka.ms/vc14/vc_redist.x86.exe, read the 64-hex segment before the file name in the final Location, and compare with Get-FileHash. The file must also carry a valid Microsoft Corporation signature.' }
    )
}

# Verified hashes recorded during this run, keyed by full path. Pinned rows
# are verified by the download engine; Rolling and Redirect rows resolve
# live. The readme reuses these instead of re-hashing gigabytes on every run.
$script:VerifiedHashes = @{}
# Sidecars fetched this run, keyed by ISO path. Listed in the readme so the
# reader knows the publisher's own checksum file sits next to the ISO.
$script:Sidecars = @{}
# Signature records of this run for rows that name a signer (keyed by path):
# Authenticode status, signer subject, and file version, for the sheets.
$script:SignedFiles = @{}

# Builds one readme block for a catalog row. Uses the hash verified during
# this run when available; otherwise falls back to the catalog hash for
# Pinned rows. Never throws.
function Format-IsoReadmeEntry($Row, [string]$Root) {
    $lines = @()
    $lines += "== $($Row.Name) ($($Row.Category)\$($Row.FileName)) =="
    $lines += $Row.About
    $lines += "Release: $($Row.Released)  Size: $($Row.SizeNote)"
    $path = Join-Path (Join-Path (Join-Path $Root $script:DirContent) $Row.Category) $Row.FileName
    if ($script:VerifiedHashes.ContainsKey($path)) {
        $lines += "SHA-256 (verified this run): $($script:VerifiedHashes[$path])"
    } elseif ($Row.Hash) {
        $lines += "SHA-256 (catalog, $($Row.HashKind)): $($Row.Hash.ToLowerInvariant())"
    }
    if (Test-Path -LiteralPath $path) {
        $lines += "Bytes on disk: $((Get-Item -LiteralPath $path).Length)"
    } else {
        $lines += 'Not present in this tree (download did not complete or was not selected).'
    }
    if ($script:Sidecars.ContainsKey($path)) {
        $lines += "Checksum file (shipped alongside): $($script:Sidecars[$path])"
    }
    $lines += "Re-verify: $($Row.Check)"
    return ($lines -join "`r`n")
}
# Returns the SHA-256 plus size of a large non-catalog file, reusing a
# small sidecar (tools\filefacts.json) when size and timestamp are unchanged
# so re-runs cost seconds instead of re-hashing gigabytes. Never throws.
function Get-ManualIsoFact([string]$Path, [string]$Root) {
    $item = Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue
    if (-not $item) { return $null }
    $factsPath = Join-Path (Join-Path $Root $script:DirTools) $script:FileFacts
    $facts = @{}
    if (Test-Path -LiteralPath $factsPath) {
        try {
            $raw = [IO.File]::ReadAllText($factsPath, [Text.Encoding]::UTF8)
            foreach ($entry in ((ConvertFrom-Json -InputObject $raw).PSObject.Properties)) {
                $facts[$entry.Name] = $entry.Value
            }
        } catch { $facts = @{} }
    }
    $known = $facts[$Path]
    if ($known -and $known.Bytes -eq $item.Length -and $known.LastWriteUtc -eq $item.LastWriteTimeUtc.Ticks) {
        return [pscustomobject]@{ Hash = [string]$known.Hash; Bytes = [long]$known.Bytes }
    }
    try {
        $hash = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    } catch {
        return $null
    }
    $facts[$Path] = [pscustomobject]@{ Hash = $hash; Bytes = $item.Length; LastWriteUtc = $item.LastWriteTimeUtc.Ticks }
    try {
        $dir = Split-Path -Parent $factsPath
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        [IO.File]::WriteAllText($factsPath, (ConvertTo-Json -InputObject $facts -Depth 4), [Text.UTF8Encoding]::new($false))
    } catch { }
    return [pscustomobject]@{ Hash = $hash; Bytes = $item.Length }
}

# Builds one readme block for a hand-placed or locally built ISO: records the
# actual file hash (via the sidecar cache) so the reader gets a cheap
# integrity check even though no catalog hash exists. Never throws.
function Format-ManualIsoReadmeEntry([string]$Title, [string]$Path, [string]$Folder, [string]$Note, [string]$Root) {
    $lines = @()
    $leaf = Split-Path -Leaf $Path
    $lines += "== $Title ($Folder\$leaf) =="
    $lines += $Note
    $fact = Get-ManualIsoFact -Path $Path -Root $Root
    if ($fact) {
        $lines += "SHA-256 (on disk at write time): $($fact.Hash)"
        $lines += "Bytes on disk: $($fact.Bytes)"
    } else {
        $lines += 'On-disk hash unavailable; file may have moved since the write.'
    }
    return ($lines -join "`r`n")
}

# Returns true when a publisher checksum sidecar contains the expected hash.
# The check is format-agnostic: GNU, BSD, Fedora/Rocky, and PuTTY sidecars all
# carry the SHA-256 as text. Missing or unreadable files return false.
function Test-SidecarListsHash([string]$Path, [string]$Hash) {
    if (-not $Hash) { return $false }
    try { $text = [IO.File]::ReadAllText($Path) } catch { return $false }
    return ($text.IndexOf($Hash, [StringComparison]::OrdinalIgnoreCase) -ge 0)
}

# Returns true when a sidecar download is an HTML/XML page instead of a
# checksum file (SourceForge interstitials, captive portals, bot checks).
# Any file whose first non-blank character is "<" is treated as markup.
# Never throws.
function Test-SidecarLooksLikeHtml([string]$Path) {
    try { $text = [IO.File]::ReadAllText($Path).TrimStart() } catch { return $false }
    return ($text.Length -gt 0 -and $text[0] -eq '<')
}

# Resolves the SHA-256 a permalink publishes: the final URL of the redirect
# chain carries it as the last path segment but one. Only Microsoft's Visual
# Studio download host is accepted, and only a URL that ends in the row's own
# file name: the hash is only as trustworthy as the chain that publishes it,
# the signature check needs Microsoft's bytes, and every redistributable is
# signed by Microsoft. HEAD only, so nothing is downloaded here. Returns Hash
# and the final Url (the download uses that exact URL, so a build that rolls
# between the two requests cannot split hash and file). Records a failure and
# returns $null when the chain does not end in such a URL.
function Get-RedirectExpectedHash([string]$Name, [string]$Url, [string]$FileName, [string[]]$Manual) {
    $result = Invoke-Cli -Command $script:CurlExe -Arguments @('-s', '-I', '-L', '--fail', '--max-redirs', '5', '--connect-timeout', '30', '-o', 'NUL', '-w', '%{url_effective}', $Url)
    $finalUrl = ([string]$result.StdOut).Trim()
    if ($result.ExitCode -ne 0 -or $finalUrl -notmatch '^https://download\.visualstudio\.microsoft\.com/.+/([0-9A-Fa-f]{64})/([^/]+)$') {
        $detail = if ($result.ExitCode -ne 0) { "curl exit $($result.ExitCode)" } else { "the final URL is not a Microsoft download URL carrying a SHA-256 ($finalUrl)" }
        Write-Failure -Name $Name -Detail "Permalink resolution failed: $detail" -Manual $Manual
        return $null
    }
    $hash = $Matches[1].ToLowerInvariant()
    $servedName = $Matches[2]
    if ($servedName -ine $FileName) {
        Write-Failure -Name $Name -Detail "Permalink resolution failed: the final URL names $servedName, not $FileName ($finalUrl)" -Manual $Manual
        return $null
    }
    Write-Detail "Redirect hash for ${Name}: $hash"
    return [pscustomobject]@{ Hash = $hash; Url = $finalUrl }
}

# Describes a file's Authenticode signature: Status, Subject and Issuer (the
# signer certificate's, '' when unsigned), FileVersion, and SignedBy. The
# hash for a Redirect row comes from the same chain that serves the file, so
# the signature is the independent anchor: SignedBy requires a valid chain
# (Status Valid), a subject starting with $Signer, and, when $Issuer is
# given, an issuer starting with it. Never throws.
function Get-FileSignature([string]$Path, [string]$Signer, [string]$Issuer = '') {
    $status = 'UnknownError'
    # Checked is $false only when Get-AuthenticodeSignature itself failed: UnknownError is
    # also its real verdict for a file WinVerifyTrust does not recognise (junk under an .exe name).
    $checked = $false
    $checkError = ''
    $subject = ''
    $certIssuer = ''
    $fileVersion = ''
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if ($null -ne $sig) {
            $status = [string]$sig.Status
            $checked = $true
            if ($sig.SignerCertificate) {
                $subject = [string]$sig.SignerCertificate.Subject
                $certIssuer = [string]$sig.SignerCertificate.Issuer
            }
        } else { $checkError = 'Get-AuthenticodeSignature returned no result' }
    } catch { $checkError = if ($_.Exception) { $_.Exception.Message } else { "$_" } }
    try { $fileVersion = [string](Get-Item -LiteralPath $Path).VersionInfo.FileVersion } catch { }
    [pscustomobject]@{
        Name = (Split-Path -Leaf $Path)
        Status = $status
        Subject = $subject
        Issuer = $certIssuer
        FileVersion = $fileVersion
        SignedBy = [bool]($status -eq 'Valid' -and $subject -and $subject.StartsWith($Signer, [StringComparison]::OrdinalIgnoreCase) -and (-not $Issuer -or $certIssuer.StartsWith($Issuer, [StringComparison]::OrdinalIgnoreCase)))
        Checked = $checked
        Error = $checkError
    }
}

# Returns the SHA-256 of a file, or '' when it cannot be read. Never throws.
function Get-LocalSha256([string]$Path) {
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() } catch { return '' }
}

# Records the hash of the verified build in place (<file>.resolved); computes
# it from the file when $Hash is not given. Returns $true when the record was
# written. The marker is bookkeeping: when it cannot be written the file is
# still the verified build and the next run verifies it again. Never throws.
function Set-ResolvedMarker([string]$OutFile, [string]$Hash = '') {
    try {
        if (-not $Hash) { $Hash = Get-LocalSha256 -Path $OutFile }
        if ($Hash) {
            [IO.File]::WriteAllText("$OutFile.resolved", $Hash, [Text.UTF8Encoding]::new($false))
            return $true
        }
        Remove-Item -LiteralPath "$OutFile.resolved" -Force -ErrorAction SilentlyContinue
        Write-Detail "Could not hash $(Split-Path -Leaf $OutFile), so its build was not recorded; the next run verifies the file again."
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Detail "Could not record the verified build for $(Split-Path -Leaf $OutFile) ($detail); the next run verifies the file again."
    }
    return $false
}

# Downloads one catalog row into its category folder. Selects Rolling hashes
# live; Redirect rows read the hash from the permalink's final URL; Pinned
# rows verify against the catalog hash. Never throws.
function Save-CatalogRow {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($Row, [string]$Root)
    $dir = Join-Path (Join-Path $Root $script:DirContent) $Row.Category
    Initialize-Directory -Path $dir
    $outFile = Join-Path $dir $Row.FileName
    $expected = $Row.Hash
    if ($Row.HashKind -eq 'Rolling') {
        $expected = Get-RollingExpectedHash -Name $Row.Name -ChecksumUrl $Row.ChecksumUrl -FileName $Row.FileName -Manual @($Row.Check)
        if (-not $expected) { return $false }
    }
    $downloadUrl = $Row.Url
    $previousFile = "$outFile.prev"
    $markerPath = "$outFile.resolved"
    if ($Row.HashKind -eq 'Redirect') {
        # A versionless file that rolls: the previous build is kept as .prev
        # until the new one verifies, and an interrupted update is repaired
        # here, before any network call. The .resolved marker holds the hash
        # of the build in place and is written only after that build verified.
        if (Test-Path -LiteralPath $previousFile) {
            # $null marks a marker that exists but could not be read: unknown, not absent.
            $recorded = ''
            if (Test-Path -LiteralPath $markerPath) { try { $recorded = ([IO.File]::ReadAllText($markerPath)).Trim() } catch { $recorded = $null } }
            $matchesMarker = $false
            $unknownState = ($null -eq $recorded)
            if (Test-Path -LiteralPath $outFile) { try { $matchesMarker = [bool]($recorded -and (Test-LocalFileHash -Path $outFile -ExpectedHash $recorded)) } catch { $unknownState = $true } }
            if ($unknownState) {
                # Nothing vouches for or against the file in place: leave it, .prev and the records for a run that can read them.
                Write-Failure -Name $Row.Name -Detail "Could not read the record or the file in place next to .prev ($($Row.FileName)); both were left as is." -Manual @("Close programs that lock files in $(Split-Path -Parent $outFile), then re-run.")
                return $false
            }
            $recoveryProblem = ''
            $leftoverProblem = ''
            if ($PSCmdlet.ShouldProcess($outFile, 'Recover the previous build from .prev')) {
                if ($matchesMarker) {
                    # Interrupted between recording the new build and the cleanup: the build in place is good.
                    try {
                        Remove-Item -LiteralPath $previousFile -Force -ErrorAction Stop
                    } catch {
                        $leftoverProblem = $_.Exception.Message
                    }
                    Remove-Item -LiteralPath "$markerPath.prev" -Force -ErrorAction SilentlyContinue
                } else {
                    # Interrupted after the move-aside, or with an unverified download in place.
                    try {
                        if (Test-Path -LiteralPath $outFile) { Remove-Item -LiteralPath $outFile -Force -ErrorAction Stop }
                    } catch {
                        $recoveryProblem = "the unverified file in place could not be removed ($($_.Exception.Message))"
                    }
                    if (-not $recoveryProblem) {
                        try {
                            Move-Item -LiteralPath $previousFile -Destination $outFile -Force -ErrorAction Stop
                        } catch {
                            $recoveryProblem = "$previousFile could not be moved back ($($_.Exception.Message))"
                        }
                    }
                    if ($recoveryProblem) {
                        # Nothing may vouch for a file that is still unverified.
                        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                    } else {
                        Remove-Item -LiteralPath "$outFile.partial" -Force -ErrorAction SilentlyContinue
                        $saved = ''
                        if (Test-Path -LiteralPath "$markerPath.prev") { try { $saved = ([IO.File]::ReadAllText("$markerPath.prev")).Trim() } catch { $saved = $null } }
                        $localHash = Get-LocalSha256 -Path $outFile
                        $savedMatches = [bool]($saved -and $localHash -and ($localHash -eq $saved))
                        # A saved record is dropped only when the file was read and differs from it.
                        $savedDiffers = [bool]($saved -and $localHash -and ($localHash -ne $saved))
                        $recorded = $false
                        if ($savedMatches) { $recorded = Set-ResolvedMarker -OutFile $outFile -Hash $saved }
                        if ($recorded) {
                            # Byte-identical to the build recorded before the update started.
                            Remove-Item -LiteralPath "$markerPath.prev" -Force -ErrorAction SilentlyContinue
                            Write-Detail "Put the previous build back from .prev: $($Row.FileName)"
                        } elseif ($savedMatches) {
                            Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                            # The saved record matches but could not be written: it stays for a later step or run.
                            Write-Detail "Put the previous build back from .prev; its saved record (.resolved.prev) is kept and restored when it can be written: $($Row.FileName)"
                        } elseif ($null -eq $saved) {
                            Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                            # Unreadable is not absent: the saved record stays for a run that can read it.
                            Write-Detail "Put the previous build back from .prev; its saved record (.resolved.prev) could not be read this run and is kept: $($Row.FileName)"
                        } elseif (-not $saved) {
                            Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                            Write-Detail "Put the previous build back from .prev; no record of it survived, so it is not kept as the previous build if a newer one is published: $($Row.FileName)"
                        } elseif (-not $savedDiffers) {
                            # Unreadable is not a mismatch: the saved record stays for a run that can check it.
                            Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                            Write-Detail "Put the previous build back from .prev; its saved record (.resolved.prev) could not be checked this run and is kept: $($Row.FileName)"
                        } else {
                            # A saved record that describes another file vouches for nothing: it goes.
                            Remove-Item -LiteralPath $markerPath, "$markerPath.prev" -Force -ErrorAction SilentlyContinue
                            Write-Detail "Put the previous build back from .prev; no record of it survived, so it is not kept as the previous build if a newer one is published: $($Row.FileName)"
                        }
                    }
                }
            }
            if (-not $WhatIfPreference -and $recoveryProblem) {
                Write-Failure -Name $Row.Name -Detail "Could not recover the previous build: $recoveryProblem; $previousFile was kept." -Manual @("Close programs that lock files in $(Split-Path -Parent $outFile), then re-run.")
                return $false
            }
            if (-not $WhatIfPreference -and $leftoverProblem) {
                Write-Failure -Name $Row.Name -Detail "The verified build is in place, but the leftover $previousFile could not be removed ($leftoverProblem); delete it by hand." -Manual @("Delete $previousFile by hand, then re-run.")
                return $false
            }
        }
        # A record set aside for an update whose file never moved, or left by a
        # restore interrupted before its record was written back, goes back to
        # the file it describes while that file is the one in place.
        if (-not (Test-Path -LiteralPath $markerPath) -and -not (Test-Path -LiteralPath $previousFile) -and (Test-Path -LiteralPath "$markerPath.prev") -and (Test-Path -LiteralPath $outFile)) {
            $savedRecord = ''
            try { $savedRecord = ([IO.File]::ReadAllText("$markerPath.prev")).Trim() } catch { $savedRecord = '' }
            if ($savedRecord -and ((Get-LocalSha256 -Path $outFile) -eq $savedRecord) -and $PSCmdlet.ShouldProcess($markerPath, 'Restore the record of the build in place')) {
                try { Move-Item -LiteralPath "$markerPath.prev" -Destination $markerPath -Force -ErrorAction Stop } catch {
                    $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
                    Write-Detail "Could not restore the saved record of the build in place for $($Row.FileName) ($detail); it stays as .resolved.prev for a later step or run."
                }
            }
        }
        $resolved = Get-RedirectExpectedHash -Name $Row.Name -Url $Row.Url -FileName $Row.FileName -Manual @($Row.Check)
        if (-not $resolved) { return $false }
        $expected = $resolved.Hash
        # The exact URL the hash came from, not the permalink again.
        $downloadUrl = $resolved.Url
        $stale = $false
        if (Test-Path -LiteralPath $outFile) {
            try { $stale = -not (Test-LocalFileHash -Path $outFile -ExpectedHash $expected) } catch {
                # Unreadable is not stale: the file and its records stay for a run that can read them.
                Write-Failure -Name $Row.Name -Detail "The file in place ($($Row.FileName)) could not be read; it was left as is." -Manual @("Close programs that lock files in $(Split-Path -Parent $outFile), then re-run.")
                return $false
            }
        }
        if ($stale) {
            if ($PSCmdlet.ShouldProcess($outFile, 'Replace the file in place')) {
                # Only a recorded Microsoft build is kept as the previous build
                # until the new one verifies: its hash must equal the .resolved
                # marker written when it was verified. Anything else goes, as before.
                $existing = Get-FileSignature -Path $outFile -Signer $Row.Signer -Issuer $Row.SignerIssuer
                # $null marks a record that exists but could not be read: unknown, not absent.
                $recorded = ''
                if (Test-Path -LiteralPath $markerPath) { try { $recorded = ([IO.File]::ReadAllText($markerPath)).Trim() } catch { $recorded = $null } }
                $savedRecord = ''
                if (Test-Path -LiteralPath "$markerPath.prev") { try { $savedRecord = ([IO.File]::ReadAllText("$markerPath.prev")).Trim() } catch { $savedRecord = $null } }
                $keepIt = $false
                $matchedRecord = ''
                $unknown = ($null -eq $recorded) -or ($null -eq $savedRecord) -or (-not $existing.Checked)
                if ($existing.SignedBy -and -not $unknown) {
                    if ($recorded) { try { if (Test-LocalFileHash -Path $outFile -ExpectedHash $recorded) { $keepIt = $true; $matchedRecord = 'marker' } } catch { $unknown = $true } }
                    if (-not $keepIt -and -not $unknown -and $savedRecord) { try { if (Test-LocalFileHash -Path $outFile -ExpectedHash $savedRecord) { $keepIt = $true; $matchedRecord = 'saved' } } catch { $unknown = $true } }
                }
                if ($unknown) {
                    # Nothing vouches for or against the file in place: leave it and its records for a run that can read them.
                    Write-Failure -Name $Row.Name -Detail "Could not read the signature or record of the file in place ($($Row.FileName)); it was left as is." -Manual @("Close programs that lock files in $(Split-Path -Parent $outFile), then re-run.")
                    return $false
                }
                try {
                    Remove-Item -LiteralPath "$outFile.partial" -Force -ErrorAction SilentlyContinue
                    if ($keepIt) {
                        if ($matchedRecord -eq 'marker') {
                            Move-Item -LiteralPath $markerPath -Destination "$markerPath.prev" -Force -ErrorAction Stop
                        } elseif (Test-Path -LiteralPath $markerPath) {
                            # A stale marker beside the matching saved record: the saved record is the truth and stays.
                            Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                        }
                        Move-Item -LiteralPath $outFile -Destination $previousFile -ErrorAction Stop
                        Write-Detail "A new build is published; the previous build stays as .prev until the new one verifies: $($Row.FileName)"
                    } else {
                        Remove-Item -LiteralPath $outFile -Force -ErrorAction Stop
                        Remove-Item -LiteralPath $markerPath, "$markerPath.prev" -Force -ErrorAction SilentlyContinue
                        Write-Detail "The file in place is not a recorded Microsoft build; it was removed: $($Row.FileName)"
                    }
                } catch {
                    # The record moved first; put it back when the file never did.
                    if ((Test-Path -LiteralPath $outFile) -and (Test-Path -LiteralPath "$markerPath.prev") -and -not (Test-Path -LiteralPath $markerPath)) {
                        Move-Item -LiteralPath "$markerPath.prev" -Destination $markerPath -Force -ErrorAction SilentlyContinue
                    }
                    $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
                    Write-Failure -Name $Row.Name -Detail "Could not prepare the update of $($Row.FileName): $detail; the file in place was left as is." -Manual @("Close programs that lock $outFile, then re-run.")
                    return $false
                }
            }
        }
    }
    if ($Row.Category -eq ('04-etc\' + $script:DirLlamaFile) -and -not $WhatIfPreference) {
        $ok = Save-LlamafileAsset -Url $downloadUrl -OutFile $outFile -ExpectedHash $expected -Name $Row.Name
    } else {
        $ok = (Save-VerifiedFile -Url $downloadUrl -OutFile $outFile -ExpectedHash $expected -AlternateUrl $Row.AlternateUrl -Name $Row.Name)
    }
    # Record the hash this file verified against so the readme reuses it
    # instead of re-hashing gigabytes. Skipped-verified files carry the
    # same expected hash, so presence implies a match.
    if ($ok -and $expected -and (Test-Path -LiteralPath $outFile)) {
        $script:VerifiedHashes[$outFile] = $expected.ToLowerInvariant()
    }
    # A row that names a signer must carry that signature: the bytes already
    # match the published hash, this records who signed and rejects another.
    if ($ok -and $Row.Signer -and -not $WhatIfPreference -and (Test-Path -LiteralPath $outFile)) {
        $signature = Get-FileSignature -Path $outFile -Signer $Row.Signer -Issuer $Row.SignerIssuer
        $skippedInPlace = ($script:Results.Count -gt 0 -and $script:Results[-1].Name -eq $Row.Name -and $script:Results[-1].Status -eq 'Skipped')
        if (-not $signature.Checked) {
            $ok = $false
            $script:VerifiedHashes.Remove($outFile)
            # The download already counted the file; an unchecked file is a failure only.
            if ($script:Results.Count -gt 0 -and $script:Results[-1].Name -eq $Row.Name) { $script:Results = @($script:Results | Select-Object -SkipLast 1) }
            if ($skippedInPlace) {
                # A check that could not run is no verdict: the verified build and its record stay.
                Write-Failure -Name $Row.Name -Detail "The signature of the file in place ($($Row.FileName)) could not be checked this run; it was left as is." -Manual @("Close programs that lock files in $(Split-Path -Parent $outFile), then re-run.")
            } else {
                # A fresh download nobody vouched for goes, like any rejected one.
                Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
                $fate = if (Test-Path -LiteralPath $outFile) { 'it could not be removed because a program locks it, so delete it by hand' } else { 'it was removed' }
                Write-Failure -Name $Row.Name -Detail "The signature of the downloaded file could not be checked ($($signature.Error)); $fate." -Manual @("Close programs that lock files in $(Split-Path -Parent $outFile), then re-run.")
            }
        } elseif (-not $signature.SignedBy) {
            $ok = $false
            Remove-Item -LiteralPath $outFile -Force -ErrorAction SilentlyContinue
            $fate = if (Test-Path -LiteralPath $outFile) { 'it could not be removed because a program locks it, so delete it by hand' } else { 'it was removed' }
            $script:VerifiedHashes.Remove($outFile)
            # The download already counted the file; a rejected file is a failure only.
            if ($script:Results.Count -gt 0 -and $script:Results[-1].Name -eq $Row.Name) { $script:Results = @($script:Results | Select-Object -SkipLast 1) }
            Write-Failure -Name $Row.Name -Detail "The file does not carry a valid $($Row.Signer) signature issued by $($Row.SignerIssuer) (Authenticode $($signature.Status): $($signature.Subject), issued by $($signature.Issuer)); $fate." -Manual @($Row.Check)
        } else {
            $script:SignedFiles[$outFile] = $signature
        }
    }
    if ($Row.HashKind -eq 'Redirect') {
        if ($ok -and (Test-Path -LiteralPath $outFile)) {
            # Only now is the new build the one in place.
            if ($PSCmdlet.ShouldProcess($markerPath, 'Record the verified build')) {
                # The record first, then the cleanup: a kill in between leaves a
                # recorded new build with a leftover .prev, which recovery drops.
                $null = Set-ResolvedMarker -OutFile $outFile -Hash $expected
                Remove-Item -LiteralPath $previousFile, "$markerPath.prev" -Force -ErrorAction SilentlyContinue
            }
        } elseif (-not (Test-Path -LiteralPath $outFile) -and (Test-Path -LiteralPath $previousFile)) {
            if ($PSCmdlet.ShouldProcess($outFile, 'Put the previous build back')) {
                try {
                    Move-Item -LiteralPath $previousFile -Destination $outFile -Force -ErrorAction Stop
                    $saved = ''
                    if (Test-Path -LiteralPath "$markerPath.prev") { try { $saved = ([IO.File]::ReadAllText("$markerPath.prev")).Trim() } catch { $saved = $null } }
                    $localHash = Get-LocalSha256 -Path $outFile
                    $savedMatches = [bool]($saved -and $localHash -and ($localHash -eq $saved))
                    # A saved record is dropped only when the file was read and differs from it.
                    $savedDiffers = [bool]($saved -and $localHash -and ($localHash -ne $saved))
                    $recorded = $false
                    if ($savedMatches) { $recorded = Set-ResolvedMarker -OutFile $outFile -Hash $saved }
                    if ($recorded) {
                        # Byte-identical to the build recorded before the update started.
                        Remove-Item -LiteralPath "$markerPath.prev" -Force -ErrorAction SilentlyContinue
                        Write-Detail "The previous build was put back: $($Row.FileName)"
                    } elseif ($savedMatches) {
                        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                        # The saved record matches but could not be written: it stays for a later step or run.
                        Write-Detail "The previous build was put back; its saved record (.resolved.prev) is kept and restored when it can be written: $($Row.FileName)"
                    } elseif ($null -eq $saved) {
                        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                        # Unreadable is not absent: the saved record stays for a run that can read it.
                        Write-Detail "The previous build was put back; its saved record (.resolved.prev) could not be read this run and is kept: $($Row.FileName)"
                    } elseif (-not $saved) {
                        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                        Write-Detail "The previous build was put back; no record of it survived, so it is not kept as the previous build if a newer one is published: $($Row.FileName)"
                    } elseif (-not $savedDiffers) {
                        # Unreadable is not a mismatch: the saved record stays for a run that can check it.
                        Remove-Item -LiteralPath $markerPath -Force -ErrorAction SilentlyContinue
                        Write-Detail "The previous build was put back; its saved record (.resolved.prev) could not be checked this run and is kept: $($Row.FileName)"
                    } else {
                        # A saved record that describes another file vouches for nothing: it goes.
                        Remove-Item -LiteralPath $markerPath, "$markerPath.prev" -Force -ErrorAction SilentlyContinue
                        Write-Detail "The previous build was put back; no record of it survived, so it is not kept as the previous build if a newer one is published: $($Row.FileName)"
                    }
                } catch {
                    $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
                    Write-Failure -Name $Row.Name -Detail "The previous build could not be put back ($detail); $previousFile was kept." -Manual @("Close programs that lock files in $(Split-Path -Parent $outFile), then re-run.")
                    $ok = $false
                }
            }
        }
    }
    # Fetch the publisher's checksum sidecar next to the ISO when the row
    # names one (a few KB against gigabytes). Best effort: a missing sidecar
    # never fails the row, it just is not listed in the readme.
    if ($ok -and $Row.SidecarUrl -and $Row.SidecarName) {
        $sidecarPath = Join-Path $dir $Row.SidecarName
        if ((Test-Path -LiteralPath $sidecarPath) -and $expected -and
            -not (Test-SidecarListsHash -Path $sidecarPath -Hash $expected)) {
            Write-Detail "Stale sidecar, re-downloading: $($Row.SidecarName)"
            Remove-Item -LiteralPath $sidecarPath -Force -ErrorAction SilentlyContinue
        }
        $downloadedSidecar = $false
        if (-not (Test-Path -LiteralPath $sidecarPath)) {
            $downloadedSidecar = Invoke-FileDownload -Url $Row.SidecarUrl -OutFile $sidecarPath
            if (!$downloadedSidecar) {
                Write-Detail "Sidecar unavailable, skipping: $($Row.SidecarName)"
            }
        }
        if (Test-Path -LiteralPath $sidecarPath) {
            if ($expected -and -not (Test-SidecarListsHash -Path $sidecarPath -Hash $expected)) {
                $isHtml = Test-SidecarLooksLikeHtml -Path $sidecarPath
                Remove-Item -LiteralPath $sidecarPath -Force -ErrorAction SilentlyContinue
                if ($isHtml) {
                    Write-Warning "Sidecar $($Row.SidecarName) is an HTML page, not a checksum file; retry later."
                } elseif ($Row.HashKind -eq 'Pinned') {
                    Write-Warning "Sidecar $($Row.SidecarName) does not list the pinned SHA-256. Re-run once; if it repeats, check the Re-verify line for this entry in content\README.txt and compare this row's Hash and SidecarUrl in Get-RecoveryCatalog (Prepare-PcRecovery.ps1) with that source (only a moving sidecar URL can mean upstream moved past this pin)."
                } else {
                    Write-Warning "Sidecar $($Row.SidecarName) does not list the resolved checksum; re-run later."
                }
            } else {
                $script:Sidecars[$outFile] = $Row.SidecarName
                if ($downloadedSidecar) {
                    $script:VerifiedHashes[$sidecarPath] = Get-LocalSha256 $sidecarPath
                }
            }
        }
    }
    return $ok
}

# Downloads every selected catalog row, netboot first so network rescue is
# usable even when a later multi-GB file fails. Never throws.
function Save-CatalogContent {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Root, [string]$NetbootArch = 'x64', [string]$MintHwe = 'None')
    $order = @{ '01-Network' = 0; '02-Rescue' = 1; '03-Installers' = 2; '04-etc' = 3 }
    $rows = Get-RecoveryCatalog | Where-Object {
        (($_.NetbootVariant -eq '') -or ($_.NetbootVariant -eq $NetbootArch)) -and
        (($_.MintHwe -eq '') -or ($_.MintHwe -eq $MintHwe))
    } | Sort-Object { $order[($_.Category -split '\\')[0]] }, Name
    foreach ($row in $rows) {
        $entry = $row
        Invoke-SafeStep -Name $entry.Name -Manual @($entry.Check) -Body {
            Save-CatalogRow -Row $entry -Root $Root | Out-Null
        }
    }
}

# -----------------------------------------------------------------------------
# Tool flows: Ventoy, Rufus portable + Fido.
# -----------------------------------------------------------------------------

# Downloads the latest Ventoy Windows zip (verified against sha256.txt) and
# extracts it into ventoy\. Invoke-SafeStep reports extraction and IO errors.
function Install-Ventoy {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Root, [switch]$CleanDownloads)
    $ventoyDir = Join-Path $Root $script:DirVentoy
    Initialize-Directory -Path $ventoyDir
    $ventoyManual = @(
        'Download the Windows zip by hand from ' + $script:VentoyReleasesUrl + ',',
        "verify it against sha256.txt, and extract it into $ventoyDir."
    )
    $release = Get-GitHubLatestAsset -Repo 'ventoy/Ventoy' -AssetPattern '^ventoy-.*-windows\.zip$' -HashAssetName 'sha256.txt'
    if (-not $release) { return $false }
    if (-not $release.HashUrl) {
        Write-Failure -Name 'Ventoy' -Detail 'Release has no sha256.txt asset.' -Manual $ventoyManual
        return $false
    }
    try {
        $hashText = Invoke-WebText -Uri $release.HashUrl
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name 'Ventoy' -Detail "sha256.txt download failed: $detail" -Manual $ventoyManual
        return $false
    }
    $expected = Find-HashInChecksumText -Text "$hashText" -FileName $release.Name
    if (-not $expected) {
        Write-Failure -Name 'Ventoy' -Detail "No checksum entry for $($release.Name)." -Manual $ventoyManual
        return $false
    }
    Write-Detail "Ventoy hash for $($release.Name): $expected"
    $exe = Join-Path $ventoyDir $script:FileVentoyExe
    $zipPath = Join-Path $ventoyDir $release.Name
    $marker = Join-Path $ventoyDir '.release'
    # A new ZIP can coexist with the previous executable after an interrupted update.
    $installed = if (Test-Path -LiteralPath $marker -PathType Leaf) { [IO.File]::ReadAllText($marker).Trim() }
    $hasZip = Test-Path -LiteralPath $zipPath -PathType Leaf
    if ($installed -match "^${expected}:([0-9a-f]{64})$" -and (Test-Path -LiteralPath $exe -PathType Leaf) -and
        (Test-LocalFileHash -Path $exe -ExpectedHash $Matches[1]) -and
        (($CleanDownloads -and -not $hasZip) -or ($hasZip -and (Test-LocalFileHash -Path $zipPath -ExpectedHash $expected)))) {
        if ($CleanDownloads -and $hasZip -and $PSCmdlet.ShouldProcess($zipPath, 'Remove Ventoy zip')) {
            Remove-Item -LiteralPath $zipPath -Force
        }
        # Record the installed release even when -CleanDownloads removes its ZIP.
        $script:VerifiedHashes[$zipPath] = $expected
        Write-Ok 'Skipped (verified): Ventoy2Disk.exe'
        $script:Results += [pscustomobject]@{ Name = 'Ventoy'; Status = 'Skipped'; Detail = 'installed release and executable match' }
        return $true
    }
    if (-not (Save-VerifiedFile -Url $release.ZipUrl -OutFile $zipPath -ExpectedHash $expected -Name 'Ventoy')) { return $false }
    if (-not $PSCmdlet.ShouldProcess($ventoyDir, "Extract $($release.Name)")) { return $false }
    try {
        # The zip ships one top-level wrapper folder holding Ventoy2Disk.exe.
        # Expand into a temp dir, move the wrapper's children up, drop empties.
        # Directory moves merge when the target exists (Move-Item refuses).
        $stageDir = Join-Path $ventoyDir '_stage'
        if (Test-Path -LiteralPath $stageDir) { Remove-Item -LiteralPath $stageDir -Recurse -Force }
        try {
            Expand-Archive -LiteralPath $zipPath -DestinationPath $stageDir -Force
            $wrapper = @(Get-ChildItem -LiteralPath $stageDir -Directory) | Select-Object -First 1
            $inner = if ($wrapper -and (Test-Path -LiteralPath (Join-Path $wrapper.FullName $script:FileVentoyExe))) { $wrapper.FullName } else { $stageDir }
            $stagedExe = Join-Path $inner $script:FileVentoyExe
            if (-not (Test-Path -LiteralPath $stagedExe -PathType Leaf)) {
                Write-Failure -Name 'Ventoy' -Detail 'Ventoy2Disk.exe missing from archive.' -Manual $ventoyManual
                return $false
            }
            $exeHash = (Get-FileHash -LiteralPath $stagedExe -Algorithm SHA256).Hash
            if (Test-Path -LiteralPath $marker) { Remove-Item -LiteralPath $marker -Force }
            Get-ChildItem -LiteralPath $inner -Force | ForEach-Object {
                $target = Join-Path $ventoyDir $_.Name
                if (($_.PSIsContainer) -and (Test-Path -LiteralPath $target)) {
                    @(Get-ChildItem -LiteralPath $_.FullName -Recurse -Force) | ForEach-Object {
                        $suffix = $_.FullName.Substring($inner.Length).TrimStart('\', '/')
                        $dest = Join-Path $ventoyDir $suffix
                        if ($_.PSIsContainer) {
                            if (-not (Test-Path -LiteralPath $dest)) { New-Item -ItemType Directory -Path $dest -Force | Out-Null }
                        } else {
                            Move-Item -LiteralPath $_.FullName -Destination $dest -Force
                        }
                    }
                    Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
                } else {
                    Move-Item -LiteralPath $_.FullName -Destination $target -Force
                }
            }
        } finally {
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
        }
        [IO.File]::WriteAllText($marker, "${expected}:$exeHash")
        $script:VerifiedHashes[$zipPath] = $expected
        if ($CleanDownloads -and $PSCmdlet.ShouldProcess($zipPath, 'Remove Ventoy zip')) {
            Remove-Item -LiteralPath $zipPath -Force
        }
    } catch {
        Write-Failure -Name 'Ventoy' -Detail $_.Exception.Message -Manual $ventoyManual
        return $false
    }
    return $true
}

# Downloads the latest Rufus portable exe (no published hash; only a failed
# download records a failure) plus Fido.ps1 into tools\. Never throws.
function Save-RufusTools {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Root)
    $toolsDir = Join-Path $Root 'tools'
    Initialize-Directory -Path $toolsDir
    $ok = $true
    $release = Get-GitHubLatestAsset -Repo 'pbatard/rufus' -AssetPattern '^rufus-.*p\.exe$'
    if (-not $release) {
        $ok = $false
    } else {
        Write-Warning 'Rufus publishes no hash; the exe is kept as downloaded.'
        if (-not (Save-VerifiedFile -Url $release.ZipUrl -OutFile (Join-Path $toolsDir $release.Name) -Name 'Rufus portable')) { $ok = $false }
    }
    $fidoPath = Join-Path $toolsDir $script:FileFido
    if (Test-Path -LiteralPath $fidoPath) {
        Write-Ok 'Skipped (present): Fido.ps1'
        $script:Results += [pscustomobject]@{ Name = $script:FileFido; Status = 'Skipped'; Detail = 'present, no hash to check' }
    } else {
        if ($PSCmdlet.ShouldProcess($fidoPath, "Download $($script:FidoUrl)")) {
            if (Invoke-FileDownload -Url $script:FidoUrl -OutFile $fidoPath) {
                Write-Ok 'Downloaded: Fido.ps1'
                $script:Results += [pscustomobject]@{ Name = $script:FileFido; Status = 'Downloaded'; Detail = 'unverified upstream script' }
            } else {
                Write-Failure -Name $script:FileFido -Detail "Download failed: $($script:FidoUrl)" -Manual @(
                    "Save $($script:FidoUrl) into $fidoPath by hand."
                )
                $ok = $false
            }
        }
    }
    return $ok
}

# Restores a copyparty build moved aside by an interrupted or failed update.
# Returns $true when the move happened; names the .prev path on failure.
function Restore-PreviousCopyparty([string]$PrevFile, [string]$Target) {
    try {
        Move-Item -LiteralPath $PrevFile -Destination $Target -Force -ErrorAction Stop
        return $true
    } catch {
        Write-Detail "Could not restore $(Split-Path -Leaf $Target); the previous build is at $PrevFile."
        return $false
    }
}

# Downloads the copyparty sfx and Windows exe from ONE GitHub release into
# content\04-etc\copyparty, verified against GitHub's per-asset sha256 digest.
# Records the resolved rows for the content readme. Never throws.
function Save-CopypartyTools {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Root)
    $script:CopypartyRows = @()
    $dir = Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCopyparty
    Initialize-Directory -Path $dir
    # An interrupted update can leave only <name>.prev. Put it back before the
    # release lookup so a failing API never leaves no runnable file.
    if ($PSCmdlet.ShouldProcess($dir, 'Restore an interrupted update')) {
        foreach ($orphanName in @($script:FileCopypartySfx, $script:FileCopypartyExe)) {
            $orphanTarget = Join-Path $dir $orphanName
            $orphanPrev = "$orphanTarget.prev"
            if ((Test-Path -LiteralPath $orphanPrev) -and -not (Test-Path -LiteralPath $orphanTarget)) {
                Restore-PreviousCopyparty -PrevFile $orphanPrev -Target $orphanTarget | Out-Null
            }
        }
    }
    $manual = @(
        "Open $($script:CopypartyReleasesUrl) and download $($script:FileCopypartySfx) and $($script:FileCopypartyExe) into $dir."
    )
    try {
        $release = Invoke-GitHubApiJson -Uri $script:CopypartyApiUrl
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        $lookupManual = @('GitHub API may be rate-limited (403: 60 anonymous requests per hour per IP). Re-run later, or set a token first: $env:GH_TOKEN = gh auth token') + $manual
        Write-Failure -Name 'copyparty release lookup' -Detail $detail -Manual $lookupManual
        return $false
    }
    $tag = [string]$release.tag_name
    $publishedAt = Format-ReleaseDate $release.published_at
    if (-not $tag) {
        Write-Failure -Name 'copyparty release lookup' -Detail 'Release has no tag name.' -Manual $manual
        return $false
    }
    # A .partial from another release cannot be resumed against this one.
    # Clear it when the tag changes and remember the tag for the next run.
    if ($PSCmdlet.ShouldProcess($dir, "Record release $tag")) {
        $markerPath = Join-Path $dir $script:FileCopypartyTag
        try {
            $oldTag = ''
            if (Test-Path -LiteralPath $markerPath) {
                $oldTag = ([IO.File]::ReadAllText($markerPath)).Trim()
            }
            if ($oldTag -ne $tag) {
                Get-ChildItem -LiteralPath $dir -Filter '*.partial' -File -ErrorAction SilentlyContinue | ForEach-Object {
                    Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                }
            }
            [IO.File]::WriteAllText($markerPath, $tag, [Text.UTF8Encoding]::new($false))
        } catch {
            $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
            Write-Failure -Name 'copyparty release marker' -Detail "Could not record ${tag}: $detail" -Manual @(
                "Check write access to $dir, then re-run."
            )
        }
    }
    $ok = $true
    foreach ($name in @($script:FileCopypartySfx, $script:FileCopypartyExe)) {
        $asset = @($release.assets | Where-Object { $_.name -eq $name }) | Select-Object -First 1
        if (-not $asset) {
            Write-Failure -Name $name -Detail "No $name asset in ${tag}." -Manual $manual
            $ok = $false
            continue
        }
        if ("$($asset.digest)" -notmatch '^sha256:([0-9a-fA-F]{64})$') {
            Write-Failure -Name $name -Detail "No usable sha256 digest on the $tag asset." -Manual @(
                "Download $($asset.browser_download_url) by hand into $dir."
            )
            $ok = $false
            continue
        }
        $hash = $Matches[1].ToLowerInvariant()
        $outFile = Join-Path $dir $name
        $exists = Test-Path -LiteralPath $outFile
        $isStale = $false
        if ($exists) {
            try {
                $isStale = -not (Test-LocalFileHash -Path $outFile -ExpectedHash $hash)
            } catch {
                $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
                Write-Failure -Name $name -Detail "Could not hash the existing ${name}: $detail" -Manual @(
                    "Close anything using $outFile, then re-run."
                )
                $ok = $false
                continue
            }
        }
        # Save-VerifiedFile deletes a stale versionless file before downloading.
        # Keep it as .prev so a failed update cannot destroy the only working
        # copy, and restore it when the download fails.
        $prevFile = "$outFile.prev"
        $backedUp = $false
        if ($PSCmdlet.ShouldProcess($outFile, 'Back up the existing file')) {
            if ($exists -and $isStale) {
                try {
                    Move-Item -LiteralPath $outFile -Destination $prevFile -Force -ErrorAction Stop
                    $backedUp = $true
                } catch {
                    Write-Failure -Name $name -Detail "Could not move the old $name aside." -Manual @(
                        "Close anything using $outFile, then re-run."
                    )
                    $ok = $false
                    continue
                }
            } elseif (Test-Path -LiteralPath $prevFile) {
                if (Test-Path -LiteralPath $outFile) {
                    Remove-Item -LiteralPath $prevFile -Force -ErrorAction SilentlyContinue
                } else {
                    $backedUp = $true
                }
            }
        } elseif ($exists -and $isStale) {
            # A declined backup must not let Save-VerifiedFile delete the only
            # working copy before the download starts.
            Write-Detail "Kept the existing $name; backup declined, so the update is skipped."
            $ok = $false
            continue
        }
        $saved = $false
        $resultsBefore = $script:Results.Count
        try {
            $saved = Save-VerifiedFile -Url $asset.browser_download_url -OutFile $outFile -ExpectedHash $hash -Name $name
        } catch {
            $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
            Write-Failure -Name $name -Detail "Download failed: $detail" -Manual @(
                "Download $($asset.browser_download_url) by hand into $dir."
            )
            if ($backedUp) {
                Restore-PreviousCopyparty -PrevFile $prevFile -Target $outFile | Out-Null
            }
            $ok = $false
            continue
        }
        if (-not $saved) {
            if ($backedUp) {
                if (Restore-PreviousCopyparty -PrevFile $prevFile -Target $outFile) {
                    Write-Detail "Download failed; restored the previous $name."
                }
            }
            $ok = $false
            continue
        }
        # A confirmed No can make Save-VerifiedFile return true without a file;
        # document only bytes that are on disk and match the digest.
        $verified = $false
        try {
            $verified = (Test-Path -LiteralPath $outFile) -and (Test-LocalFileHash -Path $outFile -ExpectedHash $hash)
        } catch {
            $verified = $false
        }
        if (-not $verified) {
            if ($backedUp) {
                if (Restore-PreviousCopyparty -PrevFile $prevFile -Target $outFile) {
                    Write-Detail "Downloaded file failed verification; restored the previous $name."
                }
            }
            if ($script:Results.Count -gt $resultsBefore) {
                Write-Failure -Name $name -Detail 'File failed verification after download.' -Manual @(
                    "Download $($asset.browser_download_url) by hand into $dir."
                )
            } else {
                Write-Detail "No verified file was produced for $name."
            }
            $ok = $false
            continue
        }
        if ($backedUp) { Remove-Item -LiteralPath $prevFile -Force -ErrorAction SilentlyContinue }
        # The row drives the content readme, so it must describe only a file that
        # verified this run; a restored old build gets the fallback entry.
        if (-not $WhatIfPreference) {
            $script:VerifiedHashes[$outFile] = $hash
            $title = if ($name -eq $script:FileCopypartySfx) { 'copyparty sfx (Linux/macOS)' } else { 'copyparty exe (Windows)' }
            $about = if ($name -eq $script:FileCopypartySfx) { 'Portable file server for Linux/macOS live sessions; runs with python3.' } else { 'Portable file server for Windows 8+ x64; no Python needed.' }
            $sizeMb = [math]::Round($asset.size / 1MB, 1).ToString([Globalization.CultureInfo]::InvariantCulture)
            $script:CopypartyRows += [pscustomobject]@{
                Name = $title
                Category = (Join-Path '04-etc' $script:DirCopyparty)
                FileName = $name
                Url = $asset.browser_download_url
                Hash = $hash
                HashKind = 'GitHub digest'
                Released = "$tag (GitHub asset digest, sha256)"
                Tag = $tag
                PublishedAt = $publishedAt
                SizeNote = "About $sizeMb MB."
                About = $about
                Check = "GitHub API releases/tags/$tag digest field, or the release page."
            }
        }
    }
    return $ok
}

# Returns true when every allowlisted payload file exists under bin\ and
# matches its pinned SHA-256. Never throws.
function Test-ImgBurnPayload([string]$BinDir, [System.Collections.IDictionary]$Payload) {
    foreach ($name in $Payload.Keys) {
        $path = Join-Path $BinDir $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $false }
        try {
            if (-not (Test-LocalFileHash -Path $path -ExpectedHash ([string]$Payload[$name]))) { return $false }
        } catch {
            return $false
        }
    }
    return $true
}

# Locates a 7z.exe that can unpack the ImgBurn NSIS installer: first the
# private copy bootstrapped from the pinned 7-Zip installer under
# tools\imgburn\7z, then a host installation. Returns '' when none is usable.
function Find-SevenZipExe {
    [CmdletBinding()]
    param([string]$Root)
    $bootstrapDir = Join-Path (Join-Path (Join-Path $Root $script:DirTools) 'imgburn') '7z'
    $bootExe = Join-Path $bootstrapDir '7z.exe'
    if (Test-Path -LiteralPath $bootExe -PathType Leaf) { return $bootExe }
    $zipDir = Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirSevenZip
    $zipr = Join-Path $zipDir $script:FileSevenZipBootstrap
    $zipInstaller = Join-Path $zipDir $script:FileSevenZipInstaller
    if ((Test-Path -LiteralPath $zipr -PathType Leaf) -and (Test-Path -LiteralPath $zipInstaller -PathType Leaf)) {
        Initialize-Directory -Path $bootstrapDir
        $result = Invoke-Cli -Command $zipr -Arguments @('x', $zipInstaller, '7z.exe', '7z.dll', "-o$bootstrapDir", '-y')
        if ($result.ExitCode -eq 0 -and (Test-Path -LiteralPath $bootExe -PathType Leaf)) { return $bootExe }
        Write-Detail "7-Zip bootstrap failed (7zr exit $($result.ExitCode)); trying a host 7z.exe."
    }
    $hostCommand = Get-Command 7z.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($hostCommand) { return $hostCommand.Source }
    $candidates = @()
    if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles '7-Zip\7z.exe') }
    if (${env:ProgramFiles(x86)}) { $candidates += (Join-Path ${env:ProgramFiles(x86)} '7-Zip\7z.exe') }
    if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\7-Zip\7z.exe') }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    return ''
}

# Unpacks an NSIS installer with the supplied 7z.exe. Exit 1 ("warning") is a
# failure here; the caller verifies every extracted hash before moving files.
function Expand-NsisPayload([string]$SevenZip, [string]$Installer, [string]$Destination) {
    try {
        $result = Invoke-Cli -Command $SevenZip -Arguments @('x', $Installer, "-o$Destination", '-y', '-bso0', '-bsp0')
    } catch {
        Write-Detail "7-Zip could not start: $($_.Exception.Message)"
        return $false
    }
    if ($result.ExitCode -ne 0) {
        Write-Detail "7-Zip extraction failed (exit $($result.ExitCode)): $($result.StdErr)"
        return $false
    }
    return $true
}

# Writes the portable launcher and seeds the settings file beside ImgBurn.exe.
# Never overwrites an existing ImgBurn.ini (user settings live there).
# Returns true on success and records a failure itself on write errors.
function Write-ImgBurnPortableFiles([string]$TopicDir, [string]$BinDir) {
    $launcherPath = Join-Path $TopicDir $script:FileImgBurnLauncher
    $iniPath = Join-Path $BinDir $script:FileImgBurnIni
    $launcher = '@echo off' + "`r`n" + 'start "" /d "%~dp0bin" "%~dp0bin\ImgBurn.exe" /PORTABLE /SETTINGS "%~dp0bin\ImgBurn.ini"' + "`r`n"
    try {
        [IO.File]::WriteAllText($launcherPath, $launcher, [Text.UTF8Encoding]::new($false))
        if (-not (Test-Path -LiteralPath $iniPath)) {
            [IO.File]::WriteAllText($iniPath, '', [Text.UTF8Encoding]::new($false))
        }
        return $true
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name 'ImgBurn' -Detail "Could not write the portable launcher or settings file: $detail" -Manual @(
            "Create $launcherPath by hand; it must start bin\ImgBurn.exe with /PORTABLE /SETTINGS bin\ImgBurn.ini.",
            "Create an empty $iniPath only when it does not exist."
        )
        return $false
    }
}

# Installs the portable ImgBurn payload into content\04-etc\imgburn\bin by
# extracting the official installer with 7-Zip. The installer is never
# executed, so its OpenCandy offer never runs, and it is deleted after a
# verified extraction. Never throws.
function Install-ImgBurnPortable {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Root,
        [System.Collections.IDictionary]$Payload = $script:ImgBurnPayload,
        [string]$InstallerHash = $script:ImgBurnInstallerSha256
    )
    $topicDir = Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirImgBurn
    $binDir = Join-Path $topicDir 'bin'
    $hostDir = Join-Path (Join-Path $Root $script:DirTools) 'imgburn'
    $stageDir = Join-Path $hostDir '_stage'
    if (-not $PSCmdlet.ShouldProcess($binDir, "Install ImgBurn $($script:ImgBurnVersion) portable")) { return $true }
    Initialize-Directory -Path $binDir
    # An interrupted run leaves NSIS scaffolding on the prep host. It must
    # never reach the stick, and a skip run still cleans it.
    Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    $manual = @(
        ("Place these files under {0}: {1}." -f $binDir, (@($Payload.Keys) -join ', ')),
        'The next run verifies their SHA-256 values and skips the download.'
    )
    if (Test-ImgBurnPayload -BinDir $binDir -Payload $Payload) {
        if (-not (Write-ImgBurnPortableFiles -TopicDir $topicDir -BinDir $binDir)) { return $false }
        Write-Ok "Skipped (verified): ImgBurn $($script:ImgBurnVersion)"
        $script:Results += [pscustomobject]@{ Name = 'ImgBurn'; Status = 'Skipped'; Detail = 'payload hashes match' }
        foreach ($name in $Payload.Keys) {
            $script:VerifiedHashes[(Join-Path $binDir $name)] = ([string]$Payload[$name]).ToLowerInvariant()
        }
        return $true
    }
    Initialize-Directory -Path $hostDir
    $installerPath = Join-Path $hostDir $script:FileImgBurnInstaller
    try {
        if (-not (Save-VerifiedFile -Url $script:ImgBurnUrl -OutFile $installerPath -ExpectedHash $InstallerHash -Name "ImgBurn $($script:ImgBurnVersion) installer")) { return $false }
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name 'ImgBurn' -Detail "Installer verification failed: $detail" -Manual $manual
        return $false
    }
    $sevenZip = Find-SevenZipExe -Root $Root
    if (-not $sevenZip) {
        Write-Failure -Name 'ImgBurn' -Detail 'No 7-Zip extractor was available (bootstrap and host lookup failed).' -Manual (@(
            'Re-run after the 7-Zip files exist under content\04-etc\7zip\, or install 7-Zip on this PC.'
        ) + $manual)
        return $false
    }
    Initialize-Directory -Path $stageDir
    if (-not (Expand-NsisPayload -SevenZip $sevenZip -Installer $installerPath -Destination $stageDir)) {
        Write-Failure -Name 'ImgBurn' -Detail 'The installer payload could not be extracted.' -Manual $manual
        return $false
    }
    $found = @(Get-ChildItem -LiteralPath $stageDir -Recurse -File -Filter $script:FileImgBurnExe -ErrorAction SilentlyContinue) | Select-Object -First 1
    if (-not $found) {
        Write-Failure -Name 'ImgBurn' -Detail "No $($script:FileImgBurnExe) in the extracted payload." -Manual $manual
        return $false
    }
    $payloadRoot = Split-Path -Parent $found.FullName
    $staged = @{}
    foreach ($name in $Payload.Keys) {
        $source = Join-Path $payloadRoot $name
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
            Write-Failure -Name 'ImgBurn' -Detail "Extracted payload is missing $name." -Manual $manual
            return $false
        }
        try {
            if (-not (Test-LocalFileHash -Path $source -ExpectedHash ([string]$Payload[$name]))) {
                Write-Failure -Name 'ImgBurn' -Detail "Extracted $name does not match its pinned hash." -Manual $manual
                return $false
            }
        } catch {
            $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
            Write-Failure -Name 'ImgBurn' -Detail "Could not hash extracted ${name}: $detail" -Manual $manual
            return $false
        }
        $staged[$name] = $source
    }
    try {
        foreach ($name in $Payload.Keys) {
            $target = Join-Path $binDir $name
            $parent = Split-Path -Parent $target
            if ($parent) { Initialize-Directory -Path $parent }
            Move-Item -LiteralPath $staged[$name] -Destination $target -Force
            if (-not (Test-LocalFileHash -Path $target -ExpectedHash ([string]$Payload[$name]))) {
                throw "verification failed after moving $name"
            }
        }
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name 'ImgBurn' -Detail "Could not install the payload: $detail" -Manual $manual
        return $false
    }
    Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $installerPath -Force -ErrorAction SilentlyContinue
    if (-not (Write-ImgBurnPortableFiles -TopicDir $topicDir -BinDir $binDir)) { return $false }
    foreach ($name in $Payload.Keys) {
        $script:VerifiedHashes[(Join-Path $binDir $name)] = ([string]$Payload[$name]).ToLowerInvariant()
    }
    Write-Ok "Installed: ImgBurn $($script:ImgBurnVersion) portable"
    $script:Results += [pscustomobject]@{ Name = 'ImgBurn'; Status = 'Downloaded'; Detail = 'verified payload' }
    return $true
}

# Returns the libarchive .build marker (Source, Version, Released, Commit,
# RunId, RunUrl, ArtifactId, Files, ...) or $null when it is absent or
# unreadable. Never throws.
function Read-LibarchiveBuildMarker([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try {
        $marker = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8))
        if (-not $marker.Files -or [string]$marker.Commit -notmatch '^[0-9a-f]{40}$') { return $null }
        return $marker
    } catch {
        return $null
    }
}

# Returns true when every libarchive tool exists in the folder and matches
# the SHA-256 the marker recorded for it. Never throws.
function Test-LibarchiveInstall([string]$Dir, $Marker) {
    if (-not $Marker -or -not $Marker.Files) { return $false }
    foreach ($name in $script:LibarchiveTools) {
        $entry = $Marker.Files.PSObject.Properties[$name]
        $path = Join-Path $Dir $name
        if (-not $entry -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { return $false }
        try {
            if (-not (Test-LocalFileHash -Path $path -ExpectedHash ([string]$entry.Value))) { return $false }
        } catch {
            return $false
        }
    }
    return $true
}

# Returns the latest libarchive release (Tag, Version, Commit, Published).
# Annotated tags are dereferenced to their commit. Never throws; returns
# $null when GitHub cannot answer.
function Get-LibarchiveRelease {
    $api = "https://api.github.com/repos/$($script:LibarchiveRepo)"
    try {
        $release = Invoke-GitHubApiJson -Uri "$api/releases/latest"
        $ref = Invoke-GitHubApiJson -Uri "$api/git/ref/tags/$($release.tag_name)"
        $commit = [string]$ref.object.sha
        if ($ref.object.type -eq 'tag') {
            $commit = [string](Invoke-GitHubApiJson -Uri "$api/git/tags/$commit").object.sha
        }
        if (-not $commit) { return $null }
        [pscustomobject]@{
            Tag = [string]$release.tag_name
            Version = ([string]$release.tag_name).TrimStart('v')
            Commit = $commit
            Published = Format-ReleaseDate $release.published_at
        }
    } catch {
        return $null
    }
}

# Returns the Windows (msvc) artifact of one CI run for a commit, or $null
# when the run has none. The caller decides what an expired artifact means.
# Throws when GitHub cannot be read, so a lookup failure is never taken for
# "no artifact".
function Get-LibarchiveRunArtifact([long]$RunId, [string]$Commit) {
    $list = Invoke-GitHubApiJson -Uri "https://api.github.com/repos/$($script:LibarchiveRepo)/actions/runs/$RunId/artifacts?per_page=100"
    $wanted = $script:LibarchiveArtifactFormat -f $Commit
    return (@($list.artifacts | Where-Object { $_.name -eq $wanted }) | Select-Object -First 1)
}

# Finds a live (not expired) Windows (msvc) artifact for the release commit.
# The release commit's CI run is often red overall (a flaky FreeBSD job)
# while every Windows job passed, and an artifact only exists when its job
# completed, so the artifact's presence is the test. The lowest run id wins
# because a branch push and a tag push can both run CI for one commit.
# Returns Artifact, RunId and Run when one is live; otherwise Artifact is
# $null and Reason says why: 'Expired' (it existed and is gone after 90
# days) or 'Missing' (CI still running or the Windows job failed). Throws
# when GitHub cannot be read; the caller reports that as a lookup failure.
function Find-LibarchiveReleaseArtifact([string]$Commit) {
    $runs = Invoke-GitHubApiJson -Uri "https://api.github.com/repos/$($script:LibarchiveRepo)/actions/runs?head_sha=$Commit&per_page=30"
    $ciRuns = @($runs.workflow_runs | Where-Object { $_.name -eq 'CI' } | Sort-Object id)
    $reason = 'Missing'
    $pending = @($ciRuns | Where-Object { [string]$_.status -ne 'completed' }).Count -gt 0
    foreach ($run in $ciRuns) {
        $artifact = Get-LibarchiveRunArtifact -RunId ([long]$run.id) -Commit $Commit
        if (-not $artifact) { continue }
        if (-not $artifact.expired) { return [pscustomobject]@{ Artifact = $artifact; RunId = [long]$run.id; Run = $run; Reason = ''; Pending = $false; Runs = $ciRuns.Count } }
        $reason = 'Expired'
    }
    return [pscustomobject]@{ Artifact = $null; RunId = 0; Run = $null; Reason = $reason; Pending = $pending; Runs = $ciRuns.Count }
}

# Finds the Windows (msvc) artifact of the newest fully green master CI run
# (push events only). Whole-run success is required on purpose: the Windows
# job alone also passes on commits that break Linux. Throws when GitHub
# cannot be read.
function Find-LibarchiveMasterArtifact {
    $runs = Invoke-GitHubApiJson -Uri "https://api.github.com/repos/$($script:LibarchiveRepo)/actions/workflows/ci.yml/runs?branch=master&event=push&per_page=30"
    foreach ($run in @($runs.workflow_runs | Where-Object { $_.event -eq 'push' -and $_.conclusion -eq 'success' -and $_.head_sha } | Sort-Object id -Descending)) {
        $commit = [string]$run.head_sha
        $artifact = Get-LibarchiveRunArtifact -RunId ([long]$run.id) -Commit $commit
        if ($artifact -and -not $artifact.expired) { return [pscustomobject]@{ RunId = [long]$run.id; Artifact = $artifact; Run = $run } }
    }
    return $null
}

# Removes the libarchive staging folder, the downloaded artifact zip, and a
# partial download from tools\. An interrupted install leaves them behind,
# and a .partial from another artifact must not be resumed against this one.
# Never throws.
function Remove-LibarchiveStage([string]$StageDir, [string]$ZipPath) {
    Remove-Item -LiteralPath $StageDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $ZipPath, "$ZipPath.partial" -Force -ErrorAction SilentlyContinue
}

# Records a verified libarchive build for the readmes: the marker becomes
# the run's build state and each file's marker hash is a verified hash.
function Add-LibarchiveVerifiedBuild([string]$Dir, $Marker) {
    $script:LibarchiveBuild = $Marker
    foreach ($name in $script:LibarchiveTools) {
        $script:VerifiedHashes[(Join-Path $Dir $name)] = [string]$Marker.Files.PSObject.Properties[$name].Value
    }
}

# Swaps the freshly written .build.new in for .build, keeping the old record
# as .build.bak: without a backup name a failed replace may drop the replaced
# file (Win32 ReplaceFile errors 1176/1177). Throws when the swap fails; the
# caller then puts .build.bak back if .build is missing.
function Set-LibarchiveRecord([string]$Path) {
    Remove-Item -LiteralPath "$Path.bak" -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Path) { [IO.File]::Replace("$Path.new", $Path, "$Path.bak") }
    else { [IO.File]::Move("$Path.new", $Path) }
}

# Installs bsdtar, bsdcpio, bsdunzip, and bsdcat for Windows into
# content\04-etc\libarchive from the libarchive project's own CI. Policy: the
# installed build stays while it is the latest release; a newer release's
# live artifact replaces it; the latest green master run is used only when
# nothing usable is installed and the release artifact is gone. The
# versionless names get .prev backups with rollback, and the .build marker
# lets later runs verify without the artifact. Never throws.
function Install-LibarchiveTools {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Root)
    # .NET file calls resolve a relative path against the process working
    # directory, not $PWD: make the root absolute before any path is built.
    $Root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Root)
    $topicDir = Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirLibarchive
    $markerPath = Join-Path $topicDir $script:FileLibarchiveBuild
    if (-not $PSCmdlet.ShouldProcess($topicDir, 'Install libarchive tools (bsdtar) for Windows')) { return $true }
    $manual = @(
        'In PowerShell run $env:GH_TOKEN = gh auth token, then re-run: CI artifacts need a GitHub token.',
        "Or sign in to GitHub, open https://github.com/$($script:LibarchiveRepo)/actions, and download libarchive-windows-msvc-<commit> from a green run; the next run with a token installs verified files over it.",
        "Until then, Windows 10 1803+ ships bsdtar as $env:SystemRoot\System32\tar.exe."
    )
    Initialize-Directory -Path $topicDir
    # A .build.bak left by an interrupted record replacement: the old record
    # goes back when the new one never arrived; otherwise it is dropped.
    if (Test-Path -LiteralPath "$markerPath.bak") {
        if (-not (Test-Path -LiteralPath $markerPath)) { Move-Item -LiteralPath "$markerPath.bak" -Destination $markerPath -Force -ErrorAction SilentlyContinue }
        # The old record is dropped only once .build is in place.
        if (Test-Path -LiteralPath $markerPath) { Remove-Item -LiteralPath "$markerPath.bak" -Force -ErrorAction SilentlyContinue }
        else {
            Write-Failure -Name 'libarchive' -Detail "Could not put the previous .build back from $markerPath.bak, so the folder was left as is." -Manual @("Close programs that lock files in $topicDir, then re-run.")
            return $false
        }
    }
    $marker = Read-LibarchiveBuildMarker -Path $markerPath
    # Records a libarchive failure. A build whose files still verify against
    # .build stays documented as verified whatever failed around it, so the
    # sheets never call a verified build "not verified this run".
    function Write-LibarchiveFailure([string]$Detail, [string[]]$Manual) {
        # Judged by the record on disk: a build without .build is not documented as verified.
        $onDisk = Read-LibarchiveBuildMarker -Path $markerPath
        if (Test-LibarchiveInstall -Dir $topicDir -Marker $onDisk) { Add-LibarchiveVerifiedBuild -Dir $topicDir -Marker $onDisk }
        Write-Failure -Name 'libarchive' -Detail $Detail -Manual $Manual
    }
    # Orphan recovery: a .prev left by an interrupted swap or a failed
    # rollback. Without its target it goes back. Next to its target, the
    # copy matching the .build marker wins: the swap writes .build last, so
    # a .prev beside a target means the target was moved in but not recorded.
    $stuck = [ordered]@{}
    foreach ($name in $script:LibarchiveTools) {
        $target = Join-Path $topicDir $name
        $previous = "$target.prev"
        if (-not (Test-Path -LiteralPath $previous)) { continue }
        if (-not (Test-Path -LiteralPath $target)) {
            Move-Item -LiteralPath $previous -Destination $target -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $previous) { $stuck[$name] = 'could not be moved back' }
            continue
        }
        # Keep the copy the marker vouches for. Without a readable marker
        # old and new cannot be told apart, and on a hash error neither:
        # keep both and report it.
        $recorded = if ($marker -and $marker.Files) { [string]$marker.Files.PSObject.Properties[$name].Value } else { '' }
        if (-not $recorded) {
            $stuck[$name] = if ($marker) { 'not recorded in .build' } else { 'no readable .build to tell old from new' }
            continue
        }
        $restore = $false
        try {
            $restore = (Test-LocalFileHash -Path $previous -ExpectedHash $recorded) -and -not (Test-LocalFileHash -Path $target -ExpectedHash $recorded)
        } catch {
            $stuck[$name] = 'could not be read'
            continue
        }
        if ($restore) {
            Move-Item -LiteralPath $previous -Destination $target -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $previous) { $stuck[$name] = 'could not be moved over its target' }
        } else {
            Remove-Item -LiteralPath $previous -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $previous) { $stuck[$name] = 'could not be removed' }
        }
    }
    if ($stuck.Count) {
        $parts = @($stuck.GetEnumerator() | ForEach-Object { "$($_.Key).prev ($($_.Value))" })
        $manualRecover = @()
        if (@($stuck.Values | Where-Object { $_ -notmatch '\.build' }).Count) { $manualRecover += "Close programs that lock files in $topicDir, then re-run." }
        if (@($stuck.Values | Where-Object { $_ -match '\.build' }).Count) { $manualRecover += 'Restore .build from a copy if you have one; otherwise move the .prev files out of the folder and re-run to install fresh.' }
        Write-LibarchiveFailure -Detail "Could not recover an interrupted install: $($parts -join '; '), so the folder was left as is." -Manual $manualRecover
        return $false
    }
    $installed = Test-LibarchiveInstall -Dir $topicDir -Marker $marker
    $release = Get-LibarchiveRelease
    if (-not $release) {
        Write-LibarchiveFailure -Detail 'GitHub release lookup failed for libarchive.' -Manual $manual
        return $false
    }
    if ($installed -and $marker.Source -eq 'release' -and $marker.Commit -eq $release.Commit) {
        Write-Ok "Skipped (verified): libarchive $($release.Version) ($($script:FileBsdtarExe) and tools)"
        $script:Results += [pscustomobject]@{ Name = 'libarchive'; Status = 'Skipped'; Detail = "release $($release.Version); .build matches" }
        Add-LibarchiveVerifiedBuild -Dir $topicDir -Marker $marker
        return $true
    }
    # A newer release than the installed build, or nothing usable installed:
    # take the release commit's artifact while it lives.
    try {
        $lookup = Find-LibarchiveReleaseArtifact -Commit $release.Commit
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-LibarchiveFailure -Detail "GitHub CI lookup failed for libarchive $($release.Version): $detail" -Manual $manual
        return $false
    }
    $found = if ($lookup.Artifact) { $lookup } else { $null }
    $source = 'release'
    if (-not $found -and $lookup.Reason -eq 'Missing') {
        # CI still running or the Windows job failed: not a fallback case.
        $why = "the $($release.Version) release has no Windows (msvc) CI artifact"
        $advice = if ($lookup.Runs -eq 0) { 'GitHub lists no CI run for its commit yet; re-run later.' } elseif ($lookup.Pending) { 'its CI is still running; re-run once the run has finished.' } else { 'its Windows CI job produced none; nothing can be installed until a newer release ships.' }
        if ($installed) {
            $keepAdvice = if ($lookup.Runs -eq 0 -or $lookup.Pending) { 'its CI has not produced one yet; the installed build stays' } else { 'the installed build stays until a newer release has a Windows artifact' }
            Write-Ok "Kept (verified): libarchive $($marker.Version); $why ($keepAdvice)"
            $script:Results += [pscustomobject]@{ Name = 'libarchive'; Status = 'Skipped'; Detail = "kept $($marker.Version); release $($release.Version) artifact missing" }
            Add-LibarchiveVerifiedBuild -Dir $topicDir -Marker $marker
            return $true
        }
        $waitManual = if ($lookup.Runs -eq 0 -or $lookup.Pending) { 'Wait for the release CI run to finish, then re-run.' } else { 'Nothing can be installed until a newer release ships; re-run after one is published.' }
        Write-LibarchiveFailure -Detail "Nothing to install yet: $why ($advice)" -Manual @($waitManual, "Until then, Windows 10 1803+ ships bsdtar as $env:SystemRoot\System32\tar.exe.")
        return $false
    }
    if (-not $found) {
        if ($installed) {
            Write-Ok "Kept (verified): libarchive $($marker.Version); the $($release.Version) CI artifact is gone"
            Write-Detail "CI artifacts live 90 days; the installed build stays until a newer release has a live artifact."
            $script:Results += [pscustomobject]@{ Name = 'libarchive'; Status = 'Skipped'; Detail = "kept $($marker.Version); release $($release.Version) artifact expired" }
            Add-LibarchiveVerifiedBuild -Dir $topicDir -Marker $marker
            return $true
        }
        $source = 'master'
        try {
            $found = Find-LibarchiveMasterArtifact
        } catch {
            $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
            Write-LibarchiveFailure -Detail "GitHub CI lookup failed for libarchive master runs: $detail" -Manual $manual
            return $false
        }
        if (-not $found) {
            Write-LibarchiveFailure -Detail "No live Windows (msvc) CI artifact: the $($release.Version) artifact expired and no green master run has one." -Manual @('Wait for a newer release with a live artifact, or for a green master run, then re-run.', "Until then, Windows 10 1803+ ships bsdtar as $env:SystemRoot\System32\tar.exe.")
            return $false
        }
    }
    $artifact = $found.Artifact
    $commit = [string]$found.Run.head_sha
    if ($source -eq 'release') {
        $version = $release.Version
        $released = $release.Published
    } else {
        $version = 'master build ' + $commit.Substring(0, 7)
        $released = Format-ReleaseDate $found.Run.created_at
    }
    $runUrl = "https://github.com/$($script:LibarchiveRepo)/actions/runs/$($found.RunId)"
    Write-Detail "Resolved libarchive $version from a $source CI run; artifact expires $($artifact.expires_at)."
    if (-not (Get-GitHubToken)) {
        Write-LibarchiveFailure -Detail 'No GitHub token: CI artifacts cannot be downloaded anonymously (HTTP 403).' -Manual $manual
        return $false
    }
    $digest = ([string]$artifact.digest -replace '^sha256:', '').ToLowerInvariant()
    if ($digest -notmatch '^[0-9a-f]{64}$') {
        Write-LibarchiveFailure -Detail 'The CI artifact carries no sha256 digest, so the download could not be verified.' -Manual @("GitHub published no sha256 digest for this artifact, so it cannot be verified; wait for a newer CI run, or download it from the run page and check it yourself.", $runUrl, "Until then, Windows 10 1803+ ships bsdtar as $env:SystemRoot\System32\tar.exe.")
        return $false
    }
    $stageRoot = Join-Path (Join-Path $Root $script:DirTools) $script:DirLibarchive
    Initialize-Directory -Path $stageRoot
    Remove-Item -LiteralPath "$markerPath.new" -Recurse -Force -ErrorAction SilentlyContinue
    $stageDir = Join-Path $stageRoot '_stage'
    $zipPath = Join-Path $stageRoot 'artifact.zip'
    Remove-LibarchiveStage -StageDir $stageDir -ZipPath $zipPath
    try {
        $signedUrl = Get-GitHubArtifactUrl -Repository $script:LibarchiveRepo -ArtifactId ([long]$artifact.id)
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-LibarchiveFailure -Detail "Could not get the artifact download URL: $detail" -Manual $manual
        return $false
    }
    if (-not (Invoke-FileDownload -Url $signedUrl -OutFile $zipPath)) {
        Remove-LibarchiveStage -StageDir $stageDir -ZipPath $zipPath
        Write-LibarchiveFailure -Detail 'Artifact download failed.' -Manual @('Re-run: the signed download URL is short-lived and is fetched fresh on every run.')
        return $false
    }
    try {
        $hashOk = Test-LocalFileHash -Path $zipPath -ExpectedHash $digest
    } catch {
        $hashOk = $false
    }
    if (-not $hashOk) {
        Remove-LibarchiveStage -StageDir $stageDir -ZipPath $zipPath
        Write-LibarchiveFailure -Detail "Artifact digest mismatch: expected $digest" -Manual @('Re-run to download the artifact again; if the digest still differs, download the artifact from the CI run page and compare its SHA-256 with the digest GitHub publishes for it.', $runUrl)
        return $false
    }
    try {
        # The artifact wraps the workflow's own zip: outer -> libarchive.zip
        # -> libarchive\bin\*.exe.
        Expand-Archive -LiteralPath $zipPath -DestinationPath (Join-Path $stageDir 'outer') -Force
        Expand-Archive -LiteralPath (Join-Path (Join-Path $stageDir 'outer') 'libarchive.zip') -DestinationPath (Join-Path $stageDir 'inner') -Force
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Remove-LibarchiveStage -StageDir $stageDir -ZipPath $zipPath
        Write-LibarchiveFailure -Detail "The CI artifact could not be extracted: $detail" -Manual @("The artifact's layout is unexpected; check the CI run page ($runUrl) and re-run once the workflow is fixed.")
        return $false
    }
    $payloadDir = Join-Path (Join-Path $stageDir 'inner') 'libarchive\bin'
    $files = [ordered]@{}
    foreach ($name in $script:LibarchiveTools) {
        $payload = Join-Path $payloadDir $name
        if (-not (Test-Path -LiteralPath $payload -PathType Leaf)) {
            Remove-LibarchiveStage -StageDir $stageDir -ZipPath $zipPath
            Write-LibarchiveFailure -Detail "The CI artifact has no $name." -Manual @("The artifact's layout is unexpected; check the CI run page ($runUrl) and re-run once the workflow is fixed.")
            return $false
        }
        try {
            $files[$name] = (Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash.ToLowerInvariant()
        } catch {
            $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
            Remove-LibarchiveStage -StageDir $stageDir -ZipPath $zipPath
            Write-LibarchiveFailure -Detail "Could not hash ${name}: $detail" -Manual @("Close programs that lock files in $stageRoot (antivirus scanning the extracted files), then re-run.")
            return $false
        }
    }
    # Swap the staged files in with .prev backups. Any failure restores the
    # previous files (or removes a fresh one, so nothing half-installed stays).
    # The backups stay until .build is written and verified, so an interrupted
    # or failed install always leaves either the old build with its marker or
    # the new build with its marker, never a mix.
    $backedUp = @()
    $movedIn = @()
    $undoSwap = {
        foreach ($name in $backedUp) {
            Move-Item -LiteralPath (Join-Path $topicDir "$name.prev") -Destination (Join-Path $topicDir $name) -Force -ErrorAction SilentlyContinue
        }
        foreach ($name in @($movedIn | Where-Object { $backedUp -notcontains $_ })) {
            Remove-Item -LiteralPath (Join-Path $topicDir $name) -Force -ErrorAction SilentlyContinue
        }
    }

    # What the undo left behind, for the failure message.
    $undoOutcome = {
        $left = @($backedUp | Where-Object { Test-Path -LiteralPath (Join-Path $topicDir "$_.prev") })
        $undeleted = @($movedIn | Where-Object { $backedUp -notcontains $_ -and (Test-Path -LiteralPath (Join-Path $topicDir $_)) })
        $notes = @()
        if ($left.Count) { $notes += "the previous build could not be fully restored ($(@($left | ForEach-Object { "$_.prev" }) -join ', ') remain; the next run restores them)" }
        if ($undeleted.Count) { $notes += "the new files could not be removed ($($undeleted -join ', ') remain unverified)" }
        if ($notes.Count) { return ($notes -join '; ') }
        if (-not $hadFiles -and $movedIn.Count -eq 0) { return 'nothing was installed' }
        if (-not $hadFiles) { return 'the new files were removed again (nothing is installed)' }
        if ($backedUp.Count -eq 0 -and $movedIn.Count -eq 0) { return 'the previous build was left in place' }
        return 'the previous build was restored'
    }
    # Whether a build was there before the swap: the undo's wording depends on it.
    $hadFiles = @($script:LibarchiveTools | Where-Object { Test-Path -LiteralPath (Join-Path $topicDir $_) }).Count -gt 0
    try {
        foreach ($name in $script:LibarchiveTools) {
            $target = Join-Path $topicDir $name
            $previous = "$target.prev"
            if (Test-Path -LiteralPath $previous) { Remove-Item -LiteralPath $previous -Force -ErrorAction Stop }
            if (Test-Path -LiteralPath $target) {
                Move-Item -LiteralPath $target -Destination $previous -ErrorAction Stop
                $backedUp += $name
            }
            Move-Item -LiteralPath (Join-Path $payloadDir $name) -Destination $target -ErrorAction Stop
            $movedIn += $name
            if (-not (Test-LocalFileHash -Path $target -ExpectedHash $files[$name])) { throw "verification failed after moving $name" }
        }
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        & $undoSwap
        Remove-LibarchiveStage -StageDir $stageDir -ZipPath $zipPath
        Write-LibarchiveFailure -Detail "Could not install the tools: $detail; $(& $undoOutcome)." -Manual @("Close programs that lock files in $topicDir (antivirus, open shells), then re-run.")
        return $false
    }
    $buildMarker = [pscustomobject]@{
        Source = $source
        Version = $version
        Released = $released
        Commit = $commit
        RunId = $found.RunId
        RunUrl = $runUrl
        ArtifactId = [long]$artifact.id
        ArtifactDigest = 'sha256:' + $digest
        InstalledUtc = Get-UtcStamp
        Files = $files
    }
    # The marker is written beside the old one and verified from there, so a
    # failed write or check never destroys the previous build's record.
    $hadRecord = Test-Path -LiteralPath $markerPath
    $installedMarker = $null
    $markerProblem = ''
    try {
        [IO.File]::WriteAllText("$markerPath.new", (ConvertTo-Json -InputObject $buildMarker -Depth 4), [Text.UTF8Encoding]::new($false))
        $installedMarker = Read-LibarchiveBuildMarker -Path "$markerPath.new"
        if (-not $installedMarker) { $markerProblem = '.build could not be read back after writing' }
        elseif (-not (Test-LibarchiveInstall -Dir $topicDir -Marker $installedMarker)) { $markerProblem = '.build does not verify the installed files' }
    } catch {
        $markerProblem = '.build could not be written: ' + $(if ($_.Exception) { $_.Exception.Message } else { "$_" })
    }
    if (-not $markerProblem) {
        try {
            Set-LibarchiveRecord -Path $markerPath
        } catch {
            $markerProblem = '.build could not be replaced: ' + $(if ($_.Exception) { $_.Exception.Message } else { "$_" })
        }
    }
    if ($markerProblem) {
        # Without a verified marker the new files are not a usable build:
        # put the previous build and, if the replace took it, its record back.
        if (-not (Test-Path -LiteralPath $markerPath) -and (Test-Path -LiteralPath "$markerPath.bak")) {
            Move-Item -LiteralPath "$markerPath.bak" -Destination $markerPath -Force -ErrorAction SilentlyContinue
        }
        & $undoSwap
        $recordOk = Test-Path -LiteralPath $markerPath
        $recordLost = $hadRecord -and -not $recordOk
        # The new record is kept only when the old one was lost, so the next
        # run has something to look at.
        if (-not $recordLost) { Remove-Item -LiteralPath "$markerPath.new" -Force -ErrorAction SilentlyContinue }
        $outcome = if ($recordLost) { "no .build is in place (the old record is .build.bak when present; the next run puts it back or installs again); $(& $undoOutcome)" } else { & $undoOutcome }
        Remove-LibarchiveStage -StageDir $stageDir -ZipPath $zipPath
        $recordManual = if ($markerProblem -like '.build does not verify*') { @("The installed files changed after they were moved in (antivirus or another process); close programs that touch $topicDir, then re-run.") } else { @("Check write access to $topicDir, then re-run; the next run installs again.") }
        Write-LibarchiveFailure -Detail "Install not recorded: $markerProblem; $outcome." -Manual $recordManual
        return $false
    }
    Remove-Item -LiteralPath "$markerPath.bak" -Force -ErrorAction SilentlyContinue
    foreach ($name in $backedUp) { Remove-Item -LiteralPath (Join-Path $topicDir "$name.prev") -Force -ErrorAction SilentlyContinue }
    Remove-LibarchiveStage -StageDir $stageDir -ZipPath $zipPath
    Write-Ok "Installed: libarchive $version ($source CI build)"
    $script:Results += [pscustomobject]@{ Name = 'libarchive'; Status = 'Downloaded'; Detail = "$source CI build, artifact digest verified" }
    Add-LibarchiveVerifiedBuild -Dir $topicDir -Marker $installedMarker
    return $true
}

# Builds the pinned fallback release object. The SHA-256 is the one Mozilla
# published for that release; it is used only when the live lookup fails.
function New-FirefoxFallbackRelease {
    $version = $script:FirefoxFallbackVersion
    $fileName = 'Firefox Setup ' + $version + '.exe'
    [pscustomobject]@{
        Version = $version
        FileName = $fileName
        Url = $script:FirefoxReleasesUrl + $version + '/win64/en-US/' + [uri]::EscapeDataString($fileName)
        ChecksumUrl = $script:FirefoxReleasesUrl + $version + '/SHA256SUMS'
        ChecksumPath = 'win64/en-US/' + $fileName
        Source = 'fallback'
        FallbackHash = $script:FirefoxFallbackSha256
        Released = $script:FirefoxFallbackReleased
    }
}

# Looks up the exact per-release date for an ESR version. Returns '' when the
# release catalog is unavailable or has no entry.
function Get-FirefoxReleaseDate([string]$Version) {
    try {
        $data = Invoke-RestMethod -Uri $script:FirefoxJsonUrl -Headers @{ 'User-Agent' = 'pc-recovery' } -UseBasicParsing
        $entry = $data.releases.('firefox-' + $Version)
        if ($entry -and $entry.date) { return [string]$entry.date }
    } catch {
        Write-Detail "Firefox release date lookup failed: $($_.Exception.Message)"
    }
    return ''
}

# Resolves the current Firefox ESR win64/en-US installer from Mozilla's
# product metadata. Returns the pinned fallback when the lookup or its
# validation fails. Never throws.
function Get-FirefoxEsrRelease {
    try {
        $meta = Invoke-RestMethod -Uri $script:FirefoxVersionsUrl -Headers @{ 'User-Agent' = 'pc-recovery' } -UseBasicParsing
    } catch {
        Write-Detail "Firefox ESR metadata lookup failed: $($_.Exception.Message)"
        return (New-FirefoxFallbackRelease)
    }
    $version = [string]$meta.FIREFOX_ESR
    if ($version -notmatch '^\d+\.\d+(\.\d+)?esr$') {
        Write-Detail "Firefox ESR metadata returned no usable FIREFOX_ESR ('$version')."
        return (New-FirefoxFallbackRelease)
    }
    $fileName = 'Firefox Setup ' + $version + '.exe'
    [pscustomobject]@{
        Version = $version
        FileName = $fileName
        Url = $script:FirefoxReleasesUrl + $version + '/win64/en-US/' + [uri]::EscapeDataString($fileName)
        ChecksumUrl = $script:FirefoxReleasesUrl + $version + '/SHA256SUMS'
        ChecksumPath = 'win64/en-US/' + $fileName
        Source = 'live'
        FallbackHash = ''
        Released = (Get-FirefoxReleaseDate -Version $version)
    }
}

# Returns the SHA-256 for one installer from the release SHA256SUMS, or ''.
# Does not record a failure: the caller falls back to the pinned release.
function Get-FirefoxEsrHash([string]$ChecksumUrl, [string]$ChecksumPath) {
    try {
        $text = Invoke-WebText -Uri $ChecksumUrl
    } catch {
        Write-Detail "Firefox SHA256SUMS download failed: $($_.Exception.Message)"
        return ''
    }
    $hash = Find-HashInChecksumText -Text "$text" -FileName $ChecksumPath
    if (-not $hash) { Write-Detail "No SHA256SUMS entry for $ChecksumPath." }
    return $hash
}

# Resolves and stages the current Firefox ESR installer. Live metadata and its
# SHA256SUMS are authoritative; when either lookup fails, the pinned fallback
# is used with a warning. Never throws.
function Save-FirefoxEsr {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Root)
    $dir = Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirFirefox
    if (-not $PSCmdlet.ShouldProcess($dir, 'Resolve and download Firefox ESR')) { return $true }
    Initialize-Directory -Path $dir
    $release = Get-FirefoxEsrRelease
    $hash = ''
    if ($release.Source -eq 'live') {
        $hash = Get-FirefoxEsrHash -ChecksumUrl $release.ChecksumUrl -ChecksumPath $release.ChecksumPath
    }
    if (-not $hash) {
        $release = New-FirefoxFallbackRelease
        $hash = $release.FallbackHash
        Write-Warning "Firefox ESR live lookup failed; using the pinned $($release.Version) fallback. Re-run online for the current ESR."
    }
    $script:FirefoxResolved = $release
    $outFile = Join-Path $dir $release.FileName
    $label = 'Firefox ESR ' + $release.Version
    if ($release.Source -eq 'fallback') { $label += ' (pinned fallback)' }
    $manual = @(
        ("Download {0} by hand into {1}." -f $release.Url, $outFile),
        ("SHA-256 must be {0}. A later run that resolves this same version verifies it and skips the download; a different resolved version downloads its own installer and lists this file as unverified." -f $hash)
    )
    if ($release.Source -eq 'fallback') {
        $manual += 'The live ESR lookup failed; this is the pinned fallback release.'
    }
    try {
        if (-not (Save-VerifiedFile -Url $release.Url -OutFile $outFile -ExpectedHash $hash -Name $label -Manual $manual)) { return $false }
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name 'Firefox ESR' -Detail "Download failed: $detail" -Manual $manual
        return $false
    }
    if (-not (Test-Path -LiteralPath $outFile -PathType Leaf)) {
        Write-Failure -Name 'Firefox ESR' -Detail 'Download reported success but no file exists.' -Manual $manual
        return $false
    }
    $script:VerifiedHashes[$outFile] = $hash.ToLowerInvariant()
    $script:FirefoxRelease = [pscustomobject]@{
        Version = $release.Version
        FileName = $release.FileName
        Url = $release.Url
        Hash = $hash.ToLowerInvariant()
        Source = $release.Source
        OutFile = $outFile
        Released = $release.Released
    }
    Write-Detail "Firefox ESR $($release.Version) staged ($($release.Source))."
    return $true
}

# Builds the content readme block for Firefox ESR. A release verified this run is
# documented as verified; an installer left by an earlier run is listed with
# its on-disk hash and an explicit "not verified this run" label; an empty
# folder says so. Never claims a stale file is current.
function Get-FirefoxContentBlock([string]$Root) {
    $dir = Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirFirefox
    if ($script:FirefoxRelease -and $script:VerifiedHashes.ContainsKey($script:FirefoxRelease.OutFile)) {
        if ($script:FirefoxRelease.Source -eq 'fallback') {
            $source = 'pinned fallback; live lookup failed'
            $hashKind = 'pinned fallback'
        } else {
            $source = 'resolved live'
            $hashKind = 'Mozilla SHA256SUMS'
        }
        $row = [pscustomobject]@{
            Name = 'Firefox ESR'
            Category = (Join-Path '04-etc' $script:DirFirefox)
            FileName = $script:FirefoxRelease.FileName
            Url = $script:FirefoxRelease.Url
            Hash = $script:FirefoxRelease.Hash
            HashKind = $hashKind
            Released = ('Version ' + $script:FirefoxRelease.Version + ', ' + $source + '.')
            SizeNote = 'About 86 MB.'
            About = 'Offline Firefox ESR browser for Windows 11/Tiny11 where Edge is removed.'
            Check = 'Mozilla release SHA256SUMS; verify Authenticode with Get-AuthenticodeSignature.'
        }
        $block = Format-IsoReadmeEntry -Row $row -Root $Root
        $others = @(Get-ChildItem -LiteralPath $dir -Filter 'Firefox Setup *.exe' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne $script:FirefoxRelease.FileName } | Sort-Object LastWriteTime -Descending)
        foreach ($file in $others) {
            $block += "`r`n`r`n" + (Format-ManualIsoReadmeEntry -Title 'Firefox ESR (other installer, not verified this run)' -Path $file.FullName -Folder (Join-Path '04-etc' $script:DirFirefox) -Note 'Installer left in this folder by another run; not verified against Mozilla SHA256SUMS this run.' -Root $Root)
        }
        return $block
    }
    $existing = @(Get-ChildItem -LiteralPath $dir -Filter 'Firefox Setup *.exe' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    if ($existing.Count -gt 0) {
        $blocks = @()
        foreach ($file in $existing) {
            $blocks += (Format-ManualIsoReadmeEntry -Title 'Firefox ESR (present, not verified this run)' -Path $file.FullName -Folder (Join-Path '04-etc' $script:DirFirefox) -Note 'Present on disk but not verified against Mozilla SHA256SUMS this run; re-run online to resolve and verify.' -Root $Root)
        }
        return ($blocks -join "`r`n`r`n")
    }
    return ('== Firefox ESR (not present) ==' + "`r`n" + 'Run the prep script with network access; the current ESR is resolved live and falls back to the pinned release.')
}

# Finds official Windows ISOs in the installers folder, newest first.
# Matches Fido-style names (Win11_*.iso) and official Microsoft names
# (en-us_windows_11_*.iso). Never matches the tiny11\ build output.
function Find-WindowsIso([string]$InstallersDir) {
    @(Get-ChildItem -LiteralPath $InstallersDir -Filter '*.iso' -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(Win11|Win10|en-us_windows_1[01])' } | Sort-Object LastWriteTime -Descending)
}

# Resolves an official Windows 11 ISO URL through Fido headless and downloads
# it into content\03-Installers\. Microsoft links expire, so no hash is pinned:
# only a failed step records a failure. Never throws.
function Get-WindowsIsoViaFido {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Root)
    $installersDir = Join-Path (Join-Path $Root $script:DirContent) '03-Installers'
    Initialize-Directory -Path $installersDir
    $existing = Find-WindowsIso -InstallersDir $installersDir
    if ($existing.Count -gt 0) {
        Write-Ok "Skipped (present): $($existing[0].Name)"
        $script:Results += [pscustomobject]@{ Name = 'Windows 11 ISO'; Status = 'Skipped'; Detail = $existing[0].Name }
        return $true
    }
    $fidoPath = Join-Path (Join-Path $Root $script:DirTools) $script:FileFido
    if (-not (Test-Path -LiteralPath $fidoPath)) {
        Write-Failure -Name 'Windows 11 ISO' -Detail 'Fido.ps1 is missing; cannot resolve the Microsoft URL.' -Manual @(
            'Open ' + $script:MsDownloadPage + ' and download the ISO by hand,',
            "then place the Windows ISO (" + $script:WinIsoNaming + ") into $installersDir.",
            $script:ThirdPartyTip
        )
        return $false
    }
    if (-not $PSCmdlet.ShouldProcess($installersDir, 'Resolve Windows 11 URL via Fido and download')) { return $true }
    $powerShellPath = (Get-Process -Id $PID -ErrorAction Stop).MainModule.FileName
    # Fido reports errors via Write-Host (child stdout), not stderr; keep the
    # tail for the failure detail. Retry a few times with a pause: Microsoft's
    # Sentinel rate-limits the download-links endpoint transiently.
    $url = ''
    $lastOutput = ''
    $attempts = 3
    for ($n = 1; $n -le $attempts; $n++) {
        $result = Invoke-Cli -Command $powerShellPath -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $fidoPath, '-Win', 'Windows 11', '-Rel', 'Latest', '-Lang', 'English', '-Arch', 'x64', '-GetUrl')
        $url = @($result.StdOut -split "`r?`n" | Where-Object { $_ -match '^https?://' } | ForEach-Object { $_.Trim() }) | Select-Object -Last 1
        if ($result.ExitCode -eq 0 -and $url) { break }
        $lastOutput = (($result.StdOut + "`n" + $result.StdErr).Trim() | Select-Object -Last 1)
        if ($lastOutput.Length -gt 300) { $lastOutput = '...' + $lastOutput.Substring($lastOutput.Length - 300) }
        if ($n -lt $attempts) { Start-Sleep -Seconds 10 }
        $url = ''
    }
    if (-not $url) {
        $detail = if ($lastOutput) { "Fido printed no URL. Last output: $lastOutput" } else { 'Fido printed no URL.' }
        Write-Failure -Name 'Windows 11 ISO' -Detail "Fido resolution failed: $detail" -Manual @(
            'Open ' + $script:MsDownloadPage + ' and download the ISO by hand,',
            "then place the Windows ISO (" + $script:WinIsoNaming + ") into $installersDir.",
            $script:ThirdPartyTip
        )
        return $false
    }
    $leaf = ($url.Split('?')[0].Split('/') | Where-Object { $_ } | Select-Object -Last 1)
    if (-not $leaf -or $leaf -notmatch '\.iso$') { $leaf = 'Win11.iso' }
    if ($leaf -notmatch '^Win') { $leaf = 'Win11_' + $leaf }
    Write-Warning 'Microsoft links expire, so the Windows ISO is kept without hash verification.'
    return (Save-VerifiedFile -Url $url -OutFile (Join-Path $installersDir $leaf) -Name 'Windows 11 ISO')
}

# Downloads the tiny11builder release zip (verified) plus the legacy
# tiny11maker.ps1 build script, then runs the privileged build: mount the
# official ISO, run the maker, move tiny11.iso into content\03-Installers\tiny11.
# Retry hints: MakerHintAdmin (maker download, normal shell), MakerHintSudo
# (no elevation, normal shell), MakerHintManual (full manual build steps, also
# the Invoke-SafeStep fallback; ISO name via -f). Never throws.
function Invoke-Tiny11Build {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Root, [switch]$Elevate, [switch]$CleanDownloads)
    $builderDir = Join-Path (Join-Path $Root $script:DirTools) $script:DirBuilder
    Initialize-Directory -Path $builderDir
    $release = Get-GitHubLatestAsset -Repo 'ntdevlabs/tiny11builder' -AssetPattern '^Tiny11Builder-.*-win-x64\.zip$' -HashSuffix '.sha256'
    if (-not $release) { return $false }
    $builderManual = @(
        'Download the builder by hand from ' + $script:Tiny11BuilderReleasesUrl + ', run its app from an elevated shell, and save the resulting ISO as content\03-Installers\tiny11\tiny11.iso.'
    )
    if (-not $release.HashUrl) {
        Write-Failure -Name 'Tiny11 builder' -Detail 'Release has no published .sha256 sidecar.' -Manual $builderManual
        return $false
    }
    try {
        $hashText = Invoke-WebText -Uri $release.HashUrl
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name 'Tiny11 builder' -Detail "Hash download failed: $detail" -Manual $builderManual
        return $false
    }
    $expected = Find-HashInChecksumText -Text "$hashText" -FileName $release.Name
    if (-not $expected) {
        Write-Failure -Name 'Tiny11 builder' -Detail "No checksum entry for $($release.Name)." -Manual $builderManual
        return $false
    }
    $zipPath = Join-Path $builderDir $release.Name
    if (-not (Save-VerifiedFile -Url $release.ZipUrl -OutFile $zipPath -ExpectedHash $expected -Name 'Tiny11 builder')) { return $false }
    if ($PSCmdlet.ShouldProcess($builderDir, "Extract $($release.Name)")) {
        Expand-Archive -LiteralPath $zipPath -DestinationPath $builderDir -Force
        $script:VerifiedHashes[$zipPath] = $expected
    }
    if ($CleanDownloads -and -not $WhatIfPreference -and $PSCmdlet.ShouldProcess($zipPath, 'Remove Tiny11 zip')) {
        Remove-Item -LiteralPath $zipPath -Force
    }
    # The release zip ships the WinUI app; the scripted build uses the legacy
    # maker script from the same repo branch (no published hash for it).
    $makerPath = Join-Path $builderDir $script:FileMaker
    if (-not (Test-Path -LiteralPath $makerPath)) {
        if (-not $PSCmdlet.ShouldProcess($makerPath, "Download $($script:Tiny11MakerUrl)")) { return $true }
        Write-Warning 'tiny11maker.ps1 has no published hash; review it before the elevated build runs.'
        if (-not (Invoke-FileDownload -Url $script:Tiny11MakerUrl -OutFile $makerPath)) {
            $makerManual = if ($Elevate -and $script:UseSudo) {
                @(
                    "Save $($script:Tiny11MakerUrl) into $makerPath by hand.",
                    'Then re-run with -Elevate.'
                )
            } elseif (Test-IsAdministrator) {
                @(
                    'This shell is already elevated; run the manual steps below.',
                    ($script:MakerHintManual -f 'the official ISO')
                )
            } else {
                @(
                    "Save $($script:Tiny11MakerUrl) into $makerPath by hand.",
                    $script:MakerHintAdmin
                )
            }
            Write-Failure -Name 'Tiny11 builder' -Detail "tiny11maker.ps1 download failed." -Manual $makerManual
            return $false
        }
    }
    $installersDir = Join-Path (Join-Path $Root $script:DirContent) $script:DirInstallers
    $tiny11Dir = Join-Path $installersDir $script:DirTiny11
    Initialize-Directory -Path $tiny11Dir
    $finalIso = Join-Path $tiny11Dir $script:FileTiny11Iso
    if (Test-Path -LiteralPath $finalIso) {
        Write-Ok 'Skipped (present): tiny11.iso'
        $script:Results += [pscustomobject]@{ Name = 'Tiny11 ISO'; Status = 'Skipped'; Detail = 'present' }
        return $true
    }
    $official = Find-WindowsIso -InstallersDir $installersDir
    if ($official.Count -eq 0) {
        Write-Failure -Name 'Tiny11 ISO' -Detail 'No official Windows ISO to build from.' -Manual @(
            'Place the official Windows ISO (' + $script:WinIsoNaming + ') into 03-Installers first (Fido step above), then re-run.'
        )
        return $false
    }
    if (-not ($Elevate -and $script:UseSudo)) {
        $skipDetail = 'Privileged build skipped: no elevation.'
        $skipManual = @($script:MakerHintSudo, ($script:MakerHintManual -f $official[0].Name))
        if (Test-IsAdministrator) {
            $skipDetail = 'Scripted build skipped: sudo is not used from an elevated shell.'
            $skipManual = @(
                'This shell is already elevated; run the manual steps below.',
                ($script:MakerHintManual -f $official[0].Name)
            )
        }
        Write-Failure -Name 'Tiny11 ISO' -Detail $skipDetail -Manual $skipManual
        return $false
    }
    if (-not $PSCmdlet.ShouldProcess($finalIso, 'Mount official ISO and run tiny11maker.ps1 elevated')) { return $true }
    # Pre-stage autounattend.xml next to the maker: the script fetches it from a
    # deleted 'main' branch (404) when absent, and deletes it when it finishes.
    $answerPath = Join-Path $builderDir $script:FileAnswer
    if (-not (Test-Path -LiteralPath $answerPath)) {
        if (-not (Invoke-FileDownload -Url $script:Tiny11AnswerUrl -OutFile $answerPath)) {
            Write-Failure -Name 'Tiny11 ISO' -Detail 'autounattend.xml download failed.' -Manual @(
                "Save $($script:Tiny11AnswerUrl) into $answerPath by hand, then re-run."
            )
            return $false
        }
    }
    # Pre-stage oscdimg.exe the same way: the maker downloads it with
    # Invoke-WebRequest (no timeout) when neither the ADK nor the local copy
    # exists, which can stall the elevated child forever. The maker deletes
    # it when it finishes, so re-stage it on every run.
    $oscdimgPath = Join-Path $builderDir $script:FileOscdimg
    $adkOscdimg = 'C:\Program Files (x86)\Windows Kits\10\Assessment and Deployment Kit\Deployment Tools\x64\Oscdimg\oscdimg.exe'
    if (-not (Test-Path -LiteralPath $adkOscdimg) -and -not (Test-Path -LiteralPath $oscdimgPath)) {
        if (-not (Invoke-FileDownload -Url $script:OscdimgUrl -OutFile $oscdimgPath)) {
            Write-Failure -Name 'Tiny11 ISO' -Detail 'oscdimg.exe download failed.' -Manual @(
                "Save $($script:OscdimgUrl) into $oscdimgPath by hand, then re-run."
            )
            return $false
        }
    }
    $scratchLetter = ([IO.Path]::GetPathRoot($Root)).Substring(0, 1).ToUpperInvariant()
    $escapedIso = ($official[0].FullName).Replace("'", "''")
    $escapedMaker = ($makerPath).Replace("'", "''")
    $escapedFinal = ($finalIso).Replace("'", "''")
    # The child must NOT use 'Stop': the maker depends on non-terminating errors
    # (absent install.esd, already-removed packages, reg edits). 'Continue' keeps
    # the builder's own error tolerance; the try/catch here still reports failure.
    # Read-Host is shadowed so the two interactive prompts cannot hang or loop:
    # the image-index prompt gets the computed Pro index, everything else gets ''.
    # Unloads the five maker hives first so a re-run never edits a stale mount.
$buildText = @"
`$ErrorActionPreference = 'Continue'
foreach (`$hive in @('zCOMPONENTS','zDEFAULT','zNTUSER','zSOFTWARE','zSYSTEM')) {
    & reg unload "HKLM\`$hive" 2>`$null
}
function global:Read-Host([string]`$Prompt) {
    if (`$Prompt -match 'image index') {
        `$media = `$isoLetter + ':\sources\install.wim'
        if (-not (Test-Path -LiteralPath `$media)) { `$media = `$isoLetter + ':\sources\install.esd' }
        `$images = @(Get-WindowsImage -ImagePath `$media -ErrorAction SilentlyContinue)
        `$pick = @(`$images | Where-Object { `$_.ImageName -match 'Pro' }) | Select-Object -First 1
        if (-not `$pick) { `$pick = `$images | Select-Object -First 1 }
        if (`$pick) { return "`$(`$pick.ImageIndex)" }
    }
    return ''
}
`$isoImage = Mount-DiskImage -ImagePath '$escapedIso' -PassThru
`$isoLetter = (`$isoImage | Get-Volume).DriveLetter
try {
    & '$escapedMaker' -ISO `$isoLetter -SCRATCH $scratchLetter
} finally {
    Remove-Item 'function:Read-Host' -ErrorAction SilentlyContinue
    Dismount-DiskImage -ImagePath '$escapedIso' -ErrorAction SilentlyContinue
}
Move-Item -LiteralPath (Join-Path (Split-Path -LiteralPath '$escapedMaker') 'tiny11.iso') -Destination '$escapedFinal' -Force
"@
    try {
        Invoke-Elevated ([scriptblock]::Create($buildText))
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name 'Tiny11 ISO' -Detail "Elevated build failed: $detail" -Manual @(
            ($script:MakerHintManual -f $official[0].Name)
        )
        return $false
    }
    if (-not (Test-Path -LiteralPath $finalIso)) {
        Write-Failure -Name 'Tiny11 ISO' -Detail 'Build finished without producing tiny11.iso.' -Manual @(
            ($script:MakerHintManual -f $official[0].Name)
        )
        return $false
    }
    Write-Ok 'Built: tiny11.iso'
    $script:Results += [pscustomobject]@{ Name = 'Tiny11 ISO'; Status = 'Downloaded'; Detail = 'built from official ISO' }
    return $true
}

# -----------------------------------------------------------------------------
# Orchestration.
# -----------------------------------------------------------------------------

# Prints the planned file set without touching the network or disk.
function Write-PlanTable {
    param([string]$NetbootArch = 'x64', [string]$MintHwe = 'None')
    Write-Section 'Planned recovery file set (WhatIf: nothing downloaded)'
    Write-Detail 'Tools: latest Ventoy Windows zip, latest Rufus portable, Fido.ps1, tiny11builder x64 zip + tiny11maker.ps1'
    Write-Detail 'copyparty: latest GitHub release, sfx.py + exe under content\04-etc\copyparty\.'
    Write-Detail 'ImgBurn: official 2.5.8.0 installer, extracted into content\04-etc\imgburn\bin\.'
    Write-Detail 'Go 1.27.5 and Node.js LTS 26.15.1: Windows ZIP plus Linux tar.gz under 04-etc.'
    Write-Detail "static cURL $($script:StaticCurlTag): Windows x64/ARM64 and Linux x64/arm64 .tar.xz archives under 04-etc; nothing is extracted here (Windows tar.exe or 7za, Linux tar with xz or BusyBox, open them)."
    Write-Detail 'Network diagnostics: MTR 0.97 (Linux and Windows x64), testssl.sh 3.2.5 (Linux Bash) and Nmap 7.993 (Linux x64 and Windows installer).'
    Write-Detail "BusyBox $($script:BusyboxVersion): static Linux x86_64 and aarch64 .tar.gz archives from thejjw/busybox-static; unpack with tar and gzip to read .tar.xz without system xz."
    Write-Detail "Microsoft Edit $($script:EditVersion): Windows x64 ZIP and Linux x64 GNU tarball under 04-etc (no installer)."
    Write-Detail "tmux $($script:TmuxVersion): official static Linux x64 tarball from tmux/tmux-builds under 04-etc."
    Write-Detail "btop $($script:BtopVersion): official static Linux x64 tarball from aristocratos/btop under 04-etc (no GPU support in static build)."
    Write-Detail "eza $($script:EzaVersion): Windows x64 ZIP and static Linux x64 musl tarball under 04-etc (no installer)."
    Write-Detail "ripgrep $($script:RipgrepVersion): Windows x64 MSVC ZIP and static Linux x64 musl tarball under 04-etc (with .sha256 sidecars)."
    Write-Detail "bat $($script:BatVersion): Windows x64 MSVC ZIP and static Linux x64 musl tarball under 04-etc (no installer)."
    Write-Detail "aria2 $($script:Aria2Version): official Windows x64 ZIP (native Windows TLS, no CA bundle; TLSv1.3 unsupported) and static Linux x64 musl tarball from thejjw/aria2-static (OpenSSL 3.5.10; legacy provider patch means RC4 BitTorrent MSE unavailable; includes ca-certificates.crt) under 04-etc."
    Write-Detail "aria2-next ${script:Aria2NextVersion}: Windows and Linux x64 and ARM64 executables with shared SHA-256 list under 04-etc\aria2-next."
    Write-Detail "jq $($script:JqVersion): official Windows x64 and static Linux x64 executables with sha256sum.txt sidecar under 04-etc."
    Write-Detail "ShellCheck $($script:ShellCheckVersion): official Windows x64 ZIP and static Linux x64 tar.gz under 04-etc."
    Write-Detail "lynx $($script:LynxVersion): static Linux x64 musl tarball from thejjw/lynx-static under 04-etc (upstream 2.9.3 source only; includes lynx.cfg and run-lynx wrapper; raw binary needs -cfg or LYNX_CFG)."
    Write-Detail "cmatrix $($script:CMatrixVersion): third-party StaticHub static Linux x64 binary under 04-etc (upstream source only)."
    Write-Detail "bubblewrap $($script:BwrapVersion): static Linux x64 musl tarball from thejjw/bubblewrap-static under 04-etc (upstream 0.13.1 source only; requires userns; setuid mode removed upstream in v0.12.0)."
    Write-Detail "zstd $($script:ZstdVersion): official Windows x64 ZIP and static Linux x64 musl tarball from thejjw/zstd-static under 04-etc."
    Write-Detail 'TigerVNC viewer/Linux server and UltraVNC Windows server/viewer under 04-etc.'
    Write-Detail "Firefox ESR: latest en-US win64 resolved live; pinned $($script:FirefoxFallbackVersion) fallback if metadata/checksum lookup fails."
    Write-Detail ("llamafile {0}: stock engine, patched Qwen4 engine, Bonsai-8B (default), LFM3-VL-2B (small vision), Gemma 4 E4B (mid-size), Ternary Bonsai 2.5 27B, and Qwen4-35B-A3B (large) model bundles, CUDA/Vulkan/ROCm GPU backends under content\04-etc\{1}\ (Hugging Face commits {2}, {3}, {4}, and {5})." -f $script:LlamaFileVersion, $script:DirLlamaFile, $script:LlamaFileRevision.Substring(0, 7), $script:LlamaFileQwen4Revision.Substring(0, 7), $script:LlamaFileBonsai25Revision.Substring(0, 7), $script:LlamaFileLfmRevision.Substring(0, 7))
    Write-Detail ("pi {0}: coding agent for Windows x64 (ZIP) and Linux x64 (tar.gz) with the release SHA256SUMS sidecar under content\04-etc\{1}\, plus generated {2}, {3}, {4}, and {5}." -f $script:PiVersion, $script:DirPi, $script:FilePiHelperPs1, $script:FilePiHelperCmd, $script:FilePiHelperSh, $script:FilePiModelsExample)
    Write-Detail "libarchive: bsdtar, bsdcpio, bsdunzip, and bsdcat for Windows from the project's own CI (latest release commit; the latest green master run only when that artifact has expired and nothing is installed); needs GH_TOKEN."
    Write-Detail "VC++ Redistributable: latest v14 x64 and x86 installers from Microsoft's permalinks (SHA-256 read from the redirect, Authenticode-checked)."
    Write-Detail 'Windows 11 ISO resolved live through Fido; Tiny11 built from it with -Elevate.'
    $rows = Get-RecoveryCatalog | Where-Object {
        (($_.NetbootVariant -eq '') -or ($_.NetbootVariant -eq $NetbootArch)) -and
        (($_.MintHwe -eq '') -or ($_.MintHwe -eq $MintHwe))
    }
    foreach ($row in $rows) {
        Write-Host ("  {0,-28} {1,-42} {2}" -f $row.Category, $row.FileName, $row.SizeNote)
    }
}
# Writes a maintained text block to the tree (BOMless UTF-8, CRLF endings).
# Runs under ShouldProcess so -WhatIf writes nothing. Never throws.
function Write-ReadmeFile {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Path, [string]$Text)
    if (-not $PSCmdlet.ShouldProcess($Path, 'Write readme')) { return }
    try {
        [IO.File]::WriteAllText($Path, ($Text -replace "`r`n", "`n").Replace("`n", "`r`n"), [Text.UTF8Encoding]::new($false))
    } catch {
        $detail = if ($_.Exception) { $_.Exception.Message } else { "$_" }
        Write-Failure -Name (Split-Path -Leaf $Path) -Detail "Readme write failed: $detail" -Manual @(
            "Create $Path by hand; the tree works without it."
        )
    }
}

# Prints the summary table plus the consolidated manual-retry block. Returns
# 1 when any failure was recorded, else 0.
function Write-Summary {
    Write-Section 'Summary'
    $downloaded = @($script:Results | Where-Object { $_.Status -eq 'Downloaded' }).Count
    $skipped = @($script:Results | Where-Object { $_.Status -eq 'Skipped' }).Count
    $failed = @($script:Results | Where-Object { $_.Status -eq 'Failed' }).Count
    Write-Host ("  Downloaded: {0}   Skipped (verified): {1}   Failed: {2}" -f $downloaded, $skipped, $failed)
    foreach ($entry in ($script:Results | Where-Object { $_.Status -eq 'Failed' })) {
        Write-Host "  FAILED: $($entry.Name) -- $($entry.Detail)" -ForegroundColor Red
    }
    if ($script:Failures.Count -eq 0) {
        Write-Ok 'All entries ready.'
        return 0
    }
    Write-Host ''
    Write-Host 'Manual retry for the failed entries:' -ForegroundColor Yellow
    foreach ($failure in $script:Failures) {
        Write-Host "  * $($failure.Name)" -ForegroundColor Yellow
        foreach ($line in ($failure.Manual -split "`n")) {
            if ($line) { Write-Host "    $line" -ForegroundColor Yellow }
        }
    }
    return 1
}

# Reject aliases, traversal, streams and links before hashing or deleting.
# A missing leaf is normal after a manual cleanup or an interrupted prune.
function Test-ManagedFile([string]$Root, [string]$Relative) {
    $path = $Root
    if ([IO.File]::GetAttributes($path) -band [IO.FileAttributes]::ReparsePoint) {
        throw [NotSupportedException]::new("Linked recovery root: $path")
    }
    foreach ($part in ($Relative -split '\\')) {
        if ($part -match '[<>:"/|?*\x00-\x1f]|[. ]$|^(con|prn|aux|nul|com\d|lpt\d)(\.|$)' -or !$part) {
            throw "Invalid managed path: $Relative"
        }
        $path = [IO.Path]::Combine($path, $part)
        try { $attributes = [IO.File]::GetAttributes($path) }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { return $false }
        if ($attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw [NotSupportedException]::new("Linked managed path: $path")
        }
    }
    if ($attributes -band [IO.FileAttributes]::Directory) { throw "Expected a file: $path" }
    return $true
}

# Load the entire inventory before accepting any removal. Scope distinguishes
# optional variants and live releases from ordinary catalog retirements.
function Read-ManagedFiles([string]$Root, [string]$Relative) {
    $files = @{}
    if (-not (Test-ManagedFile $Root $Relative)) { return $files }
    $data = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText((Join-Path $Root $Relative))) -ErrorAction Stop
    if ($data.Version -ne 1 -or $data.Files -isnot [array]) { throw "Invalid inventory: $Relative" }
    foreach ($entry in $data.Files) {
        $name = $entry.Path
        if ($name -isnot [string] -or $files.ContainsKey($name) -or
            $entry.Hash -isnot [string] -or $entry.Hash -notmatch '\A[0-9a-f]{64}\z' -or
            $entry.Scope -isnot [string] -or $entry.Scope -notmatch '\A(catalog|netboot:x64|netboot:multi|mint:6\.17|mint:7\.0|firefox|ventoy|builder)\z') {
            throw "Invalid inventory entry in $Relative"
        }
        $allowed = switch ($entry.Scope) {
            'ventoy'  { '^ventoy\\ventoy-[^\\]+-windows\.zip$' }
            'builder' { '^tools\\tiny11builder\\Tiny11Builder-[^\\]+-win-x64\.zip$' }
            'firefox' { '^content\\04-etc\\firefox\\Firefox Setup [\d.]+esr\.exe$' }
            default   { '^content\\(01-Network|02-Rescue|03-Installers|04-etc\\[^\\]+)\\[^\\]+$' }
        }
        if ($name -notmatch $allowed -or $name -match '\\(README\.txt|Win11_.*\.iso|en-us_windows_11_.*\.iso|pi-local\..*|models\.example\.json)$') {
            throw "Unexpected managed path: $name"
        }
        if (Test-ManagedFile $Root $name) { $files[$name] = $entry }
    }
    return $files
}

# Stage beside the destination. Never truncate the last good inventory.
function Write-ManagedFiles([string]$Path, [hashtable]$Files) {
    $data = [ordered]@{ Version = 1; Files = @($Files.Values | Sort-Object Path) }
    $temp = "$Path.$([guid]::NewGuid()).tmp"
    try {
        [IO.File]::WriteAllText($temp, (ConvertTo-Json -InputObject $data -Depth 4), [Text.UTF8Encoding]::new($false))
        if ([IO.File]::Exists($Path)) { [IO.File]::Replace($temp, $Path, [NullString]::Value) }
        else { [IO.File]::Move($temp, $Path) }
    } finally {
        if ([IO.File]::Exists($temp)) { [IO.File]::Delete($temp) }
    }
}

# Merge verified downloads into the previous inventory. Absence from
# VerifiedHashes alone never implies retirement (optional rows, declined work).
function Update-ManagedFiles {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Root, [string]$NetbootArch = 'x64', [string]$MintHwe = 'None', [switch]$Prune)
    $relative = 'tools\managed-files.json'
    $manifest = [IO.Path]::Combine($Root, $relative)
    if ($WhatIfPreference -and -not [IO.Directory]::Exists($Root)) {
        # A missing folder is a new tree only if its volume is accessible.
        [void][IO.File]::GetAttributes([IO.Path]::GetPathRoot($Root))
        try { [void][IO.File]::GetAttributes($Root) }
        catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] {
            Write-Detail 'Prune: no recovery tree yet; the first run establishes the baseline.'
            return
        }
        throw "Not a recovery directory: $Root"
    }
    $files = Read-ManagedFiles $Root $relative
    $current = @{}
    $active = @{ catalog = $true; "netboot:$NetbootArch" = $true; "mint:$MintHwe" = $true }
    $complete = $true
    foreach ($row in Get-RecoveryCatalog) {
        $dir = Join-Path $script:DirContent $row.Category
        $name = Join-Path $dir $row.FileName
        $current[$name] = $true
        if ($row.SidecarName) { $current[(Join-Path $dir $row.SidecarName)] = $true }
        $scope = if ($row.NetbootVariant) { "netboot:$($row.NetbootVariant)" }
                 elseif ($row.MintHwe) { "mint:$($row.MintHwe)" } else { 'catalog' }
        if ($WhatIfPreference -or !$active[$scope]) { continue }
        $path = Join-Path $Root $name
        $hash = $script:VerifiedHashes[$path]
        if (!$hash -or -not (Test-ManagedFile $Root $name)) { $complete = $false; continue }
        $files[$name] = [pscustomobject]@{ Path = $name; Hash = $hash; Scope = $scope }
        if ($script:Sidecars[$path]) {
            $sidecar = Join-Path $dir $script:Sidecars[$path]
            # A shared checksum list can contain local additions. Never adopt
            # a changed sidecar merely because it still lists a valid digest.
            $sidecarPath = Join-Path $Root $sidecar
            $digest = $script:VerifiedHashes[$sidecarPath]
            if (($digest -or !$files.ContainsKey($sidecar)) -and (Test-ManagedFile $Root $sidecar)) {
                if (!$digest) { $digest = (Get-FileHash -LiteralPath $sidecarPath -Algorithm SHA256 -ErrorAction Stop).Hash }
                $files[$sidecar] = [pscustomobject]@{ Path = $sidecar; Hash = $digest; Scope = $scope }
            }
        }
    }
    if ($WhatIfPreference) {
        Write-Detail 'Prune preview: catalog only; Firefox, Ventoy and Tiny11 builder versions require a live run.'
    } else {
        # Preserve new verified hashes (especially replaced sidecars) even
        # when another step failed. Keep all previous retirement candidates.
        if ($Prune -and (!$complete -or $script:Failures.Count)) {
            Write-Detail 'Skipping pruning: preparation failed or verification was incomplete.'
            $Prune = $false
        }
        $prefix = $Root.TrimEnd('\') + '\'
        foreach ($path in $script:VerifiedHashes.Keys) {
            if (!$path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { continue }
            $name = $path.Substring($prefix.Length)
            if ($name -like 'ventoy\ventoy-*-windows.zip') { $scope = 'ventoy' }
            elseif ($name -like 'tools\tiny11builder\Tiny11Builder-*-win-x64.zip') { $scope = 'builder' }
            elseif ($script:FirefoxRelease -and $path -eq $script:FirefoxRelease.OutFile) { $scope = 'firefox' }
            else { continue }
            # Verified, installed ZIPs may already be gone under -CleanDownloads.
            if ($scope -ne 'firefox') { $active[$scope] = $true }
            if (-not (Test-ManagedFile $Root $name)) { continue }
            if ($scope -eq 'firefox' -and $script:FirefoxRelease.Source -eq 'live') { $active[$scope] = $true }
            $current[$name] = $true
            $files[$name] = [pscustomobject]@{ Path = $name; Hash = $script:VerifiedHashes[$path]; Scope = $scope }
        }
    }
    if (!$WhatIfPreference -and !$PSCmdlet.ShouldProcess($manifest, 'Update verified download inventory')) { return }
    $removed = 0
    $eligible = 0
    if ($Prune) {
        foreach ($name in @($files.Keys)) {
            $entry = $files[$name]
            if ($current[$name] -or !$active[$entry.Scope]) { continue }
            $path = Join-Path $Root $name
            try {
                if (-not (Test-ManagedFile $Root $name)) { continue }
                # Windows PowerShell 5.1 suppresses Get-FileHash's ProviderPath
                # lookup under script-wide -WhatIf. Hash the read-only stream.
                $stream = [IO.File]::OpenRead($path)
                try { $actual = (Get-FileHash -InputStream $stream -Algorithm SHA256 -ErrorAction Stop).Hash }
                finally { $stream.Dispose() }
                if ($actual -ne $entry.Hash) {
                    Write-Detail "Keeping modified file: $name"
                    continue
                }
                $eligible++
                if ($PSCmdlet.ShouldProcess($path, 'Prune obsolete verified download')) {
                    [IO.File]::Delete($path)
                    $files.Remove($name)
                    Write-Detail "Pruned: $name"
                    $removed++
                }
            } catch {
                Write-Failure -Name "Prune $name" -Detail $_.Exception.Message -Manual @(
                    "Close programs using $path, check permissions and read-only attributes, then re-run with -Prune."
                )
            }
        }
        if ($WhatIfPreference) { Write-Detail "Would prune: $eligible file(s)." }
        else { Write-Detail "Pruned: $removed file(s)." }
    }
    if (!$WhatIfPreference) {
        Write-ManagedFiles $manifest $files
        Write-Detail "Inventory: $($files.Count) managed files in $manifest"
    }
}

# Main flow: folders, Ventoy, Rufus/Fido, catalog ISOs, Windows ISO, Tiny11.
# Returns the process exit code (0 clean, 1 with failures). Never throws out.
function Invoke-PreparePcRecovery {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$Root = (Join-Path $env:USERPROFILE 'Tools\pc-recovery'),
        [string]$NetbootArch = 'x64',
        [string]$MintHwe = 'None',
        [switch]$CleanDownloads,
        [switch]$Prune,
        [switch]$SkipTiny11,
        [switch]$Elevate
    )
    $savedEncoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.Encoding]::UTF8
        $inventoryHint = 'Check tools\managed-files.json, permissions and links. Restore a trusted inventory or move it aside to start a fresh baseline, then re-run.'
        if (-not $PSCmdlet.ShouldProcess($Root, 'Download and verify the recovery USB file set')) {
            Write-PlanTable -NetbootArch $NetbootArch -MintHwe $MintHwe
            if ($Prune -and $WhatIfPreference) {
                $priorFailures = $script:Failures.Count
                try {
                    $previewRoot = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Root)
                    Update-ManagedFiles -Root $previewRoot -NetbootArch $NetbootArch -MintHwe $MintHwe -Prune -WhatIf
                } catch {
                    Write-Failure -Name 'Prune preview' -Detail $_.Exception.Message -Manual @('Check that the destination is connected and its inventory is readable, then retry -Prune -WhatIf.')
                    return 1
                }
                if ($script:Failures.Count -gt $priorFailures) { return 1 }
            }
            return 0
        }
        $Root = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Root)
        Write-Section "Preparing recovery files in $Root"
        $runStartedUtc = Get-UtcStamp
        $writtenUtc = Get-UtcStamp
        $script:VerifiedHashes = @{}
        $script:Sidecars = @{}
        $script:CopypartyRows = @()
        $script:FirefoxRelease = $null
        $script:FirefoxResolved = $null
        $script:LibarchiveBuild = $null
        $script:SignedFiles = @{}
        Initialize-ElevationState -Elevate:$Elevate
        Initialize-Directory -Path $Root
        Initialize-Directory -Path (Join-Path $Root $script:DirTools)
        Initialize-Directory -Path (Join-Path $Root $script:DirVentoy)
        Initialize-Directory -Path (Join-Path (Join-Path $Root $script:DirContent) '01-Network')
        Initialize-Directory -Path (Join-Path (Join-Path $Root $script:DirContent) '02-Rescue')
        Initialize-Directory -Path (Join-Path (Join-Path $Root $script:DirContent) '03-Installers')
        Initialize-Directory -Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc')
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCopyparty)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirPython)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirSevenZip)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirSysinternals)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirPutty)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirWinScp)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCyberduck)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirTabby)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirMotty)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirGolang)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirNodeJs)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirTigerVnc)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirUltraVnc)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirImgBurn)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirImgBurn) 'bin')
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirFirefox)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirFonts)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirLlamaFile)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirPi)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirLibarchive)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirVcRedist)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCurl)
        $networkRoot = Join-Path (Join-Path $Root $script:DirContent) '04-etc'
        $mtrDir = Join-Path $networkRoot 'mtr'
        Initialize-Directory -Path $mtrDir
        $mtrHeader = Get-ReadmeHeader -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc -Package 'MTR (Linux and Windows x86-64)' -Version '0.97' -Released 'thejjw builds v0.97-1 and v0.97-1-windows' -Source 'https://github.com/thejjw/mtr-static/releases' -Trust 'Pinned SHA-256 from the thejjw release; see INTEGRITY'
        $mtrBody = @(
            'Extract the archive to a Linux filesystem and use run-mtr. Keep mtr-packet beside the launcher. The packet helper needs raw socket privileges. Run with sudo for a one-off report if needed. On Windows, extract the ZIP and use run-mtr.cmd --report 127.0.0.1 for an ICMP loopback report. Keep the helper and DLLs together.'
            ''
            'INTEGRITY'
            '  The SHA-256 values are pinned from the thejjw/mtr-static release assets'
            '  and compared with the release SHA256SUMS; ..\..\README.txt records the'
            '  verified values. Check by hand:'
            '    Get-FileHash .\mtr-0.97-windows-x64.zip -Algorithm SHA256'
            '    sha256sum ./mtr-0.97-x86_64-linux-musl.tar.gz'
        ) -join "`r`n"
        Write-ReadmeFile -Path (Join-Path $mtrDir $script:FileReadme) -Text ($mtrHeader + "`r`n`r`n" + $mtrBody)
        $testsslDir = Join-Path $networkRoot 'testssl'
        $nmapDir = Join-Path $networkRoot 'nmap'
        Initialize-Directory -Path $testsslDir
        Initialize-Directory -Path $nmapDir
        $testsslHeader = Get-ReadmeHeader -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc -Package 'testssl.sh (Linux)' -Version '3.2.5' -Released '2026-11-04' -Source 'https://github.com/testssl/testssl.sh/releases/tag/v3.2.5' -Trust 'First-download SHA-256 pin of the release commit archive; see INTEGRITY'
        $testsslBody = @(
            'testssl.sh 3.2.5 (Linux). Extract testssl.sh-3.2.5.tar.gz to a Linux filesystem. From the extracted directory, run bash testssl.sh --help. Keep the full distribution together. Use a regular ps implementation and a DNS lookup utility (dig, host, drill, or nslookup).'
            ''
            'INTEGRITY'
            '  SHA-256 is a first-download pin of the release commit archive (GitHub'
            '  codeload tar.gz for the v3.2.5 tag commit), not a publisher-signed'
            '  checksum; ..\..\README.txt records the verified value. Check by hand:'
            '    sha256sum ./testssl.sh-3.2.5.tar.gz'
        ) -join "`r`n"
        Write-ReadmeFile -Path (Join-Path $testsslDir $script:FileReadme) -Text ($testsslHeader + "`r`n`r`n" + $testsslBody)
        $nmapHeader = Get-ReadmeHeader -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc -Package 'Nmap (Linux x86-64 and Windows)' -Version '7.993' -Released 'Upstream 7.993 and thejjw build v7.993-1' -Source 'https://nmap.org/download.html and https://github.com/thejjw/nmap-static/releases/tag/v7.993-1' -Trust 'Pinned release SHA-256; Authenticode on the Windows installer; see INTEGRITY'
        $nmapBody = @(
            'Linux: extract the x86-64 tarball to a Linux filesystem. Use run-nmap to locate the included data. Ncat and Nping are under usr/bin. For Ncat TLS verification with the supplied CA file, pass --ssl-trustfile with the extracted usr/share/ncat/ca-bundle.crt path. Windows: run nmap-7.993-setup.exe to install Nmap. The upstream setup includes Npcap and Zenmap. Obtain upstream permission before redistributing media containing this installer.'
            ''
            'INTEGRITY'
            '  The Linux tarball is pinned from the thejjw/nmap-static release asset'
            '  digest (compare with its release SHA256SUMS). The Windows installer is'
            '  pinned from nmap.org''s digest file and carries an Authenticode'
            '  signature from Nmap Software LLC. ..\..\README.txt records the verified'
            '  SHA-256 values. Check by hand:'
            '    sha256sum ./nmap-7.993-x86_64-linux-musl.tar.gz'
            '    Get-FileHash .\nmap-7.993-setup.exe -Algorithm SHA256'
            '    Get-AuthenticodeSignature .\nmap-7.993-setup.exe'
            '  Upstream Windows digest: https://nmap.org/dist/sigs/nmap-7.993-setup.exe.digest.txt'
        ) -join "`r`n"
        Write-ReadmeFile -Path (Join-Path $nmapDir $script:FileReadme) -Text ($nmapHeader + "`r`n`r`n" + $nmapBody)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirBusybox)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirEdit)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirTmux)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirBtop)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirEza)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirRipgrep)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirBat)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirAria2)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirAria2Next)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirJq)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirShellCheck)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirLynx)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCMatrix)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirBwrap)
        Initialize-Directory -Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirZstd)
        Write-ReadmeFile -Path (Join-Path $Root $script:FileReadme) -Text (Get-RootReadmeText -WrittenUtc $writtenUtc -RunStartedUtc $runStartedUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirPython) $script:FileReadme) -Text (Get-PythonReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirSevenZip) $script:FileReadme) -Text (Get-SevenZipReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirSysinternals) $script:FileReadme) -Text (Get-SysinternalsReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirPutty) $script:FileReadme) -Text (Get-PuttyReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirWinScp) $script:FileReadme) -Text (Get-WinScpReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCyberduck) $script:FileReadme) -Text (Get-CyberduckReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirTabby) $script:FileReadme) -Text (Get-TabbyReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirMotty) $script:FileReadme) -Text (Get-MottyReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirGolang) $script:FileReadme) -Text (Get-GoReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirNodeJs) $script:FileReadme) -Text (Get-NodeReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCurl) $script:FileReadme) -Text (Get-CurlReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirBusybox) $script:FileReadme) -Text (Get-BusyboxReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirTigerVnc) $script:FileReadme) -Text (Get-TigerVncReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirUltraVnc) $script:FileReadme) -Text (Get-UltraVncReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirImgBurn) $script:FileReadme) -Text (Get-ImgBurnReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirFonts) $script:FileReadme) -Text (Get-FontsReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirLlamaFile) $script:FileReadme) -Text (Get-LlamaFileReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        $piTopicDir = Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirPi
        Write-ReadmeFile -Path (Join-Path $piTopicDir $script:FileReadme) -Text (Get-PiReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-PiHelperFiles -TopicDir $piTopicDir | Out-Null
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirEdit) $script:FileReadme) -Text (Get-EditReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirTmux) $script:FileReadme) -Text (Get-TmuxReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirBtop) $script:FileReadme) -Text (Get-BtopReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirEza) $script:FileReadme) -Text (Get-EzaReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirRipgrep) $script:FileReadme) -Text (Get-RipgrepReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirBat) $script:FileReadme) -Text (Get-BatReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirAria2) $script:FileReadme) -Text (Get-Aria2ReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirAria2Next) $script:FileReadme) -Text (Get-Aria2NextReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirJq) $script:FileReadme) -Text (Get-JqReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirShellCheck) $script:FileReadme) -Text (Get-ShellCheckReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirLynx) $script:FileReadme) -Text (Get-LynxReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCMatrix) $script:FileReadme) -Text (Get-CMatrixReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirBwrap) $script:FileReadme) -Text (Get-BwrapReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirZstd) $script:FileReadme) -Text (Get-ZstdReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        # Provisional sheets so live topics still have documentation if the
        # run is interrupted before their downloads. Never replace a sheet from
        # an earlier run; the post-step writes refresh them on success.
        $cpReadmePath = Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCopyparty) $script:FileReadme
        $ffReadmePath = Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirFirefox) $script:FileReadme
        if (-not (Test-Path -LiteralPath $cpReadmePath)) {
            Write-ReadmeFile -Path $cpReadmePath -Text (Get-CopypartyReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        }
        if (-not (Test-Path -LiteralPath $ffReadmePath)) {
            Write-ReadmeFile -Path $ffReadmePath -Text (Get-FirefoxReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        }
        $laReadmePath = Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirLibarchive) $script:FileReadme
        if (-not (Test-Path -LiteralPath $laReadmePath)) {
            Write-ReadmeFile -Path $laReadmePath -Text (Get-LibarchiveReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        }
        $vrReadmePath = Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirVcRedist) $script:FileReadme
        if (-not (Test-Path -LiteralPath $vrReadmePath)) {
            Write-ReadmeFile -Path $vrReadmePath -Text (Get-VcRedistReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc $writtenUtc)
        }
        Write-Step 'Ventoy media tool'
        Invoke-SafeStep -Name 'Ventoy' -Manual @('See the failure message above for the manual Ventoy steps.') -Body {
            Install-Ventoy -Root $Root -CleanDownloads:$CleanDownloads | Out-Null
        }
        Write-Step 'Rufus portable + Fido'
        Invoke-SafeStep -Name 'Rufus + Fido' -Manual @($script:RufusReleasesHint) -Body {
            Save-RufusTools -Root $Root | Out-Null
        }
        Write-Step 'copyparty tools (04-etc)'
        Invoke-SafeStep -Name 'copyparty' -Manual @("Open $($script:CopypartyReleasesUrl) and place $($script:FileCopypartySfx) and $($script:FileCopypartyExe) into content\04-etc\copyparty\.") -Body {
            Save-CopypartyTools -Root $Root | Out-Null
        }
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCopyparty) $script:FileReadme) -Text (Get-CopypartyReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc (Get-UtcStamp))
        Write-Step 'Catalog ISOs (netboot first)'
        Save-CatalogContent -Root $Root -NetbootArch $NetbootArch -MintHwe $MintHwe
        Write-ReadmeFile -Path $vrReadmePath -Text (Get-VcRedistReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc (Get-UtcStamp))
        Write-Step 'ImgBurn portable (04-etc)'
        Invoke-SafeStep -Name 'ImgBurn' -Manual @('Place the ImgBurn payload files in content\04-etc\imgburn\bin\ by hand; the next run verifies them.') -Body {
            Install-ImgBurnPortable -Root $Root | Out-Null
        }
        Write-Step 'libarchive tools (04-etc)'
        Invoke-SafeStep -Name 'libarchive' -Manual @('Set GH_TOKEN (in PowerShell: $env:GH_TOKEN = gh auth token) and re-run; CI artifacts need a GitHub token. Windows 10 1803+ ships bsdtar as tar.exe meanwhile.') -Body {
            Install-LibarchiveTools -Root $Root | Out-Null
        }
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirLibarchive) $script:FileReadme) -Text (Get-LibarchiveReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc (Get-UtcStamp))
        Write-Step 'Firefox ESR (04-etc)'
        $firefoxFallback = New-FirefoxFallbackRelease
        $firefoxHint = 'Download the Firefox ESR en-US win64 installer from ' + $script:FirefoxReleasesUrl + '<version>/win64/en-US/ into content\04-etc\firefox\ and compare it with that release SHA256SUMS. Pinned fallback: ' + $firefoxFallback.Url + ' (SHA-256 ' + $script:FirefoxFallbackSha256 + ').'
        Invoke-SafeStep -Name 'Firefox ESR' -Manual @($firefoxHint) -Body {
            Save-FirefoxEsr -Root $Root | Out-Null
        }
        Write-ReadmeFile -Path (Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirFirefox) $script:FileReadme) -Text (Get-FirefoxReadmeText -RunStartedUtc $runStartedUtc -WrittenUtc (Get-UtcStamp))
        Write-Step 'Windows 11 ISO via Fido'
        Invoke-SafeStep -Name 'Windows 11 ISO' -Manual @('Open ' + $script:MsDownloadPage + ' and place the Windows ISO (' + $script:WinIsoNaming + ') into content\03-Installers\.') -Body {
            Get-WindowsIsoViaFido -Root $Root | Out-Null
        }
        if (-not $SkipTiny11) {
            Write-Step 'Tiny11 build'
            Invoke-SafeStep -Name 'Tiny11 ISO' -Manual @(($script:MakerHintManual -f 'the official ISO')) -Body {
                Invoke-Tiny11Build -Root $Root -Elevate:$Elevate -CleanDownloads:$CleanDownloads | Out-Null
            }
        } else {
            Write-Detail 'Tiny11 build skipped by -SkipTiny11.'
        }
        # Refresh the content readme: one block per selected catalog row (with
        # the on-disk hash when present), then the non-catalog entries
        # (copyparty, ImgBurn, Firefox ESR, Windows ISO, Tiny11) hashed the
        # same way, so the file is a self-contained verification sheet for the
        # real tree.
        $isoBlocks = Get-RecoveryCatalog | Where-Object {
            (($_.NetbootVariant -eq '') -or ($_.NetbootVariant -eq $NetbootArch)) -and
            (($_.MintHwe -eq '') -or ($_.MintHwe -eq $MintHwe))
        } | ForEach-Object { Format-IsoReadmeEntry -Row $_ -Root $Root }
        $copypartyDir = Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirCopyparty
        foreach ($cpName in @($script:FileCopypartySfx, $script:FileCopypartyExe)) {
            $cpRow = @($script:CopypartyRows | Where-Object { $_.FileName -eq $cpName }) | Select-Object -First 1
            $cpPath = Join-Path $copypartyDir $cpName
            if ($cpRow) {
                $isoBlocks += (Format-IsoReadmeEntry -Row $cpRow -Root $Root)
            } elseif (Test-Path -LiteralPath $cpPath) {
                $isoBlocks += (Format-ManualIsoReadmeEntry -Title "copyparty ($cpName, not verified this run)" -Path $cpPath -Folder (Join-Path '04-etc' $script:DirCopyparty) -Note 'Not verified against a GitHub asset digest this run; on-disk hash only.' -Root $Root)
            }
        }
        $isoBlocks += (Get-LibarchiveContentBlocks -Root $Root)
        $imgBurnBin = Join-Path (Join-Path (Join-Path (Join-Path $Root $script:DirContent) '04-etc') $script:DirImgBurn) 'bin'
        $imgBurnExe = Join-Path $imgBurnBin $script:FileImgBurnExe
        if ($script:VerifiedHashes.ContainsKey($imgBurnExe)) {
            $imgBurnRow = [pscustomobject]@{
                Name = 'ImgBurn portable'
                Category = (Join-Path '04-etc' (Join-Path $script:DirImgBurn 'bin'))
                FileName = $script:FileImgBurnExe
                Url = $script:ImgBurnUrl
                Hash = [string]$script:ImgBurnPayload[$script:FileImgBurnExe]
                HashKind = 'Pinned'
                Released = ('Version ' + $script:ImgBurnVersion + ', ' + $script:ImgBurnReleased + '.')
                SizeNote = 'About 2.6 MB.'
                About = 'Portable optical media burner and imager: ISO to CD/DVD/BD, disc to image, verify.'
                Check = 'Official imgburn.com download plus the pinned payload hash.'
            }
            $isoBlocks += (Format-IsoReadmeEntry -Row $imgBurnRow -Root $Root)
        } else {
            $isoBlocks += '== ImgBurn portable (not present) ==' + "`r`n" + 'Run the prep script again; the payload is extracted from the official installer.'
        }
        $firefoxIndex = $isoBlocks.Count
        $isoBlocks += (Get-FirefoxContentBlock -Root $Root)
        $installersDir = Join-Path (Join-Path $Root $script:DirContent) '03-Installers'
        $winIso = Find-WindowsIso -InstallersDir $installersDir | Select-Object -First 1
        if ($winIso) {
            $isoBlocks += (Format-ManualIsoReadmeEntry -Title 'Official Windows 11 ISO' -Path $winIso.FullName -Folder '03-Installers' -Note 'Kept as downloaded; Microsoft links expire, so no hash is pinned in the catalog.' -Root $Root)
        } else {
            $isoBlocks += '== Official Windows 11 ISO (not present) ==' + "`r`n" + 'Resolve via Fido or place Win11_*.iso / en-us_windows_11_*.iso by hand.'
        }
        $tinyIso = Join-Path (Join-Path $installersDir 'tiny11') $script:FileTiny11Iso
        if (Test-Path -LiteralPath $tinyIso) {
            $tinyNote = 'Built by tiny11builder (legacy tiny11maker.ps1 script) from the official ISO above. Removes bundled apps (Clipchamp, News, Weather, Xbox, Teams, Copilot hooks), Edge/WebView2 binaries, OneDrive setup, and sponsored tasks; keeps Windows Update, Defender, WinRE, the Store, and shared runtimes. Practical limits: some removals need a reinstall of that app from the Store or Winget (Edge: reinstall from microsoft.com if a web-dependent installer needs it); hardware-check bypasses are baked in, so in-place upgrades on unsupported PCs stay possible but are untested; no product key is injected -- activate with your own license. Full parity IS recoverable through Windows Update afterwards for anything still serviced, but removed provisioned apps do not come back on their own -- reinstall them explicitly. Always test-boot the ISO (VM or spare stick) before relying on it.'
            $isoBlocks += (Format-ManualIsoReadmeEntry -Title 'Tiny11 ISO (built locally)' -Path $tinyIso -Folder '03-Installers\tiny11' -Note $tinyNote -Root $Root)
        } else {
            $isoBlocks += '== Tiny11 ISO (not present) ==' + "`r`n" + 'Build with -Elevate once the official ISO is present.'
        }
        $contentWrittenUtc = Get-UtcStamp
        Write-ReadmeFile -Path (Join-Path (Join-Path $Root $script:DirContent) $script:FileReadme) -Text ((Get-ContentReadmeTemplate -WrittenUtc $contentWrittenUtc -RunStartedUtc $runStartedUtc) -f ($isoBlocks -join "`r`n`r`n"))
        Invoke-SafeStep -Name 'Download inventory' -Manual @($inventoryHint) -Body {
            try { Update-ManagedFiles -Root $Root -NetbootArch $NetbootArch -MintHwe $MintHwe -Prune:$Prune }
            catch [NotSupportedException] {
                if ($Prune) { throw }
                Write-Detail "Skipping inventory: $($_.Exception.Message)"
            }
        }
        # The Firefox block also lists other installers found on disk.
        if ($Prune -and $script:FirefoxRelease) {
            $block = Get-FirefoxContentBlock -Root $Root
            if ($block -ne $isoBlocks[$firefoxIndex]) {
                $isoBlocks[$firefoxIndex] = $block
                Write-ReadmeFile -Path (Join-Path (Join-Path $Root $script:DirContent) $script:FileReadme) -Text ((Get-ContentReadmeTemplate -WrittenUtc $contentWrittenUtc -RunStartedUtc $runStartedUtc) -f ($isoBlocks -join "`r`n`r`n"))
            }
        }
        return (Write-Summary)
    } finally {
        [Console]::OutputEncoding = $savedEncoding
    }
}

$script:Catalog = Get-RecoveryCatalog

if ($MyInvocation.InvocationName -ne '.') {
    exit (Invoke-PreparePcRecovery -Root $Root -NetbootArch $NetbootArch -MintHwe $MintHwe -CleanDownloads:$CleanDownloads -Prune:$Prune -SkipTiny11:$SkipTiny11 -Elevate:$Elevate)
}
