Describe 'Prepare-PcRecovery.ps1' {
    BeforeAll {
        # Load only the function definitions from the util script (no execution, no side effects).
        $scriptPath = Join-Path $PSScriptRoot '..\util\Prepare-PcRecovery\Prepare-PcRecovery.ps1'
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [ref]$tokens, [ref]$errors)
        if ($errors) { throw "Script contains parse errors: $($errors -join '; ')" }
        $functions = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)
        foreach ($function in $functions) { . ([scriptblock]::Create($function.Extent.Text)) }

        # Script-level state the helpers read; every path points into TestDrive.
        # Evaluate the script's own shared-name constant assignments (not stubs):
        # a mangled constant (e.g. self-assignment to $null) surfaces here.
        $constAssignments = $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -match '^\$script:(Dir|File|MsDownload|ThirdParty|WinIso|MakerHint|Tiny11BuilderReleasesUrl|VentoyReleasesUrl|Tiny11AnswerUrl|Tiny11MakerUrl|OscdimgUrl|Copyparty|Py|SevenZip|Putty|WinScp|Cyberduck|Tabby|ImgBurn|Firefox|Font|Go|Node|TigerVnc|UltraVnc|LlamaFile|Libarchive|VcRedist|StaticCurl|Busybox|Edit|Tmux|Btop|Eza|Ripgrep|Bat|Aria2|Jq|ShellCheck|Lynx|CMatrix|Bwrap|Zstd|Pi)' }, $false)
        if (-not $constAssignments) { throw 'No shared-name constants found in script.' }
        foreach ($assignment in $constAssignments) { . ([scriptblock]::Create($assignment.Extent.Text)) }
        $script:CurlExe = Join-Path $TestDrive 'curl.exe'
        $script:FidoUrl = 'https://example.invalid/Fido.ps1'
        $script:Tiny11MakerUrl = 'https://example.invalid/tiny11maker.ps1'
        $script:Tiny11AnswerUrl = 'https://example.invalid/autounattend.xml'
        $script:OscdimgUrl = 'https://example.invalid/oscdimg.exe'
        $script:MsDownloadPage = 'https://example.invalid/windows11'
        $script:ThirdPartyTip = 'TIP: example'
        $script:WinIsoNaming = 'Win11_*.iso'
        $script:VerifiedHashes = @{}
        # Lists only the catalog rows selected for the given switches (no downloads).
        function Select-CatalogFiles([string]$NetbootArch, [string]$MintHwe) {
            @(Get-RecoveryCatalog | Where-Object {
                (($_.NetbootVariant -eq '') -or ($_.NetbootVariant -eq $NetbootArch)) -and
                (($_.MintHwe -eq '') -or ($_.MintHwe -eq $MintHwe))
            } | Select-Object -ExpandProperty FileName)
        }

        # Resets recorded failures/results between tests.
        function Reset-State { $script:Failures = @(); $script:Results = @(); $script:UseSudo = $false; $script:VerifiedHashes = @{}; $script:Sidecars = @{}; $script:CopypartyRows = @(); $script:FirefoxRelease = $null; $script:FirefoxResolved = $null; $script:LibarchiveBuild = $null; $script:SignedFiles = @{} }
    }

    Context 'shared constants' {
        It 'defines every shared name with a real value (no self-assignment)' {
            $expected = @{
                DirTools = 'tools'; DirVentoy = 'ventoy'; DirContent = 'content'
                DirInstallers = '03-Installers'; DirTiny11 = 'tiny11'; DirBuilder = 'tiny11builder'; DirCopyparty = 'copyparty'; DirPython = 'python'
                FileVentoyExe = 'Ventoy2Disk.exe'; FileFido = 'Fido.ps1'; FileTiny11Iso = 'tiny11.iso'
                FileMaker = 'tiny11maker.ps1'; FileAnswer = 'autounattend.xml'; FileOscdimg = 'oscdimg.exe'
                FileFacts = 'filefacts.json'; FileReadme = 'README.txt'
                FileCopypartySfx = 'copyparty-sfx.py'; FileCopypartyExe = 'copyparty.exe'; FileCopypartyTag = '.release'
                PyVersion = '3.15.3'; FilePythonInstaller = 'python-3.15.3-amd64.exe'; FilePythonEmbed = 'python-3.15.3-embed-amd64.zip'
                DirSevenZip = '7zip'; SevenZipVersion = '26.06'; FileSevenZipInstaller = '7z2606-x64.exe'; FileSevenZipExtra = '7z2606-extra.7z'; FileSevenZipBootstrap = '7zr-2606.exe'
                DirPutty = 'putty'; PuttyVersion = '0.85'; FilePuttyZip = 'putty-0.85.zip'; FilePuttySums = 'putty-0.85-sha256sums.txt'
                DirWinScp = 'winscp'; WinScpVersion = '6.7.2'; FileWinScpPortable = 'WinSCP-6.7.2-Portable.zip'
                DirCyberduck = 'cyberduck'; CyberduckVersion = '9.7.0.46636'; FileCyberduckInstaller = 'Cyberduck-Installer-9.7.0.46636.exe'; FileCyberduckDuck = 'duck_9.7.0.46636_amd64.deb'; FileCyberduckDuckRpm = 'duck-9.7.0.46636-1.x86_64.rpm'
                DirTabby = 'tabby'; TabbyVersion = '1.0.238'; FileTabbyZip = 'tabby-1.0.238-portable-x64.zip'; FileTabbyDeb = 'tabby-1.0.238-linux-x64.deb'; FileTabbyRpm = 'tabby-1.0.238-linux-x64.rpm'
                DirGolang = 'golang'; GoVersion = '1.27.5'; GoReleased = '2026-12-08'; GoUrlBase = 'https://go.dev/dl/'; FileGoWindows = 'go1.27.5.windows-amd64.zip'; FileGoLinux = 'go1.27.5.linux-amd64.tar.gz'; GoWindowsSha256 = 'd32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847'; GoLinuxSha256 = '174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91'
                DirNodeJs = 'nodejs'; NodeVersion = '26.15.1'; NodeLtsName = 'Lithium'; NodeReleased = '2026-12-17'; NodeUrlBase = 'https://nodejs.org/dist/v26.15.1/'; NodeSumsUrl = 'https://nodejs.org/dist/v26.15.1/SHASUMS256.txt'; FileNodeWindows = 'node-v26.15.1-win-x64.zip'; FileNodeLinux = 'node-v26.15.1-linux-x64.tar.gz'; FileNodeSums = 'SHASUMS256-node-v26.15.1.txt'; NodeWindowsSha256 = 'd2547f11d5f9b9d227c73ae32ce7c47ea9acfdf1fe77421268909c5e0c37de1e'; NodeLinuxSha256 = '1866b4e5a0116e006cdffd40c32980429760613406df18fa5e8900efd0a662cd'
                DirTigerVnc = 'tigervnc'; TigerVncVersion = '1.16.2'; TigerVncReleased = '2026-03-26'; TigerVncUrlBase = 'https://sourceforge.net/projects/tigervnc/files/stable/1.16.2/'; FileTigerVncWindows = 'vncviewer64-1.16.2.exe'; FileTigerVncLinux = 'tigervnc-1.16.2.x86_64.tar.gz'; TigerVncViewerSha256 = '58396d99556026da6b906c9ed51ad6cb5c840cc3fb65e53653c52ca5a80bfad9'; TigerVncLinuxSha256 = '5b70c84baefc09a030cfc78315c34ccb55b2a0dde4092b7da67a1962c5f0dea6'
                DirUltraVnc = 'ultravnc'; UltraVncVersion = '1.8.3.4'; UltraVncReleased = '2026-11-24'; UltraVncUrlBase = 'https://uvnc.eu/download/1800/'; FileUltraVncZip = 'UltraVNC_1834.zip'; FileUltraVncInstaller = 'UltraVNC_1834_x64_Setup.exe'; UltraVncZipSha256 = '9d38bde8c23af5950809948c06910e05fbfc908bd9593118dea060e74470a323'; UltraVncInstallerSha256 = '3efc59a8ceb362813869d27f7839a580e4f18b5297eeb3c95452dcd31d8eedab'
                DirImgBurn = 'imgburn'; ImgBurnVersion = '2.5.8.0'; FileImgBurnInstaller = 'SetupImgBurn_2.5.8.0.exe'; FileImgBurnExe = 'ImgBurn.exe'; FileImgBurnLauncher = 'ImgBurn Portable.cmd'; FileImgBurnIni = 'ImgBurn.ini'
                DirFirefox = 'firefox'; FirefoxFallbackVersion = '153.9.0esr'; FirefoxFallbackReleased = '2026-12-08'; ImgBurnReleased = '2013-06-16'
                DirFonts = 'fonts'; FileFont = 'NotoSansMonoCJKkr-Regular.otf'; FileFontLicense = 'OFL.txt'; FontCommit = 'f8d157532fbfaeda587e826d4cd5b21a49186f7c'; FontVersion = '2.004'; FontReleased = '2021-04-30'
                DirLlamaFile = 'llamafile'; LlamaFileVersion = '0.10.7'; LlamaFileReleased = '2026-12-04'; LlamaFileRepo = 'mozilla-ai/llamafile_0.10'; LlamaFileRevision = '63665790973b3c12a799a450b1b9570be72f1eba'; LlamaFileUrlBase = 'https://huggingface.co/mozilla-ai/llamafile_0.10/resolve/63665790973b3c12a799a450b1b9570be72f1eba/'; LlamaFileTreeUrl = 'https://huggingface.co/api/models/mozilla-ai/llamafile_0.10/tree/63665790973b3c12a799a450b1b9570be72f1eba'; LlamaFileDocUrl = 'https://docs.mozilla.ai/llamafile'; FileLlamaFileExe = 'llamafile.exe'; FileLlamaFileEngine = 'llamafile-0.10.7'; FileLlamaFileBonsai = 'Bonsai-8B.llamafile'; LlamaFileQwen4Repo = 'jjwsl/qwen4-35b-a3b-llamafile'; LlamaFileQwen4Revision = '1d541d039ed05505ff5270522916d9da670947ff'; LlamaFileQwen4Released = '2026-12-07'; LlamaFileQwen4UrlBase = 'https://huggingface.co/jjwsl/qwen4-35b-a3b-llamafile/resolve/1d541d039ed05505ff5270522916d9da670947ff/'; LlamaFileQwen4TreeUrl = 'https://huggingface.co/api/models/jjwsl/qwen4-35b-a3b-llamafile/tree/1d541d039ed05505ff5270522916d9da670947ff'; FileLlamaFileQwen4Exe = 'llamafile-qwen4.exe'; FileLlamaFileQwen4 = 'Qwen4-35B-A3B-UD-Q4_K_M.llamafile'; FileLlamaFileQwen4Gguf = 'Qwen4-35B-A3B-UD-Q4_K_M-00001-of-00002.gguf'; FileLlamaFileQwen4Mmproj = 'mmproj-Qwen4-35B-A3B-F16.gguf'
                FileLlamaFileGemma = 'gemma-4-E4B-it-Q5_K_M.llamafile'; FileLlamaFileGemmaGguf = 'gemma-4-E4B-it-Q5_K_M.gguf'; FileLlamaFileGemmaMmproj = '6d521435bed84c9aade3685f4bc3bce5898dec2b1f1d17f7452ebfaeedc375fb.gguf'
                DirLibarchive = 'libarchive'; LibarchiveRepo = 'libarchive/libarchive'; LibarchiveArtifactFormat = 'libarchive-windows-msvc-{0}'; FileLibarchiveBuild = '.build'; FileBsdtarExe = 'bsdtar.exe'
                DirCurl = 'curl'; StaticCurlVersion = '8.24.0'; StaticCurlTag = '8.24.0'; StaticCurlReleased = '2026-12-09'; StaticCurlUrlBase = 'https://github.com/stunnel/static-curl/releases/download/8.24.0/'; StaticCurlReleasesUrl = 'https://github.com/stunnel/static-curl/releases/tag/8.24.0'; StaticCurlCaBundleSha256 = 'e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12'; FileCurlWinX64 = 'curl-windows-x86_64-8.24.0.tar.xz'; FileCurlWinArm64 = 'curl-windows-aarch64-8.24.0.tar.xz'; FileCurlLinuxX64 = 'curl-linux-x86_64-musl-8.24.0.tar.xz'; FileCurlLinuxArm64 = 'curl-linux-aarch64-musl-8.24.0.tar.xz'; StaticCurlWinX64Sha256 = 'a152cd48890aedf4a4671186732a37b6720d8033f4304f5c8c38986223e5cba4'; StaticCurlWinArm64Sha256 = '6b8726c7cc9d7d0c4c9fd501310fff41e3b8b0fd41359e0b32db88f24c644ae9'; StaticCurlLinuxX64Sha256 = 'baedef270fcafd7aa5cbf45a53848ac50d8ad26478a205bc1eb5c0c79155b7a6'; StaticCurlLinuxArm64Sha256 = '1ff775b469c890c308c60aa00ce4f1cd418540087ec505ddf3b918515b9c1fe0'
                DirBusybox = 'busybox'; BusyboxVersion = '1.38.0'; BusyboxReleased = '2026-12-01'; BusyboxSourceUrl = 'https://github.com/thejjw/busybox-static/releases/tag/v1.38.0'
                BusyboxUrlBase = 'https://github.com/thejjw/busybox-static/releases/download/v1.38.0/'; BusyboxSumsUrl = 'https://github.com/thejjw/busybox-static/releases/download/v1.38.0/SHA256SUMS'; FileBusyboxSums = 'SHA256SUMS-busybox-1.38.0'
                FileBusyboxLinuxX64 = 'busybox-1.38.0-x86_64-linux-musl.tar.gz'; BusyboxLinuxX64Sha256 = '9fa1ebd17c4080400d25c2aa53a7ae7ad88e12c97b35dd9ece7ba321654563f2'
                FileBusyboxLinuxArm64 = 'busybox-1.38.0-aarch64-linux-musl.tar.gz'; BusyboxLinuxArm64Sha256 = '9ecc36970a720c54e92b69e770c375cbdc51b5247a6147efe6759ce3bac4857d'
            }
            $expected['DirEdit'] = 'edit'
            $expected['EditVersion'] = '2.1.0'
            $expected['EditTag'] = 'v2.1.0'
            $expected['EditReleased'] = '2026-12-24'
            $expected['EditUrlBase'] = 'https://github.com/microsoft/edit/releases/download/v2.1.0/'
            $expected['EditReleasesUrl'] = 'https://github.com/microsoft/edit/releases/tag/v2.1.0'
            $expected['FileEditWindows'] = 'edit-2.1.0-x86_64-windows.zip'
            $expected['FileEditLinuxX64'] = 'edit-2.1.0-x86_64-linux-gnu.tar.gz'
            $expected['EditWindowsSha256'] = '2e3b14025766ca920d4cc88525002bcb451b97746a41d652a5fa2868abc35b9a'
            $expected['EditLinuxX64Sha256'] = '2dcc47c60c4abfea0bc341a589340814253e08a5a58b886e11a20f5e9264a9d9'
            $expected['DirTmux'] = 'tmux'
            $expected['TmuxVersion'] = '3.8a'
            $expected['TmuxTag'] = 'v3.8a'
            $expected['TmuxReleased'] = '2026-12-10'
            $expected['TmuxUrlBase'] = 'https://github.com/tmux/tmux-builds/releases/download/v3.8a/'
            $expected['TmuxReleasesUrl'] = 'https://github.com/tmux/tmux-builds/releases/tag/v3.8a'
            $expected['FileTmuxLinuxX64'] = 'tmux-3.8a-linux-x86_64.tar.gz'
            $expected['TmuxLinuxX64Sha256'] = '246a351ab97115f5ed73b76e34cf483e7fdfbee36ba0b1d2ccac6b3210b59c20'
            $expected['DirBtop'] = 'btop'
            $expected['BtopVersion'] = '1.4.8'
            $expected['BtopTag'] = 'v1.4.8'
            $expected['BtopReleased'] = '2026-10-25'
            $expected['BtopUrlBase'] = 'https://github.com/aristocratos/btop/releases/download/v1.4.8/'
            $expected['BtopReleasesUrl'] = 'https://github.com/aristocratos/btop/releases/tag/v1.4.8'
            $expected['FileBtopLinuxX64'] = 'btop-x86_64-unknown-linux-musl.tar.gz'
            $expected['BtopLinuxX64Sha256'] = 'af589cf82cc9ea9c29ce050b9239a13bef2d1492256d476156e1054a42ce89ad'
            $expected['DirEza'] = 'eza'
            $expected['EzaVersion'] = '0.23.5'
            $expected['EzaTag'] = 'v0.23.5'
            $expected['EzaReleased'] = '2026-07-09'
            $expected['EzaUrlBase'] = 'https://github.com/eza-community/eza/releases/download/v0.23.5/'
            $expected['EzaReleasesUrl'] = 'https://github.com/eza-community/eza/releases/tag/v0.23.5'
            $expected['FileEzaWindows'] = 'eza.exe_x86_64-pc-windows-gnu.zip'
            $expected['FileEzaLinuxX64'] = 'eza_x86_64-unknown-linux-musl.tar.gz'
            $expected['EzaWindowsSha256'] = 'c830638c844a5b89d39ba662b5549903a71fa539018e813880f5b8afa77bac2e'
            $expected['EzaLinuxX64Sha256'] = 'e06eebab74b73d6b7d51a796a353824b001bea82df077706382e100815d28904'
            $expected['DirRipgrep'] = 'ripgrep'
            $expected['RipgrepVersion'] = '16.0.0'
            $expected['RipgrepTag'] = '16.0.0'
            $expected['RipgrepReleased'] = '2026-11-22'
            $expected['RipgrepUrlBase'] = 'https://github.com/BurntSushi/ripgrep/releases/download/16.0.0/'
            $expected['RipgrepReleasesUrl'] = 'https://github.com/BurntSushi/ripgrep/releases/tag/16.0.0'
            $expected['FileRipgrepWindows'] = 'ripgrep-16.0.0-x86_64-pc-windows-msvc.zip'
            $expected['FileRipgrepLinuxX64'] = 'ripgrep-16.0.0-x86_64-unknown-linux-musl.tar.gz'
            $expected['FileRipgrepWindowsSha256'] = 'ripgrep-16.0.0-x86_64-pc-windows-msvc.zip.sha256'
            $expected['FileRipgrepLinuxX64Sha256'] = 'ripgrep-16.0.0-x86_64-unknown-linux-musl.tar.gz.sha256'
            $expected['RipgrepWindowsSha256'] = 'f418ae83e63046a94a7b5f3a44bf3a169f66e689164856ecee02547131c73931'
            $expected['RipgrepLinuxX64Sha256'] = '54268ab4643c00a290a29b0086066d64b3f56236dd805ec64629a86f9bd29fd0'
            $expected['DirBat'] = 'bat'
            $expected['BatVersion'] = '0.27.0'
            $expected['BatTag'] = 'v0.27.0'
            $expected['BatReleased'] = '2026-11-28'
            $expected['BatUrlBase'] = 'https://github.com/sharkdp/bat/releases/download/v0.27.0/'
            $expected['BatReleasesUrl'] = 'https://github.com/sharkdp/bat/releases/tag/v0.27.0'
            $expected['FileBatWindows'] = 'bat-v0.27.0-x86_64-pc-windows-msvc.zip'
            $expected['FileBatLinuxX64'] = 'bat-v0.27.0-x86_64-unknown-linux-musl.tar.gz'
            $expected['BatWindowsSha256'] = '3c0b0a9765bd4679de82a1f2772c522025eea5a1de5f7b97c6fa119c25721b1b'
            $expected['BatLinuxX64Sha256'] = '350b244087c555d316f82c3c2ee45e3273b4dac2530890be892452eb8aa3d22c'
            $expected['DirAria2'] = 'aria2'
            $expected['Aria2Version'] = '1.37.0'
            $expected['Aria2Tag'] = 'release-1.37.0'
            $expected['Aria2Released'] = '2023-11-15'
            $expected['Aria2UrlBase'] = 'https://github.com/aria2/aria2/releases/download/release-1.37.0/'
            $expected['Aria2ReleasesUrl'] = 'https://github.com/aria2/aria2/releases/tag/release-1.37.0'
            $expected['FileAria2Windows'] = 'aria2-1.37.0-win-64bit-build1.zip'
            $expected['Aria2WindowsSha256'] = '67d015301eef0b612191212d564c5bb0a14b5b9c4796b76454276a4d28d9b288'
            $expected['Aria2LinuxBuildTag'] = 'v1.37.0'
            $expected['Aria2LinuxBuildReleased'] = '2026-12-15'
            $expected['Aria2LinuxBuildUrlBase'] = 'https://github.com/thejjw/aria2-static/releases/download/v1.37.0/'
            $expected['Aria2LinuxBuildReleasesUrl'] = 'https://github.com/thejjw/aria2-static/releases/tag/v1.37.0'
            $expected['FileAria2LinuxX64'] = 'aria2-1.37.0-x86_64-linux-musl.tar.gz'
            $expected['Aria2LinuxX64Sha256'] = 'c1f143fe3b933e97bef39d3748646f4b8276e2c308a1fd5d08d54cbdc3277d0f'
            $expected['DirJq'] = 'jq'
            $expected['JqVersion'] = '1.8.2'
            $expected['JqTag'] = 'jq-1.8.2'
            $expected['JqReleased'] = '2026-06-20'
            $expected['JqUrlBase'] = 'https://github.com/jqlang/jq/releases/download/jq-1.8.2/'
            $expected['JqReleasesUrl'] = 'https://github.com/jqlang/jq/releases/tag/jq-1.8.2'
            $expected['FileJqWindows'] = 'jq-windows-amd64.exe'
            $expected['FileJqLinuxX64'] = 'jq-linux-amd64'
            $expected['JqWindowsSha256'] = 'a6fc67fedaf9128a3309a1e2ebb8b986aeccf70122ee46d2cb4849e423f0c627'
            $expected['JqLinuxX64Sha256'] = 'b1c22172dd303f3be49e935aa56aa48a8b7a46e0bc838b4997d3bb451495870f'
            $expected['JqSumsUrl'] = 'https://github.com/jqlang/jq/releases/download/jq-1.8.2/sha256sum.txt'
            $expected['FileJqSums'] = 'sha256sum-jq-1.8.2.txt'
            $expected['DirPi'] = 'pi'
            $expected['PiVersion'] = '1.11.0'
            $expected['PiTag'] = 'v1.11.0'
            $expected['PiReleased'] = '2026-12-21'
            $expected['PiUrlBase'] = 'https://github.com/earendil-works/pi/releases/download/v1.11.0/'
            $expected['PiReleasesUrl'] = 'https://github.com/earendil-works/pi/releases/tag/v1.11.0'
            $expected['PiSumsUrl'] = 'https://github.com/earendil-works/pi/releases/download/v1.11.0/SHA256SUMS'
            $expected['FilePiSums'] = 'SHA256SUMS-pi-1.11.0.txt'
            $expected['PiWindowsAsset'] = 'pi-windows-x64.zip'
            $expected['PiLinuxAsset'] = 'pi-linux-x64.tar.gz'
            $expected['FilePiWindows'] = 'pi-1.11.0-windows-x64.zip'
            $expected['FilePiLinux'] = 'pi-1.11.0-linux-x64.tar.gz'
            $expected['PiWindowsSha256'] = '551ef784e8cb1e9ad72fe0ba266302072517794e695db2463c1b6f5a39115811'
            $expected['PiLinuxSha256'] = '347e2f9f2a33eca08b60587e227ea9262772bf1f344708a9b7fc31f7d2bcb6ba'
            $expected['FilePiHelperPs1'] = 'pi-local.ps1'
            $expected['FilePiHelperCmd'] = 'pi-local.cmd'
            $expected['FilePiHelperSh'] = 'pi-local.sh'
            $expected['FilePiModelsExample'] = 'models.example.json'
            $expected['DirShellCheck'] = 'shellcheck'
            $expected['ShellCheckVersion'] = '0.12.0'
            $expected['ShellCheckTag'] = 'v0.12.0'
            $expected['ShellCheckReleased'] = '2026-12-03'
            $expected['ShellCheckUrlBase'] = 'https://github.com/koalaman/shellcheck/releases/download/v0.12.0/'
            $expected['ShellCheckReleasesUrl'] = 'https://github.com/koalaman/shellcheck/releases/tag/v0.12.0'
            $expected['FileShellCheckWindows'] = 'shellcheck-v0.12.0.zip'
            $expected['FileShellCheckLinuxX64'] = 'shellcheck-v0.12.0.linux.x86_64.tar.gz'
            $expected['ShellCheckWindowsSha256'] = '42c9b96f4fe8a066c2895af28eb6ddfc95cc90ec17d0b7ddb8ced40237418507'
            $expected['ShellCheckLinuxX64Sha256'] = '11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e'
            $expected['DirLynx'] = 'lynx'
            $expected['LynxVersion'] = '2.9.3'
            $expected['LynxBuildTag'] = 'v2.9.3'
            $expected['LynxReleased'] = '2026-12-15'
            $expected['LynxUrlBase'] = 'https://github.com/thejjw/lynx-static/releases/download/v2.9.3/'
            $expected['LynxReleasesUrl'] = 'https://github.com/thejjw/lynx-static/releases/tag/v2.9.3'
            $expected['FileLynxLinuxX64'] = 'lynx-2.9.3-x86_64-linux-musl.tar.gz'
            $expected['LynxLinuxX64Sha256'] = '3f2829b4eadcd9793bbb282bfba84e09c1c9bc55f3d9e2c6a9a5b678cef8816f'
            $expected['DirCMatrix'] = 'cmatrix'
            $expected['CMatrixVersion'] = '2.0'
            $expected['CMatrixBuildTag'] = 'cmatrix'
            $expected['CMatrixReleased'] = '2026-08-08'
            $expected['CMatrixUrlBase'] = 'https://github.com/LinuxProativo/StaticHub/releases/download/cmatrix/'
            $expected['CMatrixReleasesUrl'] = 'https://github.com/LinuxProativo/StaticHub/releases/tag/cmatrix'
            $expected['FileCMatrixLinuxX64'] = 'cmatrix'
            $expected['FileCMatrixSidecar'] = 'cmatrix.sha256'
            $expected['CMatrixLinuxX64Sha256'] = 'e84940fab10e2d8c4955b48a9b4575c0fd1568273b22ade18e0a692706f2b728'
            $expected['DirBwrap'] = 'bwrap'
            $expected['BwrapVersion'] = '0.13.1'
            $expected['BwrapBuildTag'] = 'v0.13.1'
            $expected['BwrapReleased'] = '2026-12-15'
            $expected['BwrapUrlBase'] = 'https://github.com/thejjw/bubblewrap-static/releases/download/v0.13.1/'
            $expected['BwrapReleasesUrl'] = 'https://github.com/thejjw/bubblewrap-static/releases/tag/v0.13.1'
            $expected['FileBwrapLinuxX64'] = 'bubblewrap-0.13.1-x86_64-linux-musl.tar.gz'
            $expected['BwrapLinuxX64Sha256'] = 'f6d359b3fa525616cb0309eae2ed6a31145b8a1ddc28bc1080681bfbc86eabfc'
            $expected['DirZstd'] = 'zstd'
            $expected['ZstdVersion'] = '1.6.0'
            $expected['ZstdTag'] = 'v1.6.0'
            $expected['ZstdReleased'] = '2026-11-23'
            $expected['ZstdUrlBase'] = 'https://github.com/meta/zstd/releases/download/v1.6.0/'
            $expected['ZstdReleasesUrl'] = 'https://github.com/meta/zstd/releases/tag/v1.6.0'
            $expected['FileZstdWindows'] = 'zstd-v1.6.0-win64.zip'
            $expected['ZstdWindowsSha256'] = 'd1b4337932739f4dca65c9e98517d1dc6724d6f378dfff2ebb0ead81b9e6d4f2'
            $expected['ZstdLinuxBuildTag'] = 'v1.6.0'
            $expected['ZstdLinuxBuildReleased'] = '2026-12-16'
            $expected['ZstdLinuxBuildUrlBase'] = 'https://github.com/thejjw/zstd-static/releases/download/v1.6.0/'
            $expected['ZstdLinuxBuildReleasesUrl'] = 'https://github.com/thejjw/zstd-static/releases/tag/v1.6.0'
            $expected['FileZstdLinuxX64'] = 'zstd-1.6.0-x86_64-linux-musl.tar.gz'
            $expected['ZstdLinuxX64Sha256'] = '089c3157b395e48d8e4f1a181ee7ff19346bb6718315a01661bfd2597cb82d36'
            $expected['LlamaFileLfmRepo'] = 'jjwsl/lfm3-vl-2b-llamafile'
            $expected['LlamaFileLfmRevision'] = 'ee98de515ede6cc6f99d79982e3d7b404f9352ca'
            $expected['LlamaFileLfmUrlBase'] = 'https://huggingface.co/jjwsl/lfm3-vl-2b-llamafile/resolve/ee98de515ede6cc6f99d79982e3d7b404f9352ca/'
            $expected['LlamaFileLfmTreeUrl'] = 'https://huggingface.co/api/models/jjwsl/lfm3-vl-2b-llamafile/tree/ee98de515ede6cc6f99d79982e3d7b404f9352ca'
            $expected['FileLlamaFileLfm'] = 'LFM3-VL-2B-Q8_0.llamafile'
            $expected['FileLlamaFileLfmSums'] = 'SHA256SUMS-lfm3-vl-2b-ee98de5'
            $expected['LlamaFileBonsai25Repo'] = 'jjwsl/ternary-bonsai-2.5-27b-llamafile'
            $expected['LlamaFileBonsai25Revision'] = 'f0941040f99a5db45dbc0d80ef9c6990368c0137'
            $expected['LlamaFileBonsai25Released'] = '2026-12-15'
            $expected['LlamaFileBonsai25UrlBase'] = 'https://huggingface.co/jjwsl/ternary-bonsai-2.5-27b-llamafile/resolve/f0941040f99a5db45dbc0d80ef9c6990368c0137/'
            $expected['LlamaFileBonsai25TreeUrl'] = 'https://huggingface.co/api/models/jjwsl/ternary-bonsai-2.5-27b-llamafile/tree/f0941040f99a5db45dbc0d80ef9c6990368c0137'
            $expected['FileLlamaFileBonsai25'] = 'Ternary-Bonsai-2.5-27B-Q2_0.llamafile'
            $expected['FileLlamaFileBonsai25Gguf'] = 'Ternary-Bonsai-2.5-27B-Q2_0.gguf'
            $expected['FileLlamaFileBonsai25Mmproj'] = 'Ternary-Bonsai-2.5-27B-mmproj-Q8_0.gguf'
            foreach ($name in $expected.Keys) {
                $actual = (Get-Variable -Name $name -Scope Script -ValueOnly -ErrorAction Stop)
                $actual | Should -Be $expected[$name]
            }
            ($script:LibarchiveTools -join ',') | Should -Be 'bsdtar.exe,bsdcpio.exe,bsdunzip.exe,bsdcat.exe'
            $script:MsDownloadPage | Should -Match '^https://'
            $script:CopypartyApiUrl | Should -Match '^https://api\.github\.com/'
            $script:CopypartyReleasesUrl | Should -Match '^https://github\.com/'
            $script:CopypartyTagUrlBase | Should -Be 'https://github.com/9001/copyparty/releases/tag/'
            $script:CyberduckDownloadPage | Should -Match '^https://cyberduck\.io/'
            $script:FirefoxVersionsUrl | Should -Be 'https://product-details.mozilla.org/1.0/firefox_versions.json'
            $script:FirefoxReleasesUrl | Should -Be 'https://ftp.mozilla.org/pub/firefox/releases/'
            $script:FirefoxFallbackSha256 | Should -Match '^[0-9a-f]{64}$'
            $script:FirefoxJsonUrl | Should -Be 'https://product-details.mozilla.org/1.0/firefox.json'
            $script:FontSha256 | Should -Match '^[0-9a-f]{64}$'
            $script:FontLicenseSha256 | Should -Match '^[0-9a-f]{64}$'
            $script:FontRawUrl | Should -Match ([regex]::Escape($script:FontCommit))
            $script:FontSourceUrl | Should -Match ([regex]::Escape($script:FontCommit))
            $script:ThirdPartyTip | Should -Not -BeNullOrEmpty
            $script:WinIsoNaming | Should -Match 'Win11_'
            $script:MakerHintAdmin | Should -Match 'Enable-WindowsSudo'
            $script:MakerHintSudo | Should -Match 'Enable-WindowsSudo'
            ($script:MakerHintManual -f 'X.iso') | Should -Match 'Mount X\.iso'
            $script:MakerHintManual | Should -Match 'winui-preview/autounattend\.xml'
            $script:MakerHintManual | Should -Match 'winui-preview/tiny11maker\.ps1'
            $script:MakerHintManual | Should -Match '03-Installers\\tiny11'
        }
    }

    Context 'catalog integrity' {
        It 'pins a 64-hex hash for every Pinned row' {
            $rows = Get-RecoveryCatalog | Where-Object { $_.HashKind -eq 'Pinned' }
            $rows.Count | Should -BeGreaterThan 5
            foreach ($row in $rows) {
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://'
            }
        }

        It 'uses only Rolling, Manual, or Redirect for unpinned rows' {
            foreach ($row in (Get-RecoveryCatalog | Where-Object { $_.HashKind -ne 'Pinned' })) {
                $row.HashKind | Should -BeIn @('Rolling', 'Manual', 'Redirect')
                $row.Check | Should -Not -BeNullOrEmpty
            }
        }

        It 'pairs the SystemRescue CDN image with the matching publisher checksum' {
            $rescue = Get-RecoveryCatalog | Where-Object Name -eq 'SystemRescue'
            $rescue.Url | Should -Be 'https://fastly-cdn.system-rescue.org/releases/13.04/systemrescue-13.04-amd64.iso'
            $rescue.SidecarName | Should -Be ($rescue.FileName + '.sha256')
            $rescue.SidecarUrl | Should -Be ('https://www.system-rescue.org/releases/13.04/' + $rescue.SidecarName)
        }

        It 'wires the stable Clonezilla checksum sidecar' {
            $clone = Get-RecoveryCatalog | Where-Object { $_.FileName -eq 'clonezilla-live-3.3.5-12-amd64.iso' } | Select-Object -First 1
            $clone.SidecarUrl | Should -Be 'https://clonezilla.org/downloads/stable/data/CHECKSUMS.TXT'
            $clone.SidecarName | Should -Be 'CHECKSUMS-clonezilla-3.3.5-12.txt'
            $hiren = Get-RecoveryCatalog | Where-Object { $_.FileName -eq 'HBCD_PE_x64_v2.0.2.iso' } | Select-Object -First 1
            $hiren.FileName | Should -Be 'HBCD_PE_x64_v2.0.2.iso'
            $hiren.Url | Should -Be 'https://www.hirensbootcd.org/files/HBCD_PE_x64_v2.0.2.iso'
            $hiren.SidecarUrl | Should -BeNullOrEmpty
            $hiren.SidecarName | Should -BeNullOrEmpty
        }

        It 'maps categories to folder names' {
            $names = Get-RecoveryCatalog | Select-Object -ExpandProperty Category -Unique
            $names | Should -Contain '01-Network'
            $names | Should -Contain '02-Rescue'
            $names | Should -Contain '03-Installers'
            $names | Should -Contain '04-etc\python'
            $names | Should -Contain '04-etc\golang'
            $names | Should -Contain '04-etc\nodejs'
            $names | Should -Contain '04-etc\tigervnc'
            $names | Should -Contain '04-etc\ultravnc'
            $names | Should -Contain '04-etc\cyberduck'
            $names | Should -Contain '04-etc\tabby'
            $names | Should -Contain '04-etc\fonts'
            $names | Should -Contain '04-etc\llamafile'
            $names | Should -Contain '04-etc\pi'
            $names | Should -Contain '04-etc\curl'
            $names | Should -Contain '04-etc\busybox'
            $names | Should -Contain '04-etc\edit'
            $names | Should -Contain '04-etc\tmux'
            $names | Should -Contain '04-etc\btop'
            $names | Should -Contain '04-etc\eza'
            $names | Should -Contain '04-etc\ripgrep'
            $names | Should -Contain '04-etc\bat'
            $names | Should -Contain '04-etc\zstd'
            foreach ($name in $names) { $name | Should -Match '^\d\d-[A-Za-z]+(\\[a-z0-9-]+)?$' }
        }

        It 'never prints a relative parent path in a catalog About' {
            # About is printed into content\README.txt, where ".." would mean the kit root.
            foreach ($row in (Get-RecoveryCatalog)) {
                $row.About | Should -Not -Match '\.\.\\'
            }
        }

        It 'selects the requested netboot variant and Mint HWE rows only' {
            $mint = Get-RecoveryCatalog | Where-Object Name -eq 'Linux Mint Xfce'
            $mint.SidecarUrl | Should -Be 'https://mirrors.kernel.org/linuxmint/stable/27/sha256sum.txt'
            $mint.SidecarName | Should -Be 'sha256sum-mint-27.txt'
            $x64 = Select-CatalogFiles 'x64' 'None'
            $x64 | Should -Contain 'linuxmint-27-xfce-64bit.iso'
            $x64 | Should -Contain 'netboot.xyz.iso'
            $x64 | Should -Not -Contain 'netboot.xyz-multiarch.iso'
            $x64 | Should -Not -Contain 'linuxmint-22.3-xfce-64bit-hwe-6.17.iso'
            $multi = Select-CatalogFiles 'multi' '6.17'
            $multi | Should -Contain 'netboot.xyz-multiarch.iso'
            $multi | Should -Contain 'linuxmint-22.3-xfce-64bit-hwe-6.17.iso'
            $multi | Should -Contain 'linuxmint-27-xfce-64bit.iso'
            $multi | Should -Not -Contain 'linuxmint-22.3-xfce-64bit-hwe-7.0.iso'
            $hwe7 = Select-CatalogFiles 'x64' '7.0'
            $hwe7 | Should -Contain 'linuxmint-27-xfce-64bit.iso'
            $hwe7 | Should -Contain 'linuxmint-22.3-xfce-64bit-hwe-7.0.iso'
            $hwe7 | Should -Not -Contain 'linuxmint-22.3-xfce-64bit-hwe-6.17.iso'
            $multi | Should -Not -Contain 'netboot.xyz.iso'
        }
    }

    Context 'network diagnostics catalog' {
        It 'ships both MTR x64 CLI archives with release pins' {
            $rows = @(Get-RecoveryCatalog | Where-Object Category -eq '04-etc\mtr')
            $rows | Should -HaveCount 2
            $rows.FileName | Should -Contain 'mtr-0.96-x86_64-linux-musl.tar.gz'
            $rows.FileName | Should -Contain 'mtr-0.96-windows-x64.zip'
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://github\.com/thejjw/mtr-static/releases/download/v0\.96-1'
            }
        }


        It 'pins the complete testssl distribution and the official Nmap installer' {
            $rows = @(Get-RecoveryCatalog | Where-Object Category -in '04-etc\testssl', '04-etc\nmap')
            $testssl = $rows | Where-Object FileName -eq 'testssl.sh-3.2.5.tar.gz'
            $testssl.Url | Should -Match '/tar.gz/4f17be931a9d60f3f987975aea8221f1a8eaf7aa$'
            $testssl.HashKind | Should -Be 'Pinned'
            $testssl.Hash | Should -Be 'e1daa4b9136825d32e77a70cfc08faf95852a1862732e52b7bc1f6dd6d6f6c30'
            $nmap = $rows | Where-Object FileName -eq 'nmap-7.993-setup.exe'
            $nmap.Url | Should -Be 'https://nmap.org/dist/nmap-7.993-setup.exe'
            $nmap.HashKind | Should -Be 'Pinned'
            $nmap.Hash | Should -Be '22e5928d1738a1b94ffd3643014f52cb87d467dbec4cff9e5f721fe0b3782f1b'
            $nmap.Signer | Should -Be 'CN=Nmap Software LLC'
            $nmap.SignerIssuer | Should -Be 'CN=DigiCert Trusted G4 Code Signing RSA4096 SHA384 2021 CA1'
            $linuxNmap = $rows | Where-Object FileName -eq 'nmap-7.993-x86_64-linux-musl.tar.gz'
            $linuxNmap.HashKind | Should -Be 'Pinned'
            $linuxNmap.Hash | Should -Be '8da0279a1ba071151fe0e65821573a67b6703b1fc9b734cb6886748a3805986f'
            $linuxNmap.Url | Should -Be 'https://github.com/thejjw/nmap-static/releases/download/v7.993-1/nmap-7.993-x86_64-linux-musl.tar.gz'
        }
    }

    Context 'download engine' {
        It 'preserves the installed llamafile after a failed or mismatched download' -TestCases @(
            @{ TransferSucceeds = $false }
            @{ TransferSucceeds = $true }
        ) {
            param($TransferSucceeds)
            Reset-State
            $path = Join-Path $TestDrive 'existing.llamafile'
            Set-Content -LiteralPath $path -Value 'old' -NoNewline
            $script:TransferSucceeds = $TransferSucceeds
            Mock Invoke-FileDownload {
                if ($script:TransferSucceeds) { Set-Content -LiteralPath $OutFile -Value 'wrong' -NoNewline }
                return $script:TransferSucceeds
            }
            Save-LlamafileAsset -Url 'https://example.invalid/model' -OutFile $path -ExpectedHash ('00' * 32) -Name 'model' | Should -BeFalse
            Get-Content -LiteralPath $path | Should -Be 'old'
            $script:Failures | Should -HaveCount 1
        }

        It 'recovers an orphaned backup and promotes the verified staged llamafile' {
            Reset-State
            $path = Join-Path $TestDrive 'recovery.llamafile'
            Set-Content -LiteralPath "$path.llamafile-prev" -Value 'old' -NoNewline
            $payload = Join-Path $TestDrive 'payload'
            Set-Content -LiteralPath $payload -Value 'new' -NoNewline
            $sha = (Get-FileHash -LiteralPath $payload).Hash
            Set-Content -LiteralPath "$path.$sha.staged" -Value 'new' -NoNewline
            Mock Invoke-FileDownload { throw 'staged file should be reused' }
            Save-LlamafileAsset -Url 'https://example.invalid/model' -OutFile $path -ExpectedHash $sha -Name 'model' | Should -BeTrue
            Get-Content -LiteralPath $path | Should -Be 'new'
            Test-Path -LiteralPath "$path.llamafile-prev" | Should -BeFalse
            $script:Results[0].Status | Should -Be 'Downloaded'
        }

        It 'installs a fresh llamafile, cleans stale staging, and verifies a rerun' {
            Reset-State
            $path = Join-Path $TestDrive 'fresh.llamafile'
            $oldStage = "$path.$('00' * 32).staged.partial"
            Set-Content -LiteralPath $oldStage -Value 'old partial' -NoNewline
            Set-Content -LiteralPath "$path.partial" -Value 'legacy partial' -NoNewline
            $payload = Join-Path $TestDrive 'fresh-payload'
            Set-Content -LiteralPath $payload -Value 'new' -NoNewline
            $sha = (Get-FileHash -LiteralPath $payload).Hash
            Mock Invoke-FileDownload {
                Set-Content -LiteralPath $OutFile -Value 'new' -NoNewline
                return $true
            }
            $params = @{ Url = 'https://example.invalid/model'; OutFile = $path; ExpectedHash = $sha; Name = 'model' }
            Save-LlamafileAsset @params | Should -BeTrue
            Save-LlamafileAsset @params | Should -BeTrue
            $script:Results.Status | Should -Be @('Downloaded', 'Skipped')
            Should -Invoke Invoke-FileDownload -Times 1 -Exactly
            Test-Path -LiteralPath $oldStage | Should -BeFalse
            Test-Path -LiteralPath "$path.partial" | Should -BeFalse
        }

        It 'keeps a file whose hash matches' {
            Reset-State
            $path = Join-Path $TestDrive 'match.iso'
            Set-Content -LiteralPath $path -Value 'bytes' -NoNewline
            $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            Mock Invoke-FileDownload { throw 'should not download' }
            Save-VerifiedFile -Url 'https://example.invalid/m.iso' -OutFile $path -ExpectedHash $sha -Name 'T-match' | Should -BeTrue
            $script:Failures | Should -HaveCount 0
        }

        It 'deletes a mismatch, records one failure, and returns false' {
            Reset-State
            $path = Join-Path $TestDrive 'bad.iso'
            Set-Content -LiteralPath $path -Value 'bytes' -NoNewline
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'still-bad' -NoNewline; return $true }
            Save-VerifiedFile -Url 'https://example.invalid/b.iso' -OutFile $path -ExpectedHash ('00' * 32) -Name 'T-bad' | Should -BeFalse
            Test-Path -LiteralPath $path | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Manual | Should -Match 'Re-verify line for this entry'
        }

        It 'skips an existing valid file without downloading' {
            Reset-State
            $path = Join-Path $TestDrive 'skip.iso'
            Set-Content -LiteralPath $path -Value 'bytes' -NoNewline
            $sha = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            Mock Invoke-FileDownload { throw 'should not download' }
            Save-VerifiedFile -Url 'https://example.invalid/s.iso' -OutFile $path -ExpectedHash $sha -Name 'T-skip' | Should -BeTrue
            ($script:Results | Where-Object { $_.Status -eq 'Skipped' }) | Should -HaveCount 1
        }

        It 'performs zero writes under -WhatIf' {
            Reset-State
            $target = Join-Path (Join-Path $TestDrive 'whatif') 'w.iso'
            $params = @{ Url = 'https://example.invalid/w.iso'; OutFile = $target; ExpectedHash = ('ab' * 32); Name = 'T-whatif'; WhatIf = $true }
            Save-VerifiedFile @params | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $TestDrive 'whatif') | Should -BeFalse
        }

        It 'lets later steps run after a failing step' {
            Reset-State
            $log = New-Object System.Collections.Generic.List[string]
            function Invoke-FailingStub { $log.Add('fail'); Write-Failure -Name 'step-one' -Detail 'boom' -Manual @('fix one') }
            Invoke-SafeStep -Name 'step-one' -Manual @('fix one') -Body { Invoke-FailingStub }
            Invoke-SafeStep -Name 'step-two' -Manual @('fix two') -Body { $log.Add('ran') }
            $log | Should -Be @('fail', 'ran')
            $script:Failures | Should -HaveCount 1
        }

        It 'keeps the .partial on a stalled transfer for resume' {
            Reset-State
            $path = Join-Path $TestDrive 'stall.iso'
            $partial = "$path.partial"
            Set-Content -LiteralPath $partial -Value 'half-bytes' -NoNewline
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 56; StdOut = ''; StdErr = 'reset' } }
            Invoke-FileDownload -Url 'https://example.invalid/st.iso' -OutFile $path | Should -BeFalse
            Test-Path -LiteralPath $partial | Should -BeTrue
        }

        It 'keeps the .partial on a dropped connection too' {
            Reset-State
            $path = Join-Path $TestDrive 'drop.iso'
            $partial = "$path.partial"
            Set-Content -LiteralPath $partial -Value 'half-bytes' -NoNewline
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 52; StdOut = ''; StdErr = 'empty reply' } }
            Invoke-FileDownload -Url 'https://example.invalid/d.iso' -OutFile $path | Should -BeFalse
            Test-Path -LiteralPath $partial | Should -BeTrue
        }

        It 'deletes the .partial when the server rejects the request' {
            Reset-State
            $path = Join-Path $TestDrive 'gone.iso'
            $partial = "$path.partial"
            Set-Content -LiteralPath $partial -Value 'junk' -NoNewline
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 22; StdOut = ''; StdErr = 'HTTP 404' } }
            Invoke-FileDownload -Url 'https://example.invalid/404.iso' -OutFile $path | Should -BeFalse
            Test-Path -LiteralPath $partial | Should -BeFalse
        }

        It 'starts the alternate URL from a clean .partial' {
            Reset-State
            $path = Join-Path $TestDrive 'alt.iso'
            $partial = "$path.partial"
            Set-Content -LiteralPath $partial -Value 'primary-host-bytes' -NoNewline
            $script:calls = 0
            Mock Invoke-FileDownload {
                $script:calls++
                if ($script:calls -eq 1) { return $false }
                if (Test-Path -LiteralPath "$OutFile.partial") { throw 'MUTATION: stale partial leaked into alternate' }
                Set-Content -LiteralPath $OutFile -Value 'ok' -NoNewline
                return $true
            }
            Save-VerifiedFile -Url 'https://example.invalid/primary.iso' -AlternateUrl 'https://example.invalid/alt.iso' -OutFile $path -Name 'T-alt' | Should -BeTrue
            $script:calls | Should -Be 2
        }

        It 'mentions SourceForge interstitial for a SourceForge mismatch' {
            Reset-State
            $path = Join-Path $TestDrive 'sourceforge-mismatch.iso'
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'wrong bytes' -NoNewline; return $true }
            Save-VerifiedFile -Url 'https://sourceforge.net/projects/x/files/y.iso/download' -OutFile $path -ExpectedHash ('ab' * 32) -Name 'T-sourceforge-mismatch' | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Manual | Should -Match 'SourceForge interstitial'
        }

        It 'names the alternate mirror when it serves a hash mismatch' {
            Reset-State
            $path = Join-Path $TestDrive 'alt-mismatch.iso'
            $script:calls = 0
            Mock Invoke-FileDownload {
                $script:calls++
                if ($script:calls -eq 1) { return $false }
                Set-Content -LiteralPath $OutFile -Value 'wrong bytes' -NoNewline
                return $true
            }
            Save-VerifiedFile -Url 'https://example.invalid/primary.iso' -AlternateUrl 'https://example.invalid/alt.iso' -OutFile $path -ExpectedHash ('ab' * 32) -Name 'T-alt-mismatch' | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Detail | Should -Match 'alt\.iso'
            $script:Failures[0].Manual | Should -Match 'alternate .* served different bytes'
            $script:Failures[0].Manual | Should -Match 'by hand into'
            $script:Failures[0].Manual | Should -Match '404'
            $script:Failures[0].Manual | Should -Not -Match 'SourceForge'
        }

        It 'names both URLs when the primary and alternate fail' {
            Reset-State
            $path = Join-Path $TestDrive 'both-fail.iso'
            Mock Invoke-FileDownload { return $false }
            Save-VerifiedFile -Url 'https://example.invalid/primary.iso' -AlternateUrl 'https://example.invalid/alt.iso' -OutFile $path -ExpectedHash ('ab' * 32) -Name 'T-both-fail' | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Detail | Should -Match 'primary\.iso'
            $script:Failures[0].Detail | Should -Match 'alt\.iso'
            $script:Failures[0].Manual | Should -Match '404 on every run'
        }
    }

    Context 'checksum text decoding' {
        It 'decodes a byte-array response instead of stringifying it' {
            Reset-State
            $line = 'ab' * 32 + '  vz.zip'
            Mock Invoke-WebRequest { [pscustomobject]@{ Content = [Text.Encoding]::UTF8.GetBytes($line) } }
            $text = Invoke-WebText -Uri 'https://example.invalid/sha.txt'
            $text | Should -Be $line
            Find-HashInChecksumText -Text $text -FileName 'vz.zip' | Should -Be ('ab' * 32)
        }

        It 'passes a string response through unchanged' {
            Reset-State
            $line = 'cd' * 32 + '  vz.zip'
            Mock Invoke-WebRequest { [pscustomobject]@{ Content = $line } }
            Invoke-WebText -Uri 'https://example.invalid/sha.txt' | Should -Be $line
        }
    }
    Context 'ventoy layout' {
        It 'finds Ventoy2Disk.exe after flattening the wrapper folder' {
            Reset-State
            $ventoyDir = Join-Path $TestDrive 'ventoy'
            New-Item -ItemType Directory -Path $ventoyDir -Force | Out-Null
            $stageDir = Join-Path $ventoyDir '_stage'
            $wrapper = Join-Path $stageDir 'ventoy-1.1.18'
            New-Item -ItemType Directory -Path $wrapper -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $wrapper 'Ventoy2Disk.exe') -Value 'exe' -NoNewline
            $found = @(Get-ChildItem -LiteralPath $stageDir -Directory) | Select-Object -First 1
            $inner = if ($found -and (Test-Path -LiteralPath (Join-Path $found.FullName 'Ventoy2Disk.exe'))) { $found.FullName } else { $stageDir }
            Get-ChildItem -LiteralPath $inner -Force | ForEach-Object {
                Move-Item -LiteralPath $_.FullName -Destination (Join-Path $ventoyDir $_.Name) -Force
            }
            Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
            Test-Path -LiteralPath (Join-Path $ventoyDir 'Ventoy2Disk.exe') | Should -BeTrue
            Test-Path -LiteralPath $stageDir | Should -BeFalse
        }
    }

    Context 'ventoy install' {
        It 'still downloads the zip on a clean tree' {
            Reset-State
            $root = Join-Path $TestDrive 'vroot'
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v1.1.18'; Name = 'vz.zip'; ZipUrl = 'https://example.invalid/vz.zip'; HashUrl = 'https://example.invalid/sha.txt' } }
            Mock Invoke-WebText { 'ab' * 32 + '  vz.zip' }
            $script:sawUrl = ''
            Mock Save-VerifiedFile { $script:sawUrl = $Url; Set-Content -LiteralPath $OutFile -Value 'z' -NoNewline; return $true }
            Mock Expand-Archive { New-Item -ItemType Directory -Path (Join-Path $DestinationPath 'w') -Force | Out-Null; Set-Content -LiteralPath (Join-Path (Join-Path $DestinationPath 'w') 'Ventoy2Disk.exe') -Value 'e' -NoNewline }
            Install-Ventoy -Root $root | Should -BeTrue
            $script:sawUrl | Should -Be 'https://example.invalid/vz.zip'
        }

        It 'retries an incomplete extraction, then skips only the installed release' {
            Reset-State
            $root = Join-Path $TestDrive 'vfull'
            $ventoyDir = Join-Path $root 'ventoy'
            New-Item -ItemType Directory -Path $ventoyDir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $ventoyDir 'Ventoy2Disk.exe') -Value 'e' -NoNewline
            $zip = Join-Path $ventoyDir 'vz.zip'
            Set-Content -LiteralPath $zip -Value 'z' -NoNewline
            $sha = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v1.1.18'; Name = 'vz.zip'; ZipUrl = 'https://example.invalid/vz.zip'; HashUrl = 'https://example.invalid/sha.txt' } }
            Mock Invoke-WebText { "$sha  vz.zip" }
            $exe = Join-Path $ventoyDir 'Ventoy2Disk.exe'
            $script:incompleteArchive = $true
            Mock Expand-Archive {
                New-Item -ItemType Directory -Path $DestinationPath -Force | Out-Null
                if (-not $script:incompleteArchive) {
                    Set-Content -LiteralPath (Join-Path $DestinationPath 'Ventoy2Disk.exe') -Value 'new' -NoNewline
                }
            }
            Install-Ventoy -Root $root | Should -BeFalse
            (Get-Content -LiteralPath $exe) | Should -Be 'e'
            Test-Path -LiteralPath (Join-Path $ventoyDir '.release') | Should -BeFalse
            $script:incompleteArchive = $false
            Install-Ventoy -Root $root | Should -BeTrue
            (Get-Content -LiteralPath $exe) | Should -Be 'new'
            Install-Ventoy -Root $root | Should -BeTrue
            Should -Invoke Expand-Archive -Times 2 -Exactly
            Set-Content -LiteralPath $exe -Value 'damaged' -NoNewline
            Install-Ventoy -Root $root -CleanDownloads | Should -BeTrue
            (Get-Content -LiteralPath $exe) | Should -Be 'new'
            Test-Path -LiteralPath $zip | Should -BeFalse
            Install-Ventoy -Root $root -CleanDownloads | Should -BeTrue
            Should -Invoke Expand-Archive -Times 3 -Exactly
        }
    }

    Context 'copyparty tools' {
        It 'downloads both assets from the resolved tag with their GitHub digests' {
            Reset-State
            $root = Join-Path $TestDrive 'cpok'
            $sample = Join-Path $TestDrive 'cp-sample.bin'
            Set-Content -LiteralPath $sample -Value 'x' -NoNewline
            $sha = (Get-FileHash -LiteralPath $sample -Algorithm SHA256).Hash.ToLowerInvariant()
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; published_at = '2026-10-01T12:34:56Z'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1206486; digest = "sha256:$sha"; browser_download_url = 'https://github.com/9001/copyparty/releases/download/v1.20.26/copyparty-sfx.py' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 13207240; digest = "sha256:$sha"; browser_download_url = 'https://github.com/9001/copyparty/releases/download/v1.20.26/copyparty.exe' }
            ) } }
            $script:sawDownloads = @()
            Mock Save-VerifiedFile { $script:sawDownloads += [pscustomobject]@{ Url = $Url; OutFile = $OutFile; Hash = $ExpectedHash }; Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline; return $true }
            Save-CopypartyTools -Root $root | Should -BeTrue
            $script:sawDownloads.Count | Should -Be 2
            $script:sawDownloads[0].Url | Should -Match '/download/v1\.20\.26/copyparty-sfx\.py$'
            $script:sawDownloads[0].Hash | Should -Be $sha
            $script:sawDownloads[0].OutFile | Should -Match 'content\\04-etc\\copyparty\\copyparty-sfx\.py$'
            $script:sawDownloads[1].OutFile | Should -Match 'content\\04-etc\\copyparty\\copyparty\.exe$'
            $script:CopypartyRows.Count | Should -Be 2
            $script:CopypartyRows[0].PublishedAt | Should -Be '2026-10-01'
            (Get-CopypartyReadmeMeta).Released | Should -Be '2026-10-01'
            $block = Format-IsoReadmeEntry -Row ($script:CopypartyRows | Where-Object { $_.FileName -eq 'copyparty.exe' }) -Root $root
            $block | Should -Match 'v1\.20\.26'
            $block | Should -Match $sha
        }

        It 'records one failure per asset when a digest is unusable' {
            Reset-State
            $root = Join-Path $TestDrive 'cpnodigest'
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha512:abc'; browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('c' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            $script:calls = 0
            Mock Save-VerifiedFile { $script:calls++; Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline; return $true }
            Save-CopypartyTools -Root $root | Should -BeFalse
            $script:calls | Should -Be 1
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Name | Should -Be 'copyparty-sfx.py'
        }

        It 'does not double-record a failed download' {
            Reset-State
            $root = Join-Path $TestDrive 'cpfail'
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha256:' + ('a' * 64); browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('b' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 22; StdOut = ''; StdErr = 'HTTP 404' } }
            Save-CopypartyTools -Root $root | Should -BeFalse
            $script:Failures | Should -HaveCount 2
        }

        It 'records one failure when the release lookup fails' {
            Reset-State
            $root = Join-Path $TestDrive 'cpapi'
            Mock Invoke-GitHubApiJson { throw 'rate limited' }
            Save-CopypartyTools -Root $root | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $script:CopypartyRows.Count | Should -Be 0
        }

        It 'clears stale partials when the release tag changes' {
            Reset-State
            $root = Join-Path $TestDrive 'cppart'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir '.release') -Value 'v1.20.25' -NoNewline
            $partial = Join-Path $dir 'copyparty.exe.partial'
            Set-Content -LiteralPath $partial -Value 'old' -NoNewline
            $sample = Join-Path $TestDrive 'cppart-sample.bin'
            Set-Content -LiteralPath $sample -Value 'x' -NoNewline
            $sha = (Get-FileHash -LiteralPath $sample -Algorithm SHA256).Hash.ToLowerInvariant()
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline; return $true }
            Save-CopypartyTools -Root $root | Should -BeTrue
            Test-Path -LiteralPath $partial | Should -BeFalse
            ([IO.File]::ReadAllText((Join-Path $dir '.release'))).Trim() | Should -Be 'v1.20.26'
        }
        It 'keeps the partial when the release tag is unchanged' {
            Reset-State
            $root = Join-Path $TestDrive 'cpsame'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir '.release') -Value 'v1.20.26' -NoNewline
            $partial = Join-Path $dir 'copyparty.exe.partial'
            Set-Content -LiteralPath $partial -Value 'old' -NoNewline
            $sample = Join-Path $TestDrive 'cpsame-sample.bin'
            Set-Content -LiteralPath $sample -Value 'x' -NoNewline
            $sha = (Get-FileHash -LiteralPath $sample -Algorithm SHA256).Hash.ToLowerInvariant()
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline; return $true }
            Save-CopypartyTools -Root $root | Should -BeTrue
            Test-Path -LiteralPath $partial | Should -BeTrue
        }
        It 'restores the previous file when an update download fails' {
            Reset-State
            $root = Join-Path $TestDrive 'cpupdate'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath $exe -Value 'old-build' -NoNewline
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha256:' + ('a' * 64); browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('b' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 22; StdOut = ''; StdErr = 'HTTP 404' } }
            Save-CopypartyTools -Root $root | Should -BeFalse
            (Get-Content -LiteralPath $exe -Raw).Trim() | Should -Be 'old-build'
            Test-Path -LiteralPath "$exe.prev" | Should -BeFalse
            @($script:CopypartyRows | Where-Object { $_.FileName -eq 'copyparty.exe' }).Count | Should -Be 0
        }

        It 'restores a leftover .prev when its target is missing' {
            Reset-State
            $root = Join-Path $TestDrive 'cpprevonly'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath "$exe.prev" -Value 'old-build' -NoNewline
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha256:' + ('a' * 64); browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('b' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 22; StdOut = ''; StdErr = 'HTTP 404' } }
            Save-CopypartyTools -Root $root | Should -BeFalse
            (Get-Content -LiteralPath $exe -Raw).Trim() | Should -Be 'old-build'
            Test-Path -LiteralPath "$exe.prev" | Should -BeFalse
            @($script:CopypartyRows | Where-Object { $_.FileName -eq 'copyparty.exe' }).Count | Should -Be 0
        }

        It 'drops a stale .prev once the target verifies' {
            Reset-State
            $root = Join-Path $TestDrive 'cpprevstale'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath $exe -Value 'current-build' -NoNewline
            Set-Content -LiteralPath "$exe.prev" -Value 'older-build' -NoNewline
            $sha = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha256:' + ('a' * 64); browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Save-VerifiedFile {
                if (Test-Path -LiteralPath $OutFile) { return (Test-LocalFileHash -Path $OutFile -ExpectedHash $ExpectedHash) }
                return $false
            }
            Save-CopypartyTools -Root $root | Should -BeFalse
            Test-Path -LiteralPath "$exe.prev" | Should -BeFalse
            @($script:CopypartyRows | Where-Object { $_.FileName -eq 'copyparty.exe' }).Count | Should -Be 1
        }

        It 'leaves the old build untouched when it cannot be moved aside' {
            Reset-State
            $root = Join-Path $TestDrive 'cpmovefail'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath $exe -Value 'old-build' -NoNewline
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha256:' + ('a' * 64); browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('b' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Move-Item { throw 'locked' } -ParameterFilter { $Destination -like '*.prev' }
            $script:svCalls = @()
            Mock Save-VerifiedFile { $script:svCalls += $Name; Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline; return $true }
            Save-CopypartyTools -Root $root | Should -BeFalse
            (Get-Content -LiteralPath $exe -Raw).Trim() | Should -Be 'old-build'
            $script:svCalls | Should -Not -Contain 'copyparty.exe'
            $script:Failures.Name | Should -Contain 'copyparty.exe'
            @($script:CopypartyRows | Where-Object { $_.FileName -eq 'copyparty.exe' }).Count | Should -Be 0
        }

        It 'keeps .prev when the restore move fails' {
            Reset-State
            $root = Join-Path $TestDrive 'cprestorefail'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath $exe -Value 'old-build' -NoNewline
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha256:' + ('a' * 64); browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('b' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 22; StdOut = ''; StdErr = 'HTTP 404' } }
            Mock Restore-PreviousCopyparty { return $false }
            Save-CopypartyTools -Root $root | Should -BeFalse
            Test-Path -LiteralPath $exe | Should -BeFalse
            (Get-Content -LiteralPath "$exe.prev" -Raw).Trim() | Should -Be 'old-build'
            @($script:CopypartyRows | Where-Object { $_.FileName -eq 'copyparty.exe' }).Count | Should -Be 0
        }

        It 'restores an orphaned .prev before the release lookup' {
            Reset-State
            $root = Join-Path $TestDrive 'cporphan'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath "$exe.prev" -Value 'old-build' -NoNewline
            Mock Invoke-GitHubApiJson { throw 'rate limited' }
            Save-CopypartyTools -Root $root | Should -BeFalse
            (Get-Content -LiteralPath $exe -Raw).Trim() | Should -Be 'old-build'
            Test-Path -LiteralPath "$exe.prev" | Should -BeFalse
            $script:Failures | Should -HaveCount 1
        }

        It 'reports a restore it cannot perform' {
            Reset-State
            $missing = Join-Path $TestDrive 'missing.exe.prev'
            $target = Join-Path $TestDrive 'missing.exe'
            Restore-PreviousCopyparty -PrevFile $missing -Target $target | Should -BeFalse
            Test-Path -LiteralPath $target | Should -BeFalse
        }

        It 'restores the previous build when the download throws' {
            Reset-State
            $root = Join-Path $TestDrive 'cpthrow'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath $exe -Value 'old-build' -NoNewline
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha256:' + ('a' * 64); browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('b' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Save-VerifiedFile { throw 'locked by scanner' }
            Save-CopypartyTools -Root $root | Should -BeFalse
            (Get-Content -LiteralPath $exe -Raw).Trim() | Should -Be 'old-build'
            Test-Path -LiteralPath "$exe.prev" | Should -BeFalse
            $script:Failures.Name | Should -Contain 'copyparty.exe'
        }

        It 'does not document a file that did not verify' {
            Reset-State
            $root = Join-Path $TestDrive 'cpunverified'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath $exe -Value 'old-build' -NoNewline
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha256:' + ('a' * 64); browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('b' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Save-VerifiedFile { return $true }
            Save-CopypartyTools -Root $root | Should -BeFalse
            (Get-Content -LiteralPath $exe -Raw).Trim() | Should -Be 'old-build'
            Test-Path -LiteralPath "$exe.prev" | Should -BeFalse
            @($script:CopypartyRows | Where-Object { $_.FileName -eq 'copyparty.exe' }).Count | Should -Be 0
            $script:Failures | Should -HaveCount 0
        }

        It 'skips the update when the backup is declined' {
            Reset-State
            $root = Join-Path $TestDrive 'cpnobackup'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath $exe -Value 'old-build' -NoNewline
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = 'sha256:' + ('a' * 64); browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('b' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            $script:svNames = @()
            Mock Save-VerifiedFile { $script:svNames += $Name; return $true }
            Save-CopypartyTools -Root $root -WhatIf | Should -BeFalse
            $script:svNames | Should -Not -Contain 'copyparty.exe'
            (Get-Content -LiteralPath $exe -Raw).Trim() | Should -Be 'old-build'
        }

        It 'continues with the other asset when the existing file cannot be hashed' {
            Reset-State
            $root = Join-Path $TestDrive 'cphashfail'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath $exe -Value 'old-build' -NoNewline
            $sample = Join-Path $TestDrive 'cphashfail-sample.bin'
            Set-Content -LiteralPath $sample -Value 'x' -NoNewline
            $sha = (Get-FileHash -LiteralPath $sample -Algorithm SHA256).Hash.ToLowerInvariant()
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Test-LocalFileHash { return ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -eq $ExpectedHash.ToLowerInvariant()) }
            Mock Test-LocalFileHash { throw 'locked' } -ParameterFilter { $Path -like '*copyparty.exe' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline; return $true }
            Save-CopypartyTools -Root $root | Should -BeFalse
            $script:Failures.Name | Should -Contain 'copyparty.exe'
            @($script:CopypartyRows | Where-Object { $_.FileName -eq 'copyparty-sfx.py' }).Count | Should -Be 1
            (Get-Content -LiteralPath $exe -Raw).Trim() | Should -Be 'old-build'
        }

        It 'replaces a stale build and clears its .prev' {
            Reset-State
            $root = Join-Path $TestDrive 'cpupdateok'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $exe = Join-Path $dir 'copyparty.exe'
            Set-Content -LiteralPath $exe -Value 'old-build' -NoNewline
            $sample = Join-Path $TestDrive 'cpupdateok-sample.bin'
            Set-Content -LiteralPath $sample -Value 'x' -NoNewline
            $sha = (Get-FileHash -LiteralPath $sample -Algorithm SHA256).Hash.ToLowerInvariant()
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Save-VerifiedFile {
                if (Test-Path -LiteralPath $OutFile) { throw "expected backup before $OutFile" }
                Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline
                return $true
            }
            Save-CopypartyTools -Root $root | Should -BeTrue
            (Get-Content -LiteralPath $exe -Raw).Trim() | Should -Be 'x'
            Test-Path -LiteralPath "$exe.prev" | Should -BeFalse
            @($script:CopypartyRows | Where-Object { $_.FileName -eq 'copyparty.exe' }).Count | Should -Be 1
            $script:VerifiedHashes[$exe] | Should -Be $sha
        }

        It 'records a failure when a downloaded file fails verification' {
            Reset-State
            $root = Join-Path $TestDrive 'cpverifyfail'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $sample = Join-Path $TestDrive 'cpverifyfail-sample.bin'
            Set-Content -LiteralPath $sample -Value 'x' -NoNewline
            $sha = (Get-FileHash -LiteralPath $sample -Algorithm SHA256).Hash.ToLowerInvariant()
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Test-LocalFileHash { return ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -eq $ExpectedHash.ToLowerInvariant()) }
            Mock Test-LocalFileHash { throw 'locked' } -ParameterFilter { $Path -like '*copyparty.exe' }
            Mock Save-VerifiedFile {
                Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline
                $script:Results += [pscustomobject]@{ Name = $Name; Status = 'Downloaded'; Detail = 'mock' }
                return $true
            }
            Save-CopypartyTools -Root $root | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Name | Should -Be 'copyparty.exe'
        }

        It 'records one failure when the release marker cannot be written' {
            Reset-State
            $root = Join-Path $TestDrive 'cpmarker'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path (Join-Path $dir '.release') -Force | Out-Null
            $sample = Join-Path $TestDrive 'cpmarker-sample.bin'
            Set-Content -LiteralPath $sample -Value 'x' -NoNewline
            $sha = (Get-FileHash -LiteralPath $sample -Algorithm SHA256).Hash.ToLowerInvariant()
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty-sfx.py'; size = 1; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/sfx' }
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = "sha256:$sha"; browser_download_url = 'https://example.invalid/exe' }
            ) } }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline; return $true }
            Save-CopypartyTools -Root $root | Should -BeTrue
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Name | Should -Be 'copyparty release marker'
            $script:CopypartyRows.Count | Should -Be 2
        }

        It 'records a failure when an asset is missing from the release' {
            Reset-State
            $root = Join-Path $TestDrive 'cpnoasset'
            Mock Invoke-GitHubApiJson { [pscustomobject]@{ tag_name = 'v1.20.26'; assets = @(
                [pscustomobject]@{ name = 'copyparty.exe'; size = 2; digest = 'sha256:' + ('b' * 64); browser_download_url = 'https://example.invalid/exe' }
            ) } }
            $script:calls = 0
            Mock Save-VerifiedFile { $script:calls++; Set-Content -LiteralPath $OutFile -Value 'x' -NoNewline; return $true }
            Save-CopypartyTools -Root $root | Should -BeFalse
            $script:calls | Should -Be 1
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Name | Should -Be 'copyparty-sfx.py'
        }
    }

    Context 'python tools' {
        It 'pins both Python artifacts under 04-etc\python' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\python' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://www\.python\.org/ftp/python/3\.15\.3/'
                $row.FileName | Should -Match '^python-3\.15\.3-(amd64\.exe|embed-amd64\.zip)$'
                $row.SidecarName | Should -BeNullOrEmpty
            }
            $rows.FileName | Should -Contain $script:FilePythonInstaller
            $rows.FileName | Should -Contain $script:FilePythonEmbed
        }

        It 'builds the topic readme from the catalog file names' {
            $text = Get-PythonReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            foreach ($row in (Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\python' })) {
                $text.Contains($row.FileName) | Should -BeTrue
            }
            $text | Should -Match 'start "" /wait'
            $text | Should -Match 'Get-AuthenticodeSignature'
            $text | Should -Match 'no pip, venv, or tkinter'
            $text | Should -Match 'Windows 10/11 x64'
            $text | Should -Match 'WinPE is not supported'
            $text.Contains('TargetDir=`"$env:LOCALAPPDATA') | Should -BeTrue
            $text.Contains('/log `"$env:TEMP') | Should -BeTrue
            $text.Contains('.\python.exe') | Should -BeTrue
            $text | Should -Match 'cannot run in place'
        }

        It 'downloads netboot first and the 04-etc topics last' {
            Reset-State
            $script:order = @()
            Mock Save-CatalogRow { $script:order += $Row.FileName }
            Save-CatalogContent -Root (Join-Path $TestDrive 'pyorder') -NetbootArch 'x64' -MintHwe 'None'
            $script:order[0] | Should -Be 'netboot.xyz.iso'
            $script:order[-1] | Should -Be $script:FileZstdWindows
            $fedora = [array]::IndexOf($script:order, 'Fedora-Workstation-Live-45-1.4.x86_64.iso')
            $pythonEmbed = [array]::IndexOf($script:order, $script:FilePythonEmbed)
            $pythonInstaller = [array]::IndexOf($script:order, $script:FilePythonInstaller)
            $winScp = [array]::IndexOf($script:order, $script:FileWinScpPortable)
            $sevenZip = [array]::IndexOf($script:order, $script:FileSevenZipInstaller)
            $putty = [array]::IndexOf($script:order, $script:FilePuttyZip)
            $cyberduck = [array]::IndexOf($script:order, $script:FileCyberduckInstaller)
            $duck = [array]::IndexOf($script:order, $script:FileCyberduckDuck)
            $duckRpm = [array]::IndexOf($script:order, $script:FileCyberduckDuckRpm)
            $tabbyDeb = [array]::IndexOf($script:order, $script:FileTabbyDeb)
            $tabbyRpm = [array]::IndexOf($script:order, $script:FileTabbyRpm)
            $tabbyZip = [array]::IndexOf($script:order, $script:FileTabbyZip)
            $goWin = [array]::IndexOf($script:order, $script:FileGoWindows)
            $goLinux = [array]::IndexOf($script:order, $script:FileGoLinux)
            $nodeWin = [array]::IndexOf($script:order, $script:FileNodeWindows)
            $nodeLinux = [array]::IndexOf($script:order, $script:FileNodeLinux)
            $tigerWin = [array]::IndexOf($script:order, $script:FileTigerVncWindows)
            $tigerLinux = [array]::IndexOf($script:order, $script:FileTigerVncLinux)
            $ultraZip = [array]::IndexOf($script:order, $script:FileUltraVncZip)
            $ultraInstaller = [array]::IndexOf($script:order, $script:FileUltraVncInstaller)
            $lfEngine = [array]::IndexOf($script:order, $script:FileLlamaFileExe)
            $lfQwen4Exe = [array]::IndexOf($script:order, $script:FileLlamaFileQwen4Exe)
            $lfCudaSo = [array]::IndexOf($script:order, 'ggml-cuda.so')
            $lfCudaDll = [array]::IndexOf($script:order, 'ggml-cuda.dll')
            $lfVulkanDll = [array]::IndexOf($script:order, 'ggml-vulkan.dll')
            $lfBonsai = [array]::IndexOf($script:order, $script:FileLlamaFileBonsai)
            $lfQwen = [array]::IndexOf($script:order, $script:FileLlamaFileQwen4)
            $lfGemma = [array]::IndexOf($script:order, $script:FileLlamaFileGemma)
            $lfBonsai25 = [array]::IndexOf($script:order, $script:FileLlamaFileBonsai25)
            $sevenZip | Should -BeGreaterThan $fedora
            $sevenZip | Should -BeLessThan $pythonEmbed
            $putty | Should -BeGreaterThan $fedora
            $putty | Should -BeLessThan $pythonEmbed
            $cyberduck | Should -BeGreaterThan $fedora
            $cyberduck | Should -BeLessThan $pythonEmbed
            $duck | Should -BeGreaterThan $cyberduck
            $duck | Should -BeLessThan $pythonEmbed
            $duckRpm | Should -BeGreaterThan $duck
            $duckRpm | Should -BeLessThan $pythonEmbed
            $pythonEmbed | Should -BeGreaterThan $fedora
            $pythonInstaller | Should -BeGreaterThan $pythonEmbed
            $tabbyDeb | Should -BeGreaterThan $pythonInstaller
            $tabbyRpm | Should -BeGreaterThan $tabbyDeb
            $tabbyZip | Should -BeGreaterThan $tabbyRpm
            $tabbyZip | Should -BeLessThan $winScp
            $goLinux | Should -BeGreaterThan $fedora
            $goWin | Should -BeGreaterThan $goLinux
            $nodeLinux | Should -BeGreaterThan $goWin
            $nodeWin | Should -BeGreaterThan $nodeLinux
            $nodeWin | Should -BeLessThan $pythonEmbed
            $tigerLinux | Should -BeGreaterThan $tabbyZip
            $tigerWin | Should -BeGreaterThan $tigerLinux
            $ultraZip | Should -BeGreaterThan $tigerWin
            $ultraInstaller | Should -BeGreaterThan $ultraZip
            $ultraInstaller | Should -BeLessThan $winScp
            $winScp | Should -BeGreaterThan $pythonInstaller
            $lfEngine | Should -BeGreaterThan $goWin
            $lfEngine | Should -BeLessThan $nodeWin
            $lfQwen4Exe | Should -BeGreaterThan $lfEngine
            $lfQwen4Exe | Should -BeLessThan $lfCudaSo
            $lfCudaSo | Should -BeGreaterThan $lfEngine
            $lfCudaDll | Should -BeGreaterThan $lfCudaSo
            $lfVulkanDll | Should -BeGreaterThan $lfCudaDll
            $lfBonsai | Should -BeGreaterThan $lfVulkanDll
            $lfQwen | Should -BeGreaterThan $lfBonsai
            $lfGemma | Should -BeGreaterThan $lfBonsai
            $lfLfm = [array]::IndexOf($script:order, $script:FileLlamaFileLfm)
            $lfLfm | Should -BeGreaterThan $lfGemma
            $lfBonsai25 | Should -BeGreaterThan $lfLfm
            $lfQwen | Should -BeGreaterThan $lfBonsai25
            $lfGemma | Should -BeLessThan $nodeWin
            $lfBonsai25 | Should -BeLessThan $nodeWin
            $lfQwen | Should -BeLessThan $nodeWin
        }
    }

    Context 'go and node tools' {
        It 'pins Windows and Linux archives for Go and Node LTS' {
            $go = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\golang' })
            $go.Count | Should -Be 2
            foreach ($row in $go) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://go\.dev/dl/go1\.27\.5\.(windows-amd64\.zip|linux-amd64\.tar\.gz)$'
                $row.SidecarName | Should -BeNullOrEmpty
            }
            $go.FileName | Should -Contain $script:FileGoWindows
            $go.FileName | Should -Contain $script:FileGoLinux
            $node = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\nodejs' })
            $node.Count | Should -Be 2
            foreach ($row in $node) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://nodejs\.org/dist/v26\.15\.1/node-v26\.15\.1-(win-x64\.zip|linux-x64\.tar\.gz)$'
                $row.SidecarUrl | Should -Be $script:NodeSumsUrl
                $row.SidecarName | Should -Be $script:FileNodeSums
            }
            $node.FileName | Should -Contain $script:FileNodeWindows
            $node.FileName | Should -Contain $script:FileNodeLinux
        }

        It 'builds the Go readme with tar.gz-only extraction guidance' {
            $text = Get-GoReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            foreach ($row in (Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\golang' })) {
                $text.Contains($row.FileName) | Should -BeTrue
                $text.Contains($row.Hash) | Should -BeTrue
            }
            $text | Should -Match 'tar -xf'
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'GOTOOLCHAIN=local'
            $text | Should -Match 'GOPROXY=off'
            $text | Should -Match 'go version'
            $text | Should -Match 'Get-FileHash'
            $text | Should -Match 'sha256sum'
            $text | Should -Not -Match '\.tar\.xz'
            $text | Should -Not -Match '\-xJf'
        }

        It 'builds the Node readme without an xz dependency' {
            $text = Get-NodeReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            foreach ($row in (Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\nodejs' })) {
                $text.Contains($row.FileName) | Should -BeTrue
                $text.Contains($row.Hash) | Should -BeTrue
            }
            $text | Should -Match 'tar -xf'
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'node --version'
            $text | Should -Match 'npm --version'
            $text | Should -Match 'npm install --offline'
            $text | Should -Match 'symlinks'
            $text | Should -Match 'glibc 2\.28'
            $text.Contains($script:FileNodeSums) | Should -BeTrue
            $text | Should -Not -Match '\.tar\.xz'
            $text | Should -Not -Match '\-xJf'
        }
    }

    Context 'curl tools' {
        It 'pins four static cURL archives under 04-etc\curl' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\curl' })
            $rows.Count | Should -Be 4
            $base = [regex]::Escape($script:StaticCurlUrlBase)
            $tag = [regex]::Escape($script:StaticCurlTag)
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match ('^' + $base + 'curl-(windows-(x86_64|aarch64)|linux-(x86_64|aarch64)-musl)-' + $tag + '\.tar\.xz$')
                $row.FileName | Should -Be $row.Url.Substring($script:StaticCurlUrlBase.Length)
                $row.Name | Should -Match ('^static cURL ' + $tag + ' ')
                $row.AlternateUrl | Should -BeNullOrEmpty
                $row.SidecarUrl | Should -BeNullOrEmpty
                $row.SidecarName | Should -BeNullOrEmpty
                $row.Check | Should -Match 'GitHub release asset digest'
                $row.Check | Should -Match 'not a publisher-signed checksum'
                $row.Check | Should -Match 'no separate checksum file'
                $row.Check.Contains($row.Url) | Should -BeTrue
                $row.Check.Contains('content\04-etc\curl\ by hand') | Should -BeTrue
            }
            $rows.FileName | Should -Contain $script:FileCurlWinX64
            $rows.FileName | Should -Contain $script:FileCurlWinArm64
            $rows.FileName | Should -Contain $script:FileCurlLinuxX64
            $rows.FileName | Should -Contain $script:FileCurlLinuxArm64
            $hashes = @{}
            foreach ($row in $rows) { $hashes[$row.FileName] = $row.Hash }
            $hashes[$script:FileCurlWinX64] | Should -Be $script:StaticCurlWinX64Sha256
            $hashes[$script:FileCurlWinArm64] | Should -Be $script:StaticCurlWinArm64Sha256
            $hashes[$script:FileCurlLinuxX64] | Should -Be $script:StaticCurlLinuxX64Sha256
            $hashes[$script:FileCurlLinuxArm64] | Should -Be $script:StaticCurlLinuxArm64Sha256
        }

        It 'builds the cURL sheet with every archive, hash, and extraction guide' {
            $text = Get-CurlReadmeText -RunStartedUtc '2026-11-30 00:00 UTC' -WrittenUtc '2026-11-30 00:00 UTC'
            foreach ($row in (Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\curl' })) {
                $text.Contains($row.FileName) | Should -BeTrue
                $text.Contains($row.Hash) | Should -BeTrue
            }
            $text.Contains($script:StaticCurlTag) | Should -BeTrue
            $text.Contains($script:StaticCurlReleasesUrl) | Should -BeTrue
            $text.Contains($script:StaticCurlCaBundleSha256) | Should -BeTrue
            # Windows with an xz-capable tar.exe (Windows 11 22H2 and later): one command.
            $text | Should -Match ('tar -xf ' + [regex]::Escape($script:FileCurlWinX64))
            $text | Should -Match 'Windows 11 22H2 and later'
            $text.Contains('tar --version') | Should -BeTrue
            $text.Contains('liblzma') | Should -BeTrue
            # Windows whose tar.exe lacks xz: 7za from the kit's 7zip folder (reached by
            # its relative path), xz pass then tar pass, %TEMP% quoted.
            $text.Contains('..\7zip\' + $script:FileSevenZipBootstrap + ' x ..\7zip\' + $script:FileSevenZipExtra + ' "-o%TEMP%\7za"') | Should -BeTrue
            $text.Contains('"%TEMP%\7za\7za.exe" x ' + $script:FileCurlWinX64 + ' "-o%TEMP%\curl"') | Should -BeTrue
            $text.Contains('"%TEMP%\7za\7za.exe" x "%TEMP%\curl\' + ($script:FileCurlWinX64 -replace '\.xz$', '') + '" "-o%TEMP%\curl"') | Should -BeTrue
            $text.Contains('"%TEMP%\curl\curl.exe" --version') | Should -BeTrue
            # Windows ARM takes the ARM64 archive through the same 7za steps.
            $text.Contains('with ' + $script:FileCurlWinArm64 + ' and ' + ($script:FileCurlWinArm64 -replace '\.xz$', '') + '.') | Should -BeTrue
            $text | Should -Match '32-bit'
            # curl prompts for the password only without the trailing colon.
            $text.Contains('curl -u user -T file.bin sftp://host/path/') | Should -BeTrue
            $text.Contains('curl -u user -O scp://host/path/file.bin') | Should -BeTrue
            # scp/sftp need the host key in known_hosts or --hostpubsha256; -k is warned against.
            $text.Contains('SSH HOST KEYS (scp AND sftp)') | Should -BeTrue
            $text.Contains('%USERPROFILE%\.ssh\known_hosts') | Should -BeTrue
            $text.Contains('--hostpubsha256') | Should -BeTrue
            $text | Should -Match '-k skips this check:\s+do not use it'
            # A missing known_hosts file and the key-type choice are both named.
            $text.Contains('when that file is missing') | Should -BeTrue
            $text.Contains('ssh-keygen -lf /etc/ssh/ssh_host_<type>_key.pub') | Should -BeTrue
            $text.Contains('Get-FileHash .\' + $script:FileCurlWinX64 + ' -Algorithm SHA256   (' + $script:FileCurlWinArm64 + ' on ARM64)') | Should -BeTrue
            $text | Should -Not -Match '-u user:'
            $text.Contains('sha256sum CURL_ARCHIVE') | Should -BeTrue
            # Windows must call the extracted binary by path.
            $text.Contains('in cmd.exe a bare curl runs System32\curl.exe') | Should -BeTrue
            $text.Contains('unless the current folder holds the extracted') | Should -BeTrue
            $text.Contains('Invoke-WebRequest') | Should -BeTrue
            $linux = [regex]::Match($text, '(?s)HOW TO EXTRACT ON LINUX.*?QUICK USE').Value
            $linux | Should -Match 'uname -m.*x86_64'
            $linux | Should -Match 'aarch64'
            $linux | Should -Match '(?s)tar -xf CURL_ARCHIVE.*\.\./busybox/.*tar -xzf BUSYBOX_ARCHIVE.*\./busybox tar -xf CURL_ARCHIVE'
            $linux | Should -Not -Match '\d+\.\d+\.\d+|WITHOUT XZ OR TAR|no fallback'
            $text | Should -Match '--cacert'
            $text | Should -Match 'not a publisher-signed checksum'
            $text | Should -Match 'musl'
            $text | Should -Match 'Windows PE is untested'
            $text | Should -Not -Match '(WINX64|WINARM64|LINX64|LINARM64)(FILE|HASH|TAR)|CURLTAG|CURLVER|CURLREL|CURLSRC|CABUNDLEHASH|SEVENZR|SEVENZEXTRA|BBFILE'
        }

        It 'names static cURL in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            ($script:planLines -join "`n") | Should -Match ('static cURL ' + [regex]::Escape($script:StaticCurlTag))
        }
    }

    Context 'busybox tools' {
        It 'pins both musl archives with one release checksum file' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\busybox' })
            $rows.Count | Should -Be 2
            foreach ($asset in @(
                @{ File = $script:FileBusyboxLinuxX64; Hash = $script:BusyboxLinuxX64Sha256 }
                @{ File = $script:FileBusyboxLinuxArm64; Hash = $script:BusyboxLinuxArm64Sha256 }
            )) {
                $row = $rows | Where-Object FileName -eq $asset.File
                $row.HashKind | Should -Be 'Pinned'
                $row.Url | Should -Be ($script:BusyboxUrlBase + $asset.File)
                $row.Hash | Should -Be $asset.Hash
                $row.SidecarUrl | Should -Be ($script:BusyboxUrlBase + 'SHA256SUMS')
                $row.SidecarName | Should -Be $script:FileBusyboxSums
                $row.Check.Contains($row.Url) | Should -BeTrue
                $row.Check.Contains('content\04-etc\busybox\ by hand') | Should -BeTrue
            }
        }

        It 'builds the BusyBox sheet with both hashes and the no-xz extraction guide' {
            $text = Get-BusyboxReadmeText -RunStartedUtc '2026-11-30 00:00 UTC' -WrittenUtc '2026-11-30 00:00 UTC'
            $text.Contains($script:FileBusyboxLinuxX64) | Should -BeTrue
            $text.Contains($script:BusyboxLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:BusyboxSourceUrl) | Should -BeTrue
            $text.Contains($script:BusyboxVersion) | Should -BeTrue
            $text.Contains($script:BusyboxReleased) | Should -BeTrue
            $text.Contains($script:FileBusyboxLinuxArm64) | Should -BeTrue
            $text.Contains($script:BusyboxLinuxArm64Sha256) | Should -BeTrue
            $text.Contains($script:FileBusyboxSums) | Should -BeTrue
            $text | Should -Match 'After verifying both archives, remove untracked old downloads\s+and extracted binaries by hand'
            $guide = [regex]::Match($text, '(?s)GET STARTED.*?INTEGRITY').Value
            $guide | Should -Match '(?s)uname -m.*x86_64.*aarch64.*tar -xzf BUSYBOX_ARCHIVE.*\./busybox tar -xf CURL_ARCHIVE'
            $guide | Should -Not -Match '\d+\.\d+\.\d+|x86_64 only'
            $text | Should -Match 'unxz -c'
            $text | Should -Match 'Do not rely on BusyBox.*TLS'
            $text | Should -Not -Match 'busybox wget'
        }

        It 'names BusyBox in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            ($script:planLines -join "`n") | Should -Match ('BusyBox ' + [regex]::Escape($script:BusyboxVersion))
        }
    }

    Context 'edit and tmux tools' {
        It 'pins the official Microsoft Edit Windows and Linux release assets under 04-etc\edit' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\edit' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://github\.com/microsoft/edit/releases/download/v2\.1\.0/edit-2\.1\.0-x86_64-(windows\.zip|linux-gnu\.tar\.gz)$'
                $row.SidecarUrl | Should -BeNullOrEmpty
                $row.SidecarName | Should -BeNullOrEmpty
                $row.Check | Should -Match 'GitHub release asset digest'
                $row.Check | Should -Match 'not a publisher-signed checksum'
                $row.Check | Should -Match 'publishes no separate checksum file'
                $row.Check.Contains('content\04-etc\edit\ by hand') | Should -BeTrue
            }
            $rows.FileName | Should -Contain $script:FileEditWindows
            $rows.FileName | Should -Contain $script:FileEditLinuxX64
            ($rows | Where-Object { $_.FileName -eq $script:FileEditWindows }).Hash | Should -Be $script:EditWindowsSha256
            ($rows | Where-Object { $_.FileName -eq $script:FileEditLinuxX64 }).Hash | Should -Be $script:EditLinuxX64Sha256
        }

        It 'builds the Microsoft Edit sheet with extraction, requirements, and hashes' {
            $text = Get-EditReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $text.Contains($script:FileEditWindows) | Should -BeTrue
            $text.Contains($script:FileEditLinuxX64) | Should -BeTrue
            $text.Contains($script:EditWindowsSha256) | Should -BeTrue
            $text.Contains($script:EditLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:EditReleasesUrl) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'chmod \+x edit'
            $text | Should -Match 'GLIBC_2\.34'
            $text | Should -Match 'ICU is optional'
            $text | Should -Match 'publishes no separate checksum file'
            $text | Should -Match 'not publisher-signed checksums'
            $text | Should -Not -Match 'EDFILEWIN|EDFILELNX|EDVER|EDWINHASH|EDLNXHASH|EDSOURCE'
        }

        It 'pins the official static tmux Linux x64 build under 04-etc\tmux' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\tmux' })
            $rows.Count | Should -Be 1
            $row = $rows[0]
            $row.HashKind | Should -Be 'Pinned'
            $row.FileName | Should -Be $script:FileTmuxLinuxX64
            $row.Url | Should -Be ($script:TmuxUrlBase + $script:FileTmuxLinuxX64)
            $row.Hash | Should -Be $script:TmuxLinuxX64Sha256
            $row.SidecarUrl | Should -BeNullOrEmpty
            $row.SidecarName | Should -BeNullOrEmpty
            $row.About | Should -Match 'static Linux x86-64'
            $row.Check | Should -Match 'tmux/tmux-builds'
            $row.Check | Should -Match 'publishes no separate checksum file'
            $row.Check.Contains('content\04-etc\tmux\ by hand') | Should -BeTrue
        }

        It 'builds the tmux sheet with extraction and hash guidance' {
            $text = Get-TmuxReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $text.Contains($script:FileTmuxLinuxX64) | Should -BeTrue
            $text.Contains($script:TmuxLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:TmuxReleasesUrl) | Should -BeTrue
            $text.Contains($script:TmuxVersion) | Should -BeTrue
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'chmod \+x tmux'
            $text | Should -Match 'tmux -V'
            $text | Should -Match 'static musl'
            $text | Should -Match 'publishes no separate checksum file'
            $text | Should -Match 'LICENSES\.tar\.gz'
            $text | Should -Not -Match 'TMFILE|TMVER|TMHASH|TMSOURCE'
        }

        It 'names Edit and tmux in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('Microsoft Edit ' + [regex]::Escape($script:EditVersion))
            $plan | Should -Match ('tmux ' + [regex]::Escape($script:TmuxVersion))
        }
    }

    Context 'btop tools' {
        It 'pins the official static btop Linux x64 build under 04-etc\btop' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\btop' })
            $rows.Count | Should -Be 1
            $row = $rows[0]
            $row.HashKind | Should -Be 'Pinned'
            $row.FileName | Should -Be $script:FileBtopLinuxX64
            $row.Url | Should -Be ($script:BtopUrlBase + $script:FileBtopLinuxX64)
            $row.Hash | Should -Be $script:BtopLinuxX64Sha256
            $row.SidecarUrl | Should -BeNullOrEmpty
            $row.SidecarName | Should -BeNullOrEmpty
            $row.About | Should -Match 'static musl'
            $row.Check | Should -Match 'aristocratos/btop'
            $row.Check | Should -Match 'publishes no separate checksum file'
            $row.Check.Contains('content\04-etc\btop\ by hand') | Should -BeTrue
        }

        It 'builds the btop sheet with extraction, options, caveats, and hashes' {
            $text = Get-BtopReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $text.Contains($script:FileBtopLinuxX64) | Should -BeTrue
            $text.Contains($script:BtopLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:BtopReleasesUrl) | Should -BeTrue
            $text.Contains($script:BtopVersion) | Should -BeTrue
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'chmod \+x btop/bin/btop'
            $text | Should -Match 'btop --version'
            $text | Should -Match '--themes-dir'
            $text | Should -Match 'static musl'
            $text | Should -Match 'no GPU monitoring support'
            $text | Should -Match 'no native Windows build'
            $text | Should -Match 'publishes no separate checksum file'
            $text | Should -Not -Match 'BTFILE|BTVER|BTHASH|BTSOURCE'
        }

        It 'names btop in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('btop ' + [regex]::Escape($script:BtopVersion))
        }
    }

    Context 'zstd tools' {
        It 'pins the official zstd Windows ZIP and the thejjw static Linux build under 04-etc\zstd' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\zstd' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.SidecarUrl | Should -BeNullOrEmpty
                $row.SidecarName | Should -BeNullOrEmpty
                $row.Check.Contains('content\04-etc\zstd\ by hand') | Should -BeTrue
            }
            $win = @($rows | Where-Object { $_.FileName -eq $script:FileZstdWindows })
            $lin = @($rows | Where-Object { $_.FileName -eq $script:FileZstdLinuxX64 })
            $win.Count | Should -Be 1
            $lin.Count | Should -Be 1
            $win[0].Url | Should -Be ($script:ZstdUrlBase + $script:FileZstdWindows)
            $win[0].Hash | Should -Be $script:ZstdWindowsSha256
            $win[0].About | Should -Match 'official GitHub ZIP'
            $win[0].Check | Should -Match 'not a publisher-signed checksum'
            $lin[0].Url | Should -Be ($script:ZstdLinuxBuildUrlBase + $script:FileZstdLinuxX64)
            $lin[0].Hash | Should -Be $script:ZstdLinuxX64Sha256
            $lin[0].About | Should -Match 'thejjw/zstd-static'
            $lin[0].Check | Should -Match 'pinned upstream source tarball'
            (Get-TopicReadmeMeta -Topic 'zstd').Note | Should -Match 'no Linux binary'
        }

        It 'builds the zstd sheet with extraction, formats, licenses, and hashes' {
            $text = Get-ZstdReadmeText -RunStartedUtc '2026-12-16 00:00 UTC' -WrittenUtc '2026-12-16 00:00 UTC'
            $text.Contains($script:FileZstdWindows) | Should -BeTrue
            $text.Contains($script:FileZstdLinuxX64) | Should -BeTrue
            $text.Contains($script:ZstdWindowsSha256) | Should -BeTrue
            $text.Contains($script:ZstdLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:ZstdReleasesUrl) | Should -BeTrue
            $text.Contains($script:ZstdLinuxBuildReleasesUrl) | Should -BeTrue
            $text.Contains($script:ZstdVersion) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'zstd\.exe --version'
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'chmod \+x zstd-'
            $text | Should -Match 'static-pie'
            $text | Should -Match 'no \.xz'
            $text | Should -Match 'BSD-3-Clause'
            $text | Should -Match 'CVE-2026-124851'
            $text | Should -Match 'not publisher-signed checksums'
            $text | Should -Not -Match 'ZSTWINFILE|ZSTLNFILE|ZSTVER|ZSTWINHASH|ZSTLNHASH|ZSTSRC|ZSTWINPAGE|ZSTLNPAGE'
        }

        It 'names zstd in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('zstd ' + [regex]::Escape($script:ZstdVersion))
        }
    }

    Context 'eza tools' {
        It 'pins the official eza Windows and Linux release assets under 04-etc\eza' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\eza' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://github\.com/eza-community/eza/releases/download/v0\.23\.5/eza(\.exe)?_x86_64-(?:pc-windows-gnu\.zip|unknown-linux-musl\.tar\.gz)$'
                $row.SidecarUrl | Should -BeNullOrEmpty
                $row.SidecarName | Should -BeNullOrEmpty
                $row.Check | Should -Match 'release-notes sha256sum list'
                $row.Check | Should -Match 'not a publisher-signed checksum'
                $row.Check | Should -Match 'no separate checksum asset file'
                $row.Check.Contains('content\04-etc\eza\ by hand') | Should -BeTrue
            }
            $rows.FileName | Should -Contain $script:FileEzaWindows
            $rows.FileName | Should -Contain $script:FileEzaLinuxX64
            ($rows | Where-Object { $_.FileName -eq $script:FileEzaWindows }).Hash | Should -Be $script:EzaWindowsSha256
            ($rows | Where-Object { $_.FileName -eq $script:FileEzaLinuxX64 }).Hash | Should -Be $script:EzaLinuxX64Sha256
        }

        It 'builds the eza sheet with extraction, caveats, and hashes' {
            $text = Get-EzaReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $text.Contains($script:FileEzaWindows) | Should -BeTrue
            $text.Contains($script:FileEzaLinuxX64) | Should -BeTrue
            $text.Contains($script:EzaWindowsSha256) | Should -BeTrue
            $text.Contains($script:EzaLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:EzaReleasesUrl) | Should -BeTrue
            $text.Contains($script:EzaVersion) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'chmod \+x eza'
            $text | Should -Match 'static-pie'
            $text | Should -Match 'EUPL-1\.2'
            $text | Should -Match 'unsigned'
            $text | Should -Not -Match 'EZAWIN|EZALNX|EZVER|EZWINHASH|EZLNXHASH|EZASOURCE'
        }

        It 'names eza in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('eza ' + [regex]::Escape($script:EzaVersion))
        }
    }

    Context 'ripgrep tools' {
        It 'pins the official ripgrep Windows and Linux assets with sidecars under 04-etc\ripgrep' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\ripgrep' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://github\.com/BurntSushi/ripgrep/releases/download/16\.0\.0/ripgrep-16\.0\.0-x86_64-(?:pc-windows-msvc\.zip|unknown-linux-musl\.tar\.gz)$'
                $row.SidecarUrl | Should -Be ($row.Url + '.sha256')
                $row.SidecarName | Should -Be ($row.FileName + '.sha256')
                $row.Check | Should -Match '\.sha256 sidecar'
                $row.Check | Should -Match 'not a publisher signature'
                $row.Check.Contains('content\04-etc\ripgrep\ by hand') | Should -BeTrue
            }
            $rows.FileName | Should -Contain $script:FileRipgrepWindows
            $rows.FileName | Should -Contain $script:FileRipgrepLinuxX64
            ($rows | Where-Object { $_.FileName -eq $script:FileRipgrepWindows }).Hash | Should -Be $script:RipgrepWindowsSha256
            ($rows | Where-Object { $_.FileName -eq $script:FileRipgrepLinuxX64 }).Hash | Should -Be $script:RipgrepLinuxX64Sha256
        }

        It 'builds the ripgrep sheet with extraction, sidecars, licenses, and hashes' {
            $text = Get-RipgrepReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $text.Contains($script:FileRipgrepWindows) | Should -BeTrue
            $text.Contains($script:FileRipgrepLinuxX64) | Should -BeTrue
            $text.Contains($script:FileRipgrepWindowsSha256) | Should -BeTrue
            $text.Contains($script:FileRipgrepLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:RipgrepWindowsSha256) | Should -BeTrue
            $text.Contains($script:RipgrepLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:RipgrepReleasesUrl) | Should -BeTrue
            $text.Contains($script:RipgrepVersion) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'chmod \+x ripgrep-'
            $text | Should -Match 'static-pie'
            $text | Should -Match 'PCRE2'
            $text | Should -Match 'Unlicense and MIT'
            $text | Should -Match 'CertUtil-style'
            $text | Should -Match 'sha256sum-style'
            $text | Should -Not -Match 'WINFILE|LINFILE|WINSHA|LINSHA|WINHASH|LINHASH|RGVER|RGRELEASE'
        }

        It 'names ripgrep in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('ripgrep ' + [regex]::Escape($script:RipgrepVersion))
        }
    }

    Context 'bat tools' {
        It 'pins the official bat Windows and Linux release assets under 04-etc\bat' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\bat' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://github\.com/sharkdp/bat/releases/download/v0\.27\.0/bat-v0\.27\.0-x86_64-(?:pc-windows-msvc\.zip|unknown-linux-musl\.tar\.gz)$'
                $row.SidecarUrl | Should -BeNullOrEmpty
                $row.SidecarName | Should -BeNullOrEmpty
                $row.Check | Should -Match 'GitHub release asset digest'
                $row.Check | Should -Match 'not a publisher-signed checksum'
                $row.Check | Should -Match 'publishes no separate checksum file'
                $row.Check.Contains('content\04-etc\bat\ by hand') | Should -BeTrue
            }
            $rows.FileName | Should -Contain $script:FileBatWindows
            $rows.FileName | Should -Contain $script:FileBatLinuxX64
            ($rows | Where-Object { $_.FileName -eq $script:FileBatWindows }).Hash | Should -Be $script:BatWindowsSha256
            ($rows | Where-Object { $_.FileName -eq $script:FileBatLinuxX64 }).Hash | Should -Be $script:BatLinuxX64Sha256
        }

        It 'builds the bat sheet with extraction, CRT note, licenses, and hashes' {
            $text = Get-BatReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $text.Contains($script:FileBatWindows) | Should -BeTrue
            $text.Contains($script:FileBatLinuxX64) | Should -BeTrue
            $text.Contains($script:BatWindowsSha256) | Should -BeTrue
            $text.Contains($script:BatLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:BatReleasesUrl) | Should -BeTrue
            $text.Contains($script:BatVersion) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'chmod \+x bat-'
            $text | Should -Match 'static-pie'
            $text | Should -Match 'statically link the'
            $text | Should -Match 'Apache-2\.0'
            $text | Should -Match 'MIT'
            $text | Should -Match 'unsigned'
            $text | Should -Not -Match 'WINFILE|LINFILE|WINHASH|LINHASH|BATVER|BATRELEASE'
        }

        It 'names bat in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('bat ' + [regex]::Escape($script:BatVersion))
        }
    }

    Context 'aria2 tools' {
        It 'pins the official aria2 Windows ZIP and the static musl Linux build under 04-etc\aria2' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\aria2' })
            $rows.Count | Should -Be 2
            $win = @($rows | Where-Object { $_.FileName -eq $script:FileAria2Windows })
            $lin = @($rows | Where-Object { $_.FileName -eq $script:FileAria2LinuxX64 })
            $win.Count | Should -Be 1
            $lin.Count | Should -Be 1
            $win[0].Url | Should -Be ($script:Aria2UrlBase + $script:FileAria2Windows)
            $win[0].Hash | Should -Be $script:Aria2WindowsSha256
            $win[0].Check | Should -Match 'aria2\.org/install/windows'
            $win[0].Check | Should -Match 'first-download SHA-256'
            $win[0].Check | Should -Match 'predates GitHub asset digests'
            $win[0].About | Should -Match 'native Windows TLS'
            $win[0].About | Should -Match 'TLSv1\.3 does not work'
            $win[0].About | Should -Not -Match '--ca-certificate'
            $win[0].Check | Should -Match 'needs no CA bundle'
            $win[0].Check | Should -Match 'TLSv1\.3 does not work'
            (Get-TopicReadmeMeta -Topic 'aria2').Note | Should -Match 'native Windows TLS'
            $lin[0].Url | Should -Be ($script:Aria2LinuxBuildUrlBase + $script:FileAria2LinuxX64)
            $lin[0].Hash | Should -Be $script:Aria2LinuxX64Sha256
            $lin[0].SidecarUrl | Should -BeNullOrEmpty
            $lin[0].SidecarName | Should -BeNullOrEmpty
            $lin[0].About | Should -Match 'thejjw/aria2-static'
            $lin[0].About | Should -Match 'static musl build'
            $lin[0].About | Should -Match 'OpenSSL 3\.5\.10'
            $lin[0].About | Should -Match 'legacy provider'
            $lin[0].About | Should -Match 'RC4-based BitTorrent MSE'
            $lin[0].About | Should -Match 'ca-certificates\.crt'
            $lin[0].About | Should -Not -Match 'OpenSSL 1\.1\.1w'
            $lin[0].Check | Should -Match 'thejjw/aria2-static'
            $lin[0].Check | Should -Match 'no Linux binary'
            $lin[0].Check | Should -Match 'GitHub release asset digest'
            $lin[0].Check | Should -Match '60a420ad7085eb616cb6e2bdf0a7206d68ff3d37fb5a956dc44242eb2f79b66b'
            $lin[0].Check | Should -Match 'OpenSSL 3\.5\.10'
            $lin[0].Check | Should -Match 'legacy provider'
            $lin[0].Check | Should -Not -Match 'OpenSSL/1\.1\.1w'
            (Get-TopicReadmeMeta -Topic 'aria2').Note | Should -Match 'OpenSSL 3\.5\.10'
            (Get-TopicReadmeMeta -Topic 'aria2').Note | Should -Match 'legacy provider'
            (Get-TopicReadmeMeta -Topic 'aria2').Note | Should -Not -Match 'end-of-life'
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.SidecarUrl | Should -BeNullOrEmpty
                $row.SidecarName | Should -BeNullOrEmpty
                $row.Check.Contains('content\04-etc\aria2\ by hand') | Should -BeTrue
            }
        }

        It 'builds the aria2 sheet with both builds, extraction, CA notes, licenses, and hashes' {
            $text = Get-Aria2ReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $text.Contains($script:FileAria2Windows) | Should -BeTrue
            $text.Contains($script:FileAria2LinuxX64) | Should -BeTrue
            $text.Contains($script:Aria2WindowsSha256) | Should -BeTrue
            $text.Contains($script:Aria2LinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:Aria2ReleasesUrl) | Should -BeTrue
            $text.Contains($script:Aria2LinuxBuildReleasesUrl) | Should -BeTrue
            $text.Contains($script:Aria2Version) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'chmod \+x aria2-'
            $text | Should -Match 'static-pie linked'
            $text | Should -Match 'OpenSSL 3\.5\.10'
            $text | Should -Match 'native Windows TLS'
            $text | Should -Match 'TLSv1\.3 does not work'
            $text | Should -Match 'no CA bundle flag is needed'
            $text | Should -Not -Match 'HTTPS needs a CA certificate bundle'
            $text | Should -Match 'ca-certificates\.crt'
            $text | Should -Match '--ca-certificate'
            $text | Should -Match 'PATCH NOTE'
            $text | Should -Match 'RC4-based BitTorrent MSE'
            $text | Should -Match 'Prefer a distro aria2 package'
            $text | Should -Match 'GPL-2\.0-or-later'
            $text | Should -Match 'thejjw/aria2-static'
            $text | Should -Match 'no Linux binary'
            $text | Should -Match 'unsigned'
            $text | Should -Not -Match 'dmesg00|OpenSSL 1\.1\.1w|OpenSSL/1\.1\.1w|end-of-life'
            $text | Should -Not -Match 'AZWINFILE|AZLNFILE|AZWINHASH|AZLNHASH|AZVERSION|AZRELEASEURL|AZBUILDURL'
        }

        It 'names aria2 in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('aria2 ' + [regex]::Escape($script:Aria2Version))
        }
    }

    Context 'jq tools' {
        It 'pins the official jq Windows and Linux executables with the shared sidecar under 04-etc\jq' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\jq' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://github\.com/jqlang/jq/releases/download/jq-1\.8\.2/jq-(?:windows-amd64\.exe|linux-amd64)$'
                $row.SidecarUrl | Should -Be $script:JqSumsUrl
                $row.SidecarName | Should -Be $script:FileJqSums
                $row.Check | Should -Match 'sha256sum\.txt sidecar'
                $row.Check | Should -Match 'GitHub asset digest'
                $row.Check | Should -Match 'unsigned'
                $row.Check.Contains('content\04-etc\jq\ by hand') | Should -BeTrue
            }
            ($rows | Where-Object { $_.FileName -eq $script:FileJqWindows }).Hash | Should -Be $script:JqWindowsSha256
            ($rows | Where-Object { $_.FileName -eq $script:FileJqLinuxX64 }).Hash | Should -Be $script:JqLinuxX64Sha256
        }

        It 'builds the jq sheet with executable use, sidecar, license, and hashes' {
            $text = Get-JqReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $text.Contains($script:FileJqWindows) | Should -BeTrue
            $text.Contains($script:FileJqLinuxX64) | Should -BeTrue
            $text.Contains($script:FileJqSums) | Should -BeTrue
            $text.Contains($script:JqSumsUrl) | Should -BeTrue
            $text.Contains($script:JqWindowsSha256) | Should -BeTrue
            $text.Contains($script:JqLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:JqReleasesUrl) | Should -BeTrue
            $text.Contains($script:JqVersion) | Should -BeTrue
            $text | Should -Match 'chmod \+x'
            $text | Should -Match 'statically linked'
            $text | Should -Match 'sha256sum'
            $text | Should -Match 'MIT'
            $text | Should -Match 'unsigned'
            $text | Should -Not -Match 'JQWINFILE|JQLINFILE|JQWINSHA|JQLINSHA|JQSUMSFILE|JQSUMSURL|JQVER|JQRELEASEURL'
        }

        It 'names jq in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('jq ' + [regex]::Escape($script:JqVersion))
        }
    }

    Context 'shellcheck tools' {
        It 'pins the official ShellCheck Windows and Linux archives under 04-etc\shellcheck' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\shellcheck' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://github\.com/koalaman/shellcheck/releases/download/v0\.12\.0/shellcheck-v0\.12\.0(?:\.zip|\.linux\.x86_64\.tar\.gz)$'
                $row.SidecarUrl | Should -BeNullOrEmpty
                $row.SidecarName | Should -BeNullOrEmpty
                $row.Check | Should -Match 'GitHub release asset digest'
                $row.Check | Should -Match 'not a publisher-signed checksum'
                $row.Check | Should -Match 'publishes no checksum file'
                $row.Check.Contains('content\04-etc\shellcheck\ by hand') | Should -BeTrue
            }
            $rows.FileName | Should -Contain $script:FileShellCheckWindows
            $rows.FileName | Should -Contain $script:FileShellCheckLinuxX64
            ($rows | Where-Object { $_.FileName -eq $script:FileShellCheckWindows }).Hash | Should -Be $script:ShellCheckWindowsSha256
            ($rows | Where-Object { $_.FileName -eq $script:FileShellCheckLinuxX64 }).Hash | Should -Be $script:ShellCheckLinuxX64Sha256
        }

        It 'builds the ShellCheck sheet with extraction, static linkage, and license' {
            $text = Get-ShellCheckReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $text.Contains($script:FileShellCheckWindows) | Should -BeTrue
            $text.Contains($script:FileShellCheckLinuxX64) | Should -BeTrue
            $text.Contains($script:ShellCheckWindowsSha256) | Should -BeTrue
            $text.Contains($script:ShellCheckLinuxX64Sha256) | Should -BeTrue
            $text.Contains($script:ShellCheckReleasesUrl) | Should -BeTrue
            $text.Contains($script:ShellCheckVersion) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'tar -xzf'
            $text | Should -Match 'chmod \+x'
            $text | Should -Match 'statically linked'
            $text | Should -Match 'GPL-3\.0|GNU General Public License version 3'
            $text | Should -Match 'unsigned'
            $text | Should -Not -Match 'SCWINFILE|SCLINFILE|SCWINSHA|SCLINSHA|SCVER|SCRELEASEURL'
        }

        It 'names ShellCheck in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('ShellCheck ' + [regex]::Escape($script:ShellCheckVersion))
        }
    }

    Context 'third-party static Linux tools' {
        It 'pins cmatrix from StaticHub and lynx and bubblewrap from own static builds' {
            $lynx = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\lynx' })
            $cm = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\cmatrix' })
            $bw = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\bwrap' })
            $lynx.Count | Should -Be 1
            $cm.Count | Should -Be 1
            $bw.Count | Should -Be 1
            $lynx[0].Url | Should -Be ($script:LynxUrlBase + $script:FileLynxLinuxX64)
            $lynx[0].SidecarUrl | Should -BeNullOrEmpty
            $lynx[0].SidecarName | Should -BeNullOrEmpty
            $lynx[0].Hash | Should -Be $script:LynxLinuxX64Sha256
            $lynx[0].About | Should -Match 'thejjw/lynx-static'
            $lynx[0].About | Should -Match 'static musl build'
            $lynx[0].About | Should -Match '2\.9\.3'
            $lynx[0].About | Should -Match 'OpenSSL 3\.5\.10'
            $lynx[0].About | Should -Match 'Not fully standalone'
            $lynx[0].About | Should -Match 'lynx\.cfg'
            $lynx[0].About | Should -Match 'LYNX_CFG'
            $lynx[0].About | Should -Match 'NLS is disabled'
            $lynx[0].Check | Should -Match 'thejjw/lynx-static'
            $lynx[0].Check | Should -Match 'source tarballs only'
            $lynx[0].Check | Should -Match 'GitHub release asset digest'
            $lynx[0].Check | Should -Match '174b7f2866a60f3247ba75f5c7dbb10b124aede4a1359312de15f3bfebd2050f'
            $lynx[0].Check | Should -Match 'exits 1'
            $lynx[0].Check | Should -Match 'run-lynx'
            (Get-TopicReadmeMeta -Topic 'lynx').Note | Should -Match 'Not fully standalone'
            (Get-TopicReadmeMeta -Topic 'lynx').Note | Should -Match 'LYNX_CFG'
            (Get-TopicReadmeMeta -Topic 'lynx').Note | Should -Match 'NLS disabled'
            $cm[0].Url | Should -Be ($script:CMatrixUrlBase + $script:FileCMatrixLinuxX64)
            $cm[0].SidecarUrl | Should -Be ($script:CMatrixUrlBase + $script:FileCMatrixSidecar)
            $cm[0].SidecarName | Should -Be $script:FileCMatrixSidecar
            $cm[0].Hash | Should -Be $script:CMatrixLinuxX64Sha256
            $cm[0].Check | Should -Match 'source tarball only'
            $cm[0].Check | Should -Match 'not an upstream artifact'
            $bw[0].Url | Should -Be ($script:BwrapUrlBase + $script:FileBwrapLinuxX64)
            $bw[0].SidecarUrl | Should -BeNullOrEmpty
            $bw[0].SidecarName | Should -BeNullOrEmpty
            $bw[0].Hash | Should -Be $script:BwrapLinuxX64Sha256
            $bw[0].About | Should -Match 'thejjw/bubblewrap-static'
            $bw[0].About | Should -Match '0\.13\.1'
            $bw[0].About | Should -Not -Match '0\.11\.0'
            $bw[0].About | Should -Match 'user namespaces'
            $bw[0].About | Should -Match 'removed setuid mode in v0\.12\.0'
            $bw[0].About | Should -Match 'no setuid or file capabilities'
            $bw[0].Check | Should -Match 'thejjw/bubblewrap-static'
            $bw[0].Check | Should -Match 'source only'
            $bw[0].Check | Should -Match 'b5cdc362b4bbe8906318ec68418de1fb050a8c6701534a81c0e94088ad74c22e'
            $bw[0].Check | Should -Match 'removed upstream in v0\.12\.0'
            $bw[0].Check | Should -Match 'no setuid or file capabilities'
            $cm[0].Check | Should -Match 'third-party'
            foreach ($row in @($lynx[0], $cm[0], $bw[0])) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Not -Match '/main/'
            }
        }

        It 'builds the lynx, cmatrix, and bubblewrap sheets with warnings and hashes' {
            $lynxText = Get-LynxReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $lynxText.Contains($script:FileLynxLinuxX64) | Should -BeTrue
            $lynxText.Contains($script:LynxLinuxX64Sha256) | Should -BeTrue
            $lynxText.Contains($script:LynxReleasesUrl) | Should -BeTrue
            $lynxText | Should -Match 'thejjw/lynx-static'
            $lynxText | Should -Match '2\.9\.3'
            $lynxText | Should -Match 'OpenSSL 3\.5\.10'
            $lynxText | Should -Match 'GNU General Public License version 2'
            $lynxText | Should -Match 'static-pie'
            $lynxText | Should -Match 'Not fully standalone'
            $lynxText | Should -Match 'CONFIG REQUIREMENT'
            $lynxText | Should -Match 'Configuration file "/etc/lynx/lynx\.cfg" is not available\.'
            $lynxText | Should -Match '-cfg='
            $lynxText | Should -Match 'run-lynx'
            $lynxText | Should -Match 'LYNX_CFG'
            $lynxText | Should -Match 'local-dump-ok'
            $lynxText | Should -Match 'TERM and terminfo'
            $lynxText | Should -Match 'thejjw/lynx-static build \(there is no sidecar file\)'
            $lynxText | Should -Not -Match 'third-party|ALPack|2\.9\.2|OpenSSL 3\.5\.1\b'
            $lynxText | Should -Not -Match 'LYNXFILE|LYNXHASH|LYNXVER|LYNXRELEASEURL'
            $cmText = Get-CMatrixReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $cmText.Contains($script:FileCMatrixLinuxX64) | Should -BeTrue
            $cmText.Contains($script:FileCMatrixSidecar) | Should -BeTrue
            $cmText.Contains($script:CMatrixLinuxX64Sha256) | Should -BeTrue
            $cmText.Contains($script:CMatrixReleasesUrl) | Should -BeTrue
            $cmText | Should -Match 'third-party'
            $cmText | Should -Match 'GNU General Public License version 3'
            $cmText | Should -Match 'compiled 2026-04-22'
            $cmText | Should -Not -Match 'CMFILE|CMHASH|CMSIDECAR|CMVER|CMRELEASEURL'
            $bwText = Get-BwrapReadmeText -RunStartedUtc '2026-12-15 00:00 UTC' -WrittenUtc '2026-12-15 00:00 UTC'
            $bwText.Contains($script:FileBwrapLinuxX64) | Should -BeTrue
            $bwText.Contains($script:BwrapLinuxX64Sha256) | Should -BeTrue
            $bwText.Contains($script:BwrapReleasesUrl) | Should -BeTrue
            $bwText | Should -Match 'thejjw/bubblewrap-static'
            $bwText | Should -Match '0\.13\.1'
            $bwText | Should -Not -Match '0\.11\.0'
            $bwText | Should -Match 'user namespaces'
            $bwText | Should -Match 'setuid'
            $bwText | Should -Match 'no\s+setuid bit or file capabilities'
            $bwText | Should -Match 'LGPL-2\.1-or-later'
            $bwText | Should -Match 'no sidecar file'
            $bwText | Should -Not -Match 'third-party|ALPack'
            $bwText | Should -Not -Match 'BWPFILE|BWPHASH|BWPVER|BWPRELEASEURL'
        }

        It 'names lynx, cmatrix, and bubblewrap in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('lynx ' + [regex]::Escape($script:LynxVersion))
            $plan | Should -Match ('cmatrix ' + [regex]::Escape($script:CMatrixVersion))
            $plan | Should -Match ('bubblewrap ' + [regex]::Escape($script:BwrapVersion))
        }
    }

    Context 'vnc tools' {
        It 'pins TigerVNC and UltraVNC artifacts under 04-etc' {
            $tiger = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\tigervnc' })
            $tiger.Count | Should -Be 2
            foreach ($row in $tiger) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://sourceforge\.net/projects/tigervnc/files/stable/1\.16\.2/(vncviewer64-1\.16\.2\.exe|tigervnc-1\.16\.2\.x86_64\.tar\.gz)/download$'
                $row.SidecarName | Should -BeNullOrEmpty
            }
            $tiger.FileName | Should -Contain $script:FileTigerVncWindows
            $tiger.FileName | Should -Contain $script:FileTigerVncLinux
            $ultra = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\ultravnc' })
            $ultra.Count | Should -Be 2
            foreach ($row in $ultra) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://uvnc\.eu/download/1800/UltraVNC_1834(_x64_Setup\.exe|\.zip)$'
                $row.SidecarName | Should -BeNullOrEmpty
            }
            $ultra.FileName | Should -Contain $script:FileUltraVncZip
            $ultra.FileName | Should -Contain $script:FileUltraVncInstaller
            foreach ($row in $tiger) { $row.Check | Should -Match '/download into' }
            foreach ($row in $ultra) { $row.Released | Should -Match '2026-11-24' }
            foreach ($row in $ultra) { $row.Check | Should -Match 'First-download pin' }
            foreach ($row in $ultra) { $row.Check | Should -Match 'tampered' }
        }

        It 'builds the TigerVNC readme with the X11-only Linux path' {
            $text = Get-TigerVncReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            foreach ($row in (Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\tigervnc' })) {
                $text.Contains($row.FileName) | Should -BeTrue
                $text.Contains($row.Hash) | Should -BeTrue
            }
            $text | Should -Match 'x0vncserver'
            $text | Should -Match 'Xvnc'
            $text | Should -Match 'X509Vnc'
            $text | Should -Match '-X509Cert'
            $text | Should -Match '-rfbauth'
            $text | Should -Match 'umask 077;'
            $text | Should -Match 'vncpasswd" /tmp/vnc\.pass'
            $text | Should -Not -Match 'vncpasswd" -f'
            $text | Should -Match 'ssh -N -L 5900:localhost:5900'
            $text | Should -Match 'Windows: \.\\vncviewer64-1\.16\.2\.exe localhost::5900'
            $text | Should -Match 'sshd'
            $text | Should -Match 'w0vncserver'
            $text | Should -Match 'Wayland'
            $text | Should -Match 'No Windows server'
            $text | Should -Match 'UltraVNC'
            $text | Should -Match 'no checksum for either file'
            $text | Should -Match 'first-download pins'
            foreach ($row in (Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\tigervnc' })) {
                $row.Check | Should -Match 'mismatches on later runs'
                $row.Check | Should -Match 'interstitial'
                $row.Check | Should -Match 'second mirror'
            }
            $text | Should -Not -Match 'TVWIN|TVTAR'
        }

        It 'builds the UltraVNC readme with portable, service, and auth guidance' {
            $text = Get-UltraVncReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            foreach ($row in (Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\ultravnc' })) {
                $text.Contains($row.FileName) | Should -BeTrue
                $text.Contains($row.Hash) | Should -BeTrue
            }
            $text | Should -Match 'vncviewer\.exe'
            $text | Should -Match 'winvnc\.exe'
            $text | Should -Match 'SecureVNCPlugin64\.dsm'
            $text | Should -Match 'wpeutil InitializeNetwork'
            $text | Should -Match 'MS-Logon II'
            $text | Should -Match 'first-download values'
            $text | Should -Match 'damaged or tampered'
            $text | Should -Match 'plink -R'
            $text | Should -Match 'netsh advfirewall'
            $text | Should -Match 'Allow Loopback Connections'
            $text | Should -Match 'Reverse connect is unencrypted'
            $text | Should -Match '5500 must be reachable'
            $text | Should -Match '7za\.exe x'
            $text | Should -Not -Match 'UVZIP|UVINST'
        }
    }

    Context '7zip tools' {
        It 'pins the installer and both portable artifacts' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\7zip' })
            $rows.Count | Should -Be 3
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match '^https://github\.com/ip7z/7zip/releases/download/26\.06/'
                $row.SidecarName | Should -BeNullOrEmpty
            }
            $rows.FileName | Should -Contain $script:FileSevenZipInstaller
            $rows.FileName | Should -Contain $script:FileSevenZipExtra
            $rows.FileName | Should -Contain $script:FileSevenZipBootstrap
            $installer = @($rows | Where-Object { $_.FileName -eq $script:FileSevenZipInstaller })
            $installer[0].AlternateUrl | Should -Be ('https://www.7-zip.org/a/' + $script:FileSevenZipInstaller)
            $bootstrap = @($rows | Where-Object { $_.FileName -eq $script:FileSevenZipBootstrap })
            $bootstrap[0].Url.Split('/')[-1] | Should -Be '7zr.exe'
            $bootstrap[0].FileName | Should -Match '^7zr-2606\.exe$'
            $bootstrap[0].Check.Contains($script:FileSevenZipBootstrap) | Should -BeTrue
            @($rows | Where-Object { $_.FileName -ne $script:FileSevenZipInstaller } | Where-Object { $_.AlternateUrl }) | Should -HaveCount 0
        }

        It 'builds the topic readme from the catalog file names' {
            $text = Get-SevenZipReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            foreach ($row in (Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\7zip' })) {
                $text.Contains($row.FileName) | Should -BeTrue
            }
            $text | Should -Match 'start "" /wait'
            $text | Should -Match 'NotSigned, which is expected'
            $text | Should -Match '7zr'
            $text | Should -Match 'no RAR, no ISO'
            $text.Contains('"-o$env:TEMP\7za"') | Should -BeTrue
            $text.Contains('"-o%TEMP%\7za"') | Should -BeTrue
            $text.Contains('$env:ProgramFiles\7-Zip\Uninstall.exe') | Should -BeTrue
            $text | Should -Match 'LGPL-2\.1-or-later'
            $text | Should -Match 'winget install --id 7zip\.7zip'
        }
    }

    Context 'putty tools' {
        It 'pins the portable bundle and its official checksum file' {
            $row = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\putty' })
            $row.Count | Should -Be 1
            $row[0].HashKind | Should -Be 'Pinned'
            $row[0].Hash | Should -Match '^[0-9a-f]{64}$'
            $row[0].Url | Should -Match '^https://the\.earth\.li/~sgtatham/putty/0\.85/w64/putty\.zip$'
            $row[0].FileName | Should -Be 'putty-0.85.zip'
            $row[0].SidecarUrl | Should -Match '/0\.85/sha256sums$'
            $row[0].SidecarName | Should -Be $script:FilePuttySums
        }

        It 'builds the topic readme from the catalog file names' {
            $text = Get-PuttyReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            $text.Contains($script:FilePuttyZip) | Should -BeTrue
            $text.Contains($script:FilePuttySums) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'PUTTY\.EXE'
            $text | Should -Match 'PLINK\.EXE'
            $text | Should -Match 'Authenticode-valid'
            $text | Should -Match 'No install, PATH, or Start-menu changes'
            $text | Should -Match 'MIT licensed'
            $text | Should -Match '-cleanup'
            $text | Should -Match 'Get-FileHash'
            $text | Should -Match 'w64/putty\.zip'
            $text | Should -Match '%LOCALAPPDATA%\\PUTTY\.RND'
            $text | Should -Match 'Skip it if PuTTY was already in use'
            $text | Should -Match 'not staged'
        }
    }

    Context 'winscp tools' {
        It 'pins the SourceForge portable package' {
            $row = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\winscp' })
            $row.Count | Should -Be 1
            $row[0].HashKind | Should -Be 'Pinned'
            $row[0].Hash | Should -Match '^[0-9a-f]{64}$'
            $row[0].Url | Should -Be ('https://sourceforge.net/projects/winscp/files/WinSCP/6.7.2/WinSCP-6.7.2-Portable.zip/download')
            $row[0].FileName | Should -Be 'WinSCP-6.7.2-Portable.zip'
            $row[0].SidecarName | Should -BeNullOrEmpty
        }

        It 'builds the topic readme with the portable and scripting steps' {
            $text = Get-WinScpReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            $text.Contains($script:FileWinScpPortable) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text | Should -Match 'Set-Content \.\\bin\\WinSCP\.ini'
            $text | Should -Match '/script=job\.txt'
            $text | Should -Match '/ini=nul'
            $text | Should -Match '\[Configuration\\Interface\]'
            $text | Should -Match 'RandomSeedFile=%WINSCP_PATH%\\winscp\.rnd'
            $text | Should -Match 'DDTemporaryDirectory=%WINSCP_PATH%\\temp\\'
            $text | Should -Match '%TEMP%\\winscp\.log'
            $text | Should -Match 'delete it after'
            $text | Should -Match 'Tools > Clean Up'
            $text | Should -Match 'Tools > Import Sites'
            $text | Should -Match 'Integration > Applications > PuTTY/Terminal Client Path'
            $text | Should -Match '%WINSCP_PATH%\\\.\.\\\.\.\\putty\\bin\\PUTTY\.EXE'
            $text | Should -Match 'GPLv3'
        }

        It 'writes the portable settings before the first launch' {
            $text = Get-WinScpReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            $settings = $text.IndexOf('RandomSeedFile=%WINSCP_PATH%')
            $launch = $text.IndexOf('.\bin\WinSCP.exe')
            $settings | Should -BeGreaterThan -1
            $launch | Should -BeGreaterThan -1
            $settings | Should -BeLessThan $launch
        }
    }

    Context 'cyberduck tools' {
        It 'pins the Windows installer and both Linux CLI packages' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\cyberduck' })
            $rows.Count | Should -Be 3
            $win = @($rows | Where-Object { $_.FileName -eq $script:FileCyberduckInstaller })[0]
            $deb = @($rows | Where-Object { $_.FileName -eq $script:FileCyberduckDuck })[0]
            $rpm = @($rows | Where-Object { $_.FileName -eq $script:FileCyberduckDuckRpm })[0]
            $win.HashKind | Should -Be 'Pinned'
            $win.Hash | Should -Be '0d9dc9e9f45111f616f500d168adda9e1bfffe7db42d1a4b055bfe770acd4781'
            $win.Url | Should -Be ('https://update.cyberduck.io/windows/' + $script:FileCyberduckInstaller)
            $win.AlternateUrl | Should -Match 'github\.com/iterate-ch/cyberduck/releases/download/release-9-7-0/'
            $win.Released | Should -Match 'iterate GmbH'
            $deb.HashKind | Should -Be 'Pinned'
            $deb.Hash | Should -Be 'e1d7e4510bc5329410f1def22f3cdbc99b603b140709ccd2f6f4c4d8401f21a7'
            $deb.Url | Should -Be ('https://github.com/iterate-ch/cyberduck/releases/download/release-9-7-0/' + $script:FileCyberduckDuck)
            $rpm.HashKind | Should -Be 'Pinned'
            $rpm.Hash | Should -Be '1e6b8725ce0a009265e161f25f67db872dab5627eafb5dcb2e8b4bd3c71506d5'
            $rpm.Url | Should -Be ('https://github.com/iterate-ch/cyberduck/releases/download/release-9-7-0/' + $script:FileCyberduckDuckRpm)
            $rpm.Url | Should -Not -Be $deb.Url
        }

        It 'builds the topic readme with the install and integrity steps' {
            $text = Get-CyberduckReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            $text.Contains($script:FileCyberduckInstaller) | Should -BeTrue
            $text | Should -Match '\.exe /s'
            $text | Should -Match 'Get-FileHash'
            $text | Should -Match 'Get-AuthenticodeSignature'
            $text | Should -Match 'iterate GmbH'
            $text | Should -Match 'no portable Windows build'
            $text.Contains($script:FileCyberduckDuck) | Should -BeTrue
            $text.Contains($script:FileCyberduckDuckRpm) | Should -BeTrue
            $text | Should -Match 'LINUX CLI'
            $text | Should -Match 'apt install'
            $text | Should -Match "dnf install --disablerepo='\*'"
            $text | Should -Match 'If dnf is unavailable or fails'
            $text | Should -Match 'rpm -ivh'
            $text | Should -Match 'mktemp -d "\$HOME/duck\.XXXXXX"'
            $text | Should -Match 'data\.tar\.\*'
            $text | Should -Match 'sha256sum'
            $text | Should -Match 'opt/duck/bin/duck'
            $text | Should -Match 'own Java runtime'
            $text | Should -Not -Match 'CYBER(INSTALLER|DEB|RPM|PAGE)'
            $text.Contains($script:CyberduckDownloadPage) | Should -BeTrue
            $text | Should -Not -Match 'runs on macOS and Linux'
            $text | Should -Match 'GPLv3'
        }
    }

    Context 'tabby tools' {
        It 'pins the portable zip and both Linux packages' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\tabby' })
            $rows.Count | Should -Be 3
            $zip = @($rows | Where-Object { $_.FileName -eq $script:FileTabbyZip })[0]
            $deb = @($rows | Where-Object { $_.FileName -eq $script:FileTabbyDeb })[0]
            $rpm = @($rows | Where-Object { $_.FileName -eq $script:FileTabbyRpm })[0]
            $zip.HashKind | Should -Be 'Pinned'
            $zip.Hash | Should -Be '56de045fbb5a74d586903367d3f7227276d538281b0068d8132de3318cdd5019'
            $zip.Url | Should -Be ('https://github.com/Eugeny/tabby/releases/download/v1.0.238/' + $script:FileTabbyZip)
            $zip.Released | Should -Match 'Eugen Pankov Softwareentwicklung'
            $deb.HashKind | Should -Be 'Pinned'
            $deb.Hash | Should -Be '5ea2b9aa84f2b5cdcb98cb7e94bd3d92de48c96254a98b52bf2d1f30a52d1d1c'
            $deb.Url | Should -Be ('https://github.com/Eugeny/tabby/releases/download/v1.0.238/' + $script:FileTabbyDeb)
            $rpm.HashKind | Should -Be 'Pinned'
            $rpm.Hash | Should -Be 'd5027a5f905edf40aaf1fd42ef5015abfaffbd96f5825b3622ef352dfc3136b3'
            $rpm.Url | Should -Be ('https://github.com/Eugeny/tabby/releases/download/v1.0.238/' + $script:FileTabbyRpm)
            foreach ($row in $rows) { $row.Check | Should -Match 'GitHub release asset digest' }
        }

        It 'builds the topic readme with portable and Linux steps' {
            $text = Get-TabbyReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            $text.Contains($script:FileTabbyZip) | Should -BeTrue
            $text.Contains($script:FileTabbyDeb) | Should -BeTrue
            $text.Contains($script:FileTabbyRpm) | Should -BeTrue
            $text | Should -Match 'Expand-Archive'
            $text.Contains('New-Item .\bin\data -ItemType Directory') | Should -BeTrue
            $text | Should -Match 'Windows Credential Manager'
            $text | Should -Match 'delete data before handing'
            $text.Contains('sudo apt install ./' + $script:FileTabbyDeb) | Should -BeTrue
            $text.Contains('sudo dnf install --disablerepo=''*'' ./' + $script:FileTabbyRpm) | Should -BeTrue
            $text.Contains('sudo rpm -ivh ./' + $script:FileTabbyRpm) | Should -BeTrue
            $text | Should -Match '--no-sandbox'
            $text | Should -Match 'SFTP panel'
            $text | Should -Match 'Zmodem works in SSH, telnet,\s+and serial tabs'
            $text | Should -Match 'scripted\s+transfer \(PuTTY''s pscp/psftp, WinSCP\.com\)'
            $text | Should -Match 'puttygen and\s+Pageant'
            $text | Should -Not -Match 'for file transfer and keys'
            $text | Should -Match 'libgbm1'
            $text | Should -Match 'libasound2t64'
            $text | Should -Match 'libgtk-3-0t64'
            $text | Should -Match 'Debian 12 / Ubuntu 22\.04 and older use libasound2 and libgtk-3-0\.'
            $text | Should -Match 'mesa-libgbm'
            $text | Should -Match 'sha256sum'
            $text | Should -Match 'Get-AuthenticodeSignature'
            $text | Should -Match 'Eugen Pankov Softwareentwicklung'
            $text | Should -Match 'Linux packages are\s+unsigned'
            $text | Should -Match 'setup \.exe is not stored'
            $text | Should -MatchExactly '\bMIT licensed\b'
            $text | Should -Match 'tar\.gz and AppImage builds are not stored'
            $text | Should -Not -Match 'TABBY(ZIP|DEB|RPM)'
        }

        It 'creates the portable data folder before the first launch' {
            $text = Get-TabbyReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            $data = $text.IndexOf('New-Item .\bin\data -ItemType Directory')
            $launch = $text.IndexOf('.\bin\Tabby.exe')
            $data | Should -BeGreaterThan -1
            $launch | Should -BeGreaterThan -1
            $data | Should -BeLessThan $launch
        }
    }

    Context 'imgburn portable' {
        BeforeAll {
            # Builds a payload fixture whose real hashes stand in for the vendor
            # files, so the flow runs without the 2.6 MB download.
            function New-ImgBurnFixture([string]$BinDir) {
                $payload = [ordered]@{}
                foreach ($name in @('ImgBurn.exe', 'ImgBurnPreview.exe', 'ReadMe.txt', 'Sounds\Error.wav', 'Sounds\Success.wav')) {
                    $path = Join-Path $BinDir $name
                    $parent = Split-Path -Parent $path
                    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
                    Set-Content -LiteralPath $path -Value $name -NoNewline
                    $payload[$name] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
                }
                return $payload
            }

            # Returns the ImgBurn bin folder under a test root.
            function Get-ImgBurnBin([string]$Root) {
                return (Join-Path (Join-Path (Join-Path (Join-Path $Root 'content') '04-etc') $script:DirImgBurn) 'bin')
            }
        }

        It 'pins the installer and all five payload files' {
            $script:ImgBurnInstallerSha256 | Should -Match '^[0-9a-f]{64}$'
            $script:ImgBurnPayload.Count | Should -Be 5
            foreach ($hash in $script:ImgBurnPayload.Values) { $hash | Should -Match '^[0-9a-f]{64}$' }
            $script:ImgBurnUrl | Should -Be ('https://download.imgburn.com/' + $script:FileImgBurnInstaller)
        }

        It 'skips when every payload hash matches' {
            Reset-State
            $root = Join-Path $TestDrive 'ib-skip'
            $bin = Get-ImgBurnBin $root
            New-Item -ItemType Directory -Path $bin -Force | Out-Null
            $payload = New-ImgBurnFixture $bin
            Mock Invoke-FileDownload { throw 'MUTATION: download attempted' }
            Mock Save-VerifiedFile { throw 'MUTATION: download attempted' }
            Mock Find-SevenZipExe { throw 'MUTATION: extractor lookup attempted' }
            Install-ImgBurnPortable -Root $root -Payload $payload | Should -BeTrue
            $script:Results[-1].Status | Should -Be 'Skipped'
            $script:VerifiedHashes[(Join-Path $bin 'ImgBurn.exe')] | Should -Be $payload['ImgBurn.exe']
            Test-Path -LiteralPath (Join-Path $root 'content\04-etc\imgburn\ImgBurn Portable.cmd') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $bin 'ImgBurn.ini') | Should -BeTrue
        }

        It 'keeps an existing settings file byte-for-byte' {
            Reset-State
            $root = Join-Path $TestDrive 'ib-ini'
            $bin = Get-ImgBurnBin $root
            New-Item -ItemType Directory -Path $bin -Force | Out-Null
            $payload = New-ImgBurnFixture $bin
            $ini = Join-Path $bin 'ImgBurn.ini'
            Set-Content -LiteralPath $ini -Value 'keep-me' -NoNewline
            Install-ImgBurnPortable -Root $root -Payload $payload | Should -BeTrue
            [IO.File]::ReadAllText($ini) | Should -Be 'keep-me'
        }

        It 'removes an orphaned stage on a skip run' {
            Reset-State
            $root = Join-Path $TestDrive 'ib-orphan'
            $bin = Get-ImgBurnBin $root
            New-Item -ItemType Directory -Path $bin -Force | Out-Null
            $payload = New-ImgBurnFixture $bin
            $stage = Join-Path $root 'tools\imgburn\_stage'
            New-Item -ItemType Directory -Path $stage -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $stage 'leftover.dll') -Value 'x' -NoNewline
            Install-ImgBurnPortable -Root $root -Payload $payload | Should -BeTrue
            Test-Path -LiteralPath $stage | Should -BeFalse
        }

        It 'extracts, verifies, and moves only the allowlisted payload' {
            Reset-State
            $root = Join-Path $TestDrive 'ib-install'
            $bin = Get-ImgBurnBin $root
            $fixture = Join-Path $TestDrive 'ib-payload'
            New-Item -ItemType Directory -Path $fixture -Force | Out-Null
            $payload = New-ImgBurnFixture $fixture
            Set-Content -LiteralPath (Join-Path $fixture 'uninstall.exe') -Value 'no' -NoNewline
            New-Item -ItemType Directory -Path (Join-Path $fixture '$PLUGINSDIR') -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $fixture '$PLUGINSDIR\tool.dll') -Value 'no' -NoNewline
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'installer' -NoNewline; return $true }
            Mock Find-SevenZipExe { 'C:\fake\7z.exe' }
            Mock Expand-NsisPayload { Copy-Item -LiteralPath $fixture -Destination $Destination -Recurse -Force; return $true }
            Install-ImgBurnPortable -Root $root -Payload $payload | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $bin 'ImgBurn.exe') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $bin 'Sounds\Success.wav') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $bin 'uninstall.exe') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $bin '$PLUGINSDIR') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $root 'tools\imgburn\SetupImgBurn_2.5.8.0.exe') | Should -BeFalse
            $launcher = Join-Path $root 'content\04-etc\imgburn\ImgBurn Portable.cmd'
            Test-Path -LiteralPath $launcher | Should -BeTrue
            $launcherText = [IO.File]::ReadAllText($launcher)
            $launcherText | Should -Match '/PORTABLE /SETTINGS'
            $launcherText | Should -Match '%~dp0bin\\ImgBurn\.exe'
            Test-Path -LiteralPath (Join-Path $bin 'ImgBurn.ini') | Should -BeTrue
            $script:Results[-1].Status | Should -Be 'Downloaded'
        }

        It 'replaces a stale payload only after the new files verify' {
            Reset-State
            $root = Join-Path $TestDrive 'ib-stale'
            $bin = Get-ImgBurnBin $root
            New-Item -ItemType Directory -Path $bin -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $bin 'ImgBurn.exe') -Value 'stale' -NoNewline
            $fixture = Join-Path $TestDrive 'ib-stale-payload'
            New-Item -ItemType Directory -Path $fixture -Force | Out-Null
            $payload = New-ImgBurnFixture $fixture
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'installer' -NoNewline; return $true }
            Mock Find-SevenZipExe { 'C:\fake\7z.exe' }
            Mock Expand-NsisPayload { Copy-Item -LiteralPath $fixture -Destination $Destination -Recurse -Force; return $true }
            Install-ImgBurnPortable -Root $root -Payload $payload | Should -BeTrue
            (Get-FileHash -LiteralPath (Join-Path $bin 'ImgBurn.exe') -Algorithm SHA256).Hash.ToLowerInvariant() | Should -Be $payload['ImgBurn.exe']
        }

        It 'records one failure and keeps the installer when no extractor exists' {
            Reset-State
            $root = Join-Path $TestDrive 'ib-no7z'
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'installer' -NoNewline; return $true }
            Mock Find-SevenZipExe { '' }
            Mock Expand-NsisPayload { throw 'MUTATION: extraction attempted' }
            Install-ImgBurnPortable -Root $root | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Manual | Should -Match '7-Zip'
            Test-Path -LiteralPath (Join-Path $root 'tools\imgburn\SetupImgBurn_2.5.8.0.exe') | Should -BeTrue
        }

        It 'records a failure when extraction fails' {
            Reset-State
            $root = Join-Path $TestDrive 'ib-badextract'
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'installer' -NoNewline; return $true }
            Mock Find-SevenZipExe { 'C:\fake\7z.exe' }
            Mock Expand-NsisPayload { return $false }
            Install-ImgBurnPortable -Root $root | Should -BeFalse
            $script:Failures | Should -HaveCount 1
        }

        It 'rejects a payload file whose hash differs from the pin' {
            Reset-State
            $root = Join-Path $TestDrive 'ib-badhash'
            $fixture = Join-Path $TestDrive 'ib-badhash-payload'
            New-Item -ItemType Directory -Path $fixture -Force | Out-Null
            $payload = New-ImgBurnFixture $fixture
            Set-Content -LiteralPath (Join-Path $fixture 'ReadMe.txt') -Value 'tampered' -NoNewline
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'installer' -NoNewline; return $true }
            Mock Find-SevenZipExe { 'C:\fake\7z.exe' }
            Mock Expand-NsisPayload { Copy-Item -LiteralPath $fixture -Destination $Destination -Recurse -Force; return $true }
            Install-ImgBurnPortable -Root $root -Payload $payload | Should -BeFalse
            Test-Path -LiteralPath (Join-Path (Get-ImgBurnBin $root) 'ImgBurn.exe') | Should -BeFalse
        }

        It 'writes nothing and records nothing under -WhatIf' {
            Reset-State
            $root = Join-Path $TestDrive 'ib-whatif'
            Mock Save-VerifiedFile { throw 'MUTATION: download attempted' }
            Mock Find-SevenZipExe { throw 'MUTATION: extractor lookup attempted' }
            Mock Expand-NsisPayload { throw 'MUTATION: extraction attempted' }
            Install-ImgBurnPortable -Root $root -WhatIf | Should -BeTrue
            Test-Path -LiteralPath $root | Should -BeFalse
            $script:Results.Count | Should -Be 0
            $script:Failures.Count | Should -Be 0
        }

        It 'bootstraps 7z.exe from the pinned 7-Zip files' {
            $root = Join-Path $TestDrive 'ib-bootstrap'
            $zipDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirSevenZip
            New-Item -ItemType Directory -Path $zipDir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $zipDir $script:FileSevenZipBootstrap) -Value 'zr' -NoNewline
            Set-Content -LiteralPath (Join-Path $zipDir $script:FileSevenZipInstaller) -Value 'zi' -NoNewline
            $bootstrap = Join-Path (Join-Path (Join-Path $root 'tools') 'imgburn') '7z'
            Mock Invoke-Cli {
                New-Item -ItemType Directory -Path $bootstrap -Force | Out-Null
                Set-Content -LiteralPath (Join-Path $bootstrap '7z.exe') -Value '7z' -NoNewline
                Set-Content -LiteralPath (Join-Path $bootstrap '7z.dll') -Value 'dll' -NoNewline
                [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = '' }
            }
            Find-SevenZipExe -Root $root | Should -Be (Join-Path $bootstrap '7z.exe')
        }

        It 'falls back to a host 7z.exe when the pinned files are absent' {
            $root = Join-Path $TestDrive 'ib-host7z'
            Mock Get-Command { [pscustomobject]@{ Source = 'C:\host\7z.exe' } } -ParameterFilter { $Name -eq '7z.exe' }
            Find-SevenZipExe -Root $root | Should -Be 'C:\host\7z.exe'
        }

        It 'treats a non-zero 7z exit as an extraction failure' {
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'warning' } }
            Expand-NsisPayload -SevenZip '7z.exe' -Installer 'setup.exe' -Destination $TestDrive | Should -BeFalse
        }

        It 'documents the portable launcher, switches, and trust boundary' {
            $text = Get-ImgBurnReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            $text.Contains($script:FileImgBurnLauncher) | Should -BeTrue
            $text.Contains($script:FileImgBurnExe) | Should -BeTrue
            $text.Contains($script:FileImgBurnIni) | Should -BeTrue
            $text.Contains($script:ImgBurnPayload[$script:FileImgBurnExe]) | Should -BeTrue
            foreach ($ibName in $script:ImgBurnPayload.Keys) {
                $text.Contains($ibName + ': ' + $script:ImgBurnPayload[$ibName]) | Should -BeTrue
            }
            $text | Should -Match '/PORTABLE /SETTINGS'
            $text | Should -Match 'OpenCandy'
            $text | Should -Match 'isoburn\.exe'
            $text | Should -Match 'NotSigned'
            $text | Should -Not -Match '\{IB'
        }
    }

    Context 'firefox esr' {
        It 'pins a valid fallback and Mozilla endpoints' {
            $script:FirefoxFallbackVersion | Should -Match '^\d+\.\d+(\.\d+)?esr$'
            $script:FirefoxFallbackSha256 | Should -Match '^[0-9a-f]{64}$'
            $script:FirefoxVersionsUrl | Should -Be 'https://product-details.mozilla.org/1.0/firefox_versions.json'
            $script:FirefoxReleasesUrl | Should -Be 'https://ftp.mozilla.org/pub/firefox/releases/'
        }

        It 'resolves FIREFOX_ESR live and builds the win64 en-US URL' {
            Mock Invoke-RestMethod { [pscustomobject]@{ FIREFOX_ESR = '153.9.0esr' } }
            $release = Get-FirefoxEsrRelease
            $release.Source | Should -Be 'live'
            $release.Version | Should -Be '153.9.0esr'
            $release.FileName | Should -Be 'Firefox Setup 153.9.0esr.exe'
            $release.Url | Should -Be 'https://ftp.mozilla.org/pub/firefox/releases/153.9.0esr/win64/en-US/Firefox%20Setup%20153.9.0esr.exe'
            $release.ChecksumUrl | Should -Be 'https://ftp.mozilla.org/pub/firefox/releases/153.9.0esr/SHA256SUMS'
            $release.ChecksumPath | Should -Be 'win64/en-US/Firefox Setup 153.9.0esr.exe'
        }

        It 'falls back to the pinned release when metadata fails' {
            Mock Invoke-RestMethod { throw 'offline' }
            $release = Get-FirefoxEsrRelease
            $release.Source | Should -Be 'fallback'
            $release.Version | Should -Be $script:FirefoxFallbackVersion
            $release.FallbackHash | Should -Be $script:FirefoxFallbackSha256
            $release.Url | Should -Match '153\.9\.0esr/win64/en-US/Firefox%20Setup%20153\.9\.0esr\.exe$'
            $release.ChecksumPath | Should -Be 'win64/en-US/Firefox Setup 153.9.0esr.exe'
        }

        It 'accepts a two-component FIREFOX_ESR version' {
            Mock Invoke-RestMethod { [pscustomobject]@{ FIREFOX_ESR = '165.0esr' } }
            $release = Get-FirefoxEsrRelease
            $release.Source | Should -Be 'live'
            $release.FileName | Should -Be 'Firefox Setup 165.0esr.exe'
            $release.Url | Should -Be 'https://ftp.mozilla.org/pub/firefox/releases/165.0esr/win64/en-US/Firefox%20Setup%20165.0esr.exe'
        }

        It 'falls back when FIREFOX_ESR is malformed' {
            Mock Invoke-RestMethod { [pscustomobject]@{ FIREFOX_ESR = '153.9' } }
            (Get-FirefoxEsrRelease).Source | Should -Be 'fallback'
        }

        It 'falls back when FIREFOX_ESR is missing' {
            Mock Invoke-RestMethod { [pscustomobject]@{} }
            (Get-FirefoxEsrRelease).Source | Should -Be 'fallback'
        }

        It 'extracts the live installer hash from SHA256SUMS' {
            $script:liveHash = 'ab' * 32
            Mock Invoke-WebText { "$script:liveHash  win64/en-US/Firefox Setup 153.9.0esr.exe" }
            Get-FirefoxEsrHash -ChecksumUrl 'https://example.invalid/SHA256SUMS' -ChecksumPath 'win64/en-US/Firefox Setup 153.9.0esr.exe' | Should -Be $script:liveHash
        }

        It 'downloads the live ESR and records the verified release' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-live'
            $script:liveHash = 'cd' * 32
            Mock Invoke-RestMethod -ParameterFilter { $Uri -eq $script:FirefoxVersionsUrl } { [pscustomobject]@{ FIREFOX_ESR = '153.9.0esr' } }
            Mock Invoke-RestMethod -ParameterFilter { $Uri -eq $script:FirefoxJsonUrl } { [pscustomobject]@{ releases = [pscustomobject]@{ 'firefox-153.9.0esr' = [pscustomobject]@{ date = '2026-11-10' } } } }
            Mock Invoke-WebText { "$script:liveHash  win64/en-US/Firefox Setup 153.9.0esr.exe" }
            (Get-FirefoxEsrHash -ChecksumUrl 'https://example.invalid/SHA256SUMS' -ChecksumPath 'win64/en-US/Firefox Setup 153.9.0esr.exe') | Should -Be $script:liveHash
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'firefox' -NoNewline; return $true }
            Save-FirefoxEsr -Root $root | Should -BeTrue
            Should -Invoke -CommandName Save-VerifiedFile -Times 1 -Exactly -ParameterFilter {
                $ExpectedHash -eq $script:liveHash -and $Url -like '*153.9.0esr/win64/en-US/*'
            }
            $script:FirefoxRelease.Version | Should -Be '153.9.0esr'
            $script:FirefoxRelease.Source | Should -Be 'live'
            $script:FirefoxRelease.Hash | Should -Be $script:liveHash
            $script:FirefoxRelease.Released | Should -Be '2026-11-10'
            (Get-FirefoxReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC') | Should -Match 'Released:\s+2026-11-10'
            Test-Path -LiteralPath $script:FirefoxRelease.OutFile | Should -BeTrue
            $script:VerifiedHashes[$script:FirefoxRelease.OutFile] | Should -Be $script:liveHash
            $script:Failures.Count | Should -Be 0
        }

        It 'uses the pinned fallback when the checksum entry is missing' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-nosum'
            Mock Invoke-RestMethod { [pscustomobject]@{ FIREFOX_ESR = '153.10.0esr' } }
            Mock Invoke-WebText { 'deadbeef  win64/en-US/other.exe' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'firefox' -NoNewline; return $true }
            Save-FirefoxEsr -Root $root | Should -BeTrue
            Should -Invoke -CommandName Save-VerifiedFile -Times 1 -Exactly -ParameterFilter {
                $ExpectedHash -eq $script:FirefoxFallbackSha256 -and $Url -like '*153.9.0esr/win64/en-US/*'
            }
            $script:FirefoxRelease.Source | Should -Be 'fallback'
            $script:FirefoxRelease.Version | Should -Be $script:FirefoxFallbackVersion
            $script:FirefoxRelease.Hash | Should -Be $script:FirefoxFallbackSha256
            $script:FirefoxRelease.FileName | Should -Be ('Firefox Setup ' + $script:FirefoxFallbackVersion + '.exe')
            Split-Path -Leaf $script:FirefoxRelease.OutFile | Should -Be $script:FirefoxRelease.FileName
            $script:Failures.Count | Should -Be 0
        }

        It 'uses the pinned fallback when metadata is unavailable' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-meta'
            Mock Invoke-RestMethod { throw 'offline' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'firefox' -NoNewline; return $true }
            Save-FirefoxEsr -Root $root | Should -BeTrue
            Should -Invoke -CommandName Save-VerifiedFile -Times 1 -Exactly -ParameterFilter {
                $ExpectedHash -eq $script:FirefoxFallbackSha256 -and $Url -like '*153.9.0esr/win64/en-US/*'
            }
            $script:FirefoxRelease.Source | Should -Be 'fallback'
            $script:FirefoxRelease.Hash | Should -Be $script:FirefoxFallbackSha256
            $script:FirefoxRelease.Released | Should -Be $script:FirefoxFallbackReleased
            $script:Failures.Count | Should -Be 0
        }

        It 'falls back when the checksum list cannot be downloaded' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-nosums'
            Mock Invoke-RestMethod { [pscustomobject]@{ FIREFOX_ESR = '153.10.0esr' } }
            Mock Invoke-WebText { throw 'offline' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'firefox' -NoNewline; return $true }
            Save-FirefoxEsr -Root $root | Should -BeTrue
            Should -Invoke -CommandName Save-VerifiedFile -Times 1 -Exactly -ParameterFilter {
                $ExpectedHash -eq $script:FirefoxFallbackSha256 -and $Url -like '*153.9.0esr/win64/en-US/*'
            }
            $script:FirefoxRelease.Source | Should -Be 'fallback'
            $script:FirefoxRelease.FileName | Should -Be ('Firefox Setup ' + $script:FirefoxFallbackVersion + '.exe')
            Split-Path -Leaf $script:FirefoxRelease.OutFile | Should -Be $script:FirefoxRelease.FileName
            $script:Failures.Count | Should -Be 0
        }

        It 'leaves the release state empty when the download is not produced' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-nodownload'
            Mock Invoke-RestMethod { [pscustomobject]@{ FIREFOX_ESR = '153.9.0esr' } }
            Mock Invoke-WebText { ('ab' * 32) + '  win64/en-US/Firefox Setup 153.9.0esr.exe' }
            Mock Save-VerifiedFile { return $false }
            Save-FirefoxEsr -Root $root | Should -BeFalse
            $script:FirefoxRelease | Should -BeNullOrEmpty
            $script:VerifiedHashes.Count | Should -Be 0
            (Get-FirefoxContentBlock -Root $root) | Should -Match 'not present'
        }

        It 'uses the exact retry text when the download engine fails' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-downloadfail'
            Mock Invoke-RestMethod { throw 'offline' }
            Mock Invoke-FileDownload { return $false }
            Save-FirefoxEsr -Root $root | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $ff = New-FirefoxFallbackRelease
            $ffOut = Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox') $ff.FileName
            $script:Failures[0].Manual | Should -Match ([regex]::Escape($script:FirefoxFallbackSha256))
            $script:Failures[0].Manual | Should -Match ([regex]::Escape($ff.Url))
            $script:Failures[0].Manual | Should -Match ([regex]::Escape($ffOut))
            $script:Failures[0].Manual | Should -Match 'same version'
            $script:Failures[0].Manual | Should -Match 'pinned fallback'
            $script:Failures[0].Manual | Should -Not -Match 'SourceForge'
            $script:FirefoxResolved.Version | Should -Be $script:FirefoxFallbackVersion
            $script:FirefoxResolved.Source | Should -Be 'fallback'
            $script:FirefoxRelease | Should -BeNullOrEmpty
            (Get-FirefoxReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC') | Should -Match 'resolved but not staged'
        }

        It 'uses the exact retry text when the hash still mismatches' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-mismatch'
            Mock Invoke-RestMethod { throw 'offline' }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'not-firefox' -NoNewline; return $true }
            Save-FirefoxEsr -Root $root | Should -BeFalse
            $ff = New-FirefoxFallbackRelease
            $ffOut = Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox') $ff.FileName
            Test-Path -LiteralPath $ffOut | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Detail | Should -Match 'Hash mismatch after retry'
            $script:Failures[0].Manual | Should -Match ([regex]::Escape($script:FirefoxFallbackSha256))
            $script:Failures[0].Manual | Should -Match ([regex]::Escape($ff.Url))
            $script:Failures[0].Manual | Should -Not -Match 'SourceForge'
            $script:FirefoxRelease | Should -BeNullOrEmpty
            $script:FirefoxResolved.Version | Should -Be $script:FirefoxFallbackVersion
            $script:FirefoxResolved.Source | Should -Be 'fallback'
            (Get-FirefoxReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC') | Should -Match 'resolved but not staged'
        }

        It 'names the exact fallback file and hash when the download throws' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-throw'
            Mock Invoke-RestMethod { throw 'offline' }
            Mock Save-VerifiedFile { throw 'locked by scanner' }
            Save-FirefoxEsr -Root $root | Should -BeFalse
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Name | Should -Be 'Firefox ESR'
            $script:Failures[0].Manual | Should -Match ([regex]::Escape($script:FirefoxFallbackVersion))
            $script:Failures[0].Manual | Should -Match ([regex]::Escape($script:FirefoxFallbackSha256))
        }

        It 'does not treat a silent download success as a file' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-nofile'
            Mock Invoke-RestMethod { [pscustomobject]@{ FIREFOX_ESR = '153.9.0esr' } }
            Mock Invoke-WebText { ('ab' * 32) + '  win64/en-US/Firefox Setup 153.9.0esr.exe' }
            Mock Save-VerifiedFile { return $true }
            Save-FirefoxEsr -Root $root | Should -BeFalse
            $script:Failures.Name | Should -Contain 'Firefox ESR'
        }

        It 'writes nothing and does not resolve under -WhatIf' {
            Reset-State
            $root = Join-Path $TestDrive 'firefox-whatif'
            Mock Invoke-RestMethod { throw 'MUTATION: metadata lookup' }
            Mock Save-VerifiedFile { throw 'MUTATION: download' }
            Save-FirefoxEsr -Root $root -WhatIf | Should -BeTrue
            Test-Path -LiteralPath $root | Should -BeFalse
            $script:Results.Count | Should -Be 0
            $script:Failures.Count | Should -Be 0
        }

        It 'pins the CJK font and license to the same commit' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\fonts' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match ([regex]::Escape($script:FontCommit))
            }
            ($rows | Where-Object { $_.FileName -eq $script:FileFont }).Hash | Should -Be $script:FontSha256
            ($rows | Where-Object { $_.FileName -eq $script:FileFontLicense }).Hash | Should -Be $script:FontLicenseSha256
            ($rows | Where-Object { $_.FileName -eq $script:FileFontLicense }).Url | Should -Be ('https://raw.githubusercontent.com/notofonts/noto-cjk/' + $script:FontCommit + '/Sans/LICENSE')
            ($rows | Where-Object { $_.FileName -eq $script:FileFontLicense }).About | Should -Be 'OFL 1.1 text for the bundled Noto CJK font; upstream Sans/LICENSE renamed byte-for-byte.'
        }

        It 'documents the CJK font and general install steps' {
            $text = Get-FontsReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            $text.Contains($script:FileFont) | Should -BeTrue
            $text.Contains($script:FontVersion) | Should -BeTrue
            $text | Should -Not -Match 'about 15\.6 MB'
            $text.Contains($script:FileFontLicense) | Should -BeTrue
            $text.Contains($script:FileFontLicense + ' is the upstream Sans/LICENSE renamed byte-for-byte') | Should -BeTrue
            $text | Should -Match 'fc-cache -fv'
            $text | Should -Match 'fc-list :lang=ko'
            $text | Should -Match 'Install for all users'
            $text | Should -Match 'Windows Terminal'
            $text | Should -Match 'Get-FileHash'
            $text | Should -Match 'sha256sum'
            $text | Should -Match 'Display only'
            $text | Should -Match 'fbterm'
            $text | Should -Match 'Noto Sans Mono CJK KR'
            $text | Should -Not -Match 'FONTFILE|FONTLICENSE|FONTHASH|FONTCOMMIT'
        }

        It 'documents install, uninstall, fallback, and integrity' {
            $text = Get-FirefoxReadmeText -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:00 UTC'
            $text | Should -Match '/S'
            $text | Should -Match 'MaintenanceService=false'
            $text | Should -Match 'StartMenuShortcut=false'
            $text | Should -Match 'cmd\.exe:'
            $text | Should -Match 'PowerShell:'
            $text | Should -Match 'start "" /wait'
            $text | Should -Match 'Start-Process -Wait'
            $text | Should -Match '\$env:ProgramFiles'
            $text | Should -Match 'Get-AuthenticodeSignature'
            $text | Should -Match 'helper\.exe" -ms'
            $text | Should -Match 'SHA256SUMS'
            $text | Should -Match 'Mozilla Corporation'
            $text | Should -Match 'Tiny11 removes Edge and WebView2'
            $text.Contains($script:FirefoxFallbackVersion) | Should -BeTrue
            $text | Should -Not -Match 'FBVER'
        }

        It 'prints the configured fallback version in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            ($script:planLines -join "`n") | Should -Match ([regex]::Escape($script:FirefoxFallbackVersion))
        }

        It 'labels a live verified release as resolved live' {
            Reset-State
            $root = Join-Path $TestDrive 'ff-block-live'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $file = Join-Path $dir 'Firefox Setup 153.9.0esr.exe'
            Set-Content -LiteralPath $file -Value 'firefox' -NoNewline
            $hash = 'ab' * 32
            $script:FirefoxRelease = [pscustomobject]@{
                Version = '153.9.0esr'
                FileName = 'Firefox Setup 153.9.0esr.exe'
                Url = 'https://example.invalid/firefox.exe'
                Hash = $hash
                Source = 'live'
                OutFile = $file
            }
            $script:VerifiedHashes[$file] = $hash
            $block = Get-FirefoxContentBlock -Root $root
            $block | Should -Match 'resolved live'
            $block | Should -Not -Match 'pinned fallback'
            $block | Should -Match 'SHA-256 \(verified this run\)'
        }

        It 'lists a leftover installer next to the verified one' {
            Reset-State
            $root = Join-Path $TestDrive 'ff-block-leftover'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $verifiedFile = Join-Path $dir 'Firefox Setup 153.8.0esr.exe'
            Set-Content -LiteralPath $verifiedFile -Value 'verified' -NoNewline
            Set-Content -LiteralPath (Join-Path $dir 'Firefox Setup 153.9.0esr.exe') -Value 'leftover' -NoNewline
            $hash = 'ef' * 32
            $script:FirefoxRelease = [pscustomobject]@{
                Version = '153.8.0esr'
                FileName = 'Firefox Setup 153.8.0esr.exe'
                Url = 'https://example.invalid/firefox.exe'
                Hash = $hash
                Source = 'live'
                OutFile = $verifiedFile
            }
            $script:VerifiedHashes[$verifiedFile] = $hash
            $block = Get-FirefoxContentBlock -Root $root
            $block | Should -Match 'Firefox Setup 153\.8\.0esr\.exe'
            $block | Should -Match 'Firefox Setup 153\.9\.0esr\.exe'
            $block | Should -Match 'other installer, not verified this run'
            $block | Should -Match 'SHA-256 \(verified this run\)'
        }

        It 'labels a fallback release as pinned fallback' {
            Reset-State
            $root = Join-Path $TestDrive 'ff-block-fallback'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $file = Join-Path $dir 'Firefox Setup 153.8.0esr.exe'
            Set-Content -LiteralPath $file -Value 'firefox' -NoNewline
            $hash = 'cd' * 32
            $script:FirefoxRelease = [pscustomobject]@{
                Version = '153.8.0esr'
                FileName = 'Firefox Setup 153.8.0esr.exe'
                Url = 'https://example.invalid/firefox.exe'
                Hash = $hash
                Source = 'fallback'
                OutFile = $file
            }
            $script:VerifiedHashes[$file] = $hash
            $block = Get-FirefoxContentBlock -Root $root
            $block | Should -Match 'pinned fallback; live lookup failed'
            $block | Should -Not -Match 'resolved live'
        }

        It 'does not list the verified file as an other installer under a relative root' {
            Reset-State
            Push-Location $TestDrive
            try {
                $root = 'ff-rel'
                $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox'
                New-Item -ItemType Directory -Path $dir -Force | Out-Null
                $verified = Join-Path $dir 'Firefox Setup 153.8.0esr.exe'
                Set-Content -LiteralPath $verified -Value 'verified' -NoNewline
                $hash = 'ef' * 32
                $script:FirefoxRelease = [pscustomobject]@{
                    Version = '153.8.0esr'
                    FileName = 'Firefox Setup 153.8.0esr.exe'
                    Url = 'https://example.invalid/firefox.exe'
                    Hash = $hash
                    Source = 'live'
                    OutFile = $verified
                }
                $script:VerifiedHashes[$verified] = $hash
                $block = Get-FirefoxContentBlock -Root $root
                ([regex]::Matches($block, [regex]::Escape('Firefox Setup 153.8.0esr.exe'))).Count | Should -Be 1
                $block | Should -Not -Match 'other installer'
            } finally {
                Pop-Location
            }
        }

        It 'lists an unverified installer instead of saying not present' {
            Reset-State
            $root = Join-Path $TestDrive 'ff-block-unverified'
            $dir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir 'Firefox Setup 153.9.0esr.exe') -Value 'firefox' -NoNewline
            $block = Get-FirefoxContentBlock -Root $root
            $block | Should -Match 'present, not verified this run'
            $block | Should -Match 'Bytes on disk'
            $block | Should -Not -Match '\(not present\)'
        }

        It 'says not present when the folder has no installer' {
            Reset-State
            $root = Join-Path $TestDrive 'ff-block-empty'
            New-Item -ItemType Directory -Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox') -Force | Out-Null
            (Get-FirefoxContentBlock -Root $root) | Should -Match 'Firefox ESR \(not present\)'
        }
    }

    Context 'readme metadata' {
        It 'builds the fixed header in a stable order' {
            $h = Get-ReadmeHeader -RunStartedUtc '2026-11-16 00:00 UTC' -WrittenUtc '2026-11-16 00:01 UTC' -Package 'X' -Version '1.2' -Released 'October 2026' -Source 'https://example.invalid' -Trust 'hash'
            $h | Should -Match '^Run started: 2026-11-16 00:00 UTC'
            $h | Should -Match 'Written:     2026-11-16 00:01 UTC'
            $h | Should -Match 'Package:     X'
            $h | Should -Match 'Version:     1.2'
            $h | Should -Match 'Released:    October 2026'
            $h | Should -Match 'Source:      https://example.invalid'
            $h | Should -Match 'Trust:       hash'
            $h.Contains('Hashes:      ..\..\README.txt (when the run completes)') | Should -BeTrue
            $h | Should -Match 'Re-runs replace this file\.'
        }

        It 'rejects an empty timestamp' {
            { Get-ReadmeHeader -RunStartedUtc '' -WrittenUtc 'x' -Package 'P' -Version '1' -Released 'd' -Source 's' -Trust 't' } | Should -Throw
        }

        It 'resolves pinned metadata for every 04-etc topic' {
            foreach ($topic in @('python', '7zip', 'putty', 'winscp', 'cyberduck', 'tabby', 'golang', 'nodejs', 'tigervnc', 'ultravnc', 'imgburn', 'fonts', 'curl', 'busybox', 'edit', 'tmux', 'btop', 'eza', 'ripgrep', 'bat', 'aria2', 'aria2-next', 'jq', 'shellcheck', 'lynx', 'cmatrix', 'bwrap', 'zstd', 'pi')) {
                $m = Get-TopicReadmeMeta -Topic $topic
                $m.Package | Should -Not -BeNullOrEmpty
                $m.Version | Should -Not -BeNullOrEmpty
                $m.Released | Should -Not -BeNullOrEmpty
                $m.Source | Should -Not -BeNullOrEmpty
                $m.Trust | Should -Not -BeNullOrEmpty
                $m.Released | Should -Not -Be 'see catalog'
                $m.Released | Should -Match '^[A-Za-z]+ \d{4}$|^\d{4}-\d{2}-\d{2}$'
                $m.Source | Should -Not -Match '/releases/download/'
            }
            { Get-TopicReadmeMeta -Topic 'nope' } | Should -Throw
        }

        It 'labels the UltraVNC first-download pins in the readme header' {
            $uv = Get-TopicReadmeMeta -Topic 'ultravnc'
            $uv.Trust | Should -Match 'first-download'
            $uv.Trust | Should -Not -Match 'official'
            $uv.Source | Should -Be $script:UltraVncUrlBase
        }

        It 'derives pinned release dates from the catalog' {
            (Get-TopicReadmeMeta -Topic 'python').Released | Should -Be 'December 2026'
            (Get-TopicReadmeMeta -Topic '7zip').Released | Should -Be 'November 2026'
            (Get-TopicReadmeMeta -Topic 'golang').Released | Should -Be '2026-12-08'
            (Get-TopicReadmeMeta -Topic 'nodejs').Released | Should -Be '2026-12-17'
            (Get-TopicReadmeMeta -Topic 'tigervnc').Released | Should -Be '2026-03-26'
            (Get-TopicReadmeMeta -Topic 'ultravnc').Released | Should -Be '2026-11-24'
            (Get-TopicReadmeMeta -Topic 'imgburn').Released | Should -Be '2013-06-16'
            (Get-TopicReadmeMeta -Topic 'llamafile').Released | Should -Be '2026-12-04'
            (Get-TopicReadmeMeta -Topic 'libarchive').Version | Should -Be 'not verified this run'
            (Get-TopicReadmeMeta -Topic 'curl').Released | Should -Be '2026-12-09'
            (Get-TopicReadmeMeta -Topic 'busybox').Released | Should -Be $script:BusyboxReleased
            (Get-TopicReadmeMeta -Topic 'curl').Note | Should -Match 'BusyBox.*x86_64 or aarch64'
            (Get-TopicReadmeMeta -Topic 'busybox').Trust | Should -Match 'Unsigned release SHA256SUMS'
            (Get-TopicReadmeMeta -Topic 'edit').Released | Should -Be '2026-12-24'
            (Get-TopicReadmeMeta -Topic 'tmux').Released | Should -Be '2026-12-10'
            (Get-TopicReadmeMeta -Topic 'btop').Released | Should -Be '2026-10-25'
            (Get-TopicReadmeMeta -Topic 'eza').Released | Should -Be '2026-07-09'
            (Get-TopicReadmeMeta -Topic 'ripgrep').Released | Should -Be '2026-11-22'
            (Get-TopicReadmeMeta -Topic 'bat').Released | Should -Be '2026-11-28'
            (Get-TopicReadmeMeta -Topic 'aria2').Released | Should -Be '2023-11-15'
            (Get-TopicReadmeMeta -Topic 'jq').Released | Should -Be '2026-06-20'
            (Get-TopicReadmeMeta -Topic 'shellcheck').Released | Should -Be '2026-12-03'
            (Get-TopicReadmeMeta -Topic 'lynx').Released | Should -Be '2026-12-15'
            (Get-TopicReadmeMeta -Topic 'cmatrix').Released | Should -Be '2026-08-08'
            (Get-TopicReadmeMeta -Topic 'bwrap').Released | Should -Be '2026-12-15'
            (Get-TopicReadmeMeta -Topic 'zstd').Released | Should -Be '2026-11-23'
            (Get-TopicReadmeMeta -Topic 'pi').Released | Should -Be '2026-12-21'
        }

        It 'parses published_at as string or datetime' {
            Format-ReleaseDate '2026-10-01T12:34:56Z' | Should -Be '2026-10-01'
            $utc = [datetime]::SpecifyKind([datetime]'2026-10-02T00:00:00', [DateTimeKind]::Utc)
            Format-ReleaseDate $utc | Should -Be '2026-10-02'
            Format-ReleaseDate '' | Should -Be ''
        }

        It 'builds copyparty metadata from verified rows' {
            Reset-State
            $script:CopypartyRows = @(
                [pscustomobject]@{ FileName = $script:FileCopypartySfx; Tag = 'v1.20.26'; PublishedAt = '2026-10-01' },
                [pscustomobject]@{ FileName = $script:FileCopypartyExe; Tag = 'v1.20.26'; PublishedAt = '2026-10-01' }
            )
            $m = Get-CopypartyReadmeMeta
            $m.Version | Should -Be 'v1.20.26'
            $m.Released | Should -Be '2026-10-01'
            $m.Source | Should -Be ($script:CopypartyTagUrlBase + 'v1.20.26')
            $m.Note | Should -Be ''
        }

        It 'marks a partial copyparty set' {
            Reset-State
            $script:CopypartyRows = @([pscustomobject]@{ FileName = $script:FileCopypartyExe; Tag = 'v1.20.26'; PublishedAt = '2026-10-01' })
            $m = Get-CopypartyReadmeMeta
            $m.Version | Should -Be 'v1.20.26'
            $m.Note | Should -Match ([regex]::Escape($script:FileCopypartySfx))
        }

        It 'uses a release-page pointer when copyparty has no published date' {
            Reset-State
            $script:CopypartyRows = @([pscustomobject]@{ FileName = $script:FileCopypartyExe; Tag = 'v1.20.26'; PublishedAt = '' })
            (Get-CopypartyReadmeMeta).Released | Should -Be 'see GitHub release'
        }

        It 'marks an unresolved copyparty set' {
            Reset-State
            $m = Get-CopypartyReadmeMeta
            $m.Version | Should -Be 'not verified this run'
            $m.Released | Should -Be 'unknown (not verified this run)'
            $m.Note | Should -Match 'No copyparty files verified'
        }

        It 'labels staged, resolved, and unresolved Firefox states' {
            Reset-State
            $script:FirefoxRelease = [pscustomobject]@{ Version = '153.9.0esr'; Released = '2026-11-10'; Url = 'https://example.invalid/x'; Source = 'live' }
            $m = Get-FirefoxReadmeMeta
            $m.Version | Should -Be '153.9.0esr'
            $m.Released | Should -Be '2026-11-10'
            $m.Note | Should -Be ''
            $script:FirefoxRelease = $null
            $script:FirefoxResolved = [pscustomobject]@{ Version = '153.9.0esr'; Released = '2026-11-10'; Url = 'https://example.invalid/x'; Source = 'live' }
            $m = Get-FirefoxReadmeMeta
            $m.Version | Should -Be '153.9.0esr'
            $m.Note | Should -Match 'not staged'
            $m.Note | Should -Match 're-run online'
            $m.Note | Should -Match 'earlier runs may remain'
            $script:FirefoxResolved = $null
            $m = Get-FirefoxReadmeMeta
            $m.Version | Should -Be 'unresolved this run'
            $m.Released | Should -Be 'unknown (not resolved this run)'
            $m.Note | Should -Match 're-run online'
            $m.Note | Should -Match 'earlier runs may remain'
        }

        It 'uses the per-release Firefox date and tolerates its lookup failure' {
            Mock Invoke-RestMethod -ParameterFilter { $Uri -eq $script:FirefoxVersionsUrl } { [pscustomobject]@{ FIREFOX_ESR = '153.9.0esr' } }
            Mock Invoke-RestMethod -ParameterFilter { $Uri -eq $script:FirefoxJsonUrl } { [pscustomobject]@{ releases = [pscustomobject]@{ 'firefox-153.9.0esr' = [pscustomobject]@{ date = '2026-11-10' } } } }
            $release = Get-FirefoxEsrRelease
            $release.Source | Should -Be 'live'
            $release.Released | Should -Be '2026-11-10'
            Mock Invoke-RestMethod -ParameterFilter { $Uri -eq $script:FirefoxJsonUrl } { throw 'offline' }
            $release = Get-FirefoxEsrRelease
            $release.Source | Should -Be 'live'
            $release.Released | Should -Be ''
        }

        It 'formats stamps invariantly under a non-invariant culture' {
            $old = [Threading.Thread]::CurrentThread.CurrentCulture
            try {
                [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('th-TH')
                (Get-UtcStamp) | Should -Match '^\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC$'
                (Get-UtcStamp).Substring(0, 4) | Should -Be ([DateTime]::UtcNow.ToString('yyyy', [Globalization.CultureInfo]::InvariantCulture))
            } finally {
                [Threading.Thread]::CurrentThread.CurrentCulture = $old
            }
        }

        It 'adds a header to every topic sheet' {
            Reset-State
            $stamp = '2026-11-16 00:00 UTC'
            $script:CopypartyRows = @([pscustomobject]@{ FileName = $script:FileCopypartySfx; Tag = 'v1.20.26'; PublishedAt = '2026-10-01' })
            $script:FirefoxRelease = [pscustomobject]@{ Version = '153.9.0esr'; Released = '2026-11-10'; Url = 'https://example.invalid/x'; Source = 'live' }
            $texts = @(
                (Get-CopypartyReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-PythonReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-SevenZipReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-PuttyReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-WinScpReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-CyberduckReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-TabbyReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-GoReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-NodeReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-TigerVncReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-UltraVncReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-ImgBurnReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-FontsReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-FirefoxReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-LlamaFileReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-LibarchiveReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-CurlReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-BusyboxReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-EditReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-TmuxReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-BtopReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-EzaReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-RipgrepReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-BatReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-Aria2ReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-Aria2NextReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-JqReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-ShellCheckReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-LynxReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-CMatrixReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-BwrapReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-ZstdReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp),
                (Get-PiReadmeText -RunStartedUtc $stamp -WrittenUtc $stamp)
            )
            foreach ($t in $texts) {
                $t | Should -Match 'Run started:'
                $t | Should -Match 'Written:'
                $t | Should -Match 'Package:'
                $t | Should -Match 'Version:'
                $t | Should -Match 'Released:'
                $t | Should -Match 'Source:'
                $t | Should -Match 'Trust:'
                $t | Should -Match 'Hashes:'
                $t | Should -Not -Match '\{HEADER\}'
                if ($t -match 'see INTEGRITY') { $t | Should -Match '(?m)^INTEGRITY\r?$' }
            }
        }
    }

    Context 'elevation' {
        It 'never invokes sudo.exe without -Elevate' {
            Reset-State
            Mock Test-IsAdministrator { return $true }
            Mock Invoke-Elevated { throw 'MUTATION: sudo invoked' }
            Initialize-ElevationState
            $script:UseSudo | Should -BeFalse
        }

        It 'records exactly one failure when sudo is unavailable and continues' {
            Reset-State
            Mock Test-IsAdministrator { return $false }
            Mock Get-ItemProperty { $null }
            Mock Invoke-Elevated { throw 'MUTATION: sudo invoked' }
            Initialize-ElevationState -Elevate
            $script:UseSudo | Should -BeFalse
            $script:Failures | Should -HaveCount 1
        }

        It 'does not call sudo.exe when already elevated' {
            Reset-State
            Mock Test-IsAdministrator { return $true }
            Mock Invoke-Elevated { throw 'MUTATION: sudo invoked' }
            Initialize-ElevationState -Elevate
            $script:UseSudo | Should -BeFalse
            $script:Failures | Should -HaveCount 0
        }

        It 'records a skip-failure for the Tiny11 build without elevation' {
            Reset-State
            $root = Join-Path $TestDrive 'noelev'
            $installers = Join-Path (Join-Path $root 'content') '03-Installers'
            New-Item -ItemType Directory -Path $installers -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $installers 'Win11.iso') -Value 'x' -NoNewline
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = 'https://example.invalid/b.zip.sha256' } }
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Save-VerifiedFile { return $true }
            Mock Expand-Archive { }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'm' -NoNewline; return $true }
            Mock Test-IsAdministrator { $false }
            Invoke-Tiny11Build -Root $root | Should -BeFalse
            $script:Failures.Name | Should -Contain 'Tiny11 ISO'
            $script:Failures[-1].Manual | Should -Match 'tiny11maker'
            $script:Failures[-1].Manual | Should -Match 'Enable-WindowsSudo'
        }
    }

    Context 'github lookups' {
        It 'sends the token from GH_TOKEN or GITHUB_TOKEN to api.github.com only' {
            $script:seenHeaders = @()
            Mock Invoke-RestMethod { $script:seenHeaders += ,$Headers; return [pscustomobject]@{ ok = $true } }
            $oldGh = $env:GH_TOKEN
            $oldGit = $env:GITHUB_TOKEN
            try {
                $env:GH_TOKEN = ' token-abc '
                $env:GITHUB_TOKEN = $null
                Invoke-GitHubApiJson 'https://api.github.com/repos/x/y/releases/latest' | Out-Null
                Invoke-GitHubApiJson 'https://example.invalid/api' | Out-Null
                $env:GH_TOKEN = $null
                Invoke-GitHubApiJson 'https://api.github.com/repos/x/y/releases/latest' | Out-Null
                $env:GITHUB_TOKEN = 'token-xyz'
                Invoke-GitHubApiJson 'https://api.github.com/repos/x/y/releases/latest' | Out-Null
            } finally {
                $env:GH_TOKEN = $oldGh
                $env:GITHUB_TOKEN = $oldGit
            }
            $script:seenHeaders.Count | Should -Be 4
            $script:seenHeaders[0]['Authorization'] | Should -Be 'Bearer token-abc'
            $script:seenHeaders[0]['User-Agent'] | Should -Be 'pc-recovery'
            $script:seenHeaders[1].ContainsKey('Authorization') | Should -BeFalse
            $script:seenHeaders[2].ContainsKey('Authorization') | Should -BeFalse
            $script:seenHeaders[3]['Authorization'] | Should -Be 'Bearer token-xyz'
        }

        It 'ignores a whitespace-only GH_TOKEN and uses GITHUB_TOKEN instead' {
            $script:seenHeaders = @()
            Mock Invoke-RestMethod { $script:seenHeaders += ,$Headers; return [pscustomobject]@{ ok = $true } }
            $oldGh = $env:GH_TOKEN
            $oldGit = $env:GITHUB_TOKEN
            try {
                $env:GH_TOKEN = '   '
                $env:GITHUB_TOKEN = ' token-xyz '
                Invoke-GitHubApiJson 'https://api.github.com/repos/x/y/releases/latest' | Out-Null
                $env:GITHUB_TOKEN = $null
                Invoke-GitHubApiJson 'https://api.github.com/repos/x/y/releases/latest' | Out-Null
            } finally {
                $env:GH_TOKEN = $oldGh
                $env:GITHUB_TOKEN = $oldGit
            }
            $script:seenHeaders.Count | Should -Be 2
            $script:seenHeaders[0]['Authorization'] | Should -Be 'Bearer token-xyz'
            $script:seenHeaders[1].ContainsKey('Authorization') | Should -BeFalse
        }

        It 'retries anonymously when GitHub rejects the token (<status>)' -ForEach @(@{ Status = 401 }, @{ Status = 403 }) {
            $script:seenHeaders = @()
            Mock Get-WebExceptionStatusCode { $Status }
            Mock Invoke-RestMethod {
                # The function strips Authorization from the same table before
                # the retry, so each call is captured as a snapshot.
                $script:seenHeaders += ,($Headers.Clone())
                if ($Headers.ContainsKey('Authorization')) { throw "The remote server returned an error: ($Status)." }
                return [pscustomobject]@{ ok = $true }
            }
            $oldGh = $env:GH_TOKEN
            try {
                $env:GH_TOKEN = 'stale'
                (Invoke-GitHubApiJson 'https://api.github.com/repos/x/y/releases/latest').ok | Should -BeTrue
            } finally {
                $env:GH_TOKEN = $oldGh
            }
            $script:seenHeaders.Count | Should -Be 2
            $script:seenHeaders[0]['Authorization'] | Should -Be 'Bearer stale'
            $script:seenHeaders[1].ContainsKey('Authorization') | Should -BeFalse
        }

        It 'does not retry anonymously on other failures' {
            $script:seenHeaders = @()
            Mock Get-WebExceptionStatusCode { 404 }
            Mock Invoke-RestMethod { $script:seenHeaders += ,$Headers; throw 'The remote server returned an error: (404) Not Found.' }
            $oldGh = $env:GH_TOKEN
            try {
                $env:GH_TOKEN = 'stale'
                { Invoke-GitHubApiJson 'https://api.github.com/repos/x/y/releases/latest' } | Should -Throw
            } finally {
                $env:GH_TOKEN = $oldGh
            }
            $script:seenHeaders.Count | Should -Be 1
        }

        It 'reports 0 for an error without an HTTP response' {
            $record = [System.Management.Automation.ErrorRecord]::new([Exception]::new('offline'), 'id', 'NotSpecified', $null)
            Get-WebExceptionStatusCode $record | Should -Be 0
        }

        It 'does not retry or blame a token when none is set (403)' {
            $script:seenHeaders = @()
            Mock Get-WebExceptionStatusCode { 403 }
            Mock Write-Detail { }
            Mock Invoke-RestMethod { $script:seenHeaders += ,$Headers; throw 'The remote server returned an error: (403) Forbidden.' }
            $oldGh = $env:GH_TOKEN
            $oldGit = $env:GITHUB_TOKEN
            try {
                $env:GH_TOKEN = $null
                $env:GITHUB_TOKEN = $null
                { Invoke-GitHubApiJson 'https://api.github.com/repos/x/y/releases/latest' } | Should -Throw
            } finally {
                $env:GH_TOKEN = $oldGh
                $env:GITHUB_TOKEN = $oldGit
            }
            $script:seenHeaders.Count | Should -Be 1
            $script:seenHeaders[0].ContainsKey('Authorization') | Should -BeFalse
            Should -Invoke Write-Detail -Times 0 -Exactly
        }

        It 'reads 401 and 403 from an error that carries an HTTP response' {
            foreach ($case in @(@{ Code = [Net.HttpStatusCode]::Unauthorized; Expected = 401 }, @{ Code = [Net.HttpStatusCode]::Forbidden; Expected = 403 })) {
                $record = [pscustomobject]@{ Exception = [pscustomobject]@{ Response = [pscustomobject]@{ StatusCode = $case.Code } } }
                Get-WebExceptionStatusCode $record | Should -Be $case.Expected
            }
        }

        It 'tells the user how to pass a token when the lookup is rate-limited' {
            Reset-State
            Mock Invoke-GitHubApiJson { throw 'rate limited' }
            Get-GitHubLatestAsset -Repo 'x/y' -AssetPattern '^a' | Should -BeNullOrEmpty
            $script:Failures[-1].Manual | Should -Match 'GH_TOKEN'
            $script:Failures[-1].Manual | Should -Match 'gh auth token\n'
            $script:Failures[-1].Manual | Should -Not -Match 'gh auth token\.'
        }
    }

    Context 'manual-entry failures' {
        It 'routes a missing Fido.ps1 to Write-Failure instead of throwing' {
            Reset-State
            $root = Join-Path $TestDrive 'nofido'
            { Get-WindowsIsoViaFido -Root $root } | Should -Not -Throw
            $script:Failures | Should -HaveCount 1
            $script:Failures[0].Manual | Should -Match 'example\.invalid/windows11'
        }

        It 'routes a failed Fido run to Write-Failure instead of throwing' {
            Reset-State
            $root = Join-Path $TestDrive 'badfido'
            $tools = Join-Path $root 'tools'
            New-Item -ItemType Directory -Path $tools -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $tools 'Fido.ps1') -Value 'x' -NoNewline
            Mock Invoke-Cli { $script:fidoArgs = $Arguments; [pscustomobject]@{ ExitCode = 1; StdOut = ''; StdErr = 'blocked' } }
            Mock Start-Sleep { }
            { Get-WindowsIsoViaFido -Root $root } | Should -Not -Throw
            $script:Failures | Should -HaveCount 1
            ($script:fidoArgs -join ' ') | Should -Match "-Lang English"
        }

        It 'routes a failed Rufus download to Write-Failure instead of throwing' {
            Reset-State
            $root = Join-Path $TestDrive 'norufus'
            # One call only: a second call would record a second (Fido) failure.
            $toolsDir = Join-Path $root 'tools'
            New-Item -ItemType Directory -Path $toolsDir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $toolsDir 'Fido.ps1') -Value 'x' -NoNewline
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v4.15'; Name = 'rufus-4.15p.exe'; ZipUrl = 'https://example.invalid/rufus.exe'; HashUrl = '' } }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 22; StdOut = ''; StdErr = 'HTTP 404' } }
            Save-RufusTools -Root $root | Should -BeFalse
            $script:Failures.Name | Should -Contain 'Rufus portable'
        }
        It 'leaves the persistent User PATH unchanged' {
            $before = [Environment]::GetEnvironmentVariable('Path', 'User')
            Reset-State
            $root = Join-Path $TestDrive 'pathrun'
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = 'https://example.invalid/b.zip.sha256' } }
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Save-VerifiedFile { return $true }
            Mock Expand-Archive {
                New-Item -ItemType Directory -Path $DestinationPath -Force | Out-Null
                Set-Content -LiteralPath (Join-Path $DestinationPath 'Ventoy2Disk.exe') -Value 'e' -NoNewline
            }
            Install-Ventoy -Root $root | Should -BeTrue
            [Environment]::GetEnvironmentVariable('Path', 'User') | Should -Be $before
        }

        It 'writes the root and content readmes from the top-of-script blocks' {
            Reset-State
            $root = Join-Path $TestDrive 'readme'
            $hbcdDir = Join-Path (Join-Path $root 'content') '02-Rescue'
            New-Item -ItemType Directory -Path $hbcdDir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $hbcdDir 'HBCD_PE_x64_v2.0.2.iso') -Value 'bytes' -NoNewline
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Install-Ventoy { return $true }
            Mock Save-RufusTools { return $true }
            Mock Save-CopypartyTools {
                $cpDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
                New-Item -ItemType Directory -Path $cpDir -Force | Out-Null
                $cpFile = Join-Path $cpDir 'copyparty.exe'
                Set-Content -LiteralPath $cpFile -Value 'x' -NoNewline
                Set-Content -LiteralPath (Join-Path $cpDir 'copyparty-sfx.py') -Value 'y' -NoNewline
                $script:CopypartyRows = @([pscustomobject]@{
                    Name = 'copyparty exe (Windows)'
                    Category = '04-etc\copyparty'
                    FileName = 'copyparty.exe'
                    Url = 'https://example.invalid/copyparty.exe'
                    Hash = ('ab' * 32)
                    HashKind = 'GitHub digest'
                    Released = 'v1.20.26 (GitHub asset digest, sha256)'
                    Tag = 'v1.20.26'
                    PublishedAt = '2026-10-01'
                    SizeNote = 'About 13 MB.'
                    About = 'Portable file server for Windows.'
                    Check = 'GitHub API digest.'
                })
                return $true
            }
            Mock Save-CatalogContent {
                $script:VerifiedHashes[(Join-Path (Join-Path (Join-Path $root 'content') '02-Rescue') 'HBCD_PE_x64_v2.0.2.iso')] = ('ab' * 32)
                $script:SignedFiles[(Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirVcRedist) $script:FileVcRedistX64)] = [pscustomobject]@{ Name = $script:FileVcRedistX64; Status = 'Valid'; Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation'; FileVersion = '14.52.37029.0'; SignedBy = $true }
                $fontDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'fonts'
                New-Item -ItemType Directory -Path $fontDir -Force | Out-Null
                $fontFile = Join-Path $fontDir $script:FileFont
                $licenseFile = Join-Path $fontDir $script:FileFontLicense
                Set-Content -LiteralPath $fontFile -Value 'font' -NoNewline
                Set-Content -LiteralPath $licenseFile -Value 'license' -NoNewline
                $script:VerifiedHashes[$fontFile] = $script:FontSha256
                $script:VerifiedHashes[$licenseFile] = $script:FontLicenseSha256
                foreach ($artifact in @(
                    @{ Dir = $script:DirGolang; Name = $script:FileGoWindows; Hash = $script:GoWindowsSha256; Sidecar = '' },
                    @{ Dir = $script:DirGolang; Name = $script:FileGoLinux; Hash = $script:GoLinuxSha256; Sidecar = '' },
                    @{ Dir = $script:DirNodeJs; Name = $script:FileNodeWindows; Hash = $script:NodeWindowsSha256; Sidecar = $script:FileNodeSums },
                    @{ Dir = $script:DirNodeJs; Name = $script:FileNodeLinux; Hash = $script:NodeLinuxSha256; Sidecar = $script:FileNodeSums },
                    @{ Dir = $script:DirTigerVnc; Name = $script:FileTigerVncWindows; Hash = $script:TigerVncViewerSha256; Sidecar = '' },
                    @{ Dir = $script:DirTigerVnc; Name = $script:FileTigerVncLinux; Hash = $script:TigerVncLinuxSha256; Sidecar = '' },
                    @{ Dir = $script:DirUltraVnc; Name = $script:FileUltraVncZip; Hash = $script:UltraVncZipSha256; Sidecar = '' },
                    @{ Dir = $script:DirUltraVnc; Name = $script:FileUltraVncInstaller; Hash = $script:UltraVncInstallerSha256; Sidecar = '' },
                    @{ Dir = $script:DirCurl; Name = $script:FileCurlWinX64; Hash = $script:StaticCurlWinX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirCurl; Name = $script:FileCurlWinArm64; Hash = $script:StaticCurlWinArm64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirCurl; Name = $script:FileCurlLinuxX64; Hash = $script:StaticCurlLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirCurl; Name = $script:FileCurlLinuxArm64; Hash = $script:StaticCurlLinuxArm64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirBusybox; Name = $script:FileBusyboxLinuxX64; Hash = $script:BusyboxLinuxX64Sha256; Sidecar = $script:FileBusyboxSums },
                    @{ Dir = $script:DirBusybox; Name = $script:FileBusyboxLinuxArm64; Hash = $script:BusyboxLinuxArm64Sha256; Sidecar = $script:FileBusyboxSums },
                    @{ Dir = $script:DirEdit; Name = $script:FileEditWindows; Hash = $script:EditWindowsSha256; Sidecar = '' },
                    @{ Dir = $script:DirEdit; Name = $script:FileEditLinuxX64; Hash = $script:EditLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirTmux; Name = $script:FileTmuxLinuxX64; Hash = $script:TmuxLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirBtop; Name = $script:FileBtopLinuxX64; Hash = $script:BtopLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirEza; Name = $script:FileEzaWindows; Hash = $script:EzaWindowsSha256; Sidecar = '' },
                    @{ Dir = $script:DirEza; Name = $script:FileEzaLinuxX64; Hash = $script:EzaLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirRipgrep; Name = $script:FileRipgrepWindows; Hash = $script:RipgrepWindowsSha256; Sidecar = $script:FileRipgrepWindowsSha256 },
                    @{ Dir = $script:DirRipgrep; Name = $script:FileRipgrepLinuxX64; Hash = $script:RipgrepLinuxX64Sha256; Sidecar = $script:FileRipgrepLinuxX64Sha256 },
                    @{ Dir = $script:DirBat; Name = $script:FileBatWindows; Hash = $script:BatWindowsSha256; Sidecar = '' },
                    @{ Dir = $script:DirBat; Name = $script:FileBatLinuxX64; Hash = $script:BatLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirAria2; Name = $script:FileAria2Windows; Hash = $script:Aria2WindowsSha256; Sidecar = '' },
                    @{ Dir = $script:DirAria2; Name = $script:FileAria2LinuxX64; Hash = $script:Aria2LinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirJq; Name = $script:FileJqWindows; Hash = $script:JqWindowsSha256; Sidecar = $script:FileJqSums },
                    @{ Dir = $script:DirJq; Name = $script:FileJqLinuxX64; Hash = $script:JqLinuxX64Sha256; Sidecar = $script:FileJqSums },
                    @{ Dir = $script:DirShellCheck; Name = $script:FileShellCheckWindows; Hash = $script:ShellCheckWindowsSha256; Sidecar = '' },
                    @{ Dir = $script:DirShellCheck; Name = $script:FileShellCheckLinuxX64; Hash = $script:ShellCheckLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirLynx; Name = $script:FileLynxLinuxX64; Hash = $script:LynxLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirCMatrix; Name = $script:FileCMatrixLinuxX64; Hash = $script:CMatrixLinuxX64Sha256; Sidecar = $script:FileCMatrixSidecar },
                    @{ Dir = $script:DirBwrap; Name = $script:FileBwrapLinuxX64; Hash = $script:BwrapLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirZstd; Name = $script:FileZstdWindows; Hash = $script:ZstdWindowsSha256; Sidecar = '' },
                    @{ Dir = $script:DirZstd; Name = $script:FileZstdLinuxX64; Hash = $script:ZstdLinuxX64Sha256; Sidecar = '' },
                    @{ Dir = $script:DirPi; Name = $script:FilePiWindows; Hash = $script:PiWindowsSha256; Sidecar = $script:FilePiSums },
                    @{ Dir = $script:DirPi; Name = $script:FilePiLinux; Hash = $script:PiLinuxSha256; Sidecar = $script:FilePiSums }
                )) {
                    $artifactDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $artifact.Dir
                    New-Item -ItemType Directory -Path $artifactDir -Force | Out-Null
                    $artifactFile = Join-Path $artifactDir $artifact.Name
                    Set-Content -LiteralPath $artifactFile -Value $artifact.Name -NoNewline
                    $script:VerifiedHashes[$artifactFile] = $artifact.Hash
                    if ($artifact.Sidecar) {
                        Set-Content -LiteralPath (Join-Path $artifactDir $artifact.Sidecar) -Value 'sums' -NoNewline
                        $script:Sidecars[$artifactFile] = $artifact.Sidecar
                    }
                }
                $nextDir = Join-Path $root 'content\04-etc\aria2-next'
                New-Item -ItemType Directory -Path $nextDir -Force | Out-Null
                foreach ($build in $script:Aria2NextBuilds) {
                    $path = Join-Path $nextDir $build.FileName
                    Set-Content -LiteralPath $path -Value $build.FileName -NoNewline
                    $script:VerifiedHashes[$path] = $build.Hash
                    $script:Sidecars[$path] = $script:FileAria2NextSums
                }
                Set-Content -LiteralPath (Join-Path $nextDir $script:FileAria2NextSums) -Value 'sums'
                $lfDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirLlamaFile
                New-Item -ItemType Directory -Path $lfDir -Force | Out-Null
                foreach ($row in @(Get-RecoveryCatalog | Where-Object { $_.Category -eq ('04-etc\' + $script:DirLlamaFile) })) {
                    $lfFile = Join-Path $lfDir $row.FileName
                    Set-Content -LiteralPath $lfFile -Value $row.FileName -NoNewline
                    $script:VerifiedHashes[$lfFile] = $row.Hash
                }
            }
            Mock Install-ImgBurnPortable {
                $ibDir = Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'imgburn') 'bin'
                New-Item -ItemType Directory -Path $ibDir -Force | Out-Null
                $ibFile = Join-Path $ibDir $script:FileImgBurnExe
                Set-Content -LiteralPath $ibFile -Value 'imgburn' -NoNewline
                $script:VerifiedHashes[$ibFile] = $script:ImgBurnPayload[$script:FileImgBurnExe]
                return $true
            }
            Mock Save-FirefoxEsr {
                $ffDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox'
                New-Item -ItemType Directory -Path $ffDir -Force | Out-Null
                $ffName = 'Firefox Setup ' + $script:FirefoxFallbackVersion + '.exe'
                $ffFile = Join-Path $ffDir $ffName
                Set-Content -LiteralPath $ffFile -Value 'firefox' -NoNewline
                $ffHash = 'ef' * 32
                $script:VerifiedHashes[$ffFile] = $ffHash
                $script:FirefoxRelease = [pscustomobject]@{
                    Version = $script:FirefoxFallbackVersion
                    FileName = $ffName
                    Url = 'https://example.invalid/firefox.exe'
                    Hash = $ffHash
                    Source = 'fallback'
                    OutFile = $ffFile
                    Released = '2026-11-10'
                }
                $script:FirefoxResolved = $script:FirefoxRelease
                return $true
            }
            Mock Get-WindowsIsoViaFido { return $true }
            Mock Invoke-Tiny11Build { return $true }
            Mock Install-LibarchiveTools {
                $laDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirLibarchive
                New-Item -ItemType Directory -Path $laDir -Force | Out-Null
                foreach ($laName in $script:LibarchiveTools) {
                    $laFile = Join-Path $laDir $laName
                    Set-Content -LiteralPath $laFile -Value $laName -NoNewline
                    $script:VerifiedHashes[$laFile] = ('cd' * 32)
                }
                $script:LibarchiveBuild = [pscustomobject]@{ Source = 'release'; Version = '3.8.11'; Released = '2026-10-30'; Commit = '03036ffa409a2aa1c5bbad35be2202641a040fda'; RunId = 41124244236; RunUrl = 'https://example.invalid/runs/41124244236' }
                return $true
            }
            Invoke-PreparePcRecovery -Root $root | Should -Be 0
            $script:Failures.Count | Should -Be 0
            $rootText = [IO.File]::ReadAllText((Join-Path $root 'README.txt'))
            $rootText | Should -Match 'tiny11builder'
            $rootText | Should -Match 'en-US'
            $rootText | Should -Match 'copyparty'
            $rootText | Should -Match 'imgburn'
            $rootText | Should -Match 'firefox'
            $rootText | Should -Match 'fonts'
            $rootText | Should -Match 'curl'
            $rootText | Should -Match 'busybox'
            $rootText | Should -Match 'Microsoft Edit'
            $rootText | Should -Match 'tmux'
            $rootText | Should -Match 'btop'
            $rootText | Should -Match 'eza'
            $rootText | Should -Match 'ripgrep'
            $rootText | Should -Match 'bat'
            $rootText | Should -Match 'aria2'
            $rootText | Should -Match 'JSON PROCESSOR \(JQ\)'
            $rootText | Should -Match 'SHELL LINTER \(SHELLCHECK\)'
            $rootText | Should -Match 'TEXT BROWSER \(LYNX\)'
            $rootText | Should -Match 'lynx\.cfg'
            $rootText | Should -Match 'TERMINAL TOOLS \(CMATRIX, BUBBLEWRAP\)'
            $rootText | Should -Match 'not on a 64-bit Windows PE'
            $rootText | Should -Not -Match 'a Windows PE use 7za'
            $rootText | Should -Match 'static BusyBox \(x86_64 or aarch64\)'
            $rootText | Should -Match '7za from content\\04-etc\\7zip\\'
            $rootText | Should -Match 'see content\\04-etc\\curl\\README\.txt'
            $rootText | Should -Match 'CHECKSUMS'
            $rootText | Should -Match 'sha256sum <file>'
            $rootText | Should -Match 'Ventoy GitHub release'
            $rootText | Should -Match 'rufus-\*\.exe'
            $rootText | Should -Match 'content\\README\.txt records its on-disk'
            $rootText | Should -Match 'en-us_windows_11_\*\.iso'
            $rootText | Should -Match 'Missing files are marked'
            $rootText | Should -Match 'have no pin and show a hash only when'
            $vcrDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirVcRedist
            $vcrText = [IO.File]::ReadAllText((Join-Path $vcrDir 'README.txt'))
            $vcrText | Should -Match 'Version:\s+14\.52\.37029\.0'
            $vcrText | Should -Match 'vc_redist\.x64\.exe: Authenticode Valid, CN=Microsoft Corporation, O=Microsoft Corporation, issued by CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation, file version 14\.52\.37029\.0'
            $vcrText | Should -Match '1638 means a'
            $rootText | Should -Match 'VISUAL C\+\+ RUNTIME \(OFFLINE\)'
            $rootText.Contains('content\04-etc\libarchive\ included') | Should -BeTrue
            $imgburnDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'imgburn'
            $imgburnText = [IO.File]::ReadAllText((Join-Path $imgburnDir 'README.txt'))
            $imgburnText | Should -Match '/PORTABLE /SETTINGS'
            $imgburnText.Contains($script:ImgBurnPayload[$script:FileImgBurnExe]) | Should -BeTrue
            foreach ($ibName in $script:ImgBurnPayload.Keys) {
                $imgburnText.Contains($ibName + ': ' + $script:ImgBurnPayload[$ibName]) | Should -BeTrue
            }
            $imgburnText | Should -Match 'OpenCandy'
            $firefoxDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox'
            $firefoxText = [IO.File]::ReadAllText((Join-Path $firefoxDir 'README.txt'))
            $firefoxText | Should -Match '/S'
            $firefoxText | Should -Match 'SHA256SUMS'
            $firefoxText.Contains($script:FirefoxFallbackVersion) | Should -BeTrue
            $rootText | Should -Match 'python\\'
            $topicDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            $topicText = [IO.File]::ReadAllText((Join-Path $topicDir 'README.txt'))
            $topicText | Should -Match 'copyparty-sfx\.py'
            $topicText | Should -Match 'no arguments'
            $topicText | Should -Match '\-v SRC:DST:PERMS'
            $topicText.Contains("-v 'C:\data:data:r,admin'") | Should -BeTrue
            $topicText.Contains('.\copyparty.exe -p 3923') | Should -BeTrue
            $topicText.Contains('--hist "%TEMP%\copyparty"') | Should -BeTrue
            $topicText.Contains($script:FilePythonEmbed) | Should -BeTrue
            $topicText.Contains('$env:TEMP\pyembed\python.exe') | Should -BeTrue
            $topicText.Contains('-i 192.168.1.10') | Should -BeTrue
            $topicText.Contains('--hist "$env:TEMP\copyparty"') | Should -BeTrue
            $pythonDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'python'
            $pythonText = [IO.File]::ReadAllText((Join-Path $pythonDir 'README.txt'))
            $pythonText.Contains($script:FilePythonInstaller) | Should -BeTrue
            $pythonText.Contains($script:FilePythonEmbed) | Should -BeTrue
            $pythonText | Should -Match 'start "" /wait'
            $pythonText.Contains('Get-FileHash .\' + $script:FilePythonInstaller + ' -Algorithm SHA256') | Should -BeTrue
            $pythonText.Contains('Get-FileHash .\' + $script:FilePythonEmbed + ' -Algorithm SHA256') | Should -BeTrue
            $rootText | Should -Match '7zip'
            $rootText | Should -Match 'putty'
            $sevenDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') '7zip'
            $sevenText = [IO.File]::ReadAllText((Join-Path $sevenDir 'README.txt'))
            $sevenText.Contains($script:FileSevenZipInstaller) | Should -BeTrue
            $sevenText.Contains($script:FileSevenZipExtra) | Should -BeTrue
            $sevenText.Contains($script:FileSevenZipBootstrap) | Should -BeTrue
            $sevenText | Should -Match '/S'
            $sevenText.Contains('Get-FileHash .\' + $script:FileSevenZipInstaller + ' -Algorithm SHA256') | Should -BeTrue
            $sevenText.Contains('Get-FileHash .\' + $script:FileSevenZipExtra + ' -Algorithm SHA256') | Should -BeTrue
            $sevenText.Contains('Get-FileHash .\' + $script:FileSevenZipBootstrap + ' -Algorithm SHA256') | Should -BeTrue
            $puttyDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'putty'
            $puttyText = [IO.File]::ReadAllText((Join-Path $puttyDir 'README.txt'))
            $puttyText.Contains($script:FilePuttyZip) | Should -BeTrue
            $puttyText.Contains($script:FilePuttySums) | Should -BeTrue
            $puttyText | Should -Match 'Expand-Archive'
            $rootText | Should -Match 'winscp'
            $rootText | Should -Match 'cyberduck'
            $rootText | Should -Match 'tabby'
            $tabbyDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'tabby'
            $tabbyText = [IO.File]::ReadAllText((Join-Path $tabbyDir 'README.txt'))
            $tabbyText.Contains($script:FileTabbyZip) | Should -BeTrue
            $tabbyText.Contains($script:FileTabbyDeb) | Should -BeTrue
            $tabbyText.Contains($script:FileTabbyRpm) | Should -BeTrue
            $tabbyText | Should -Match 'New-Item \.\\bin\\data -ItemType Directory'
            $tabbyText | Should -Match '--no-sandbox'
            $rootText | Should -Match 'golang'
            $rootText | Should -Match 'nodejs'
            $rootText | Should -Match 'PROGRAMMING ENVIRONMENTS'
            $goDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'golang'
            $goText = [IO.File]::ReadAllText((Join-Path $goDir 'README.txt'))
            $goText.Contains($script:FileGoWindows) | Should -BeTrue
            $goText.Contains($script:FileGoLinux) | Should -BeTrue
            $goText.Contains($script:GoWindowsSha256) | Should -BeTrue
            $goText.Contains($script:GoLinuxSha256) | Should -BeTrue
            $goText | Should -Match 'GOTOOLCHAIN=local'
            $goText | Should -Match 'tar -xzf'
            $nodeDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'nodejs'
            $nodeText = [IO.File]::ReadAllText((Join-Path $nodeDir 'README.txt'))
            $nodeText.Contains($script:FileNodeWindows) | Should -BeTrue
            $nodeText.Contains($script:FileNodeLinux) | Should -BeTrue
            $nodeText.Contains($script:FileNodeSums) | Should -BeTrue
            $nodeText.Contains($script:NodeWindowsSha256) | Should -BeTrue
            $nodeText.Contains($script:NodeLinuxSha256) | Should -BeTrue
            $nodeText | Should -Match 'npm --version'
            $nodeText | Should -Match 'tar -xzf'
            $nodeText | Should -Not -Match '\.tar\.xz'
            $nodeText | Should -Not -Match '\-xJf'
            $rootText | Should -Match 'tigervnc'
            $rootText | Should -Match 'ultravnc'
            $rootText | Should -Match 'REMOTE DESKTOP'
            $tigerDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'tigervnc'
            $tigerText = [IO.File]::ReadAllText((Join-Path $tigerDir 'README.txt'))
            $tigerText.Contains($script:FileTigerVncWindows) | Should -BeTrue
            $tigerText.Contains($script:FileTigerVncLinux) | Should -BeTrue
            $tigerText.Contains($script:TigerVncViewerSha256) | Should -BeTrue
            $tigerText.Contains($script:TigerVncLinuxSha256) | Should -BeTrue
            $tigerText | Should -Match 'x0vncserver'
            $tigerText | Should -Match 'X509Vnc'
            $ultraDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'ultravnc'
            $ultraText = [IO.File]::ReadAllText((Join-Path $ultraDir 'README.txt'))
            $ultraText.Contains($script:FileUltraVncZip) | Should -BeTrue
            $ultraText.Contains($script:FileUltraVncInstaller) | Should -BeTrue
            $ultraText.Contains($script:UltraVncZipSha256) | Should -BeTrue
            $ultraText.Contains($script:UltraVncInstallerSha256) | Should -BeTrue
            $ultraText | Should -Match 'SecureVNCPlugin64\.dsm'
            $ultraText | Should -Match 'MS-Logon II'
            $cyberduckDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'cyberduck'
            $cyberduckText = [IO.File]::ReadAllText((Join-Path $cyberduckDir 'README.txt'))
            $cyberduckText.Contains($script:FileCyberduckInstaller) | Should -BeTrue
            $cyberduckText | Should -Match 'no portable Windows build'
            $cyberduckText | Should -Match 'Get-AuthenticodeSignature'
            $winScpDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'winscp'
            $winScpText = [IO.File]::ReadAllText((Join-Path $winScpDir 'README.txt'))
            $winScpText.Contains($script:FileWinScpPortable) | Should -BeTrue
            $winScpText | Should -Match '/script=job\.txt'
            $winScpText | Should -Match 'Tools > Clean Up'
            $winScpText | Should -Match 'winscp\.net or \.\.\\\.\.\\README\.txt'
            $mtrText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'mtr') 'README.txt'))
            $mtrText | Should -Match 'INTEGRITY'
            $mtrText | Should -Match 'Get-FileHash \.\\mtr-0\.96-windows-x64\.zip'
            $mtrText | Should -Match 'sha256sum \./mtr-0\.96-x86_64-linux-musl\.tar\.gz'
            $mtrText.Contains('..\..\README.txt') | Should -BeTrue
            $testsslText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'testssl') 'README.txt'))
            $testsslText | Should -Match 'INTEGRITY'
            $testsslText | Should -Match 'sha256sum \./testssl\.sh-3\.2\.5\.tar\.gz'
            $testsslText.Contains('..\..\README.txt') | Should -BeTrue
            $nmapText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'nmap') 'README.txt'))
            $nmapText | Should -Match 'INTEGRITY'
            $nmapText | Should -Match 'Get-FileHash \.\\nmap-7\.993-setup\.exe'
            $nmapText | Should -Match 'Get-AuthenticodeSignature'
            $nmapText | Should -Match 'nmap\.org/dist/sigs/nmap-7\.993-setup\.exe\.digest\.txt'
            $nmapText.Contains('..\..\README.txt') | Should -BeTrue
            $contentText = [IO.File]::ReadAllText((Join-Path (Join-Path $root 'content') 'README.txt'))
            $contentText | Should -Match 'libarchive\\,\s+vcredist\\,\s+curl\\,\s+busybox\\,\s+edit\\,\s+tmux\\,\s+btop\\,\s+eza\\,\s+ripgrep\\,\s+bat\\,\s+aria2\\,\s+aria2-next\\,\s+jq\\,\s+shellcheck\\,\s+lynx\\,\s+cmatrix\\,\s+bwrap\\,\s+zstd\\,\s+mtr\\,\s+nmap\\,\s+testssl\\\.'
            $contentText.Contains('04-etc\curl\' + $script:FileCurlWinX64) | Should -BeTrue
            $contentText.Contains('04-etc\curl\' + $script:FileCurlLinuxArm64) | Should -BeTrue
            $contentText.Contains('04-etc\busybox\' + $script:FileBusyboxLinuxX64) | Should -BeTrue
            $contentText.Contains('04-etc\busybox\' + $script:FileBusyboxLinuxArm64) | Should -BeTrue
            $contentText.Contains($script:FileBusyboxSums) | Should -BeTrue
            $curlText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirCurl) $script:FileReadme))
            $curlText | Should -Match 'Package:\s+static cURL for Windows and Linux'
            $curlText.Contains($script:FileCurlWinX64) | Should -BeTrue
            $busyboxText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirBusybox) $script:FileReadme))
            $busyboxText | Should -Match 'Package:\s+BusyBox \(static, Linux x64 and arm64\)'
            $busyboxText.Contains($script:FileBusyboxLinuxArm64) | Should -BeTrue
            $busyboxText.Contains($script:FileBusyboxLinuxX64) | Should -BeTrue
            $contentText.Contains('04-etc\edit\' + $script:FileEditWindows) | Should -BeTrue
            $contentText.Contains('04-etc\edit\' + $script:FileEditLinuxX64) | Should -BeTrue
            $contentText.Contains('04-etc\tmux\' + $script:FileTmuxLinuxX64) | Should -BeTrue
            $editText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirEdit) $script:FileReadme))
            $editText | Should -Match 'Package:\s+Microsoft Edit'
            $editText.Contains($script:FileEditWindows) | Should -BeTrue
            $editText.Contains($script:EditLinuxX64Sha256) | Should -BeTrue
            $tmuxText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirTmux) $script:FileReadme))
            $tmuxText | Should -Match 'Package:\s+tmux \(static Linux build\)'
            $tmuxText.Contains($script:FileTmuxLinuxX64) | Should -BeTrue
            $tmuxText.Contains($script:TmuxLinuxX64Sha256) | Should -BeTrue
            $contentText.Contains('04-etc\btop\' + $script:FileBtopLinuxX64) | Should -BeTrue
            $btopText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirBtop) $script:FileReadme))
            $btopText | Should -Match 'Package:\s+btop \(static Linux build\)'
            $btopText.Contains($script:FileBtopLinuxX64) | Should -BeTrue
            $btopText.Contains($script:BtopLinuxX64Sha256) | Should -BeTrue
            $contentText.Contains('04-etc\eza\' + $script:FileEzaWindows) | Should -BeTrue
            $contentText.Contains('04-etc\eza\' + $script:FileEzaLinuxX64) | Should -BeTrue
            $ezaText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirEza) $script:FileReadme))
            $ezaText | Should -Match 'Package:\s+eza'
            $ezaText.Contains($script:FileEzaWindows) | Should -BeTrue
            $ezaText.Contains($script:EzaLinuxX64Sha256) | Should -BeTrue
            $rootText | Should -Match 'TERMINAL EDITOR AND MULTIPLEXER'
            $rootText | Should -Match 'RESOURCE MONITOR \(BTOP\)'
            $rootText | Should -Match 'FILE LISTER \(EZA\)'
            $contentText.Contains('04-etc\ripgrep\' + $script:FileRipgrepWindows) | Should -BeTrue
            $contentText.Contains('04-etc\ripgrep\' + $script:FileRipgrepLinuxX64) | Should -BeTrue
            $contentText.Contains($script:FileRipgrepWindowsSha256) | Should -BeTrue
            $contentText.Contains($script:FileRipgrepLinuxX64Sha256) | Should -BeTrue
            $ripgrepText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirRipgrep) $script:FileReadme))
            $ripgrepText | Should -Match 'Package:\s+ripgrep'
            $ripgrepText.Contains($script:FileRipgrepWindows) | Should -BeTrue
            $ripgrepText.Contains($script:RipgrepLinuxX64Sha256) | Should -BeTrue
            $rootText | Should -Match 'RECURSIVE SEARCH \(RIPGREP\)'
            $contentText.Contains('04-etc\bat\' + $script:FileBatWindows) | Should -BeTrue
            $contentText.Contains('04-etc\bat\' + $script:FileBatLinuxX64) | Should -BeTrue
            $batText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirBat) $script:FileReadme))
            $batText | Should -Match 'Package:\s+bat'
            $batText.Contains($script:FileBatWindows) | Should -BeTrue
            $batText.Contains($script:BatLinuxX64Sha256) | Should -BeTrue
            $rootText | Should -Match 'COMPRESSOR \(ZSTD\)'
            $rootText | Should -Match 'FILE VIEWER \(BAT\)'
            $contentText.Contains('04-etc\aria2\' + $script:FileAria2Windows) | Should -BeTrue
            $contentText.Contains('04-etc\aria2\' + $script:FileAria2LinuxX64) | Should -BeTrue
            $aria2Text = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirAria2) $script:FileReadme))
            $aria2Text | Should -Match 'Package:\s+aria2'
            $aria2Text.Contains($script:FileAria2Windows) | Should -BeTrue
            $aria2Text.Contains($script:Aria2LinuxX64Sha256) | Should -BeTrue
            $rootText | Should -Match 'DOWNLOAD UTILITY \(ARIA2\)'
            $rootText | Should -Match '04-etc\\aria2-next\\'
            $nextText = [IO.File]::ReadAllText((Join-Path $root 'content\04-etc\aria2-next\README.txt'))
            $nextText | Should -Match 'glibc 2\.35'
            foreach ($suffix in 'windows-x86_64.exe', 'windows-arm64.exe', 'linux-x86_64', 'linux-aarch64') {
                $contentText.Contains('04-etc\aria2-next\aria2-next-3.1.5-' + $suffix) | Should -BeTrue
            }
            $contentText.Contains('aria2-next-3.1.5-checksums.sha256') | Should -BeTrue
            foreach ($build in $script:Aria2NextBuilds) {
                $nextText.Contains($build.FileName) | Should -BeTrue
                $nextText.Contains($build.Hash) | Should -BeTrue
            }
            $contentText.Contains('04-etc\jq\' + $script:FileJqWindows) | Should -BeTrue
            $contentText.Contains('04-etc\jq\' + $script:FileJqLinuxX64) | Should -BeTrue
            $contentText.Contains($script:FileJqSums) | Should -BeTrue
            $contentText.Contains('04-etc\shellcheck\' + $script:FileShellCheckWindows) | Should -BeTrue
            $contentText.Contains('04-etc\shellcheck\' + $script:FileShellCheckLinuxX64) | Should -BeTrue
            $contentText.Contains('04-etc\lynx\' + $script:FileLynxLinuxX64) | Should -BeTrue
            $contentText.Contains('04-etc\cmatrix\' + $script:FileCMatrixLinuxX64) | Should -BeTrue
            $contentText.Contains('04-etc\bwrap\' + $script:FileBwrapLinuxX64) | Should -BeTrue
            $contentText.Contains('04-etc\pi\' + $script:FilePiWindows) | Should -BeTrue
            $contentText.Contains('04-etc\pi\' + $script:FilePiLinux) | Should -BeTrue
            $contentText.Contains($script:FilePiSums) | Should -BeTrue
            $piDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirPi
            $piText = [IO.File]::ReadAllText((Join-Path $piDir $script:FileReadme))
            $piText | Should -Match 'Package:\s+pi \(offline coding agent\)'
            $piText.Contains($script:PiWindowsSha256) | Should -BeTrue
            foreach ($helperName in @($script:FilePiHelperPs1, $script:FilePiHelperCmd, $script:FilePiHelperSh, $script:FilePiModelsExample)) {
                Test-Path -LiteralPath (Join-Path $piDir $helperName) | Should -BeTrue -Because "the run writes $helperName"
            }
            $jqText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirJq) $script:FileReadme))
            $jqText | Should -Match 'Package:\s+jq'
            $jqText.Contains($script:JqWindowsSha256) | Should -BeTrue
            $shellcheckText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirShellCheck) $script:FileReadme))
            $shellcheckText | Should -Match 'Package:\s+ShellCheck'
            $shellcheckText.Contains($script:ShellCheckLinuxX64Sha256) | Should -BeTrue
            $lynxText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirLynx) $script:FileReadme))
            $lynxText | Should -Match 'Package:\s+lynx'
            $lynxText.Contains($script:LynxLinuxX64Sha256) | Should -BeTrue
            $cmatrixText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirCMatrix) $script:FileReadme))
            $cmatrixText | Should -Match 'Package:\s+cmatrix'
            $cmatrixText.Contains($script:CMatrixLinuxX64Sha256) | Should -BeTrue
            $bwrapText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirBwrap) $script:FileReadme))
            $bwrapText | Should -Match 'Package:\s+bubblewrap'
            $bwrapText.Contains($script:BwrapLinuxX64Sha256) | Should -BeTrue
            $contentText.Contains('04-etc\zstd\' + $script:FileZstdWindows) | Should -BeTrue
            $contentText.Contains('04-etc\zstd\' + $script:FileZstdLinuxX64) | Should -BeTrue
            $zstdText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirZstd) $script:FileReadme))
            $zstdText | Should -Match 'Package:\s+zstd'
            $zstdText.Contains($script:FileZstdWindows) | Should -BeTrue
            $zstdText.Contains($script:ZstdLinuxX64Sha256) | Should -BeTrue
            foreach ($vcrRow in @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\vcredist' })) {
                $contentText.Contains('04-etc\vcredist\' + $vcrRow.FileName) | Should -BeTrue
                $contentText.Contains('04-etc\libarchive\ included') | Should -BeTrue
            }
            $contentText | Should -Match 'HBCD_PE_x64_v2\.0\.2\.iso'
            $contentText | Should -Match 'Windows PE rescue environment'
            $contentText | Should -Match 'Versioned URL'
            $contentText | Should -Match 'SHA-256 \(verified this run\)'
            $contentText | Should -Match 'Official Windows 11 ISO \(not present\)'
            $contentText | Should -Match 'Tiny11 ISO \(not present\)'
            $contentText | Should -Match '04-etc\\copyparty\\copyparty\.exe'
            $contentText | Should -Match '04-etc\\imgburn\\bin\\ImgBurn\.exe'
            $contentText | Should -Match '04-etc\\firefox\\Firefox Setup 153\.9\.0esr\.exe'
            $contentText | Should -Match '04-etc\\fonts\\NotoSansMonoCJKkr-Regular\.otf'
            $contentText | Should -Match '04-etc\\fonts\\OFL\.txt'
            $fontsDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'fonts'
            $fontsText = [IO.File]::ReadAllText((Join-Path $fontsDir 'README.txt'))
            $fontsText.Contains($script:FileFont) | Should -BeTrue
            $fontsText | Should -Match 'Package:\s+Noto Sans Mono CJK KR'
            $fontsText.Contains($script:FontSha256) | Should -BeTrue
            $contentText.Contains('SHA-256 (verified this run): ' + $script:FontSha256) | Should -BeTrue
            $contentText.Contains('SHA-256 (verified this run): ' + $script:FontLicenseSha256) | Should -BeTrue
            $contentText | Should -Match 'pinned fallback; live lookup failed'
            $contentText | Should -Match '04-etc\\python\\python-3\.15\.3-amd64\.exe'
            $contentText | Should -Match '04-etc\\python\\python-3\.15\.3-embed-amd64\.zip'
            $contentText | Should -Match '04-etc\\golang\\go1\.27\.5\.windows-amd64\.zip'
            $contentText | Should -Match '04-etc\\golang\\go1\.27\.5\.linux-amd64\.tar\.gz'
            $contentText | Should -Match '04-etc\\nodejs\\node-v26\.15\.1-win-x64\.zip'
            $contentText | Should -Match '04-etc\\nodejs\\node-v26\.15\.1-linux-x64\.tar\.gz'
            $contentText | Should -Match 'Checksum file \(shipped alongside\): SHASUMS256-node-v26\.15\.1\.txt'
            $contentText | Should -Match '04-etc\\tigervnc\\vncviewer64-1\.16\.2\.exe'
            $contentText | Should -Match '04-etc\\tigervnc\\tigervnc-1\.16\.2\.x86_64\.tar\.gz'
            $contentText | Should -Match '04-etc\\ultravnc\\UltraVNC_1834\.zip'
            $contentText | Should -Match '04-etc\\ultravnc\\UltraVNC_1834_x64_Setup\.exe'
            $contentText | Should -Match '04-etc\\7zip\\7z2606-x64\.exe'
            $contentText | Should -Match '04-etc\\7zip\\7z2606-extra\.7z'
            $contentText | Should -Match '04-etc\\7zip\\7zr-2606\.exe'
            $contentText | Should -Match '04-etc\\putty\\putty-0\.85\.zip'
            $contentText | Should -Match '04-etc\\winscp\\WinSCP-6\.7\.2-Portable\.zip'
            $rootText | Should -Match 'llamafile'
            $rootText | Should -Match 'LOCAL LLM'
            $rootText | Should -Match '40 GB of RAM or RAM \+ VRAM'
            $rootText | Should -Match 'Ternary Bonsai 2\.5'
            $rootText | Should -Match 'LFM3-VL-2B'
            foreach ($topic in 'python','7zip','putty','winscp','cyberduck','tabby','golang','nodejs','tigervnc','ultravnc','busybox','curl','firefox','llamafile','pi') {
                [IO.File]::ReadAllText((Join-Path $root "content\04-etc\$topic\README.txt")) | Should -Match '-Prune'
            }
            $contentText | Should -Match 'llamafile'
            $contentText | Should -Match '(?m)^  04-etc\\ {8}Post-boot'
            $contentText | Should -Match '(?m)^ {17}firefox\\'
            $lfDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirLlamaFile
            $lfText = [IO.File]::ReadAllText((Join-Path $lfDir 'README.txt'))
            $lfText.Contains($script:FileLlamaFileExe) | Should -BeTrue
            $lfText.Contains($script:FileLlamaFileEngine) | Should -BeTrue
            $lfText.Contains($script:FileLlamaFileBonsai) | Should -BeTrue
            $lfText.Contains($script:FileLlamaFileQwen4) | Should -BeTrue
            $lfText.Contains($script:FileLlamaFileQwen4Exe) | Should -BeTrue
            $lfText.Contains($script:FileLlamaFileGemma) | Should -BeTrue
            $lfText.Contains($script:FileLlamaFileBonsai25) | Should -BeTrue
            $lfText.Contains($script:LlamaFileBonsai25Revision) | Should -BeTrue
            $lfText | Should -Match 'Package:\s+llamafile'
            $lfText | Should -Match ('Version:\s+' + [regex]::Escape($script:LlamaFileVersion))
            $lfText | Should -Match ('Released:\s+' + $script:LlamaFileReleased)
            foreach ($lfRow in @(Get-RecoveryCatalog | Where-Object { $_.Category -eq ('04-etc\' + $script:DirLlamaFile) })) {
                $contentText.Contains('04-etc\' + $script:DirLlamaFile + '\' + $lfRow.FileName) | Should -BeTrue
                $contentText.Contains('SHA-256 (verified this run): ' + $lfRow.Hash) | Should -BeTrue
            }
            $contentText.Contains('04-etc\' + $script:DirLlamaFile + '\' + $script:FileLlamaFileBonsai25) | Should -BeTrue
            $rootText | Should -Match 'ARCHIVE TOOL \(BSDTAR\)'
            $laDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') $script:DirLibarchive
            $laText = [IO.File]::ReadAllText((Join-Path $laDir 'README.txt'))
            $laText | Should -Match 'Package:\s+libarchive tools'
            $laText | Should -Match 'Version:\s+3\.8\.11'
            $laText | Should -Match 'release CI build, unsigned'
            $laText.Contains($script:FileBsdtarExe) | Should -BeTrue
            foreach ($laName in $script:LibarchiveTools) {
                $contentText.Contains('04-etc\libarchive\' + $laName) | Should -BeTrue
                $contentText.Contains('SHA-256 (verified this run): ' + ('cd' * 32)) | Should -BeTrue
            }
            $contentText | Should -Match 'Re-verify: GitHub publishes the CI artifact digest'
            $contentText | Should -Match '04-etc\\cyberduck\\Cyberduck-Installer-9\.7\.0\.46636\.exe'
            $contentText | Should -Match '04-etc\\cyberduck\\duck_9\.7\.0\.46636_amd64\.deb'
            $contentText | Should -Match '04-etc\\cyberduck\\duck-9\.7\.0\.46636-1\.x86_64\.rpm'
            $contentText | Should -Match '04-etc\\tabby\\tabby-1\.0\.238-portable-x64\.zip'
            $contentText | Should -Match '04-etc\\tabby\\tabby-1\.0\.238-linux-x64\.deb'
            $contentText | Should -Match '04-etc\\tabby\\tabby-1\.0\.238-linux-x64\.rpm'
            $contentText | Should -Match 'v1\.20\.26'
            $contentText | Should -Match 'copyparty \(copyparty-sfx\.py, not verified this run\)'
            $contentText | Should -Match 'SHA-256 \(on disk at write time\)'
            $rootRun = [regex]::Match($rootText, 'Run started: (.+)').Groups[1].Value
            $contentRun = [regex]::Match($contentText, 'Run started: (.+)').Groups[1].Value
            $rootRun | Should -Not -BeNullOrEmpty
            $contentRun | Should -Be $rootRun
            $baseReadmes = @(
                (Join-Path $root 'README.txt'),
                (Join-Path (Join-Path $root 'content') 'README.txt')
            )
            $topicReadmes = @(Get-ChildItem -LiteralPath (Join-Path (Join-Path $root 'content') '04-etc') -Directory | ForEach-Object { Join-Path $_.FullName 'README.txt' })
            foreach ($path in @($baseReadmes + $topicReadmes)) {
                $text = [IO.File]::ReadAllText($path)
                $text | Should -Match 'Run started:'
                $text | Should -Not -Match '\{HEADER\}'
                $text | Should -Match 'SHA-256|SHA256SUMS|sha256sum|Get-FileHash|checksum'
                $bytes = [IO.File]::ReadAllBytes($path)
                ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeFalse
                (@($bytes | Where-Object { $_ -gt 127 }).Count) | Should -Be 0
            }
            foreach ($path in $topicReadmes) {
                $text = [IO.File]::ReadAllText($path)
                $text | Should -Match 'Package:'
                $text | Should -Match 'Version:'
                $text | Should -Match 'Released:'
                $text | Should -Match 'Source:'
                $text | Should -Match 'Trust:'
                $text | Should -Match 'Hashes:'
            }
            $cpText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty') 'README.txt'))
            $cpText | Should -Match 'Version:\s+v1\.20\.26'
            $cpText | Should -Match 'Released:\s+2026-10-01'
            $cpText | Should -Match ('Note:\s+not verified this run: ' + [regex]::Escape($script:FileCopypartySfx))
            $ffText = [IO.File]::ReadAllText((Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox') 'README.txt'))
            $ffText | Should -Match ('Version:\s+' + [regex]::Escape($script:FirefoxFallbackVersion))
            $ffText | Should -Match 'Note:\s+pinned fallback; live lookup failed'
            $ffText | Should -Not -Match 'unresolved this run'
        }

        It 'writes provisional live sheets before a catalog failure' {
            Reset-State
            $root = Join-Path $TestDrive 'interrupted-live'
            Mock Install-Ventoy { return $true }
            Mock Save-RufusTools { return $true }
            Mock Save-CopypartyTools { return $true }
            Mock Save-CatalogContent { throw 'stop here' }
            { Invoke-PreparePcRecovery -Root $root } | Should -Throw
            $ffReadme = Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox') 'README.txt'
            $cpReadme = Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty') 'README.txt'
            Test-Path -LiteralPath $ffReadme | Should -BeTrue
            Test-Path -LiteralPath $cpReadme | Should -BeTrue
            $ffEarly = [IO.File]::ReadAllText($ffReadme)
            $ffEarly | Should -Match 'Run started:'
            $ffEarly | Should -Match 'Version:\s+unresolved this run'
            ([IO.File]::ReadAllText($cpReadme)) | Should -Match 'Run started:'
            $vrReadme = Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'vcredist') 'README.txt'
            Test-Path -LiteralPath $vrReadme | Should -BeTrue
            ([IO.File]::ReadAllText($vrReadme)) | Should -Match 'Version:\s+not verified this run'
        }

        It 'does not overwrite an existing live sheet on an interrupted run' {
            Reset-State
            $root = Join-Path $TestDrive 'preserve-live'
            $ffDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'firefox'
            New-Item -ItemType Directory -Path $ffDir -Force | Out-Null
            $ffReadme = Join-Path $ffDir 'README.txt'
            Set-Content -LiteralPath $ffReadme -Value 'SENTINEL-FROM-PREVIOUS-RUN' -NoNewline
            Mock Install-Ventoy { return $true }
            Mock Save-RufusTools { return $true }
            Mock Save-CopypartyTools { return $true }
            Mock Save-CatalogContent { throw 'stop here' }
            { Invoke-PreparePcRecovery -Root $root } | Should -Throw
            ([IO.File]::ReadAllText($ffReadme)) | Should -Be 'SENTINEL-FROM-PREVIOUS-RUN'
        }

        It 'does not overwrite an existing copyparty sheet before its step' {
            Reset-State
            $root = Join-Path $TestDrive 'preserve-copyparty'
            $cpDir = Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty'
            New-Item -ItemType Directory -Path $cpDir -Force | Out-Null
            $cpReadme = Join-Path $cpDir 'README.txt'
            Set-Content -LiteralPath $cpReadme -Value 'SENTINEL-COPY' -NoNewline
            Mock Install-Ventoy { return $true }
            Mock Save-RufusTools { return $true }
            Mock Write-Step -ParameterFilter { $Text -like 'copyparty*' } { throw 'stop here' }
            { Invoke-PreparePcRecovery -Root $root } | Should -Throw
            ([IO.File]::ReadAllText($cpReadme)) | Should -Be 'SENTINEL-COPY'
        }

        It 'writes the early copyparty sheet before its download step' {
            Reset-State
            $root = Join-Path $TestDrive 'interrupted-before-copyparty'
            Mock Install-Ventoy { return $true }
            Mock Save-RufusTools { return $true }
            Mock Write-Step -ParameterFilter { $Text -like 'copyparty*' } { throw 'stop here' }
            { Invoke-PreparePcRecovery -Root $root } | Should -Throw
            $cpReadme = Join-Path (Join-Path (Join-Path (Join-Path $root 'content') '04-etc') 'copyparty') 'README.txt'
            Test-Path -LiteralPath $cpReadme | Should -BeTrue
            $cpEarly = [IO.File]::ReadAllText($cpReadme)
            $cpEarly | Should -Match 'Version:\s+not verified this run'
            $cpEarly | Should -Match 'No copyparty files verified'
            $cpEarly | Should -Match 'earlier runs may remain'
        }

        It 'fetches the checksum sidecar next to the ISO and lists it' {
            Reset-State
            $root = Join-Path $TestDrive 'sidecar'
            $dir = Join-Path (Join-Path $root 'content') '03-Installers'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $row = [pscustomobject]@{ Name = 'T-row'; Category = '03-Installers'; FileName = 'T.iso'; Url = 'https://example.invalid/T.iso'; AlternateUrl = ''; Hash = ('ab' * 32); HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'T'; Released = 'T'; SizeNote = 'T'; Check = 'T'; SidecarUrl = 'https://example.invalid/T.sha256'; SidecarName = 'T.iso.sha256' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'bytes' -NoNewline; return $true }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value (('ab' * 32) + '  T.iso') -NoNewline; return $true }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $dir 'T.iso.sha256') | Should -BeTrue
            $block = Format-IsoReadmeEntry -Row $row -Root $root
            $block | Should -Match 'Checksum file \(shipped alongside\): T\.iso\.sha256'
        }

        It 'replaces a stale sidecar that does not list the pinned hash' {
            Reset-State
            $root = Join-Path $TestDrive 'sidecar-stale'
            $dir = Join-Path (Join-Path $root 'content') '03-Installers'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir 'T.iso.sha256') -Value 'old' -NoNewline
            $row = [pscustomobject]@{ Name = 'T-row'; Category = '03-Installers'; FileName = 'T.iso'; Url = 'https://example.invalid/T.iso'; AlternateUrl = ''; Hash = ('ab' * 32); HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'T'; Released = 'T'; SizeNote = 'T'; Check = 'T'; SidecarUrl = 'https://example.invalid/T.sha256'; SidecarName = 'T.iso.sha256' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'bytes' -NoNewline; return $true }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value (('ab' * 32) + '  T.iso') -NoNewline; return $true }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            Should -Invoke -CommandName Invoke-FileDownload -Times 1 -Exactly
            $block = Format-IsoReadmeEntry -Row $row -Root $root
            $block | Should -Match 'Checksum file \(shipped alongside\): T\.iso\.sha256'
        }

        It 'keeps a valid existing sidecar without downloading it again' {
            Reset-State
            $root = Join-Path $TestDrive 'sidecar-valid'
            $dir = Join-Path (Join-Path $root 'content') '03-Installers'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir 'T.iso.sha256') -Value (('ab' * 32) + '  T.iso') -NoNewline
            $row = [pscustomobject]@{ Name = 'T-row'; Category = '03-Installers'; FileName = 'T.iso'; Url = 'https://example.invalid/T.iso'; AlternateUrl = ''; Hash = ('ab' * 32); HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'T'; Released = 'T'; SizeNote = 'T'; Check = 'T'; SidecarUrl = 'https://example.invalid/T.sha256'; SidecarName = 'T.iso.sha256' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'bytes' -NoNewline; return $true }
            Mock Invoke-FileDownload { throw 'should not download a valid sidecar' }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            Should -Invoke -CommandName Invoke-FileDownload -Times 0 -Exactly
            (Format-IsoReadmeEntry -Row $row -Root $root) | Should -Match 'Checksum file \(shipped alongside\): T\.iso\.sha256'
        }

        It 'handles a sidecar download failure without failing the row' {
            Reset-State
            $root = Join-Path $TestDrive 'sidecar-download-fail'
            $dir = Join-Path (Join-Path $root 'content') '03-Installers'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $row = [pscustomobject]@{ Name = 'T-row'; Category = '03-Installers'; FileName = 'T.iso'; Url = 'https://example.invalid/T.iso'; AlternateUrl = ''; Hash = ('ab' * 32); HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'T'; Released = 'T'; SizeNote = 'T'; Check = 'T'; SidecarUrl = 'https://example.invalid/T.sha256'; SidecarName = 'T.iso.sha256' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'bytes' -NoNewline; return $true }
            Mock Invoke-FileDownload { return $false }
            Mock Write-Warning { }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $dir 'T.iso.sha256') | Should -BeFalse
            $script:Sidecars.Count | Should -Be 0
            Should -Invoke -CommandName Write-Warning -Times 0 -Exactly
            (Format-IsoReadmeEntry -Row $row -Root $root) | Should -Not -Match 'Checksum file \(shipped alongside\)'
        }

        It 'drops an HTML sidecar and warns to retry' {
            Reset-State
            $root = Join-Path $TestDrive 'sidecar-html'
            $dir = Join-Path (Join-Path $root 'content') '03-Installers'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $row = [pscustomobject]@{ Name = 'T-row'; Category = '03-Installers'; FileName = 'T.iso'; Url = 'https://example.invalid/T.iso'; AlternateUrl = ''; Hash = ('ab' * 32); HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'T'; Released = 'T'; SizeNote = 'T'; Check = 'T'; SidecarUrl = 'https://example.invalid/T.sha256'; SidecarName = 'T.iso.sha256' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'bytes' -NoNewline; return $true }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value '<!doctype html><html>blocked</html>' -NoNewline; return $true }
            Mock Write-Warning { }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $dir 'T.iso.sha256') | Should -BeFalse
            Should -Invoke -CommandName Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -match 'HTML page' }
            (Format-IsoReadmeEntry -Row $row -Root $root) | Should -Not -Match 'Checksum file \(shipped alongside\)'
        }

        It 'drops a sidecar that still does not list the pinned hash' {
            Reset-State
            $root = Join-Path $TestDrive 'sidecar-nohash'
            $dir = Join-Path (Join-Path $root 'content') '03-Installers'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $row = [pscustomobject]@{ Name = 'T-row'; Category = '03-Installers'; FileName = 'T.iso'; Url = 'https://example.invalid/T.iso'; AlternateUrl = ''; Hash = ('ab' * 32); HashKind = 'Pinned'; ChecksumUrl = ''; NetbootVariant = ''; MintHwe = ''; About = 'T'; Released = 'T'; SizeNote = 'T'; Check = 'T'; SidecarUrl = 'https://example.invalid/T.sha256'; SidecarName = 'T.iso.sha256' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'bytes' -NoNewline; return $true }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'no hash here' -NoNewline; return $true }
            Mock Write-Warning { }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $dir 'T.iso.sha256') | Should -BeFalse
            Should -Invoke -CommandName Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -match 'Re-run once.*Re-verify line' -and $Message -match 'Get-RecoveryCatalog' }
            $block = Format-IsoReadmeEntry -Row $row -Root $root
            $block | Should -Not -Match 'Checksum file \(shipped alongside\)'
        }

        It 'warns re-run later when a Rolling sidecar loses the resolved hash' {
            Reset-State
            $root = Join-Path $TestDrive 'sidecar-rolling'
            $dir = Join-Path (Join-Path $root 'content') '01-Network'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $row = [pscustomobject]@{ Name = 'R-row'; Category = '01-Network'; FileName = 'R.iso'; Url = 'https://example.invalid/R.iso'; AlternateUrl = ''; Hash = ''; HashKind = 'Rolling'; ChecksumUrl = 'https://example.invalid/checksums.txt'; NetbootVariant = ''; MintHwe = ''; About = 'R'; Released = 'R'; SizeNote = 'R'; Check = 'R'; SidecarUrl = 'https://example.invalid/R.sha256'; SidecarName = 'R.iso.sha256' }
            Mock Get-RollingExpectedHash { return ('ab' * 32) }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'bytes' -NoNewline; return $true }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'no hash here' -NoNewline; return $true }
            Mock Write-Warning { }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $dir 'R.iso.sha256') | Should -BeFalse
            Should -Invoke -CommandName Write-Warning -Times 1 -Exactly -ParameterFilter { $Message -match 're-run later' }
            (Format-IsoReadmeEntry -Row $row -Root $root) | Should -Not -Match 'Checksum file \(shipped alongside\)'
        }

        It 'formats a readme block with the on-disk hash when present' {
            Reset-State
            $root = Join-Path $TestDrive 'fmt'
            $dir = Join-Path (Join-Path $root 'content') '02-Rescue'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $file = Join-Path $dir 'HBCD_PE_x64_v2.0.2.iso'
            Set-Content -LiteralPath $file -Value 'bytes' -NoNewline
            $sha = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
            $row = Get-RecoveryCatalog | Where-Object { $_.FileName -eq 'HBCD_PE_x64_v2.0.2.iso' } | Select-Object -First 1
            $script:VerifiedHashes[$file] = $sha
            $block = Format-IsoReadmeEntry -Row $row -Root $root
            $block | Should -Match 'Windows PE rescue environment'
            $block | Should -Match $sha
            $block | Should -Match 'Bytes on disk: 5'
        }

        It 'hashes a hand-placed ISO with no catalog hash' {
            Reset-State
            $file = Join-Path $TestDrive 'manual.iso'
            Set-Content -LiteralPath $file -Value 'manual-bytes' -NoNewline
            $sha = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
            $block = Format-ManualIsoReadmeEntry -Title 'Official Windows 11 ISO' -Path $file -Folder '03-Installers' -Note 'Kept as downloaded.' -Root $TestDrive
            $block | Should -Match $sha
            $block | Should -Match 'Bytes on disk'
        }

        It 'keeps the Tiny11 builder under tools' {
            Reset-State
            $root = Join-Path $TestDrive 'tpath'
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = 'https://example.invalid/b.zip.sha256' } }
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Save-VerifiedFile { Set-Content -LiteralPath $OutFile -Value 'z' -NoNewline; return $true }
            Mock Expand-Archive { }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'm' -NoNewline; return $true }
            New-Item -ItemType Directory -Path (Join-Path (Join-Path $root 'content') '03-Installers') -Force | Out-Null
            { Invoke-Tiny11Build -Root $root } | Should -Not -Throw
            Test-Path -LiteralPath (Join-Path (Join-Path $root 'tools') 'tiny11builder') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $root 'tiny11builder') | Should -BeFalse
        }

        It 'keeps manual build steps when the builder hash sidecar is missing' {
            Reset-State
            $root = Join-Path $TestDrive 'nohash'
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = '' } }
            Invoke-Tiny11Build -Root $root | Should -BeFalse
            $script:Failures.Name | Should -Contain 'Tiny11 builder'
            $script:Failures[-1].Manual | Should -Match 'releases/latest'
            $script:Failures[-1].Manual | Should -Match 'elevated shell'
            $script:Failures[-1].Manual | Should -Match '03-Installers\\tiny11'
        }

        It 'keeps the admin hint when the maker download fails' {
            Reset-State
            $root = Join-Path $TestDrive 'nomaker'
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = 'https://example.invalid/b.zip.sha256' } }
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Save-VerifiedFile { return $true }
            Mock Expand-Archive { }
            Mock Invoke-FileDownload { return $false }
            Mock Test-IsAdministrator { $false }
            Invoke-Tiny11Build -Root $root | Should -BeFalse
            $script:Failures.Name | Should -Contain 'Tiny11 builder'
            $script:Failures[-1].Manual | Should -Match 'Enable-WindowsSudo'
        }

        It 'skips the sudo advice when the shell is already elevated' {
            Reset-State
            $root = Join-Path $TestDrive 'adminnoelev'
            $installers = Join-Path (Join-Path $root 'content') '03-Installers'
            New-Item -ItemType Directory -Path $installers -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $installers 'Win11.iso') -Value 'x' -NoNewline
            Mock Test-IsAdministrator { $true }
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = 'https://example.invalid/b.zip.sha256' } }
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Save-VerifiedFile { return $true }
            Mock Expand-Archive { }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'm' -NoNewline; return $true }
            Invoke-Tiny11Build -Root $root -Elevate | Should -BeFalse
            $script:Failures[-1].Manual | Should -Match 'tiny11maker'
            $script:Failures[-1].Manual | Should -Not -Match 'Enable-WindowsSudo'
        }

        It 'drops the admin hint when the maker download fails in an elevated shell' {
            Reset-State
            $root = Join-Path $TestDrive 'nomakeradmin'
            Mock Test-IsAdministrator { $true }
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = 'https://example.invalid/b.zip.sha256' } }
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Save-VerifiedFile { return $true }
            Mock Expand-Archive { }
            Mock Invoke-FileDownload { return $false }
            Invoke-Tiny11Build -Root $root -Elevate | Should -BeFalse
            $script:Failures.Name | Should -Contain 'Tiny11 builder'
            $script:Failures[-1].Manual | Should -Match 'already elevated'
            $script:Failures[-1].Manual | Should -Not -Match 're-run'
            $script:Failures[-1].Manual | Should -Not -Match 'Enable-WindowsSudo'
        }

        It 'drops the admin hint when the maker download fails under sudo' {
            Reset-State
            $root = Join-Path $TestDrive 'nomakersudo'
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = 'https://example.invalid/b.zip.sha256' } }
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Save-VerifiedFile { return $true }
            Mock Expand-Archive { }
            Mock Invoke-FileDownload { return $false }
            $script:UseSudo = $true
            Invoke-Tiny11Build -Root $root -Elevate | Should -BeFalse
            $script:Failures[-1].Manual | Should -Match 'Then re-run with -Elevate'
            $script:Failures[-1].Manual | Should -Not -Match 'Enable-WindowsSudo'
        }

        It 'drops the sudo advice when the elevated build fails' {
            Reset-State
            $root = Join-Path $TestDrive 'builtfail'
            $installers = Join-Path (Join-Path $root 'content') '03-Installers'
            New-Item -ItemType Directory -Path $installers -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $installers 'Win11.iso') -Value 'x' -NoNewline
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = 'https://example.invalid/b.zip.sha256' } }
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Save-VerifiedFile { return $true }
            Mock Expand-Archive { }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'm' -NoNewline; return $true }
            Mock Invoke-Elevated { }
            $script:UseSudo = $true
            Invoke-Tiny11Build -Root $root -Elevate | Should -BeFalse
            $script:Failures[-1].Manual | Should -Match 'tiny11maker'
            $script:Failures[-1].Manual | Should -Not -Match 'Enable-WindowsSudo'
        }

        It 'routes a missing official ISO to a Tiny11 skip-failure' {
            Reset-State
            $root = Join-Path $TestDrive 'notiny'
            New-Item -ItemType Directory -Path (Join-Path (Join-Path $root 'content') '03-Installers') -Force | Out-Null
            Mock Get-GitHubLatestAsset { [pscustomobject]@{ Tag = 'v9'; Name = 'b.zip'; ZipUrl = 'https://example.invalid/b.zip'; HashUrl = 'https://example.invalid/b.zip.sha256' } }
            Mock Invoke-WebText { 'ab' * 32 + '  b.zip' }
            Mock Save-VerifiedFile { return $true }
            Mock Expand-Archive { }
            Mock Invoke-FileDownload { Set-Content -LiteralPath $OutFile -Value 'm' -NoNewline; return $true }
            { Invoke-Tiny11Build -Root $root -Elevate } | Should -Not -Throw
            $script:Failures.Name | Should -Contain 'Tiny11 ISO'
            $script:Failures[-1].Manual | Should -Not -BeNullOrEmpty
            $script:UseSudo | Should -BeFalse
        }
    }

    Context 'managed download cleanup' {
        BeforeAll { $script:inventoryCatalog = @(Get-RecoveryCatalog) }
        BeforeEach {
            Reset-State
            $root = Join-Path $TestDrive ([guid]::NewGuid().ToString())
            $dir = Join-Path $root 'content\04-etc\python'
            $inventory = Join-Path $root 'tools\managed-files.json'
            New-Item -ItemType Directory -Path $dir, (Join-Path $root 'tools') -Force | Out-Null
            $old = Join-Path $dir 'package-1.zip'
            $sums = Join-Path $dir 'sums-1.txt'
            $manual = Join-Path $dir 'my-notes.txt'
            [IO.File]::WriteAllText($old, 'original')
            [IO.File]::WriteAllText($manual, 'personal')
            $script:VerifiedHashes[$old] = (Get-FileHash -LiteralPath $old).Hash
            [IO.File]::WriteAllText($sums, $script:VerifiedHashes[$old])
            $script:Sidecars[$old] = 'sums-1.txt'
            $script:pruneRows = @([pscustomobject]@{
                Category = '04-etc\python'; FileName = 'package-1.zip'; SidecarName = 'sums-1.txt'
                NetbootVariant = ''; MintHwe = ''
            })
            Mock Get-RecoveryCatalog { $script:pruneRows }
        }

        It 'baselines without deletion, retains history through a normal upgrade, then prunes just obsolete bytes' {
            Update-ManagedFiles -Root $root -Prune
            $baseline = [IO.File]::ReadAllText($inventory) | ConvertFrom-Json
            $baseline.Files.Path | Should -Contain 'content\04-etc\python\package-1.zip'
            $baseline.Files.Path | Should -Contain 'content\04-etc\python\sums-1.txt'
            $baseline.Files.Count | Should -Be 2
            $new = Join-Path $dir 'package-2.zip'
            [IO.File]::WriteAllText($new, 'upgrade')
            $script:pruneRows[0].FileName = 'package-2.zip'
            $script:pruneRows[0].SidecarName = ''
            Reset-State
            $script:VerifiedHashes[$new] = (Get-FileHash -LiteralPath $new).Hash
            Update-ManagedFiles -Root $root
            [IO.File]::ReadAllText($old) | Should -Be 'original'
            $saved = [IO.File]::ReadAllText($inventory)
            Mock Write-PlanTable {}
            Mock Write-Detail {}
            Invoke-PreparePcRecovery -Root $root -Prune -WhatIf | Should -Be 0
            Should -Invoke Write-Detail -ParameterFilter { $Text -eq 'Would prune: 2 file(s).' } -Times 1 -Exactly
            [IO.File]::ReadAllText($inventory) | Should -Be $saved
            [IO.File]::Exists($sums) | Should -BeTrue
            [IO.File]::Exists($old) | Should -BeTrue
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::Exists($old) | Should -BeFalse
            [IO.File]::Exists($sums) | Should -BeFalse
            [IO.File]::ReadAllText($new) | Should -Be 'upgrade'
            [IO.File]::ReadAllText($manual) | Should -Be 'personal'
            ([IO.File]::ReadAllText($inventory) | ConvertFrom-Json).Files.Count | Should -Be 1
        }

        It 'hashes retired files under the script-wide WhatIf preference in Windows PowerShell' {
            Update-ManagedFiles -Root $root
            $script:pruneRows = @()
            [IO.File]::WriteAllText($old, 'modified')
            Mock Write-Detail {}
            $previous = $global:WhatIfPreference
            try {
                $global:WhatIfPreference = $true
                Update-ManagedFiles -Root $root -Prune -WhatIf
            } finally { $global:WhatIfPreference = $previous }
            $script:Failures.Count | Should -Be 0
            Should -Invoke Write-Detail -ParameterFilter { $Text -eq 'Would prune: 1 file(s).' } -Times 1 -Exactly
            [IO.File]::Exists($sums) | Should -BeTrue
            [IO.File]::ReadAllText($old) | Should -Be 'modified'
        }

        It 'keeps an undeletable download tracked while removing other obsolete files' {
            Update-ManagedFiles -Root $root
            $script:pruneRows = @()
            (Get-Item $old).IsReadOnly = $true
            try { Update-ManagedFiles -Root $root -Prune }
            finally { (Get-Item $old).IsReadOnly = $false }
            $script:Failures.Count | Should -Be 1
            $script:Failures[0].Manual | Should -Match 're-run with -Prune'
            [IO.File]::Exists($sums) | Should -BeFalse
            Reset-State
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::Exists($old) | Should -BeFalse
        }

        It 'previews other files when one is locked without suggesting an inventory reset' {
            Update-ManagedFiles -Root $root
            $saved = [IO.File]::ReadAllText($inventory)
            $script:pruneRows = @()
            Mock Write-PlanTable {}
            Mock Write-Detail {}
            $lock = [IO.File]::Open($old, 'Open', 'Read', 'None')
            try { Invoke-PreparePcRecovery -Root $root -Prune -WhatIf | Should -Be 1 }
            finally { $lock.Dispose() }
            Should -Invoke Write-Detail -ParameterFilter { $Text -eq 'Would prune: 1 file(s).' } -Times 1 -Exactly
            $script:Failures[0].Manual | Should -Match 'Close programs'
            $script:Failures[0].Detail | Should -Not -Match 'null-valued'
            $script:Failures[0].Manual | Should -Not -Match 'baseline'
            [IO.File]::ReadAllText($inventory) | Should -Be $saved
            [IO.File]::Exists($sums) | Should -BeTrue
        }

        It 'tracks a replaced checksum even when a later step fails before retirement' {
            Update-ManagedFiles -Root $root
            $script:pruneRows = @([pscustomobject]@{
                Category = '04-etc\python'; FileName = 'package-1.zip'; SidecarName = 'sums-1.txt'
                SidecarUrl = 'https://example.invalid/sums'; HashKind = 'Pinned'
                Hash = $script:VerifiedHashes[$old]; Name = 'package'; Url = 'https://example.invalid/package'
            })
            [IO.File]::WriteAllText($sums, 'stale')
            Mock Invoke-FileDownload {
                [IO.File]::WriteAllText($OutFile, ($script:pruneRows[0].Hash + '  package-1.zip'))
                return $true
            }
            Save-CatalogRow -Root $root -Row $script:pruneRows[0] | Should -BeTrue
            $script:Failures = @('unrelated failure')
            Update-ManagedFiles -Root $root -Prune
            Reset-State
            Save-CatalogRow -Root $root -Row $script:pruneRows[0] | Should -BeTrue
            Should -Invoke Invoke-FileDownload -Exactly -Times 1
            Update-ManagedFiles -Root $root
            [IO.File]::ReadAllText($sums) | Should -Match 'package-1.zip'
            Reset-State
            $script:pruneRows = @()
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::Exists($sums) | Should -BeFalse
        }

        It 'preserves skipped tool ZIPs but prunes them after a verified replacement was cleaned' -TestCases @(
            @{ Folder = 'ventoy'; Archive = 'ventoy-1-windows.zip' },
            @{ Folder = 'tools\tiny11builder'; Archive = 'Tiny11Builder-1-win-x64.zip' }
        ) {
            param($Folder, $Archive)
            $script:pruneRows = @()
            $folderPath = Join-Path $root $Folder
            New-Item -ItemType Directory -Path $folderPath -Force | Out-Null
            $zip = Join-Path $folderPath $Archive
            [IO.File]::WriteAllText($zip, 'old zip')
            $script:VerifiedHashes[$zip] = (Get-FileHash $zip).Hash
            Update-ManagedFiles -Root $root
            Reset-State
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::Exists($zip) | Should -BeTrue
            $new = Join-Path $folderPath ($Archive.Replace('-1-', '-2-'))
            [IO.File]::WriteAllText($new, 'new zip')
            $script:VerifiedHashes[$new] = (Get-FileHash $new).Hash
            Remove-Item -LiteralPath $new
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::Exists($zip) | Should -BeFalse
        }

        It 'can plan without a connected drive but needs the drive to preview pruning' {
            Mock Write-PlanTable {}
            Invoke-PreparePcRecovery -Root 'NoSuchRecoveryDrive:\test' -WhatIf | Should -Be 0
            Invoke-PreparePcRecovery -Root 'NoSuchRecoveryDrive:\test' -Prune -WhatIf | Should -Be 1
            $script:Failures[0].Manual | Should -Match 'connected'
        }

        It 'distinguishes an absent folder from an inaccessible volume during preview' {
            Mock Write-PlanTable {}
            $missing = Join-Path $root 'missing'
            Invoke-PreparePcRecovery -Root $missing -Prune -WhatIf | Should -Be 0
            [IO.Directory]::Exists($missing) | Should -BeFalse
            $drives = [IO.DriveInfo]::GetDrives().Name
            $unused = 90..68 | Where-Object { "$([char]$_):\" -notin $drives } | Select-Object -First 1
            if ($unused) {
                { Update-ManagedFiles -Root "$([char]$unused):\missing" -Prune -WhatIf } | Should -Throw
            }
        }

        It 'rejects an unreadable preview without rewriting its inventory' {
            Mock Write-PlanTable {}
            [IO.File]::WriteAllText($inventory, 'invalid')
            Invoke-PreparePcRecovery -Root $root -Prune -WhatIf | Should -Be 1
            [IO.File]::ReadAllText($inventory) | Should -Be 'invalid'
            [IO.File]::Exists($old) | Should -BeTrue
        }

        It 'round trips actual catalog names across all netboot and Mint variants' {
            $script:pruneRows = $script:inventoryCatalog
            Reset-State
            $paths = @{}
            foreach ($row in $script:pruneRows) {
                $folder = Join-Path (Join-Path $root content) $row.Category
                [IO.Directory]::CreateDirectory($folder) | Out-Null
                $path = Join-Path $folder $row.FileName
                [IO.File]::WriteAllText($path, $path)
                $script:VerifiedHashes[$path] = (Get-FileHash -LiteralPath $path).Hash
                $paths[$path] = $true
                if ($row.SidecarName) {
                    $checksum = Join-Path $folder $row.SidecarName
                    [IO.File]::WriteAllText($checksum, $script:VerifiedHashes[$path])
                    $script:Sidecars[$path] = $row.SidecarName
                    $paths[$checksum] = $true
                }
            }
            Update-ManagedFiles -Root $root -NetbootArch x64 -MintHwe 6.17
            Update-ManagedFiles -Root $root -NetbootArch multi -MintHwe 7.0 -Prune
            (Read-ManagedFiles $root 'tools\managed-files.json').Count | Should -Be $paths.Count
        }

        It 'updates the Firefox listing after pruning and skips inventory on a normal linked run' {
            Mock Install-Ventoy {}
            Mock Save-RufusTools {}
            Mock Save-CopypartyTools {}
            Mock Install-ImgBurnPortable {}
            Mock Install-LibarchiveTools {}
            Mock Get-WindowsIsoViaFido {}
            Mock Initialize-ElevationState {}
            $script:pruneRows = @($script:inventoryCatalog | Select-Object -First 2)
            Mock Save-CatalogContent {
                foreach ($row in $script:pruneRows) {
                    $path = Join-Path (Join-Path (Join-Path $Root content) $row.Category) $row.FileName
                    [IO.File]::WriteAllText($path, 'fixture')
                    $script:VerifiedHashes[$path] = (Get-FileHash $path).Hash
                }
            }
            Mock Save-FirefoxEsr {
                $file = "Firefox Setup $script:testEsr.exe"
                $path = Join-Path (Join-Path $Root 'content\04-etc\firefox') $file
                [IO.File]::WriteAllText($path, $file)
                $script:VerifiedHashes[$path] = (Get-FileHash $path).Hash
                $script:FirefoxRelease = [pscustomobject]@{
                    Source = 'live'; OutFile = $path; FileName = $file; Version = $script:testEsr
                    Hash = $script:VerifiedHashes[$path]; Url = 'https://example.invalid/firefox'
                }
            }
            $script:testEsr = '151.1esr'
            Invoke-PreparePcRecovery -Root $root -SkipTiny11 -Prune | Should -Be 0
            $script:testEsr = '152.1esr'
            Invoke-PreparePcRecovery -Root $root -SkipTiny11 -Prune | Should -Be 0
            $text = [IO.File]::ReadAllText((Join-Path $root 'content\README.txt'))
            $text | Should -Match 'Firefox Setup 152\.1esr'
            $text | Should -Not -Match 'Firefox Setup 151\.1esr'
            [IO.File]::Exists((Join-Path $root 'content\04-etc\firefox\Firefox Setup 151.1esr.exe')) | Should -BeFalse
            $link = "$root-link"
            New-Item -ItemType Junction -Path $link -Target $root | Out-Null
            $saved = [IO.File]::ReadAllText($inventory)
            try { Invoke-PreparePcRecovery -Root $link -SkipTiny11 | Should -Be 0 }
            finally { [IO.Directory]::Delete($link) }
            [IO.File]::ReadAllText($inventory) | Should -Be $saved
        }

        It 'does not adopt changed sidecars or delete modified obsolete files' {
            Update-ManagedFiles -Root $root
            [IO.File]::AppendAllText($sums, 'my own checksums')
            Update-ManagedFiles -Root $root
            [IO.File]::WriteAllText($old, 'modified')
            $script:pruneRows = @()
            Reset-State
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::ReadAllText($old) | Should -Be 'modified'
            [IO.File]::ReadAllText($sums) | Should -Match 'my own checksums'
        }

        It 'keeps both files and history on a failed run or an unverified replacement' {
            Update-ManagedFiles -Root $root
            $saved = [IO.File]::ReadAllText($inventory)
            $script:pruneRows = @()
            $script:Failures = @('failed')
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::ReadAllText($inventory) | Should -Be $saved
            Reset-State
            $script:pruneRows = @([pscustomobject]@{ Category = '04-etc\python'; FileName = 'new.zip' })
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::ReadAllText($inventory) | Should -Be $saved
            [IO.File]::Exists($old) | Should -BeTrue
            [IO.File]::Exists($sums) | Should -BeTrue
        }

        It 'retains retired optional downloads until their variant is selected' -TestCases @(
            @{ Netboot = 'multi'; Hwe = 'None' }, @{ Netboot = 'x64'; Hwe = '6.17' }
        ) {
            param($Netboot, $Hwe)
            if ($Hwe -eq 'None') { $script:pruneRows[0].NetbootVariant = $Netboot }
            else { $script:pruneRows[0].MintHwe = $Hwe }
            Update-ManagedFiles -Root $root -NetbootArch $Netboot -MintHwe $Hwe
            $script:pruneRows = @()
            Reset-State
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::Exists($old) | Should -BeTrue
            Update-ManagedFiles -Root $root -NetbootArch $Netboot -MintHwe $Hwe -Prune
            [IO.File]::Exists($old) | Should -BeFalse
            [IO.File]::Exists($sums) | Should -BeFalse
        }

        It 'requires live Firefox verification before retiring an installer' {
            $ff = Join-Path $root 'content\04-etc\firefox'
            New-Item -ItemType Directory -Path $ff | Out-Null
            $first = Join-Path $ff 'Firefox Setup 151.1esr.exe'
            $next = Join-Path $ff 'Firefox Setup 152.1esr.exe'
            foreach ($file in @($first, $next)) {
                [IO.File]::WriteAllText($file, $file)
                $script:FirefoxRelease = [pscustomobject]@{ Source = 'fallback'; OutFile = $file }
                $script:VerifiedHashes[$file] = (Get-FileHash -LiteralPath $file).Hash
                Update-ManagedFiles -Root $root -Prune
            }
            [IO.File]::Exists($first) | Should -BeTrue
            $script:FirefoxRelease.Source = 'live'
            Update-ManagedFiles -Root $root -Prune
            [IO.File]::Exists($first) | Should -BeFalse
            [IO.File]::Exists($next) | Should -BeTrue
        }

        It 'fails closed before deleting anything from an unsafe inventory' -TestCases @(
            @{ Bad = 'content\04-etc\..\my-notes.txt' }, @{ Bad = 'D:\outside.txt' },
            @{ Bad = 'content\04-etc\python\README.txt' }, @{ Bad = 'content\04-etc\python\test:stream' }
        ) {
            param($Bad)
            Update-ManagedFiles -Root $root
            $data = [IO.File]::ReadAllText($inventory) | ConvertFrom-Json
            $data.Files[1].Path = $Bad
            $saved = ConvertTo-Json $data -Depth 4
            [IO.File]::WriteAllText($inventory, $saved)
            $script:pruneRows = @()
            { Update-ManagedFiles -Root $root -Prune } | Should -Throw
            [IO.File]::Exists($old) | Should -BeTrue
            [IO.File]::ReadAllText($inventory) | Should -Be $saved
        }

        It 'refuses to traverse a junction to a directory of matching files' {
            Update-ManagedFiles -Root $root
            $target = Join-Path $root 'elsewhere'
            Move-Item -LiteralPath $dir -Destination $target
            New-Item -ItemType Junction -Path $dir -Target $target | Out-Null
            try {
                $script:pruneRows = @()
                { Update-ManagedFiles -Root $root -Prune } | Should -Throw -ExpectedMessage '*Linked managed path*'
                [IO.File]::Exists((Join-Path $target 'package-1.zip')) | Should -BeTrue
            } finally { [IO.Directory]::Delete($dir) }
        }
    }

    Context 'llamafile kit' {
        It 'pins the engines, all five model bundles, and six GPU backends to their commits' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq ('04-etc\' + $script:DirLlamaFile) })
            $rows.Count | Should -Be 13
            $lfmBase = [regex]::Escape($script:LlamaFileLfmUrlBase)
            $mozillaBase = [regex]::Escape($script:LlamaFileUrlBase)
            $qwen4Base = [regex]::Escape($script:LlamaFileQwen4UrlBase)
            $b25Base = [regex]::Escape($script:LlamaFileBonsai25UrlBase)
            $mozillaRows = @($rows | Where-Object { $_.Url -match ('^' + $mozillaBase) })
            $qwen4Rows = @($rows | Where-Object { $_.Url -match ('^' + $qwen4Base) })
            $b25Rows = @($rows | Where-Object { $_.Url -match ('^' + $b25Base) })
            $mozillaRows.Count | Should -Be 9
            $qwen4Rows.Count | Should -Be 2
            $b25Rows.Count | Should -Be 1
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.Url | Should -Match ('^(' + $mozillaBase + '|' + $qwen4Base + '|' + $b25Base + '|' + $lfmBase + ')')
                $row.Url | Should -Not -Match '/main/'
                $row.AlternateUrl | Should -BeNullOrEmpty
                if ($row.FileName -eq $script:FileLlamaFileLfm) {
                    $row.Url | Should -Be ($script:LlamaFileLfmUrlBase + $script:FileLlamaFileLfm)
                    $row.Hash | Should -Be 'b300e51a41c4efd3f67a4d8a8839a63fc9a456b5886eaf6e920167589dc71135'
                    $row.SidecarUrl | Should -Be ($script:LlamaFileLfmUrlBase + 'SHA256SUMS')
                    $row.SidecarName | Should -Be $script:FileLlamaFileLfmSums
                } else {
                    $row.SidecarUrl | Should -BeNullOrEmpty
                    $row.SidecarName | Should -BeNullOrEmpty
                }
                $row.Check | Should -Match 'lfs\.oid'
                $row.Check | Should -Match 'never point a row at main'
                $row.Check | Should -Match 'not a publisher-signed checksum'
                $row.Check.Contains($row.Url) | Should -BeTrue
                $row.Check.Contains($row.FileName) | Should -BeTrue
                $row.Check.Contains('content\04-etc\' + $script:DirLlamaFile + '\ by hand') | Should -BeTrue
            }
            foreach ($row in $mozillaRows) {
                $row.Check.Contains($script:LlamaFileRevision) | Should -BeTrue
                $row.Check.Contains($script:LlamaFileQwen4Revision) | Should -BeFalse
                $row.Check.Contains($script:LlamaFileBonsai25Revision) | Should -BeFalse
            }
            foreach ($row in $qwen4Rows) {
                $row.Check.Contains($script:LlamaFileQwen4Revision) | Should -BeTrue
                $row.Check.Contains($script:LlamaFileRevision) | Should -BeFalse
                $row.Check.Contains($script:LlamaFileBonsai25Revision) | Should -BeFalse
            }
            foreach ($row in $b25Rows) {
                $row.Check.Contains($script:LlamaFileBonsai25Revision) | Should -BeTrue
                $row.Check.Contains($script:LlamaFileRevision) | Should -BeFalse
                $row.Check.Contains($script:LlamaFileQwen4Revision) | Should -BeFalse
                $row.Check | Should -Match 'model-card README'
                $row.Check | Should -Match 'SHA-256'
            }
            $engine = @($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileExe })
            $engine.Count | Should -Be 1
            $engine[0].Url | Should -Be ($script:LlamaFileUrlBase + $script:FileLlamaFileEngine)
            $engine[0].Check | Should -Match ('save it as ' + [regex]::Escape($script:FileLlamaFileExe))
            $qwen4Engine = @($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileQwen4Exe })
            $qwen4Engine.Count | Should -Be 1
            $qwen4Engine[0].Url | Should -Be ($script:LlamaFileQwen4UrlBase + $script:FileLlamaFileQwen4Exe)
            $rows.FileName | Should -Contain $script:FileLlamaFileBonsai
            $rows.FileName | Should -Contain $script:FileLlamaFileLfm
            $rows.FileName | Should -Contain $script:FileLlamaFileQwen4
            $rows.FileName | Should -Contain $script:FileLlamaFileGemma
            $rows.FileName | Should -Contain $script:FileLlamaFileBonsai25
            $rows.FileName | Should -Not -Contain 'Qwen3.8-27B-UD-Q4_K_XL.llamafile'
            $rows.FileName | Should -Not -Contain 'llamafile-0.10.7.exe'
            foreach ($backend in @('ggml-cuda.dll', 'ggml-cuda.so', 'ggml-vulkan.dll', 'ggml-vulkan.so', 'ggml-rocm.dll', 'ggml-rocm.so')) {
                $rows.FileName | Should -Contain $backend
            }
            $rows.FileName | Should -Not -Contain 'llamafile-0.10.7-thin'
            $rows.FileName | Should -Not -Contain 'ggml-cuda-cublas.dll'
            ($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileExe }).About | Should -Match 'bundle@gguf-member'
            ($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileQwen4Exe }).About | Should -Match 'unknown pre-tokenizer type'
            ($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileQwen4 }).About | Should -Match 'bundle@gguf-member'
            foreach ($row in $qwen4Rows) { $row.About | Should -Match 'untested' }
            ($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileGemma }).About | Should -Match 'bundle@gguf-member'
            ($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileBonsai25 }).About | Should -Match 'Q2_0'
            ($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileBonsai25 }).About | Should -Match 'stock llamafile 0\.10\.7'
            ($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileBonsai25 }).About | Should -Match '10 GB'
            $b25Row = @($rows | Where-Object { $_.FileName -eq $script:FileLlamaFileBonsai25 })
            $b25Row.Count | Should -Be 1
            $b25Row[0].Hash | Should -Be 'ce1624173b06d08275d46339bdbb980d17488ce1558d6cd7d4edf6daf6026d51'
            $b25Row[0].Url | Should -Be ($script:LlamaFileBonsai25UrlBase + $script:FileLlamaFileBonsai25)
        }

        It 'documents all five models, both engines, GPU lookup order, and the trust boundary' {
            $text = Get-LlamaFileReadmeText -RunStartedUtc '2026-11-29 00:00 UTC' -WrittenUtc '2026-11-29 00:00 UTC'
            $text.Contains($script:FileLlamaFileExe) | Should -BeTrue
            $text.Contains($script:FileLlamaFileEngine) | Should -BeTrue
            $text.Contains($script:FileLlamaFileQwen4Exe) | Should -BeTrue
            $text.Contains($script:FileLlamaFileBonsai) | Should -BeTrue
            $text.Contains('.\' + $script:FileLlamaFileLfm + '.exe --cli --gpu disable --image screen.png') | Should -BeTrue
            $text.Contains($script:LlamaFileLfmTreeUrl) | Should -BeTrue
            $text.Contains($script:FileLlamaFileLfmSums) | Should -BeTrue
            $text | Should -Match 'LFM Open License'
            $text.Contains($script:FileLlamaFileQwen4) | Should -BeTrue
            $text.Contains($script:FileLlamaFileGemma) | Should -BeTrue
            $text.Contains($script:FileLlamaFileBonsai25) | Should -BeTrue
            $text.Contains($script:FileLlamaFileBonsai25Gguf) | Should -BeTrue
            $text.Contains($script:FileLlamaFileBonsai25Mmproj) | Should -BeTrue
            $text.Contains($script:LlamaFileRevision) | Should -BeTrue
            $text.Contains($script:LlamaFileTreeUrl) | Should -BeTrue
            $text.Contains($script:LlamaFileQwen4Revision) | Should -BeTrue
            $text.Contains($script:LlamaFileQwen4TreeUrl) | Should -BeTrue
            $text.Contains($script:LlamaFileBonsai25Revision) | Should -BeTrue
            $text.Contains($script:LlamaFileBonsai25TreeUrl) | Should -BeTrue
            $text.Contains($script:LlamaFileDocUrl) | Should -BeTrue
            $text | Should -Match '--cli'
            $text | Should -Match 'cannot execute a file over 4 GB'
            $text | Should -Match 'next to the executable'
            $text | Should -Match '-ngl 999'
            $text | Should -Match 'per_layer_token_embd=CPU'
            $text | Should -Match 'unknown pre-tokenizer type'
            $text | Should -Match 'reasoning_effort'
            $text | Should -Match 'Verified locally on Windows 11'
            $text | Should -Match 'stock 0\.10\.7 Linux \.so files beside this README are'
            $text | Should -Match 'load before the engine''s bundled backends'
            $text | Should -Match 'newly named bundle'
            $text | Should -Match 'not delete files that left the catalog'
            $text | Should -Match 'Qwen4 direct run'
            $text | Should -Match 'Qwen4 bundle should too, but its\s+Linux direct run is untested'
            (Get-TopicReadmeMeta -Topic 'llamafile').Note | Should -Match '40 GB of RAM or RAM \+ VRAM'
            (Get-TopicReadmeMeta -Topic 'llamafile').Note | Should -Match 'Ternary Bonsai 2\.5 27B'
            (Get-TopicReadmeMeta -Topic 'llamafile').Note | Should -Match '10 GB of RAM or RAM \+ VRAM'
            (Get-TopicReadmeMeta -Topic 'llamafile').Trust | Should -Match 'model-card README'
            $text | Should -Match 'Ternary Bonsai 2\.5 27B'
            $text | Should -Match '--mmproj'
            $text | Should -Match 'min_p must be 0'
            $text | Should -Match '--reasoning-budget 0'
            $text | Should -Match '262144'
            $text | Should -Match 'Q2_0'
            $text | Should -Match 'model-card README'
            $text | Should -Match 'Local Vulkan test on Windows 11'
            $text | Should -Match '8060S'
            $text | Should -Match 'Vulkan0'
            $text | Should -Match 'all 64 layers'
            $text | Should -Match 'exit 0'
            $text | Should -Match 'No\s+-ot per_layer_token_embd=CPU was needed'
            $text.Contains('sh ./' + $script:FileLlamaFileBonsai25 + ' --cli') | Should -BeTrue
            $text | Should -Match 'lfs\.oid'
            $text | Should -Match 'not\s+publisher-signed checksums'
            $text | Should -Match 'unofficial jjwsl'
            $text | Should -Match 'Defender'
            $text.Contains('sh ./' + $script:FileLlamaFileLfm + ' --cli --gpu disable --image screen.png') | Should -BeTrue
            $text | Should -Match ('jjwsl/lfm3-vl-2b-llamafile at commit\s+' + $script:LlamaFileLfmRevision)
            $text | Should -Not -CMatch 'LFEXE|LFENGINE|BONSAI|QWEN4EXE|QWEN4REV|QWEN4TREE|QWENGGUF|QWENMM|QWEN|GEMMA|LFREV|LFTREE|LFDOC|TB25TREE|TB25REV|TB25GGUF|TB25MM|TB25|VLFILE|VLSUMS|VLREV|VLTREE'
            # The engine cannot pick between the two GGUF members of the large bundle.
            $text.Contains('$b = ''.\' + $script:FileLlamaFileBonsai25 + '@' + $script:FileLlamaFileBonsai25Gguf + '''') | Should -BeTrue
            $text.Contains('$bm = ''.\' + $script:FileLlamaFileBonsai25 + '@' + $script:FileLlamaFileBonsai25Mmproj + '''') | Should -BeTrue
            $text.Contains('.\' + $script:FileLlamaFileExe + ' -m $b --mmproj $bm -c 32768 -fa on --temp 1.0 --top-p 0.95 --top-k 20 --min-p 0 --cli -p "Your question"') | Should -BeTrue
            $text.Contains('$q = ''.\' + $script:FileLlamaFileQwen4 + '@' + $script:FileLlamaFileQwen4Gguf + '''') | Should -BeTrue
            $text.Contains('.\' + $script:FileLlamaFileQwen4Exe + ' -m $q -c 32768 --temp 1.0 --top-p 0.95 --top-k 20 --cli -p "Your question"') | Should -BeTrue
            $text.Contains('-m .\' + $script:FileLlamaFileQwen4 + ' ') | Should -BeFalse
            # The engine cannot pick between the two GGUF members of the mid-size bundle either.
            $text.Contains('$g = ''.\' + $script:FileLlamaFileGemma + '@' + $script:FileLlamaFileGemmaGguf + '''') | Should -BeTrue
            $text.Contains('.\' + $script:FileLlamaFileExe + ' -m $g -c 16384 --cli -p "Your question"') | Should -BeTrue
            $text.Contains('-m .\' + $script:FileLlamaFileGemma + ' ') | Should -BeFalse
            $text | Should -Match 'multiple \.gguf files'
            $text.Contains('tar -xf ' + $script:FileLlamaFileQwen4 + ' ' + $script:FileLlamaFileQwen4Mmproj) | Should -BeTrue
            $text.Contains('$m = ''.\' + $script:FileLlamaFileQwen4Mmproj + '''') | Should -BeTrue
            $text.Contains('--mmproj $m -c 32768 --temp 1.0 --top-p 0.95 --top-k 20 --image pic.png') | Should -BeTrue
            $text | Should -Match '1048576'
            $text.Contains('tar -xf ' + $script:FileLlamaFileGemma + ' ' + $script:FileLlamaFileGemmaMmproj) | Should -BeTrue
            $text.Contains('$gm = ''.\' + $script:FileLlamaFileGemmaMmproj + '''') | Should -BeTrue
            $text.Contains('--mmproj $gm -c 16384 --image pic.jpg') | Should -BeTrue
            $text | Should -Match '131072'
            $text | Should -Match 'producer of the Q5_K_M quant is unconfirmed'
        }

        It 'names the llamafile kit and its commit in the plan table' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $lines = $script:planLines -join "`n"
            $lines | Should -Match ([regex]::Escape('llamafile ' + $script:LlamaFileVersion))
            $lines | Should -Match ([regex]::Escape($script:LlamaFileRevision.Substring(0, 7)))
            $lines | Should -Match ([regex]::Escape($script:LlamaFileQwen4Revision.Substring(0, 7)))
            $lines | Should -Match 'LFM3-VL-2B'
            $lines | Should -Match $script:LlamaFileLfmRevision.Substring(0, 7)
        }
    }

    Context 'pi coding agent' {
        BeforeAll {
            # Load the generated Windows helper's functions and script constants
            # the same way the suite loads the main script (no execution).
            $helperText = Get-PiLocalPs1Text
            $helperTokens = $null
            $helperErrors = $null
            $helperAst = [System.Management.Automation.Language.Parser]::ParseInput($helperText, [ref]$helperTokens, [ref]$helperErrors)
            if ($helperErrors) { throw "Generated pi-local.ps1 has parse errors: $($helperErrors -join '; ')" }
            foreach ($node in $helperAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $false)) { . ([scriptblock]::Create($node.Extent.Text)) }
            foreach ($node in $helperAst.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -match '^\$script:' }, $false)) { . ([scriptblock]::Create($node.Extent.Text)) }
            $script:PiHelperAst = $helperAst
        }

        It 'pins the Windows ZIP and Linux tar.gz with versioned local names and the SHA256SUMS sidecar' {
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\pi' })
            $rows | Should -HaveCount 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Pinned'
                $row.Hash | Should -Match '^[0-9a-f]{64}$'
                $row.SidecarUrl | Should -Be 'https://github.com/earendil-works/pi/releases/download/v1.11.0/SHA256SUMS'
                $row.SidecarName | Should -Be 'SHA256SUMS-pi-1.11.0.txt'
                $row.Check.Contains('content\04-etc\pi\' + $row.FileName + ' by hand') | Should -BeTrue
                $row.Check | Should -Match 'GitHub asset digest'
            }
            $win = $rows | Where-Object { $_.FileName -eq 'pi-1.11.0-windows-x64.zip' }
            $win.Url | Should -Be 'https://github.com/earendil-works/pi/releases/download/v1.11.0/pi-windows-x64.zip'
            $win.Hash | Should -Be '551ef784e8cb1e9ad72fe0ba266302072517794e695db2463c1b6f5a39115811'
            $linux = $rows | Where-Object { $_.FileName -eq 'pi-1.11.0-linux-x64.tar.gz' }
            $linux.Url | Should -Be 'https://github.com/earendil-works/pi/releases/download/v1.11.0/pi-linux-x64.tar.gz'
            $linux.Hash | Should -Be '347e2f9f2a33eca08b60587e227ea9262772bf1f344708a9b7fc31f7d2bcb6ba'
        }

        It 'labels the pi trust anchor as an unsigned release checksum file' {
            $meta = Get-TopicReadmeMeta -Topic 'pi'
            $meta.Version | Should -Be '1.11.0'
            $meta.Source | Should -Be 'https://github.com/earendil-works/pi/releases/tag/v1.11.0'
            $meta.Trust | Should -Match 'unsigned'
            $meta.Trust | Should -Not -Match 'publisher-signed'
        }

        It 'builds the pi sheet with both platforms, portability, offline, and integrity sections' {
            $text = Get-PiReadmeText -RunStartedUtc '2026-12-19 00:00 UTC' -WrittenUtc '2026-12-19 00:00 UTC'
            foreach ($section in @('QUICK START - WINDOWS', 'QUICK START - LINUX', 'RUNNING FROM ANOTHER LOCATION', 'MANUAL SETUP', 'OFFLINE BEHAVIOR', 'MODEL CHOICE AND SPEED', 'INTEGRITY', 'LICENSE', 'NOTES')) {
                $text | Should -Match ('(?m)^' + [regex]::Escape($section))
            }
            foreach ($value in @($script:FilePiWindows, $script:FilePiLinux, $script:FilePiSums, $script:PiWindowsSha256, $script:PiLinuxSha256, $script:PiReleasesUrl, $script:FileLlamaFileBonsai, $script:FileLlamaFileQwen4Exe, 'pi-local.ps1', 'pi-local.cmd', 'pi-local.sh', 'models.example.json', 'PI_OFFLINE', '-DataDir', '--data-dir', '-StartLlamafile', '--start-llamafile')) {
                $text.Contains($value) | Should -BeTrue -Because "the sheet names $value"
            }
            $text | Should -Not -Match '\{[A-Z0-9]+\}|__PI_[A-Z0-9_]+__|PIFULLRUN'
            $text | Should -Not -Match '\.\.\\\.\.\\pi'
        }

        It 'names pi in the plan table, the root readme, the content readme, and the llamafile sheet' {
            $script:planLines = @()
            Mock Write-Host { $script:planLines += [string]$Object }
            Write-PlanTable
            $plan = $script:planLines -join "`n"
            $plan | Should -Match ('pi ' + [regex]::Escape($script:PiVersion) + ': coding agent')
            $root = Get-RootReadmeText -WrittenUtc 'x' -RunStartedUtc 'y'
            $root | Should -Match 'CODING AGENT \(PI, OFFLINE\)'
            $root | Should -Match 'pi\\ \(offline coding agent'
            (Get-ContentReadmeTemplate -WrittenUtc 'x' -RunStartedUtc 'y') | Should -Match 'nodejs\\,\s+pi\\, python\\,'
            (Get-LlamaFileReadmeText -RunStartedUtc 'x' -WrittenUtc 'y') | Should -Match '(?m)^CODING AGENT\r?$'
        }

        It 'writes the four helper files with the right line endings, no BOM, and pinned values' {
            Reset-State
            $dir = Join-Path $TestDrive 'pi-topic'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Write-PiHelperFiles -TopicDir $dir | Should -BeTrue
            $script:Failures.Count | Should -Be 0
            foreach ($name in @('pi-local.ps1', 'pi-local.cmd', 'pi-local.sh', 'models.example.json')) {
                $bytes = [IO.File]::ReadAllBytes((Join-Path $dir $name))
                (($bytes[0..2] | ForEach-Object { $_.ToString('X2') }) -join ' ') | Should -Not -Be 'EF BB BF'
                @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0 -Because "$name is ASCII"
            }
            $ps1 = [IO.File]::ReadAllText((Join-Path $dir 'pi-local.ps1'))
            ($ps1 -replace "`r`n", '').Contains("`n") | Should -BeFalse
            $ps1.Contains($script:PiWindowsSha256) | Should -BeTrue
            $ps1.Contains("'" + $script:FilePiWindows + "'") | Should -BeTrue
            $ps1 | Should -Not -Match '__PI_[A-Z0-9_]+__'
            $parseErrors = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile((Join-Path $dir 'pi-local.ps1'), [ref]$null, [ref]$parseErrors)
            $parseErrors.Count | Should -Be 0
            $cmd = [IO.File]::ReadAllText((Join-Path $dir 'pi-local.cmd'))
            ($cmd -replace "`r`n", '').Contains("`n") | Should -BeFalse
            $cmd | Should -Match '-File "%~dp0pi-local\.ps1" %\*'
            $sh = [IO.File]::ReadAllText((Join-Path $dir 'pi-local.sh'))
            $sh.Contains("`r") | Should -BeFalse
            $sh | Should -Match '^#!/usr/bin/env bash\n'
            $sh.Contains($script:PiLinuxSha256) | Should -BeTrue
            $sh.Contains("PI_TAR='" + $script:FilePiLinux + "'") | Should -BeTrue
            $sh | Should -Not -Match '__PI_[A-Z0-9_]+__'
            $models = [IO.File]::ReadAllText((Join-Path $dir 'models.example.json')) | ConvertFrom-Json
            $models.providers.local.api | Should -Be 'openai-completions'
            $models.providers.local.apiKey | Should -Be 'none'
            $models.providers.local.baseUrl | Should -Be 'http://127.0.0.1:8080/v1'
        }

        It 'passes a bash syntax check for the Linux helper when Git Bash is available' {
            $git = Get-Command git.exe -ErrorAction SilentlyContinue | Select-Object -First 1
            $bash = ''
            if ($git) { $bash = Join-Path (Split-Path -Parent (Split-Path -Parent $git.Source)) 'bin\bash.exe' }
            if (-not $bash -or -not (Test-Path -LiteralPath $bash)) { Set-ItResult -Skipped -Because 'Git Bash was not found'; return }
            $file = Join-Path $TestDrive 'pi-local-syntax.sh'
            [IO.File]::WriteAllText($file, (Get-PiLocalShText).Replace("`r`n", "`n"), [Text.UTF8Encoding]::new($false))
            $output = & $bash -n $file 2>&1
            $LASTEXITCODE | Should -Be 0 -Because ($output | Out-String)
        }

        It 'writes nothing under -WhatIf' {
            Reset-State
            $dir = Join-Path $TestDrive 'pi-whatif'
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Write-PiHelperFiles -TopicDir $dir -WhatIf | Should -BeTrue
            @(Get-ChildItem -LiteralPath $dir).Count | Should -Be 0
        }

        It 'records one failure with manual steps when the topic folder cannot be written' {
            Reset-State
            Write-PiHelperFiles -TopicDir (Join-Path $TestDrive 'missing\pi') | Should -BeFalse
            $script:Failures.Count | Should -Be 1
            $script:Failures[0].Name | Should -Be 'pi helpers'
            ($script:Failures[0].Manual -join ' ') | Should -Match 'MANUAL SETUP'
        }

        It 'normalizes base URLs' {
            ConvertTo-ApiBaseUrl '127.0.0.1:8080' | Should -Be 'http://127.0.0.1:8080/v1'
            ConvertTo-ApiBaseUrl 'http://10.0.0.5:11434/' | Should -Be 'http://10.0.0.5:11434/v1'
            ConvertTo-ApiBaseUrl 'http://h:1/v1/' | Should -Be 'http://h:1/v1'
            ConvertTo-ApiBaseUrl 'https://api.example.invalid/openai/v1' | Should -Be 'https://api.example.invalid/openai/v1'
        }

        It 'accepts an endpoint only when /models lists a model id' {
            Mock Get-JsonOrNull { [pscustomobject]@{ object = 'list'; data = @([pscustomobject]@{ id = 'bonsai-8b'; meta = [pscustomobject]@{ n_ctx = 16384 } }) } }
            $ep = Test-OpenAiEndpoint -Base 'http://127.0.0.1:8080/v1'
            $ep.Models | Should -Be @('bonsai-8b')
            $ep.BaseUrl | Should -Be 'http://127.0.0.1:8080/v1'
            Should -Invoke Get-JsonOrNull -Times 1 -Exactly -ParameterFilter { $Url -eq 'http://127.0.0.1:8080/v1/models' }
            Mock Get-JsonOrNull { [pscustomobject]@{ object = 'list'; data = @() } }
            Test-OpenAiEndpoint -Base 'http://x/v1' | Should -BeNullOrEmpty
            Mock Get-JsonOrNull { [pscustomobject]@{ error = 'not found' } }
            Test-OpenAiEndpoint -Base 'http://x/v1' | Should -BeNullOrEmpty
            Mock Get-JsonOrNull { $null }
            Test-OpenAiEndpoint -Base 'http://x/v1' | Should -BeNullOrEmpty
        }

        It 'probes the fixed ports first, then listening ports, once each' {
            Mock Get-ListeningPorts { @(8080, 30410) }
            Mock Test-OpenAiEndpoint { if ($Base -eq 'http://127.0.0.1:30410/v1') { [pscustomobject]@{ BaseUrl = $Base; Models = @('m'); Data = @() } } }
            $ep = Find-LocalEndpoint -Candidates @(8080, 8081)
            $ep.BaseUrl | Should -Be 'http://127.0.0.1:30410/v1'
            Should -Invoke Test-OpenAiEndpoint -Times 1 -Exactly -ParameterFilter { $Base -eq 'http://127.0.0.1:8080/v1' }
            Should -Invoke Test-OpenAiEndpoint -Times 3 -Exactly
        }

        It 'returns nothing when no port answers' {
            Mock Get-ListeningPorts { @() }
            Mock Test-OpenAiEndpoint { $null }
            Find-LocalEndpoint -Candidates @(8080) | Should -BeNullOrEmpty
        }

        It 'reads the context size from model meta, then /props, else 0' {
            $ep = [pscustomobject]@{ BaseUrl = 'http://127.0.0.1:8080/v1'; Models = @('a'); Data = @([pscustomobject]@{ id = 'a'; meta = [pscustomobject]@{ n_ctx = 12288 } }) }
            Mock Get-JsonOrNull { throw 'props must not be read when meta has n_ctx' }
            Get-EndpointContext -Endpoint $ep -ModelId 'a' | Should -Be 12288
            $ep2 = [pscustomobject]@{ BaseUrl = 'http://127.0.0.1:8080/v1'; Models = @('b'); Data = @([pscustomobject]@{ id = 'b' }) }
            Mock Get-JsonOrNull { [pscustomobject]@{ default_generation_settings = [pscustomobject]@{ n_ctx = 32768 } } } -ParameterFilter { $Url -eq 'http://127.0.0.1:8080/props' }
            Get-EndpointContext -Endpoint $ep2 -ModelId 'b' | Should -Be 32768
            $ep3 = [pscustomobject]@{ BaseUrl = 'http://127.0.0.1:9999/v1'; Models = @('c'); Data = @([pscustomobject]@{ id = 'c' }) }
            Mock Get-JsonOrNull { $null } -ParameterFilter { $Url -eq 'http://127.0.0.1:9999/props' }
            Get-EndpointContext -Endpoint $ep3 -ModelId 'c' | Should -Be 0
        }

        It 'writes models.json with an environment key reference and clamped output tokens' {
            $doc = New-PiModelsJson -Base 'http://127.0.0.1:8081/v1' -ModelIds @('bonsai-8b', 'other') -Context 16384 | ConvertFrom-Json
            $doc.providers.local.apiKey | Should -Be '$PI_LOCAL_API_KEY'
            $doc.providers.local.api | Should -Be 'openai-completions'
            $doc.providers.local.baseUrl | Should -Be 'http://127.0.0.1:8081/v1'
            @($doc.providers.local.models.id) | Should -Be @('bonsai-8b', 'other')
            $doc.providers.local.models[0].contextWindow | Should -Be 16384
            $doc.providers.local.models[0].maxTokens | Should -Be 4096
            (New-PiModelsJson -Base 'b' -ModelIds @('m') -Context 1000 | ConvertFrom-Json).providers.local.models[0].maxTokens | Should -Be 512
            (New-PiModelsJson -Base 'b' -ModelIds @('m') -Context 262144 | ConvertFrom-Json).providers.local.models[0].maxTokens | Should -Be 8192
        }

        It 'derives short model aliases from bundles, GGUF files, and bundle@member specs' {
            Get-ModelAlias 'Bonsai-8B.llamafile' | Should -Be 'bonsai-8b'
            Get-ModelAlias 'Qwen4-35B-A3B-UD-Q4_K_M.llamafile@Qwen4-35B-A3B-UD-Q4_K_M-00001-of-00002.gguf' | Should -Be 'qwen4-35b-a3b-ud-q4_k_m'
            Get-ModelAlias 'D:\llm\gemma-4-E4B-it-Q5_K_M.gguf' | Should -Be 'gemma-4-e4b-it-q5_k_m'
        }

        It 'resolves model specs against the llamafile folder and keeps the @member' {
            $lf = Join-Path $TestDrive 'llamafile'
            New-Item -ItemType Directory -Path $lf -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $lf 'bundle.llamafile') -Value 'x' -NoNewline
            Resolve-ModelSpec -Spec 'bundle.llamafile@inner.gguf' -LlamafileDir $lf | Should -Be ((Join-Path $lf 'bundle.llamafile') + '@inner.gguf')
            { Resolve-ModelSpec -Spec 'missing.llamafile' -LlamafileDir $lf } | Should -Throw -ExpectedMessage '*Model file not found*'
        }

        It 'falls back to a temp data folder with a warning when pi-data is not writable' {
            $tempRoot = Join-Path $TestDrive 'tmp'
            New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
            $savedTemp = $env:TEMP
            try {
                $env:TEMP = $tempRoot
                Mock Test-WritableDir { '' } -ParameterFilter { $Path -like '*\pi-data' }
                Mock Test-WritableDir { New-Item -ItemType Directory -Path $Path -Force | Out-Null; $Path } -ParameterFilter { $Path -notlike '*\pi-data' }
                # Plain function: capture the warning stream by redirection.
                $all = @(Resolve-DataDir -Requested '' -ScriptDir (Join-Path $TestDrive 'readonly-stick') 3>&1)
                $warned = @($all | Where-Object { $_ -is [System.Management.Automation.WarningRecord] })
                @($all | Where-Object { $_ -isnot [System.Management.Automation.WarningRecord] }) | Should -Be @((Join-Path $tempRoot 'pi-local-data'))
                ($warned | Out-String) | Should -Match 'read-only'
            } finally {
                $env:TEMP = $savedTemp
            }
        }

        It 'anchors a relative -DataDir to the PowerShell location, not the process directory' {
            $base = Join-Path $TestDrive 'rel-base'
            New-Item -ItemType Directory -Path $base -Force | Out-Null
            Push-Location -LiteralPath $base
            try {
                $result = Resolve-DataDir -Requested '.\mydata' -ScriptDir (Join-Path $TestDrive 'unused')
            } finally { Pop-Location }
            $result | Should -Be (Join-Path $base 'mydata')
            Test-Path -LiteralPath (Join-Path $base 'mydata') | Should -BeTrue
        }

        It 'enables TLS 1.2 for https base URLs in the Windows helper' {
            (Get-PiLocalPs1Text) | Should -Match '\[Net\.ServicePointManager\]::SecurityProtocol -bor \[Net\.SecurityProtocolType\]::Tls12'
        }

        It 'refuses to extract a pi ZIP whose hash does not match the pin' {
            $stick = Join-Path $TestDrive 'stick'
            $data = Join-Path $TestDrive 'stick-data'
            New-Item -ItemType Directory -Path $stick, $data -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $stick $script:FilePiWindows) -Value 'not the release zip' -NoNewline
            Mock Expand-Archive { throw 'MUTATION: extracted an unverified archive' }
            { Resolve-PiExe -Requested '' -ScriptDir $stick -Data $data } | Should -Throw -ExpectedMessage '*SHA-256*'
            Should -Invoke Expand-Archive -Times 0 -Exactly
        }

        It 'uses an already extracted pi.exe without touching the ZIP' {
            $data = Join-Path $TestDrive 'have-data'
            $programDir = Join-Path $data ('pi-' + $script:PiVersion + '-windows-x64')
            New-Item -ItemType Directory -Path $programDir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $programDir 'pi.exe') -Value 'exe' -NoNewline
            Mock Get-FileHash { throw 'MUTATION: hashed the ZIP again' }
            Resolve-PiExe -Requested '' -ScriptDir (Join-Path $TestDrive 'no-zip-here') -Data $data | Should -Be (Join-Path $programDir 'pi.exe')
        }

        It 'picks the next port when 8080 is taken' {
            Mock Test-PortFree { $Port -ne 8080 }
            Find-FreePort -Start 8080 -Count 5 | Should -Be 8081
            Mock Test-PortFree { $false }
            Find-FreePort -Start 8080 -Count 3 | Should -Be 0
        }

        It 'parses -Ports from comma or space separated strings, as pi-local.cmd passes them' {
            $ports = ConvertTo-PortList @('8090,8091'); $ports | Should -Be @(8090, 8091)
            $ports = ConvertTo-PortList @('8090 8091', '3000'); $ports | Should -Be @(8090, 8091, 3000)
            $ports = ConvertTo-PortList @('8090', '8091'); $ports | Should -Be @(8090, 8091)
            { ConvertTo-PortList @('80x') } | Should -Throw -ExpectedMessage "*'80x' is not a port number*"
            { ConvertTo-PortList @('70000') } | Should -Throw
        }

        It 'never sends the API key during the port scan' {
            $invoke = $script:PiHelperAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-PiLocal' }, $true)
            $calls = @($invoke.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Find-LocalEndpoint' }, $true))
            $calls | Should -HaveCount 1
            $calls[0].Extent.Text | Should -Match "-Key ''$"
            $sh = Get-PiLocalShText
            $sh | Should -Match "key_saved=\`$api_key; api_key=''"
            # The found server answered without a key, so the key is never restored for it.
            $sh | Should -Not -Match 'api_key=\$key_saved'
            $body = $invoke.Body.Extent.Text
            $body | Should -Match "-ApiKey is used only with -BaseUrl or -StartLlamafile"
            $body | Should -Match 'if \(\$BaseUrl -or \$StartLlamafile\) \{ \$propsKey = \$ApiKey \}'
            $body | Should -Match '-TimeoutSec \$StartTimeoutSec -Key \$ApiKey'
            $body | Should -Match 'Get-EndpointContext -Endpoint \$endpoint -ModelId \$modelId -Key \$propsKey'
        }

        It 'stops a starting llamafile when the wait is interrupted' {
            $script:killed = $false
            $fakeProc = [pscustomobject]@{ HasExited = $false; Id = 4242; Handle = 1; ExitCode = $null }
            $fakeProc | Add-Member -MemberType ScriptMethod -Name Kill -Value { $script:killed = $true }
            $fakeProc | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($ms) $true }
            Mock Find-FreePort { 8080 }
            Mock Start-Process { $fakeProc }
            Mock Test-OpenAiEndpoint { throw 'interrupted' }
            { Start-LlamafileServer -EngineExe 'C:\x\llamafile.exe' -ModelSpec 'C:\x\m.llamafile' -Context 2048 -Extra @() -LogDir $TestDrive -TimeoutSec 30 6>$null } | Should -Throw -ExpectedMessage 'interrupted'
            $script:killed | Should -BeTrue
            $script:killed = $false
            Mock Test-OpenAiEndpoint { [pscustomobject]@{ BaseUrl = $Base; Models = @('m'); Data = @() } }
            (Start-LlamafileServer -EngineExe 'C:\x\llamafile.exe' -ModelSpec 'C:\x\m.llamafile' -Context 2048 -Extra @() -LogDir $TestDrive -TimeoutSec 30 -Key 'k1' 6>$null).Endpoint.BaseUrl | Should -Be 'http://127.0.0.1:8080/v1'
            $script:killed | Should -BeFalse
            # A server started with --api-key answers the readiness probe only with the key.
            Should -Invoke Test-OpenAiEndpoint -Times 1 -Exactly -ParameterFilter { $Key -eq 'k1' }
        }

        It 'keeps loopback traffic off any proxy and restores NO_PROXY after pi' {
            $invoke = $script:PiHelperAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-PiLocal' }, $true)
            $body = $invoke.Body.Extent.Text
            $body | Should -Match "'PI_LOCAL_API_KEY', 'NO_PROXY', 'no_proxy'\)\) \{ \`$saved\[\`$name\]"
            $body | Should -Match "\`$bypass = '127.0.0.1,localhost,::1'"
            $body.Contains("if ((Test-LocalHost `$serverHost) -and ((`$bypass -split ',') -notcontains `$serverHost))") | Should -BeTrue
            # The -NoLaunch command prints the same bypass list the live run uses.
            $body | Should -Match "NO_PROXY='\{2\}'.*\`$noProxyValue\)"
            $sh = Get-PiLocalShText
            $sh | Should -Match 'export NO_PROXY="127\.0\.0\.1,localhost,::1\$\{NO_PROXY:\+,\$NO_PROXY\}"'
            $sh | Should -Match 'export no_proxy="127\.0\.0\.1,localhost,::1\$\{no_proxy:\+,\$no_proxy\}"'
            # Fails once, before any probe, when neither HTTP client exists.
            $sh | Should -Match "(?m)^command -v curl >/dev/null 2>&1 \|\| command -v wget >/dev/null 2>&1 \|\| die"
        }

        It 'treats loopback and local-network hosts as proxy-free and others as proxied' {
            foreach ($h in @('localhost', '127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.1', '192.168.1.20', '169.254.1.1', '[::1]', 'fe80::1', 'fd00::5', 'gpu-box', 'gpu-box.local', 'srv.lan', 'llm.internal')) {
                Test-LocalHost $h | Should -BeTrue -Because "$h is local"
            }
            foreach ($h in @('8.8.8.8', '172.32.0.1', '198.51.100.7', 'api.example.com', '2001:db8::1')) {
                Test-LocalHost $h | Should -BeFalse -Because "$h is not local"
            }
            $saved = @{ HTTP_PROXY = $env:HTTP_PROXY; HTTPS_PROXY = $env:HTTPS_PROXY; NO_PROXY = $env:NO_PROXY }
            try {
                $env:HTTP_PROXY = 'http://proxy.example:3128'; $env:HTTPS_PROXY = 'http://proxy.example:3129'; $env:NO_PROXY = '.corp.example'
                Get-ProxyFor 'http://192.168.1.20:8080/v1/models' | Should -BeNullOrEmpty
                Get-ProxyFor 'http://127.0.0.1:8080/v1/models' | Should -BeNullOrEmpty
                Get-ProxyFor 'https://llm.corp.example/v1/models' | Should -BeNullOrEmpty
                (Get-ProxyFor 'https://api.example.com/v1/models').Address.Port | Should -Be 3129
                (Get-ProxyFor 'http://api.example.com/v1/models').Address.Port | Should -Be 3128
                $env:HTTP_PROXY = $null; $env:HTTPS_PROXY = $null
                Get-ProxyFor 'https://api.example.com/v1/models' | Should -BeNullOrEmpty
            } finally {
                foreach ($k in $saved.Keys) { [Environment]::SetEnvironmentVariable($k, $saved[$k], 'Process') }
            }
        }

        It 'classifies hosts the same way in the Linux helper' {
            $git = Get-Command git.exe -ErrorAction SilentlyContinue | Select-Object -First 1
            $bash = ''
            if ($git) { $bash = Join-Path (Split-Path -Parent (Split-Path -Parent $git.Source)) 'bin\bash.exe' }
            if (-not $bash -or -not (Test-Path -LiteralPath $bash)) { Set-ItResult -Skipped -Because 'Git Bash was not found'; return }
            $sh = (Get-PiLocalShText).Replace("`r`n", "`n")
            $fn = [regex]::Match($sh, '(?ms)^is_local_host\(\) \{.*?^\}').Value
            $fn | Should -Not -BeNullOrEmpty
            $probe = $fn + "`n" + 'for h in localhost 127.0.0.1 10.1.2.3 172.16.0.1 192.168.1.20 169.254.1.1 "[::1]" gpu-box gpu-box.local 8.8.8.8 172.32.0.1 api.example.com "[2001:db8::1]" 10.example.com; do if is_local_host "$h"; then printf "%s=1 " "$h"; else printf "%s=0 " "$h"; fi; done' + "`n"
            $file = Join-Path $TestDrive 'local-host.sh'
            [IO.File]::WriteAllText($file, $probe, [Text.UTF8Encoding]::new($false))
            $output = (& $bash $file 2>&1 | Out-String).Trim()
            $output | Should -Be 'localhost=1 127.0.0.1=1 10.1.2.3=1 172.16.0.1=1 192.168.1.20=1 169.254.1.1=1 [::1]=1 gpu-box=1 gpu-box.local=1 8.8.8.8=0 172.32.0.1=0 api.example.com=0 [2001:db8::1]=0 10.example.com=0'
            $sh | Should -Match 'if is_local_host "\$server_host"; then'
            # Host parsing: ports stripped, bare [IPv6] kept whole.
            $parse = [regex]::Match($sh, '(?ms)^    server_host=\$\{base_url#\*://\}.*?^    esac').Value
            $parse | Should -Not -BeNullOrEmpty
            $hostProbe = 'for base_url in http://192.168.1.20:8080/v1 http://gpu-box/v1 "http://[fe80::1]/v1" "http://[fe80::1]:8080/v1"; do' + "`n" + $parse + "`n" + 'printf "%s " "$server_host"; done' + "`n"
            $hostFile = Join-Path $TestDrive 'host-parse.sh'
            [IO.File]::WriteAllText($hostFile, $hostProbe, [Text.UTF8Encoding]::new($false))
            (& $bash $hostFile 2>&1 | Out-String).Trim() | Should -Be '192.168.1.20 gpu-box [fe80::1] [fe80::1]'
            $sh | Should -Match "NO_PROXY='%s' no_proxy='%s'"
        }

        It 'quotes llamafile arguments that contain spaces' {
            $script:startArgs = $null
            $fakeProc = [pscustomobject]@{ HasExited = $false; Id = 4243; Handle = 1; ExitCode = $null }
            $fakeProc | Add-Member -MemberType ScriptMethod -Name Kill -Value { }
            $fakeProc | Add-Member -MemberType ScriptMethod -Name WaitForExit -Value { param($ms) $true }
            Mock Find-FreePort { 8080 }
            Mock Start-Process { $script:startArgs = $ArgumentList; $fakeProc }
            Mock Test-OpenAiEndpoint { [pscustomobject]@{ BaseUrl = $Base; Models = @('m'); Data = @() } }
            $null = Start-LlamafileServer -EngineExe 'C:\x\llamafile.exe' -ModelSpec 'C:\My Models\My Model.gguf' -Context 2048 -Extra @('--chat-template-file', 'C:\Program Files\t.jinja', '-ngl', '999') -LogDir $TestDrive -TimeoutSec 30 6>$null
            $script:startArgs | Should -Contain '"C:\My Models\My Model.gguf"'
            $script:startArgs | Should -Contain '"my model"'
            $script:startArgs | Should -Contain '"C:\Program Files\t.jinja"'
            $script:startArgs | Should -Contain '-ngl'
            $script:startArgs | Should -Contain '8080'
        }

        It 'stops a Linux-started llamafile that never answered even with --keep-server' {
            $git = Get-Command git.exe -ErrorAction SilentlyContinue | Select-Object -First 1
            $bash = ''
            if ($git) { $bash = Join-Path (Split-Path -Parent (Split-Path -Parent $git.Source)) 'bin\bash.exe' }
            if (-not $bash -or -not (Test-Path -LiteralPath $bash)) { Set-ItResult -Skipped -Because 'Git Bash was not found'; return }
            $sh = (Get-PiLocalShText).Replace("`r`n", "`n")
            $fn = [regex]::Match($sh, '(?ms)^cleanup\(\) \{.*?^\}').Value
            $fn | Should -Not -BeNullOrEmpty
            $probe = $fn + "`n" + @'
kill() { printf 'killed '; }
wait() { :; }
keep_server=1; server_pid=99; server_ready=0; cleanup
keep_server=1; server_pid=99; server_ready=1; cleanup
'@
            $file = Join-Path $TestDrive 'cleanup.sh'
            [IO.File]::WriteAllText($file, $probe, [Text.UTF8Encoding]::new($false))
            $output = (& $bash $file 2>&1 | Out-String).Trim()
            $output | Should -Match '^killed Stopped the llamafile server\.'
            $output | Should -Match 'llamafile server left running: kill 99$'
            $sh | Should -Match '(?m)^    done\n    server_ready=1$'
        }

        It 'keeps the API key off the Linux command line and accepts comma-separated --ports' {
            $sh = Get-PiLocalShText
            $sh | Should -Match 'curl -fsS --max-time "\$timeout" -H @-'
            $sh | Should -Match 'WGETRC="\$rc" wget'
            $sh | Should -Not -Match 'Authorization: Bearer \$api_key"'
            $sh | Should -Match 'ports=\$\{2//\[,;\]/ \}'
        }

        It 'replaces a program folder that lost pi.exe instead of nesting the new copy in it' {
            $stick = Join-Path $TestDrive 'lost-stick'
            $data = Join-Path $TestDrive 'lost-data'
            $programDir = Join-Path $data ('pi-' + $script:PiVersion + '-windows-x64')
            New-Item -ItemType Directory -Path $stick, $programDir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $programDir 'leftover.txt') -Value 'x' -NoNewline
            Set-Content -LiteralPath (Join-Path $stick $script:FilePiWindows) -Value 'zip' -NoNewline
            Mock Get-FileHash { [pscustomobject]@{ Hash = $script:PiWindowsSha256.ToUpperInvariant() } }
            Mock Expand-Archive { New-Item -ItemType Directory -Path $DestinationPath -Force | Out-Null; Set-Content -LiteralPath (Join-Path $DestinationPath 'pi.exe') -Value 'exe' -NoNewline }
            $exe = Resolve-PiExe -Requested '' -ScriptDir $stick -Data $data 6>$null
            $exe | Should -Be (Join-Path $programDir 'pi.exe')
            Test-Path -LiteralPath $exe | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $programDir 'leftover.txt') | Should -BeFalse
            @(Get-ChildItem -LiteralPath $programDir -Directory).Count | Should -Be 0
        }

        It 'reads only model ids and the chosen model''s context in the Linux helper' {
            $git = Get-Command git.exe -ErrorAction SilentlyContinue | Select-Object -First 1
            $bash = ''
            if ($git) { $bash = Join-Path (Split-Path -Parent (Split-Path -Parent $git.Source)) 'bin\bash.exe' }
            if (-not $bash -or -not (Test-Path -LiteralPath $bash)) { Set-ItResult -Skipped -Because 'Git Bash was not found'; return }
            $sh = (Get-PiLocalShText).Replace("`r`n", "`n")
            $functions = ([regex]::Matches($sh, '(?ms)^(model_ids|first_n_ctx|model_n_ctx)\(\) \{.*?^\}') | ForEach-Object Value) -join "`n"
            $probe = $functions + "`n" + @'
v='{"object":"list","data":[{"id":"Qwen/Qwen3-8B","object":"model","owned_by":"vllm","permission":[{"id":"modelperm-abc","object":"model_permission"}]}]}'
l='{"object":"list","data":[{"id":"a","object":"model","meta":{"n_ctx_train":65536,"n_ctx":16384}},{"id":"b","object":"model","meta":{"n_ctx":4096}}]}'
printf '%s|%s|%s|%s|%s\n' "$(model_ids "$v" | tr '\n' ' ')" "$(model_ids "$l" | tr '\n' ' ')" "$(model_n_ctx "$l" a)" "$(model_n_ctx "$l" b)" "$(model_n_ctx "$l" c)"
'@
            $file = Join-Path $TestDrive 'model-ids.sh'
            [IO.File]::WriteAllText($file, $probe, [Text.UTF8Encoding]::new($false))
            $output = (& $bash $file 2>&1 | Out-String).Trim()
            $output | Should -Be 'Qwen/Qwen3-8B|a b|16384|4096|'
        }

        It 'keeps the Linux temp fallback private and checks the archive with any SHA-256 tool' {
            $sh = Get-PiLocalShText
            $sh | Should -Match 'pi-local-data-\$\(id -u\)'
            $sh | Should -Match '\(umask 077 && mkdir "\$data_dir"\)'
            $sh | Should -Match '\[ -O "\$data_dir" \]'
            $sh | Should -Match 'shasum -a 256'
            $sh | Should -Match 'openssl dgst -sha256'
            $sh | Should -Not -Match 'without a hash check'
        }

        It 'keeps pi uncaptured and restores the environment after it runs' {
            $invoke = $script:PiHelperAst.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Invoke-PiLocal' }, $true)
            $body = $invoke.Body.Extent.Text
            # A captured pi (assignment, pipe, or return value) loses its terminal UI.
            $body | Should -Match '(?m)^\s*& \$exe --model \$piModel @PiArgs\s*$'
            $body | Should -Match "PI_OFFLINE = '1'"
            $body | Should -Match 'SetEnvironmentVariable\(\$name, \$saved\[\$name\]'
        }
    }

    Context 'libarchive tools' {
        BeforeAll {
            $script:laSavedGh = $env:GH_TOKEN
            $script:laSavedGit = $env:GITHUB_TOKEN
            $script:laFakeZip = Join-Path $TestDrive 'fake-artifact.zip'
            # Builds the two-level zip the libarchive CI workflow uploads:
            # the artifact holds libarchive.zip, which holds libarchive\bin.
            # Returns the artifact's real SHA-256 so the API "digest" matches.
            function New-LaFakeArtifact([string]$Path, [string[]]$Names) {
                $work = Join-Path (Split-Path -Parent $Path) 'fake-src'
                if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force }
                $bin = Join-Path (Join-Path $work 'libarchive') 'bin'
                New-Item -ItemType Directory -Path $bin -Force | Out-Null
                foreach ($name in $Names) { Set-Content -LiteralPath (Join-Path $bin $name) -Value ('payload ' + $name + ' ' + [guid]::NewGuid().ToString('N')) -NoNewline }
                $inner = Join-Path $work 'libarchive.zip'
                Compress-Archive -Path (Join-Path $work 'libarchive') -DestinationPath $inner
                $wrap = Join-Path $work 'wrap'
                New-Item -ItemType Directory -Path $wrap -Force | Out-Null
                Copy-Item -LiteralPath $inner -Destination (Join-Path $wrap 'libarchive.zip')
                if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
                Compress-Archive -Path (Join-Path $wrap 'libarchive.zip') -DestinationPath $Path
                Remove-Item -LiteralPath $work -Recurse -Force
                return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
            }
            # Answers the GitHub endpoints the install flow queries from the
            # scenario table; every call is recorded.
            function Invoke-LaApi([string]$Uri) {
                $script:laCalls += $Uri
                $s = $script:laScenario
                if ($Uri -like '*/releases/latest') { return [pscustomobject]@{ tag_name = $s.Tag; published_at = $s.Published } }
                if ($Uri -like '*/git/ref/tags/*') { return [pscustomobject]@{ object = [pscustomobject]@{ type = $s.RefType; sha = $s.Commit } } }
                if ($Uri -like '*/git/tags/*') { return [pscustomobject]@{ object = [pscustomobject]@{ sha = $s.Commit } } }
                if ($s.FailLookups -and $Uri -like '*/actions/runs?head_sha=*') { throw 'GitHub API rate limit exceeded' }
                if ($s.FailMaster -and $Uri -like '*/actions/workflows/ci.yml/runs?*') { throw 'GitHub API rate limit exceeded' }
                if ($Uri -like '*/actions/runs?head_sha=*') { return [pscustomobject]@{ workflow_runs = @($s.ReleaseRuns) } }
                if ($Uri -like '*/actions/workflows/ci.yml/runs?*') { return [pscustomobject]@{ workflow_runs = @($s.MasterRuns) } }
                if ($Uri -match '/actions/runs/(\d+)/artifacts') { return [pscustomobject]@{ artifacts = @($s.Artifacts[$Matches[1]]) } }
                throw "unexpected URI: $Uri"
            }
            function New-LaRun([long]$Id, [string]$Sha, [string]$Conclusion, [string]$Status = 'completed') {
                [pscustomobject]@{ id = $Id; name = 'CI'; conclusion = $Conclusion; status = $Status; event = 'push'; head_sha = $Sha; created_at = '2026-10-30T20:34:01Z' }
            }
            function New-LaArtifact([long]$Id, [string]$Sha, [string]$Digest, [bool]$Expired) {
                [pscustomobject]@{ id = $Id; name = ($script:LibarchiveArtifactFormat -f $Sha); digest = 'sha256:' + $Digest; expired = $Expired; expires_at = '2027-01-28T20:34:01Z'; size_in_bytes = 1000 }
            }
            # A fresh scenario: one release as an annotated tag, one CI run
            # for its commit (red overall, like upstream) with a live msvc
            # artifact, and no master runs.
            function Set-LaScenario([string]$Digest, [string]$Version = '3.8.11') {
                $commit = if ($Version -eq '3.8.11') { '03036ffa409a2aa1c5bbad35be2202641a040fda' } else { '1111111111111111111111111111111111111111' }
                $script:laScenario = @{
                    Tag = "v$Version"; Published = '2026-10-30T21:38:55Z'; RefType = 'tag'; Commit = $commit
                    ReleaseRuns = @(New-LaRun 41124244236 $commit 'failure')
                    MasterRuns = @()
                    Artifacts = @{ '41124244236' = @(New-LaArtifact 13010467600 $commit $Digest $false) }
                }
                $script:laCalls = @()
            }
            function Get-LaTopicDir([string]$Root) { Join-Path (Join-Path (Join-Path $Root 'content') '04-etc') $script:DirLibarchive }
            Mock Invoke-GitHubApiJson { Invoke-LaApi $Uri }
            Mock Get-GitHubArtifactUrl { 'https://signed.example/artifacts/' + $ArtifactId + '.zip' }
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $script:laFakeZip -Destination $OutFile; return $true }
        }
        AfterAll {
            $env:GH_TOKEN = $script:laSavedGh
            $env:GITHUB_TOKEN = $script:laSavedGit
        }
        BeforeEach {
            Reset-State
            $env:GH_TOKEN = 'test-token'
            $env:GITHUB_TOKEN = $null
        }

        It 'installs the release commit artifact and records .build' {
            $root = Join-Path $TestDrive 'fresh'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Should -BeTrue
            $dir = Get-LaTopicDir $root
            foreach ($name in $script:LibarchiveTools) {
                (Get-Content -LiteralPath (Join-Path $dir $name) -Raw).StartsWith("payload $name") | Should -BeTrue
                Test-Path -LiteralPath (Join-Path $dir "$name.prev") | Should -BeFalse
            }
            $marker = Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)
            $marker.Source | Should -Be 'release'
            $marker.Version | Should -Be '3.8.11'
            $marker.Commit | Should -Be $script:laScenario.Commit
            $marker.RunId | Should -Be 41124244236
            $marker.ArtifactDigest | Should -Be ('sha256:' + $digest)
            (($marker.Files.PSObject.Properties.Name | Sort-Object) -join ',') | Should -Be (($script:LibarchiveTools | Sort-Object) -join ',')
            foreach ($name in $script:LibarchiveTools) {
                $recorded = [string]$marker.Files.PSObject.Properties[$name].Value
                Test-LocalFileHash -Path (Join-Path $dir $name) -ExpectedHash $recorded | Should -BeTrue
                $script:VerifiedHashes[(Join-Path $dir $name)] | Should -Be $recorded
            }
            $script:LibarchiveBuild.Version | Should -Be '3.8.11'
            @($script:Results | Where-Object { $_.Name -eq 'libarchive' -and $_.Status -eq 'Downloaded' }).Count | Should -Be 1
            $script:Failures.Count | Should -Be 0
            $script:laCalls -match '/git/tags/' | Should -HaveCount 1
            $stageRoot = Join-Path (Join-Path $root 'tools') $script:DirLibarchive
            Test-Path -LiteralPath (Join-Path $stageRoot '_stage') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $stageRoot 'artifact.zip') | Should -BeFalse
        }

        It 'skips a verified install of the latest release without touching the artifact' {
            $root = Join-Path $TestDrive 'skip'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $script:laCalls = @()
            Install-LibarchiveTools -Root $root | Should -BeTrue
            $script:Results[-1].Status | Should -Be 'Skipped'
            Should -Invoke Invoke-FileDownload -Times 1 -Exactly
            Should -Invoke Get-GitHubArtifactUrl -Times 1 -Exactly
            $script:laCalls -match '/artifacts' | Should -HaveCount 0
            $script:laCalls -match 'releases/latest' | Should -HaveCount 1
        }

        It 'falls back to the newest green master run when the release artifact expired and nothing is installed' {
            $root = Join-Path $TestDrive 'master'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            $red = '2222222222222222222222222222222222222222'
            $green = '3333333333333333333333333333333333333333'
            $older = '4444444444444444444444444444444444444444'
            $s = $script:laScenario
            $s.Artifacts['41124244236'] = @(New-LaArtifact 13010467600 $s.Commit $digest $true)
            $s.MasterRuns = @((New-LaRun 500 $red 'failure'), (New-LaRun 490 $green 'success'), (New-LaRun 480 $older 'success'))
            $s.Artifacts['500'] = @(New-LaArtifact 900 $red $digest $false)
            $s.Artifacts['490'] = @(New-LaArtifact 901 $green $digest $false)
            Install-LibarchiveTools -Root $root | Should -BeTrue
            $marker = Read-LibarchiveBuildMarker -Path (Join-Path (Get-LaTopicDir $root) $script:FileLibarchiveBuild)
            $marker.Source | Should -Be 'master'
            $marker.Commit | Should -Be $green
            $marker.RunId | Should -Be 490
            $marker.Version | Should -Be ('master build ' + $green.Substring(0, 7))
            $script:laCalls -match 'ci\.yml/runs' | Should -HaveCount 1
        }

        It 'waits for a release whose CI has no Windows artifact yet instead of falling back to master' {
            $root = Join-Path $TestDrive 'missing'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            $s = $script:laScenario
            $s.ReleaseRuns = @()
            $s.MasterRuns = @((New-LaRun 500 '3333333333333333333333333333333333333333' 'success'))
            $s.Artifacts['500'] = @(New-LaArtifact 900 '3333333333333333333333333333333333333333' $digest $false)
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Nothing to install yet: the 3\.8\.11 release has no Windows \(msvc\) CI artifact'
            $script:laCalls -match 'ci\.yml/runs' | Should -HaveCount 0
            Should -Invoke Invoke-FileDownload -Times 0 -Exactly
            $script:Failures[-1].Detail | Should -Match 'lists no CI run for its commit yet; re-run later'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'Wait for the release CI run to finish'
            # CI finished without a Windows artifact is the third case.
            $s.ReleaseRuns = @(New-LaRun 41124244236 $s.Commit 'failure')
            $s.Artifacts['41124244236'] = @()
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'its Windows CI job produced none'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'Nothing can be installed until a newer release ships'
            # A run still in progress is the other case: say so.
            $s.ReleaseRuns = @((New-LaRun 41124244236 $s.Commit 'failure' 'in_progress'))
            $s.Artifacts['41124244236'] = @()
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'still running; re-run once the run has finished'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'Wait for the release CI run to finish'
            # With an older build installed the same lookup keeps it.
            $s.ReleaseRuns = @(New-LaRun 41124244236 $s.Commit 'failure')
            $s.Artifacts['41124244236'] = @(New-LaArtifact 13010467600 $s.Commit $digest $false)
            Install-LibarchiveTools -Root $root | Out-Null
            Set-LaScenario $digest '3.8.12'
            $script:laScenario.ReleaseRuns = @()
            Install-LibarchiveTools -Root $root | Should -BeTrue
            $script:Results[-1].Status | Should -Be 'Skipped'
            $script:Results[-1].Detail | Should -Match 'kept 3\.8\.11; release 3\.8\.12 artifact missing'
            $script:laCalls -match 'ci\.yml/runs' | Should -HaveCount 0
        }

        It 'keeps a verified older build when the newer release artifact expired' {
            $root = Join-Path $TestDrive 'keep'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            Set-LaScenario $digest '3.8.11'
            $s = $script:laScenario
            $s.Artifacts['41124244236'] = @(New-LaArtifact 13010467600 $s.Commit $digest $true)
            Install-LibarchiveTools -Root $root | Should -BeTrue
            $marker = Read-LibarchiveBuildMarker -Path (Join-Path (Get-LaTopicDir $root) $script:FileLibarchiveBuild)
            $marker.Version | Should -Be '3.8.10'
            $script:Results[-1].Status | Should -Be 'Skipped'
            $script:Results[-1].Detail | Should -Match 'kept'
            Should -Invoke Invoke-FileDownload -Times 1 -Exactly
            $script:laCalls -match 'ci\.yml/runs' | Should -HaveCount 0
        }

        It 'replaces an older release build with the newer release build' {
            $root = Join-Path $TestDrive 'update'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.11'
            Install-LibarchiveTools -Root $root | Should -BeTrue
            $marker = Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)
            $marker.Version | Should -Be '3.8.11'
            foreach ($name in $script:LibarchiveTools) { Test-Path -LiteralPath (Join-Path $dir "$name.prev") | Should -BeFalse }
            $script:Results[-1].Status | Should -Be 'Downloaded'
        }

        It 'refuses an artifact whose digest does not match and installs nothing' {
            $root = Join-Path $TestDrive 'digest'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario ('00' * 32)
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $dir = Get-LaTopicDir $root
            foreach ($name in $script:LibarchiveTools) { Test-Path -LiteralPath (Join-Path $dir $name) | Should -BeFalse }
            Test-Path -LiteralPath (Join-Path $dir $script:FileLibarchiveBuild) | Should -BeFalse
            $script:Failures[-1].Name | Should -Be 'libarchive'
            $script:Failures[-1].Detail | Should -Match 'digest mismatch'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'digest still differs'
            Test-Path -LiteralPath (Join-Path (Join-Path (Join-Path $root 'tools') $script:DirLibarchive) 'artifact.zip') | Should -BeFalse
        }

        It 'fails with the token hint and no download when no GitHub token is set' {
            $root = Join-Path $TestDrive 'notoken'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            $env:GH_TOKEN = $null
            Install-LibarchiveTools -Root $root | Should -BeFalse
            Should -Invoke Invoke-FileDownload -Times 0 -Exactly
            $script:Failures[-1].Detail | Should -Match '403'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'GH_TOKEN'
        }

        It 'restores an interrupted swap from .prev before deciding' {
            $root = Join-Path $TestDrive 'orphan'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $target = Join-Path (Get-LaTopicDir $root) $script:FileBsdtarExe
            Move-Item -LiteralPath $target -Destination "$target.prev"
            Install-LibarchiveTools -Root $root | Should -BeTrue
            Test-Path -LiteralPath $target | Should -BeTrue
            Test-Path -LiteralPath "$target.prev" | Should -BeFalse
            $script:Results[-1].Status | Should -Be 'Skipped'
            Should -Invoke Invoke-FileDownload -Times 1 -Exactly
        }

        It 'keeps the copy that matches .build when a .prev sits next to its target' {
            $root = Join-Path $TestDrive 'halfswap'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $marker = Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)
            $target = Join-Path $dir $script:FileBsdtarExe
            # A swap killed after the first move-in: new bytes in place, the
            # verified old bytes still as .prev, .build still the old build.
            Copy-Item -LiteralPath $target -Destination "$target.prev"
            [IO.File]::WriteAllText($target, 'new unverified bytes')
            $script:laCalls = @()
            Install-LibarchiveTools -Root $root | Should -BeTrue
            Test-LocalFileHash -Path $target -ExpectedHash ([string]$marker.Files.PSObject.Properties[$script:FileBsdtarExe].Value) | Should -BeTrue
            Test-Path -LiteralPath "$target.prev" | Should -BeFalse
            $script:Results[-1].Status | Should -Be 'Skipped'
            Should -Invoke Invoke-FileDownload -Times 1 -Exactly
            $script:laCalls -match '/artifacts' | Should -HaveCount 0
        }

        It 'treats a marker with a malformed commit as not installed' {
            $root = Join-Path $TestDrive 'badmarker'
            $dir = Get-LaTopicDir $root
            Initialize-Directory -Path $dir
            [IO.File]::WriteAllText((Join-Path $dir $script:FileLibarchiveBuild), '{"Source":"release","Version":"3.8.11","Commit":"03036ff","Files":{"bsdtar.exe":"ab"}}')
            Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild) | Should -BeNullOrEmpty
        }

        It 'restores the previous build when .build cannot be written' {
            $root = Join-Path $TestDrive 'markerfail'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $before = @{}
            foreach ($name in $script:LibarchiveTools) { $before[$name] = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash }
            # A .build.new held open by this test makes the marker write fail.
            $newMarker = Join-Path $dir "$($script:FileLibarchiveBuild).new"
            $lock = [IO.File]::Open($newMarker, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            try {
                $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
                Set-LaScenario $digest '3.8.11'
                Install-LibarchiveTools -Root $root | Should -BeFalse
            } finally {
                $lock.Dispose()
            }
            $script:Failures[-1].Detail | Should -Match '\.build could not be written: .*; the previous build was restored'
            (Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)).Version | Should -Be '3.8.10'
            foreach ($name in $script:LibarchiveTools) {
                (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash | Should -Be $before[$name]
                Test-Path -LiteralPath (Join-Path $dir "$name.prev") | Should -BeFalse
            }
        }

        It 'keeps the old .build when the new files do not verify against the new record' {
            $root = Join-Path $TestDrive 'verifyfail'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $before = @{}
            foreach ($name in $script:LibarchiveTools) { $before[$name] = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash }
            # The real check, except that the new record (3.8.11) never verifies.
            Mock Test-LibarchiveInstall {
                if (-not $Marker) { return $false }
                foreach ($n in $script:LibarchiveTools) {
                    if (-not (Test-LocalFileHash -Path (Join-Path $Dir $n) -ExpectedHash ([string]$Marker.Files.PSObject.Properties[$n].Value))) { return $false }
                }
                return $true
            }
            Mock Test-LibarchiveInstall { $false } -ParameterFilter { $Marker -and $Marker.Version -eq '3.8.11' }
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.11'
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match '\.build does not verify the installed files; the previous build was restored'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'changed after they were moved in'
            (Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)).Version | Should -Be '3.8.10'
            foreach ($name in $script:LibarchiveTools) {
                (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash | Should -Be $before[$name]
                Test-Path -LiteralPath (Join-Path $dir "$name.prev") | Should -BeFalse
            }
        }

        It 'removes a fresh install again when its record cannot be written' {
            $root = Join-Path $TestDrive 'freshfail'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            $dir = Get-LaTopicDir $root
            # A .build.new held open by this test makes the record write fail.
            Initialize-Directory -Path $dir
            $newMarker = Join-Path $dir "$($script:FileLibarchiveBuild).new"
            $lock = [IO.File]::Open($newMarker, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            try {
                Install-LibarchiveTools -Root $root | Should -BeFalse
            } finally {
                $lock.Dispose()
            }
            $script:Failures[-1].Detail | Should -Match 'Install not recorded: \.build could not be written: [^;]*; the new files were removed again \(nothing is installed\)'
            $script:Failures[-1].Detail | Should -Not -Match 'no \.build is in place'
            foreach ($name in $script:LibarchiveTools) { Test-Path -LiteralPath (Join-Path $dir $name) | Should -BeFalse }
            Test-Path -LiteralPath (Join-Path $dir $script:FileLibarchiveBuild) | Should -BeFalse
        }

        It 'keeps the old record and files when .build cannot be replaced' {
            $root = Join-Path $TestDrive 'replacefail'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $before = @{}
            foreach ($name in $script:LibarchiveTools) { $before[$name] = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash }
            # The old record held open without sharing: it can be neither read nor replaced.
            $lock = [IO.File]::Open((Join-Path $dir $script:FileLibarchiveBuild), [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            try {
                $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
                Set-LaScenario $digest '3.8.11'
                Install-LibarchiveTools -Root $root | Should -BeFalse
            } finally {
                $lock.Dispose()
            }
            $script:Failures[-1].Detail | Should -Match 'Install not recorded: \.build could not be replaced: .*; the previous build was restored'
            (Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)).Version | Should -Be '3.8.10'
            foreach ($name in $script:LibarchiveTools) {
                (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash | Should -Be $before[$name]
                Test-Path -LiteralPath (Join-Path $dir "$name.prev") | Should -BeFalse
            }
        }

        It 'reports a partial restore and completes it on the next run' {
            $root = Join-Path $TestDrive 'partialrestore'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $before = @{}
            foreach ($name in $script:LibarchiveTools) { $before[$name] = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash }
            # The record write fails and, during the undo, bsdtar's .prev stays put.
            $script:laRestoreTarget = Join-Path $dir 'bsdtar.exe'
            $script:laBlockRestore = $true
            Mock Move-Item {
                if ($script:laBlockRestore -and $Destination -eq $script:laRestoreTarget -and $LiteralPath -like '*.prev') { return }
                if ([IO.File]::Exists($Destination)) { [IO.File]::Delete($Destination) }
                [IO.File]::Move([string]$LiteralPath, [string]$Destination)
            }
            $newMarker = Join-Path $dir "$($script:FileLibarchiveBuild).new"
            $lock = [IO.File]::Open($newMarker, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            try {
                $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
                Set-LaScenario $digest '3.8.11'
                Install-LibarchiveTools -Root $root | Should -BeFalse
            } finally {
                $lock.Dispose()
            }
            $script:Failures[-1].Detail | Should -Match 'Install not recorded: \.build could not be written: .*; the previous build could not be fully restored \(bsdtar\.exe\.prev remain; the next run restores them\)'
            Test-Path -LiteralPath (Join-Path $dir 'bsdtar.exe.prev') | Should -BeTrue
            # The next run restores the remaining .prev and skips on the old build.
            $script:laBlockRestore = $false
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $dir 'bsdtar.exe.prev') | Should -BeFalse
            foreach ($name in $script:LibarchiveTools) { (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash | Should -Be $before[$name] }
            $script:Results[-1].Status | Should -Be 'Skipped'
        }

        It 'discards a stale .build.new before installing' {
            $root = Join-Path $TestDrive 'stalenew'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            $dir = Get-LaTopicDir $root
            Initialize-Directory -Path $dir
            [IO.File]::WriteAllText((Join-Path $dir "$($script:FileLibarchiveBuild).new"), 'stale')
            Install-LibarchiveTools -Root $root | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $dir "$($script:FileLibarchiveBuild).new") | Should -BeFalse
            (Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)).Version | Should -Be '3.8.11'
        }

        It 'refuses to choose between a .prev and its target without a readable .build' {
            $root = Join-Path $TestDrive 'nomarker'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $target = Join-Path $dir $script:FileBsdtarExe
            Copy-Item -LiteralPath $target -Destination "$target.prev"
            Remove-Item -LiteralPath (Join-Path $dir $script:FileLibarchiveBuild) -Force
            $script:laCalls = @()
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'bsdtar\.exe\.prev \(no readable \.build to tell old from new\)'
            Test-Path -LiteralPath "$target.prev" | Should -BeTrue
            Should -Invoke Invoke-FileDownload -Times 1 -Exactly
        }

        It 'puts the old record back from .build.bak when a replace takes .build away' {
            $root = Join-Path $TestDrive 'replace1177'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $before = @{}
            foreach ($name in $script:LibarchiveTools) { $before[$name] = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash }
            # The replace fails the way Win32 1177 does: the old record ends up as .bak.
            Mock Set-LibarchiveRecord {
                Move-Item -LiteralPath $Path -Destination "$Path.bak" -Force
                throw 'ERROR_UNABLE_TO_MOVE_REPLACEMENT_2 (simulated)'
            }
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.11'
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Install not recorded: \.build could not be replaced: .*; the previous build was restored'
            (Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)).Version | Should -Be '3.8.10'
            Test-Path -LiteralPath (Join-Path $dir "$($script:FileLibarchiveBuild).bak") | Should -BeFalse
            foreach ($name in $script:LibarchiveTools) {
                (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash | Should -Be $before[$name]
                Test-Path -LiteralPath (Join-Path $dir "$name.prev") | Should -BeFalse
            }
        }

        It 'restores a leftover .build.bak when .build is missing and drops it otherwise' {
            $root = Join-Path $TestDrive 'bakleft'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $record = Join-Path $dir $script:FileLibarchiveBuild
            # Killed after the old record became .bak but before .build existed.
            Copy-Item -LiteralPath $record -Destination "$record.bak"
            Remove-Item -LiteralPath $record -Force
            Install-LibarchiveTools -Root $root | Should -BeTrue
            $script:Results[-1].Status | Should -Be 'Skipped'
            (Read-LibarchiveBuildMarker -Path $record).Version | Should -Be '3.8.11'
            Test-Path -LiteralPath "$record.bak" | Should -BeFalse
            # Killed after the replace, before the .bak cleanup: the stale .bak goes.
            Copy-Item -LiteralPath $record -Destination "$record.bak"
            Install-LibarchiveTools -Root $root | Should -BeTrue
            Test-Path -LiteralPath "$record.bak" | Should -BeFalse
        }

        It 'still documents an installed build as verified when the step fails around it' {
            $root = Join-Path $TestDrive 'verifiedfail'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            Mock Get-LibarchiveRelease { $null }
            $script:LibarchiveBuild = $null
            $script:VerifiedHashes = @{}
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'GitHub release lookup failed'
            $script:LibarchiveBuild.Version | Should -Be '3.8.11'
            (Get-LibarchiveReadmeText -RunStartedUtc 'x' -WrittenUtc 'y') | Should -Match 'Version:\s+3\.8\.11'
            $script:VerifiedHashes.Count | Should -Be 4
        }

        It 'keeps a leftover .build.bak when it cannot be moved back' {
            $root = Join-Path $TestDrive 'bakstuck'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $record = Join-Path $dir $script:FileLibarchiveBuild
            Move-Item -LiteralPath $record -Destination "$record.bak"
            # The move back fails (the file stays locked): the .bak must survive.
            Mock Move-Item { }
            $script:laCalls = @()
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Could not put the previous \.build back'
            Test-Path -LiteralPath "$record.bak" | Should -BeTrue
            Should -Invoke Invoke-FileDownload -Times 1 -Exactly
            $script:laCalls -match '/artifacts' | Should -HaveCount 0
        }

        It 'says so and documents nothing when a failed replace leaves no record at all' {
            $root = Join-Path $TestDrive 'norecord'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $before = @{}
            foreach ($name in $script:LibarchiveTools) { $before[$name] = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash }
            # The replace fails the worst way: the old record is gone and nothing replaced it.
            Mock Set-LibarchiveRecord {
                Remove-Item -LiteralPath $Path -Force
                throw 'ERROR_UNABLE_TO_MOVE_REPLACEMENT (simulated)'
            }
            $script:LibarchiveBuild = $null
            $script:VerifiedHashes = @{}
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.11'
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Install not recorded: \.build could not be replaced: .*; no \.build is in place .*; the previous build was restored'
            Test-Path -LiteralPath (Join-Path $dir $script:FileLibarchiveBuild) | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $dir "$($script:FileLibarchiveBuild).new") | Should -BeTrue
            foreach ($name in $script:LibarchiveTools) { (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash | Should -Be $before[$name] }
            $script:LibarchiveBuild | Should -BeNullOrEmpty
            $script:VerifiedHashes.Count | Should -Be 0
        }

        It 'fails without installing when a leftover .prev cannot be moved back' {
            $root = Join-Path $TestDrive 'stuck'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $target = Join-Path $dir $script:FileBsdtarExe
            Move-Item -LiteralPath $target -Destination "$target.prev"
            # The move back fails (the file stays locked): the .prev must survive.
            Mock Move-Item { }
            $script:laCalls = @()
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Could not recover an interrupted install: bsdtar\.exe\.prev \(could not be moved back\)'
            Test-Path -LiteralPath "$target.prev" | Should -BeTrue
            Should -Invoke Invoke-FileDownload -Times 1 -Exactly
            $script:laCalls -match '/artifacts' | Should -HaveCount 0
        }

        It 'gives each failure its own manual steps, never the token hint' {
            $root = Join-Path $TestDrive 'manuals'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            # No digest on the artifact.
            Set-LaScenario $digest
            $script:laScenario.Artifacts['41124244236'] = @(New-LaArtifact 13010467600 $script:laScenario.Commit '' $false)
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'carries no sha256 digest'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'no sha256 digest for this artifact'
            $script:Failures[-1].Manual | Should -Not -Match 'GH_TOKEN'
            # Expired release artifact and no green master run.
            Set-LaScenario $digest
            $s = $script:laScenario
            $s.Artifacts['41124244236'] = @(New-LaArtifact 13010467600 $s.Commit $digest $true)
            $s.MasterRuns = @()
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'No live Windows \(msvc\) CI artifact'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'newer release with a live artifact'
            $script:Failures[-1].Manual | Should -Not -Match 'GH_TOKEN'
            # Download failed.
            Set-LaScenario $digest
            Mock Invoke-FileDownload { return $false }
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Artifact download failed'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'short-lived'
            $script:Failures[-1].Manual | Should -Not -Match 'GH_TOKEN'
            # An artifact that is not a zip (its digest matches, extraction fails).
            $badZip = Join-Path $TestDrive 'notazip.bin'
            [IO.File]::WriteAllText($badZip, 'not a zip')
            $digest = (Get-FileHash -LiteralPath $badZip -Algorithm SHA256).Hash.ToLowerInvariant()
            Set-LaScenario $digest
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $badZip -Destination $OutFile; return $true }
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'could not be extracted'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'layout is unexpected; check the CI run page \(https://github\.com/libarchive/libarchive/actions/runs/41124244236\)'
            $script:Failures[-1].Manual | Should -Not -Match 'GH_TOKEN'
            # Artifact without bsdcat.exe.
            $digest = New-LaFakeArtifact $script:laFakeZip @('bsdtar.exe', 'bsdcpio.exe', 'bsdunzip.exe')
            Set-LaScenario $digest
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $script:laFakeZip -Destination $OutFile; return $true }
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'The CI artifact has no bsdcat\.exe'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'layout is unexpected'
            $script:Failures[-1].Manual | Should -Not -Match 'GH_TOKEN'
            # Hashing a freshly extracted exe fails (a scanner holds it). Get-FileHash
            # is a function in 5.1, so the default mock computes real hashes itself.
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Mock Get-FileHash {
                $sha = [Security.Cryptography.SHA256]::Create()
                try {
                    $stream = [IO.File]::OpenRead($LiteralPath)
                    try { [pscustomobject]@{ Hash = (($sha.ComputeHash($stream) | ForEach-Object { $_.ToString('X2') }) -join '') } } finally { $stream.Dispose() }
                } finally { $sha.Dispose() }
            }
            Mock Get-FileHash { throw 'locked by antivirus' } -ParameterFilter { $LiteralPath -like '*_stage*inner*bsdtar.exe' }
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Could not hash bsdtar\.exe: locked by antivirus'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'Close programs that lock files in .*antivirus scanning the extracted files'
            $script:Failures[-1].Manual | Should -Not -Match 'GH_TOKEN'
            foreach ($name in $script:LibarchiveTools) { Test-Path -LiteralPath (Join-Path (Get-LaTopicDir $root) $name) | Should -BeFalse }
        }

        It 'says the previous build was left in place when the first backup move fails' {
            $root = Join-Path $TestDrive 'firstbackup'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $before = @{}
            foreach ($name in $script:LibarchiveTools) { $before[$name] = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash }
            # A scanner holds bsdtar.exe: its very backup move fails.
            Mock Move-Item {
                if ($Destination -like '*\bsdtar.exe.prev') { throw 'locked by scanner' }
                if ([IO.File]::Exists($Destination)) { [IO.File]::Delete($Destination) }
                [IO.File]::Move([string]$LiteralPath, [string]$Destination)
            }
            $script:LibarchiveBuild = $null
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.11'
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Could not install the tools: locked by scanner; the previous build was left in place\.$'
            $script:Failures[-1].Detail | Should -Not -Match 'nothing is installed'
            foreach ($name in $script:LibarchiveTools) {
                (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash | Should -Be $before[$name]
                Test-Path -LiteralPath (Join-Path $dir "$name.prev") | Should -BeFalse
            }
            (Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)).Version | Should -Be '3.8.10'
            $script:LibarchiveBuild.Version | Should -Be '3.8.10'
        }

        It 'names the reason per file when recovery cannot decide or act, with matching manual steps' {
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            # A marker that does not record bsdtar.exe: not recorded in .build.
            $root = Join-Path $TestDrive 'unrecorded'
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $target = Join-Path $dir $script:FileBsdtarExe
            Copy-Item -LiteralPath $target -Destination "$target.prev"
            $record = Join-Path $dir $script:FileLibarchiveBuild
            $m = Get-Content -Raw -LiteralPath $record | ConvertFrom-Json
            $m.Files.PSObject.Properties.Remove($script:FileBsdtarExe)
            [IO.File]::WriteAllText($record, ($m | ConvertTo-Json -Depth 4))
            $script:laCalls = @()
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'bsdtar\.exe\.prev \(not recorded in \.build\)'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'otherwise move the \.prev files out of the folder'
            $script:laCalls -match '/artifacts' | Should -HaveCount 0
            # The marker-matching .prev cannot be moved over its (newer) target.
            $root = Join-Path $TestDrive 'unmovable'
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $target = Join-Path $dir $script:FileBsdtarExe
            Copy-Item -LiteralPath $target -Destination "$target.prev"
            [IO.File]::WriteAllText($target, 'new unverified bytes')
            Mock Move-Item { } -ParameterFilter { $LiteralPath -like '*.prev' }
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'bsdtar\.exe\.prev \(could not be moved over its target\)'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'Close programs that lock files'
            Test-Path -LiteralPath "$target.prev" | Should -BeTrue
            # A .prev beside the target the marker vouches for cannot be deleted.
            $root = Join-Path $TestDrive 'undeletable'
            Set-LaScenario $digest
            Mock Move-Item {
                if ([IO.File]::Exists($Destination)) { [IO.File]::Delete($Destination) }
                [IO.File]::Move([string]$LiteralPath, [string]$Destination)
            }
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $target = Join-Path $dir $script:FileBsdtarExe
            Copy-Item -LiteralPath $target -Destination "$target.prev"
            Mock Remove-Item { foreach ($p in @($LiteralPath)) { if (Test-Path -LiteralPath $p -PathType Container) { [IO.Directory]::Delete($p, $true) } else { [IO.File]::Delete($p) } } }
            Mock Remove-Item { } -ParameterFilter { $LiteralPath -like '*.prev' }
            $script:laCalls = @()
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'bsdtar\.exe\.prev \(could not be removed\)'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'Close programs that lock files'
            Test-Path -LiteralPath "$target.prev" | Should -BeTrue
            $script:laCalls -match '/artifacts' | Should -HaveCount 0
            # A .prev that cannot be hashed: could not be read.
            $root = Join-Path $TestDrive 'unreadable'
            Set-LaScenario $digest
            Mock Move-Item {
                if ([IO.File]::Exists($Destination)) { [IO.File]::Delete($Destination) }
                [IO.File]::Move([string]$LiteralPath, [string]$Destination)
            }
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $target = Join-Path $dir $script:FileBsdtarExe
            Copy-Item -LiteralPath $target -Destination "$target.prev"
            Mock Test-LocalFileHash { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq $ExpectedHash }
            Mock Test-LocalFileHash { throw 'sharing violation' } -ParameterFilter { $Path -like '*.prev' }
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'bsdtar\.exe\.prev \(could not be read\)'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'Close programs that lock files'
        }

        It 'says nothing was installed when a fresh install fails at its first move-in' {
            $root = Join-Path $TestDrive 'firstmovein'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Mock Move-Item { throw 'locked by scanner' } -ParameterFilter { $LiteralPath -like '*_stage*' }
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Could not install the tools: locked by scanner; nothing was installed\.$'
            $script:Failures[-1].Detail | Should -Not -Match 'removed again'
            foreach ($name in $script:LibarchiveTools) { Test-Path -LiteralPath (Join-Path (Get-LaTopicDir $root) $name) | Should -BeFalse }
        }

        It 'blames the read-back, not the files, when .build.new cannot be read back' {
            $root = Join-Path $TestDrive 'readback'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            # The real reader, except that the fresh record never reads back.
            Mock Read-LibarchiveBuildMarker {
                if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
                try {
                    $m = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($Path, [Text.Encoding]::UTF8))
                    if (-not $m.Files -or [string]$m.Commit -notmatch '^[0-9a-f]{40}$') { return $null }
                    return $m
                } catch { return $null }
            }
            Mock Read-LibarchiveBuildMarker { $null } -ParameterFilter { $Path -like '*.build.new' }
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.11'
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Install not recorded: \.build could not be read back after writing; the previous build was restored'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'Check write access'
            $script:Failures[-1].Manual | Should -Not -Match 'changed after they were moved in'
            (Read-LibarchiveBuildMarker -Path (Join-Path (Get-LaTopicDir $root) $script:FileLibarchiveBuild)).Version | Should -Be '3.8.10'
        }

        It 'records a failed artifact URL or master lookup with the lookup steps' {
            $root = Join-Path $TestDrive 'lookupfails'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Mock Get-GitHubArtifactUrl { throw 'boom' }
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Could not get the artifact download URL: boom'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'GH_TOKEN'
            Should -Invoke Invoke-FileDownload -Times 0 -Exactly
            # Expired release artifact, nothing installed, and the master lookup fails.
            $root = Join-Path $TestDrive 'masterfail'
            Set-LaScenario $digest
            $s = $script:laScenario
            $s.Artifacts['41124244236'] = @(New-LaArtifact 13010467600 $s.Commit $digest $true)
            $s.FailMaster = $true
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'GitHub CI lookup failed for libarchive master runs: .*rate limit'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'GH_TOKEN'
            Should -Invoke Invoke-FileDownload -Times 0 -Exactly
        }

        It 'installs from a relative root after a location change' {
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Push-Location $TestDrive
            try {
                Install-LibarchiveTools -Root '.\\relative' | Should -BeTrue
                Test-Path -LiteralPath (Join-Path $TestDrive 'relative\content\04-etc\libarchive\bsdtar.exe') | Should -BeTrue
                (Read-LibarchiveBuildMarker -Path (Join-Path $TestDrive 'relative\content\04-etc\libarchive\.build')).Version | Should -Be '3.8.11'
            } finally {
                Pop-Location
            }
        }

        It 'rolls back to the previous build when a swap step fails' {
            $root = Join-Path $TestDrive 'rollback'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.10'
            Install-LibarchiveTools -Root $root | Out-Null
            $dir = Get-LaTopicDir $root
            $before = @{}
            foreach ($name in $script:LibarchiveTools) { $before[$name] = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash }
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest '3.8.11'
            # The mock fails only bsdcpio's move-in; every other move is a
            # real file move (a mock body cannot call the mocked cmdlet, so
            # it moves with .NET).
            $script:laFailMoveIn = Join-Path $dir 'bsdcpio.exe'
            Mock Move-Item {
                if ($Destination -eq $script:laFailMoveIn -and $LiteralPath -like '*_stage*') { throw 'locked by scanner' }
                if ([IO.File]::Exists($Destination)) { [IO.File]::Delete($Destination) }
                [IO.File]::Move([string]$LiteralPath, [string]$Destination)
            }
            $script:LibarchiveBuild = $null
            $script:VerifiedHashes = @{}
            Install-LibarchiveTools -Root $root | Should -BeFalse
            foreach ($name in $script:LibarchiveTools) {
                (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA256).Hash | Should -Be $before[$name]
                Test-Path -LiteralPath (Join-Path $dir "$name.prev") | Should -BeFalse
            }
            $script:Failures[-1].Detail | Should -Match 'Could not install the tools: locked by scanner; the previous build was restored\.$'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'Close programs that lock files'
            (Read-LibarchiveBuildMarker -Path (Join-Path $dir $script:FileLibarchiveBuild)).Version | Should -Be '3.8.10'
            $script:LibarchiveBuild.Version | Should -Be '3.8.10'
        }

        It 'drops a partial download left by another artifact before installing' {
            $root = Join-Path $TestDrive 'partial'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            $stageRoot = Join-Path (Join-Path $root $script:DirTools) $script:DirLibarchive
            $stale = Join-Path $stageRoot 'artifact.zip.partial'
            Initialize-Directory -Path $stageRoot
            [IO.File]::WriteAllText($stale, 'stale bytes from another artifact')
            # The download itself must not see the stale partial to resume.
            $script:laPartialSeenAtDownload = $null
            Mock Invoke-FileDownload {
                $script:laPartialSeenAtDownload = Test-Path -LiteralPath "$OutFile.partial"
                Copy-Item -LiteralPath $script:laFakeZip -Destination $OutFile
                return $true
            }
            Install-LibarchiveTools -Root $root | Should -BeTrue
            $script:laPartialSeenAtDownload | Should -BeFalse
            Test-Path -LiteralPath $stale | Should -BeFalse
        }

        It 'fails the lookup instead of falling back to master or keeping the build when GitHub errors' {
            $root = Join-Path $TestDrive 'lookup'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            $s = $script:laScenario
            $s.FailLookups = $true
            $s.MasterRuns = @((New-LaRun 500 '4444444444444444444444444444444444444444' 'success'))
            $s.Artifacts['500'] = @(New-LaArtifact 900 '4444444444444444444444444444444444444444' $digest $false)
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'GitHub CI lookup failed for libarchive 3\.8\.11: .*rate limit'
            $script:laCalls -match 'ci\.yml/runs' | Should -HaveCount 0
            Should -Invoke Invoke-FileDownload -Times 0 -Exactly
            # The same error with an older build installed is still a failure, not "kept".
            $s.FailLookups = $false
            Install-LibarchiveTools -Root $root | Should -BeTrue
            Set-LaScenario $digest '3.8.12'
            $script:laScenario.FailLookups = $true
            Install-LibarchiveTools -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'GitHub CI lookup failed for libarchive 3\.8\.12'
            $script:Results[-1].Detail | Should -Not -Match 'kept'
            (Read-LibarchiveBuildMarker -Path (Join-Path (Get-LaTopicDir $root) $script:FileLibarchiveBuild)).Version | Should -Be '3.8.11'
        }

        It 'installs nothing under -WhatIf and makes no lookups' {
            $root = Join-Path $TestDrive 'whatif'
            Install-LibarchiveTools -Root $root -WhatIf | Should -BeTrue
            Test-Path -LiteralPath $root | Should -BeFalse
            Should -Invoke Invoke-GitHubApiJson -Times 0 -Exactly
            $script:Results.Count | Should -Be 0
        }

        It 'resolves a lightweight tag without the dereference call' {
            $root = Join-Path $TestDrive 'lightweight'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            $script:laScenario.RefType = 'commit'
            Install-LibarchiveTools -Root $root | Should -BeTrue
            $script:laCalls -match '/git/tags/' | Should -HaveCount 0
        }

        It 'fails with manual steps when the release lookup cannot answer' {
            Mock Invoke-GitHubApiJson { throw 'offline' }
            Install-LibarchiveTools -Root (Join-Path $TestDrive 'offline') | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'release lookup failed'
            ($script:Failures[-1].Manual -join "`n") | Should -Match 'tar\.exe'
        }

        It 'documents the verified build and the source line in the sheet and the content blocks' {
            $root = Join-Path $TestDrive 'readme'
            $digest = New-LaFakeArtifact $script:laFakeZip $script:LibarchiveTools
            Set-LaScenario $digest
            Install-LibarchiveTools -Root $root | Out-Null
            $text = Get-LibarchiveReadmeText -RunStartedUtc '2026-11-30 00:00 UTC' -WrittenUtc '2026-11-30 00:00 UTC'
            $text | Should -Match 'Package:\s+libarchive tools'
            $text | Should -Match '-xf image\.iso boot/grub/grub\.cfg'
            $text | Should -Match 'opens gzip,\s+bzip2, xz, lzma, and zstd streams'
            $text | Should -Match 'decompresses gzip, bzip2, xz, lzma, and zstd streams'
            $text | Should -Not -Match 'boot\\grub'
            $text | Should -Match 'Version:\s+3\.8\.11'
            $text | Should -Match 'release CI build, unsigned'
            $text.Contains('https://github.com/libarchive/libarchive/actions/runs/41124244236') | Should -BeTrue
            $text.Contains($script:FileBsdtarExe) | Should -BeTrue
            $text | Should -Match 'vcruntime140\.dll'
            $text.Contains('..\vcredist\vc_redist.x64.exe') | Should -BeTrue
            $text | Should -Match 'cannot run in WinPE'
            $text | Should -Match 'bsdtar\.exe -xf image\.iso'
            $text | Should -Not -Match '\{HEADER\}'
            $blocks = Get-LibarchiveContentBlocks -Root $root
            foreach ($name in $script:LibarchiveTools) { $blocks.Contains('04-etc\libarchive\' + $name) | Should -BeTrue }
            ([regex]::Matches($blocks, 'SHA-256 \(verified this run\)')).Count | Should -Be 4
            $blocks | Should -Match 'Re-verify: GitHub publishes the CI artifact digest'
        }

        It 'labels leftover files as not verified and an empty folder as not present' {
            $root = Join-Path $TestDrive 'unverified'
            $dir = Get-LaTopicDir $root
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $dir $script:FileBsdtarExe) -Value 'leftover' -NoNewline
            $text = Get-LibarchiveReadmeText -RunStartedUtc 'x' -WrittenUtc 'y'
            $text | Should -Match 'Version:\s+not verified this run'
            $blocks = Get-LibarchiveContentBlocks -Root $root
            $blocks | Should -Match 'libarchive bsdtar\.exe \(present, not verified this run\)'
            $blocks | Should -Not -Match 'not present'
            (Get-LibarchiveContentBlocks -Root (Join-Path $TestDrive 'empty')) | Should -Match 'libarchive tools \(not present\)'
        }
    }

    Context 'vcredist' {
        It 'defines the permalink constants and wires both rows' {
            Reset-State
            $script:DirVcRedist | Should -Be 'vcredist'
            $script:VcRedistUrlBase | Should -Be 'https://aka.ms/vc14/'
            $script:FileVcRedistX64 | Should -Be 'vc_redist.x64.exe'
            $script:FileVcRedistX86 | Should -Be 'vc_redist.x86.exe'
            $rows = @(Get-RecoveryCatalog | Where-Object { $_.Category -eq '04-etc\vcredist' })
            $rows.Count | Should -Be 2
            foreach ($row in $rows) {
                $row.HashKind | Should -Be 'Redirect'
                $row.Hash | Should -Be ''
                $row.Url | Should -Be ($script:VcRedistUrlBase + $row.FileName)
                $row.Signer | Should -Be 'CN=Microsoft Corporation'
                $row.SignerIssuer | Should -Be 'CN=Microsoft Code Signing PCA'
                $row.Check | Should -Match 'aka\.ms/vc14/'
            }
            (@($rows.FileName) -join ',') | Should -Be 'vc_redist.x64.exe,vc_redist.x86.exe'
            (Format-IsoReadmeEntry $rows[0] (Join-Path $TestDrive 'none')) | Should -Match 'Re-verify: Microsoft publishes the SHA-256 in the permalink redirect'
            (Get-TopicReadmeMeta -Topic 'vcredist').Version | Should -Be 'not verified this run'
        }

        It 'reads the SHA-256 from the permalink redirect and accepts only a Microsoft download URL' {
            Reset-State
            $final = 'https://download.visualstudio.microsoft.com/download/pr/78d061c5-9ef3-42ab-98ed-3309d1095dc4/9C02C9ED120F671B900E6B9471D890E3B2414117A7E53F4AE2E855466FA2B7C9/VC_redist.x64.exe'
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = $final; StdErr = '' } }
            $resolved = Get-RedirectExpectedHash -Name 'vc' -Url 'https://aka.ms/vc14/vc_redist.x64.exe' -FileName 'VC_redist.x64.exe' -Manual @('x')
            $resolved.Hash | Should -Be '9c02c9ed120f671b900e6b9471d890e3b2414117a7e53f4ae2e855466fa2b7c9'
            $resolved.Url | Should -Be $final
            Should -Invoke Invoke-Cli -Times 1 -Exactly -ParameterFilter { $Arguments -contains '-I' -and $Arguments -contains '%{url_effective}' -and $Arguments -contains 'https://aka.ms/vc14/vc_redist.x64.exe' }
            # A hash segment on another host, over plain http, or absent is refused.
            foreach ($bad in @('https://evil.invalid/download/pr/id/9C02C9ED120F671B900E6B9471D890E3B2414117A7E53F4AE2E855466FA2B7C9/VC_redist.x64.exe', 'http://download.visualstudio.microsoft.com/download/pr/id/9C02C9ED120F671B900E6B9471D890E3B2414117A7E53F4AE2E855466FA2B7C9/VC_redist.x64.exe', 'https://download.visualstudio.microsoft.com/download/pr/id/VC_redist.x64.exe')) {
                Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = $bad; StdErr = '' } }
                Get-RedirectExpectedHash -Name 'vc' -Url 'https://aka.ms/vc14/vc_redist.x64.exe' -FileName 'VC_redist.x64.exe' -Manual @('x') | Should -BeNullOrEmpty
                $script:Failures[-1].Detail | Should -Match 'not a Microsoft download URL carrying a SHA-256'
            }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 6; StdOut = ''; StdErr = 'could not resolve' } }
            Get-RedirectExpectedHash -Name 'vc' -Url 'https://aka.ms/vc14/vc_redist.x64.exe' -FileName 'VC_redist.x64.exe' -Manual @('x') | Should -BeNullOrEmpty
            $script:Failures[-1].Detail | Should -Match 'curl exit 6'
            # A different (also Microsoft-signed) file behind the permalink is refused too.
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = 'https://download.visualstudio.microsoft.com/download/pr/id/9C02C9ED120F671B900E6B9471D890E3B2414117A7E53F4AE2E855466FA2B7C9/VC_redist.x86.exe'; StdErr = '' } }
            Get-RedirectExpectedHash -Name 'vc' -Url 'https://aka.ms/vc14/vc_redist.x64.exe' -FileName 'VC_redist.x64.exe' -Manual @('x') | Should -BeNullOrEmpty
            $script:Failures[-1].Detail | Should -Match 'names VC_redist\.x86\.exe, not VC_redist\.x64\.exe'
        }

        It 'describes a signature by status, signer, and issuer' {
            $signed = Get-FileSignature -Path (Join-Path $PSHOME 'powershell.exe') -Signer 'CN=Microsoft Windows'
            $signed.Name | Should -Be 'powershell.exe'
            $signed.Status | Should -Be 'Valid'
            $signed.Subject | Should -Match '^CN=Microsoft Windows'
            $signed.Issuer | Should -Match '^CN=Microsoft'
            $signed.SignedBy | Should -BeTrue
            $signed.FileVersion | Should -Match '^\d+'
            # The prefix checks tell this binary's signer and issuer apart from another one.
            (Get-FileSignature -Path (Join-Path $PSHOME 'powershell.exe') -Signer 'CN=Microsoft Corporation').SignedBy | Should -BeFalse
            (Get-FileSignature -Path (Join-Path $PSHOME 'powershell.exe') -Signer 'CN=Microsoft Windows' -Issuer 'CN=No Such PCA').SignedBy | Should -BeFalse
            $plain = Join-Path $TestDrive 'plain.exe'
            [IO.File]::WriteAllText($plain, 'not a signed binary')
            $unsigned = Get-FileSignature -Path $plain -Signer 'CN=Microsoft Corporation'
            $unsigned.Subject | Should -Be ''
            $unsigned.SignedBy | Should -BeFalse
            $unsigned.Status | Should -Not -Be 'Valid'
            (Get-FileSignature -Path (Join-Path $TestDrive 'missing.exe') -Signer 'CN=Microsoft Corporation').SignedBy | Should -BeFalse
            # The right names on a certificate Windows does not trust do not count.
            Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'NotTrusted'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            $untrusted = Get-FileSignature -Path $plain -Signer 'CN=Microsoft Corporation' -Issuer 'CN=Microsoft Code Signing PCA'
            $untrusted.SignedBy | Should -BeFalse
            $untrusted.Issuer | Should -Match '^CN=Microsoft Code Signing PCA'
        }

        It 'downloads a Redirect row from the resolved URL against the redirect hash and records its signature' {
            Reset-State
            $root = Join-Path $TestDrive 'vcr'
            $payload = Join-Path $TestDrive 'fake-redist.exe'
            [IO.File]::WriteAllText($payload, 'fake redistributable')
            $hash = (Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash.ToLowerInvariant()
            $finalUrl = 'https://download.visualstudio.microsoft.com/download/pr/id/' + $hash.ToUpperInvariant() + '/VC_redist.x64.exe'
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = $finalUrl; StdErr = '' } }
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $payload -Destination $OutFile; return $true }
            Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'; Issuer = 'CN=Microsoft Code Signing PCA 2024,O=Microsoft Corporation,C=US' } } }
            $row = Get-RecoveryCatalog | Where-Object { $_.FileName -eq $script:FileVcRedistX64 } | Select-Object -First 1
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            $out = Join-Path (Join-Path (Join-Path $root 'content') '04-etc\vcredist') $script:FileVcRedistX64
            Test-Path -LiteralPath $out | Should -BeTrue
            # The download came from the exact URL the hash was read from, not the permalink.
            Should -Invoke Invoke-FileDownload -Times 1 -Exactly -ParameterFilter { $Url -eq $finalUrl }
            $script:VerifiedHashes[$out] | Should -Be $hash
            $script:SignedFiles[$out].Name | Should -Be $script:FileVcRedistX64
            $script:SignedFiles[$out].Status | Should -Be 'Valid'
            $script:SignedFiles[$out].Issuer | Should -Match '^CN=Microsoft Code Signing PCA'
            $script:Results[-1].Status | Should -Be 'Downloaded'
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $hash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            # A second run skips on the hash and still records the signature.
            $script:Results = @()
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            $script:Results[-1].Status | Should -Be 'Skipped'
            $script:SignedFiles[$out].Name | Should -Be $script:FileVcRedistX64
        }

        It 'removes the file, drops its result, and fails the row when the signature is not Microsoft''s' {
            $root = Join-Path $TestDrive 'vcr-evil'
            $payload = Join-Path $TestDrive 'fake-evil.exe'
            [IO.File]::WriteAllText($payload, 'someone else')
            $hash = (Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash.ToLowerInvariant()
            $finalUrl = 'https://download.visualstudio.microsoft.com/download/pr/id/' + $hash + '/VC_redist.x64.exe'
            $row = Get-RecoveryCatalog | Where-Object { $_.FileName -eq $script:FileVcRedistX64 } | Select-Object -First 1
            $out = Join-Path (Join-Path (Join-Path $root 'content') '04-etc\vcredist') $script:FileVcRedistX64
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = $finalUrl; StdErr = '' } }
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $payload -Destination $OutFile; return $true }
            # Another signer.
            Reset-State
            Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Evil Corp'; Issuer = 'CN=Evil PCA' } } }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            $script:VerifiedHashes.ContainsKey($out) | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'does not carry a valid CN=Microsoft Corporation signature issued by CN=Microsoft Code Signing PCA \(Authenticode Valid: CN=Evil Corp'
            @($script:Results | Where-Object { $_.Name -eq $row.Name -and $_.Status -in @('Downloaded', 'Skipped') }).Count | Should -Be 0
            # Microsoft's names on a certificate chain Windows does not trust.
            Reset-State
            Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'NotTrusted'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Authenticode NotTrusted: CN=Microsoft Corporation'
            @($script:Results | Where-Object { $_.Name -eq $row.Name -and $_.Status -in @('Downloaded', 'Skipped') }).Count | Should -Be 0
            # A signed file that was altered afterwards.
            Reset-State
            Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'HashMismatch'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Authenticode HashMismatch'
            Test-Path -LiteralPath $out | Should -BeFalse
            # A file already on disk that matches the hash but not the signature: removed, its Skipped entry dropped.
            Reset-State
            New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
            Copy-Item -LiteralPath $payload -Destination $out
            Mock Invoke-FileDownload { throw 'must not download' }
            Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'NotTrusted'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            @($script:Results | Where-Object { $_.Name -eq $row.Name -and $_.Status -in @('Downloaded', 'Skipped') }).Count | Should -Be 0
            $script:Failures[-1].Detail | Should -Match 'Authenticode NotTrusted: CN=Microsoft Corporation'
        }

        It 'keeps the previous build until a new one verifies, and repairs an interrupted update' {
            Reset-State
            $root = Join-Path $TestDrive 'vcr-roll'
            $out = Join-Path (Join-Path (Join-Path $root 'content') '04-etc\vcredist') $script:FileVcRedistX64
            $row = Get-RecoveryCatalog | Where-Object { $_.FileName -eq $script:FileVcRedistX64 } | Select-Object -First 1
            $old = Join-Path $TestDrive 'old-build.exe'
            $new = Join-Path $TestDrive 'new-build.exe'
            [IO.File]::WriteAllText($old, 'old build')
            [IO.File]::WriteAllText($new, 'new build')
            $oldHash = (Get-FileHash -LiteralPath $old -Algorithm SHA256).Hash.ToLowerInvariant()
            $newHash = (Get-FileHash -LiteralPath $new -Algorithm SHA256).Hash.ToLowerInvariant()
            $urlFor = { param($h) 'https://download.visualstudio.microsoft.com/download/pr/id/' + $h.ToUpperInvariant() + '/VC_redist.x64.exe' }
            $msSig = { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            $hashOf = { (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant() }
            Mock Get-AuthenticodeSignature $msSig
            # The old build is installed and recorded.
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $oldHash); StdErr = '' } }
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $old -Destination $OutFile; return $true }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            (& $hashOf) | Should -Be $oldHash
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            # A new build is published but its download fails: the old build stays, the stale partial goes.
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $newHash); StdErr = '' } }
            [IO.File]::WriteAllText("$out.partial", 'stale partial of the old build')
            Mock Invoke-FileDownload { return $false }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            Test-Path -LiteralPath "$out.partial" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            $script:Failures[-1].Name | Should -Be $row.Name
            # The new build downloads but is not signed by Microsoft: the old build is put back.
            Reset-State
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $new -Destination $OutFile; return $true }
            # The old build in place is genuine; only the new download is not.
            Mock Get-AuthenticodeSignature {
                param($LiteralPath)
                if ((Get-FileHash -LiteralPath $LiteralPath -Algorithm SHA256).Hash -eq $oldHash.ToUpperInvariant()) { & $msSig } else { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Evil Corp'; Issuer = 'CN=Evil PCA' } } }
            }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            # The new build verifies: it replaces the old one and the marker follows.
            Reset-State
            Mock Get-AuthenticodeSignature $msSig
            # The record is written while the previous build is still .prev.
            $real = ${function:Set-ResolvedMarker}
            $script:prevSeenAtRecord = $null
            Mock Set-ResolvedMarker { param($OutFile, $Hash) $script:prevSeenAtRecord = Test-Path -LiteralPath "$OutFile.prev"; return (& $real -OutFile $OutFile -Hash $Hash) }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            $script:prevSeenAtRecord | Should -BeTrue
            (& $hashOf) | Should -Be $newHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $newHash
            # Interrupted after the move-aside: the .prev goes back before anything else, even when the lookup then fails.
            Remove-Item -LiteralPath $out, "$out.resolved" -Force
            Copy-Item -LiteralPath $old -Destination "$out.prev"
            [IO.File]::WriteAllText("$out.resolved.prev", $oldHash)
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 6; StdOut = ''; StdErr = 'offline' } }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            # Interrupted between recording the new build and the cleanup: that build is good, the .prev goes.
            Copy-Item -LiteralPath $old -Destination "$out.prev"
            Copy-Item -LiteralPath $new -Destination $out
            [IO.File]::WriteAllText("$out.resolved", $newHash)
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $newHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            # The previous build cannot be moved aside: it is left in place and nothing is downloaded.
            Reset-State
            Copy-Item -LiteralPath $old -Destination $out -Force
            [IO.File]::WriteAllText("$out.resolved", $oldHash)
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $newHash); StdErr = '' } }
            Mock Move-Item { if ([IO.File]::Exists($Destination)) { [IO.File]::Delete($Destination) }; [IO.File]::Move([string]$LiteralPath, [string]$Destination) }
            $script:lockAside = $true
            Mock Move-Item { throw 'locked by scanner' } -ParameterFilter { $script:lockAside -and $Destination -eq "$out.prev" }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Could not prepare the update of .*locked by scanner; the file in place was left as is'
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
            # The lock is gone but the new build's download fails: the old build, still recorded, stays.
            $script:lockAside = $false
            Mock Invoke-FileDownload { return $false }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
            # Under -WhatIf nothing is moved, recorded, or downloaded.
            Reset-State
            Save-CatalogRow -Row $row -Root $root -WhatIf | Should -BeTrue
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
            $script:Failures.Count | Should -Be 0
        }

        It 'recovers, or stops without losing the previous build, when an interrupted update left an unverified file in place' {
            Reset-State
            $root = Join-Path $TestDrive 'vcr-unverified'
            $out = Join-Path (Join-Path (Join-Path $root 'content') '04-etc\vcredist') $script:FileVcRedistX64
            $row = Get-RecoveryCatalog | Where-Object { $_.FileName -eq $script:FileVcRedistX64 } | Select-Object -First 1
            $old = Join-Path $TestDrive 'old2.exe'
            $junk = Join-Path $TestDrive 'junk.exe'
            [IO.File]::WriteAllText($old, 'old build')
            [IO.File]::WriteAllText($junk, 'unverified download')
            $oldHash = (Get-FileHash -LiteralPath $old -Algorithm SHA256).Hash.ToLowerInvariant()
            $junkHash = (Get-FileHash -LiteralPath $junk -Algorithm SHA256).Hash.ToLowerInvariant()
            $hashOf = { (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant() }
            $msSig = { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            Mock Get-AuthenticodeSignature $msSig
            New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
            Copy-Item -LiteralPath $junk -Destination $out
            Copy-Item -LiteralPath $old -Destination "$out.prev"
            # The unverified file is locked (held open here): the row fails before any network
            # call, the .prev stays, and nothing vouches for the file in place.
            Mock Invoke-Cli { throw 'must not resolve' }
            $lock = [IO.File]::Open($out, [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
            try {
                Save-CatalogRow -Row $row -Root $root | Should -BeFalse
                Test-Path -LiteralPath $out | Should -BeTrue
                Test-Path -LiteralPath "$out.prev" | Should -BeTrue
                Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
                $script:Failures[-1].Detail | Should -Match 'Could not recover the previous build: the unverified file in place could not be removed'
            } finally {
                $lock.Dispose()
            }
            # The lock is gone: the next run puts the old build back and records it.
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = ('https://download.visualstudio.microsoft.com/download/pr/id/' + $oldHash.ToUpperInvariant() + '/VC_redist.x64.exe'); StdErr = '' } }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            # A damaged or foreign file in place is not kept as a previous build: it goes, as before.
            Reset-State
            Copy-Item -LiteralPath $junk -Destination $out -Force
            Remove-Item -LiteralPath "$out.resolved" -Force
            Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'HashMismatch'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            Mock Invoke-FileDownload { return $false }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
            # A rejected file that cannot be removed is reported as still present.
            Reset-State
            Copy-Item -LiteralPath $junk -Destination $out -Force
            Remove-Item -LiteralPath "$out.resolved" -Force -ErrorAction SilentlyContinue
            Mock Remove-Item { } -ParameterFilter { $LiteralPath -eq $out }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = ('https://download.visualstudio.microsoft.com/download/pr/id/' + $junkHash.ToUpperInvariant() + '/VC_redist.x64.exe'); StdErr = '' } }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'it could not be removed because a program locks it, so delete it by hand'
            Test-Path -LiteralPath $out | Should -BeTrue
        }

        It 'records a restored previous build only from the record kept with it, and survives a marker it cannot write' {
            Reset-State
            $root = Join-Path $TestDrive 'vcr-sigmarker'
            $out = Join-Path (Join-Path (Join-Path $root 'content') '04-etc\vcredist') $script:FileVcRedistX64
            $row = Get-RecoveryCatalog | Where-Object { $_.FileName -eq $script:FileVcRedistX64 } | Select-Object -First 1
            $old = Join-Path $TestDrive 'old3.exe'
            [IO.File]::WriteAllText($old, 'old build')
            $oldHash = (Get-FileHash -LiteralPath $old -Algorithm SHA256).Hash.ToLowerInvariant()
            $newHash = 'ab' * 32
            $hashOf = { (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant() }
            $msSig = { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            $badSig = { [pscustomobject]@{ Status = 'HashMismatch'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            $urlFor = { param($h) 'https://download.visualstudio.microsoft.com/download/pr/id/' + $h.ToUpperInvariant() + '/VC_redist.x64.exe' }
            Mock Get-AuthenticodeSignature $msSig
            New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
            Copy-Item -LiteralPath $old -Destination $out
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $oldHash); StdErr = '' } }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            # Startup recovery puts a .prev back but does not record it when no record of it survived.
            Remove-Item -LiteralPath $out, "$out.resolved" -Force
            Copy-Item -LiteralPath $old -Destination "$out.prev"
            Mock Get-AuthenticodeSignature $badSig
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 6; StdOut = ''; StdErr = 'offline' } }
            Mock Write-Detail { $script:details += $Text }
            $script:details = @()
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
            ($script:details -join "`n") | Should -Match 'Put the previous build back from \.prev; no record of it survived, so it is not kept as the previous build'
            # A saved record that describes another file is no record: the restored build is not kept, and the record goes.
            Reset-State
            Copy-Item -LiteralPath $old -Destination "$out.prev"
            [IO.File]::WriteAllText("$out.resolved.prev", ('ef' * 32))
            Mock Get-AuthenticodeSignature $msSig
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $newHash); StdErr = '' } }
            $script:details = @()
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
            ($script:details -join "`n") | Should -Match 'Put the previous build back from \.prev; no record of it survived'
            # A saved record whose file cannot be read this run is kept, not dropped as a mismatch.
            Reset-State
            $realHash = ${function:Get-LocalSha256}
            Copy-Item -LiteralPath $old -Destination "$out.prev"
            [IO.File]::WriteAllText("$out.resolved.prev", $oldHash)
            Mock Get-AuthenticodeSignature $msSig
            Mock Get-LocalSha256 { return '' }
            $script:details = @()
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            (Get-Content -Raw -LiteralPath "$out.resolved.prev").Trim() | Should -Be $oldHash
            ($script:details -join "`n") | Should -Match 'could not be checked this run and is kept'
            Mock Get-LocalSha256 { param($Path) return (& $realHash -Path $Path) }
            # A saved record that cannot be read is unknown, not absent: it is kept and nothing is deleted for it.
            Reset-State
            Copy-Item -LiteralPath $old -Destination "$out.prev"
            Remove-Item -LiteralPath "$out.resolved", "$out.resolved.prev" -Force -ErrorAction SilentlyContinue
            New-Item -ItemType Directory -Path "$out.resolved.prev" | Out-Null
            $script:details = @()
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.resolved.prev" -PathType Container | Should -BeTrue
            ($script:details -join "`n") | Should -Match 'its saved record \(\.resolved\.prev\) could not be read this run and is kept'
            $script:Failures.Count | Should -Be 1
            $script:Failures[-1].Detail | Should -Match 'Could not read the signature or record of the file in place'
            Remove-Item -LiteralPath "$out.resolved.prev" -Recurse -Force
            # The same for an unreadable marker beside the build in place: the build and the marker stay.
            Reset-State
            Copy-Item -LiteralPath $old -Destination $out
            Remove-Item -LiteralPath "$out.resolved", "$out.resolved.prev" -Force -ErrorAction SilentlyContinue
            New-Item -ItemType Directory -Path "$out.resolved" | Out-Null
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.resolved" -PathType Container | Should -BeTrue
            $script:Failures.Count | Should -Be 1
            Remove-Item -LiteralPath "$out.resolved" -Recurse -Force
            # A file that cannot be hashed is not stale: it and its records stay, and the row fails.
            $sha256Of = { param($p) ([BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash([IO.File]::ReadAllBytes([string]$p))) -replace '-', '').ToLowerInvariant() }
            Mock Get-FileHash { param($LiteralPath, $Algorithm) [pscustomobject]@{ Hash = (& $sha256Of $LiteralPath) } }
            Mock Get-FileHash { throw 'locked' } -ParameterFilter { $script:blockHash -and $LiteralPath -eq $out }
            Reset-State
            Copy-Item -LiteralPath $old -Destination $out
            [IO.File]::WriteAllText("$out.resolved", $oldHash)
            [IO.File]::WriteAllText("$out.resolved.prev", ('ef' * 32))
            $script:blockHash = $true
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            $script:blockHash = $false
            (& $hashOf) | Should -Be $oldHash
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            (Get-Content -Raw -LiteralPath "$out.resolved.prev").Trim() | Should -Be ('ef' * 32)
            $script:Failures.Count | Should -Be 1
            $script:Failures[-1].Detail | Should -Match 'The file in place \(vc_redist\.x64\.exe\) could not be read; it was left as is\.'
            # The same next to a .prev: the build in place, the .prev and the records all stay.
            Reset-State
            Copy-Item -LiteralPath $old -Destination "$out.prev"
            $script:blockHash = $true
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            $script:blockHash = $false
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeTrue
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            $script:Failures.Count | Should -Be 1
            $script:Failures[-1].Detail | Should -Match 'Could not read the record or the file in place next to \.prev'
            # And next to a .prev with an unreadable marker: nothing is judged, nothing is touched.
            Remove-Item -LiteralPath "$out.resolved" -Force
            New-Item -ItemType Directory -Path "$out.resolved" | Out-Null
            $script:blockHash = $false
            Reset-State
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeTrue
            Test-Path -LiteralPath "$out.resolved" -PathType Container | Should -BeTrue
            $script:Failures.Count | Should -Be 1
            Remove-Item -LiteralPath "$out.resolved" -Recurse -Force
            Remove-Item -LiteralPath "$out.resolved.prev", "$out.prev" -Force -ErrorAction SilentlyContinue
            # A signature check that cannot run is unknown: the build and its records stay, and the row fails.
            Reset-State
            Copy-Item -LiteralPath $old -Destination $out
            [IO.File]::WriteAllText("$out.resolved", $oldHash)
            [IO.File]::WriteAllText("$out.resolved.prev", $oldHash)
            Mock Get-AuthenticodeSignature { throw 'locked' }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            (Get-Content -Raw -LiteralPath "$out.resolved.prev").Trim() | Should -Be $oldHash
            $script:Failures.Count | Should -Be 1
            $script:Failures[-1].Detail | Should -Match 'Could not read the signature or record of the file in place'
            # The same on a build that already matches the published hash: it and its record stay, uncounted.
            Remove-Item -LiteralPath "$out.resolved.prev" -Force
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $oldHash); StdErr = '' } }
            Reset-State
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            @($script:Results | Where-Object { $_.Name -eq $row.Name -and $_.Status -ne 'Failed' }).Count | Should -Be 0
            $script:Failures.Count | Should -Be 1
            $script:Failures[-1].Detail | Should -Match 'The signature of the file in place \(vc_redist\.x64\.exe\) could not be checked this run; it was left as is\.'
            # A download nobody vouched for still goes.
            Remove-Item -LiteralPath $out, "$out.resolved" -Force
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $old -Destination $OutFile; return $true }
            Reset-State
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            $script:Failures.Count | Should -Be 1
            $script:Failures[-1].Detail | Should -Match 'The signature of the downloaded file could not be checked'
            $script:Failures[-1].Detail | Should -Match 'could not be checked \(locked\); it was removed'
            $script:Failures[-1].Detail | Should -Not -Match 'Authenticode UnknownError'
            # A check that returns nothing names that, not empty brackets.
            Reset-State
            Mock Get-AuthenticodeSignature { }
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $old -Destination $OutFile; return $true }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'could not be checked \(Get-AuthenticodeSignature returned no result\); it was removed'
            $script:Failures[-1].Detail | Should -Not -Match '\(\)'
            Mock Invoke-FileDownload { return $false }
            # The rollback after a failed update puts the recorded old build back with its record.
            Reset-State
            Copy-Item -LiteralPath $old -Destination $out
            [IO.File]::WriteAllText("$out.resolved", $oldHash)
            Mock Get-AuthenticodeSignature $msSig
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $oldHash); StdErr = '' } }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            $script:sigOk = $true
            Mock Get-AuthenticodeSignature { if ($script:sigOk) { & $msSig } else { & $badSig } }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $newHash); StdErr = '' } }
            Mock Invoke-FileDownload { $script:sigOk = $false; return $false }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
            # A .prev that cannot be moved back: the row fails, .prev and its record stay, nothing is vouched for.
            Reset-State
            Remove-Item -LiteralPath $out, "$out.resolved" -Force
            Copy-Item -LiteralPath $old -Destination "$out.prev"
            [IO.File]::WriteAllText("$out.resolved.prev", $oldHash)
            Mock Move-Item { if ([IO.File]::Exists($Destination)) { [IO.File]::Delete($Destination) }; [IO.File]::Move([string]$LiteralPath, [string]$Destination) }
            $script:lockPrevMove = $true
            Mock Move-Item { throw 'locked' } -ParameterFilter { $script:lockPrevMove -and $LiteralPath -eq "$out.prev" }
            Mock Invoke-Cli { throw 'must not resolve' }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'Could not recover the previous build: .*\.prev could not be moved back \(locked\)'
            Test-Path -LiteralPath "$out.prev" | Should -BeTrue
            Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeTrue
            $script:lockPrevMove = $false
            # The verified build is in place but the leftover .prev cannot be removed: said so, with the reason.
            Reset-State
            Copy-Item -LiteralPath $old -Destination $out
            [IO.File]::WriteAllText("$out.resolved", $oldHash)
            Mock Move-Item { if ([IO.File]::Exists($Destination)) { [IO.File]::Delete($Destination) }; [IO.File]::Move([string]$LiteralPath, [string]$Destination) }
            Mock Remove-Item { foreach ($p in @($LiteralPath)) { if (Test-Path -LiteralPath $p -PathType Container) { [IO.Directory]::Delete($p, $true) } else { [IO.File]::Delete($p) } } }
            $script:lockPrevRemove = $true
            Mock Remove-Item { throw 'locked' } -ParameterFilter { $script:lockPrevRemove -and $LiteralPath -eq "$out.prev" }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'The verified build is in place, but the leftover .*\.prev could not be removed \(locked\)'
            Test-Path -LiteralPath "$out.prev" | Should -BeTrue
            (& $hashOf) | Should -Be $oldHash
            $script:lockPrevRemove = $false
            # A Microsoft-signed file without a record is not kept as the previous build either.
            Reset-State
            Remove-Item -LiteralPath "$out.resolved", "$out.resolved.prev", "$out.prev" -Force -ErrorAction SilentlyContinue
            Mock Get-AuthenticodeSignature $msSig
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $newHash); StdErr = '' } }
            Mock Invoke-FileDownload { return $false }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            # A marker that cannot be written is bookkeeping, not a failure.
            Reset-State
            $script:sigOk = $true
            Copy-Item -LiteralPath $old -Destination $out
            New-Item -ItemType Directory -Path "$out.resolved" | Out-Null
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $oldHash); StdErr = '' } }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            $script:Results[-1].Status | Should -Be 'Skipped'
            $script:Failures.Count | Should -Be 0
            Test-Path -LiteralPath "$out.resolved" -PathType Container | Should -BeTrue
            Remove-Item -LiteralPath "$out.resolved" -Recurse -Force
            # Under -WhatIf an unsigned file in place is neither judged nor touched.
            Reset-State
            Mock Get-AuthenticodeSignature $badSig
            Save-CatalogRow -Row $row -Root $root -WhatIf | Should -BeTrue
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
            $script:Failures.Count | Should -Be 0
        }

        It 'keeps the previous build and its record when a failed update cannot be rolled back' {
            Reset-State
            $root = Join-Path $TestDrive 'vcr-rollback-lock'
            $out = Join-Path (Join-Path (Join-Path $root 'content') '04-etc\vcredist') $script:FileVcRedistX64
            $row = Get-RecoveryCatalog | Where-Object { $_.FileName -eq $script:FileVcRedistX64 } | Select-Object -First 1
            $old = Join-Path $TestDrive 'old4.exe'
            [IO.File]::WriteAllText($old, 'old build')
            $oldHash = (Get-FileHash -LiteralPath $old -Algorithm SHA256).Hash.ToLowerInvariant()
            $hashOf = { (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant() }
            $urlFor = { param($h) 'https://download.visualstudio.microsoft.com/download/pr/id/' + $h.ToUpperInvariant() + '/VC_redist.x64.exe' }
            Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $oldHash); StdErr = '' } }
            Mock Invoke-FileDownload { Copy-Item -LiteralPath $old -Destination $OutFile; return $true }
            Save-CatalogRow -Row $row -Root $root | Should -BeTrue
            # A new build: the old one is set aside with its record, the download fails, and the old one cannot be put back.
            $script:lockRollback = $true
            Mock Move-Item { if ([IO.File]::Exists($Destination)) { [IO.File]::Delete($Destination) }; [IO.File]::Move([string]$LiteralPath, [string]$Destination) }
            Mock Move-Item { throw 'locked' } -ParameterFilter { $script:lockRollback -and $LiteralPath -eq "$out.prev" }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor ('ab' * 32)); StdErr = '' } }
            Mock Invoke-FileDownload { return $false }
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            $script:Failures[-1].Detail | Should -Match 'The previous build could not be put back \(locked\); .*\.prev was kept'
            Test-Path -LiteralPath $out | Should -BeFalse
            Test-Path -LiteralPath "$out.prev" | Should -BeTrue
            Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved.prev").Trim() | Should -Be $oldHash
            # The lock is gone: the next run puts the old build back with its record.
            $script:lockRollback = $false
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
        }

        It 'deletes a damaged file in place that the real signature check rejects, instead of failing on it forever' {
            Reset-State
            $root = Join-Path $TestDrive 'vcr-junk'
            $out = Join-Path (Join-Path (Join-Path $root 'content') '04-etc\vcredist') $script:FileVcRedistX64
            $row = Get-RecoveryCatalog | Where-Object { $_.FileName -eq $script:FileVcRedistX64 } | Select-Object -First 1
            $newHash = 'ab' * 32
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = ('https://download.visualstudio.microsoft.com/download/pr/id/' + $newHash.ToUpperInvariant() + '/VC_redist.x64.exe'); StdErr = '' } }
            Mock Invoke-FileDownload { return $false }
            New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
            [IO.File]::WriteAllText($out, 'this is not an executable')
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
            $script:Failures.Count | Should -Be 1
            $script:Failures[-1].Detail | Should -Not -Match 'Could not read'
            # A zero-byte file is a rejected file too, not an unreadable one.
            Reset-State
            [IO.File]::WriteAllBytes($out, [byte[]]@())
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            $script:Failures[-1].Detail | Should -Not -Match 'Could not read'
        }

        It 'treats a locked file as not checked by the real signature cmdlet' {
            # The unchecked-signature paths rest on this: a sharing violation throws, it is not a verdict.
            $p = Join-Path $TestDrive 'locked.exe'
            [IO.File]::WriteAllText($p, 'not an executable')
            $lock = [IO.File]::Open($p, 'Open', 'ReadWrite', 'None')
            try {
                (Get-FileSignature -Path $p -Signer 'CN=Microsoft Corporation').Checked | Should -BeFalse
            } finally { $lock.Dispose() }
        }

        It 'restores a saved record to the build it describes, keeps it when a rewrite fails, and ignores a mismatching one' {
            Reset-State
            $root = Join-Path $TestDrive 'vcr-saved-record'
            $out = Join-Path (Join-Path (Join-Path $root 'content') '04-etc\vcredist') $script:FileVcRedistX64
            $row = Get-RecoveryCatalog | Where-Object { $_.FileName -eq $script:FileVcRedistX64 } | Select-Object -First 1
            $old = Join-Path $TestDrive 'old5.exe'
            [IO.File]::WriteAllText($old, 'old build')
            $oldHash = (Get-FileHash -LiteralPath $old -Algorithm SHA256).Hash.ToLowerInvariant()
            $newHash = 'cd' * 32
            $hashOf = { (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.ToLowerInvariant() }
            $urlFor = { param($h) 'https://download.visualstudio.microsoft.com/download/pr/id/' + $h.ToUpperInvariant() + '/VC_redist.x64.exe' }
            Mock Get-AuthenticodeSignature { [pscustomobject]@{ Status = 'Valid'; SignerCertificate = [pscustomobject]@{ Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024, O=Microsoft Corporation' } } }
            Mock Invoke-Cli { [pscustomobject]@{ ExitCode = 0; StdOut = (& $urlFor $newHash); StdErr = '' } }
            Mock Invoke-FileDownload { return $false }
            New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
            Copy-Item -LiteralPath $old -Destination $out
            [IO.File]::WriteAllText("$out.resolved.prev", $oldHash)
            # Under -WhatIf nothing moves.
            Save-CatalogRow -Row $row -Root $root -WhatIf | Should -BeTrue
            Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeTrue
            # A saved record that describes the file in place goes back to it before the update
            # is decided, so the old build is kept as .prev while the new download fails.
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
            # A saved record that describes another file is no record: the file is not kept.
            Remove-Item -LiteralPath "$out.resolved" -Force
            [IO.File]::WriteAllText("$out.resolved.prev", ('ef' * 32))
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            Test-Path -LiteralPath $out | Should -BeFalse
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
            # When the record cannot be rewritten after a rollback, the saved record stays and the
            # old build survives every run until it can be.
            Reset-State
            Copy-Item -LiteralPath $old -Destination $out
            [IO.File]::WriteAllText("$out.resolved.prev", $oldHash)
            $real = ${function:Set-ResolvedMarker}
            $script:markerFails = $true
            Mock Set-ResolvedMarker { param($OutFile, $Hash) if ($script:markerFails) { return $false } else { return (& $real -OutFile $OutFile -Hash $Hash) } }
            # The saved record cannot even be renamed back onto the build: it still decides what is kept.
            $script:blockSavedMove = $true
            Mock Move-Item { if ([IO.File]::Exists([string]$Destination)) { [IO.File]::Delete([string]$Destination) }; [IO.File]::Move([string]$LiteralPath, [string]$Destination) }
            Mock Move-Item { throw 'locked' } -ParameterFilter { $script:blockSavedMove -and $LiteralPath -eq "$out.resolved.prev" }
            Mock Write-Detail { $script:details += $Text }
            $script:details = @()
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            ($script:details -join "`n") | Should -Match 'The previous build was put back; its saved record \(\.resolved\.prev\) is kept and restored when it can be written'
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved.prev").Trim() | Should -Be $oldHash
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            # The write works again: the record is back on the old build and the saved copy goes.
            $script:markerFails = $false
            $script:blockSavedMove = $false
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
            # A stale marker beside the saved record of the build in place: the saved record decides,
            # so a failed update brings the old build and its record back.
            Reset-State
            Copy-Item -LiteralPath $old -Destination $out
            [IO.File]::WriteAllText("$out.resolved", ('ef' * 32))
            [IO.File]::WriteAllText("$out.resolved.prev", $oldHash)
            $script:markerFails = $true
            $script:details = @()
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            Test-Path -LiteralPath "$out.prev" | Should -BeFalse
            Test-Path -LiteralPath "$out.resolved" | Should -BeFalse
            (Get-Content -Raw -LiteralPath "$out.resolved.prev").Trim() | Should -Be $oldHash
            ($script:details -join "`n") | Should -Match 'The previous build was put back; its saved record \(\.resolved\.prev\) is kept and restored when it can be written'
            $script:markerFails = $false
            Save-CatalogRow -Row $row -Root $root | Should -BeFalse
            (& $hashOf) | Should -Be $oldHash
            (Get-Content -Raw -LiteralPath "$out.resolved").Trim() | Should -Be $oldHash
            Test-Path -LiteralPath "$out.resolved.prev" | Should -BeFalse
        }

        It 'builds the sheet with versions and signatures from this run, or the not-verified state' {
            Reset-State
            $text = Get-VcRedistReadmeText -RunStartedUtc 'x' -WrittenUtc 'y'
            $text | Should -Match 'Version:\s+not verified this run'
            $text | Should -Match 'File version not verified this run\.'
            $text | Should -Match 'nothing verified this run'
            $text | Should -Not -Match '\{VERSIONX64\}|\{VERSIONX86\}|\{SIGNATURES\}|\{HEADER\}|VCREDISTX'
            $text | Should -Match '\.\\vc_redist\.x64\.exe /install /quiet /norestart'
            $dir = Join-Path $TestDrive 'vcrsheet\content\04-etc\vcredist'
            $x64 = Join-Path $dir $script:FileVcRedistX64
            $script:SignedFiles[$x64] = [pscustomobject]@{ Name = $script:FileVcRedistX64; Status = 'Valid'; Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024,O=Microsoft Corporation,C=US'; FileVersion = '14.52.37029.0'; SignedBy = $true }
            $text = Get-VcRedistReadmeText -RunStartedUtc 'x' -WrittenUtc 'y'
            $text | Should -Match 'Version:\s+14\.52\.37029\.0'
            $text | Should -Match 'vc_redist\.x64\.exe\s+x64 installer, about 19 MB\. File version 14\.52\.37029\.0\.'
            $text | Should -Match 'vc_redist\.x86\.exe\s+x86 installer, about 7 MB\. File version not verified this run\.'
            $text | Should -Match 'vc_redist\.x64\.exe: Authenticode Valid, CN=Microsoft Corporation, O=Microsoft Corporation, issued by CN=Microsoft Code Signing PCA 2024,O=Microsoft Corporation,C=US, file version 14\.52\.37029\.0'
            $text | Should -Match 'Source:\s+https://learn\.microsoft\.com/'
            $text | Should -Match '\.resolved\.prev file is the saved record of the \.prev build: leave it'
            (Get-TopicReadmeMeta -Topic 'vcredist').Version | Should -Be '14.52.37029.0'
            # A record whose file version could not be read says unknown, not "not verified".
            $script:SignedFiles[$x64] = [pscustomobject]@{ Name = $script:FileVcRedistX64; Status = 'Valid'; Subject = 'CN=Microsoft Corporation, O=Microsoft Corporation'; Issuer = 'CN=Microsoft Code Signing PCA 2024,O=Microsoft Corporation,C=US'; FileVersion = ''; SignedBy = $true }
            $text = Get-VcRedistReadmeText -RunStartedUtc 'x' -WrittenUtc 'y'
            $text | Should -Match 'Version:\s+unknown'
            $text | Should -Match 'vc_redist\.x64\.exe\s+x64 installer, about 19 MB\. File version unknown\.'
            $text | Should -Match 'file version unknown'
            (Get-TopicReadmeMeta -Topic 'vcredist').Version | Should -Be 'unknown'
        }
    }

    Context 'github artifact url' {
        BeforeEach {
            $script:gauSavedGh = $env:GH_TOKEN
            $script:gauSavedGit = $env:GITHUB_TOKEN
            $env:GH_TOKEN = ' test-token '
            $env:GITHUB_TOKEN = $null
        }
        AfterEach {
            $env:GH_TOKEN = $script:gauSavedGh
            $env:GITHUB_TOKEN = $script:gauSavedGit
        }

        It 'gets the signed URL with an authenticated HEAD that does not follow the redirect' {
            $script:gauSeen = @()
            Mock Invoke-WebRequest {
                $script:gauSeen += ,@{ Method = [string]$Method; Max = $MaximumRedirection; Auth = $Headers['Authorization']; Uri = $Uri }
                [pscustomobject]@{ StatusCode = 303; Headers = @{ Location = 'https://signed.example/a.zip?sig=1' } }
            }
            Get-GitHubArtifactUrl -Repository 'libarchive/libarchive' -ArtifactId 13010467600 | Should -Be 'https://signed.example/a.zip?sig=1'
            $script:gauSeen[0].Method | Should -Be 'Head'
            $script:gauSeen[0].Max | Should -Be 0
            $script:gauSeen[0].Auth | Should -Be 'Bearer test-token'
            $script:gauSeen[0].Uri | Should -Be 'https://api.github.com/repos/libarchive/libarchive/actions/artifacts/13010467600/zip'
        }

        It 'returns the redirect location even when 5.1 reports a 302 as an error under Stop' {
            $ErrorActionPreference = 'Stop'
            Mock Invoke-WebRequest {
                Write-Error 'The maximum redirection count has been exceeded.'
                [pscustomobject]@{ StatusCode = 302; Headers = @{ Location = 'https://signed.example/b.zip' } }
            }
            Get-GitHubArtifactUrl -Repository 'libarchive/libarchive' -ArtifactId 8 | Should -Be 'https://signed.example/b.zip'
        }

        It 'throws without a token or when GitHub does not redirect' {
            Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Headers = @{} } }
            { Get-GitHubArtifactUrl -Repository 'libarchive/libarchive' -ArtifactId 7 } | Should -Throw -ExpectedMessage '*no download location*'
            $env:GH_TOKEN = $null
            { Get-GitHubArtifactUrl -Repository 'libarchive/libarchive' -ArtifactId 7 } | Should -Throw -ExpectedMessage '*No GitHub token*'
        }
    }
}

