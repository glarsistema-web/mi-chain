<#
.SYNOPSIS
    Instalador rapido de un solo comando para mi-chain en Windows (PowerShell 5.1+).
.DESCRIPTION
    Descarga los 10 archivos del prototipo desde BaseUrl (https:// obligatorio salvo 127.0.0.1/localhost),
    verifica o instala Node.js >= 20 LTS oficial con comprobacion SHA-256, preserva datos existentes
    (wallet.json, chain.json, profile-keys.json), configura auto-minado ligero y servicio de usuario
    en segundo plano (sin admin), y crea los comandos:
    chain-menu, chain-privada, chain-publica, chain-minar, chain-servicio y chain-nodo.
#>
[CmdletBinding()]
param(
    [string]$BaseUrl = $(if ($env:CHAIN_BASE_URL) { $env:CHAIN_BASE_URL } else { 'https://raw.githubusercontent.com/glarsistema-web/mi-chain/main' }),
    [string]$Bootstrap = $env:CHAIN_BOOTSTRAP,
    [string]$InstallDir = $(if ($env:LOCALAPPDATA) { Join-Path $env:LOCALAPPDATA 'mi-chain' } else { Join-Path $env:USERPROFILE '.mi-chain' }),
    [string]$Region = $env:CHAIN_REGION,
    [string]$Profile = $(if ($env:CHAIN_PROFILE) { $env:CHAIN_PROFILE } else { 'pc' }),
    [string]$HybridMode = $(if ($env:CHAIN_HYBRID_MODE) { $env:CHAIN_HYBRID_MODE } else { 'auto' }),
    [int]$Port = 3001,
    [int]$ApiPort = 4001,
    [switch]$Local,
    [switch]$AutoMine = $true,
    [switch]$NoAutoMine,
    [switch]$EnableService,
    [switch]$DisableService,
    [string]$StartupDir = ([Environment]::GetFolderPath('Startup')),
    [switch]$NoPathModify,
    [switch]$NoStart,
    [switch]$NoMenu,
    [switch]$SkipNodeDownload
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

function Get-ValidatedBaseUrl {
    param([string]$Url)

    if ([string]::IsNullOrWhiteSpace($Url)) {
        throw 'Falta -BaseUrl (o la variable de entorno CHAIN_BASE_URL). Ejemplo: -BaseUrl "https://tu-servidor.com/mi-chain"'
    }

    $trimmed = $Url.Trim().TrimEnd('/')
    if ($trimmed -match '[\r\n]') {
        throw 'BaseUrl contiene caracteres de salto de linea no validos.'
    }

    [System.Uri]$uri = $null
    if (-not [System.Uri]::TryCreate($trimmed, [System.UriKind]::Absolute, [ref]$uri)) {
        throw "BaseUrl no es una URL valida: $trimmed"
    }

    $scheme = $uri.Scheme.ToLowerInvariant()
    $hostName = $uri.Host.ToLowerInvariant()

    if ($scheme -eq 'https') {
        return $trimmed
    }
    if ($scheme -eq 'http') {
        if (-not [string]::IsNullOrEmpty($uri.UserInfo)) {
            throw 'Por seguridad, no se permite userinfo en URLs http://.'
        }
        if ($hostName -eq '127.0.0.1' -or $hostName -eq 'localhost') {
            return $trimmed
        }
        throw "Por seguridad, BaseUrl debe usar https:// (solo se permite http:// para 127.0.0.1 o localhost). Recibido: $trimmed"
    }

    throw "Esquema no permitido en BaseUrl: $scheme. Usa https:// (o http:// en 127.0.0.1/localhost)."
}

function Test-SafeCmdText {
    param(
        [string]$Value,
        [string]$Label
    )
    if ($Value -match '["\r\n&|<>^]') {
        throw "$Label contiene caracteres no permitidos para lanzadores Windows."
    }
}

function Format-CmdArg {
    param([string]$Value)
    return $Value.Replace('%', '%%')
}

function Format-PsSingleQuoted {
    param([string]$Value)
    return "'" + $Value.Replace("'", "''") + "'"
}

function Get-NodeMajorVersion {
    param([string]$ExecutablePath)

    if ([string]::IsNullOrWhiteSpace($ExecutablePath) -or -not (Test-Path -LiteralPath $ExecutablePath)) {
        return 0
    }
    try {
        $prevPref = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        $out = & $ExecutablePath -v 2>$null
        $code = $LASTEXITCODE
        $ErrorActionPreference = $prevPref
        if ($code -ne 0 -or [string]::IsNullOrWhiteSpace($out)) {
            return 0
        }
        $verText = ($out | Select-Object -First 1).ToString().Trim()
        if ($verText -match '^v?(\d+)\.') {
            return [int]$Matches[1]
        }
    } catch {
        return 0
    }
    return 0
}

function Get-WindowsNodeArch {
    $rawArch = $env:PROCESSOR_ARCHITEW6432
    if ([string]::IsNullOrWhiteSpace($rawArch)) {
        $rawArch = $env:PROCESSOR_ARCHITECTURE
    }
    if ([string]::IsNullOrWhiteSpace($rawArch)) {
        try {
            $rawArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
        } catch {
            $rawArch = ''
        }
    }

    switch ($rawArch.ToUpperInvariant()) {
        'AMD64' { return 'win-x64' }
        'X64'   { return 'win-x64' }
        'ARM64' { return 'win-arm64' }
        default { throw "Arquitectura de Windows no soportada automaticamente para descarga de Node.js: '$rawArch'. Instala Node.js >= 20 LTS manualmente." }
    }
}

function Install-PortableNode {
    param(
        [string]$RuntimeDir,
        [string]$TempRoot
    )

    Write-Host '[INFO] Buscando ultima version oficial de Node.js LTS (>= 20)...' -ForegroundColor Cyan
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $indexData = Invoke-RestMethod -Uri 'https://nodejs.org/dist/index.json' -UseBasicParsing -ErrorAction Stop

    $ltsCandidates = @($indexData | Where-Object {
        $_.lts -ne $false -and $null -ne $_.lts -and $_.version -match '^v(\d+)\.(\d+)\.(\d+)$' -and ([int]$Matches[1] -ge 20)
    })

    $v22Candidates = @($ltsCandidates | Where-Object { $_.version -match '^v22\.' })
    $pool = if ($v22Candidates.Count -gt 0) { $v22Candidates } else { $ltsCandidates }
    if ($pool.Count -eq 0) {
        throw 'No se encontro ninguna version LTS de Node.js >= 20 en nodejs.org.'
    }

    $selected = $pool | Sort-Object { [version]($_.version -replace '^v', '') } -Descending | Select-Object -First 1
    $nodeVersion = $selected.version.ToString()
    $winArch = Get-WindowsNodeArch
    $zipName = "node-$nodeVersion-$winArch.zip"
    $baseDistUrl = "https://nodejs.org/dist/$nodeVersion"
    $shasumsUrl = "$baseDistUrl/SHASUMS256.txt"
    $zipUrl = "$baseDistUrl/$zipName"

    $nodeTemp = Join-Path $TempRoot 'node-dl'
    $extractDir = Join-Path $nodeTemp 'extract'
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null

    $shasumsPath = Join-Path $nodeTemp 'SHASUMS256.txt'
    $zipPath = Join-Path $nodeTemp $zipName

    Write-Host "[INFO] Descargando $zipName y SHASUMS256.txt desde nodejs.org..." -ForegroundColor Cyan
    Invoke-WebRequest -Uri $shasumsUrl -OutFile $shasumsPath -UseBasicParsing -ErrorAction Stop
    Invoke-WebRequest -Uri $zipUrl -OutFile $zipPath -UseBasicParsing -ErrorAction Stop

    $escapedZip = [regex]::Escape($zipName)
    $expectedHash = $null
    foreach ($line in (Get-Content -LiteralPath $shasumsPath)) {
        if ($line -match "^([a-fA-F0-9]{64})\s+\*?$escapedZip$") {
            $expectedHash = $Matches[1].ToLowerInvariant()
            break
        }
    }
    if ([string]::IsNullOrWhiteSpace($expectedHash)) {
        throw "No se encontro el hash SHA-256 para $zipName en SHASUMS256.txt. Instalacion abortada."
    }

    $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "ERROR DE SEGURIDAD: La verificacion SHA-256 de $zipName fallo (esperado=$expectedHash, obtenido=$actualHash). Instalacion abortada."
    }
    Write-Host "[OK] SHA-256 verificado para $zipName." -ForegroundColor Green

    Write-Host '[INFO] Extrayendo Node.js portable...' -ForegroundColor Cyan
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force

    $extractedFolder = Join-Path $extractDir "node-$nodeVersion-$winArch"
    if (-not (Test-Path -LiteralPath (Join-Path $extractedFolder 'node.exe'))) {
        throw 'El archivo descargado de Node.js no contiene node.exe en la ruta esperada.'
    }

    $targetNodeDir = Join-Path $RuntimeDir 'node'
    New-Item -ItemType Directory -Force -Path $RuntimeDir | Out-Null
    if (Test-Path -LiteralPath $targetNodeDir) {
        Remove-Item -LiteralPath $targetNodeDir -Recurse -Force
    }
    Move-Item -LiteralPath $extractedFolder -Destination $targetNodeDir -Force

    $installedExe = Join-Path $targetNodeDir 'node.exe'
    if ((Get-NodeMajorVersion -ExecutablePath $installedExe) -lt 20) {
        throw 'El binario node.exe instalado no responde con version >= 20.'
    }
    return $installedExe
}

function Write-Utf8NoBom {
    param(
        [string]$FilePath,
        [string]$Content
    )
    $encoding = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($FilePath, $Content, $encoding)
}

function Write-Utf16LeBom {
    param(
        [string]$FilePath,
        [string]$Content
    )
    $encoding = New-Object System.Text.UnicodeEncoding($false, $true)
    [System.IO.File]::WriteAllText($FilePath, $Content, $encoding)
}

function Build-HiddenVbsContent {
    param([string]$TargetCmdPath)
    $escaped = $TargetCmdPath.Replace('"', '""')
    $crlf = "`r`n"
    return "Set shell = CreateObject(""WScript.Shell"")$crlf" +
        "shell.Run """"""$escaped"""""", 0, False$crlf"
}

# --- Validaciones iniciales ---
$BaseUrl = Get-ValidatedBaseUrl -Url $BaseUrl

if ($Port -lt 1 -or $Port -gt 65535) {
    throw "Puerto P2P invalido ($Port). Debe estar entre 1 y 65535."
}
if ($ApiPort -lt 1 -or $ApiPort -gt 65535) {
    throw "Puerto API invalido ($ApiPort). Debe estar entre 1 y 65535."
}
if ($EnableService -and $DisableService) {
    throw 'No se puede especificar -EnableService y -DisableService al mismo tiempo.'
}

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    throw 'InstallDir no puede estar vacio.'
}
$InstallDir = [System.IO.Path]::GetFullPath($InstallDir)
Test-SafeCmdText -Value $InstallDir -Label 'InstallDir'

if ([string]::IsNullOrWhiteSpace($StartupDir)) {
    throw 'StartupDir no puede estar vacio.'
}
$StartupDir = [System.IO.Path]::GetFullPath($StartupDir)
Test-SafeCmdText -Value $StartupDir -Label 'StartupDir'

if (-not [string]::IsNullOrWhiteSpace($Bootstrap)) {
    $Bootstrap = $Bootstrap.Trim()
    Test-SafeCmdText -Value $Bootstrap -Label 'Bootstrap'
    $bootItems = @($Bootstrap.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    if ($bootItems.Count -eq 0) {
        throw 'Bootstrap no contiene ninguna URL valida.'
    }
    foreach ($bootItem in $bootItems) {
        [System.Uri]$bootUri = $null
        if (-not [System.Uri]::TryCreate($bootItem, [System.UriKind]::Absolute, [ref]$bootUri)) {
            throw "Bootstrap no es una URL valida: $bootItem"
        }
        $bootScheme = $bootUri.Scheme.ToLowerInvariant()
        if ($bootScheme -ne 'ws' -and $bootScheme -ne 'wss') {
            throw "Bootstrap debe usar ws:// o wss:// (recibido: $bootItem)."
        }
    }
    $Bootstrap = $bootItems -join ','
}

$Profile = if ([string]::IsNullOrWhiteSpace($Profile)) { 'pc' } else { $Profile.Trim().ToLowerInvariant() }
if ($Profile -ne 'pc' -and $Profile -ne 'mobile') {
    throw "Profile invalido: '$Profile'. Usa 'pc' o 'mobile'."
}

$HybridMode = if ([string]::IsNullOrWhiteSpace($HybridMode)) { 'auto' } else { $HybridMode.Trim().ToLowerInvariant() }
if ($HybridMode -ne 'auto' -and $HybridMode -ne 'light' -and $HybridMode -ne 'full') {
    throw "HybridMode invalido: '$HybridMode'. Usa 'auto', 'light' o 'full'."
}

if (-not [string]::IsNullOrWhiteSpace($Region)) {
    $Region = $Region.Trim()
    if ($Region -notmatch '^[A-Za-z0-9._-]+$') {
        throw "Region invalida: '$Region'. Usa solo letras, numeros, '.', '_' o '-'."
    }
}

$EffectiveAutoMine = ($AutoMine -and (-not $NoAutoMine))

$AppDir = Join-Path $InstallDir 'app'
$BinDir = Join-Path $InstallDir 'bin'
$DataDir = Join-Path $InstallDir 'data'
$RuntimeDir = Join-Path $InstallDir 'runtime'

New-Item -ItemType Directory -Force -Path $AppDir, $BinDir, $DataDir | Out-Null

$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('mi-chain-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $TempRoot | Out-Null

try {
    # --- Paso 1: Detectar o instalar Node.js >= 20 ---
    $NodeExe = $null
    $systemNodeCmd = Get-Command node -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -ne $systemNodeCmd) {
        $sysMajor = Get-NodeMajorVersion -ExecutablePath $systemNodeCmd.Source
        if ($sysMajor -ge 20) {
            $NodeExe = $systemNodeCmd.Source
            Write-Host "[OK] Node.js v$sysMajor+ detectado en el sistema: $NodeExe" -ForegroundColor Green
        } else {
            Write-Host "[INFO] Node.js encontrado ($($systemNodeCmd.Source)) es menor a v20 (major=$sysMajor)." -ForegroundColor Yellow
        }
    }

    if ($null -eq $NodeExe) {
        $portableCandidate = Join-Path $RuntimeDir 'node\node.exe'
        if ((Get-NodeMajorVersion -ExecutablePath $portableCandidate) -ge 20) {
            $NodeExe = $portableCandidate
            Write-Host "[OK] Node.js portable existente detectado: $NodeExe" -ForegroundColor Green
        }
    }

    if ($null -eq $NodeExe) {
        if ($SkipNodeDownload) {
            throw 'No se encontro Node.js >= 20 y se especifico -SkipNodeDownload. Instala Node.js >= 20 LTS o ejecuta sin -SkipNodeDownload.'
        }
        $NodeExe = Install-PortableNode -RuntimeDir $RuntimeDir -TempRoot $TempRoot
    }

    $nodeVersionDisplay = (& $NodeExe -v 2>$null | Select-Object -First 1).ToString().Trim()

    # --- Paso 2: Descargar estrictamente los 10 archivos en app/ (sin tocar data/) ---
    $requiredFiles = @('wallet.js', 'storage.js', 'blockchain.js', 'p2p.js', 'onion.js', 'tunnel.js', 'dns.js', 'discovery.js', 'index.js', 'package.json')
    $stageDir = Join-Path $TempRoot 'app'
    New-Item -ItemType Directory -Force -Path $stageDir | Out-Null

    Write-Host "[INFO] Descargando archivos desde $BaseUrl..." -ForegroundColor Cyan
    foreach ($fileName in $requiredFiles) {
        $fileUrl = "$BaseUrl/$fileName"
        $stagePath = Join-Path $stageDir $fileName
        Invoke-WebRequest -Uri $fileUrl -OutFile $stagePath -UseBasicParsing -ErrorAction Stop
        if (-not (Test-Path -LiteralPath $stagePath) -or (Get-Item -LiteralPath $stagePath).Length -le 0) {
            throw "El archivo descargado $fileName esta vacio o no se pudo guardar."
        }
    }

    foreach ($fileName in $requiredFiles) {
        $stagePath = Join-Path $stageDir $fileName
        $destPath = Join-Path $AppDir $fileName
        Copy-Item -LiteralPath $stagePath -Destination $destPath -Force
    }
    Write-Host '[OK] Los 10 archivos de la aplicacion fueron instalados en app\ (datos en data\ preservados).' -ForegroundColor Green

    # --- Paso 3: Crear lanzadores y control de servicio de usuario en bin\ ---
    $cmdNode = Format-CmdArg -Value $NodeExe
    $cmdIndex = Format-CmdArg -Value (Join-Path $AppDir 'index.js')
    $cmdData = Format-CmdArg -Value $DataDir
    $logFilePath = Join-Path $DataDir 'node.log'
    $pidFilePath = Join-Path $DataDir 'node.pid'
    $cmdLog = Format-CmdArg -Value $logFilePath
    $apiUrl = "http://127.0.0.1:$ApiPort"

    $bgCmdPath = Join-Path $BinDir 'chain-nodo-bg.cmd'
    $hiddenVbsPath = Join-Path $BinDir 'chain-start-hidden.vbs'
    $serviceCtlPath = Join-Path $BinDir 'service-ctl.ps1'
    $serviceCmdPath = Join-Path $BinDir 'chain-servicio.cmd'
    $menuCmdPath = Join-Path $BinDir 'chain-menu.cmd'
    $startupVbsPath = Join-Path $StartupDir 'mi-chain-nodo.vbs'

    $nodoArgs = "nodo --data-dir `"$cmdData`" --port $Port --api-port $ApiPort --block-interval-ms 1200000 --profile $Profile --hybrid-mode $HybridMode"
    if ($Local) {
        $nodoArgs = "$nodoArgs --local"
    }
    if (-not [string]::IsNullOrWhiteSpace($Region)) {
        $cmdRegion = Format-CmdArg -Value $Region
        $nodoArgs = "$nodoArgs --region `"$cmdRegion`""
    }
    if (-not [string]::IsNullOrWhiteSpace($Bootstrap)) {
        $cmdBoot = Format-CmdArg -Value $Bootstrap
        $nodoArgs = "$nodoArgs --bootstrap `"$cmdBoot`""
    }
    if ($EffectiveAutoMine) {
        $nodoArgs = "$nodoArgs --mine-loop --mine-interval-ms 1200000"
    }

    $crlf = "`r`n"
    Write-Utf8NoBom -FilePath (Join-Path $BinDir 'chain-nodo.cmd') -Content (
        "@echo off$crlf`"$cmdNode`" `"$cmdIndex`" $nodoArgs %*$crlf" + "exit /b %ERRORLEVEL%$crlf"
    )
    Write-Utf8NoBom -FilePath $bgCmdPath -Content (
        "@echo off$crlf`"$cmdNode`" `"$cmdIndex`" $nodoArgs %* >> `"$cmdLog`" 2>&1$crlf" + "exit /b %ERRORLEVEL%$crlf"
    )
    Write-Utf16LeBom -FilePath $hiddenVbsPath -Content (Build-HiddenVbsContent -TargetCmdPath $bgCmdPath)

    $psBgCmd = Format-PsSingleQuoted -Value $bgCmdPath
    $psHiddenVbs = Format-PsSingleQuoted -Value $hiddenVbsPath
    $psStartupVbs = Format-PsSingleQuoted -Value $startupVbsPath
    $psDataDir = Format-PsSingleQuoted -Value $DataDir
    $psPidFile = Format-PsSingleQuoted -Value $pidFilePath
    $psLogFile = Format-PsSingleQuoted -Value $logFilePath
    $psEscapedBgVbs = Format-PsSingleQuoted -Value $bgCmdPath.Replace('"', '""')

    $serviceCtlScript = @"
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]`$Action = 'status',
    [switch]`$Json,
    [Parameter(ValueFromRemainingArguments = `$true)]
    [string[]]`$ExtraArgs
)

`$ErrorActionPreference = 'Stop'
`$ProgressPreference = 'SilentlyContinue'

`$BgCmdPath = $psBgCmd
`$HiddenVbsPath = $psHiddenVbs
`$StartupVbsPath = $psStartupVbs
`$DataDir = $psDataDir
`$PidFilePath = $psPidFile
`$LogFilePath = $psLogFile
`$ApiPort = $ApiPort
`$ApiStatusUrl = "http://127.0.0.1:`$ApiPort/status"
`$BgCmdVbsEscaped = $psEscapedBgVbs

`$OutputJson = [bool](`$Json -or (`$ExtraArgs -contains '--json') -or (`$ExtraArgs -contains '-json'))
`$NormAction = `$Action.Trim().ToLowerInvariant()

function Test-IsOurNodeProcess {
    param([int]`$ProcessId)
    if (`$ProcessId -le 0) { return `$false }
    `$proc = Get-Process -Id `$ProcessId -ErrorAction SilentlyContinue
    if (`$null -eq `$proc) { return `$false }
    if (`$proc.ProcessName -notmatch '^node(\.exe)?$') { return `$false }
    try {
        `$cim = Get-CimInstance Win32_Process -Filter "ProcessId=`$ProcessId" -ErrorAction SilentlyContinue
        if (`$null -ne `$cim -and -not [string]::IsNullOrWhiteSpace(`$cim.CommandLine)) {
            if (`$cim.CommandLine -notlike '*index.js*') {
                return `$false
            }
        }
    } catch {
        # Fallback to ProcessName match if WMI/CIM is unavailable
    }
    return `$true
}

function Read-TrackedPid {
    if (-not (Test-Path -LiteralPath `$PidFilePath)) { return `$null }
    try {
        `$raw = (Get-Content -LiteralPath `$PidFilePath -ErrorAction Stop | Select-Object -First 1).ToString().Trim()
        `$parsed = 0
        if ([int]::TryParse(`$raw, [ref]`$parsed) -and `$parsed -gt 0) {
            return `$parsed
        }
    } catch {
        return `$null
    }
    return `$null
}

function Find-LegacyNodePidByWallet {
    `$walletFile = Join-Path `$DataDir 'wallet.json'
    if (-not (Test-Path -LiteralPath `$walletFile)) { return `$null }
    try {
        `$walletObj = Get-Content -LiteralPath `$walletFile -Raw -ErrorAction Stop | ConvertFrom-Json
        `$statusObj = Invoke-RestMethod -Uri `$ApiStatusUrl -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
        if (-not `$walletObj.address -or `$statusObj.walletAddress -ne `$walletObj.address) {
            return `$null
        }
        `$conn = Get-NetTCPConnection -LocalAddress '127.0.0.1' -LocalPort `$ApiPort -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
        if (`$null -ne `$conn -and `$conn.OwningProcess -gt 0) {
            `$proc = Get-Process -Id `$conn.OwningProcess -ErrorAction SilentlyContinue
            if (`$null -ne `$proc -and `$proc.ProcessName -match '^node(\.exe)?$') {
                return [int]`$conn.OwningProcess
            }
        }
    } catch {
        return `$null
    }
    return `$null
}

function Test-ApiAlive {
    try {
        `$null = Invoke-RestMethod -Uri `$ApiStatusUrl -TimeoutSec 2 -UseBasicParsing -ErrorAction Stop
        return `$true
    } catch {
        return `$false
    }
}

function Get-ServiceStatus {
    `$startupEnabled = Test-Path -LiteralPath `$StartupVbsPath
    `$trackedPid = Read-TrackedPid
    `$pidAlive = `$false
    if (`$null -ne `$trackedPid) {
        `$pidAlive = Test-IsOurNodeProcess -ProcessId `$trackedPid
    }
    `$apiAlive = Test-ApiAlive
    return [ordered]@{
        startupEnabled = [bool]`$startupEnabled
        running        = [bool](`$pidAlive -or `$apiAlive)
        pid            = if (`$pidAlive) { [int]`$trackedPid } else { `$null }
        apiAlive       = [bool]`$apiAlive
        apiPort        = [int]`$ApiPort
        logPath        = `$LogFilePath
        startupPath    = `$StartupVbsPath
    }
}

function Write-Result {
    param(
        [System.Collections.IDictionary]`$StatusObj,
        [string]`$Message
    )
    if (`$OutputJson) {
        `$StatusObj | ConvertTo-Json -Compress
    } else {
        Write-Host `$Message
    }
}

switch (`$NormAction) {
    'enable' {
        `$parentDir = Split-Path -Parent `$StartupVbsPath
        if (-not [string]::IsNullOrWhiteSpace(`$parentDir)) {
            New-Item -ItemType Directory -Force -Path `$parentDir | Out-Null
        }
        `$crlfLocal = "``r``n"
        `$vbs = "Set shell = CreateObject(""WScript.Shell"")`$crlfLocal" +
            "shell.Run """"""`$BgCmdVbsEscaped"""""", 0, False`$crlfLocal"
        `$enc = New-Object System.Text.UnicodeEncoding(`$false, `$true)
        [System.IO.File]::WriteAllText(`$StartupVbsPath, `$vbs, `$enc)
        `$st = Get-ServiceStatus
        Write-Result -StatusObj `$st -Message "[OK] Inicio automatico activado en: `$StartupVbsPath"
    }
    'disable' {
        if (Test-Path -LiteralPath `$StartupVbsPath) {
            Remove-Item -LiteralPath `$StartupVbsPath -Force
        }
        `$st = Get-ServiceStatus
        Write-Result -StatusObj `$st -Message '[OK] Inicio automatico desactivado.'
    }
    'start' {
        `$st = Get-ServiceStatus
        if (`$st.running) {
            Write-Result -StatusObj `$st -Message "[OK] El nodo ya esta ejecutandose (PID=`$(`$st.pid), API=127.0.0.1:`$ApiPort)."
            break
        }
        if (Test-Path -LiteralPath `$PidFilePath) {
            Remove-Item -LiteralPath `$PidFilePath -Force -ErrorAction SilentlyContinue
        }
        New-Item -ItemType Directory -Force -Path `$DataDir | Out-Null
        `$wscript = Join-Path `$env:SystemRoot 'System32\wscript.exe'
        if (Test-Path -LiteralPath `$wscript) {
            Start-Process -FilePath `$wscript -ArgumentList @('//B', '//NoLogo', ('"' + `$HiddenVbsPath + '"')) -WindowStyle Hidden | Out-Null
        } else {
            Start-Process -FilePath 'cmd.exe' -ArgumentList @('/c', ('"' + `$BgCmdPath + '"')) -WindowStyle Hidden | Out-Null
        }
        for (`$i = 0; `$i -lt 30; `$i++) {
            Start-Sleep -Milliseconds 250
            `$st = Get-ServiceStatus
            if (`$st.apiAlive) { break }
        }
        if (`$st.running) {
            Write-Result -StatusObj `$st -Message "[OK] Nodo iniciado en segundo plano (PID=`$(`$st.pid), API=127.0.0.1:`$ApiPort, log=`$LogFilePath)."
        } else {
            Write-Result -StatusObj `$st -Message "[AVISO] Se lanzo el nodo en segundo plano, pero aun no responde. Revisa: `$LogFilePath"
        }
    }
    'stop' {
        `$trackedPid = Read-TrackedPid
        `$stopped = `$false
        `$stopFailedPid = `$null
        if (`$null -ne `$trackedPid) {
            if (Test-IsOurNodeProcess -ProcessId `$trackedPid) {
                try {
                    Stop-Process -Id `$trackedPid -Force -ErrorAction Stop
                } catch {
                    `$stopFailedPid = `$trackedPid
                }
                for (`$i = 0; `$i -lt 20; `$i++) {
                    if (-not (Get-Process -Id `$trackedPid -ErrorAction SilentlyContinue)) { break }
                    Start-Sleep -Milliseconds 150
                }
                if (-not (Get-Process -Id `$trackedPid -ErrorAction SilentlyContinue)) {
                    `$stopped = `$true
                    `$stopFailedPid = `$null
                } else {
                    `$stopFailedPid = `$trackedPid
                }
            }
            if (`$null -eq `$stopFailedPid -and (Test-Path -LiteralPath `$PidFilePath) -and ((Read-TrackedPid) -eq `$trackedPid -or -not (Test-IsOurNodeProcess -ProcessId `$trackedPid))) {
                Remove-Item -LiteralPath `$PidFilePath -Force -ErrorAction SilentlyContinue
            }
        }
        if (-not `$stopped -and `$null -eq `$stopFailedPid) {
            `$legacyPid = Find-LegacyNodePidByWallet
            if (`$null -ne `$legacyPid) {
                try {
                    Stop-Process -Id `$legacyPid -Force -ErrorAction Stop
                } catch {
                    `$stopFailedPid = `$legacyPid
                }
                for (`$i = 0; `$i -lt 20; `$i++) {
                    if (-not (Get-Process -Id `$legacyPid -ErrorAction SilentlyContinue)) { break }
                    Start-Sleep -Milliseconds 150
                }
                if (-not (Get-Process -Id `$legacyPid -ErrorAction SilentlyContinue)) {
                    `$trackedPid = `$legacyPid
                    `$stopped = `$true
                    `$stopFailedPid = `$null
                } else {
                    `$stopFailedPid = `$legacyPid
                }
            }
        }
        `$st = Get-ServiceStatus
        if (`$null -ne `$stopFailedPid) {
            Write-Result -StatusObj `$st -Message "[ERROR] No se pudo detener el nodo (PID=`$stopFailedPid). Si se inicio como Administrador, ejecuta en PowerShell como Administrador: Stop-Process -Id `$stopFailedPid -Force"
            exit 1
        } elseif (`$stopped) {
            Write-Result -StatusObj `$st -Message "[OK] Nodo detenido correctamente (PID=`$trackedPid)."
        } else {
            Write-Result -StatusObj `$st -Message '[INFO] No se encontro un proceso de nodo activo controlado por node.pid ni por wallet.json local.'
        }
    }
    'status' {
        `$st = Get-ServiceStatus
        if (`$OutputJson) {
            `$st | ConvertTo-Json -Compress
        } else {
            `$runLabel = if (`$st.running) { 'ACTIVO' } else { 'DETENIDO' }
            `$startLabel = if (`$st.startupEnabled) { 'ACTIVO' } else { 'INACTIVO' }
            `$pidLabel = if (`$null -ne `$st.pid) { `$st.pid } else { 'n/a' }
            Write-Host "Nodo en segundo plano : `$runLabel (PID=`$pidLabel, API=127.0.0.1:`$(`$st.apiPort))"
            Write-Host "Inicio al encender PC : `$startLabel"
            Write-Host "Archivo de log        : `$(`$st.logPath)"
        }
    }
    default {
        throw "Accion no valida: '`$Action'. Usa: enable, disable, start, stop o status."
    }
}
"@
    Write-Utf8NoBom -FilePath $serviceCtlPath -Content $serviceCtlScript

    $cmdServiceCtl = Format-CmdArg -Value $serviceCtlPath
    Write-Utf8NoBom -FilePath $serviceCmdPath -Content (
        "@echo off$crlf" +
        "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$cmdServiceCtl`" %*$crlf" +
        "exit /b %ERRORLEVEL%$crlf"
    )

    $cmdServiceCmd = Format-CmdArg -Value $serviceCmdPath
    Write-Utf8NoBom -FilePath $menuCmdPath -Content (
        "@echo off$crlf`"$cmdNode`" `"$cmdIndex`" menu --data-dir `"$cmdData`" --api `"$apiUrl`" --service-cmd `"$cmdServiceCmd`" %*$crlf" +
        "exit /b %ERRORLEVEL%$crlf"
    )

    Write-Utf8NoBom -FilePath (Join-Path $BinDir 'chain-privada.cmd') -Content (
        "@echo off$crlf`"$cmdNode`" `"$cmdIndex`" privada --data-dir `"$cmdData`" %*$crlf" + "exit /b %ERRORLEVEL%$crlf"
    )
    Write-Utf8NoBom -FilePath (Join-Path $BinDir 'chain-publica.cmd') -Content (
        "@echo off$crlf`"$cmdNode`" `"$cmdIndex`" publica --data-dir `"$cmdData`" --api `"$apiUrl`" %*$crlf" + "exit /b %ERRORLEVEL%$crlf"
    )
    Write-Utf8NoBom -FilePath (Join-Path $BinDir 'chain-minar.cmd') -Content (
        "@echo off$crlf`"$cmdNode`" `"$cmdIndex`" minar --data-dir `"$cmdData`" --api `"$apiUrl`" %*$crlf" + "exit /b %ERRORLEVEL%$crlf"
    )
    Write-Host "[OK] Comandos y servicio creados en: $BinDir" -ForegroundColor Green

    # --- Paso 4: Agregar bin\ al PATH del usuario (salvo -NoPathModify) ---
    if (-not $NoPathModify) {
        $normBin = $BinDir.TrimEnd('\')
        $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
        $userParts = @()
        if (-not [string]::IsNullOrWhiteSpace($userPath)) {
            $userParts = @($userPath.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
        $alreadyInUser = $false
        foreach ($entry in $userParts) {
            if ($entry.TrimEnd('\').Equals($normBin, [System.StringComparison]::OrdinalIgnoreCase)) {
                $alreadyInUser = $true
                break
            }
        }
        if (-not $alreadyInUser) {
            $newUserPath = if ($userParts.Count -gt 0) { ($userParts + $BinDir) -join ';' } else { $BinDir }
            [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
            Write-Host "[OK] Se agrego $BinDir al PATH de tu usuario." -ForegroundColor Green
        }

        $sessParts = @($env:PATH.Split(';') | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        $alreadyInSess = $false
        foreach ($entry in $sessParts) {
            if ($entry.TrimEnd('\').Equals($normBin, [System.StringComparison]::OrdinalIgnoreCase)) {
                $alreadyInSess = $true
                break
            }
        }
        if (-not $alreadyInSess) {
            $env:PATH = "$env:PATH;$BinDir"
        }
    }

    # --- Paso 5: Inicializar/mostrar wallet publica (NUNCA mostrar clave privada) ---
    Write-Host ''
    Write-Host '[INFO] Inicializando wallet local (solo se mostraran datos publicos)...' -ForegroundColor Cyan
    $indexJsPath = Join-Path $AppDir 'index.js'
    & $NodeExe $indexJsPath publica --data-dir $DataDir --api $apiUrl
    if ($LASTEXITCODE -ne 0) {
        throw "La inicializacion segura de wallet (publica) fallo con codigo $LASTEXITCODE."
    }

    # --- Paso 6: Configurar inicio automatico (solo nivel de usuario, sin admin) ---
    if ($EnableService) {
        & $serviceCtlPath enable
    } elseif ($DisableService) {
        & $serviceCtlPath disable
    } elseif (-not $NoStart -and [Environment]::UserInteractive) {
        try {
            $resp = Read-Host 'Activar inicio automatico al encender tu equipo? (S/n)'
            if ([string]::IsNullOrWhiteSpace($resp) -or $resp.Trim().ToLowerInvariant().StartsWith('s') -or $resp.Trim().ToLowerInvariant().StartsWith('y')) {
                & $serviceCtlPath enable
            }
        } catch {
            Write-Host '[INFO] Entrada no interactiva; se omite activacion de inicio automatico.' -ForegroundColor DarkGray
        }
    }

    # --- Resumen en espanol ---
    Write-Host ''
    Write-Host '====================================================================' -ForegroundColor Green
    Write-Host '  INSTALACION COMPLETADA' -ForegroundColor Green
    Write-Host '====================================================================' -ForegroundColor Green
    Write-Host "  Carpeta instalada : $InstallDir"
    Write-Host "  Datos persistidos : $DataDir"
    Write-Host "  Node.js usado     : $nodeVersionDisplay ($NodeExe)"
    Write-Host "  Perfil / Modo     : $Profile / $HybridMode"
    $mineDesc = if ($EffectiveAutoMine) { 'ACTIVO (2 tokens cada 20 min, auto-reconexion)' } else { 'DESACTIVADO (-NoAutoMine)' }
    Write-Host "  Auto-minado       : $mineDesc"
    Write-Host "  Directorio web    : $apiUrl/ (solo en tu PC, NO expuesto a Internet)"
    Write-Host ''
    Write-Host '  Comandos listos para usar:' -ForegroundColor Yellow
    Write-Host '    chain-menu     -> Abre el menu interactivo (1/2/3/4/5/0)'
    Write-Host '    chain-privada  -> Muestra tu clave privada local (NO la compartas nunca)'
    Write-Host '    chain-publica  -> Muestra tu clave publica, wallet, nodeId y enlaces .chain'
    Write-Host '                      (web publica: chain-publica mi-web.chain'
    Write-Host '                       o chain-publica mi-web.chain --file mi-pagina.html)'
    Write-Host '    chain-minar    -> Inicia y muestra el minado en vivo en la terminal'
    Write-Host '    chain-servicio -> Controla el nodo en segundo plano (enable/disable/start/stop/status)'
    Write-Host '    chain-nodo     -> Inicia tu nodo en primer plano (logs visibles en consola)'
    Write-Host ''
    if ($NoPathModify) {
        Write-Host "  Nota: Se uso -NoPathModify. Ejecuta los comandos desde: $BinDir" -ForegroundColor DarkGray
    } else {
        Write-Host '  Nota: Si una terminal ya estaba abierta, abre una nueva para que reconozca los comandos.' -ForegroundColor DarkGray
    }
    Write-Host '====================================================================' -ForegroundColor Green
} finally {
    if (Test-Path -LiteralPath $TempRoot) {
        Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if (-not $NoStart) {
    Write-Host ''
    Write-Host '[INFO] Reiniciando nodo en segundo plano con la version actualizada...' -ForegroundColor Cyan
    & (Join-Path $BinDir 'service-ctl.ps1') stop
    & (Join-Path $BinDir 'service-ctl.ps1') start
    if (-not $NoMenu) {
        Write-Host ''
        & (Join-Path $BinDir 'chain-menu.cmd')
    }
}
