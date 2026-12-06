# Coffrebox CLI installer for Windows.
#
#   powershell -ExecutionPolicy Bypass -c "irm https://coffrebox.net/install.ps1 | iex"
#
# Downloads the `coffre` binary from a release of https://github.com/brunosps/coffrebox-sdk,
# checks the release owner's SSH signature over SHA256SUMS (with the ssh-keygen of Windows'
# OpenSSH, 8.1 or newer: Windows 11 has it, a stock Windows 10 does not), then the checksum of the
# archive, and only then installs it in %LOCALAPPDATA%\Programs\coffrebox, without admin rights.
# If any step fails, nothing is installed.
#
# Environment:
#   COFFRE_VERSION       version to install, e.g. 0.4.0 (default: the latest release, which must
#                        not be older than $Minima below)
#   COFFRE_INSTALL_DIR   where to install (default: %LOCALAPPDATA%\Programs\coffrebox)
# For tests only (whoever controls your environment already controls your machine):
#   COFFRE_RELEASE_BASE     releases URL instead of GitHub's
#   COFFRE_ALLOWED_SIGNERS  allowed_signers content instead of the key below
#
# Releases before 0.4.0 are not signed and are refused. To check a download by hand, see
# https://coffrebox.net/docs/en/cli#install.

function Install-Coffre {
    Set-StrictMode -Version 2.0
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    # The release owner's public key (ssh-keygen allowed_signers format). The private key never
    # touches GitHub: a stolen GitHub account alone cannot publish a binary this script accepts.
    $Assinantes = 'releases@coffrebox.net namespaces="coffrebox-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICxfBIYFs5PDtqMqD4oaoRkz11ZN8yND8Z/S50i+3uYn'
    $Principal = 'releases@coffrebox.net'
    $Espaco = 'coffrebox-release'
    $Releases = 'https://github.com/brunosps/coffrebox-sdk/releases'
    # The oldest version the "latest" release may point at. Raised when a release fixes a security
    # problem, so that marking an older signed release as latest on GitHub does not downgrade anyone.
    $Minima = '0.4.0'

    $pt = (Get-UICulture).Name -like 'pt*'
    function Dizer([string]$emPt, [string]$emEn) {
        if ($pt) { Write-Host $emPt } else { Write-Host $emEn }
    }
    function Falhar([string]$emPt, [string]$emEn) {
        if ($pt) {
            throw "erro: $emPt`nnada foi instalado. Guia: https://coffrebox.net/docs/cli#instalar"
        }
        throw "error: $emEn`nnothing was installed. Guide: https://coffrebox.net/docs/en/cli#install"
    }

    $arquitetura = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
    if ($arquitetura -ne 'AMD64') {
        Falhar "não há binário pronto para este processador ($arquitetura); use cargo install coffrebox-cli --locked" `
            "there is no prebuilt binary for this CPU ($arquitetura); use cargo install coffrebox-cli --locked"
    }
    $alvo = 'x86_64-pc-windows-msvc'

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    $base = if ($env:COFFRE_RELEASE_BASE) { $env:COFFRE_RELEASE_BASE } else { $Releases }
    $base = $base.TrimEnd('/')
    # Only HTTPS. The test override may point at a local HTTP server.
    if (-not $env:COFFRE_RELEASE_BASE -and -not $base.StartsWith('https://')) {
        Falhar "endereço sem HTTPS: $base" "not an HTTPS address: $base"
    }

    $versao = if ($env:COFFRE_VERSION) { $env:COFFRE_VERSION } else { '' }
    $versao = $versao -replace '^(cli-)?v', ''
    if (-not $versao) {
        try {
            $pedido = [Net.HttpWebRequest]::Create("$base/latest")
            $pedido.Method = 'HEAD'
            $pedido.AllowAutoRedirect = $false
            $pedido.Timeout = 30000
            $resposta = $pedido.GetResponse()
            $endereco = $resposta.Headers['Location']
            $resposta.Close()
        } catch {
            Falhar "não consegui descobrir a última versão em $base/latest" "could not find the latest version at $base/latest"
        }
        $etiqueta = ([string]$endereco).TrimEnd('/') -replace '^.*/', ''
        if ($etiqueta -notlike 'cli-v*') {
            Falhar "a última release não é da CLI ($etiqueta); escolha a versão com COFFRE_VERSION" `
                "the latest release is not a CLI release ($etiqueta); pick one with COFFRE_VERSION"
        }
        $versao = $etiqueta.Substring(5)
    }
    if ($versao -notmatch '^[0-9]+\.[0-9]+\.[0-9]+$') {
        Falhar "versão inválida: $versao (use o formato 0.4.0)" "invalid version: $versao (use the 0.4.0 format)"
    }
    if (-not $env:COFFRE_VERSION -and [version]$versao -lt [version]$Minima) {
        Falhar "a última release ($versao) é mais antiga que a $Minima, a mínima deste instalador" `
            "the latest release ($versao) is older than $Minima, the minimum for this installer"
    }

    $destino = if ($env:COFFRE_INSTALL_DIR) { $env:COFFRE_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA 'Programs\coffrebox' }

    $temp = Join-Path ([IO.Path]::GetTempPath()) ('coffre-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $temp | Out-Null
    try {
        $pacote = "coffre-$versao-$alvo.zip"
        $origem = "$base/download/cli-v$versao"
        Dizer "Baixando o coffre $versao ($alvo)..." "Downloading coffre $versao ($alvo)..."
        $arquivos = @(
            @($pacote, "não consegui baixar $origem/$pacote", "could not download $origem/$pacote"),
            @('SHA256SUMS', "não consegui baixar o SHA256SUMS da $versao", "could not download SHA256SUMS for $versao"),
            @('SHA256SUMS.sig', "a $versao não tem a assinatura SHA256SUMS.sig (as versões antes da 0.4.0 não são assinadas)",
                "$versao has no SHA256SUMS.sig signature (versions before 0.4.0 are not signed)")
        )
        foreach ($a in $arquivos) {
            try {
                Invoke-WebRequest -UseBasicParsing -Uri "$origem/$($a[0])" -OutFile (Join-Path $temp $a[0])
            } catch {
                Falhar $a[1] $a[2]
            }
        }
        $somas = Join-Path $temp 'SHA256SUMS'

        # The signature comes first: until it checks out, SHA256SUMS is just a file from the internet.
        $keygen = Get-Command ssh-keygen.exe -ErrorAction SilentlyContinue
        if (-not $keygen) {
            Falhar "falta o ssh-keygen (OpenSSH 8.1 ou mais novo) para conferir a assinatura" `
                "ssh-keygen (OpenSSH 8.1 or newer) is needed to check the signature"
        }
        # OpenSSH before 8.1 does not know -Y: getopt says "unknown/invalid option" instead.
        $sonda = Invoke-Nativo $keygen.Source @('-Y') $null
        if ($sonda.Texto -notmatch 'requires an argument') {
            Falhar "este ssh-keygen não confere assinaturas (precisa do OpenSSH 8.1 ou mais novo); confira à mão pelo guia" `
                "this ssh-keygen cannot check signatures (OpenSSH 8.1 or newer is needed); check by hand with the guide"
        }
        $permitidos = Join-Path $temp 'allowed_signers'
        $conteudo = if ($env:COFFRE_ALLOWED_SIGNERS) { $env:COFFRE_ALLOWED_SIGNERS } else { $Assinantes }
        [IO.File]::WriteAllText($permitidos, $conteudo + "`n")
        $verificacao = Invoke-Nativo $keygen.Source @('-Y', 'verify', '-f', $permitidos, '-I', $Principal, '-n', $Espaco,
            '-s', (Join-Path $temp 'SHA256SUMS.sig')) $somas
        if ($verificacao.Codigo -ne 0) {
            Write-Host $verificacao.Texto
            Falhar "a assinatura do SHA256SUMS não é a do Coffrebox" "the SHA256SUMS signature is not Coffrebox's"
        }

        $linhas = @([IO.File]::ReadAllLines($somas) | Where-Object {
                $partes = $_ -split '\s+', 2
                $partes.Count -eq 2 -and $partes[1].TrimStart('*') -ceq $pacote
            })
        if ($linhas.Count -ne 1 -or ($linhas[0] -split '\s+', 2)[0] -cnotmatch '^[0-9a-f]{64}$') {
            Falhar "o SHA256SUMS não traz uma linha única para $pacote" "SHA256SUMS has no single line for $pacote"
        }
        $esperado = ($linhas[0] -split '\s+', 2)[0]
        $calculado = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $temp $pacote)).Hash.ToLowerInvariant()
        if ($calculado -cne $esperado) {
            Falhar "o checksum de $pacote não confere com o SHA256SUMS assinado" `
                "the checksum of $pacote does not match the signed SHA256SUMS"
        }

        $extraido = Join-Path $temp 'x'
        try {
            Expand-Archive -LiteralPath (Join-Path $temp $pacote) -DestinationPath $extraido
        } catch {
            Falhar "não consegui abrir $pacote" "could not extract $pacote"
        }
        $binario = Join-Path $extraido 'coffre.exe'
        if (-not (Test-Path -LiteralPath $binario -PathType Leaf)) {
            Falhar "$pacote não traz o binário coffre.exe" "$pacote does not contain the coffre.exe binary"
        }

        $final = Join-Path $destino 'coffre.exe'
        $novo = Join-Path $destino ".coffre-novo-$PID.exe"
        try {
            New-Item -ItemType Directory -Force -Path $destino | Out-Null
            Copy-Item -LiteralPath $binario -Destination $novo -Force
            Move-Item -LiteralPath $novo -Destination $final -Force
        } catch {
            Remove-Item -LiteralPath $novo -Force -ErrorAction SilentlyContinue
            Falhar "não consegui gravar $final (feche o coffre se estiver aberto)" "could not write $final (close coffre if it is running)"
        }
    } finally {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }

    & $final --version
    Dizer "Instalado em $final." "Installed at $final."
    $noPath = @($env:Path -split ';' | Where-Object { $_ -and $_.TrimEnd('\') -ieq $destino.TrimEnd('\') }).Count -gt 0
    if (-not $noPath) {
        Dizer "A pasta $destino não está no PATH. Para acrescentar: [Environment]::SetEnvironmentVariable('Path', `"$destino;`" + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')" `
            "$destino is not in your PATH. To add it: [Environment]::SetEnvironmentVariable('Path', `"$destino;`" + [Environment]::GetEnvironmentVariable('Path', 'User'), 'User')"
    }
    Dizer "Próximo passo: coffre login (num terminal novo)" "Next step: coffre login (in a new terminal)"
}

# Runs a native program with stdin from a file, byte for byte (piping text from PowerShell, or
# Start-Process -RedirectStandardInput in PowerShell 7, would re-encode it and break the signature),
# and returns its exit code and output.
function Invoke-Nativo([string]$programa, [string[]]$argumentos, $entrada) {
    $inicio = New-Object System.Diagnostics.ProcessStartInfo
    $inicio.FileName = $programa
    $inicio.Arguments = ($argumentos | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
    $inicio.UseShellExecute = $false
    $inicio.RedirectStandardInput = $true
    $inicio.RedirectStandardOutput = $true
    $inicio.RedirectStandardError = $true
    $processo = [System.Diagnostics.Process]::Start($inicio)
    $saida = $processo.StandardOutput.ReadToEndAsync()
    $erro = $processo.StandardError.ReadToEndAsync()
    if ($entrada) {
        $bytes = [IO.File]::ReadAllBytes($entrada)
        $processo.StandardInput.BaseStream.Write($bytes, 0, $bytes.Length)
    }
    $processo.StandardInput.Close()
    $processo.WaitForExit()
    [pscustomobject]@{
        Codigo = $processo.ExitCode
        Texto  = $saida.Result + $erro.Result
    }
}

# Errors print as plain text. Run as a file, the exit code is 1; under `irm | iex`, `exit` would
# close the user's PowerShell window, so it only prints.
try {
    Install-Coffre
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    if ($PSCommandPath) { exit 1 }
}
