#!/bin/sh
# Coffrebox CLI installer for Linux and macOS.
#
#   curl -fsSL https://coffrebox.net/install.sh | sh
#
# Downloads the `coffre` binary for this system from a release of
# https://github.com/brunosps/coffrebox-sdk, checks the release owner's SSH signature over
# SHA256SUMS, then the checksum of the archive, and only then installs it in ~/.local/bin, without
# sudo. If any step fails, nothing is installed.
#
# Environment:
#   COFFRE_VERSION       version to install, e.g. 0.4.0 (default: the latest release, which must
#                        not be older than MINIMA below)
#   COFFRE_INSTALL_DIR   where to install (default: $HOME/.local/bin)
# For tests only (whoever controls your environment already controls your machine):
#   COFFRE_RELEASE_BASE     releases URL instead of GitHub's
#   COFFRE_ALLOWED_SIGNERS  allowed_signers content instead of the key below
#
# Releases before 0.4.0 are not signed and are refused. To check a download by hand, see
# https://coffrebox.net/docs/en/cli#install.
set -eu

# The release owner's public key (ssh-keygen allowed_signers format). The private key never touches
# GitHub: a stolen GitHub account alone cannot publish a binary this script accepts.
ASSINANTES='releases@coffrebox.net namespaces="coffrebox-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICxfBIYFs5PDtqMqD4oaoRkz11ZN8yND8Z/S50i+3uYn'
PRINCIPAL='releases@coffrebox.net'
ESPACO='coffrebox-release'
RELEASES='https://github.com/brunosps/coffrebox-sdk/releases'
# The oldest version the "latest" release may point at. Raised when a release fixes a security
# problem, so that marking an older signed release as latest on GitHub does not downgrade anyone.
MINIMA='0.4.0'

# Same rule as the CLI: the first of LC_ALL, LC_MESSAGES and LANG that is set decides.
case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in
    pt*) PT=1 ;;
    *) PT= ;;
esac

dizer() {
    if [ -n "$PT" ]; then printf '%s\n' "$1"; else printf '%s\n' "$2"; fi
}

falhar() {
    if [ -n "$PT" ]; then
        printf 'erro: %s\nnada foi instalado. Guia: https://coffrebox.net/docs/cli#instalar\n' "$1" >&2
    else
        printf 'error: %s\nnothing was installed. Guide: https://coffrebox.net/docs/en/cli#install\n' "$2" >&2
    fi
    exit 1
}

precisa() {
    command -v "$1" >/dev/null 2>&1 || falhar "falta o comando $1" "missing command: $1"
}

# 0 when version $1 is older than $2 (both already checked as X.Y.Z).
mais_antiga() {
    _a=$1
    _b=$2
    for _parte in 1 2 3; do
        _x=${_a%%.*}
        _y=${_b%%.*}
        [ "$_x" -lt "$_y" ] && return 0
        [ "$_x" -gt "$_y" ] && return 1
        _a=${_a#*.}
        _b=${_b#*.}
    done
    return 1
}

principal() {
    precisa uname
    precisa curl
    precisa tar
    precisa mktemp
    precisa awk

    processador=$(uname -m)
    case "$processador" in
        x86_64 | amd64) processador=x86_64 ;;
        aarch64 | arm64) processador=aarch64 ;;
        *)
            falhar "não há binário pronto para este processador ($processador); use cargo install coffrebox-cli --locked" \
                "there is no prebuilt binary for this CPU ($processador); use cargo install coffrebox-cli --locked"
            ;;
    esac
    sistema=$(uname -s)
    case "$sistema" in
        Linux) alvo="$processador-unknown-linux-musl" ;;
        Darwin) alvo="$processador-apple-darwin" ;;
        *)
            falhar "sistema sem instalador ($sistema); no Windows, use o install.ps1" \
                "no installer for this system ($sistema); on Windows, use install.ps1"
            ;;
    esac

    base=${COFFRE_RELEASE_BASE:-$RELEASES}
    base=${base%/}
    # Only HTTPS, redirects included. The test override may point at a local HTTP server.
    if [ -n "${COFFRE_RELEASE_BASE:-}" ]; then protocolo='=http,https'; else protocolo='=https'; fi

    versao=${COFFRE_VERSION:-}
    versao=${versao#cli-}
    versao=${versao#v}
    if [ -z "$versao" ]; then
        endereco=$(baixar -I -o /dev/null -w '%{url_effective}' "$base/latest") ||
            falhar "não consegui descobrir a última versão em $base/latest" \
                "could not find the latest version at $base/latest"
        etiqueta=${endereco##*/}
        case "$etiqueta" in
            cli-v*) versao=${etiqueta#cli-v} ;;
            *)
                falhar "a última release não é da CLI ($etiqueta); escolha a versão com COFFRE_VERSION" \
                    "the latest release is not a CLI release ($etiqueta); pick one with COFFRE_VERSION"
                ;;
        esac
    fi
    printf '%s\n' "$versao" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$' ||
        falhar "versão inválida: $versao (use o formato 0.4.0)" "invalid version: $versao (use the 0.4.0 format)"
    if [ -z "${COFFRE_VERSION:-}" ] && mais_antiga "$versao" "$MINIMA"; then
        falhar "a última release ($versao) é mais antiga que a $MINIMA, a mínima deste instalador" \
            "the latest release ($versao) is older than $MINIMA, the minimum for this installer"
    fi

    [ -n "${HOME:-}" ] || [ -n "${COFFRE_INSTALL_DIR:-}" ] ||
        falhar "defina HOME ou COFFRE_INSTALL_DIR" "set HOME or COFFRE_INSTALL_DIR"
    destino=${COFFRE_INSTALL_DIR:-$HOME/.local/bin}

    temp=$(mktemp -d 2>/dev/null || mktemp -d -t coffre) ||
        falhar "não consegui criar uma pasta temporária" "could not create a temporary folder"
    trap 'rm -rf "$temp"' EXIT
    trap 'exit 1' HUP INT TERM

    pacote="coffre-$versao-$alvo.tar.gz"
    origem="$base/download/cli-v$versao"
    dizer "Baixando o coffre $versao ($alvo)..." "Downloading coffre $versao ($alvo)..."
    baixar -o "$temp/$pacote" "$origem/$pacote" ||
        falhar "não consegui baixar $origem/$pacote" "could not download $origem/$pacote"
    baixar -o "$temp/SHA256SUMS" "$origem/SHA256SUMS" ||
        falhar "não consegui baixar o SHA256SUMS da $versao" "could not download SHA256SUMS for $versao"
    baixar -o "$temp/SHA256SUMS.sig" "$origem/SHA256SUMS.sig" ||
        falhar "a $versao não tem a assinatura SHA256SUMS.sig (as versões antes da 0.4.0 não são assinadas)" \
            "$versao has no SHA256SUMS.sig signature (versions before 0.4.0 are not signed)"

    conferir_assinatura
    conferir_checksum

    mkdir "$temp/x"
    tar -xzf "$temp/$pacote" -C "$temp/x" coffre ||
        falhar "não consegui abrir $pacote" "could not extract $pacote"
    if [ ! -f "$temp/x/coffre" ] || [ -L "$temp/x/coffre" ]; then
        falhar "$pacote não traz o binário coffre" "$pacote does not contain the coffre binary"
    fi

    mkdir -p "$destino" || falhar "não consegui criar $destino" "could not create $destino"
    novo="$destino/.coffre-novo-$$"
    if ! { cp "$temp/x/coffre" "$novo" && chmod 755 "$novo" && mv -f "$novo" "$destino/coffre"; }; then
        rm -f "$novo"
        falhar "não consegui gravar $destino/coffre" "could not write $destino/coffre"
    fi

    "$destino/coffre" --version
    dizer "Instalado em $destino/coffre." "Installed at $destino/coffre."
    case ":${PATH:-}:" in
        *":$destino:"*) ;;
        *)
            dizer "A pasta $destino não está no PATH. Acrescente ao arquivo do seu shell: export PATH=\"$destino:\$PATH\"" \
                "$destino is not in your PATH. Add this to your shell profile: export PATH=\"$destino:\$PATH\""
            ;;
    esac
    dizer "Próximo passo: coffre login" "Next step: coffre login"
}

baixar() {
    curl --proto "$protocolo" --proto-redir "$protocolo" --tlsv1.2 -fsSL --retry 2 "$@"
}

# The signature comes first: until it checks out, SHA256SUMS is just a file from the internet.
conferir_assinatura() {
    if ! command -v ssh-keygen >/dev/null 2>&1; then
        falhar "falta o ssh-keygen (OpenSSH 8.1 ou mais novo) para conferir a assinatura" \
            "ssh-keygen (OpenSSH 8.1 or newer) is needed to check the signature"
    fi
    # OpenSSH before 8.1 does not know -Y: getopt says "unknown/invalid option" instead.
    if ! LC_ALL=C ssh-keygen -Y 2>&1 | grep -q 'requires an argument'; then
        falhar "este ssh-keygen não confere assinaturas (precisa do OpenSSH 8.1 ou mais novo); confira à mão pelo guia" \
            "this ssh-keygen cannot check signatures (OpenSSH 8.1 or newer is needed); check by hand with the guide"
    fi
    printf '%s\n' "${COFFRE_ALLOWED_SIGNERS:-$ASSINANTES}" >"$temp/allowed_signers"
    if ! ssh-keygen -Y verify -f "$temp/allowed_signers" -I "$PRINCIPAL" -n "$ESPACO" \
        -s "$temp/SHA256SUMS.sig" <"$temp/SHA256SUMS" >"$temp/verificacao" 2>&1; then
        cat "$temp/verificacao" >&2
        falhar "a assinatura do SHA256SUMS não é a do Coffrebox" \
            "the SHA256SUMS signature is not Coffrebox's"
    fi
}

conferir_checksum() {
    quantas=$(awk -v f="$pacote" '$2 == f || $2 == "*" f { n++ } END { print n + 0 }' "$temp/SHA256SUMS")
    linha=$(awk -v f="$pacote" '$2 == f || $2 == "*" f' "$temp/SHA256SUMS")
    esperado=${linha%% *}
    if [ "$quantas" != 1 ] || ! printf '%s\n' "$esperado" | grep -Eq '^[0-9a-f]{64}$'; then
        falhar "o SHA256SUMS não traz uma linha única para $pacote" "SHA256SUMS has no single line for $pacote"
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        calculado=$(sha256sum "$temp/$pacote")
    elif command -v shasum >/dev/null 2>&1; then
        calculado=$(shasum -a 256 "$temp/$pacote")
    else
        falhar "falta sha256sum ou shasum" "missing sha256sum or shasum"
    fi
    calculado=${calculado%% *}
    if [ "$calculado" != "$esperado" ]; then
        falhar "o checksum de $pacote não confere com o SHA256SUMS assinado" \
            "the checksum of $pacote does not match the signed SHA256SUMS"
    fi
}

principal "$@"
