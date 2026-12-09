//! `coffre export` (RF-16, ADR-004): o cofre inteiro num arquivo age com uma senha de exportação,
//! que abre sem o servidor e sem a conta (`coffre export open` ou qualquer ferramenta age), e o
//! CSV em texto puro, só depois de uma confirmação que diz o risco.
//!
//! O formato está em `docs/CRYPTO.md` §7. O documento dentro do age é um JSON
//! (`format: "coffrebox-export"`, `version: 1`); a senha passa pelo scrypt do age, não pelo
//! Argon2id da conta, e não é a senha mestra.

use std::fs::File;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use age::secrecy::SecretString;
use anyhow::Result;
use base64::Engine as _;
use coffrebox_core::item::ItemKind;
use coffrebox_core::snapshot::DecryptedSnapshot;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::contrato::{Codigo, emitir, emitir_so_json, falha};
use crate::i18n::texto as t;
use crate::store::load_session;
use crate::{
    SaidaDoGet, conferir_saida, exigir_terminal, gravar_saida, open_trusted_vault, perguntar_sim,
    resolve_vault_id, session_keyset, tela, valor_para_saida,
};

const FORMATO: &str = "coffrebox-export";
const VERSAO: u32 = 1;
/// Mínimo da senha de exportação, em caracteres.
const SENHA_MINIMA: usize = 12;
/// Maior arquivo que o `open` aceita: um cofre com muitos itens de arquivo de 64 KiB cabe com folga.
const ARQUIVO_MAXIMO: u64 = 256 * 1024 * 1024;
const CABECALHO_CSV: &str = "name,kind,value,username,url,note,totp,encoding";

/// O documento dentro do arquivo age. Os nomes dos campos são contrato (`docs/CRYPTO.md` §7).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Documento {
    format: String,
    version: u32,
    exported_at: String,
    vault: Cofre,
    items: Vec<Item>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Cofre {
    id: String,
    name: String,
}

/// Um item: texto em `value`; arquivo (`kind: "arquivo"`) em `value_base64`, com `size`. Zerado ao
/// sair também quando o export para no meio (item de arquivo danificado).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct Item {
    name: String,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    size: Option<u64>,
    #[serde(default)]
    username: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    note: Option<String>,
    #[serde(default)]
    totp: Option<String>,
}

pub(crate) struct OpcoesDoExport {
    pub saida: PathBuf,
    pub csv: bool,
    pub sim: bool,
    pub senha_da_entrada: bool,
}

pub(crate) struct OpcoesDoOpen {
    pub arquivo: PathBuf,
    pub nome: Option<String>,
    pub reveal: bool,
    pub csv: Option<PathBuf>,
    pub sim: bool,
    pub senha_da_entrada: bool,
}

fn tipo(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Segredo => "segredo",
        ItemKind::Login => "login",
        ItemKind::Nota => "nota",
    }
}

/// O documento a partir do cofre aberto e conferido. Item de arquivo quebrado é erro (o mesmo do
/// `get`, que diz como gravar de novo): o export não sai pela metade.
fn documento(dec: &DecryptedSnapshot, vault_id: Uuid) -> Result<Documento> {
    let mut items = Vec::with_capacity(dec.items.len());
    for item in &dec.items {
        let p = &item.payload;
        let comum = |kind: &str| Item {
            name: p.nome.clone(),
            kind: kind.to_string(),
            value: None,
            value_base64: None,
            size: None,
            username: p.usuario.clone(),
            url: p.url.clone(),
            note: p.nota.clone(),
            totp: p.totp.clone(),
        };
        if p.arquivo.is_some() {
            let tamanho = crate::bytes_do_arquivo(p)?.len() as u64;
            let mut arquivo = comum("arquivo");
            arquivo.value_base64 = Some(p.valor.clone());
            arquivo.size = Some(tamanho);
            items.push(arquivo);
        } else {
            let mut texto = comum(tipo(p.tipo));
            texto.value = Some(p.valor.clone());
            items.push(texto);
        }
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(Documento {
        format: FORMATO.to_string(),
        version: VERSAO,
        exported_at: chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        vault: Cofre {
            id: vault_id.to_string(),
            name: dec.meta.nome.clone(),
        },
        items,
    })
}

// --- senha -----------------------------------------------------------------------------------

/// `--passphrase-stdin`: a primeira linha do stdin, sem o fim de linha.
fn primeira_linha() -> Result<Zeroizing<String>> {
    // Capacidade reservada: a linha não realoca (o que deixaria pedaços da senha na memória).
    let mut linha = Zeroizing::new(String::with_capacity(1024));
    io::stdin()
        .lock()
        .read_line(&mut linha)
        .map_err(|_| falha(Codigo::Uso, t("export.senha_ilegivel").to_string()))?;
    while linha.ends_with('\n') || linha.ends_with('\r') {
        linha.pop();
    }
    if linha.is_empty() {
        return Err(falha(Codigo::Uso, t("export.senha_vazia").to_string()));
    }
    Ok(linha)
}

fn pedir(prompt: &str) -> Result<Zeroizing<String>> {
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

/// A senha de um export novo: pedida duas vezes sem eco (ou do stdin), com o mínimo de 12.
fn senha_nova(da_entrada: bool) -> Result<Zeroizing<String>> {
    let senha = if da_entrada {
        primeira_linha()?
    } else if io::stdin().is_terminal() {
        let primeira = pedir(t("export.senha"))?;
        if *primeira != *pedir(t("export.senha_de_novo"))? {
            return Err(falha(
                Codigo::Uso,
                t("export.senhas_diferentes").to_string(),
            ));
        }
        primeira
    } else {
        return Err(falha(Codigo::Uso, t("export.sem_terminal").to_string()));
    };
    if senha.chars().count() < SENHA_MINIMA {
        return Err(falha(
            Codigo::Uso,
            tr!("export.senha_curta", minimo = SENHA_MINIMA),
        ));
    }
    Ok(senha)
}

/// A senha para abrir um export: uma vez, sem eco (ou do stdin).
fn senha_para_abrir(da_entrada: bool) -> Result<SecretString> {
    let senha = if da_entrada {
        primeira_linha()?
    } else if io::stdin().is_terminal() {
        pedir(t("export.senha_abrir"))?
    } else {
        return Err(falha(Codigo::Uso, t("export.sem_terminal").to_string()));
    };
    Ok(SecretString::from(senha.to_string()))
}

// --- age ------------------------------------------------------------------------------------

/// O cabeçalho age de um export tem uns 150 bytes; acima disso, o arquivo não é um export (e um
/// cabeçalho enorme faria o leitor do age trabalhar sem fim).
const CABECALHO_MAXIMO: usize = 4096;
/// Teto do fator de trabalho do scrypt (2 GiB de memória), ao abrir e ao exportar: decisão do dono,
/// 09/12/2026, contra arquivo feito para esgotar a memória; todo export do coffre abre no coffre.
const FATOR_MAXIMO: u8 = 21;

/// Cifra o documento direto no escritor do age (o JSON em claro não passa por um buffer inteiro),
/// com o fator do scrypt calibrado pelo age ou o dado.
fn cifrar_com(doc: &Documento, senha: &str, fator: Option<u8>) -> Result<Vec<u8>> {
    let mut destinatario = age::scrypt::Recipient::new(SecretString::from(senha.to_string()));
    if let Some(fator) = fator {
        destinatario.set_work_factor(fator);
    }
    let cifrador =
        age::Encryptor::with_recipients(std::iter::once(&destinatario as &dyn age::Recipient))?;
    let mut cifrado = Vec::new();
    let mut escritor = cifrador.wrap_output(&mut cifrado)?;
    serde_json::to_writer(&mut escritor, doc)?;
    escritor.finish()?;
    Ok(cifrado)
}

/// Cifra com a calibração do age (cerca de 1 s neste aparelho); numa máquina rápida a ponto de
/// passar do teto, cifra de novo com o teto (21, decisão do dono), para o arquivo abrir no coffre.
fn cifrar(doc: &Documento, senha: &str) -> Result<Vec<u8>> {
    let cifrado = cifrar_com(doc, senha, None)?;
    if fator_do_scrypt(&cifrado).is_some_and(|f| f > FATOR_MAXIMO) {
        return cifrar_com(doc, senha, Some(FATOR_MAXIMO));
    }
    Ok(cifrado)
}

/// Senha errada (ou arquivo de outra senha) é autenticação recusada (5); o resto é arquivo que não
/// é um export válido (3), como os outros arquivos locais.
fn erro_do_age(erro: age::DecryptError) -> anyhow::Error {
    use age::DecryptError as E;
    match erro {
        E::DecryptionFailed | E::KeyDecryptionFailed | E::NoMatchingKeys => falha(
            Codigo::AutenticacaoRecusada,
            t("export.senha_errada").to_string(),
        ),
        E::ExcessiveWork { .. } => falha(
            Codigo::Configuracao,
            t("export.custo_excessivo").to_string(),
        ),
        _ => nao_e_export(),
    }
}

fn nao_e_export() -> anyhow::Error {
    falha(Codigo::Configuracao, t("export.nao_e_export").to_string())
}

/// O fator do scrypt da estrofe `-> scrypt <sal> <fator>` do cabeçalho, se houver.
fn fator_do_scrypt(cabecalho: &[u8]) -> Option<u8> {
    cabecalho
        .split(|b| *b == b'\n')
        .filter_map(|linha| linha.strip_prefix(b"-> scrypt "))
        .find_map(|resto| {
            std::str::from_utf8(resto)
                .ok()?
                .split(' ')
                .nth(1)?
                .parse()
                .ok()
        })
}

/// Um export conferido antes da senha, já na memória (o cifrado não é segredo): o tamanho exato
/// dá a capacidade do texto em claro, mesmo vindo de um pipe.
struct ArquivoExportado {
    decifrador: age::Decryptor<io::Cursor<Vec<u8>>>,
    tamanho: usize,
}

/// Lê o arquivo (até 256 MiB) e confere tudo o que dá sem a senha: fim do cabeçalho nos primeiros
/// 4 KiB, fator do scrypt dentro do teto, cabeçalho válido e cifrado com senha.
fn preparar(caminho: &Path) -> Result<ArquivoExportado> {
    let mostrado = caminho.display().to_string();
    let local = |erro: io::Error| {
        falha(
            crate::importar::codigo_local(&erro),
            tr!("export.ilegivel", caminho = mostrado, erro = erro),
        )
    };
    let mut cifrado = Vec::new();
    File::open(caminho)
        .and_then(|arquivo| arquivo.take(ARQUIVO_MAXIMO + 1).read_to_end(&mut cifrado))
        .map_err(local)?;
    if cifrado.len() as u64 > ARQUIVO_MAXIMO {
        return Err(falha(
            Codigo::Configuracao,
            tr!("export.grande_demais", caminho = mostrado),
        ));
    }
    conferir(cifrado)
}

/// A conferência sem a senha, sobre o arquivo já na memória.
fn conferir(cifrado: Vec<u8>) -> Result<ArquivoExportado> {
    let inicio = &cifrado[..cifrado.len().min(CABECALHO_MAXIMO)];
    // O cabeçalho termina na linha do MAC (`--- <mac>`), que precisa caber nos 4 KiB.
    let fim = inicio
        .windows(5)
        .position(|w| w == b"\n--- ")
        .and_then(|i| inicio[i + 1..].iter().position(|b| *b == b'\n'));
    if fim.is_none() {
        return Err(nao_e_export());
    }
    if let Some(fator) = fator_do_scrypt(inicio).filter(|f| *f > FATOR_MAXIMO) {
        return Err(falha(
            Codigo::Configuracao,
            tr!("export.acima_do_teto", fator = fator),
        ));
    }
    let tamanho = cifrado.len();
    let decifrador = age::Decryptor::new_buffered(io::Cursor::new(cifrado)).map_err(erro_do_age)?;
    if !decifrador.is_scrypt() {
        return Err(falha(
            Codigo::Configuracao,
            t("export.nao_e_senha").to_string(),
        ));
    }
    Ok(ArquivoExportado {
        decifrador,
        tamanho,
    })
}

/// Formato e versão, lidos antes do resto: uma versão nova diz que é nova, e não "não é export".
#[derive(Deserialize)]
struct Cabecalho {
    format: String,
    version: u32,
}

/// Decifra o export conferido com a senha e confere formato e versão.
fn abrir(arquivo: ArquivoExportado, senha: SecretString) -> Result<Documento> {
    let identidade = age::scrypt::Identity::new(senha);
    let mut leitor = arquivo
        .decifrador
        .decrypt(std::iter::once(&identidade as &dyn age::Identity))
        .map_err(erro_do_age)?;
    // O texto em claro é menor que o cifrado: com essa capacidade o buffer não realoca, e nenhuma
    // cópia velha do JSON fica sem zerar.
    let mut claro = Zeroizing::new(Vec::with_capacity(arquivo.tamanho));
    leitor
        .read_to_end(&mut claro)
        .map_err(|_| falha(Codigo::Configuracao, t("export.corrompido").to_string()))?;
    let cabecalho: Cabecalho = serde_json::from_slice(&claro).map_err(|_| nao_e_export())?;
    if cabecalho.format != FORMATO {
        return Err(nao_e_export());
    }
    if cabecalho.version != VERSAO {
        return Err(falha(
            Codigo::Configuracao,
            tr!("export.versao_desconhecida", versao = cabecalho.version),
        ));
    }
    serde_json::from_slice(&claro).map_err(|_| nao_e_export())
}

/// O arquivo ficou só para o dono? Pendrive FAT/exFAT, pasta SMB e alguns volumes externos ignoram
/// a permissão pedida (0600). Fora do Unix não há como conferir.
#[cfg(unix)]
fn so_para_voce(caminho: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(caminho).is_ok_and(|m| m.permissions().mode() & 0o077 == 0)
}

#[cfg(not(unix))]
fn so_para_voce(_caminho: &Path) -> bool {
    true
}

// --- CSV ------------------------------------------------------------------------------------

/// Um campo RFC 4180, escrito direto no buffer do CSV (sem cópia temporária do valor): entre
/// aspas, com as aspas dobradas, quando tem vírgula, aspas ou quebra de linha.
fn campo_csv(saida: &mut String, valor: &str) {
    if !valor.contains([',', '"', '\r', '\n']) {
        saida.push_str(valor);
        return;
    }
    saida.push('"');
    for c in valor.chars() {
        if c == '"' {
            saida.push('"');
        }
        saida.push(c);
    }
    saida.push('"');
}

/// O máximo que um item ocupa no CSV: cada caractere pode dobrar (aspas), mais aspas, vírgulas e
/// CRLF.
fn tamanho_no_csv(i: &Item) -> usize {
    let opcionais = [
        &i.value,
        &i.value_base64,
        &i.username,
        &i.url,
        &i.note,
        &i.totp,
    ];
    let textos: usize = opcionais
        .iter()
        .filter_map(|t| t.as_ref())
        .map(String::len)
        .sum();
    2 * (i.name.len() + i.kind.len() + textos) + 32
}

/// O CSV (RFC 4180, CRLF): os valores como estão, binário em base64 com `encoding=base64`.
fn csv(doc: &Documento) -> Zeroizing<String> {
    // Reserva tudo de uma vez: crescer realocaria e deixaria cópias velhas dos valores na memória.
    let capacidade: usize = doc.items.iter().map(tamanho_no_csv).sum();
    let mut saida = Zeroizing::new(String::with_capacity(CABECALHO_CSV.len() + 2 + capacidade));
    saida.push_str(CABECALHO_CSV);
    saida.push_str("\r\n");
    for item in &doc.items {
        let (valor, encoding) = match &item.value_base64 {
            Some(b64) => (b64.as_str(), "base64"),
            None => (item.value.as_deref().unwrap_or(""), ""),
        };
        let campos = [
            item.name.as_str(),
            item.kind.as_str(),
            valor,
            item.username.as_deref().unwrap_or(""),
            item.url.as_deref().unwrap_or(""),
            item.note.as_deref().unwrap_or(""),
            item.totp.as_deref().unwrap_or(""),
            encoding,
        ];
        for (i, campo) in campos.iter().enumerate() {
            if i > 0 {
                saida.push(',');
            }
            campo_csv(&mut saida, campo);
        }
        saida.push_str("\r\n");
    }
    saida
}

/// O CSV sai em texto puro: só com a confirmação que diz o risco, ou com `--yes` e o aviso no
/// stderr. Sem resposta (fora do terminal, sem `--yes`), nada é gravado.
fn confirmar_csv(sim: bool) -> Result<()> {
    eprintln!("{}", t("export.csv_risco"));
    if sim {
        return Ok(());
    }
    // A confirmação é de quem está no terminal: uma linha a mais num stdin de script não conta.
    if !io::stdin().is_terminal() || !perguntar_sim(t("export.csv_pergunta"), false)? {
        return Err(falha(Codigo::Uso, t("export.csv_cancelado").to_string()));
    }
    Ok(())
}

fn gravar_csv(caminho: &Path, doc: &Documento) -> Result<()> {
    let conteudo = csv(doc);
    gravar_saida(
        &SaidaDoGet {
            caminho: caminho.to_path_buf(),
            force: false,
        },
        conteudo.as_bytes(),
    )?;
    let mostrado = caminho.display().to_string();
    // Texto puro onde outros leem: apaga e recusa (decisão do dono, 09/12/2026).
    if !so_para_voce(caminho) {
        let _ = std::fs::remove_file(caminho);
        return Err(falha(
            Codigo::Configuracao,
            tr!("export.csv_permissao", caminho = mostrado),
        ));
    }
    emitir(
        || json!({ "vault_id": doc.vault.id, "path": mostrado, "format": "csv", "items": doc.items.len() }),
        || {
            tr!(
                "export.csv_gravado",
                caminho = mostrado,
                n = doc.items.len()
            )
        },
    );
    Ok(())
}

// --- comandos -------------------------------------------------------------------------------

/// `coffre export COFRE --out ARQUIVO [--csv [--yes]] [--passphrase-stdin]`.
pub(crate) async fn cmd_export(
    http: &reqwest::Client,
    vault_ref: &str,
    o: OpcoesDoExport,
) -> Result<()> {
    let destino = SaidaDoGet {
        caminho: o.saida.clone(),
        force: false,
    };
    // Tudo o que pode recusar sem o cofre vem antes da rede, e a sessão antes da senha: sem ela,
    // ninguém digita a senha duas vezes à toa.
    conferir_saida(&destino)?;
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let senha = if o.csv {
        confirmar_csv(o.sim)?;
        None
    } else {
        Some(senha_nova(o.senha_da_entrada)?)
    };

    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    let doc = documento(&trusted.snapshot, vault_id)?;

    let Some(senha) = senha else {
        return gravar_csv(&o.saida, &doc);
    };
    gravar_saida(&destino, &cifrar(&doc, &senha)?)?;
    let mostrado = o.saida.display().to_string();
    // Cifrado, ainda protegido pela senha: grava e avisa (decisão do dono, 09/12/2026).
    if !so_para_voce(&o.saida) {
        eprintln!("{}", tr!("export.permissao_aberta", caminho = mostrado));
    }
    emitir(
        || {
            json!({
                "vault_id": vault_id,
                "path": mostrado,
                "format": "age",
                "items": doc.items.len(),
            })
        },
        || {
            tr!(
                "export.gravado",
                caminho = mostrado,
                n = doc.items.len(),
                caminho_shell = crate::argumento_de_shell(&mostrado)
            )
        },
    );
    Ok(())
}

/// Um item do export na saída, com as regras do `get` (77 fora do terminal sem `--reveal`; bytes
/// crus nunca num terminal).
fn mostrar_item(item: &Item, terminal: bool) -> Result<()> {
    let Some(b64) = &item.value_base64 else {
        let valor = item.value.as_deref().unwrap_or("");
        emitir(
            || json!({ "name": item.name, "value": valor }),
            || valor_para_saida(valor, terminal).into_owned(),
        );
        return Ok(());
    };
    // O conteúdo vem de um arquivo, não de um cofre conferido: decodifica antes de entregar, e o
    // tamanho é o dos bytes, não o declarado.
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|_| falha(Codigo::Configuracao, t("export.corrompido").to_string()))?,
    );
    if crate::contrato::json() {
        emitir_so_json(
            || json!({ "name": item.name, "kind": "file", "size": bytes.len(), "content_base64": b64 }),
        );
        return Ok(());
    }
    if terminal {
        return Err(falha(
            Codigo::Uso,
            tr!("item.arquivo_no_terminal", chave = item.name),
        ));
    }
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    out.flush()?;
    Ok(())
}

/// O tipo no `--json` da CLI (`secret`, `login`, `note`, `file`), como no `ls` e no `get`; o do
/// documento (`segredo`, …) fica dentro do arquivo.
fn tipo_no_json(kind: &str) -> &str {
    match kind {
        "segredo" => "secret",
        "nota" => "note",
        "arquivo" => "file",
        outro => outro,
    }
}

fn listar(doc: &Documento) {
    emitir(
        || {
            json!({
                "format": doc.format,
                "version": doc.version,
                "exported_at": doc.exported_at,
                "vault": { "id": doc.vault.id, "name": doc.vault.name },
                "items": doc.items.iter().map(|i| json!({ "name": i.name, "kind": tipo_no_json(&i.kind) })).collect::<Vec<_>>(),
            })
        },
        || {
            doc.items
                .iter()
                .map(|i| tela::linha(&i.name).into_owned())
                .collect::<Vec<_>>()
                .join("\n")
        },
    );
}

/// `coffre export open ARQUIVO [NOME --reveal | --csv --out F [--yes]] [--passphrase-stdin]`, sem
/// servidor e sem sessão.
pub(crate) fn cmd_export_open(o: OpcoesDoOpen) -> Result<()> {
    let terminal = io::stdout().is_terminal();
    if o.nome.is_some() {
        exigir_terminal(o.reveal, terminal)?;
    }
    if let Some(caminho) = &o.csv {
        conferir_saida(&SaidaDoGet {
            caminho: caminho.clone(),
            force: false,
        })?;
        // Sem terminal para confirmar, sem --yes: recusa antes de pedir a senha.
        if !o.sim && !io::stdin().is_terminal() {
            return Err(falha(Codigo::Uso, t("export.csv_cancelado").to_string()));
        }
    }
    let arquivo = preparar(&o.arquivo)?;
    let doc = abrir(arquivo, senha_para_abrir(o.senha_da_entrada)?)?;
    if let Some(caminho) = &o.csv {
        confirmar_csv(o.sim)?;
        return gravar_csv(caminho, &doc);
    }
    let Some(nome) = &o.nome else {
        listar(&doc);
        return Ok(());
    };
    let item = doc.items.iter().find(|i| i.name == *nome).ok_or_else(|| {
        falha(
            Codigo::NaoEncontrado,
            tr!("export.item_nao_encontrado", chave = nome),
        )
    })?;
    mostrar_item(item, terminal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(name: &str, value: &str) -> Item {
        Item {
            name: name.into(),
            kind: "segredo".into(),
            value: Some(value.into()),
            value_base64: None,
            size: None,
            username: None,
            url: None,
            note: None,
            totp: None,
        }
    }

    fn doc(items: Vec<Item>) -> Documento {
        Documento {
            format: FORMATO.into(),
            version: VERSAO,
            exported_at: "2026-12-09T12:00:00Z".into(),
            vault: Cofre {
                id: Uuid::nil().to_string(),
                name: "cofre-ficticio".into(),
            },
            items,
        }
    }

    #[test]
    fn csv_segue_a_rfc_4180_e_marca_o_binario() {
        let mut arquivo = item("certs/tls.pem", "");
        arquivo.kind = "arquivo".into();
        arquivo.value = None;
        arquivo.value_base64 = Some("AAEC".into());
        arquivo.size = Some(3);
        let mut login = item("site", "senha,com\"aspas\"\nquebra");
        login.kind = "login".into();
        login.username = Some("pessoa@ficticio.local".into());
        let texto = csv(&doc(vec![arquivo, login, item("=FORMULA", "valor")]));
        assert_eq!(
            texto.as_str(),
            "name,kind,value,username,url,note,totp,encoding\r\n\
             certs/tls.pem,arquivo,AAEC,,,,,base64\r\n\
             site,login,\"senha,com\"\"aspas\"\"\nquebra\",pessoa@ficticio.local,,,,\r\n\
             =FORMULA,segredo,valor,,,,,\r\n"
        );
    }

    const SENHA: &str = "senha-ficticia-longa";

    fn senha(texto: &str) -> SecretString {
        SecretString::from(texto.to_string())
    }

    /// Confere e abre `bytes` com a senha, sem arquivo (a leitura do arquivo está em tests/exportar.rs).
    fn abrir_bytes(bytes: &[u8], com: &str) -> Result<Documento> {
        conferir(bytes.to_vec()).and_then(|a| abrir(a, senha(com)))
    }

    fn codigo(resultado: Result<Documento>) -> Codigo {
        crate::contrato::codigo_de(&resultado.err().expect("devia falhar"))
    }

    fn cifrado() -> Vec<u8> {
        let original = doc(vec![item("DATABASE_URL", "postgres://ficticio")]);
        cifrar(&original, SENHA).unwrap()
    }

    #[test]
    fn age_vai_e_volta_e_senha_errada_e_5() {
        let cifrado = cifrado();
        assert!(cifrado.starts_with(b"age-encryption.org/v1\n"));
        let aberto = abrir_bytes(&cifrado, SENHA).unwrap();
        assert_eq!(
            aberto.items[0].value.as_deref(),
            Some("postgres://ficticio")
        );
        assert_eq!(
            codigo(abrir_bytes(&cifrado, "outra-senha-ficticia")),
            Codigo::AutenticacaoRecusada
        );
        assert_eq!(
            codigo(abrir_bytes(b"isto nao e um arquivo age", SENHA)),
            Codigo::Configuracao
        );
    }

    #[test]
    fn arquivo_danificado_sai_com_3() {
        let cifrado = cifrado();
        // Truncado.
        assert_eq!(
            codigo(abrir_bytes(&cifrado[..cifrado.len() - 10], SENHA)),
            Codigo::Configuracao
        );
        // Um caractere do MAC do cabeçalho trocado.
        let mac = cifrado.windows(4).position(|w| w == b"--- ").unwrap() + 6;
        let mut adulterado = cifrado.clone();
        adulterado[mac] = if adulterado[mac] == b'A' { b'B' } else { b'A' };
        assert_eq!(
            codigo(abrir_bytes(&adulterado, SENHA)),
            Codigo::Configuracao
        );
        // Um byte do conteúdo cifrado trocado.
        let mut adulterado = cifrado.clone();
        let ultimo = adulterado.len() - 1;
        adulterado[ultimo] ^= 1;
        assert_eq!(
            codigo(abrir_bytes(&adulterado, SENHA)),
            Codigo::Configuracao
        );
    }

    #[test]
    fn so_abre_export_com_senha_e_dentro_do_teto() {
        // Cifrado para uma chave, não com senha.
        let chave = age::pq::Identity::generate();
        let destinatario = chave.to_public();
        let mut para_chave = Vec::new();
        let mut escritor =
            age::Encryptor::with_recipients(std::iter::once(&destinatario as &dyn age::Recipient))
                .unwrap()
                .wrap_output(&mut para_chave)
                .unwrap();
        escritor.write_all(b"{}").unwrap();
        escritor.finish().unwrap();
        assert_eq!(
            codigo(abrir_bytes(&para_chave, SENHA)),
            Codigo::Configuracao
        );

        // Fator do scrypt acima do teto: recusado no cabeçalho, antes do scrypt.
        let cabecalho = |fator: u8| {
            format!(
                "age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA {fator}\nAAAA\n--- AAAA\nconteudo"
            )
        };
        let erro = abrir_bytes(cabecalho(FATOR_MAXIMO + 1).as_bytes(), SENHA)
            .err()
            .unwrap();
        assert_eq!(crate::contrato::codigo_de(&erro), Codigo::Configuracao);
        assert!(format!("{erro:#}").contains(&(FATOR_MAXIMO + 1).to_string()));
        assert_eq!(fator_do_scrypt(cabecalho(18).as_bytes()), Some(18));

        // Cabeçalho que não termina nos 4 KiB.
        let enorme = format!(
            "age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 18\n{}",
            "A".repeat(5000)
        );
        assert_eq!(
            codigo(abrir_bytes(enorme.as_bytes(), SENHA)),
            Codigo::Configuracao
        );
    }
}
