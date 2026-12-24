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

use anyhow::Result;
use base64::Engine as _;
use coffrebox_core::exportar::{
    self as formato, ArquivoExportado, Documento, ErroExport, Item, SENHA_MINIMA,
};
use serde_json::json;
use zeroize::Zeroizing;

use crate::contrato::{Codigo, emitir, emitir_so_json, falha};
use crate::i18n::texto as t;
use crate::store::load_session;
use crate::{
    SaidaDoGet, conferir_saida, exigir_terminal, gravar_saida, open_trusted_vault, perguntar_sim,
    resolve_vault_id, session_keyset, tela, valor_para_saida,
};

/// Maior arquivo que o `open` aceita: um cofre com muitos itens de arquivo de 64 KiB cabe com folga.
const ARQUIVO_MAXIMO: u64 = formato::ARQUIVO_MAXIMO as u64;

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
fn senha_para_abrir(da_entrada: bool) -> Result<Zeroizing<String>> {
    let senha = if da_entrada {
        primeira_linha()?
    } else if io::stdin().is_terminal() {
        pedir(t("export.senha_abrir"))?
    } else {
        return Err(falha(Codigo::Uso, t("export.sem_terminal").to_string()));
    };
    Ok(senha)
}

// --- age ------------------------------------------------------------------------------------

/// Erro do formato do export (core) na saída da CLI: o código e a mensagem de sempre.
fn falha_do_export(erro: ErroExport) -> anyhow::Error {
    match erro {
        ErroExport::ArquivoDanificado(nome) => crate::falha_arquivo_quebrado(&nome),
        ErroExport::SenhaErrada => falha(
            Codigo::AutenticacaoRecusada,
            t("export.senha_errada").to_string(),
        ),
        ErroExport::CustoExcessivo => falha(
            Codigo::Configuracao,
            t("export.custo_excessivo").to_string(),
        ),
        ErroExport::NaoEExport => falha(Codigo::Configuracao, t("export.nao_e_export").to_string()),
        ErroExport::AcimaDoTeto(fator) => falha(
            Codigo::Configuracao,
            tr!("export.acima_do_teto", fator = fator),
        ),
        ErroExport::NaoESenha => falha(Codigo::Configuracao, t("export.nao_e_senha").to_string()),
        ErroExport::VersaoDesconhecida(versao) => falha(
            Codigo::Configuracao,
            tr!("export.versao_desconhecida", versao = versao),
        ),
        ErroExport::Corrompido => falha(Codigo::Configuracao, t("export.corrompido").to_string()),
        ErroExport::SenhaCurta => falha(
            Codigo::Uso,
            tr!("export.senha_curta", minimo = SENHA_MINIMA),
        ),
        // Escrever num `Vec` com um único destinatário scrypt não falha; se falhar, é interno.
        _ => falha(Codigo::Interno, erro.to_string()),
    }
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
    formato::conferir(cifrado).map_err(|erro| match erro {
        ErroExport::GrandeDemais => falha(
            Codigo::Configuracao,
            tr!("export.grande_demais", caminho = mostrado),
        ),
        outro => falha_do_export(outro),
    })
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
    let conteudo = formato::csv(doc);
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
    let doc = formato::documento(&trusted.snapshot, chrono::Utc::now().timestamp())
        .map_err(falha_do_export)?;

    let Some(senha) = senha else {
        return gravar_csv(&o.saida, &doc);
    };
    let cifrado = formato::cifrar(&doc, &senha).map_err(falha_do_export)?;
    gravar_saida(&destino, &cifrado)?;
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
    let doc =
        formato::abrir(arquivo, &senha_para_abrir(o.senha_da_entrada)?).map_err(falha_do_export)?;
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
    use coffrebox_core::exportar::{Cofre, FATOR_MAXIMO, FORMATO, VERSAO, fator_do_scrypt};
    use std::io::Write;
    use uuid::Uuid;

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
        let texto = formato::csv(&doc(vec![arquivo, login, item("=FORMULA", "valor")]));
        assert_eq!(
            texto.as_str(),
            "name,kind,value,username,url,note,totp,encoding\r\n\
             certs/tls.pem,arquivo,AAEC,,,,,base64\r\n\
             site,login,\"senha,com\"\"aspas\"\"\nquebra\",pessoa@ficticio.local,,,,\r\n\
             =FORMULA,segredo,valor,,,,,\r\n"
        );
    }

    const SENHA: &str = "senha-ficticia-longa";

    /// Confere e abre `bytes` com a senha, sem arquivo (a leitura do arquivo está em tests/exportar.rs).
    fn abrir_bytes(bytes: &[u8], com: &str) -> Result<Documento> {
        formato::conferir(bytes.to_vec())
            .and_then(|a| formato::abrir(a, com))
            .map_err(falha_do_export)
    }

    fn codigo(resultado: Result<Documento>) -> Codigo {
        crate::contrato::codigo_de(&resultado.err().expect("devia falhar"))
    }

    fn cifrado() -> Vec<u8> {
        let original = doc(vec![item("DATABASE_URL", "postgres://ficticio")]);
        formato::cifrar(&original, SENHA).unwrap()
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
