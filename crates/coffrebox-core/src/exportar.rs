//! Export de um cofre (ADR-004, `docs/CRYPTO.md` §7): o cofre inteiro num arquivo age com senha (scrypt), com
//! o JSON `coffrebox-export` v1 dentro, e o CSV em texto puro. A CLI (`coffre export`) e o cofre web (pelo
//! WASM) usam estas mesmas funções, então os dois geram o mesmo arquivo, que abre com `coffre export open` ou
//! com qualquer ferramenta age. Sem I/O: quem chama lê e grava.
//!
//! Feature `export` (o age e o scrypt só entram onde se exporta).

use std::io::{self, Read};

use age::secrecy::SecretString;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::item::ItemKind;
use crate::snapshot::DecryptedSnapshot;

pub const FORMATO: &str = "coffrebox-export";
pub const VERSAO: u32 = 1;
/// Mínimo da senha de exportação, em caracteres.
pub const SENHA_MINIMA: usize = 12;
/// Teto do fator de trabalho do scrypt ao abrir (2 GiB de memória): decisão do dono, 09/12/2026, contra
/// arquivo feito para esgotar a memória.
pub const FATOR_MAXIMO: u8 = 21;
/// Fator do scrypt de todo export, da CLI e da web (TechSpec da Fase 8, aprovado em 13/12/2026): cerca de
/// 256 MiB e 1 s no navegador, e abaixo do teto de 20 do `typage`, então o arquivo abre em qualquer
/// ferramenta age.
pub const FATOR: u8 = 18;
/// Maior export que [`conferir`] aceita (o cofre inteiro em base64 fica bem abaixo disso).
pub const ARQUIVO_MAXIMO: usize = 256 * 1024 * 1024;
/// O cabeçalho age de um export tem uns 150 bytes; acima disso, o arquivo não é um export (e um
/// cabeçalho enorme faria o leitor do age trabalhar sem fim).
#[doc(hidden)]
pub const CABECALHO_MAXIMO: usize = 4096;
#[doc(hidden)]
pub const CABECALHO_CSV: &str = "name,kind,value,username,url,note,totp,encoding";

/// O documento dentro do arquivo age. Os nomes dos campos são contrato (`docs/CRYPTO.md` §7).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Documento {
    pub format: String,
    pub version: u32,
    pub exported_at: String,
    pub vault: Cofre,
    pub items: Vec<Item>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Cofre {
    pub id: String,
    pub name: String,
}

/// Um item: texto em `value`; arquivo (`kind: "arquivo"`) em `value_base64`, com `size`. Zerado ao
/// sair também quando o export para no meio (item de arquivo danificado).
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Item {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_base64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub totp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ErroExport {
    /// A senha de exportação tem menos de [`SENHA_MINIMA`] caracteres.
    #[error("the export passphrase is too short")]
    SenhaCurta,
    /// O arquivo passa de [`ARQUIVO_MAXIMO`].
    #[error("the export file is too large")]
    GrandeDemais,
    /// O item de arquivo com este nome está danificado (o `get` diz como gravar de novo).
    #[error("a file item is damaged")]
    ArquivoDanificado(String),
    #[error("wrong export passphrase")]
    SenhaErrada,
    /// O age recusou o fator do scrypt. Não deve acontecer: [`conferir`] recusa acima do teto antes, e
    /// [`abrir`] aceita até o teto. Fica como defesa.
    #[error("the scrypt work factor needs too much work to open")]
    CustoExcessivo,
    #[error("not a Coffrebox export")]
    NaoEExport,
    #[error("scrypt work factor {0} is above the limit")]
    AcimaDoTeto(u8),
    #[error("the export is not passphrase-encrypted")]
    NaoESenha,
    #[error("unknown export version {0}")]
    VersaoDesconhecida(u32),
    #[error("the export is damaged")]
    Corrompido,
    #[error("the export could not be encrypted")]
    Cifra,
}

fn tipo(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Segredo => "segredo",
        ItemKind::Login => "login",
        ItemKind::Nota => "nota",
    }
}

/// `segundos` (Unix, UTC) em RFC 3339 com segundos e `Z`, como `2026-12-13T12:00:00Z`: a mesma forma na
/// CLI e na web (o `toISOString` do navegador traria milissegundos). Algoritmo `civil_from_days` de
/// Howard Hinnant, sem dependência de data.
fn rfc3339(segundos: i64) -> String {
    let dias = segundos.div_euclid(86_400);
    let resto = segundos.rem_euclid(86_400);
    let z = dias + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let dia = doy - (153 * mp + 2) / 5 + 1;
    let mes = if mp < 10 { mp + 3 } else { mp - 9 };
    let ano = yoe + era * 400 + i64::from(mes <= 2);
    format!(
        "{ano:04}-{mes:02}-{dia:02}T{:02}:{:02}:{:02}Z",
        resto / 3_600,
        resto % 3_600 / 60,
        resto % 60
    )
}

/// O documento a partir do cofre aberto e conferido (o ID é o do snapshot conferido). Item de arquivo
/// quebrado é erro: o export não sai pela metade. `exportado_em` em segundos Unix (UTC).
pub fn documento(dec: &DecryptedSnapshot, exportado_em: i64) -> Result<Documento, ErroExport> {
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
            let tamanho = p
                .bytes_do_arquivo()
                .map_err(|_| ErroExport::ArquivoDanificado(p.nome.clone()))?
                .len() as u64;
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
        exported_at: rfc3339(exportado_em),
        vault: Cofre {
            id: dec.vault_id.to_string(),
            name: dec.meta.nome.clone(),
        },
        items,
    })
}

/// Cifra o documento com a senha (no mínimo [`SENHA_MINIMA`] caracteres), numa estrofe scrypt de fator
/// [`FATOR`], direto no escritor do age: o JSON em claro não passa por um buffer inteiro.
pub fn cifrar(doc: &Documento, senha: &str) -> Result<Vec<u8>, ErroExport> {
    // Caracteres, e não bytes nem unidades UTF-16: a mesma conta na CLI e na web.
    if senha.chars().count() < SENHA_MINIMA {
        return Err(ErroExport::SenhaCurta);
    }
    let mut destinatario = age::scrypt::Recipient::new(SecretString::from(senha.to_string()));
    destinatario.set_work_factor(FATOR);
    let cifrador =
        age::Encryptor::with_recipients(std::iter::once(&destinatario as &dyn age::Recipient))
            .map_err(|_| ErroExport::Cifra)?;
    let mut cifrado = Vec::new();
    let mut escritor = cifrador
        .wrap_output(&mut cifrado)
        .map_err(|_| ErroExport::Cifra)?;
    serde_json::to_writer(&mut escritor, doc).map_err(|_| ErroExport::Cifra)?;
    escritor.finish().map_err(|_| ErroExport::Cifra)?;
    Ok(cifrado)
}

/// Senha errada (ou arquivo de outra senha) é senha errada; o resto é arquivo que não é um export válido.
fn erro_do_age(erro: age::DecryptError) -> ErroExport {
    use age::DecryptError as E;
    match erro {
        E::DecryptionFailed | E::KeyDecryptionFailed | E::NoMatchingKeys => ErroExport::SenhaErrada,
        E::ExcessiveWork { .. } => ErroExport::CustoExcessivo,
        _ => ErroExport::NaoEExport,
    }
}

/// O fator do scrypt da estrofe `-> scrypt <sal> <fator>` do cabeçalho, se houver.
#[doc(hidden)]
pub fn fator_do_scrypt(cabecalho: &[u8]) -> Option<u8> {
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

/// Um export conferido antes da senha, já na memória (o cifrado não é segredo): o tamanho exato dá a
/// capacidade do texto em claro.
pub struct ArquivoExportado {
    decifrador: age::Decryptor<io::Cursor<Vec<u8>>>,
    tamanho: usize,
}

/// A conferência sem a senha: tamanho até [`ARQUIVO_MAXIMO`], fim do cabeçalho nos primeiros 4 KiB, fator
/// do scrypt dentro do teto, cabeçalho válido e cifrado com senha.
///
/// Só a CLI abre exports. O WASM não expõe [`conferir`] nem [`abrir`]: no wasm32, o scrypt de fator 21
/// (2 GiB) não cabe na memória e pararia a instância que guarda as chaves da sessão.
pub fn conferir(cifrado: Vec<u8>) -> Result<ArquivoExportado, ErroExport> {
    conferir_ate(cifrado, ARQUIVO_MAXIMO)
}

fn conferir_ate(cifrado: Vec<u8>, maximo: usize) -> Result<ArquivoExportado, ErroExport> {
    if cifrado.len() > maximo {
        return Err(ErroExport::GrandeDemais);
    }
    let inicio = &cifrado[..cifrado.len().min(CABECALHO_MAXIMO)];
    // O cabeçalho termina na linha do MAC (`--- <mac>`), que precisa caber nos 4 KiB.
    let fim = inicio
        .windows(5)
        .position(|w| w == b"\n--- ")
        .and_then(|i| inicio[i + 1..].iter().position(|b| *b == b'\n'));
    if fim.is_none() {
        return Err(ErroExport::NaoEExport);
    }
    if let Some(fator) = fator_do_scrypt(inicio).filter(|f| *f > FATOR_MAXIMO) {
        return Err(ErroExport::AcimaDoTeto(fator));
    }
    let tamanho = cifrado.len();
    let decifrador = age::Decryptor::new_buffered(io::Cursor::new(cifrado)).map_err(erro_do_age)?;
    if !decifrador.is_scrypt() {
        return Err(ErroExport::NaoESenha);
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
pub fn abrir(arquivo: ArquivoExportado, senha: &str) -> Result<Documento, ErroExport> {
    let mut identidade = age::scrypt::Identity::new(SecretString::from(senha.to_string()));
    // O limite é o teto do Coffrebox (21, decisão do dono de 09/12/2026), e não o "calibrado + 4" do age:
    // senão um arquivo de fator 18 da web não abriria numa máquina lenta ou ocupada.
    identidade.set_max_work_factor(FATOR_MAXIMO);
    let mut leitor = arquivo
        .decifrador
        .decrypt(std::iter::once(&identidade as &dyn age::Identity))
        .map_err(erro_do_age)?;
    // O texto em claro é menor que o cifrado: com essa capacidade o buffer não realoca, e nenhuma
    // cópia velha do JSON fica sem zerar.
    let mut claro = Zeroizing::new(Vec::with_capacity(arquivo.tamanho));
    leitor
        .read_to_end(&mut claro)
        .map_err(|_| ErroExport::Corrompido)?;
    let cabecalho: Cabecalho =
        serde_json::from_slice(&claro).map_err(|_| ErroExport::NaoEExport)?;
    if cabecalho.format != FORMATO {
        return Err(ErroExport::NaoEExport);
    }
    if cabecalho.version != VERSAO {
        return Err(ErroExport::VersaoDesconhecida(cabecalho.version));
    }
    serde_json::from_slice(&claro).map_err(|_| ErroExport::NaoEExport)
}

/// Um campo RFC 4180, escrito direto no buffer do CSV (sem cópia temporária do valor): entre aspas, com
/// as aspas dobradas, quando tem vírgula, aspas ou quebra de linha.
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

/// O máximo que um item ocupa no CSV: cada caractere pode dobrar (aspas), mais aspas, vírgulas e CRLF.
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
pub fn csv(doc: &Documento) -> Zeroizing<String> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn doc() -> Documento {
        Documento {
            format: FORMATO.into(),
            version: VERSAO,
            exported_at: "2026-12-13T12:00:00Z".into(),
            vault: Cofre {
                id: "00000000-0000-4000-8000-000000000000".into(),
                name: "Cofre fictício".into(),
            },
            items: vec![
                Item {
                    name: "API".into(),
                    kind: "segredo".into(),
                    value: Some("valor, com \"aspas\"\nem duas linhas".into()),
                    value_base64: None,
                    size: None,
                    username: None,
                    url: None,
                    note: None,
                    totp: None,
                },
                Item {
                    name: "cert.pem".into(),
                    kind: "arquivo".into(),
                    value: None,
                    value_base64: Some("AAEC".into()),
                    size: Some(3),
                    username: None,
                    url: None,
                    note: None,
                    totp: None,
                },
            ],
        }
    }

    const SENHA: &str = "senha de exportação fictícia";

    #[test]
    fn ida_e_volta_com_o_fator_da_web() {
        let cifrado = cifrar(&doc(), SENHA).unwrap();
        assert!(cifrado.starts_with(b"age-encryption.org/v1\n"));
        assert_eq!(fator_do_scrypt(&cifrado), Some(FATOR));
        let aberto = abrir(conferir(cifrado).unwrap(), SENHA).unwrap();
        assert_eq!(aberto.vault.name, "Cofre fictício");
        assert_eq!(aberto.items.len(), 2);
        assert_eq!(aberto.items[1].value_base64.as_deref(), Some("AAEC"));
    }

    #[test]
    fn senha_errada_e_arquivo_que_nao_e_export() {
        let cifrado = cifrar(&doc(), SENHA).unwrap();
        assert!(matches!(
            abrir(conferir(cifrado).unwrap(), "outra senha qualquer"),
            Err(ErroExport::SenhaErrada)
        ));
        assert!(matches!(
            conferir(b"nada a ver com age".to_vec()),
            Err(ErroExport::NaoEExport)
        ));
    }

    #[test]
    fn fator_acima_do_teto_e_recusado_antes_da_senha() {
        let cifrado = cifrar(&doc(), SENHA).unwrap();
        let texto = String::from_utf8_lossy(&cifrado[..200]).to_string();
        let trocado = texto.replace(&format!(" {FATOR}\n"), " 22\n");
        assert_ne!(texto, trocado, "o cabeçalho deveria trazer o fator");
        let mut adulterado = trocado.into_bytes();
        adulterado.extend_from_slice(&cifrado[200..]);
        assert!(matches!(
            conferir(adulterado),
            Err(ErroExport::AcimaDoTeto(22))
        ));
    }

    #[test]
    fn versao_nova_diz_que_e_nova() {
        let mut d = doc();
        d.version = 2;
        let cifrado = cifrar(&d, SENHA).unwrap();
        assert!(matches!(
            abrir(conferir(cifrado).unwrap(), SENHA),
            Err(ErroExport::VersaoDesconhecida(2))
        ));
    }

    #[test]
    fn senha_curta_nao_cifra() {
        // 11 caracteres (com acento: 12 bytes) é curta; 12 caracteres passa.
        assert_eq!(
            cifrar(&doc(), "senha-curtã").err(),
            Some(ErroExport::SenhaCurta)
        );
        assert!(cifrar(&doc(), "senha-certa!").is_ok());
    }

    #[test]
    fn arquivo_adulterado_nao_abre() {
        let cifrado = cifrar(&doc(), SENHA).unwrap();
        let abrir_bytes = |b: Vec<u8>| conferir(b).and_then(|a| abrir(a, SENHA));
        // Truncado.
        assert!(matches!(
            abrir_bytes(cifrado[..cifrado.len() - 10].to_vec()),
            Err(ErroExport::Corrompido | ErroExport::NaoEExport)
        ));
        // Um caractere do MAC do cabeçalho trocado.
        let mac = cifrado.windows(4).position(|w| w == b"--- ").unwrap() + 6;
        let mut adulterado = cifrado.clone();
        adulterado[mac] = if adulterado[mac] == b'A' { b'B' } else { b'A' };
        assert!(abrir_bytes(adulterado).is_err());
        // Um byte do conteúdo cifrado trocado.
        let mut adulterado = cifrado.clone();
        let ultimo = adulterado.len() - 1;
        adulterado[ultimo] ^= 1;
        assert_eq!(abrir_bytes(adulterado).err(), Some(ErroExport::Corrompido));
    }

    #[test]
    fn cabecalho_enorme_arquivo_grande_e_cifrado_para_chave() {
        let enorme = format!(
            "age-encryption.org/v1\n-> scrypt AAAAAAAAAAAAAAAAAAAAAA 18\n{}",
            "A".repeat(5000)
        );
        assert_eq!(
            conferir(enorme.into_bytes()).err(),
            Some(ErroExport::NaoEExport)
        );
        let cifrado = cifrar(&doc(), SENHA).unwrap();
        let tamanho = cifrado.len();
        assert_eq!(
            conferir_ate(cifrado, tamanho - 1).err(),
            Some(ErroExport::GrandeDemais)
        );

        let chave = age::pq::Identity::generate();
        let destinatario = chave.to_public();
        let mut para_chave = Vec::new();
        let mut escritor =
            age::Encryptor::with_recipients(std::iter::once(&destinatario as &dyn age::Recipient))
                .unwrap()
                .wrap_output(&mut para_chave)
                .unwrap();
        io::Write::write_all(&mut escritor, b"{}").unwrap();
        escritor.finish().unwrap();
        assert_eq!(conferir(para_chave).err(), Some(ErroExport::NaoESenha));
    }

    #[test]
    fn data_em_rfc_3339_sem_milissegundos() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_797_163_200), "2026-12-13T12:00:00Z");
        assert_eq!(rfc3339(4_107_542_399), "2100-02-28T23:59:59Z");
        assert_eq!(rfc3339(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn documento_ordena_marca_o_tipo_e_recusa_arquivo_quebrado() {
        use crate::item::{ArquivoMeta, ItemPayload};
        use crate::snapshot::DecryptedItem;
        use crate::vault::VaultMeta;
        use uuid::Uuid;

        let mut login = ItemPayload::new_secret("site", "senha-ficticia");
        login.tipo = ItemKind::Login;
        login.usuario = Some("pessoa@ficticio.test".into());
        let itens = vec![
            ItemPayload::new_secret("b-segredo", "valor"),
            ItemPayload::new_file("a/cert.pem", b"abc").unwrap(),
            login,
        ];
        let snapshot = |payloads: Vec<ItemPayload>| DecryptedSnapshot {
            vault_id: Uuid::from_u128(30),
            revision: 1,
            key_version: 1,
            meta: VaultMeta::new("Cofre fictício"),
            items: payloads
                .into_iter()
                .enumerate()
                .map(|(i, payload)| DecryptedItem {
                    id: Uuid::from_u128(40 + i as u128),
                    version: 1,
                    payload,
                })
                .collect(),
        };
        let d = documento(&snapshot(itens), 1_797_163_200).unwrap();
        assert_eq!(d.exported_at, "2026-12-13T12:00:00Z");
        assert_eq!(d.vault.id, Uuid::from_u128(30).to_string());
        assert_eq!(d.vault.name, "Cofre fictício");
        let nomes: Vec<&str> = d.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(nomes, ["a/cert.pem", "b-segredo", "site"]);
        assert_eq!(d.items[0].kind, "arquivo");
        assert_eq!(d.items[0].value, None);
        assert_eq!(d.items[0].value_base64.as_deref(), Some("YWJj"));
        assert_eq!(d.items[0].size, Some(3));
        assert_eq!(d.items[1].kind, "segredo");
        assert_eq!(d.items[2].kind, "login");
        assert_eq!(d.items[2].username.as_deref(), Some("pessoa@ficticio.test"));

        let mut quebrado = ItemPayload::new_file("velho.pem", b"conteudo").unwrap();
        quebrado.arquivo = Some(ArquivoMeta { tamanho: 3 });
        assert_eq!(
            documento(&snapshot(vec![quebrado]), 0).err(),
            Some(ErroExport::ArquivoDanificado("velho.pem".into()))
        );
    }

    #[test]
    fn csv_segue_a_rfc_4180() {
        let saida = csv(&doc());
        assert_eq!(
            saida.as_str(),
            "name,kind,value,username,url,note,totp,encoding\r\n\
             API,segredo,\"valor, com \"\"aspas\"\"\nem duas linhas\",,,,,\r\n\
             cert.pem,arquivo,AAEC,,,,,base64\r\n"
        );
    }
}
