//! `coffre doctor` (RF-8): confere a instalação sem gravar nada. Cada verificação sai como ok, aviso
//! ou falha, com o próximo passo; o código de saída é o da primeira falha.
//!
//! As decisões (versão, servidor, relógio, permissões, arquivos) são funções puras, testadas com
//! relógio e respostas falsos (P-002). `cmd_doctor` só junta as leituras.

use std::collections::BTreeSet;
use std::path::Path;
use std::time::{Duration, SystemTime};

use anyhow::Result;
use coffrebox_core::app_token::AppCredentials;
use coffrebox_core::snapshot::{EncryptedSnapshot, verify_and_decrypt_for_app};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::contrato::{self, Codigo, falha};
use crate::i18n::texto as t;
use crate::projeto;
use crate::store::{self, Guarda, StoredCliSession};

/// Onde ficam as releases da CLI. `COFFRE_RELEASE_BASE` troca a origem, como no instalador.
const RELEASES: &str = "https://github.com/brunosps/coffrebox-sdk/releases";
const ESPERA_DA_VERSAO: Duration = Duration::from_secs(3);
const ESPERA_DO_SERVIDOR: Duration = Duration::from_secs(10);
const RELOGIO_AVISO: Duration = Duration::from_secs(60);
const RELOGIO_FALHA: Duration = Duration::from_secs(5 * 60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Estado {
    Ok,
    Aviso,
    Falha(Codigo),
}

#[derive(Debug)]
struct Linha {
    /// Nome estável da verificação, o mesmo no JSON.
    nome: &'static str,
    estado: Estado,
    texto: String,
    passo: Option<String>,
}

impl Linha {
    fn ok(nome: &'static str, texto: String) -> Self {
        Self {
            nome,
            estado: Estado::Ok,
            texto,
            passo: None,
        }
    }

    fn aviso(nome: &'static str, texto: String, passo: Option<String>) -> Self {
        Self {
            nome,
            estado: Estado::Aviso,
            texto,
            passo,
        }
    }

    fn falha(nome: &'static str, codigo: Codigo, texto: String, passo: String) -> Self {
        Self {
            nome,
            estado: Estado::Falha(codigo),
            texto,
            passo: Some(passo),
        }
    }

    /// Falha com a situação, a causa e a dica do erro, como o comando que o geraria mostraria.
    fn do_erro(nome: &'static str, erro: &anyhow::Error) -> Self {
        let codigo = contrato::codigo_de(erro);
        Self::falha(
            nome,
            codigo,
            crate::erro_para_tela(erro),
            codigo.dica().to_string(),
        )
    }
}

pub async fn cmd_doctor(http: &reqwest::Client) -> Result<()> {
    let token = std::env::var("COFFREBOX_TOKEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(Zeroizing::new);
    let sessao = store::load_session();
    let url = servidor_a_conferir(token.is_some(), sessao.as_ref().ok());

    let ultima = ultima_versao().await;
    let status = buscar_status(http, &url).await;
    let agora = SystemTime::now();
    let credencial = match &token {
        Some(token) => Some(conferir_credencial(http, token).await),
        None => None,
    };
    let com_token = token.is_some();
    // `process::exit` abaixo não roda destrutores: o token e a sessão são apagados da memória aqui.
    drop(token);

    let mut linhas = vec![
        linha_versao(env!("CARGO_PKG_VERSION"), ultima.as_deref()),
        linha_servidor(&url, &status),
        linha_relogio(agora, status.as_ref().ok().and_then(|s| s.hora)),
        linha_sessao(http, &sessao, com_token).await,
        linha_arquivos(
            store::guarda_da_sessao(),
            store::chaveiro_desligado(),
            &expostos(sessao.as_ref().ok()),
        ),
        linha_projeto(http, &sessao, credencial.as_ref()).await,
    ];
    drop(sessao);
    if let Some(r) = &credencial {
        linhas.push(linha_credencial(r, chrono::Utc::now()));
    }
    emitir(&linhas);
    let primeira = linhas.iter().find_map(|l| match l.estado {
        Estado::Falha(codigo) => Some(codigo),
        _ => None,
    });
    match primeira {
        // O relatório já saiu: sai com o código sem repetir a falha como erro.
        Some(codigo) => {
            use std::io::Write;
            let _ = std::io::stdout().flush();
            std::process::exit(i32::from(codigo.saida()))
        }
        None => Ok(()),
    }
}

/// O servidor que os comandos usariam: o da credencial com `COFFREBOX_TOKEN`, senão o da sessão, e o
/// padrão do `login` quando não há nenhum.
fn servidor_a_conferir(com_token: bool, sessao: Option<&StoredCliSession>) -> String {
    let do_ambiente = std::env::var("COFFREBOX_URL")
        .ok()
        .filter(|v| !v.trim().is_empty());
    let da_sessao = sessao.map(|s| s.server_url.clone());
    let escolhido = if com_token {
        do_ambiente.or(da_sessao)
    } else {
        da_sessao.or(do_ambiente)
    };
    escolhido
        .unwrap_or_else(|| crate::SERVIDOR_PADRAO.to_string())
        .trim()
        .trim_end_matches('/')
        .to_string()
}

fn emitir(linhas: &[Linha]) {
    contrato::emitir(
        || {
            json!({
                "checks": linhas.iter().map(|l| json!({
                    "check": l.nome,
                    "status": match l.estado {
                        Estado::Ok => "ok",
                        Estado::Aviso => "warning",
                        Estado::Falha(_) => "failure",
                    },
                    "code": match l.estado {
                        Estado::Falha(codigo) => Value::from(codigo.chave()),
                        _ => Value::Null,
                    },
                    "message": l.texto,
                    "hint": l.passo,
                })).collect::<Vec<_>>(),
            })
        },
        || {
            linhas
                .iter()
                .map(|l| {
                    let estado = match l.estado {
                        Estado::Ok => t("doctor.estado.ok"),
                        Estado::Aviso => t("doctor.estado.aviso"),
                        Estado::Falha(_) => t("doctor.estado.falha"),
                    };
                    let nome = t(&format!("doctor.nome.{}", l.nome));
                    let mut texto = format!("{estado:<5}  {nome}: {}", l.texto);
                    if let Some(passo) = &l.passo {
                        texto.push_str(&format!("\n       → {passo}"));
                    }
                    texto
                })
                .collect::<Vec<_>>()
                .join("\n")
        },
    );
}

// --- versão da CLI ---

/// `X.Y.Z` da tag `cli-vX.Y.Z` no fim do endereço para onde `releases/latest` aponta.
fn versao_da_tag(endereco: &str) -> Option<&str> {
    let tag = endereco.trim_end_matches('/').rsplit('/').next()?;
    let versao = tag.strip_prefix("cli-v")?;
    let limpa = versao
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+'));
    (limpa && numeros(versao).is_some()).then_some(versao)
}

/// Os três números da versão, sem o sufixo de pré-release.
fn numeros(versao: &str) -> Option<(u64, u64, u64)> {
    let nucleo = versao.split(['-', '+']).next()?;
    let mut partes = nucleo.split('.').map(|n| n.parse::<u64>().ok());
    let tripla = (partes.next()??, partes.next()??, partes.next()??);
    partes.next().is_none().then_some(tripla)
}

fn linha_versao(atual: &str, ultima: Option<&str>) -> Linha {
    const NOME: &str = "cli_version";
    match ultima.and_then(numeros) {
        None => Linha::aviso(
            NOME,
            tr!("doctor.versao.sem_conferir", atual = atual),
            Some(t("doctor.versao.sem_conferir_passo").to_string()),
        ),
        Some(nova) if numeros(atual).is_some_and(|a| nova > a) => Linha::aviso(
            NOME,
            tr!(
                "doctor.versao.nova",
                atual = atual,
                ultima = ultima.unwrap_or_default()
            ),
            Some(t("doctor.versao.nova_passo").to_string()),
        ),
        Some(_) => Linha::ok(NOME, tr!("doctor.versao.ok", atual = atual)),
    }
}

/// A última release da CLI: `HEAD releases/latest` sem seguir o redirecionamento. Qualquer falha
/// vira `None` (aviso, não falha: a CLI funciona sem a internet do GitHub).
async fn ultima_versao() -> Option<String> {
    let base = std::env::var("COFFRE_RELEASE_BASE")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| RELEASES.to_string());
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(ESPERA_DA_VERSAO)
        .build()
        .ok()?;
    let resp = http
        .head(format!("{}/latest", base.trim().trim_end_matches('/')))
        .send()
        .await
        .ok()?;
    if !resp.status().is_redirection() {
        return None;
    }
    let destino = resp
        .headers()
        .get(reqwest::header::LOCATION)?
        .to_str()
        .ok()?;
    versao_da_tag(destino).map(str::to_string)
}

// --- servidor e relógio ---

/// O que o `/api/v1/status` respondeu e a hora do servidor (cabeçalho `Date`).
struct Status {
    corpo: Value,
    hora: Option<SystemTime>,
}

async fn buscar_status(http: &reqwest::Client, url: &str) -> Result<Status> {
    let resp = http
        .get(format!("{url}/api/v1/status"))
        .timeout(ESPERA_DO_SERVIDOR)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(falha(
            Codigo::Indisponivel,
            tr!("doctor.servidor.http", status = resp.status()),
        ));
    }
    let hora = resp
        .headers()
        .get(reqwest::header::DATE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| httpdate::parse_http_date(v).ok());
    let corpo = resp.json::<Value>().await.unwrap_or(Value::Null);
    Ok(Status { corpo, hora })
}

fn linha_servidor(url: &str, status: &Result<Status>) -> Linha {
    const NOME: &str = "server";
    let corpo = match status {
        Ok(s) => &s.corpo,
        Err(e) => {
            return Linha::falha(
                NOME,
                contrato::codigo_de(e),
                tr!(
                    "doctor.servidor.sem_resposta",
                    url = url,
                    erro = crate::erro_para_tela(e)
                ),
                t("doctor.servidor.sem_resposta_passo").to_string(),
            );
        }
    };
    if corpo["service"] != "coffrebox" {
        return Linha::falha(
            NOME,
            Codigo::Configuracao,
            tr!("doctor.servidor.estranho", url = url),
            t("doctor.servidor.estranho_passo").to_string(),
        );
    }
    let formato = corpo["format_version"].as_u64();
    if corpo["api"] != "v1" || formato != Some(u64::from(coffrebox_core::FORMAT_VERSION)) {
        return Linha::falha(
            NOME,
            Codigo::Configuracao,
            tr!(
                "doctor.servidor.incompativel",
                url = url,
                api = corpo["api"].as_str().unwrap_or("-"),
                formato = formato.map_or("-".to_string(), |f| f.to_string())
            ),
            t("doctor.versao.nova_passo").to_string(),
        );
    }
    Linha::ok(NOME, tr!("doctor.servidor.ok", url = url))
}

/// A diferença entre o relógio daqui e o do servidor: o autenticador depende dele.
fn linha_relogio(agora: SystemTime, servidor: Option<SystemTime>) -> Linha {
    const NOME: &str = "clock";
    let Some(servidor) = servidor else {
        return Linha::aviso(NOME, t("doctor.relogio.sem_hora").to_string(), None);
    };
    let (diferenca, sentido) = match agora.duration_since(servidor) {
        Ok(d) => (d, t("doctor.relogio.adiantado")),
        Err(e) => (e.duration(), t("doctor.relogio.atrasado")),
    };
    let texto = tr!(
        "doctor.relogio.diferenca",
        segundos = diferenca.as_secs(),
        sentido = sentido
    );
    if diferenca >= RELOGIO_FALHA {
        Linha::falha(
            NOME,
            Codigo::Configuracao,
            texto,
            t("doctor.relogio.passo").to_string(),
        )
    } else if diferenca >= RELOGIO_AVISO {
        Linha::aviso(NOME, texto, Some(t("doctor.relogio.passo").to_string()))
    } else {
        Linha::ok(NOME, texto)
    }
}

// --- sessão e arquivos ---

async fn linha_sessao(
    http: &reqwest::Client,
    sessao: &Result<StoredCliSession>,
    com_token: bool,
) -> Linha {
    const NOME: &str = "session";
    let sess = match sessao {
        Ok(s) => s,
        // No CI só com a credencial de aplicação, não ter sessão é o normal.
        Err(e) if com_token && contrato::codigo_de(e) == Codigo::SemSessao => {
            return Linha::ok(NOME, t("doctor.sessao.so_token").to_string());
        }
        Err(e) => return Linha::do_erro(NOME, e),
    };
    let resp = http
        .get(format!("{}/api/v1/auth/me", sess.server_url))
        .bearer_auth(&sess.access_token)
        .timeout(ESPERA_DO_SERVIDOR)
        .send()
        .await;
    match resp {
        Ok(r) if r.status().is_success() => Linha::ok(
            NOME,
            tr!(
                "doctor.sessao.ok",
                email = sess.email,
                url = sess.server_url
            ),
        ),
        Ok(r) => Linha::do_erro(
            NOME,
            &crate::falha_da_resposta(r, |st, _| tr!("doctor.sessao.recusada", status = st)).await,
        ),
        Err(e) => Linha::do_erro(NOME, &e.into()),
    }
}

/// Dono e permissão de um arquivo ou pasta.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy)]
struct Permissao {
    dono: u32,
    modo: u32,
}

/// Só quem roda lê e escreve: arquivo e pasta do próprio usuário, nada para grupo e outros.
#[cfg(any(unix, test))]
fn protegido(arquivo: Permissao, pasta: Permissao, eu: u32) -> bool {
    [arquivo, pasta]
        .iter()
        .all(|p| p.dono == eu && p.modo & 0o077 == 0)
}

/// Os arquivos da sessão e da confiança que existem e não estão protegidos.
fn expostos(sessao: Option<&StoredCliSession>) -> Vec<String> {
    let mut caminhos = Vec::new();
    if let Ok(c) = store::caminho_do_arquivo_de_sessao() {
        caminhos.push(c);
    }
    if let Some(sess) = sessao
        && let Ok(c) = store::trust_store_path(sess.user_id)
    {
        caminhos.push(c);
    }
    caminhos
        .into_iter()
        .filter(|c| exposto(c))
        .map(|c| c.display().to_string())
        .collect()
}

#[cfg(unix)]
fn exposto(caminho: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let permissao = |m: std::fs::Metadata| Permissao {
        dono: m.uid(),
        modo: m.mode(),
    };
    let Ok(arquivo) = std::fs::metadata(caminho) else {
        return false;
    };
    let Some(pasta) = caminho.parent().and_then(|p| std::fs::metadata(p).ok()) else {
        return false;
    };
    !protegido(
        permissao(arquivo),
        permissao(pasta),
        nix::unistd::geteuid().as_raw(),
    )
}

/// Fora do Unix a permissão é por ACL, que a CLI não confere.
#[cfg(not(unix))]
fn exposto(_: &Path) -> bool {
    false
}

fn linha_arquivos(guarda: Guarda, chaveiro_desligado: bool, expostos: &[String]) -> Linha {
    const NOME: &str = "local_files";
    if !expostos.is_empty() {
        return Linha::falha(
            NOME,
            Codigo::Configuracao,
            tr!("doctor.arquivos.expostos", caminhos = expostos.join(", ")),
            t("doctor.arquivos.expostos_passo").to_string(),
        );
    }
    match guarda {
        Guarda::Chaveiro => Linha::ok(NOME, t("doctor.arquivos.chaveiro").to_string()),
        Guarda::Nenhuma => Linha::ok(NOME, t("doctor.arquivos.nada").to_string()),
        Guarda::Arquivo if chaveiro_desligado => Linha::aviso(
            NOME,
            t("doctor.arquivos.chaveiro_desligado").to_string(),
            None,
        ),
        Guarda::Arquivo => Linha::aviso(
            NOME,
            t("doctor.arquivos.sem_chaveiro").to_string(),
            Some(t("doctor.arquivos.sem_chaveiro_passo").to_string()),
        ),
    }
}

// --- projeto e credencial ---

/// O `.coffrebox.toml` desta pasta: os cofres e itens existem. Só nomes; nada é fixado nem gravado.
/// Com `COFFREBOX_TOKEN`, vale pelo nome do item no cofre da credencial, como no `coffre run`.
async fn linha_projeto(
    http: &reqwest::Client,
    sessao: &Result<StoredCliSession>,
    credencial: Option<&Result<Credencial>>,
) -> Linha {
    const NOME: &str = "project";
    let pasta = match std::env::current_dir() {
        Ok(p) => p,
        Err(e) => return Linha::do_erro(NOME, &e.into()),
    };
    let Some(caminho) = projeto::procurar(&pasta) else {
        return Linha::ok(NOME, t("doctor.projeto.sem_arquivo").to_string());
    };
    let projeto = match projeto::carregar(&caminho) {
        Ok(p) => p,
        Err(e) => return Linha::do_erro(NOME, &e),
    };
    let referencias: Vec<&projeto::Referencia> =
        projeto.env.values().chain(projeto.files.values()).collect();
    let faltando = match (credencial, sessao) {
        (Some(Ok((_, nomes, _))), _) => {
            let faltando: BTreeSet<&str> = referencias
                .iter()
                .filter(|r| !nomes.contains(&r.item))
                .map(|r| r.item.as_str())
                .collect();
            faltando.into_iter().map(str::to_string).collect()
        }
        (Some(Err(_)), _) => {
            return Linha::aviso(NOME, t("doctor.projeto.sem_credencial").to_string(), None);
        }
        (None, Ok(sess)) => match itens_que_faltam(http, sess, &referencias).await {
            Ok(f) => f,
            Err(e) => return Linha::do_erro(NOME, &e),
        },
        (None, Err(_)) => {
            return Linha::aviso(
                NOME,
                t("doctor.projeto.sem_sessao").to_string(),
                Some(t("doctor.projeto.sem_sessao_passo").to_string()),
            );
        }
    };
    let caminho = caminho.display().to_string();
    if faltando.is_empty() {
        Linha::ok(
            NOME,
            tr!(
                "doctor.projeto.ok",
                caminho = caminho,
                n = referencias.len()
            ),
        )
    } else {
        Linha::falha(
            NOME,
            Codigo::NaoEncontrado,
            tr!(
                "doctor.projeto.faltando",
                caminho = caminho,
                itens = faltando.join(", ")
            ),
            t("doctor.projeto.faltando_passo").to_string(),
        )
    }
}

async fn itens_que_faltam(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    referencias: &[&projeto::Referencia],
) -> Result<Vec<String>> {
    let keyset = crate::session_keyset(sess)?;
    let (valores, faltando) =
        crate::valores_das_referencias(http, sess, &keyset, referencias.iter().copied(), false)
            .await?;
    drop(valores);
    Ok(faltando)
}

/// A credencial autentica e abre o cofre dela; devolve o cofre e os nomes dos itens. Feito aqui, sem
/// o SDK, porque o SDK grava o cache em disco e o `doctor` não grava nada.
/// O cofre da credencial, os nomes dos itens e a validade que o servidor informou no token.
type Credencial = (Uuid, BTreeSet<String>, crate::credencial::Estado);

async fn conferir_credencial(http: &reqwest::Client, token: &str) -> Result<Credencial> {
    let url = std::env::var("COFFREBOX_URL")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .ok_or_else(|| falha(Codigo::Configuracao, t("doctor.credencial.sem_url")))?;
    let url = url.trim().trim_end_matches('/');
    let creds = AppCredentials::parse_token(token.trim())
        .map_err(|_| falha(Codigo::Configuracao, t("doctor.credencial.formato")))?;
    let resposta_estranha = || falha(Codigo::Interno, t("doctor.credencial.resposta"));

    let desafio = http
        .post(format!("{url}/api/v1/apps/auth/challenge"))
        .json(&json!({ "app_id": creds.app_id() }))
        .timeout(ESPERA_DO_SERVIDOR)
        .send()
        .await?;
    let desafio: Value = recusa_da_credencial(desafio).await?.json().await?;
    let nonce = desafio["nonce"].as_str().ok_or_else(resposta_estranha)?;
    let assinatura = creds
        .sign_auth_challenge(nonce)
        .map_err(|_| resposta_estranha())?;

    let acesso = http
        .post(format!("{url}/api/v1/apps/auth/token"))
        .json(&json!({
            "app_id": creds.app_id(),
            "nonce": nonce,
            "signature": assinatura,
        }))
        .timeout(ESPERA_DO_SERVIDOR)
        .send()
        .await?;
    let acesso: Value = recusa_da_credencial(acesso).await?.json().await?;
    let validade = crate::credencial::Estado::da_validade(
        crate::credencial::data(&acesso["app_expires_at"]),
        crate::credencial::data(&acesso["app_retires_at"]),
    );
    let token_de_acesso = Zeroizing::new(
        acesso["access_token"]
            .as_str()
            .ok_or_else(resposta_estranha)?
            .to_string(),
    );
    let vault_id: Uuid =
        serde_json::from_value(acesso["vault_id"].clone()).map_err(|_| resposta_estranha())?;

    let snap = http
        .get(format!("{url}/api/v1/vaults/{vault_id}/snapshot"))
        .bearer_auth(token_de_acesso.as_str())
        .timeout(ESPERA_DO_SERVIDOR)
        .send()
        .await?;
    let snap: EncryptedSnapshot = recusa_da_credencial(snap).await?.json().await?;
    if snap.vault_id != vault_id {
        return Err(falha(
            Codigo::ConfiancaRecusada,
            t("doctor.credencial.outro_cofre"),
        ));
    }
    let aberto = verify_and_decrypt_for_app(&snap, &creds, None).map_err(|e| {
        falha(
            Codigo::do_core(&e),
            tr!("doctor.credencial.cofre", erro = e),
        )
    })?;
    Ok((
        vault_id,
        aberto
            .items
            .iter()
            .map(|i| i.payload.nome.clone())
            .collect(),
        validade,
    ))
}

/// A resposta, ou a recusa com a situação certa para credencial (401 é autenticação recusada).
async fn recusa_da_credencial(resp: reqwest::Response) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let corpo: Value = resp.json().await.unwrap_or_default();
    let code = corpo["error"]["code"].as_str().unwrap_or_default();
    // Vencida ou trocada: a explicação certa e o que fazer (RF-13.4, RF-14.2).
    let causa = match code {
        "app_expired" => t("doctor.credencial.vencida").to_string(),
        "app_replaced" => t("doctor.credencial.substituida").to_string(),
        // A credencial está boa: trocar não resolve.
        "read_only" => t("doctor.credencial.sem_plano").to_string(),
        _ => tr!("doctor.credencial.recusada", status = status, code = code),
    };
    Err(falha(Codigo::da_api(status.as_u16(), code, true), causa))
}

/// RF-13.3, RF-14.4: a credencial abre o cofre e diz a validade; avisa a menos de 14 dias de
/// vencer e durante a janela de uma troca.
fn linha_credencial(resultado: &Result<Credencial>, agora: chrono::DateTime<chrono::Utc>) -> Linha {
    use crate::credencial::{AVISO_EM_DIAS, Estado};
    const NOME: &str = "app_credential";
    let (cofre, nomes, estado) = match resultado {
        Ok(r) => r,
        Err(e) => return Linha::do_erro(NOME, e),
    };
    let texto = format!(
        "{} {}",
        tr!("doctor.credencial.ok", cofre = cofre, n = nomes.len()),
        estado.texto(agora)
    );
    match estado {
        Estado::EmTroca { .. } => Linha::aviso(
            NOME,
            texto,
            Some(t("doctor.credencial.passo_use_a_nova").to_string()),
        ),
        Estado::Ativa { .. }
            if estado
                .dias_ate_vencer(agora)
                .is_some_and(|d| d < AVISO_EM_DIAS) =>
        {
            Linha::aviso(
                NOME,
                texto,
                Some(t("doctor.credencial.passo_trocar").to_string()),
            )
        }
        _ => Linha::ok(NOME, texto),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pt() {
        crate::i18n::definir(crate::i18n::Idioma::PtBr);
    }

    fn em(texto: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(texto)
            .unwrap()
            .with_timezone(&chrono::Utc)
    }

    #[test]
    fn credencial_avisa_perto_de_vencer_e_em_troca() {
        use super::Estado as Estado_;
        use crate::credencial::Estado;
        pt();
        let agora = em("2026-12-08T12:00:00Z");
        let com = |estado: Estado| {
            linha_credencial(&Ok((Uuid::from_u128(1), BTreeSet::new(), estado)), agora)
        };
        let perto = com(Estado::Ativa {
            vence: em("2026-12-18T12:00:00Z"),
        });
        assert_eq!(perto.estado, Estado_::Aviso);
        assert!(perto.texto.contains("10 dias"), "{}", perto.texto);
        assert_eq!(
            com(Estado::Ativa {
                vence: em("2027-02-08T12:00:00Z")
            })
            .estado,
            Estado_::Ok
        );
        let troca = com(Estado::EmTroca {
            ate: em("2026-12-09T12:00:00Z"),
        });
        assert_eq!(troca.estado, Estado_::Aviso);
        let sem = com(Estado::SemValidade);
        assert_eq!(sem.estado, Estado_::Ok);
        assert!(sem.texto.contains("sem validade"), "{}", sem.texto);
    }

    #[test]
    fn versao_vem_so_de_tag_da_cli() {
        let base = "https://github.com/brunosps/coffrebox-sdk/releases/tag";
        assert_eq!(versao_da_tag(&format!("{base}/cli-v0.4.0")), Some("0.4.0"));
        assert_eq!(
            versao_da_tag(&format!("{base}/cli-v1.2.3-rc.1")),
            Some("1.2.3-rc.1")
        );
        for ruim in [
            "sdk-ts-v0.1.0",
            "cli-v1.2",
            "cli-vx.y.z",
            "cli-v1.2.3\u{1b}[31m",
            "",
        ] {
            assert_eq!(versao_da_tag(&format!("{base}/{ruim}")), None, "{ruim}");
        }
    }

    #[test]
    fn versao_ok_nova_e_sem_conferir() {
        pt();
        assert_eq!(linha_versao("0.4.0", Some("0.4.0")).estado, Estado::Ok);
        assert_eq!(linha_versao("0.4.0", Some("0.3.9")).estado, Estado::Ok);
        let nova = linha_versao("0.4.0", Some("0.10.0"));
        assert_eq!(nova.estado, Estado::Aviso);
        assert!(nova.texto.contains("0.10.0"), "{}", nova.texto);
        assert_eq!(linha_versao("0.4.0", None).estado, Estado::Aviso);
    }

    fn status(corpo: Value) -> Result<Status> {
        Ok(Status { corpo, hora: None })
    }

    #[test]
    fn servidor_nos_tres_estados() {
        pt();
        let url = "https://cofre.ficticio.local";
        let bom = json!({ "service": "coffrebox", "api": "v1", "format_version": coffrebox_core::FORMAT_VERSION });
        assert_eq!(linha_servidor(url, &status(bom)).estado, Estado::Ok);
        let outro_formato = json!({ "service": "coffrebox", "api": "v1", "format_version": 99 });
        assert_eq!(
            linha_servidor(url, &status(outro_formato)).estado,
            Estado::Falha(Codigo::Configuracao)
        );
        let outra_api = json!({ "service": "coffrebox", "api": "v2", "format_version": 1 });
        assert_eq!(
            linha_servidor(url, &status(outra_api)).estado,
            Estado::Falha(Codigo::Configuracao)
        );
        assert_eq!(
            linha_servidor(url, &status(Value::Null)).estado,
            Estado::Falha(Codigo::Configuracao)
        );
        let fora = Err(falha(Codigo::Indisponivel, "fora do ar"));
        assert_eq!(
            linha_servidor(url, &fora).estado,
            Estado::Falha(Codigo::Indisponivel)
        );
    }

    #[test]
    fn relogio_ok_ate_60_s_aviso_ate_5_min_e_falha_depois() {
        pt();
        let servidor = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let com = |segundos: i64| {
            let agora = if segundos >= 0 {
                servidor + Duration::from_secs(segundos as u64)
            } else {
                servidor - Duration::from_secs((-segundos) as u64)
            };
            linha_relogio(agora, Some(servidor)).estado
        };
        assert_eq!(com(0), Estado::Ok);
        assert_eq!(com(59), Estado::Ok);
        assert_eq!(com(-59), Estado::Ok);
        assert_eq!(com(60), Estado::Aviso);
        assert_eq!(com(-299), Estado::Aviso);
        assert_eq!(com(300), Estado::Falha(Codigo::Configuracao));
        assert_eq!(com(-3600), Estado::Falha(Codigo::Configuracao));
        assert_eq!(linha_relogio(servidor, None).estado, Estado::Aviso);
    }

    #[test]
    fn so_o_dono_le_o_arquivo_e_a_pasta() {
        let eu = 1000;
        let p = |dono, modo| Permissao { dono, modo };
        assert!(protegido(p(eu, 0o100600), p(eu, 0o040700), eu));
        assert!(protegido(p(eu, 0o100400), p(eu, 0o040700), eu));
        assert!(!protegido(p(eu, 0o100644), p(eu, 0o040700), eu));
        assert!(!protegido(p(eu, 0o100600), p(eu, 0o040755), eu));
        assert!(!protegido(p(0, 0o100600), p(eu, 0o040700), eu));
        assert!(!protegido(p(eu, 0o100600), p(0, 0o040700), eu));
    }

    #[test]
    fn arquivos_expostos_falham_e_sem_chaveiro_e_aviso() {
        pt();
        let exposto = vec!["/srv/ficticio/.config/coffrebox/session.json".to_string()];
        assert_eq!(
            linha_arquivos(Guarda::Chaveiro, false, &exposto).estado,
            Estado::Falha(Codigo::Configuracao)
        );
        assert_eq!(
            linha_arquivos(Guarda::Chaveiro, false, &[]).estado,
            Estado::Ok
        );
        assert_eq!(
            linha_arquivos(Guarda::Nenhuma, false, &[]).estado,
            Estado::Ok
        );
        assert_eq!(
            linha_arquivos(Guarda::Arquivo, false, &[]).estado,
            Estado::Aviso
        );
        assert_eq!(
            linha_arquivos(Guarda::Arquivo, true, &[]).estado,
            Estado::Aviso
        );
    }
}
