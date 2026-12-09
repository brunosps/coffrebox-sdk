//! `coffre audit COFRE` (RF-15): a trilha do cofre, da mais nova para a mais antiga, com filtros e
//! páginas. Os nomes de quem fez vêm de uma chamada de membros e uma de aplicações (sem N+1); o IP
//! só aparece para quem o servidor já mostra (quem pode dar acesso ao cofre).

use std::collections::HashMap;

use anyhow::Result;
use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::contrato::{Codigo, emitir, falha};
use crate::i18n::{texto as t, texto_se_houver};
use crate::store::{StoredCliSession, load_session};
use crate::{falha_da_resposta, resolve_vault_id, session_keyset, tela};

/// Máximo por página no servidor.
const LIMITE_MAXIMO: u32 = 500;

pub(crate) struct Opcoes {
    pub desde: Option<String>,
    pub ate: Option<String>,
    pub quem: Option<String>,
    pub acao: Option<String>,
    pub limite: Option<u32>,
    pub todas: bool,
}

/// `--since`/`--until`: `7d`, `24h`, `30min`, `3m` (meses de 30 dias, como no `--expires`), uma data
/// (`2026-12-01`, meia-noite local) ou RFC 3339. Devolve RFC 3339 UTC para o servidor.
pub(crate) fn quando(texto: &str, agora: DateTime<Utc>) -> Option<String> {
    let s = texto.trim();
    // Até 100 anos para trás, sem estourar a data.
    let relativo = |n: &str, por: fn(i64) -> Duration, max: i64| {
        n.parse::<i64>()
            .ok()
            .filter(|n| (0..=max).contains(n))
            .and_then(|n| agora.checked_sub_signed(por(n)))
    };
    let d = if let Some(n) = s.strip_suffix("min") {
        relativo(n, Duration::minutes, 52_560_000)?
    } else if let Some(n) = s.strip_suffix('d') {
        relativo(n, Duration::days, 36_500)?
    } else if let Some(n) = s.strip_suffix('h') {
        relativo(n, Duration::hours, 876_000)?
    } else if let Some(n) = s.strip_suffix('m') {
        // `m` são meses, como no `--expires` (decisão do dono, 08/12/2026).
        relativo(n, |m| Duration::days(m * 30), 1_200)?
    } else if let Ok(dia) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        // Meia-noite local; onde o horário de verão começa à meia-noite ela não existe, e vale o
        // primeiro instante do dia.
        let meia_noite = dia.and_hms_opt(0, 0, 0)?;
        (0..=2)
            .find_map(|h| {
                chrono::Local
                    .from_local_datetime(&(meia_noite + Duration::hours(h)))
                    .earliest()
            })?
            .with_timezone(&Utc)
    } else {
        DateTime::parse_from_rfc3339(s).ok()?.with_timezone(&Utc)
    };
    // A faixa que o servidor aceita; a fração vai inteira (até µs).
    (1..=9999)
        .contains(&d.year())
        .then(|| d.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string())
}

/// Nomes de quem aparece na trilha: pessoas pelo e-mail, aplicações pelo nome da cadeia.
struct Nomes {
    por_id: HashMap<Uuid, String>,
    pessoas: HashMap<String, Uuid>,
    /// Nome da cadeia → a credencial atual dela.
    apps: HashMap<String, Uuid>,
    /// Nome da cadeia → quantas credenciais ela tem.
    tamanho: HashMap<String, usize>,
}

impl Nomes {
    fn de(membros: &Value, apps: &Value) -> Self {
        let mut n = Self {
            por_id: HashMap::new(),
            pessoas: HashMap::new(),
            apps: HashMap::new(),
            tamanho: HashMap::new(),
        };
        for m in membros["members"].as_array().into_iter().flatten() {
            if let (Ok(id), Some(email)) = (
                serde_json::from_value::<Uuid>(m["user_id"].clone()),
                m["email"].as_str(),
            ) {
                n.por_id.insert(id, email.to_string());
                n.pessoas.insert(email.to_lowercase(), id);
            }
        }
        let lista: &[Value] = apps["apps"].as_array().map_or(&[], Vec::as_slice);
        let mapa = crate::credencial::por_id(lista);
        for a in lista {
            if let Ok(id) = serde_json::from_value::<Uuid>(a["app_id"].clone()) {
                let nome = crate::credencial::nome_da_cadeia(a, &mapa).to_string();
                *n.tamanho.entry(nome.clone()).or_default() += 1;
                // `--actor` com o nome de uma cadeia de trocas filtra pela credencial atual dela.
                if a["replaced_by"].is_null() {
                    n.apps.insert(nome.clone(), id);
                } else {
                    n.apps.entry(nome.clone()).or_insert(id);
                }
                n.por_id.insert(id, nome);
            }
        }
        n
    }

    /// `--actor`: e-mail de pessoa ou nome de aplicação.
    fn quem(&self, texto: &str) -> Option<(&'static str, Uuid)> {
        if let Some(id) = self.pessoas.get(&texto.to_lowercase()) {
            return Some(("user", *id));
        }
        self.apps.get(texto).map(|id| ("app", *id))
    }

    fn nome(&self, id: Option<Uuid>) -> Option<&str> {
        id.and_then(|i| self.por_id.get(&i)).map(String::as_str)
    }
}

/// O que aconteceu, em texto, como na atividade do cofre web; ação desconhecida sai como veio.
fn texto_da_acao(acao: &str, meta: &Value) -> String {
    let Some(texto) = texto_se_houver(&format!("auditoria.acao.{}", acao.replace('.', "_"))) else {
        return tela::linha(acao).into_owned();
    };
    match meta["reason"]
        .as_str()
        .and_then(|m| texto_se_houver(&format!("auditoria.motivo.{m}")))
    {
        Some(motivo) => format!("{texto} ({motivo})"),
        None => texto.to_string(),
    }
}

async fn ler_json(http: &reqwest::Client, sess: &StoredCliSession, caminho: &str) -> Result<Value> {
    let resp = http
        .get(format!("{}{caminho}", sess.server_url))
        .bearer_auth(&sess.access_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(
            falha_da_resposta(resp, |st, txt| tr!("auditoria.falha", st = st, txt = txt)).await,
        );
    }
    Ok(resp.json().await?)
}

/// Os parâmetros da consulta que não dependem do cofre: datas, limite e ação, conferidos aqui
/// (erro de uso antes de qualquer rede).
fn parametros(o: &Opcoes, agora: DateTime<Utc>) -> Result<Vec<(&'static str, String)>> {
    let mut params = Vec::new();
    for (nome, valor) in [("since", &o.desde), ("until", &o.ate)] {
        if let Some(v) = valor {
            let d = quando(v, agora).ok_or_else(|| {
                falha(
                    Codigo::Uso,
                    tr!("auditoria.data_invalida", valor = tela::linha(v)),
                )
            })?;
            params.push((nome, d));
        }
    }
    if let Some(limite) = o.limite {
        if !(1..=LIMITE_MAXIMO).contains(&limite) {
            return Err(falha(
                Codigo::Uso,
                t("auditoria.limite_invalido").to_string(),
            ));
        }
        params.push(("limit", limite.to_string()));
    }
    if let Some(acao) = &o.acao {
        params.push(("action", acao.clone()));
    }
    Ok(params)
}

/// `--actor`: o tipo e o id de quem filtrar, avisando quando o nome é de uma cadeia de trocas.
fn filtro_de_quem(nomes: &Nomes, quem: &str) -> Result<[(&'static str, String); 2]> {
    let (tipo, id) = nomes.quem(quem).ok_or_else(|| {
        falha(
            Codigo::NaoEncontrado,
            tr!("auditoria.quem_desconhecido", quem = tela::linha(quem)),
        )
    })?;
    if tipo == "app" && nomes.tamanho.get(quem).is_some_and(|n| *n > 1) {
        eprintln!(
            "{}",
            tr!("auditoria.so_a_credencial_atual", nome = tela::linha(quem))
        );
    }
    Ok([
        ("actor_kind", tipo.to_string()),
        ("actor_id", id.to_string()),
    ])
}

/// Uma página da trilha.
async fn pagina(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    vault_id: Uuid,
    consulta: &[(&str, String)],
) -> Result<Value> {
    let resp = http
        .get(format!(
            "{}/api/v1/vaults/{vault_id}/audit",
            sess.server_url
        ))
        .query(consulta)
        .bearer_auth(&sess.access_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(
            falha_da_resposta(resp, |st, txt| tr!("auditoria.falha", st = st, txt = txt)).await,
        );
    }
    Ok(resp.json().await?)
}

/// As páginas pedidas (uma, ou todas com `--all`) e o cursor da seguinte, se houver.
async fn paginas(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    vault_id: Uuid,
    params: &[(&str, String)],
    todas: bool,
) -> Result<(Vec<Value>, Option<String>)> {
    let mut eventos: Vec<Value> = Vec::new();
    let mut cursor: Option<String> = None;
    let mut vistos = std::collections::HashSet::new();
    loop {
        let mut consulta = params.to_vec();
        if let Some(c) = &cursor {
            consulta.push(("before", c.clone()));
        }
        let pagina = pagina(http, sess, vault_id, &consulta).await?;
        // Um servidor anterior a esta versão não lê os filtros nem pagina, e não manda
        // `next_cursor`: a lista "filtrada" seria a de todo mundo.
        if (!params.is_empty() || todas) && pagina.get("next_cursor").is_none() {
            return Err(falha(
                Codigo::Indisponivel,
                t("auditoria.servidor_sem_filtros").to_string(),
            ));
        }
        let da_pagina = pagina["events"].as_array().cloned().unwrap_or_default();
        let vazia = da_pagina.is_empty();
        eventos.extend(da_pagina);
        cursor = pagina["next_cursor"].as_str().map(str::to_string);
        let Some(c) = cursor.as_ref().filter(|_| todas) else {
            return Ok((eventos, cursor));
        };
        // Um servidor que não avança (mesmo cursor, ou página vazia com cursor) pararia aqui
        // para sempre.
        if vazia || !vistos.insert(c.clone()) {
            return Err(falha(
                Codigo::Indisponivel,
                t("auditoria.nao_avanca").to_string(),
            ));
        }
    }
}

/// O evento no formato estável do `--json`, com o nome de quem fez.
fn evento_de_saida(e: &Value, nomes: &Nomes) -> Value {
    let id = serde_json::from_value::<Uuid>(e["actor_id"].clone()).ok();
    json!({
        "id": e["id"],
        "at": e["created_at"],
        "actor": { "kind": e["actor_kind"], "id": e["actor_id"], "name": nomes.nome(id) },
        "action": e["action"],
        "ip": e["ip_addr"],
        "metadata": e["metadata"],
    })
}

pub(crate) async fn cmd_audit(http: &reqwest::Client, vault_ref: &str, o: Opcoes) -> Result<()> {
    let mut params = parametros(&o, Utc::now())?;
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    // Uma chamada de membros e uma de aplicações para todos os nomes da trilha.
    let membros = ler_json(http, &sess, &format!("/api/v1/vaults/{vault_id}/members")).await?;
    let apps = ler_json(http, &sess, &format!("/api/v1/vaults/{vault_id}/apps")).await?;
    let nomes = Nomes::de(&membros, &apps);
    if let Some(quem) = &o.quem {
        params.extend(filtro_de_quem(&nomes, quem)?);
    }

    let (eventos, cursor) = paginas(http, &sess, vault_id, &params, o.todas).await?;
    let saida: Vec<Value> = eventos.iter().map(|e| evento_de_saida(e, &nomes)).collect();
    emitir(
        || json!({ "vault_id": vault_id, "events": saida, "next_cursor": cursor }),
        || {
            let mut linhas: Vec<String> = saida.iter().map(linha_de_texto).collect();
            if cursor.is_some() {
                linhas.push(t("auditoria.mais").to_string());
            }
            if linhas.is_empty() {
                linhas.push(t("auditoria.vazia").to_string());
            }
            linhas.join("\n")
        },
    );
    Ok(())
}

fn linha_de_texto(e: &Value) -> String {
    let quando = crate::credencial::data(&e["at"])
        .map(crate::credencial::local)
        .unwrap_or_default();
    let quem = match (e["actor"]["kind"].as_str(), e["actor"]["name"].as_str()) {
        (Some("app"), Some(nome)) => tr!("auditoria.aplicacao", nome = tela::linha(nome)),
        (Some("app"), None) => t("auditoria.aplicacao_sem_nome").to_string(),
        (_, Some(nome)) => tela::linha(nome).into_owned(),
        _ => t("auditoria.alguem").to_string(),
    };
    let acao = texto_da_acao(e["action"].as_str().unwrap_or(""), &e["metadata"]);
    let ip = e["ip"].as_str().map(tela::linha).unwrap_or_default();
    format!("{quando}\t{quem}\t{acao}\t{ip}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agora() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-08T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn quando_relativo_e_absoluto() {
        assert_eq!(
            quando("7d", agora()).as_deref(),
            Some("2026-12-01T12:00:00.000000Z")
        );
        assert_eq!(
            quando("24h", agora()).as_deref(),
            Some("2026-12-07T12:00:00.000000Z")
        );
        assert_eq!(
            quando("90min", agora()).as_deref(),
            Some("2026-12-08T10:30:00.000000Z")
        );
        assert_eq!(
            quando("3m", agora()).as_deref(),
            Some("2026-09-09T12:00:00.000000Z")
        );
        assert_eq!(
            quando("2026-12-08T09:00:00-03:00", agora()).as_deref(),
            Some("2026-12-08T12:00:00.000000Z")
        );
        assert_eq!(
            quando("2026-12-08T10:00:00.5Z", agora()).as_deref(),
            Some("2026-12-08T10:00:00.500000Z")
        );
        for fora in ["0000-01-01T00:00:00Z", "9999-12-31T23:00:00-23:59"] {
            assert_eq!(quando(fora, agora()), None, "{fora}");
        }
        assert!(quando("2026-12-01", agora()).is_some());
        for ruim in [
            "",
            "ontem",
            "7x",
            "-1d",
            "2026-13-01",
            "now",
            "d",
            "min",
            "1201m",
        ] {
            assert_eq!(quando(ruim, agora()), None, "{ruim}");
        }
    }

    #[test]
    fn nomes_por_email_e_por_aplicacao() {
        let pessoa = Uuid::from_u128(1);
        let app = Uuid::from_u128(2);
        let antiga = Uuid::from_u128(3);
        let nomes = Nomes::de(
            &json!({ "members": [{ "user_id": pessoa, "email": "Dona@Ficticio.local" }] }),
            &json!({ "apps": [
                { "app_id": app, "name": "api", "replaced_by": null },
                { "app_id": antiga, "name": "api·00000000", "replaced_by": app, "replaced_by_name": "api" },
            ] }),
        );
        assert_eq!(nomes.nome(Some(antiga)), Some("api"));
        assert_eq!(nomes.quem("dona@ficticio.local"), Some(("user", pessoa)));
        assert_eq!(nomes.quem("api"), Some(("app", app)));
        assert_eq!(nomes.quem("outra"), None);
        assert_eq!(nomes.nome(Some(app)), Some("api"));
    }
}
