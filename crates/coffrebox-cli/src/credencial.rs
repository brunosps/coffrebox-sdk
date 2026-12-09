//! Validade e troca da credencial de aplicação (RF-13, RF-14): prazos de `--expires` e `--grace` e
//! o estado de cada credencial, para `app ls`, `app rotate` e `doctor`.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::i18n::texto as t;

pub(crate) const VALIDADE_MAXIMA_DIAS: u32 = 365;
pub(crate) const TROCA_MAXIMA_HORAS: u32 = 168;
/// Menos que isto até vencer: o `doctor` avisa.
pub(crate) const AVISO_EM_DIAS: i64 = 14;

/// Número com sufixo opcional: devolve o número e o sufixo (minúsculo).
fn numero_e_sufixo(texto: &str) -> Option<(u32, Option<char>)> {
    let t = texto.trim().to_ascii_lowercase();
    let ultimo = t.chars().last()?;
    let (num, sufixo) = if ultimo.is_ascii_alphabetic() {
        (&t[..t.len() - 1], Some(ultimo))
    } else {
        (t.as_str(), None)
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((num.parse().ok()?, sufixo))
}

/// `--expires`: `30d`, `6m` (meses de 30 dias), `1y` (365 dias) ou só dias. De 1 a 365.
pub(crate) fn dias_do_expires(texto: &str) -> Option<u32> {
    let (n, sufixo) = numero_e_sufixo(texto)?;
    let por = match sufixo {
        None | Some('d') => 1,
        Some('m') => 30,
        Some('y') => 365,
        _ => return None,
    };
    let dias = n.checked_mul(por)?;
    (1..=VALIDADE_MAXIMA_DIAS).contains(&dias).then_some(dias)
}

/// `--grace`: `24h`, `3d` ou só horas. De 0 a 168 (7 dias).
pub(crate) fn horas_do_grace(texto: &str) -> Option<u32> {
    let (n, sufixo) = numero_e_sufixo(texto)?;
    let por = match sufixo {
        None | Some('h') => 1,
        Some('d') => 24,
        _ => return None,
    };
    let horas = n.checked_mul(por)?;
    (horas <= TROCA_MAXIMA_HORAS).then_some(horas)
}

pub(crate) fn data(v: &Value) -> Option<DateTime<Utc>> {
    v.as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
}

/// Data e hora locais, para mostrar (`2026-12-09 15:04`).
pub(crate) fn local(d: DateTime<Utc>) -> String {
    d.with_timezone(&chrono::Local)
        .format("%Y-%m-%d %H:%M")
        .to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Estado {
    Revogada,
    /// Trocada, e a janela já fechou.
    Substituida,
    Vencida,
    /// Trocada; vale até `ate`.
    EmTroca {
        ate: DateTime<Utc>,
    },
    /// Criada antes de o servidor guardar validade.
    SemValidade,
    Ativa {
        vence: DateTime<Utc>,
    },
}

impl Estado {
    /// O estado de uma linha de `GET /apps`. As marcas do servidor (`expired`, `replaced`) valem
    /// sobre o relógio daqui; servidores antigos não as mandam.
    pub(crate) fn da_lista(a: &Value, agora: DateTime<Utc>) -> Self {
        if !a["revoked_at"].is_null() {
            return Self::Revogada;
        }
        let retira = data(&a["retires_at"]);
        let vence = data(&a["expires_at"]);
        // As marcas do servidor decidem; sem elas (servidor antigo), o relógio daqui.
        let substituida = a["replaced"]
            .as_bool()
            .unwrap_or_else(|| retira.is_some_and(|r| r <= agora));
        if substituida {
            return Self::Substituida;
        }
        let vencida = a["expired"]
            .as_bool()
            .unwrap_or_else(|| vence.is_some_and(|v| v <= agora));
        if vencida {
            return Self::Vencida;
        }
        Self::da_validade(vence, retira)
    }

    /// O estado de uma credencial que o servidor ainda aceita (resposta do token).
    pub(crate) fn da_validade(vence: Option<DateTime<Utc>>, retira: Option<DateTime<Utc>>) -> Self {
        match (retira, vence) {
            (Some(ate), _) => Self::EmTroca { ate },
            (None, Some(vence)) => Self::Ativa { vence },
            (None, None) => Self::SemValidade,
        }
    }

    /// Código estável do `--json`.
    pub(crate) fn codigo(&self) -> &'static str {
        match self {
            Self::Revogada => "revoked",
            Self::Substituida => "replaced",
            Self::Vencida => "expired",
            Self::EmTroca { .. } => "rotating",
            Self::SemValidade => "no_expiry",
            Self::Ativa { .. } => "active",
        }
    }

    /// Ainda autentica (recebe a chave nova numa rotação).
    pub(crate) fn vale(&self) -> bool {
        matches!(
            self,
            Self::Ativa { .. } | Self::SemValidade | Self::EmTroca { .. }
        )
    }

    /// Dias de calendário até vencer (0 no dia do vencimento), para quem tem validade.
    pub(crate) fn dias_ate_vencer(&self, agora: DateTime<Utc>) -> Option<i64> {
        match self {
            // Dias de calendário daqui, como na web: "0" é hoje no relógio de quem olha.
            Self::Ativa { vence } => Some(
                (vence.with_timezone(&chrono::Local).date_naive()
                    - agora.with_timezone(&chrono::Local).date_naive())
                .num_days()
                .max(0),
            ),
            _ => None,
        }
    }

    pub(crate) fn texto(&self, agora: DateTime<Utc>) -> String {
        match self {
            Self::Revogada => t("app.revogada").to_string(),
            Self::Substituida => t("app.estado.substituida").to_string(),
            Self::Vencida => t("app.estado.vencida").to_string(),
            Self::EmTroca { ate } => tr!("app.estado.em_troca", ate = local(*ate)),
            Self::SemValidade => t("app.estado.sem_validade").to_string(),
            Self::Ativa { vence } => tr!(
                "app.estado.ativa_vence",
                dias = self.dias_ate_vencer(agora).unwrap_or(0),
                data = local(*vence)
            ),
        }
    }
}

/// O nome que a pessoa reconhece: a antiga de uma troca aparece com o nome da cadeia, sem o
/// sufixo que o servidor põe nela.
/// As credenciais da lista de `GET /apps` pelo id.
pub(crate) fn por_id(apps: &[Value]) -> HashMap<&str, &Value> {
    apps.iter()
        .filter_map(|a| Some((a["app_id"].as_str()?, a)))
        .collect()
}

/// O nome da cadeia de trocas: o da credencial mais nova, seguindo `replaced_by` (a antiga fica
/// com o sufixo `·<id>` no servidor, e `replaced_by_name` já tem o sufixo depois de duas trocas).
pub(crate) fn nome_da_cadeia<'a>(a: &'a Value, por_id: &HashMap<&str, &'a Value>) -> &'a str {
    let mut atual = a;
    let mut vistos = HashSet::new();
    while let Some(prox) = atual["replaced_by"].as_str() {
        if !vistos.insert(prox) {
            break;
        }
        match por_id.get(prox) {
            Some(p) => atual = p,
            None => {
                return atual["replaced_by_name"]
                    .as_str()
                    .or_else(|| atual["name"].as_str())
                    .unwrap_or("");
            }
        }
    }
    atual["name"].as_str().unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn agora() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-08T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    #[test]
    fn prazos_do_expires() {
        for (texto, dias) in [
            ("30d", 30),
            ("6m", 180),
            ("1y", 365),
            ("45", 45),
            (" 12M ", 360),
            ("365d", 365),
        ] {
            assert_eq!(dias_do_expires(texto), Some(dias), "{texto}");
        }
        for ruim in [
            "0", "366", "2y", "13m", "1w", "d", "", "-1d", "1.5y", "30 d", "٣٠d",
        ] {
            assert_eq!(dias_do_expires(ruim), None, "{ruim}");
        }
    }

    #[test]
    fn prazos_do_grace() {
        for (texto, horas) in [("24h", 24), ("3d", 72), ("7d", 168), ("0", 0), ("36", 36)] {
            assert_eq!(horas_do_grace(texto), Some(horas), "{texto}");
        }
        for ruim in ["8d", "169", "169h", "1y", "2m", "", "h"] {
            assert_eq!(horas_do_grace(ruim), None, "{ruim}");
        }
    }

    #[test]
    fn estado_de_cada_linha() {
        let casos = [
            (json!({"revoked_at": "2026-12-01T00:00:00Z"}), "revoked"),
            (
                json!({"revoked_at": null, "replaced": true, "retires_at": "2026-12-07T00:00:00Z"}),
                "replaced",
            ),
            // Servidor antigo, sem as marcas: o relógio daqui decide.
            (
                json!({"revoked_at": null, "retires_at": "2026-12-08T11:00:00Z"}),
                "replaced",
            ),
            (
                json!({"revoked_at": null, "expired": true, "expires_at": "2026-12-01T00:00:00Z"}),
                "expired",
            ),
            (
                json!({"revoked_at": null, "retires_at": "2026-12-09T12:00:00Z", "expires_at": "2027-01-01T00:00:00Z"}),
                "rotating",
            ),
            (json!({"revoked_at": null, "expires_at": null}), "no_expiry"),
            (
                json!({"revoked_at": null, "expires_at": "2026-12-18T12:00:00Z"}),
                "active",
            ),
        ];
        for (linha, codigo) in casos {
            assert_eq!(
                Estado::da_lista(&linha, agora()).codigo(),
                codigo,
                "{linha}"
            );
        }
        let ativa = Estado::da_lista(
            &json!({"revoked_at": null, "expires_at": "2026-12-18T12:00:00Z"}),
            agora(),
        );
        assert_eq!(ativa.dias_ate_vencer(agora()), Some(10));
        assert!(
            ativa.vale()
                && Estado::SemValidade.vale()
                && !Estado::Vencida.vale()
                && !Estado::Substituida.vale()
        );
    }

    #[test]
    fn nome_da_cadeia_segue_as_trocas() {
        // v1 → v2 → v3: o servidor renomeou v1 e v2; `replaced_by_name` de v1 é o nome de v2.
        let apps = vec![
            json!({"app_id": "v1", "name": "api·00000001", "replaced_by": "v2", "replaced_by_name": "api·00000002"}),
            json!({"app_id": "v2", "name": "api·00000002", "replaced_by": "v3", "replaced_by_name": "api"}),
            json!({"app_id": "v3", "name": "api", "replaced_by": null}),
            json!({"app_id": "x", "name": "x·0000000a", "replaced_by": "fora", "replaced_by_name": "x"}),
            json!({"app_id": "c1", "name": "c", "replaced_by": "c2"}),
            json!({"app_id": "c2", "name": "c", "replaced_by": "c1"}),
        ];
        let mapa = por_id(&apps);
        for a in &apps[..3] {
            assert_eq!(nome_da_cadeia(a, &mapa), "api");
        }
        // A sucessora fora da lista: o nome que o servidor mandou.
        assert_eq!(nome_da_cadeia(&apps[3], &mapa), "x");
        // Ciclo (servidor quebrado): termina.
        assert_eq!(nome_da_cadeia(&apps[4], &mapa), "c");
    }

    #[test]
    fn marcas_do_servidor_valem_sobre_o_relogio() {
        let agora = DateTime::parse_from_rfc3339("2026-12-08T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        // Relógio daqui adiantado: o servidor ainda diz que vale.
        let a = json!({"revoked_at": null, "expires_at": "2026-12-08T11:00:00Z", "expired": false, "replaced": false});
        assert!(Estado::da_lista(&a, agora).vale());
        let a = json!({"revoked_at": null, "expires_at": "2027-01-01T00:00:00Z", "expired": true});
        assert_eq!(Estado::da_lista(&a, agora), Estado::Vencida);
        // Servidor antigo, sem as marcas: o relógio.
        let a = json!({"revoked_at": null, "expires_at": "2026-12-08T11:00:00Z"});
        assert_eq!(Estado::da_lista(&a, agora), Estado::Vencida);
    }
}
