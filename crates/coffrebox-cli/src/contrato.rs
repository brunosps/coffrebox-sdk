//! Contrato da CLI com scripts e agentes: cada erro tem uma situação estável (`Codigo`), e dela saem
//! o código de saída, o `code` do JSON, o próximo passo e o link da documentação.
//!
//! Mudar o número de uma situação depois da release quebra o contrato: exige versão nova e nota no
//! CHANGELOG (RF-3.3).

use std::sync::OnceLock;

use coffrebox_core::error::CoreError;

use crate::i18n;

static JSON: OnceLock<bool> = OnceLock::new();

/// `--json` (RF-2): definido uma vez no começo, como o idioma.
pub fn definir_json(sim: bool) {
    let _ = JSON.set(sim);
}

pub fn json() -> bool {
    *JSON.get().unwrap_or(&false)
}

/// O resultado do comando: com `--json`, um documento JSON só no stdout; sem, o texto. Os dois são
/// montados só no modo que vai sair (o JSON pode levar um token ou um valor pedido).
pub fn emitir(dados: impl FnOnce() -> serde_json::Value, texto: impl FnOnce() -> String) {
    if json() {
        println!("{}", json_seguro(&dados()));
    } else {
        println!("{}", texto());
    }
}

/// Para comandos que já disseram tudo pelo caminho no modo texto: só o documento, com `--json`.
pub fn emitir_so_json(dados: impl FnOnce() -> serde_json::Value) {
    if json() {
        println!("{}", json_seguro(&dados()));
    }
}

/// JSON numa linha sem controles crus (P-3): o serde já escapa C0, `"` e `\`; DEL, C1 e os controles
/// de direção também viram `\uXXXX`. Só aparecem dentro de strings, então o documento continua
/// válido e decodifica para o mesmo texto.
pub fn json_seguro(valor: &serde_json::Value) -> String {
    let texto = valor.to_string();
    if !texto.chars().any(crate::tela::perigoso) {
        return texto;
    }
    let mut saida = String::with_capacity(texto.len() + 16);
    for c in texto.chars() {
        if crate::tela::perigoso(c) {
            saida.push_str(&format!("\\u{:04x}", c as u32));
        } else {
            saida.push(c);
        }
    }
    saida
}

/// Texto de acompanhamento (instruções, progresso): no stdout como sempre, e no stderr com `--json`,
/// para o stdout levar só o documento.
pub fn informar_texto(texto: &str) {
    if json() {
        eprintln!("{texto}");
    } else {
        println!("{texto}");
    }
}

macro_rules! informar {
    () => {
        crate::contrato::informar_texto("")
    };
    ($($arg:tt)*) => {
        crate::contrato::informar_texto(&format!($($arg)*))
    };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Codigo {
    Interno,
    Uso,
    Configuracao,
    SemSessao,
    AutenticacaoRecusada,
    PermissaoNegada,
    NaoEncontrado,
    Conflito,
    Indisponivel,
    ConfiancaRecusada,
    LimiteDoPlano,
    SoLeitura,
    SaidaRecusada,
}

impl Codigo {
    #[cfg(test)]
    pub const TODOS: &'static [Codigo] = &[
        Codigo::Interno,
        Codigo::Uso,
        Codigo::Configuracao,
        Codigo::SemSessao,
        Codigo::AutenticacaoRecusada,
        Codigo::PermissaoNegada,
        Codigo::NaoEncontrado,
        Codigo::Conflito,
        Codigo::Indisponivel,
        Codigo::ConfiancaRecusada,
        Codigo::LimiteDoPlano,
        Codigo::SoLeitura,
        Codigo::SaidaRecusada,
    ];

    /// Código de saída do processo. É contrato público.
    pub fn saida(self) -> u8 {
        match self {
            Codigo::Interno => 1,
            Codigo::Uso => 2,
            Codigo::Configuracao => 3,
            Codigo::SemSessao => 4,
            Codigo::AutenticacaoRecusada => 5,
            Codigo::PermissaoNegada => 6,
            Codigo::NaoEncontrado => 7,
            Codigo::Conflito => 8,
            Codigo::Indisponivel => 9,
            Codigo::ConfiancaRecusada => 10,
            Codigo::LimiteDoPlano => 11,
            Codigo::SoLeitura => 12,
            Codigo::SaidaRecusada => 77, // EX_NOPERM (sysexits), desde a 0.2.0
        }
    }

    /// `code` do JSON de erro e chave do catálogo (`situacao.<chave>`). Também é contrato público.
    pub fn chave(self) -> &'static str {
        match self {
            Codigo::Interno => "internal_error",
            Codigo::Uso => "usage",
            Codigo::Configuracao => "invalid_config",
            Codigo::SemSessao => "session_missing",
            Codigo::AutenticacaoRecusada => "auth_failed",
            Codigo::PermissaoNegada => "forbidden",
            Codigo::NaoEncontrado => "not_found",
            Codigo::Conflito => "conflict",
            Codigo::Indisponivel => "unavailable",
            Codigo::ConfiancaRecusada => "trust_refused",
            Codigo::LimiteDoPlano => "plan_limit",
            Codigo::SoLeitura => "read_only",
            Codigo::SaidaRecusada => "output_refused",
        }
    }

    pub fn dica(self) -> &'static str {
        i18n::texto(&format!("situacao.{}.dica", self.chave()))
    }

    /// Link da seção da página da CLI que explica a situação, no idioma da CLI.
    pub fn docs(self) -> String {
        format!(
            "{}#{}",
            i18n::texto("situacao.pagina"),
            i18n::texto(&format!("situacao.{}.ancora", self.chave()))
        )
    }

    /// Situação de uma resposta de erro do servidor. O `code` manda; sem um `code` conhecido, vale
    /// o status. `no_login` distingue a senha recusada (5) da sessão que venceu (4).
    pub fn da_api(status: u16, code: &str, no_login: bool) -> Codigo {
        match code {
            "unauthorized" if no_login => Codigo::AutenticacaoRecusada,
            "unauthorized" => Codigo::SemSessao,
            "second_factor_required" | "revoked" | "app_expired" | "app_replaced" => {
                Codigo::AutenticacaoRecusada
            }
            "forbidden" | "owner_only" | "registration_closed" | "invites_disabled" => {
                Codigo::PermissaoNegada
            }
            "plan_limit" => Codigo::LimiteDoPlano,
            "read_only" => Codigo::SoLeitura,
            "not_found" => Codigo::NaoEncontrado,
            "conflict" | "email_has_account" => Codigo::Conflito,
            "rate_limited" | "internal_error" | "email_unavailable" => Codigo::Indisponivel,
            "validation_error" | "recovery_codes_unconfirmed" | "recovery_code_not_in_list" => {
                Codigo::Uso
            }
            c if c.starts_with("email_code_") || c.starts_with("invite_") => Codigo::Uso,
            _ => match status {
                401 if no_login => Codigo::AutenticacaoRecusada,
                401 => Codigo::SemSessao,
                403 => Codigo::PermissaoNegada,
                404 => Codigo::NaoEncontrado,
                409 => Codigo::Conflito,
                400 | 413 | 422 => Codigo::Uso,
                429 | 500..=599 => Codigo::Indisponivel,
                _ => Codigo::Interno,
            },
        }
    }

    /// Situação de um código estável do SDK (`coffrebox::Error::code`).
    pub fn do_sdk(code: &str) -> Codigo {
        match code {
            "COFFREBOX_NOT_FOUND" => Codigo::NaoEncontrado,
            "COFFREBOX_REVOKED" => Codigo::AutenticacaoRecusada,
            "COFFREBOX_PLAN_INACTIVE" => Codigo::SoLeitura,
            "COFFREBOX_PLAN_LIMIT" => Codigo::LimiteDoPlano,
            "COFFREBOX_OFFLINE" | "COFFREBOX_STALE_CACHE" => Codigo::Indisponivel,
            "COFFREBOX_TAMPERED" => Codigo::ConfiancaRecusada,
            "COFFREBOX_INVALID_CONFIG" => Codigo::Configuracao,
            "COFFREBOX_NOT_A_FILE" => Codigo::Uso,
            _ => Codigo::Interno,
        }
    }

    pub fn do_core(erro: &CoreError) -> Codigo {
        match erro {
            CoreError::ChecksumMismatch => Codigo::Configuracao,
            CoreError::NotVaultOwner => Codigo::PermissaoNegada,
            CoreError::WeakKdfParams | CoreError::Entropy => Codigo::Interno,
            CoreError::FileTooLarge { .. } => Codigo::Uso,
            CoreError::InvalidFileItem(_) => Codigo::Interno,
            CoreError::InvalidFormat(_)
            | CoreError::InvalidSignature
            | CoreError::DecryptionFailed
            | CoreError::HpkeFailed
            | CoreError::RollbackDetected
            | CoreError::ManifestTampered(_)
            | CoreError::OwnerKeyChanged { .. }
            | CoreError::TrustRequired { .. } => Codigo::ConfiancaRecusada,
        }
    }
}

/// Erro com situação estável. A causa é texto já traduzido e já filtrado quando traz texto de fora;
/// o próximo passo e o link saem do código.
#[derive(Debug)]
pub struct Falha {
    pub codigo: Codigo,
    pub causa: String,
    /// Texto composto aqui com quebra de linha de propósito (dica de várias linhas). Os valores de
    /// fora dentro dele já passaram pelo `tr!`, que os deixa numa linha só.
    pub multilinha: bool,
}

impl std::fmt::Display for Falha {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.causa)
    }
}

impl std::error::Error for Falha {}

pub fn falha(codigo: Codigo, causa: impl Into<String>) -> anyhow::Error {
    Falha {
        codigo,
        causa: causa.into(),
        multilinha: false,
    }
    .into()
}

pub fn falha_multilinha(codigo: Codigo, causa: impl Into<String>) -> anyhow::Error {
    Falha {
        codigo,
        causa: causa.into(),
        multilinha: true,
    }
    .into()
}

/// A situação de um erro: a primeira `Falha` da cadeia, ou o tipo de erro conhecido mais externo
/// (SDK, core, rede). O resto é `Interno`.
pub fn codigo_de(erro: &anyhow::Error) -> Codigo {
    for elo in erro.chain() {
        if let Some(f) = elo.downcast_ref::<Falha>() {
            return f.codigo;
        }
        if let Some(e) = elo.downcast_ref::<coffrebox::Error>() {
            return Codigo::do_sdk(e.code());
        }
        if let Some(e) = elo.downcast_ref::<CoreError>() {
            return Codigo::do_core(e);
        }
        if let Some(e) = elo.downcast_ref::<reqwest::Error>() {
            // Resposta que a CLI não entende não melhora tentando de novo.
            return if e.is_builder() || e.is_decode() {
                Codigo::Interno
            } else {
                Codigo::Indisponivel
            };
        }
    }
    Codigo::Interno
}

/// Escreve o erro no stderr (texto ou JSON) e devolve o código de saída.
pub fn mostrar_erro(erro: &anyhow::Error, json: bool) -> u8 {
    let codigo = codigo_de(erro);
    let causa = crate::erro_para_tela(erro);
    if json {
        let doc = serde_json::json!({
            "error": {
                "code": codigo.chave(),
                "message": causa,
                "hint": codigo.dica(),
                "docs": codigo.docs(),
            }
        });
        eprintln!("{}", json_seguro(&doc));
    } else {
        eprintln!(
            "{}",
            tr_texto!(
                "situacao.formato",
                causa = causa,
                dica = codigo.dica(),
                docs = codigo.docs()
            )
        );
    }
    codigo.saida()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::{Idioma, texto_em};

    #[test]
    fn toda_situacao_tem_numero_dica_e_ancora_nos_dois_catalogos() {
        for idioma in [Idioma::PtBr, Idioma::En] {
            for codigo in Codigo::TODOS {
                let base = format!("situacao.{}", codigo.chave());
                assert_eq!(
                    texto_em(idioma, &format!("{base}.saida")),
                    codigo.saida().to_string(),
                    "{base}.saida"
                );
                assert!(!texto_em(idioma, &format!("{base}.dica")).is_empty());
                let ancora = texto_em(idioma, &format!("{base}.ancora"));
                assert!(
                    ancora.starts_with(&format!("{}-", codigo.saida())),
                    "{base}.ancora"
                );
            }
        }
    }

    #[test]
    fn o_catalogo_nao_tem_situacao_sem_codigo() {
        let catalogo: serde_json::Value =
            serde_json::from_str(include_str!("../textos/pt-BR.json")).unwrap();
        let chaves: Vec<&str> = catalogo["situacao"]
            .as_object()
            .unwrap()
            .iter()
            .filter(|(_, v)| v.is_object())
            .map(|(k, _)| k.as_str())
            .collect();
        let esperadas: Vec<&str> = Codigo::TODOS.iter().map(|c| c.chave()).collect();
        let mut a = chaves.clone();
        let mut b = esperadas.clone();
        a.sort();
        b.sort();
        assert_eq!(a, b);
    }

    #[test]
    fn numeros_e_chaves_sao_unicos() {
        let mut numeros: Vec<u8> = Codigo::TODOS.iter().map(|c| c.saida()).collect();
        let mut chaves: Vec<&str> = Codigo::TODOS.iter().map(|c| c.chave()).collect();
        numeros.sort();
        numeros.dedup();
        chaves.sort();
        chaves.dedup();
        assert_eq!(numeros.len(), Codigo::TODOS.len());
        assert_eq!(chaves.len(), Codigo::TODOS.len());
    }

    #[test]
    fn mapa_do_servidor_usa_o_code_e_depois_o_status() {
        assert_eq!(
            Codigo::da_api(401, "unauthorized", false),
            Codigo::SemSessao
        );
        assert_eq!(
            Codigo::da_api(401, "unauthorized", true),
            Codigo::AutenticacaoRecusada
        );
        assert_eq!(
            Codigo::da_api(403, "owner_only", false),
            Codigo::PermissaoNegada
        );
        // As recusas do plano têm situação própria; os outros 403 continuam sem permissão.
        assert_eq!(
            Codigo::da_api(403, "plan_limit", false),
            Codigo::LimiteDoPlano
        );
        assert_eq!(Codigo::da_api(403, "read_only", false), Codigo::SoLeitura);
        assert_eq!(Codigo::da_api(403, "read_only", true), Codigo::SoLeitura);
        assert_eq!(
            Codigo::da_api(403, "forbidden", false),
            Codigo::PermissaoNegada
        );
        assert_eq!(Codigo::da_api(403, "", false), Codigo::PermissaoNegada);
        assert_eq!(Codigo::da_api(404, "", false), Codigo::NaoEncontrado);
        assert_eq!(Codigo::da_api(409, "", false), Codigo::Conflito);
        assert_eq!(
            Codigo::da_api(429, "rate_limited", false),
            Codigo::Indisponivel
        );
        assert_eq!(Codigo::da_api(502, "", false), Codigo::Indisponivel);
        assert_eq!(Codigo::da_api(400, "invite_expired", false), Codigo::Uso);
        assert_eq!(Codigo::da_api(418, "", false), Codigo::Interno);
        // O `code` vence o status quando os dois discordam.
        assert_eq!(
            Codigo::da_api(403, "not_found", false),
            Codigo::NaoEncontrado
        );
        assert_eq!(Codigo::da_api(500, "conflict", false), Codigo::Conflito);
        assert_eq!(
            Codigo::da_api(403, "recovery_codes_unconfirmed", false),
            Codigo::Uso
        );
    }

    #[test]
    fn mapa_do_sdk_separa_o_plano_da_revogacao() {
        for (erro, situacao) in [
            (coffrebox::Error::Revoked, Codigo::AutenticacaoRecusada),
            (coffrebox::Error::PlanInactive, Codigo::SoLeitura),
            (coffrebox::Error::PlanLimit, Codigo::LimiteDoPlano),
        ] {
            assert_eq!(Codigo::do_sdk(erro.code()), situacao);
        }
    }

    #[test]
    fn json_seguro_escapa_controles_e_continua_o_mesmo_documento() {
        let valor = serde_json::json!({ "name": "fatura\u{202e}fdp.exe\u{9b}31m\u{7f}\u{1b}" });
        let texto = json_seguro(&valor);
        assert!(!texto.chars().any(crate::tela::perigoso), "{texto}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&texto).unwrap(),
            valor
        );
    }

    #[test]
    fn a_primeira_falha_da_cadeia_decide() {
        let erro = falha(Codigo::NaoEncontrado, "fora").context("contexto");
        assert_eq!(codigo_de(&erro), Codigo::NaoEncontrado);
        let erro = anyhow::Error::from(CoreError::RollbackDetected).context("abrir");
        assert_eq!(codigo_de(&erro), Codigo::ConfiancaRecusada);
        assert_eq!(codigo_de(&anyhow::anyhow!("solto")), Codigo::Interno);
    }
}
