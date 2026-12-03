//! Catálogo próprio da CLI publicada; não depende dos módulos do servidor.
use std::ffi::OsString;
use std::sync::{LazyLock, OnceLock};

use clap::error::{ContextKind, ErrorKind};
use clap::{Arg, ArgAction, Command, CommandFactory};
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Idioma {
    PtBr,
    En,
}

impl Idioma {
    pub fn codigo(self) -> &'static str {
        match self {
            Self::PtBr => "pt-BR",
            Self::En => "en",
        }
    }
}

static PT: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../textos/pt-BR.json")).expect("catálogo pt-BR inválido")
});
static EN: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../textos/en.json")).expect("catálogo en inválido")
});
static ATUAL: OnceLock<Idioma> = OnceLock::new();

pub fn definir(idioma: Idioma) {
    let _ = ATUAL.set(idioma);
}
pub fn atual() -> Idioma {
    *ATUAL.get().unwrap_or(&Idioma::En)
}
fn catalogo(idioma: Idioma) -> &'static Value {
    match idioma {
        Idioma::PtBr => &PT,
        Idioma::En => &EN,
    }
}
pub fn texto_em(idioma: Idioma, chave: &str) -> &'static str {
    let valor = chave
        .split('.')
        .fold(catalogo(idioma), |obj, parte| &obj[parte]);
    valor
        .as_str()
        .unwrap_or_else(|| panic!("chave da CLI ausente: {chave}"))
}
pub fn texto(chave: &str) -> &'static str {
    texto_em(atual(), chave)
}
/// `tr!`: os valores podem vir de fora (servidor, cofre, outros membros) e passam por `tela::linha`.
pub fn formatar(chave: &str, valores: &[(&str, String)]) -> String {
    formatar_limpo(chave, valores, crate::tela::linha)
}

/// `tr_texto!`: valores de várias linhas já compostos aqui (cadeia de erro com dica) passam por
/// `tela::texto`, que mantém a quebra de linha.
pub fn formatar_texto(chave: &str, valores: &[(&str, String)]) -> String {
    formatar_limpo(chave, valores, crate::tela::texto)
}

fn formatar_limpo(
    chave: &str,
    valores: &[(&str, String)],
    limpar: fn(&str) -> std::borrow::Cow<'_, str>,
) -> String {
    let limpos: Vec<(&str, String)> = valores
        .iter()
        .map(|(nome, valor)| (*nome, limpar(valor).into_owned()))
        .collect();
    formatar_em(atual(), chave, &limpos)
}

fn formatar_em(idioma: Idioma, chave: &str, valores: &[(&str, String)]) -> String {
    // Percorre só o template: um valor contendo `{nome}` nunca vira outro marcador.
    let mut resto = texto_em(idioma, chave);
    let mut saida = String::new();
    while let Some((antes, depois)) = resto.split_once('{') {
        saida.push_str(antes);
        let (nome, fim) = depois.split_once('}').expect("marcador sem fechamento");
        let (_, valor) = valores
            .iter()
            .find(|(n, _)| *n == nome)
            .unwrap_or_else(|| panic!("marcador ausente em {chave}: {nome}"));
        saida.push_str(valor);
        resto = fim;
    }
    saida.push_str(resto);
    saida
}

macro_rules! tr {
    ($chave:literal $(, $nome:ident = $valor:expr)* $(,)?) => {
        crate::i18n::formatar($chave, &[$((stringify!($nome), ($valor).to_string())),*])
    };
}

macro_rules! tr_texto {
    ($chave:literal $(, $nome:ident = $valor:expr)* $(,)?) => {
        crate::i18n::formatar_texto($chave, &[$((stringify!($nome), ($valor).to_string())),*])
    };
}

/// O ambiente é recebido como parâmetro, sem alterar variáveis globais nos testes.
pub fn resolver_idioma(argv: &[OsString], env: impl Fn(&str) -> Option<String>) -> Idioma {
    let mut args = argv.iter().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        let valor = if arg == "--lang" {
            args.next().and_then(|v| v.to_str())
        } else {
            arg.to_str().and_then(|v| v.strip_prefix("--lang="))
        };
        if let Some(valor) = valor {
            return if valor == "pt-BR" {
                Idioma::PtBr
            } else {
                Idioma::En
            };
        }
    }
    let locale = ["LC_ALL", "LC_MESSAGES", "LANG"]
        .into_iter()
        .filter_map(env)
        .find(|valor| !valor.is_empty())
        .unwrap_or_default();
    if locale
        .split(['-', '_', '.'])
        .next()
        .is_some_and(|base| base.eq_ignore_ascii_case("pt"))
    {
        Idioma::PtBr
    } else {
        Idioma::En
    }
}

pub fn comando(idioma: Idioma) -> Command {
    traduzir(crate::Cli::command(), "ajuda", idioma)
}

fn alias_comando(nome: &str) -> Option<&'static str> {
    match nome {
        "account" => Some("conta"),
        "codes" => Some("codigos"),
        "check-codes" => Some("conferir-codigos"),
        "new-codes" => Some("novos-codigos"),
        "change-authenticator" => Some("trocar-autenticador"),
        "rotate-secret" => Some("rotacionar-segredo"),
        "change-password" => Some("trocar-senha"),
        "trust" => Some("confiar"),
        _ => None,
    }
}
fn alias_arg(id: &str) -> Option<&'static str> {
    match id {
        "nome" => Some("nome"),
        "recuperacao" => Some("recuperacao"),
        "todas" => Some("todas"),
        "tipo" => Some("tipo"),
        "papel" => Some("papel"),
        "formato" => Some("formato"),
        _ => None,
    }
}

fn traduzir(mut cmd: Command, caminho: &str, idioma: Idioma) -> Command {
    let t = |chave: &str| texto_em(idioma, chave);
    cmd = cmd
        .arg_required_else_help(caminho == "ajuda")
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .version(env!("CARGO_PKG_VERSION"))
        .about(t(&format!("{caminho}.about")))
        .long_about(t(&format!("{caminho}.long_about")))
        .help_template(t("ajuda.template"))
        .subcommand_help_heading(t("titulos.comandos"))
        .subcommand_value_name(t("titulos.valor_subcomando"))
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .action(ArgAction::Help),
        )
        .arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::Version),
        );
    if let Some(alias) = alias_comando(cmd.get_name()) {
        cmd = cmd.alias(alias);
    }
    if matches!(cmd.get_name(), "get" | "env") {
        cmd = cmd.after_help(t(&format!("{caminho}.after_help")));
    }
    let args: Vec<_> = cmd.get_arguments().cloned().collect();
    for arg in args {
        cmd = traduzir_argumento(cmd, arg, caminho, idioma);
    }
    let subs: Vec<_> = cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();
    for nome in subs {
        cmd = cmd.mut_subcommand(&nome, |sub| {
            traduzir(sub, &format!("{caminho}.{nome}"), idioma)
        });
    }
    cmd
}

fn traduzir_argumento(cmd: Command, arg: Arg, caminho: &str, idioma: Idioma) -> Command {
    let t = |chave: &str| texto_em(idioma, chave);
    let id = arg.get_id().to_string();
    let help = t(&format!("{caminho}.args.{id}"));
    let heading = if arg.is_positional() {
        t("titulos.argumentos")
    } else {
        t("titulos.opcoes")
    };
    let mut extra = Vec::new();
    let values: Vec<_> = arg
        .get_possible_values()
        .iter()
        .map(|v| v.get_name().to_string())
        .collect();
    if !values.is_empty() {
        extra.push(formatar_em(
            idioma,
            "titulos.valores",
            &[("valores", values.join(", "))],
        ));
    }
    let defaults: Vec<_> = arg
        .get_default_values()
        .iter()
        .map(|v| v.to_string_lossy())
        .collect();
    if !defaults.is_empty() && defaults.iter().any(|s| !s.is_empty()) {
        extra.push(formatar_em(
            idioma,
            "titulos.padrao",
            &[("valor", defaults.join(", "))],
        ));
    }
    // O clap não traduz os sufixos de default/possible values. A descrição longa os inclui.
    // Strings dinâmicas são mantidas no Command através de StyledStr, sem feature nova.
    let long_help = if extra.is_empty() {
        help.to_string()
    } else {
        format!("{help} [{}]", extra.join("; "))
    };
    cmd.mut_arg(&id, |mut a| {
        if !a.is_positional()
            && let Some(alias) = alias_arg(&id)
        {
            a = a.alias(alias);
        }
        if a.get_action().takes_values() {
            a = a.hide_possible_values(true).hide_default_value(true);
        }
        a.help(clap::builder::StyledStr::from(long_help.clone()))
            .long_help(clap::builder::StyledStr::from(long_help))
            .help_heading(heading)
    })
}

/// Só interpreta nomes na posição de comandos/opções. Valores livres nunca geram aviso.
pub fn aliases_usados(cmd: &Command, argv: &[OsString]) -> Vec<(String, String)> {
    percorrer_argv(cmd, argv).1
}

/// O clap omite Usage em alguns erros; a mesma varredura localiza o comando para esse fallback.
pub fn uso_invocado(cmd: &Command, argv: &[OsString]) -> String {
    let mut arvore = cmd.clone();
    arvore.build();
    percorrer_argv(&arvore, argv)
        .0
        .clone()
        .render_usage()
        .to_string()
}

fn percorrer_argv<'a>(cmd: &'a Command, argv: &[OsString]) -> (&'a Command, Vec<(String, String)>) {
    let mut atual = cmd;
    let mut args = argv.iter().skip(1);
    let mut avisos = Vec::new();
    let mut registrar = |antigo: String, novo: String| {
        if !avisos.iter().any(|(a, _)| a == &antigo) {
            avisos.push((antigo, novo));
        }
    };
    while let Some(raw) = args.next() {
        if raw == "--" {
            break;
        }
        let Some(token) = raw.to_str() else {
            continue;
        };
        if let Some(opcao) = token.strip_prefix("--") {
            percorrer_opcao(cmd, atual, opcao, &mut args, &mut registrar);
        } else if let Some(sub) = atual
            .get_subcommands()
            .find(|s| s.get_name() == token || s.get_all_aliases().any(|a| a == token))
        {
            if sub.get_name() != token {
                registrar(token.into(), sub.get_name().into());
            }
            atual = sub;
        }
    }
    (atual, avisos)
}

fn percorrer_opcao<'a>(
    cmd: &Command,
    atual: &Command,
    opcao: &'a str,
    args: &mut impl Iterator<Item = &'a OsString>,
    registrar: &mut impl FnMut(String, String),
) {
    let (nome, embutido) = opcao
        .split_once('=')
        .map_or((opcao, None), |(n, v)| (n, Some(v)));
    let arg = atual
        .get_arguments()
        .chain(cmd.get_arguments().filter(|a| a.is_global_set()))
        .find(|a| {
            a.get_long() == Some(nome)
                || a.get_all_aliases()
                    .is_some_and(|aliases| aliases.contains(&nome))
        });
    if let Some(arg) = arg {
        if let Some(novo) = arg.get_long()
            && novo != nome
        {
            registrar(format!("--{nome}"), format!("--{novo}"));
        }
        let valor = if arg.get_action().takes_values() {
            embutido.or_else(|| args.next().and_then(|v| v.to_str()))
        } else {
            None
        };
        if let Some(valor) = valor {
            registrar_alias_de_valor(arg, valor, registrar);
        }
    }
}

fn registrar_alias_de_valor(arg: &Arg, valor: &str, registrar: &mut impl FnMut(String, String)) {
    for possivel in arg.get_possible_values() {
        if possivel.get_name() != valor && possivel.get_name_and_aliases().any(|a| a == valor) {
            registrar(valor.into(), possivel.get_name().into());
        }
    }
}

pub fn renderizar_erro(erro: &clap::Error, idioma: Idioma, uso_padrao: &str) -> (String, u8) {
    let t = |chave| texto_em(idioma, chave);
    let ctx = |tipo| erro.get(tipo).map(ToString::to_string).unwrap_or_default();
    let chave = match erro.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            return (erro.render().to_string(), 0);
        }
        ErrorKind::UnknownArgument => "erros.desconhecido",
        ErrorKind::InvalidValue => "erros.valor",
        ErrorKind::InvalidSubcommand => "erros.subcomando",
        ErrorKind::MissingRequiredArgument => "erros.obrigatorio",
        ErrorKind::MissingSubcommand => "erros.sem_subcomando",
        ErrorKind::ArgumentConflict => {
            if erro.get(ContextKind::PriorArg) == erro.get(ContextKind::InvalidArg) {
                "erros.repetido"
            } else {
                "erros.conflito"
            }
        }
        ErrorKind::ValueValidation => "erros.validacao",
        ErrorKind::TooManyValues => "erros.muitos_valores",
        ErrorKind::WrongNumberOfValues => "erros.numero_valores",
        _ => return (erro.render().to_string(), 2),
    };
    let mut mensagem = formatar_em(
        idioma,
        chave,
        &[
            ("argumento", ctx(ContextKind::InvalidArg)),
            ("valor", ctx(ContextKind::InvalidValue)),
            ("subcomando", ctx(ContextKind::InvalidSubcommand)),
            ("anterior", ctx(ContextKind::PriorArg)),
            ("esperado", ctx(ContextKind::ExpectedNumValues)),
            ("atual", ctx(ContextKind::ActualNumValues)),
        ],
    );
    for (contexto, chave, campo) in [
        (ContextKind::SuggestedArg, "erros.sugestao", "sugestao"),
        (
            ContextKind::SuggestedSubcommand,
            "erros.sugestao",
            "sugestao",
        ),
        (ContextKind::SuggestedValue, "erros.sugestao", "sugestao"),
        (ContextKind::ValidValue, "erros.valores", "valores"),
        (
            ContextKind::ValidSubcommand,
            "erros.subcomandos",
            "subcomandos",
        ),
    ] {
        let valor = ctx(contexto);
        if !valor.is_empty() {
            mensagem.push('\n');
            mensagem.push_str(&formatar_em(idioma, chave, &[(campo, valor)]));
        }
    }
    let uso = erro
        .get(ContextKind::Usage)
        .map(ToString::to_string)
        .unwrap_or_else(|| uso_padrao.to_string());
    let uso = uso
        .strip_prefix("Usage:")
        .map(|r| format!("{}{r}", t("titulos.uso")))
        .unwrap_or(uso);
    let prefixo = formatar_em(idioma, "erros.execucao", &[("erro", mensagem)]);
    (
        formatar_em(
            idioma,
            "erros.formato",
            &[
                ("prefixo", prefixo),
                ("uso", uso),
                ("dica", t("erros.dica").into()),
            ],
        ),
        2,
    )
}

#[cfg(test)]
mod tests;
