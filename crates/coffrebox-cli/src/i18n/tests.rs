use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn idioma_do_ambiente_e_precedencia_da_flag() {
    for (vars, esperado) in [
        (vec![], Idioma::En),
        (vec![("LANG", "")], Idioma::En),
        (vec![("LANG", "C")], Idioma::En),
        (vec![("LANG", "POSIX")], Idioma::En),
        (vec![("LANG", "es_ES.UTF-8")], Idioma::En),
        (vec![("LANG", "pt_BR.UTF-8")], Idioma::PtBr),
        (vec![("LANG", "PT_BR.UTF-8")], Idioma::PtBr),
        (vec![("LANG", "Pt_br")], Idioma::PtBr),
        (vec![("LANG", "pt_PT")], Idioma::PtBr),
        (vec![("LANG", "pt-AO")], Idioma::PtBr),
        (vec![("LANG", "en"), ("LC_MESSAGES", "pt_PT")], Idioma::PtBr),
        (vec![("LANG", "pt"), ("LC_MESSAGES", "en")], Idioma::En),
        (
            vec![("LANG", "pt"), ("LC_MESSAGES", "pt"), ("LC_ALL", "C")],
            Idioma::En,
        ),
        (vec![("LANG", "pt_BR.UTF-8"), ("LC_ALL", "")], Idioma::PtBr),
        (
            vec![("LANG", "pt_BR.UTF-8"), ("LC_MESSAGES", ""), ("LC_ALL", "")],
            Idioma::PtBr,
        ),
        (
            vec![("LANG", "en"), ("LC_MESSAGES", "pt_PT"), ("LC_ALL", "")],
            Idioma::PtBr,
        ),
        (
            vec![("LANG", ""), ("LC_MESSAGES", ""), ("LC_ALL", "")],
            Idioma::En,
        ),
    ] {
        let env = |nome: &str| {
            vars.iter()
                .find_map(|(n, v)| (*n == nome).then(|| v.to_string()))
        };
        assert_eq!(resolver_idioma(&["coffre".into()], env), esperado);
        assert_eq!(
            resolver_idioma(&["coffre".into(), "--lang=en".into()], env),
            Idioma::En
        );
        assert_eq!(
            resolver_idioma(&["coffre".into(), "--lang".into(), "pt-BR".into()], env),
            Idioma::PtBr
        );
    }
    let en = |_: &str| Some("en".into());
    assert_eq!(
        resolver_idioma(
            &[
                "coffre".into(),
                "run".into(),
                "--".into(),
                "--lang=pt-BR".into()
            ],
            en
        ),
        Idioma::En
    );
    // Uma opção cujo valor parece uma flag de idioma não muda o idioma da CLI.
    assert_eq!(
        resolver_idioma(
            &[
                "coffre".into(),
                "set".into(),
                "v".into(),
                "--".into(),
                "--lang".into(),
                "pt-BR".into()
            ],
            en
        ),
        Idioma::En
    );
}

#[test]
fn varredura_distingue_alias_de_valores_e_respeita_duplo_hifen() {
    let cmd = comando(Idioma::En);
    for (args, pares) in [
        (
            vec!["conta", "codigos"],
            vec![("conta", "account"), ("codigos", "codes")],
        ),
        (
            vec!["account", "conferir-codigos"],
            vec![("conferir-codigos", "check-codes")],
        ),
        (
            vec!["account", "novos-codigos"],
            vec![("novos-codigos", "new-codes")],
        ),
        (
            vec!["account", "trocar-autenticador"],
            vec![("trocar-autenticador", "change-authenticator")],
        ),
        (
            vec!["account", "rotacionar-segredo"],
            vec![("rotacionar-segredo", "rotate-secret")],
        ),
        (
            vec!["account", "trocar-senha"],
            vec![("trocar-senha", "change-password")],
        ),
        (vec!["vault", "confiar", "v"], vec![("confiar", "trust")]),
        (vec!["signup", "--nome=conta"], vec![("--nome", "--name")]),
        (
            vec!["login", "--recuperacao=conta"],
            vec![("--recuperacao", "--recovery-code")],
        ),
        (vec!["logout", "--todas"], vec![("--todas", "--all")]),
        (
            vec!["vault", "create", "conta", "--tipo=pessoal"],
            vec![("--tipo", "--type"), ("pessoal", "personal")],
        ),
        (
            vec!["member", "invite", "v", "e", "--papel=viewer"],
            vec![("--papel", "--role")],
        ),
        (
            vec!["env", "--formato=json"],
            vec![("--formato", "--format")],
        ),
        (vec!["get", "v", "conta"], vec![]),
        (vec!["get", "v", "pessoal"], vec![]),
        (vec!["signup", "--name", "conta"], vec![]),
        (vec!["login", "--email", "conta"], vec![]),
        (
            vec!["run", "--vault", "conta", "--", "conta", "--tipo=pessoal"],
            vec![],
        ),
        (vec!["get", "v", "--", "conta"], vec![]),
    ] {
        let argv: Vec<_> = std::iter::once("coffre")
            .chain(args)
            .map(Into::into)
            .collect();
        let esperado: Vec<_> = pares
            .into_iter()
            .map(|(a, n)| (a.into(), n.into()))
            .collect();
        assert_eq!(aliases_usados(&cmd, &argv), esperado, "{argv:?}");
    }
}

fn folhas<'a>(v: &'a Value, prefixo: &str, saida: &mut BTreeMap<String, &'a str>) {
    match v {
        Value::Object(obj) => {
            for (k, v) in obj {
                folhas(v, &format!("{prefixo}.{k}"), saida);
            }
        }
        Value::String(s) => {
            assert!(!s.trim().is_empty(), "{prefixo}");
            saida.insert(prefixo.into(), s);
        }
        _ => panic!("folha não textual: {prefixo}"),
    }
}
fn marcadores(s: &str) -> BTreeSet<&str> {
    s.split('{')
        .skip(1)
        .map(|r| r.split('}').next().unwrap())
        .collect()
}

#[test]
fn catalogos_tem_as_mesmas_chaves_textos_e_marcadores() {
    let mut pt = BTreeMap::new();
    let mut en = BTreeMap::new();
    folhas(catalogo(Idioma::PtBr), "", &mut pt);
    folhas(catalogo(Idioma::En), "", &mut en);
    assert_eq!(pt.keys().collect::<Vec<_>>(), en.keys().collect::<Vec<_>>());
    for (k, texto) in pt {
        assert_eq!(marcadores(texto), marcadores(en[&k]), "{k}");
    }
}

fn conferir_arvore(cmd: &clap::Command, caminho: &str, idioma: Idioma) {
    assert_eq!(
        cmd.get_about().unwrap().to_string(),
        texto_em(idioma, &format!("{caminho}.about"))
    );
    assert_eq!(
        cmd.get_long_about().unwrap().to_string(),
        texto_em(idioma, &format!("{caminho}.long_about"))
    );
    assert_eq!(
        cmd.get_visible_aliases().count(),
        0,
        "alias de comando visível: {caminho}"
    );
    for arg in cmd.get_arguments() {
        assert!(arg.get_help().is_some(), "{caminho}.{}", arg.get_id());
        assert!(!texto_em(idioma, &format!("{caminho}.args.{}", arg.get_id())).is_empty());
    }
    for sub in cmd.get_subcommands() {
        conferir_arvore(sub, &format!("{caminho}.{}", sub.get_name()), idioma);
    }
}

#[test]
fn toda_a_arvore_tem_textos_nos_dois_idiomas_e_aliases_ocultos() {
    for idioma in [Idioma::En, Idioma::PtBr] {
        let cmd = comando(idioma);
        conferir_arvore(&cmd, "ajuda", idioma);
        cmd.clone().debug_assert();
        let help = cmd.clone().render_long_help().to_string();
        assert!(help.contains("account"));
        assert!(!help.lines().any(|l| l.trim_start().starts_with("conta ")));
    }
}

#[test]
fn formatacao_nao_reinterpreta_marcadores_dentro_dos_valores() {
    let texto = formatar_em(
        Idioma::En,
        "aviso.alias",
        &[("antigo", "{novo}".into()), ("novo", "account".into())],
    );
    assert_eq!(texto, "warning: \"{novo}\" is deprecated; use \"account\".");
}

#[test]
fn tipos_raros_de_erros_de_uso_tambem_sao_traduzidos() {
    use clap::{Arg, Command};
    let casos = [
        Command::new("teste")
            .arg(
                Arg::new("n")
                    .long("n")
                    .value_parser(clap::value_parser!(u32)),
            )
            .try_get_matches_from(["teste", "--n", "abc"])
            .unwrap_err(),
        Command::new("teste")
            .arg(Arg::new("n").long("n").action(ArgAction::SetTrue))
            .try_get_matches_from(["teste", "--n=sim"])
            .unwrap_err(),
        Command::new("teste")
            .arg(Arg::new("n").long("n").num_args(2))
            .try_get_matches_from(["teste", "--n", "a"])
            .unwrap_err(),
    ];
    for (erro, tipo) in casos.into_iter().zip([
        ErrorKind::ValueValidation,
        ErrorKind::TooManyValues,
        ErrorKind::WrongNumberOfValues,
    ]) {
        assert_eq!(erro.kind(), tipo);
        let (pt, rc) = renderizar_erro(&erro, Idioma::PtBr, "Usage: teste [OPTIONS]");
        assert_eq!(rc, 2);
        assert!(pt.starts_with("erro:"), "{pt}");
        assert!(pt.contains("Uso:"), "{pt}");
        assert!(pt.contains("--help"));
    }
}

#[test]
fn chaves_literais_usadas_no_codigo_existem_nos_dois_catalogos() {
    for fonte in [
        include_str!("../main.rs"),
        include_str!("../store.rs"),
        include_str!("mod.rs"),
    ] {
        let fonte = fonte.split("#[cfg(test)]").next().unwrap();
        for chamada in ["t(", "texto(", "tr!("] {
            for (pos, _) in fonte.match_indices(chamada) {
                let Some(chave) = chave_literal(fonte, pos, chamada) else {
                    continue;
                };
                for idioma in [Idioma::PtBr, Idioma::En] {
                    assert!(!texto_em(idioma, chave).is_empty(), "{chave}");
                }
            }
        }
    }
}

#[test]
fn erros_do_sdk_tem_texto_local_e_nao_repetem_detalhes_opacos() {
    let erros = [
        coffrebox::Error::NotFound {
            key: "CHAVE_FICTICIA".into(),
        },
        coffrebox::Error::Revoked,
        coffrebox::Error::Offline {
            detail: "diagnostico-ficticio".into(),
        },
        coffrebox::Error::Tampered {
            reason: "diagnostico-ficticio".into(),
        },
        coffrebox::Error::StaleCache,
        coffrebox::Error::InvalidConfig("diagnostico-ficticio".into()),
    ];
    for erro in erros {
        for idioma in [Idioma::PtBr, Idioma::En] {
            assert!(!texto_em(idioma, &format!("app.erros_sdk.{}", erro.code())).is_empty());
        }
        let mensagem = crate::erro_do_sdk(erro).to_string();
        assert!(!mensagem.contains("diagnostico-ficticio"));
    }
}

#[test]
fn codigo_desconhecido_do_sdk_vira_erro_generico_sem_panico() {
    let erro = crate::erro_sdk_por_codigo("COFFREBOX_CODIGO_INVENTADO");
    let texto = erro.to_string();
    assert!(texto.contains("(COFFREBOX_CODIGO_INVENTADO)"), "{texto}");
    assert!(texto.contains("unknown error"), "{texto}");
}

fn chave_literal<'a>(fonte: &'a str, pos: usize, chamada: &str) -> Option<&'a str> {
    if fonte[..pos]
        .chars()
        .next_back()
        .is_some_and(|c| c.is_alphanumeric() || c == '_')
    {
        return None;
    }
    let trecho = fonte[pos + chamada.len()..]
        .trim_start()
        .strip_prefix('"')?;
    Some(trecho.split('"').next().unwrap())
}
