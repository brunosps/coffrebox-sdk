//! Contratos públicos da CLI 0.2: nomes, idioma e cabeçalho da API.
mod common;

use coffrebox_core::vault::VaultKey;
use common::*;
use serde_json::json;
use std::path::Path;
use std::process::{Output, Stdio};
use tokio::io::AsyncWriteExt;

async fn executar(args: &[&str], lang: &str, home: &Path, entrada: &str) -> Output {
    let mut filho = tokio::process::Command::new(env!("CARGO_BIN_EXE_coffre"))
        .env_clear()
        .env("LANG", lang)
        .env("HOME", home)
        .env("COFFREBOX_NO_KEYRING", "1")
        .env("COFFREBOX_SESSION_FILE", home.join("session.json"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = filho.stdin.take().unwrap();
    let _ = stdin.write_all(entrada.as_bytes()).await;
    drop(stdin);
    filho.wait_with_output().await.unwrap()
}

#[tokio::test]
async fn ajuda_pela_flag_e_pelo_ambiente_e_versao() {
    let home = temp_dir("nomes-ajuda");
    for (args, lang, titulo) in [
        (vec!["--help"], "en", "Usage:"),
        (vec!["--help"], "pt_BR.UTF-8", "Uso:"),
        (vec!["--help"], "C", "Usage:"),
        (vec!["--lang", "pt-BR", "--help"], "en", "Uso:"),
        (vec!["--lang=en", "--help"], "pt_BR.UTF-8", "Usage:"),
        (vec!["account", "--lang", "pt-BR", "--help"], "en", "Uso:"),
    ] {
        let out = executar(&args, lang, &home, "").await;
        assert_eq!(out.status.code(), Some(0));
        assert!(out.stderr.is_empty());
        let texto = String::from_utf8(out.stdout).unwrap();
        assert!(texto.contains(titulo), "{texto}");
        assert!(
            !texto.contains("conferir-codigos"),
            "alias visível: {texto}"
        );
        assert!(
            !texto.lines().any(|l| l.trim_start().starts_with("conta ")),
            "alias visível: {texto}"
        );
    }
    for lang in ["en", "pt_BR.UTF-8"] {
        let out = executar(&["--version"], lang, &home, "").await;
        assert_eq!(out.status.code(), Some(0));
        assert_eq!(
            out.stdout,
            format!("coffre {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
        );
    }
}

#[tokio::test]
async fn erros_de_uso_no_stderr_com_codigo_dois() {
    let home = temp_dir("nomes-erros");
    for (lang, prefixo, uso, dica) in [
        ("en", "error:", "Usage:", "For more information"),
        ("pt_BR.UTF-8", "erro:", "Uso:", "Para mais informações"),
    ] {
        for args in [
            vec!["--desconhecida"],
            vec!["logout", "--al"],
            vec!["vault", "create", "teste", "--type", "invalido"],
            vec!["inexistente"],
            vec!["get"],
            vec!["login", "--totp", "123456", "--recovery-code", "ficticio"],
        ] {
            let out = executar(&args, lang, &home, "").await;
            assert_eq!(out.status.code(), Some(2), "{args:?}");
            assert!(out.stdout.is_empty());
            let erro = String::from_utf8(out.stderr).unwrap();
            for parte in [prefixo, uso, dica, "--help"] {
                assert!(erro.contains(parte), "{args:?}: {erro}");
            }
            if args.contains(&"--al") {
                assert!(erro.contains("--all"), "{erro}");
            }
            if args.contains(&"invalido") {
                assert!(erro.contains("personal, app"), "{erro}");
            }
        }
    }
}

#[tokio::test]
async fn idioma_resolvido_chega_na_api_e_mensagem_do_servidor_eh_preservada() {
    let srv = FakeServer::start().await;
    let home = temp_dir("idioma-api");
    let dona = Persona::new("dona@ficticio.local");
    write_session(&home.join("session.json"), &srv.url, &dona);
    let vault_id = new_id();
    let vault = vault_id.to_string();
    let vk = VaultKey::generate().unwrap();
    srv.route(
        "GET",
        &snapshot_path(vault_id),
        200,
        SnapSpec::da_dona(vault_id, &dona, &vk).json(),
    );
    srv.route(
        "POST",
        &format!("/api/v1/vaults/{vault}/invites"),
        403,
        json!({"error":{"code":"ficticio","message":"Mensagem traduzida pelo servidor"}}),
    );
    for (args, lang, esperado) in [
        (
            vec!["member", "invite", &vault, "p@ficticio.local"],
            "pt_PT",
            "pt-BR",
        ),
        (
            vec!["member", "invite", &vault, "p@ficticio.local", "--lang=en"],
            "pt_BR.UTF-8",
            "en",
        ),
        (
            vec![
                "--lang",
                "pt-BR",
                "member",
                "invite",
                &vault,
                "p@ficticio.local",
            ],
            "C",
            "pt-BR",
        ),
        (
            vec!["member", "invite", &vault, "p@ficticio.local"],
            "C",
            "en",
        ),
    ] {
        let inicio = srv.captured().len();
        let out = executar(&args, lang, &home, "").await;
        // O servidor recusou o convite com 403: sem permissão (6).
        assert_eq!(out.status.code(), Some(6));
        assert!(String::from_utf8_lossy(&out.stderr).contains("Mensagem traduzida pelo servidor"));
        let capturadas = srv.captured();
        let desta_chamada = &capturadas[inicio..];
        assert_eq!(desta_chamada.len(), 2, "snapshot e convite");
        for req in desta_chamada {
            assert_eq!(
                req.accept_language.as_deref(),
                Some(esperado),
                "{}",
                req.path
            );
        }
    }
}

#[tokio::test]
async fn sem_argumentos_mostra_ajuda_traduzida_no_stderr_com_codigo_dois() {
    let home = temp_dir("ajuda-sem-argumentos");
    for (lang, uso, comandos) in [
        ("en", "Usage:", "Commands:"),
        ("pt_BR.UTF-8", "Uso:", "Comandos:"),
    ] {
        let out = executar(&[], lang, &home, "").await;
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        let ajuda = String::from_utf8(out.stderr).unwrap();
        assert!(ajuda.starts_with("Coffrebox"), "{ajuda}");
        assert!(ajuda.contains(uso) && ajuda.contains(comandos), "{ajuda}");
        assert!(
            ajuda.contains("account") && ajuda.contains("--lang"),
            "{ajuda}"
        );
    }
}

#[tokio::test]
async fn erro_de_valor_mostra_uso_do_subcomando_que_falhou() {
    let home = temp_dir("uso-subcomando");
    for lang in ["en", "pt_BR.UTF-8"] {
        for (args, comando, esperado) in [
            (
                vec!["vault", "create", "x", "--tipo", "pessoalx"],
                "vault create",
                "<NAME>",
            ),
            (
                vec!["member", "invite", "v", "p@ficticio.local", "--role", "x"],
                "member invite",
                "<EMAIL>",
            ),
        ] {
            let out = executar(&args, lang, &home, "").await;
            assert_eq!(out.status.code(), Some(2));
            let erro = String::from_utf8(out.stderr).unwrap();
            let uso = erro
                .lines()
                .find(|l| l.starts_with("Usage:") || l.starts_with("Uso:"))
                .unwrap();
            assert!(uso.contains(&format!("coffre {comando}")), "{uso}");
            assert!(uso.contains(esperado), "{uso}");
            assert!(
                !uso.contains("<COMMAND>") && !uso.contains("<COMANDO>"),
                "{uso}"
            );
        }
    }
}

#[tokio::test]
async fn nomes_de_exibicao_dos_argumentos_ficam_em_ingles_nos_dois_idiomas() {
    let home = temp_dir("nome-subcomando");
    for lang in ["en", "pt_BR.UTF-8"] {
        for (mut args, esperado) in [
            (vec![], "<COMMAND>"),
            (vec!["account"], "<COMMAND>"),
            (vec!["vault"], "<COMMAND>"),
            (vec!["app"], "<COMMAND>"),
            (vec!["member"], "<COMMAND>"),
            (vec!["get"], "<KEY>"),
            (vec!["set"], "<KEY>"),
            (vec!["rm"], "<KEY>"),
            (vec!["history"], "<KEY>"),
            (vec!["vault", "create"], "<NAME>"),
            (vec!["app", "create"], "<NAME>"),
            (vec!["app", "revoke"], "<NAME>"),
            (vec!["run"], "<COMMAND>"),
        ] {
            args.push("--help");
            let out = executar(&args, lang, &home, "").await;
            assert_eq!(out.status.code(), Some(0), "{lang}: {args:?}");
            assert!(out.stderr.is_empty(), "{lang}: {args:?}");
            let ajuda = String::from_utf8(out.stdout).unwrap();
            assert!(ajuda.contains(esperado), "{lang}: {args:?}: {ajuda}");
            for antigo in ["<COMANDO>", "<CHAVE>", "<NOME>"] {
                assert!(!ajuda.contains(antigo), "{lang}: {args:?}: {ajuda}");
            }
        }
    }
}

/// Os nomes em português da série 0.2.x saem na 0.3.0, como o CHANGELOG da 0.2.0 anunciou: viram erro
/// de uso do clap (2), sem acessar a rede.
#[tokio::test]
async fn nomes_antigos_em_portugues_sao_recusados_desde_a_0_3_0() {
    let srv = FakeServer::start().await;
    let home = temp_dir("nomes-antigos");
    let dona = Persona::new("dona@ficticio.local");
    write_session(&home.join("session.json"), &srv.url, &dona);
    let casos: [&[&str]; 10] = [
        &["conta", "codigos"],
        &["account", "conferir-codigos"],
        &["vault", "confiar", "cofre-ficticio"],
        &[
            "signup",
            "--server",
            &srv.url,
            "--email",
            "a@ficticio.local",
            "--nome",
            "N",
        ],
        &["login", "--recuperacao", "XXXX"],
        &["logout", "--todas"],
        &["vault", "create", "cofre-ficticio", "--tipo", "app"],
        &["vault", "create", "cofre-ficticio", "--type", "pessoal"],
        &[
            "member",
            "invite",
            "cofre-ficticio",
            "p@ficticio.local",
            "--papel",
            "viewer",
        ],
        &["env", "--formato", "json"],
    ];
    for lang in ["en", "pt_BR.UTF-8"] {
        for args in casos {
            let out = executar(args, lang, &home, "").await;
            assert_eq!(out.status.code(), Some(2), "{lang}: {args:?}");
            assert!(out.stdout.is_empty(), "{lang}: {args:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("'--help'"), "{lang}: {args:?}: {stderr}");
        }
    }
    assert!(srv.captured().is_empty(), "um nome antigo acessou a rede");
}
