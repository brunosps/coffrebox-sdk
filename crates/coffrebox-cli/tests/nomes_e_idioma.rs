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
async fn cada_alias_preserva_stdout_e_codigo_e_avisa_uma_vez_por_nome() {
    let srv = FakeServer::start().await;
    let home = temp_dir("nomes-alias");
    let dona = Persona::new("dona@ficticio.local");
    let vault = new_id().to_string();
    srv.route(
        "GET",
        "/api/v1/auth/recovery-codes",
        200,
        json!({"remaining": 8}),
    );
    srv.route("POST", "/api/v1/auth/prelogin", 403, json!({}));
    srv.route(
        "POST",
        "/api/v1/vaults",
        403,
        json!({"error":{"message":"ficticio"}}),
    );
    srv.route(
        "GET",
        &format!("/api/v1/vaults/{vault}/snapshot"),
        403,
        json!({}),
    );
    srv.route("POST", "/api/v1/auth/logout", 200, json!({}));
    let casos = vec![
        (
            vec!["conta", "codes"],
            vec!["account", "codes"],
            vec![("conta", "account")],
        ),
        (
            vec!["account", "codigos"],
            vec!["account", "codes"],
            vec![("codigos", "codes")],
        ),
        (
            vec!["account", "conferir-codigos"],
            vec!["account", "check-codes"],
            vec![("conferir-codigos", "check-codes")],
        ),
        (
            vec!["account", "novos-codigos", "--totp", "123456"],
            vec!["account", "new-codes", "--totp", "123456"],
            vec![("novos-codigos", "new-codes")],
        ),
        (
            vec!["account", "trocar-autenticador", "--totp", "123456"],
            vec!["account", "change-authenticator", "--totp", "123456"],
            vec![("trocar-autenticador", "change-authenticator")],
        ),
        (
            vec!["account", "rotacionar-segredo", "--totp", "123456"],
            vec!["account", "rotate-secret", "--totp", "123456"],
            vec![("rotacionar-segredo", "rotate-secret")],
        ),
        (
            vec!["account", "trocar-senha", "--totp", "123456"],
            vec!["account", "change-password", "--totp", "123456"],
            vec![("trocar-senha", "change-password")],
        ),
        (
            vec!["vault", "confiar", &vault],
            vec!["vault", "trust", &vault],
            vec![("confiar", "trust")],
        ),
        (
            vec![
                "signup",
                "--server",
                &srv.url,
                "--email",
                "a@ficticio.local",
                "--nome",
                "Pessoa",
            ],
            vec![
                "signup",
                "--server",
                &srv.url,
                "--email",
                "a@ficticio.local",
                "--name",
                "Pessoa",
            ],
            vec![("--nome", "--name")],
        ),
        (
            vec!["login", "--server", &srv.url, "--recuperacao=ficticio"],
            vec!["login", "--server", &srv.url, "--recovery-code=ficticio"],
            vec![("--recuperacao", "--recovery-code")],
        ),
        (
            vec![
                "account",
                "change-authenticator",
                "--recuperacao",
                "ficticio",
            ],
            vec![
                "account",
                "change-authenticator",
                "--recovery-code",
                "ficticio",
            ],
            vec![("--recuperacao", "--recovery-code")],
        ),
        (
            vec!["logout", "--todas"],
            vec!["logout", "--all"],
            vec![("--todas", "--all")],
        ),
        (
            vec!["vault", "create", "teste", "--tipo", "app"],
            vec!["vault", "create", "teste", "--type", "app"],
            vec![("--tipo", "--type")],
        ),
        (
            vec!["vault", "create", "teste", "--type=pessoal"],
            vec!["vault", "create", "teste", "--type=personal"],
            vec![("pessoal", "personal")],
        ),
        (
            vec![
                "member",
                "invite",
                &vault,
                "p@ficticio.local",
                "--papel=viewer",
            ],
            vec![
                "member",
                "invite",
                &vault,
                "p@ficticio.local",
                "--role=viewer",
            ],
            vec![("--papel", "--role")],
        ),
        (
            vec![
                "member",
                "confirm",
                &vault,
                "p@ficticio.local",
                "--papel",
                "editor",
            ],
            vec![
                "member",
                "confirm",
                &vault,
                "p@ficticio.local",
                "--role",
                "editor",
            ],
            vec![("--papel", "--role")],
        ),
        (
            vec!["env", "--formato=json"],
            vec!["env", "--format=json"],
            vec![("--formato", "--format")],
        ),
        (
            vec!["conta", "codigos"],
            vec!["account", "codes"],
            vec![("conta", "account"), ("codigos", "codes")],
        ),
    ];
    for lang in ["en", "pt_BR.UTF-8"] {
        for (antigo, novo, avisos) in &casos {
            write_session(&home.join("session.json"), &srv.url, &dona);
            let a = executar(antigo, lang, &home, "fraca\nfraca\nfraca\n\n").await;
            write_session(&home.join("session.json"), &srv.url, &dona);
            let n = executar(novo, lang, &home, "fraca\nfraca\nfraca\n\n").await;
            assert_eq!(a.status.code(), n.status.code(), "{antigo:?}");
            assert_ne!(a.status.code(), Some(2), "alias recusado: {antigo:?}");
            assert_eq!(a.stdout, n.stdout, "{antigo:?}");
            if novo == &["account", "codes"] || novo == &["logout", "--all"] {
                assert!(!n.stdout.is_empty(), "comparação vazia: {novo:?}");
            }
            let mut stderr = String::from_utf8(a.stderr).unwrap();
            for (velho, novo) in avisos {
                let aviso = if lang == "en" {
                    format!("warning: \"{velho}\" is deprecated; use \"{novo}\".\n")
                } else {
                    format!("aviso: \"{velho}\" está obsoleto; use \"{novo}\".\n")
                };
                assert_eq!(stderr.matches(&aviso).count(), 1, "{antigo:?}: {stderr}");
                stderr = stderr.replacen(&aviso, "", 1);
            }
            assert_eq!(stderr.as_bytes(), n.stderr, "{antigo:?}");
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
        assert_eq!(out.status.code(), Some(1));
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
async fn ajuda_e_versao_tambem_avisam_sobre_nomes_antigos() {
    let home = temp_dir("alias-ajuda-versao");
    for (lang, aviso) in [
        ("en", "warning: \"conta\" is deprecated; use \"account\".\n"),
        (
            "pt_BR.UTF-8",
            "aviso: \"conta\" está obsoleto; use \"account\".\n",
        ),
    ] {
        for flag in ["--help", "--version"] {
            let velho = executar(&["conta", flag], lang, &home, "").await;
            let novo = executar(&["account", flag], lang, &home, "").await;
            assert_eq!(velho.status.code(), Some(0));
            assert_eq!(velho.status.code(), novo.status.code());
            assert_eq!(velho.stdout, novo.stdout);
            assert!(!novo.stdout.is_empty());
            assert_eq!(velho.stderr, aviso.as_bytes());
            assert!(novo.stderr.is_empty());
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

#[tokio::test]
async fn alias_de_valor_preserva_saida_nao_vazia_e_o_tipo_enviado() {
    let srv = FakeServer::start().await;
    let home = temp_dir("alias-valor-saida");
    let dona = Persona::new("dona@ficticio.local");
    write_session(&home.join("session.json"), &srv.url, &dona);
    srv.route("POST", "/api/v1/vaults", 201, json!({}));
    for lang in ["en", "pt_BR.UTF-8"] {
        let mut saidas = Vec::new();
        for valor in ["personal", "pessoal"] {
            let out = executar(
                &["vault", "create", "cofre-ficticio", "--type", valor],
                lang,
                &home,
                "",
            )
            .await;
            assert_eq!(out.status.code(), Some(0));
            assert!(!out.stdout.is_empty());
            let posts = srv.posts_to("/api/v1/vaults");
            let pedido = posts.last().unwrap();
            assert_eq!(pedido["kind"], "personal");
            let id = pedido["vault_id"].as_str().unwrap();
            let stdout = String::from_utf8(out.stdout).unwrap();
            assert_eq!(stdout.matches(id).count(), 1);
            // Cada criação gera seu UUID; só esse identificador é normalizado na comparação.
            saidas.push(stdout.replace(id, "<ID>"));
            let stderr = String::from_utf8(out.stderr).unwrap();
            if valor == "personal" {
                assert!(stderr.is_empty());
            } else {
                let aviso = if lang == "en" {
                    "warning: \"pessoal\" is deprecated; use \"personal\".\n"
                } else {
                    "aviso: \"pessoal\" está obsoleto; use \"personal\".\n"
                };
                assert_eq!(stderr, aviso);
            }
        }
        assert_eq!(saidas[0], saidas[1]);
    }
}
