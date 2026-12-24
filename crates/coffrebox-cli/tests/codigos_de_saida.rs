//! RF-1 e RF-3: cada situação de erro sai com o seu código, a causa, o próximo passo e o link da
//! página da CLI. Servidor falso e dados fictícios.

mod common;

use std::path::Path;
use std::process::{Output, Stdio};

use common::*;
use serde_json::json;
use tokio::io::AsyncWriteExt;

const VALOR_FICTICIO: &str = "valor-ficticio-que-nao-pode-vazar";

async fn rodar(args: &[&str], home: &Path) -> Output {
    comando(args, home).output().await.unwrap()
}

/// Saiu com `codigo`, sem nada no stdout, e o stderr tem a causa, o próximo passo e o link da seção.
fn saiu_com(out: &Output, codigo: i32, ancora: &str, dica: &str) {
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(codigo), "{stderr}");
    assert!(out.stdout.is_empty(), "escreveu no stdout");
    assert!(stderr.starts_with("erro: "), "{stderr}");
    assert!(stderr.contains("próximo passo:"), "{stderr}");
    assert!(stderr.contains(dica), "{stderr}");
    assert!(
        stderr.contains(&format!("docs: https://coffrebox.net/docs/cli#{ancora}")),
        "{stderr}"
    );
    assert!(
        !stderr.contains(VALOR_FICTICIO),
        "um valor chegou ao stderr"
    );
}

#[tokio::test]
async fn sem_sessao_sai_com_4() {
    let home = temp_dir("codigo-4");
    let out = rodar(&["ls", &new_id().to_string()], &home).await;
    saiu_com(&out, 4, "4-sem-sessao", "coffre login");
}

#[tokio::test]
async fn servidor_fora_do_ar_sai_com_9() {
    let porta = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let home = temp_dir("codigo-9");
    let dona = Persona::new("dona@ficticio.local");
    write_session(
        &home.join("session.json"),
        &format!("http://127.0.0.1:{porta}"),
        &dona,
    );
    let out = rodar(&["ls", &new_id().to_string()], &home).await;
    saiu_com(&out, 9, "9-servidor-indisponivel", "Tente de novo");
}

#[tokio::test]
async fn cofre_que_nao_existe_sai_com_7() {
    let srv = FakeServer::start().await;
    let home = temp_dir("codigo-7");
    let dona = Persona::new("dona@ficticio.local");
    write_session(&home.join("session.json"), &srv.url, &dona);
    srv.route("GET", "/api/v1/vaults", 200, json!({ "vaults": [] }));
    let out = rodar(&["ls", "cofre-ficticio-inexistente"], &home).await;
    saiu_com(&out, 7, "7-nao-encontrado", "coffre vault ls");
}

/// O status e o `code` do servidor decidem a situação; a mensagem do servidor é só a causa.
#[tokio::test]
async fn respostas_de_erro_do_servidor_viram_a_situacao_certa() {
    let casos = [
        (401, "unauthorized", 4, "4-sem-sessao"),
        (403, "owner_only", 6, "6-sem-permissao"),
        (403, "forbidden", 6, "6-sem-permissao"),
        (403, "", 6, "6-sem-permissao"),
        (403, "plan_limit", 11, "11-limite-do-plano"),
        (403, "read_only", 12, "12-so-leitura"),
        // O `code` do corpo vence o status quando discordam.
        (403, "recovery_codes_unconfirmed", 2, "2-uso-errado"),
        (400, "not_found", 7, "7-nao-encontrado"),
        (404, "not_found", 7, "7-nao-encontrado"),
        (409, "conflict", 8, "8-conflito"),
        (429, "rate_limited", 9, "9-servidor-indisponivel"),
        (503, "", 9, "9-servidor-indisponivel"),
    ];
    for (status, code, saida, ancora) in casos {
        let srv = FakeServer::start().await;
        let home = temp_dir("codigo-api");
        let dona = Persona::new("dona@ficticio.local");
        write_session(&home.join("session.json"), &srv.url, &dona);
        let vault_id = new_id();
        srv.route(
            "GET",
            &snapshot_path(vault_id),
            status,
            json!({ "error": { "code": code, "message": format!("recusado {VALOR_FICTICIO}") } }),
        );
        let out = rodar(&["ls", &vault_id.to_string()], &home).await;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(saida), "{status} {code}: {stderr}");
        assert!(
            stderr.contains(&format!("cli#{ancora}")),
            "{status} {code}: {stderr}"
        );
    }
}

/// RF-1.3: a gravação recusada explica o conflito sem repetir o valor que ia ser gravado.
#[tokio::test]
async fn gravacao_recusada_sai_com_8_sem_mostrar_o_valor() {
    let (srv, home, vault_id) =
        cofre_da_dona("codigo-8", &[("OUTRA_FICTICIA", "outro-ficticio")], |_| {}).await;
    srv.route(
        "POST",
        &format!("/api/v1/vaults/{vault_id}/mutations"),
        409,
        json!({ "error": { "code": "conflict", "message": "a revisão mudou" } }),
    );
    let mut cmd = comando(&["set", &vault_id, "CHAVE_FICTICIA"], &home);
    cmd.stdin(Stdio::piped());
    let mut filho = cmd.spawn().unwrap();
    let mut entrada = filho.stdin.take().unwrap();
    entrada.write_all(VALOR_FICTICIO.as_bytes()).await.unwrap();
    drop(entrada);
    let out = filho.wait_with_output().await.unwrap();
    assert_eq!(
        srv.posts_to(&format!("/api/v1/vaults/{vault_id}/mutations"))
            .len(),
        1
    );
    saiu_com(&out, 8, "8-conflito", "Rode de novo");
}

/// RF-5.3: a recusa do plano mostra só a mensagem do servidor, sem o JSON, também no comando que não a
/// mostrava (`rm`), e o `--json` tem os mesmos quatro campos das outras situações.
#[tokio::test]
async fn recusa_do_plano_mostra_a_mensagem_do_servidor() {
    const MENSAGEM: &str = "Mensagem fictícia do plano.";
    let casos = [
        (
            "read_only",
            json!({ "error": { "code": "read_only", "message": format!("{MENSAGEM}\u{1b}[31m\nerro: falso") } }),
            12,
            "12-so-leitura",
            "voltam quando quem é dono do cofre assinar de novo",
        ),
        (
            "plan_limit",
            json!({ "error": {
                "code": "plan_limit", "message": MENSAGEM, "resource": "seats", "in_use": 2, "limit": 2,
            } }),
            11,
            "11-limite-do-plano",
            "Só quem é dono do cofre muda o plano",
        ),
    ];
    for (code, corpo, saida, ancora, dica) in casos {
        let (srv, home, vault_id) = cofre_da_dona(
            "codigo-plano",
            &[("OUTRA_FICTICIA", "outro-ficticio")],
            |_| {},
        )
        .await;
        for rota in ["mutations", "invites"] {
            srv.route(
                "POST",
                &format!("/api/v1/vaults/{vault_id}/{rota}"),
                403,
                corpo.clone(),
            );
        }
        for args in [
            vec!["rm", &vault_id, "OUTRA_FICTICIA"],
            vec!["member", "invite", &vault_id, "p@ficticio.local"],
        ] {
            let out = rodar(&args, &home).await;
            saiu_com(&out, saida, ancora, dica);
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                stderr.starts_with(&format!("erro: {MENSAGEM}")),
                "{args:?}: {stderr}"
            );
            // Sem o JSON da resposta, e com a mensagem numa linha só, sem controles.
            assert!(!stderr.contains("\"error\""), "{args:?}: {stderr}");
            assert!(
                !stderr.contains('\u{1b}') && !stderr.contains("\nerro: falso"),
                "{args:?}: {stderr}"
            );

            let mut com_json = vec!["--json"];
            com_json.extend(&args);
            let out = rodar(&com_json, &home).await;
            assert_eq!(out.status.code(), Some(saida));
            let doc: serde_json::Value = serde_json::from_slice(&out.stderr).unwrap();
            let erro = doc["error"].as_object().unwrap();
            assert_eq!(erro["code"], code);
            assert!(erro["message"].as_str().unwrap().starts_with(MENSAGEM));
            let mut campos: Vec<&str> = erro.keys().map(String::as_str).collect();
            campos.sort_unstable();
            assert_eq!(campos, ["code", "docs", "hint", "message"]);
        }
    }
}

#[tokio::test]
async fn em_ingles_o_link_vai_para_a_pagina_em_ingles() {
    let home = temp_dir("codigo-en");
    let out = comando(&["ls", &new_id().to_string()], &home)
        .env("LANG", "en_US.UTF-8")
        .output()
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(4));
    assert!(stderr.starts_with("error: "), "{stderr}");
    assert!(stderr.contains("next step:"), "{stderr}");
    assert!(
        stderr.contains("https://coffrebox.net/docs/en/cli#4-no-session"),
        "{stderr}"
    );
}

#[tokio::test]
async fn erro_de_uso_continua_com_2() {
    let home = temp_dir("codigo-2");
    let out = rodar(&["ls"], &home).await;
    assert_eq!(out.status.code(), Some(2));
}
