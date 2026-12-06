//! RF-6: `coffre init` grava o `.coffrebox.toml` só com nomes. Pelas opções, nada é criado e item que
//! falta é erro; pelas perguntas, o item novo entra numa mutação só e o valor nunca aparece.

mod common;

use std::path::Path;
use std::process::{Output, Stdio};

use common::*;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

const VALOR: &str = "valor-ficticio-existente";
const NOVO: &str = "valor-ficticio-novo";

async fn init(args: &[&str], home: &Path, entrada: Option<&str>) -> Output {
    let mut todos = vec!["init"];
    todos.extend_from_slice(args);
    let mut cmd = comando(&todos, home);
    cmd.current_dir(home);
    if entrada.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut filho = cmd.spawn().unwrap();
    if let Some(texto) = entrada {
        let mut pipe = filho.stdin.take().unwrap();
        pipe.write_all(texto.as_bytes()).await.unwrap();
        drop(pipe);
    }
    filho.wait_with_output().await.unwrap()
}

fn arquivo(home: &Path) -> Option<String> {
    std::fs::read_to_string(home.join(".coffrebox.toml")).ok()
}

#[tokio::test]
async fn pelas_opcoes_grava_so_nomes_e_devolve_o_mapa_em_json() {
    let (srv, home, vault) =
        cofre_da_dona("init-opcoes", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    let out = init(
        &[
            "--vault",
            &vault,
            "--env",
            "CHAVE_FICTICIA",
            "--env",
            "OUTRA=CHAVE_FICTICIA",
            "--file",
            &format!("CERT={vault}/CHAVE_FICTICIA"),
            "--json",
        ],
        &home,
        None,
    )
    .await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    let esperado = format!("{vault}/CHAVE_FICTICIA");
    assert_eq!(doc["env"]["CHAVE_FICTICIA"], esperado);
    assert_eq!(doc["env"]["OUTRA"], esperado);
    assert_eq!(doc["files"]["CERT"], esperado);
    assert_eq!(doc["created_items"], json!([]));
    let texto = arquivo(&home).unwrap();
    assert!(texto.contains("version = 1"), "{texto}");
    assert!(
        texto.contains(&format!("CHAVE_FICTICIA = \"{esperado}\"")),
        "{texto}"
    );
    assert!(texto.contains("[files]"), "{texto}");
    assert!(!texto.contains(VALOR));
    assert!(
        srv.posts_to(&format!("/api/v1/vaults/{vault}/mutations"))
            .is_empty()
    );
}

#[tokio::test]
async fn item_que_nao_existe_e_recusado_sem_gravar_nada() {
    let (srv, home, vault) =
        cofre_da_dona("init-faltando", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    let out = init(
        &["--vault", &vault, "--env", "NAO_EXISTE_FICTICIO"],
        &home,
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(7));
    assert!(String::from_utf8_lossy(&out.stderr).contains("NAO_EXISTE_FICTICIO"));
    assert!(arquivo(&home).is_none(), "gravou o arquivo");
    assert!(
        srv.posts_to(&format!("/api/v1/vaults/{vault}/mutations"))
            .is_empty()
    );
}

#[tokio::test]
async fn nao_sobrescreve_sem_yes_e_recusa_nome_invalido() {
    let (_srv, home, vault) =
        cofre_da_dona("init-existe", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    std::fs::write(home.join(".coffrebox.toml"), "version = 1\n# do usuário\n").unwrap();
    let out = init(&["--vault", &vault, "--env", "CHAVE_FICTICIA"], &home, None).await;
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(arquivo(&home).unwrap(), "version = 1\n# do usuário\n");
    let out = init(
        &["--vault", &vault, "--env", "CHAVE_FICTICIA", "--yes"],
        &home,
        None,
    )
    .await;
    assert_eq!(out.status.code(), Some(0));
    assert!(arquivo(&home).unwrap().contains("CHAVE_FICTICIA"));

    for invalido in ["1A=CHAVE_FICTICIA", "A-B=CHAVE_FICTICIA"] {
        let out = init(
            &["--vault", &vault, "--env", invalido, "--yes"],
            &home,
            None,
        )
        .await;
        assert_eq!(out.status.code(), Some(2), "{invalido}");
    }
    let out = init(&["--env", "CHAVE_FICTICIA", "--yes"], &home, None).await;
    assert_eq!(out.status.code(), Some(2), "sem --vault e sem cofre/item");
}

/// RF-6.2: pelas perguntas, um nome novo cria o item com o valor pedido (aqui, pela entrada padrão),
/// e todos os itens novos entram numa mutação só.
#[tokio::test]
async fn pelas_perguntas_cria_o_item_que_falta_numa_mutacao_so() {
    let (srv, home, vault) =
        cofre_da_dona("init-perguntas", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    let mutacoes = format!("/api/v1/vaults/{vault}/mutations");
    srv.route("POST", &mutacoes, 200, json!({}));
    let respostas = format!("1 NOVA_FICTICIA OUTRA_NOVA\n{NOVO}\n{NOVO}-2\n\n");
    let out = init(&["--vault", &vault], &home, Some(&respostas)).await;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(
        !stdout.contains(NOVO) && !stderr.contains(NOVO),
        "o valor apareceu"
    );
    let posts = srv.posts_to(&mutacoes);
    assert_eq!(posts.len(), 1, "uma mutação só");
    assert_eq!(posts[0]["upserts"].as_array().unwrap().len(), 2);
    let texto = arquivo(&home).unwrap();
    for nome in ["CHAVE_FICTICIA", "NOVA_FICTICIA", "OUTRA_NOVA"] {
        assert!(
            texto.contains(&format!("{nome} = \"{vault}/{nome}\"")),
            "{texto}"
        );
    }
    assert!(!texto.contains(NOVO));
}

#[tokio::test]
async fn pelas_perguntas_sem_escolha_nao_grava() {
    let (_srv, home, vault) =
        cofre_da_dona("init-vazio", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    let out = init(&["--vault", &vault], &home, Some("\n")).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(arquivo(&home).is_none());
}

/// Conta nova, sem cofre: o `init` diz como criar um, em vez de perguntar com a lista vazia.
#[tokio::test]
async fn pelas_perguntas_sem_cofre_diz_como_criar() {
    let srv = FakeServer::start().await;
    let home = temp_dir("init-sem-cofre");
    write_session(
        &home.join("session.json"),
        &srv.url,
        &Persona::new("dona@ficticio.local"),
    );
    srv.route("GET", "/api/v1/vaults", 200, json!({ "vaults": [] }));
    let out = init(&[], &home, Some("1\n")).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(7), "{stderr}");
    assert!(stderr.contains("coffre vault create"), "{stderr}");
    assert!(arquivo(&home).is_none());
}

/// Um nome novo repetido entra uma vez só (o valor é pedido uma vez e o cofre ganha um item só); um
/// item já escolhido pelo número e pelo nome também. Um número fora da lista é recusado sem gravar.
#[tokio::test]
async fn pelas_perguntas_repetido_entra_uma_vez_e_numero_fora_da_lista_e_recusado() {
    let (srv, home, vault) =
        cofre_da_dona("init-repetido", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    let mutacoes = format!("/api/v1/vaults/{vault}/mutations");
    srv.route("POST", &mutacoes, 200, json!({}));
    let respostas = format!("NOVA_FICTICIA NOVA_FICTICIA 1 CHAVE_FICTICIA\n{NOVO}\n\n");
    let out = init(&["--vault", &vault], &home, Some(&respostas)).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let posts = srv.posts_to(&mutacoes);
    assert_eq!(posts.len(), 1);
    assert_eq!(
        posts[0]["upserts"].as_array().unwrap().len(),
        1,
        "item duplicado"
    );
    let texto = arquivo(&home).unwrap();
    assert_eq!(texto.matches("NOVA_FICTICIA = ").count(), 1, "{texto}");
    assert_eq!(texto.matches("CHAVE_FICTICIA = ").count(), 1, "{texto}");

    let (_srv, home, vault) =
        cofre_da_dona("init-numero", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    let out = init(&["--vault", &vault], &home, Some("7\n")).await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("\"7\""), "{stderr}");
    assert!(arquivo(&home).is_none());
}
