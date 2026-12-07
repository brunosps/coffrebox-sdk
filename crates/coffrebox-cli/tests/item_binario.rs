//! RF-11.2: item de arquivo na CLI. `set --file` grava o arquivo como item marcado (até 64 KiB,
//! recusado antes da rede acima disso); `get --out` grava 0600 e não sobrescreve sem `--force`;
//! `get` manda os bytes crus só com `--reveal` fora do terminal (77 sem ele); `ls` mostra o tipo e
//! o tamanho; `env` e o `init` deixam o arquivo fora das variáveis.
#![cfg(unix)]

mod common;

use std::path::{Path, PathBuf};

use coffrebox_core::item::{ItemPayload, MAX_FILE_BYTES, decrypt_item};
use coffrebox_core::vault::VaultKey;
use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

const NOME: &str = "certs/tls.pem";
const TEXTO: (&str, &str) = ("DATABASE_URL", "postgres://ficticio@banco/app");

/// Conteúdo binário fictício, com NUL e bytes acima de 0x7f.
fn certificado(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 37 + 11) as u8).collect()
}

struct Cofre {
    srv: FakeServer,
    home: PathBuf,
    vault: String,
    vault_id: Uuid,
    vk: VaultKey,
}

/// Cofre da dona com um item de texto e o item de arquivo `NOME` com `conteudo`.
async fn cofre(prefixo: &str, conteudo: &[u8]) -> Cofre {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let home = temp_dir(prefixo);
    write_session(&home.join("session.json"), &srv.url, &dona);
    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    let snapshot = SnapSpec {
        revision: 1,
        items: vec![(new_id(), 1, TEXTO.0, TEXTO.1)],
        arquivos: vec![(new_id(), 3, NOME, conteudo)],
        ..SnapSpec::da_dona(vault_id, &dona, &vk)
    }
    .json();
    srv.route("GET", &snapshot_path(vault_id), 200, snapshot);
    srv.route(
        "POST",
        &format!("/api/v1/vaults/{vault_id}/mutations"),
        200,
        json!({}),
    );
    Cofre {
        srv,
        home,
        vault: vault_id.to_string(),
        vault_id,
        vk,
    }
}

async fn rodar(args: &[&str], home: &Path) -> std::process::Output {
    let mut cmd = comando(args, home);
    cmd.current_dir(home);
    cmd.output().await.unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

#[tokio::test]
async fn set_file_grava_o_arquivo_como_item_marcado_numa_mutacao() {
    let c = cofre("bin-set", b"antigo").await;
    let conteudo = certificado(MAX_FILE_BYTES);
    let origem = c.home.join("tls.pem");
    std::fs::write(&origem, &conteudo).unwrap();

    let out = rodar(
        &["set", &c.vault, NOME, "--file", origem.to_str().unwrap()],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let texto = String::from_utf8_lossy(&out.stdout);
    assert!(
        texto.contains(&format!("'{NOME}' gravado ({MAX_FILE_BYTES} bytes, v4)")),
        "{texto}"
    );

    let posts = c
        .srv
        .posts_to(&format!("/api/v1/vaults/{}/mutations", c.vault_id));
    assert_eq!(posts.len(), 1);
    let up = &posts[0]["upserts"][0];
    let payload = decrypt_item(
        &c.vk,
        c.vault_id,
        serde_json::from_value(up["id"].clone()).unwrap(),
        up["version"].as_u64().unwrap() as u32,
        1,
        up["ciphertext"].as_str().unwrap(),
    )
    .unwrap();
    assert_eq!(payload.nome, NOME);
    assert_eq!(
        payload.arquivo.map(|a| a.tamanho),
        Some(MAX_FILE_BYTES as u64)
    );
    assert_eq!(
        payload.bytes_do_arquivo().unwrap().as_slice(),
        conteudo.as_slice()
    );

    // `--json` diz o tipo e o tamanho. Cofre novo: o servidor falso não sobe a revisão, e o mesmo
    // `home` recusaria a revisão antiga (anti-rollback).
    let c = cofre("bin-set-json", b"antigo").await;
    let out = rodar(
        &[
            "--json",
            "set",
            &c.vault,
            NOME,
            "--file",
            origem.to_str().unwrap(),
        ],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let dados: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(dados["kind"], "file");
    assert_eq!(dados["size"], MAX_FILE_BYTES);
}

#[tokio::test]
async fn set_file_recusa_antes_da_rede_o_grande_a_pasta_e_o_que_falta() {
    let c = cofre("bin-set-recusa", b"antigo").await;
    let grande = c.home.join("grande.bin");
    std::fs::write(&grande, certificado(MAX_FILE_BYTES + 1)).unwrap();

    let out = rodar(
        &["set", &c.vault, NOME, "--file", grande.to_str().unwrap()],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains(&format!("{} bytes", MAX_FILE_BYTES + 1)),
        "{}",
        stderr(&out)
    );

    let out = rodar(
        &["set", &c.vault, NOME, "--file", c.home.to_str().unwrap()],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    // Arquivo local que falta: configuração (3), cuja dica manda corrigir o arquivo.
    let falta = c.home.join("nao-existe.pem");
    let out = rodar(
        &["set", &c.vault, NOME, "--file", falta.to_str().unwrap()],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));

    // Nenhuma das recusas chegou ao servidor, nem para abrir o cofre.
    assert!(c.srv.captured().is_empty(), "foi ao servidor");
}

#[tokio::test]
async fn get_out_grava_0600_e_so_substitui_com_force() {
    use std::os::unix::fs::PermissionsExt;

    let conteudo = certificado(5000);
    let c = cofre("bin-get-out", &conteudo).await;
    let destino = c.home.join("saida.pem");
    let caminho = destino.to_str().unwrap();

    let out = rodar(&["get", &c.vault, NOME, "--out", caminho], &c.home).await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(std::fs::read(&destino).unwrap(), conteudo);
    let modo = std::fs::metadata(&destino).unwrap().permissions().mode() & 0o777;
    assert_eq!(modo, 0o600);
    // O conteúdo não vai para a saída, só o caminho e o tamanho.
    let texto = String::from_utf8_lossy(&out.stdout);
    assert!(texto.contains("5000 bytes"), "{texto}");

    // Já existe: recusa sem --force e não mexe no arquivo.
    std::fs::write(&destino, b"do usuario").unwrap();
    let out = rodar(&["get", &c.vault, NOME, "--out", caminho], &c.home).await;
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert_eq!(std::fs::read(&destino).unwrap(), b"do usuario");

    let out = rodar(
        &["get", &c.vault, NOME, "--out", caminho, "--force"],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(std::fs::read(&destino).unwrap(), conteudo);

    // Um link no destino é trocado, não seguido: o alvo fica intacto.
    let alvo = c.home.join("alvo.txt");
    std::fs::write(&alvo, b"alvo do usuario").unwrap();
    let link = c.home.join("link.pem");
    std::os::unix::fs::symlink(&alvo, &link).unwrap();
    let out = rodar(
        &["get", &c.vault, NOME, "--out", link.to_str().unwrap()],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "link existente sem --force");
    let out = rodar(
        &[
            "get",
            &c.vault,
            NOME,
            "--out",
            link.to_str().unwrap(),
            "--force",
        ],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(std::fs::read(&alvo).unwrap(), b"alvo do usuario");
    assert!(!std::fs::symlink_metadata(&link).unwrap().is_symlink());
    assert_eq!(std::fs::read(&link).unwrap(), conteudo);

    // Item de texto também sai por --out, sem quebra de linha a mais.
    let texto_destino = c.home.join("banco.txt");
    let out = rodar(
        &[
            "get",
            &c.vault,
            TEXTO.0,
            "--out",
            texto_destino.to_str().unwrap(),
        ],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(std::fs::read(&texto_destino).unwrap(), TEXTO.1.as_bytes());
}

#[tokio::test]
async fn get_fora_do_terminal_exige_reveal_e_manda_os_bytes_crus() {
    let conteudo = certificado(700);
    let c = cofre("bin-get-reveal", &conteudo).await;

    let out = rodar(&["get", &c.vault, NOME], &c.home).await;
    assert_eq!(out.status.code(), Some(77));
    assert!(out.stdout.is_empty());

    let out = rodar(&["get", &c.vault, NOME, "--reveal"], &c.home).await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert_eq!(out.stdout, conteudo);

    let out = rodar(&["--json", "get", &c.vault, NOME, "--reveal"], &c.home).await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let dados: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(dados["kind"], "file");
    assert_eq!(dados["size"], 700);
    assert_eq!(
        dados["content_base64"],
        ItemPayload::new_file(NOME, &conteudo).unwrap().valor
    );
}

#[tokio::test]
async fn ls_mostra_o_tipo_e_o_tamanho() {
    let c = cofre("bin-ls", &certificado(1234)).await;
    let out = rodar(&["ls", &c.vault], &c.home).await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let texto = String::from_utf8_lossy(&out.stdout);
    assert!(texto.contains(&format!("{}\tv1\n", TEXTO.0)), "{texto}");
    assert!(
        texto.contains(&format!("{NOME}\tv3\tarquivo, 1234 bytes")),
        "{texto}"
    );

    let out = rodar(&["--json", "ls", &c.vault], &c.home).await;
    let dados: Value = serde_json::from_slice(&out.stdout).unwrap();
    let itens = dados["items"].as_array().unwrap();
    let item = |nome: &str| itens.iter().find(|i| i["name"] == nome).unwrap().clone();
    assert_eq!(item(NOME)["kind"], "file");
    assert_eq!(item(NOME)["size"], 1234);
    assert_eq!(item(TEXTO.0)["kind"], "secret");
    assert!(item(TEXTO.0).get("size").is_none());
}

#[tokio::test]
async fn env_e_init_deixam_o_arquivo_fora_das_variaveis() {
    let conteudo = certificado(300);
    let c = cofre("bin-env", &conteudo).await;
    let base64 = ItemPayload::new_file(NOME, &conteudo)
        .unwrap()
        .valor
        .clone();

    let out = rodar(&["env", "--vault", &c.vault, "--reveal"], &c.home).await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let saida = String::from_utf8_lossy(&out.stdout);
    assert!(saida.contains(TEXTO.0), "{saida}");
    assert!(!saida.contains(NOME) && !saida.contains(&base64), "{saida}");
    assert!(stderr(&out).contains(NOME), "{}", stderr(&out));

    // `init --env` com um item de arquivo é recusado; `--file` aceita.
    let out = rodar(
        &[
            "init",
            "--vault",
            &c.vault,
            "--env",
            &format!("CERT={}/{NOME}", c.vault),
            "--yes",
        ],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(!c.home.join(".coffrebox.toml").exists());
    let out = rodar(
        &[
            "init",
            "--vault",
            &c.vault,
            "--file",
            &format!("CERT={}/{NOME}", c.vault),
            "--yes",
        ],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let toml = std::fs::read_to_string(c.home.join(".coffrebox.toml")).unwrap();
    assert!(toml.contains("[files]"), "{toml}");
}

#[tokio::test]
async fn get_out_confere_o_destino_antes_de_ir_ao_servidor() {
    let c = cofre("bin-get-destino", &certificado(10)).await;
    let existe = c.home.join("existe.pem");
    std::fs::write(&existe, b"do usuario").unwrap();
    let sem_pasta = c.home.join("nao-existe").join("saida.pem");
    for args in [
        vec!["get", &c.vault, NOME, "--out", existe.to_str().unwrap()],
        vec!["get", &c.vault, NOME, "--out", sem_pasta.to_str().unwrap()],
        vec!["get", &c.vault, NOME, "--force"],
    ] {
        let out = rodar(&args, &c.home).await;
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
    }
    assert!(c.srv.captured().is_empty(), "foi ao servidor");
    assert_eq!(std::fs::read(&existe).unwrap(), b"do usuario");

    // `--json` do `--out`: nome, caminho e tamanho, sem o conteúdo.
    let destino = c.home.join("saida.pem");
    let out = rodar(
        &[
            "--json",
            "get",
            &c.vault,
            NOME,
            "--out",
            destino.to_str().unwrap(),
        ],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let dados: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(
        dados,
        json!({ "name": NOME, "path": destino.to_str().unwrap(), "size": 10 })
    );
}

/// `coffre init` pelas perguntas: um item de arquivo escolhido vai para `[files]`.
#[tokio::test]
async fn init_pelas_perguntas_poe_o_arquivo_em_files() {
    use tokio::io::AsyncWriteExt;

    let c = cofre("bin-init-perguntas", &certificado(10)).await;
    // Itens em ordem: 1 = DATABASE_URL, 2 = certs/tls.pem. O nome do item não serve de variável,
    // então a CLI pergunta; depois confirma a gravação com o padrão.
    let mut cmd = comando(&["init", "--vault", &c.vault], &c.home);
    cmd.current_dir(&c.home).stdin(std::process::Stdio::piped());
    let mut filho = cmd.spawn().unwrap();
    let mut entrada = filho.stdin.take().unwrap();
    entrada.write_all(b"1 2\nCERT\n\n").await.unwrap();
    drop(entrada);
    let out = filho.wait_with_output().await.unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let toml = std::fs::read_to_string(c.home.join(".coffrebox.toml")).unwrap();
    let files = toml.split("[files]").nth(1).expect("sem [files]");
    assert!(
        files.contains(&format!("CERT = \"{}/{NOME}\"", c.vault)),
        "{toml}"
    );
    let env = toml.split("[files]").next().unwrap();
    assert!(env.contains("DATABASE_URL"), "{toml}");
    assert!(!env.contains(NOME), "{toml}");
}

/// O `set` não troca o tipo, como o `import --overwrite` e a web: texto não vira arquivo, e um
/// valor vindo da entrada não apaga a marca de um arquivo.
#[tokio::test]
async fn set_nao_troca_texto_por_arquivo_nem_arquivo_por_texto() {
    let c = cofre("bin-set-tipo", b"conteudo-ficticio").await;
    let origem = c.home.join("novo.pem");
    std::fs::write(&origem, b"outro").unwrap();

    let out = rodar(
        &["set", &c.vault, TEXTO.0, "--file", origem.to_str().unwrap()],
        &c.home,
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("já é um item de texto"),
        "{}",
        stderr(&out)
    );

    let mut cmd = comando(&["set", &c.vault, NOME], &c.home);
    cmd.current_dir(&c.home).stdin(std::process::Stdio::piped());
    let mut filho = cmd.spawn().unwrap();
    {
        use tokio::io::AsyncWriteExt;
        let mut entrada = filho.stdin.take().unwrap();
        entrada.write_all(b"texto-ficticio").await.unwrap();
    }
    let out = filho.wait_with_output().await.unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("já é um item de arquivo"),
        "{}",
        stderr(&out)
    );
    assert!(
        c.srv
            .posts_to(&format!("/api/v1/vaults/{}/mutations", c.vault_id))
            .is_empty()
    );
}
