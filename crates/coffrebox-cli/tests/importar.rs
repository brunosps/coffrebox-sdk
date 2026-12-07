//! RF-10: `coffre import env|markdown|dir`. A prévia mostra só nomes (nenhum valor em stdout ou
//! stderr); sem confirmação nada é gravado; com conflito o padrão é pular; `--overwrite` substitui;
//! tudo entra numa mutação só; acima do limite recusa antes de gravar. Dados só fictícios.

mod common;

use std::path::{Path, PathBuf};

use coffrebox_core::item::{ItemPayload, MAX_FILE_BYTES, decrypt_item};
use coffrebox_core::vault::VaultKey;
use common::*;
use serde_json::{Value, json};
use uuid::Uuid;

const EXISTENTE: (&str, &str) = ("DATABASE_URL", "postgres://antigo-ficticio@banco/app");

struct Cofre {
    srv: FakeServer,
    home: PathBuf,
    vault: String,
    vault_id: Uuid,
    vk: VaultKey,
    existente_id: Uuid,
}

async fn cofre(prefixo: &str) -> Cofre {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let home = temp_dir(prefixo);
    write_session(&home.join("session.json"), &srv.url, &dona);
    let vault_id = new_id();
    let existente_id = new_id();
    let vk = VaultKey::generate().unwrap();
    let snapshot = SnapSpec {
        revision: 1,
        items: vec![(existente_id, 2, EXISTENTE.0, EXISTENTE.1)],
        ..SnapSpec::da_dona(vault_id, &dona, &vk)
    }
    .json();
    srv.route("GET", &snapshot_path(vault_id), 200, snapshot);
    srv.route("POST", &mutacoes(vault_id), 200, json!({}));
    Cofre {
        srv,
        home,
        vault: vault_id.to_string(),
        vault_id,
        vk,
        existente_id,
    }
}

fn mutacoes(vault_id: Uuid) -> String {
    format!("/api/v1/vaults/{vault_id}/mutations")
}

async fn importar(c: &Cofre, args: &[&str], entrada: Option<&str>) -> std::process::Output {
    use tokio::io::AsyncWriteExt;

    let mut todos = vec!["import"];
    todos.extend_from_slice(args);
    todos.extend_from_slice(&["--vault", &c.vault]);
    let mut cmd = comando(&todos, &c.home);
    cmd.current_dir(&c.home);
    if entrada.is_some() {
        cmd.stdin(std::process::Stdio::piped());
    }
    let mut filho = cmd.spawn().unwrap();
    if let Some(texto) = entrada {
        let mut stdin = filho.stdin.take().unwrap();
        stdin.write_all(texto.as_bytes()).await.unwrap();
    }
    filho.wait_with_output().await.unwrap()
}

/// Os itens gravados, decifrados: nome → (id, versão, payload).
fn gravados(c: &Cofre) -> Vec<(Uuid, u32, ItemPayload)> {
    let posts = c.srv.posts_to(&mutacoes(c.vault_id));
    assert_eq!(posts.len(), 1, "uma mutação só");
    posts[0]["upserts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|up| {
            let id: Uuid = serde_json::from_value(up["id"].clone()).unwrap();
            let versao = up["version"].as_u64().unwrap() as u32;
            let p = decrypt_item(
                &c.vk,
                c.vault_id,
                id,
                versao,
                1,
                up["ciphertext"].as_str().unwrap(),
            )
            .unwrap();
            (id, versao, p)
        })
        .collect()
}

fn texto(out: &std::process::Output) -> (String, String) {
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn escrever(caminho: &Path, conteudo: &[u8]) {
    std::fs::create_dir_all(caminho.parent().unwrap()).unwrap();
    std::fs::write(caminho, conteudo).unwrap();
}

const ENV: &str = "# fictício\nAPI_KEY=chave-ficticia-123\nDATABASE_URL=postgres://novo-ficticio@banco/app\n2FA=segredo-ficticio-linha\nSEM_FECHAR=\"aberta-ficticia\nSMTP_PASSWORD='senha ficticia'\n";

#[tokio::test]
async fn previa_so_com_nomes_e_sem_confirmacao_nada_e_gravado() {
    let c = cofre("import-previa").await;
    std::fs::write(c.home.join(".env"), ENV).unwrap();
    // Sem --yes e sem resposta: a pergunta fica sem "sim".
    let out = importar(&c, &["env", ".env"], None).await;
    let (stdout, stderr) = texto(&out);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(
        stdout.contains("Novos (2): API_KEY, SMTP_PASSWORD"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Já existem (1) e ficam como estão: DATABASE_URL"),
        "{stdout}"
    );
    // `2FA` tem forma de nome (não é conteúdo): aparece, como na web.
    assert!(
        stdout.contains("linha 4 (2FA): o nome precisa começar"),
        "{stdout}"
    );
    assert!(
        stdout.contains("linha 5 (SEM_FECHAR): as aspas não fecham"),
        "{stdout}"
    );
    for valor in [
        "chave-ficticia-123",
        "novo-ficticio",
        "segredo-ficticio-linha",
        "aberta-ficticia",
        "senha ficticia",
    ] {
        assert!(
            !stdout.contains(valor) && !stderr.contains(valor),
            "{valor} apareceu"
        );
    }
    assert!(stderr.contains("Nada foi gravado"), "{stderr}");
    assert!(c.srv.posts_to(&mutacoes(c.vault_id)).is_empty());
}

#[tokio::test]
async fn com_yes_o_que_existe_fica_e_o_resto_entra_numa_mutacao() {
    let c = cofre("import-yes").await;
    std::fs::write(c.home.join(".env"), ENV).unwrap();
    let out = importar(&c, &["env", ".env", "--yes"], None).await;
    let (stdout, stderr) = texto(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stdout.contains("2 novos e 0 substituídos"), "{stdout}");
    let itens = gravados(&c);
    let nomes: Vec<(&str, &str)> = itens
        .iter()
        .map(|(_, _, p)| (p.nome.as_str(), p.valor.as_str()))
        .collect();
    assert_eq!(
        nomes,
        [
            ("API_KEY", "chave-ficticia-123"),
            ("SMTP_PASSWORD", "senha ficticia")
        ]
    );
}

#[tokio::test]
async fn overwrite_substitui_o_existente_com_a_versao_seguinte() {
    let c = cofre("import-overwrite").await;
    std::fs::write(c.home.join(".env"), ENV).unwrap();
    let out = importar(&c, &["env", ".env", "--overwrite", "--yes"], None).await;
    let (stdout, stderr) = texto(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stdout.contains("serão substituídos"), "{stdout}");
    let itens = gravados(&c);
    assert_eq!(itens.len(), 3);
    let (id, versao, p) = itens
        .iter()
        .find(|(_, _, p)| p.nome == EXISTENTE.0)
        .unwrap();
    assert_eq!(*id, c.existente_id);
    assert_eq!(*versao, 3);
    assert_eq!(p.valor, "postgres://novo-ficticio@banco/app");
}

#[tokio::test]
async fn confirmacao_pela_entrada_e_json_com_os_codigos() {
    let c = cofre("import-json").await;
    std::fs::write(c.home.join(".env"), ENV).unwrap();
    let out = importar(&c, &["--json", "env", ".env"], Some("s\n")).await;
    let (stdout, stderr) = texto(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    let dados: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(dados["created"], json!(["API_KEY", "SMTP_PASSWORD"]));
    assert_eq!(dados["replaced"], json!([]));
    assert_eq!(dados["skipped"], json!(["DATABASE_URL"]));
    assert_eq!(
        dados["not_importable"],
        json!([
            { "line": 4, "name": "2FA", "reason": "nome" },
            { "line": 5, "name": "SEM_FECHAR", "reason": "aspas" },
        ])
    );
    assert!(!stdout.contains("ficticia") && !stderr.contains("ficticia"));
}

#[tokio::test]
async fn markdown_vira_secao_barra_rotulo() {
    let c = cofre("import-markdown").await;
    std::fs::write(
        c.home.join("credenciais.md"),
        "# Credenciais do projeto Fictício\n\n## Banco de produção\n- Usuário: app_ficticio\n- Senha: `valor-ficticio-123`\n\n## Stripe\n- Chave secreta: sk_test_ficticio\nWebhook: whsec_ficticio\n",
    )
    .unwrap();
    let out = importar(&c, &["markdown", "credenciais.md", "--yes"], None).await;
    let (stdout, stderr) = texto(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(!stdout.contains("valor-ficticio-123") && !stdout.contains("whsec_ficticio"));
    let mut nomes: Vec<(String, String)> = gravados(&c)
        .into_iter()
        .map(|(_, _, p)| (p.nome.clone(), p.valor.clone()))
        .collect();
    nomes.sort();
    assert_eq!(
        nomes,
        [
            ("Banco de produção/Senha", "valor-ficticio-123"),
            ("Banco de produção/Usuário", "app_ficticio"),
            ("Stripe/Chave secreta", "sk_test_ficticio"),
            ("Stripe/Webhook", "whsec_ficticio"),
        ]
        .map(|(a, b)| (a.to_string(), b.to_string()))
    );
}

#[cfg(unix)]
#[tokio::test]
async fn dir_sem_seguir_link_sem_git_e_o_grande_de_fora() {
    let c = cofre("import-dir").await;
    let pasta = c.home.join("certs");
    let pem: Vec<u8> = (0..900u32).map(|i| (i * 7) as u8).collect();
    escrever(&pasta.join("tls.pem"), &pem);
    escrever(&pasta.join("chaves/id_ed25519"), b"chave-ficticia\x00\xff");
    escrever(&pasta.join(".git/config"), b"[core]");
    escrever(&pasta.join("grande.bin"), &vec![1u8; MAX_FILE_BYTES + 1]);
    escrever(&c.home.join("fora.txt"), b"fora-da-pasta-ficticio");
    std::os::unix::fs::symlink(c.home.join("fora.txt"), pasta.join("link.txt")).unwrap();

    let out = importar(&c, &["dir", "certs", "--yes"], None).await;
    let (stdout, stderr) = texto(&out);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stdout.contains("grande.bin: tem 65537 bytes"), "{stdout}");
    assert!(stdout.contains("link.txt: é um link simbólico"), "{stdout}");
    assert!(!stdout.contains(".git"), "{stdout}");
    let itens = gravados(&c);
    let mut lidos: Vec<(String, Vec<u8>)> = itens
        .iter()
        .map(|(_, _, p)| {
            assert!(p.arquivo.is_some(), "{} sem a marca de arquivo", p.nome);
            (p.nome.clone(), p.bytes_do_arquivo().unwrap().to_vec())
        })
        .collect();
    lidos.sort();
    assert_eq!(
        lidos,
        [
            (
                "chaves/id_ed25519".to_string(),
                b"chave-ficticia\x00\xff".to_vec()
            ),
            ("tls.pem".to_string(), pem),
        ]
    );
}

#[tokio::test]
async fn acima_de_1000_itens_recusa_antes_de_gravar() {
    let c = cofre("import-muitos").await;
    let texto_env: String = (0..1001).map(|i| format!("VAR_{i}=valor-{i}\n")).collect();
    std::fs::write(c.home.join(".env"), texto_env).unwrap();
    let out = importar(&c, &["env", ".env", "--yes"], None).await;
    let (_, stderr) = texto(&out);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("1001 itens"), "{stderr}");
    assert!(c.srv.posts_to(&mutacoes(c.vault_id)).is_empty());
}

#[tokio::test]
async fn origem_que_falta_ou_errada_recusa_sem_ir_ao_servidor() {
    let c = cofre("import-origem").await;
    std::fs::write(c.home.join("arquivo.txt"), "A=1\n").unwrap();
    for (args, codigo) in [
        (vec!["env", "nao-existe.env", "--yes"], 3),
        (vec!["dir", "arquivo.txt", "--yes"], 2),
        (vec!["env", ".", "--yes"], 2),
    ] {
        let out = importar(&c, &args, None).await;
        assert_eq!(
            out.status.code(),
            Some(codigo),
            "{args:?}: {}",
            texto(&out).1
        );
    }
    assert!(c.srv.captured().is_empty(), "foi ao servidor");
}

#[tokio::test]
async fn acima_de_um_corpo_e_meio_mib_recusa_antes_de_cifrar() {
    let c = cofre("import-corpo").await;
    // 900 variáveis de 2 KB: perto de 2,4 MB cifrados, acima do 1,5 MiB de uma mutação.
    let valor = "v".repeat(2000);
    let texto_env: String = (0..900).map(|i| format!("VAR_{i}={valor}\n")).collect();
    std::fs::write(c.home.join(".env"), texto_env).unwrap();
    let out = importar(&c, &["env", ".env", "--yes"], None).await;
    let (_, stderr) = texto(&out);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(stderr.contains("acima dos 1536 KB"), "{stderr}");
    assert!(c.srv.posts_to(&mutacoes(c.vault_id)).is_empty());
}

#[tokio::test]
async fn overwrite_e_skip_existing_juntos_sao_recusados() {
    let c = cofre("import-flags").await;
    std::fs::write(c.home.join(".env"), "A=1\n").unwrap();
    let out = importar(&c, &["env", ".env", "--overwrite", "--skip-existing"], None).await;
    assert_eq!(out.status.code(), Some(2));
    assert!(c.srv.captured().is_empty());
}
