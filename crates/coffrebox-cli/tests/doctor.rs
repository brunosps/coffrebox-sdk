//! RF-8: `coffre doctor` com servidor falso. Cada falha sai com o código da primeira, o `--json` dá
//! a lista estável, o texto traz o próximo passo, e nada é gravado nem mostrado (valor, token).

mod common;

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use coffrebox_core::app_token::AppCredentials;
use common::*;
use serde_json::{Value, json};

const VALOR: &str = "valor-ficticio-doctor";

/// O servidor responde ao status e à sessão; o `home` e a sessão ficam só para quem roda, e o
/// `.git` no `home` para a busca do `.coffrebox.toml` ali.
fn preparar(srv: &FakeServer, home: &Path) {
    srv.route(
        "GET",
        "/api/v1/status",
        200,
        json!({ "service": "coffrebox", "api": "v1", "format_version": coffrebox_core::FORMAT_VERSION }),
    );
    srv.route("GET", "/api/v1/auth/me", 200, json!({ "name": "Dona" }));
    std::fs::create_dir_all(home.join(".git")).unwrap();
    permissao(home, 0o700);
    if home.join("session.json").exists() {
        permissao(&home.join("session.json"), 0o600);
    }
}

#[cfg(unix)]
fn permissao(caminho: &Path, modo: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(caminho, std::fs::Permissions::from_mode(modo)).unwrap();
}

#[cfg(not(unix))]
fn permissao(_: &Path, _: u32) {}

struct Saida {
    codigo: Option<i32>,
    stdout: String,
    stderr: String,
}

async fn doctor(home: &Path, args: &[&str], envs: &[(&str, &str)]) -> Saida {
    let mut todos = args.to_vec();
    todos.push("doctor");
    let mut cmd = comando(&todos, home);
    cmd.current_dir(home);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().await.unwrap();
    let saida = Saida {
        codigo: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).to_string(),
        stderr: String::from_utf8_lossy(&out.stderr).to_string(),
    };
    assert!(
        !saida.stdout.contains(VALOR) && !saida.stderr.contains(VALOR),
        "um valor apareceu"
    );
    saida
}

fn json_de(saida: &Saida) -> Value {
    serde_json::from_str(&saida.stdout)
        .unwrap_or_else(|e| panic!("stdout não é JSON ({e}): {}{}", saida.stdout, saida.stderr))
}

/// (verificação, estado, code) de cada linha.
fn linhas(doc: &Value) -> Vec<(String, String, String)> {
    doc["checks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["check"].as_str().unwrap().to_string(),
                c["status"].as_str().unwrap().to_string(),
                c["code"].as_str().unwrap_or("-").to_string(),
            )
        })
        .collect()
}

fn linha(check: &str, status: &str, code: &str) -> (String, String, String) {
    (check.to_string(), status.to_string(), code.to_string())
}

/// Todos os arquivos abaixo de `pasta`, com tamanho e data de modificação.
fn arquivos(pasta: &Path) -> Vec<(PathBuf, u64, SystemTime)> {
    let mut todos = Vec::new();
    let mut pendentes = vec![pasta.to_path_buf()];
    while let Some(atual) = pendentes.pop() {
        for entrada in std::fs::read_dir(&atual).unwrap().flatten() {
            let meta = entrada.metadata().unwrap();
            if meta.is_dir() {
                pendentes.push(entrada.path());
            } else {
                todos.push((entrada.path(), meta.len(), meta.modified().unwrap()));
            }
        }
    }
    todos.sort();
    todos
}

#[tokio::test]
async fn tudo_certo_sai_0_e_nao_grava_nem_fixa_nada() {
    let (srv, home, vault) = cofre_da_dona("doctor-ok", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    preparar(&srv, &home);
    std::fs::write(
        home.join(".coffrebox.toml"),
        format!("version = 1\n[env]\nCHAVE = \"{vault}/CHAVE_FICTICIA\"\n"),
    )
    .unwrap();
    let antes = arquivos(&home);
    let saida = doctor(&home, &["--json"], &[]).await;
    assert_eq!(saida.codigo, Some(0), "{}{}", saida.stdout, saida.stderr);
    assert_eq!(
        linhas(&json_de(&saida)),
        [
            linha("cli_version", "warning", "-"),
            linha("server", "ok", "-"),
            linha("clock", "ok", "-"),
            linha("session", "ok", "-"),
            linha("local_files", "warning", "-"),
            linha("project", "ok", "-"),
        ]
    );
    // Um `run` gravaria o arquivo de confiança com a chave da dona fixada; o doctor, não.
    assert_eq!(arquivos(&home), antes, "o doctor gravou algo");
    assert!(saida.stderr.is_empty(), "{}", saida.stderr);
}

#[tokio::test]
async fn item_que_falta_sai_7_com_o_nome_e_o_passo() {
    let (srv, home, vault) =
        cofre_da_dona("doctor-falta", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    preparar(&srv, &home);
    std::fs::write(
        home.join(".coffrebox.toml"),
        format!(
            "version = 1\n[env]\nCHAVE = \"{vault}/CHAVE_FICTICIA\"\n[files]\nCERT = \"{vault}/CERT_QUE_NAO_EXISTE\"\n"
        ),
    )
    .unwrap();
    let saida = doctor(&home, &[], &[]).await;
    assert_eq!(saida.codigo, Some(7), "{}{}", saida.stdout, saida.stderr);
    assert!(
        saida.stdout.contains("CERT_QUE_NAO_EXISTE") && saida.stdout.contains("coffre set"),
        "{}",
        saida.stdout
    );
    assert!(saida.stdout.contains("falha"), "{}", saida.stdout);
}

#[tokio::test]
async fn sem_sessao_sai_4_e_manda_entrar() {
    let (srv, home, _) = cofre_da_dona("doctor-sem-sessao", &[], |_| {}).await;
    preparar(&srv, &home);
    std::fs::remove_file(home.join("session.json")).unwrap();
    let saida = doctor(&home, &[], &[("COFFREBOX_URL", srv.url.as_str())]).await;
    assert_eq!(saida.codigo, Some(4), "{}{}", saida.stdout, saida.stderr);
    assert!(saida.stdout.contains("coffre login"), "{}", saida.stdout);
}

#[tokio::test]
async fn servidor_fora_sai_9_mesmo_com_outras_falhas_depois() {
    let porta = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let fechado = format!("http://127.0.0.1:{porta}");
    let (srv, home, _) = cofre_da_dona("doctor-fora", &[], |_| {}).await;
    preparar(&srv, &home);
    write_session(
        &home.join("session.json"),
        &fechado,
        &Persona::new("dona@ficticio.local"),
    );
    permissao(&home.join("session.json"), 0o644);
    let saida = doctor(&home, &["--json"], &[]).await;
    assert_eq!(saida.codigo, Some(9), "{}{}", saida.stdout, saida.stderr);
    let doc = json_de(&saida);
    let falhas: Vec<_> = linhas(&doc)
        .into_iter()
        .filter(|(_, s, _)| s == "failure")
        .collect();
    assert_eq!(falhas[0], linha("server", "failure", "unavailable"));
    assert!(falhas.contains(&linha("local_files", "failure", "invalid_config")));
}

#[cfg(unix)]
#[tokio::test]
async fn sessao_legivel_por_outros_sai_3_e_diz_o_arquivo() {
    let (srv, home, _) = cofre_da_dona("doctor-aberta", &[], |_| {}).await;
    preparar(&srv, &home);
    permissao(&home.join("session.json"), 0o644);
    let saida = doctor(&home, &[], &[]).await;
    assert_eq!(saida.codigo, Some(3), "{}{}", saida.stdout, saida.stderr);
    assert!(
        saida.stdout.contains("session.json") && saida.stdout.contains("chmod 600"),
        "{}",
        saida.stdout
    );
}

/// Um `home` sem sessão, com o desafio da aplicação recusado por `status`, e o token de uma credencial.
async fn app_recusada(
    prefixo: &str,
    status: u16,
    code: &str,
    message: &str,
) -> (FakeServer, PathBuf, String) {
    let (srv, home, _) = cofre_da_dona(prefixo, &[], |_| {}).await;
    preparar(&srv, &home);
    std::fs::remove_file(home.join("session.json")).unwrap();
    srv.route(
        "POST",
        "/api/v1/apps/auth/challenge",
        status,
        json!({ "error": { "code": code, "message": message } }),
    );
    let dona = Persona::new("dona@ficticio.local");
    let token = AppCredentials::generate(new_id(), dona.keys.sign_public_bytes())
        .unwrap()
        .to_token()
        .to_string();
    (srv, home, token)
}

/// Fase 8, 20.0: com o plano do dono parado, a linha diz que a credencial está boa, e a saída é 12.
#[tokio::test]
async fn credencial_com_o_plano_do_dono_parado_sai_12() {
    let (srv, home, token) = app_recusada("doctor-plano", 403, "read_only", "so leitura").await;
    let envs = [
        ("COFFREBOX_URL", srv.url.as_str()),
        ("COFFREBOX_TOKEN", token.as_str()),
    ];
    let saida = doctor(&home, &[], &envs).await;
    assert_eq!(saida.codigo, Some(12), "{}{}", saida.stdout, saida.stderr);
    assert!(
        saida
            .stdout
            .contains("a credencial vale, mas o plano de quem é dono do cofre não está ativo"),
        "{}",
        saida.stdout
    );
}

#[tokio::test]
async fn credencial_recusada_sai_5_sem_mostrar_o_token() {
    let (srv, home, token) = app_recusada("doctor-app", 401, "revoked", "revogada").await;
    let saida = doctor(
        &home,
        &["--json"],
        &[
            ("COFFREBOX_URL", srv.url.as_str()),
            ("COFFREBOX_TOKEN", token.as_str()),
        ],
    )
    .await;
    assert!(
        !saida.stdout.contains(token.as_str()) && !saida.stderr.contains(token.as_str()),
        "o token apareceu"
    );
    assert_eq!(saida.codigo, Some(5), "{}{}", saida.stdout, saida.stderr);
    assert_eq!(
        linhas(&json_de(&saida)),
        [
            linha("cli_version", "warning", "-"),
            linha("server", "ok", "-"),
            linha("clock", "ok", "-"),
            linha("session", "ok", "-"),
            linha("local_files", "ok", "-"),
            linha("project", "ok", "-"),
            linha("app_credential", "failure", "auth_failed"),
        ]
    );
}
