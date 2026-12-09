//! RF-2.4: todo comando aceita `--json`. A árvore de comandos vem da própria ajuda da CLI, então um
//! comando novo sem caso aqui faz o teste falhar. Cada caso confere um documento JSON só no stdout
//! ou, num erro, o JSON de erro no stderr com o código esperado. Servidor falso e dados fictícios.

mod common;

use std::path::Path;
use std::process::{Output, Stdio};

use common::*;
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt;

const VALOR: &str = "valor-ficticio-json";

/// Os subcomandos listados na seção "Commands:" da ajuda em inglês.
fn subcomandos(ajuda: &str) -> Vec<String> {
    let mut nomes = Vec::new();
    let mut dentro = false;
    for linha in ajuda.lines() {
        if linha.trim() == "Commands:" {
            dentro = true;
            continue;
        }
        if dentro {
            if !linha.starts_with("  ") {
                break;
            }
            if let Some(nome) = linha.split_whitespace().next() {
                nomes.push(nome.to_string());
            }
        }
    }
    nomes
}

async fn ajuda(caminho: &[String], home: &Path) -> String {
    let mut args: Vec<&str> = vec!["--lang", "en"];
    args.extend(caminho.iter().map(String::as_str));
    args.push("--help");
    let out = comando(&args, home).output().await.unwrap();
    assert_eq!(out.status.code(), Some(0), "{caminho:?}");
    String::from_utf8(out.stdout).unwrap()
}

/// Folhas da árvore de comandos, como "vault create".
async fn folhas(home: &Path) -> Vec<String> {
    let mut pendentes: Vec<Vec<String>> = vec![vec![]];
    let mut folhas = Vec::new();
    while let Some(caminho) = pendentes.pop() {
        let subs = subcomandos(&ajuda(&caminho, home).await);
        if subs.is_empty() {
            folhas.push(caminho.join(" "));
        }
        for sub in subs {
            let mut filho = caminho.clone();
            filho.push(sub);
            pendentes.push(filho);
        }
    }
    folhas.sort();
    folhas
}

enum Esperado {
    /// Sucesso: um documento JSON no stdout, conferido pela função.
    Documento(fn(&Value)),
    /// Erro: o JSON de erro no stderr com este `code`, e nada no stdout.
    Erro(&'static str),
    /// Relatório (`doctor`): o documento no stdout, conferido pela função, e o código de saída da
    /// primeira verificação que falhou.
    Relatorio(fn(&Value)),
}

struct Caso {
    args: Vec<String>,
    stdin: Option<&'static str>,
    esperado: Esperado,
}

fn caso(args: &[&str], esperado: Esperado) -> Caso {
    Caso {
        args: args.iter().map(|a| a.to_string()).collect(),
        stdin: None,
        esperado,
    }
}

/// O caso de cada folha. Os comandos interativos ou que dependem de muito estado no servidor
/// provam o `--json` pelo caminho de erro, que é o mesmo contrato.
fn caso_de(folha: &str, vault: &str, porta_fechada: &str) -> Option<Caso> {
    let sem_sessao = Esperado::Erro("session_missing");
    Some(match folha {
        "signup" => caso(
            &[
                "signup",
                "--server",
                porta_fechada,
                "--email",
                "nova@ficticio.local",
            ],
            Esperado::Erro("usage"),
        ),
        "login" => caso(
            &[
                "login",
                "--server",
                porta_fechada,
                "--email",
                "dona@ficticio.local",
                "--totp",
                "123456",
            ],
            Esperado::Erro("unavailable"),
        ),
        "logout" => caso(
            &["logout"],
            Esperado::Documento(|d| assert_eq!(d["ok"], true)),
        ),
        "account codes"
        | "account check-codes"
        | "account new-codes"
        | "account change-authenticator"
        | "account rotate-secret"
        | "account change-password" => Caso {
            args: folha.split(' ').map(str::to_string).collect(),
            stdin: None,
            esperado: sem_sessao,
        },
        "vault create" => caso(
            &["vault", "create", "cofre-ficticio"],
            Esperado::Documento(|d| {
                assert_eq!(d["name"], "cofre-ficticio");
                assert_eq!(d["type"], "personal");
                assert!(d["vault_id"].as_str().is_some());
            }),
        ),
        "vault ls" => caso(&["vault", "ls"], sem_sessao),
        "vault rm" => caso(
            &["vault", "rm", vault],
            Esperado::Documento(|d| assert_eq!(d["removed"], true)),
        ),
        "vault trust" => caso(
            &["vault", "trust", vault],
            Esperado::Documento(|d| assert_eq!(d["changed"], false)),
        ),
        "set" => Caso {
            args: vec!["set".into(), vault.into(), "NOVA_FICTICIA".into()],
            stdin: Some("valor-novo-ficticio"),
            esperado: Esperado::Documento(|d| {
                assert_eq!(d["name"], "NOVA_FICTICIA");
                assert_eq!(d["version"], 1);
            }),
        },
        "get" => caso(
            &["get", vault, "CHAVE_FICTICIA", "--reveal"],
            Esperado::Documento(|d| assert_eq!(d["value"], VALOR)),
        ),
        "ls" => caso(
            &["ls", vault],
            Esperado::Documento(|d| assert_eq!(d["items"][0]["name"], "CHAVE_FICTICIA")),
        ),
        "init" => caso(
            &["init", "--vault", vault, "--env", "CHAVE_FICTICIA", "--yes"],
            Esperado::Documento(|d| {
                assert!(d["env"]["CHAVE_FICTICIA"].as_str().is_some());
                assert!(
                    d["path"]
                        .as_str()
                        .is_some_and(|p| p.ends_with(".coffrebox.toml"))
                );
            }),
        ),
        // O documento de sucesso do import está em tests/importar.rs (precisa de um arquivo).
        "import" => caso(
            &["import", "env", "nao-existe.env", "--vault", vault, "--yes"],
            Esperado::Erro("invalid_config"),
        ),
        "rm" => caso(&["rm", vault, "NAO_EXISTE"], Esperado::Erro("not_found")),
        // O documento de sucesso do export está em tests/exportar.rs (precisa da senha e de arquivos).
        "export" => caso(
            &["export", vault, "--out", "cofre.age"],
            Esperado::Erro("usage"),
        ),
        "export open" => Caso {
            args: ["export", "open", "nao-existe.age", "--passphrase-stdin"]
                .map(str::to_string)
                .to_vec(),
            stdin: Some("senha-ficticia-longa\n"),
            esperado: Esperado::Erro("invalid_config"),
        },
        "history" => caso(
            &["history", vault, "NAO_EXISTE"],
            Esperado::Erro("not_found"),
        ),
        "app create" => caso(&["app", "create", "ci", "--vault", vault], sem_sessao),
        "app ls" => caso(
            &["app", "ls", "--vault", vault],
            Esperado::Documento(|d| assert_eq!(d["apps"], json!([]))),
        ),
        "app revoke" => caso(&["app", "revoke", "ci", "--vault", vault], sem_sessao),
        // A lista de aplicações está vazia: não há o que trocar.
        "app rotate" => caso(
            &["app", "rotate", "ci", "--vault", vault],
            Esperado::Erro("not_found"),
        ),
        "audit" => caso(
            &["audit", vault, "--since", "7d"],
            Esperado::Documento(|d| {
                assert_eq!(d["events"][0]["action"], "vault.create");
                assert_eq!(d["events"][0]["actor"]["kind"], "user");
                assert_eq!(d["next_cursor"], Value::Null);
            }),
        ),
        "member invite" => caso(&["member", "invite", vault, "p@ficticio.local"], sem_sessao),
        "member confirm" => caso(
            &["member", "confirm", vault, "p@ficticio.local"],
            sem_sessao,
        ),
        "member rm" => caso(&["member", "rm", vault, "p@ficticio.local"], sem_sessao),
        "run" => caso(&["run", "--vault", vault, "--", "true"], sem_sessao),
        "doctor" => caso(
            &["doctor"],
            Esperado::Relatorio(|d| {
                let nomes: Vec<&str> = d["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|c| c["check"].as_str().unwrap())
                    .collect();
                assert_eq!(
                    nomes,
                    [
                        "cli_version",
                        "server",
                        "clock",
                        "session",
                        "local_files",
                        "project"
                    ]
                );
            }),
        ),
        "completions" => caso(
            &["completions", "bash"],
            Esperado::Documento(|d| assert_eq!(d["shell"], "bash")),
        ),
        "env" => caso(
            &["env", "--vault", vault, "--reveal"],
            Esperado::Documento(|d| assert_eq!(d["CHAVE_FICTICIA"], VALOR)),
        ),
        _ => return None,
    })
}

/// Código de saída documentado de cada `code` usado nos casos (contrato da tabela da CLI).
fn saida_de(code: &str) -> i32 {
    match code {
        "usage" => 2,
        "invalid_config" => 3,
        "session_missing" => 4,
        "not_found" => 7,
        "unavailable" => 9,
        "output_refused" => 77,
        outro => panic!("code sem número no teste: {outro}"),
    }
}

/// Os casos com erro de sessão rodam sem o arquivo de sessão.
fn precisa_de_sessao(caso: &Caso) -> bool {
    !matches!(caso.esperado, Esperado::Erro("session_missing"))
}

async fn rodar(caso: &Caso, home: &Path) -> Output {
    let mut args: Vec<&str> = vec!["--json"];
    args.extend(caso.args.iter().map(String::as_str));
    let mut cmd = comando(&args, home);
    cmd.current_dir(home);
    if caso.stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut filho = cmd.spawn().unwrap();
    if let Some(entrada) = caso.stdin {
        let mut pipe = filho.stdin.take().unwrap();
        pipe.write_all(entrada.as_bytes()).await.unwrap();
        drop(pipe);
    }
    filho.wait_with_output().await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn todo_comando_aceita_json() {
    let porta = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let porta_fechada = format!("http://127.0.0.1:{porta}");
    let arvore = folhas(&temp_dir("json-arvore")).await;
    assert!(arvore.len() > 20, "árvore incompleta: {arvore:?}");

    for folha in &arvore {
        let (srv, home, vault) = cofre_da_dona("json", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
        srv.route(
            "GET",
            &format!("/api/v1/vaults/{vault}/apps"),
            200,
            json!({ "apps": [] }),
        );
        srv.route(
            "POST",
            &format!("/api/v1/vaults/{vault}/mutations"),
            200,
            json!({}),
        );
        srv.route(
            "GET",
            &format!("/api/v1/vaults/{vault}/members"),
            200,
            json!({ "members": [] }),
        );
        srv.route(
            "GET",
            &format!("/api/v1/vaults/{vault}/audit"),
            200,
            json!({ "events": [{
                "id": "018f3a00-0000-7000-8000-000000000001",
                "actor_kind": "user",
                "actor_id": "018f3a00-0000-7000-8000-000000000002",
                "action": "vault.create",
                "ip_addr": "203.0.113.7",
                "metadata": {},
                "created_at": "2026-12-08T12:00:00Z",
            }], "next_cursor": null }),
        );
        srv.route("POST", "/api/v1/vaults", 201, json!({}));
        srv.route("DELETE", &format!("/api/v1/vaults/{vault}"), 200, json!({}));
        let caso = caso_de(folha, &vault, &porta_fechada)
            .unwrap_or_else(|| panic!("comando sem caso de --json: {folha}"));
        if !precisa_de_sessao(&caso) {
            std::fs::remove_file(home.join("session.json")).unwrap();
        }
        let out = rodar(&caso, &home).await;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        match caso.esperado {
            Esperado::Documento(conferir) => {
                assert_eq!(out.status.code(), Some(0), "{folha}: {stderr}");
                let doc: Value = serde_json::from_str(&stdout)
                    .unwrap_or_else(|e| panic!("{folha}: stdout não é um JSON só ({e}): {stdout}"));
                conferir(&doc);
            }
            Esperado::Relatorio(conferir) => {
                let doc: Value = serde_json::from_str(&stdout)
                    .unwrap_or_else(|e| panic!("{folha}: stdout não é um JSON só ({e}): {stdout}"));
                conferir(&doc);
                let primeira = doc["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|c| c["status"] == "failure")
                    .map(|c| c["code"].as_str().unwrap().to_string());
                let esperado = primeira.as_deref().map_or(0, saida_de);
                assert_eq!(out.status.code(), Some(esperado), "{folha}: {stdout}");
            }
            Esperado::Erro(code) => {
                assert!(
                    out.stdout.is_empty(),
                    "{folha}: escreveu no stdout: {stdout}"
                );
                let ultima = stderr.lines().last().unwrap_or_default();
                let doc: Value = serde_json::from_str(ultima)
                    .unwrap_or_else(|e| panic!("{folha}: erro não é JSON ({e}): {stderr}"));
                assert_eq!(doc["error"]["code"], code, "{folha}: {stderr}");
                assert!(doc["error"]["hint"].as_str().is_some_and(|h| !h.is_empty()));
                assert!(
                    doc["error"]["docs"]
                        .as_str()
                        .is_some_and(|d| d.starts_with("https://coffrebox.net/docs/")),
                    "{folha}"
                );
                assert_eq!(out.status.code(), Some(saida_de(code)), "{folha}: {stderr}");
            }
        }
        assert!(
            !stderr.contains(VALOR) || folha == "env" || folha == "get",
            "{folha}"
        );
    }
}

#[tokio::test]
async fn env_json_e_format_json_dao_o_mesmo_documento() {
    let (_srv, home, vault) = cofre_da_dona("json-env", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    let a = comando(&["env", "--vault", &vault, "--reveal", "--json"], &home)
        .output()
        .await
        .unwrap();
    let b = comando(
        &["env", "--vault", &vault, "--reveal", "--format", "json"],
        &home,
    )
    .output()
    .await
    .unwrap();
    assert_eq!(a.status.code(), Some(0));
    assert_eq!(a.stdout, b.stdout);
}

#[tokio::test]
async fn json_nao_abre_excecao_na_recusa_77() {
    let (srv, home, vault) = cofre_da_dona("json-77", &[("CHAVE_FICTICIA", VALOR)], |_| {}).await;
    for args in [
        vec!["--json", "get", vault.as_str(), "CHAVE_FICTICIA"],
        vec!["--json", "env", "--vault", vault.as_str()],
    ] {
        let out = comando(&args, &home).output().await.unwrap();
        assert_eq!(out.status.code(), Some(77), "{args:?}");
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains(VALOR));
        let doc: Value = serde_json::from_str(stderr.lines().last().unwrap()).unwrap();
        assert_eq!(doc["error"]["code"], "output_refused");
    }
    assert!(srv.captured().is_empty(), "a recusa acessou a rede");
}
