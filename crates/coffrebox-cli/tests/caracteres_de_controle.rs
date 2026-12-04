//! P-3: texto de fora (servidor, cofre, outros membros) não chega cru ao terminal. Valor pedido com
//! `--reveal` para outro programa continua exato.

mod common;

use std::process::{Output, Stdio};

use coffrebox_core::kdf::KdfParams;
use common::*;
use serde_json::json;
use tokio::io::AsyncWriteExt;

/// OSC 52 (escreve no clipboard), BEL, CSI (apaga a tela), CSI de 8 bits (C1) e U+202E (inverte o
/// texto que vem depois).
const ATAQUE: &str = "\u{1b}]52;c;cHduZWQ=\u{7}\u{1b}[2J\u{9b}31m\u{202e}";
/// O mesmo ataque como a CLI mostra: cada caractere vira um escape visível.
const ATAQUE_VISIVEL: &str = "\\u{1b}]52;c;cHduZWQ=\\u{7}\\u{1b}[2J\\u{9b}31m\\u{202e}";

fn sem_controles(onde: &str, saida: &[u8]) {
    let texto = String::from_utf8_lossy(saida);
    for c in ['\u{1b}', '\u{7}', '\u{9b}', '\u{202e}'] {
        assert!(!texto.contains(c), "{c:?} chegou cru ao {onde}: {texto:?}");
    }
}

/// Saiu com o código da situação, sem controle cru em nenhuma saída, e o stderr traz o texto de fora
/// escapado.
fn falhou_com_texto_escapado(out: &Output, codigo: i32, esperado: &str) -> String {
    assert_eq!(out.status.code(), Some(codigo));
    sem_controles("stdout", &out.stdout);
    sem_controles("stderr", &out.stderr);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        stderr.contains(esperado),
        "o texto de fora não chegou escapado: {stderr:?}"
    );
    stderr
}

fn conferir_ok(out: &Output) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn nome_de_item_sai_escapado_e_sem_linha_forjada() {
    let nome = format!("PESSOAL{ATAQUE}\nFALSO\tv9");
    let (_srv, home, vault) =
        cofre_da_dona("controle-ls", &[(&nome, "valor-ficticio")], |_| {}).await;
    let out = comando(&["ls", &vault], &home).output().await.unwrap();
    conferir_ok(&out);
    sem_controles("stdout", &out.stdout);
    sem_controles("stderr", &out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        stdout.lines().count(),
        1,
        "o nome forjou outra linha: {stdout:?}"
    );
    assert_eq!(
        stdout,
        format!("PESSOAL{ATAQUE_VISIVEL}\\u{{a}}FALSO\\u{{9}}v9\tv1\n")
    );
}

#[tokio::test]
async fn valor_com_reveal_para_outro_programa_sai_exato() {
    let valor = format!("-----BEGIN-----\nAAA{ATAQUE}\n-----END-----");
    let (_srv, home, vault) =
        cofre_da_dona("controle-get", &[("CHAVE_FICTICIA", &valor)], |_| {}).await;
    let out = comando(&["get", &vault, "CHAVE_FICTICIA", "--reveal"], &home)
        .output()
        .await
        .unwrap();
    conferir_ok(&out);
    assert!(out.stdout == format!("{valor}\n").as_bytes());

    let out = comando(
        &["env", "--vault", &vault, "--format", "dotenv", "--reveal"],
        &home,
    )
    .output()
    .await
    .unwrap();
    conferir_ok(&out);
    let esperado = format!("CHAVE_FICTICIA=\"{}\"\n", valor.replace('\n', "\\n"));
    assert!(out.stdout == esperado.as_bytes());
}

#[tokio::test]
async fn mensagem_de_erro_do_servidor_sai_escapada() {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let home = temp_dir("caracteres-de-controle-login");
    let senha = "SenhaFicticia!2026";
    let kdf = KdfParams::generate_default().unwrap();
    srv.route(
        "POST",
        "/api/v1/auth/prelogin",
        200,
        json!({ "user_id": dona.id, "kdf": kdf }),
    );
    srv.route(
        "POST",
        "/api/v1/auth/login",
        401,
        json!({ "error": {
            "code": "invalid_credentials",
            "message": format!("senha errada{ATAQUE}\nconta: confirmada"),
        }}),
    );
    let mut child = comando(
        &[
            "login",
            "--server",
            &srv.url,
            "--email",
            &dona.email,
            "--totp",
            "123456",
        ],
        &home,
    )
    .stdin(Stdio::piped())
    .spawn()
    .unwrap();
    let mut input = child.stdin.take().unwrap();
    let _ = input.write_all(format!("{senha}\n").as_bytes()).await;
    drop(input);
    let out = child.wait_with_output().await.unwrap();
    // Senha recusada no login: autenticação recusada (5).
    let stderr = falhou_com_texto_escapado(
        &out,
        5,
        &format!("senha errada{ATAQUE_VISIVEL}\\u{{a}}conta: confirmada"),
    );
    assert!(!stderr.contains(senha));
}

#[tokio::test]
async fn erro_de_formato_com_texto_do_servidor_nao_forja_linha() {
    // O envelope do destinatário não é assinado: o servidor escolhe o `kind`, e o erro do serde
    // ("unknown variant") repete o texto dele.
    let (_srv, home, vault) = cofre_da_dona("controle-kind", &[], |snapshot| {
        snapshot["recipient"]["kind"] = json!(format!("x{ATAQUE}\nconfianca: ok"));
    })
    .await;
    let out = comando(&["ls", &vault], &home).output().await.unwrap();
    // Resposta que a CLI não consegue ler: erro inesperado (1), que tentar de novo não resolve.
    let stderr =
        falhou_com_texto_escapado(&out, 1, &format!("x{ATAQUE_VISIVEL}\\u{{a}}confianca: ok"));
    assert!(
        !stderr.lines().any(|l| l.starts_with("confianca: ok")),
        "linha forjada: {stderr:?}"
    );
}
