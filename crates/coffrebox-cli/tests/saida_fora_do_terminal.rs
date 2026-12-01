//! A saída de segredos exige terminal ou consentimento explícito; sessão não cai em `/tmp`.

mod common;

use std::path::Path;
use std::process::{Output, Stdio};

use coffrebox_core::kdf::{KdfParams, derive_account_keys};
use coffrebox_core::vault::VaultKey;
use common::*;
use serde_json::json;
use tokio::io::AsyncWriteExt;

const VALOR: &str = "valor-ficticio-123";

async fn preparar() -> (FakeServer, std::path::PathBuf, String) {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let home = temp_dir("saida-terminal");
    write_session(&home.join("session.json"), &srv.url, &dona);
    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    let snapshot = SnapSpec {
        revision: 1,
        items: vec![(new_id(), 1, "CHAVE_FICTICIA", VALOR)],
        ..SnapSpec::da_dona(vault_id, &dona, &vk)
    };
    srv.route("GET", &snapshot_path(vault_id), 200, snapshot.json());
    (srv, home, vault_id.to_string())
}

fn comando(args: &[&str], home: &Path) -> tokio::process::Command {
    let mut cmd = tokio::process::Command::new(env!("CARGO_BIN_EXE_coffre"));
    cmd.env_clear()
        .env("LANG", "pt_BR.UTF-8")
        .args(args)
        .env("COFFREBOX_NO_KEYRING", "1")
        .env("COFFREBOX_SESSION_FILE", home.join("session.json"))
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn conferir_recusa(out: &Output) {
    assert_eq!(out.status.code(), Some(77));
    assert!(out.stdout.is_empty(), "a recusa escreveu no stdout");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("coffre run --vault <cofre> -- <comando>"));
    assert!(stderr.contains("--reveal"));
    assert!(stderr.contains("terminal"));
    assert!(stderr.contains("outro programa ou arquivo"));
    assert!(!stderr.contains(VALOR), "o valor apareceu no stderr");
}

#[tokio::test]
async fn get_em_pipe_recusa_antes_de_qualquer_rede() {
    let (srv, home, vault) = preparar().await;
    let out = comando(&["get", &vault, "CHAVE_FICTICIA"], &home)
        .output()
        .await
        .unwrap();
    conferir_recusa(&out);
    assert!(srv.captured().is_empty(), "a recusa acessou a rede");
}

#[tokio::test]
async fn env_em_pipe_recusa_dotenv_e_json_antes_de_qualquer_rede() {
    let (srv, home, vault) = preparar().await;
    for formato in ["dotenv", "json"] {
        let out = comando(&["env", "--vault", &vault, "--formato", formato], &home)
            .output()
            .await
            .unwrap();
        conferir_recusa(&out);
    }
    assert!(srv.captured().is_empty(), "a recusa acessou a rede");
}

#[tokio::test]
async fn sem_sessao_get_e_env_ainda_retornam_77() {
    let home = temp_dir("saida-sem-sessao");
    for args in [vec!["get", "cofre", "chave"], vec!["env"]] {
        let out = comando(&args, &home).output().await.unwrap();
        conferir_recusa(&out);
    }
    assert_eq!(std::fs::read_dir(&home).unwrap().count(), 0);
}

#[tokio::test]
async fn get_em_pipe_com_reveal_entrega_o_valor() {
    let (_srv, home, vault) = preparar().await;
    let pasta_confianca = home.join("confianca");
    let out = comando(&["get", &vault, "CHAVE_FICTICIA", "--reveal"], &home)
        .env("COFFREBOX_TRUST_FILE", pasta_confianca.join("estado.json"))
        .output()
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(out.stdout == format!("{VALOR}\n").as_bytes());
    assert!(!String::from_utf8_lossy(&out.stderr).contains(VALOR));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let modo = std::fs::metadata(&pasta_confianca)
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(modo & 0o777, 0o700);
    }
}

#[tokio::test]
async fn env_em_pipe_com_reveal_entrega_dotenv_e_json_e_mantem_aviso() {
    let (_srv, home, vault) = preparar().await;
    for formato in ["dotenv", "json"] {
        let out = comando(
            &["env", "--vault", &vault, "--formato", formato, "--reveal"],
            &home,
        )
        .output()
        .await
        .unwrap();
        assert_eq!(out.status.code(), Some(0));
        if formato == "dotenv" {
            assert!(out.stdout == format!("CHAVE_FICTICIA=\"{VALOR}\"\n").as_bytes());
        } else {
            let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            assert!(value == json!({ "CHAVE_FICTICIA": VALOR }));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("TEXTO CLARO"));
        assert!(!stderr.contains(VALOR));
    }
}

#[tokio::test]
async fn get_e_env_redirecionados_recusam_e_deixam_arquivo_vazio() {
    let (srv, home, vault) = preparar().await;
    for args in [
        vec!["get", &vault, "CHAVE_FICTICIA"],
        vec!["env", "--vault", &vault, "--formato", "dotenv"],
        vec!["env", "--vault", &vault, "--formato", "json"],
    ] {
        let path = home.join("saida.txt");
        let file = std::fs::File::create(&path).unwrap();
        let out = comando(&args, &home).stdout(file).output().await.unwrap();
        conferir_recusa(&out);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
    }
    assert!(srv.captured().is_empty(), "a recusa acessou a rede");
}

#[tokio::test]
async fn login_sem_home_ou_xdg_nao_grava_sessao_no_tmpdir() {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let tmp = temp_dir("login-sem-config");
    let senha = "SenhaFicticia!2026";
    let kdf = KdfParams::generate_default().unwrap();
    let (_, kek) = derive_account_keys(senha, dona.id, &kdf).unwrap();
    let encrypted_keyset = dona.keys.seal(&kek, dona.id).unwrap();
    srv.route(
        "POST",
        "/api/v1/auth/prelogin",
        200,
        json!({ "user_id": dona.id, "kdf": kdf }),
    );
    srv.route(
        "POST",
        "/api/v1/auth/login",
        200,
        json!({
            "access_token": "cfb1_sess_ficticio",
            "user": { "encrypted_keyset": encrypted_keyset },
        }),
    );
    let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_coffre"))
        .env_clear()
        .env("LANG", "pt_BR.UTF-8")
        .args([
            "login",
            "--server",
            &srv.url,
            "--email",
            &dona.email,
            "--totp",
            "123456",
        ])
        .env("COFFREBOX_NO_KEYRING", "1")
        .env("TMPDIR", &tmp)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    // O login recusa antes de pedir a senha, então a escrita pode dar "broken pipe".
    let _ = input.write_all(format!("{senha}\n").as_bytes()).await;
    drop(input);
    let out = child.wait_with_output().await.unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    for nome in ["HOME", "XDG_CONFIG_HOME", "COFFREBOX_SESSION_FILE"] {
        assert!(
            stderr.contains(nome),
            "o erro não explicou como definir {nome}"
        );
    }
    assert!(!stderr.contains(senha));
    assert!(!stderr.contains("cfb1_sess_ficticio"));
    assert_eq!(std::fs::read_dir(&tmp).unwrap().count(), 0);
    // Recusa antes de falar com o servidor: nem a senha nem um código de recuperação saem à toa.
    assert!(
        srv.captured().is_empty(),
        "o login sem onde guardar acessou a rede"
    );
}
