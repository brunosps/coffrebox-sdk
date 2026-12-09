//! RF-16: `coffre export` e `export open`, contra o servidor falso. Dados só fictícios.
//!
//! - O export cifrado (age com senha) vai e volta com item de texto e de arquivo (bytes exatos).
//! - O arquivo nasce 0600, não substitui outro e não guarda nenhum valor em claro.
//! - `export open` abre sem rede e sem sessão; senha errada sai com 5; fora do terminal, mostrar um
//!   item pede `--reveal` (77).
//! - CSV: sem a confirmação nada é gravado; com `--yes`, grava e avisa no stderr; o binário sai em
//!   base64 com `encoding=base64`.
//! - Senha curta, ou sem terminal e sem `--passphrase-stdin`: erro de uso (2), nada gravado.
//! - Se o `age` estiver no PATH, `age -d` abre o arquivo (senão, pulado com aviso).
#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use coffrebox_core::vault::VaultKey;
use common::*;
use serde_json::Value;

const SENHA: &str = "senha-de-exportacao-ficticia";
const TEXTO: (&str, &str) = ("DATABASE_URL", "postgres://ficticio@banco/app");
const ARQUIVO: &str = "certs/tls.pem";

/// Bytes fictícios com NUL e acima de 0x7f.
fn binario() -> Vec<u8> {
    (0..3000u32).map(|i| (i * 13 + 5) as u8).collect()
}

/// Cofre da dona com um item de texto e um de arquivo.
async fn cofre(prefixo: &str) -> (FakeServer, PathBuf, String) {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let home = temp_dir(prefixo);
    write_session(&home.join("session.json"), &srv.url, &dona);
    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    let conteudo = binario();
    let snapshot = SnapSpec {
        revision: 1,
        items: vec![(new_id(), 1, TEXTO.0, TEXTO.1)],
        arquivos: vec![(new_id(), 1, ARQUIVO, &conteudo)],
        ..SnapSpec::da_dona(vault_id, &dona, &vk)
    }
    .json();
    srv.route("GET", &snapshot_path(vault_id), 200, snapshot);
    (srv, home, vault_id.to_string())
}

struct Saida {
    code: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

/// Roda a CLI com `home` isolado e a entrada dada; o stdout volta em bytes (o item de arquivo).
async fn rodar(args: &[&str], entrada: Option<&str>, home: &Path) -> Saida {
    use tokio::io::AsyncWriteExt;
    let mut cmd = comando(args, home);
    cmd.current_dir(home);
    if entrada.is_some() {
        cmd.stdin(std::process::Stdio::piped());
    }
    let mut filho = cmd.spawn().unwrap();
    if let Some(texto) = entrada {
        let mut cin = filho.stdin.take().unwrap();
        cin.write_all(texto.as_bytes()).await.unwrap();
        drop(cin);
    }
    let out = filho.wait_with_output().await.unwrap();
    Saida {
        code: out.status.code(),
        stdout: out.stdout,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn modo(caminho: &Path) -> u32 {
    std::fs::metadata(caminho).unwrap().permissions().mode() & 0o777
}

/// Uma pasta sem sessão nem servidor configurado: o `open` não pode depender da conta nem do servidor.
fn sem_rede() -> PathBuf {
    let home = temp_dir("export-sem-rede");
    assert!(!home.join("session.json").exists());
    home
}

#[tokio::test]
async fn export_cifrado_vai_e_volta_sem_rede() {
    let (_srv, home, vault) = cofre("export-ida-e-volta").await;
    let saida = home.join("cofre.age");
    let caminho = saida.to_str().unwrap();
    let entrada = format!("{SENHA}\n");

    let r = rodar(
        &[
            "--json",
            "export",
            &vault,
            "--out",
            caminho,
            "--passphrase-stdin",
        ],
        Some(&entrada),
        &home,
    )
    .await;
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    let doc: Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(
        (doc["format"].as_str(), doc["items"].as_u64()),
        (Some("age"), Some(2))
    );
    assert_eq!(modo(&saida), 0o600);
    let cifrado = std::fs::read(&saida).unwrap();
    assert!(cifrado.starts_with(b"age-encryption.org/v1\n"));
    let claro = String::from_utf8_lossy(&cifrado);
    assert!(
        !claro.contains(TEXTO.1) && !claro.contains(TEXTO.0),
        "valor em claro no arquivo"
    );

    // Não substitui um arquivo que já existe.
    let r = rodar(
        &["export", &vault, "--out", caminho, "--passphrase-stdin"],
        Some(&entrada),
        &home,
    )
    .await;
    assert_eq!(r.code, Some(2), "{}", r.stderr);
    assert_eq!(std::fs::read(&saida).unwrap(), cifrado);

    // `open` sem sessão nem servidor.
    let fora = sem_rede();
    let r = rodar(
        &["export", "open", caminho, "--passphrase-stdin"],
        Some(&entrada),
        &fora,
    )
    .await;
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    let nomes = String::from_utf8(r.stdout).unwrap();
    assert_eq!(nomes.lines().collect::<Vec<_>>(), [TEXTO.0, ARQUIVO]);
    assert!(!nomes.contains(TEXTO.1));

    let r = rodar(
        &["--json", "export", "open", caminho, "--passphrase-stdin"],
        Some(&entrada),
        &fora,
    )
    .await;
    let lista: Value = serde_json::from_slice(&r.stdout).unwrap();
    assert_eq!(lista["vault"]["name"], "equipe");
    // O `--json` da CLI usa o vocabulário dela (`secret`, `file`), como o `ls`.
    assert_eq!(lista["items"][0]["kind"], "secret");
    assert_eq!(lista["items"][1]["kind"], "file");

    let r = rodar(
        &[
            "export",
            "open",
            caminho,
            TEXTO.0,
            "--reveal",
            "--passphrase-stdin",
        ],
        Some(&entrada),
        &fora,
    )
    .await;
    assert_eq!(
        (r.code, String::from_utf8(r.stdout).unwrap().trim_end()),
        (Some(0), TEXTO.1)
    );
    let r = rodar(
        &[
            "export",
            "open",
            caminho,
            ARQUIVO,
            "--reveal",
            "--passphrase-stdin",
        ],
        Some(&entrada),
        &fora,
    )
    .await;
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    assert_eq!(r.stdout, binario(), "bytes do item de arquivo");

    // Item que não está no arquivo: 7.
    let r = rodar(
        &[
            "export",
            "open",
            caminho,
            "NAO_EXISTE",
            "--reveal",
            "--passphrase-stdin",
        ],
        Some(&entrada),
        &fora,
    )
    .await;
    assert_eq!(r.code, Some(7), "{}", r.stderr);

    // Fora do terminal, mostrar um item sem --reveal: 77, antes de pedir a senha.
    let r = rodar(&["export", "open", caminho, TEXTO.0], None, &fora).await;
    assert_eq!(r.code, Some(77), "{}", r.stderr);

    // Senha errada: 5, sem nenhum valor.
    let r = rodar(
        &["export", "open", caminho, "--passphrase-stdin"],
        Some("outra-senha-ficticia\n"),
        &fora,
    )
    .await;
    assert_eq!(r.code, Some(5), "{}", r.stderr);
    assert!(r.stdout.is_empty());

    // Arquivo que não é export: 3.
    let lixo = fora.join("lixo.age");
    std::fs::write(&lixo, b"isto nao e um arquivo age").unwrap();
    let r = rodar(
        &[
            "export",
            "open",
            lixo.to_str().unwrap(),
            "--passphrase-stdin",
        ],
        Some(&entrada),
        &fora,
    )
    .await;
    assert_eq!(r.code, Some(3), "{}", r.stderr);

    age_abre(&saida).await;
}

#[tokio::test]
async fn senha_curta_ou_sem_terminal_nao_grava() {
    let (_srv, home, vault) = cofre("export-senha").await;
    let saida = home.join("curta.age");
    let caminho = saida.to_str().unwrap();
    let r = rodar(
        &["export", &vault, "--out", caminho, "--passphrase-stdin"],
        Some("curta\n"),
        &home,
    )
    .await;
    assert_eq!(r.code, Some(2), "{}", r.stderr);
    assert!(r.stderr.contains("12"), "{}", r.stderr);
    // Sem terminal e sem --passphrase-stdin: não lê a senha de um stdin qualquer.
    let r = rodar(&["export", &vault, "--out", caminho], None, &home).await;
    assert_eq!(r.code, Some(2), "{}", r.stderr);
    assert!(r.stderr.contains("--passphrase-stdin"), "{}", r.stderr);
    assert!(!saida.exists());
}

#[tokio::test]
async fn csv_so_com_confirmacao() {
    let (_srv, home, vault) = cofre("export-csv").await;
    let saida = home.join("cofre.csv");
    let caminho = saida.to_str().unwrap();

    // Sem confirmação (fora do terminal, sem --yes): nada gravado.
    let r = rodar(&["export", &vault, "--csv", "--out", caminho], None, &home).await;
    assert_eq!(r.code, Some(2), "{}", r.stderr);
    assert!(r.stderr.contains("texto puro"), "{}", r.stderr);
    assert!(!saida.exists());

    let r = rodar(
        &["export", &vault, "--csv", "--out", caminho, "--yes"],
        None,
        &home,
    )
    .await;
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    assert!(
        r.stderr.contains("texto puro"),
        "o aviso vai ao stderr: {}",
        r.stderr
    );
    assert_eq!(modo(&saida), 0o600);
    let csv = std::fs::read_to_string(&saida).unwrap();
    let linhas: Vec<&str> = csv.split("\r\n").collect();
    assert_eq!(linhas[0], "name,kind,value,username,url,note,totp,encoding");
    assert_eq!(linhas[1], format!("{},segredo,{},,,,,", TEXTO.0, TEXTO.1));
    let b64 = linhas[2]
        .strip_prefix(&format!("{ARQUIVO},arquivo,"))
        .and_then(|r| r.strip_suffix(",,,,,base64"))
        .unwrap_or_else(|| panic!("linha do arquivo: {}", linhas[2]));
    use base64::Engine as _;
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap(),
        binario()
    );

    // `open --csv`: a segunda linha do stdin é a resposta da confirmação.
    let age = home.join("cofre.age");
    let entrada = format!("{SENHA}\n");
    let r = rodar(
        &[
            "export",
            &vault,
            "--out",
            age.to_str().unwrap(),
            "--passphrase-stdin",
        ],
        Some(&entrada),
        &home,
    )
    .await;
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    let fora = sem_rede();
    let convertido = fora.join("convertido.csv");
    let args = [
        "export",
        "open",
        age.to_str().unwrap(),
        "--csv",
        "--out",
        convertido.to_str().unwrap(),
        "--passphrase-stdin",
    ];
    let r = rodar(&args, Some(&entrada), &fora).await;
    assert_eq!(r.code, Some(2), "sem a resposta: {}", r.stderr);
    assert!(!convertido.exists());
    // Uma segunda linha "s" num stdin de script não confirma: a confirmação é de quem está no
    // terminal; em scripts, só --yes.
    let r = rodar(&args, Some(&format!("{SENHA}\ns\n")), &fora).await;
    assert_eq!(r.code, Some(2), "{}", r.stderr);
    assert!(!convertido.exists());
    let mut com_yes = args.to_vec();
    com_yes.push("--yes");
    let r = rodar(&com_yes, Some(&entrada), &fora).await;
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    assert_eq!(std::fs::read_to_string(&convertido).unwrap(), csv);
    assert_eq!(modo(&convertido), 0o600);
}

/// `age -d` abre o arquivo (RF-16.1). O age só lê a senha de um terminal: o `script` do util-linux
/// (só no Linux) dá um; a senha vai depois que o prompt aparece.
async fn age_abre(arquivo: &Path) {
    if !cfg!(target_os = "linux") {
        eprintln!("aviso: a abertura com o age só roda no Linux (script do util-linux); pulada");
        return;
    }
    let tem = |p: &str| {
        std::process::Command::new("sh")
            .args(["-c", &format!("command -v {p}")])
            .output()
            .is_ok_and(|o| o.status.success())
    };
    if !tem("age") || !tem("script") {
        eprintln!("aviso: `age` ou `script` fora do PATH; a abertura com o age foi pulada");
        return;
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let comando = format!("age -d '{}'", arquivo.display());
    let mut filho = tokio::process::Command::new("script")
        .args(["-qec", &comando, "/dev/null"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut saida = filho.stdout.take().unwrap();
    let mut cin = filho.stdin.take().unwrap();
    let mut lido = Vec::new();
    let mut bloco = [0u8; 4096];
    let leitura = async {
        // Espera o prompt da senha antes de mandá-la (o age pode limpar a entrada ao desligar o eco).
        while !String::from_utf8_lossy(&lido)
            .to_lowercase()
            .contains("passphrase")
        {
            let n = saida.read(&mut bloco).await.unwrap();
            assert!(n > 0, "age terminou sem pedir a senha");
            lido.extend_from_slice(&bloco[..n]);
        }
        cin.write_all(format!("{SENHA}\n").as_bytes())
            .await
            .unwrap();
        saida.read_to_end(&mut lido).await.unwrap();
    };
    tokio::time::timeout(std::time::Duration::from_secs(60), leitura)
        .await
        .expect("age -d não terminou");
    let _ = filho.wait().await;
    let texto = String::from_utf8_lossy(&lido);
    assert!(
        texto.contains("\"format\":\"coffrebox-export\"") && texto.contains(TEXTO.1),
        "age -d não abriu o arquivo"
    );
}
