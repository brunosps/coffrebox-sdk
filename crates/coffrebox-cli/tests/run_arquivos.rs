//! RF-7.3 a RF-7.5: `coffre run --file` grava em `$XDG_RUNTIME_DIR` (0600 em pasta 0700) e apaga no
//! fim; depois de `kill -9` o próximo `run` apaga; sem a pasta segura, recusa antes da rede. Com
//! `--file`/`--mask` a CLI fica como pai: repassa os sinais e sai com o código do programa.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use common::*;
use nix::sys::signal::{Signal, kill};
use nix::unistd::Pid;

const CERT: &str = "conteudo-ficticio-do-certificado";
const SEGREDO: &str = "valor-ficticio-mascarado";

/// O `coffre run` com a sessão de `home`, `PATH` para o `sh` e `XDG_RUNTIME_DIR` em `home/runtime`
/// (0700), a não ser que `runtime` seja `None`.
fn run(args: &[&str], home: &Path, runtime: Option<&Path>) -> tokio::process::Command {
    let mut todos = vec!["run"];
    todos.extend_from_slice(args);
    let mut cmd = comando(&todos, home);
    cmd.current_dir(home)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default());
    if let Some(r) = runtime {
        cmd.env("XDG_RUNTIME_DIR", r);
    }
    cmd
}

fn runtime(home: &Path, modo: u32) -> PathBuf {
    let r = home.join("runtime");
    std::fs::create_dir_all(&r).unwrap();
    std::fs::set_permissions(&r, std::fs::Permissions::from_mode(modo)).unwrap();
    r
}

fn pastas_de_execucao(runtime: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(runtime.join("coffrebox"))
        .map(|d| d.flatten().map(|e| e.path()).collect())
        .unwrap_or_default()
}

async fn esperar_arquivo(caminho: &Path) -> String {
    for _ in 0..200 {
        if let Ok(texto) = std::fs::read_to_string(caminho)
            && texto.ends_with('\n')
        {
            return texto.trim().to_string();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{} não apareceu", caminho.display());
}

fn sinal(pid: u32, s: Signal) {
    kill(Pid::from_raw(pid as i32), s).unwrap();
}

#[tokio::test]
async fn arquivo_0600_em_pasta_0700_chega_ao_programa_e_sai_no_fim() {
    let (_srv, home, vault) =
        cofre_da_dona("run-arquivo", &[("CERT_FICTICIO", CERT)], |_| {}).await;
    let rt = runtime(&home, 0o700);
    let out = run(
        &[
            "--file",
            &format!("CERT={vault}/CERT_FICTICIO"),
            "--",
            "sh",
            "-c",
            r#"stat -c %a "$CERT" "$(dirname "$CERT")"; cat "$CERT"; printf '\n%s\n%s|%s|%s\n' "$CERT" "${COFFREBOX_SESSION_FILE-sem}" "${COFFREBOX_NO_KEYRING-sem}" "${COFFREBOX_TOKEN-sem}"; exit 4"#,
        ],
        &home,
        Some(&rt),
    )
    .output()
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        out.status.code(),
        Some(4),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let linhas: Vec<&str> = stdout.lines().collect();
    assert_eq!(&linhas[..3], ["600", "700", CERT], "{stdout}");
    let caminho = Path::new(linhas[3]);
    assert!(caminho.starts_with(rt.join("coffrebox")), "{stdout}");
    assert_eq!(linhas[4], "sem|sem|sem", "variáveis internas chegaram");
    assert!(!caminho.exists(), "o arquivo ficou depois do fim");
    assert!(
        pastas_de_execucao(&rt).is_empty(),
        "a pasta da execução ficou"
    );
}

#[tokio::test]
async fn sem_pasta_segura_recusa_com_3_antes_de_ir_ao_servidor() {
    let (srv, home, vault) =
        cofre_da_dona("run-sem-runtime", &[("CERT_FICTICIO", CERT)], |_| {}).await;
    let arg = format!("CERT={vault}/CERT_FICTICIO");
    let args = ["--file", arg.as_str(), "--", "sh", "-c", "exit 0"];
    let sem = run(&args, &home, None).output().await.unwrap();
    assert_eq!(sem.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&sem.stderr).contains("XDG_RUNTIME_DIR"));

    let aberta = runtime(&home, 0o777);
    let out = run(&args, &home, Some(&aberta)).output().await.unwrap();
    assert_eq!(
        out.status.code(),
        Some(3),
        "runtime com escrita para outros"
    );
    assert!(
        srv.captured().is_empty(),
        "foi à rede sem ter onde gravar o arquivo"
    );
}

#[tokio::test]
async fn kill_9_no_pai_deixa_a_pasta_e_o_proximo_run_apaga() {
    let (_srv, home, vault) = cofre_da_dona("run-kill9", &[("CERT_FICTICIO", CERT)], |_| {}).await;
    let rt = runtime(&home, 0o700);
    let marca = home.join("marca");
    let script = format!(
        r#"printf '%s %s\n' "$$" "$CERT" > '{}'; exec sleep 30"#,
        marca.display()
    );
    let mut pai = run(
        &[
            "--file",
            &format!("CERT={vault}/CERT_FICTICIO"),
            "--",
            "sh",
            "-c",
            &script,
        ],
        &home,
        Some(&rt),
    )
    .spawn()
    .unwrap();
    let linha = esperar_arquivo(&marca).await;
    let (filho, caminho) = linha.split_once(' ').unwrap();
    pai.kill().await.unwrap();
    sinal(filho.parse().unwrap(), Signal::SIGKILL);
    assert!(Path::new(caminho).exists(), "kill -9 não deixa limpar");

    let out = run(&["--vault", &vault, "--", "true"], &home, Some(&rt))
        .output()
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(!Path::new(caminho).exists(), "o run seguinte não apagou");
    assert!(pastas_de_execucao(&rt).is_empty());
}

/// Sobe o programa (`exec sleep`) com `--file`, espera ele começar e devolve o pai e o pid dele.
async fn programa_vigiado(
    nome: &str,
    stdin: Stdio,
) -> (tokio::process::Child, u32, PathBuf, PathBuf) {
    // O servidor falso só precisa viver até o programa começar: a busca acontece antes.
    let (_srv, home, vault) = cofre_da_dona(nome, &[("CERT_FICTICIO", CERT)], |_| {}).await;
    let rt = runtime(&home, 0o700);
    let marca = home.join("marca");
    let script = format!("echo $$ > '{}'; exec sleep 30", marca.display());
    let pai = run(
        &[
            "--file",
            &format!("CERT={vault}/CERT_FICTICIO"),
            "--",
            "sh",
            "-c",
            &script,
        ],
        &home,
        Some(&rt),
    )
    .stdin(stdin)
    .spawn()
    .unwrap();
    let filho = esperar_arquivo(&marca).await.parse().unwrap();
    (pai, filho, rt, home)
}

#[tokio::test]
async fn sigterm_chega_ao_programa_e_o_codigo_e_128_mais_15() {
    let (pai, _, rt, _) = programa_vigiado("run-sigterm", Stdio::null()).await;
    sinal(pai.id().unwrap(), Signal::SIGTERM);
    let out = pai.wait_with_output().await.unwrap();
    assert_eq!(out.status.code(), Some(128 + 15));
    assert!(
        pastas_de_execucao(&rt).is_empty(),
        "a pasta ficou depois do SIGTERM"
    );
}

#[tokio::test]
async fn sigint_fora_do_terminal_e_repassado() {
    let (pai, _, _, _) = programa_vigiado("run-sigint", Stdio::null()).await;
    sinal(pai.id().unwrap(), Signal::SIGINT);
    let out = pai.wait_with_output().await.unwrap();
    assert_eq!(out.status.code(), Some(128 + 2));
}

#[tokio::test]
async fn sigint_com_terminal_fica_com_o_grupo_e_nao_e_repassado() {
    let pty = nix::pty::openpty(None, None).unwrap();
    let (pai, filho, _, _) = programa_vigiado("run-sigint-tty", Stdio::from(pty.slave)).await;
    sinal(pai.id().unwrap(), Signal::SIGINT);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        kill(Pid::from_raw(filho as i32), None).is_ok(),
        "o SIGINT foi repassado com terminal"
    );
    sinal(pai.id().unwrap(), Signal::SIGTERM);
    let out = pai.wait_with_output().await.unwrap();
    assert_eq!(out.status.code(), Some(128 + 15));
    drop(pty.master);
}

#[tokio::test]
async fn mask_troca_o_valor_mesmo_em_dois_write_e_nas_duas_saidas() {
    let (_srv, home, vault) = cofre_da_dona("run-mask", &[("SEGREDO", SEGREDO)], |_| {}).await;
    let (a, b) = SEGREDO.split_at(10);
    let out = run(
        &[
            "--vault",
            &vault,
            "--mask",
            "--",
            "sh",
            "-c",
            r#"printf 'antes %s' "$A"; printf '%s depois\n' "$B"; printf '%s\n' "$SEGREDO" >&2; exit 5"#,
        ],
        &home,
        None,
    )
    .env("A", a)
    .env("B", b)
    .output()
    .await
    .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(5), "{stderr}");
    assert_eq!(stdout, "antes *** depois\n");
    assert!(stderr.contains("***\n"), "{stderr}");
    assert!(!stdout.contains(SEGREDO) && !stderr.contains(SEGREDO));
}

/// Com `--mask` a CLI fica viva como pai, com o ambiente e os valores na memória: o programa (mesmo
/// usuário) não lê o ambiente dela pelo `/proc`. E um `COFFREBOX_TOKEN` vazio (secret que faltou no
/// CI) conta como sem credencial: vale a sessão.
#[tokio::test]
async fn programa_nao_le_o_ambiente_do_pai_e_token_vazio_nao_conta() {
    let (_srv, home, vault) = cofre_da_dona("run-proc", &[("SEGREDO", SEGREDO)], |_| {}).await;
    let out = run(
        &[
            "--vault",
            &vault,
            "--mask",
            "--",
            "sh",
            "-c",
            r#"if cat /proc/$PPID/environ >/dev/null 2>&1; then echo legivel; else echo protegido; fi"#,
        ],
        &home,
        None,
    )
    .env("COFFREBOX_TOKEN", "")
    .output()
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "protegido\n");
}

/// Um processo que o programa deixou rodando segura o pipe da máscara: a CLI não fica presa
/// esperando a saída dele e sai com o código do programa.
#[tokio::test]
async fn neto_com_o_pipe_aberto_nao_prende_a_cli() {
    let (_srv, home, vault) = cofre_da_dona("run-neto", &[("SEGREDO", SEGREDO)], |_| {}).await;
    let inicio = std::time::Instant::now();
    let out = tokio::time::timeout(
        Duration::from_secs(15),
        run(
            &[
                "--vault",
                &vault,
                "--mask",
                "--",
                "sh",
                "-c",
                "sleep 20 & echo pronto; exit 3",
            ],
            &home,
            None,
        )
        .output(),
    )
    .await
    .expect("a CLI ficou presa esperando o pipe do neto")
    .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "pronto\n");
    assert!(inicio.elapsed() < Duration::from_secs(10));
}

/// Um `.coffrebox.toml` que entrega uma variável de carregador ou interpretador roda, com um aviso no
/// stderr (decisão do dono: avisar e deixar usar).
#[tokio::test]
async fn variavel_perigosa_no_projeto_roda_com_aviso() {
    let (_srv, home, vault) = cofre_da_dona("run-perigosa", &[("SEGREDO", SEGREDO)], |_| {}).await;
    std::fs::create_dir_all(home.join(".git")).unwrap();
    std::fs::write(
        home.join(".coffrebox.toml"),
        format!("version = 1\n\n[env]\nNODE_OPTIONS = \"{vault}/SEGREDO\"\n"),
    )
    .unwrap();
    let out = run(&["--", "sh", "-c", "echo ok"], &home, None)
        .output()
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "ok\n");
    assert!(stderr.contains("NODE_OPTIONS"), "{stderr}");
    assert!(!stderr.contains(SEGREDO));
}

/// Cofre da dona com o item de texto `SEGREDO` e o item de arquivo `certs/tls.pem` (RF-11.2).
async fn cofre_com_arquivo(prefixo: &str, conteudo: &[u8]) -> (FakeServer, PathBuf, String) {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let home = temp_dir(prefixo);
    write_session(&home.join("session.json"), &srv.url, &dona);
    let vault_id = new_id();
    let vk = coffrebox_core::vault::VaultKey::generate().unwrap();
    let snapshot = SnapSpec {
        revision: 1,
        items: vec![(new_id(), 1, "SEGREDO", SEGREDO)],
        arquivos: vec![(new_id(), 1, "certs/tls.pem", conteudo)],
        ..SnapSpec::da_dona(vault_id, &dona, &vk)
    }
    .json();
    srv.route("GET", &snapshot_path(vault_id), 200, snapshot);
    (srv, home, vault_id.to_string())
}

/// Bytes fictícios com NUL e acima de 0x7f, que um item de texto não guardaria.
fn binario_ficticio() -> Vec<u8> {
    (0..4096u32).map(|i| (i * 7 + 3) as u8).collect()
}

#[tokio::test]
async fn item_de_arquivo_chega_ao_programa_com_os_bytes_exatos() {
    let conteudo = binario_ficticio();
    let (_srv, home, vault) = cofre_com_arquivo("run-binario", &conteudo).await;
    std::fs::write(home.join("esperado.bin"), &conteudo).unwrap();
    let rt = runtime(&home, 0o700);
    let out = run(
        &[
            "--file",
            &format!("CERT={vault}/certs/tls.pem"),
            "--",
            "sh",
            "-c",
            r#"cmp "$CERT" esperado.bin && echo igual"#,
        ],
        &home,
        Some(&rt),
    )
    .output()
    .await
    .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "igual\n");
}

#[tokio::test]
async fn item_de_arquivo_no_env_do_projeto_e_recusado_sem_rodar() {
    let (_srv, home, vault) = cofre_com_arquivo("run-binario-env", &binario_ficticio()).await;
    std::fs::create_dir_all(home.join(".git")).unwrap();
    std::fs::write(
        home.join(".coffrebox.toml"),
        format!("version = 1\n\n[env]\nCERT = \"{vault}/certs/tls.pem\"\n"),
    )
    .unwrap();
    let out = run(&["--", "sh", "-c", "echo rodou"], &home, None)
        .output()
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{stderr}");
    assert!(out.stdout.is_empty(), "o programa rodou");
    assert!(
        stderr.contains("CERT") && stderr.contains("[files]"),
        "{stderr}"
    );
}

#[tokio::test]
async fn com_todos_os_itens_o_arquivo_fica_fora_do_ambiente_com_aviso() {
    let conteudo = binario_ficticio();
    let (_srv, home, vault) = cofre_com_arquivo("run-binario-todos", &conteudo).await;
    let out = run(&["--vault", &vault, "--", "sh", "-c", "env"], &home, None)
        .output()
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{stderr}");
    assert!(stdout.contains(&format!("SEGREDO={SEGREDO}")), "{stdout}");
    assert!(!stdout.contains("certs/tls.pem"), "{stdout}");
    assert!(stderr.contains("certs/tls.pem"), "{stderr}");
}
