//! `coffre run` (RF-7): de onde vêm os itens, o ambiente do programa, os arquivos em
//! `$XDG_RUNTIME_DIR`, a máscara da saída e os sinais.

use std::collections::BTreeMap;
use std::process::{Command as ProcessCommand, ExitStatus, Stdio};
use std::sync::Arc;
use std::time::Duration;

use aho_corasick::{AhoCorasick, MatchKind};
use anyhow::Result;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::contrato::{Codigo, falha};
use crate::i18n::texto as t;
use crate::projeto::{self, Referencia};
use crate::{Conteudo, ItensDoCofre};

/// Variáveis da própria CLI que o programa não recebe, salvo item mapeado com o mesmo nome.
const INTERNAS: [&str; 4] = [
    "COFFREBOX_TOKEN",
    "COFFREBOX_SESSION_FILE",
    "COFFREBOX_TRUST_FILE",
    "COFFREBOX_NO_KEYRING",
];

/// Com credencial de aplicação, o cofre é o da credencial e a parte do cofre de uma referência não
/// conta (decisão do dono, 04/12/2026): o mesmo `.coffrebox.toml` serve à sessão e ao CI.
const COFRE_DA_CREDENCIAL: &str = "";

/// Valores mais curtos que isto não são mascarados: trocariam pedaços comuns do texto.
const MASCARA_MINIMO: usize = 4;

/// Sem saída nova por este tempo, a máscara solta o que segurava (para um prompt aparecer).
const MASCARA_ESPERA: Duration = Duration::from_millis(50);

/// Depois que o programa sai, o tempo para esvaziar a saída dele. Um processo que ele deixou para
/// trás pode segurar o pipe aberto para sempre; a CLI não fica presa esperando.
const SAIDA_ESPERA: Duration = Duration::from_secs(2);

/// O que o programa pede: variável → item, e variável que recebe o caminho de um arquivo → item.
/// `todos` põe todos os itens do cofre no lugar de `env`.
struct Mapa {
    todos: bool,
    env: BTreeMap<String, Referencia>,
    arquivos: BTreeMap<String, Referencia>,
}

/// O que o programa recebe: variáveis com o valor e variáveis com o caminho de um arquivo.
#[derive(Default)]
struct Entrega {
    env: BTreeMap<String, Zeroizing<String>>,
    arquivos: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

pub async fn cmd_run(
    http: &reqwest::Client,
    vault: Option<&str>,
    files: &[String],
    mask: bool,
    comando: &[String],
) -> Result<()> {
    let (prog, args) = comando
        .split_first()
        .ok_or_else(|| falha(Codigo::Uso, t("execucao.vazio")))?;
    let token = crate::token_presente();
    let mapa = montar_mapa(vault, files, token)?;
    // A pasta dos arquivos é conferida antes de qualquer rede: sem ela, nada é buscado (RF-7.3).
    let base = arquivos::preparar_base(!mapa.arquivos.is_empty())?;
    let entrega = buscar(http, vault, token, &mapa).await?;

    let mut cmd = ProcessCommand::new(prog);
    cmd.args(args);
    for nome in INTERNAS {
        if !entrega.env.contains_key(nome) && !entrega.arquivos.contains_key(nome) {
            cmd.env_remove(nome);
        }
    }
    cmd.envs(entrega.env.iter().map(|(k, v)| (k, v.as_str())));

    if !mask && entrega.arquivos.is_empty() {
        return substituir(cmd, prog);
    }
    // Daqui em diante a CLI fica como pai do programa, com o token no ambiente e os valores na
    // memória: o programa (mesmo usuário) não pode lê-los por /proc/<pid>/environ ou /mem.
    proteger_processo()?;
    // Antes dos arquivos: um SIGTERM a partir daqui chega ao `vigiar`, que apaga a pasta.
    let sinais = sinais::Sinais::registrar()?;
    let pasta = match base {
        Some(base) if !entrega.arquivos.is_empty() => {
            Some(arquivos::Pasta::nova(&base, &entrega.arquivos)?)
        }
        _ => None,
    };
    for (nome, caminho) in pasta.iter().flat_map(|p| p.caminhos()) {
        cmd.env(nome, caminho);
    }
    let mascara = if mask {
        Mascara::nova(
            entrega
                .env
                .values()
                .map(|v| v.as_bytes())
                .chain(entrega.arquivos.values().map(|v| v.as_slice())),
        )?
        .map(Arc::new)
    } else {
        None
    };
    drop(entrega);
    let codigo = vigiar(cmd, prog, mascara, sinais).await;
    // A pasta sai antes do `exit`, que não roda destrutores.
    drop(pasta);
    std::process::exit(codigo?)
}

/// O mapa: `--vault` dá todos os itens e ignora o arquivo; sem ele vale o `.coffrebox.toml`; com
/// credencial e sem arquivo, todos os itens do cofre dela. `--file` soma em qualquer caso.
fn montar_mapa(vault: Option<&str>, files: &[String], token: bool) -> Result<Mapa> {
    let achado = projeto::procurar(&std::env::current_dir()?);
    let projeto = match (vault, achado) {
        (Some(_), Some(caminho)) => {
            eprintln!(
                "{}",
                tr!(
                    "execucao.toml_ignorado",
                    caminho = caminho.display().to_string()
                )
            );
            None
        }
        (None, Some(caminho)) => {
            let projeto = projeto::carregar(&caminho)?;
            let perigosas = projeto::perigosas(&projeto);
            if !perigosas.is_empty() {
                // Pedido do dono: avisa, mas deixa usar (pode ser de propósito).
                eprintln!(
                    "{}",
                    tr!(
                        "execucao.variavel_perigosa",
                        caminho = caminho.display().to_string(),
                        nomes = perigosas.join(", ")
                    )
                );
            }
            Some(projeto)
        }
        (_, None) => None,
    };
    if !token && vault.is_none() && projeto.is_none() && files.is_empty() {
        return Err(falha(Codigo::Configuracao, t("execucao.sem_projeto")));
    }
    let mut mapa = Mapa {
        todos: vault.is_some() || (token && projeto.is_none()),
        env: BTreeMap::new(),
        arquivos: BTreeMap::new(),
    };
    if let Some(p) = projeto {
        mapa.env = p.env;
        mapa.arquivos = p.files;
    }
    let padrao = if token {
        Some(COFRE_DA_CREDENCIAL)
    } else {
        vault
    };
    for valor in files {
        let (nome, referencia) = crate::opcao_de_mapa(valor, "--file", false, padrao)?;
        if mapa.env.contains_key(&nome) {
            return Err(falha(Codigo::Uso, tr!("execucao.duplicado", nome = nome)));
        }
        mapa.arquivos.insert(nome, referencia);
    }
    Ok(mapa)
}

/// Itens do cofre, conteúdo por referência e as referências que não existem.
type Busca = (ItensDoCofre, BTreeMap<Referencia, Conteudo>, Vec<String>);

/// Com credencial, o SDK abre o cofre dela; as referências valem pelo nome do item. Os bytes de um
/// item de arquivo só são buscados quando ele vai para um arquivo (`com_bytes`).
async fn pela_credencial(
    vault: Option<&str>,
    pedidas: Vec<&Referencia>,
    com_bytes: &BTreeMap<String, Referencia>,
) -> Result<Busca> {
    let (client, todos) = crate::itens_pela_credencial(vault).await?;
    let mut valores = BTreeMap::new();
    let mut faltando = Vec::new();
    for r in pedidas {
        if todos.arquivos.contains(&r.item) {
            let conteudo = if com_bytes.values().any(|a| a == r) {
                crate::arquivo_pela_credencial(&client, &r.item).await?
            } else {
                Conteudo::ArquivoNaoBuscado
            };
            valores.insert(r.clone(), conteudo);
        } else if let Some(v) = todos.textos.get(&r.item) {
            valores.insert(r.clone(), Conteudo::Texto(v.clone()));
        } else {
            faltando.push(r.item.clone());
        }
    }
    Ok((todos, valores, faltando))
}

/// Com a sessão: `todos` traz o cofre de `--vault` inteiro; as referências abrem cada cofre citado.
async fn pela_sessao(
    http: &reqwest::Client,
    vault: Option<&str>,
    todos: bool,
    pedidas: Vec<&Referencia>,
) -> Result<Busca> {
    let todos = if todos {
        crate::load_secrets_for_exec(http, vault).await?
    } else {
        ItensDoCofre {
            textos: BTreeMap::new(),
            arquivos: Vec::new(),
        }
    };
    if pedidas.is_empty() {
        return Ok((todos, BTreeMap::new(), Vec::new()));
    }
    let sess = crate::store::load_session()?;
    let keyset = crate::session_keyset(&sess)?;
    let (valores, faltando) =
        crate::valores_das_referencias(http, &sess, &keyset, pedidas, true).await?;
    Ok((todos, valores, faltando))
}

/// Os valores do mapa. Item mapeado que não existe é erro antes de rodar o programa (RF-7.1).
async fn buscar(
    http: &reqwest::Client,
    vault: Option<&str>,
    token: bool,
    mapa: &Mapa,
) -> Result<Entrega> {
    let env_pedido = if mapa.todos {
        BTreeMap::new()
    } else {
        mapa.env.clone()
    };
    let pedidas: Vec<&Referencia> = env_pedido.values().chain(mapa.arquivos.values()).collect();
    let (todos, valores, mut faltando) = if token {
        pela_credencial(vault, pedidas, &mapa.arquivos).await?
    } else {
        pela_sessao(http, vault, mapa.todos, pedidas).await?
    };
    if !faltando.is_empty() {
        faltando.sort();
        faltando.dedup();
        return Err(falha(
            Codigo::NaoEncontrado,
            tr!("execucao.faltando", itens = faltando.join(", ")),
        ));
    }
    // Duas variáveis podem apontar para o mesmo item: o valor é copiado, não retirado.
    let mut env = BTreeMap::new();
    let mut arquivo_no_env = Vec::new();
    for (nome, r) in &env_pedido {
        match valores.get(r) {
            Some(Conteudo::Texto(v)) => {
                env.insert(nome.clone(), v.clone());
            }
            Some(_) => arquivo_no_env.push(format!("{nome} ({r})")),
            None => {}
        }
    }
    // Um item de arquivo não cabe numa variável: é erro antes de rodar o programa.
    if !arquivo_no_env.is_empty() {
        return Err(falha(
            Codigo::Uso,
            tr!("execucao.arquivo_no_env", nomes = arquivo_no_env.join(", ")),
        ));
    }
    if mapa.todos {
        // O aviso não cita o que já chega por `--file`/`[files]`.
        let fora: Vec<&str> = todos
            .arquivos
            .iter()
            .filter(|n| !mapa.arquivos.values().any(|r| &r.item == *n))
            .map(String::as_str)
            .collect();
        if !fora.is_empty() {
            eprintln!("{}", tr!("execucao.arquivos_fora", nomes = fora.join(", ")));
        }
        env = todos.textos;
    }
    let mut arquivos = BTreeMap::new();
    for (nome, r) in &mapa.arquivos {
        if let Some(conteudo) = valores.get(r) {
            arquivos.insert(nome.clone(), conteudo.bytes()?);
        }
    }
    Ok(Entrega { env, arquivos })
}

/// Sem arquivo e sem máscara: o programa toma o lugar da CLI no mesmo processo (Unix), recebe os
/// sinais direto (`docker stop`, `systemctl stop`, Ctrl+C) e o código de saída é o dele.
fn substituir(mut cmd: ProcessCommand, prog: &str) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let erro = cmd.exec();
        Err(crate::falha_ao_iniciar(&erro, prog))
    }
    #[cfg(not(unix))]
    {
        let status = cmd
            .status()
            .map_err(|e| crate::falha_ao_iniciar(&e, prog))?;
        std::process::exit(status.code().unwrap_or(1));
    }
}

/// Com arquivo ou máscara: a CLI fica como pai para apagar os arquivos e filtrar a saída, repassa
/// os sinais e devolve o código do programa (ou 128 + o sinal que o encerrou).
async fn vigiar(
    cmd: ProcessCommand,
    prog: &str,
    mascara: Option<Arc<Mascara>>,
    mut sinais: sinais::Sinais,
) -> Result<i32> {
    let mut cmd = tokio::process::Command::from(cmd);
    if mascara.is_some() {
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    let mut filho = cmd.spawn().map_err(|e| crate::falha_ao_iniciar(&e, prog))?;
    let mut bombas = Vec::new();
    if let Some(m) = mascara {
        if let Some(saida) = filho.stdout.take() {
            bombas.push(tokio::spawn(bombear(saida, tokio::io::stdout(), m.clone())));
        }
        if let Some(erro) = filho.stderr.take() {
            bombas.push(tokio::spawn(bombear(erro, tokio::io::stderr(), m)));
        }
    }
    #[cfg(unix)]
    let status = {
        let pid = filho.id();
        loop {
            tokio::select! {
                st = filho.wait() => break st?,
                sinal = sinais.proximo() => {
                    if let Some(pid) = pid {
                        sinais.repassar(pid, sinal);
                    }
                }
            }
        }
    };
    #[cfg(not(unix))]
    let status = filho.wait().await?;
    // A saída que já está no pipe sai inteira; um neto que segura o pipe não prende a CLI, e um
    // sinal nessa hora encerra a espera em vez de ser ignorado.
    let esvaziar = async {
        for bomba in bombas {
            let _ = bomba.await;
        }
    };
    tokio::select! {
        () = esvaziar => {}
        () = tokio::time::sleep(SAIDA_ESPERA) => {}
        _ = sinais.proximo() => {}
    }
    Ok(codigo_de_saida(status))
}

/// Linux: o processo deixa de ser "dumpable", e o `/proc/<pid>/environ` e o `/proc/<pid>/mem` dele
/// passam a ser do root. O `execve` do programa volta o atributo ao normal só para ele.
fn proteger_processo() -> Result<()> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    nix::sys::prctl::set_dumpable(false)
        .map_err(|e| falha(Codigo::Interno, tr!("execucao.proteger", erro = e)))?;
    Ok(())
}

fn codigo_de_saida(status: ExitStatus) -> i32 {
    if let Some(codigo) = status.code() {
        return codigo;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sinal) = status.signal() {
            return 128 + sinal;
        }
    }
    1
}

#[cfg(unix)]
mod sinais {
    use std::io::IsTerminal;
    use std::task::Poll;

    use nix::sys::signal::{Signal, kill};
    use nix::unistd::Pid;
    use tokio::signal::unix::{SignalKind, signal};

    /// Os sinais que o pai recebe no lugar do programa.
    pub struct Sinais {
        fluxos: Vec<(Signal, tokio::signal::unix::Signal)>,
        terminal: bool,
    }

    impl Sinais {
        pub fn registrar() -> std::io::Result<Self> {
            let mut fluxos = Vec::new();
            for s in [
                Signal::SIGTERM,
                Signal::SIGHUP,
                Signal::SIGUSR1,
                Signal::SIGUSR2,
                Signal::SIGINT,
                Signal::SIGQUIT,
            ] {
                fluxos.push((s, signal(SignalKind::from_raw(s as i32))?));
            }
            // Num terminal, o Ctrl+C vai ao grupo inteiro (CLI e programa). Basta uma das três
            // saídas padrão no terminal: `echo x | coffre run …` continua no terminal.
            let terminal = std::io::stdin().is_terminal()
                || std::io::stdout().is_terminal()
                || std::io::stderr().is_terminal();
            Ok(Self { fluxos, terminal })
        }

        pub async fn proximo(&mut self) -> Signal {
            std::future::poll_fn(|cx| {
                for (s, fluxo) in &mut self.fluxos {
                    if let Poll::Ready(Some(())) = fluxo.poll_recv(cx) {
                        return Poll::Ready(*s);
                    }
                }
                Poll::Pending
            })
            .await
        }

        /// Com terminal, Ctrl+C e Ctrl+\ já chegam ao programa pelo grupo do terminal: repassar
        /// duplicaria (Node e npm tratam o segundo Ctrl+C como saída forçada). Fora dele, todos são
        /// repassados.
        pub fn repassar(&self, pid: u32, s: Signal) {
            if self.terminal && matches!(s, Signal::SIGINT | Signal::SIGQUIT) {
                return;
            }
            if let Ok(pid) = i32::try_from(pid) {
                // O programa pode ter acabado de sair: não há o que fazer com o erro.
                let _ = kill(Pid::from_raw(pid), s);
            }
        }
    }
}

/// Fora do Unix, o programa recebe o Ctrl+C do console direto; não há o que repassar.
#[cfg(not(unix))]
mod sinais {
    pub struct Sinais;

    impl Sinais {
        pub fn registrar() -> std::io::Result<Self> {
            Ok(Self)
        }

        pub async fn proximo(&mut self) {
            std::future::pending::<()>().await
        }
    }
}

/// Os arquivos do `--file`: `$XDG_RUNTIME_DIR/coffrebox/run-<pid>-<aleatório>/`, pasta 0700 com
/// uma `.trava` bloqueada pela execução inteira e um arquivo 0600 por variável (RF-7.3).
#[cfg(unix)]
mod arquivos {
    use std::collections::BTreeMap;
    use std::fs::{self, DirBuilder, File, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    use anyhow::Result;
    use zeroize::Zeroizing;

    use crate::contrato::{Codigo, falha};
    use crate::i18n::texto as t;

    /// Fora da regra dos nomes de variável, então não colide com um arquivo.
    const TRAVA: &str = ".trava";
    /// Pasta ainda sendo montada: só vira `run-*` depois de travada, para a varredura de outra
    /// execução nunca pegar a trava de uma pasta viva.
    const MONTANDO: &str = "montando-";
    /// Uma pasta em montagem mais velha que isto é de uma execução que morreu no meio.
    const MONTAGEM_ABANDONADA: std::time::Duration = std::time::Duration::from_secs(60);

    /// A pasta base, varrendo restos de execuções mortas. Quando `precisa`, cria e confere: recusa
    /// sem `$XDG_RUNTIME_DIR` ou com dono ou permissão errados. Sem precisar, só varre o que já há.
    pub fn preparar_base(precisa: bool) -> Result<Option<PathBuf>> {
        let runtime = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute());
        let Some(runtime) = runtime else {
            return if precisa {
                Err(falha(Codigo::Configuracao, t("execucao.sem_runtime")))
            } else {
                Ok(None)
            };
        };
        let base = runtime.join("coffrebox");
        if !precisa {
            if conferir(&runtime, &base).is_ok() {
                varrer(&base);
            }
            return Ok(None);
        }
        match DirBuilder::new().mode(0o700).create(&base) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(nao_preparou(&base, &e)),
        }
        conferir(&runtime, &base)?;
        varrer(&base);
        Ok(Some(base))
    }

    /// `$XDG_RUNTIME_DIR` é de quem roda e ninguém mais escreve nele; a pasta do Coffrebox é uma
    /// pasta de verdade (não link), de quem roda, 0700.
    fn conferir(runtime: &Path, base: &Path) -> Result<()> {
        let eu = nix::unistd::geteuid().as_raw();
        let ok = |caminho: &Path, sem_link: bool, so_dono: bool| {
            let meta = if sem_link {
                fs::symlink_metadata(caminho)
            } else {
                fs::metadata(caminho)
            };
            matches!(meta, Ok(m) if m.is_dir()
                && m.uid() == eu
                && if so_dono { m.mode() & 0o777 == 0o700 } else { m.mode() & 0o022 == 0 })
        };
        for (caminho, sem_link, so_dono) in [(runtime, false, false), (base, true, true)] {
            if !ok(caminho, sem_link, so_dono) {
                return Err(falha(
                    Codigo::Configuracao,
                    tr!(
                        "execucao.runtime_inseguro",
                        caminho = caminho.display().to_string()
                    ),
                ));
            }
        }
        Ok(())
    }

    /// Apaga as pastas `run-*` cuja `.trava` ainda dá para bloquear: o kernel solta a trava quando
    /// o processo morre, então são de execuções que acabaram sem limpar (`kill -9`). Também apaga
    /// as `montando-*` abandonadas há mais de um minuto.
    fn varrer(base: &Path) {
        let Ok(entradas) = fs::read_dir(base) else {
            return;
        };
        for entrada in entradas.flatten() {
            let nome = entrada.file_name().to_string_lossy().into_owned();
            let pasta = entrada.path();
            let Ok(meta) = fs::symlink_metadata(&pasta) else {
                continue;
            };
            if !meta.is_dir() {
                continue;
            }
            if nome.starts_with(MONTANDO) {
                let velha = meta
                    .modified()
                    .ok()
                    .and_then(|m| m.elapsed().ok())
                    .is_some_and(|idade| idade > MONTAGEM_ABANDONADA);
                if velha && destravada(&pasta) != Some(false) {
                    let _ = fs::remove_dir_all(&pasta);
                }
                continue;
            }
            if nome.starts_with("run-") && destravada(&pasta) == Some(true) {
                let _ = fs::remove_dir_all(&pasta);
            }
        }
    }

    /// Se a `.trava` da pasta está solta (`None` quando nem há trava).
    fn destravada(pasta: &Path) -> Option<bool> {
        let trava = File::open(pasta.join(TRAVA)).ok()?;
        Some(trava.try_lock().is_ok())
    }

    fn nao_preparou(caminho: &Path, erro: &std::io::Error) -> anyhow::Error {
        falha(
            Codigo::Configuracao,
            tr!(
                "execucao.preparar",
                caminho = caminho.display().to_string(),
                erro = erro
            ),
        )
    }

    /// A pasta desta execução. Sai do disco no `drop`, antes de soltar a trava.
    pub struct Pasta {
        caminho: PathBuf,
        arquivos: Vec<(String, PathBuf)>,
        _trava: File,
    }

    impl Pasta {
        pub fn nova(base: &Path, arquivos: &BTreeMap<String, Zeroizing<Vec<u8>>>) -> Result<Self> {
            let sufixo = coffrebox_core::encoding::random_uuid_v4()?.simple();
            let nome = format!("{}-{sufixo}", std::process::id());
            let caminho = base.join(format!("{MONTANDO}{nome}"));
            DirBuilder::new()
                .mode(0o700)
                .create(&caminho)
                .map_err(|e| nao_preparou(&caminho, &e))?;
            let novo = |destino: &Path| {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(destino)
            };
            let trava = novo(&caminho.join(TRAVA));
            let trava = match trava {
                Ok(f) => f,
                Err(e) => {
                    let _ = fs::remove_dir_all(&caminho);
                    return Err(nao_preparou(&caminho, &e));
                }
            };
            let mut pasta = Pasta {
                caminho,
                arquivos: Vec::new(),
                _trava: trava,
            };
            pasta
                ._trava
                .try_lock()
                .map_err(|e| nao_preparou(&pasta.caminho, &std::io::Error::other(e.to_string())))?;
            // Travada, a pasta pode aparecer para a varredura das outras execuções.
            let definitivo = base.join(format!("run-{nome}"));
            fs::rename(&pasta.caminho, &definitivo).map_err(|e| nao_preparou(&definitivo, &e))?;
            pasta.caminho = definitivo;
            for (variavel, valor) in arquivos {
                let destino = pasta.caminho.join(variavel);
                novo(&destino)
                    .and_then(|mut f| f.write_all(valor))
                    .map_err(|e| nao_preparou(&pasta.caminho, &e))?;
                pasta.arquivos.push((variavel.clone(), destino));
            }
            Ok(pasta)
        }

        pub fn caminhos(&self) -> impl Iterator<Item = (&str, &Path)> {
            self.arquivos.iter().map(|(n, c)| (n.as_str(), c.as_path()))
        }
    }

    impl Drop for Pasta {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.caminho);
        }
    }
}

/// Fora do Unix não há `$XDG_RUNTIME_DIR` nem permissão 0600: o `--file` recusa (Fase 9).
#[cfg(not(unix))]
mod arquivos {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use anyhow::Result;
    use zeroize::Zeroizing;

    use crate::contrato::{Codigo, falha};
    use crate::i18n::texto as t;

    pub fn preparar_base(precisa: bool) -> Result<Option<PathBuf>> {
        if precisa {
            Err(falha(Codigo::Configuracao, t("execucao.sem_runtime")))
        } else {
            Ok(None)
        }
    }

    pub struct Pasta;

    impl Pasta {
        pub fn nova(_: &Path, _: &BTreeMap<String, Zeroizing<Vec<u8>>>) -> Result<Self> {
            Err(falha(Codigo::Configuracao, t("execucao.sem_runtime")))
        }

        pub fn caminhos(&self) -> impl Iterator<Item = (&str, &Path)> {
            std::iter::empty()
        }
    }
}

/// Troca por `***` cada valor entregue na saída do programa, mesmo quando ele chega quebrado entre
/// duas leituras: guarda os últimos `max_len - 1` bytes até a próxima (RF-7.4).
struct Mascara {
    padroes: AhoCorasick,
    sobra: usize,
}

impl Mascara {
    /// `None` quando nenhum valor tem o tamanho mínimo.
    fn nova<'a>(valores: impl IntoIterator<Item = &'a [u8]>) -> Result<Option<Self>> {
        let mut padroes: Vec<&[u8]> = valores
            .into_iter()
            .filter(|v| v.len() >= MASCARA_MINIMO)
            .collect();
        padroes.sort_unstable();
        padroes.dedup();
        if padroes.is_empty() {
            return Ok(None);
        }
        let padroes = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostLongest)
            .build(&padroes)?;
        let sobra = padroes.max_pattern_len() - 1;
        Ok(Some(Self { padroes, sobra }))
    }

    /// Escreve `texto` em `saida` trocando as ocorrências que começam antes de `limite`; devolve
    /// onde a última terminou (0 sem nenhuma).
    fn trocar(&self, texto: &[u8], limite: usize, saida: &mut Vec<u8>) -> usize {
        let mut pos = 0;
        for m in self.padroes.find_iter(texto) {
            if m.start() >= limite {
                break;
            }
            saida.extend_from_slice(&texto[pos..m.start()]);
            saida.extend_from_slice(b"***");
            pos = m.end();
        }
        pos
    }
}

/// O estado da máscara num fluxo (stdout ou stderr).
struct Fluxo {
    mascara: Arc<Mascara>,
    pendente: Zeroizing<Vec<u8>>,
}

impl Fluxo {
    fn novo(mascara: Arc<Mascara>) -> Self {
        Self {
            mascara,
            pendente: Zeroizing::new(Vec::new()),
        }
    }

    /// Uma ocorrência que começa antes de `len - sobra` cabe inteira no que já chegou; o resto
    /// espera a próxima leitura.
    fn empurrar(&mut self, pedaco: &[u8], saida: &mut Vec<u8>) {
        self.pendente.extend_from_slice(pedaco);
        let seguro = self.pendente.len().saturating_sub(self.mascara.sobra);
        let pos = self.mascara.trocar(&self.pendente, seguro, saida);
        let corte = pos.max(seguro);
        saida.extend_from_slice(&self.pendente[pos..corte]);
        self.pendente.drain(..corte);
    }

    fn terminar(&mut self, saida: &mut Vec<u8>) {
        let pos = self.mascara.trocar(&self.pendente, usize::MAX, saida);
        saida.extend_from_slice(&self.pendente[pos..]);
        self.pendente.clear();
    }
}

/// Copia um fluxo do programa para o da CLI pela máscara. Se a saída da CLI fecha, para de ler: o
/// programa recebe o fim do pipe, como num pipeline comum.
async fn bombear(
    mut de: impl AsyncRead + Unpin,
    mut para: impl AsyncWrite + Unpin,
    mascara: Arc<Mascara>,
) {
    let mut fluxo = Fluxo::novo(mascara);
    let mut lido = Zeroizing::new(vec![0u8; 8192]);
    let mut saida = Vec::new();
    loop {
        match ler(&mut de, &mut lido[..], !fluxo.pendente.is_empty()).await {
            Leitura::Fim => break,
            // Sem saída nova por um tempo: solta o que segurava (um prompt aparece).
            Leitura::Calma => fluxo.terminar(&mut saida),
            Leitura::Dados(n) => fluxo.empurrar(&lido[..n], &mut saida),
        }
        if escrever(&mut para, &mut saida).await.is_err() {
            return;
        }
    }
    fluxo.terminar(&mut saida);
    let _ = escrever(&mut para, &mut saida).await;
}

enum Leitura {
    Dados(usize),
    Fim,
    Calma,
}

/// Uma leitura do programa. Com algo pendente na máscara, espera no máximo `MASCARA_ESPERA`.
async fn ler(de: &mut (impl AsyncRead + Unpin), lido: &mut [u8], segurando: bool) -> Leitura {
    let leitura = if segurando {
        match tokio::time::timeout(MASCARA_ESPERA, de.read(lido)).await {
            Ok(leitura) => leitura,
            Err(_) => return Leitura::Calma,
        }
    } else {
        de.read(lido).await
    };
    match leitura {
        Ok(0) | Err(_) => Leitura::Fim,
        Ok(n) => Leitura::Dados(n),
    }
}

async fn escrever(
    para: &mut (impl AsyncWrite + Unpin),
    saida: &mut Vec<u8>,
) -> std::io::Result<()> {
    if !saida.is_empty() {
        para.write_all(saida).await?;
        para.flush().await?;
        saida.clear();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mascara(valores: &[&str]) -> Arc<Mascara> {
        Arc::new(
            Mascara::nova(valores.iter().map(|v| v.as_bytes()))
                .unwrap()
                .unwrap(),
        )
    }

    fn passar(m: &Arc<Mascara>, pedacos: &[&[u8]]) -> String {
        let mut fluxo = Fluxo::novo(m.clone());
        let mut saida = Vec::new();
        for p in pedacos {
            fluxo.empurrar(p, &mut saida);
        }
        fluxo.terminar(&mut saida);
        String::from_utf8(saida).unwrap()
    }

    #[test]
    fn troca_o_valor_quebrado_em_qualquer_ponto() {
        let m = mascara(&["valor-ficticio-secreto"]);
        let texto = b"antes valor-ficticio-secreto meio valor-ficticio-secreto";
        for i in 0..=texto.len() {
            for j in i..=texto.len() {
                assert_eq!(
                    passar(&m, &[&texto[..i], &texto[i..j], &texto[j..]]),
                    "antes *** meio ***",
                    "cortes em {i} e {j}"
                );
            }
        }
    }

    #[test]
    fn o_valor_mais_longo_vence_e_texto_comum_passa_igual() {
        let m = mascara(&["ficticio", "ficticio-longo", "abc"]);
        assert_eq!(
            passar(&m, &[b"um ficticio-longo, um fictic", b"io, abc"]),
            "um ***, um ***, abc"
        );
        assert_eq!(passar(&m, &[b"nada a ", b"trocar\n"]), "nada a trocar\n");
    }

    #[test]
    fn sem_valor_com_tamanho_minimo_nao_ha_mascara() {
        assert!(
            Mascara::nova([b"abc".as_slice(), b"".as_slice()])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn codigo_de_saida_do_sinal_e_128_mais_o_numero() {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            assert_eq!(codigo_de_saida(ExitStatus::from_raw(15)), 128 + 15);
            assert_eq!(codigo_de_saida(ExitStatus::from_raw(7 << 8)), 7);
        }
    }
}
