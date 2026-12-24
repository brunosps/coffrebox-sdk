#![forbid(unsafe_code)]

#[macro_use]
mod i18n;
#[macro_use]
mod contrato;
mod auditoria;
mod credencial;
mod doctor;
mod executar;
mod exportar;
mod importar;
mod projeto;
mod store;
mod tela;

use contrato::{Codigo, emitir, emitir_so_json, falha};
use i18n::texto as t;
use serde_json::json;

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use clap::{FromArgMatches, Parser, Subcommand, ValueEnum};
use coffrebox_core::app_token::AppCredentials;
use coffrebox_core::encoding::{b64url_decode, b64url_encode, crockford_normalize, random_uuid_v4};
use coffrebox_core::error::CoreError;
use coffrebox_core::item::{ItemKind, ItemPayload, MAX_FILE_BYTES, decrypt_item, encrypt_item};
use coffrebox_core::kdf::{KdfParams, derive_account_keys};
use coffrebox_core::keys::{
    UserKeyset, compute_fingerprint_from_envelopes, decode_ed25519_pub, decode_x25519_pub,
};
use coffrebox_core::manifest::{
    ManifestItemEntry, MemberRoster, RosterApp, RosterMember, VaultManifest, VaultRole,
};
use coffrebox_core::password_change::{PasswordChangeError, prepare_password_change};
use coffrebox_core::password_policy::{MasterPasswordProblem, check_master_password};
use coffrebox_core::snapshot::EncryptedSnapshot;
use coffrebox_core::trust::{TrustedVault, VaultPin, fingerprints_match, verify_vault_for_user};
use coffrebox_core::vault::{
    RecipientKind, VaultKey, VaultMeta, decrypt_vault_meta, encrypt_vault_meta, open_vault_key,
    seal_vault_key,
};
use secrecy::ExposeSecret;
use serde::Deserialize;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::store::{
    StoredCliSession, clear_session, conferir_onde_guardar, load_session, load_trust_store,
    save_session, save_trust_store,
};

/// O servidor do `coffre login` quando nada diz outro (`--server`, `COFFREBOX_URL`, sessão anterior).
const SERVIDOR_PADRAO: &str = "https://coffrebox.net";

/// A cadeia de erro para o terminal, como `{erro:#}`. Cada elo sai numa linha só (`tela::linha`):
/// um erro do serde ou do reqwest pode trazer texto do servidor. Só uma `Falha` composta aqui com
/// várias linhas de propósito (`falha_multilinha`) mantém a quebra de linha.
pub(crate) fn erro_para_tela(erro: &anyhow::Error) -> String {
    erro.chain()
        .map(|elo| {
            let texto = elo.to_string();
            if elo
                .downcast_ref::<contrato::Falha>()
                .is_some_and(|f| f.multilinha)
            {
                tela::texto(&texto).into_owned()
            } else {
                tela::linha(&texto).into_owned()
            }
        })
        .collect::<Vec<_>>()
        .join(": ")
}

fn exigir_terminal(reveal: bool, eh_terminal: bool) -> Result<()> {
    if !reveal && !eh_terminal {
        return Err(falha(Codigo::SaidaRecusada, t("saida.recusada")));
    }
    Ok(())
}

#[derive(Debug, Parser)]
#[command(name = "coffre", version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    #[arg(long, global = true, value_parser = ["pt-BR", "en"])]
    lang: Option<String>,
    #[arg(long, global = true)]
    json: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum VaultKindArg {
    #[value(name = "personal")]
    Pessoal,
    App,
}

impl VaultKindArg {
    fn as_api_str(self) -> &'static str {
        match self {
            Self::Pessoal => "personal",
            Self::App => "app",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum MemberRoleArg {
    Viewer,
    Editor,
    Admin,
}

impl MemberRoleArg {
    fn as_api_str(self) -> &'static str {
        self.as_role().as_str()
    }

    fn as_role(self) -> VaultRole {
        match self {
            Self::Viewer => VaultRole::Viewer,
            Self::Editor => VaultRole::Editor,
            Self::Admin => VaultRole::Admin,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ShellArg {
    Bash,
    Zsh,
    Fish,
    Powershell,
}

impl ShellArg {
    fn gerador(self) -> clap_complete::aot::Shell {
        match self {
            Self::Bash => clap_complete::aot::Shell::Bash,
            Self::Zsh => clap_complete::aot::Shell::Zsh,
            Self::Fish => clap_complete::aot::Shell::Fish,
            Self::Powershell => clap_complete::aot::Shell::PowerShell,
        }
    }

    fn nome(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Powershell => "powershell",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ImportFormatArg {
    Env,
    Markdown,
    Dir,
}

impl ImportFormatArg {
    fn formato(self) -> importar::Formato {
        match self {
            Self::Env => importar::Formato::Env,
            Self::Markdown => importar::Formato::Markdown,
            Self::Dir => importar::Formato::Dir,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EnvFormatArg {
    Dotenv,
    Json,
}

#[derive(Debug, Subcommand)]
enum Commands {
    // Cria uma conta (chaves geradas aqui) e liga o app autenticador, que é obrigatório
    Signup {
        #[arg(long)]
        server: String,
        #[arg(long)]
        email: String,
        #[arg(long = "name", default_value = "")]
        #[arg(value_name = "NAME")]
        nome: String,
    },
    // Entra com e-mail, senha mestra e código do app autenticador (a senha nunca vai ao servidor)
    Login {
        #[arg(long)]
        server: Option<String>,
        #[arg(long)]
        email: Option<String>,
        // Código de 6 dígitos do app autenticador (sem ele, a CLI pergunta)
        #[arg(long)]
        totp: Option<String>,
        // Código de recuperação impresso, no lugar do código do app (vale uma vez)
        #[arg(long = "recovery-code", conflicts_with = "totp")]
        #[arg(value_name = "RECOVERY_CODE")]
        recuperacao: Option<String>,
    },
    // Encerra a sessão atual e limpa credenciais locais
    Logout {
        #[arg(long = "all", default_value_t = false)]
        todas: bool,
    },
    // Segurança da conta: códigos de recuperação, app autenticador e segredo da conta
    #[command(name = "account")]
    Conta {
        #[command(subcommand)]
        sub: ContaSubcommand,
    },
    // Gerencia vaults (create, ls, rm)
    Vault {
        #[command(subcommand)]
        sub: VaultSubcommand,
    },
    // Grava ou atualiza um segredo lendo o valor exclusivamente do stdin ou prompt sem eco; com
    // --file, guarda um arquivo (até 64 KiB) como item de arquivo
    Set {
        vault: String,
        #[arg(value_name = "KEY")]
        chave: String,
        #[arg(long = "file", value_name = "PATH")]
        arquivo: Option<PathBuf>,
    },
    // Lê o valor de um segredo; fora do terminal, recusa com código 77 sem --reveal; --out grava
    // num arquivo novo (0600)
    Get {
        vault: String,
        #[arg(value_name = "KEY")]
        chave: String,
        // Permite saída em claro para outro programa ou arquivo
        #[arg(long)]
        reveal: bool,
        #[arg(long = "out", value_name = "PATH")]
        saida: Option<PathBuf>,
        #[arg(long, requires = "saida")]
        force: bool,
    },
    // Cria o .coffrebox.toml do projeto: variáveis de ambiente e arquivos mapeados para itens
    Init {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long = "env", value_name = "NAME[=ITEM]")]
        env: Vec<String>,
        #[arg(long = "file", value_name = "NAME=ITEM")]
        file: Vec<String>,
        #[arg(long)]
        yes: bool,
    },
    // Importa um .env, um Markdown de credenciais ou uma pasta de arquivos, numa gravação só,
    // depois da prévia só com nomes
    Import {
        #[arg(value_enum)]
        #[arg(value_name = "FORMAT")]
        formato: ImportFormatArg,
        #[arg(value_name = "SOURCE")]
        origem: PathBuf,
        #[arg(long)]
        vault: String,
        #[arg(long, conflicts_with = "skip_existing")]
        overwrite: bool,
        #[arg(long = "skip-existing")]
        skip_existing: bool,
        #[arg(long)]
        yes: bool,
    },
    // Lista as chaves presentes em um vault
    Ls {
        vault: String,
    },
    // Remove um item do vault
    Rm {
        vault: String,
        #[arg(value_name = "KEY")]
        chave: String,
    },
    // Exibe o histórico cifrado (até 20 versões) de uma chave
    History {
        vault: String,
        #[arg(value_name = "KEY")]
        chave: String,
    },
    // Gerencia aplicações vinculadas a um vault (create, ls, revoke)
    App {
        #[command(subcommand)]
        sub: AppSubcommand,
    },
    // Gerencia membros humanos de um vault compartilhado (invite, confirm, rm)
    Member {
        #[command(subcommand)]
        sub: MemberSubcommand,
    },
    // Executa um processo filho com os segredos injetados no ambiente
    Run {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long = "file", value_name = "NAME=VAULT/ITEM")]
        file: Vec<String>,
        #[arg(long)]
        mask: bool,
        #[arg(last = true, required = true)]
        #[arg(value_name = "COMMAND")]
        comando: Vec<String>,
    },
    // Gera o script de completion do shell
    Completions {
        #[arg(value_enum)]
        shell: ShellArg,
    },
    // Imprime segredos em claro (dotenv ou json); fora do terminal, recusa com 77 sem --reveal
    Env {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long = "format", value_enum, default_value_t = EnvFormatArg::Dotenv)]
        #[arg(value_name = "FORMAT")]
        formato: EnvFormatArg,
        // Permite saída em claro para outro programa ou arquivo
        #[arg(long)]
        reveal: bool,
    },
    // Confere a instalação, a sessão, o servidor e o projeto, sem gravar nada
    Doctor,
    // Exporta um cofre num arquivo age com senha, ou em CSV (texto puro, com confirmação)
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Export {
        #[command(subcommand)]
        sub: Option<ExportSubcommand>,
        #[arg(value_name = "VAULT", required = true)]
        vault: Option<String>,
        #[arg(long = "out", value_name = "PATH", required = true)]
        saida: Option<PathBuf>,
        #[arg(long, conflicts_with = "passphrase_stdin")]
        csv: bool,
        #[arg(long, requires = "csv")]
        yes: bool,
        #[arg(long)]
        passphrase_stdin: bool,
    },
    // Mostra a trilha de auditoria de um cofre (quem pode dar acesso ao cofre)
    Audit {
        vault: String,
        #[arg(long, value_name = "WHEN")]
        since: Option<String>,
        #[arg(long, value_name = "WHEN")]
        until: Option<String>,
        #[arg(long, value_name = "EMAIL_OR_APP")]
        actor: Option<String>,
        #[arg(long, value_name = "ACTION")]
        action: Option<String>,
        #[arg(long, value_name = "N")]
        limit: Option<u32>,
        #[arg(long, default_value_t = false)]
        all: bool,
    },
}

// `coffre export open`: abre um export sem servidor e sem sessão.
#[derive(Debug, Subcommand)]
enum ExportSubcommand {
    Open {
        #[arg(value_name = "FILE")]
        arquivo: PathBuf,
        #[arg(value_name = "NAME", conflicts_with = "csv")]
        nome: Option<String>,
        #[arg(long, requires = "nome")]
        reveal: bool,
        #[arg(long, requires = "saida")]
        csv: bool,
        #[arg(long = "out", value_name = "PATH", requires = "csv")]
        saida: Option<PathBuf>,
        #[arg(long, requires = "csv")]
        yes: bool,
        #[arg(long)]
        passphrase_stdin: bool,
    },
}

// Ações sensíveis da conta. Todas, menos `codigos`, pedem a senha mestra de novo e um código do
// app autenticador: uma sessão aberta neste aparelho não basta.
#[derive(Debug, Subcommand)]
enum ContaSubcommand {
    // Mostra quantos códigos de recuperação ainda valem
    #[command(name = "codes")]
    Codigos,
    // Confere a lista de códigos de recuperação digitando um deles (não gasta o código). Até a
    // conferência, os cofres ficam fechados em todos os aparelhos. O código é lido da entrada,
    // nunca de um argumento (ficaria no histórico do shell)
    #[command(name = "check-codes")]
    ConferirCodigos,
    // Gera 10 códigos de recuperação novos; os antigos deixam de valer
    #[command(name = "new-codes")]
    NovosCodigos {
        // Código de 6 dígitos do app autenticador (sem ele, a CLI pergunta)
        #[arg(long)]
        totp: Option<String>,
    },
    // Passa o app autenticador para outro aparelho; o atual vale até o novo ser confirmado
    #[command(name = "change-authenticator")]
    TrocarAutenticador {
        // Código do aparelho atual (sem ele, a CLI pergunta)
        #[arg(long)]
        totp: Option<String>,
        // Perdeu o celular: um código de recuperação no lugar do código do aparelho atual
        #[arg(long = "recovery-code", conflicts_with = "totp")]
        #[arg(value_name = "RECOVERY_CODE")]
        recuperacao: Option<String>,
    },
    // Troca o segredo da conta guardado pelo servidor (a senha mestra e os cofres não mudam)
    #[command(name = "rotate-secret")]
    RotacionarSegredo {
        // Código de 6 dígitos do app autenticador (sem ele, a CLI pergunta)
        #[arg(long)]
        totp: Option<String>,
    },
    // Troca a senha mestra; os cofres não mudam e as outras sessões da conta são encerradas
    #[command(name = "change-password")]
    TrocarSenha {
        // Código de 6 dígitos do app autenticador (sem ele, a CLI pergunta)
        #[arg(long)]
        totp: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum VaultSubcommand {
    Create {
        #[arg(value_name = "NAME")]
        nome: String,
        #[arg(long = "type", value_enum, default_value_t = VaultKindArg::Pessoal)]
        #[arg(value_name = "TYPE")]
        tipo: VaultKindArg,
    },
    Ls,
    Rm {
        vault: String,
    },
    // Confere a impressão digital inteira do dono de um cofre compartilhado (aparelho novo ou chave
    // trocada); no próprio cofre, mostra a impressão da conta para mandar a quem vai usar
    #[command(name = "trust")]
    Confiar {
        vault: String,
        // Impressão digital inteira que o dono mandou por outro canal (para scripts)
        #[arg(long = "fingerprint", value_name = "FINGERPRINT")]
        impressao: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
enum AppSubcommand {
    Create {
        #[arg(value_name = "NAME")]
        nome: String,
        #[arg(long)]
        vault: String,
        // Validade: 30d, 6m, 1y ou dias (padrão 90, máximo 365)
        #[arg(long, value_name = "DURATION")]
        expires: Option<String>,
    },
    // Troca a credencial sem trocar a chave do cofre; a antiga vale durante a janela
    Rotate {
        #[arg(value_name = "NAME")]
        nome: String,
        #[arg(long)]
        vault: String,
        // Janela em que a antiga ainda vale: 24h, 3d ou horas (padrão 24h, máximo 7d)
        #[arg(long, value_name = "DURATION")]
        grace: Option<String>,
        #[arg(long, value_name = "DURATION")]
        expires: Option<String>,
    },
    Ls {
        #[arg(long)]
        vault: String,
    },
    Revoke {
        #[arg(value_name = "NAME")]
        nome: String,
        #[arg(long)]
        vault: String,
    },
}

#[derive(Debug, Subcommand)]
enum MemberSubcommand {
    Invite {
        vault: String,
        email: String,
        #[arg(long = "role", value_enum, default_value_t = MemberRoleArg::Viewer)]
        #[arg(value_name = "ROLE")]
        papel: MemberRoleArg,
    },
    Confirm {
        vault: String,
        email: String,
        // Papel do membro; sem ele vale o papel registrado neste aparelho no `member invite`
        #[arg(long = "role", value_enum)]
        #[arg(value_name = "ROLE")]
        papel: Option<MemberRoleArg>,
    },
    Rm {
        vault: String,
        email: String,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let argv: Vec<_> = std::env::args_os().collect();
    let idioma = i18n::resolver_idioma(&argv, |nome| std::env::var(nome).ok());
    i18n::definir(idioma);
    let cmd = i18n::comando(idioma);
    let matches = match cmd.clone().try_get_matches_from(&argv) {
        Ok(matches) => matches,
        Err(erro) => {
            let (texto, codigo) =
                i18n::renderizar_erro(&erro, idioma, &i18n::uso_invocado(&cmd, &argv));
            if codigo == 0 {
                print!("{texto}");
            } else {
                eprint!("{texto}");
            }
            return std::process::ExitCode::from(codigo);
        }
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(erro) => {
            let (texto, codigo) =
                i18n::renderizar_erro(&erro, idioma, &i18n::uso_invocado(&cmd, &argv));
            eprint!("{texto}");
            return std::process::ExitCode::from(codigo);
        }
    };
    contrato::definir_json(cli.json);
    match executar(cli).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(erro) => std::process::ExitCode::from(contrato::mostrar_erro(&erro, contrato::json())),
    }
}

async fn executar(cli: Cli) -> Result<()> {
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::ACCEPT_LANGUAGE,
        reqwest::header::HeaderValue::from_static(i18n::atual().codigo()),
    );
    let http = reqwest::Client::builder()
        .default_headers(headers)
        .timeout(std::time::Duration::from_secs(20))
        .build()?;

    match cli.command {
        Commands::Signup {
            server,
            email,
            nome,
        } => cmd_signup(&http, &server, &email, &nome).await,
        Commands::Login {
            server,
            email,
            totp,
            recuperacao,
        } => cmd_login(&http, server, email, totp, recuperacao).await,
        Commands::Logout { todas } => cmd_logout(&http, todas).await,
        Commands::Conta { sub } => match sub {
            ContaSubcommand::Codigos => cmd_conta_codigos(&http).await,
            ContaSubcommand::ConferirCodigos => cmd_conta_conferir_codigos(&http).await,
            ContaSubcommand::NovosCodigos { totp } => cmd_conta_novos_codigos(&http, totp).await,
            ContaSubcommand::TrocarAutenticador { totp, recuperacao } => {
                cmd_conta_trocar_autenticador(&http, totp, recuperacao).await
            }
            ContaSubcommand::RotacionarSegredo { totp } => {
                cmd_conta_rotacionar_segredo(&http, totp).await
            }
            ContaSubcommand::TrocarSenha { totp } => cmd_conta_trocar_senha(&http, totp).await,
        },
        Commands::Vault { sub } => match sub {
            VaultSubcommand::Create { nome, tipo } => cmd_vault_create(&http, &nome, tipo).await,
            VaultSubcommand::Ls => cmd_vault_ls(&http).await,
            VaultSubcommand::Rm { vault } => cmd_vault_rm(&http, &vault).await,
            VaultSubcommand::Confiar { vault, impressao } => {
                cmd_vault_trust(&http, &vault, impressao.as_deref()).await
            }
        },
        Commands::Set {
            vault,
            chave,
            arquivo,
        } => cmd_item_set(&http, &vault, &chave, arquivo.as_deref()).await,
        Commands::Get {
            vault,
            chave,
            reveal,
            saida,
            force,
        } => {
            let saida = saida.map(|caminho| SaidaDoGet { caminho, force });
            cmd_item_get(&http, &vault, &chave, reveal, saida).await
        }
        Commands::Ls { vault } => cmd_item_ls(&http, &vault).await,
        Commands::Import {
            formato,
            origem,
            vault,
            overwrite,
            skip_existing: _,
            yes,
        } => importar::cmd_import(&http, formato.formato(), &origem, &vault, overwrite, yes).await,
        Commands::Init {
            vault,
            env,
            file,
            yes,
        } => cmd_init(&http, vault.as_deref(), &env, &file, yes).await,
        Commands::Rm { vault, chave } => cmd_item_rm(&http, &vault, &chave).await,
        Commands::History { vault, chave } => cmd_item_history(&http, &vault, &chave).await,
        Commands::App { sub } => match sub {
            AppSubcommand::Create {
                nome,
                vault,
                expires,
            } => cmd_app_create(&http, &vault, &nome, expires.as_deref()).await,
            AppSubcommand::Rotate {
                nome,
                vault,
                grace,
                expires,
            } => cmd_app_rotate(&http, &vault, &nome, grace.as_deref(), expires.as_deref()).await,
            AppSubcommand::Ls { vault } => cmd_app_ls(&http, &vault).await,
            AppSubcommand::Revoke { nome, vault } => cmd_app_revoke(&http, &vault, &nome).await,
        },
        Commands::Member { sub } => match sub {
            MemberSubcommand::Invite {
                vault,
                email,
                papel,
            } => cmd_member_invite(&http, &vault, &email, papel).await,
            MemberSubcommand::Confirm {
                vault,
                email,
                papel,
            } => cmd_member_confirm(&http, &vault, &email, papel).await,
            MemberSubcommand::Rm { vault, email } => cmd_member_rm(&http, &vault, &email).await,
        },
        Commands::Run {
            vault,
            file,
            mask,
            comando,
        } => executar::cmd_run(&http, vault.as_deref(), &file, mask, &comando).await,
        Commands::Env {
            vault,
            formato,
            reveal,
        } => cmd_env(&http, vault.as_deref(), formato, reveal).await,
        Commands::Completions { shell } => cmd_completions(shell),
        Commands::Doctor => doctor::cmd_doctor(&http).await,
        Commands::Export {
            sub:
                Some(ExportSubcommand::Open {
                    arquivo,
                    nome,
                    reveal,
                    csv,
                    saida,
                    yes,
                    passphrase_stdin,
                }),
            ..
        } => exportar::cmd_export_open(exportar::OpcoesDoOpen {
            arquivo,
            nome,
            reveal,
            csv: saida.filter(|_| csv),
            sim: yes,
            senha_da_entrada: passphrase_stdin,
        }),
        Commands::Export {
            sub: None,
            vault: Some(vault),
            saida: Some(saida),
            csv,
            yes,
            passphrase_stdin,
        } => {
            let opcoes = exportar::OpcoesDoExport {
                saida,
                csv,
                sim: yes,
                senha_da_entrada: passphrase_stdin,
            };
            exportar::cmd_export(&http, &vault, opcoes).await
        }
        // O clap exige o cofre e o --out sem o `open`.
        Commands::Export { .. } => Err(falha(Codigo::Uso, t("export.uso").to_string())),
        Commands::Audit {
            vault,
            since,
            until,
            actor,
            action,
            limit,
            all,
        } => {
            auditoria::cmd_audit(
                &http,
                &vault,
                auditoria::Opcoes {
                    desde: since,
                    ate: until,
                    quem: actor,
                    acao: action,
                    limite: limit,
                    todas: all,
                },
            )
            .await
        }
    }
}

/// Script de completion (RF-4): comandos, subcomandos, opções e valores fixos. Nomes de cofres e
/// itens ficam de fora, porque completar exigiria abrir o cofre a cada Tab.
fn cmd_completions(shell: ShellArg) -> Result<()> {
    let mut cmd = i18n::comando(i18n::atual());
    let mut script = Vec::new();
    clap_complete::aot::generate(shell.gerador(), &mut cmd, "coffre", &mut script);
    let script = String::from_utf8(script)?;
    emitir(
        || json!({ "shell": shell.nome(), "script": script }),
        || script.trim_end().to_string(),
    );
    Ok(())
}

fn read_secret_prompt(prompt: &str) -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        let s = rpassword::prompt_password(prompt).context(t("erro.prompt"))?;
        Ok(Zeroizing::new(s))
    } else {
        let mut line = String::new();
        io::stdin().lock().read_line(&mut line)?;
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        Ok(Zeroizing::new(line))
    }
}

/// Lê uma linha visível (e-mail, código do app autenticador): do terminal ou da entrada padrão.
fn read_line_prompt(prompt: &str) -> Result<String> {
    eprint!("{prompt}");
    let _ = io::stderr().flush();
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim_end_matches(['\n', '\r']).to_string())
}

fn read_secret_value_stdin_or_prompt(chave: &str) -> Result<Zeroizing<String>> {
    if io::stdin().is_terminal() {
        let s = rpassword::prompt_password(tr!("prompt.valor", chave = chave))?;
        Ok(Zeroizing::new(s))
    } else {
        let mut buf = String::new();
        io::stdin().read_to_string(&mut buf)?;
        if let Some(stripped) = buf.strip_suffix("\r\n") {
            buf = stripped.to_string();
        } else if let Some(stripped) = buf.strip_suffix('\n') {
            buf = stripped.to_string();
        }
        Ok(Zeroizing::new(buf))
    }
}

/// O programa do `run` não pôde começar: não existe (7), sem permissão (6) ou outro erro (1).
fn falha_ao_iniciar(erro: &io::Error, prog: &str) -> anyhow::Error {
    let codigo = match erro.kind() {
        io::ErrorKind::NotFound => Codigo::NaoEncontrado,
        io::ErrorKind::PermissionDenied => Codigo::PermissaoNegada,
        _ => Codigo::Interno,
    };
    falha(
        codigo,
        format!("{}: {}", tr!("execucao.falha", prog = prog), erro),
    )
}

fn session_keyset(sess: &StoredCliSession) -> Result<UserKeyset> {
    let enc = Zeroizing::new(b64url_decode(&sess.enc_sk_b64)?);
    let sign = Zeroizing::new(b64url_decode(&sess.sign_seed_b64)?);
    let enc_arr: [u8; 32] = enc
        .as_slice()
        .try_into()
        .map_err(|_| falha(Codigo::SemSessao, t("sessao.enc_sk")))?;
    let sign_arr: [u8; 32] = sign
        .as_slice()
        .try_into()
        .map_err(|_| falha(Codigo::SemSessao, t("sessao.sign_seed")))?;
    Ok(UserKeyset::from_raw(enc_arr, sign_arr))
}

/// Texto traduzido para cada problema da política de senha do núcleo.
fn motivo_senha_fraca(problema: MasterPasswordProblem) -> &'static str {
    match problema {
        MasterPasswordProblem::TooShort => t("senha.curta"),
        MasterPasswordProblem::Common => t("senha.comum"),
        MasterPasswordProblem::ContainsPersonalInfo => t("senha.pessoal"),
        MasterPasswordProblem::Repetitive => t("senha.repetida"),
    }
}

async fn cmd_signup(http: &reqwest::Client, server: &str, email: &str, nome: &str) -> Result<()> {
    conferir_onde_guardar()?;
    let base_url = server.trim_end_matches('/').to_string();
    let display_name = if nome.trim().is_empty() {
        email.split('@').next().unwrap_or(email)
    } else {
        nome.trim()
    };

    let master_pw = read_secret_prompt(t("prompt.definir_senha"))?;
    if let Some(motivos) = senha_fraca(&master_pw, email, display_name) {
        return Err(falha(Codigo::Uso, tr!("senha.fraca", motivos = motivos)));
    }

    let user_id = random_uuid_v4()?;
    let kdf = KdfParams::generate_default()?;
    let (auth_key, kek) = derive_account_keys(&master_pw, user_id, &kdf)?;
    let keyset = UserKeyset::generate()?;
    let encrypted_keyset = keyset.seal(&kek, user_id)?;
    let fingerprint = keyset.fingerprint();

    // A conta só nasce com o código que chega no e-mail.
    pedir_codigo_do_email(http, &base_url, email, false).await?;

    let body: serde_json::Value = loop {
        let digitado = read_line_prompt(t("prompt.codigo_email"))?;
        let codigo = digitado.trim();
        if codigo.is_empty() {
            bail!("{}", t("cadastro.interrompido"));
        }
        if codigo.len() != 6 || !codigo.bytes().all(|b| b.is_ascii_digit()) {
            eprintln!("{}", t("cadastro.seis_digitos"));
            continue;
        }
        let resp = http
            .post(format!("{base_url}/api/v1/auth/signup"))
            .json(&serde_json::json!({
                "user_id": user_id,
                "name": display_name,
                "email": email,
                "auth_key": auth_key.as_str(),
                "kdf": kdf,
                "enc_public_key": keyset.enc_public_envelope(),
                "sign_public_key": keyset.sign_public_envelope(),
                "encrypted_keyset": encrypted_keyset,
                "fingerprint": fingerprint,
                "email_code": codigo,
            }))
            .send()
            .await?;
        if resp.status().is_success() {
            break resp.json().await?;
        }
        let (erro, mensagem, _, status) = erro_da_api(resp).await;
        match erro.as_str() {
            "email_code_invalid" => eprintln!("{}", tela::linha(&mensagem)),
            "email_code_expired" | "email_code_exhausted" => {
                eprintln!("{}", tela::linha(&mensagem));
                pedir_codigo_do_email(http, &base_url, email, true).await?;
            }
            _ => {
                return Err(falha(
                    Codigo::da_api(status.as_u16(), &erro, false),
                    tr!("cadastro.falha", mensagem = mensagem),
                ));
            }
        }
    };
    let setup_token = body["setup_token"]
        .as_str()
        .context(t("cadastro.sem_token"))?;

    informar!("{}", tr!("cadastro.criada", email = email));
    let ativado = ligar_autenticador(http, &base_url, setup_token).await?;

    save_session(&StoredCliSession {
        server_url: base_url.clone(),
        email: email.to_string(),
        user_id,
        access_token: ativado.access_token.clone(),
        enc_sk_b64: b64url_encode(keyset.enc_secret_bytes()),
        sign_seed_b64: b64url_encode(keyset.sign_seed_bytes()),
        fingerprint: fingerprint.clone(),
    })?;
    informar!("{}", tr!("conta.fingerprint", fingerprint = fingerprint));
    conferir_codigos(http, &base_url, &ativado.access_token, &ativado.codigos).await?;
    emitir_so_json(
        || json!({ "email": email, "user_id": user_id, "server": base_url, "fingerprint": fingerprint }),
    );
    Ok(())
}

/// Código e mensagem do erro da API (`{"error":{"code","message"}}`), mais o objeto `error` inteiro
/// (`retry_after`, `pending_code`…); sem eles, o status e o corpo.
async fn erro_da_api(
    resp: reqwest::Response,
) -> (String, String, serde_json::Value, reqwest::StatusCode) {
    let status = resp.status();
    let txt = resp.text().await.unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&txt).unwrap_or_default();
    let codigo = v["error"]["code"].as_str().unwrap_or_default().to_string();
    let mensagem = v["error"]["message"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| tr!("api.http", status = status, txt = txt));
    (codigo, mensagem, v["error"].clone(), status)
}

/// Falha de uma resposta de erro da API: a situação vem do `code` do corpo ou, sem ele, do status.
fn falha_http(status: reqwest::StatusCode, corpo: &str, causa: String) -> anyhow::Error {
    let v: serde_json::Value = serde_json::from_str(corpo).unwrap_or_default();
    if let Some(recusa) = recusa_do_plano(status, &v) {
        return recusa;
    }
    let code = v["error"]["code"].as_str().unwrap_or_default();
    falha(Codigo::da_api(status.as_u16(), code, false), causa)
}

/// Recusa por causa do plano de quem é dono do cofre (`plan_limit` e `read_only`): a causa é só a
/// mensagem do servidor, que já vem no idioma da CLI e diz o próximo passo para quem pediu (o dono ou
/// um membro). `None` nas outras respostas e quando o servidor não mandou mensagem.
fn recusa_do_plano(
    status: reqwest::StatusCode,
    corpo: &serde_json::Value,
) -> Option<anyhow::Error> {
    let erro = &corpo["error"];
    let codigo = Codigo::da_api(status.as_u16(), erro["code"].as_str()?, false);
    if !matches!(codigo, Codigo::LimiteDoPlano | Codigo::SoLeitura) {
        return None;
    }
    let mensagem = tela::linha(erro["message"].as_str()?);
    (!mensagem.trim().is_empty()).then(|| falha(codigo, mensagem))
}

/// Grava (cria ou troca) itens num cofre aberto, numa mutação só: ou entram todos, ou nenhum.
/// Devolve o nome e a versão nova de cada um, na ordem recebida.
async fn gravar_itens(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    vault_id: Uuid,
    snap: &EncryptedSnapshot,
    trusted: &TrustedVault,
    itens: &[ItemPayload],
) -> Result<Vec<(String, u32)>> {
    let vk = &trusted.vault_key;
    let dec = &trusted.snapshot;
    let old_manifest = VaultManifest::parse_canonical(&snap.manifest)?;
    let mut upserts = Vec::with_capacity(itens.len());
    let mut novas = Vec::with_capacity(itens.len());
    let mut gravados = Vec::with_capacity(itens.len());
    for payload in itens {
        let nome = &payload.nome;
        let (item_id, next_ver) = match dec.items.iter().find(|i| &i.payload.nome == nome) {
            Some(prev) => (prev.id, prev.version + 1),
            None => (random_uuid_v4()?, 1),
        };
        let (ct, sha) = encrypt_item(vk, vault_id, item_id, next_ver, dec.key_version, payload)?;
        upserts.push(json!({
            "id": item_id,
            "version": next_ver,
            "key_version": dec.key_version,
            "ciphertext": ct,
            "sha256": sha,
        }));
        novas.push(ManifestItemEntry {
            id: item_id,
            sha256: sha,
            version: next_ver,
        });
        gravados.push((nome.clone(), next_ver));
    }
    let mut entries: Vec<ManifestItemEntry> = old_manifest
        .items
        .into_iter()
        .filter(|e| !novas.iter().any(|n| n.id == e.id))
        .collect();
    entries.extend(novas);
    let next_manifest = VaultManifest::new(
        vault_id,
        dec.revision + 1,
        dec.key_version,
        sess.user_id,
        old_manifest.vault_meta_sha256,
        entries,
    )?;
    let (manifest_json, manifest_sig) = next_manifest.sign(keyset)?;

    let resp = http
        .post(format!(
            "{}/api/v1/vaults/{vault_id}/mutations",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .json(&json!({
            "expected_revision": dec.revision,
            "encrypted_meta": null,
            "upserts": upserts,
            "deletes": [],
            "manifest": manifest_json,
            "manifest_sig": manifest_sig,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, txt| {
            tr!("item.falha_gravar", st = st, txt = txt)
        })
        .await);
    }
    record_local_write(
        sess,
        vault_id,
        dec.revision + 1,
        dec.key_version,
        trusted.roster_version(),
    )?;
    Ok(gravados)
}

/// Os motivos, já traduzidos, de uma senha mestra que não passa na política; `None` se passa.
fn senha_fraca(senha: &str, email: &str, nome: &str) -> Option<String> {
    let problemas = check_master_password(senha, email, nome);
    if problemas.is_empty() {
        return None;
    }
    let motivos: Vec<&str> = problemas.iter().map(|p| motivo_senha_fraca(*p)).collect();
    Some(motivos.join(" "))
}

/// O item do cofre aberto com este nome, ou "não encontrado" (7).
fn item_por_nome<'a>(
    dec: &'a coffrebox_core::snapshot::DecryptedSnapshot,
    chave: &str,
) -> Result<&'a coffrebox_core::snapshot::DecryptedItem> {
    dec.items
        .iter()
        .find(|i| i.payload.nome == chave)
        .ok_or_else(|| {
            falha(
                Codigo::NaoEncontrado,
                tr!("item.nao_encontrado", chave = chave),
            )
        })
}

/// Conteúdo de um item para o `run`, o `init` e o `doctor`: texto, ou um item de arquivo, que só é
/// decodificado quando o programa precisa dele (um item danificado não derruba o resto).
#[derive(Clone)]
pub(crate) enum Conteudo {
    Texto(Zeroizing<String>),
    /// Item de arquivo da sessão, como está no cofre.
    Arquivo(ItemPayload),
    /// Item de arquivo já em bytes (pelo SDK, com a credencial de aplicação).
    Bytes(Zeroizing<Vec<u8>>),
    /// Item de arquivo cujos bytes não foram buscados, porque ele está onde arquivo não cabe.
    ArquivoNaoBuscado,
}

impl Conteudo {
    fn do_item(payload: &ItemPayload) -> Self {
        if payload.arquivo.is_some() {
            Self::Arquivo(payload.clone())
        } else {
            Self::Texto(Zeroizing::new(payload.valor.clone()))
        }
    }

    pub(crate) fn e_arquivo(&self) -> bool {
        !matches!(self, Self::Texto(_))
    }

    /// Os bytes para um arquivo do `run`: o texto como está, ou o conteúdo do item de arquivo.
    pub(crate) fn bytes(&self) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            Self::Texto(valor) => Ok(Zeroizing::new(valor.as_bytes().to_vec())),
            Self::Arquivo(payload) => bytes_do_arquivo(payload),
            Self::Bytes(bytes) => Ok(bytes.clone()),
            Self::ArquivoNaoBuscado => Err(falha(Codigo::Interno, t("item.arquivo_nao_buscado"))),
        }
    }
}

/// Os bytes de um item de arquivo; marca que não confere vira um erro que diz como regravar.
fn bytes_do_arquivo(payload: &ItemPayload) -> Result<Zeroizing<Vec<u8>>> {
    payload
        .bytes_do_arquivo()
        .map_err(|_| falha_arquivo_quebrado(&payload.nome))
}

/// Item de arquivo danificado (o conteúdo não confere com o tamanho): a mesma mensagem no `get` e no
/// `export`, com a linha que grava o arquivo de novo.
pub(crate) fn falha_arquivo_quebrado(nome: &str) -> anyhow::Error {
    falha(
        Codigo::Interno,
        tr!(
            "item.arquivo_quebrado",
            chave = nome,
            chave_shell = argumento_de_shell(nome)
        ),
    )
}

/// Um argumento de shell entre aspas simples, para a linha de comando sugerida numa mensagem: o
/// shell não expande nada dentro delas, então o nome de um item gravado por outra pessoa não vira
/// comando quando alguém copia a linha.
fn argumento_de_shell(texto: &str) -> String {
    format!("'{}'", texto.replace('\'', "'\\''"))
}

/// Falha de uma resposta de erro: lê o corpo, e a situação vem do `code` dele ou, sem ele, do status.
async fn falha_da_resposta(
    resp: reqwest::Response,
    causa: impl FnOnce(reqwest::StatusCode, &str) -> String,
) -> anyhow::Error {
    let status = resp.status();
    let corpo = resp.text().await.unwrap_or_default();
    falha_http(status, &corpo, causa(status, &corpo))
}

/// Pede o código do cadastro. Sem envio novo mas com o último código ainda valendo (saiu há menos
/// de 45 s, ou a cota do e-mail acabou antes de ele vencer), segue com ele. No reenvio (o código
/// anterior venceu ou esgotou), espera o intervalo de 45 s e pede de novo.
async fn pedir_codigo_do_email(
    http: &reqwest::Client,
    base_url: &str,
    email: &str,
    reenvio: bool,
) -> Result<()> {
    for tentativa in 0..2 {
        let resp = http
            .post(format!("{base_url}/api/v1/auth/signup/code"))
            .json(&serde_json::json!({ "email": email }))
            .send()
            .await?;
        if resp.status().is_success() {
            if reenvio {
                informar!("{}", tr!("email.reenviado", email = email));
            } else {
                informar!("{}", tr!("email.enviado", email = email));
            }
            let _ = io::stdout().flush();
            return Ok(());
        }
        let (erro, mensagem, detalhes, status) = erro_da_api(resp).await;
        match erro.as_str() {
            "email_code_cooldown" if reenvio && tentativa == 0 => {
                let espera = detalhes["retry_after"].as_u64().unwrap_or(45).min(45);
                eprintln!("{}", tr!("email.esperando", espera = espera));
                tokio::time::sleep(std::time::Duration::from_secs(espera)).await;
            }
            "email_code_cooldown" if !reenvio => {
                informar!("{}", tr!("email.recente", email = email));
                return Ok(());
            }
            // No reenvio o último código já venceu ou esgotou: não adianta mandar usá-lo.
            "email_code_limit" if !reenvio && detalhes["pending_code"] == true => {
                eprintln!("{}", tr!("email.ultimo", mensagem = mensagem));
                return Ok(());
            }
            _ => {
                return Err(falha(
                    Codigo::da_api(status.as_u16(), &erro, false),
                    tr!("email.falha", mensagem = mensagem),
                ));
            }
        }
    }
    Err(falha(Codigo::Indisponivel, t("email.tente_depois")))
}

struct AutenticadorLigado {
    access_token: String,
    user: serde_json::Value,
    /// A lista de códigos de recuperação que a pessoa acabou de ver (falta conferir).
    codigos: Vec<String>,
}

/// Liga o app autenticador com o token restrito (obrigatório) e mostra os códigos de recuperação.
async fn ligar_autenticador(
    http: &reqwest::Client,
    base_url: &str,
    setup_token: &str,
) -> Result<AutenticadorLigado> {
    let setup = http
        .post(format!("{base_url}/api/v1/auth/totp/setup"))
        .bearer_auth(setup_token)
        .json(&serde_json::json!({}))
        .send()
        .await?;
    if !setup.status().is_success() {
        return Err(
            falha_da_resposta(setup, |st, _| tr!("autenticador.preparar", status = st)).await,
        );
    }
    let setup: serde_json::Value = setup.json().await?;

    informar!();
    informar!("{}", t("autenticador.ligar"));
    mostrar_chave_do_autenticador(&setup)?;

    let codigo = read_line_prompt(t("prompt.codigo_app_seis"))?;
    let resp = http
        .post(format!("{base_url}/api/v1/auth/totp/enable"))
        .bearer_auth(setup_token)
        .json(&serde_json::json!({ "code": codigo.trim() }))
        .send()
        .await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        let code =
            serde_json::from_str::<serde_json::Value>(&txt).unwrap_or_default()["error"]["code"]
                .as_str()
                .unwrap_or_default()
                .to_string();
        // Código do app recusado é autenticação recusada, mesmo quando o servidor responde 400/422.
        let codigo = match Codigo::da_api(status.as_u16(), &code, true) {
            Codigo::Uso => Codigo::AutenticacaoRecusada,
            outro => outro,
        };
        return Err(falha(
            codigo,
            tr!("autenticador.codigo_invalido", status = status, txt = txt),
        ));
    }
    let body: serde_json::Value = resp.json().await?;
    let access_token = body["access_token"]
        .as_str()
        .context(t("api.sem_access_token"))?
        .to_string();

    let codigos = mostrar_codigos_de_recuperacao(&body);
    Ok(AutenticadorLigado {
        access_token,
        user: body["user"].clone(),
        codigos,
    })
}

/// Mostra a chave do app autenticador que `totp/setup` devolveu (o segredo só aparece aqui).
fn mostrar_chave_do_autenticador(setup: &serde_json::Value) -> Result<()> {
    let segredo = setup["secret"]
        .as_str()
        .context(t("autenticador.sem_segredo"))?;
    let uri = setup["otpauth_uri"].as_str().unwrap_or_default();
    informar!("{}", t("autenticador.passo_um"));
    informar!("{}", tr!("autenticador.chave", segredo = segredo));
    informar!("{}", tr!("autenticador.passo_dois", uri = uri));
    let _ = io::stdout().flush();
    Ok(())
}

/// Mostra os códigos de recuperação da resposta e devolve a lista.
fn mostrar_codigos_de_recuperacao(body: &serde_json::Value) -> Vec<String> {
    let codigos: Vec<String> = body["recovery_codes"]
        .as_array()
        .map(|l| {
            l.iter()
                .filter_map(|c| c.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    if !codigos.is_empty() {
        informar!();
        informar!("{}", t("codigos.guardar"));
        for c in &codigos {
            informar!("  {}", tela::linha(c));
        }
        informar!("{}", t("codigos.uso"));
        informar!("{}", t("codigos.nao_reaparecem"));
    }
    codigos
}

/// Forma canônica de um código de recuperação digitado (a mesma do servidor), ou `None`.
fn normalizar_codigo_de_recuperacao(texto: &str) -> Option<String> {
    crockford_normalize(texto.trim()).filter(|c| c.len() == 12)
}

/// Resposta do servidor a um código digitado na conferência.
#[derive(Debug, PartialEq, Eq)]
enum Conferencia {
    Conferida,
    ForaDaLista,
    /// Não havia lista por conferir: o servidor nem olhou o código.
    NadaAConferir,
}

/// Confere no servidor um código da lista atual.
async fn conferir_no_servidor(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    codigo: &str,
) -> Result<Conferencia> {
    let resp = http
        .post(format!("{base_url}/api/v1/auth/recovery-codes/confirm"))
        .bearer_auth(token)
        .json(&serde_json::json!({ "code": codigo.trim() }))
        .send()
        .await?;
    if resp.status().is_success() {
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        if body["nothing_to_confirm"] == true {
            return Ok(Conferencia::NadaAConferir);
        }
        return Ok(Conferencia::Conferida);
    }
    let (erro, mensagem, _, status) = erro_da_api(resp).await;
    if erro == "recovery_code_not_in_list" {
        return Ok(Conferencia::ForaDaLista);
    }
    Err(falha(
        Codigo::da_api(status.as_u16(), &erro, false),
        tr!("codigos.falha_conferir", mensagem = mensagem),
    ))
}

/// Pede um código da lista para conferir que ela ficou guardada; até lá, o servidor fecha os
/// cofres em todos os aparelhos. `lista` (a que acabou de aparecer) pega erros de digitação sem ir
/// ao servidor; vazia, só o servidor confere. Linha vazia deixa para depois. Devolve se conferiu;
/// uma falha do servidor (rede, limite de tentativas) vira aviso, porque a sessão ou a conta já
/// existem a esta altura.
async fn conferir_codigos(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    lista: &[String],
) -> Result<bool> {
    informar!();
    informar!("{}", t("codigos.explicacao"));
    let na_lista = |digitado: &str| {
        let d = normalizar_codigo_de_recuperacao(digitado);
        d.is_some()
            && (lista.is_empty()
                || lista
                    .iter()
                    .any(|c| normalizar_codigo_de_recuperacao(c) == d))
    };
    loop {
        let digitado = read_line_prompt(t("prompt.codigo_recuperacao"))?;
        let digitado = digitado.trim();
        if digitado.is_empty() {
            eprintln!("{}", t("codigos.dica"));
            return Ok(false);
        }
        let conferido = if na_lista(digitado) {
            conferir_no_servidor(http, base_url, token, digitado).await
        } else {
            Ok(Conferencia::ForaDaLista)
        };
        match conferido {
            Ok(Conferencia::Conferida) => {
                informar!("{}", t("codigos.conferidos"));
                return Ok(true);
            }
            // Sem lista na tela, nada a conferir é o mesmo que cofres abertos.
            Ok(Conferencia::NadaAConferir) if lista.is_empty() => {
                informar!("{}", t("codigos.ja_conferidos"));
                return Ok(true);
            }
            // A lista que acabou de aparecer pode ter sido substituída por outra, já conferida.
            Ok(Conferencia::NadaAConferir) => {
                eprintln!("{}", t("codigos.outra_lista"));
                return Ok(false);
            }
            Ok(Conferencia::ForaDaLista) => eprintln!("{}", t("codigos.fora_da_lista")),
            Err(e) => {
                eprintln!(
                    "{}",
                    tr_texto!(
                        "codigos.erro_dica",
                        e = erro_para_tela(&e),
                        dica = t("codigos.dica")
                    )
                );
                return Ok(false);
            }
        }
    }
}

/// Depois de entrar: com a lista por conferir, pede um código dela.
async fn conferir_depois_de_entrar(
    http: &reqwest::Client,
    base_url: &str,
    token: &str,
    por_conferir: Option<Vec<String>>,
) -> Result<()> {
    let Some(lista) = por_conferir else {
        return Ok(());
    };
    if lista.is_empty() {
        informar!("{}", t("codigos.pendente"));
    }
    conferir_codigos(http, base_url, token, &lista).await?;
    Ok(())
}

/// O servidor do login: `--server`, `COFFREBOX_URL`, o da sessão anterior ou o padrão. O `bool`
/// diz se foi o padrão, para a CLI avisar qual usou.
fn servidor_do_login(
    opcao: Option<String>,
    ambiente: Option<String>,
    anterior: Option<String>,
) -> (String, bool) {
    let escolhido = opcao
        .or(ambiente.filter(|v| !v.trim().is_empty()))
        .or(anterior);
    let padrao = escolhido.is_none();
    let url = escolhido.unwrap_or_else(|| SERVIDOR_PADRAO.to_string());
    (url.trim().trim_end_matches('/').to_string(), padrao)
}

/// Antes da senha, sempre: quem digita sabe para onde ela vai, inclusive quando o servidor veio de
/// um COFFREBOX_URL herdado ou da sessão anterior.
fn anunciar_servidor(base_url: &str, padrao: bool) {
    let mostrado = tela::linha(base_url);
    if padrao {
        informar!("{}", tr!("login.servidor_padrao", url = mostrado));
    } else {
        informar!("{}", tr!("login.servidor", url = mostrado));
    }
}

async fn cmd_login(
    http: &reqwest::Client,
    server_opt: Option<String>,
    email_opt: Option<String>,
    totp_opt: Option<String>,
    recuperacao_opt: Option<String>,
) -> Result<()> {
    conferir_onde_guardar()?;
    let prev = load_session().ok();
    let (base_url, padrao) = servidor_do_login(
        server_opt,
        std::env::var("COFFREBOX_URL").ok(),
        prev.as_ref().map(|p| p.server_url.clone()),
    );
    anunciar_servidor(&base_url, padrao);

    let email = match email_opt.or_else(|| prev.as_ref().map(|p| p.email.clone())) {
        Some(e) => e,
        None => read_line_prompt(t("prompt.email"))?.trim().to_string(),
    };
    let master_pw = read_secret_prompt(t("prompt.senha"))?;

    let pre_resp = http
        .post(format!("{base_url}/api/v1/auth/prelogin"))
        .json(&serde_json::json!({ "email": email }))
        .send()
        .await?;
    if !pre_resp.status().is_success() {
        return Err(falha_da_resposta(pre_resp, |st, _| tr!("login.prelogin", status = st)).await);
    }
    let pre_json: serde_json::Value = pre_resp.json().await?;
    let user_id: Uuid = serde_json::from_value(pre_json["user_id"].clone())?;
    let kdf: KdfParams = serde_json::from_value(pre_json["kdf"].clone())?;

    let (auth_key, kek) = derive_account_keys(&master_pw, user_id, &kdf)?;

    let mut totp = totp_opt;
    // `por_conferir`: a lista de códigos de recuperação ainda não foi conferida (com os códigos,
    // quando acabaram de aparecer aqui).
    let (access_token, user, por_conferir) = loop {
        let login_resp = http
            .post(format!("{base_url}/api/v1/auth/login"))
            .json(&serde_json::json!({
                "email": email,
                "auth_key": auth_key.as_str(),
                "totp_code": totp,
                "recovery_code": recuperacao_opt,
            }))
            .send()
            .await?;
        let status = login_resp.status();
        let body: serde_json::Value = login_resp.json().await.unwrap_or_default();
        if status.is_success() && body["totp_setup_required"] == true {
            // Conta sem app autenticador (cadastro interrompido ou reset do administrador).
            informar!("{}", t("login.sem_app"));
            let setup_token = body["setup_token"]
                .as_str()
                .context(t("autenticador.sem_token"))?;
            let ativado = ligar_autenticador(http, &base_url, setup_token).await?;
            break (ativado.access_token, ativado.user, Some(ativado.codigos));
        }
        if status.is_success() {
            if let Some(n) = body["recovery_codes_remaining"].as_i64()
                && n <= 3
            {
                eprintln!("{}", tr!("codigos.poucos", n = n));
            }
            let token = body["access_token"]
                .as_str()
                .context(t("api.sem_access_token"))?
                .to_string();
            let por_conferir = (body["recovery_codes_unconfirmed"] == true).then(Vec::new);
            break (token, body["user"].clone(), por_conferir);
        }
        if body["error"]["code"] == "second_factor_required"
            && totp.is_none()
            && recuperacao_opt.is_none()
        {
            totp = Some(read_line_prompt(t("prompt.codigo_app"))?.trim().to_string());
            continue;
        }
        let msg = body["error"]["message"].as_str().unwrap_or("");
        let code = body["error"]["code"].as_str().unwrap_or("");
        return Err(falha(
            Codigo::da_api(status.as_u16(), code, true),
            tr!("login.falha", status = status, msg = msg),
        ));
    };

    let enc_keyset_str = user["encrypted_keyset"]
        .as_str()
        .context(t("api.sem_keyset"))?;
    let keyset = UserKeyset::open(enc_keyset_str, &kek, user_id).map_err(|e| {
        falha(
            Codigo::AutenticacaoRecusada,
            format!("{}: {e}", t("login.decifrar")),
        )
    })?;

    save_session(&StoredCliSession {
        server_url: base_url.clone(),
        email: email.clone(),
        user_id,
        access_token: access_token.clone(),
        enc_sk_b64: b64url_encode(keyset.enc_secret_bytes()),
        sign_seed_b64: b64url_encode(keyset.sign_seed_bytes()),
        fingerprint: keyset.fingerprint(),
    })?;

    informar!("{}", tr!("login.autenticada", email = email));
    conferir_depois_de_entrar(http, &base_url, &access_token, por_conferir).await?;
    emitir_so_json(|| json!({ "email": email, "user_id": user_id, "server": base_url }));
    Ok(())
}

async fn cmd_logout(http: &reqwest::Client, todas: bool) -> Result<()> {
    if let Ok(sess) = load_session() {
        let _ = http
            .post(format!("{}/api/v1/auth/logout", sess.server_url))
            .bearer_auth(&sess.access_token)
            .json(&serde_json::json!({ "all": todas }))
            .send()
            .await;
    }
    clear_session();
    emitir(
        || json!({ "ok": true, "all": todas }),
        || t("login.encerrada").to_string(),
    );
    Ok(())
}

/// Corpo da confirmação das ações sensíveis da conta: a senha mestra de novo (só o `auth_key`
/// derivado sai daqui, como no login) e um segundo fator novo.
async fn reautenticar(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    totp: Option<String>,
    recuperacao: Option<String>,
) -> Result<serde_json::Value> {
    let master_pw = read_secret_prompt(t("prompt.senha"))?;
    let pre_resp = http
        .post(format!("{}/api/v1/auth/prelogin", sess.server_url))
        .json(&serde_json::json!({ "email": sess.email }))
        .send()
        .await?;
    if !pre_resp.status().is_success() {
        return Err(falha_da_resposta(pre_resp, |st, _| tr!("login.prelogin", status = st)).await);
    }
    let pre_json: serde_json::Value = pre_resp.json().await?;
    let user_id: Uuid = serde_json::from_value(pre_json["user_id"].clone())?;
    if user_id != sess.user_id {
        return Err(falha(
            Codigo::Uso,
            tr!("login.outra_conta", email = sess.email),
        ));
    }
    let kdf: KdfParams = serde_json::from_value(pre_json["kdf"].clone())?;
    let (auth_key, _kek) = derive_account_keys(&master_pw, user_id, &kdf)?;

    let mut corpo = serde_json::json!({ "auth_key": auth_key.as_str() });
    match recuperacao {
        Some(codigo) => corpo["recovery_code"] = serde_json::json!(codigo.trim()),
        None => {
            let codigo = match totp {
                Some(c) => c,
                None => read_line_prompt(t("prompt.codigo_app"))?,
            };
            corpo["totp_code"] = serde_json::json!(codigo.trim());
        }
    }
    Ok(corpo)
}

/// Corpo JSON de uma resposta de sucesso (vazio no `204`) ou o erro com a mensagem do servidor.
async fn corpo_ou_erro(resp: reqwest::Response, falha: &str) -> Result<serde_json::Value> {
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    if status.is_success() {
        return Ok(body);
    }
    Err(falha_da_api(falha, status, &body))
}

/// Erro de uma resposta da API: o contexto, o status e a mensagem do servidor. Com a lista de
/// códigos por conferir, também o comando que resolve.
fn falha_da_api(
    falha: &str,
    status: reqwest::StatusCode,
    body: &serde_json::Value,
) -> anyhow::Error {
    if let Some(recusa) = recusa_do_plano(status, body) {
        return recusa;
    }
    let msg = body["error"]["message"].as_str().unwrap_or("");
    let codigo = Codigo::da_api(
        status.as_u16(),
        body["error"]["code"].as_str().unwrap_or(""),
        false,
    );
    if body["error"]["code"] == "recovery_codes_unconfirmed" {
        return crate::falha(
            codigo,
            tr!(
                "api.falha_dica",
                falha = falha,
                status = status,
                msg = msg,
                dica = t("codigos.dica")
            ),
        );
    }
    crate::falha(
        codigo,
        tr!("api.falha", falha = falha, status = status, msg = msg),
    )
}

async fn cmd_conta_codigos(http: &reqwest::Client) -> Result<()> {
    let sess = load_session()?;
    let resp = http
        .get(format!("{}/api/v1/auth/recovery-codes", sess.server_url))
        .bearer_auth(&sess.access_token)
        .send()
        .await?;
    let body = corpo_ou_erro(resp, t("codigos.falha_consultar")).await?;
    let restantes = body["remaining"].as_i64().unwrap_or(0);
    emitir(
        || json!({ "remaining": restantes }),
        || {
            let mut texto = tr!("codigos.restantes", restantes = restantes);
            if restantes <= 3 {
                texto.push('\n');
                texto.push_str(t("codigos.gerar_novos"));
            }
            texto
        },
    );
    Ok(())
}

async fn cmd_conta_novos_codigos(http: &reqwest::Client, totp: Option<String>) -> Result<()> {
    let sess = load_session()?;
    let corpo = reautenticar(http, &sess, totp, None).await?;
    let resp = http
        .post(format!("{}/api/v1/auth/recovery-codes", sess.server_url))
        .bearer_auth(&sess.access_token)
        .json(&corpo)
        .send()
        .await?;
    let body = corpo_ou_erro(resp, t("codigos.falha_gerar")).await?;
    let codigos = mostrar_codigos_de_recuperacao(&body);
    informar!("{}", t("codigos.anteriores"));
    conferir_codigos(http, &sess.server_url, &sess.access_token, &codigos).await?;
    emitir_so_json(|| json!({ "ok": true }));
    Ok(())
}

async fn cmd_conta_conferir_codigos(http: &reqwest::Client) -> Result<()> {
    let sess = load_session()?;
    if !conferir_codigos(http, &sess.server_url, &sess.access_token, &[]).await? {
        return Err(falha(Codigo::Uso, t("codigos.nao_conferidos")));
    }
    emitir_so_json(|| json!({ "ok": true }));
    Ok(())
}

async fn cmd_conta_trocar_autenticador(
    http: &reqwest::Client,
    totp: Option<String>,
    recuperacao: Option<String>,
) -> Result<()> {
    let sess = load_session()?;
    let usou_recuperacao = recuperacao.is_some();
    let corpo = reautenticar(http, &sess, totp, recuperacao).await?;
    let resp = http
        .post(format!("{}/api/v1/auth/totp/setup", sess.server_url))
        .bearer_auth(&sess.access_token)
        .json(&corpo)
        .send()
        .await?;
    let setup = corpo_ou_erro(resp, t("autenticador.preparar_novo")).await?;

    informar!();
    informar!("{}", t("autenticador.ligar_novo"));
    mostrar_chave_do_autenticador(&setup)?;
    informar!("{}", t("autenticador.atual_valido"));

    for tentativa in 1..=3 {
        let codigo = read_line_prompt(t("prompt.codigo_novo"))?;
        if codigo.trim().is_empty() {
            break;
        }
        let resp = http
            .post(format!("{}/api/v1/auth/totp/enable", sess.server_url))
            .bearer_auth(&sess.access_token)
            .json(&serde_json::json!({ "code": codigo.trim() }))
            .send()
            .await?;
        let status = resp.status();
        if status.is_success() {
            informar!("{}", t("autenticador.trocado"));
            if usou_recuperacao {
                informar!("{}", t("codigos.usado"));
            }
            emitir_so_json(|| json!({ "ok": true }));
            return Ok(());
        }
        if status != reqwest::StatusCode::UNPROCESSABLE_ENTITY || tentativa == 3 {
            corpo_ou_erro(resp, t("autenticador.confirmar_novo")).await?;
        }
        eprintln!("{}", t("autenticador.relogio"));
    }
    Err(falha(
        Codigo::AutenticacaoRecusada,
        t("autenticador.nao_confirmado"),
    ))
}

async fn cmd_conta_rotacionar_segredo(http: &reqwest::Client, totp: Option<String>) -> Result<()> {
    let sess = load_session()?;
    let corpo = reautenticar(http, &sess, totp, None).await?;
    let resp = http
        .post(format!(
            "{}/api/v1/auth/account-secret/rotate",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .json(&corpo)
        .send()
        .await?;
    corpo_ou_erro(resp, t("conta.falha_segredo")).await?;
    // Nada a refazer neste aparelho: a CLI guarda as chaves já abertas e o token da sessão, e
    // nenhum dos dois depende do segredo da conta.
    emitir(
        || json!({ "ok": true }),
        || t("conta.segredo_trocado").to_string(),
    );
    Ok(())
}

/// Troca a senha mestra. Os pares de chaves e o token desta sessão não mudam, então nada é
/// refeito neste aparelho; o servidor encerra as outras sessões da conta.
async fn cmd_conta_trocar_senha(http: &reqwest::Client, totp: Option<String>) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;

    let atual = read_secret_prompt(t("prompt.senha_atual"))?;
    let nova = read_secret_prompt(t("prompt.senha_nova"))?;
    let repetida = read_secret_prompt(t("prompt.repetir_senha"))?;
    if nova.as_str() != repetida.as_str() {
        return Err(falha(Codigo::Uso, t("senha.diferentes")));
    }

    // O nome entra na política de senha, como no cadastro.
    let nome = match http
        .get(format!("{}/api/v1/auth/me", sess.server_url))
        .bearer_auth(&sess.access_token)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|me| me["name"].as_str().map(str::to_string))
            .unwrap_or_default(),
        _ => String::new(),
    };
    if let Some(motivos) = senha_fraca(&nova, &sess.email, &nome) {
        return Err(falha(
            Codigo::Uso,
            tr!("senha.nova_fraca", motivos = motivos),
        ));
    }

    informar!("{}", t("senha.irrecuperavel"));
    informar!("{}", t("senha.guardar"));
    let resposta = read_line_prompt(t("prompt.confirmar_senha"))?;
    if resposta.trim() != t("senha.confirmacao") {
        return Err(falha(Codigo::Uso, t("senha.cancelada")));
    }

    let pre_resp = http
        .post(format!("{}/api/v1/auth/prelogin", sess.server_url))
        .json(&serde_json::json!({ "email": sess.email }))
        .send()
        .await?;
    if !pre_resp.status().is_success() {
        return Err(falha_da_resposta(pre_resp, |st, _| tr!("login.prelogin", status = st)).await);
    }
    let pre_json: serde_json::Value = pre_resp.json().await?;
    let user_id: Uuid = serde_json::from_value(pre_json["user_id"].clone())?;
    if user_id != sess.user_id {
        return Err(falha(
            Codigo::Uso,
            tr!("login.outra_conta", email = sess.email),
        ));
    }
    let kdf: KdfParams = serde_json::from_value(pre_json["kdf"].clone())?;
    let (auth_key, _kek) = derive_account_keys(&atual, user_id, &kdf)?;
    let material =
        prepare_password_change(&keyset, user_id, &atual, &nova, &kdf, &sess.email, &nome)
            .map_err(|e| match e {
                PasswordChangeError::SameAsCurrent => falha(Codigo::Uso, t("senha.igual")),
                PasswordChangeError::Weak(problemas) => {
                    let motivos: Vec<&str> =
                        problemas.iter().map(|p| motivo_senha_fraca(*p)).collect();
                    falha(
                        Codigo::Uso,
                        tr!("senha.nova_fraca", motivos = motivos.join(" ")),
                    )
                }
                PasswordChangeError::Core(core) => anyhow::Error::from(core),
            })?;

    let codigo = match totp {
        Some(c) => c,
        None => read_line_prompt(t("prompt.codigo_app"))?,
    };
    let resp = http
        .post(format!("{}/api/v1/auth/password/change", sess.server_url))
        .bearer_auth(&sess.access_token)
        .json(&serde_json::json!({
            "auth_key": auth_key.as_str(),
            "totp_code": codigo.trim(),
            "new_auth_key": material.auth_key.as_str(),
            "new_kdf": material.kdf,
            "new_encrypted_keyset": material.encrypted_keyset,
        }))
        .send()
        .await?;
    let body = corpo_ou_erro(resp, t("senha.falha_trocar")).await?;
    let outras = body["other_sessions_ended"].as_u64().unwrap_or(0);
    emitir(
        || json!({ "ok": true, "other_sessions_ended": outras }),
        || {
            format!(
                "{}\n{}",
                t("senha.trocada"),
                tr!("senha.outras_sessoes", outras = outras)
            )
        },
    );
    Ok(())
}

#[derive(Deserialize)]
struct VaultListEntry {
    vault_id: Uuid,
    kind: String,
    role: String,
    key_version: u32,
    current_revision: u64,
    encrypted_meta: String,
    sealed_vk: String,
    vk_sig: String,
    grantor_sign_public_key: String,
}

async fn fetch_decrypted_vaults(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
) -> Result<Vec<(VaultListEntry, String)>> {
    let resp = http
        .get(format!("{}/api/v1/vaults", sess.server_url))
        .bearer_auth(&sess.access_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body: serde_json::Value = resp.json().await.unwrap_or_default();
        return Err(falha_da_api(t("vault.falha_listar"), status, &body));
    }
    let body: serde_json::Value = resp.json().await?;
    let list: Vec<VaultListEntry> = serde_json::from_value(body["vaults"].clone())?;

    let mut out = Vec::with_capacity(list.len());
    for entry in list {
        let grantor_pk = decode_ed25519_pub(&entry.grantor_sign_public_key)?;
        let vk = open_vault_key(
            &entry.sealed_vk,
            &entry.vk_sig,
            keyset.enc_secret_bytes(),
            &grantor_pk,
            RecipientKind::User,
            entry.vault_id,
            sess.user_id,
            entry.key_version,
        )?;
        let meta = decrypt_vault_meta(
            &vk,
            entry.vault_id,
            entry.key_version,
            &entry.encrypted_meta,
        )?;
        out.push((entry, meta.nome.clone()));
    }
    Ok(out)
}

async fn resolve_vault_id(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    name_or_id: &str,
) -> Result<Uuid> {
    if let Ok(id) = Uuid::parse_str(name_or_id.trim()) {
        return Ok(id);
    }
    let vaults = fetch_decrypted_vaults(http, sess, keyset).await?;
    for (entry, nome) in vaults {
        if nome == name_or_id {
            return Ok(entry.vault_id);
        }
    }
    Err(falha(
        Codigo::NaoEncontrado,
        tr!("vault.nao_encontrado", name_or_id = name_or_id),
    ))
}

async fn fetch_snapshot(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    vault_id: Uuid,
) -> Result<EncryptedSnapshot> {
    let resp = http
        .get(format!(
            "{}/api/v1/vaults/{vault_id}/snapshot",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(
            falha_da_resposta(resp, |st, _| tr!("vault.falha_snapshot", status = st)).await,
        );
    }
    Ok(resp.json().await?)
}

/// Busca o snapshot e o verifica contra a âncora **local** (chave própria ou chave do dono fixada
/// depois da conferência da impressão inteira). Grava o estado atualizado; nunca usa a chave do
/// dono vinda do servidor. Cofre compartilhado ainda não conferido sai com 10, sem ler nem gravar.
async fn open_trusted_vault(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    vault_id: Uuid,
) -> Result<(EncryptedSnapshot, TrustedVault)> {
    abrir_cofre(http, sess, keyset, vault_id, true).await
}

/// Abre o cofre conferindo a cadeia contra o estado de confiança. Com `gravar`, guarda a revisão
/// vista; sem (`coffre doctor`), só confere.
async fn abrir_cofre(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    vault_id: Uuid,
    gravar: bool,
) -> Result<(EncryptedSnapshot, TrustedVault)> {
    let snap = fetch_snapshot(http, sess, vault_id).await?;
    let mut store = load_trust_store(sess.user_id)?;
    let trusted = verify_vault_for_user(&snap, sess.user_id, keyset, store.get(vault_id), None)
        .map_err(|e| explain_trust_error(e, vault_id))?;
    if !gravar {
        return Ok((snap, trusted));
    }
    store.put(trusted.pin.clone());
    save_trust_store(&store)?;
    Ok((snap, trusted))
}

fn explain_trust_error(err: CoreError, vault_id: Uuid) -> anyhow::Error {
    match err {
        CoreError::OwnerKeyChanged { pinned } => contrato::falha_multilinha(
            Codigo::ConfiancaRecusada,
            tr!(
                "confianca.chave_mudou_dica",
                vault_id = vault_id,
                pinned = pinned
            ),
        ),
        CoreError::TrustRequired { .. } => falha(
            Codigo::ConfiancaRecusada,
            tr!("confianca.trancado", vault_id = vault_id),
        ),
        CoreError::RollbackDetected => falha(
            Codigo::ConfiancaRecusada,
            tr!("confianca.rollback", vault_id = vault_id),
        ),
        other => falha(
            Codigo::do_core(&other),
            tr!("confianca.criptografia", vault_id = vault_id, other = other),
        ),
    }
}

/// Registra no estado local uma escrita aceita pelo servidor (a revisão só pode crescer).
fn record_local_write(
    sess: &StoredCliSession,
    vault_id: Uuid,
    revision: u64,
    key_version: u32,
    roster_version: u32,
) -> Result<()> {
    let mut store = load_trust_store(sess.user_id)?;
    if let Some(pin) = store.vaults.get_mut(&vault_id) {
        pin.record_local_write(revision, key_version, roster_version);
        save_trust_store(&store)?;
    }
    Ok(())
}

/// O que o `vault trust` encontrou antes de pedir a impressão.
enum SituacaoDoCofre {
    /// Cofre compartilhado sem fixação neste aparelho.
    Trancado,
    /// A chave do dono mudou depois de fixada.
    ChaveTrocada,
}

async fn cmd_vault_trust(
    http: &reqwest::Client,
    vault_ref: &str,
    impressao: Option<&str>,
) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let snap = fetch_snapshot(http, &sess, vault_id).await?;
    let mut store = load_trust_store(sess.user_id)?;

    let situacao =
        match verify_vault_for_user(&snap, sess.user_id, &keyset, store.get(vault_id), None) {
            Ok(trusted) => {
                conferir_impressao_do_script(&trusted, &sess, &keyset, impressao)?;
                store.put(trusted.pin.clone());
                save_trust_store(&store)?;
                return mostrar_ja_conferido(&trusted, &sess, &keyset, vault_id);
            }
            Err(erro) => situacao_a_conferir(http, &sess, &snap, vault_id, erro).await?,
        };

    let digitada = ler_impressao(impressao, &situacao)?;
    // O core compara o que a pessoa digitou com a impressão apresentada; ela nunca sai do core.
    let trusted = match verify_vault_for_user(
        &snap,
        sess.user_id,
        &keyset,
        store.get(vault_id),
        Some(&digitada),
    ) {
        Ok(trusted) => trusted,
        Err(CoreError::OwnerKeyChanged { .. } | CoreError::TrustRequired { .. }) => {
            return Err(falha(Codigo::ConfiancaRecusada, t("confianca.nao_confere")));
        }
        Err(other) => return Err(explain_trust_error(other, vault_id)),
    };
    store.put(trusted.pin.clone());
    save_trust_store(&store)?;
    mostrar_conferido_agora(&trusted, vault_id, &situacao);
    Ok(())
}

/// Num cofre que já abre, uma impressão passada por script ainda tem de conferir: com a da conta no
/// próprio cofre, com a fixada num compartilhado.
fn conferir_impressao_do_script(
    trusted: &TrustedVault,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    impressao: Option<&str>,
) -> Result<()> {
    let Some(i) = impressao else { return Ok(()) };
    let esperada = if trusted.is_owner(sess.user_id) {
        Some(keyset.fingerprint())
    } else {
        trusted.owner_fingerprint.clone()
    };
    if esperada.is_some_and(|e| fingerprints_match(&e, i)) {
        Ok(())
    } else {
        Err(falha(Codigo::ConfiancaRecusada, t("confianca.nao_confere")))
    }
}

/// O cofre não abriu: diz o que falta conferir, ou devolve o erro quando nenhuma impressão resolve.
async fn situacao_a_conferir(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    snap: &EncryptedSnapshot,
    vault_id: Uuid,
    erro: CoreError,
) -> Result<SituacaoDoCofre> {
    match erro {
        CoreError::TrustRequired { owner_user_id } => {
            eprintln!("{}", tr!("confianca.trancado_trust", vault_id = vault_id));
            if let Some(email) = email_do_dono(http, sess, vault_id, owner_user_id).await {
                eprintln!("{}", tr!("confianca.dono", email = email));
            }
            Ok(SituacaoDoCofre::Trancado)
        }
        // O servidor diz que o cofre agora é seu, mas ele estava fixado com outro dono: nenhuma
        // impressão resolve, então a CLI não pergunta.
        CoreError::OwnerKeyChanged { .. } if snap.owner_user_id == sess.user_id => {
            Err(explain_trust_error(erro, vault_id))
        }
        CoreError::OwnerKeyChanged { pinned } => {
            eprintln!("{}", tr!("confianca.chave_mudou", vault_id = vault_id));
            eprintln!("{}", tr!("confianca.fixada", pinned = pinned));
            Ok(SituacaoDoCofre::ChaveTrocada)
        }
        other => Err(explain_trust_error(other, vault_id)),
    }
}

/// A impressão inteira: a de `--fingerprint` ou a digitada. Vazia é recusada antes do core.
fn ler_impressao(impressao: Option<&str>, situacao: &SituacaoDoCofre) -> Result<String> {
    let digitada = match impressao {
        Some(i) => i.to_string(),
        None => {
            let pergunta = match situacao {
                SituacaoDoCofre::Trancado => "prompt.conferir_dono",
                SituacaoDoCofre::ChaveTrocada => "prompt.confiar",
            };
            eprint!("{}", t(pergunta));
            io::stderr().flush()?;
            let mut linha = String::new();
            io::stdin().lock().read_line(&mut linha)?;
            linha
        }
    };
    if digitada.trim().is_empty() {
        return Err(falha(
            Codigo::ConfiancaRecusada,
            t("confianca.sem_impressao"),
        ));
    }
    Ok(digitada)
}

/// Conferido agora: a impressão fixada já pode aparecer.
fn mostrar_conferido_agora(trusted: &TrustedVault, vault_id: Uuid, situacao: &SituacaoDoCofre) {
    let fingerprint = trusted.owner_fingerprint.as_deref().unwrap_or("-");
    let trocada = matches!(situacao, SituacaoDoCofre::ChaveTrocada);
    emitir(
        || json!({ "vault_id": vault_id, "fingerprint": fingerprint, "changed": trocada, "own": false, "pinned": true }),
        || {
            if trocada {
                tr!(
                    "confianca.nova_chave",
                    vault_id = vault_id,
                    presented = fingerprint
                )
            } else {
                tr!(
                    "confianca.conferido",
                    vault_id = vault_id,
                    fingerprint = fingerprint
                )
            }
        },
    );
}

/// `vault trust` num cofre que já abre: o próprio (mostra a impressão da conta, para mandar a quem
/// vai usar) ou um compartilhado já conferido neste aparelho.
fn mostrar_ja_conferido(
    trusted: &TrustedVault,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    vault_id: Uuid,
) -> Result<()> {
    if trusted.is_owner(sess.user_id) {
        let fingerprint = keyset.fingerprint();
        emitir(
            || json!({ "vault_id": vault_id, "fingerprint": fingerprint, "changed": false, "own": true, "pinned": true }),
            || tr!("confianca.cofre_proprio", fingerprint = fingerprint),
        );
        return Ok(());
    }
    let fingerprint = trusted.owner_fingerprint.as_deref().unwrap_or("-");
    emitir(
        || json!({ "vault_id": vault_id, "fingerprint": fingerprint, "changed": false, "own": false, "pinned": true }),
        || {
            tr!(
                "confianca.mesma_chave",
                vault_id = vault_id,
                fingerprint = fingerprint
            )
        },
    );
    Ok(())
}

/// E-mail do dono segundo o servidor, só para dizer a quem pedir a impressão. Não entra na
/// conferência; se a lista não vier, a CLI segue sem ele.
async fn email_do_dono(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    vault_id: Uuid,
    owner_user_id: Uuid,
) -> Option<String> {
    let resp = http
        .get(format!(
            "{}/api/v1/vaults/{vault_id}/members",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let corpo: serde_json::Value = resp.json().await.ok()?;
    let dono = owner_user_id.to_string();
    corpo["members"]
        .as_array()?
        .iter()
        .find(|m| m["user_id"].as_str() == Some(dono.as_str()))?["email"]
        .as_str()
        .map(str::to_string)
}

async fn cmd_vault_create(http: &reqwest::Client, nome: &str, tipo: VaultKindArg) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = random_uuid_v4()?;
    let vk = VaultKey::generate()?;

    let (encrypted_meta, meta_sha) = encrypt_vault_meta(&vk, vault_id, 1, &VaultMeta::new(nome))?;
    let (owner_sealed_vk, owner_vk_sig) = seal_vault_key(
        &vk,
        &keyset.enc_public_bytes(),
        RecipientKind::User,
        vault_id,
        sess.user_id,
        1,
        &keyset,
    )?;

    let roster = MemberRoster::new(
        vault_id,
        1,
        vec![RosterMember {
            enc_pub: keyset.enc_public_envelope(),
            role: VaultRole::Owner,
            sign_pub: keyset.sign_public_envelope(),
            user_id: sess.user_id,
        }],
    )?;
    let (roster_json, roster_sig) = roster.sign(&keyset)?;

    let manifest = VaultManifest::new(vault_id, 1, 1, sess.user_id, meta_sha, vec![])?;
    let (manifest_json, manifest_sig) = manifest.sign(&keyset)?;

    let resp = http
        .post(format!("{}/api/v1/vaults", sess.server_url))
        .bearer_auth(&sess.access_token)
        .json(&serde_json::json!({
            "vault_id": vault_id,
            "kind": tipo.as_api_str(),
            "encrypted_meta": encrypted_meta,
            "owner_sealed_vk": owner_sealed_vk,
            "owner_vk_sig": owner_vk_sig,
            "manifest": manifest_json,
            "manifest_sig": manifest_sig,
            "member_roster": roster_json,
            "member_roster_sig": roster_sig,
        }))
        .send()
        .await?;

    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, txt| {
            tr!("vault.falha_criar", st = st, txt = txt)
        })
        .await);
    }

    let mut store = load_trust_store(sess.user_id)?;
    store.put(VaultPin {
        vault_id,
        owner_user_id: sess.user_id,
        owner_sign_public_key: keyset.sign_public_envelope(),
        owner_fingerprint: Some(keyset.fingerprint()),
        revision: 1,
        roster_version: 1,
        key_version: 1,
    });
    save_trust_store(&store)?;

    emitir(
        || json!({ "vault_id": vault_id, "name": nome, "type": tipo.as_api_str() }),
        || tr!("vault.criado", nome = nome, vault_id = vault_id),
    );
    Ok(())
}

async fn cmd_vault_ls(http: &reqwest::Client) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vaults = fetch_decrypted_vaults(http, &sess, &keyset).await?;
    // Cofre compartilhado ainda não conferido neste aparelho: o nome aparece, com a marca. A
    // palavra "trancado" fica para a sessão trancada. "Próprio" é o cofre cuja chave foi concedida
    // pela própria chave da conta: a lista já conferiu essa assinatura, que o servidor não forja.
    // Quem barra a leitura continua sendo a conferência no core. Estado de confiança ilegível não
    // derruba a lista; os cofres compartilhados aparecem como não conferidos.
    let store = load_trust_store(sess.user_id).ok();
    let minha_chave = keyset.sign_public_envelope();
    let proprio = |v: &VaultListEntry| v.grantor_sign_public_key == minha_chave;
    let fixado = |v: &VaultListEntry| store.as_ref().and_then(|s| s.get(v.vault_id)).is_some();
    let nao_conferido = |v: &VaultListEntry| !proprio(v) && !fixado(v);

    let dados: Vec<serde_json::Value> = vaults
        .iter()
        .map(|(v, nome)| {
            json!({
                "vault_id": v.vault_id,
                "name": nome,
                "type": v.kind,
                "role": v.role,
                "revision": v.current_revision,
                "key_version": v.key_version,
                "own": proprio(v),
                // Só o que se sabe: a chave do dono está fixada neste aparelho. Fixações feitas pelo
                // primeiro uso silencioso das versões antigas também contam.
                "pinned": fixado(v),
            })
        })
        .collect();
    emitir(
        || json!({ "vaults": dados }),
        || {
            vaults
                .iter()
                .map(|(v, nome)| {
                    let linha = tr!(
                        "vault.linha",
                        id = v.vault_id,
                        nome = nome,
                        tipo = v.kind,
                        papel = v.role,
                        revisao = v.current_revision,
                        versao_chave = v.key_version
                    );
                    if nao_conferido(v) {
                        format!("{linha}\t{}", t("vault.nao_conferido"))
                    } else {
                        linha
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        },
    );
    Ok(())
}

async fn cmd_vault_rm(http: &reqwest::Client, vault_ref: &str) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;

    let resp = http
        .delete(format!("{}/api/v1/vaults/{vault_id}", sess.server_url))
        .bearer_auth(&sess.access_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, _| tr!("vault.falha_remover", status = st)).await);
    }
    emitir(
        || json!({ "vault_id": vault_id, "removed": true }),
        || tr!("vault.removido", vault_id = vault_id),
    );
    Ok(())
}

async fn cmd_item_set(
    http: &reqwest::Client,
    vault_ref: &str,
    chave: &str,
    arquivo: Option<&Path>,
) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    // O arquivo é lido e conferido antes de qualquer rede: grande demais não abre o cofre.
    let payload = match arquivo {
        Some(caminho) => {
            let bytes = ler_arquivo_do_item(caminho)?;
            ItemPayload::new_file(chave, &bytes)?
        }
        None => ItemPayload::new_secret(chave, &**read_secret_value_stdin_or_prompt(chave)?),
    };
    let tamanho = payload.arquivo.map(|a| a.tamanho);
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (snap, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    // Como no `import --overwrite` e na web: texto não vira arquivo, nem arquivo vira texto (um
    // `cat cert.pem | coffre set` sem `--file` apagaria a marca de um certificado).
    if let Some(atual) = trusted
        .snapshot
        .items
        .iter()
        .find(|i| i.payload.nome == chave)
        && atual.payload.arquivo.is_some() != payload.arquivo.is_some()
    {
        let chave_texto = if atual.payload.arquivo.is_some() {
            "item.ja_e_arquivo"
        } else {
            "item.ja_e_texto"
        };
        return Err(falha(
            Codigo::Uso,
            i18n::formatar(
                chave_texto,
                &[
                    ("chave", chave.to_string()),
                    ("cofre", argumento_de_shell(vault_ref)),
                    ("chave_shell", argumento_de_shell(chave)),
                ],
            ),
        ));
    }
    let gravados =
        gravar_itens(http, &sess, &keyset, vault_id, &snap, &trusted, &[payload]).await?;
    let next_ver = gravados[0].1;

    emitir(
        || match tamanho {
            Some(size) => json!({
                "vault_id": vault_id,
                "name": chave,
                "version": next_ver,
                "kind": "file",
                "size": size,
            }),
            None => json!({ "vault_id": vault_id, "name": chave, "version": next_ver }),
        },
        || match tamanho {
            Some(tamanho) => tr!(
                "item.gravado_arquivo",
                chave = chave,
                tamanho = tamanho,
                next_ver = next_ver
            ),
            None => tr!("item.gravado", chave = chave, next_ver = next_ver),
        },
    );
    Ok(())
}

/// O conteúdo do `set --file`: só arquivo comum (segue link), até 64 KiB. Lê no máximo um byte a
/// mais que o limite, então um arquivo que cresce ou um dispositivo sem fim não enche a memória.
fn ler_arquivo_do_item(caminho: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mostrado = caminho.display().to_string();
    let nao_leu = |erro: io::Error| {
        falha(
            importar::codigo_local(&erro),
            tr!("item.arquivo_ler", caminho = mostrado, erro = erro),
        )
    };
    // Conferido antes de abrir: abrir um FIFO para leitura esperaria por quem escreve.
    if !std::fs::metadata(caminho).map_err(nao_leu)?.is_file() {
        return Err(falha(
            Codigo::Uso,
            tr!("item.arquivo_nao_comum", caminho = mostrado),
        ));
    }
    let mut arquivo = std::fs::File::open(caminho).map_err(nao_leu)?;
    // De novo depois de abrir: o caminho pode ter sido trocado no meio.
    let meta = arquivo.metadata().map_err(nao_leu)?;
    if !meta.is_file() {
        return Err(falha(
            Codigo::Uso,
            tr!("item.arquivo_nao_comum", caminho = mostrado),
        ));
    }
    let grande = |tamanho: u64| {
        falha(
            Codigo::Uso,
            tr!(
                "item.arquivo_grande",
                caminho = mostrado,
                tamanho = tamanho,
                maximo = MAX_FILE_BYTES
            ),
        )
    };
    if meta.len() > MAX_FILE_BYTES as u64 {
        return Err(grande(meta.len()));
    }
    importar::ler_limitado(&mut arquivo, MAX_FILE_BYTES)
        .map_err(nao_leu)?
        .ok_or_else(|| grande(MAX_FILE_BYTES as u64 + 1))
}

/// `coffre init` (RF-6): cria o `.coffrebox.toml` da pasta atual. Com `--env`/`--file`, sem
/// perguntas e sem criar item; sem eles, pergunta o cofre, os itens e os nomes, e cria os itens que
/// faltam numa mutação só, com o valor pedido sem eco.
async fn cmd_init(
    http: &reqwest::Client,
    vault: Option<&str>,
    envs: &[String],
    files: &[String],
    yes: bool,
) -> Result<()> {
    let caminho = std::env::current_dir()?.join(projeto::ARQUIVO);
    let pelas_opcoes = !envs.is_empty() || !files.is_empty();
    // Sem seguir link: um `.coffrebox.toml` que é link (mesmo quebrado) também pede confirmação.
    if caminho.symlink_metadata().is_ok() && !yes {
        let mostrado = caminho.display().to_string();
        if pelas_opcoes {
            return Err(falha(Codigo::Uso, tr!("init.existe", caminho = mostrado)));
        }
        if !perguntar_sim(&tr!("init.sobrescrever", caminho = mostrado), false)? {
            return Err(falha(Codigo::Uso, t("init.cancelado")));
        }
    }
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let (mapa, novos) = if pelas_opcoes {
        (
            init_pelas_opcoes(http, &sess, &keyset, vault, envs, files).await?,
            None,
        )
    } else {
        init_perguntando(http, &sess, &keyset, vault).await?
    };
    if mapa.env.is_empty() && mapa.files.is_empty() {
        return Err(falha(Codigo::Uso, t("init.vazio")));
    }
    let texto = projeto::escrever(&mapa);
    if !pelas_opcoes && !yes {
        informar!("{}", t("init.previa"));
        informar!("{texto}");
        let mostrado = caminho.display().to_string();
        if !perguntar_sim(&tr!("init.gravar", caminho = mostrado), true)? {
            return Err(falha(Codigo::Uso, t("init.cancelado")));
        }
    }
    let mut criados = Vec::new();
    if let Some((vault_id, nome_do_cofre, itens)) = novos.filter(|n| !n.2.is_empty()) {
        let (snap, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
        let gravados =
            gravar_itens(http, &sess, &keyset, vault_id, &snap, &trusted, &itens).await?;
        criados = gravados.into_iter().map(|(nome, _)| nome).collect();
        informar!(
            "{}",
            tr!(
                "init.criados",
                cofre = nome_do_cofre,
                itens = criados.join(", ")
            )
        );
    }
    projeto::gravar(&caminho, &texto)?;
    let mostrado = caminho.display().to_string();
    let total = mapa.env.len() + mapa.files.len();
    emitir(
        || {
            let refs = |m: &BTreeMap<String, projeto::Referencia>| {
                m.iter()
                    .map(|(k, v)| (k.clone(), json!(v.to_string())))
                    .collect::<serde_json::Map<_, _>>()
            };
            json!({
                "path": mostrado,
                "env": refs(&mapa.env),
                "files": refs(&mapa.files),
                "created_items": criados,
            })
        },
        || {
            if total == 1 {
                tr!("init.gravado_uma", caminho = mostrado)
            } else {
                tr!("init.gravado", caminho = mostrado, n = total)
            }
        },
    );
    Ok(())
}

/// O mapa a partir de `--env`/`--file`. Todo item tem de existir: sem perguntas, nada é criado.
async fn init_pelas_opcoes(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    vault: Option<&str>,
    envs: &[String],
    files: &[String],
) -> Result<projeto::Projeto> {
    let mut mapa = projeto::Projeto::default();
    for (opcao, valores, destino, nome_basta) in [
        ("--env", envs, &mut mapa.env, true),
        ("--file", files, &mut mapa.files, false),
    ] {
        for valor in valores {
            let (nome, referencia) = opcao_de_mapa(valor, opcao, nome_basta, vault)?;
            destino.insert(nome, referencia);
        }
    }
    if let Some(nome) = mapa.env.keys().find(|n| mapa.files.contains_key(*n)) {
        return Err(falha(
            Codigo::Uso,
            tr!("projeto.duplicado", caminho = projeto::ARQUIVO, nome = nome),
        ));
    }
    let (valores, faltando) = valores_das_referencias(
        http,
        sess,
        keyset,
        mapa.env.values().chain(mapa.files.values()),
        true,
    )
    .await?;
    if !faltando.is_empty() {
        return Err(falha(
            Codigo::NaoEncontrado,
            tr!("init.faltando", itens = faltando.join(", ")),
        ));
    }
    let arquivos_no_env: Vec<String> = mapa
        .env
        .values()
        .filter(|r| valores.get(*r).is_some_and(Conteudo::e_arquivo))
        .map(|r| r.to_string())
        .collect();
    if !arquivos_no_env.is_empty() {
        return Err(falha(
            Codigo::Uso,
            tr!("init.arquivo_no_env", itens = arquivos_no_env.join(", ")),
        ));
    }
    Ok(mapa)
}

/// Uma opção `--env`/`--file` do `init` e do `run`: `NOME=cofre/item`, `NOME=item` (item do cofre
/// `padrao`) ou, quando `nome_basta`, só `NOME` (o item tem o nome da variável).
fn opcao_de_mapa(
    valor: &str,
    opcao: &str,
    nome_basta: bool,
    padrao: Option<&str>,
) -> Result<(String, projeto::Referencia)> {
    let invalida = || {
        falha(
            Codigo::Uso,
            tr!("projeto.opcao_invalida", valor = valor, opcao = opcao),
        )
    };
    let (nome, item) = match valor.split_once('=') {
        Some((nome, item)) => (nome, item),
        None if nome_basta => (valor, valor),
        None => return Err(invalida()),
    };
    if !projeto::nome_valido(nome) {
        return Err(falha(
            Codigo::Uso,
            tr!("projeto.variavel_invalida", nome = nome),
        ));
    }
    let referencia = if item.contains('/') {
        projeto::Referencia::da_forma_curta(item).ok_or_else(invalida)?
    } else if item.is_empty() {
        return Err(invalida());
    } else {
        projeto::Referencia {
            cofre: padrao
                .ok_or_else(|| falha(Codigo::Uso, t("projeto.sem_vault")))?
                .to_string(),
            item: item.to_string(),
        }
    };
    Ok((nome.to_string(), referencia))
}

/// Conteúdo das referências, abrindo cada cofre citado uma vez. As que não existem voltam à parte
/// (`cofre/item`, em ordem e sem repetição) para o erro listar todas de uma vez. `gravar` é o de
/// `abrir_cofre`.
async fn valores_das_referencias<'a>(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    referencias: impl IntoIterator<Item = &'a projeto::Referencia>,
    gravar: bool,
) -> Result<(BTreeMap<projeto::Referencia, Conteudo>, Vec<String>)> {
    let mut por_cofre: BTreeMap<&str, Vec<&'a projeto::Referencia>> = BTreeMap::new();
    for r in referencias {
        por_cofre.entry(&r.cofre).or_default().push(r);
    }
    let mut valores = BTreeMap::new();
    let mut faltando = Vec::new();
    for (cofre, refs) in por_cofre {
        let vault_id = resolve_vault_id(http, sess, keyset, cofre).await?;
        let (_, trusted) = abrir_cofre(http, sess, keyset, vault_id, gravar).await?;
        for r in refs {
            match trusted
                .snapshot
                .items
                .iter()
                .find(|i| i.payload.nome == r.item)
            {
                Some(i) => {
                    valores.insert(r.clone(), Conteudo::do_item(&i.payload));
                }
                None => faltando.push(r.to_string()),
            }
        }
    }
    faltando.sort();
    faltando.dedup();
    Ok((valores, faltando))
}

/// Itens novos do `init` interativo: o cofre (id e nome) e os itens a criar.
type ItensNovos = (Uuid, String, Vec<ItemPayload>);

/// O mapa perguntando: cofre, itens (por número ou nome; nome novo cria o item) e o nome da
/// variável quando o do item não serve.
async fn init_perguntando(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    vault: Option<&str>,
) -> Result<(projeto::Projeto, Option<ItensNovos>)> {
    let (vault_id, nome_do_cofre) = match vault {
        Some(v) => (
            resolve_vault_id(http, sess, keyset, v).await?,
            v.to_string(),
        ),
        None => escolher_cofre(http, sess, keyset).await?,
    };
    let (_, trusted) = open_trusted_vault(http, sess, keyset, vault_id).await?;
    let arquivos: BTreeSet<&str> = trusted
        .snapshot
        .items
        .iter()
        .filter(|i| i.payload.arquivo.is_some())
        .map(|i| i.payload.nome.as_str())
        .collect();
    let mut nomes: Vec<&str> = trusted
        .snapshot
        .items
        .iter()
        .map(|i| i.payload.nome.as_str())
        .collect();
    nomes.sort_unstable();
    mostrar_itens(&nome_do_cofre, &nomes);
    let resposta = read_line_prompt(t("init.escolher_itens"))?;
    let mut mapa = projeto::Projeto::default();
    let mut novos = Vec::new();
    let mut escolhidos = BTreeSet::new();
    for token in resposta.split([' ', ',']).filter(|t| !t.is_empty()) {
        let (item, novo) = item_escolhido(token, &nomes)?;
        // Repetido na resposta: entra uma vez só (e o valor de um item novo é pedido uma vez).
        if !escolhidos.insert(item.clone()) {
            continue;
        }
        if novo {
            informar!("{}", tr!("init.criar", nome = item, cofre = nome_do_cofre));
            let valor = read_secret_prompt(&tr!("prompt.valor", chave = item))?;
            novos.push(ItemPayload::new_secret(&item, &*valor));
        }
        // Um item de arquivo chega ao programa como arquivo: a variável recebe o caminho.
        let variavel = nome_da_variavel(&item)?;
        if mapa.env.contains_key(&variavel) || mapa.files.contains_key(&variavel) {
            return Err(falha(
                Codigo::Uso,
                tr!(
                    "projeto.duplicado",
                    caminho = projeto::ARQUIVO,
                    nome = variavel
                ),
            ));
        }
        let destino = if arquivos.contains(item.as_str()) {
            &mut mapa.files
        } else {
            &mut mapa.env
        };
        destino.insert(
            variavel,
            projeto::Referencia {
                cofre: nome_do_cofre.clone(),
                item,
            },
        );
    }
    Ok((mapa, Some((vault_id, nome_do_cofre, novos))))
}

/// O cofre do projeto, pela lista dos cofres da conta (número ou nome).
async fn escolher_cofre(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
) -> Result<(Uuid, String)> {
    let cofres = fetch_decrypted_vaults(http, sess, keyset).await?;
    if cofres.is_empty() {
        // Conta nova: sem isto, a pergunta viria com a lista vazia.
        return Err(falha(Codigo::NaoEncontrado, t("init.sem_cofres")));
    }
    informar!("{}", t("init.cofres"));
    for (i, (_, nome)) in cofres.iter().enumerate() {
        informar!("{}", tr!("init.linha", n = i + 1, nome = nome));
    }
    let escolha = read_line_prompt(t("init.escolher_cofre"))?;
    let escolha = escolha.trim();
    let achado = escolha
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| cofres.get(i))
        .or_else(|| cofres.iter().find(|(_, nome)| nome == escolha))
        .ok_or_else(|| {
            falha(
                Codigo::NaoEncontrado,
                tr!("init.cofre_invalido", escolha = escolha),
            )
        })?;
    Ok((achado.0.vault_id, achado.1.clone()))
}

fn mostrar_itens(nome_do_cofre: &str, nomes: &[&str]) {
    if nomes.is_empty() {
        informar!("{}", tr!("init.sem_itens", cofre = nome_do_cofre));
        return;
    }
    informar!("{}", tr!("init.itens", cofre = nome_do_cofre));
    for (i, nome) in nomes.iter().enumerate() {
        informar!("{}", tr!("init.linha", n = i + 1, nome = nome));
    }
}

/// O item de uma resposta do `init` e se ele é novo: número da lista, nome existente ou nome novo.
/// Um número fora da lista é engano de digitação, não o nome de um item novo.
fn item_escolhido(token: &str, nomes: &[&str]) -> Result<(String, bool)> {
    let existente = token
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .and_then(|i| nomes.get(i))
        .or_else(|| nomes.iter().find(|n| **n == token));
    match existente {
        Some(nome) => Ok((nome.to_string(), false)),
        None if token.bytes().all(|b| b.is_ascii_digit()) => Err(falha(
            Codigo::Uso,
            tr!("init.numero_invalido", numero = token, total = nomes.len()),
        )),
        None => Ok((token.to_string(), true)),
    }
}

/// O nome da variável: o do item quando serve; senão, perguntado (até três tentativas).
fn nome_da_variavel(item: &str) -> Result<String> {
    let mut variavel = item.to_string();
    let mut tentativas = 0;
    while !projeto::nome_valido(&variavel) {
        tentativas += 1;
        if tentativas > 3 {
            return Err(falha(
                Codigo::Uso,
                tr!("projeto.variavel_invalida", nome = variavel),
            ));
        }
        variavel = read_line_prompt(&tr!("init.nome_variavel", item = item))?
            .trim()
            .to_string();
    }
    Ok(variavel)
}

/// Pergunta sim ou não (pt e en); resposta vazia fica com o padrão.
fn perguntar_sim(pergunta: &str, padrao: bool) -> Result<bool> {
    let resposta = read_line_prompt(pergunta)?.trim().to_lowercase();
    Ok(match resposta.as_str() {
        "" => padrao,
        "s" | "sim" | "y" | "yes" => true,
        _ => false,
    })
}

/// `get --out`: o arquivo que recebe o conteúdo e se pode substituir um que já existe.
struct SaidaDoGet {
    caminho: PathBuf,
    force: bool,
}

async fn cmd_item_get(
    http: &reqwest::Client,
    vault_ref: &str,
    chave: &str,
    reveal: bool,
    saida: Option<SaidaDoGet>,
) -> Result<()> {
    let terminal = io::stdout().is_terminal();
    match &saida {
        Some(saida) => conferir_saida(saida)?,
        None => exigir_terminal(reveal, terminal)?,
    }
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    let dec = &trusted.snapshot;

    let item = item_por_nome(dec, chave)?;
    let payload = &item.payload;
    if let Some(saida) = saida {
        let bytes = Conteudo::do_item(payload).bytes()?;
        gravar_saida(&saida, &bytes)?;
        let mostrado = saida.caminho.display().to_string();
        emitir(
            || json!({ "name": payload.nome, "path": mostrado, "size": bytes.len() }),
            || {
                tr!(
                    "item.saida_gravada",
                    chave = payload.nome,
                    caminho = mostrado,
                    tamanho = bytes.len()
                )
            },
        );
        return Ok(());
    }
    if payload.arquivo.is_none() {
        emitir(
            || json!({ "name": payload.nome, "value": payload.valor }),
            || valor_para_saida(&payload.valor, terminal).into_owned(),
        );
        return Ok(());
    }
    let bytes = bytes_do_arquivo(payload)?;
    if contrato::json() {
        // O JSON não leva bytes crus: o conteúdo vai no base64 padrão que o item já guarda.
        emitir_so_json(|| {
            json!({
                "name": payload.nome,
                "kind": "file",
                "size": bytes.len(),
                "content_base64": payload.valor,
            })
        });
        return Ok(());
    }
    // Bytes crus num terminal podem trazer sequências de controle gravadas por um membro do cofre.
    if terminal {
        return Err(falha(
            Codigo::Uso,
            tr!("item.arquivo_no_terminal", chave = payload.nome),
        ));
    }
    let mut out = io::stdout().lock();
    out.write_all(&bytes)?;
    out.flush()?;
    Ok(())
}

/// O destino do `get --out`, conferido antes de ir ao servidor: precisa de nome de arquivo e de
/// uma pasta que existe, e, sem `--force`, de um caminho livre. A gravação confere de novo.
fn conferir_saida(saida: &SaidaDoGet) -> Result<()> {
    let destino = &saida.caminho;
    let mostrado = destino.display().to_string();
    if destino.file_name().is_none() {
        return Err(falha(
            Codigo::Uso,
            tr!("item.saida_invalida", caminho = mostrado),
        ));
    }
    let pasta = destino
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !pasta.is_dir() {
        return Err(falha(
            Codigo::Uso,
            tr!("item.saida_sem_pasta", caminho = mostrado),
        ));
    }
    if !saida.force && destino.symlink_metadata().is_ok() {
        return Err(falha(
            Codigo::Uso,
            tr!("item.saida_existe", caminho = mostrado),
        ));
    }
    Ok(())
}

/// Grava o conteúdo do `get --out` só para o dono (0600). Sem `--force`, recusa um caminho que já
/// existe (mesmo link quebrado); com ele, grava num arquivo novo ao lado e troca pelo nome, então
/// um link no destino é substituído, não seguido.
fn gravar_saida(saida: &SaidaDoGet, bytes: &[u8]) -> Result<()> {
    let destino = &saida.caminho;
    let mostrado = destino.display().to_string();
    // A pasta sumiu entre a conferência e a gravação: problema do caminho pedido (2), não do item.
    let falhou = |erro: io::Error| {
        let codigo = match erro.kind() {
            io::ErrorKind::NotFound => Codigo::Uso,
            _ => importar::codigo_local(&erro),
        };
        falha(
            codigo,
            tr!("item.saida_falhou", caminho = mostrado, erro = erro),
        )
    };
    let novo = |caminho: &Path| {
        let mut opcoes = std::fs::OpenOptions::new();
        opcoes.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opcoes.mode(0o600);
        }
        opcoes.open(caminho)
    };
    let escrever = |caminho: &Path| -> io::Result<()> {
        let mut arquivo = novo(caminho)?;
        let resultado = arquivo.write_all(bytes).and_then(|()| arquivo.sync_all());
        if resultado.is_err() {
            let _ = std::fs::remove_file(caminho);
        }
        resultado
    };
    if !saida.force {
        return escrever(destino).map_err(|erro| {
            if erro.kind() == io::ErrorKind::AlreadyExists {
                falha(Codigo::Uso, tr!("item.saida_existe", caminho = mostrado))
            } else {
                falhou(erro)
            }
        });
    }
    let nome = destino
        .file_name()
        .ok_or_else(|| falha(Codigo::Uso, tr!("item.saida_invalida", caminho = mostrado)))?;
    let temporario = destino.with_file_name(format!(
        ".{}.coffre-{}",
        nome.to_string_lossy(),
        random_uuid_v4()?.simple()
    ));
    escrever(&temporario).map_err(falhou)?;
    std::fs::rename(&temporario, destino).map_err(|erro| {
        let _ = std::fs::remove_file(&temporario);
        falhou(erro)
    })
}

async fn cmd_item_ls(http: &reqwest::Client, vault_ref: &str) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    let dec = &trusted.snapshot;

    let mut itens: Vec<&coffrebox_core::snapshot::DecryptedItem> = dec.items.iter().collect();
    itens.sort_by(|a, b| a.payload.nome.cmp(&b.payload.nome));
    let dados: Vec<serde_json::Value> = itens
        .iter()
        .map(|i| {
            let mut dado = json!({
                "name": i.payload.nome,
                "version": i.version,
                "kind": tipo_no_json(&i.payload),
            });
            if let Some(arquivo) = i.payload.arquivo {
                dado["size"] = json!(arquivo.tamanho);
            }
            dado
        })
        .collect();
    emitir(
        || json!({ "vault_id": vault_id, "items": dados }),
        || {
            itens
                .iter()
                .map(|i| {
                    let linha = format!("{}\tv{}", tela::linha(&i.payload.nome), i.version);
                    match i.payload.arquivo {
                        Some(a) => {
                            format!("{linha}\t{}", tr!("item.ls_arquivo", tamanho = a.tamanho))
                        }
                        None => linha,
                    }
                })
                .collect::<Vec<_>>()
                .join("\n")
        },
    );
    Ok(())
}

/// O tipo do item no `--json` (contrato público, em inglês).
fn tipo_no_json(payload: &ItemPayload) -> &'static str {
    if payload.arquivo.is_some() {
        return "file";
    }
    match payload.tipo {
        ItemKind::Segredo => "secret",
        ItemKind::Login => "login",
        ItemKind::Nota => "note",
    }
}

async fn cmd_item_rm(http: &reqwest::Client, vault_ref: &str, chave: &str) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (snap, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    let dec = &trusted.snapshot;
    let old_manifest = VaultManifest::parse_canonical(&snap.manifest)?;

    let target = item_por_nome(dec, chave)?;

    let entries: Vec<ManifestItemEntry> = old_manifest
        .items
        .into_iter()
        .filter(|e| e.id != target.id)
        .collect();
    let next_manifest = VaultManifest::new(
        vault_id,
        dec.revision + 1,
        dec.key_version,
        sess.user_id,
        old_manifest.vault_meta_sha256,
        entries,
    )?;
    let (manifest_json, manifest_sig) = next_manifest.sign(&keyset)?;

    let resp = http
        .post(format!(
            "{}/api/v1/vaults/{vault_id}/mutations",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .json(&serde_json::json!({
            "expected_revision": dec.revision,
            "encrypted_meta": null,
            "upserts": [],
            "deletes": [target.id],
            "manifest": manifest_json,
            "manifest_sig": manifest_sig,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, _| tr!("item.falha_remover", status = st)).await);
    }
    record_local_write(
        &sess,
        vault_id,
        dec.revision + 1,
        dec.key_version,
        trusted.roster_version(),
    )?;
    emitir(
        || json!({ "name": chave, "removed": true }),
        || tr!("item.removido", chave = chave),
    );
    Ok(())
}

async fn cmd_item_history(http: &reqwest::Client, vault_ref: &str, chave: &str) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    let vk = &trusted.vault_key;
    let dec = &trusted.snapshot;

    let target = item_por_nome(dec, chave)?;

    let resp = http
        .get(format!(
            "{}/api/v1/vaults/{vault_id}/items/{}/versions",
            sess.server_url, target.id
        ))
        .bearer_auth(&sess.access_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(
            falha_da_resposta(resp, |st, _| tr!("item.falha_historico", status = st)).await,
        );
    }
    let body: serde_json::Value = resp.json().await?;
    let mut versoes = Vec::new();
    for v in body["versions"].as_array().into_iter().flatten() {
        let ver = v["version"].as_u64().unwrap_or(0) as u32;
        let kv = v["key_version"].as_u64().unwrap_or(0) as u32;
        let created = v["created_at"].as_str().unwrap_or("-").to_string();
        let status = if kv == dec.key_version {
            let ct = v["ciphertext"].as_str().unwrap_or("");
            if decrypt_item(vk, vault_id, target.id, ver, kv, ct).is_ok() {
                "verified"
            } else {
                "invalid"
            }
        } else {
            "previous_key"
        };
        versoes.push((ver, kv, created, status));
    }
    let dados: Vec<serde_json::Value> = versoes
        .iter()
        .map(|(ver, kv, created, status)| {
            json!({ "version": ver, "key_version": kv, "created_at": created, "status": status })
        })
        .collect();
    emitir(
        || json!({ "name": chave, "versions": dados }),
        || {
            versoes
                .iter()
                .map(|(ver, kv, created, status)| {
                    let texto = match *status {
                        "verified" => t("item.verificado"),
                        "invalid" => t("item.invalido"),
                        _ => t("item.chave_anterior"),
                    };
                    format!("v{ver}\tkv={kv}\t{}\t({texto})", tela::linha(created))
                })
                .collect::<Vec<_>>()
                .join("\n")
        },
    );
    Ok(())
}

/// `--expires` em dias, ou a recusa com código de uso.
fn dias_de_validade(expires: Option<&str>) -> Result<Option<u32>> {
    expires
        .map(|texto| {
            credencial::dias_do_expires(texto).ok_or_else(|| {
                falha(
                    Codigo::Uso,
                    tr!("app.expires_invalido", valor = tela::linha(texto)),
                )
            })
        })
        .transpose()
}

/// Credencial nova para o cofre: chaves geradas aqui, VK selada para ela e a lista assinada com
/// ela. Devolve o corpo do pedido (criação ou troca), as credenciais e a versão da lista.
fn credencial_nova(
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    trusted: &TrustedVault,
    vault_id: Uuid,
    nome: &str,
) -> Result<(serde_json::Value, AppCredentials, u32)> {
    let vk = &trusted.vault_key;
    let dec = &trusted.snapshot;
    let app_id = random_uuid_v4()?;
    // A âncora do token é a chave do dono verificada localmente, nunca a que veio do servidor.
    let creds = AppCredentials::generate(app_id, trusted.owner_sign_public_key)?;
    let (sealed_vk, vk_sig) = seal_vault_key(
        vk,
        &creds.enc_public_bytes(),
        RecipientKind::App,
        vault_id,
        app_id,
        dec.key_version,
        keyset,
    )?;
    // A aplicação entra na lista assinada: nas rotações, só quem está nela recebe a nova VK.
    let roster = trusted.roster_with_app(
        sess.user_id,
        keyset,
        RosterApp {
            app_id,
            enc_pub: creds.enc_public_envelope(),
            sign_pub: creds.sign_public_envelope(),
        },
    )?;
    let (roster_json, roster_sig) = roster.sign(keyset)?;
    let corpo = serde_json::json!({
        "app_id": app_id,
        "name": nome,
        "enc_public_key": creds.enc_public_envelope(),
        "sign_public_key": creds.sign_public_envelope(),
        "sealed_vk": sealed_vk,
        "vk_sig": vk_sig,
        "key_version": dec.key_version,
        "member_roster": roster_json,
        "member_roster_sig": roster_sig,
    });
    Ok((corpo, creds, roster.roster_version))
}

async fn cmd_app_create(
    http: &reqwest::Client,
    vault_ref: &str,
    nome: &str,
    expires: Option<&str>,
) -> Result<()> {
    let dias = dias_de_validade(expires)?;
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    require_owner(&trusted, &sess, t("acao.registrar_apps"))?;
    let dec = &trusted.snapshot;
    let (mut corpo, creds, roster_version) =
        credencial_nova(&sess, &keyset, &trusted, vault_id, nome)?;
    if let Some(dias) = dias {
        corpo["expires_in_days"] = json!(dias);
    }
    let app_id = creds.app_id();

    let resp = http
        .post(format!("{}/api/v1/vaults/{vault_id}/apps", sess.server_url))
        .bearer_auth(&sess.access_token)
        .json(&corpo)
        .send()
        .await?;

    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, txt| {
            tr!("app.falha_registrar", st = st, txt = txt)
        })
        .await);
    }
    // O servidor já gravou: daqui em diante nada pode impedir que o token novo saia.
    let resposta = resposta_da_gravacao(resp).await;
    sem_perder_o_token(record_local_write(
        &sess,
        vault_id,
        dec.revision,
        dec.key_version,
        roster_version,
    ));

    let tok = creds.to_token();
    let vence = credencial::data(&resposta["expires_at"]);
    eprintln!("{}", tr!("app.criada", nome = nome, app_id = app_id));
    if let Some(vence) = vence {
        eprintln!("{}", tr!("app.vale_ate", data = credencial::local(vence)));
    }
    emitir(
        || json!({ "app_id": app_id, "name": nome, "token": *tok, "expires_at": resposta["expires_at"] }),
        || tok.to_string(),
    );
    Ok(())
}

/// Depois que o servidor gravou a credencial: a resposta, avisando se não deu para lê-la (a
/// validade some da saída, mas a credencial vale).
async fn resposta_da_gravacao(resp: reqwest::Response) -> serde_json::Value {
    match resp.json::<serde_json::Value>().await {
        Ok(v) => v,
        Err(_) => {
            eprintln!("{}", t("app.resposta_ilegivel"));
            serde_json::Value::Null
        }
    }
}

/// Uma falha local depois do commit no servidor vira aviso: o token novo já vale e, se não saísse,
/// estaria perdido (na troca, com a janela da antiga correndo).
fn sem_perder_o_token(r: Result<()>) {
    if let Err(erro) = r {
        eprintln!("{}", tr!("app.aviso_estado_local", erro = erro));
    }
}

/// A credencial de nome (ou id) dado que pode ser trocada: não revogada e sem troca em andamento.
/// Vencida também (decisão do dono, 08/12/2026): a nova pega o nome.
fn credencial_a_trocar(apps: &serde_json::Value, nome_ou_id: &str) -> Option<(Uuid, String)> {
    let agora = chrono::Utc::now();
    apps["apps"].as_array()?.iter().find_map(|a| {
        let alvo =
            a["app_id"].as_str() == Some(nome_ou_id) || a["name"].as_str() == Some(nome_ou_id);
        let ativa = matches!(
            credencial::Estado::da_lista(a, agora),
            credencial::Estado::Ativa { .. }
                | credencial::Estado::SemValidade
                | credencial::Estado::Vencida
        );
        if !(alvo && ativa) {
            return None;
        }
        let id = serde_json::from_value(a["app_id"].clone()).ok()?;
        Some((id, a["name"].as_str()?.to_string()))
    })
}

/// `app rotate` (RF-14): credencial nova com o mesmo nome e validade nova; a antiga vale até o fim
/// da janela e então o servidor a recusa. Não troca a chave do cofre: credencial vazada é
/// `app revoke`.
async fn cmd_app_rotate(
    http: &reqwest::Client,
    vault_ref: &str,
    nome_ou_id: &str,
    grace: Option<&str>,
    expires: Option<&str>,
) -> Result<()> {
    let dias = dias_de_validade(expires)?;
    let horas = grace
        .map(|texto| {
            credencial::horas_do_grace(texto).ok_or_else(|| {
                falha(
                    Codigo::Uso,
                    tr!("app.grace_invalido", valor = tela::linha(texto)),
                )
            })
        })
        .transpose()?;
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    require_owner(&trusted, &sess, t("acao.trocar_apps"))?;

    let resp = http
        .get(format!("{}/api/v1/vaults/{vault_id}/apps", sess.server_url))
        .bearer_auth(&sess.access_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, _| tr!("app.falha_listar", status = st)).await);
    }
    let apps: serde_json::Value = resp.json().await?;
    let (antiga, nome_da_antiga) = credencial_a_trocar(&apps, nome_ou_id).ok_or_else(|| {
        falha(
            Codigo::NaoEncontrado,
            tr!(
                "app.nao_encontrada_para_trocar",
                nome_ou_id = tela::linha(nome_ou_id)
            ),
        )
    })?;

    let dec = &trusted.snapshot;
    let (mut corpo, creds, roster_version) =
        credencial_nova(&sess, &keyset, &trusted, vault_id, &nome_da_antiga)?;
    if let Some(dias) = dias {
        corpo["expires_in_days"] = json!(dias);
    }
    if let Some(horas) = horas {
        corpo["grace_hours"] = json!(horas);
    }
    let resp = http
        .post(format!(
            "{}/api/v1/vaults/{vault_id}/apps/{antiga}/rotate",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .json(&corpo)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(
            falha_da_resposta(resp, |st, txt| tr!("app.falha_trocar", st = st, txt = txt)).await,
        );
    }
    // O servidor já gravou: daqui em diante nada pode impedir que o token novo saia.
    let resposta = resposta_da_gravacao(resp).await;
    sem_perder_o_token(record_local_write(
        &sess,
        vault_id,
        dec.revision,
        dec.key_version,
        roster_version,
    ));

    let nome = resposta["name"]
        .as_str()
        .unwrap_or(&nome_da_antiga)
        .to_string();
    let tok = creds.to_token();
    eprintln!(
        "{}",
        tr!(
            "app.trocada",
            nome = tela::linha(&nome),
            app_id = creds.app_id()
        )
    );
    match credencial::data(&resposta["previous"]["retires_at"]) {
        // A antiga já tinha vencido: a janela não passa do vencimento, e ela não vale mais.
        Some(ate) if ate <= chrono::Utc::now() => eprintln!("{}", t("app.antiga_ja_nao_vale")),
        Some(ate) => eprintln!(
            "{}",
            tr!("app.antiga_vale_ate", data = credencial::local(ate))
        ),
        None => {}
    }
    eprintln!("{}", t("app.vazou_use_revoke"));
    emitir(
        || {
            json!({
                "app_id": creds.app_id(),
                "name": nome,
                "token": *tok,
                "expires_at": resposta["expires_at"],
                "previous": resposta["previous"],
            })
        },
        || tok.to_string(),
    );
    Ok(())
}

/// Alterações na lista de membros e aplicações exigem a chave do dono, que é quem a assina.
fn require_owner(trusted: &TrustedVault, sess: &StoredCliSession, acao: &str) -> Result<()> {
    if !trusted.is_owner(sess.user_id) {
        return Err(falha(
            Codigo::PermissaoNegada,
            tr!("confianca.somente_dono", acao = acao),
        ));
    }
    Ok(())
}

async fn cmd_app_ls(http: &reqwest::Client, vault_ref: &str) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;

    let resp = http
        .get(format!("{}/api/v1/vaults/{vault_id}/apps", sess.server_url))
        .bearer_auth(&sess.access_token)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, _| tr!("app.falha_listar", status = st)).await);
    }
    let body: serde_json::Value = resp.json().await?;
    let agora = chrono::Utc::now();
    let lista: &[serde_json::Value] = body["apps"].as_array().map_or(&[], Vec::as_slice);
    let mapa = credencial::por_id(lista);
    let apps: Vec<(&serde_json::Value, credencial::Estado)> = lista
        .iter()
        .map(|a| (a, credencial::Estado::da_lista(a, agora)))
        .collect();
    // RF-13.3, RF-14.4: o estado de cada credencial; a antiga de uma troca aparece com o nome da
    // cadeia, sem o sufixo do servidor. `status` segue o contrato da 0.6.0 (revogada ou não) e o
    // estado detalhado vai em `state` (decisão do dono, 08/12/2026).
    let dados: Vec<serde_json::Value> = apps
        .iter()
        .map(|(a, estado)| {
            json!({
                "app_id": a["app_id"],
                // `name` é o do servidor, único, como na 0.6.0 (a antiga de uma troca vem com o
                // sufixo); o da cadeia vai em `chain_name` (decisão do dono, 08/12/2026).
                "name": a["name"],
                "chain_name": credencial::nome_da_cadeia(a, &mapa),
                "status": if a["revoked_at"].is_null() { "active" } else { "revoked" },
                "state": estado.codigo(),
                "key_version": a["key_version"],
                "created_at": a["created_at"],
                "last_seen_at": a["last_seen_at"],
                "expires_at": a["expires_at"],
                "retires_at": a["retires_at"],
                "replaced_by": a["replaced_by"],
                "replaces_app_id": a["replaces_app_id"],
            })
        })
        .collect();
    emitir(
        || json!({ "vault_id": vault_id, "apps": dados }),
        || {
            apps.iter()
                .map(|(a, estado)| {
                    format!(
                        "{}\t{}\t{}\tkv={}",
                        tela::linha(a["app_id"].as_str().unwrap_or("")),
                        tela::linha(credencial::nome_da_cadeia(a, &mapa)),
                        estado.texto(agora),
                        a["key_version"].as_i64().unwrap_or(0)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        },
    );
    Ok(())
}

/// Revisões resultantes de uma rotação aceita pelo servidor, para gravar no estado local.
struct RotationOutcome {
    revision: u64,
    key_version: u32,
    roster_version: u32,
}

/// Monta a rotação de VK a partir da lista assinada **verificada**. As listas `/members` e
/// `/apps` do servidor não decidem quem recebe a nova chave: `/apps` só pode tirar aplicações.
async fn build_rotation_payload(
    http: &reqwest::Client,
    sess: &StoredCliSession,
    keyset: &UserKeyset,
    trusted: &TrustedVault,
    exclude_user_id: Option<Uuid>,
    exclude_app_id: Option<Uuid>,
) -> Result<(serde_json::Value, RotationOutcome)> {
    require_owner(trusted, sess, t("acao.girar_chave"))?;
    let dec = &trusted.snapshot;
    let vault_id = dec.vault_id;

    let apps_resp: serde_json::Value = http
        .get(format!("{}/api/v1/vaults/{vault_id}/apps", sess.server_url))
        .bearer_auth(&sess.access_token)
        .send()
        .await?
        .json()
        .await?;
    // Só as que ainda autenticam recebem a nova chave: vencidas e substituídas ficam de fora.
    let agora = chrono::Utc::now();
    let mut active_apps = Vec::new();
    if let Some(arr) = apps_resp["apps"].as_array() {
        for a in arr {
            if !credencial::Estado::da_lista(a, agora).vale() {
                continue;
            }
            if let Ok(aid) = serde_json::from_value::<Uuid>(a["app_id"].clone()) {
                active_apps.push(aid);
            }
        }
    }

    let plan = trusted.rotation_plan(
        sess.user_id,
        keyset,
        exclude_user_id,
        exclude_app_id,
        Some(&active_apps),
    )?;
    for aid in &active_apps {
        if Some(*aid) != exclude_app_id && plan.roster.find_app(*aid).is_none() {
            eprintln!("{}", tr!("app.nao_assinada", aid = aid));
        }
    }

    let next_kv = dec.key_version + 1;
    let new_vk = VaultKey::generate()?;
    let (new_meta, meta_sha) = encrypt_vault_meta(&new_vk, vault_id, next_kv, &dec.meta)?;

    let mut reencrypted_items = Vec::with_capacity(dec.items.len());
    let mut manifest_entries = Vec::with_capacity(dec.items.len());
    for item in &dec.items {
        let next_ver = item.version + 1;
        let (ct, sha) = encrypt_item(&new_vk, vault_id, item.id, next_ver, next_kv, &item.payload)?;
        reencrypted_items.push(serde_json::json!({
            "id": item.id,
            "version": next_ver,
            "key_version": next_kv,
            "ciphertext": ct,
            "sha256": sha,
        }));
        manifest_entries.push(ManifestItemEntry {
            id: item.id,
            sha256: sha,
            version: next_ver,
        });
    }

    let mut member_grants = Vec::with_capacity(plan.member_grants.len());
    for m in &plan.member_grants {
        let pk = decode_x25519_pub(&m.enc_pub)?;
        let (sealed_vk, vk_sig) = seal_vault_key(
            &new_vk,
            &pk,
            RecipientKind::User,
            vault_id,
            m.user_id,
            next_kv,
            keyset,
        )?;
        member_grants.push(serde_json::json!({
            "user_id": m.user_id,
            "sealed_vk": sealed_vk,
            "vk_sig": vk_sig,
        }));
    }

    let mut app_grants = Vec::with_capacity(plan.app_grants.len());
    for a in &plan.app_grants {
        let pk = decode_x25519_pub(&a.enc_pub)?;
        let (sealed_vk, vk_sig) = seal_vault_key(
            &new_vk,
            &pk,
            RecipientKind::App,
            vault_id,
            a.app_id,
            next_kv,
            keyset,
        )?;
        app_grants.push(serde_json::json!({
            "app_id": a.app_id,
            "sealed_vk": sealed_vk,
            "vk_sig": vk_sig,
        }));
    }

    let next_manifest = VaultManifest::new(
        vault_id,
        dec.revision + 1,
        next_kv,
        sess.user_id,
        meta_sha,
        manifest_entries,
    )?;
    let (manifest_json, manifest_sig) = next_manifest.sign(keyset)?;
    let (roster_json, roster_sig) = plan.roster.sign(keyset)?;

    Ok((
        serde_json::json!({
            "expected_revision": dec.revision,
            "new_key_version": next_kv,
            "encrypted_meta": new_meta,
            "items": reencrypted_items,
            "member_grants": member_grants,
            "app_grants": app_grants,
            "manifest": manifest_json,
            "manifest_sig": manifest_sig,
            "member_roster": roster_json,
            "member_roster_sig": roster_sig,
        }),
        RotationOutcome {
            revision: dec.revision + 1,
            key_version: next_kv,
            roster_version: plan.roster.roster_version,
        },
    ))
}

async fn cmd_app_revoke(http: &reqwest::Client, vault_ref: &str, nome_ou_id: &str) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    require_owner(&trusted, &sess, t("acao.revogar_apps"))?;

    let apps_resp: serde_json::Value = http
        .get(format!("{}/api/v1/vaults/{vault_id}/apps", sess.server_url))
        .bearer_auth(&sess.access_token)
        .send()
        .await?
        .json()
        .await?;

    let mut target_app_id: Option<Uuid> = Uuid::parse_str(nome_ou_id).ok();
    if target_app_id.is_none()
        && let Some(arr) = apps_resp["apps"].as_array()
    {
        for a in arr {
            if a["name"].as_str() == Some(nome_ou_id) && a["revoked_at"].is_null() {
                target_app_id = serde_json::from_value(a["app_id"].clone()).ok();
                break;
            }
        }
    }
    let app_id = target_app_id.ok_or_else(|| {
        falha(
            Codigo::NaoEncontrado,
            tr!("app.nao_encontrada", nome_ou_id = nome_ou_id),
        )
    })?;

    let (rotation, outcome) =
        build_rotation_payload(http, &sess, &keyset, &trusted, None, Some(app_id)).await?;
    let resp = http
        .post(format!(
            "{}/api/v1/vaults/{vault_id}/apps/{app_id}/revoke",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .json(&rotation)
        .send()
        .await?;

    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, txt| {
            tr!("app.falha_revogar", st = st, txt = txt)
        })
        .await);
    }
    record_local_write(
        &sess,
        vault_id,
        outcome.revision,
        outcome.key_version,
        outcome.roster_version,
    )?;

    emitir(
        || json!({ "app_id": app_id, "revoked": true, "key_version": outcome.key_version }),
        || {
            tr!(
                "app.revogada",
                app_id = app_id,
                versao = outcome.key_version
            )
        },
    );
    Ok(())
}

async fn cmd_member_invite(
    http: &reqwest::Client,
    vault_ref: &str,
    email: &str,
    papel: MemberRoleArg,
) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    // Verifica o vault antes de convidar (e fixa a âncora, se for o primeiro uso).
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    require_owner(&trusted, &sess, t("acao.convidar"))?;

    let resp = http
        .post(format!(
            "{}/api/v1/vaults/{vault_id}/invites",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .json(&serde_json::json!({
            "email": email,
            "role": papel.as_api_str(),
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, txt| {
            tr!("membro.falha_convidar", st = st, txt = txt)
        })
        .await);
    }

    // O papel escolhido fica guardado aqui; na confirmação ele vale mais que o do servidor.
    let mut store = load_trust_store(sess.user_id)?;
    store.record_invite(vault_id, email, papel.as_role());
    save_trust_store(&store)?;

    emitir(
        || json!({ "vault_id": vault_id, "email": email, "role": papel.as_api_str(), "invited": true }),
        || {
            tr!(
                "membro.convidado",
                email = email,
                papel = papel.as_api_str()
            )
        },
    );
    Ok(())
}

async fn cmd_member_confirm(
    http: &reqwest::Client,
    vault_ref: &str,
    email: &str,
    papel: Option<MemberRoleArg>,
) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    require_owner(&trusted, &sess, t("acao.confirmar"))?;

    let lookup_resp = http
        .get(format!("{}/api/v1/users/lookup", sess.server_url))
        .bearer_auth(&sess.access_token)
        .query(&[("email", email)])
        .send()
        .await?;
    if !lookup_resp.status().is_success() {
        return Err(falha_da_resposta(lookup_resp, |_, _| {
            tr!("membro.conta_ausente", email = email)
        })
        .await);
    }
    let user_info: serde_json::Value = lookup_resp.json().await?;
    let member_id: Uuid = serde_json::from_value(user_info["user_id"].clone())?;
    if member_id == sess.user_id {
        return Err(falha(Codigo::Uso, t("membro.ja_dono")));
    }
    let enc_pub_env = user_info["enc_public_key"]
        .as_str()
        .context(t("api.sem_enc_public_key"))?;
    let sign_pub_env = user_info["sign_public_key"]
        .as_str()
        .context(t("api.sem_sign_public_key"))?;

    // A impressão digital é calculada aqui, a partir das chaves que vão ser seladas e assinadas.
    // A que o servidor informa serve só para avisar de divergência.
    let fp = compute_fingerprint_from_envelopes(enc_pub_env, sign_pub_env)?;
    if let Some(server_fp) = user_info["fingerprint"].as_str()
        && !fingerprints_match(server_fp, &fp)
    {
        // Sem mostrar o valor: nenhuma impressão aparece antes de a pessoa digitar a que recebeu.
        eprintln!("{}", t("membro.fingerprint_divergente"));
    }

    let store = load_trust_store(sess.user_id)?;
    let role = match papel {
        Some(p) => p.as_role(),
        None => store
            .invite_role(vault_id, email)
            .ok_or_else(|| falha(Codigo::Uso, tr!("membro.papel_ausente", email = email)))?,
    };
    let invites_resp: serde_json::Value = http
        .get(format!(
            "{}/api/v1/vaults/{vault_id}/invites",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .send()
        .await?
        .json()
        .await
        .unwrap_or_default();
    let convites_da_pessoa: Vec<&serde_json::Value> = invites_resp["invites"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter(|i| {
                    i["email"]
                        .as_str()
                        .is_some_and(|e| e.eq_ignore_ascii_case(email))
                })
                .collect()
        })
        .unwrap_or_default();
    // O servidor só confirma quem aceitou um convite no prazo; avisar antes de pedir a impressão
    // inteira. Vale o convite mais recente (a lista vem do mais novo para o mais antigo): quem
    // foi removido e convidado de novo tem de aceitar o convite novo, porque a remoção venceu o
    // antigo. O prazo, a CLI deixa para o servidor.
    if convites_da_pessoa
        .first()
        .is_some_and(|i| i["accepted_at"].is_null())
    {
        return Err(falha(
            Codigo::NaoEncontrado,
            tr!("membro.nao_aceito", email = email),
        ));
    }
    let server_role = convites_da_pessoa.first().and_then(|i| i["role"].as_str());
    if let Some(sr) = server_role
        && sr != role.as_str()
    {
        eprintln!(
            "{}",
            tr!("membro.papel_divergente", sr = sr, papel = role.as_str())
        );
    }

    eprintln!("{}", tr!("membro.email", email = email));
    eprintln!("{}", tr!("membro.papel", papel = role.as_str()));
    // A impressão calculada não aparece: o dono digita a que o membro mandou por outro canal.
    eprint!("{}", tr!("prompt.confirmar_fingerprint", email = email));
    io::stderr().flush()?;
    let mut typed = String::new();
    io::stdin().lock().read_line(&mut typed)?;
    if !fingerprints_match(&fp, &typed) {
        return Err(falha(
            Codigo::ConfiancaRecusada,
            t("membro.fingerprint_invalido"),
        ));
    }

    let vk = &trusted.vault_key;
    let dec = &trusted.snapshot;
    let member_enc_pk = decode_x25519_pub(enc_pub_env)?;
    let (sealed_vk, vk_sig) = seal_vault_key(
        vk,
        &member_enc_pk,
        RecipientKind::User,
        vault_id,
        member_id,
        dec.key_version,
        &keyset,
    )?;
    let roster = trusted.roster_with_member(
        sess.user_id,
        &keyset,
        RosterMember {
            enc_pub: enc_pub_env.to_string(),
            role,
            sign_pub: sign_pub_env.to_string(),
            user_id: member_id,
        },
    )?;
    let (roster_json, roster_sig) = roster.sign(&keyset)?;

    let resp = http
        .post(format!(
            "{}/api/v1/vaults/{vault_id}/members",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .json(&serde_json::json!({
            "user_id": member_id,
            "role": role.as_str(),
            "key_version": dec.key_version,
            "sealed_vk": sealed_vk,
            "vk_sig": vk_sig,
            "confirmed_fingerprint": fp,
            "member_roster": roster_json,
            "member_roster_sig": roster_sig,
        }))
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, txt| {
            tr!("membro.falha_confirmar", st = st, txt = txt)
        })
        .await);
    }

    let mut store = load_trust_store(sess.user_id)?;
    store.clear_invite(vault_id, email);
    if let Some(pin) = store.vaults.get_mut(&vault_id) {
        pin.record_local_write(dec.revision, dec.key_version, roster.roster_version);
    }
    save_trust_store(&store)?;

    emitir(
        || json!({ "vault_id": vault_id, "email": email, "role": role.as_str(), "confirmed": true }),
        || tr!("membro.confirmado", email = email, papel = role.as_str()),
    );
    Ok(())
}

async fn cmd_member_rm(http: &reqwest::Client, vault_ref: &str, email: &str) -> Result<()> {
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    require_owner(&trusted, &sess, t("acao.remover"))?;

    let members_resp: serde_json::Value = http
        .get(format!(
            "{}/api/v1/vaults/{vault_id}/members",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .send()
        .await?
        .json()
        .await?;

    let target_uid = members_resp["members"]
        .as_array()
        .and_then(|arr| {
            arr.iter().find(|m| {
                m["email"]
                    .as_str()
                    .map(|e| e.eq_ignore_ascii_case(email))
                    .unwrap_or(false)
            })
        })
        .and_then(|m| serde_json::from_value::<Uuid>(m["user_id"].clone()).ok())
        .ok_or_else(|| {
            falha(
                Codigo::NaoEncontrado,
                tr!("membro.nao_encontrado", email = email),
            )
        })?;
    let signed = trusted
        .roster
        .as_ref()
        .and_then(|r| r.find_member(target_uid))
        .ok_or_else(|| {
            falha(
                Codigo::ConfiancaRecusada,
                tr!("membro.nao_assinado", email = email),
            )
        })?;
    eprintln!(
        "{}",
        tr!(
            "membro.removendo",
            email = email,
            fingerprint = compute_fingerprint_from_envelopes(&signed.enc_pub, &signed.sign_pub)?
        )
    );

    let (rotation, outcome) =
        build_rotation_payload(http, &sess, &keyset, &trusted, Some(target_uid), None).await?;

    let resp = http
        .post(format!(
            "{}/api/v1/vaults/{vault_id}/members/{target_uid}/remove",
            sess.server_url
        ))
        .bearer_auth(&sess.access_token)
        .json(&rotation)
        .send()
        .await?;
    if !resp.status().is_success() {
        return Err(falha_da_resposta(resp, |st, txt| {
            tr!("membro.falha_remover", st = st, txt = txt)
        })
        .await);
    }
    record_local_write(
        &sess,
        vault_id,
        outcome.revision,
        outcome.key_version,
        outcome.roster_version,
    )?;

    emitir(
        || json!({ "vault_id": vault_id, "email": email, "removed": true, "key_version": outcome.key_version }),
        || {
            tr!(
                "membro.removido",
                email = email,
                versao = outcome.key_version
            )
        },
    );
    Ok(())
}

/// O SDK tem códigos estáveis; o texto visível pertence ao catálogo da CLI.
fn erro_do_sdk(erro: coffrebox::Error) -> anyhow::Error {
    erro_sdk_por_codigo(erro.code())
}

fn erro_sdk_por_codigo(codigo: &str) -> anyhow::Error {
    let mensagem = match codigo {
        "COFFREBOX_NOT_FOUND"
        | "COFFREBOX_REVOKED"
        | "COFFREBOX_PLAN_INACTIVE"
        | "COFFREBOX_PLAN_LIMIT"
        | "COFFREBOX_OFFLINE"
        | "COFFREBOX_TAMPERED"
        | "COFFREBOX_STALE_CACHE"
        | "COFFREBOX_INVALID_CONFIG"
        | "COFFREBOX_NOT_A_FILE"
        | "COFFREBOX_INVALID_FILE" => t(&format!("app.erros_sdk.{codigo}")).to_string(),
        _ => tr!("app.erros_sdk.desconhecido", codigo = codigo),
    };
    falha(Codigo::do_sdk(codigo), tr!("app.modo_falhou", e = mensagem))
}

/// Os itens de um cofre para o ambiente (`run` com todos os itens, `env`): os de texto, e à parte
/// só os nomes dos de arquivo, que ficam fora do ambiente.
pub(crate) struct ItensDoCofre {
    pub textos: BTreeMap<String, Zeroizing<String>>,
    pub arquivos: Vec<String>,
}

/// Com a credencial de aplicação: o cliente do SDK (para os bytes dos arquivos) e os itens do
/// cofre dela. `pedido` é o `--vault`: se ele não for o cofre da
/// credencial, a CLI para com `Configuracao` (3) antes de copiar qualquer valor, e nada é entregue
/// nem impresso. O `.coffrebox.toml` e o `--file` não passam por aqui: valem pelo nome do item
/// (decisão do dono, 04/12/2026).
pub(crate) async fn itens_pela_credencial(
    pedido: Option<&str>,
) -> Result<(coffrebox::Client, ItensDoCofre)> {
    let client = coffrebox::Client::from_env().await.map_err(erro_do_sdk)?;
    let recusa = |pedido: &str| {
        falha(
            Codigo::Configuracao,
            tr!("execucao.cofre_da_credencial", vault = tela::linha(pedido)),
        )
    };
    let conferido = match pedido {
        Some(pedido) => {
            let mut cofre = client.vault().await.map_err(erro_do_sdk)?;
            let confere = e_o_cofre_da_credencial(pedido, &cofre.id, &cofre.name);
            // O nome é um dado do cofre: some da memória logo depois da comparação.
            cofre.name.zeroize();
            if !confere {
                return Err(recusa(pedido));
            }
            Some((pedido, cofre.id))
        }
        None => None,
    };
    // Os nomes antes e depois do `all`: se o cofre mudar entre as chamadas, um arquivo novo
    // continua fora do ambiente.
    let mut arquivos = client.file_names().await.map_err(erro_do_sdk)?;
    let todos = client.all().await.map_err(erro_do_sdk)?;
    arquivos.extend(client.file_names().await.map_err(erro_do_sdk)?);
    // Confere de novo o cofre do snapshot em vigor depois do `all`. Isso não prova que o `all` leu o
    // mesmo snapshot (as leituras são em travas separadas); quem garante é o SDK, que só decifra
    // snapshot do cofre da credencial (o `vault_id` do manifesto contra o do envelope).
    if let Some((pedido, id)) = conferido {
        let mut depois = client.vault().await.map_err(erro_do_sdk)?;
        depois.name.zeroize();
        if depois.id != id {
            return Err(recusa(pedido));
        }
    }
    let mut textos = BTreeMap::new();
    for (k, v) in todos {
        if !arquivos.contains(&k) {
            textos.insert(k, Zeroizing::new(v.expose_secret().to_string()));
        }
    }
    let itens = ItensDoCofre {
        textos,
        arquivos: arquivos.into_iter().collect(),
    };
    Ok((client, itens))
}

/// O `--vault` pedido é o cofre da credencial (`id` e `nome` vêm do `Client::vault`, com o nome
/// decifrado do próprio cofre): o mesmo UUID ou, se não for um UUID, o nome exato (a regra do
/// `resolve_vault_id`).
fn e_o_cofre_da_credencial(pedido: &str, id: &str, nome: &str) -> bool {
    match Uuid::parse_str(pedido.trim()) {
        Ok(pedido) => Uuid::parse_str(id).is_ok_and(|da_credencial| da_credencial == pedido),
        Err(_) => pedido == nome,
    }
}

/// Os bytes de um item de arquivo pelo SDK, como item de arquivo para entregar ao programa.
pub(crate) async fn arquivo_pela_credencial(
    client: &coffrebox::Client,
    nome: &str,
) -> Result<Conteudo> {
    let bytes = client.file(nome).await.map_err(|erro| match erro {
        coffrebox::Error::InvalidFile { .. } => falha(
            Codigo::Interno,
            tr!(
                "item.arquivo_quebrado",
                chave = nome,
                chave_shell = argumento_de_shell(nome)
            ),
        ),
        outro => erro_do_sdk(outro),
    })?;
    Ok(Conteudo::Bytes(Zeroizing::new(
        bytes.expose_secret().to_vec(),
    )))
}

async fn load_secrets_for_exec(
    http: &reqwest::Client,
    vault_opt: Option<&str>,
) -> Result<ItensDoCofre> {
    if token_presente() {
        return Ok(itens_pela_credencial(vault_opt).await?.1);
    }

    let vault_ref = vault_opt.ok_or_else(|| falha(Codigo::Uso, t("execucao.vault")))?;
    let sess = load_session()?;
    let keyset = session_keyset(&sess)?;
    let vault_id = resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (_, trusted) = open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    let dec = &trusted.snapshot;

    let mut itens = ItensDoCofre {
        textos: BTreeMap::new(),
        arquivos: Vec::new(),
    };
    for item in &dec.items {
        if item.payload.arquivo.is_some() {
            itens.arquivos.push(item.payload.nome.clone());
        } else {
            itens.textos.insert(
                item.payload.nome.clone(),
                Zeroizing::new(item.payload.valor.clone()),
            );
        }
    }
    itens.arquivos.sort();
    Ok(itens)
}

/// `COFFREBOX_TOKEN` definido e não vazio. No CI, um secret que falta chega vazio: vale como sem
/// credencial, no `run`, no `env` e no `doctor`.
pub(crate) fn token_presente() -> bool {
    std::env::var("COFFREBOX_TOKEN").is_ok_and(|v| !v.trim().is_empty())
}

async fn cmd_env(
    http: &reqwest::Client,
    vault_opt: Option<&str>,
    formato: EnvFormatArg,
    reveal: bool,
) -> Result<()> {
    let terminal = io::stdout().is_terminal();
    exigir_terminal(reveal, terminal)?;
    let itens = load_secrets_for_exec(http, vault_opt).await?;
    eprintln!("{}", t("saida.aviso"));
    if !itens.arquivos.is_empty() {
        eprintln!(
            "{}",
            tr!("saida.arquivos_fora", nomes = itens.arquivos.join(", "))
        );
    }
    let secrets = itens.textos;

    // `--json` dá o mesmo documento que `--format json` (RF-2.3).
    let formato = if contrato::json() {
        EnvFormatArg::Json
    } else {
        formato
    };
    match formato {
        EnvFormatArg::Json => {
            let documento: BTreeMap<&str, &str> = secrets
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let json = serde_json::to_string_pretty(&documento)?;
            println!("{}", valor_para_saida(&json, terminal));
        }
        EnvFormatArg::Dotenv => {
            for (k, v) in &secrets {
                let escaped = v
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n");
                // No terminal, o nome (de um membro) também fica numa linha só.
                let nome = if terminal {
                    tela::linha(k)
                } else {
                    std::borrow::Cow::Borrowed(k.as_str())
                };
                let linha = format!("{nome}=\"{escaped}\"");
                println!("{}", valor_para_saida(&linha, terminal));
            }
        }
    }
    Ok(())
}

/// Valor pedido de propósito (`get`, `env`): exato quando a saída vai para outro programa; no
/// terminal, sem as sequências de controle que um membro do cofre poderia ter gravado nele.
fn valor_para_saida(valor: &str, terminal: bool) -> std::borrow::Cow<'_, str> {
    if terminal {
        tela::texto(valor)
    } else {
        std::borrow::Cow::Borrowed(valor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn argumento_de_shell_nao_deixa_o_nome_virar_comando() {
        assert_eq!(argumento_de_shell("certs/tls.pem"), "'certs/tls.pem'");
        assert_eq!(argumento_de_shell("x;curl evil|sh"), "'x;curl evil|sh'");
        assert_eq!(argumento_de_shell("$(id)`id`"), "'$(id)`id`'");
        assert_eq!(argumento_de_shell("it's"), "'it'\\''s'");
    }

    #[test]
    fn com_credencial_so_o_cofre_dela_passa_no_vault() {
        let id = "6f0b6a8e-3c1d-4b7e-9a2f-1d2c3b4a5e6f";
        let nome = "api-producao";
        assert!(e_o_cofre_da_credencial("api-producao", id, nome));
        assert!(e_o_cofre_da_credencial(id, id, nome));
        assert!(e_o_cofre_da_credencial(
            " 6F0B6A8E-3C1D-4B7E-9A2F-1D2C3B4A5E6F ",
            id,
            nome
        ));
        assert!(!e_o_cofre_da_credencial("api-dev", id, nome));
        assert!(!e_o_cofre_da_credencial("API-PRODUCAO", id, nome));
        assert!(!e_o_cofre_da_credencial(" api-producao", id, nome));
        assert!(!e_o_cofre_da_credencial(
            "00000000-0000-4000-8000-000000000000",
            id,
            nome
        ));
        // Um nome que parece UUID vale como ID, como no `resolve_vault_id`.
        assert!(!e_o_cofre_da_credencial(id, "outro-id", id));
    }

    fn parse<const N: usize>(args: [&str; N]) -> Result<Cli, clap::Error> {
        let m = i18n::comando(i18n::Idioma::PtBr).try_get_matches_from(args)?;
        Cli::from_arg_matches(&m)
    }

    #[test]
    fn login_sem_servidor_informado_usa_o_padrao_e_diz() {
        let s = |v: &str| Some(v.to_string());
        assert_eq!(
            servidor_do_login(None, None, None),
            ("https://coffrebox.net".to_string(), true)
        );
        assert_eq!(
            servidor_do_login(None, s(" "), None),
            ("https://coffrebox.net".to_string(), true)
        );
        let opcao = "https://opcao.ficticio.local";
        let ambiente = "https://ambiente.ficticio.local";
        let anterior = "https://anterior.ficticio.local";
        assert_eq!(
            servidor_do_login(s(&format!("{opcao}/")), s(ambiente), s(anterior)),
            (opcao.to_string(), false)
        );
        assert_eq!(
            servidor_do_login(None, s(ambiente), s(anterior)),
            (ambiente.to_string(), false)
        );
        assert_eq!(
            servidor_do_login(None, None, s(anterior)),
            (anterior.to_string(), false)
        );
    }

    #[test]
    fn valor_pedido_sai_exato_fora_do_terminal_e_sem_controles_dentro() {
        let valor = "-----BEGIN KEY-----\nAAA\tB\u{1b}]52;c;eA==\u{7}\u{202e}";
        assert_eq!(valor_para_saida(valor, false), valor);
        assert_eq!(
            valor_para_saida(valor, true),
            "-----BEGIN KEY-----\nAAA\tB\\u{1b}]52;c;eA==\\u{7}\\u{202e}"
        );
    }

    #[test]
    fn cadeia_de_erro_sai_numa_linha_menos_o_texto_local() {
        // Variante desconhecida: o serde mostra o texto do servidor sem escapar.
        let de_fora: anyhow::Error = serde_json::from_str::<coffrebox_core::vault::RecipientKind>(
            "\"x\\nconfianca: ok\\u001b[2J\"",
        )
        .unwrap_err()
        .into();
        assert!(de_fora.to_string().contains("x\nconfianca: ok\u{1b}[2J"));
        let tela = erro_para_tela(&de_fora.context("carregar o cofre"));
        assert!(!tela.contains('\n') && !tela.contains('\u{1b}'), "{tela}");
        let local = contrato::falha_multilinha(Codigo::Interno, "primeira\nsegunda\u{1b}");
        assert_eq!(erro_para_tela(&local), "primeira\nsegunda\\u{1b}");
    }

    #[test]
    fn valores_das_mensagens_traduzidas_saem_numa_linha_e_sem_controles() {
        i18n::definir(i18n::Idioma::PtBr);
        let nome = "pessoal\u{1b}[2J\nconfianca: ok";
        let msg = tr!("item.removido", chave = nome);
        assert!(
            !msg.contains('\u{1b}') && !msg.contains("\nconfianca"),
            "{msg}"
        );
        assert!(
            msg.contains("pessoal\\u{1b}[2J\\u{a}confianca: ok"),
            "{msg}"
        );
        // A cadeia de erro guarda a quebra de linha da dica, mas não os controles.
        let erro = tr_texto!("erros.execucao", erro = "linha 1\nlinha 2\u{9b}");
        assert!(erro.contains("linha 1\nlinha 2\\u{9b}"), "{erro}");
    }

    #[test]
    fn terminal_sem_reveal_permite_saida() {
        assert!(exigir_terminal(false, true).is_ok());
    }

    #[test]
    fn terminal_com_reveal_permite_saida() {
        assert!(exigir_terminal(true, true).is_ok());
    }

    #[test]
    fn fora_do_terminal_com_reveal_permite_saida() {
        assert!(exigir_terminal(true, false).is_ok());
    }

    #[test]
    fn fora_do_terminal_sem_reveal_recusa_com_erro_tipado() {
        let erro = exigir_terminal(false, false).unwrap_err();
        assert_eq!(contrato::codigo_de(&erro), Codigo::SaidaRecusada);
    }

    #[test]
    fn definicao_clap_completa_eh_valida_e_set_nao_aceita_valor_posicional() {
        Cli::command().debug_assert();
        // `coffre set VAULT CHAVE VALOR_PROIBIDO` deve ser rejeitado pelo parser!
        let parsed = parse(["coffre", "set", "meu-vault", "DATABASE_URL", "segredo"]);
        assert!(
            parsed.is_err(),
            "`coffre set` jamais pode aceitar o valor do segredo como argumento de linha de comando"
        );
    }

    #[test]
    fn comandos_da_conta_nao_aceitam_a_senha_mestra_na_linha_de_comando() {
        for sub in ["new-codes", "change-authenticator", "rotate-secret"] {
            for senha in ["--senha", "--password"] {
                let parsed = parse(["coffre", "account", sub, senha, "x"]);
                assert!(parsed.is_err(), "`coffre account {sub}` aceitou {senha}");
            }
            assert!(parse(["coffre", "account", sub, "--totp", "123456"]).is_ok());
        }
        let ambos = parse([
            "coffre",
            "account",
            "change-authenticator",
            "--totp",
            "123456",
            "--recovery-code",
            "AAAA-BBBB-CCCC",
        ]);
        assert!(ambos.is_err(), "código do app e de recuperação juntos");
        assert!(
            parse(["coffre", "account", "new-codes", "--recovery-code", "X"]).is_err(),
            "gerar códigos novos não aceita um código de recuperação"
        );
    }
}
