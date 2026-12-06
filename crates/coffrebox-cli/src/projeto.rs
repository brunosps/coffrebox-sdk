//! `.coffrebox.toml`: o que um projeto usa do cofre, só com nomes (RF-6, RF-7). O arquivo pode ir
//! para o Git; nenhum valor entra nele.
//!
//! ```toml
//! version = 1
//!
//! [env]
//! DATABASE_URL = "api-producao/DATABASE_URL"   # "cofre/item": separa na primeira barra
//!
//! [files]
//! TLS_CERT = "api-producao/certs/tls.pem"
//! # cofre com barra no nome: { vault = "time/api", item = "DATABASE_URL" }
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::contrato::{Codigo, falha};
use crate::i18n::texto as t;

pub const ARQUIVO: &str = ".coffrebox.toml";
pub const VERSAO: u32 = 1;

/// Item de um cofre, pelo nome dos dois.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Referencia {
    pub cofre: String,
    pub item: String,
}

impl Referencia {
    /// `"cofre/item"`, separado na primeira barra (o item pode ter barra no nome).
    pub fn da_forma_curta(texto: &str) -> Option<Self> {
        let (cofre, item) = texto.split_once('/')?;
        (!cofre.is_empty() && !item.is_empty()).then(|| Referencia {
            cofre: cofre.to_string(),
            item: item.to_string(),
        })
    }

    /// Como a referência vai para o arquivo: a forma curta, ou a tabela quando o cofre tem barra.
    fn para_toml(&self) -> String {
        if self.cofre.contains('/') {
            format!(
                "{{ vault = {}, item = {} }}",
                toml_string(&self.cofre),
                toml_string(&self.item)
            )
        } else {
            toml_string(&format!("{}/{}", self.cofre, self.item))
        }
    }
}

impl std::fmt::Display for Referencia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.cofre, self.item)
    }
}

/// O mapa do projeto: variável de ambiente → item, e variável que recebe o caminho de um arquivo →
/// item.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Projeto {
    pub env: BTreeMap<String, Referencia>,
    pub files: BTreeMap<String, Referencia>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArquivoToml {
    version: u32,
    #[serde(default)]
    env: BTreeMap<String, RefToml>,
    #[serde(default)]
    files: BTreeMap<String, RefToml>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RefToml {
    Curta(String),
    Tabela(TabelaToml),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TabelaToml {
    vault: String,
    item: String,
}

/// Nome de variável de ambiente aceito no arquivo, a mesma regra do importador de `.env` da web.
pub fn nome_valido(nome: &str) -> bool {
    let mut chars = nome.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && nome.len() <= 128
}

/// Variáveis que mudam como o programa carrega código (carregador, shell, interpretadores). Um
/// `.coffrebox.toml` pode entregá-las, mas o `run` avisa: num repositório de terceiros, quem
/// escreveu o arquivo escolheria o que roda junto com o programa.
pub fn variavel_perigosa(nome: &str) -> bool {
    const NOMES: [&str; 12] = [
        "PATH",
        "BASH_ENV",
        "ENV",
        "NODE_OPTIONS",
        "PERL5OPT",
        "PERL5LIB",
        "RUBYOPT",
        "RUBYLIB",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
    ];
    nome.starts_with("LD_") || nome.starts_with("DYLD_") || NOMES.contains(&nome)
}

/// As variáveis perigosas que o projeto entrega, em ordem.
pub fn perigosas(projeto: &Projeto) -> Vec<&str> {
    projeto
        .env
        .keys()
        .chain(projeto.files.keys())
        .map(String::as_str)
        .filter(|n| variavel_perigosa(n))
        .collect()
}

/// Lê e valida o texto do arquivo. `caminho` só entra nas mensagens.
pub fn ler(texto: &str, caminho: &Path) -> anyhow::Result<Projeto> {
    let caminho = caminho.display();
    let bruto: ArquivoToml = toml::from_str(texto).map_err(|e| {
        // Só a mensagem e a linha: o trecho do arquivo fica de fora da saída.
        let linha = e
            .span()
            .map(|s| texto[..s.start.min(texto.len())].lines().count().max(1))
            .unwrap_or(1);
        falha(
            Codigo::Configuracao,
            tr!(
                "projeto.toml_invalido",
                caminho = caminho,
                linha = linha,
                erro = e.message()
            ),
        )
    })?;
    if bruto.version != VERSAO {
        return Err(falha(
            Codigo::Configuracao,
            tr!("projeto.versao", caminho = caminho, versao = bruto.version),
        ));
    }
    let mut projeto = Projeto::default();
    for (secao, origem, destino) in [
        ("env", bruto.env, &mut projeto.env),
        ("files", bruto.files, &mut projeto.files),
    ] {
        for (nome, valor) in origem {
            if !nome_valido(&nome) {
                return Err(falha(
                    Codigo::Configuracao,
                    tr!("projeto.nome_invalido", caminho = caminho, nome = nome),
                ));
            }
            let referencia = match valor {
                RefToml::Curta(texto) => Referencia::da_forma_curta(&texto),
                RefToml::Tabela(t) => {
                    (!t.vault.is_empty() && !t.item.is_empty()).then_some(Referencia {
                        cofre: t.vault,
                        item: t.item,
                    })
                }
            }
            .ok_or_else(|| {
                falha(
                    Codigo::Configuracao,
                    tr!(
                        "projeto.referencia",
                        caminho = caminho,
                        secao = secao,
                        nome = nome
                    ),
                )
            })?;
            destino.insert(nome, referencia);
        }
    }
    if let Some(nome) = projeto.env.keys().find(|n| projeto.files.contains_key(*n)) {
        return Err(falha(
            Codigo::Configuracao,
            tr!("projeto.duplicado", caminho = caminho, nome = nome),
        ));
    }
    Ok(projeto)
}

/// O texto do arquivo, sempre no mesmo formato (ordem alfabética, `[files]` só quando há arquivos).
pub fn escrever(projeto: &Projeto) -> String {
    let mut texto = format!("{}\nversion = {VERSAO}\n", t("projeto.cabecalho"));
    for (secao, mapa) in [("env", &projeto.env), ("files", &projeto.files)] {
        if mapa.is_empty() && secao == "files" {
            continue;
        }
        texto.push_str(&format!("\n[{secao}]\n"));
        for (nome, referencia) in mapa {
            texto.push_str(&format!("{nome} = {}\n", referencia.para_toml()));
        }
    }
    texto
}

/// O `.coffrebox.toml` que vale para `inicio`: o primeiro achado subindo até a pasta com `.git`, ou
/// até a raiz quando não há repositório.
pub fn procurar(inicio: &Path) -> Option<PathBuf> {
    let mut pasta = Some(inicio);
    while let Some(atual) = pasta {
        let candidato = atual.join(ARQUIVO);
        if candidato.is_file() {
            return Some(candidato);
        }
        if atual.join(".git").exists() {
            return None;
        }
        pasta = atual.parent();
    }
    None
}

/// Lê e confere o `.coffrebox.toml` achado. No Unix, só vale um arquivo de quem roda, que outros
/// usuários não podem gravar: um `/tmp/.coffrebox.toml` plantado não escolhe o que o `run` entrega.
pub fn carregar(caminho: &Path) -> anyhow::Result<Projeto> {
    let ilegivel = |e: std::io::Error| {
        falha(
            Codigo::Configuracao,
            tr!(
                "projeto.ilegivel",
                caminho = caminho.display().to_string(),
                erro = e
            ),
        )
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = std::fs::metadata(caminho).map_err(ilegivel)?;
        if meta.uid() != nix::unistd::geteuid().as_raw() || meta.mode() & 0o002 != 0 {
            return Err(falha(
                Codigo::Configuracao,
                tr!(
                    "projeto.outro_dono",
                    caminho = caminho.display().to_string()
                ),
            ));
        }
    }
    let texto = std::fs::read_to_string(caminho).map_err(ilegivel)?;
    ler(&texto, caminho)
}

/// Grava o arquivo sem seguir link: escreve um arquivo novo na mesma pasta e troca pelo nome
/// certo. Um `.coffrebox.toml` que seja link para outro arquivo é substituído, não o destino.
pub fn gravar(caminho: &Path, texto: &str) -> std::io::Result<()> {
    use std::io::Write;
    let pasta = caminho.parent().unwrap_or(Path::new("."));
    let temporario = pasta.join(format!("{ARQUIVO}.{}.novo", std::process::id()));
    let resultado = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporario)
        .and_then(|mut f| f.write_all(texto.as_bytes()))
        .and_then(|()| std::fs::rename(&temporario, caminho));
    if resultado.is_err() {
        let _ = std::fs::remove_file(&temporario);
    }
    resultado
}

fn toml_string(texto: &str) -> String {
    toml::Value::String(texto.to_string()).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(cofre: &str, item: &str) -> Referencia {
        Referencia {
            cofre: cofre.into(),
            item: item.into(),
        }
    }

    fn caminho() -> &'static Path {
        Path::new(".coffrebox.toml")
    }

    #[test]
    fn le_a_forma_curta_e_a_tabela() {
        let p = ler(
            "version = 1\n[env]\nDATABASE_URL = \"api/DATABASE_URL\"\nCHAVE = \"api/stripe/chave\"\n\
             OUTRA = { vault = \"time/api\", item = \"X\" }\n[files]\nTLS_CERT = \"api/certs/tls.pem\"\n",
            caminho(),
        )
        .unwrap();
        assert_eq!(p.env["DATABASE_URL"], r("api", "DATABASE_URL"));
        assert_eq!(p.env["CHAVE"], r("api", "stripe/chave"));
        assert_eq!(p.env["OUTRA"], r("time/api", "X"));
        assert_eq!(p.files["TLS_CERT"], r("api", "certs/tls.pem"));
    }

    #[test]
    fn escrever_e_ler_de_novo_dao_o_mesmo_projeto() {
        crate::i18n::definir(crate::i18n::Idioma::PtBr);
        let mut p = Projeto::default();
        p.env
            .insert("DATABASE_URL".into(), r("api", "DATABASE_URL"));
        p.env.insert("ASPAS".into(), r("api", "nome \"com\" aspas"));
        p.env.insert("OUTRA".into(), r("time/api", "X"));
        p.files.insert("TLS_CERT".into(), r("api", "certs/tls.pem"));
        let texto = escrever(&p);
        assert!(texto.starts_with('#'));
        assert_eq!(ler(&texto, caminho()).unwrap(), p);
    }

    #[test]
    fn recusa_arquivo_que_nao_serve_com_configuracao_invalida() {
        crate::i18n::definir(crate::i18n::Idioma::PtBr);
        for texto in [
            "version = 2\n",
            "[env]\nA = \"x/y\"\n",
            "version = 1\n[env]\n1A = \"x/y\"\n",
            "version = 1\n[env]\nA = \"sem-barra\"\n",
            "version = 1\n[env]\nA = \"/item\"\n",
            "version = 1\n[env]\nA = \"x/y\"\n[files]\nA = \"x/z\"\n",
            "version = 1\nvault = \"padrao\"\n",
            "version = 1\n[env\n",
        ] {
            let erro = ler(texto, caminho()).unwrap_err();
            assert_eq!(
                crate::contrato::codigo_de(&erro),
                Codigo::Configuracao,
                "{texto}"
            );
        }
    }

    #[test]
    fn erro_de_toml_nao_repete_o_conteudo_do_arquivo() {
        crate::i18n::definir(crate::i18n::Idioma::PtBr);
        let erro = ler("version = 1\nvalor-ficticio-secreto = = 3\n", caminho()).unwrap_err();
        assert!(
            !erro.to_string().contains("valor-ficticio-secreto"),
            "{erro}"
        );
    }

    #[test]
    fn nomes_de_variavel() {
        for ok in ["A", "_X", "DATABASE_URL", "a1"] {
            assert!(nome_valido(ok), "{ok}");
        }
        for ruim in ["", "1A", "A-B", "A B", "Á"] {
            assert!(!nome_valido(ruim), "{ruim}");
        }
    }

    #[test]
    fn procura_subindo_ate_o_repositorio() {
        let base = std::env::temp_dir().join(format!("coffrebox-projeto-{}", std::process::id()));
        let repo = base.join("repo");
        let fundo = repo.join("a").join("b");
        std::fs::create_dir_all(&fundo).unwrap();
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        assert_eq!(procurar(&fundo), None);
        std::fs::write(base.join(ARQUIVO), "version = 1\n").unwrap();
        assert_eq!(procurar(&fundo), None, "não passa da raiz do repositório");
        std::fs::write(repo.join(ARQUIVO), "version = 1\n").unwrap();
        assert_eq!(procurar(&fundo), Some(repo.join(ARQUIVO)));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Um arquivo que outros usuários podem gravar não escolhe o que o `run` entrega; o de quem
    /// roda, sem escrita para os outros, vale.
    #[cfg(unix)]
    #[test]
    fn carregar_recusa_arquivo_que_outros_gravam() {
        use std::os::unix::fs::PermissionsExt;
        let base = std::env::temp_dir().join(format!("coffrebox-carregar-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let caminho = base.join(ARQUIVO);
        std::fs::write(&caminho, "version = 1\n[env]\nA = \"c/i\"\n").unwrap();
        std::fs::set_permissions(&caminho, std::fs::Permissions::from_mode(0o666)).unwrap();
        let erro = carregar(&caminho).unwrap_err().to_string();
        assert!(erro.contains(&caminho.display().to_string()), "{erro}");
        std::fs::set_permissions(&caminho, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(carregar(&caminho).unwrap().env.len(), 1);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn variaveis_que_mudam_o_carregamento_sao_perigosas() {
        for nome in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "BASH_ENV",
            "NODE_OPTIONS",
            "PATH",
        ] {
            assert!(variavel_perigosa(nome), "{nome}");
        }
        for nome in ["DATABASE_URL", "PATH_DO_CERT", "NODE_ENV", "OLD_PATH"] {
            assert!(!variavel_perigosa(nome), "{nome}");
        }
    }

    /// Um `.coffrebox.toml` que é link para outro arquivo: o link é substituído, o destino fica.
    #[cfg(unix)]
    #[test]
    fn gravar_nao_segue_link() {
        let base = std::env::temp_dir().join(format!("coffrebox-gravar-{}", std::process::id()));
        std::fs::create_dir_all(&base).unwrap();
        let alvo = base.join("bashrc-ficticio");
        std::fs::write(&alvo, "original\n").unwrap();
        let caminho = base.join(ARQUIVO);
        std::os::unix::fs::symlink(&alvo, &caminho).unwrap();
        gravar(&caminho, "version = 1\n").unwrap();
        assert_eq!(std::fs::read_to_string(&alvo).unwrap(), "original\n");
        assert!(!std::fs::symlink_metadata(&caminho).unwrap().is_symlink());
        assert_eq!(std::fs::read_to_string(&caminho).unwrap(), "version = 1\n");
        let _ = std::fs::remove_dir_all(&base);
    }
}
