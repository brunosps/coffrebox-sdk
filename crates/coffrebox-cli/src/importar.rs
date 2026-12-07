//! `coffre import env|markdown|dir` (RF-10): lê a origem aqui, mostra a prévia só com nomes,
//! pergunta e grava numa mutação só. Nenhum valor aparece em saída, log ou erro (RF-10.5).

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use anyhow::Result;
use coffrebox_core::item::{ItemPayload, MAX_FILE_BYTES};
use serde_json::json;
use uuid::Uuid;
use zeroize::Zeroize;
use zeroize::Zeroizing;

use crate::contrato::{Codigo, emitir, falha};
use crate::i18n::texto as t;

/// Itens de uma mutação, como o servidor aceita (`MAX_ITENS_POR_MUTACAO`).
pub const MAX_ITENS: usize = 1000;
/// Corpo de uma mutação, com margem abaixo dos 2 MiB do servidor.
pub const MAX_CORPO: usize = 1536 * 1024;
/// O texto de um `.env` ou Markdown que a CLI aceita ler.
const MAX_TEXTO: u64 = 4 * 1024 * 1024;
/// Nome de item vindo de um título e rótulo do Markdown ou de um caminho da pasta.
pub const MAX_NOME: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Formato {
    Env,
    Markdown,
    Dir,
}

/// Onde uma linha ou um arquivo estava na origem.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Onde {
    Linha(usize),
    Caminho(String),
}

/// Por que algo da origem não vira item. Nenhum motivo carrega valor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Motivo {
    Nome,
    Aspas,
    DepoisDasAspas,
    Fragmento,
    SemValor,
    SemIgual,
    /// Vale a ocorrência desta linha.
    Repetido(usize),
    SemRotulo,
    /// Tamanho do arquivo, acima de 64 KiB.
    Grande(u64),
    Link,
    NaoComum,
    NomeNaoUtf8,
    Ilegivel(String),
    /// O arquivo mudou entre a conferência e a leitura.
    Mudou,
    NomeLongo,
    /// Rótulo do Markdown com cara de valor: fica de fora e só a linha aparece.
    RotuloSuspeito,
    /// O cofre tem mais de um item com este nome: não dá para saber qual trocar.
    Ambiguo,
    /// O item do cofre é de outro tipo (texto ou arquivo): a importação não troca o tipo.
    TipoDiferente,
}

impl Motivo {
    /// Código estável (testes e `--json`).
    pub fn codigo(&self) -> String {
        match self {
            Motivo::Nome => "nome".into(),
            Motivo::Aspas => "aspas".into(),
            Motivo::DepoisDasAspas => "depois_das_aspas".into(),
            Motivo::Fragmento => "fragmento".into(),
            Motivo::SemValor => "sem_valor".into(),
            Motivo::SemIgual => "sem_igual".into(),
            Motivo::Repetido(linha) => format!("repetido:{linha}"),
            Motivo::SemRotulo => "sem_rotulo".into(),
            Motivo::Grande(_) => "grande".into(),
            Motivo::Link => "link".into(),
            Motivo::NaoComum => "nao_comum".into(),
            Motivo::NomeNaoUtf8 => "nome_nao_utf8".into(),
            Motivo::Ilegivel(_) => "ilegivel".into(),
            Motivo::Mudou => "mudou".into(),
            Motivo::NomeLongo => "nome_longo".into(),
            Motivo::RotuloSuspeito => "rotulo_suspeito".into(),
            Motivo::Ambiguo => "ambiguo".into(),
            Motivo::TipoDiferente => "tipo_diferente".into(),
        }
    }

    fn texto(&self) -> String {
        match self {
            Motivo::Nome => t("importar.motivo.nome").to_string(),
            Motivo::Aspas => t("importar.motivo.aspas").to_string(),
            Motivo::DepoisDasAspas => t("importar.motivo.depois_das_aspas").to_string(),
            Motivo::Fragmento => t("importar.motivo.fragmento").to_string(),
            Motivo::SemValor => t("importar.motivo.sem_valor").to_string(),
            Motivo::SemIgual => t("importar.motivo.sem_igual").to_string(),
            Motivo::Repetido(linha) => tr!("importar.motivo.repetido", linha = linha),
            Motivo::SemRotulo => t("importar.motivo.sem_rotulo").to_string(),
            Motivo::Grande(tamanho) => tr!(
                "importar.motivo.grande",
                tamanho = tamanho,
                maximo = MAX_FILE_BYTES
            ),
            Motivo::Link => t("importar.motivo.link").to_string(),
            Motivo::NaoComum => t("importar.motivo.nao_comum").to_string(),
            Motivo::NomeNaoUtf8 => t("importar.motivo.nome_nao_utf8").to_string(),
            Motivo::Ilegivel(erro) => tr!("importar.motivo.ilegivel", erro = erro),
            Motivo::Mudou => t("importar.motivo.mudou").to_string(),
            Motivo::NomeLongo => tr!("importar.motivo.nome_longo", maximo = MAX_NOME),
            Motivo::RotuloSuspeito => t("importar.motivo.rotulo_suspeito").to_string(),
            Motivo::Ambiguo => t("importar.motivo.ambiguo").to_string(),
            Motivo::TipoDiferente => t("importar.motivo.tipo_diferente").to_string(),
        }
    }
}

/// Uma linha ou um arquivo que não vira item: onde, o nome quando ele tem forma de nome, e o motivo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recusada {
    pub onde: Onde,
    pub nome: Option<String>,
    pub motivo: Motivo,
}

/// A origem lida: os itens prontos para cifrar, cada um com o lugar de onde veio, e o que ficou
/// de fora.
pub struct Lido {
    pub itens: Vec<(ItemPayload, Onde)>,
    pub recusadas: Vec<Recusada>,
}

// ---------- Texto: espaços e linhas como no JavaScript do cofre web ----------

/// Espaço para `trim` e `\s` do JavaScript: o `White_Space` do Unicode menos o U+0085, mais o
/// U+FEFF. Assim o leitor do `.env` corta igual ao da web.
fn espaco(c: char) -> bool {
    (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}'
}

fn aparar(s: &str) -> &str {
    s.trim_matches(espaco)
}

fn aparar_inicio(s: &str) -> &str {
    s.trim_start_matches(espaco)
}

/// As linhas, quebradas em `\r\n`, `\n` ou `\r`, e quantas contam (a quebra no fim não conta).
fn linhas(texto: &str) -> (Vec<&str>, usize) {
    let mut saida = Vec::new();
    let mut inicio = 0;
    let bytes = texto.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\n' => {
                saida.push(&texto[inicio..i]);
                i += 1;
                inicio = i;
            }
            b'\r' => {
                saida.push(&texto[inicio..i]);
                i += if bytes.get(i + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
                inicio = i;
            }
            _ => i += 1,
        }
    }
    saida.push(&texto[inicio..]);
    let total = if texto.ends_with(['\n', '\r']) {
        saida.len() - 1
    } else {
        saida.len()
    };
    (saida, total)
}

// ---------- `.env`: porte do `lerDotenv` (web/assets/controllers/dotenv.js) ----------

/// Uma variável lida do `.env`.
pub struct Variavel {
    pub nome: String,
    pub valor: Zeroizing<String>,
    pub linha: usize,
}

pub struct LidoEnv {
    pub variaveis: Vec<Variavel>,
    pub ignoradas: Vec<Recusada>,
    /// Quantas linhas o arquivo tem: só a paridade com a web confere.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "conferido no teste de paridade com a web")
    )]
    pub linhas: usize,
}

const TAMANHO_DO_NOME: usize = 128;

fn nome_valido(nome: &str) -> bool {
    let mut chars = nome.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && nome.len() <= TAMANHO_DO_NOME
}

/// Só o que tem forma de nome curto aparece entre as linhas ignoradas: um token, uma URL com senha
/// ou uma linha de chave em base64, não.
fn mostrar(nome: &str) -> Option<String> {
    let forma = (1..=40).contains(&nome.len())
        && nome
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    forma.then(|| nome.to_string())
}

fn comprimento_js(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Linha de uma chave colada sem aspas que termina em `=`: ver `pareceFragmento` na web.
fn parece_fragmento(nome: &str, valor: &str) -> bool {
    if nome.contains('_') {
        return false;
    }
    if comprimento_js(nome) >= 16 {
        return true;
    }
    !valor.is_empty()
        && comprimento_js(nome) >= 6
        && nome.chars().any(|c| c.is_ascii_lowercase())
        && nome
            .chars()
            .any(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
}

/// Valor sem aspas: o comentário só começa com espaço antes do `#`, como no shell.
fn sem_comentario(bruto: &str) -> &str {
    let mut anterior: Option<(usize, char)> = None;
    for (i, c) in bruto.char_indices() {
        if c == '#'
            && let Some((j, a)) = anterior
            && espaco(a)
        {
            return aparar(&bruto[..j]);
        }
        anterior = Some((i, c));
    }
    aparar(bruto)
}

/// Posição das aspas que fecham o valor nesta linha. Nas duplas, `\"` não fecha.
fn fechamento(texto: &str, aspas: char) -> Option<usize> {
    let mut it = texto.char_indices();
    while let Some((i, c)) = it.next() {
        if aspas == '"' && c == '\\' {
            it.next();
            continue;
        }
        if c == aspas {
            return Some(i);
        }
    }
    None
}

fn desescapar(bruto: &str) -> Zeroizing<String> {
    let mut saida = Zeroizing::new(String::with_capacity(bruto.len()));
    let mut it = bruto.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            saida.push(c);
            continue;
        }
        match it.next() {
            Some('n') => saida.push('\n'),
            Some('r') => saida.push('\r'),
            Some('t') => saida.push('\t'),
            Some('"') => saida.push('"'),
            Some('\\') => saida.push('\\'),
            Some(outro) => {
                saida.push('\\');
                saida.push(outro);
            }
            None => saida.push('\\'),
        }
    }
    saida
}

enum Valor {
    Lido {
        valor: Zeroizing<String>,
        sem_aspas: bool,
    },
    Recusado(Motivo),
}

/// `sem_fecho`: a primeira linha cujas aspas (duplas, simples) não fecharam até o fim do arquivo.
/// As do mesmo tipo abertas depois também não fecham, sem reler o arquivo.
fn ler_entre_aspas(
    linhas: &[&str],
    i: usize,
    inicio: &str,
    aspas: char,
    sem_fecho: &mut [usize; 2],
) -> (Valor, usize) {
    let k = usize::from(aspas != '"');
    if i > sem_fecho[k] {
        return (Valor::Recusado(Motivo::Aspas), i + 1);
    }
    let mut ultima = i;
    let mut atual = inicio;
    let mut fim = fechamento(atual, aspas);
    while fim.is_none() && ultima + 1 < linhas.len() {
        ultima += 1;
        atual = linhas[ultima];
        fim = fechamento(atual, aspas);
    }
    let Some(fim) = fim else {
        sem_fecho[k] = i;
        return (Valor::Recusado(Motivo::Aspas), i + 1);
    };
    let depois = aparar(&atual[fim + aspas.len_utf8()..]);
    if !depois.is_empty() && !depois.starts_with('#') {
        let motivo = if ultima == i {
            Motivo::DepoisDasAspas
        } else {
            Motivo::Aspas
        };
        return (Valor::Recusado(motivo), i + 1);
    }
    let bruto = if ultima == i {
        Zeroizing::new(atual[..fim].to_string())
    } else {
        let mut partes = vec![inicio];
        partes.extend_from_slice(&linhas[i + 1..ultima]);
        partes.push(&atual[..fim]);
        Zeroizing::new(partes.join("\n"))
    };
    let valor = if aspas == '"' {
        desescapar(&bruto)
    } else {
        bruto
    };
    (
        Valor::Lido {
            valor,
            sem_aspas: false,
        },
        ultima + 1,
    )
}

fn ler_valor(linhas: &[&str], i: usize, bruto: &str, sem_fecho: &mut [usize; 2]) -> (Valor, usize) {
    let resto = aparar_inicio(bruto);
    match resto.chars().next() {
        Some(aspas @ ('"' | '\'')) => ler_entre_aspas(linhas, i, &resto[1..], aspas, sem_fecho),
        _ => (
            Valor::Lido {
                valor: Zeroizing::new(sem_comentario(bruto).to_string()),
                sem_aspas: true,
            },
            i + 1,
        ),
    }
}

/// Uma linha `NOME=valor` que conta para "vale a última linha": com valor ou com o motivo de não
/// valer.
struct Ocorrencia {
    nome: String,
    linha: usize,
    valor: Option<Zeroizing<String>>,
    motivo: Option<Motivo>,
    oculto: bool,
}

enum Avaliacao {
    Ignorada(Recusada),
    Ocorrencia(Ocorrencia),
}

fn avaliar(nome: &str, numero: usize, lido: Valor) -> Avaliacao {
    let ocorrencia = |valor, motivo, oculto| {
        Avaliacao::Ocorrencia(Ocorrencia {
            nome: nome.to_string(),
            linha: numero,
            valor,
            motivo,
            oculto,
        })
    };
    if let Valor::Lido {
        valor,
        sem_aspas: true,
    } = &lido
        && valor.chars().all(|c| c == '=')
        && parece_fragmento(nome, valor)
    {
        if !nome_valido(nome) {
            return Avaliacao::Ignorada(Recusada {
                onde: Onde::Linha(numero),
                nome: None,
                motivo: Motivo::Fragmento,
            });
        }
        return ocorrencia(None, Some(Motivo::Fragmento), true);
    }
    if !nome_valido(nome) {
        return Avaliacao::Ignorada(Recusada {
            onde: Onde::Linha(numero),
            nome: mostrar(nome),
            motivo: Motivo::Nome,
        });
    }
    match lido {
        Valor::Recusado(motivo) => ocorrencia(None, Some(motivo), false),
        Valor::Lido { valor, .. } if valor.is_empty() => {
            ocorrencia(None, Some(Motivo::SemValor), false)
        }
        Valor::Lido { valor, .. } => ocorrencia(Some(valor), None, false),
    }
}

/// `export` seguido de espaço sai do começo da linha.
fn sem_export(linha: &str) -> &str {
    match linha.strip_prefix("export") {
        Some(resto) if resto.starts_with(espaco) => aparar_inicio(resto),
        _ => linha,
    }
}

/// Uma linha do `.env` a partir da linha `i`: o que ela diz (nada, para linha vazia ou comentário)
/// e a próxima linha a ler (uma entrada entre aspas pode ocupar várias). Ver `lerEntrada` na web.
fn ler_entrada(
    linhas: &[&str],
    i: usize,
    sem_fecho: &mut [usize; 2],
) -> (Option<Avaliacao>, usize) {
    let numero = i + 1;
    let linha = aparar_inicio(linhas[i]);
    if linha.is_empty() || linha.starts_with('#') {
        return (None, i + 1);
    }
    let linha = sem_export(linha);
    let Some(igual) = linha.find('=') else {
        // Sem `=` o conteúdo não aparece: pode ser um segredo colado solto.
        let recusa = Recusada {
            onde: Onde::Linha(numero),
            nome: None,
            motivo: Motivo::SemIgual,
        };
        return (Some(Avaliacao::Ignorada(recusa)), i + 1);
    };
    let (lido, proxima) = ler_valor(linhas, i, &linha[igual + 1..], sem_fecho);
    (
        Some(avaliar(aparar(&linha[..igual]), numero, lido)),
        proxima,
    )
}

/// Nome repetido: vale a última linha, como no shell, mesmo quando ela não vale (sem valor, por
/// exemplo). Devolve as variáveis e as linhas descartadas.
fn resolver_repetidos(ocorrencias: &[Ocorrencia]) -> (Vec<Variavel>, Vec<Recusada>) {
    let mut ultima_de: HashMap<&str, usize> = HashMap::new();
    for (j, o) in ocorrencias.iter().enumerate() {
        ultima_de.insert(o.nome.as_str(), j);
    }
    let mut variaveis = Vec::new();
    let mut descartadas = Vec::new();
    for o in ocorrencias {
        let ultima = &ocorrencias[ultima_de[o.nome.as_str()]];
        let oculto = o.oculto || ultima.oculto;
        let recusa = |motivo| Recusada {
            onde: Onde::Linha(o.linha),
            nome: if oculto { None } else { mostrar(&o.nome) },
            motivo,
        };
        let motivo = if ultima.linha != o.linha {
            Some(Motivo::Repetido(ultima.linha))
        } else {
            o.motivo.clone()
        };
        match (motivo, &o.valor) {
            (Some(motivo), _) => descartadas.push(recusa(motivo)),
            (None, Some(valor)) => variaveis.push(Variavel {
                nome: o.nome.clone(),
                valor: valor.clone(),
                linha: o.linha,
            }),
            (None, None) => {}
        }
    }
    (variaveis, descartadas)
}

fn por_linha(recusadas: &mut [Recusada]) {
    recusadas.sort_by_key(|r| match r.onde {
        Onde::Linha(n) => n,
        Onde::Caminho(_) => 0,
    });
}

/// Lê um `.env` com as mesmas regras do import da web: comentários, `export`, aspas simples
/// literais, duplas com escapes, várias linhas, sem expandir `${VAR}`. Nome repetido: vale a
/// última linha.
pub fn ler_env(texto: &str) -> LidoEnv {
    let normal = texto.strip_prefix('\u{feff}').unwrap_or(texto);
    let (linhas, total) = linhas(normal);
    let mut sem_fecho = [usize::MAX; 2];
    let mut ocorrencias: Vec<Ocorrencia> = Vec::new();
    let mut ignoradas = Vec::new();
    let mut i = 0;
    while i < linhas.len() {
        let (avaliacao, proxima) = ler_entrada(&linhas, i, &mut sem_fecho);
        i = proxima;
        match avaliacao {
            Some(Avaliacao::Ignorada(r)) => ignoradas.push(r),
            Some(Avaliacao::Ocorrencia(o)) => ocorrencias.push(o),
            None => {}
        }
    }
    let (variaveis, descartadas) = resolver_repetidos(&ocorrencias);
    ignoradas.extend(descartadas);
    por_linha(&mut ignoradas);
    LidoEnv {
        variaveis,
        ignoradas,
        linhas: total,
    }
}

// ---------- Markdown (formato do TechSpec, frente 3) ----------

/// O título de uma linha `# …` a `###### …`, sem os `#` de fechamento.
fn titulo(linha: &str) -> Option<&str> {
    let nivel = linha.chars().take_while(|c| *c == '#').count();
    if !(1..=6).contains(&nivel) {
        return None;
    }
    let resto = &linha[nivel..];
    if !resto.is_empty() && !resto.starts_with(char::is_whitespace) {
        return None;
    }
    Some(resto.trim().trim_end_matches('#').trim())
}

/// Rótulo com cara de valor colado (`- postgres://app:senha@db: prod` não tem `": "` antes do
/// `@db`): um endereço, um e-mail ou um trecho longo de letras e números sem espaço. Ele viraria
/// nome de item, visível a todos do cofre e na prévia.
fn rotulo_suspeito(rotulo: &str) -> bool {
    if rotulo.contains("://") || rotulo.contains('@') {
        return true;
    }
    rotulo.split(char::is_whitespace).any(|trecho| {
        trecho.chars().count() >= 24
            && trecho
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=' | '_' | '-'))
            && trecho.chars().any(|c| c.is_ascii_digit())
            && trecho.chars().any(|c| c.is_ascii_alphabetic())
    })
}

/// O rótulo e o valor de uma linha `- Rótulo: valor`, `* Rótulo: valor` ou `Rótulo: valor`,
/// separados no primeiro `": "` (ou `Rótulo:` sem valor), já sem espaços nas pontas e sem as crases
/// de um valor todo entre crases. `None` para linha sem `:`.
fn rotulo_e_valor(linha: &str) -> Option<(&str, &str)> {
    let corpo = linha
        .strip_prefix("- ")
        .or_else(|| linha.strip_prefix("* "))
        .unwrap_or(linha);
    let (rotulo, valor) = match corpo.find(": ") {
        Some(p) => (&corpo[..p], &corpo[p + 2..]),
        None => (corpo.strip_suffix(':')?, ""),
    };
    let valor = valor.trim();
    let valor = valor
        .strip_prefix('`')
        .and_then(|v| v.strip_suffix('`'))
        .filter(|_| valor.len() >= 2)
        .unwrap_or(valor);
    Some((rotulo.trim(), valor))
}

/// O item de uma linha `Rótulo: valor` na seção atual, ou por que ele fica de fora.
fn item_de_markdown(
    rotulo: &str,
    valor: &str,
    secao: Option<&str>,
    numero: usize,
) -> std::result::Result<Variavel, Recusada> {
    let recusa = |motivo| Recusada {
        onde: Onde::Linha(numero),
        nome: None,
        motivo,
    };
    if rotulo.is_empty() {
        return Err(recusa(Motivo::SemRotulo));
    }
    if valor.is_empty() {
        return Err(recusa(Motivo::SemValor));
    }
    if rotulo_suspeito(rotulo) {
        return Err(recusa(Motivo::RotuloSuspeito));
    }
    let nome = match secao {
        Some(s) => format!("{s}/{rotulo}"),
        None => rotulo.to_string(),
    };
    if nome.chars().count() > MAX_NOME {
        return Err(recusa(Motivo::NomeLongo));
    }
    Ok(Variavel {
        nome,
        valor: Zeroizing::new(valor.to_string()),
        linha: numero,
    })
}

/// Nome repetido no Markdown: vale o último, e os anteriores aparecem na prévia.
fn ultimo_de_cada_nome(ocorrencias: Vec<Variavel>) -> (Vec<Variavel>, Vec<Recusada>) {
    let mut ultima_de: HashMap<String, usize> = HashMap::new();
    for o in &ocorrencias {
        ultima_de.insert(o.nome.clone(), o.linha);
    }
    let mut variaveis = Vec::new();
    let mut repetidas = Vec::new();
    for o in ocorrencias {
        let ultima = ultima_de[&o.nome];
        if ultima == o.linha {
            variaveis.push(o);
        } else {
            repetidas.push(Recusada {
                onde: Onde::Linha(o.linha),
                nome: Some(o.nome.clone()),
                motivo: Motivo::Repetido(ultima),
            });
        }
    }
    (variaveis, repetidas)
}

/// Lê um Markdown de credenciais: `- Rótulo: valor`, `* Rótulo: valor` ou `Rótulo: valor`, com o
/// título mais recente (de qualquer nível) como seção: `Seção/Rótulo`. Linhas em branco, títulos,
/// blocos de código cercados e linhas sem `:` ficam de fora sem aviso. Nome repetido: vale o último.
pub fn ler_markdown(texto: &str) -> (Vec<Variavel>, Vec<Recusada>) {
    let normal = texto.strip_prefix('\u{feff}').unwrap_or(texto);
    let (linhas, _) = linhas(normal);
    let mut secao: Option<&str> = None;
    let mut em_codigo = false;
    let mut ocorrencias: Vec<Variavel> = Vec::new();
    let mut recusadas = Vec::new();
    for (i, bruta) in linhas.iter().enumerate() {
        let linha = bruta.trim();
        if linha.starts_with("```") || linha.starts_with("~~~") {
            em_codigo = !em_codigo;
        } else if em_codigo || linha.is_empty() {
            // Bloco de código e linha em branco ficam de fora sem aviso.
        } else if let Some(t) = titulo(linha) {
            secao = (!t.is_empty()).then_some(t);
        } else if let Some((rotulo, valor)) = rotulo_e_valor(linha) {
            match item_de_markdown(rotulo, valor, secao, i + 1) {
                Ok(item) => ocorrencias.push(item),
                Err(recusa) => recusadas.push(recusa),
            }
        }
    }
    let (variaveis, repetidas) = ultimo_de_cada_nome(ocorrencias);
    recusadas.extend(repetidas);
    por_linha(&mut recusadas);
    (variaveis, recusadas)
}

// ---------- Pasta: cada arquivo vira item de arquivo ----------

/// Lê no máximo `limite` bytes num buffer de tamanho fixo (nenhuma realocação deixa cópia sem
/// zerar). `None` quando o arquivo passa do limite.
pub(crate) fn ler_limitado(
    arquivo: &mut File,
    limite: usize,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut bytes = Zeroizing::new(vec![0u8; limite + 1]);
    let mut lidos = 0;
    while lidos < bytes.len() {
        match arquivo.read(&mut bytes[lidos..]) {
            Ok(0) => break,
            Ok(n) => lidos += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    if lidos > limite {
        return Ok(None);
    }
    bytes.truncate(lidos);
    Ok(Some(bytes))
}

/// Abre sem esperar por um FIFO trocado no meio do caminho e, com `sem_link`, sem seguir link
/// (no Windows, abre o próprio ponto de nova análise, e a conferência no descritor o recusa).
fn abrir_arquivo(caminho: &Path, sem_link: bool) -> io::Result<File> {
    let mut opcoes = std::fs::OpenOptions::new();
    opcoes.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let link = if sem_link { nix::libc::O_NOFOLLOW } else { 0 };
        opcoes.custom_flags(link | nix::libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    if sem_link {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opcoes.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opcoes.open(caminho)
}

/// Arquivos lidos de uma pasta: caminho relativo e conteúdo.
pub type Arquivos = Vec<(String, Zeroizing<Vec<u8>>)>;

/// Por que a leitura da pasta parou antes do fim.
pub enum ErroDaPasta {
    /// A pasta (a raiz) não abre.
    Io(io::Error),
    /// Mais arquivos ou mais bytes do que cabe numa importação: parar cedo evita ler e guardar
    /// uma árvore enorme (um `node_modules`, por exemplo) só para recusar depois.
    Grande,
    /// Entradas ou níveis demais (pastas vazias, links, arquivos grandes não contam como arquivo).
    Funda,
}

/// Quantas entradas (de qualquer tipo) e quantos níveis a leitura de uma pasta visita.
pub const MAX_ENTRADAS: usize = 20_000;
pub const MAX_NIVEIS: usize = 64;

/// Lê um arquivo da pasta que tinha `tamanho` bytes na conferência, num buffer desse tamanho.
fn ler_arquivo_da_pasta(
    caminho: &Path,
    tamanho: u64,
) -> std::result::Result<Zeroizing<Vec<u8>>, Motivo> {
    let ilegivel = |e: io::Error| Motivo::Ilegivel(e.to_string());
    let mut arquivo = abrir_arquivo(caminho, true).map_err(ilegivel)?;
    // De novo no descritor aberto: o caminho pode ter sido trocado depois da conferência.
    let meta = arquivo.metadata().map_err(ilegivel)?;
    if !meta.is_file() {
        return Err(Motivo::NaoComum);
    }
    let esperado = usize::try_from(tamanho)
        .unwrap_or(usize::MAX)
        .min(MAX_FILE_BYTES);
    match ler_limitado(&mut arquivo, esperado).map_err(ilegivel)? {
        Some(bytes) => Ok(bytes),
        // Cresceu depois da conferência.
        None => Err(Motivo::Mudou),
    }
}

/// O que uma entrada da pasta é para a importação.
enum Entrada {
    /// `.git` (pasta, arquivo ou link): fica de fora sem aviso.
    Pular,
    Recusa(Recusada),
    Pasta(std::path::PathBuf, Vec<String>),
    /// Arquivo comum a ler: caminho, nome mostrado (relativo, com `/`) e tamanho na conferência.
    Arquivo(std::path::PathBuf, String, u64),
}

/// Classifica uma entrada sem seguir link e sem ler o conteúdo.
fn classificar_entrada(entrada: &std::fs::DirEntry, prefixo: &[String]) -> Entrada {
    let caminho = entrada.path();
    let nome_os = entrada.file_name();
    let mut partes = prefixo.to_vec();
    partes.push(nome_os.to_string_lossy().into_owned());
    let mostrado = partes.join("/");
    let recusa = |motivo| {
        Entrada::Recusa(Recusada {
            onde: Onde::Caminho(mostrado.clone()),
            nome: None,
            motivo,
        })
    };
    let Some(nome) = nome_os.to_str() else {
        return recusa(Motivo::NomeNaoUtf8);
    };
    // `.git` fica de fora como pasta, como arquivo (worktrees, submódulos) ou como link.
    if nome == ".git" {
        return Entrada::Pular;
    }
    let meta = match std::fs::symlink_metadata(&caminho) {
        Ok(m) => m,
        Err(e) => return recusa(Motivo::Ilegivel(e.to_string())),
    };
    if meta.file_type().is_symlink() {
        recusa(Motivo::Link)
    } else if meta.is_dir() {
        Entrada::Pasta(caminho, partes)
    } else if !meta.is_file() {
        recusa(Motivo::NaoComum)
    } else if meta.len() > MAX_FILE_BYTES as u64 {
        recusa(Motivo::Grande(meta.len()))
    } else if mostrado.chars().count() > MAX_NOME {
        recusa(Motivo::NomeLongo)
    } else {
        Entrada::Arquivo(caminho, mostrado, meta.len())
    }
}

/// As entradas de uma pasta, ordenadas. Uma subpasta que não abre vira recusa (`Ok(None)`); a
/// raiz que não abre é erro.
fn listar(
    pasta: &Path,
    prefixo: &[String],
    recusadas: &mut Vec<Recusada>,
) -> std::result::Result<Option<Vec<std::fs::DirEntry>>, ErroDaPasta> {
    let lista = std::fs::read_dir(pasta).and_then(|d| d.collect::<io::Result<Vec<_>>>());
    match lista {
        Ok(mut entradas) => {
            entradas.sort_by_key(|e| e.file_name());
            Ok(Some(entradas))
        }
        Err(e) if prefixo.is_empty() => Err(ErroDaPasta::Io(e)),
        Err(e) => {
            recusadas.push(Recusada {
                onde: Onde::Caminho(prefixo.join("/")),
                nome: None,
                motivo: Motivo::Ilegivel(e.to_string()),
            });
            Ok(None)
        }
    }
}

/// O estado da leitura de uma pasta: o que entrou, o que ficou de fora e os limites.
#[derive(Default)]
struct LeituraDaPasta {
    arquivos: Arquivos,
    recusadas: Vec<Recusada>,
    total: u64,
    visitadas: usize,
    pendentes: Vec<(std::path::PathBuf, Vec<String>)>,
}

impl LeituraDaPasta {
    /// As entradas de uma pasta: subpastas vão para a fila, arquivos são lidos.
    fn visitar(
        &mut self,
        pasta: &Path,
        prefixo: &[String],
    ) -> std::result::Result<(), ErroDaPasta> {
        if prefixo.len() > MAX_NIVEIS {
            return Err(ErroDaPasta::Funda);
        }
        let Some(entradas) = listar(pasta, prefixo, &mut self.recusadas)? else {
            return Ok(());
        };
        self.visitadas += entradas.len();
        if self.visitadas > MAX_ENTRADAS {
            return Err(ErroDaPasta::Funda);
        }
        for entrada in entradas.iter().rev() {
            match classificar_entrada(entrada, prefixo) {
                Entrada::Pular => {}
                Entrada::Recusa(r) => self.recusadas.push(r),
                Entrada::Pasta(caminho, dentro) => self.pendentes.push((caminho, dentro)),
                Entrada::Arquivo(caminho, mostrado, tamanho) => {
                    self.incluir(&caminho, mostrado, tamanho)?
                }
            }
        }
        Ok(())
    }

    /// Lê um arquivo comum, parando cedo acima do limite de uma importação.
    fn incluir(
        &mut self,
        caminho: &Path,
        mostrado: String,
        tamanho: u64,
    ) -> std::result::Result<(), ErroDaPasta> {
        self.total += tamanho;
        if self.arquivos.len() >= MAX_ITENS || self.total > MAX_CORPO as u64 {
            return Err(ErroDaPasta::Grande);
        }
        match ler_arquivo_da_pasta(caminho, tamanho) {
            Ok(bytes) => self.arquivos.push((mostrado, bytes)),
            Err(motivo) => self.recusadas.push(Recusada {
                onde: Onde::Caminho(mostrado),
                nome: None,
                motivo,
            }),
        }
        Ok(())
    }
}

/// Percorre `raiz` sem seguir links simbólicos e sem `.git` (pasta ou arquivo). Cada arquivo comum
/// vira um item de arquivo com o caminho relativo (separado por `/`) como nome; o resto vai para as
/// recusadas. Para cedo acima de `MAX_ITENS` arquivos, `MAX_CORPO` bytes, `MAX_ENTRADAS` entradas
/// ou `MAX_NIVEIS` níveis.
pub fn ler_pasta(raiz: &Path) -> std::result::Result<(Arquivos, Vec<Recusada>), ErroDaPasta> {
    let mut leitura = LeituraDaPasta {
        pendentes: vec![(raiz.to_path_buf(), Vec::new())],
        ..LeituraDaPasta::default()
    };
    while let Some((pasta, prefixo)) = leitura.pendentes.pop() {
        leitura.visitar(&pasta, &prefixo)?;
    }
    let LeituraDaPasta {
        mut arquivos,
        mut recusadas,
        ..
    } = leitura;
    arquivos.sort_by(|a, b| a.0.cmp(&b.0));
    recusadas.sort_by(|a, b| match (&a.onde, &b.onde) {
        (Onde::Caminho(x), Onde::Caminho(y)) => x.cmp(y),
        _ => std::cmp::Ordering::Equal,
    });
    Ok((arquivos, recusadas))
}

// ---------- A origem ----------

/// Problema com um arquivo local (não existe, sem permissão): é configuração (3), cuja dica diz
/// para corrigir o arquivo indicado. O 6 e o 7 falam do cofre.
pub(crate) fn codigo_local(erro: &io::Error) -> Codigo {
    match erro.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => Codigo::Configuracao,
        _ => Codigo::Interno,
    }
}

fn falha_de_leitura(caminho: &Path, erro: &io::Error) -> anyhow::Error {
    let codigo = codigo_local(erro);
    falha(
        codigo,
        tr!(
            "importar.origem_ler",
            caminho = caminho.display(),
            erro = erro
        ),
    )
}

/// O texto de um `.env` ou Markdown, até 4 MiB e em UTF-8.
fn ler_texto(caminho: &Path) -> Result<Zeroizing<String>> {
    let meta = std::fs::metadata(caminho).map_err(|e| falha_de_leitura(caminho, &e))?;
    if !meta.is_file() {
        return Err(falha(
            Codigo::Uso,
            tr!("importar.nao_e_arquivo", caminho = caminho.display()),
        ));
    }
    // Sem esperar por um FIFO trocado no meio do caminho, e conferido de novo no descritor.
    let mut arquivo = abrir_arquivo(caminho, false).map_err(|e| falha_de_leitura(caminho, &e))?;
    if !arquivo
        .metadata()
        .map_err(|e| falha_de_leitura(caminho, &e))?
        .is_file()
    {
        return Err(falha(
            Codigo::Uso,
            tr!("importar.nao_e_arquivo", caminho = caminho.display()),
        ));
    }
    let bytes = ler_limitado(&mut arquivo, MAX_TEXTO as usize)
        .map_err(|e| falha_de_leitura(caminho, &e))?
        .ok_or_else(|| {
            falha(
                Codigo::Uso,
                tr!(
                    "importar.origem_grande",
                    caminho = caminho.display(),
                    maximo = MAX_TEXTO
                ),
            )
        })?;
    let texto = std::str::from_utf8(&bytes).map_err(|_| {
        falha(
            Codigo::Uso,
            tr!("importar.nao_e_texto", caminho = caminho.display()),
        )
    })?;
    Ok(Zeroizing::new(texto.to_string()))
}

/// Lê a origem inteira antes de qualquer rede.
pub fn ler_origem(formato: Formato, caminho: &Path) -> Result<Lido> {
    match formato {
        Formato::Env | Formato::Markdown => {
            let texto = ler_texto(caminho)?;
            let (variaveis, recusadas) = if formato == Formato::Env {
                let lido = ler_env(&texto);
                (lido.variaveis, lido.ignoradas)
            } else {
                ler_markdown(&texto)
            };
            let itens = variaveis
                .iter()
                .map(|v| {
                    (
                        ItemPayload::new_secret(&v.nome, &**v.valor),
                        Onde::Linha(v.linha),
                    )
                })
                .collect();
            Ok(Lido { itens, recusadas })
        }
        Formato::Dir => {
            let meta =
                std::fs::symlink_metadata(caminho).map_err(|e| falha_de_leitura(caminho, &e))?;
            if !meta.is_dir() {
                return Err(falha(
                    Codigo::Uso,
                    tr!("importar.nao_e_pasta", caminho = caminho.display()),
                ));
            }
            let (arquivos, recusadas) = ler_pasta(caminho).map_err(|e| match e {
                ErroDaPasta::Io(e) => falha_de_leitura(caminho, &e),
                ErroDaPasta::Funda => falha(
                    Codigo::Uso,
                    tr!(
                        "importar.pasta_funda",
                        caminho = caminho.display(),
                        entradas = MAX_ENTRADAS,
                        niveis = MAX_NIVEIS
                    ),
                ),
                ErroDaPasta::Grande => falha(
                    Codigo::Uso,
                    tr!(
                        "importar.pasta_grande",
                        caminho = caminho.display(),
                        itens = MAX_ITENS,
                        maximo = MAX_CORPO / 1024
                    ),
                ),
            })?;
            let itens = arquivos
                .iter()
                .map(|(nome, bytes)| {
                    Ok((
                        ItemPayload::new_file(nome, bytes)?,
                        Onde::Caminho(nome.clone()),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(Lido { itens, recusadas })
        }
    }
}

// ---------- Plano, prévia e gravação ----------

/// Conta bytes sem guardá-los (tamanho do JSON de um item, sem copiar o valor).
struct Contador(usize);

impl io::Write for Contador {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Tamanho aproximado, para cima, do corpo da mutação com estes itens, antes de cifrar: envelope em
/// base64url do nonce, do JSON e da etiqueta, mais o id, a versão, o SHA e a entrada no manifesto.
/// O manifesto novo leva também as entradas que o cofre já tem (`manifesto_atual`, em bytes).
pub fn corpo_estimado(itens: &[ItemPayload], manifesto_atual: usize) -> usize {
    let por_item: usize = itens
        .iter()
        .map(|p| {
            let mut c = Contador(0);
            let _ = serde_json::to_writer(&mut c, p);
            let cifrado = 24 + c.0 + 16;
            "cfb1.item.".len() + cifrado.div_ceil(3) * 4 + 400
        })
        .sum();
    por_item + manifesto_atual * 2 + 4096
}

/// O que a importação faz com cada item lido.
pub struct Plano {
    pub novos: Vec<ItemPayload>,
    /// Montados a partir do item do cofre: só o valor (e a marca de arquivo) mudam.
    pub substituidos: Vec<ItemPayload>,
    pub pulados: Vec<String>,
    /// Além das recusas da leitura: nome repetido no cofre e troca de tipo.
    pub recusadas: Vec<Recusada>,
}

/// Separa novos, pulados (conflito sem `--overwrite`) e substituídos. Um nome que o cofre tem mais
/// de uma vez fica de fora (não dá para saber qual trocar), e a substituição não troca o tipo
/// (texto ou arquivo): o resto do item (nota, usuário, site) continua.
pub fn planejar(
    itens: Vec<(ItemPayload, Onde)>,
    cofre: &[&ItemPayload],
    substituir: bool,
) -> Plano {
    let mut por_nome: HashMap<&str, Vec<&ItemPayload>> = HashMap::new();
    for p in cofre {
        por_nome.entry(p.nome.as_str()).or_default().push(p);
    }
    let mut plano = Plano {
        novos: Vec::new(),
        substituidos: Vec::new(),
        pulados: Vec::new(),
        recusadas: Vec::new(),
    };
    for (item, onde) in itens {
        let recusar = |motivo| Recusada {
            onde: onde.clone(),
            nome: Some(item.nome.clone()),
            motivo,
        };
        match por_nome.get(item.nome.as_str()).map(Vec::as_slice) {
            None | Some([]) => plano.novos.push(item),
            Some([_, _, ..]) => plano.recusadas.push(recusar(Motivo::Ambiguo)),
            Some([_]) if !substituir => plano.pulados.push(item.nome.clone()),
            Some([atual]) if atual.arquivo.is_some() != item.arquivo.is_some() => {
                plano.recusadas.push(recusar(Motivo::TipoDiferente));
            }
            Some([atual]) => {
                let mut novo = (*atual).clone();
                let mut antigo = std::mem::replace(&mut novo.valor, item.valor.clone());
                antigo.zeroize();
                novo.arquivo = item.arquivo;
                plano.substituidos.push(novo);
            }
        }
    }
    plano
}

fn nomes(itens: &[ItemPayload]) -> Vec<&str> {
    itens.iter().map(|p| p.nome.as_str()).collect()
}

fn lista(nomes: &[&str]) -> String {
    nomes.join(", ")
}

fn linha_de_recusa(r: &Recusada) -> String {
    let motivo = r.motivo.texto();
    match (&r.onde, &r.nome) {
        (Onde::Linha(n), Some(nome)) => tr!(
            "importar.recusa_linha_nome",
            linha = n,
            nome = nome,
            motivo = motivo
        ),
        (Onde::Linha(n), None) => tr!("importar.recusa_linha", linha = n, motivo = motivo),
        (Onde::Caminho(c), _) => tr!("importar.recusa_caminho", caminho = c, motivo = motivo),
    }
}

fn recusa_json(r: &Recusada) -> serde_json::Value {
    let mut v = match &r.onde {
        Onde::Linha(n) => json!({ "line": n }),
        Onde::Caminho(c) => json!({ "path": c }),
    };
    v["name"] = json!(r.nome);
    v["reason"] = json!(r.motivo.codigo());
    v
}

/// `coffre import`: prévia só com nomes; com conflito, o padrão é pular; grava numa mutação só.
pub async fn cmd_import(
    http: &reqwest::Client,
    formato: Formato,
    origem: &Path,
    vault_ref: &str,
    substituir: bool,
    sim: bool,
) -> Result<()> {
    // Tudo é lido antes de abrir a sessão e o cofre.
    let lido = ler_origem(formato, origem)?;
    let sess = crate::load_session()?;
    let keyset = crate::session_keyset(&sess)?;
    let vault_id: Uuid = crate::resolve_vault_id(http, &sess, &keyset, vault_ref).await?;
    let (snap, trusted) = crate::open_trusted_vault(http, &sess, &keyset, vault_id).await?;
    let nome_do_cofre = trusted.snapshot.meta.nome.clone();
    let cofre: Vec<&ItemPayload> = trusted.snapshot.items.iter().map(|i| &i.payload).collect();
    let mut plano = planejar(lido.itens, &cofre, substituir);
    let mut recusadas = lido.recusadas;
    recusadas.append(&mut plano.recusadas);

    informar!("{}", tr!("importar.previa", cofre = nome_do_cofre));
    if !plano.novos.is_empty() {
        informar!(
            "{}",
            tr!(
                "importar.novos",
                n = plano.novos.len(),
                nomes = lista(&nomes(&plano.novos))
            )
        );
    }
    if !plano.pulados.is_empty() {
        let pulados: Vec<&str> = plano.pulados.iter().map(String::as_str).collect();
        informar!(
            "{}",
            tr!(
                "importar.conflitos_pular",
                n = pulados.len(),
                nomes = lista(&pulados)
            )
        );
    }
    if !plano.substituidos.is_empty() {
        informar!(
            "{}",
            tr!(
                "importar.conflitos_substituir",
                n = plano.substituidos.len(),
                nomes = lista(&nomes(&plano.substituidos))
            )
        );
    }
    if !recusadas.is_empty() {
        informar!("{}", tr!("importar.recusadas", n = recusadas.len()));
        for r in &recusadas {
            informar!("  {}", linha_de_recusa(r));
        }
    }

    let resultado = |gravou: bool| {
        let (criados, substituidos) = if gravou {
            (nomes(&plano.novos), nomes(&plano.substituidos))
        } else {
            (Vec::new(), Vec::new())
        };
        json!({
            "vault_id": vault_id,
            "created": criados,
            "replaced": substituidos,
            "skipped": plano.pulados,
            "not_importable": recusadas.iter().map(recusa_json).collect::<Vec<_>>(),
        })
    };
    let total = plano.novos.len() + plano.substituidos.len();
    if total == 0 {
        emitir(|| resultado(false), || t("importar.nada").to_string());
        return Ok(());
    }
    if total > MAX_ITENS {
        return Err(falha(
            Codigo::Uso,
            tr!("importar.muitos", n = total, maximo = MAX_ITENS),
        ));
    }
    let gravar: Vec<ItemPayload> = plano
        .novos
        .iter()
        .chain(&plano.substituidos)
        .cloned()
        .collect();
    let estimado = corpo_estimado(&gravar, snap.manifest.len());
    if estimado > MAX_CORPO {
        return Err(falha(
            Codigo::Uso,
            tr!(
                "importar.grande_demais",
                tamanho = estimado.div_ceil(1024),
                maximo = MAX_CORPO / 1024
            ),
        ));
    }
    if !sim
        && !crate::perguntar_sim(
            &tr!("importar.confirmar", n = total, cofre = nome_do_cofre),
            false,
        )?
    {
        return Err(falha(Codigo::Uso, t("importar.cancelado")));
    }
    crate::gravar_itens(http, &sess, &keyset, vault_id, &snap, &trusted, &gravar).await?;
    emitir(
        || resultado(true),
        || {
            tr!(
                "importar.gravados",
                n = total,
                cofre = nome_do_cofre,
                novos = plano.novos.len(),
                substituidos = plano.substituidos.len()
            )
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    /// Itens por nome.
    fn por_nome(variaveis: &[Variavel]) -> BTreeMap<&str, (&str, usize)> {
        variaveis
            .iter()
            .map(|v| (v.nome.as_str(), (v.valor.as_str(), v.linha)))
            .collect()
    }

    /// Os casos comuns com a web (`web/tests/dotenv_casos.test.mjs` lê o mesmo arquivo).
    #[test]
    fn casos_comuns_do_env_dao_o_mesmo_que_a_web() {
        let casos: serde_json::Value =
            serde_json::from_str(include_str!("../tests/fixtures/dotenv_casos.json")).unwrap();
        let casos = casos["casos"].as_array().unwrap();
        assert!(casos.len() >= 25);
        for caso in casos {
            let titulo = caso["titulo"].as_str().unwrap();
            let lido = ler_env(caso["texto"].as_str().unwrap());
            let variaveis: Vec<serde_json::Value> = lido
                .variaveis
                .iter()
                .map(|v| json!([v.nome, v.valor.as_str(), v.linha]))
                .collect();
            let ignoradas: Vec<serde_json::Value> = lido
                .ignoradas
                .iter()
                .map(|r| {
                    let Onde::Linha(n) = r.onde else {
                        panic!("{titulo}")
                    };
                    json!([n, r.nome, r.motivo.codigo()])
                })
                .collect();
            assert_eq!(json!(variaveis), caso["variaveis"], "{titulo}: variáveis");
            assert_eq!(json!(ignoradas), caso["ignoradas"], "{titulo}: ignoradas");
            assert_eq!(json!(lido.linhas), caso["linhas"], "{titulo}: linhas");
        }
    }

    #[test]
    fn aspas_sem_fechar_nao_deixam_a_leitura_lenta() {
        let texto = format!("A=\"x\n{}", "B=\"y\n".repeat(40_000));
        let inicio = std::time::Instant::now();
        let lido = ler_env(&texto);
        assert!(inicio.elapsed().as_secs() < 2);
        assert_eq!(lido.variaveis.len(), 0);
        assert_eq!(lido.ignoradas.len(), 40_001);
    }

    /// O exemplo fictício do TechSpec (frente 3).
    #[test]
    fn markdown_do_techspec() {
        let texto = "# Credenciais do projeto Fictício\n\n## Banco de produção\n- Usuário: app_ficticio\n- Senha: `valor-ficticio-123`\n\n## Stripe\n- Chave secreta: sk_test_ficticio\nWebhook: whsec_ficticio\n";
        let (variaveis, recusadas) = ler_markdown(texto);
        assert!(recusadas.is_empty());
        assert_eq!(
            por_nome(&variaveis),
            BTreeMap::from([
                ("Banco de produção/Senha", ("valor-ficticio-123", 5)),
                ("Banco de produção/Usuário", ("app_ficticio", 4)),
                ("Stripe/Chave secreta", ("sk_test_ficticio", 8)),
                ("Stripe/Webhook", ("whsec_ficticio", 9)),
            ])
        );
    }

    #[test]
    fn markdown_secao_codigo_vazios_e_repetidos() {
        let texto = [
            "Solto: antes de qualquer título", // 1
            "# Projeto",                       // 2
            "Direto: no título de nível 1",    // 3
            "### Fundo",                       // 4
            "* Token: `tok-ficticio`",         // 5
            "```",                             // 6
            "Dentro: do bloco de código",      // 7
            "```",                             // 8
            "Linha sem dois-pontos",           // 9
            "https://exemplo.invalid/caminho", // 10
            ": sem rótulo",                    // 11
            "Vazio:",                          // 12
            "Token: tok-novo",                 // 13
            "## Fecha ##",                     // 14
            "Chave:   valor com espaços   ",   // 15
        ]
        .join("\n");
        let (variaveis, recusadas) = ler_markdown(&texto);
        assert_eq!(
            por_nome(&variaveis),
            BTreeMap::from([
                ("Fecha/Chave", ("valor com espaços", 15)),
                ("Fundo/Token", ("tok-novo", 13)),
                ("Projeto/Direto", ("no título de nível 1", 3)),
                ("Solto", ("antes de qualquer título", 1)),
            ])
        );
        assert_eq!(
            recusadas,
            vec![
                Recusada {
                    onde: Onde::Linha(5),
                    nome: Some("Fundo/Token".into()),
                    motivo: Motivo::Repetido(13)
                },
                Recusada {
                    onde: Onde::Linha(11),
                    nome: None,
                    motivo: Motivo::SemRotulo
                },
                Recusada {
                    onde: Onde::Linha(12),
                    nome: None,
                    motivo: Motivo::SemValor
                },
            ]
        );
    }

    /// O corpo de verdade, montado como o `gravar_itens`: itens cifrados e o manifesto assinado com
    /// as entradas que o cofre já tinha.
    fn corpo_real(itens: &[ItemPayload], ja_no_cofre: usize) -> (usize, usize) {
        use coffrebox_core::item::encrypt_item;
        use coffrebox_core::keys::UserKeyset;
        use coffrebox_core::manifest::{ManifestItemEntry, VaultManifest};
        use coffrebox_core::vault::VaultKey;

        let vk = VaultKey::generate().unwrap();
        let chaves = UserKeyset::generate().unwrap();
        let vault = Uuid::from_u128(1);
        let sha_meta = "0".repeat(64);
        let mut upserts = Vec::new();
        let mut entradas = Vec::new();
        for _ in 0..ja_no_cofre {
            entradas.push(ManifestItemEntry {
                id: coffrebox_core::encoding::random_uuid_v4().unwrap(),
                sha256: "a".repeat(64),
                version: 7,
            });
        }
        let antigo = VaultManifest::new(
            vault,
            9,
            1,
            Uuid::from_u128(2),
            sha_meta.clone(),
            entradas.clone(),
        )
        .unwrap()
        .sign(&chaves)
        .unwrap()
        .0;
        for p in itens {
            let id = coffrebox_core::encoding::random_uuid_v4().unwrap();
            let (ct, sha) = encrypt_item(&vk, vault, id, 1, 1, p).unwrap();
            upserts.push(json!({ "id": id, "version": 1, "key_version": 1, "ciphertext": ct, "sha256": sha }));
            entradas.push(ManifestItemEntry {
                id,
                sha256: sha,
                version: 1,
            });
        }
        let (manifesto, assinatura) =
            VaultManifest::new(vault, 10, 1, Uuid::from_u128(2), sha_meta, entradas)
                .unwrap()
                .sign(&chaves)
                .unwrap();
        let corpo = json!({
            "expected_revision": 9,
            "encrypted_meta": null,
            "upserts": upserts,
            "deletes": [],
            "manifest": manifesto,
            "manifest_sig": assinatura,
        });
        (serde_json::to_vec(&corpo).unwrap().len(), antigo.len())
    }

    #[test]
    fn corpo_estimado_fica_acima_do_real_e_perto_dele() {
        let casos: Vec<(Vec<ItemPayload>, usize)> = vec![
            (vec![ItemPayload::new_secret("A", "x".repeat(1000))], 0),
            (
                vec![
                    ItemPayload::new_secret("A", "x".repeat(1000)),
                    ItemPayload::new_file("b.bin", &vec![7u8; MAX_FILE_BYTES]).unwrap(),
                ],
                0,
            ),
            // Cofre grande: o manifesto novo leva as 3000 entradas que já existiam.
            (
                (0..50)
                    .map(|i| ItemPayload::new_secret(format!("V{i}"), "y".repeat(500)))
                    .collect(),
                3000,
            ),
        ];
        for (itens, ja) in casos {
            let (real, manifesto_atual) = corpo_real(&itens, ja);
            let estimado = corpo_estimado(&itens, manifesto_atual);
            assert!(estimado >= real, "estimado {estimado} < real {real}");
            assert!(
                estimado < real * 2 + 10_000,
                "estimado {estimado} longe do real {real}"
            );
        }
    }

    fn payload_login(nome: &str) -> ItemPayload {
        let mut p = ItemPayload::new_secret(nome, "senha-antiga-ficticia");
        p.tipo = coffrebox_core::item::ItemKind::Login;
        p.usuario = Some("marina".into());
        p.url = Some("https://exemplo.invalid".into());
        p.nota = Some("nota ficticia".into());
        p
    }

    #[test]
    fn plano_pula_por_padrao_e_substitui_sem_trocar_tipo_nem_perder_campos() {
        let login = payload_login("GITHUB");
        let arquivo = ItemPayload::new_file("certs/tls.pem", b"abc").unwrap();
        let duplo_a = ItemPayload::new_secret("DUPLO", "1");
        let duplo_b = ItemPayload::new_secret("DUPLO", "2");
        let cofre = vec![&login, &arquivo, &duplo_a, &duplo_b];
        let lidos = || {
            vec![
                (ItemPayload::new_secret("NOVO", "n"), Onde::Linha(1)),
                (
                    ItemPayload::new_secret("GITHUB", "senha-nova-ficticia"),
                    Onde::Linha(2),
                ),
                (
                    ItemPayload::new_secret("certs/tls.pem", "texto"),
                    Onde::Linha(3),
                ),
                (ItemPayload::new_secret("DUPLO", "3"), Onde::Linha(4)),
            ]
        };

        let pular = planejar(lidos(), &cofre, false);
        assert_eq!(nomes(&pular.novos), ["NOVO"]);
        assert!(pular.substituidos.is_empty());
        assert_eq!(pular.pulados, ["GITHUB", "certs/tls.pem"]);
        assert_eq!(
            pular.recusadas,
            [Recusada {
                onde: Onde::Linha(4),
                nome: Some("DUPLO".into()),
                motivo: Motivo::Ambiguo
            }]
        );

        let trocar = planejar(lidos(), &cofre, true);
        assert_eq!(nomes(&trocar.novos), ["NOVO"]);
        assert!(trocar.pulados.is_empty());
        let [github] = trocar.substituidos.as_slice() else {
            panic!()
        };
        assert_eq!(github.tipo, coffrebox_core::item::ItemKind::Login);
        assert_eq!(github.valor, "senha-nova-ficticia");
        assert_eq!(github.usuario.as_deref(), Some("marina"));
        assert_eq!(github.url.as_deref(), Some("https://exemplo.invalid"));
        assert_eq!(github.nota.as_deref(), Some("nota ficticia"));
        assert_eq!(
            trocar
                .recusadas
                .iter()
                .map(|r| (r.nome.as_deref(), r.motivo.clone()))
                .collect::<Vec<_>>(),
            [
                (Some("certs/tls.pem"), Motivo::TipoDiferente),
                (Some("DUPLO"), Motivo::Ambiguo)
            ]
        );

        // Arquivo sobre arquivo: troca o conteúdo e a marca, e a nota fica.
        let mut com_nota = ItemPayload::new_file("chave.p12", b"antigo").unwrap();
        com_nota.nota = Some("renovar em março".into());
        let novo = ItemPayload::new_file("chave.p12", b"conteudo-novo").unwrap();
        let plano = planejar(
            vec![(novo, Onde::Caminho("chave.p12".into()))],
            &[&com_nota],
            true,
        );
        let [p] = plano.substituidos.as_slice() else {
            panic!()
        };
        assert_eq!(p.bytes_do_arquivo().unwrap().as_slice(), b"conteudo-novo");
        assert_eq!(p.nota.as_deref(), Some("renovar em março"));
    }

    #[test]
    fn markdown_recusa_rotulo_com_cara_de_valor() {
        let texto = [
            "- postgres://app:S3cret@db: prod",
            "- marina@exemplo.invalid: conta",
            "- ghp_A1b2C3d4E5f6G7h8I9j0K1l2: token colado",
            "- Usuário: app_ficticio",
            "- Chave da API 2: valor-ficticio",
        ]
        .join("\n");
        let (variaveis, recusadas) = ler_markdown(&texto);
        assert_eq!(
            variaveis
                .iter()
                .map(|v| v.nome.as_str())
                .collect::<Vec<_>>(),
            ["Usuário", "Chave da API 2"]
        );
        assert_eq!(
            recusadas,
            (1..=3)
                .map(|n| Recusada {
                    onde: Onde::Linha(n),
                    nome: None,
                    motivo: Motivo::RotuloSuspeito
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn pasta_funda_demais_para_cedo() {
        let raiz = pasta_temporaria("funda");
        let mut fundo = raiz.clone();
        for i in 0..=MAX_NIVEIS {
            fundo = fundo.join(format!("n{i}"));
        }
        std::fs::create_dir_all(&fundo).unwrap();
        assert!(matches!(ler_pasta(&raiz), Err(ErroDaPasta::Funda)));
        std::fs::remove_dir_all(raiz).unwrap();
    }

    fn pasta_temporaria(nome: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!(
            "coffre-importar-{nome}-{}",
            coffrebox_core::encoding::random_uuid_v4().unwrap().simple()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn pasta_deixa_git_de_fora_como_pasta_ou_arquivo() {
        let raiz = pasta_temporaria("git");
        std::fs::write(raiz.join("a.pem"), b"a").unwrap();
        std::fs::write(raiz.join(".git"), b"gitdir: ../outro").unwrap();
        std::fs::create_dir_all(raiz.join("sub/.git")).unwrap();
        std::fs::write(raiz.join("sub/.git/HEAD"), b"ref").unwrap();
        std::fs::write(raiz.join("sub/b.key"), b"b").unwrap();
        let Ok((arquivos, recusadas)) = ler_pasta(&raiz) else {
            panic!()
        };
        assert_eq!(
            arquivos.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
            ["a.pem", "sub/b.key"]
        );
        assert!(recusadas.is_empty());
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[test]
    fn pasta_grande_demais_para_cedo() {
        let raiz = pasta_temporaria("muitos");
        for i in 0..=MAX_ITENS {
            std::fs::write(raiz.join(format!("f{i}")), b"x").unwrap();
        }
        assert!(matches!(ler_pasta(&raiz), Err(ErroDaPasta::Grande)));
        std::fs::remove_dir_all(raiz).unwrap();
    }

    /// Nomes e bytes dos arquivos lidos, para comparar de uma vez.
    #[cfg(unix)]
    fn nomes_e_bytes(arquivos: &Arquivos) -> Vec<(&str, &[u8])> {
        arquivos
            .iter()
            .map(|(n, b)| (n.as_str(), b.as_slice()))
            .collect()
    }

    #[cfg(unix)]
    fn recusada(caminho: &str, motivo: Motivo) -> Recusada {
        Recusada {
            onde: Onde::Caminho(caminho.into()),
            nome: None,
            motivo,
        }
    }

    #[cfg(unix)]
    #[test]
    fn pasta_recusa_fifo_sem_travar_e_le_o_vizinho() {
        let raiz = pasta_temporaria("fifo");
        std::fs::write(raiz.join("b.pem"), b"conteudo-b").unwrap();
        let criou = std::process::Command::new("mkfifo")
            .arg(raiz.join("fila"))
            .status()
            .unwrap();
        assert!(criou.success());
        // Abrir a FIFO para ler travaria esperando quem escreva: a leitura roda numa thread e o
        // teste falha se ela não voltar.
        let (tx, rx) = std::sync::mpsc::channel();
        let r = raiz.clone();
        std::thread::spawn(move || {
            let _ = tx.send(ler_pasta(&r).ok());
        });
        let (arquivos, recusadas) = match rx.recv_timeout(std::time::Duration::from_secs(10)) {
            Ok(Some(lido)) => lido,
            Ok(None) => panic!("ler_pasta falhou com uma FIFO na pasta"),
            Err(_) => panic!("ler_pasta travou com uma FIFO na pasta"),
        };
        assert_eq!(
            nomes_e_bytes(&arquivos),
            [("b.pem", b"conteudo-b".as_slice())]
        );
        assert_eq!(recusadas, [recusada("fila", Motivo::NaoComum)]);
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn pasta_recusa_nome_nao_utf8_com_caminho_aproximado() {
        use std::os::unix::ffi::OsStrExt;
        let raiz = pasta_temporaria("utf8");
        std::fs::create_dir_all(raiz.join("sub")).unwrap();
        std::fs::write(raiz.join("a.pem"), b"a").unwrap();
        std::fs::write(raiz.join("sub/c.key"), b"c").unwrap();
        std::fs::write(
            raiz.join("sub")
                .join(std::ffi::OsStr::from_bytes(b"ruim\xff.bin")),
            b"nao-entra",
        )
        .unwrap();
        let Ok((arquivos, recusadas)) = ler_pasta(&raiz) else {
            panic!()
        };
        assert_eq!(
            nomes_e_bytes(&arquivos),
            [("a.pem", b"a".as_slice()), ("sub/c.key", b"c".as_slice())]
        );
        assert_eq!(
            recusadas,
            [recusada("sub/ruim\u{FFFD}.bin", Motivo::NomeNaoUtf8)]
        );
        std::fs::remove_dir_all(raiz).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn pasta_recusa_subpasta_ilegivel_e_le_o_resto() {
        use std::os::unix::fs::PermissionsExt;
        let raiz = pasta_temporaria("ilegivel");
        std::fs::create_dir_all(raiz.join("sub/fechada")).unwrap();
        std::fs::write(raiz.join("a.pem"), b"a").unwrap();
        std::fs::write(raiz.join("sub/c.key"), b"c").unwrap();
        std::fs::write(raiz.join("sub/fechada/x.pem"), b"nao-entra").unwrap();
        let fechada = raiz.join("sub/fechada");
        std::fs::set_permissions(&fechada, std::fs::Permissions::from_mode(0o000)).unwrap();
        let lido = ler_pasta(&raiz);
        // Devolve a permissão antes de conferir, para a limpeza funcionar mesmo se falhar.
        std::fs::set_permissions(&fechada, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(&raiz).unwrap();
        // O root lê a pasta mesmo sem permissão: não há o que conferir.
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let Ok((arquivos, recusadas)) = lido else {
            panic!()
        };
        assert_eq!(
            nomes_e_bytes(&arquivos),
            [("a.pem", b"a".as_slice()), ("sub/c.key", b"c".as_slice())]
        );
        let [r] = recusadas.as_slice() else {
            panic!("{recusadas:?}")
        };
        assert_eq!(r.onde, Onde::Caminho("sub/fechada".into()));
        assert_eq!(r.nome, None);
        assert!(matches!(r.motivo, Motivo::Ilegivel(_)), "{:?}", r.motivo);
    }

    #[cfg(unix)]
    #[test]
    fn pasta_recusa_link_para_pasta_sem_entrar_nele() {
        let raiz = pasta_temporaria("link");
        let alvo = pasta_temporaria("link-alvo");
        std::fs::write(alvo.join("segredo.pem"), b"nao-entra").unwrap();
        std::fs::write(raiz.join("a.pem"), b"a").unwrap();
        std::os::unix::fs::symlink(&alvo, raiz.join("atalho")).unwrap();
        let Ok((arquivos, recusadas)) = ler_pasta(&raiz) else {
            panic!()
        };
        assert_eq!(nomes_e_bytes(&arquivos), [("a.pem", b"a".as_slice())]);
        assert_eq!(recusadas, [recusada("atalho", Motivo::Link)]);
        std::fs::remove_dir_all(raiz).unwrap();
        std::fs::remove_dir_all(alvo).unwrap();
    }
}
