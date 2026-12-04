//! Texto de fora (servidor, cofre, outros membros) antes de chegar ao terminal.
//!
//! Um servidor malicioso ou um membro do cofre pode pôr sequências de escape num nome, numa mensagem
//! de erro ou num valor: ESC/CSI/OSC mudam o título, escrevem no clipboard (OSC 52) e apagam linhas;
//! os controles de direção do Unicode fazem um nome parecer outro. Cada um vira um escape visível
//! (`\u{1b}`), para quem lê ver que havia algo ali.

use std::borrow::Cow;

/// Para texto de uma linha (nomes, e-mails, mensagens): quebra de linha e tab também viram escape,
/// e ninguém forja uma linha a mais na saída.
pub fn linha(texto: &str) -> Cow<'_, str> {
    escapar(texto, |c| perigoso(c) || c == '\n' || c == '\t')
}

/// Para texto que pode ter várias linhas (valor de segredo no terminal, cadeia de erro com dica):
/// quebra de linha e tab ficam.
pub fn texto(texto: &str) -> Cow<'_, str> {
    escapar(texto, |c| perigoso(c) && c != '\n' && c != '\t')
}

/// C0, DEL e C1 (`char::is_control`) e os controles de direção U+202A–U+202E e U+2066–U+2069.
pub fn perigoso(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

fn escapar(texto: &str, trocar: impl Fn(char) -> bool) -> Cow<'_, str> {
    if !texto.chars().any(&trocar) {
        return Cow::Borrowed(texto);
    }
    let mut saida = String::with_capacity(texto.len() + 8);
    for c in texto.chars() {
        if trocar(c) {
            saida.extend(c.escape_unicode());
        } else {
            saida.push(c);
        }
    }
    Cow::Owned(saida)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn texto_comum_passa_igual_e_sem_copia() {
        for t in ["cofre pessoal", "Ação — 日本 🔑", "a\\u{1b}b", ""] {
            assert!(matches!(linha(t), Cow::Borrowed(_)), "{t}");
            assert!(matches!(texto(t), Cow::Borrowed(_)), "{t}");
        }
    }

    #[test]
    fn sequencias_de_escape_viram_texto_visivel() {
        // OSC 52 (escreve no clipboard), CSI (apaga a tela), título e BEL.
        let ataque = "x\u{1b}]52;c;cHduZWQ=\u{7}\u{1b}[2J\u{9b}31m";
        assert_eq!(
            linha(ataque),
            "x\\u{1b}]52;c;cHduZWQ=\\u{7}\\u{1b}[2J\\u{9b}31m"
        );
        assert_eq!(texto(ataque), linha(ataque));
    }

    #[test]
    fn controles_de_direcao_viram_escape() {
        assert_eq!(linha("fatura\u{202E}fdp.exe"), "fatura\\u{202e}fdp.exe");
        assert_eq!(linha("a\u{2066}b\u{2069}"), "a\\u{2066}b\\u{2069}");
        assert_eq!(linha("\u{7f}"), "\\u{7f}");
    }

    #[test]
    fn quebra_de_linha_e_tab_dependem_do_uso() {
        assert_eq!(
            linha("item\nconfianca: ok\tv9"),
            "item\\u{a}confianca: ok\\u{9}v9"
        );
        assert_eq!(texto("-----BEGIN\nAAA\tB\n"), "-----BEGIN\nAAA\tB\n");
        assert_eq!(texto("a\r\nb"), "a\\u{d}\nb");
    }
}
