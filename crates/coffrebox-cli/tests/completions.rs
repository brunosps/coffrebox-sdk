//! RF-4: `coffre completions` gera o script dos quatro shells, com os comandos em inglês e sem os
//! nomes antigos em português.

mod common;

use common::*;
use serde_json::Value;

#[tokio::test]
async fn gera_o_script_dos_quatro_shells_sem_nomes_antigos() {
    let home = temp_dir("completions");
    for shell in ["bash", "zsh", "fish", "powershell"] {
        let out = comando(&["--lang", "en", "completions", shell], &home)
            .output()
            .await
            .unwrap();
        assert_eq!(out.status.code(), Some(0), "{shell}");
        let script = String::from_utf8(out.stdout).unwrap();
        assert!(script.len() > 200, "{shell}: script curto demais");
        for nome in ["vault", "check-codes", "completions", "--reveal"] {
            assert!(script.contains(nome), "{shell}: sem {nome}");
        }
        for antigo in [
            "conferir-codigos",
            "trocar-senha",
            "confiar",
            "--formato",
            "pessoal",
        ] {
            assert!(!script.contains(antigo), "{shell}: nome antigo {antigo}");
        }
    }
}

#[tokio::test]
async fn com_json_o_script_vem_dentro_do_documento() {
    let home = temp_dir("completions-json");
    let out = comando(&["--json", "completions", "bash"], &home)
        .output()
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let doc: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(doc["shell"], "bash");
    assert!(doc["script"].as_str().unwrap().contains("coffre"));
}

#[tokio::test]
async fn shell_desconhecido_e_erro_de_uso() {
    let home = temp_dir("completions-uso");
    let out = comando(&["completions", "tcsh"], &home)
        .output()
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
