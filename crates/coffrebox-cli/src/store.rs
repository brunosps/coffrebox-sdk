use crate::contrato::{Codigo, falha};
use crate::i18n::texto as t;

use std::path::PathBuf;

use anyhow::{Context, Result};
use coffrebox_core::trust::TrustStore;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

const KEYRING_SERVICE: &str = "coffrebox";
const KEYRING_USER: &str = "active-session";

#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct StoredCliSession {
    pub server_url: String,
    pub email: String,
    #[zeroize(skip)]
    pub user_id: Uuid,
    pub access_token: String,
    pub enc_sk_b64: String,
    pub sign_seed_b64: String,
    pub fingerprint: String,
}

fn caminho_da_sessao(env: impl Fn(&str) -> Option<String>) -> Result<PathBuf> {
    if let Some(explicit) = env("COFFREBOX_SESSION_FILE")
        && !explicit.trim().is_empty()
    {
        return Ok(PathBuf::from(explicit));
    }
    if let Some(xdg) = env("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return Ok(PathBuf::from(xdg).join("coffrebox").join("session.json"));
    }
    if let Some(home) = env("HOME")
        && !home.trim().is_empty()
    {
        return Ok(PathBuf::from(home)
            .join(".config")
            .join("coffrebox")
            .join("session.json"));
    }
    Err(falha(Codigo::Configuracao, t("sessao.sem_caminho")))
}

fn fallback_session_path() -> Result<PathBuf> {
    caminho_da_sessao(|nome| std::env::var(nome).ok())
}

/// Conferido no login e no cadastro antes de falar com o servidor: sem lugar para o estado de
/// confiança, nenhum comando depois funcionaria, e o login gastaria à toa um código de recuperação.
pub fn conferir_onde_guardar() -> Result<()> {
    if std::env::var("COFFREBOX_TRUST_FILE").is_ok_and(|v| !v.trim().is_empty()) {
        return Ok(());
    }
    fallback_session_path().map(|_| ())
}

fn keyring_disabled() -> bool {
    std::env::var("COFFREBOX_NO_KEYRING").as_deref() == Ok("1")
        || std::env::var("COFFREBOX_SESSION_FILE").is_ok()
}

pub fn save_session(session: &StoredCliSession) -> Result<()> {
    let raw = serde_json::to_string(session).context(t("sessao.serializar"))?;

    if !keyring_disabled()
        && let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        && entry.set_password(&raw).is_ok()
    {
        return Ok(());
    }

    let path = fallback_session_path()?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        f.write_all(raw.as_bytes())?;
        f.sync_all()?;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&path, raw.as_bytes())?;
    }

    eprintln!("{}", tr!("sessao.sem_chaveiro", caminho = path.display()));
    Ok(())
}

pub fn load_session() -> Result<StoredCliSession> {
    if !keyring_disabled()
        && let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        && let Ok(raw) = entry.get_password()
    {
        return serde_json::from_str(&raw)
            .map_err(|_| falha(Codigo::SemSessao, t("sessao.chaveiro_invalido")));
    }

    let path = fallback_session_path()?;
    let raw = std::fs::read_to_string(&path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            falha(Codigo::SemSessao, t("sessao.ausente"))
        } else {
            falha(
                Codigo::Configuracao,
                tr!("sessao.ilegivel", caminho = path.display(), erro = e),
            )
        }
    })?;
    serde_json::from_str(&raw).map_err(|_| falha(Codigo::SemSessao, t("sessao.corrompida")))
}

/// Onde a sessão está guardada, para o `coffre doctor`. Só lê.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guarda {
    Chaveiro,
    Arquivo,
    Nenhuma,
}

pub fn guarda_da_sessao() -> Guarda {
    if !keyring_disabled()
        && let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
        && entry.get_password().is_ok()
    {
        return Guarda::Chaveiro;
    }
    if fallback_session_path().is_ok_and(|p| p.exists()) {
        Guarda::Arquivo
    } else {
        Guarda::Nenhuma
    }
}

/// O chaveiro foi desligado de propósito (`COFFREBOX_NO_KEYRING=1` ou `COFFREBOX_SESSION_FILE`).
pub fn chaveiro_desligado() -> bool {
    keyring_disabled()
}

/// O arquivo da sessão quando ela não está no chaveiro (pode não existir).
pub fn caminho_do_arquivo_de_sessao() -> Result<PathBuf> {
    fallback_session_path()
}

pub fn clear_session() {
    if !keyring_disabled()
        && let Ok(entry) = keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER)
    {
        let _ = entry.delete_credential();
    }
    if let Ok(path) = fallback_session_path()
        && path.exists()
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Arquivo com as âncoras de confiança (chave do dono fixada, revisões já vistas) desta conta.
///
/// Fica ao lado do arquivo de sessão e sobrevive ao `coffre logout`: é ele que permite recusar a
/// troca silenciosa da chave do dono de um vault compartilhado e a volta no tempo.
pub fn trust_store_path(user_id: Uuid) -> Result<PathBuf> {
    if let Ok(explicit) = std::env::var("COFFREBOX_TRUST_FILE")
        && !explicit.trim().is_empty()
    {
        return Ok(PathBuf::from(explicit));
    }
    let session = fallback_session_path()?;
    let dir = session.parent().context(t("sessao.caminho_arquivo"))?;
    Ok(dir.join(format!("confianca-{user_id}.json")))
}

pub fn load_trust_store(user_id: Uuid) -> Result<TrustStore> {
    let path = trust_store_path(user_id)?;
    let raw = match std::fs::read_to_string(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(TrustStore::new(user_id)),
        Err(e) => {
            return Err(e).with_context(|| tr!("confianca.ler", caminho = path.display()));
        }
    };
    let store: TrustStore = serde_json::from_str(&raw)
        .with_context(|| tr!("confianca.corrompida", caminho = path.display()))?;
    store
        .validate_for(user_id)
        .with_context(|| tr!("confianca.invalida", caminho = path.display()))?;
    Ok(store)
}

pub fn save_trust_store(store: &TrustStore) -> Result<()> {
    let path = trust_store_path(store.user_id)?;
    let raw = serde_json::to_vec_pretty(store).context(t("confianca.serializar"))?;
    if let Some(parent) = path.parent() {
        let mut dir = std::fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(parent)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&raw)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(&tmp, &raw)?;
    }
    std::fs::rename(&tmp, &path)
        .with_context(|| tr!("confianca.gravar", caminho = path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caminho(variaveis: &[(&str, &str)]) -> Result<PathBuf> {
        caminho_da_sessao(|nome| {
            variaveis
                .iter()
                .find_map(|(chave, valor)| (*chave == nome).then(|| valor.to_string()))
        })
    }

    #[test]
    fn sem_configuracao_recusa_e_explica_as_tres_opcoes() {
        let erro = caminho(&[]).unwrap_err().to_string();
        for nome in ["HOME", "XDG_CONFIG_HOME", "COFFREBOX_SESSION_FILE"] {
            assert!(erro.contains(nome));
        }
    }

    #[test]
    fn diretorios_temporarios_nao_sao_fallback_de_sessao() {
        assert!(
            caminho(&[
                ("TMPDIR", "/tmp/ficticio"),
                ("TEMP", "/tmp/ficticio"),
                ("TMP", "/tmp/ficticio"),
            ])
            .is_err()
        );
    }

    #[test]
    fn arquivo_explicito_tem_precedencia() {
        let path = caminho(&[
            ("COFFREBOX_SESSION_FILE", "/config/ficticia/sessao.json"),
            ("XDG_CONFIG_HOME", "/config/xdg"),
            ("HOME", "/casa/ficticia"),
        ])
        .unwrap();
        assert_eq!(path, PathBuf::from("/config/ficticia/sessao.json"));
    }

    #[test]
    fn xdg_tem_precedencia_sobre_home() {
        let path = caminho(&[
            ("COFFREBOX_SESSION_FILE", " "),
            ("XDG_CONFIG_HOME", "/config/xdg"),
            ("HOME", "/casa/ficticia"),
        ])
        .unwrap();
        assert_eq!(path, PathBuf::from("/config/xdg/coffrebox/session.json"));
    }

    #[test]
    fn home_eh_usado_sem_xdg_ou_arquivo() {
        let path = caminho(&[
            ("COFFREBOX_SESSION_FILE", ""),
            ("XDG_CONFIG_HOME", " "),
            ("HOME", "/casa/ficticia"),
        ])
        .unwrap();
        assert_eq!(
            path,
            PathBuf::from("/casa/ficticia/.config/coffrebox/session.json")
        );
    }

    #[test]
    fn variaveis_vazias_nao_definem_caminho() {
        assert!(
            caminho(&[
                ("COFFREBOX_SESSION_FILE", " "),
                ("XDG_CONFIG_HOME", ""),
                ("HOME", "\t"),
            ])
            .is_err()
        );
    }
}
