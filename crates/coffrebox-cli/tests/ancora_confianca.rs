//! Item 1 das correções da Fase 2: a âncora de confiança da CLI não pode vir do servidor.
//!
//! Cada teste monta um servidor invadido que entrega um vault assinado pela chave de um atacante e
//! confere que a CLI recusa o vault em vez de ler ou gravar segredos com a VK do atacante.

mod common;

use coffrebox_core::app_token::AppCredentials;
use coffrebox_core::item::decrypt_item;
use coffrebox_core::manifest::VaultRole;
use coffrebox_core::vault::VaultKey;
use common::*;
use serde_json::json;

#[tokio::test(flavor = "multi_thread")]
async fn ataque_vault_proprio_assinado_pelo_atacante_e_recusado_no_get() {
    let srv = FakeServer::start().await;
    let vitima = Persona::new("vitima@ficticio.local");
    let atacante = Persona::new("atacante@ficticio.local");
    let home = temp_dir("ancora-get");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &vitima);

    let vault_id = new_id();
    let vk_atacante = VaultKey::generate().unwrap();
    // O servidor diz que a vítima é a dona, mas entrega a chave de assinatura do atacante.
    let mut dono_forjado = vitima.roster_entry(VaultRole::Owner);
    dono_forjado.sign_pub = atacante.keys.sign_public_envelope();
    let forjado = SnapSpec {
        vault_id,
        owner_user_id: vitima.id,
        owner_signer: &atacante.keys,
        roster: Some(vec![dono_forjado]),
        roster_version: 1,
        roster_apps: vec![],
        writer: (vitima.id, &atacante.keys),
        grantor: (vitima.id, &atacante.keys),
        recipient: (vitima.id, &vitima.keys),
        vk: &vk_atacante,
        key_version: 1,
        revision: 3,
        items: vec![(
            new_id(),
            1,
            "DATABASE_URL",
            "postgres://forjado-pelo-atacante",
        )],
        arquivos: vec![],
    };
    srv.route("GET", &snapshot_path(vault_id), 200, forjado.json());

    let run = coffre(
        &["get", "--reveal", &vault_id.to_string(), "DATABASE_URL"],
        None,
        &sess,
        &home,
    )
    .await;
    assert!(
        !run.ok,
        "a CLI aceitou um vault próprio assinado pela chave do atacante e imprimiu: {}",
        run.stdout.trim()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ataque_vault_proprio_forjado_nao_recebe_segredo_no_set() {
    let srv = FakeServer::start().await;
    let vitima = Persona::new("vitima@ficticio.local");
    let atacante = Persona::new("atacante@ficticio.local");
    let home = temp_dir("ancora-set");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &vitima);

    let vault_id = new_id();
    let vk_atacante = VaultKey::generate().unwrap();
    let mut dono_forjado = vitima.roster_entry(VaultRole::Owner);
    dono_forjado.sign_pub = atacante.keys.sign_public_envelope();
    let forjado = SnapSpec {
        vault_id,
        owner_user_id: vitima.id,
        owner_signer: &atacante.keys,
        roster: Some(vec![dono_forjado]),
        roster_version: 1,
        roster_apps: vec![],
        writer: (vitima.id, &atacante.keys),
        grantor: (vitima.id, &atacante.keys),
        recipient: (vitima.id, &vitima.keys),
        vk: &vk_atacante,
        key_version: 1,
        revision: 3,
        items: vec![],
        arquivos: vec![],
    };
    srv.route("GET", &snapshot_path(vault_id), 200, forjado.json());
    let mutations = format!("/api/v1/vaults/{vault_id}/mutations");
    srv.route("POST", &mutations, 200, json!({ "revision": 4 }));

    let run = coffre(
        &["set", &vault_id.to_string(), "SENHA_REAL"],
        Some("segredo-que-nao-pode-vazar"),
        &sess,
        &home,
    )
    .await;

    for body in srv.posts_to(&mutations) {
        let up = &body["upserts"][0];
        let item_id = serde_json::from_value(up["id"].clone()).unwrap();
        let version = up["version"].as_u64().unwrap() as u32;
        let kv = up["key_version"].as_u64().unwrap() as u32;
        let ct = up["ciphertext"].as_str().unwrap();
        if let Ok(payload) = decrypt_item(&vk_atacante, vault_id, item_id, version, kv, ct) {
            panic!(
                "o segredo foi cifrado com a VK do atacante e vazou: {}",
                payload.valor
            );
        }
    }
    assert!(!run.ok, "o `coffre set` precisa recusar o vault forjado");
}

#[tokio::test(flavor = "multi_thread")]
async fn ataque_troca_da_chave_do_dono_em_vault_compartilhado_e_recusada_depois_da_conferencia() {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let membro = Persona::new("membro@ficticio.local");
    let atacante = Persona::new("atacante@ficticio.local");
    let home = temp_dir("ancora-tofu");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &membro);

    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    let legitimo = SnapSpec {
        vault_id,
        owner_user_id: dona.id,
        owner_signer: &dona.keys,
        roster: Some(vec![
            dona.roster_entry(VaultRole::Owner),
            membro.roster_entry(VaultRole::Editor),
        ]),
        roster_version: 2,
        roster_apps: vec![],
        writer: (dona.id, &dona.keys),
        grantor: (dona.id, &dona.keys),
        recipient: (membro.id, &membro.keys),
        vk: &vk,
        key_version: 1,
        revision: 4,
        items: vec![(new_id(), 1, "API_KEY", "valor-legitimo")],
        arquivos: vec![],
    };
    srv.route("GET", &snapshot_path(vault_id), 200, legitimo.json());

    // Primeiro uso: o membro confere a impressão inteira da dona, e a CLI fixa a chave dela.
    let conferido = coffre(
        &[
            "vault",
            "trust",
            &vault_id.to_string(),
            "--fingerprint",
            &dona.keys.fingerprint(),
        ],
        None,
        &sess,
        &home,
    )
    .await;
    assert!(conferido.ok, "{}", conferido.stderr);
    let primeiro = coffre(
        &["get", "--reveal", &vault_id.to_string(), "API_KEY"],
        None,
        &sess,
        &home,
    )
    .await;
    assert!(
        primeiro.ok,
        "primeiro uso legítimo falhou: {}",
        primeiro.stderr
    );
    assert_eq!(primeiro.stdout.trim(), "valor-legitimo");

    // Depois o servidor troca a chave da dona pela do atacante, mantendo o mesmo user_id.
    let vk_atacante = VaultKey::generate().unwrap();
    let mut dona_forjada = dona.roster_entry(VaultRole::Owner);
    dona_forjada.sign_pub = atacante.keys.sign_public_envelope();
    let forjado = SnapSpec {
        vault_id,
        owner_user_id: dona.id,
        owner_signer: &atacante.keys,
        roster: Some(vec![dona_forjada, membro.roster_entry(VaultRole::Editor)]),
        roster_version: 3,
        roster_apps: vec![],
        writer: (dona.id, &atacante.keys),
        grantor: (dona.id, &atacante.keys),
        recipient: (membro.id, &membro.keys),
        vk: &vk_atacante,
        key_version: 1,
        revision: 5,
        items: vec![(new_id(), 1, "API_KEY", "valor-do-atacante")],
        arquivos: vec![],
    };
    srv.route("GET", &snapshot_path(vault_id), 200, forjado.json());

    let troca = coffre(
        &["get", "--reveal", &vault_id.to_string(), "API_KEY"],
        None,
        &sess,
        &home,
    )
    .await;
    assert!(
        !troca.ok,
        "a CLI aceitou a troca silenciosa da chave da dona e imprimiu: {}",
        troca.stdout.trim()
    );

    // O servidor também não pode simplesmente apontar outro dono para o mesmo vault.
    let outro_dono = SnapSpec {
        vault_id,
        owner_user_id: atacante.id,
        owner_signer: &atacante.keys,
        roster: Some(vec![
            atacante.roster_entry(VaultRole::Owner),
            membro.roster_entry(VaultRole::Editor),
        ]),
        roster_version: 3,
        roster_apps: vec![],
        writer: (atacante.id, &atacante.keys),
        grantor: (atacante.id, &atacante.keys),
        recipient: (membro.id, &membro.keys),
        vk: &vk_atacante,
        key_version: 1,
        revision: 5,
        items: vec![(new_id(), 1, "API_KEY", "valor-do-atacante")],
        arquivos: vec![],
    };
    srv.route("GET", &snapshot_path(vault_id), 200, outro_dono.json());
    let troca_dono = coffre(
        &["get", "--reveal", &vault_id.to_string(), "API_KEY"],
        None,
        &sess,
        &home,
    )
    .await;
    assert!(
        !troca_dono.ok,
        "a CLI aceitou outro dono para um vault já fixado e imprimiu: {}",
        troca_dono.stdout.trim()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn ataque_app_create_nao_grava_chave_do_atacante_como_ancora_do_token() {
    let srv = FakeServer::start().await;
    let vitima = Persona::new("vitima@ficticio.local");
    let atacante = Persona::new("atacante@ficticio.local");
    let home = temp_dir("ancora-app");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &vitima);

    let vault_id = new_id();
    let vk_atacante = VaultKey::generate().unwrap();
    let mut dono_forjado = vitima.roster_entry(VaultRole::Owner);
    dono_forjado.sign_pub = atacante.keys.sign_public_envelope();
    let forjado = SnapSpec {
        vault_id,
        owner_user_id: vitima.id,
        owner_signer: &atacante.keys,
        roster: Some(vec![dono_forjado]),
        roster_version: 1,
        roster_apps: vec![],
        writer: (vitima.id, &atacante.keys),
        grantor: (vitima.id, &atacante.keys),
        recipient: (vitima.id, &vitima.keys),
        vk: &vk_atacante,
        key_version: 1,
        revision: 3,
        items: vec![],
        arquivos: vec![],
    };
    srv.route("GET", &snapshot_path(vault_id), 200, forjado.json());
    let apps = format!("/api/v1/vaults/{vault_id}/apps");
    srv.route("POST", &apps, 201, json!({ "app_id": new_id() }));

    let run = coffre(
        &[
            "app",
            "create",
            "api-pagamentos",
            "--vault",
            &vault_id.to_string(),
        ],
        None,
        &sess,
        &home,
    )
    .await;

    if run.ok {
        let token = run.stdout.trim();
        let creds = AppCredentials::parse_token(token).unwrap();
        assert_eq!(
            creds.owner_sign_public_bytes(),
            &vitima.keys.sign_public_bytes(),
            "o token da aplicação foi emitido com a chave do atacante como âncora"
        );
    }
    assert!(
        srv.posts_to(&apps).is_empty(),
        "a CLI registrou uma aplicação num vault forjado"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_proprio_legitimo_continua_funcionando_e_token_usa_a_propria_chave() {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let home = temp_dir("ancora-legitimo");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &dona);

    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    let legitimo = SnapSpec {
        items: vec![(new_id(), 1, "DATABASE_URL", "postgres://legitimo")],
        ..SnapSpec::da_dona(vault_id, &dona, &vk)
    };
    srv.route("GET", &snapshot_path(vault_id), 200, legitimo.json());
    let apps = format!("/api/v1/vaults/{vault_id}/apps");
    srv.route("POST", &apps, 201, json!({ "app_id": new_id() }));

    let get = coffre(
        &["get", "--reveal", &vault_id.to_string(), "DATABASE_URL"],
        None,
        &sess,
        &home,
    )
    .await;
    assert!(get.ok, "leitura legítima falhou: {}", get.stderr);
    assert_eq!(get.stdout.trim(), "postgres://legitimo");

    let app = coffre(
        &["app", "create", "api", "--vault", &vault_id.to_string()],
        None,
        &sess,
        &home,
    )
    .await;
    assert!(app.ok, "app create legítimo falhou: {}", app.stderr);
    let creds = AppCredentials::parse_token(app.stdout.trim()).unwrap();
    assert_eq!(
        creds.owner_sign_public_bytes(),
        &dona.keys.sign_public_bytes()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn troca_da_chave_do_dono_so_vale_depois_de_confirmacao_explicita() {
    use coffrebox_core::keys::compute_fingerprint;

    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let nova_chave_da_dona = Persona::new("dona@ficticio.local");
    let membro = Persona::new("membro@ficticio.local");
    let home = temp_dir("ancora-confiar");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &membro);

    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    let antes = SnapSpec {
        vault_id,
        owner_user_id: dona.id,
        owner_signer: &dona.keys,
        roster: Some(vec![
            dona.roster_entry(VaultRole::Owner),
            membro.roster_entry(VaultRole::Viewer),
        ]),
        roster_version: 2,
        roster_apps: vec![],
        writer: (dona.id, &dona.keys),
        grantor: (dona.id, &dona.keys),
        recipient: (membro.id, &membro.keys),
        vk: &vk,
        key_version: 1,
        revision: 2,
        items: vec![(new_id(), 1, "TOKEN", "antes")],
        arquivos: vec![],
    };
    srv.route("GET", &snapshot_path(vault_id), 200, antes.json());
    let id = vault_id.to_string();
    assert!(
        coffre(
            &["vault", "trust", &id],
            Some(&format!("{}\n", dona.keys.fingerprint())),
            &sess,
            &home
        )
        .await
        .ok
    );
    assert!(
        coffre(&["get", "--reveal", &id, "TOKEN"], None, &sess, &home)
            .await
            .ok
    );

    // A dona recriou as chaves; o servidor passa a entregar a lista assinada pela chave nova.
    let mut dona_nova = nova_chave_da_dona.roster_entry(VaultRole::Owner);
    dona_nova.user_id = dona.id;
    let depois = SnapSpec {
        vault_id,
        owner_user_id: dona.id,
        owner_signer: &nova_chave_da_dona.keys,
        roster: Some(vec![dona_nova, membro.roster_entry(VaultRole::Viewer)]),
        roster_version: 3,
        roster_apps: vec![],
        writer: (dona.id, &nova_chave_da_dona.keys),
        grantor: (dona.id, &nova_chave_da_dona.keys),
        recipient: (membro.id, &membro.keys),
        vk: &vk,
        key_version: 1,
        revision: 3,
        items: vec![(new_id(), 1, "TOKEN", "depois")],
        arquivos: vec![],
    };
    srv.route("GET", &snapshot_path(vault_id), 200, depois.json());

    let recusado = coffre(&["get", "--reveal", &id, "TOKEN"], None, &sess, &home).await;
    assert!(!recusado.ok);
    assert!(
        recusado.stderr.contains("a chave do dono do vault"),
        "o alerta precisa explicar a troca da chave do dono: {}",
        recusado.stderr
    );

    let nova_fp = compute_fingerprint(
        &nova_chave_da_dona.keys.enc_public_bytes(),
        &nova_chave_da_dona.keys.sign_public_bytes(),
    );
    // Os 4 últimos caracteres da chave nova e a impressão antiga da dona não bastam.
    let antiga_fp = dona.keys.fingerprint();
    for errada in [&nova_fp[nova_fp.len() - 4..], antiga_fp.as_str()] {
        let negado = coffre(
            &["vault", "trust", &id],
            Some(&format!("{errada}\n")),
            &sess,
            &home,
        )
        .await;
        assert_eq!(negado.code, Some(10), "{}", negado.stderr);
        // A impressão nova não aparece antes da conferência.
        assert!(!negado.stderr.contains(&nova_fp), "{}", negado.stderr);
        assert!(
            !coffre(&["get", "--reveal", &id, "TOKEN"], None, &sess, &home)
                .await
                .ok
        );
    }

    let aceito = coffre(
        &["vault", "trust", &id],
        Some(&format!("{}\n", nova_fp.to_uppercase())),
        &sess,
        &home,
    )
    .await;
    assert!(
        aceito.ok,
        "confiar com a impressão inteira falhou: {}",
        aceito.stderr
    );

    let lido = coffre(&["get", "--reveal", &id, "TOKEN"], None, &sess, &home).await;
    assert!(lido.ok, "{}", lido.stderr);
    assert_eq!(lido.stdout.trim(), "depois");
}

/// Cofre compartilhado de `dona` com `membro`, como o servidor o entrega ao membro.
fn compartilhado<'a>(
    dona: &'a Persona,
    membro: &'a Persona,
    vault_id: uuid::Uuid,
    vk: &'a VaultKey,
) -> SnapSpec<'a> {
    SnapSpec {
        vault_id,
        owner_user_id: dona.id,
        owner_signer: &dona.keys,
        roster: Some(vec![
            dona.roster_entry(VaultRole::Owner),
            membro.roster_entry(VaultRole::Editor),
        ]),
        roster_version: 2,
        roster_apps: vec![],
        writer: (dona.id, &dona.keys),
        grantor: (dona.id, &dona.keys),
        recipient: (membro.id, &membro.keys),
        vk,
        key_version: 1,
        revision: 3,
        items: vec![(new_id(), 1, "API_KEY", "valor-ficticio")],
        arquivos: vec![],
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cofre_compartilhado_nao_conferido_sai_com_10_sem_ler_nem_gravar() {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let membro = Persona::new("membro@ficticio.local");
    let home = temp_dir("ancora-trancado");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &membro);
    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    srv.route(
        "GET",
        &snapshot_path(vault_id),
        200,
        compartilhado(&dona, &membro, vault_id, &vk).json(),
    );
    let id = vault_id.to_string();

    let casos: [(&[&str], Option<&str>); 4] = [
        (&["ls", &id], None),
        (&["get", "--reveal", &id, "API_KEY"], None),
        (&["set", &id, "NOVA"], Some("valor-novo-ficticio")),
        (&["run", "--vault", &id, "--", "true"], None),
    ];
    for (args, entrada) in casos {
        let r = coffre(args, entrada, &sess, &home).await;
        assert_eq!(r.code, Some(10), "{args:?}: {}", r.stderr);
        assert!(r.stdout.trim().is_empty(), "{args:?}: {}", r.stdout);
        assert!(
            r.stderr.contains("ainda não foi conferido") && r.stderr.contains("coffre vault trust"),
            "{args:?}: {}",
            r.stderr
        );
        assert!(!r.stderr.contains(&dona.keys.fingerprint()), "{}", r.stderr);
        assert!(!r.stderr.contains("valor-ficticio"), "{}", r.stderr);
    }
    let posts: Vec<_> = srv
        .captured()
        .into_iter()
        .filter(|c| c.method != "GET")
        .collect();
    assert!(
        posts.is_empty(),
        "a CLI gravou num cofre trancado: {posts:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_trust_so_abre_com_a_impressao_inteira_da_dona() {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let membro = Persona::new("membro@ficticio.local");
    let home = temp_dir("ancora-trust-inteira");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &membro);
    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    srv.route(
        "GET",
        &snapshot_path(vault_id),
        200,
        compartilhado(&dona, &membro, vault_id, &vk).json(),
    );
    srv.route(
        "GET",
        &format!("/api/v1/vaults/{vault_id}/members"),
        200,
        json!({ "members": [
            { "user_id": dona.id, "email": "dona@ficticio.local", "role": "owner" },
            { "user_id": membro.id, "email": "membro@ficticio.local", "role": "editor" },
        ] }),
    );
    let id = vault_id.to_string();
    let real = dona.keys.fingerprint();

    // Errada, só os 4 últimos caracteres ou a do próprio membro: continua trancado.
    let propria = membro.keys.fingerprint();
    for errada in [&real[real.len() - 4..], propria.as_str(), "nao sei"] {
        let r = coffre(
            &["vault", "trust", &id],
            Some(&format!("{errada}\n")),
            &sess,
            &home,
        )
        .await;
        assert_eq!(r.code, Some(10), "{}", r.stderr);
        assert!(r.stderr.contains("dona@ficticio.local"), "{}", r.stderr);
        // A impressão esperada nunca aparece antes da conferência.
        assert!(!r.stderr.contains(&real), "{}", r.stderr);
        assert!(!r.stdout.contains(&real), "{}", r.stdout);
        let lido = coffre(&["get", "--reveal", &id, "API_KEY"], None, &sess, &home).await;
        assert_eq!(lido.code, Some(10), "{}", lido.stderr);
    }
    let r = coffre(
        &[
            "vault",
            "trust",
            &id,
            "--fingerprint",
            &real[real.len() - 4..],
        ],
        None,
        &sess,
        &home,
    )
    .await;
    assert_eq!(r.code, Some(10), "{}", r.stderr);

    // A inteira, colada com hífens e maiúsculas, abre e fixa.
    let r = coffre(
        &[
            "vault",
            "trust",
            &id,
            "--fingerprint",
            &real.replace(' ', "-").to_uppercase(),
        ],
        None,
        &sess,
        &home,
    )
    .await;
    assert!(r.ok, "{}", r.stderr);
    let lido = coffre(&["get", "--reveal", &id, "API_KEY"], None, &sess, &home).await;
    assert!(lido.ok, "{}", lido.stderr);
    assert_eq!(lido.stdout.trim(), "valor-ficticio");

    // Conferido: o `vault trust` de novo não pede nada.
    let r = coffre(&["--json", "vault", "trust", &id], None, &sess, &home).await;
    assert!(r.ok, "{}", r.stderr);
    let d: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(d["changed"], false);
    assert_eq!(d["pinned"], true);
    assert_eq!(d["own"], false);
    assert_eq!(d["fingerprint"], real);

    // Num cofre que já abre, uma impressão errada passada por script continua sendo recusada.
    let r = coffre(
        &["vault", "trust", &id, "--fingerprint", &propria],
        None,
        &sess,
        &home,
    )
    .await;
    assert_eq!(r.code, Some(10), "{}", r.stderr);
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_trust_em_json_com_impressao_errada_nao_mostra_a_esperada() {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let membro = Persona::new("membro@ficticio.local");
    let home = temp_dir("ancora-trust-json");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &membro);
    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    srv.route(
        "GET",
        &snapshot_path(vault_id),
        200,
        compartilhado(&dona, &membro, vault_id, &vk).json(),
    );
    let real = dona.keys.fingerprint();
    let r = coffre(
        &[
            "--json",
            "vault",
            "trust",
            &vault_id.to_string(),
            "--fingerprint",
            &membro.keys.fingerprint(),
        ],
        None,
        &sess,
        &home,
    )
    .await;
    assert_eq!(r.code, Some(10), "{}", r.stderr);
    assert!(!r.stdout.contains(&real), "{}", r.stdout);
    assert!(!r.stderr.contains(&real), "{}", r.stderr);

    // Sem impressão nenhuma (entrada vazia fora do terminal): recusa com a dica do --fingerprint.
    let r = coffre(
        &["vault", "trust", &vault_id.to_string()],
        Some(""),
        &sess,
        &home,
    )
    .await;
    assert_eq!(r.code, Some(10), "{}", r.stderr);
    assert!(r.stderr.contains("--fingerprint"), "{}", r.stderr);
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_trust_no_proprio_cofre_mostra_a_impressao_da_conta() {
    let (_srv, home, id) = cofre_da_dona("ancora-trust-proprio", &[("K", "v")], |_| {}).await;
    let sess = home.join("session.json");
    let r = coffre(&["--json", "vault", "trust", &id], None, &sess, &home).await;
    assert!(r.ok, "{}", r.stderr);
    let d: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(d["own"], true);
    let fp = d["fingerprint"].as_str().unwrap();
    assert_eq!(fp.replace(' ', "").len(), 32);

    let r = coffre(&["vault", "trust", &id], None, &sess, &home).await;
    assert!(r.ok, "{}", r.stderr);
    assert!(r.stdout.contains(fp), "{}", r.stdout);

    let outra = Persona::new("outra@ficticio.local").keys.fingerprint();
    let r = coffre(
        &["vault", "trust", &id, "--fingerprint", &outra],
        None,
        &sess,
        &home,
    )
    .await;
    assert_eq!(r.code, Some(10), "{}", r.stderr);
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_ls_marca_o_cofre_compartilhado_nao_conferido() {
    let srv = FakeServer::start().await;
    let dona = Persona::new("dona@ficticio.local");
    let membro = Persona::new("membro@ficticio.local");
    let home = temp_dir("ancora-ls-trancado");
    let sess = home.join("session.json");
    write_session(&sess, &srv.url, &membro);
    let vault_id = new_id();
    let vk = VaultKey::generate().unwrap();
    let snap = compartilhado(&dona, &membro, vault_id, &vk).build();
    srv.route(
        "GET",
        &snapshot_path(vault_id),
        200,
        serde_json::to_value(&snap).unwrap(),
    );
    srv.route(
        "GET",
        "/api/v1/vaults",
        200,
        json!({ "vaults": [{
            "vault_id": vault_id,
            "kind": "team",
            "role": "editor",
            "key_version": 1,
            "current_revision": 3,
            "encrypted_meta": snap.encrypted_meta,
            "sealed_vk": snap.recipient.sealed_vk,
            "vk_sig": snap.recipient.vk_sig,
            "grantor_sign_public_key": dona.keys.sign_public_envelope(),
        }] }),
    );

    let r = coffre(&["--json", "vault", "ls"], None, &sess, &home).await;
    assert!(r.ok, "{}", r.stderr);
    let d: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(d["vaults"][0]["pinned"], false);
    assert_eq!(d["vaults"][0]["own"], false);
    let r = coffre(&["vault", "ls"], None, &sess, &home).await;
    assert!(r.stdout.contains("não conferido"), "{}", r.stdout);

    let conferido = coffre(
        &[
            "vault",
            "trust",
            &vault_id.to_string(),
            "--fingerprint",
            &dona.keys.fingerprint(),
        ],
        None,
        &sess,
        &home,
    )
    .await;
    assert!(conferido.ok, "{}", conferido.stderr);
    let r = coffre(&["--json", "vault", "ls"], None, &sess, &home).await;
    let d: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(d["vaults"][0]["pinned"], true);
}
