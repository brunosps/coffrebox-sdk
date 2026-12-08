//! Web vault trust anchor: the people WASM functions must never use the owner key that comes in the
//! server response as the anchor.

mod common;

use coffrebox_core::encoding::random_uuid_v4;
use coffrebox_core::item::{ItemPayload, decrypt_item};
use coffrebox_core::keys::compute_fingerprint_from_envelopes;
use coffrebox_core::manifest::VaultRole;
use coffrebox_core::snapshot::EncryptedSnapshot;
use coffrebox_core::vault::VaultKey;
use coffrebox_wasm::{
    decrypt_user_snapshot, decrypt_vault_list, member_keys_match, pinned_vault_ids,
    prepare_item_upsert,
};
use common::*;

/// The victim's "own" vault, where the server swapped the owner's signing key for the attacker's.
fn forged_own_vault(victim: &Persona, attacker: &Persona, vk: &VaultKey) -> EncryptedSnapshot {
    let mut forged_owner = entry(victim, VaultRole::Owner);
    forged_owner.sign_pub = attacker.keys.sign_public_envelope();
    Spec {
        vault_id: random_uuid_v4().unwrap(),
        owner_user_id: victim.id,
        owner_signer: &attacker.keys,
        roster: Some((1, vec![forged_owner])),
        writer: (victim.id, &attacker.keys),
        grantor: (victim.id, &attacker.keys),
        recipient: (victim.id, &victim.keys),
        vk,
        key_version: 1,
        revision: 3,
        items: vec![(
            random_uuid_v4().unwrap(),
            1,
            "DATABASE_URL",
            "postgres://forged",
        )],
    }
    .build()
}

#[test]
fn web_attack_own_vault_signed_by_attacker_is_refused_on_decrypt() {
    let victim = Persona::new();
    let attacker = Persona::new();
    let attacker_vk = VaultKey::generate().unwrap();
    let forged = forged_own_vault(&victim, &attacker, &attacker_vk);

    let res = decrypt_user_snapshot(
        &victim.session_json(),
        &serde_json::to_string(&forged).unwrap(),
        "",
        None,
    );
    assert!(
        res.is_err(),
        "the WASM accepted an own vault signed by the attacker's key: {}",
        res.unwrap_or_default()
    );
}

#[test]
fn web_attack_item_written_to_forged_vault_does_not_leak_to_attacker_vk() {
    let victim = Persona::new();
    let attacker = Persona::new();
    let attacker_vk = VaultKey::generate().unwrap();
    let forged = forged_own_vault(&victim, &attacker, &attacker_vk);

    let res = prepare_item_upsert(
        &victim.session_json(),
        &serde_json::to_string(&forged).unwrap(),
        "",
        None,
        &serde_json::to_string(&ItemPayload::new_secret("PASSWORD", "real-secret")).unwrap(),
    );
    if let Ok(mutation) = res {
        let body: serde_json::Value = serde_json::from_str(&mutation).unwrap();
        let up = &body["upserts"][0];
        let payload = decrypt_item(
            &attacker_vk,
            forged.vault_id,
            serde_json::from_value(up["id"].clone()).unwrap(),
            up["version"].as_u64().unwrap() as u32,
            up["key_version"].as_u64().unwrap() as u32,
            up["ciphertext"].as_str().unwrap(),
        )
        .expect("the mutation was encrypted with the attacker's VK");
        panic!(
            "the secret was encrypted with the attacker's VK and leaked: {}",
            payload.valor
        );
    }
}

#[test]
fn web_attack_owner_key_swap_after_verification_requires_confirmation() {
    let owner = Persona::new();
    let member = Persona::new();
    let attacker = Persona::new();
    let vault_id = random_uuid_v4().unwrap();
    let vk = VaultKey::generate().unwrap();
    let item = random_uuid_v4().unwrap();

    let legit = Spec {
        vault_id,
        owner_user_id: owner.id,
        owner_signer: &owner.keys,
        roster: Some((
            2,
            vec![
                entry(&owner, VaultRole::Owner),
                entry(&member, VaultRole::Editor),
            ],
        )),
        writer: (owner.id, &owner.keys),
        grantor: (owner.id, &owner.keys),
        recipient: (member.id, &member.keys),
        vk: &vk,
        key_version: 1,
        revision: 2,
        items: vec![(item, 1, "API_KEY", "legit")],
    };
    let first: serde_json::Value = serde_json::from_str(
        &decrypt_user_snapshot(
            &member.session_json(),
            &legit.json(),
            "",
            Some(owner.keys.fingerprint()),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(first["anchor"], "reconfirmed");
    let state = first["trust_state"].as_str().unwrap().to_string();
    assert!(state.starts_with("cfb1.trust."));

    let attacker_vk = VaultKey::generate().unwrap();
    let mut forged_owner = entry(&owner, VaultRole::Owner);
    forged_owner.sign_pub = attacker.keys.sign_public_envelope();
    let forged = Spec {
        vault_id,
        owner_user_id: owner.id,
        owner_signer: &attacker.keys,
        roster: Some((3, vec![forged_owner, entry(&member, VaultRole::Editor)])),
        writer: (owner.id, &attacker.keys),
        grantor: (owner.id, &attacker.keys),
        recipient: (member.id, &member.keys),
        vk: &attacker_vk,
        key_version: 1,
        revision: 3,
        items: vec![(item, 2, "API_KEY", "from-attacker")],
    };

    let err = decrypt_user_snapshot(&member.session_json(), &forged.json(), &state, None)
        .expect_err("the owner key swap must not pass silently");
    let msg = err.message();
    assert!(msg.starts_with("[OWNER_CHANGED] "), "{msg}");
    let detail: serde_json::Value =
        serde_json::from_str(msg.trim_start_matches("[OWNER_CHANGED] ")).unwrap();
    assert_eq!(detail["pinned"], first["owner_fingerprint"]);
    // The presented fingerprint never comes in the error: nothing to copy from the screen.
    assert_eq!(detail.as_object().unwrap().len(), 1, "{msg}");

    // Another account's state cannot be used (it is encrypted with the keys of whoever stored it).
    assert!(decrypt_user_snapshot(&attacker.session_json(), &forged.json(), &state, None).is_err());

    // The real owner's fingerprint (or its last 4 characters) does not accept the forged key.
    let real = owner.keys.fingerprint();
    for typed in [real.clone(), real[real.len() - 4..].to_string()] {
        let err =
            decrypt_user_snapshot(&member.session_json(), &forged.json(), &state, Some(typed))
                .expect_err("the forged key must not be accepted");
        assert!(
            err.message().starts_with("[OWNER_CHANGED] "),
            "{}",
            err.message()
        );
    }

    // The snapshot is accepted only with the whole fingerprint of the presented key typed, as if
    // the owner had really changed keys and sent the new fingerprint.
    let presented = compute_fingerprint_from_envelopes(
        &owner.keys.enc_public_envelope(),
        &attacker.keys.sign_public_envelope(),
    )
    .unwrap();
    assert!(!msg.contains(&presented));
    let accepted: serde_json::Value = serde_json::from_str(
        &decrypt_user_snapshot(
            &member.session_json(),
            &forged.json(),
            &state,
            Some(presented),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(accepted["anchor"], "reconfirmed");
}

fn shared_with<'a>(
    owner: &'a Persona,
    member: &'a Persona,
    vk: &'a VaultKey,
    vault_id: uuid::Uuid,
    revision: u64,
) -> Spec<'a> {
    Spec {
        vault_id,
        owner_user_id: owner.id,
        owner_signer: &owner.keys,
        roster: Some((
            2,
            vec![
                entry(owner, VaultRole::Owner),
                entry(member, VaultRole::Editor),
            ],
        )),
        writer: (owner.id, &owner.keys),
        grantor: (owner.id, &owner.keys),
        recipient: (member.id, &member.keys),
        vk,
        key_version: 1,
        revision,
        items: vec![(random_uuid_v4().unwrap(), 1, "API_KEY", "valor-ficticio")],
    }
}

fn trust_required(err: &str) -> serde_json::Value {
    assert!(err.starts_with("[TRUST_REQUIRED] "), "{err}");
    serde_json::from_str(err.trim_start_matches("[TRUST_REQUIRED] ")).unwrap()
}

#[test]
fn web_shared_vault_stays_locked_until_the_whole_owner_fingerprint() {
    let owner = Persona::new();
    let member = Persona::new();
    let vk = VaultKey::generate().unwrap();
    let vault_id = random_uuid_v4().unwrap();
    let snap = shared_with(&owner, &member, &vk, vault_id, 2).json();
    let real = owner.keys.fingerprint();

    let err = decrypt_user_snapshot(&member.session_json(), &snap, "", None).unwrap_err();
    let detail = trust_required(err.message());
    assert_eq!(detail["owner_user_id"], owner.id.to_string());
    assert_eq!(detail.as_object().unwrap().len(), 1, "{}", err.message());
    assert!(!err.message().contains(&real));
    assert!(!err.message().contains("valor-ficticio"));

    let own = member.keys.fingerprint();
    for typed in ["", &real[real.len() - 4..], own.as_str()] {
        let err = decrypt_user_snapshot(&member.session_json(), &snap, "", Some(typed.to_string()))
            .unwrap_err();
        trust_required(err.message());
    }

    let opened: serde_json::Value = serde_json::from_str(
        &decrypt_user_snapshot(
            &member.session_json(),
            &snap,
            "",
            Some(real.to_uppercase().replace(' ', "")),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(opened["anchor"], "reconfirmed");
    let state = opened["trust_state"].as_str().unwrap();

    let again: serde_json::Value = serde_json::from_str(
        &decrypt_user_snapshot(
            &member.session_json(),
            &shared_with(&owner, &member, &vk, vault_id, 3).json(),
            state,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(again["anchor"], "pinned");
}

#[test]
fn web_nothing_is_written_to_a_locked_shared_vault() {
    let owner = Persona::new();
    let member = Persona::new();
    let vk = VaultKey::generate().unwrap();
    let snap = shared_with(&owner, &member, &vk, random_uuid_v4().unwrap(), 2).json();

    let err = prepare_item_upsert(
        &member.session_json(),
        &snap,
        "",
        None,
        &serde_json::to_string(&ItemPayload::new_secret("NOVO", "valor-ficticio")).unwrap(),
    )
    .unwrap_err();
    trust_required(err.message());

    let state = verified_state(&member, &snap, &owner);
    assert!(
        prepare_item_upsert(
            &member.session_json(),
            &snap,
            &state,
            None,
            &serde_json::to_string(&ItemPayload::new_secret("NOVO", "valor-ficticio")).unwrap(),
        )
        .is_ok()
    );
}

#[test]
fn web_owner_key_forged_with_the_same_last4_is_refused_on_first_use() {
    let owner = Persona::fixed(1);
    let member = Persona::fixed(2);
    let attacker = Persona::fixed(3);
    let real = owner.keys.fingerprint();
    let forged_enc = forged_enc_pub_with_same_last4(&attacker.keys.sign_public_bytes(), &real);
    let mut forged_owner = entry(&owner, VaultRole::Owner);
    forged_owner.enc_pub = forged_enc.clone();
    forged_owner.sign_pub = attacker.keys.sign_public_envelope();
    let vk = VaultKey::generate().unwrap();
    let forged = Spec {
        vault_id: random_uuid_v4().unwrap(),
        owner_user_id: owner.id,
        owner_signer: &attacker.keys,
        roster: Some((2, vec![forged_owner, entry(&member, VaultRole::Editor)])),
        writer: (owner.id, &attacker.keys),
        grantor: (owner.id, &attacker.keys),
        recipient: (member.id, &member.keys),
        vk: &vk,
        key_version: 1,
        revision: 2,
        items: vec![],
    }
    .json();

    let err = decrypt_user_snapshot(&member.session_json(), &forged, "", Some(real.clone()))
        .expect_err("a key forged with the same last 4 characters must stay locked");
    trust_required(err.message());
    let presented =
        compute_fingerprint_from_envelopes(&forged_enc, &attacker.keys.sign_public_envelope())
            .unwrap();
    assert_ne!(presented, real);
    assert!(!err.message().contains(&presented));
    assert_eq!(presented[presented.len() - 4..], real[real.len() - 4..]);
}

#[test]
fn web_pinned_vault_ids_lists_only_verified_vaults() {
    let owner = Persona::new();
    let member = Persona::new();
    let vk = VaultKey::generate().unwrap();
    let vault_id = random_uuid_v4().unwrap();
    let snap = shared_with(&owner, &member, &vk, vault_id, 2).json();

    assert_eq!(pinned_vault_ids(&member.session_json(), "").unwrap(), "[]");
    let state = verified_state(&member, &snap, &owner);
    let ids: Vec<uuid::Uuid> =
        serde_json::from_str(&pinned_vault_ids(&member.session_json(), &state).unwrap()).unwrap();
    assert_eq!(ids, vec![vault_id]);
    // Another account's state does not open.
    assert!(pinned_vault_ids(&owner.session_json(), &state).is_err());
}

#[test]
fn web_member_keys_match_answers_only_yes_or_no() {
    let member = Persona::new();
    let other = Persona::new();
    let (enc, sign) = (
        member.keys.enc_public_envelope(),
        member.keys.sign_public_envelope(),
    );
    assert!(member_keys_match(&enc, &sign, &member.keys.fingerprint()));
    assert!(!member_keys_match(&enc, &sign, &other.keys.fingerprint()));
    let fp = member.keys.fingerprint();
    assert!(!member_keys_match(&enc, &sign, &fp[fp.len() - 4..]));
    assert!(!member_keys_match("lixo", &sign, &fp));
}

fn list_entry(spec: &Spec, grantor: &Persona) -> serde_json::Value {
    let snap = spec.build();
    serde_json::json!({
        "vault_id": snap.vault_id,
        "kind": "personal",
        "role": "owner",
        "key_version": 1,
        "current_revision": spec.revision,
        "encrypted_meta": snap.encrypted_meta,
        "sealed_vk": snap.recipient.sealed_vk,
        "vk_sig": snap.recipient.vk_sig,
        "grantor_sign_public_key": grantor.keys.sign_public_envelope(),
    })
}

#[test]
fn web_vault_list_says_own_only_for_keys_granted_by_the_account_itself() {
    let owner = Persona::new();
    let member = Persona::new();
    let vk = VaultKey::generate().unwrap();
    let own = own_vault(&member, &vk, random_uuid_v4().unwrap(), 1, vec![]);
    let shared = shared_with(&owner, &member, &vk, random_uuid_v4().unwrap(), 2);
    // The server says "owner" for both; only the verified grantor key counts.
    let lista = serde_json::json!([list_entry(&own, &member), list_entry(&shared, &owner)]);
    let out: serde_json::Value = serde_json::from_str(
        &decrypt_vault_list(&member.session_json(), &lista.to_string()).unwrap(),
    )
    .unwrap();
    assert_eq!(out[0]["own"], true);
    assert_eq!(out[1]["own"], false);
}
