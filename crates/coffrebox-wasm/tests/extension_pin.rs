//! Extension PIN through the WebAssembly surface: the right PIN gives back the session and the
//! token, and a wrong PIN looks the same as another person or a tampered or malformed envelope
//! (`[PIN_WRONG]`), so the extension counts every failure.

use coffrebox_core::encoding::{b64url_decode, b64url_encode};
use coffrebox_core::pin::PIN_ENVELOPE_PREFIX;
use coffrebox_wasm::{pin_open, pin_seal};

const PIN: &str = "482193";
const PESSOA: &str = "018f3a00-0000-7000-8000-000000000001";
const SESSAO: &str = r#"{"user_id":"018f3a00-0000-7000-8000-000000000001","enc_sk_b64":"ficticio","sign_seed_b64":"ficticio"}"#;
const TOKEN: &str = "cfb1_ust_ficticio";

#[test]
fn right_pin_gives_back_session_and_token() {
    let envelope = pin_seal(PIN, SESSAO, TOKEN).unwrap();
    assert!(envelope.starts_with(PIN_ENVELOPE_PREFIX));
    assert!(!envelope.contains("ficticio"));
    let aberto: serde_json::Value =
        serde_json::from_str(&pin_open(PIN, PESSOA, &envelope).unwrap()).unwrap();
    assert_eq!(aberto["token"], TOKEN);
    assert_eq!(
        aberto["session"],
        serde_json::from_str::<serde_json::Value>(SESSAO).unwrap()
    );
}

#[test]
fn every_failure_is_pin_wrong() {
    let envelope = pin_seal(PIN, SESSAO, TOKEN).unwrap();
    let mut wire = b64url_decode(&envelope[PIN_ENVELOPE_PREFIX.len()..]).unwrap();
    let ultimo = wire.len() - 1;
    wire[ultimo] ^= 0x01;
    let adulterado = format!("{PIN_ENVELOPE_PREFIX}{}", b64url_encode(&wire));
    let erros = [
        pin_open("482194", PESSOA, &envelope),
        pin_open(PIN, "018f3a00-0000-7000-8000-000000000002", &envelope),
        pin_open(PIN, "nao-e-uuid", &envelope),
        pin_open(PIN, PESSOA, &adulterado),
        pin_open(PIN, PESSOA, "cfb1.keyset.AAAA"),
        pin_open(PIN, PESSOA, ""),
        pin_open("12345", PESSOA, &envelope),
    ];
    for erro in erros {
        assert!(
            erro.unwrap_err().message().starts_with("[PIN_WRONG] "),
            "same tag for every failure"
        );
    }
}

#[test]
fn sealing_refuses_malformed_input_without_echoing_it() {
    for (pin, sessao, token) in [
        ("12a456", SESSAO, TOKEN),
        (PIN, "{}", TOKEN),
        (PIN, SESSAO, "outro_token"),
    ] {
        let erro = pin_seal(pin, sessao, token).unwrap_err();
        assert!(
            erro.message().starts_with("[FORMAT] "),
            "{}",
            erro.message()
        );
        assert!(!erro.message().contains("12a456") && !erro.message().contains("outro_token"));
    }
}
