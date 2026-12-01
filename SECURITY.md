# Segurança do Coffrebox · Coffrebox security

## Português

**Como relatar uma falha.** Use o aviso de segurança privado do GitHub no repositório público
[brunosps/coffrebox-sdk](https://github.com/brunosps/coffrebox-sdk/security/advisories/new). Não abra issue
pública e não publique detalhes antes da correção. Descreva o que você viu, como reproduzir e o impacto que
você espera. Não use contas, cofres nem dados de outras pessoas nos testes.

**O que esperar.** A resposta chega pelo próprio aviso. A correção sai numa versão nova, e o aviso é publicado
depois dela, com crédito a quem relatou, se você quiser.

**Escopo.** O núcleo criptográfico (`coffrebox-core`), o WASM, os SDKs, a CLI `coffre`, o servidor, o cofre web
e a extensão do navegador. O modelo de ameaças, o que o Coffrebox protege e os limites conhecidos estão em
[`docs/CRYPTO.md` §2](docs/CRYPTO.md).

## English

**How to report a vulnerability.** Use GitHub's private security advisory on the public repository
[brunosps/coffrebox-sdk](https://github.com/brunosps/coffrebox-sdk/security/advisories/new). Do not open a
public issue or publish details before a fix is out. Describe what you found, how to reproduce it and the
impact you expect. Do not use other people's accounts, vaults or data while testing.

**What to expect.** You get the reply on the advisory itself. The fix ships in a new release, and the advisory
is published after it, crediting you if you wish.

**Scope.** The cryptographic core (`coffrebox-core`), the WASM build, the SDKs, the `coffre` CLI, the server, the
web vault and the browser extension. The threat model, what Coffrebox protects and its known limits are in
[`docs/CRYPTO.md` §2](docs/CRYPTO.md).
