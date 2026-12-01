# Histórico de mudanças

## 0.2.0

A CLI aceita pt-BR e en. `--lang pt-BR|en` escolhe o idioma da ajuda, dos erros e das mensagens.
Sem a flag, usa a primeira variável não vazia entre `LC_ALL`, `LC_MESSAGES` e `LANG`, nessa ordem:
`pt*` usa pt-BR; os demais valores, inclusive `C` e `POSIX`, usam en. Variáveis vazias são ignoradas;
se todas estiverem vazias ou ausentes, usa en.

Os nomes antigos continuam funcionando na série 0.2.x como aliases ocultos. Cada nome antigo usado
gera um aviso de obsolescência no stderr, sem alterar stdout nem código de saída. Serão removidos na
versão seguinte.

| Antigo | Novo |
|---|---|
| `conta` | `account` |
| `conta codigos` | `account codes` |
| `conta conferir-codigos` | `account check-codes` |
| `conta novos-codigos` | `account new-codes` |
| `conta trocar-autenticador` | `account change-authenticator` |
| `conta rotacionar-segredo` | `account rotate-secret` |
| `conta trocar-senha` | `account change-password` |
| `vault confiar` | `vault trust` |
| `signup --nome` | `signup --name` |
| `login --recuperacao` | `login --recovery-code` |
| `conta trocar-autenticador --recuperacao` | `account change-authenticator --recovery-code` |
| `logout --todas` | `logout --all` |
| `vault create --tipo` | `vault create --type` |
| `vault create --tipo pessoal` | `vault create --type personal` |
| `member invite --papel` | `member invite --role` |
| `member confirm --papel` | `member confirm --role` |
| `env --formato` | `env --format` |

Os posicionais da ajuda passam de `<CHAVE>`, `<NOME>` e `<COMANDO>` para `<KEY>`, `<NAME>` e
`<COMMAND>`. A saída JSON e o formato dotenv continuam iguais.

### Quebras da Fase 4, incluídas nesta versão

`get` e `env` recusam saída fora do terminal com código **77**, antes de consultar a rede.
`$(coffre get …)` e `eval "$(coffre env)"` passam a exigir `--reveal`, por exemplo:

```sh
coffre get "API de pagamentos" CHAVE --reveal
coffre env --vault "API de pagamentos" --format dotenv --reveal
```

O aviso de texto claro do `env` continua no stderr. Para passar segredos a outro programa, use
`coffre run --vault "API de pagamentos" -- programa`.

Sem chaveiro, a sessão e o estado de confiança exigem `HOME`, `XDG_CONFIG_HOME` ou
`COFFREBOX_SESSION_FILE`; não há fallback para `/tmp`. Novas pastas do estado de confiança são
criadas com permissão `0700` no Linux e macOS.
