# Histórico de mudanças

## 0.4.0

Do zero ao programa lendo um segredo em três comandos: `coffre login`, `coffre init` e `coffre run`. É também a
primeira versão com release assinada e instalação de uma linha.

### Instalação de uma linha e release assinada

```sh
curl -fsSL https://coffrebox.net/install.sh | sh
```

No Windows, `irm https://coffrebox.net/install.ps1 | iex`. O instalador confere a assinatura SSH do `SHA256SUMS`
(chave do dono do projeto, fora do GitHub) e depois o checksum, e instala em `~/.local/bin` sem `sudo`. Precisa do
OpenSSH 8.1 ou mais novo. A chave pública e a conferência à mão estão em
<https://coffrebox.net/docs/seguranca#releases-assinadas>. As versões antes da 0.4.0 não são assinadas.

### `.coffrebox.toml` e `coffre init`

O `.coffrebox.toml` diz o que o projeto usa do cofre, só com nomes (`DATABASE_URL = "cofre/item"`), e pode ir
para o Git. `coffre init` cria o arquivo perguntando o cofre e os itens; um nome novo vira item, com o valor pedido
sem eco. Para scripts, `--vault`, `--env`, `--file` e `--yes` fazem o mesmo sem perguntas e não criam item. Numa
conta sem cofre, o `init` diz como criar um (código 7). A CLI só usa um `.coffrebox.toml` seu, que outros usuários
não podem gravar; outro sai com 3. Variáveis que mudam como o programa carrega código (`LD_*`, `PATH`,
`NODE_OPTIONS` e afins) funcionam, com um aviso no `run`.

### `coffre run` com o projeto, `--file` e `--mask`

- Sem `--vault`, o `run` entrega só os itens do `.coffrebox.toml` da pasta ou de uma acima, até a raiz do
  repositório. Item mapeado que não existe sai com 7 antes de rodar o programa. Com `COFFREBOX_TOKEN`, o mapa vale
  pelo nome do item no cofre da credencial.
- `--file NOME=cofre/item` grava o valor num arquivo `0600` em `$XDG_RUNTIME_DIR` e põe o caminho em `NOME`; o
  arquivo é apagado quando o programa termina. Sem `$XDG_RUNTIME_DIR`, recusa com 3.
- `--mask` troca por `***` os valores entregues que aparecerem na saída do programa. É ajuda contra acidente, não
  barreira.
- Com `--file` ou `--mask`, a CLI fica como processo pai: repassa os sinais, sai com o código do programa e, no
  Linux, o programa não consegue ler o ambiente nem a memória dela.
- **Muda:** o programa não recebe mais `COFFREBOX_SESSION_FILE`, `COFFREBOX_TRUST_FILE` nem
  `COFFREBOX_NO_KEYRING` (o `COFFREBOX_TOKEN` já não ia), a não ser que um item mapeado tenha esse nome.

### `coffre doctor`

Confere a versão da CLI, o servidor, o relógio, a sessão, as permissões dos arquivos locais, o `.coffrebox.toml`
e a credencial de aplicação, e diz como corrigir cada falha. Só lê: não grava nada e não mostra valor nem token.
Sai com o código da primeira falha; `--json` devolve a lista em `checks`.

### Outras mudanças

- `coffre login` diz sempre o servidor antes de pedir a senha. Sem `--server`, sem `COFFREBOX_URL` e sem sessão
  anterior, usa `https://coffrebox.net`.
- `COFFREBOX_TOKEN` vazio (um secret que faltou no CI) conta como sem credencial.

## 0.3.0

Contrato para scripts e agentes. Quebra três comportamentos da 0.2.x: os códigos de saída, o formato das
mensagens de erro e os nomes antigos em português.

### Erros com próximo passo e códigos de saída estáveis

Todo erro diz a causa, o próximo passo e o link da seção da documentação que explica a situação. O código
de saída deixa de ser sempre 1:

| Saída | `code` | Situação |
|---|---|---|
| 1 | `internal_error` | erro inesperado da CLI |
| 2 | `usage` | argumento ou opção errados |
| 3 | `invalid_config` | arquivo, variável de ambiente ou opção que não combinam |
| 4 | `session_missing` | sem sessão, ou a sessão venceu |
| 5 | `auth_failed` | senha, código ou credencial de aplicação recusados |
| 6 | `forbidden` | sem permissão |
| 7 | `not_found` | cofre, item ou programa que não existe |
| 8 | `conflict` | o cofre mudou no meio, ou o nome já existe |
| 9 | `unavailable` | servidor fora do ar, rede ou limite de tentativas |
| 10 | `trust_refused` | o cofre não passou na conferência do dono |
| 77 | `output_refused` | valor fora do terminal sem `--reveal` (o número é o mesmo da 0.2.0) |

Um script que tratava "qualquer código diferente de zero" continua funcionando. Um que esperava 1 precisa
olhar a tabela.

O erro no stderr passa a ter três linhas (`erro:`, `próximo passo:` e `docs:`), inclusive a recusa 77, que
antes saía só com a mensagem.

### `--json` em todos os comandos

Com `--json`, o stdout leva um documento JSON só, com campos em inglês, e um erro sai em JSON no stderr
(`{"error":{"code","message","hint","docs"}}`). Texto de fora com controles sai escapado (`\uXXXX`), como
no modo texto. As instruções dos comandos interativos vão para o stderr. `env --json` dá o mesmo documento
que `env --format json`. `get` e `env` continuam recusando a saída fora do terminal sem `--reveal`.

Exceções: no `coffre run`, o stdout é do programa; um erro de uso do clap continua em texto, com o código 2.

### `coffre completions`

`coffre completions bash|zsh|fish|powershell` imprime o script de completion. Nomes de cofres e de itens
ficam de fora.

### Nomes antigos removidos

Os aliases em português anunciados na 0.2.0 saíram e agora dão erro de uso (2): `conta` e os subcomandos
dele, `vault confiar`, `--nome`, `--recuperacao`, `--todas`, `--tipo`, o valor `pessoal` de `--type`,
`--papel` e `--formato`. Os nomes novos estão na tabela da 0.2.0, abaixo.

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
