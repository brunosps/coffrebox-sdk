# Histórico de mudanças

## 0.10.0

### Limite do plano e só leitura

Duas situações novas, para as recusas por causa do plano de quem é dono do cofre:
- **11** (`plan_limit`): o plano não tem mais vaga para outra pessoa ou outra aplicação;
- **12** (`read_only`): cofre só leitura, porque o plano não está ativo. A sessão ainda lê e exporta.

A causa é a mensagem do servidor, sem o JSON da resposta. Até a 0.9.0, as duas saíam com 6 (`forbidden`), que
continua valendo para os outros casos de falta de permissão: um script que trata o 6 como recusa do plano precisa
passar a tratar o 11 e o 12.

Com `COFFREBOX_TOKEN`, um dono sem plano ativo também sai com 12, e não mais com 5 (`auth_failed`): a credencial
está boa, e trocá-la não resolve. O cache em disco é apagado, como na revogação (SDK Rust 0.5.0). O `coffre doctor`
diz isso na linha da credencial.

### Export pelo core

O `coffre export` e o `coffre export open` passaram a usar o export do `coffrebox-core` 0.4.0, o mesmo que o cofre web
usa. O formato do arquivo, as mensagens e os códigos de saída não mudam. Duas diferenças no scrypt:
- o `coffre export` cifra sempre com o fator **18** (cerca de 256 MiB), e não mais com o fator que o age calibrava
  para 1 s na máquina, até 21. Assim o arquivo abre em qualquer ferramenta age, inclusive no `typage`, que recusa
  fator acima de 20;
- o `coffre export open` aceita o fator até o teto de 21 em qualquer máquina (decisão de 09/12/2026). Antes valia
  também o limite do age, o fator calibrado na máquina que abre mais 4, que numa máquina lenta recusaria um
  arquivo de fator alto. Os arquivos já exportados continuam abrindo.

## 0.9.0

### `--vault` com credencial de aplicação

Com `COFFREBOX_TOKEN`, `coffre run --vault COFRE` e `coffre env --vault COFRE` passam a conferir se `COFRE` (nome
ou ID) é o cofre da credencial. Se não for, a CLI para com o código **3** (`invalid_config`) antes de rodar o
programa ou de imprimir qualquer valor, sem entregar nada. Até a 0.8.0, o `--vault` era ignorado com credencial, e a
CLI entregava os itens do cofre da credencial: um CI que pedia o cofre de produção com a credencial de
desenvolvimento recebia os valores de desenvolvimento, sem aviso.
- O nome do cofre da credencial vem decifrado do próprio cofre (SDK Rust 0.4.0, `Client::vault`); o servidor
  continua sem ver o nome, e a API não muda.
- O `.coffrebox.toml` e o `--file` não mudam: com credencial, a referência `cofre/item` vale pelo nome do item no
  cofre da credencial, para o mesmo arquivo servir à sessão num cofre e ao CI em outro.
- A mensagem não mostra o nome do cofre da credencial, para o log do CI não ganhar um dado do cofre.

### Dependências

- `p521` 0.14.1 (RUSTSEC-2026-0662), que entra pelo `hpke`. O aviso é sobre assinatura ECDSA, que a CLI não usa;
  o binário só sai com a versão corrigida.

## 0.8.0

### `coffre export`

`coffre export COFRE --out ARQUIVO` grava o cofre inteiro num arquivo [age](https://age-encryption.org) cifrado com
uma **senha de exportação**:
- a senha é pedida duas vezes, sem eco, com no mínimo 12 caracteres;
- não é a senha mestra: o arquivo abre sem o servidor e sem a conta;
- o arquivo nasce `0600` e nunca substitui outro;
- em scripts, `--passphrase-stdin` lê a senha da primeira linha da entrada padrão.

`coffre export open ARQUIVO` abre o arquivo sem rede e sem sessão:
- lista os nomes;
- com um nome, mostra o item, com as regras do `get` (fora do terminal, só com `--reveal`);
- senha errada sai com 5.

O mesmo arquivo abre com `age -d`. O formato está no `docs/CRYPTO.md` §7.

`--csv` (no `export` e no `export open`) grava em texto puro:
- colunas `name,kind,value,username,url,note,totp,encoding`, e itens de arquivo em base64;
- só depois de uma confirmação que diz o risco; com `--yes`, o aviso vai para o stderr.

O botão de exportar na web fica para a Fase 8.

## 0.7.0

### Validade e troca da credencial de aplicação

A credencial de aplicação (`COFFREBOX_TOKEN`) passa a valer por um prazo guardado no servidor. O formato do token não
muda, e os SDKs 0.1.0 continuam lendo.

- `coffre app create --expires 30d|6m|1y|N` escolhe a validade: 90 dias por padrão, até 1 ano, sem "nunca". A saída diz
  até quando vale, e o `--json` traz `expires_at`.
- `coffre app rotate NOME --vault COFRE` cria uma credencial nova com o mesmo nome e validade nova, mostrada uma vez. A
  antiga continua valendo durante a janela de troca (`--grace`, 24 horas por padrão, até 7 dias) e depois é recusada.
  A troca não gira a chave do cofre: credencial vazada continua sendo `app revoke`. Uma credencial vencida também se
  troca: a nova pega o nome.
- `coffre app ls` mostra o estado de cada credencial: ativa e em quantos dias vence, em troca até quando, sem validade,
  vencida, substituída ou revogada. A anterior de uma troca aparece com o nome da cadeia. No `--json`, `name` e
  `status` continuam como na 0.6.0 (`name` único, a anterior de uma troca com um sufixo; `status` `active` ou
  `revoked`), e entram `chain_name` (o nome da cadeia), `state` (o estado), `expires_at`, `retires_at`,
  `replaced_by` e `replaces_app_id`.
- `coffre doctor` com `COFFREBOX_TOKEN` diz até quando a credencial vale, avisa a menos de 14 dias de vencer e durante
  uma troca, e explica a vencida e a substituída.
- A rotação da chave do cofre (`app revoke`, `member rm`) não sela mais a chave nova para credenciais vencidas ou
  substituídas.

As credenciais criadas antes desta versão ficam sem validade e não vencem sozinhas; `app rotate` dá um prazo a elas.

### `coffre audit`

`coffre audit COFRE` mostra a trilha de auditoria do cofre, da mais nova para a mais antiga: quando, quem (o e-mail da
pessoa ou o nome do acesso de sistema), o quê e o IP. Só quem pode dar acesso ao cofre vê.

- `--since` e `--until` aceitam `7d`, `24h`, `30min`, `3m` (meses), uma data (`2026-12-01`) ou RFC 3339.
- `--actor` (e-mail ou nome de acesso), `--action` (ex.: `app.rotate`), `--limit` (1 a 500) e `--all`, que percorre
  todas as páginas.
- O `--json` traz `events` (com `at`, `actor`, `action`, `ip` e `metadata`) e `next_cursor`.

Precisa de um servidor com esta versão. Num servidor anterior, `app rotate` não existe, e o `audit` com filtros ou
`--all` sai com erro em vez de mostrar a lista sem filtro.

## 0.6.0

### Cofre compartilhado num aparelho novo

Um cofre que alguém compartilhou com você não abre mais em silêncio no primeiro uso. Num aparelho novo, ou depois de
apagar o estado local, ele fica fechado até você conferir a impressão digital inteira do dono, recebida por outro
canal.

- Todo comando num cofre compartilhado ainda não conferido (`ls`, `get`, `set`, `run`, `import`, `member`, `app` e os
  outros) sai com 10, antes de ler ou gravar qualquer coisa, e diz para rodar `coffre vault trust <cofre>`.
- `coffre vault trust COFRE` pede a impressão inteira do dono (32 caracteres; espaços, hífens e maiúsculas não
  contam), sem mostrar a esperada. `--fingerprint "<impressão>"` faz o mesmo em scripts. Errada, parcial (como os 4
  últimos caracteres) ou vazia sai com 10, sem gravar nada. Mostra o e-mail do dono como o servidor informa, só como
  indicação de a quem pedir.
- No próprio cofre, `coffre vault trust` mostra a impressão digital da sua conta, para mandar a quem vai usar.
- A troca de chave do dono também pede a impressão nova inteira, e o alerta mostra só a impressão já conferida.
- `coffre member confirm` pede a impressão inteira que a pessoa mandou e não mostra mais a calculada.
- `coffre vault ls` marca o cofre compartilhado ainda não conferido ("não conferido"). O JSON ganha `own` (a chave
  do cofre foi concedida pela sua própria chave) e `pinned` (a chave do dono está fixada neste aparelho).
- O JSON do `vault trust` tem sempre `vault_id`, `fingerprint`, `changed`, `own` e `pinned`.

**Fixações antigas continuam valendo.** Num aparelho que já usava um cofre compartilhado, a CLI até 0.5.x fixou a
chave do dono no primeiro uso, sem conferir. Essa fixação segue valendo e o cofre abre como antes. Para conferi-la,
peça a impressão inteira ao dono e rode `coffre vault trust COFRE --fingerprint "<impressão>"`: sai com 10 se a
fixada não for a mesma.

A CLI até 0.5.x continua confiando no primeiro uso e aceitando os 4 caracteres. Atualize.

## 0.5.0

### `coffre import`

`coffre import env|markdown|dir ORIGEM --vault COFRE` lê tudo neste computador e grava numa mutação só: ou entra
tudo, ou nada.

- Antes de gravar, a prévia mostra só nomes: os novos, os que já existem e o que fica de fora, pelo número da linha
  ou pelo caminho e com o motivo. Nenhum valor aparece, nem em erro.
- Nada é gravado sem confirmação (`--yes` confirma sem perguntar). Com nome que já existe, o padrão é pular;
  `--overwrite` substitui, e a versão atual fica no histórico.
- **`env`:** o mesmo `.env` que o cofre web importa, com as mesmas regras (os dois leitores passam pelos mesmos
  casos de teste).
- **`markdown`:** linhas `- Rótulo: valor`, `* Rótulo: valor` ou `Rótulo: valor`, com o título mais recente como
  seção (`Seção/Rótulo`). Um valor entre crases perde as crases.
- **`dir`:** cada arquivo da pasta vira um item de arquivo, com o caminho relativo como nome. Links simbólicos não
  são seguidos, `.git/` fica de fora, e um arquivo acima de 64 KiB vai para a lista do que não entrou.
- Até 1000 itens e cerca de 1,5 MiB por importação; acima disso, recusa com 2 antes de cifrar.

### Itens de arquivo

Certificados, chaves, keystores, kubeconfig e afins ficam no cofre como item de arquivo, cifrados como os outros
itens, até 64 KiB (65.536 bytes).

- `coffre set COFRE NOME --file CAMINHO` grava o arquivo como item de arquivo. Acima de 64 KiB, ou se o caminho não é
  um arquivo comum, recusa com 2 antes de ir ao servidor.
- `coffre get COFRE NOME --out CAMINHO` grava o conteúdo num arquivo novo, só para você (`0600`). Um caminho que já
  existe é recusado com 2; `--force` substitui (um link no destino é trocado, não seguido). O `--out` também serve
  para itens de texto.
- `coffre get` de um item de arquivo manda os bytes crus para a saída só com `--reveal` e fora do terminal (a regra
  do 77 continua). No terminal, recusa com 2 e sugere `--out`. Com `--json`, o conteúdo vai em `content_base64`.
- `coffre ls` mostra "arquivo" e o tamanho; no `--json`, cada item tem `kind` (`secret`, `login`, `note` ou `file`) e,
  nos arquivos, `size`.
- `coffre run`: um item de arquivo chega ao programa como arquivo, por `--file` ou pela seção `[files]`, com os bytes
  exatos, também com `COFFREBOX_TOKEN`. No `[env]`, ele é recusado com 2 antes de rodar o programa. Com todos os
  itens (`--vault`, ou a credencial sem projeto), os arquivos ficam fora do ambiente e o `stderr` cita só os nomes.
- `coffre env` deixa os itens de arquivo de fora, com o mesmo aviso. `coffre init` põe um item de arquivo escolhido
  na seção `[files]`, e `--env` com item de arquivo é recusado com 2.
- Um item de arquivo cujo conteúdo não confere com o tamanho gravado dá erro só quando é usado (código 1), dizendo
  como gravar de novo.
- `coffre set` não troca o tipo de um item que já existe (texto por arquivo ou o contrário), como o `import` e a web:
  recusa com 2 e diz como remover antes. Assim um `cat cert.pem | coffre set` sem `--file` não apaga a marca.
- No Windows, o arquivo do `get --out` herda as permissões da pasta (no Linux e no macOS, `0600`).
- `coffre init` pelas perguntas recusa dar o mesmo nome de variável a dois itens (antes, o segundo substituía o
  primeiro sem aviso).
- Arquivo local que falta ou sem permissão (`set --file`, `get --out`, `import`) sai com 3, cuja dica manda corrigir o
  arquivo.
- Na forma curta `NOME=item`, um nome de item com `/` (como `certs/tls.pem`) é lido como `cofre/item`. Para esses
  itens, escreva o cofre: `NOME=cofre/certs/tls.pem`.
- Clientes antigos (CLI até 0.4.x, SDKs 0.1.0) veem o item de arquivo como um segredo de texto com o base64 do
  conteúdo. O formato está em `docs/CRYPTO.md` §5.3.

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
