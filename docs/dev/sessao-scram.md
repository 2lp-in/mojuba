# A sessão SCRAM — desenho

A mojuba é **uma sessão SCRAM de cliente**: pura, síncrona, sem I/O
e sem XML. Ela sabe o protocolo SCRAM (RFC 5802) e a forma como o
XMPP o transporta (RFC 6120 §6: payloads SASL em base64); ela **não**
sabe o que é uma stanza, um socket ou um stream. Quem monta o
`<auth>`, o `<response/>` e lê o `<success/>` do fio é o consumidor
(Sereno, Cochicho) — a sessão recebe e devolve **texto base64**,
exatamente como ele aparece no corpo dos elementos SASL.

## API

```rust
pub struct SessaoScram { /* estado opaco */ }

impl SessaoScram {
    pub fn nova(
        usuario: &str,
        senha: &str,
        oferecidos: &[impl AsRef<str>],
    ) -> Result<SessaoScram, ErroMojuba>;
    pub fn mecanismo(&self) -> &str;
    pub fn inicial(&mut self) -> String;
    pub fn responder(&mut self, desafio_b64: &str) -> Result<String, ErroMojuba>;
    pub fn concluir(&mut self, success_b64: &str) -> Result<(), ErroMojuba>;
}

pub fn codificar(payload: &[u8]) -> String;
pub fn decodificar(texto: &str) -> Result<Vec<u8>, ErroBase64>;
```

- `nova` escolhe o mecanismo **pelos nomes oferecidos** na features
  do servidor: `SCRAM-SHA-256` primeiro, `SCRAM-SHA-1` depois. O
  casamento é por **nome exato** — `SCRAM-SHA-256-PLUS` não casa com
  `SCRAM-SHA-256`, e `PLAIN` nunca é escolhido. Sem SCRAM utilizável,
  a recusa é nomeada e carrega a lista do que foi oferecido.
- `inicial()` devolve o client-first já codificado — é o texto do
  `<auth>` depois do atributo `mechanism` (que o consumidor lê de
  `mecanismo()`).
- `responder()` recebe o texto do `<challenge/>` (base64), decodifica
  o frame, alimenta o mecanismo e devolve o texto do `<response/>`.
- `concluir()` recebe o texto do `<success/>` (base64), **decodifica
  o frame dentro da sessão** e só então verifica a assinatura do
  servidor. Sucesso sem prova válida é divergência, nunca sessão.

A sessão é de uso único e linear: `inicial` → `responder`* →
`concluir`. A senha vive dentro do estado do mecanismo e **nunca**
aparece em log: a sessão não deriva `Debug`.

## Channel binding: declarado, não negociado

As credenciais nascem com `ChannelBinding::None` **fixo** — a
sessão declara, no gs2 do client-first, que não suporta channel
binding: o cabeçalho abre `n,,`.

Isto é uma lição paga duas vezes, e ela é contrato desta crate:

- O default da crate `sasl` é `ChannelBinding::Unsupported`, que
  gera o gs2 **`y`** ("suporto, mas acho que o servidor não").
- Um servidor que anuncia mecanismos `-PLUS` é **obrigado** pela
  RFC 5802 §6 a recusar o `y` com `malformed-request` (proteção
  contra downgrade: um atacante poderia ter removido os -PLUS das
  features).
- A prova viva do Cochicho (lauda#314) e a primeira prova viva do
  transporte do Sereno (sereno#19) tomaram exatamente essa recusa
  do Prosody real — com a suíte verde dos dois lados, porque os
  servidores de ensaio não anunciavam -PLUS.

Por isso o teste de contrato nº 1 (abaixo) anuncia -PLUS e aplica
a regra: se um dia o gs2 voltar a abrir com `y`, a suíte quebra
antes de qualquer prova viva.

## Erros nomeados por estágio

```rust
pub enum Estagio { Desafio, Conclusao }

pub enum ErroMojuba {
    SemMecanismoAceitavel { oferecidos: Vec<String> },
    Base64Invalida { estagio: Estagio },
    ProvaDivergente { estagio: Estagio },
}
```

- `SemMecanismoAceitavel` — a features não oferecia SCRAM puro
  utilizável; `oferecidos` guarda o que veio, pra diagnóstico.
- `Base64Invalida` — o payload do servidor não é base64, no estágio
  em que chegou (o desafio ou o frame de sucesso).
- `ProvaDivergente` — a crate recusou a matemática: resposta ao
  desafio impossível ou **assinatura do servidor inválida** na
  conclusão. É o erro que impede o "sucesso às cegas".

O consumidor traduz `ErroMojuba` pro seu próprio tipo de erro
(Sereno: `ErroTransporte`; Cochicho: idem) — a mojuba não conhece
os erros de ninguém. Os ajudantes de base64 têm erro próprio e
sem estágio (`ErroBase64`): quem chama sabe em que estágio está;
a sessão, por dentro, o traduz pra `Base64Invalida` com o estágio
certo.

## Testes de contrato

A suíte roda contra um servidor SCRAM **encenado à mão** nos
testes (PBKDF2/HMAC explícitos, prova conferida via StoredKey). O
mecanismo servidor da crate `sasl` **não** é oráculo: ele exige
gs2 `y` em qualquer configuração — foi cúmplice do defeito do
sereno#19, recusando o cliente já corrigido.

1. **-PLUS anunciado (RFC 5802 §6):** o servidor anuncia
   `SCRAM-SHA-256-PLUS` e `SCRAM-SHA-1-PLUS` ao lado dos puros e
   aplica a regra do downgrade — o client-first da sessão abre
   `n,,`, o mecanismo escolhido é o SCRAM-SHA-256 puro e a troca
   completa até a assinatura do servidor verificar.
2. **`<success/>` verificado de verdade:** o frame chega em base64
   como no fio XMPP; assinatura correta conclui a sessão,
   assinatura adulterada é `ProvaDivergente` na conclusão — nunca
   sucesso às cegas. (É a segunda lição do lauda#314: sem a
   decodificação do frame, a crate recebia o base64 em vez do
   frame e recusava com "no signature in success response".)

Cobertura de apoio: preferência SHA-256 sobre SHA-1, SHA-1 ponta a
ponta, recusa nomeada sem SCRAM (só PLAIN/-PLUS), base64 inválida
nomeada nos dois estágios, e a forma do gs2 conferida no fio
decodificado.

## Dependências

`sasl = "0.5"` (a matemática SCRAM e a verificação das provas) e
`base64 = "0.22"` (o transporte dos payloads). Nada de XML
(minidom/rxml) nem de JID: a sessão recebe o usuário já extraído
do JID por quem conhece JID — o consumidor.
