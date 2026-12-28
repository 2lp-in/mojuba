# Publicação dev — contrato do SHA aprovado

A mojuba é publicada em versão `dev` **somente** no registro da casa
(Gambi), pelo caminho normativo: Kombinat sob despacho do Gossnab
(`kn publish crate --sha <SHA aprovado>`), nunca por publicação manual
a partir de uma estação de trabalho.

## Pré-condição: lock em sincronia no SHA aprovado

O `kn publish crate` roda `cargo publish` **sem** `--allow-dirty`
(decisão da Lumen, 2026-12-28: `--allow-dirty` não vira norma).
Ao empacotar, o cargo ressincroniza o `Cargo.lock` se a versão gravada
nele divergir da do `Cargo.toml` — e qualquer divergência suja a árvore
e faz a publicação ser recusada (exit 101).

Portanto, o SHA aprovado pra publicação tem que satisfazer, com o
checkout limpo:

```sh
cargo metadata --locked   # ou: cargo check --locked
git status --porcelain    # vazio depois da conferência
```

## Histórico

- 2026-12-28: a primeira tentativa de publicação dev
  (`0.1.0-dev.8+20261228.4a806c7`, tulipa-infra#591/#593) foi recusada
  porque o lock commitado estava um passo atrás do manifesto
  (`0.1.0-dev.7+…`). O lock foi ressincronizado na crate (mojuba#5).
  O defeito de classe — o fecho do cccp deixar o lock um passo atrás
  da versão calculada — está ticketado em cccp#261.
