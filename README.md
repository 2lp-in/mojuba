# Mojuba

**Mojuba** (pronúncia **mo-ju-BÁ**), do iorubá: a saudação a Exu na
porta — quem chega e quem sai passa pela autenticação.

Crate de **sessão SASL/SCRAM de cliente**, pura e sem I/O: escolha de
mecanismo (SCRAM-SHA-256 → SCRAM-SHA-1), channel binding declarado,
o laço challenge/response e a verificação do `<success/>`. Quem monta
o `<auth>` e fala com o fio é o consumidor — a mojuba não conhece
XML nem transporte.

## Origem

A peça de autenticação SCRAM vivia duplicada no
[Sereno](https://gambi.2lp.in/lumen/sereno) (o bouncer XMPP) e no
Cochicho (o cliente XMPP, no repo do Lauda) — e a duplicação custou
duas provas vivas (lauda#314 e sereno#19: o gs2 `y,,` recusado por
servidor que anuncia -PLUS, RFC 5802 §6). A auditoria de duplicação
(sereno#20) e a sabatina das crates (sereno#21) a graduaram pra cá:
as lições das duas provas viram testes de contrato desta crate.

## Estado

Dia Zero (#1): anatomia e esqueleto. A sessão SCRAM é o ticket #2.
Publicação no registro e migração dos consumidores vêm em ciclos
próprios.

## Conformidade GOST

Este projeto adota a norma **[GOST](https://gost.2lp.in)** e o perfil
**[Lilya](https://lilya.2lp.in)** (`2.5.0`).

- **Linguagem:** `rust`
- **Licença:** `GPL-3.0-or-later`

```bash
cccp check --strict
```

Desenvolvido com carinho travesti e rigor de engenharia no
ecossistema [lumen.pink](https://lumen.pink).
