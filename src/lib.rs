//! Mojuba — sessão SASL/SCRAM de cliente, pura e sem I/O.
//!
//! A saudação a Exu na porta: quem chega e quem sai passa pela
//! autenticação. A crate carrega a peça de autenticação SCRAM que
//! vivia duplicada no Sereno e no Cochicho — escolha de mecanismo,
//! channel binding declarado, o laço challenge/response e a
//! verificação do `<success/>` — sem conhecer XML nem transporte:
//! quem monta o `<auth>` e fala com o fio é o consumidor.
//!
//! A API da sessão chega no ticket #2; este esqueleto é o Dia Zero.
