//! Mojuba — sessão SASL/SCRAM de cliente, pura e sem I/O.
//!
//! A saudação a Exu na porta: quem chega e quem sai passa pela
//! autenticação. A crate carrega a peça de autenticação SCRAM que
//! vivia duplicada no Sereno e no Cochicho — escolha de mecanismo,
//! channel binding declarado, o laço challenge/response e a
//! verificação do `<success/>` — sem conhecer XML nem transporte:
//! a sessão recebe e devolve **texto base64**, exatamente como ele
//! aparece no corpo dos elementos SASL, e quem monta o `<auth>` e
//! fala com o fio é o consumidor.
//!
//! O desenho mora em `docs/dev/sessao-scram.md`; as lições que o
//! sustentam (lauda#314, sereno#19) são os testes de contrato em
//! `tests/contrato.rs`.

use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use sasl::client::Mechanism;
use sasl::client::mechanisms::Scram;
use sasl::common::scram::{Sha1, Sha256};
use sasl::common::{ChannelBinding, Credentials};

/// O estágio da troca SCRAM em que uma falha aconteceu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Estagio {
    /// O servidor mandou o desafio; a sessão produz a resposta.
    Desafio,
    /// O servidor mandou o frame de sucesso; a sessão confere a
    /// assinatura dele.
    Conclusao,
}

impl fmt::Display for Estagio {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let nome = match self {
            Estagio::Desafio => "desafio",
            Estagio::Conclusao => "conclusão",
        };
        f.write_str(nome)
    }
}

/// Os erros da sessão, nomeados por estágio. O consumidor traduz
/// `ErroMojuba` pro seu próprio tipo de erro — a mojuba não
/// conhece os erros de ninguém.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErroMojuba {
    /// A features do servidor não oferecia SCRAM puro utilizável:
    /// PLAIN nunca é aceito e `-PLUS` nunca casa pelo nome puro.
    /// `oferecidos` guarda o que veio, pra diagnóstico.
    SemMecanismoAceitavel { oferecidos: Vec<String> },
    /// O payload do servidor não é base64, no estágio indicado.
    Base64Invalida { estagio: Estagio },
    /// A matemática SCRAM divergiu no estágio indicado: resposta
    /// ao desafio impossível ou **assinatura do servidor
    /// inválida** na conclusão. É o erro que impede o "sucesso às
    /// cegas".
    ProvaDivergente { estagio: Estagio },
}

impl fmt::Display for ErroMojuba {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ErroMojuba::SemMecanismoAceitavel { oferecidos } => write!(
                f,
                "servidor sem SCRAM utilizável (PLAIN e -PLUS não são aceitos); oferecidos: {}",
                oferecidos.join(", ")
            ),
            ErroMojuba::Base64Invalida { estagio } => {
                write!(
                    f,
                    "payload SASL do servidor não é base64 (estágio: {estagio})"
                )
            }
            ErroMojuba::ProvaDivergente { estagio } => {
                write!(f, "prova SCRAM divergente (estágio: {estagio})")
            }
        }
    }
}

impl std::error::Error for ErroMojuba {}

/// Erro dos ajudantes de base64: o texto não é base64 padrão.
/// Sem estágio — quem chama sabe em que estágio está (a sessão,
/// por dentro, o traduz pra `ErroMojuba::Base64Invalida`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErroBase64;

impl fmt::Display for ErroBase64 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("payload não é base64 padrão")
    }
}

impl std::error::Error for ErroBase64 {}

/// Codifica um payload SASL (base64 padrão, RFC 6120 §6.1).
pub fn codificar(payload: &[u8]) -> String {
    BASE64.encode(payload)
}

/// Decodifica um payload SASL recebido do servidor.
pub fn decodificar(texto: &str) -> Result<Vec<u8>, ErroBase64> {
    BASE64.decode(texto.trim()).map_err(|_| ErroBase64)
}

fn decodificar_no_estagio(texto: &str, estagio: Estagio) -> Result<Vec<u8>, ErroMojuba> {
    decodificar(texto).map_err(|_| ErroMojuba::Base64Invalida { estagio })
}

/// Uma sessão SCRAM de cliente, de uso único e linear:
/// `inicial` → `responder` (uma vez por desafio) → `concluir`.
///
/// A senha vive dentro do estado do mecanismo e **nunca** aparece
/// em log: a sessão não deriva `Debug`.
pub struct SessaoScram {
    mecanismo: Box<dyn Mechanism + Send>,
    nome: &'static str,
}

impl SessaoScram {
    /// Abre a sessão escolhendo o mecanismo **pelos nomes
    /// oferecidos** na features do servidor: SCRAM-SHA-256
    /// primeiro, SCRAM-SHA-1 depois, por casamento de nome exato.
    /// Sem SCRAM utilizável, a recusa é
    /// `ErroMojuba::SemMecanismoAceitavel` com a lista do que foi
    /// oferecido.
    pub fn nova(
        usuario: &str,
        senha: &str,
        oferecidos: &[impl AsRef<str>],
    ) -> Result<SessaoScram, ErroMojuba> {
        // Channel binding declarado como None de propósito: a
        // sessão não tem canal TLS pra vincular, então este
        // cliente NÃO suporta channel binding e o gs2 do
        // client-first tem que dizer "n". O default da crate
        // (`Unsupported`) gera o gs2 "y" ("suporto, mas acho que
        // o servidor não") — e servidor que anuncia -PLUS é
        // obrigado a recusar o "y" com malformed-request
        // (RFC 5802 §6, proteção contra downgrade; é a recusa que
        // as provas vivas do lauda#314 e do sereno#19 tomaram do
        // Prosody real). O teste de contrato nº 1 guarda isto.
        let credenciais = Credentials::default()
            .with_username(usuario.to_string())
            .with_password(senha.to_string())
            .with_channel_binding(ChannelBinding::None);
        if oferecidos.iter().any(|m| m.as_ref() == "SCRAM-SHA-256") {
            let mecanismo = Scram::<Sha256>::from_credentials(credenciais).map_err(|_| {
                ErroMojuba::ProvaDivergente {
                    estagio: Estagio::Desafio,
                }
            })?;
            Ok(SessaoScram {
                mecanismo: Box::new(mecanismo),
                nome: "SCRAM-SHA-256",
            })
        } else if oferecidos.iter().any(|m| m.as_ref() == "SCRAM-SHA-1") {
            let mecanismo = Scram::<Sha1>::from_credentials(credenciais).map_err(|_| {
                ErroMojuba::ProvaDivergente {
                    estagio: Estagio::Desafio,
                }
            })?;
            Ok(SessaoScram {
                mecanismo: Box::new(mecanismo),
                nome: "SCRAM-SHA-1",
            })
        } else {
            Err(ErroMojuba::SemMecanismoAceitavel {
                oferecidos: oferecidos.iter().map(|m| m.as_ref().to_string()).collect(),
            })
        }
    }

    /// O nome do mecanismo escolhido — o valor do atributo
    /// `mechanism` do `<auth>` que o consumidor monta.
    pub fn mecanismo(&self) -> &str {
        self.nome
    }

    /// O client-first, já em base64: é o texto do `<auth>`.
    pub fn inicial(&mut self) -> String {
        codificar(&self.mecanismo.initial())
    }

    /// Consome o texto do `<challenge/>` (base64) e devolve o
    /// texto do `<response/>` (base64).
    pub fn responder(&mut self, desafio_b64: &str) -> Result<String, ErroMojuba> {
        let desafio = decodificar_no_estagio(desafio_b64, Estagio::Desafio)?;
        let resposta =
            self.mecanismo
                .response(&desafio)
                .map_err(|_| ErroMojuba::ProvaDivergente {
                    estagio: Estagio::Desafio,
                })?;
        Ok(codificar(&resposta))
    }

    /// Consome o texto do `<success/>` (base64) e verifica a
    /// assinatura do servidor. O frame é decodificado **dentro**
    /// da sessão antes de ir à crate — sem isso, a crate recebe o
    /// base64 do frame em vez do frame e recusa uma autenticação
    /// boa (a segunda lição do lauda#314). Assinatura errada é
    /// `ProvaDivergente` na conclusão, nunca sessão.
    pub fn concluir(&mut self, success_b64: &str) -> Result<(), ErroMojuba> {
        let frame = decodificar_no_estagio(success_b64, Estagio::Conclusao)?;
        self.mecanismo
            .success(&frame)
            .map_err(|_| ErroMojuba::ProvaDivergente {
                estagio: Estagio::Conclusao,
            })
    }
}
