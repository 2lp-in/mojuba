//! Testes de contrato da sessão SCRAM — as lições das provas
//! vivas do lauda#314 e do sereno#19 como contrato executável
//! (desenho em `docs/dev/sessao-scram.md`).

mod comum;

use comum::{Alg, SENHA, ServidorScram, USUARIO, b64, desb64};
use mojuba::{ErroBase64, ErroMojuba, Estagio, SessaoScram, codificar, decodificar};

/// Contrato nº 1 (lauda#314 / sereno#19): com -PLUS anunciado, o
/// servidor aplica a regra anti-downgrade da RFC 5802 §6 — e o
/// client-first da sessão abre `n,,`, porque o channel binding é
/// declarado `None`. Se o gs2 voltar a abrir com `y`, este teste
/// quebra antes de qualquer prova viva.
#[test]
fn contrato_plus_anunciado_gs2_n_e_scram_completa() {
    let oferecidos = [
        "SCRAM-SHA-256-PLUS",
        "SCRAM-SHA-256",
        "SCRAM-SHA-1-PLUS",
        "SCRAM-SHA-1",
        "PLAIN",
    ];
    let mut sessao = SessaoScram::nova(USUARIO, SENHA, &oferecidos)
        .expect("há SCRAM puro utilizável entre os oferecidos");
    assert_eq!(
        sessao.mecanismo(),
        "SCRAM-SHA-256",
        "o casamento é por nome exato: -PLUS não casa com o nome puro"
    );

    let mut servidor = ServidorScram::novo(Alg::Sha256, true);
    let inicial = sessao.inicial();
    let fio = String::from_utf8(desb64(&inicial)).expect("client-first em utf-8");
    assert!(
        fio.starts_with("n,,"),
        "o gs2 do client-first abre `n,,`: veio `{}`",
        &fio[..fio.len().min(3)]
    );

    let desafio = servidor.desafio(&inicial);
    let resposta = sessao
        .responder(&desafio)
        .expect("o desafio da bancada é válido");
    let sucesso = servidor.conclusao(&resposta, false);
    sessao
        .concluir(&sucesso)
        .expect("a assinatura do servidor confere: a sessão conclui");
}

/// Contrato nº 2 (lauda#314): o frame do `<success/>` chega em
/// base64, como em todo elemento SASL no XMPP, e a assinatura do
/// servidor é verificada de verdade — assinatura adulterada é
/// recusa nomeada, nunca sucesso às cegas.
#[test]
fn contrato_success_verificado_de_verdade() {
    let oferecidos = ["SCRAM-SHA-256"];

    // Assinatura correta: conclui.
    let mut sessao = SessaoScram::nova(USUARIO, SENHA, &oferecidos).unwrap();
    let mut servidor = ServidorScram::novo(Alg::Sha256, false);
    let desafio = servidor.desafio(&sessao.inicial());
    let resposta = sessao.responder(&desafio).unwrap();
    let sucesso = servidor.conclusao(&resposta, false);
    sessao
        .concluir(&sucesso)
        .expect("assinatura correta conclui");

    // Assinatura adulterada: recusa nomeada na conclusão.
    let mut sessao = SessaoScram::nova(USUARIO, SENHA, &oferecidos).unwrap();
    let mut servidor = ServidorScram::novo(Alg::Sha256, false);
    let desafio = servidor.desafio(&sessao.inicial());
    let resposta = sessao.responder(&desafio).unwrap();
    let sucesso_falso = servidor.conclusao(&resposta, true);
    assert_eq!(
        sessao.concluir(&sucesso_falso),
        Err(ErroMojuba::ProvaDivergente {
            estagio: Estagio::Conclusao
        }),
        "assinatura do servidor errada é divergência, não sessão"
    );
}

#[test]
fn escolha_prefere_sha256_sobre_sha1() {
    let oferecidos = ["SCRAM-SHA-1", "SCRAM-SHA-256"];
    let sessao = SessaoScram::nova(USUARIO, SENHA, &oferecidos).unwrap();
    assert_eq!(sessao.mecanismo(), "SCRAM-SHA-256");
}

#[test]
fn sha1_ponta_a_ponta() {
    let oferecidos = ["SCRAM-SHA-1"];
    let mut sessao = SessaoScram::nova(USUARIO, SENHA, &oferecidos).unwrap();
    assert_eq!(sessao.mecanismo(), "SCRAM-SHA-1");
    let mut servidor = ServidorScram::novo(Alg::Sha1, false);
    let desafio = servidor.desafio(&sessao.inicial());
    let resposta = sessao.responder(&desafio).unwrap();
    let sucesso = servidor.conclusao(&resposta, false);
    sessao.concluir(&sucesso).expect("o SHA-1 completa");
}

#[test]
fn sem_scram_utilizavel_recusa_nomeada_com_os_oferecidos() {
    let oferecidos = vec![
        "PLAIN".to_string(),
        "SCRAM-SHA-256-PLUS".to_string(),
        "SCRAM-SHA-1-PLUS".to_string(),
    ];
    assert_eq!(
        SessaoScram::nova(USUARIO, SENHA, &oferecidos).err(),
        Some(ErroMojuba::SemMecanismoAceitavel {
            oferecidos: oferecidos.clone()
        }),
        "PLAIN não é aceito e -PLUS não casa pelo nome puro"
    );
}

#[test]
fn desafio_fora_de_base64_e_erro_nomeado() {
    let mut sessao = SessaoScram::nova(USUARIO, SENHA, &["SCRAM-SHA-256"]).unwrap();
    let _ = sessao.inicial();
    assert_eq!(
        sessao.responder("isto não é base64!"),
        Err(ErroMojuba::Base64Invalida {
            estagio: Estagio::Desafio
        })
    );
}

#[test]
fn success_fora_de_base64_e_erro_nomeado() {
    let mut sessao = SessaoScram::nova(USUARIO, SENHA, &["SCRAM-SHA-256"]).unwrap();
    let mut servidor = ServidorScram::novo(Alg::Sha256, false);
    let desafio = servidor.desafio(&sessao.inicial());
    let _ = sessao.responder(&desafio).unwrap();
    assert_eq!(
        sessao.concluir("###"),
        Err(ErroMojuba::Base64Invalida {
            estagio: Estagio::Conclusao
        })
    );
}

#[test]
fn ajudantes_base64_ida_e_volta_e_erro_nomeado() {
    assert_eq!(codificar(b"mojuba"), b64(b"mojuba"));
    assert_eq!(decodificar(&codificar(b"mojuba")).unwrap(), b"mojuba");
    assert_eq!(decodificar("###"), Err(ErroBase64));
}
