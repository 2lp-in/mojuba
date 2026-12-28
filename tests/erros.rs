//! A superfície dos erros: o `Display` é o que o consumidor lê
//! no log quando a autenticação falha — texto errado aqui é
//! diagnóstico errado na prova viva. Estes casos nasceram dos
//! mutantes escapados da fase 7 (os três corpos de `Display`
//! trocados por escrita vazia não quebravam teste nenhum).

use mojuba::{ErroBase64, ErroMojuba, Estagio};

#[test]
fn display_carrega_estagio_e_causa() {
    assert_eq!(Estagio::Desafio.to_string(), "desafio");
    assert_eq!(Estagio::Conclusao.to_string(), "conclusão");
    assert_eq!(
        ErroMojuba::SemMecanismoAceitavel {
            oferecidos: vec!["PLAIN".to_string(), "SCRAM-SHA-1-PLUS".to_string()]
        }
        .to_string(),
        "servidor sem SCRAM utilizável (PLAIN e -PLUS não são aceitos); \
         oferecidos: PLAIN, SCRAM-SHA-1-PLUS"
    );
    assert_eq!(
        ErroMojuba::Base64Invalida {
            estagio: Estagio::Desafio
        }
        .to_string(),
        "payload SASL do servidor não é base64 (estágio: desafio)"
    );
    assert_eq!(
        ErroMojuba::ProvaDivergente {
            estagio: Estagio::Conclusao
        }
        .to_string(),
        "prova SCRAM divergente (estágio: conclusão)"
    );
    assert_eq!(ErroBase64.to_string(), "payload não é base64 padrão");
}
