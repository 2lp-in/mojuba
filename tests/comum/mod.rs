//! Bancada dos testes de contrato: um servidor SCRAM **encenado
//! à mão** (PBKDF2/HMAC explícitos, prova conferida via
//! StoredKey), falando com a sessão só por texto base64 — o
//! mesmo formato do fio XMPP.
//!
//! O mecanismo servidor da crate `sasl` **não** é oráculo aqui:
//! ele exige gs2 `y` em qualquer configuração e recusaria o
//! cliente corrigido (foi cúmplice do defeito do sereno#19).

#![allow(dead_code)]

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;

pub const USUARIO: &str = "dona";
pub const SENHA: &str = "senha-de-bancada";

const SAL: &[u8] = b"sal-de-bancada";
const NONCE_SERVIDOR: &str = "nonce-servidor-bancada";
const ITERACOES: u32 = 4096;

pub fn b64(dados: &[u8]) -> String {
    BASE64.encode(dados)
}

pub fn desb64(texto: &str) -> Vec<u8> {
    BASE64.decode(texto).expect("a bancada só recebe base64")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Sha1,
    Sha256,
}

fn hmac(alg: Alg, chave: &[u8], dados: &[u8]) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    match alg {
        Alg::Sha1 => {
            let mut mac = <Hmac<sha1::Sha1>>::new_from_slice(chave).expect("hmac aceita a chave");
            mac.update(dados);
            mac.finalize().into_bytes().to_vec()
        }
        Alg::Sha256 => {
            let mut mac =
                <Hmac<sha2::Sha256>>::new_from_slice(chave).expect("hmac aceita a chave");
            mac.update(dados);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

fn resumo(alg: Alg, dados: &[u8]) -> Vec<u8> {
    use sha2::Digest as _;
    match alg {
        Alg::Sha1 => sha1::Sha1::digest(dados).to_vec(),
        Alg::Sha256 => sha2::Sha256::digest(dados).to_vec(),
    }
}

fn pbkdf2(alg: Alg, senha: &[u8], sal: &[u8], iteracoes: u32) -> Vec<u8> {
    // PBKDF2 de um bloco só (a saída tem o tamanho do hash, que
    // é o dkLen do SCRAM nos dois algoritmos).
    let mut bloco = sal.to_vec();
    bloco.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac(alg, senha, &bloco);
    let mut t = u.clone();
    for _ in 1..iteracoes {
        u = hmac(alg, senha, &u);
        for (a, b) in t.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    t
}

struct Estado {
    cliente_first_bare: String,
    servidor_first: String,
    salgada: Vec<u8>,
}

/// O servidor da bancada. Com `anuncia_plus`, ele aplica a regra
/// da RFC 5802 §6: client-first com gs2 que não abre `n,,` é
/// recusado como o Prosody recusa — `malformed-request` (aqui,
/// um pânico com a condição no texto, que quebra o teste).
pub struct ServidorScram {
    alg: Alg,
    anuncia_plus: bool,
    estado: Option<Estado>,
}

impl ServidorScram {
    pub fn novo(alg: Alg, anuncia_plus: bool) -> Self {
        ServidorScram {
            alg,
            anuncia_plus,
            estado: None,
        }
    }

    /// Recebe o client-first em base64 (o texto do `<auth>`),
    /// confere o gs2 e devolve o server-first em base64 (o texto
    /// do `<challenge/>`).
    pub fn desafio(&mut self, inicial_b64: &str) -> String {
        let texto = String::from_utf8(desb64(inicial_b64)).expect("client-first em utf-8");
        assert!(
            texto.starts_with("n,,"),
            "gs2 que não abre com `n,,` é recusado{}: veio `{}`",
            if self.anuncia_plus {
                " por servidor que anuncia -PLUS (RFC 5802 §6, malformed-request)"
            } else {
                ""
            },
            &texto[..texto.len().min(3)]
        );
        let bare = texto[3..].to_string();
        let nonce_cliente = bare
            .split(',')
            .find_map(|parte| parte.strip_prefix("r="))
            .expect("o client-first traz r=");
        let servidor_first = format!(
            "r={nonce_cliente}{NONCE_SERVIDOR},s={},i={ITERACOES}",
            b64(SAL)
        );
        let salgada = pbkdf2(self.alg, SENHA.as_bytes(), SAL, ITERACOES);
        self.estado = Some(Estado {
            cliente_first_bare: bare,
            servidor_first: servidor_first.clone(),
            salgada,
        });
        b64(servidor_first.as_bytes())
    }

    /// Recebe o client-final em base64 (o texto do `<response/>`),
    /// confere o `c=biws` e a prova do cliente, e devolve o
    /// server-final em base64 (o texto do `<success/>`). Com
    /// `adulterar`, a assinatura do servidor sai errada de
    /// propósito.
    pub fn conclusao(&mut self, resposta_b64: &str, adulterar: bool) -> String {
        let estado = self.estado.take().expect("o desafio veio antes");
        let texto = String::from_utf8(desb64(resposta_b64)).expect("client-final em utf-8");
        let (sem_prova, prova_b64) = texto
            .rsplit_once(",p=")
            .expect("o client-final traz p=");
        assert!(
            sem_prova.starts_with("c=biws,"),
            "o client-final declara o gs2 `n,,` em c=biws: veio `{sem_prova}`"
        );
        let auth_message = format!(
            "{},{},{}",
            estado.cliente_first_bare, estado.servidor_first, sem_prova
        );
        // A prova do cliente confere via StoredKey — sem guardar
        // a ClientKey, como manda o SCRAM.
        let client_key = hmac(self.alg, &estado.salgada, b"Client Key");
        let stored_key = resumo(self.alg, &client_key);
        let assinatura_cliente = hmac(self.alg, &stored_key, auth_message.as_bytes());
        let prova = desb64(prova_b64);
        let client_key_recuperada: Vec<u8> = prova
            .iter()
            .zip(assinatura_cliente.iter())
            .map(|(p, a)| p ^ a)
            .collect();
        assert_eq!(
            resumo(self.alg, &client_key_recuperada),
            stored_key,
            "a prova do cliente não confere"
        );
        let server_key = hmac(self.alg, &estado.salgada, b"Server Key");
        let mut assinatura = hmac(self.alg, &server_key, auth_message.as_bytes());
        if adulterar {
            assinatura[0] ^= 0xff;
        }
        b64(format!("v={}", b64(&assinatura)).as_bytes())
    }
}
