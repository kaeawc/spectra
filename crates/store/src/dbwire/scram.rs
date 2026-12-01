//! SCRAM-SHA-1 and SCRAM-SHA-256 (RFC 5802 / 7677) client steps, as MongoDB runs them through
//! `saslStart`/`saslContinue`.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Which hash the mechanism uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mechanism {
    Sha1,
    Sha256,
}

impl Mechanism {
    pub fn name(self) -> &'static str {
        match self {
            Mechanism::Sha1 => "SCRAM-SHA-1",
            Mechanism::Sha256 => "SCRAM-SHA-256",
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Mechanism::Sha1 => {
                let mut m = <Hmac<Sha1> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            Mechanism::Sha256 => {
                let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
        }
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Mechanism::Sha1 => Sha1::digest(data).to_vec(),
            Mechanism::Sha256 => Sha256::digest(data).to_vec(),
        }
    }

    /// `Hi(password, salt, i)`: PBKDF2 with this HMAC and one block.
    fn hi(self, password: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
        let mut block = salt.to_vec();
        block.extend_from_slice(&1u32.to_be_bytes());
        let mut u = self.hmac(password, &block);
        let mut out = u.clone();
        for _ in 1..iterations {
            u = self.hmac(password, &u);
            for (o, x) in out.iter_mut().zip(&u) {
                *o ^= x;
            }
        }
        out
    }
}

/// MongoDB's SCRAM-SHA-1 password: `hex(MD5(user:mongo:password))`. SCRAM-SHA-256 uses the
/// password itself (SASLprep is the identity for the ASCII passwords this client sends as is).
pub fn mongo_password(mech: Mechanism, user: &str, password: &str) -> String {
    match mech {
        Mechanism::Sha1 => Md5::digest(format!("{user}:mongo:{password}").as_bytes()).iter().map(|b| format!("{b:02x}")).collect(),
        Mechanism::Sha256 => password.to_string(),
    }
}

fn escape_user(user: &str) -> String {
    user.replace('=', "=3D").replace(',', "=2C")
}

/// One SCRAM conversation.
pub struct Client {
    mech: Mechanism,
    password: String,
    nonce: String,
    first_bare: String,
    server_signature: Vec<u8>,
}

impl Client {
    pub fn new(mech: Mechanism, user: &str, password: String, nonce: String) -> Client {
        let first_bare = format!("n={},r={nonce}", escape_user(user));
        Client { mech, password, nonce, first_bare, server_signature: Vec::new() }
    }

    /// The client-first message.
    pub fn first(&self) -> Vec<u8> {
        format!("n,,{}", self.first_bare).into_bytes()
    }

    /// The client-final message for the server-first message.
    pub fn final_message(&mut self, server_first: &[u8]) -> Result<Vec<u8>, String> {
        let sf = String::from_utf8_lossy(server_first).into_owned();
        let field = |k: char| sf.split(',').find_map(|p| p.strip_prefix(k).and_then(|r| r.strip_prefix('=')).map(str::to_string));
        if let Some(e) = field('e') {
            return Err(format!("unable to authenticate using mechanism \"{}\": {e}", self.mech.name()));
        }
        let invalid = || format!("unable to authenticate using mechanism \"{}\": invalid server response", self.mech.name());
        let nonce = field('r').ok_or_else(invalid)?;
        if !nonce.starts_with(&self.nonce) {
            return Err(invalid());
        }
        let salt = STANDARD.decode(field('s').ok_or_else(invalid)?).map_err(|_| invalid())?;
        let iterations: u32 = field('i').ok_or_else(invalid)?.parse().map_err(|_| invalid())?;
        if iterations < 4096 {
            return Err(format!(
                "unable to authenticate using mechanism \"{}\": server returned an invalid iteration count",
                self.mech.name()
            ));
        }
        let salted = self.mech.hi(self.password.as_bytes(), &salt, iterations);
        let client_key = self.mech.hmac(&salted, b"Client Key");
        let stored_key = self.mech.hash(&client_key);
        let without_proof = format!("c=biws,r={nonce}");
        let auth_message = format!("{},{sf},{without_proof}", self.first_bare);
        let client_sig = self.mech.hmac(&stored_key, auth_message.as_bytes());
        let proof: Vec<u8> = client_key.iter().zip(&client_sig).map(|(a, b)| a ^ b).collect();
        let server_key = self.mech.hmac(&salted, b"Server Key");
        self.server_signature = self.mech.hmac(&server_key, auth_message.as_bytes());
        Ok(format!("{without_proof},p={}", STANDARD.encode(proof)).into_bytes())
    }

    /// The server signature the final message must carry (for fake servers in tests).
    #[cfg(test)]
    pub fn server_signature(&self) -> &[u8] {
        &self.server_signature
    }

    /// Checks the server-final message's signature.
    pub fn verify(&self, server_final: &[u8]) -> Result<(), String> {
        let sf = String::from_utf8_lossy(server_final);
        if let Some(e) = sf.strip_prefix("e=") {
            return Err(format!("unable to authenticate using mechanism \"{}\": {e}", self.mech.name()));
        }
        let ok = sf.strip_prefix("v=").and_then(|v| STANDARD.decode(v).ok()).is_some_and(|v| v == self.server_signature);
        if ok { Ok(()) } else { Err(format!("unable to authenticate using mechanism \"{}\": server signature mismatch", self.mech.name())) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7677's SCRAM-SHA-256 example (user "user", password "pencil").
    #[test]
    fn matches_rfc_7677() {
        let mut c = Client::new(Mechanism::Sha256, "user", "pencil".into(), "rOprNGfwEbeRWgbNEkqO".into());
        assert_eq!(c.first(), b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO");
        let fin =
            c.final_message(b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096").expect("a value");
        assert_eq!(
            String::from_utf8(fin).expect("a value"),
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        assert!(c.verify(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=").is_ok());
        assert!(c.verify(b"v=AAAA").is_err());
        assert!(c.verify(b"e=invalid-proof").expect_err("an error").contains("invalid-proof"));
    }

    /// RFC 5802's SCRAM-SHA-1 example (user "user", password "pencil").
    #[test]
    fn matches_rfc_5802() {
        let mut c = Client::new(Mechanism::Sha1, "user", "pencil".into(), "fyko+d2lbbFgONRv9qkxdawL".into());
        let fin = c.final_message(b"r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096").expect("a value");
        assert_eq!(
            String::from_utf8(fin).expect("a value"),
            "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts="
        );
        assert!(c.verify(b"v=rmF9pqV8S7suAoZWja4dJRkFsKQ=").is_ok());
        assert!(c.final_message(b"r=other,s=QSXCR+Q6sek8bf92,i=4096").is_err());
    }

    #[test]
    fn mongo_sha1_password_is_the_md5_digest() {
        assert_eq!(mongo_password(Mechanism::Sha1, "user", "pencil"), "1c33006ec1ffd90f9cadcbcc0e118200");
        assert_eq!(escape_user("a=b,c"), "a=3Db=2Cc");
    }
}
