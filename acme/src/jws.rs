//! The account key's side of ACME: the JWK, its thumbprint, key authorizations, and the signed
//! requests (RFC 8555 §6.2: JWS, flattened JSON, ES256).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// An ACME account: its key, and once the CA has answered `newAccount`, the account URL (`kid`) that
/// names it in every later request.
pub struct Account {
    key: SigningKey,
    kid: Option<String>,
}

// By hand, so a debug print of an account can never show its key.
impl std::fmt::Debug for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account").field("kid", &self.kid).finish_non_exhaustive()
    }
}

impl Account {
    /// An account for `key`, not yet registered.
    pub fn new(key: SigningKey) -> Self {
        Account { key, kid: None }
    }

    /// The account URL the CA gave, once registered.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    pub(crate) fn set_kid(&mut self, kid: String) {
        self.kid = Some(kid);
    }

    fn coordinates(&self) -> (String, String) {
        let point = self.key.verifying_key().to_encoded_point(false);
        // An uncompressed point always has both coordinates; the fallback is never taken.
        let x = point.x().map(|x| URL_SAFE_NO_PAD.encode(x)).unwrap_or_default();
        let y = point.y().map(|y| URL_SAFE_NO_PAD.encode(y)).unwrap_or_default();
        (x, y)
    }

    /// The public key as a JWK (RFC 7518 §6.2).
    pub fn jwk(&self) -> Value {
        let (x, y) = self.coordinates();
        json!({ "crv": "P-256", "kty": "EC", "x": x, "y": y })
    }

    /// The JWK thumbprint (RFC 7638): SHA-256 of the required members in lexicographic order with no
    /// whitespace, base64url. Written out rather than serialized, because the exact bytes are the point.
    pub fn thumbprint(&self) -> String {
        let (x, y) = self.coordinates();
        let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
        URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
    }

    /// What proves to the CA that this account answers a challenge (RFC 8555 §8.1).
    pub fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint())
    }

    /// A signed request body for `url`. `payload` `None` is POST-as-GET (an empty payload, §6.3).
    /// Before the account is registered the header carries the key itself (`jwk`), after it the
    /// account URL (`kid`).
    pub(crate) fn sign(&self, url: &str, nonce: &str, payload: Option<&Value>) -> String {
        let mut protected = json!({ "alg": "ES256", "nonce": nonce, "url": url });
        match &self.kid {
            Some(kid) => protected["kid"] = json!(kid),
            None => protected["jwk"] = self.jwk(),
        }
        let protected = URL_SAFE_NO_PAD.encode(protected.to_string());
        let payload = payload.map(|p| URL_SAFE_NO_PAD.encode(p.to_string())).unwrap_or_default();
        // ES256 is the raw r || s, 64 bytes (RFC 7518 §3.4), not the DER form X.509 uses.
        let signature: Signature = self.key.sign(format!("{protected}.{payload}").as_bytes());
        let signature = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        json!({ "protected": protected, "payload": payload, "signature": signature }).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7638 §3.1's example is an RSA key; this checks the same rule — members sorted, no
    /// spaces — against a serializer that sorts too.
    #[test]
    fn thumbprint_is_of_the_sorted_compact_jwk() {
        let account = Account::new(SigningKey::from_slice(&[7u8; 32]).unwrap());
        let sorted = serde_json::to_string(&account.jwk()).unwrap();
        assert!(sorted.starts_with(r#"{"crv":"P-256","kty":"EC","x":""#));
        assert_eq!(account.thumbprint(), URL_SAFE_NO_PAD.encode(Sha256::digest(sorted.as_bytes())));
        assert_eq!(account.thumbprint().len(), 43);
        assert!(account.key_authorization("tok").starts_with("tok."));
    }

    #[test]
    fn signature_is_raw_and_header_switches_to_kid() {
        let mut account = Account::new(SigningKey::from_slice(&[9u8; 32]).unwrap());
        let read = |body: &str| -> (Value, Vec<u8>) {
            let v: Value = serde_json::from_str(body).unwrap();
            let header = URL_SAFE_NO_PAD.decode(v["protected"].as_str().unwrap()).unwrap();
            (serde_json::from_slice(&header).unwrap(), URL_SAFE_NO_PAD.decode(v["signature"].as_str().unwrap()).unwrap())
        };
        let (header, signature) = read(&account.sign("https://ca/x", "n1", Some(&json!({}))));
        assert_eq!(signature.len(), 64);
        assert_eq!(header["alg"], "ES256");
        assert!(header.get("jwk").is_some() && header.get("kid").is_none());
        account.set_kid("https://ca/acct/1".into());
        let (header, _) = read(&account.sign("https://ca/x", "n2", None));
        assert_eq!(header["kid"], "https://ca/acct/1");
        assert!(header.get("jwk").is_none());
    }
}
