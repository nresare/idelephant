//! Token issuance adapted from authzoo-oauth 0.1.1.
/*
MIT License

Copyright (c) 2026 idElephant contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::ecdsa::{SigningKey as EcSigningKey, VerifyingKey};
use p256::pkcs8::DecodePrivateKey;
use serde::Serialize;

pub const TOKEN_TTL_HOURS: i64 = 1;

/// Claims supplied by an application's local directory or upstream provider.
/// No account provisioning or database identifier is required.
pub struct Principal<'a> {
    pub subject: &'a str,
    pub email: Option<&'a str>,
    pub groups: &'a [String],
}

#[derive(Serialize, Clone)]
pub struct JwksResponse {
    pub keys: Vec<Jwk>,
}

#[derive(Serialize, Clone)]
pub struct Jwk {
    pub kty: String,
    pub crv: String,
    #[serde(rename = "use")]
    pub use_: String,
    pub alg: String,
    pub kid: String,
    pub x: String,
    pub y: String,
}

#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    #[error("Invalid P-256 or P-384 PKCS8 signing key")]
    InvalidSigningKey,
    #[error("Could not sign token: {0}")]
    Encoding(#[from] jsonwebtoken::errors::Error),
}

/// An ES256 or ES384 key loaded from application-managed PKCS8 material.
/// Storage, key selection, rotation, and retention remain application concerns.
pub struct SigningKey {
    kid: String,
    algorithm: Algorithm,
    encoding_key: EncodingKey,
    public_jwk: Jwk,
}

impl SigningKey {
    pub fn from_pkcs8(kid: &str, private_key_der: &[u8]) -> Result<Self, TokenError> {
        let (algorithm, crv, alg, x, y) =
            if let Ok(key) = EcSigningKey::from_pkcs8_der(private_key_der) {
                let point = VerifyingKey::from(&key).to_sec1_point(false);
                (
                    Algorithm::ES256,
                    "P-256",
                    "ES256",
                    point.x().unwrap().to_vec(),
                    point.y().unwrap().to_vec(),
                )
            } else {
                let key = p384::ecdsa::SigningKey::from_pkcs8_der(private_key_der)
                    .map_err(|_| TokenError::InvalidSigningKey)?;
                let point = key.verifying_key().to_sec1_point(false);
                (
                    Algorithm::ES384,
                    "P-384",
                    "ES384",
                    point.x().unwrap().to_vec(),
                    point.y().unwrap().to_vec(),
                )
            };
        let base64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let public_jwk = Jwk {
            kty: "EC".into(),
            crv: crv.into(),
            use_: "sig".into(),
            alg: alg.into(),
            kid: kid.into(),
            x: base64.encode(x),
            y: base64.encode(y),
        };
        Ok(Self {
            kid: kid.into(),
            algorithm,
            encoding_key: EncodingKey::from_ec_der(private_key_der),
            public_jwk,
        })
    }

    pub fn public_jwk(&self) -> Jwk {
        self.public_jwk.clone()
    }

    fn sign(&self, claims: &impl Serialize, token_type: &str) -> Result<String, TokenError> {
        let mut header = Header::new(self.algorithm);
        header.typ = Some(token_type.into());
        header.kid = Some(self.kid.clone());
        Ok(jsonwebtoken::encode(&header, claims, &self.encoding_key)?)
    }
}

/// The client grant being represented by an access token.
pub struct AccessTokenRequest<'a> {
    pub client_id: &'a str,
    pub resource: Option<&'a str>,
    pub scopes: &'a [String],
}

pub struct IdTokenRequest<'a> {
    pub audience: &'a str,
    pub nonce: Option<&'a str>,
    pub authenticated_at: DateTime<Utc>,
    /// Whether consent grants disclosure of group membership.
    pub include_groups: bool,
}

#[derive(Clone)]
pub struct TokenIssuer {
    issuer: String,
}

impl TokenIssuer {
    pub fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.into(),
        }
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn mint_access_token(
        &self,
        key: &SigningKey,
        principal: &Principal<'_>,
        request: AccessTokenRequest<'_>,
        now: DateTime<Utc>,
    ) -> Result<String, TokenError> {
        self.mint_access_token_until(
            key,
            principal,
            request,
            now,
            now + Duration::hours(TOKEN_TTL_HOURS),
        )
    }

    /// Bound a resource token to the lifetime of its upstream authorization.
    pub fn mint_access_token_until(
        &self,
        key: &SigningKey,
        principal: &Principal<'_>,
        request: AccessTokenRequest<'_>,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<String, TokenError> {
        let has_scope = |scope| request.scopes.iter().any(|s| s == scope);
        let userinfo = format!("{}/userinfo", self.issuer);
        let claims = AccessTokenClaims {
            iss: &self.issuer,
            sub: principal.subject,
            aud: request.resource.unwrap_or(&userinfo),
            client_id: request.client_id,
            exp: expires_at
                .min(now + Duration::hours(TOKEN_TTL_HOURS))
                .timestamp(),
            iat: now.timestamp(),
            jti: base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(rand::random::<[u8; 18]>()),
            scope: request.scopes.join(" "),
            email: principal.email.filter(|_| has_scope("email")),
            groups: has_scope("groups").then_some(principal.groups),
        };
        key.sign(&claims, "at+jwt")
    }

    pub fn mint_id_token(
        &self,
        key: &SigningKey,
        principal: &Principal<'_>,
        request: IdTokenRequest<'_>,
        now: DateTime<Utc>,
    ) -> Result<String, TokenError> {
        let claims = IdTokenClaims {
            iss: &self.issuer,
            sub: principal.subject,
            aud: request.audience,
            exp: (now + Duration::hours(TOKEN_TTL_HOURS)).timestamp(),
            iat: now.timestamp(),
            auth_time: request.authenticated_at.timestamp(),
            nonce: request.nonce,
            email: principal.email,
            groups: request.include_groups.then_some(principal.groups),
        };
        key.sign(&claims, "JWT")
    }
}

#[derive(Serialize)]
struct IdTokenClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: i64,
    iat: i64,
    auth_time: i64,
    nonce: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<&'a [String]>,
}

#[derive(Serialize)]
struct AccessTokenClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    client_id: &'a str,
    exp: i64,
    iat: i64,
    jti: String,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<&'a [String]>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::elliptic_curve::Generate;
    use p256::pkcs8::EncodePrivateKey;

    #[test]
    fn access_tokens_verify_with_each_supported_algorithm() -> anyhow::Result<()> {
        let issuer = TokenIssuer::new("https://issuer.example");
        let scopes = vec!["email".to_string(), "groups".to_string()];
        let principal = Principal {
            subject: "alice",
            email: Some("alice@example.com"),
            groups: &[],
        };
        for (der, algorithm, curve) in [
            (
                EcSigningKey::generate().to_pkcs8_der()?,
                Algorithm::ES256,
                "P-256",
            ),
            (
                p384::ecdsa::SigningKey::generate().to_pkcs8_der()?,
                Algorithm::ES384,
                "P-384",
            ),
        ] {
            let key = SigningKey::from_pkcs8("test", der.as_bytes())?;
            let jwk = key.public_jwk();
            assert_eq!(jwk.crv, curve);
            assert_eq!(jwk.alg, format!("{algorithm:?}"));
            let token = issuer.mint_access_token(
                &key,
                &principal,
                AccessTokenRequest {
                    client_id: "client",
                    resource: Some("https://resource.example"),
                    scopes: &scopes,
                },
                Utc::now(),
            )?;
            let header = jsonwebtoken::decode_header(&token)?;
            assert_eq!(header.alg, algorithm);
            assert_eq!(header.typ.as_deref(), Some("at+jwt"));
            let decoding = jsonwebtoken::DecodingKey::from_jwk(&serde_json::from_value(
                serde_json::to_value(jwk)?,
            )?)?;
            let mut validation = jsonwebtoken::Validation::new(algorithm);
            validation.set_audience(&["https://resource.example"]);
            validation.set_issuer(&["https://issuer.example"]);
            let claims =
                jsonwebtoken::decode::<serde_json::Value>(&token, &decoding, &validation)?.claims;
            assert_eq!(claims["sub"], "alice");
            assert_eq!(claims["scope"], "email groups");
            assert_eq!(claims["email"], "alice@example.com");
        }
        assert!(SigningKey::from_pkcs8("invalid", b"invalid").is_err());
        Ok(())
    }
}
