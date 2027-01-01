use crate::config::PersistenceConfig;
use crate::error::IdentityError;
use crate::error::IdentityError::Logic;
use crate::idmouse::IdmouseClient;
use crate::later::LaterService;
use crate::util::Token;
use crate::AppState;
use axum::extract::FromRef;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::ops::Deref;
use std::sync::Arc;
use surrealdb::engine::any;
use surrealdb::engine::any::Any;
use surrealdb::types::{Bytes, RecordId, RecordIdKey, SurrealValue};
use surrealdb::Surreal;

const NAMESPACE: &str = "default";
const DATABASE: &str = "idelephant";

pub(crate) fn refresh_token_hash(token: &str) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}

#[derive(Serialize, Deserialize, Debug, PartialOrd, PartialEq, Clone, SurrealValue)]
pub struct Identity {
    pub email: String,
    pub created: DateTime<Utc>,
    pub admin: bool,
    pub id: Option<RecordId>,
    pub state: IdentityState,
}

impl Identity {
    pub fn id(&self) -> Result<String, IdentityError> {
        let Some(id) = self.id.as_ref() else {
            return Err(Logic(
                "Attempted to read id from Identity not read from the db".to_string(),
            ));
        };
        record_id_key_to_string(&id.key)
    }
}

#[derive(Deserialize, SurrealValue)]
struct Record {
    id: RecordId,
}

#[derive(Serialize, SurrealValue)]
struct NewOAuthClient {
    client_id: String,
    name: String,
    redirect_uris: Vec<String>,
}

#[derive(Serialize, SurrealValue)]
struct NewGroup {
    name: String,
    description: String,
}

#[derive(Serialize, SurrealValue)]
struct NewGroupMembership {
    group_id: String,
    subject_id: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, SurrealValue)]
pub struct Group {
    pub id: RecordId,
    pub name: String,
    pub description: String,
}

impl Group {
    pub fn id(&self) -> Result<String, IdentityError> {
        record_id_key_to_string(&self.id.key)
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, SurrealValue)]
pub struct GroupMembership {
    pub id: RecordId,
    pub group_id: String,
    pub subject_id: String,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct UserSummary {
    pub id: String,
    pub email: String,
}

#[derive(Serialize, SurrealValue)]
struct NewAuthorizationCode {
    resource: Option<String>,
    code: String,
    client_id: String,
    subject_id: String,
    redirect_uri: String,
    scopes: Vec<String>,
    nonce: Option<String>,
    code_challenge: String,
    expires_at: DateTime<Utc>,
}

pub struct CreateAuthorizationCode {
    pub resource: Option<String>,
    pub code: String,
    pub client_id: String,
    pub subject_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Serialize, SurrealValue)]
struct NewAccessToken {
    resource: Option<String>,
    token_hash: String,
    client_id: String,
    subject_id: String,
    scopes: Vec<String>,
    expires_at: DateTime<Utc>,
}

#[derive(Serialize, SurrealValue)]
struct NewConsentGrant {
    resource: Option<String>,
    subject_id: String,
    client_id: String,
    scopes: Vec<String>,
    created_at: DateTime<Utc>,
}

#[derive(Serialize, Deserialize, Debug, PartialOrd, PartialEq, Clone, SurrealValue)]
pub enum IdentityState {
    Allocated { challenge: Bytes },
    Active { credentials: Vec<Credential> },
    Invited { token: Token },
}

#[derive(Serialize, Deserialize, Debug, PartialOrd, PartialEq, Clone, SurrealValue)]
pub struct Credential {
    #[serde(default)]
    #[surreal(default)]
    pub name: String,
    pub id: Bytes,
    pub public_key: Bytes,
    pub public_key_algorithm: i32,
    pub sign_count: u32,
}
impl Credential {
    pub fn new(id: &[u8], public_key: &[u8], public_key_algorithm: i32, sign_count: u32) -> Self {
        Self {
            name: String::new(),
            id: id.to_vec().into(),
            public_key: public_key.to_vec().into(),
            public_key_algorithm,
            sign_count,
        }
    }
}

#[derive(Serialize, Deserialize, SurrealValue)]
pub(crate) struct PasskeyRegistration {
    pub subject_id: String,
    pub challenge: Bytes,
    pub name: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Serialize, Deserialize, Debug, PartialOrd, PartialEq, Clone, SurrealValue)]
pub struct OAuthClient {
    pub client_id: String,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub id: RecordId,
}

#[derive(Serialize, Deserialize, Debug, PartialOrd, PartialEq, Clone, SurrealValue)]
pub struct AuthorizationCode {
    pub resource: Option<String>,
    pub code: String,
    pub client_id: String,
    pub subject_id: String,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub nonce: Option<String>,
    pub code_challenge: String,
    pub expires_at: DateTime<Utc>,
    pub id: RecordId,
}

#[derive(Serialize, Deserialize, Debug, PartialOrd, PartialEq, Clone, SurrealValue)]
pub struct AccessToken {
    pub resource: Option<String>,
    pub token_hash: String,
    pub client_id: String,
    pub subject_id: String,
    pub scopes: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub id: RecordId,
}

// One row represents a refresh-token family. Retained hashes detect reuse without
// storing bearer credentials. Rotation preserves the family's absolute expiry.
#[derive(Debug, Clone, SurrealValue)]
pub struct RefreshToken {
    pub resource: Option<String>,
    pub id: RecordId,
    pub token_hash: String,
    pub used_hashes: Vec<String>,
    pub client_id: String,
    pub subject_id: String,
    pub scopes: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Serialize, Deserialize, Debug, PartialOrd, PartialEq, Clone, SurrealValue)]
pub struct ConsentGrant {
    pub resource: Option<String>,
    pub subject_id: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub created_at: DateTime<Utc>,
    pub id: RecordId,
}

#[derive(Serialize, Deserialize, Debug, PartialOrd, PartialEq, Clone, SurrealValue)]
pub struct JwkKey {
    pub kid: String,
    pub algorithm: String,
    pub private_key_der: Bytes,
    pub active_from: DateTime<Utc>,
    pub retire_after: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub id: RecordId,
}

#[derive(Serialize, SurrealValue)]
struct NewJwkKey {
    algorithm: String,
    kid: String,
    private_key_der: Bytes,
    active_from: DateTime<Utc>,
    retire_after: DateTime<Utc>,
    created_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct PersistenceService {
    db: Arc<Surreal<Any>>,
}

fn record_id_key_to_string(key: &RecordIdKey) -> Result<String, IdentityError> {
    match key {
        RecordIdKey::String(value) => Ok(value.clone()),
        RecordIdKey::Number(value) => Ok(value.to_string()),
        RecordIdKey::Uuid(value) => Ok(value.to_string()),
        other => Err(Logic(format!(
            "Unsupported record id key type for string conversion: {other:?}"
        ))),
    }
}

fn is_duplicate_email_error(err: &surrealdb::Error) -> bool {
    err.message()
        .contains("Database index `identityEmail` already contains")
}

fn is_duplicate_jwk_slot_error(err: &surrealdb::Error) -> bool {
    err.message()
        .contains("Database index `jwkKeySlotAlgorithm` already contains")
}

pub async fn make_db(
    config: &PersistenceConfig,
    later: LaterService,
) -> Result<Arc<Surreal<Any>>, IdentityError> {
    let db = Arc::new(any::connect(&config.uri).await?);
    if let Some(idmouse_config) = config.idmouse.clone() {
        IdmouseClient::new(idmouse_config)
            .authenticate_db(db.clone(), later)
            .await?;
    } else {
        db.signin(surrealdb::opt::auth::Database {
            namespace: NAMESPACE.to_string(),
            database: DATABASE.to_string(),
            username: config.username()?,
            password: config.password()?,
        })
        .await?;
    }
    setup_db(db.as_ref()).await?;
    Ok(db)
}

#[cfg(test)]
pub async fn mem_db() -> Result<Arc<Surreal<Any>>, IdentityError> {
    let db = Arc::new(any::connect("mem://").await?);
    setup_db(db.as_ref()).await?;
    Ok(db)
}

async fn setup_db(db: &Surreal<Any>) -> anyhow::Result<()> {
    db.use_ns(NAMESPACE).use_db(DATABASE).await?;
    db.query(
        "DEFINE INDEX IF NOT EXISTS identityEmail ON identity FIELDS email UNIQUE;
         DEFINE INDEX IF NOT EXISTS inviteToken ON identity FIELDS state.Invited.token UNIQUE;
         DEFINE INDEX IF NOT EXISTS oauthClientId ON oauth_client FIELDS client_id UNIQUE;
         DEFINE INDEX IF NOT EXISTS groupName ON user_group FIELDS name UNIQUE;
         DEFINE INDEX IF NOT EXISTS groupMembership ON group_membership FIELDS group_id, subject_id UNIQUE;
         DEFINE INDEX IF NOT EXISTS authorizationCode ON authorization_code FIELDS code UNIQUE;
         DEFINE INDEX IF NOT EXISTS accessTokenHash ON access_token FIELDS token_hash UNIQUE;
         DEFINE INDEX IF NOT EXISTS refreshTokenHash ON refresh_token FIELDS token_hash UNIQUE;
         REMOVE INDEX IF EXISTS consentGrantBySubjectClient ON consent_grant;
         DEFINE INDEX IF NOT EXISTS consentGrantBySubjectClientResource ON consent_grant FIELDS subject_id, client_id, resource UNIQUE;
         DEFINE INDEX IF NOT EXISTS jwkKeyKid ON jwk_key FIELDS kid UNIQUE;
         UPDATE jwk_key SET algorithm = 'ES256' WHERE algorithm = NONE;
         REMOVE INDEX IF EXISTS jwkKeyActiveFrom ON jwk_key;
         DEFINE INDEX IF NOT EXISTS jwkKeySlotAlgorithm ON jwk_key FIELDS active_from, algorithm UNIQUE;
         DEFINE TABLE IF NOT EXISTS sessions;
         DEFINE TABLE IF NOT EXISTS passkey_registration;"

    )
    .await?
    .check()?;
    Ok(())
}

impl PersistenceService {
    pub fn new(db: Arc<Surreal<Any>>) -> Self {
        PersistenceService { db }
    }

    #[cfg(test)]
    pub async fn persist_identity(&self, identity: Identity) -> Result<String, IdentityError> {
        let result: Record = self
            .db
            .create("identity")
            .content(identity)
            .await?
            .ok_or_else(|| Logic("Create didn't fail but returned None".to_string()))?;
        record_id_key_to_string(&result.id.key)
    }

    pub async fn persist_identity_with_id(
        &self,
        id: &str,
        identity: Identity,
    ) -> Result<(), IdentityError> {
        let Some(_): Option<Record> = self.db.create(("identity", id)).content(identity).await?
        else {
            return Err(Logic("db.create succeeded but returned None".to_string()));
        };
        Ok(())
    }

    pub async fn fetch_identity(&self, id: &str) -> Result<Option<Identity>, IdentityError> {
        Ok(self.db.select(("identity", id)).await?)
    }

    pub async fn fetch_identity_by_email(
        &self,
        email: &str,
    ) -> Result<Option<Identity>, IdentityError> {
        let mut result = self
            .db
            .query("SELECT * FROM identity WHERE email = $email LIMIT 1")
            .bind(("email", email.to_string()))
            .await?;
        Ok(result.take(0)?)
    }

    pub async fn create_development_identity(
        &self,
        email: &str,
    ) -> Result<Identity, IdentityError> {
        let identity = Identity {
            email: email.to_string(),
            created: Utc::now(),
            admin: false,
            id: None,
            state: IdentityState::Active {
                credentials: Vec::new(),
            },
        };
        let _: Option<Record> = self.db.create("identity").content(identity).await?;
        self.fetch_identity_by_email(email)
            .await?
            .ok_or_else(|| Logic("Development identity creation returned no record".to_string()))
    }

    pub async fn list_users(&self) -> Result<Vec<UserSummary>, IdentityError> {
        let identities: Vec<Identity> = self.db.select("identity").await?;
        let mut users = identities
            .into_iter()
            .map(|identity| {
                Ok(UserSummary {
                    id: identity.id()?,
                    email: identity.email,
                })
            })
            .collect::<Result<Vec<_>, IdentityError>>()?;
        users.sort_by(|a, b| a.email.cmp(&b.email));
        Ok(users)
    }

    pub async fn create_group(
        &self,
        name: &str,
        description: &str,
    ) -> Result<Group, IdentityError> {
        self.db
            .create("user_group")
            .content(NewGroup {
                name: name.to_string(),
                description: description.to_string(),
            })
            .await?
            .ok_or_else(|| Logic("Group creation returned no record".to_string()))
    }

    pub async fn list_groups(&self) -> Result<Vec<Group>, IdentityError> {
        let mut result = self
            .db
            .query("SELECT * FROM user_group ORDER BY name")
            .await?;
        Ok(result.take(0)?)
    }

    pub async fn fetch_group(&self, id: &str) -> Result<Option<Group>, IdentityError> {
        Ok(self.db.select(("user_group", id)).await?)
    }

    pub async fn update_group(
        &self,
        id: &str,
        name: &str,
        description: &str,
    ) -> Result<bool, IdentityError> {
        let updated: Option<Group> = self
            .db
            .update(("user_group", id))
            .content(NewGroup {
                name: name.to_string(),
                description: description.to_string(),
            })
            .await?;
        Ok(updated.is_some())
    }

    pub async fn delete_group(&self, id: &str) -> Result<bool, IdentityError> {
        let Some(group) = self.fetch_group(id).await? else {
            return Ok(false);
        };
        self.db
            .query("BEGIN TRANSACTION; DELETE group_membership WHERE group_id = $group_id; DELETE $record; COMMIT TRANSACTION;")
            .bind(("group_id", id.to_string()))
            .bind(("record", group.id))
            .await?
            .check()?;
        Ok(true)
    }

    pub async fn list_group_memberships(&self) -> Result<Vec<GroupMembership>, IdentityError> {
        let mut result = self.db.query("SELECT * FROM group_membership").await?;
        Ok(result.take(0)?)
    }

    pub async fn add_group_member(
        &self,
        group_id: &str,
        subject_id: &str,
    ) -> Result<(), IdentityError> {
        let _: Option<GroupMembership> = self
            .db
            .create("group_membership")
            .content(NewGroupMembership {
                group_id: group_id.to_string(),
                subject_id: subject_id.to_string(),
            })
            .await?;
        Ok(())
    }

    pub async fn remove_group_member(
        &self,
        group_id: &str,
        subject_id: &str,
    ) -> Result<bool, IdentityError> {
        let mut result = self
            .db
            .query("DELETE group_membership WHERE group_id = $group_id AND subject_id = $subject_id RETURN BEFORE")
            .bind(("group_id", group_id.to_string()))
            .bind(("subject_id", subject_id.to_string()))
            .await?;
        let removed: Vec<GroupMembership> = result.take(0)?;
        Ok(!removed.is_empty())
    }

    pub async fn group_names_for_user(
        &self,
        subject_id: &str,
    ) -> Result<Vec<String>, IdentityError> {
        let mut result = self
            .db
            .query("SELECT * FROM group_membership WHERE subject_id = $subject_id")
            .bind(("subject_id", subject_id.to_string()))
            .await?;
        let memberships: Vec<GroupMembership> = result.take(0)?;
        let mut names = Vec::new();
        for membership in memberships {
            if let Some(group) = self.fetch_group(&membership.group_id).await? {
                names.push(group.name);
            }
        }
        names.sort();
        Ok(names)
    }

    pub async fn check_health(&self) -> Result<(), IdentityError> {
        let mut result = self.db.query("SELECT id FROM identity LIMIT 1").await?;
        let _: Vec<Record> = result.take(0)?;
        Ok(())
    }

    pub async fn create_oauth_client(
        &self,
        client_id: &str,
        name: &str,
        redirect_uris: Vec<String>,
    ) -> Result<String, IdentityError> {
        let result: Record = self
            .db
            .create("oauth_client")
            .content(NewOAuthClient {
                client_id: client_id.to_string(),
                name: name.to_string(),
                redirect_uris,
            })
            .await?
            .ok_or_else(|| Logic("Create didn't fail but returned None".to_string()))?;
        record_id_key_to_string(&result.id.key)
    }

    pub async fn list_oauth_clients(&self) -> Result<Vec<OAuthClient>, IdentityError> {
        let mut result = self
            .db
            .query("SELECT * FROM oauth_client ORDER BY name, client_id")
            .await?;
        Ok(result.take(0)?)
    }

    pub async fn update_oauth_client(
        &self,
        client_id: &str,
        name: &str,
        redirect_uris: Vec<String>,
    ) -> Result<bool, IdentityError> {
        let Some(client) = self.fetch_oauth_client(client_id).await? else {
            return Ok(false);
        };
        let updated: Option<OAuthClient> = self
            .db
            .update(client.id)
            .content(NewOAuthClient {
                client_id: client_id.to_string(),
                name: name.to_string(),
                redirect_uris,
            })
            .await?;
        Ok(updated.is_some())
    }

    pub async fn delete_oauth_client(&self, client_id: &str) -> Result<bool, IdentityError> {
        let Some(client) = self.fetch_oauth_client(client_id).await? else {
            return Ok(false);
        };
        self.db.query("BEGIN TRANSACTION; DELETE authorization_code WHERE client_id = $client_id; DELETE access_token WHERE client_id = $client_id; DELETE refresh_token WHERE client_id = $client_id; DELETE consent_grant WHERE client_id = $client_id; DELETE $record; COMMIT TRANSACTION;")
            .bind(("client_id", client_id.to_string())).bind(("record", client.id)).await?.check()?;
        Ok(true)
    }

    pub async fn fetch_oauth_client(
        &self,
        client_id: &str,
    ) -> Result<Option<OAuthClient>, IdentityError> {
        let mut result = self
            .db
            .query("SELECT * FROM oauth_client WHERE client_id = $client_id LIMIT 1")
            .bind(("client_id", client_id.to_string()))
            .await?;
        Ok(result.take(0)?)
    }

    pub async fn create_jwk_key(
        &self,
        algorithm: &str,
        kid: &str,
        private_key_der: &[u8],
        active_from: DateTime<Utc>,
        retire_after: DateTime<Utc>,
        created_at: DateTime<Utc>,
    ) -> Result<JwkKey, IdentityError> {
        let result: Option<JwkKey> = self
            .db
            .create("jwk_key")
            .content(NewJwkKey {
                algorithm: algorithm.to_owned(),
                kid: kid.to_string(),
                private_key_der: private_key_der.to_vec().into(),
                active_from,
                retire_after,
                created_at,
            })
            .await?;
        result.ok_or_else(|| Logic("Create didn't fail but returned None".to_string()))
    }

    pub async fn fetch_jwk_key_by_slot(
        &self,
        active_from: DateTime<Utc>,
        algorithm: &str,
    ) -> Result<Option<JwkKey>, IdentityError> {
        let mut result = self
            .db
            .query("SELECT * FROM jwk_key WHERE active_from = $active_from AND algorithm = $algorithm LIMIT 1")
            .bind(("active_from", active_from))
            .bind(("algorithm", algorithm.to_owned()))
            .await?;
        Ok(result.take(0)?)
    }

    pub async fn fetch_signing_key_for_time(
        &self,
        now: DateTime<Utc>,
        algorithm: &str,
    ) -> Result<Option<JwkKey>, IdentityError> {
        let mut result = self
            .db
            .query(
                "SELECT * FROM jwk_key
                 WHERE active_from <= $now AND retire_after > $now AND algorithm = $algorithm
                 ORDER BY active_from DESC
                 LIMIT 1",
            )
            .bind(("now", now))
            .bind(("algorithm", algorithm.to_owned()))
            .await?;
        Ok(result.take(0)?)
    }

    pub async fn list_jwks_keys(&self, now: DateTime<Utc>) -> Result<Vec<JwkKey>, IdentityError> {
        let mut result = self
            .db
            .query(
                "SELECT * FROM jwk_key
                 WHERE retire_after > $now
                 ORDER BY active_from ASC",
            )
            .bind(("now", now))
            .await?;
        Ok(result.take(0)?)
    }

    pub async fn delete_expired_jwk_keys(&self, now: DateTime<Utc>) -> Result<(), IdentityError> {
        self.db
            .query("DELETE jwk_key WHERE retire_after <= $now")
            .bind(("now", now))
            .await?;
        Ok(())
    }

    pub fn is_duplicate_jwk_key_error(&self, err: &IdentityError) -> bool {
        match err {
            IdentityError::PersistentStorage(inner) => is_duplicate_jwk_slot_error(inner),
            _ => false,
        }
    }

    pub async fn create_authorization_code(
        &self,
        code: CreateAuthorizationCode,
    ) -> Result<String, IdentityError> {
        let result: Record = self
            .db
            .create("authorization_code")
            .content(NewAuthorizationCode {
                code: code.code,
                client_id: code.client_id,
                subject_id: code.subject_id,
                redirect_uri: code.redirect_uri,
                scopes: code.scopes,
                resource: code.resource,
                nonce: code.nonce,
                code_challenge: code.code_challenge,
                expires_at: code.expires_at,
            })
            .await?
            .ok_or_else(|| Logic("Create didn't fail but returned None".to_string()))?;
        record_id_key_to_string(&result.id.key)
    }

    pub async fn fetch_authorization_code(
        &self,
        code: &str,
    ) -> Result<Option<AuthorizationCode>, IdentityError> {
        let mut result = self
            .db
            .query("SELECT * FROM authorization_code WHERE code = $code LIMIT 1")
            .bind(("code", code.to_string()))
            .await?;
        Ok(result.take(0)?)
    }

    pub async fn delete_authorization_code(&self, code: &str) -> Result<bool, IdentityError> {
        let mut response = self
            .db
            .query("DELETE authorization_code WHERE code = $code RETURN BEFORE")
            .bind(("code", code.to_string()))
            .await?;
        let result: Option<AuthorizationCode> = response.take(0)?;
        Ok(result.is_some())
    }

    pub async fn create_access_token(
        &self,
        token_hash: &str,
        client_id: &str,
        subject_id: &str,
        scopes: Vec<String>,
        resource: Option<String>,
        expires_at: DateTime<Utc>,
    ) -> Result<String, IdentityError> {
        let result: Record = self
            .db
            .create("access_token")
            .content(NewAccessToken {
                token_hash: token_hash.to_string(),
                client_id: client_id.to_string(),
                subject_id: subject_id.to_string(),
                scopes,
                resource,
                expires_at,
            })
            .await?
            .ok_or_else(|| Logic("Create didn't fail but returned None".to_string()))?;
        record_id_key_to_string(&result.id.key)
    }

    pub async fn fetch_access_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<AccessToken>, IdentityError> {
        let mut result = self
            .db
            .query("SELECT * FROM access_token WHERE token_hash = $token_hash LIMIT 1")
            .bind(("token_hash", token_hash.to_string()))
            .await?;
        Ok(result.take(0)?)
    }

    pub async fn create_refresh_token(
        &self,
        token: &str,
        client_id: &str,
        subject_id: &str,
        scopes: Vec<String>,
        resource: Option<String>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), IdentityError> {
        self.db.query("CREATE refresh_token SET token_hash = $hash, used_hashes = [], client_id = $client, subject_id = $subject, scopes = $scopes, resource = $resource, expires_at = $expires")
            .bind(("hash", refresh_token_hash(token)))
            .bind(("client", client_id.to_string()))
            .bind(("subject", subject_id.to_string()))
            .bind(("scopes", scopes))
            .bind(("resource", resource))
            .bind(("expires", expires_at))
            .await?.check()?;
        Ok(())
    }

    pub async fn fetch_refresh_token(
        &self,
        token: &str,
    ) -> Result<Option<RefreshToken>, IdentityError> {
        let mut result = self.db.query("SELECT * FROM refresh_token WHERE token_hash = $hash OR used_hashes CONTAINS $hash LIMIT 1")
            .bind(("hash", refresh_token_hash(token))).await?;
        Ok(result.take(0)?)
    }

    pub async fn rotate_refresh_token(
        &self,
        previous: &RefreshToken,
        replacement: &str,
        scopes: Vec<String>,
    ) -> Result<bool, IdentityError> {
        // The conditional update is the single-use gate, including across instances.
        let mut result = self.db.query("UPDATE $record SET token_hash = $replacement, used_hashes += $previous, scopes = $scopes WHERE token_hash = $previous AND expires_at > $now RETURN BEFORE")
            .bind(("record", previous.id.clone()))
            .bind(("replacement", refresh_token_hash(replacement)))
            .bind(("previous", previous.token_hash.clone()))
            .bind(("scopes", scopes))
            .bind(("now", Utc::now()))
            .await?;
        let rotated: Option<RefreshToken> = result.take(0)?;
        Ok(rotated.is_some())
    }

    pub async fn revoke_refresh_token(&self, token: &RefreshToken) -> Result<(), IdentityError> {
        let _: Option<RefreshToken> = self.db.delete(token.id.clone()).await?;
        Ok(())
    }

    pub async fn grant_consent(
        &self,
        subject_id: &str,
        client_id: &str,
        resource: Option<&str>,
        scopes: Vec<String>,
        created_at: DateTime<Utc>,
    ) -> Result<String, IdentityError> {
        let existing = self
            .fetch_consent_grant(subject_id, client_id, resource)
            .await?;
        if let Some(existing) = existing {
            let updated: Option<ConsentGrant> = self
                .db
                .update(existing.id)
                .content(NewConsentGrant {
                    subject_id: subject_id.to_string(),
                    client_id: client_id.to_string(),
                    resource: resource.map(str::to_string),
                    scopes,
                    created_at,
                })
                .await?;
            let updated = updated.ok_or_else(|| {
                Logic("db.update succeeded but returned None for consent grant".to_string())
            })?;
            return record_id_key_to_string(&updated.id.key);
        }

        let result: Record = self
            .db
            .create("consent_grant")
            .content(NewConsentGrant {
                subject_id: subject_id.to_string(),
                client_id: client_id.to_string(),
                resource: resource.map(str::to_string),
                scopes,
                created_at,
            })
            .await?
            .ok_or_else(|| Logic("Create didn't fail but returned None".to_string()))?;
        record_id_key_to_string(&result.id.key)
    }

    pub async fn fetch_consent_grant(
        &self,
        subject_id: &str,
        client_id: &str,
        resource: Option<&str>,
    ) -> Result<Option<ConsentGrant>, IdentityError> {
        let mut result = self
            .db
            .query(
                "SELECT * FROM consent_grant WHERE subject_id = $subject_id AND client_id = $client_id AND resource = $resource LIMIT 1",
            )
            .bind(("subject_id", subject_id.to_string()))
            .bind(("client_id", client_id.to_string()))
            .bind(("resource", resource.map(str::to_string)))
            .await?;
        Ok(result.take(0)?)
    }

    /// Mutate only the credential array, preserving concurrent account changes.
    pub async fn add_passkey(
        &self,
        subject: &str,
        credential: Credential,
    ) -> Result<bool, IdentityError> {
        let mut result = self.db.query(
            "UPDATE $record SET state.Active.credentials += $credential WHERE state.Active.credentials != NONE AND state.Active.credentials.id CONTAINSNOT $credential_id RETURN AFTER"
        ).bind(("record", RecordId::new("identity", subject)))
            .bind(("credential_id", credential.id.clone())).bind(("credential", credential)).await?;
        let updated: Vec<Identity> = result.take(0)?;
        Ok(!updated.is_empty())
    }

    pub async fn delete_passkey(&self, subject: &str, id: &[u8]) -> Result<bool, IdentityError> {
        let mut result = self.db.query(
            "UPDATE $record SET state.Active.credentials = array::filter(state.Active.credentials, |$key| $key.id != $credential_id) WHERE state.Active.credentials.id CONTAINS $credential_id RETURN AFTER"
        ).bind(("record", RecordId::new("identity", subject)))
            .bind(("credential_id", Bytes::from(id.to_vec()))).await?;
        let updated: Vec<Identity> = result.take(0)?;
        Ok(!updated.is_empty())
    }

    pub async fn rename_passkey(
        &self,
        subject: &str,
        id: &[u8],
        name: String,
    ) -> Result<bool, IdentityError> {
        let mut result = self.db.query(
            "UPDATE $record SET state.Active.credentials = array::map(state.Active.credentials, |$key| IF $key.id = $credential_id { object::extend($key, { name: $name }) } ELSE { $key }) WHERE state.Active.credentials.id CONTAINS $credential_id RETURN AFTER"
        ).bind(("record", RecordId::new("identity", subject)))
            .bind(("credential_id", Bytes::from(id.to_vec()))).bind(("name", name)).await?;
        let updated: Vec<Identity> = result.take(0)?;
        Ok(!updated.is_empty())
    }

    pub async fn begin_passkey_registration(
        &self,
        id: String,
        registration: PasskeyRegistration,
    ) -> Result<(), IdentityError> {
        self.db
            .query("DELETE passkey_registration WHERE expires_at < time::now()")
            .await?
            .check()?;
        let _: Option<PasskeyRegistration> = self
            .db
            .create(("passkey_registration", id))
            .content(registration)
            .await?;
        Ok(())
    }

    pub async fn take_passkey_registration(
        &self,
        id: String,
        subject: String,
    ) -> Result<Option<PasskeyRegistration>, IdentityError> {
        let mut result = self
            .db
            .query("DELETE $record WHERE subject_id = $subject RETURN BEFORE")
            .bind(("record", RecordId::new("passkey_registration", id)))
            .bind(("subject", subject))
            .await?;
        let records: Vec<PasskeyRegistration> = result.take(0)?;
        Ok(records.into_iter().next())
    }

    pub async fn update_identity(&self, identity: &Identity) -> Result<bool, IdentityError> {
        let id = identity.id()?;
        let result: Option<Identity> = self
            .db
            .update(("identity", id))
            .content(identity.clone())
            .await?;
        Ok(result.is_some())
    }

    pub async fn create_invite(&self, email: &str, admin: bool) -> Result<Token, IdentityError> {
        let token = Token::random();
        let identity = Identity {
            email: email.to_string(),
            created: Utc::now(),
            admin,
            state: IdentityState::Invited {
                token: token.clone(),
            },
            id: None,
        };
        let result: Result<Option<Record>, surrealdb::Error> =
            self.db.create("identity").content(identity).await;
        match result {
            Ok(_) => Ok(token),
            Err(err) if is_duplicate_email_error(&err) => Err(IdentityError::EmailAlreadyInUse),
            Err(err) => Err(err.into()),
        }
    }

    pub async fn id_email_from_token(
        &self,
        token: &Token,
    ) -> Result<Option<Identity>, anyhow::Error> {
        let identities: Vec<Identity> = self.db.select("identity").await?;
        Ok(identities.into_iter().find(|identity| {
            matches!(
                &identity.state,
                IdentityState::Invited {
                    token: invited_token
                } if invited_token == token
            )
        }))
    }

    pub async fn configure_root_key(
        &self,
        credential_id: &[u8],
        key_bytes: &[u8],
    ) -> Result<(), IdentityError> {
        let identity: Option<Identity> = self.db.select(("identity", "root")).await?;
        if let Some(mut identity) = identity {
            match identity.state {
                IdentityState::Active { mut credentials } => {
                    if !identity.admin {
                        return Err(Logic("root identity is not admin".to_string()));
                    }
                    let mut found = false;
                    for credential in credentials.iter() {
                        if credential.public_key.as_ref() == key_bytes {
                            found = true;
                        }
                    }
                    if !found {
                        credentials.push(Credential::new(credential_id, key_bytes, -7, 0));
                        identity.state = IdentityState::Active { credentials };
                        let _: Option<Identity> = self
                            .db
                            .update(("identity", "root"))
                            .content(identity)
                            .await?;
                    }
                }
                _ => {
                    return Err(Logic(
                        "root identity needs to be in state Active".to_string(),
                    ));
                }
            }
        } else {
            self.persist_identity_with_id(
                "root",
                Identity {
                    email: "root_user".to_string(),
                    created: Utc::now(),
                    admin: true,
                    state: IdentityState::Active {
                        credentials: vec![Credential::new(credential_id, key_bytes, -7, 0)],
                    },
                    id: None,
                },
            )
            .await?;
        }
        Ok(())
    }
}

impl FromRef<AppState> for PersistenceService {
    fn from_ref(input: &AppState) -> Self {
        input.ps.deref().clone()
    }
}

#[cfg(test)]
mod tests {
    use crate::error::IdentityError;
    use crate::persistence::{
        mem_db, CreateAuthorizationCode, Credential, Identity, IdentityState, PersistenceService,
    };
    use anyhow::Result;
    use chrono::{Duration, TimeZone, Utc};

    #[tokio::test]
    async fn test_persist() -> Result<()> {
        let email = "some-email@example.com";

        let db = mem_db().await?;
        let rs = PersistenceService::new(db);
        let created = Utc::now();
        let challenge = Vec::from(b"some_challenge");

        let mut identity = Identity {
            admin: false,
            state: IdentityState::Allocated {
                challenge: challenge.clone().into(),
            },
            email: email.to_string(),
            created,
            id: None,
        };

        let id = rs.persist_identity(identity.clone()).await?;

        let result = rs.fetch_identity(&id).await?;
        let id_from_db = result.clone().unwrap().id.unwrap();
        identity.id = Some(id_from_db);
        assert_eq!(result.unwrap(), identity);

        identity.state = IdentityState::Active {
            credentials: vec![Credential::new(b"some_id", b"public_key", -7, 0)],
        };

        assert!(rs.update_identity(&identity).await?);

        let result = rs.fetch_identity(&id).await?;
        let IdentityState::Active { credentials } = result.unwrap().state else {
            panic!("did not update IdentityState::Active");
        };
        assert_eq!(
            credentials,
            vec![Credential::new(b"some_id", b"public_key", -7, 0)]
        );

        Ok(())
    }

    #[tokio::test]
    async fn test_create_invite() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db);
        let token = ps.create_invite("some-email", false).await?;
        let id = ps.id_email_from_token(&token).await?.unwrap();
        assert_eq!(&id.email, "some-email");
        let identity = ps.fetch_identity(&id.id()?).await?.unwrap();
        assert_eq!(identity.email, "some-email");

        let result = ps.create_invite("some-email", false).await;
        assert!(matches!(result, Err(IdentityError::EmailAlreadyInUse)));

        Ok(())
    }

    #[tokio::test]
    async fn groups_persist_membership_and_cleanup() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db);
        let user_id = ps
            .persist_identity(Identity {
                email: "alice@example.com".to_string(),
                created: Utc::now(),
                admin: false,
                id: None,
                state: IdentityState::Allocated {
                    challenge: Vec::new().into(),
                },
            })
            .await?;
        let group = ps.create_group("Engineering", "Builds the product").await?;
        let group_id = group.id()?;
        assert_eq!(ps.list_groups().await?.len(), 1);
        assert!(
            ps.update_group(&group_id, "Engineering", "Builds and maintains the product")
                .await?
        );
        ps.add_group_member(&group_id, &user_id).await?;
        assert_eq!(
            ps.group_names_for_user(&user_id).await?,
            vec!["Engineering"]
        );
        assert!(ps.remove_group_member(&group_id, &user_id).await?);
        assert!(ps.group_names_for_user(&user_id).await?.is_empty());
        ps.add_group_member(&group_id, &user_id).await?;
        assert!(ps.delete_group(&group_id).await?);
        assert!(ps.list_group_memberships().await?.is_empty());
        assert!(ps.group_names_for_user(&user_id).await?.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn test_persist_oauth_client() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db);
        let redirect_uris = vec!["http://localhost:4000/callback".to_string()];

        ps.create_oauth_client("client-1", "Example client", redirect_uris.clone())
            .await?;
        let fetched = ps.fetch_oauth_client("client-1").await?.unwrap();
        assert_eq!(fetched.client_id, "client-1");
        assert_eq!(fetched.name, "Example client");
        assert_eq!(fetched.redirect_uris, redirect_uris);
        Ok(())
    }

    #[tokio::test]
    async fn test_persist_authorization_code_and_mark_used() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db);
        let expires_at = Utc::now() + Duration::minutes(5);
        let scopes = vec!["openid".to_string(), "email".to_string()];
        let nonce = Some("nonce-123".to_string());
        ps.create_authorization_code(CreateAuthorizationCode {
            resource: None,
            code: "code-hash".to_string(),
            client_id: "client-1".to_string(),
            subject_id: "identity:alice".to_string(),
            redirect_uri: "http://localhost:4000/callback".to_string(),
            scopes: scopes.clone(),
            nonce: nonce.clone(),
            code_challenge: "challenge".to_string(),
            expires_at,
        })
        .await?;
        let fetched = ps.fetch_authorization_code("code-hash").await?.unwrap();
        assert_eq!(fetched.code, "code-hash");
        assert_eq!(fetched.client_id, "client-1");
        assert_eq!(fetched.subject_id, "identity:alice");
        assert_eq!(fetched.redirect_uri, "http://localhost:4000/callback");
        assert_eq!(fetched.scopes, scopes);
        assert_eq!(fetched.nonce, nonce);
        assert_eq!(fetched.code_challenge, "challenge");
        assert_eq!(fetched.expires_at, expires_at);

        assert!(ps.delete_authorization_code("code-hash").await?);
        assert!(ps.fetch_authorization_code("code-hash").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn refresh_rotation_is_single_use_and_stores_only_hashes() -> Result<()> {
        let ps = PersistenceService::new(mem_db().await?);
        let expiry = Utc::now() + Duration::days(30);
        ps.create_refresh_token(
            "original",
            "client",
            "alice",
            vec!["openid".into()],
            None,
            expiry,
        )
        .await?;
        let original = ps.fetch_refresh_token("original").await?.unwrap();
        assert_ne!(original.token_hash, "original");
        let (first, second) = tokio::join!(
            ps.rotate_refresh_token(&original, "first", original.scopes.clone()),
            ps.rotate_refresh_token(&original, "second", original.scopes.clone()),
        );
        assert_ne!(first?, second?);
        let rotated = ps.fetch_refresh_token("original").await?.unwrap();
        assert_eq!(rotated.used_hashes, vec![original.token_hash]);
        assert_eq!(rotated.expires_at, expiry);
        ps.revoke_refresh_token(&rotated).await?;
        for token in ["original", "first", "second"] {
            assert!(ps.fetch_refresh_token(token).await?.is_none());
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_persist_access_token() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db);
        let scopes = vec!["openid".to_string()];
        let expires_at = Utc::now() + Duration::minutes(10);
        ps.create_access_token(
            "token-hash",
            "client-1",
            "identity:alice",
            scopes.clone(),
            None,
            expires_at,
        )
        .await?;
        let fetched = ps.fetch_access_token("token-hash").await?.unwrap();
        assert_eq!(fetched.token_hash, "token-hash");
        assert_eq!(fetched.client_id, "client-1");
        assert_eq!(fetched.subject_id, "identity:alice");
        assert_eq!(fetched.scopes, scopes);
        assert_eq!(fetched.expires_at, expires_at);
        Ok(())
    }

    #[tokio::test]
    async fn legacy_signing_keys_migrate_without_replacement() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db.clone());
        let now = Utc::now();
        ps.create_jwk_key(
            "ES256",
            "legacy",
            b"legacy-key",
            now,
            now + Duration::hours(9),
            now,
        )
        .await?;
        db.query("REMOVE INDEX jwkKeySlotAlgorithm ON jwk_key; UPDATE jwk_key UNSET algorithm; DEFINE INDEX jwkKeyActiveFrom ON jwk_key FIELDS active_from UNIQUE;").await?.check()?;
        super::setup_db(&db).await?;
        super::setup_db(&db).await?;
        let legacy = ps.fetch_jwk_key_by_slot(now, "ES256").await?.unwrap();
        assert_eq!(legacy.kid, "legacy");
        assert_eq!(legacy.private_key_der.as_ref(), b"legacy-key");
        ps.create_jwk_key(
            "ES384",
            "new",
            b"new-key",
            now,
            now + Duration::hours(9),
            now,
        )
        .await?;
        assert_eq!(ps.list_jwks_keys(now).await?.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn test_persist_and_fetch_jwk_key_by_slot() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db);
        let active_from = Utc.with_ymd_and_hms(2026, 4, 12, 8, 0, 0).unwrap();
        let retire_after = active_from + Duration::hours(9);
        let created_at = active_from - Duration::minutes(5);

        let created = ps
            .create_jwk_key(
                "ES256",
                "kid-1",
                b"private-key",
                active_from,
                retire_after,
                created_at,
            )
            .await?;
        let fetched = ps
            .fetch_jwk_key_by_slot(active_from, "ES256")
            .await?
            .unwrap();
        assert_eq!(created.kid, "kid-1");
        assert_eq!(fetched.kid, "kid-1");
        assert_eq!(fetched.private_key_der.as_ref(), b"private-key");
        assert_eq!(fetched.active_from, active_from);
        assert_eq!(fetched.retire_after, retire_after);
        Ok(())
    }

    #[tokio::test]
    async fn test_duplicate_jwk_slot_is_rejected() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db);
        let active_from = Utc.with_ymd_and_hms(2026, 4, 12, 8, 0, 0).unwrap();
        let retire_after = active_from + Duration::hours(9);

        ps.create_jwk_key(
            "ES256",
            "kid-1",
            b"key-1",
            active_from,
            retire_after,
            active_from,
        )
        .await?;
        let err = ps
            .create_jwk_key(
                "ES256",
                "kid-2",
                b"key-2",
                active_from,
                retire_after,
                active_from,
            )
            .await
            .unwrap_err();
        assert!(ps.is_duplicate_jwk_key_error(&err));
        Ok(())
    }

    #[tokio::test]
    async fn test_list_and_cleanup_jwk_keys() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db);
        let retired = Utc.with_ymd_and_hms(2026, 4, 12, 0, 0, 0).unwrap();
        let current = Utc.with_ymd_and_hms(2026, 4, 12, 8, 0, 0).unwrap();
        let next = Utc.with_ymd_and_hms(2026, 4, 12, 16, 0, 0).unwrap();
        ps.create_jwk_key(
            "ES256",
            "kid-retired",
            b"retired",
            retired,
            retired + Duration::hours(8),
            retired,
        )
        .await?;
        ps.create_jwk_key(
            "ES256",
            "kid-current",
            b"current",
            current,
            current + Duration::hours(9),
            current,
        )
        .await?;
        ps.create_jwk_key(
            "ES256",
            "kid-next",
            b"next",
            next,
            next + Duration::hours(9),
            next,
        )
        .await?;

        let now = Utc.with_ymd_and_hms(2026, 4, 12, 8, 30, 0).unwrap();
        let visible = ps.list_jwks_keys(now).await?;
        assert_eq!(visible.len(), 2);
        assert_eq!(visible[0].kid, "kid-current");
        assert_eq!(visible[1].kid, "kid-next");

        ps.delete_expired_jwk_keys(now).await?;
        assert!(ps.fetch_jwk_key_by_slot(retired, "ES256").await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn test_upsert_consent_grant() -> Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db);
        let created_at = Utc::now();
        let first_id = ps
            .grant_consent(
                "identity:alice",
                "client-1",
                None,
                vec!["openid".to_string()],
                created_at,
            )
            .await?;
        let fetched = ps
            .fetch_consent_grant("identity:alice", "client-1", None)
            .await?
            .unwrap();
        assert_eq!(fetched.scopes, vec!["openid".to_string()]);

        let updated_at = created_at + Duration::seconds(1);
        let second_id = ps
            .grant_consent(
                "identity:alice",
                "client-1",
                None,
                vec!["openid".to_string(), "email".to_string()],
                updated_at,
            )
            .await?;
        assert_eq!(first_id, second_id);

        let fetched = ps
            .fetch_consent_grant("identity:alice", "client-1", None)
            .await?
            .unwrap();
        assert_eq!(
            fetched.scopes,
            vec!["openid".to_string(), "email".to_string()]
        );
        assert_eq!(fetched.created_at, updated_at);
        Ok(())
    }
}

#[cfg(test)]
mod passkey_tests {
    use super::*;

    #[tokio::test]
    async fn legacy_passkeys_and_atomic_mutations() -> anyhow::Result<()> {
        let db = mem_db().await?;
        let ps = PersistenceService::new(db.clone());
        ps.persist_identity_with_id(
            "legacy",
            Identity {
                email: "legacy@example.com".into(),
                created: Utc::now(),
                admin: false,
                id: None,
                state: IdentityState::Active {
                    credentials: vec![Credential::new(b"old", b"key", -7, 0)],
                },
            },
        )
        .await?;
        db.query("UPDATE identity:legacy UNSET state.Active.credentials[0].name")
            .await?
            .check()?;
        let IdentityState::Active { credentials } =
            ps.fetch_identity("legacy").await?.unwrap().state
        else {
            panic!("not active")
        };
        assert_eq!(credentials[0].name, "");
        // Missing names in existing records and sessions default safely.
        let mut serialized = serde_json::to_value(&credentials[0])?;
        serialized.as_object_mut().unwrap().remove("name");
        let decoded: Credential = serde_json::from_value(serialized)?;
        assert_eq!(decoded.name, "");
        assert!(ps.rename_passkey("legacy", b"old", "Laptop".into()).await?);
        assert!(
            ps.add_passkey("legacy", Credential::new(b"new", b"key2", -7, 0))
                .await?
        );
        assert!(
            !ps.add_passkey("legacy", Credential::new(b"new", b"key2", -7, 0))
                .await?
        );
        assert!(ps.delete_passkey("legacy", b"old").await?);
        let IdentityState::Active { credentials } =
            ps.fetch_identity("legacy").await?.unwrap().state
        else {
            panic!("not active")
        };
        assert_eq!(credentials.len(), 1);
        assert_eq!(&credentials[0].id[..], b"new");
        Ok(())
    }

    #[tokio::test]
    async fn registration_challenges_are_single_use_and_bound_to_subject() -> anyhow::Result<()> {
        let ps = PersistenceService::new(mem_db().await?);
        ps.begin_passkey_registration(
            "pending".into(),
            PasskeyRegistration {
                subject_id: "alice".into(),
                challenge: b"challenge".to_vec().into(),
                name: "Phone".into(),
                expires_at: Utc::now() + chrono::Duration::minutes(5),
            },
        )
        .await?;
        assert!(ps
            .take_passkey_registration("pending".into(), "bob".into())
            .await?
            .is_none());
        assert!(ps
            .take_passkey_registration("pending".into(), "alice".into())
            .await?
            .is_some());
        assert!(ps
            .take_passkey_registration("pending".into(), "alice".into())
            .await?
            .is_none());
        Ok(())
    }
}
