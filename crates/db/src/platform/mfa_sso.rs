use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use telcore_core::{
    build_otpauth_uri, decrypt_mfa_material, encrypt_mfa_material, generate_recovery_codes,
    generate_refresh_token, generate_totp_secret, hash_password, hash_recovery_code,
    resolve_oidc_rbac_mapping, verify_oidc_id_token, verify_totp_code, MasterKey, OidcMatchType,
    OidcProviderVerificationConfig, OidcRoleMappingRule, OidcSigningAlg, DEFAULT_TOTP_SKEW_STEPS,
};
use uuid::Uuid;

use crate::DbError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpEnrollmentOutcome {
    pub user_id: Uuid,
    pub secret_base32: String,
    pub otpauth_uri: String,
    pub recovery_codes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MfaVerificationMethod {
    Totp,
    RecoveryCode,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcProviderRecord {
    pub id: Uuid,
    pub provider_slug: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    pub hosted_domain: Option<String>,
    pub signing_alg: String,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct CreateOidcProviderInput {
    pub provider_slug: String,
    pub display_name: String,
    pub issuer: String,
    pub client_id: String,
    pub hosted_domain: Option<String>,
    pub signing_alg: OidcSigningAlg,
    pub verification_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcRoleMappingRecord {
    pub id: Uuid,
    pub provider_id: Uuid,
    pub match_type: String,
    pub match_value: String,
    pub role_slug: String,
    pub branch_id: Option<Uuid>,
    pub all_branches: bool,
}

#[derive(Debug, Clone)]
pub struct CreateOidcRoleMappingInput {
    pub provider_slug: String,
    pub match_type: OidcMatchType,
    pub match_value: String,
    pub role_slug: String,
    pub branch_id: Option<Uuid>,
    pub all_branches: bool,
}

#[derive(Debug, Clone)]
pub struct OidcLoginOutcome {
    pub user_id: Uuid,
    pub username: String,
    pub email: String,
    pub provider_slug: String,
    pub role_slugs: Vec<String>,
    pub branch_ids: Vec<Uuid>,
    pub all_branches: bool,
    pub totp_enabled: bool,
}

fn map_pg_err(err: sqlx::Error) -> DbError {
    if let sqlx::Error::Database(db_err) = &err {
        if let Some(code) = db_err.code() {
            if code == "23505" {
                return DbError::Conflict(db_err.message().to_string());
            }
            if code == "23503" || code == "23514" {
                return DbError::Validation(db_err.message().to_string());
            }
        }
    }
    DbError::Sqlx(err)
}

pub async fn enroll_totp(
    pool: &PgPool,
    master_key: &MasterKey,
    user_id: Uuid,
    issuer: &str,
    account_name: &str,
) -> Result<TotpEnrollmentOutcome, DbError> {
    let secret = generate_totp_secret();
    let otpauth_uri = build_otpauth_uri(issuer, account_name, &secret);
    let (secret_ct, secret_nonce) = encrypt_mfa_material(master_key, secret.expose_secret())
        .map_err(|e| DbError::Validation(e.to_string()))?;

    let recovery_codes = generate_recovery_codes(8);

    let mut tx = pool.begin().await?;

    sqlx::query!(
        r#"
        INSERT INTO user_mfa_totp (user_id, secret_ciphertext, secret_nonce, is_enabled, enrolled_at, verified_at, last_used_step, updated_at)
        VALUES ($1, $2, $3, FALSE, NOW(), NULL, NULL, NOW())
        ON CONFLICT (user_id) DO UPDATE
        SET secret_ciphertext = EXCLUDED.secret_ciphertext,
            secret_nonce = EXCLUDED.secret_nonce,
            is_enabled = FALSE,
            enrolled_at = NOW(),
            verified_at = NULL,
            last_used_step = NULL,
            updated_at = NOW()
        "#,
        user_id,
        &secret_ct,
        &secret_nonce,
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    sqlx::query!(
        "DELETE FROM user_mfa_recovery_codes WHERE user_id = $1",
        user_id,
    )
    .execute(&mut *tx)
    .await?;

    for code in &recovery_codes {
        let code_hash = hash_recovery_code(code);
        let (ct, nonce) = encrypt_mfa_material(master_key, code)
            .map_err(|e| DbError::Validation(e.to_string()))?;
        sqlx::query!(
            r#"
            INSERT INTO user_mfa_recovery_codes (user_id, code_hash, code_ciphertext, code_nonce)
            VALUES ($1, $2, $3, $4)
            "#,
            user_id,
            &code_hash,
            &ct,
            &nonce,
        )
        .execute(&mut *tx)
        .await
        .map_err(map_pg_err)?;
    }

    tx.commit().await?;

    Ok(TotpEnrollmentOutcome {
        user_id,
        secret_base32: secret.expose_secret().to_string(),
        otpauth_uri,
        recovery_codes,
    })
}

pub async fn confirm_totp_enrollment(
    pool: &PgPool,
    master_key: &MasterKey,
    user_id: Uuid,
    code: &str,
    now: DateTime<Utc>,
) -> Result<bool, DbError> {
    let row = sqlx::query!(
        "SELECT secret_ciphertext, secret_nonce FROM user_mfa_totp WHERE user_id = $1",
        user_id,
    )
    .fetch_optional(pool)
    .await?;

    let Some(row) = row else {
        return Err(DbError::Validation(
            "totp is not enrolled for this user".into(),
        ));
    };
    let ct = row.secret_ciphertext;
    let nonce = row.secret_nonce;
    let secret = decrypt_mfa_material(master_key, &ct, &nonce)
        .map_err(|e| DbError::Validation(e.to_string()))?;

    let matched = verify_totp_code(&secret, code, now.timestamp(), DEFAULT_TOTP_SKEW_STEPS)
        .map_err(|e| DbError::Validation(e.to_string()))?;

    let Some(step) = matched else {
        return Ok(false);
    };

    sqlx::query!(
        r#"
        UPDATE user_mfa_totp
        SET is_enabled = TRUE, verified_at = $2, last_used_step = $3, updated_at = NOW()
        WHERE user_id = $1
        "#,
        user_id,
        now,
        step,
    )
    .execute(pool)
    .await?;

    Ok(true)
}

pub async fn is_totp_enabled(pool: &PgPool, user_id: Uuid) -> Result<bool, DbError> {
    let enabled: Option<bool> = sqlx::query_scalar!(
        "SELECT is_enabled FROM user_mfa_totp WHERE user_id = $1",
        user_id,
    )
    .fetch_optional(pool)
    .await?;
    Ok(enabled.unwrap_or(false))
}

pub async fn verify_user_totp_or_recovery(
    pool: &PgPool,
    master_key: &MasterKey,
    user_id: Uuid,
    totp_code: Option<&str>,
    recovery_code: Option<&str>,
    now: DateTime<Utc>,
) -> Result<Option<MfaVerificationMethod>, DbError> {
    if let Some(code) = totp_code.map(str::trim).filter(|s| !s.is_empty()) {
        let mut tx = pool.begin().await?;
        let row = sqlx::query!(
            r#"
            SELECT secret_ciphertext, secret_nonce, is_enabled, last_used_step
            FROM user_mfa_totp
            WHERE user_id = $1
            FOR UPDATE
            "#,
            user_id,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        if !row.is_enabled {
            return Ok(None);
        }
        let ct = row.secret_ciphertext;
        let nonce = row.secret_nonce;
        let last_step = row.last_used_step;

        let secret = decrypt_mfa_material(master_key, &ct, &nonce)
            .map_err(|e| DbError::Validation(e.to_string()))?;
        let matched = verify_totp_code(&secret, code, now.timestamp(), DEFAULT_TOTP_SKEW_STEPS)
            .map_err(|e| DbError::Validation(e.to_string()))?;

        let Some(step) = matched else {
            return Ok(None);
        };
        if let Some(prev) = last_step {
            if step <= prev {
                // Prevent TOTP code replay within same or earlier time step
                return Ok(None);
            }
        }

        sqlx::query!(
            "UPDATE user_mfa_totp SET last_used_step = $2, updated_at = NOW() WHERE user_id = $1",
            user_id,
            step,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Some(MfaVerificationMethod::Totp));
    }

    if let Some(rec) = recovery_code.map(str::trim).filter(|s| !s.is_empty()) {
        let code_hash = hash_recovery_code(rec);
        let mut tx = pool.begin().await?;
        let row = sqlx::query!(
            r#"
            SELECT id, code_ciphertext, code_nonce
            FROM user_mfa_recovery_codes
            WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
            FOR UPDATE
            "#,
            user_id,
            &code_hash,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let rec_id = row.id;
        let ct = row.code_ciphertext;
        let nonce = row.code_nonce;
        let decrypted = decrypt_mfa_material(master_key, &ct, &nonce)
            .map_err(|e| DbError::Validation(e.to_string()))?;
        if hash_recovery_code(decrypted.expose_secret()) != code_hash {
            return Ok(None);
        }

        sqlx::query!(
            "UPDATE user_mfa_recovery_codes SET used_at = $2 WHERE id = $1 AND used_at IS NULL",
            rec_id,
            now,
        )
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        return Ok(Some(MfaVerificationMethod::RecoveryCode));
    }

    Err(DbError::Validation(
        "totp_code or recovery_code is required".into(),
    ))
}

pub async fn disable_totp_and_revoke_sessions(
    pool: &PgPool,
    user_id: Uuid,
) -> Result<u64, DbError> {
    let mut tx = pool.begin().await?;
    sqlx::query!(
        "UPDATE user_mfa_totp SET is_enabled = FALSE, updated_at = NOW() WHERE user_id = $1",
        user_id,
    )
    .execute(&mut *tx)
    .await?;
    sqlx::query!(
        "DELETE FROM user_mfa_recovery_codes WHERE user_id = $1",
        user_id,
    )
    .execute(&mut *tx)
    .await?;
    let revoked = sqlx::query!(
        r#"
        UPDATE auth_sessions
        SET revoked_at = NOW(), revoke_reason = 'totp_disabled'
        WHERE user_id = $1 AND revoked_at IS NULL
        "#,
        user_id,
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query!(
        r#"
        UPDATE refresh_tokens rt
        SET revoked_at = NOW()
        FROM auth_sessions s
        WHERE rt.session_id = s.id AND s.user_id = $1 AND rt.revoked_at IS NULL
        "#,
        user_id,
    )
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(revoked)
}

pub async fn create_oidc_provider(
    pool: &PgPool,
    master_key: &MasterKey,
    input: CreateOidcProviderInput,
) -> Result<OidcProviderRecord, DbError> {
    let slug = input.provider_slug.trim().to_ascii_lowercase();
    if slug.is_empty() || input.issuer.trim().is_empty() || input.client_id.trim().is_empty() {
        return Err(DbError::Validation(
            "provider_slug, issuer, and client_id are required".into(),
        ));
    }
    let (ct, nonce) = encrypt_mfa_material(master_key, input.verification_key.trim())
        .map_err(|e| DbError::Validation(e.to_string()))?;

    let hosted_domain = input
        .hosted_domain
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let row = sqlx::query_as!(
        OidcProviderRecord,
        r#"
        INSERT INTO oidc_providers (
            provider_slug, display_name, issuer, client_id, hosted_domain,
            signing_alg, verification_key_ciphertext, verification_key_nonce, is_active
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, TRUE)
        RETURNING id, provider_slug, display_name, issuer, client_id, hosted_domain, signing_alg, is_active, created_at
        "#,
        &slug,
        input.display_name.trim(),
        input.issuer.trim(),
        input.client_id.trim(),
        hosted_domain,
        input.signing_alg.as_str(),
        &ct,
        &nonce,
    )
    .fetch_one(pool)
    .await
    .map_err(map_pg_err)?;

    Ok(row)
}

pub async fn list_oidc_providers(pool: &PgPool) -> Result<Vec<OidcProviderRecord>, DbError> {
    let rows = sqlx::query_as!(
        OidcProviderRecord,
        r#"
        SELECT id, provider_slug, display_name, issuer, client_id, hosted_domain, signing_alg, is_active, created_at
        FROM oidc_providers
        ORDER BY provider_slug ASC
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

pub async fn add_oidc_role_mapping(
    pool: &PgPool,
    input: CreateOidcRoleMappingInput,
) -> Result<OidcRoleMappingRecord, DbError> {
    let provider_slug = input.provider_slug.trim().to_ascii_lowercase();
    let provider_id: Option<Uuid> = sqlx::query_scalar!(
        "SELECT id FROM oidc_providers WHERE provider_slug = $1",
        provider_slug,
    )
    .fetch_optional(pool)
    .await?;
    let Some(provider_id) = provider_id else {
        return Err(DbError::Validation("oidc provider not found".into()));
    };

    let match_value = input.match_value.trim().to_ascii_lowercase();
    let row = sqlx::query_as!(
        OidcRoleMappingRecord,
        r#"
        INSERT INTO oidc_role_mappings (provider_id, match_type, match_value, role_slug, branch_id, all_branches)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id, provider_id, match_type, match_value, role_slug, branch_id, all_branches
        "#,
        provider_id,
        input.match_type.as_str(),
        match_value,
        input.role_slug.trim(),
        input.branch_id,
        input.all_branches,
    )
    .fetch_one(pool)
    .await
    .map_err(map_pg_err)?;

    Ok(row)
}

pub async fn authenticate_oidc_user(
    pool: &PgPool,
    master_key: &MasterKey,
    provider_slug: &str,
    id_token: &str,
    now: DateTime<Utc>,
) -> Result<OidcLoginOutcome, DbError> {
    let slug = provider_slug.trim().to_ascii_lowercase();
    let provider_row = sqlx::query!(
        r#"
        SELECT id, issuer, client_id, hosted_domain, signing_alg, verification_key_ciphertext, verification_key_nonce
        FROM oidc_providers
        WHERE provider_slug = $1 AND is_active = TRUE
        "#,
        &slug,
    )
    .fetch_optional(pool)
    .await?;
    let Some(provider_row) = provider_row else {
        return Err(DbError::Validation("active oidc provider not found".into()));
    };

    let provider_id = provider_row.id;
    let issuer = provider_row.issuer;
    let client_id = provider_row.client_id;
    let hosted_domain = provider_row.hosted_domain;
    let signing_alg_raw = provider_row.signing_alg;
    let key_ct = provider_row.verification_key_ciphertext;
    let key_nonce = provider_row.verification_key_nonce;

    let signing_alg =
        OidcSigningAlg::parse(&signing_alg_raw).map_err(|e| DbError::Validation(e.to_string()))?;
    let verification_key = decrypt_mfa_material(master_key, &key_ct, &key_nonce)
        .map_err(|e| DbError::Validation(e.to_string()))?;

    let claims = verify_oidc_id_token(
        id_token,
        &OidcProviderVerificationConfig {
            issuer,
            client_id,
            hosted_domain,
            signing_alg,
            verification_key,
        },
        now,
    )
    .map_err(|e| DbError::Validation(e.to_string()))?;

    let mapping_rows = sqlx::query!(
        r#"
        SELECT match_type, match_value, role_slug, branch_id, all_branches
        FROM oidc_role_mappings
        WHERE provider_id = $1
        "#,
        provider_id,
    )
    .fetch_all(pool)
    .await?;

    let mut rules = Vec::with_capacity(mapping_rows.len());
    for r in mapping_rows {
        let match_type = match r.match_type.as_str() {
            "email" => OidcMatchType::Email,
            "group" => OidcMatchType::Group,
            "domain" => OidcMatchType::Domain,
            other => {
                return Err(DbError::Validation(format!(
                    "invalid oidc match_type: {other}"
                )))
            }
        };
        rules.push(OidcRoleMappingRule {
            match_type,
            match_value: r.match_value,
            role_slug: r.role_slug,
            branch_id: r.branch_id,
            all_branches: r.all_branches,
        });
    }

    let resolved = resolve_oidc_rbac_mapping(&claims, &rules)
        .map_err(|e| DbError::Validation(e.to_string()))?;

    let email_lower = claims.email.trim().to_ascii_lowercase();
    let display_name = claims
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&email_lower)
        .to_string();

    let mut tx = pool.begin().await?;

    // Resolve existing user by OIDC subject or email; otherwise JIT-provision
    let existing_user = sqlx::query!(
        r#"
        SELECT u.id AS "id!", u.username AS "username!", u.is_active AS "is_active!"
        FROM user_oidc_identities oi
        JOIN users u ON u.id = oi.user_id
        WHERE oi.provider_id = $1 AND oi.oidc_subject = $2
        UNION ALL
        SELECT u.id, u.username, u.is_active
        FROM users u
        WHERE LOWER(u.email) = $3
        LIMIT 1
        "#,
        provider_id,
        &claims.sub,
        &email_lower,
    )
    .fetch_optional(&mut *tx)
    .await?;

    let (user_id, username) = if let Some(u) = existing_user {
        if !u.is_active {
            return Err(DbError::Validation("user account is deactivated".into()));
        }
        sqlx::query!(
            "UPDATE users SET all_branches = $2, updated_at = NOW() WHERE id = $1",
            u.id,
            resolved.all_branches,
        )
        .execute(&mut *tx)
        .await?;
        (u.id, u.username)
    } else {
        let base_uname = email_lower
            .split('@')
            .next()
            .unwrap_or("sso_user")
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
            .collect::<String>();
        let username = format!(
            "{}_{}",
            if base_uname.is_empty() {
                "sso"
            } else {
                &base_uname
            },
            &Uuid::new_v4().simple().to_string()[..6]
        );
        let random_pw = generate_refresh_token();
        let pw_hash = hash_password(&random_pw).map_err(|e| DbError::Validation(e.to_string()))?;
        let uid: Uuid = sqlx::query_scalar!(
            r#"
            INSERT INTO users (username, email, password_hash, full_name, is_active, all_branches)
            VALUES ($1, $2, $3, $4, TRUE, $5)
            RETURNING id
            "#,
            &username,
            &email_lower,
            &pw_hash,
            &display_name,
            resolved.all_branches,
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(map_pg_err)?;
        (uid, username)
    };

    // Upsert OIDC identity binding
    sqlx::query!(
        r#"
        INSERT INTO user_oidc_identities (user_id, provider_id, oidc_subject, email, last_login_at)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (provider_id, oidc_subject) DO UPDATE
        SET email = EXCLUDED.email, last_login_at = EXCLUDED.last_login_at
        "#,
        user_id,
        provider_id,
        &claims.sub,
        &email_lower,
        now,
    )
    .execute(&mut *tx)
    .await
    .map_err(map_pg_err)?;

    // Synchronize RBAC roles from OIDC mapping
    sqlx::query!("DELETE FROM user_roles WHERE user_id = $1", user_id)
        .execute(&mut *tx)
        .await?;
    for role_slug in &resolved.role_slugs {
        let role_id: Uuid = sqlx::query_scalar!("SELECT id FROM roles WHERE slug = $1", role_slug)
            .fetch_one(&mut *tx)
            .await
            .map_err(map_pg_err)?;
        sqlx::query!(
            "INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            user_id,
            role_id,
        )
        .execute(&mut *tx)
        .await?;
    }

    // Synchronize branch assignments
    sqlx::query!("DELETE FROM user_branches WHERE user_id = $1", user_id)
        .execute(&mut *tx)
        .await?;
    for bid in &resolved.branch_ids {
        sqlx::query!(
            "INSERT INTO user_branches (user_id, branch_id) VALUES ($1, $2) ON CONFLICT DO NOTHING",
            user_id,
            bid,
        )
        .execute(&mut *tx)
        .await?;
    }

    let totp_enabled: bool = sqlx::query_scalar!(
        r#"SELECT COALESCE((SELECT is_enabled FROM user_mfa_totp WHERE user_id = $1), FALSE) AS "enabled!""#,
        user_id,
    )
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(OidcLoginOutcome {
        user_id,
        username,
        email: email_lower,
        provider_slug: slug,
        role_slugs: resolved.role_slugs,
        branch_ids: resolved.branch_ids,
        all_branches: resolved.all_branches,
        totp_enabled,
    })
}
