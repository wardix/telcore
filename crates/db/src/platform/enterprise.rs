use chrono::{DateTime, Duration, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use telcore_core::{
    advance_approval_step, compute_webhook_retry_backoff, evaluate_approval_workflow,
    format_entity_invoice_number, generate_public_api_key, hash_public_api_key,
    normalize_entity_code, normalize_entity_npwp, sign_outbound_webhook, ApprovalResourceType,
    ApprovalRuleStep, EntityKind, MasterKey, SecretString,
};
use uuid::Uuid;

use crate::DbError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateLegalEntityInput {
    pub code: String,
    pub name: String,
    pub entity_kind: String,
    pub parent_entity_id: Option<Uuid>,
    pub npwp: String,
    pub tax_address: String,
    pub invoice_prefix: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LegalEntityRecord {
    pub id: Uuid,
    pub code: String,
    pub name: String,
    pub entity_kind: String,
    pub parent_entity_id: Option<Uuid>,
    pub npwp: String,
    pub tax_address: String,
    pub invoice_prefix: String,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EntityTaxReportSummary {
    pub legal_entity_id: Uuid,
    pub entity_code: String,
    pub entity_name: String,
    pub npwp: String,
    pub invoice_count: i64,
    pub subtotal_amount: Decimal,
    pub tax_amount: Decimal,
    pub total_amount: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateApprovalWorkflowInput {
    pub legal_entity_id: Option<Uuid>,
    pub name: String,
    pub resource_type: String,
    pub steps: Vec<ApprovalRuleStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalWorkflowRecord {
    pub id: Uuid,
    pub legal_entity_id: Option<Uuid>,
    pub name: String,
    pub resource_type: String,
    pub is_active: bool,
    pub steps: Vec<ApprovalRuleStep>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitApprovalRequestInput {
    pub legal_entity_id: Option<Uuid>,
    pub workflow_id: Uuid,
    pub resource_id: Uuid,
    pub metric_value: Decimal,
    pub requested_by: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequestRecord {
    pub id: Uuid,
    pub legal_entity_id: Option<Uuid>,
    pub workflow_id: Uuid,
    pub resource_type: String,
    pub resource_id: Uuid,
    pub metric_value: Decimal,
    pub current_step: i32,
    pub total_steps: i32,
    pub status: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecideApprovalInput {
    pub approve: bool,
    pub actor_id: Option<Uuid>,
    pub actor_role: String,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatePublicApiKeyInput {
    pub legal_entity_id: Uuid,
    pub name: String,
    pub scopes: Vec<String>,
    pub created_by: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreatedPublicApiKeyRecord {
    pub id: Uuid,
    pub legal_entity_id: Uuid,
    pub name: String,
    pub key_prefix: String,
    pub plaintext_key: String,
    pub scopes: Vec<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedPublicApiKey {
    pub id: Uuid,
    pub legal_entity_id: Uuid,
    pub entity_code: String,
    pub name: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateWebhookSubscriptionInput {
    pub legal_entity_id: Uuid,
    pub name: String,
    pub target_url: String,
    pub event_types: Vec<String>,
    pub signing_secret: String,
    pub max_attempts: Option<i32>,
    pub created_by: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookSubscriptionRecord {
    pub id: Uuid,
    pub legal_entity_id: Uuid,
    pub name: String,
    pub target_url: String,
    pub event_types: Vec<String>,
    pub is_active: bool,
    pub max_attempts: i32,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookDeliveryRecord {
    pub id: Uuid,
    pub subscription_id: Uuid,
    pub event_type: String,
    pub event_id: Uuid,
    pub timestamp_unix: i64,
    pub payload: serde_json::Value,
    pub signature: String,
    pub status: String,
    pub attempts: i32,
    pub max_attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub last_http_status: Option<i32>,
    pub last_error: Option<String>,
    pub delivered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

pub async fn create_legal_entity(
    pool: &PgPool,
    input: CreateLegalEntityInput,
) -> Result<LegalEntityRecord, DbError> {
    let code =
        normalize_entity_code(&input.code).map_err(|e| DbError::Validation(e.to_string()))?;
    let kind =
        EntityKind::parse(&input.entity_kind).map_err(|e| DbError::Validation(e.to_string()))?;
    let npwp =
        normalize_entity_npwp(&input.npwp).map_err(|e| DbError::Validation(e.to_string()))?;
    let prefix = normalize_entity_code(&input.invoice_prefix)
        .map_err(|e| DbError::Validation(e.to_string()))?;
    let name = input.name.trim();
    if name.is_empty() {
        return Err(DbError::Validation("nama entitas legal wajib diisi".into()));
    }

    let row = sqlx::query_as!(
        LegalEntityRecord,
        r#"
        INSERT INTO legal_entities (code, name, entity_kind, parent_entity_id, npwp, tax_address, invoice_prefix)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        RETURNING id, code, name, entity_kind, parent_entity_id, npwp, tax_address, invoice_prefix, is_active, created_at
        "#,
        code,
        name,
        kind.as_str(),
        input.parent_entity_id,
        npwp,
        input.tax_address.trim(),
        prefix,
    )
    .fetch_one(pool)
    .await
    .map_err(|e| match &e {
        sqlx::Error::Database(db) if db.is_unique_violation() => {
            DbError::Conflict("kode, NPWP, atau invoice_prefix entitas sudah terdaftar".into())
        }
        _ => DbError::Sqlx(e),
    })?;

    Ok(row)
}

pub async fn list_legal_entities(pool: &PgPool) -> Result<Vec<LegalEntityRecord>, DbError> {
    let rows = sqlx::query_as!(
        LegalEntityRecord,
        r#"
        SELECT id, code, name, entity_kind, parent_entity_id, npwp, tax_address, invoice_prefix, is_active, created_at
        FROM legal_entities
        ORDER BY created_at ASC
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

pub async fn assign_branch_to_entity(
    pool: &PgPool,
    legal_entity_id: Uuid,
    branch_id: Uuid,
) -> Result<(), DbError> {
    let res = sqlx::query!(
        "UPDATE branches SET legal_entity_id = $1, updated_at = NOW() WHERE id = $2",
        legal_entity_id,
        branch_id,
    )
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::Validation("cabang tidak ditemukan".into()));
    }
    Ok(())
}

pub async fn allocate_entity_invoice_number(
    pool: &PgPool,
    legal_entity_id: Uuid,
    period_ym: &str,
) -> Result<String, DbError> {
    let mut tx = pool.begin().await?;
    let prefix: String = sqlx::query_scalar!(
        "SELECT invoice_prefix FROM legal_entities WHERE id = $1",
        legal_entity_id,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| DbError::Validation("entitas legal tidak ditemukan".into()))?;

    let seq: i64 = sqlx::query_scalar!(
        r#"
        INSERT INTO entity_invoice_sequences (legal_entity_id, period_ym, last_seq)
        VALUES ($1, $2, 1)
        ON CONFLICT (legal_entity_id, period_ym)
        DO UPDATE SET last_seq = entity_invoice_sequences.last_seq + 1, updated_at = NOW()
        RETURNING last_seq
        "#,
        legal_entity_id,
        period_ym.trim(),
    )
    .fetch_one(&mut *tx)
    .await?;

    let formatted = format_entity_invoice_number(&prefix, period_ym, seq)
        .map_err(|e| DbError::Validation(e.to_string()))?;
    tx.commit().await?;
    Ok(formatted)
}

pub async fn entity_tax_report_summary(
    pool: &PgPool,
    legal_entity_id: Uuid,
) -> Result<EntityTaxReportSummary, DbError> {
    let row = sqlx::query_as!(
        EntityTaxReportSummary,
        r#"
        SELECT
            e.id AS legal_entity_id,
            e.code AS entity_code,
            e.name AS entity_name,
            e.npwp,
            COUNT(i.id)::bigint AS "invoice_count!",
            COALESCE(SUM(i.subtotal_amount), 0) AS "subtotal_amount!",
            COALESCE(SUM(GREATEST(i.total_amount - i.subtotal_amount + i.discount_amount, 0)), 0) AS "tax_amount!",
            COALESCE(SUM(i.total_amount), 0) AS "total_amount!"
        FROM legal_entities e
        LEFT JOIN invoices i ON i.legal_entity_id = e.id AND i.status <> 'void'
        WHERE e.id = $1
        GROUP BY e.id, e.code, e.name, e.npwp
        "#,
        legal_entity_id,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DbError::Validation("entitas legal tidak ditemukan".into()))?;

    Ok(row)
}

pub async fn create_approval_workflow(
    pool: &PgPool,
    input: CreateApprovalWorkflowInput,
) -> Result<ApprovalWorkflowRecord, DbError> {
    let res_type = ApprovalResourceType::parse(&input.resource_type)
        .map_err(|e| DbError::Validation(e.to_string()))?;
    if input.name.trim().is_empty() || input.steps.is_empty() {
        return Err(DbError::Validation(
            "nama workflow dan minimal 1 step approval wajib diisi".into(),
        ));
    }

    let mut tx = pool.begin().await?;
    let wf_row = sqlx::query!(
        r#"
        INSERT INTO approval_workflows (legal_entity_id, name, resource_type)
        VALUES ($1, $2, $3)
        RETURNING id, legal_entity_id, name, resource_type, is_active, created_at
        "#,
        input.legal_entity_id,
        input.name.trim(),
        res_type.as_str(),
    )
    .fetch_one(&mut *tx)
    .await?;

    let wf_id = wf_row.id;
    let mut sorted_steps = input.steps;
    sorted_steps.sort_by_key(|s| s.step_order);

    for step in &sorted_steps {
        sqlx::query!(
            r#"
            INSERT INTO approval_workflow_steps (workflow_id, step_order, approver_role, min_threshold, max_threshold)
            VALUES ($1, $2, $3, $4, $5)
            "#,
            wf_id,
            step.step_order,
            step.approver_role.trim(),
            step.min_threshold,
            step.max_threshold,
        )
        .execute(&mut *tx)
        .await?;
    }

    tx.commit().await?;
    Ok(ApprovalWorkflowRecord {
        id: wf_id,
        legal_entity_id: wf_row.legal_entity_id,
        name: wf_row.name,
        resource_type: wf_row.resource_type,
        is_active: wf_row.is_active,
        steps: sorted_steps,
        created_at: wf_row.created_at,
    })
}

pub async fn list_approval_workflows(
    pool: &PgPool,
) -> Result<Vec<ApprovalWorkflowRecord>, DbError> {
    let wfs = sqlx::query!(
        "SELECT id, legal_entity_id, name, resource_type, is_active, created_at FROM approval_workflows ORDER BY created_at DESC",
    )
    .fetch_all(pool)
    .await?;

    let mut out = Vec::with_capacity(wfs.len());
    for wf in wfs {
        let wf_id = wf.id;
        let steps = sqlx::query_as!(
            ApprovalRuleStep,
            "SELECT step_order, approver_role, min_threshold, max_threshold FROM approval_workflow_steps WHERE workflow_id = $1 ORDER BY step_order ASC",
            wf_id,
        )
        .fetch_all(pool)
        .await?;
        out.push(ApprovalWorkflowRecord {
            id: wf_id,
            legal_entity_id: wf.legal_entity_id,
            name: wf.name,
            resource_type: wf.resource_type,
            is_active: wf.is_active,
            steps,
            created_at: wf.created_at,
        });
    }
    Ok(out)
}

pub async fn submit_approval_request(
    pool: &PgPool,
    input: SubmitApprovalRequestInput,
) -> Result<ApprovalRequestRecord, DbError> {
    let wf = sqlx::query!(
        "SELECT id, resource_type FROM approval_workflows WHERE id = $1 AND is_active = TRUE",
        input.workflow_id,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DbError::Validation("approval workflow aktif tidak ditemukan".into()))?;
    let resource_type = wf.resource_type;

    let steps = sqlx::query_as!(
        ApprovalRuleStep,
        "SELECT step_order, approver_role, min_threshold, max_threshold FROM approval_workflow_steps WHERE workflow_id = $1 ORDER BY step_order ASC",
        input.workflow_id,
    )
    .fetch_all(pool)
    .await?;

    let eval = evaluate_approval_workflow(input.metric_value, &steps)
        .map_err(|e| DbError::Validation(e.to_string()))?;

    let (total_steps, status) = if eval.requires_approval {
        (eval.matched_steps.len() as i32, "pending")
    } else {
        (1, "approved")
    };

    let row = sqlx::query_as!(
        ApprovalRequestRecord,
        r#"
        INSERT INTO approval_requests (
            legal_entity_id, workflow_id, resource_type, resource_id,
            metric_value, current_step, total_steps, status, requested_by
        )
        VALUES ($1, $2, $3, $4, $5, 1, $6, $7, $8)
        RETURNING id, legal_entity_id, workflow_id, resource_type, resource_id,
                  metric_value, current_step, total_steps, status, created_at
        "#,
        input.legal_entity_id,
        input.workflow_id,
        resource_type,
        input.resource_id,
        input.metric_value,
        total_steps,
        status,
        input.requested_by,
    )
    .fetch_one(pool)
    .await?;

    Ok(row)
}

pub async fn decide_approval_request(
    pool: &PgPool,
    request_id: Uuid,
    input: DecideApprovalInput,
) -> Result<ApprovalRequestRecord, DbError> {
    let mut tx = pool.begin().await?;
    let req = sqlx::query!(
        r#"
        SELECT id, current_step, total_steps, status
        FROM approval_requests
        WHERE id = $1
        FOR UPDATE
        "#,
        request_id,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| DbError::Validation("approval request tidak ditemukan".into()))?;

    let status = req.status;
    if status != "pending" {
        return Err(DbError::Conflict(format!(
            "approval request sudah berstatus '{status}'"
        )));
    }
    let current_step = req.current_step;
    let total_steps = req.total_steps;

    let (next_step, next_status) = advance_approval_step(current_step, total_steps, input.approve)
        .map_err(|e| DbError::Validation(e.to_string()))?;

    let decision = if input.approve {
        "approved"
    } else {
        "rejected"
    };
    sqlx::query!(
        r#"
        INSERT INTO approval_decisions (request_id, step_order, decision, actor_id, actor_role, notes)
        VALUES ($1, $2, $3, $4, $5, $6)
        "#,
        request_id,
        current_step,
        decision,
        input.actor_id,
        input.actor_role.trim(),
        input.notes.as_deref(),
    )
    .execute(&mut *tx)
    .await?;

    let updated = sqlx::query_as!(
        ApprovalRequestRecord,
        r#"
        UPDATE approval_requests
        SET current_step = $2, status = $3, updated_at = NOW()
        WHERE id = $1
        RETURNING id, legal_entity_id, workflow_id, resource_type, resource_id,
                  metric_value, current_step, total_steps, status, created_at
        "#,
        request_id,
        next_step,
        next_status.as_str(),
    )
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(updated)
}

pub async fn create_public_api_key(
    pool: &PgPool,
    input: CreatePublicApiKeyInput,
) -> Result<CreatedPublicApiKeyRecord, DbError> {
    if input.name.trim().is_empty() {
        return Err(DbError::Validation("nama API key wajib diisi".into()));
    }
    let generated =
        generate_public_api_key("tk_live").map_err(|e| DbError::Validation(e.to_string()))?;
    let scopes = if input.scopes.is_empty() {
        vec!["read".to_string()]
    } else {
        input.scopes
    };

    let row = sqlx::query!(
        r#"
        INSERT INTO public_api_keys (legal_entity_id, name, key_prefix, key_hash, scopes, created_by)
        VALUES ($1, $2, $3, $4, $5, $6)
        RETURNING id, legal_entity_id, name, key_prefix, scopes, created_at
        "#,
        input.legal_entity_id,
        input.name.trim(),
        &generated.key_prefix,
        &generated.key_hash,
        &scopes,
        input.created_by,
    )
    .fetch_one(pool)
    .await?;

    Ok(CreatedPublicApiKeyRecord {
        id: row.id,
        legal_entity_id: row.legal_entity_id,
        name: row.name,
        key_prefix: row.key_prefix,
        plaintext_key: generated.plaintext,
        scopes: row.scopes,
        created_at: row.created_at,
    })
}

pub async fn verify_public_api_key(
    pool: &PgPool,
    plaintext_key: &str,
) -> Result<Option<VerifiedPublicApiKey>, DbError> {
    let key_hash = hash_public_api_key(plaintext_key);
    let row = sqlx::query!(
        r#"
        SELECT k.id, k.legal_entity_id, e.code AS entity_code, k.name, k.scopes
        FROM public_api_keys k
        JOIN legal_entities e ON e.id = k.legal_entity_id
        WHERE k.key_hash = $1 AND k.is_active = TRUE AND k.revoked_at IS NULL
        "#,
        key_hash,
    )
    .fetch_optional(pool)
    .await?;

    if let Some(r) = row {
        let id = r.id;
        let _ = sqlx::query!(
            "UPDATE public_api_keys SET last_used_at = NOW() WHERE id = $1",
            id,
        )
        .execute(pool)
        .await;
        Ok(Some(VerifiedPublicApiKey {
            id,
            legal_entity_id: r.legal_entity_id,
            entity_code: r.entity_code,
            name: r.name,
            scopes: r.scopes,
        }))
    } else {
        Ok(None)
    }
}

pub async fn revoke_public_api_key(pool: &PgPool, key_id: Uuid) -> Result<(), DbError> {
    let res = sqlx::query!(
        "UPDATE public_api_keys SET is_active = FALSE, revoked_at = NOW() WHERE id = $1",
        key_id,
    )
    .execute(pool)
    .await?;
    if res.rows_affected() == 0 {
        return Err(DbError::Validation("API key tidak ditemukan".into()));
    }
    Ok(())
}

pub async fn create_webhook_subscription(
    pool: &PgPool,
    master_key: &MasterKey,
    input: CreateWebhookSubscriptionInput,
) -> Result<WebhookSubscriptionRecord, DbError> {
    if input.name.trim().is_empty()
        || !input.target_url.trim().starts_with("http")
        || input.event_types.is_empty()
        || input.signing_secret.trim().len() < 8
    {
        return Err(DbError::Validation(
            "nama, target_url (http/https), event_types, dan signing_secret (>=8 karakter) wajib valid".into(),
        ));
    }

    let secret = SecretString::new(input.signing_secret.trim().to_string())
        .map_err(|e| DbError::Validation(e.to_string()))?;
    let enc = telcore_core::SecretCipher::new(master_key.clone())
        .encrypt_random(&secret, b"telcore:webhook-secret")
        .map_err(|e| DbError::Validation(e.to_string()))?;
    let max_attempts = input.max_attempts.unwrap_or(5).clamp(1, 20);

    let row = sqlx::query_as!(
        WebhookSubscriptionRecord,
        r#"
        INSERT INTO webhook_subscriptions (
            legal_entity_id, name, target_url, event_types,
            signing_secret_ciphertext, signing_secret_nonce, max_attempts, created_by
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        RETURNING id, legal_entity_id, name, target_url, event_types, is_active, max_attempts, created_at
        "#,
        input.legal_entity_id,
        input.name.trim(),
        input.target_url.trim(),
        &input.event_types,
        &enc.ciphertext,
        enc.nonce.as_slice(),
        max_attempts,
        input.created_by,
    )
    .fetch_one(pool)
    .await?;

    Ok(row)
}

pub async fn list_webhook_subscriptions(
    pool: &PgPool,
) -> Result<Vec<WebhookSubscriptionRecord>, DbError> {
    let rows = sqlx::query_as!(
        WebhookSubscriptionRecord,
        r#"
        SELECT id, legal_entity_id, name, target_url, event_types, is_active, max_attempts, created_at
        FROM webhook_subscriptions
        ORDER BY created_at DESC
        "#,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

pub async fn enqueue_webhook_event(
    pool: &PgPool,
    master_key: &MasterKey,
    legal_entity_id: Uuid,
    event_type: &str,
    payload: serde_json::Value,
) -> Result<Vec<WebhookDeliveryRecord>, DbError> {
    let subs = sqlx::query!(
        r#"
        SELECT id, signing_secret_ciphertext, signing_secret_nonce, max_attempts
        FROM webhook_subscriptions
        WHERE legal_entity_id = $1
          AND is_active = TRUE
          AND $2 = ANY(event_types)
        "#,
        legal_entity_id,
        event_type.trim(),
    )
    .fetch_all(pool)
    .await?;

    let payload_bytes =
        serde_json::to_vec(&payload).map_err(|e| DbError::Validation(e.to_string()))?;
    let event_id = Uuid::new_v4();
    let ts = Utc::now().timestamp();
    let mut created = Vec::with_capacity(subs.len());

    for sub in subs {
        let sub_id = sub.id;
        let ct = sub.signing_secret_ciphertext;
        let nonce_vec = sub.signing_secret_nonce;
        let max_attempts = sub.max_attempts;
        let nonce: [u8; 12] = nonce_vec
            .as_slice()
            .try_into()
            .map_err(|_| DbError::Validation("nonce secret webhook tidak valid".into()))?;
        let secret = telcore_core::SecretCipher::new(master_key.clone())
            .decrypt(
                &telcore_core::EncryptedPayload {
                    ciphertext: ct,
                    nonce,
                },
                b"telcore:webhook-secret",
            )
            .map_err(|e| DbError::Validation(e.to_string()))?;
        let signature = sign_outbound_webhook(secret.expose_secret(), ts, &payload_bytes);

        let row = sqlx::query_as!(
            WebhookDeliveryRecord,
            r#"
            INSERT INTO webhook_deliveries (
                subscription_id, event_type, event_id, timestamp_unix,
                payload, signature, status, max_attempts
            )
            VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7)
            RETURNING id, subscription_id, event_type, event_id, timestamp_unix,
                      payload, signature, status, attempts, max_attempts,
                      next_attempt_at, last_http_status, last_error, delivered_at, created_at
            "#,
            sub_id,
            event_type.trim(),
            event_id,
            ts,
            &payload,
            &signature,
            max_attempts,
        )
        .fetch_one(pool)
        .await?;

        created.push(row);
    }

    Ok(created)
}

pub async fn record_webhook_delivery_attempt(
    pool: &PgPool,
    delivery_id: Uuid,
    http_status: Option<i32>,
    error_message: Option<&str>,
) -> Result<WebhookDeliveryRecord, DbError> {
    let mut tx = pool.begin().await?;
    let cur = sqlx::query!(
        "SELECT attempts, max_attempts FROM webhook_deliveries WHERE id = $1 FOR UPDATE",
        delivery_id,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| DbError::Validation("webhook delivery tidak ditemukan".into()))?;

    let next_attempt = cur.attempts + 1;
    let max_attempts = cur.max_attempts;
    let succeeded = http_status
        .map(|s| (200..300).contains(&s))
        .unwrap_or(false);

    let (status, next_attempt_at, delivered_at) = if succeeded {
        ("delivered", Utc::now(), Some(Utc::now()))
    } else if let Some(backoff_secs) =
        compute_webhook_retry_backoff(next_attempt, max_attempts, 30, 3600)
    {
        (
            "retrying",
            Utc::now() + Duration::seconds(backoff_secs),
            None,
        )
    } else {
        ("failed", Utc::now(), None)
    };

    let row = sqlx::query_as!(
        WebhookDeliveryRecord,
        r#"
        UPDATE webhook_deliveries
        SET attempts = $2,
            status = $3,
            next_attempt_at = $4,
            last_http_status = $5,
            last_error = $6,
            delivered_at = $7,
            updated_at = NOW()
        WHERE id = $1
        RETURNING id, subscription_id, event_type, event_id, timestamp_unix,
                  payload, signature, status, attempts, max_attempts,
                  next_attempt_at, last_http_status, last_error, delivered_at, created_at
        "#,
        delivery_id,
        next_attempt,
        status,
        next_attempt_at,
        http_status,
        error_message,
        delivered_at,
    )
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(row)
}

pub async fn list_webhook_deliveries(
    pool: &PgPool,
    subscription_id: Uuid,
) -> Result<Vec<WebhookDeliveryRecord>, DbError> {
    let rows = sqlx::query_as!(
        WebhookDeliveryRecord,
        r#"
        SELECT id, subscription_id, event_type, event_id, timestamp_unix,
               payload, signature, status, attempts, max_attempts,
               next_attempt_at, last_http_status, last_error, delivered_at, created_at
        FROM webhook_deliveries
        WHERE subscription_id = $1
        ORDER BY created_at DESC
        "#,
        subscription_id,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}
