use chrono::{DateTime, NaiveDate, Utc};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use telcore_core::{
    build_stock_opname_adjustment_journal, compute_stock_opname_variance,
    compute_vendor_lead_time_days, evaluate_reorder_point, evaluate_three_way_match,
    evaluate_warranty_status, normalize_serial_number, validate_rma_transition, RmaStatus,
    WarrantyStatus,
};
use uuid::Uuid;

use crate::DbError;

pub const REORDER_ALERT_OUTBOX_SUBJECT: &str = "telcore.platform.inventory.reorder_point_triggered";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitVendorBillInput {
    pub bill_number: String,
    pub purchase_order_id: Uuid,
    pub billed_qty: Decimal,
    pub billed_unit_cost: Decimal,
    pub price_tolerance_percent: Option<Decimal>,
    pub submitted_by: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorBillRecord {
    pub id: Uuid,
    pub bill_number: String,
    pub purchase_order_id: Uuid,
    pub vendor_name: String,
    pub po_ordered_qty: Decimal,
    pub gr_received_qty: Decimal,
    pub billed_qty: Decimal,
    pub po_unit_cost: Decimal,
    pub billed_unit_cost: Decimal,
    pub qty_variance: Decimal,
    pub unit_price_variance: Decimal,
    pub total_variance: Decimal,
    pub billed_total: Decimal,
    pub match_status: String,
    pub discrepancy_reasons: Vec<String>,
    pub reviewed_by: Option<Uuid>,
    pub reviewed_at: Option<DateTime<Utc>>,
    pub review_notes: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorPriceHistoryRecord {
    pub id: Uuid,
    pub vendor_name: String,
    pub item_id: Uuid,
    pub purchase_order_id: Uuid,
    pub unit_cost: Decimal,
    pub lead_time_days: i32,
    pub recorded_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterWarrantyInput {
    pub warranty_start_date: NaiveDate,
    pub warranty_end_date: NaiveDate,
    pub manufacturer_name: String,
    pub distributor_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceWarrantyRecord {
    pub device_id: Uuid,
    pub serial_number: String,
    pub warranty_start_date: Option<NaiveDate>,
    pub warranty_end_date: Option<NaiveDate>,
    pub manufacturer_name: Option<String>,
    pub distributor_name: Option<String>,
    pub warranty_status: WarrantyStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateRmaTicketInput {
    pub serialized_device_id: Uuid,
    pub distributor_name: Option<String>,
    pub fault_description: String,
    pub created_by: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitionRmaInput {
    pub to_status: String,
    pub replacement_serial_number: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RmaTicketRecord {
    pub id: Uuid,
    pub rma_number: String,
    pub serialized_device_id: Uuid,
    pub distributor_name: String,
    pub fault_description: String,
    pub warranty_status: String,
    pub status: String,
    pub replacement_device_id: Option<Uuid>,
    pub replacement_serial_number: Option<String>,
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertReorderPolicyInput {
    pub warehouse_id: Uuid,
    pub item_id: Uuid,
    pub min_stock_qty: Decimal,
    pub reorder_qty: Decimal,
    pub notify_channel: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReorderAlertRecord {
    pub id: Uuid,
    pub warehouse_id: Uuid,
    pub item_id: Uuid,
    pub item_sku: String,
    pub item_name: String,
    pub warehouse_code: String,
    pub current_qty: Decimal,
    pub min_stock_qty: Decimal,
    pub shortage_qty: Decimal,
    pub suggested_reorder_qty: Decimal,
    pub status: String,
    pub outbox_subject: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StockOpnameScanLineInput {
    pub item_id: Uuid,
    pub scanned_barcodes: Vec<String>,
    pub counted_qty: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FinalizeStockOpnameInput {
    pub warehouse_id: Uuid,
    pub notes: Option<String>,
    pub performed_by: Option<Uuid>,
    pub lines: Vec<StockOpnameScanLineInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StockOpnameLineRecord {
    pub id: Uuid,
    pub item_id: Uuid,
    pub scanned_barcodes: Vec<String>,
    pub system_qty: Decimal,
    pub counted_qty: Decimal,
    pub variance_qty: Decimal,
    pub unit_cost: Decimal,
    pub variance_value: Decimal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StockOpnameSessionRecord {
    pub id: Uuid,
    pub opname_number: String,
    pub warehouse_id: Uuid,
    pub status: String,
    pub notes: Option<String>,
    pub journal_entry_id: Option<Uuid>,
    pub total_variance_value: Decimal,
    pub lines: Vec<StockOpnameLineRecord>,
    pub created_at: DateTime<Utc>,
}

/// Submits a Vendor Bill and runs automatic 3-Way Matching (PO vs Goods Receipt vs Vendor Bill).
/// Also records vendor price & lead time history.
pub async fn submit_vendor_bill_and_three_way_match(
    pool: &PgPool,
    input: SubmitVendorBillInput,
) -> Result<VendorBillRecord, DbError> {
    let bill_no = input.bill_number.trim();
    if bill_no.is_empty() {
        return Err(DbError::Validation("bill_number wajib diisi".to_string()));
    }

    let po_row = sqlx::query!(
        r#"
        SELECT id, vendor_name, item_id, ordered_qty, unit_cost, created_at
        FROM purchase_orders
        WHERE id = $1
        "#,
        input.purchase_order_id,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DbError::Validation("purchase_order tidak ditemukan".to_string()))?;

    let vendor_name = po_row.vendor_name;
    let item_id = po_row.item_id;
    let po_ordered_qty = po_row.ordered_qty;
    let po_unit_cost = po_row.unit_cost;
    let po_created_at = po_row.created_at;

    let gr_agg = sqlx::query!(
        r#"
        SELECT COALESCE(SUM(received_qty), 0::numeric(18,4)) AS "total_received!",
               MAX(created_at) AS latest_gr_at
        FROM goods_receipts
        WHERE purchase_order_id = $1
        "#,
        input.purchase_order_id,
    )
    .fetch_one(pool)
    .await?;

    let gr_received_qty = gr_agg.total_received;
    let latest_gr_at = gr_agg.latest_gr_at;

    let tolerance = input.price_tolerance_percent.unwrap_or(Decimal::ZERO);
    let match_res = evaluate_three_way_match(
        po_ordered_qty,
        gr_received_qty,
        input.billed_qty,
        po_unit_cost,
        input.billed_unit_cost,
        tolerance,
    )
    .map_err(|e| DbError::Validation(e.to_string()))?;

    let billed_total = (input.billed_qty * input.billed_unit_cost).round_dp(4);
    let reasons_json = serde_json::to_value(&match_res.discrepancy_reasons)
        .map_err(|e| DbError::Validation(e.to_string()))?;

    let mut tx = pool.begin().await?;
    let row = sqlx::query!(
        r#"
        INSERT INTO vendor_bills (
            bill_number, purchase_order_id, vendor_name,
            po_ordered_qty, gr_received_qty, billed_qty,
            po_unit_cost, billed_unit_cost,
            qty_variance, unit_price_variance, total_variance, billed_total,
            match_status, discrepancy_reasons, submitted_by
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
        RETURNING id, bill_number, purchase_order_id, vendor_name,
                  po_ordered_qty, gr_received_qty, billed_qty,
                  po_unit_cost, billed_unit_cost,
                  qty_variance, unit_price_variance, total_variance, billed_total,
                  match_status, discrepancy_reasons, reviewed_by, reviewed_at,
                  review_notes, created_at
        "#,
        bill_no,
        input.purchase_order_id,
        &vendor_name,
        po_ordered_qty,
        gr_received_qty,
        input.billed_qty,
        po_unit_cost,
        input.billed_unit_cost,
        match_res.qty_variance,
        match_res.unit_price_variance,
        match_res.total_variance,
        billed_total,
        match_res.status.as_str(),
        reasons_json,
        input.submitted_by,
    )
    .fetch_one(&mut *tx)
    .await?;

    let lead_time_days = latest_gr_at
        .map(|gr_at| compute_vendor_lead_time_days(po_created_at, gr_at))
        .unwrap_or(0);

    sqlx::query!(
        r#"
        INSERT INTO vendor_price_history (vendor_name, item_id, purchase_order_id, unit_cost, lead_time_days)
        VALUES ($1, $2, $3, $4, $5)
        "#,
        &vendor_name,
        item_id,
        input.purchase_order_id,
        input.billed_unit_cost,
        lead_time_days,
    )
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;

    let discrepancy_reasons: Vec<String> =
        serde_json::from_value(row.discrepancy_reasons).unwrap_or_default();
    Ok(VendorBillRecord {
        id: row.id,
        bill_number: row.bill_number,
        purchase_order_id: row.purchase_order_id,
        vendor_name: row.vendor_name,
        po_ordered_qty: row.po_ordered_qty,
        gr_received_qty: row.gr_received_qty,
        billed_qty: row.billed_qty,
        po_unit_cost: row.po_unit_cost,
        billed_unit_cost: row.billed_unit_cost,
        qty_variance: row.qty_variance,
        unit_price_variance: row.unit_price_variance,
        total_variance: row.total_variance,
        billed_total: row.billed_total,
        match_status: row.match_status,
        discrepancy_reasons,
        reviewed_by: row.reviewed_by,
        reviewed_at: row.reviewed_at,
        review_notes: row.review_notes,
        created_at: row.created_at,
    })
}

/// Approves or rejects a Vendor Bill (typically one flagged `needs_review` by 3-way matching).
pub async fn review_vendor_bill(
    pool: &PgPool,
    bill_id: Uuid,
    approve: bool,
    reviewer_id: Option<Uuid>,
    review_notes: Option<&str>,
) -> Result<VendorBillRecord, DbError> {
    let target_status = if approve {
        "approved_for_payment"
    } else {
        "rejected"
    };

    let row = sqlx::query!(
        r#"
        UPDATE vendor_bills
        SET match_status = $2,
            reviewed_by = $3,
            reviewed_at = NOW(),
            review_notes = $4,
            updated_at = NOW()
        WHERE id = $1
        RETURNING id, bill_number, purchase_order_id, vendor_name,
                  po_ordered_qty, gr_received_qty, billed_qty,
                  po_unit_cost, billed_unit_cost,
                  qty_variance, unit_price_variance, total_variance, billed_total,
                  match_status, discrepancy_reasons, reviewed_by, reviewed_at,
                  review_notes, created_at
        "#,
        bill_id,
        target_status,
        reviewer_id,
        review_notes,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DbError::Validation("vendor_bill tidak ditemukan".to_string()))?;

    let discrepancy_reasons: Vec<String> =
        serde_json::from_value(row.discrepancy_reasons).unwrap_or_default();
    Ok(VendorBillRecord {
        id: row.id,
        bill_number: row.bill_number,
        purchase_order_id: row.purchase_order_id,
        vendor_name: row.vendor_name,
        po_ordered_qty: row.po_ordered_qty,
        gr_received_qty: row.gr_received_qty,
        billed_qty: row.billed_qty,
        po_unit_cost: row.po_unit_cost,
        billed_unit_cost: row.billed_unit_cost,
        qty_variance: row.qty_variance,
        unit_price_variance: row.unit_price_variance,
        total_variance: row.total_variance,
        billed_total: row.billed_total,
        match_status: row.match_status,
        discrepancy_reasons,
        reviewed_by: row.reviewed_by,
        reviewed_at: row.reviewed_at,
        review_notes: row.review_notes,
        created_at: row.created_at,
    })
}

/// Lists vendor price & lead time history, optionally filtered by `item_id` or `vendor_name`.
pub async fn list_vendor_price_history(
    pool: &PgPool,
    item_id: Option<Uuid>,
    vendor_name: Option<&str>,
) -> Result<Vec<VendorPriceHistoryRecord>, DbError> {
    let rows = sqlx::query_as!(
        VendorPriceHistoryRecord,
        r#"
        SELECT id, vendor_name, item_id, purchase_order_id, unit_cost, lead_time_days, recorded_at
        FROM vendor_price_history
        WHERE ($1::uuid IS NULL OR item_id = $1)
          AND ($2::text IS NULL OR LOWER(vendor_name) = LOWER($2))
        ORDER BY recorded_at DESC
        "#,
        item_id,
        vendor_name,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

/// Registers manufacturer warranty metadata for a serialized device (per SN).
pub async fn register_device_warranty(
    pool: &PgPool,
    device_id: Uuid,
    input: RegisterWarrantyInput,
) -> Result<DeviceWarrantyRecord, DbError> {
    if input.warranty_end_date < input.warranty_start_date {
        return Err(DbError::Validation(
            "warranty_end_date harus >= warranty_start_date".to_string(),
        ));
    }

    let row = sqlx::query!(
        r#"
        UPDATE serialized_devices
        SET warranty_start_date = $2,
            warranty_end_date = $3,
            manufacturer_name = $4,
            distributor_name = $5,
            updated_at = NOW()
        WHERE id = $1
        RETURNING id, serial_number, warranty_start_date, warranty_end_date,
                  manufacturer_name, distributor_name
        "#,
        device_id,
        input.warranty_start_date,
        input.warranty_end_date,
        input.manufacturer_name.trim(),
        input.distributor_name.trim(),
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DbError::Validation("perangkat serialized tidak ditemukan".to_string()))?;

    let end_date = row.warranty_end_date;
    let warranty_status = evaluate_warranty_status(end_date, Utc::now().date_naive());

    Ok(DeviceWarrantyRecord {
        device_id: row.id,
        serial_number: row.serial_number,
        warranty_start_date: row.warranty_start_date,
        warranty_end_date: end_date,
        manufacturer_name: row.manufacturer_name,
        distributor_name: row.distributor_name,
        warranty_status,
    })
}

/// Creates a distributor RMA ticket for a serialized device, capturing its current warranty status.
pub async fn create_rma_ticket(
    pool: &PgPool,
    input: CreateRmaTicketInput,
) -> Result<RmaTicketRecord, DbError> {
    let fault = input.fault_description.trim();
    if fault.is_empty() {
        return Err(DbError::Validation(
            "fault_description wajib diisi".to_string(),
        ));
    }

    let dev_row = sqlx::query!(
        "SELECT id, warranty_end_date, distributor_name FROM serialized_devices WHERE id = $1",
        input.serialized_device_id,
    )
    .fetch_optional(pool)
    .await?
    .ok_or_else(|| DbError::Validation("perangkat serialized tidak ditemukan".to_string()))?;

    let end_date = dev_row.warranty_end_date;
    let dev_dist = dev_row.distributor_name;
    let distributor = input
        .distributor_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(dev_dist)
        .ok_or_else(|| DbError::Validation("distributor_name wajib diisi".to_string()))?;

    let w_status = match evaluate_warranty_status(end_date, Utc::now().date_naive()) {
        WarrantyStatus::Active => "active",
        WarrantyStatus::Expired => "expired",
        WarrantyStatus::Unregistered => "unregistered",
    };

    let rma_number = format!(
        "RMA-{}",
        Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase()
    );

    let mut tx = pool.begin().await?;
    sqlx::query!(
        "UPDATE serialized_devices SET status = 'rma', updated_at = NOW() WHERE id = $1",
        input.serialized_device_id,
    )
    .execute(&mut *tx)
    .await?;

    let row = sqlx::query_as!(
        RmaTicketRecord,
        r#"
        INSERT INTO rma_tickets (
            rma_number, serialized_device_id, distributor_name,
            fault_description, warranty_status, status, created_by
        )
        VALUES ($1, $2, $3, $4, $5, 'requested', $6)
        RETURNING id, rma_number, serialized_device_id, distributor_name,
                  fault_description, warranty_status, status,
                  replacement_device_id, replacement_serial_number, notes, created_at
        "#,
        &rma_number,
        input.serialized_device_id,
        &distributor,
        fault,
        w_status,
        input.created_by,
    )
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(row)
}

/// Transitions an RMA ticket across its distributor lifecycle.
/// When transitioning to `replacement_received` with a `replacement_serial_number`,
/// registers the replacement device in `serialized_devices` inside the same warehouse.
pub async fn transition_rma_ticket(
    pool: &PgPool,
    rma_id: Uuid,
    input: TransitionRmaInput,
) -> Result<RmaTicketRecord, DbError> {
    let to_status =
        RmaStatus::parse(&input.to_status).map_err(|e| DbError::Validation(e.to_string()))?;

    let mut tx = pool.begin().await?;
    let current = sqlx::query!(
        r#"
        SELECT r.id, r.serialized_device_id, r.status,
               d.item_id, d.current_warehouse_id, d.warranty_start_date,
               d.warranty_end_date, d.manufacturer_name, d.distributor_name
        FROM rma_tickets r
        JOIN serialized_devices d ON d.id = r.serialized_device_id
        WHERE r.id = $1
        FOR UPDATE OF r
        "#,
        rma_id,
    )
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| DbError::Validation("tiket RMA tidak ditemukan".to_string()))?;

    let from_str = current.status;
    let from_status =
        RmaStatus::parse(&from_str).map_err(|e| DbError::Validation(e.to_string()))?;
    validate_rma_transition(from_status, to_status)
        .map_err(|e| DbError::Conflict(e.to_string()))?;

    let mut replacement_device_id: Option<Uuid> = None;
    let mut normalized_replacement_sn: Option<String> = None;

    if to_status == RmaStatus::ReplacementReceived {
        if let Some(raw_sn) = input.replacement_serial_number.as_deref() {
            let norm_sn =
                normalize_serial_number(raw_sn).map_err(|e| DbError::Validation(e.to_string()))?;
            let item_id = current.item_id;
            let wh_id = current.current_warehouse_id;
            let w_start = current.warranty_start_date;
            let w_end = current.warranty_end_date;
            let mfr = current.manufacturer_name;
            let dist = current.distributor_name;

            let new_dev_id: Uuid = sqlx::query_scalar!(
                r#"
                INSERT INTO serialized_devices (
                    item_id, serial_number, status, current_warehouse_id,
                    warranty_start_date, warranty_end_date, manufacturer_name, distributor_name
                )
                VALUES ($1, $2, 'in_warehouse', $3, $4, $5, $6, $7)
                RETURNING id
                "#,
                item_id,
                &norm_sn,
                wh_id,
                w_start,
                w_end,
                mfr,
                dist,
            )
            .fetch_one(&mut *tx)
            .await?;

            replacement_device_id = Some(new_dev_id);
            normalized_replacement_sn = Some(norm_sn);
        }
    }

    let row = sqlx::query_as!(
        RmaTicketRecord,
        r#"
        UPDATE rma_tickets
        SET status = $2::text,
            replacement_device_id = COALESCE($3, replacement_device_id),
            replacement_serial_number = COALESCE($4, replacement_serial_number),
            notes = COALESCE($5, notes),
            shipped_at = CASE WHEN $2::text = 'shipped_to_distributor' THEN NOW() ELSE shipped_at END,
            received_at = CASE WHEN $2::text = 'replacement_received' THEN NOW() ELSE received_at END,
            closed_at = CASE WHEN $2::text = 'closed' THEN NOW() ELSE closed_at END,
            updated_at = NOW()
        WHERE id = $1
        RETURNING id, rma_number, serialized_device_id, distributor_name,
                  fault_description, warranty_status, status,
                  replacement_device_id, replacement_serial_number, notes, created_at
        "#,
        rma_id,
        to_status.as_str(),
        replacement_device_id,
        normalized_replacement_sn,
        input.notes.as_deref(),
    )
    .fetch_one(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(row)
}

/// Upserts a minimum stock reorder policy for a `(warehouse_id, item_id)` pair.
pub async fn upsert_reorder_policy(
    pool: &PgPool,
    input: UpsertReorderPolicyInput,
) -> Result<(), DbError> {
    if input.min_stock_qty <= Decimal::ZERO || input.reorder_qty <= Decimal::ZERO {
        return Err(DbError::Validation(
            "min_stock_qty dan reorder_qty harus > 0".to_string(),
        ));
    }

    let notify_channel = input
        .notify_channel
        .as_deref()
        .unwrap_or("procurement_queue");
    sqlx::query!(
        r#"
        INSERT INTO inventory_reorder_policies (
            warehouse_id, item_id, min_stock_qty, reorder_qty, notify_channel, is_active, updated_at
        )
        VALUES ($1, $2, $3, $4, $5, TRUE, NOW())
        ON CONFLICT (warehouse_id, item_id)
        DO UPDATE SET
            min_stock_qty = EXCLUDED.min_stock_qty,
            reorder_qty = EXCLUDED.reorder_qty,
            notify_channel = EXCLUDED.notify_channel,
            is_active = TRUE,
            updated_at = NOW()
        "#,
        input.warehouse_id,
        input.item_id,
        input.min_stock_qty,
        input.reorder_qty,
        notify_channel,
    )
    .execute(pool)
    .await?;

    Ok(())
}

/// Evaluates all active reorder policies against live warehouse balances, creates open alerts
/// for items below minimum stock, and enqueues NATS outbox notifications for the procurement team.
pub async fn evaluate_and_dispatch_reorder_alerts(
    pool: &PgPool,
    trace_id: &str,
) -> Result<Vec<ReorderAlertRecord>, DbError> {
    let policies = sqlx::query!(
        r#"
        SELECT p.warehouse_id,
               p.item_id,
               p.min_stock_qty,
               p.reorder_qty,
               w.code AS warehouse_code,
               i.sku AS item_sku,
               i.name AS item_name,
               i.item_kind,
               COALESCE(b.quantity_on_hand, 0::numeric(18,4)) AS "balance_qty!",
               (
                   SELECT COUNT(*)::numeric(18,4)
                   FROM serialized_devices sd
                   WHERE sd.item_id = p.item_id
                     AND sd.current_warehouse_id = p.warehouse_id
                     AND sd.status = 'in_warehouse'
               ) AS "serialized_qty!"
        FROM inventory_reorder_policies p
        JOIN inventory_warehouses w ON w.id = p.warehouse_id
        JOIN inventory_items i ON i.id = p.item_id
        LEFT JOIN inventory_balances b
            ON b.warehouse_id = p.warehouse_id AND b.item_id = p.item_id
        WHERE p.is_active = TRUE
        "#,
    )
    .fetch_all(pool)
    .await?;

    let mut triggered = Vec::new();
    let mut tx = pool.begin().await?;

    for row in policies {
        let warehouse_id = row.warehouse_id;
        let item_id = row.item_id;
        let min_stock_qty = row.min_stock_qty;
        let reorder_qty = row.reorder_qty;
        let item_kind = row.item_kind;
        let current_qty: Decimal = if item_kind == "serialized" {
            row.serialized_qty.max(row.balance_qty)
        } else {
            row.balance_qty
        };

        let proposal = evaluate_reorder_point(current_qty, min_stock_qty, reorder_qty)
            .map_err(|e| DbError::Validation(e.to_string()))?;

        if let Some(prop) = proposal {
            let existing_open: Option<Uuid> = sqlx::query_scalar!(
                r#"
                SELECT id FROM inventory_reorder_alerts
                WHERE warehouse_id = $1 AND item_id = $2 AND status = 'open'
                LIMIT 1
                "#,
                warehouse_id,
                item_id,
            )
            .fetch_optional(&mut *tx)
            .await?;

            if existing_open.is_some() {
                continue;
            }

            let alert_row = sqlx::query!(
                r#"
                INSERT INTO inventory_reorder_alerts (
                    warehouse_id, item_id, current_qty, min_stock_qty,
                    shortage_qty, suggested_reorder_qty, status, outbox_subject
                )
                VALUES ($1, $2, $3, $4, $5, $6, 'open', $7)
                RETURNING id, created_at
                "#,
                warehouse_id,
                item_id,
                prop.current_qty,
                prop.min_stock_qty,
                prop.shortage_qty,
                prop.suggested_reorder_qty,
                REORDER_ALERT_OUTBOX_SUBJECT,
            )
            .fetch_one(&mut *tx)
            .await?;

            let alert_id = alert_row.id;
            let warehouse_code = row.warehouse_code;
            let item_sku = row.item_sku;
            let item_name = row.item_name;

            let payload = serde_json::json!({
                "alert_id": alert_id,
                "warehouse_id": warehouse_id,
                "warehouse_code": warehouse_code,
                "item_id": item_id,
                "item_sku": item_sku,
                "item_name": item_name,
                "current_qty": prop.current_qty,
                "min_stock_qty": prop.min_stock_qty,
                "shortage_qty": prop.shortage_qty,
                "suggested_reorder_qty": prop.suggested_reorder_qty,
                "target_team": "procurement",
            });

            sqlx::query!(
                r#"
                INSERT INTO outbox_events (
                    aggregate_type, aggregate_id, event_type, subject,
                    trace_id, payload, max_attempts
                )
                VALUES ($1, $2, $3, $4, $5, $6, 5)
                "#,
                "inventory_reorder_alert",
                alert_id.to_string(),
                "reorder_point_triggered",
                REORDER_ALERT_OUTBOX_SUBJECT,
                trace_id,
                payload,
            )
            .execute(&mut *tx)
            .await?;

            triggered.push(ReorderAlertRecord {
                id: alert_id,
                warehouse_id,
                item_id,
                item_sku,
                item_name,
                warehouse_code,
                current_qty: prop.current_qty,
                min_stock_qty: prop.min_stock_qty,
                shortage_qty: prop.shortage_qty,
                suggested_reorder_qty: prop.suggested_reorder_qty,
                status: "open".to_string(),
                outbox_subject: REORDER_ALERT_OUTBOX_SUBJECT.to_string(),
                created_at: alert_row.created_at,
            });
        }
    }

    tx.commit().await?;
    Ok(triggered)
}

/// Lists reorder point alerts (optionally filtered by status).
pub async fn list_reorder_alerts(
    pool: &PgPool,
    status: Option<&str>,
) -> Result<Vec<ReorderAlertRecord>, DbError> {
    let rows = sqlx::query_as!(
        ReorderAlertRecord,
        r#"
        SELECT a.id, a.warehouse_id, a.item_id, i.sku AS item_sku, i.name AS item_name,
               w.code AS warehouse_code, a.current_qty, a.min_stock_qty,
               a.shortage_qty, a.suggested_reorder_qty, a.status,
               a.outbox_subject, a.created_at
        FROM inventory_reorder_alerts a
        JOIN inventory_items i ON i.id = a.item_id
        JOIN inventory_warehouses w ON w.id = a.warehouse_id
        WHERE ($1::text IS NULL OR a.status = $1)
        ORDER BY a.created_at DESC
        "#,
        status,
    )
    .fetch_all(pool)
    .await?;

    Ok(rows)
}

/// Executes a barcode-scanned Stock Opname session, updates warehouse balances to the counted
/// quantities, and posts a balanced double-entry adjustment journal (`1130` <-> `5130`) when non-zero.
pub async fn finalize_barcode_stock_opname(
    pool: &PgPool,
    input: FinalizeStockOpnameInput,
) -> Result<StockOpnameSessionRecord, DbError> {
    if input.lines.is_empty() {
        return Err(DbError::Validation(
            "minimal 1 baris item opname wajib diisi".to_string(),
        ));
    }

    let opname_number = format!(
        "OPN-{}",
        Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase()
    );

    let mut tx = pool.begin().await?;
    let session_row = sqlx::query!(
        r#"
        INSERT INTO stock_opname_sessions (opname_number, warehouse_id, status, notes, performed_by)
        VALUES ($1, $2, 'finalized', $3, $4)
        RETURNING id, created_at
        "#,
        &opname_number,
        input.warehouse_id,
        input.notes.as_deref(),
        input.performed_by,
    )
    .fetch_one(&mut *tx)
    .await?;

    let session_id = session_row.id;
    let created_at = session_row.created_at;

    let mut total_variance_value = Decimal::ZERO;
    let mut recorded_lines = Vec::with_capacity(input.lines.len());

    for line in input.lines {
        let item_cost: Decimal = sqlx::query_scalar!(
            "SELECT standard_unit_cost FROM inventory_items WHERE id = $1",
            line.item_id,
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| DbError::Validation("item opname tidak ditemukan".to_string()))?;

        let system_qty: Decimal = sqlx::query_scalar!(
            r#"
            SELECT COALESCE(quantity_on_hand, 0::numeric(18,4)) AS "qty!"
            FROM inventory_balances
            WHERE warehouse_id = $1 AND item_id = $2
            "#,
            input.warehouse_id,
            line.item_id,
        )
        .fetch_optional(&mut *tx)
        .await?
        .unwrap_or(Decimal::ZERO);

        let var = compute_stock_opname_variance(system_qty, line.counted_qty, item_cost)
            .map_err(|e| DbError::Validation(e.to_string()))?;

        total_variance_value += var.variance_value;

        let barcodes_json = serde_json::to_value(&line.scanned_barcodes)
            .map_err(|e| DbError::Validation(e.to_string()))?;

        let line_id: Uuid = sqlx::query_scalar!(
            r#"
            INSERT INTO stock_opname_lines (
                session_id, item_id, scanned_barcodes, system_qty,
                counted_qty, variance_qty, unit_cost, variance_value
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            RETURNING id
            "#,
            session_id,
            line.item_id,
            barcodes_json,
            var.system_qty,
            var.counted_qty,
            var.variance_qty,
            item_cost,
            var.variance_value,
        )
        .fetch_one(&mut *tx)
        .await?;

        sqlx::query!(
            r#"
            INSERT INTO inventory_balances (warehouse_id, item_id, quantity_on_hand, updated_at)
            VALUES ($1, $2, $3, NOW())
            ON CONFLICT (warehouse_id, item_id)
            DO UPDATE SET quantity_on_hand = EXCLUDED.quantity_on_hand, updated_at = NOW()
            "#,
            input.warehouse_id,
            line.item_id,
            var.counted_qty,
        )
        .execute(&mut *tx)
        .await?;

        recorded_lines.push(StockOpnameLineRecord {
            id: line_id,
            item_id: line.item_id,
            scanned_barcodes: line.scanned_barcodes,
            system_qty: var.system_qty,
            counted_qty: var.counted_qty,
            variance_qty: var.variance_qty,
            unit_cost: item_cost,
            variance_value: var.variance_value,
        });
    }

    let summary_var = telcore_core::StockOpnameVariance {
        system_qty: Decimal::ZERO,
        counted_qty: Decimal::ZERO,
        variance_qty: Decimal::ZERO,
        variance_value: total_variance_value,
    };

    let mut journal_entry_id = None;
    if let Some(draft) = build_stock_opname_adjustment_journal(
        session_id,
        Utc::now().date_naive(),
        &format!("Penyesuaian Stock Opname {opname_number}"),
        &summary_var,
    )
    .map_err(|e| DbError::Validation(e.to_string()))?
    {
        let total_debit: Decimal = draft.lines.iter().map(|l| l.debit).sum();
        let entry_number = format!(
            "JRN-OPN-{}",
            Uuid::new_v4().simple().to_string()[..8].to_ascii_uppercase()
        );
        let jid: Uuid = sqlx::query_scalar!(
            r#"
            INSERT INTO journal_entries (
                entry_number, entry_date, reference_type, reference_id,
                currency, description, total_debit, total_credit, idempotency_key
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $7, $8)
            RETURNING id
            "#,
            &entry_number,
            draft.entry_date,
            draft.reference_type.as_str(),
            draft.reference_id,
            &draft.currency,
            &draft.description,
            total_debit,
            &draft.idempotency_key,
        )
        .fetch_one(&mut *tx)
        .await?;

        for jl in &draft.lines {
            sqlx::query!(
                r#"
                INSERT INTO journal_entry_lines (journal_entry_id, account_code, debit, credit, memo)
                VALUES ($1, $2, $3, $4, $5)
                "#,
                jid,
                &jl.account_code,
                jl.debit,
                jl.credit,
                &jl.memo,
            )
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query!(
            "UPDATE stock_opname_sessions SET journal_entry_id = $2 WHERE id = $1",
            session_id,
            jid,
        )
        .execute(&mut *tx)
        .await?;

        journal_entry_id = Some(jid);
    }

    tx.commit().await?;

    Ok(StockOpnameSessionRecord {
        id: session_id,
        opname_number,
        warehouse_id: input.warehouse_id,
        status: "finalized".to_string(),
        notes: input.notes,
        journal_entry_id,
        total_variance_value,
        lines: recorded_lines,
        created_at,
    })
}
