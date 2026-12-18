use presage::libsignal_service::{content::Content, prelude::Uuid};
use sqlx::{query, query_as, query_scalar};

use crate::{SqliteStore, SqliteStoreError, data::SqlMessage};

pub(super) async fn keep(
    store: &SqliteStore,
    generation: &[u8; 32],
    content: &Content,
) -> Result<i64, SqliteStoreError> {
    if store.transaction_owner.is_none() {
        return Err(SqliteStoreError::InvalidTransaction);
    }
    let metadata = &content.metadata;
    let body = prost::Message::encode_to_vec(&content.body.clone().into_proto());
    let id = query_scalar(
        "INSERT INTO decrypted_contents (
            generation, ts, server_ts, sender_service_id, sender_device_id,
            destination_service_id, needs_receipt, unidentified_sender, content_body,
            was_plaintext, pni_verified, server_guid
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(generation.as_slice())
    .bind(metadata.client_timestamp.timestamp_millis())
    .bind(metadata.server_timestamp.timestamp_millis())
    .bind(metadata.sender.service_id_string())
    .bind(u8::from(metadata.sender_device))
    .bind(metadata.destination.service_id_string())
    .bind(metadata.needs_receipt)
    .bind(metadata.unidentified_sender)
    .bind(body)
    .bind(metadata.was_plaintext)
    .bind(metadata.pni_verified.map(|id| id.service_id_string()))
    .bind(metadata.server_guid)
    .fetch_one(&store.db)
    .await?;
    Ok(id)
}

#[derive(sqlx::FromRow)]
struct PendingContent {
    id: i64,
    server_guid: Option<Uuid>,
    #[sqlx(flatten)]
    message: SqlMessage,
}

pub(super) async fn load(
    store: &SqliteStore,
    generation: &[u8; 32],
) -> Result<Vec<(i64, Content)>, SqliteStoreError> {
    let rows: Vec<PendingContent> = query_as(
        "SELECT id, ts, server_ts, sender_service_id, sender_device_id, destination_service_id,
                needs_receipt, unidentified_sender, content_body, was_plaintext, pni_verified,
                server_guid
         FROM decrypted_contents WHERE generation = ? ORDER BY id",
    )
    .bind(generation.as_slice())
    .fetch_all(&store.db)
    .await?;
    rows.into_iter()
        .map(|row| {
            let mut content: Content = row.message.try_into()?;
            content.metadata.server_guid = row.server_guid;
            Ok((row.id, content))
        })
        .collect()
}

pub(super) async fn remove(
    store: &SqliteStore,
    generation: &[u8; 32],
    id: i64,
) -> Result<(), SqliteStoreError> {
    query("DELETE FROM decrypted_contents WHERE generation = ? AND id = ?")
        .bind(generation.as_slice())
        .bind(id)
        .execute(&store.db)
        .await?;
    Ok(())
}
