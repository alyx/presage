//! Offline validation of encrypted linked-device history archives.
//!
//! This experimental API is available with the `history` feature.

use libsignal_message_backup::{
    backup::{CompletedBackup, PartialBackup, Purpose, ValidateOnly},
    frame::{CursorFactory, FramesReader, VerifyHmac},
    key::MessageBackupKey,
    parse::VarintDelimitedReader,
    proto::backup::BackupInfo,
    unknown::VisitUnknownFieldsExt,
};
use libsignal_service::{libsignal_account_keys::BackupKey, protocol::Aci};
use protobuf::Message;

pub struct ArchiveLimits {
    pub encrypted_bytes: usize,
    pub frame_bytes: usize,
    /// Total decoded protobuf payload bytes, including the header.
    pub payload_bytes: usize,
    /// Maximum number of data frames after the header.
    pub frames: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ArchiveSummary {
    pub frames: usize,
    pub has_unknown_fields: bool,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ArchiveError {
    #[error("encrypted history archive exceeds the byte limit")]
    EncryptedSize,
    #[error("could not open or authenticate the encrypted history archive")]
    Authentication,
    #[error("invalid, truncated, or oversized history archive frame")]
    Frame,
    #[error("history archive exceeds the frame count limit")]
    FrameCount,
    #[error("unsupported history archive version {0}")]
    Version(u64),
    #[error("invalid or incomplete history archive contents")]
    Contents,
}

/// Validate an archive using the linked account's ACI and the key supplied during provisioning.
pub async fn validate_archive(
    archive: &[u8],
    aci: Aci,
    ephemeral_backup_key: &[u8; 32],
    limits: &ArchiveLimits,
) -> Result<ArchiveSummary, ArchiveError> {
    if archive.len() > limits.encrypted_bytes {
        return Err(ArchiveError::EncryptedSize);
    }

    let backup_key: BackupKey = BackupKey(*ephemeral_backup_key);
    let key = MessageBackupKey::derive(&backup_key, &backup_key.derive_backup_id(&aci), None);
    let reader = FramesReader::new(&key, CursorFactory::new(archive))
        .await
        .map_err(|_| ArchiveError::Authentication)?;
    let mut reader = VarintDelimitedReader::new(reader);
    let header = reader
        .read_next_with_max_len(limits.frame_bytes.min(limits.payload_bytes))
        .await
        .map_err(|_| ArchiveError::Frame)?
        .ok_or(ArchiveError::Contents)?;
    let mut remaining = limits.payload_bytes - header.len();
    let header = BackupInfo::parse_from_bytes(&header).map_err(|_| ArchiveError::Contents)?;
    if header.version != 1 {
        return Err(ArchiveError::Version(header.version));
    }

    let mut has_unknown_fields = !header.collect_unknown_fields().is_empty();
    let mut backup = PartialBackup::<ValidateOnly>::new_validator(header, Purpose::DeviceTransfer)
        .map_err(|_| ArchiveError::Contents)?;
    let mut frames = 0;
    while let Some(frame) = reader
        .read_next_with_max_len(limits.frame_bytes.min(remaining))
        .await
        .map_err(|_| ArchiveError::Frame)?
    {
        if frames == limits.frames {
            return Err(ArchiveError::FrameCount);
        }
        frames += 1;
        remaining -= frame.len();
        let unknown_fields = backup
            .parse_and_add_frame(&frame, |_| {})
            .map_err(|_| ArchiveError::Contents)?;
        has_unknown_fields |= !unknown_fields.is_empty();
    }

    reader
        .into_inner()
        .verify_hmac()
        .await
        .map_err(|_| ArchiveError::Authentication)?;
    CompletedBackup::try_from(backup).map_err(|_| ArchiveError::Contents)?;

    Ok(ArchiveSummary {
        frames,
        has_unknown_fields,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic fixture from Signal's libsignal v0.108.2, rust/message-backup/tests/res/test-cases/valid-encrypted/legacy-account.binproto.encrypted (AGPL-3.0-only).
    const ARCHIVE: &[u8] = include_bytes!("../tests/fixtures/legacy-account.binproto.encrypted");
    const ACI: Aci = Aci::from_uuid_bytes([0x11; 16]);
    const LIMITS: ArchiveLimits = ArchiveLimits {
        encrypted_bytes: 4096,
        frame_bytes: 1024,
        payload_bytes: 4096,
        frames: 10,
    };

    fn fixture_key() -> [u8; 32] {
        BackupKey::derive_from_account_entropy_pool(&"m".repeat(64).parse().unwrap()).0
    }

    #[tokio::test]
    async fn validates_a_signal_archive() {
        let limits = ArchiveLimits {
            encrypted_bytes: ARCHIVE.len(),
            frames: 3,
            ..LIMITS
        };
        assert_eq!(
            validate_archive(ARCHIVE, ACI, &fixture_key(), &limits).await,
            Ok(ArchiveSummary {
                frames: 3,
                has_unknown_fields: false,
            })
        );
    }

    #[tokio::test]
    async fn rejects_wrong_account_or_damaged_archive() {
        let key = fixture_key();
        let other_aci = Aci::from_uuid_bytes([0x22; 16]);
        assert_eq!(
            validate_archive(ARCHIVE, other_aci, &key, &LIMITS).await,
            Err(ArchiveError::Authentication)
        );

        let mut damaged = ARCHIVE.to_vec();
        damaged[32] ^= 1;
        for archive in [damaged.as_slice(), &ARCHIVE[..ARCHIVE.len() - 1]] {
            assert_eq!(
                validate_archive(archive, ACI, &key, &LIMITS).await,
                Err(ArchiveError::Authentication)
            );
        }
    }

    #[tokio::test]
    async fn enforces_archive_limits() {
        let key = fixture_key();
        for (limits, expected) in [
            (
                ArchiveLimits {
                    encrypted_bytes: 1,
                    ..LIMITS
                },
                ArchiveError::EncryptedSize,
            ),
            (
                ArchiveLimits {
                    frame_bytes: 1,
                    ..LIMITS
                },
                ArchiveError::Frame,
            ),
            (
                ArchiveLimits {
                    payload_bytes: 1,
                    ..LIMITS
                },
                ArchiveError::Frame,
            ),
            (
                ArchiveLimits {
                    frames: 2,
                    ..LIMITS
                },
                ArchiveError::FrameCount,
            ),
        ] {
            assert_eq!(
                validate_archive(ARCHIVE, ACI, &key, &limits).await,
                Err(expected)
            );
        }
    }
}
