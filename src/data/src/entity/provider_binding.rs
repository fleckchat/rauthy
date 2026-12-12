//! Atomic administrative provider binding. Never resolves a user by email.
use crate::database::DB;
use crate::entity::auth_providers::AuthProvider;
use crate::entity::users::User;
use hiqlite::macros::params;
use rauthy_common::is_hiqlite;
use rauthy_error::{ErrorResponse, ErrorResponseType};

// The existing UNIQUE(auth_provider_id, federation_uid) arbitrates concurrent
// claims by different users. The conditional update prevents reassignment of
// a target already bound to another tuple, including concurrent target writes.
const BIND_SQL: &str = "UPDATE users SET auth_provider_id = $1, federation_uid = $2 WHERE id = $3 AND enabled = true AND (user_expires IS NULL OR user_expires > $4) AND ((auth_provider_id IS NULL AND federation_uid IS NULL) OR (auth_provider_id = $1 AND federation_uid = $2))";

pub fn validate_subject(subject: &str) -> Result<(), ErrorResponse> {
    if subject.is_empty()
        || subject.len() > 255
        || subject.trim() != subject
        || subject.chars().any(char::is_control)
    {
        return Err(ErrorResponse::new(
            ErrorResponseType::BadRequest,
            "invalid immutable provider subject",
        ));
    }
    Ok(())
}

/// Bind only to an enabled registered provider whose exact issuer was checked
/// by the operator. This namespace confirmation prevents accidental provider-id
/// mixups during imports; it does not verify control of an upstream account.
pub async fn bind(
    user_id: &str,
    provider_id: &str,
    issuer: &str,
    subject: &str,
) -> Result<(), ErrorResponse> {
    validate_subject(subject)?;
    let provider = AuthProvider::find(provider_id).await?;
    provider.validate_enabled()?;
    if provider.issuer != issuer || provider.auto_link {
        return Err(ErrorResponse::new(
            ErrorResponseType::BadRequest,
            "provider issuer mismatch or email auto-link enabled",
        ));
    }
    let user = User::find(user_id.to_owned()).await?;
    user.check_enabled()?;
    user.check_expired()?;
    let now = chrono::Utc::now().timestamp();
    let affected = if is_hiqlite() {
        DB::hql()
            .execute(BIND_SQL, params!(provider_id, subject, user_id, now))
            .await
            .map_err(|error| binding_db_error(ErrorResponse::from(error)))?
    } else {
        DB::pg_execute(BIND_SQL, &[&provider_id, &subject, &user_id, &now])
            .await
            .map_err(binding_db_error)?
    };
    if affected != 1 {
        return Err(conflict());
    }
    User::invalidate_cache(user_id, &user.email).await?;
    Ok(())
}
fn binding_db_error(error: ErrorResponse) -> ErrorResponse {
    let ErrorResponse { error, .. } = error;
    if matches!(error, ErrorResponseType::BadRequest) {
        conflict()
    } else {
        ErrorResponse::new(
            ErrorResponseType::Database,
            "provider binding database operation failed",
        )
    }
}

fn conflict() -> ErrorResponse {
    ErrorResponse::new(
        ErrorResponseType::BadRequest,
        "provider binding conflicts with existing identity or target state",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concurrent_tuple_claims_have_exactly_one_winner() {
        let db = std::sync::Arc::new(std::sync::Mutex::new(
            hiqlite::rusqlite::Connection::open_in_memory().unwrap(),
        ));
        db.lock().unwrap().execute_batch("CREATE TABLE users(id TEXT PRIMARY KEY, enabled BOOLEAN, user_expires INTEGER, auth_provider_id TEXT, federation_uid TEXT, UNIQUE(auth_provider_id,federation_uid)); INSERT INTO users VALUES ('a',true,NULL,NULL,NULL),('b',true,NULL,NULL,NULL);").unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let handles: Vec<_> = ["a", "b"]
            .into_iter()
            .map(|id| {
                let db = db.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    db.lock()
                        .unwrap()
                        .execute(
                            BIND_SQL,
                            hiqlite::rusqlite::params!["provider", "subject", id, 100],
                        )
                        .is_ok()
                })
            })
            .collect();
        assert_eq!(
            handles
                .into_iter()
                .map(|h| h.join().unwrap())
                .filter(|won| *won)
                .count(),
            1
        );
    }

    #[test]
    fn database_outage_is_not_reported_as_identity_conflict() {
        let error = binding_db_error(ErrorResponse::new(
            ErrorResponseType::Database,
            "private driver detail",
        ));
        assert!(matches!(error.error, ErrorResponseType::Database));
        assert!(!error.message.contains("private"));
        let constraint = binding_db_error(ErrorResponse::new(
            ErrorResponseType::BadRequest,
            "private constraint detail",
        ));
        assert!(matches!(constraint.error, ErrorResponseType::BadRequest));
        assert!(!constraint.message.contains("private"));
    }

    #[test]
    fn immutable_subject_is_opaque_not_email_matched_or_normalized() {
        for subject in [
            "123456789",
            "opaque:Case-Sensitive",
            "fixture@not-an-email-key",
        ] {
            assert!(validate_subject(subject).is_ok());
        }
        for subject in ["", " leading", "trailing ", "line\nbreak"] {
            assert!(validate_subject(subject).is_err());
        }
        assert!(validate_subject(&"x".repeat(256)).is_err());
    }
    #[test]
    fn conditional_binding_never_reassigns_and_unique_tuple_is_authoritative() {
        let db = hiqlite::rusqlite::Connection::open_in_memory().unwrap();
        db.execute_batch("CREATE TABLE users(id TEXT PRIMARY KEY, enabled BOOLEAN, user_expires INTEGER, auth_provider_id TEXT, federation_uid TEXT, UNIQUE(auth_provider_id,federation_uid)); INSERT INTO users VALUES ('a',true,NULL,NULL,NULL),('b',true,NULL,NULL,NULL),('disabled',false,NULL,NULL,NULL);").unwrap();
        let bind = |user, subject| {
            db.execute(
                BIND_SQL,
                hiqlite::rusqlite::params!["provider", subject, user, 100],
            )
        };
        assert_eq!(bind("a", "subject").unwrap(), 1);
        assert_eq!(bind("a", "subject").unwrap(), 1);
        assert_eq!(bind("a", "different").unwrap(), 0);
        assert!(bind("b", "subject").is_err());
        assert_eq!(bind("disabled", "other").unwrap(), 0);
        assert_eq!(bind("missing", "other").unwrap(), 0);
        db.execute("INSERT INTO users VALUES ('expired',true,99,NULL,NULL)", [])
            .unwrap();
        assert_eq!(bind("expired", "other").unwrap(), 0);
    }
}
