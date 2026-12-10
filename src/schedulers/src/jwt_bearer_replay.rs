use rauthy_common::utils::get_rand_between;
use rauthy_data::database::DB;
use rauthy_data::entity::jwt_bearer_issuers::JwtBearerReplay;
use std::time::Duration;
use tokio::time;
use tracing::{debug, error};

/// Drops RFC 7523 assertion `jti`s whose assertion has expired.
///
/// After `exp` the expiry check refuses a replay on its own, so the row has no job left. The
/// interval is short compared to the other cleanups because the default `max_lifetime` is 300
/// seconds: the table only ever has to hold the assertions of the last few minutes.
pub async fn cleanup_jwt_bearer_replay() {
    let mut interval = time::interval(Duration::from_secs(get_rand_between(590, 610)));

    loop {
        interval.tick().await;

        if !DB::hql().is_leader_cache() {
            debug!(
                "Running HA mode without being the leader - skipping cleanup_jwt_bearer_replay scheduler"
            );
            continue;
        }

        debug!("Running cleanup_jwt_bearer_replay scheduler");

        if let Err(err) = JwtBearerReplay::cleanup().await {
            error!("Error during cleanup_jwt_bearer_replay: {:?}", err);
        }

        // For some reason, the interval could `.tick()` multiple times,
        // if it finished too quickly.
        time::sleep(Duration::from_secs(3)).await;
    }
}
