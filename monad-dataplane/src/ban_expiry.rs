// Copyright (C) 2025 Category Labs, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

use std::{future::pending, sync::Arc};

use monad_peer_discovery::peers_table::{BanHandle, PeerTableReader};
use monoio::{select, time::sleep_until};
use tokio::sync::broadcast::error::RecvError;

pub(crate) async fn task(table: Arc<dyn PeerTableReader>, bans: BanHandle) {
    let mut updates = table.subscribe_ban_changes();
    loop {
        let next_expiry = bans.next_expiry();
        select! {
            result = updates.recv() => match result {
                Err(RecvError::Lagged(_)) => updates = table.subscribe_ban_changes(),
                Err(RecvError::Closed) => return,
                Ok(_) => {}
            },
            _ = async {
                if let Some((deadline, _)) = next_expiry {
                    sleep_until(deadline.into()).await;
                } else {
                    pending::<()>().await;
                }
            } => {
                if let Some((_, ip)) = next_expiry {
                    bans.unban(ip);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use monad_peer_discovery::peers_table::{BanChange, PeersTable};
    use monoio::{spawn, time::timeout};

    use super::*;

    #[monoio::test(enable_timer = true)]
    async fn expires_bans_after_a_notification() {
        let table = PeersTable::with_ban_duration(Duration::from_millis(20));
        let bans = table.ban_handle();
        let reader = Arc::new(table.reader());
        let ip = Ipv4Addr::LOCALHOST.into();
        let mut changes = reader.subscribe_ban_changes();
        spawn(task(reader.clone(), bans.clone()));
        bans.ban(ip);

        assert!(reader.is_banned(ip));
        assert_eq!(changes.recv().await, Ok(BanChange::Banned(ip)));
        assert_eq!(
            timeout(Duration::from_secs(2), changes.recv())
                .await
                .unwrap(),
            Ok(BanChange::Unbanned(ip)),
        );
        assert!(!reader.is_banned(ip));
    }
}
