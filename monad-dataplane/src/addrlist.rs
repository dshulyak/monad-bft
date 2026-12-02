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

use std::{
    collections::HashSet,
    fmt::{Display, Formatter, Result},
    net::IpAddr,
    sync::{Arc, Mutex},
};

use monad_peer_discovery::peers_table::PeerTableReader;

#[derive(Debug, PartialEq)]
pub(crate) enum Status {
    Banned,
    Trusted,
    Unknown,
}

impl Display for Status {
    fn fmt(&self, f: &mut Formatter<'_>) -> Result {
        match self {
            Status::Banned => write!(f, "banned"),
            Status::Trusted => write!(f, "trusted"),
            Status::Unknown => write!(f, "unknown"),
        }
    }
}

pub(crate) struct Addrlist {
    trusted: Mutex<HashSet<IpAddr>>,
    peer_table: Arc<dyn PeerTableReader>,
}

impl Addrlist {
    #[cfg(test)]
    pub(crate) fn new() -> Self {
        use monad_peer_discovery::peers_table::PeersTable;

        Self::new_with_trusted(
            [].into_iter(),
            Arc::new(PeersTable::<()>::default().reader()),
        )
    }

    pub(crate) fn new_with_trusted(
        trusted: impl Iterator<Item = IpAddr>,
        peer_table: Arc<dyn PeerTableReader>,
    ) -> Self {
        Self {
            trusted: Mutex::new(trusted.collect()),
            peer_table,
        }
    }

    pub(crate) fn peer_table(&self) -> &Arc<dyn PeerTableReader> {
        &self.peer_table
    }

    pub(crate) fn add_trusted(&self, addr: &IpAddr) {
        self.trusted.lock().unwrap().insert(*addr);
    }

    pub(crate) fn remove_trusted(&self, addr: &IpAddr) {
        self.trusted.lock().unwrap().remove(addr);
    }

    pub(crate) fn update_trusted(
        &self,
        added: impl Iterator<Item = IpAddr>,
        removed: impl Iterator<Item = IpAddr>,
    ) {
        let mut trusted = self.trusted.lock().unwrap();
        for addr in removed {
            trusted.remove(&addr);
        }
        trusted.extend(added);
    }

    pub(crate) fn status(&self, addr: &IpAddr) -> Status {
        if self.peer_table.is_banned(*addr) {
            Status::Banned
        } else if self.trusted.lock().unwrap().contains(addr)
            || self.peer_table.is_prioritized_ip(*addr)
        {
            Status::Trusted
        } else {
            Status::Unknown
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, time::Duration};

    use monad_peer_discovery::peers_table::{BanHandle, PeersTable};
    use rstest::*;

    use super::*;

    #[fixture]
    fn addrlist() -> Addrlist {
        Addrlist::new()
    }

    #[fixture]
    fn with_bans() -> (Addrlist, BanHandle) {
        let table = PeersTable::with_ban_duration(Duration::ZERO);
        (
            Addrlist::new_with_trusted([].into_iter(), Arc::new(table.reader())),
            table.ban_handle(),
        )
    }

    #[fixture]
    fn ipv4_addr() -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
    }

    #[rstest]
    #[case::ipv4_banned(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)))]
    fn test_add_and_remove_banned(with_bans: (Addrlist, BanHandle), #[case] addr: IpAddr) {
        let (addrlist, bans) = with_bans;
        assert!(matches!(addrlist.status(&addr), Status::Unknown));

        bans.ban(addr);
        assert!(matches!(addrlist.status(&addr), Status::Banned));

        bans.unban(addr);
        assert!(matches!(addrlist.status(&addr), Status::Unknown));
    }

    #[rstest]
    #[case::ipv4_trusted(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1)))]
    fn test_add_and_remove_trusted(addrlist: Addrlist, #[case] addr: IpAddr) {
        assert!(matches!(addrlist.status(&addr), Status::Unknown));

        addrlist.add_trusted(&addr);
        assert!(matches!(addrlist.status(&addr), Status::Trusted));

        addrlist.remove_trusted(&addr);
        assert!(matches!(addrlist.status(&addr), Status::Unknown));
    }

    #[rstest]
    #[case::ipv4_precedence(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)))]
    fn test_banned_precedence_over_trusted(with_bans: (Addrlist, BanHandle), #[case] addr: IpAddr) {
        let (addrlist, bans) = with_bans;
        addrlist.add_trusted(&addr);
        bans.ban(addr);

        assert!(matches!(addrlist.status(&addr), Status::Banned));

        bans.unban(addr);
        assert!(matches!(addrlist.status(&addr), Status::Trusted));
    }

    #[rstest]
    #[case::unknown_ipv4(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))]
    fn test_status_unknown(addrlist: Addrlist, #[case] addr: IpAddr) {
        assert!(matches!(addrlist.status(&addr), Status::Unknown));
    }

    #[rstest]
    fn test_multiple_operations(with_bans: (Addrlist, BanHandle)) {
        let (addrlist, bans) = with_bans;
        let addr1 = IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1));
        let addr2 = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let addr3 = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));

        bans.ban(addr1);
        addrlist.add_trusted(&addr2);

        assert!(matches!(addrlist.status(&addr1), Status::Banned));
        assert!(matches!(addrlist.status(&addr2), Status::Trusted));
        assert!(matches!(addrlist.status(&addr3), Status::Unknown));

        bans.ban(addr2);
        assert!(matches!(addrlist.status(&addr2), Status::Banned));
    }

    #[rstest]
    fn test_remove_nonexistent_addresses(addrlist: Addrlist, ipv4_addr: IpAddr) {
        addrlist.remove_trusted(&ipv4_addr);

        assert!(matches!(addrlist.status(&ipv4_addr), Status::Unknown));
    }
}
