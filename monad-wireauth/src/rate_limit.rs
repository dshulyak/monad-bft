// Copyright (C) 2026 Category Labs, Ltd.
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

use std::time::Duration;

pub(crate) struct Gcra {
    rate: u128,
    token_cost: u128,
    burst_tolerance: u128,
}

impl Gcra {
    pub(crate) fn new(rate: u64, period: Duration, burst: u64) -> Self {
        let token_cost = period.as_nanos();
        Self {
            rate: u128::from(rate),
            token_cost,
            burst_tolerance: token_cost.saturating_mul(u128::from(burst.saturating_sub(1))),
        }
    }

    pub(crate) fn next_arrival(&self, arrival: u128, now: Duration) -> Option<u128> {
        let now = now.as_nanos().saturating_mul(self.rate);
        if self.rate == 0 || now < arrival.saturating_sub(self.burst_tolerance) {
            return None;
        }
        Some(arrival.max(now).saturating_add(self.token_cost))
    }
}
