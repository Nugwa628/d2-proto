// MIT License
//
// Copyright (c) 2026 Nugwa
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.
//
// Based on D2Gamma (commit 4165cf5, MIT), crates/d2-tickets/src/replay.rs: the nonce map ordered by expiry with prune.
// Admission differs: a full cache returns Busy and never evicts an unexpired nonce.

use std::collections::{BTreeSet, HashMap};

use crate::{AnyTicket, MAX_REPLAY_ENTRIES, ReplayError, VerifiedTicket};

/// Bounded memory of used ticket nonces; it never evicts an unexpired nonce.
#[derive(Debug)]
pub struct ReplayCache {
    max_entries: usize,
    until: HashMap<[u8; 16], u64>,
    order: BTreeSet<(u64, [u8; 16])>,
}

impl ReplayCache {
    /// An empty cache holding at most `max_entries` unexpired nonces, between one and `MAX_REPLAY_ENTRIES`.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.clamp(1, MAX_REPLAY_ENTRIES),
            until: HashMap::new(),
            order: BTreeSet::new(),
        }
    }

    /// Drops expired entries, then admits `nonce` until `expires_ms` or says why not.
    pub fn check_and_insert(
        &mut self,
        nonce: [u8; 16],
        expires_ms: u64,
        now_ms: u64,
    ) -> Result<(), ReplayError> {
        self.prune(now_ms);
        if self.until.contains_key(&nonce) {
            return Err(ReplayError::Replayed);
        }
        if self.until.len() >= self.max_entries {
            return Err(ReplayError::Busy);
        }
        self.until.insert(nonce, expires_ms);
        self.order.insert((expires_ms, nonce));
        Ok(())
    }

    /// Admits a verified ticket's nonce until the last moment the ticket could still verify.
    pub fn admit(&mut self, ticket: &VerifiedTicket, now_ms: u64) -> Result<(), ReplayError> {
        self.check_and_insert(ticket.body().nonce, ticket.valid_until_ms(), now_ms)
    }

    /// As [`Self::admit`] for a ticket of either version; both share one nonce space.
    pub fn admit_any(&mut self, ticket: &AnyTicket, now_ms: u64) -> Result<(), ReplayError> {
        self.check_and_insert(ticket.body().nonce, ticket.valid_until_ms(), now_ms)
    }

    /// Forgets every nonce whose time is before `now_ms`.
    pub fn prune(&mut self, now_ms: u64) {
        while let Some(&(until, nonce)) = self.order.first() {
            if until >= now_ms {
                break;
            }
            self.order.pop_first();
            self.until.remove(&nonce);
        }
    }

    pub fn contains(&self, nonce: &[u8; 16]) -> bool {
        self.until.contains_key(nonce)
    }

    pub fn len(&self) -> usize {
        self.until.len()
    }

    pub fn is_empty(&self) -> bool {
        self.until.is_empty()
    }

    pub fn max_entries(&self) -> usize {
        self.max_entries
    }
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new(MAX_REPLAY_ENTRIES)
    }
}
