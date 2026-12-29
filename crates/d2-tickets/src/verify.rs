use ed25519_dalek::Signature;
use subtle::ConstantTimeEq;

use crate::body::{DecodedTicket, TicketBody};
use crate::keys::{VerifierKeys, signing_message};
use crate::{DEFAULT_CLOCK_SKEW_MS, TICKET_BODY_LEN, TicketError};

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// What the verifying node knows: its own identity, the clock and optional stage-A game facts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifyContext {
    pub node_id: [u8; 16],
    pub node_cert_sha256: [u8; 32],
    pub gsid: u32,
    pub incarnation: [u8; 16],
    pub now_ms: u64,
    pub skew_ms: u64,
    pub expected_edition: Option<u8>,
    pub expected_hardcore: Option<bool>,
    pub expected_ladder: Option<bool>,
    pub expected_game_uid: Option<u64>,
}

impl VerifyContext {
    /// A context with the default skew and no stage-A game checks.
    pub fn new(
        node_id: [u8; 16],
        node_cert_sha256: [u8; 32],
        gsid: u32,
        incarnation: [u8; 16],
        now_ms: u64,
    ) -> Self {
        Self {
            node_id,
            node_cert_sha256,
            gsid,
            incarnation,
            now_ms,
            skew_ms: DEFAULT_CLOCK_SKEW_MS,
            expected_edition: None,
            expected_hardcore: None,
            expected_ladder: None,
            expected_game_uid: None,
        }
    }
}

/// A ticket that passed every check in [`verify_ticket`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTicket {
    key_id: u8,
    body: TicketBody,
    valid_until_ms: u64,
}

impl VerifiedTicket {
    pub fn key_id(&self) -> u8 {
        self.key_id
    }

    pub fn body(&self) -> &TicketBody {
        &self.body
    }

    /// The last millisecond at which this ticket still verifies (expiry plus skew).
    pub fn valid_until_ms(&self) -> u64 {
        self.valid_until_ms
    }
}

impl std::ops::Deref for VerifiedTicket {
    type Target = TicketBody;

    fn deref(&self) -> &TicketBody {
        &self.body
    }
}

/// Structural decode, key lookup, `verify_strict`, bindings, exact ttl, time window, then stage-A game checks.
pub fn verify_ticket(
    bytes: &[u8],
    keys: &VerifierKeys,
    ctx: &VerifyContext,
) -> Result<VerifiedTicket, TicketError> {
    let t = DecodedTicket::decode(bytes)?;
    let key = keys.verifying_key(t.key_id)?;
    let sig = Signature::from_bytes(&t.signature);
    let msg = signing_message(&bytes[..TICKET_BODY_LEN]);
    key.verify_strict(&msg, &sig)
        .map_err(|_| TicketError::BadSignature)?;

    let valid_until_ms = check_bindings(&t.body, ctx)?;
    Ok(VerifiedTicket {
        key_id: t.key_id,
        body: t.body,
        valid_until_ms,
    })
}

/// The checks both ticket versions share after their signature: bindings, exact ttl, time window, then stage-A game
/// checks. Returns the last millisecond at which the ticket still verifies.
pub(crate) fn check_bindings(b: &TicketBody, ctx: &VerifyContext) -> Result<u64, TicketError> {
    if !ct_eq(&b.node_id, &ctx.node_id) {
        return Err(TicketError::WrongNode);
    }
    if !ct_eq(&b.node_cert_sha256, &ctx.node_cert_sha256) {
        return Err(TicketError::WrongNodeCert);
    }
    if b.gsid != ctx.gsid {
        return Err(TicketError::WrongGsid);
    }
    if !ct_eq(&b.incarnation, &ctx.incarnation) {
        return Err(TicketError::WrongIncarnation);
    }
    b.verify_ttl()?;
    if ctx.now_ms.saturating_add(ctx.skew_ms) < b.issued_ms {
        return Err(TicketError::NotYetValid);
    }
    let valid_until_ms = b.expires_ms().saturating_add(ctx.skew_ms);
    if ctx.now_ms > valid_until_ms {
        return Err(TicketError::Expired);
    }
    if let Some(e) = ctx.expected_edition
        && b.edition != e
    {
        return Err(TicketError::WrongEdition);
    }
    if let Some(h) = ctx.expected_hardcore
        && b.hardcore != h
    {
        return Err(TicketError::WrongHardcore);
    }
    if let Some(l) = ctx.expected_ladder
        && b.ladder != l
    {
        return Err(TicketError::WrongLadder);
    }
    if let Some(g) = ctx.expected_game_uid {
        b.verify_game_uid(g)?;
    }
    Ok(valid_until_ms)
}
