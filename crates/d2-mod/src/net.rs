//! Dynamic `u16` mod-channel assignment, 256-bit on-demand opcode masks, decoded packet
//! interception/injection types, and server world/corpse bridge abstractions.
//!
//! Server mods never hardcode numeric protocol IDs: each active mod is assigned a session-scoped
//! non-zero `u16` channel ID (`1..=65535`) in [`ModChannelMap`], advertised during the native D2R
//! `ModManifest` (`0xE9`) handshake, and used by `0xEC` (`ModMessage`) frames in both directions.
//!
//! Packet interception is strictly on-demand via [`OpcodeMask`] / [`AtomicOpcodeMask`]: unsubscribed
//! opcodes short-circuit with a single relaxed atomic bit test (`~1 ns`, zero allocations, zero
//! serialization, zero Wasm calls).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};

use crate::{ModError, ModResult};

pub mod builtin_wire;

/// Maximum payload bytes carried by a single `0xEC` ModMessage frame (16 KiB).
pub const MAX_MOD_MESSAGE_PAYLOAD: usize = 16 * 1024;

/// Maximum canonical binary byte length accepted for decoded packet mutation or injection (64 KiB).
pub const MAX_MOD_PACKET_BIN: usize = 64 * 1024;

/// 256-bit opcode subscription bitmask (`[u64; 4]`) for zero-overhead on-demand packet hooks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct OpcodeMask([u64; 4]);

impl OpcodeMask {
    pub const EMPTY: Self = Self([0; 4]);

    #[inline]
    pub const fn from_raw(words: [u64; 4]) -> Self {
        Self(words)
    }

    #[inline]
    pub const fn raw(self) -> [u64; 4] {
        self.0
    }

    #[inline]
    pub fn from_opcodes(opcodes: &[u8]) -> Self {
        let mut mask = Self::EMPTY;
        for &op in opcodes {
            mask.set(op);
        }
        mask
    }

    #[inline]
    pub fn set(&mut self, opcode: u8) {
        self.0[(opcode >> 6) as usize] |= 1u64 << (opcode & 63);
    }

    #[inline]
    pub fn clear(&mut self, opcode: u8) {
        self.0[(opcode >> 6) as usize] &= !(1u64 << (opcode & 63));
    }

    #[inline]
    pub const fn contains(self, opcode: u8) -> bool {
        (self.0[(opcode >> 6) as usize] & (1u64 << (opcode & 63))) != 0
    }

    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self([
            self.0[0] | other.0[0],
            self.0[1] | other.0[1],
            self.0[2] | other.0[2],
            self.0[3] | other.0[3],
        ])
    }

    #[inline]
    pub const fn is_empty(self) -> bool {
        (self.0[0] | self.0[1] | self.0[2] | self.0[3]) == 0
    }
}

/// Lock-free 256-bit opcode mask for hot-path network thread checks (`~1 ns` per packet).
pub struct AtomicOpcodeMask([AtomicU64; 4]);

impl Default for AtomicOpcodeMask {
    fn default() -> Self {
        Self::new()
    }
}

impl AtomicOpcodeMask {
    pub const fn new() -> Self {
        Self([
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
            AtomicU64::new(0),
        ])
    }

    #[inline]
    pub fn contains(&self, opcode: u8) -> bool {
        (self.0[(opcode >> 6) as usize].load(Ordering::Relaxed) & (1u64 << (opcode & 63))) != 0
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        (self.0[0].load(Ordering::Relaxed)
            | self.0[1].load(Ordering::Relaxed)
            | self.0[2].load(Ordering::Relaxed)
            | self.0[3].load(Ordering::Relaxed))
            == 0
    }

    pub fn store(&self, mask: OpcodeMask) {
        let raw = mask.raw();
        for i in 0..4 {
            self.0[i].store(raw[i], Ordering::Release);
        }
    }

    pub fn load(&self) -> OpcodeMask {
        OpcodeMask([
            self.0[0].load(Ordering::Acquire),
            self.0[1].load(Ordering::Acquire),
            self.0[2].load(Ordering::Acquire),
            self.0[3].load(Ordering::Acquire),
        ])
    }
}

/// Wire direction for on-demand decoded packet hooks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(i32)]
pub enum PacketDirection {
    C2S = 0,
    S2C = 1,
}

impl PacketDirection {
    pub const fn from_abi(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::C2S),
            1 => Some(Self::S2C),
            _ => None,
        }
    }
}

/// Decision returned by a Tier 2 Wasm or Tier 3 Rust `on_packet` handler.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum PacketVerdict {
    /// Forward/process the packet unchanged (zero re-deserialization on the Wasm boundary).
    Allow = 0,
    /// Suppress/drop the packet completely.
    Block = 1,
    /// Replace the packet with the mutated structured payload and continue.
    Modify = 2,
}

impl PacketVerdict {
    pub const fn from_abi(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Allow),
            1 => Some(Self::Block),
            2 => Some(Self::Modify),
            _ => None,
        }
    }
}

/// Session-scoped bidirectional map between string `mod_id` and dynamically assigned non-zero
/// `u16` channel IDs (`1..=65535`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModChannelMap {
    by_id: BTreeMap<String, u16>,
    by_channel: BTreeMap<u16, String>,
    next_channel: u16,
}

impl ModChannelMap {
    pub fn new() -> Self {
        Self {
            by_id: BTreeMap::new(),
            by_channel: BTreeMap::new(),
            next_channel: 1,
        }
    }

    /// Assigns a deterministic non-zero `u16` channel ID to `mod_id` (or returns its existing ID).
    pub fn assign(&mut self, mod_id: impl Into<String>) -> ModResult<u16> {
        let mod_id = mod_id.into();
        if let Some(&existing) = self.by_id.get(&mod_id) {
            return Ok(existing);
        }
        let mut candidate = self.next_channel.max(1);
        while self.by_channel.contains_key(&candidate) {
            candidate = candidate
                .checked_add(1)
                .ok_or_else(|| ModError::Plugin("mod channel IDs exhausted (max 65535)".into()))?;
        }
        self.next_channel = candidate.saturating_add(1);
        self.by_id.insert(mod_id.clone(), candidate);
        self.by_channel.insert(candidate, mod_id);
        Ok(candidate)
    }

    /// Inserts an explicit `(channel_id, mod_id)` pair received from a server's `ModManifest`.
    pub fn insert_exact(&mut self, channel_id: u16, mod_id: impl Into<String>) -> ModResult<()> {
        if channel_id == 0 {
            return Err(ModError::Plugin("mod channel_id must be non-zero".into()));
        }
        let mod_id = mod_id.into();
        if let Some(prev) = self.by_channel.get(&channel_id) {
            return Err(ModError::Plugin(format!(
                "duplicate mod channel_id {channel_id} (already assigned to '{prev}')"
            )));
        }
        if let Some(&prev_ch) = self.by_id.get(&mod_id) {
            return Err(ModError::Plugin(format!(
                "duplicate mod_id '{mod_id}' (already assigned channel_id {prev_ch})"
            )));
        }
        self.by_id.insert(mod_id.clone(), channel_id);
        self.by_channel.insert(channel_id, mod_id);
        Ok(())
    }

    pub fn channel_for(&self, mod_id: &str) -> Option<u16> {
        self.by_id.get(mod_id).copied()
    }

    pub fn mod_for_channel(&self, channel_id: u16) -> Option<&str> {
        self.by_channel.get(&channel_id).map(String::as_str)
    }

    pub fn entries(&self) -> impl Iterator<Item = (u16, &str)> {
        self.by_channel.iter().map(|(&ch, id)| (ch, id.as_str()))
    }

    pub fn is_empty(&self) -> bool {
        self.by_channel.is_empty()
    }

    pub fn len(&self) -> usize {
        self.by_channel.len()
    }
}

/// Recipient selector for outbound `0xEC` mod-channel messages and injected D2GS packets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ModNetTarget {
    /// Server -> single player identified by that player's live unit ID.
    Player(u32),
    /// Server -> broadcast to every in-game player.
    Broadcast,
    /// Client -> server direction.
    Server,
}

impl ModNetTarget {
    pub const fn from_wasm_abi(target_kind: i32, target_id: u32) -> Option<Self> {
        match target_kind {
            0 => Some(Self::Player(target_id)),
            1 => Some(Self::Broadcast),
            2 => Some(Self::Server),
            _ => None,
        }
    }
}

/// An outbound `0xEC` mod-channel message emitted by a Tier 2 Wasm or Tier 3 Rust mod.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundModMessage {
    pub target: ModNetTarget,
    pub channel_id: u16,
    pub payload: Vec<u8>,
}

/// An outbound structured D2GS packet injected by a mod in canonical binary ABI format
/// (`[abi_ver=1][dir][opcode][payload...]`, encoded back to wire bytes via `d2-gs`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundPacketInjection {
    pub target: ModNetTarget,
    pub opcode: u8,
    pub packet_bin: Vec<u8>,
}

/// Host network sink exposed to mods via [`crate::ModContext`] and Wasm hostcalls.
pub trait ModNetSender: Send + Sync {
    /// Enqueue a `0xEC` mod message on `channel_id` for `target`.
    fn send_mod_message(
        &self,
        target: ModNetTarget,
        channel_id: u16,
        payload: &[u8],
    ) -> Result<(), String>;

    /// Look up the session-scoped `u16` channel ID assigned to `mod_id`.
    fn channel_for_mod(&self, mod_id: &str) -> Option<u16>;

    /// Inject a structured D2GS packet in canonical binary ABI format (`[abi_ver=1][dir][opcode][payload...]`).
    fn send_packet(
        &self,
        target: ModNetTarget,
        opcode: u8,
        packet_bin: &[u8],
    ) -> Result<(), String> {
        let _ = (target, opcode, packet_bin);
        Err("packet injection is not supported by this host".to_owned())
    }
}

/// On-demand snapshot of a live monster or corpse in the authoritative game world.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldUnitSnapshot {
    pub unit_id: u32,
    pub class_id: u16,
    pub x: i32,
    pub y: i32,
    pub hp: i32,
    pub alive: bool,
    pub is_corpse: bool,
    pub airborne: bool,
    /// `0` = normal, `1` = champion, `2` = unique, `3` = superunique/boss, `4` = minion.
    pub rarity: u8,
}

/// Who authorises a game session: decides whether a mod may unlock cheat-like or local-only tools.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SessionPolicy {
    /// Offline single-player on the owner's machine.
    SinglePlayer,
    /// A LAN game hosted by one of its players.
    LanHost,
    /// A realm or dedicated server where the operator, not the player, owns the rules.
    #[default]
    ServerManaged,
}

impl SessionPolicy {
    /// `true` when the local player owns the game and may use local-only mod tools.
    pub const fn is_player_owned(self) -> bool {
        matches!(self, Self::SinglePlayer | Self::LanHost)
    }
}

/// Failure of a typed [`ModWorldBridge`] economy, storage or telemetry call.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BridgeError {
    /// The host does not implement this call (the default for every new bridge method).
    #[error("operation is not supported by this host")]
    Unsupported,
    /// The player, NPC or item unit does not exist in the active world.
    #[error("unknown unit {0}")]
    UnknownUnit(u32),
    /// The request is malformed or names a place the item cannot go.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// The host refused the request (policy, distance, ownership or occupied target).
    #[error("denied: {0}")]
    Denied(String),
}

/// Where an item sits relative to its owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ItemLocation {
    /// Backpack grid (`x`, `y` are cells).
    Inventory,
    /// Worn in body slot `slot`.
    Equipped { slot: u8 },
    /// Belt cell `slot`.
    Belt { slot: u8 },
    /// Horadric Cube grid.
    Cube,
    /// Personal stash grid.
    Stash,
    /// Shared stash tab `page` (zero-based).
    SharedStash { page: u8 },
    /// Held on the cursor.
    Cursor,
    /// Extra personal inventory page `page` (the saved page id, `5` or `6`).
    ExtraPage { page: u8 },
}

/// One item carried by a player, as exposed to mods.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeItem {
    pub unit_id: u32,
    /// Four-character base item code without padding (for example `"hp1"`).
    pub code: String,
    pub location: ItemLocation,
    pub x: u8,
    pub y: u8,
    pub width: u8,
    pub height: u8,
    pub quality: u8,
    pub item_level: u8,
    /// Stack or charge count when the item has one (potions, arrows, keys), else `1`.
    pub quantity: u32,
}

/// Request to move one carried item to another location of the same player.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveItemRequest {
    pub player_unit_id: u32,
    pub item_unit_id: u32,
    pub to: ItemLocation,
    /// Destination cell, ignored for `Equipped`, `Belt` and `Cursor`.
    pub x: u8,
    pub y: u8,
}

/// Result of an accepted [`ModWorldBridge::move_item`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MoveItemOutcome {
    Moved { from: ItemLocation, to: ItemLocation },
    /// The destination held `displaced_unit_id`, which the host moved to the cursor.
    Swapped { from: ItemLocation, to: ItemLocation, displaced_unit_id: u32 },
}

/// Shape of a player's shared stash pages.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StashPageInfo {
    /// Number of shared-stash tabs the host currently offers.
    pub page_count: u8,
    pub page_width: u8,
    pub page_height: u8,
    /// Item count per tab (`page_count` entries), or empty when the host cannot count them.
    pub items_per_page: Vec<u16>,
}

/// Result of a vendor stock reroll.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorRerollOutcome {
    /// Items now offered by the vendor.
    pub item_count: u16,
    /// Reroll generation, increasing with every successful reroll of this vendor.
    pub generation: u32,
}

/// One belt cell of a player.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeltSlotInfo {
    pub slot: u8,
    /// Item in the cell, `None` when empty.
    pub item_unit_id: Option<u32>,
    pub code: Option<String>,
    pub quantity: u32,
}

/// One resistance with its cap.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResistValue {
    pub current: i32,
    pub max: i32,
}

/// The six damage resistances of a unit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitResists {
    pub physical: ResistValue,
    pub magic: ResistValue,
    pub fire: ResistValue,
    pub cold: ResistValue,
    pub lightning: ResistValue,
    pub poison: ResistValue,
}

/// One active state of a unit with its remaining lifetime.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateTimer {
    /// `states.txt` row id.
    pub state: u16,
    /// Frames until the state expires; `0` = untimed.
    pub remaining_frames: u32,
}

/// Authoritative server world query and corpse transport bridge exposed to mods on-demand.
///
/// Every method after the corpse trio has a default that reports [`BridgeError::Unsupported`] (or
/// [`SessionPolicy::ServerManaged`]), so hosts adopt the economy, storage and telemetry calls one
/// at a time. All methods take `&self` because the bridge is shared as `Arc<dyn ModWorldBridge>`;
/// hosts mutate through interior mutability.
pub trait ModWorldBridge: Send + Sync {
    /// Return a snapshot of all live monsters and corpses in the current game world.
    fn query_monsters_and_corpses(&self) -> Result<Vec<WorldUnitSnapshot>, String>;

    /// Set or clear the authoritative `airborne` (in-transport) flag on a dead monster corpse.
    /// Returns `Ok(true)` if the unit is a dead monster corpse and the flag was updated.
    fn set_corpse_airborne(&self, unit_id: u32, airborne: bool) -> Result<bool, String>;

    /// Snap `(target_x, target_y)` to the nearest valid walkable tile, update the corpse's
    /// authoritative position, clear `airborne = false`, and return `Ok(Some((landed_x, landed_y)))`.
    fn land_corpse(
        &self,
        unit_id: u32,
        target_x: i32,
        target_y: i32,
    ) -> Result<Option<(i32, i32)>, String>;

    /// Items carried by `player_unit_id` across all of its containers.
    fn player_items(&self, player_unit_id: u32) -> Result<Vec<BridgeItem>, BridgeError> {
        let _ = player_unit_id;
        Err(BridgeError::Unsupported)
    }

    /// Move one carried item inside its owner's containers.
    fn move_item(&self, req: MoveItemRequest) -> Result<MoveItemOutcome, BridgeError> {
        let _ = req;
        Err(BridgeError::Unsupported)
    }

    /// Shared-stash tab layout and contents summary for `player_unit_id`.
    fn stash_page_info(&self, player_unit_id: u32) -> Result<StashPageInfo, BridgeError> {
        let _ = player_unit_id;
        Err(BridgeError::Unsupported)
    }

    /// Reroll the stock of vendor `npc_unit_id` for `player_unit_id`.
    fn vendor_reroll(
        &self,
        player_unit_id: u32,
        npc_unit_id: u32,
    ) -> Result<VendorRerollOutcome, BridgeError> {
        let _ = (player_unit_id, npc_unit_id);
        Err(BridgeError::Unsupported)
    }

    /// Belt cells of `player_unit_id`, one entry per cell of the equipped belt.
    fn belt_slots(&self, player_unit_id: u32) -> Result<Vec<BeltSlotInfo>, BridgeError> {
        let _ = player_unit_id;
        Err(BridgeError::Unsupported)
    }

    /// Active state ids (`states.txt` rows) of a unit (`unit_kind`: `0` player, `1` monster).
    fn unit_states(&self, unit_kind: u8, unit_id: u32) -> Result<Vec<u16>, BridgeError> {
        let _ = (unit_kind, unit_id);
        Err(BridgeError::Unsupported)
    }

    /// Active states of a player (`unit_id`) with their remaining frames (`0` = untimed).
    fn unit_state_timers(&self, _unit_id: u32) -> Result<Vec<StateTimer>, BridgeError> {
        Err(BridgeError::Unsupported)
    }

    /// Current resistances and caps of a unit (`unit_kind`: `0` player, `1` monster).
    fn unit_resists(&self, unit_kind: u8, unit_id: u32) -> Result<UnitResists, BridgeError> {
        let _ = (unit_kind, unit_id);
        Err(BridgeError::Unsupported)
    }

    /// Who authorises this session; defaults to [`SessionPolicy::ServerManaged`] (fail closed).
    fn session_policy(&self) -> SessionPolicy {
        SessionPolicy::ServerManaged
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcode_mask_and_atomic_mask_cover_full_256_space() {
        let mut mask = OpcodeMask::EMPTY;
        assert!(mask.is_empty());
        for op in [0u8, 1, 63, 64, 127, 128, 191, 192, 255] {
            mask.set(op);
        }
        assert!(!mask.is_empty());
        let atomic = AtomicOpcodeMask::new();
        atomic.store(mask);
        for op in 0..=255u8 {
            let expected = matches!(op, 0 | 1 | 63 | 64 | 127 | 128 | 191 | 192 | 255);
            assert_eq!(mask.contains(op), expected);
            assert_eq!(atomic.contains(op), expected);
        }
        mask.clear(64);
        assert!(!mask.contains(64));
    }

    #[test]
    fn channel_map_assigns_sequential_ids_and_rejects_duplicates() {
        let mut map = ModChannelMap::new();
        assert_eq!(map.assign("mod-a").unwrap(), 1);
        assert_eq!(map.assign("mod-b").unwrap(), 2);
        assert_eq!(map.assign("mod-a").unwrap(), 1);
        assert_eq!(map.channel_for("mod-b"), Some(2));
        assert_eq!(map.mod_for_channel(1), Some("mod-a"));
        assert_eq!(map.mod_for_channel(99), None);

        let mut exact = ModChannelMap::new();
        assert!(exact.insert_exact(0, "bad").is_err());
        exact.insert_exact(7, "mod-x").unwrap();
        assert!(exact.insert_exact(7, "mod-y").is_err());
        assert!(exact.insert_exact(8, "mod-x").is_err());
        assert_eq!(exact.mod_for_channel(7), Some("mod-x"));
    }
}

#[cfg(test)]
mod bridge_tests {
    use super::*;

    struct CorpseOnly;

    impl ModWorldBridge for CorpseOnly {
        fn query_monsters_and_corpses(&self) -> Result<Vec<WorldUnitSnapshot>, String> {
            Ok(Vec::new())
        }

        fn set_corpse_airborne(&self, _: u32, _: bool) -> Result<bool, String> {
            Ok(false)
        }

        fn land_corpse(&self, _: u32, _: i32, _: i32) -> Result<Option<(i32, i32)>, String> {
            Ok(None)
        }
    }

    #[test]
    fn session_policy_fails_closed() {
        assert_eq!(SessionPolicy::default(), SessionPolicy::ServerManaged);
        assert!(!SessionPolicy::ServerManaged.is_player_owned());
        assert!(SessionPolicy::SinglePlayer.is_player_owned());
        assert!(SessionPolicy::LanHost.is_player_owned());
    }

    #[test]
    fn extra_page_is_a_distinct_serializable_location() {
        let page = ItemLocation::ExtraPage { page: 6 };
        assert_ne!(page, ItemLocation::ExtraPage { page: 5 });
        assert_ne!(page, ItemLocation::Inventory);
        let json = serde_json::to_string(&page).unwrap();
        assert_eq!(serde_json::from_str::<ItemLocation>(&json).unwrap(), page);
    }

    #[test]
    fn new_bridge_methods_default_to_unsupported() {
        let b = CorpseOnly;
        let req = MoveItemRequest {
            player_unit_id: 1,
            item_unit_id: 2,
            to: ItemLocation::Stash,
            x: 0,
            y: 0,
        };
        assert_eq!(b.player_items(1), Err(BridgeError::Unsupported));
        assert_eq!(b.move_item(req), Err(BridgeError::Unsupported));
        assert_eq!(b.stash_page_info(1), Err(BridgeError::Unsupported));
        assert_eq!(b.vendor_reroll(1, 2), Err(BridgeError::Unsupported));
        assert_eq!(b.belt_slots(1), Err(BridgeError::Unsupported));
        assert_eq!(b.unit_states(0, 1), Err(BridgeError::Unsupported));
        assert_eq!(b.unit_resists(0, 1), Err(BridgeError::Unsupported));
        assert_eq!(b.unit_state_timers(1), Err(BridgeError::Unsupported));
        assert_eq!(b.session_policy(), SessionPolicy::ServerManaged);
    }

    #[test]
    fn state_timer_serializes_with_named_fields() {
        let timer = StateTimer { state: 9, remaining_frames: 250 };
        let json = serde_json::to_string(&timer).unwrap();
        assert_eq!(json, r#"{"state":9,"remaining_frames":250}"#);
        assert_eq!(serde_json::from_str::<StateTimer>(&json).unwrap(), timer);
    }
}
