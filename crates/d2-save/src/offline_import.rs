//! Offline extended (`05 'RD'` + `.d2rl` sidecar) and vanilla D2R v105 importers into the distinct
//! [`DataProfile::D2r34Extended`] save and shared stash formats.

pub mod sha256;

use std::fmt;

use d2_bits::{Error as LayoutError, Reader};
use d2_items::d2r_item_codec::{d2r_from_item, item_from_d2r};
use d2_items::layout::d2r_item::{
    self as di, CharmAffix, Chronicle as ItemChronicle, ChronicleCompact, ChronicleEntry as ItemChronicleEntry,
    ChronicleFull, CompactBody, CompactCoded, CompleteBody, CompleteRest, CompleteRestPersonalName,
    CompleteRestQualityData, CompleteRestStats, CountedQuantity, D2rItem, Durability, Ear, EarName, FileIndex,
    GoldAmount, GroundPos, Magic, Name8, NormalData, PlainStatLists, QualityRow, Rare, RareSlot, Realm,
    SetStatLists, Stat as ItemStat, StatList as ItemStatList, StashStack, StoredPos, Tempered,
};
use d2_tables::profile::{EXTENDED_STAT_ID_TERMINATOR, VANILLA_STAT_ID_TERMINATOR};
use d2_tables::{BaseColumns, DataProfile, SaveTables, StatColumns};

use crate::d2r::{D2rError, D2rSave, EXTENDED_VERSION, OFFLINE_EXTENDED_VERSION, game_version};
use crate::layout::char_stats::{CharStat, CharStats};
use crate::layout::d2r_head::{self, D2rHead, HeaderLadder};
use crate::layout::d2r_item_lists::{
    Corpse, CorpseList, D2rItemLists, Demon, DemonSection, ExpansionTail, GolemSection, ItemList, MercenarySection,
    Record,
};
use crate::layout::d2r_stash::{D2rStash, Header as StashHeader};
use crate::layout::skills::{self, Skills};
use crate::save_header::{MAGIC, checksum};
use crate::stash::{
    EXTENDED_STASH_FORMAT, EXTENDED_STASH_VERSION, ExtendedSection, ExtendedStash, GOLD_LIMIT, Stash,
    TAB_KIND_ADVANCED, TAB_KIND_CHRONICLE, TAB_KIND_EXTENDED_ADVANCED, TAB_KIND_EXTENDED_GRID, TAB_KIND_REGULAR, Tab,
    VANILLA_STASH_FORMAT, VANILLA_STASH_VERSION, sections as vanilla_stash_sections,
};

/// Magic prefix of an offline `.d2rl` sidecar file.
pub const SIDECAR_MAGIC: &[u8; 4] = b"D2RL";
/// Supported `.d2rl` sidecar header version.
pub const SIDECAR_VERSION: u16 = 2;
/// Expected minimum header size of an offline `.d2rl` sidecar file.
pub const SIDECAR_MIN_HEADER_LEN: usize = 0x2c;
/// Stat terminator sentinel used in offline `05 'RD'` 16-bit stat lists.
pub const OFFLINE_STAT_TERMINATOR: u16 = 0xFFFF;
/// Fixed parameter width (bits) written for parameterized item stats in offline `05 'RD'` saves.
pub const OFFLINE_STAT_PARAM_BITS: u32 = 32;

/// Verified metadata extracted from a `.d2rl` sidecar paired with an offline `.d2s` save.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SidecarMetadata {
    pub version: u16,
    pub header_size: u16,
    pub body_len: u32,
    pub save_checksum: u32,
    pub save_size: u32,
    pub save_sha256: [u8; 32],
}

/// Errors produced when verifying or converting an offline save or shared stash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    Profile(&'static str),
    Sidecar(String),
    Format(String),
    Layout(String),
    Encode(String),
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile(msg) => f.write_str(msg),
            Self::Sidecar(msg) => write!(f, "sidecar verification failed: {msg}"),
            Self::Format(msg) => write!(f, "format error: {msg}"),
            Self::Layout(msg) => write!(f, "decode error: {msg}"),
            Self::Encode(msg) => write!(f, "encode error: {msg}"),
        }
    }
}

impl std::error::Error for ImportError {}

impl From<LayoutError> for ImportError {
    fn from(e: LayoutError) -> Self {
        Self::Layout(e.to_string())
    }
}

impl From<D2rError> for ImportError {
    fn from(e: D2rError) -> Self {
        Self::Encode(e.to_string())
    }
}

/// Verifies a `.d2rl` sidecar against its paired `.d2s` character save (body length, body SHA-256,
/// save checksum, save length, and save SHA-256).
pub fn verify_d2rl_sidecar(d2s: &[u8], d2rl: &[u8]) -> Result<SidecarMetadata, ImportError> {
    if d2rl.len() < SIDECAR_MIN_HEADER_LEN || &d2rl[0..4] != SIDECAR_MAGIC {
        return Err(ImportError::Sidecar("missing D2RL magic or truncated header".into()));
    }
    let version = u16::from_le_bytes([d2rl[4], d2rl[5]]);
    if version != SIDECAR_VERSION {
        return Err(ImportError::Sidecar(format!(
            "unsupported sidecar version {version} (expected {SIDECAR_VERSION})"
        )));
    }
    let header_size = u16::from_le_bytes([d2rl[6], d2rl[7]]);
    let hlen = usize::from(header_size);
    if hlen < SIDECAR_MIN_HEADER_LEN || hlen > d2rl.len() {
        return Err(ImportError::Sidecar(format!("invalid sidecar header size {header_size}")));
    }
    let body_len = u32::from_le_bytes(d2rl[8..12].try_into().expect("4 bytes"));
    let body = &d2rl[hlen..];
    if body.len() != body_len as usize {
        return Err(ImportError::Sidecar(format!(
            "sidecar body length {} does not match header {body_len}",
            body.len()
        )));
    }
    if sha256::sha256(body) != d2rl[0x0c..0x2c] {
        return Err(ImportError::Sidecar("sidecar body SHA-256 mismatch".into()));
    }
    if body.len() < 0x30 {
        return Err(ImportError::Sidecar("sidecar body too short for save digest fields".into()));
    }
    let save_checksum = u32::from_le_bytes(body[0x08..0x0c].try_into().expect("4 bytes"));
    let save_size = u32::from_le_bytes(body[0x0c..0x10].try_into().expect("4 bytes"));
    let save_sha256: [u8; 32] = body[0x10..0x30].try_into().expect("32 bytes");
    if d2s.len() < 16 {
        return Err(ImportError::Sidecar("paired .d2s file is truncated".into()));
    }
    let stored_checksum = u32::from_le_bytes(d2s[12..16].try_into().expect("4 bytes"));
    if save_checksum != stored_checksum {
        return Err(ImportError::Sidecar(format!(
            "sidecar checksum {save_checksum:#010x} != save header checksum {stored_checksum:#010x}"
        )));
    }
    let computed_checksum = checksum(d2s);
    if computed_checksum != stored_checksum {
        return Err(ImportError::Sidecar(format!(
            "save checksum {stored_checksum:#010x} != computed {computed_checksum:#010x}"
        )));
    }
    if save_size as usize != d2s.len() {
        return Err(ImportError::Sidecar(format!(
            "sidecar size {save_size} != save file size {}",
            d2s.len()
        )));
    }
    if sha256::sha256(d2s) != save_sha256 {
        return Err(ImportError::Sidecar("sidecar save SHA-256 mismatch".into()));
    }
    Ok(SidecarMetadata { version, header_size, body_len, save_checksum, save_size, save_sha256 })
}

/// Converts an offline `05 'RD'` extended character save (`.d2s`) into the distinct
/// [`DataProfile::D2r34Extended`] character format ([`EXTENDED_VERSION`]).
pub fn import_offline_character(bytes: &[u8], tables: &dyn SaveTables) -> Result<Vec<u8>, ImportError> {
    if !tables.data_profile().is_extended() {
        return Err(ImportError::Profile("importing requires DataProfile::D2r34Extended tables"));
    }
    if bytes.len() < 16 || bytes[..4] != MAGIC {
        return Err(ImportError::Format("missing .d2s magic".into()));
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
    if version != OFFLINE_EXTENDED_VERSION {
        return Err(ImportError::Format(format!(
            "expected offline extended version {OFFLINE_EXTENDED_VERSION:#010x} (05 'RD'), got {version:#010x}"
        )));
    }
    let declared_size = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
    if declared_size as usize != bytes.len() {
        return Err(ImportError::Format(format!(
            "header size {declared_size} does not match file length {}",
            bytes.len()
        )));
    }
    let stored_sum = u32::from_le_bytes(bytes[12..16].try_into().expect("4 bytes"));
    let computed_sum = checksum(bytes);
    if stored_sum != computed_sum {
        return Err(ImportError::Format(format!(
            "checksum {stored_sum:#010x} stored, {computed_sum:#010x} computed"
        )));
    }

    let r = &mut Reader::new(bytes);
    let mut head = D2rHead::read(r, &d2r_head::Params {})?;
    let stats = read_offline_char_stats(r, tables, false)?;
    let skills = Skills::read(r, &skills::Params { count: i64::from(head.header.skills) })?;
    let player = read_offline_item_list(r, tables)?;
    let corpses = read_offline_corpses(r, tables)?;
    let gv = match &head.header.ladder {
        HeaderLadder::LadderV97(l) => l.game_version,
        HeaderLadder::LadderV104(l) => l.game_version,
        HeaderLadder::NoCase => 0,
    };
    let expansion = gv > game_version::CLASSIC;
    let has_merc = {
        let m = &head.header.merc;
        m.seed != 0 || m.name != 0 || m.experience != 0
    };
    let tail = if expansion {
        r.contents(b"jf", "mercenary")?;
        let merc_items = if has_merc { Some(read_offline_item_list(r, tables)?) } else { None };
        r.contents(b"kf", "golem")?;
        let present = r.int(1)? as u8;
        let golem_item = if present != 0 { Some(read_offline_record(r, tables, false)?) } else { None };
        let demon = if gv == game_version::WARLOCK && r.size().saturating_sub(r.pos()) >= 6 {
            Some(read_offline_demon_section(r, tables)?)
        } else {
            None
        };
        Some(ExpansionTail {
            mercenary: MercenarySection { items: merc_items },
            golem: GolemSection { present, item: golem_item },
            demon,
        })
    } else {
        None
    };
    let trailing = r.rest();
    head.header.version = EXTENDED_VERSION;
    let save = D2rSave {
        head,
        stats,
        skills,
        items: D2rItemLists { player, corpses, tail, trailing, pad_bits: 0 },
    };
    Ok(save.encode_extended(tables)?)
}

/// Converts a raw vanilla D2R v105 character save (`.d2s`) decoded with `vanilla_tables` into the distinct
/// [`DataProfile::D2r34Extended`] character format ([`EXTENDED_VERSION`]) encoded with `extended_tables`.
pub fn import_vanilla_character(
    bytes: &[u8],
    vanilla_tables: &dyn SaveTables,
    extended_tables: &dyn SaveTables,
) -> Result<Vec<u8>, ImportError> {
    if !extended_tables.data_profile().is_extended() {
        return Err(ImportError::Profile("importing requires DataProfile::D2r34Extended target tables"));
    }
    let vanilla = VanillaTablesView(vanilla_tables);
    let mut save = D2rSave::parse_native(bytes, &vanilla)?;
    save.head.header.version = EXTENDED_VERSION;
    upgrade_char_stats_terminator(&mut save.stats);
    for rec in &mut save.items.player.items {
        upgrade_vanilla_record(rec, &vanilla, extended_tables)?;
    }
    for corpse in &mut save.items.corpses.corpses {
        for rec in &mut corpse.items.items {
            upgrade_vanilla_record(rec, &vanilla, extended_tables)?;
        }
    }
    if let Some(tail) = &mut save.items.tail {
        if let Some(merc) = &mut tail.mercenary.items {
            for rec in &mut merc.items {
                upgrade_vanilla_record(rec, &vanilla, extended_tables)?;
            }
        }
        if let Some(golem) = &mut tail.golem.item {
            upgrade_vanilla_record(golem, &vanilla, extended_tables)?;
        }
        if let Some(demon_sec) = &mut tail.demon
            && let Some(demon) = &mut demon_sec.demon
        {
            let mut dstats =
                CharStats::decode(&demon.stats, &crate::layout::char_stats::Params {}, &DemonView(&vanilla))?;
            upgrade_char_stats_terminator(&mut dstats);
            demon.stats = dstats.encode(&DemonView(extended_tables))?;
            demon.stats_size = u16::try_from(demon.stats.len())
                .map_err(|_| ImportError::Encode("demon stat block exceeds u16 length".into()))?;
        }
    }
    Ok(save.encode_extended(extended_tables)?)
}

/// Converts an offline D2RLoader extended shared stash (`.d2i`) into the distinct
/// [`DataProfile::D2r34Extended`] [`ExtendedStash`] format ([`EXTENDED_STASH_VERSION`]).
pub fn import_offline_stash(bytes: &[u8], tables: &dyn SaveTables) -> Result<Vec<u8>, ImportError> {
    if !tables.data_profile().is_extended() {
        return Err(ImportError::Profile("importing requires DataProfile::D2r34Extended tables"));
    }
    if bytes.is_empty() {
        return Err(ImportError::Format("empty shared stash file".into()));
    }
    let mut sections = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let rest = &bytes[offset..];
        if rest.len() < 64 {
            return Err(ImportError::Format(format!("truncated stash page header at offset {offset}")));
        }
        if rest[..4] != MAGIC {
            return Err(ImportError::Format(format!("bad stash page magic at offset {offset}")));
        }
        let page_fmt = u32::from_le_bytes(rest[4..8].try_into().expect("4 bytes"));
        let page_ver = u32::from_le_bytes(rest[8..12].try_into().expect("4 bytes"));
        if page_ver == EXTENDED_STASH_VERSION {
            return Err(ImportError::Format("input stash is already in extended format".into()));
        }
        if !matches!(page_fmt, 1 | VANILLA_STASH_FORMAT)
            || !matches!(page_ver, VANILLA_STASH_VERSION | OFFLINE_EXTENDED_VERSION)
        {
            return Err(ImportError::Format(format!(
                "unsupported offline stash page format {page_fmt} version {page_ver:#x} at offset {offset}"
            )));
        }
        let gold = u32::from_le_bytes(rest[12..16].try_into().expect("4 bytes"));
        if gold > GOLD_LIMIT {
            return Err(ImportError::Format(format!("stash gold {gold} exceeds limit {GOLD_LIMIT}")));
        }
        let page_len = usize::from(u16::from_le_bytes([rest[16], rest[17]]));
        let season = u16::from_le_bytes([rest[18], rest[19]]);
        if page_len < 68 || page_len > rest.len() {
            return Err(ImportError::Format(format!(
                "invalid stash page length {page_len} at offset {offset}"
            )));
        }
        let kind = rest[20];
        let reserved = rest[21..24].to_vec();
        let withdraw_only = u32::from_le_bytes(rest[24..28].try_into().expect("4 bytes"));
        let extra = rest[28..64].to_vec();
        let body = &rest[64..page_len];
        let is_chronicle = kind == TAB_KIND_CHRONICLE || body.starts_with(&[0xc0, 0xed, 0xea, 0xc0]);
        if is_chronicle {
            let mut rewritten = rest[..page_len].to_vec();
            rewritten[4..8].copy_from_slice(&EXTENDED_STASH_FORMAT.to_le_bytes());
            rewritten[8..12].copy_from_slice(&EXTENDED_STASH_VERSION.to_le_bytes());
            rewritten[20] = TAB_KIND_CHRONICLE;
            let parsed = D2rStash::decode(&rewritten)?;
            if parsed.chronicle.is_none() {
                return Err(ImportError::Format(format!("malformed Chronicle page at offset {offset}")));
            }
            sections.push(ExtendedSection::Chronicle(rewritten));
        } else {
            let mut r = Reader::new(body);
            let list = read_offline_item_list(&mut r, tables)?;
            if !r.eof() {
                return Err(ImportError::Layout(format!(
                    "extra trailing bytes in stash page at offset {offset}"
                )));
            }
            let tab_kind = match kind {
                TAB_KIND_REGULAR | TAB_KIND_ADVANCED | TAB_KIND_EXTENDED_GRID | TAB_KIND_EXTENDED_ADVANCED => kind,
                other => return Err(ImportError::Format(format!("unsupported stash tab kind {other}"))),
            };
            let header = StashHeader {
                format: EXTENDED_STASH_FORMAT,
                version: EXTENDED_STASH_VERSION,
                gold: 0,
                length: 0,
                season,
                kind: tab_kind,
                reserved,
                withdraw_only,
                extra,
            };
            let tab = Tab::from_parts(gold, list.items, header);
            let entry = match tab_kind {
                TAB_KIND_REGULAR => ExtendedSection::Regular(tab),
                TAB_KIND_ADVANCED => ExtendedSection::Advanced(tab),
                TAB_KIND_EXTENDED_GRID => ExtendedSection::ExtendedGrid(tab),
                TAB_KIND_EXTENDED_ADVANCED => ExtendedSection::ExtendedAdvanced(tab),
                _ => unreachable!(),
            };
            sections.push(entry);
        }
        offset += page_len;
    }
    let stash = ExtendedStash { sections };
    stash.encode(tables).map_err(|e| ImportError::Encode(e.to_string()))
}

/// Converts a raw vanilla D2R v105 shared stash (`.d2i`) decoded with `vanilla_tables` into the distinct
/// [`DataProfile::D2r34Extended`] [`ExtendedStash`] format ([`EXTENDED_STASH_VERSION`]) encoded with `extended_tables`,
/// preserving every section header (`withdraw_only`, `season`, `reserved`, `extra`) and original section order.
pub fn import_vanilla_stash(
    bytes: &[u8],
    vanilla_tables: &dyn SaveTables,
    extended_tables: &dyn SaveTables,
) -> Result<Vec<u8>, ImportError> {
    if !extended_tables.data_profile().is_extended() {
        return Err(ImportError::Profile("importing requires DataProfile::D2r34Extended target tables"));
    }
    let vanilla = VanillaTablesView(vanilla_tables);
    // Validate full vanilla stash invariants before rewriting section headers in original order.
    let parsed = Stash::parse_native(bytes, &vanilla).map_err(|e| ImportError::Layout(e.to_string()))?;
    let parts = vanilla_stash_sections(bytes).map_err(|e| ImportError::Layout(e.to_string()))?;
    let mut regular_tabs = parsed.pages.into_iter();
    let mut materials_tab = Some(parsed.materials);
    let mut sections = Vec::with_capacity(parts.len());
    for part in parts {
        let decoded = D2rStash::decode(part)?;
        let mut header = decoded.header;
        header.format = EXTENDED_STASH_FORMAT;
        header.version = EXTENDED_STASH_VERSION;
        match header.kind {
            TAB_KIND_REGULAR => {
                let mut src = regular_tabs
                    .next()
                    .ok_or_else(|| ImportError::Layout("vanilla stash section count mismatch".into()))?;
                for rec in &mut src.items {
                    upgrade_vanilla_record(rec, &vanilla, extended_tables)?;
                }
                sections.push(ExtendedSection::Regular(Tab::from_parts(src.gold, src.items, header)));
            }
            TAB_KIND_ADVANCED => {
                let mut src = materials_tab
                    .take()
                    .ok_or_else(|| ImportError::Layout("duplicate vanilla advanced stash section".into()))?;
                for rec in &mut src.items {
                    upgrade_vanilla_record(rec, &vanilla, extended_tables)?;
                }
                sections.push(ExtendedSection::Advanced(Tab::from_parts(src.gold, src.items, header)));
            }
            TAB_KIND_CHRONICLE => {
                let mut chronicle = part.to_vec();
                chronicle[4..8].copy_from_slice(&EXTENDED_STASH_FORMAT.to_le_bytes());
                chronicle[8..12].copy_from_slice(&EXTENDED_STASH_VERSION.to_le_bytes());
                sections.push(ExtendedSection::Chronicle(chronicle));
            }
            other => return Err(ImportError::Format(format!("unexpected vanilla stash section kind {other}"))),
        }
    }
    ExtendedStash { sections }.encode(extended_tables).map_err(|e| ImportError::Encode(e.to_string()))
}

// ---------------------------------------------------------------- helpers

struct VanillaTablesView<'a>(&'a dyn SaveTables);

impl SaveTables for VanillaTablesView<'_> {
    fn base(&self, code: [u8; 4]) -> Option<BaseColumns> {
        self.0.base(code)
    }

    fn stat(&self, id: u16) -> Option<StatColumns> {
        self.0.stat(id)
    }

    fn data_profile(&self) -> DataProfile {
        DataProfile::D2r34Vanilla
    }
}

struct DemonView<'a>(&'a dyn SaveTables);

impl SaveTables for DemonView<'_> {
    fn base(&self, code: [u8; 4]) -> Option<BaseColumns> {
        self.0.base(code)
    }

    fn stat(&self, id: u16) -> Option<StatColumns> {
        Some(StatColumns { csv_bits: 32, ..self.0.stat(id)? })
    }

    fn data_profile(&self) -> DataProfile {
        self.0.data_profile()
    }
}

fn upgrade_char_stats_terminator(stats: &mut CharStats) {
    stats.pad_bits = 0;
    for stat in &mut stats.stats {
        if stat.id == VANILLA_STAT_ID_TERMINATOR && stat.value.is_none() {
            stat.id = EXTENDED_STAT_ID_TERMINATOR;
        }
    }
}

fn upgrade_vanilla_record(
    rec: &mut Record,
    vanilla_tables: &dyn SaveTables,
    extended_tables: &dyn SaveTables,
) -> Result<(), ImportError> {
    let (item, data) = item_from_d2r(&rec.item, vanilla_tables).map_err(ImportError::Layout)?;
    rec.item = d2r_from_item(&item, &data, 0, EXTENDED_VERSION, extended_tables).map_err(ImportError::Encode)?;
    for child in &mut rec.socketed {
        upgrade_vanilla_record(child, vanilla_tables, extended_tables)?;
    }
    Ok(())
}

fn read_offline_char_stats(r: &mut Reader<'_>, tables: &dyn SaveTables, demon: bool) -> Result<CharStats, ImportError> {
    r.contents(b"gf", "character stats")?;
    let mut stats = Vec::new();
    loop {
        let id = r.bits(16)? as u16;
        if id == OFFLINE_STAT_TERMINATOR {
            stats.push(CharStat { id: EXTENDED_STAT_ID_TERMINATOR, param: None, value: None });
            break;
        }
        if id >= EXTENDED_STAT_ID_TERMINATOR {
            return Err(ImportError::Layout(format!(
                "offline character stat id {id} exceeds 10-bit extended limit"
            )));
        }
        let col = tables
            .stat(id)
            .ok_or_else(|| ImportError::Layout(format!("no itemstatcost row for character stat {id}")))?;
        let val_bits = if demon { 32 } else { col.csv_bits };
        if val_bits == 0 || val_bits > 32 {
            return Err(ImportError::Layout(format!("character stat {id} has invalid CSvBits {val_bits}")));
        }
        let param = if col.csv_param > 0 { r.bits(col.csv_param)? } else { 0 };
        let value = r.bits(val_bits)?;
        stats.push(CharStat { id, param: Some(param), value: Some(value) });
    }
    let _ = r.pad_bits();
    Ok(CharStats { stats, trailing: Vec::new(), pad_bits: 0 })
}

fn read_offline_demon_section(r: &mut Reader<'_>, tables: &dyn SaveTables) -> Result<DemonSection, ImportError> {
    let section_version = r.int(2)? as u16;
    if section_version != 1 {
        return Err(ImportError::Layout(format!("unsupported demon section version {section_version}")));
    }
    r.contents(b"lf", "demon")?;
    let present = r.int(1)? as u8;
    let padding = r.int(1)? as u8;
    let demon = if present != 0 {
        let stats_size = r.int(2)? as u16;
        let record = r.sub(90, "demon record")?.rest();
        let raw_stats = r.sub(i64::from(stats_size), "demon stats")?.rest();
        let mut sr = Reader::new(&raw_stats);
        let parsed = read_offline_char_stats(&mut sr, tables, true)?;
        if !sr.eof() {
            return Err(ImportError::Layout("trailing bytes inside offline demon stat list".into()));
        }
        let encoded = parsed.encode(&DemonView(tables))?;
        let new_size = u16::try_from(encoded.len())
            .map_err(|_| ImportError::Encode("converted demon stats exceed u16 length".into()))?;
        Some(Demon { stats_size: new_size, record, stats: encoded })
    } else {
        None
    };
    Ok(DemonSection { section_version, present, padding, demon })
}

fn read_offline_corpses(r: &mut Reader<'_>, tables: &dyn SaveTables) -> Result<CorpseList, ImportError> {
    r.contents(b"JM", "corpses")?;
    let count = r.int(2)? as u16;
    let mut corpses = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let unknown = r.int(4)? as u32;
        let x = r.int(4)? as u32;
        let y = r.int(4)? as u32;
        let items = read_offline_item_list(r, tables)?;
        corpses.push(Corpse { unknown, x, y, items });
    }
    Ok(CorpseList { count, corpses })
}

fn read_offline_item_list(r: &mut Reader<'_>, tables: &dyn SaveTables) -> Result<ItemList, ImportError> {
    r.contents(b"JM", "item list")?;
    let count = r.int(2)? as u16;
    let mut items = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        items.push(read_offline_record(r, tables, false)?);
    }
    Ok(ItemList { count, items })
}

fn read_offline_record(r: &mut Reader<'_>, tables: &dyn SaveTables, socket: bool) -> Result<Record, ImportError> {
    let item = read_offline_item(r, tables)?;
    let n_socketed = item.complete.as_ref().map_or(0, |c| c.rest.n_socketed);
    if socket && (n_socketed != 0 || item.mode != 6) {
        return Err(ImportError::Layout("invalid or nested socket filler".into()));
    }
    let mut socketed = Vec::with_capacity(usize::from(n_socketed));
    for _ in 0..n_socketed {
        socketed.push(read_offline_record(r, tables, true)?);
    }
    Ok(Record { item, socketed })
}

fn read_offline_name(r: &mut Reader<'_>, char_bits: u32) -> Result<Vec<u8>, ImportError> {
    let mut chars = Vec::new();
    loop {
        let ch = r.bits(char_bits)? as u8;
        chars.push(ch);
        if ch == 0 {
            return Ok(chars);
        }
        if chars.len() > 64 {
            return Err(ImportError::Layout("unterminated offline item name".into()));
        }
    }
}

fn read_offline_realm(r: &mut Reader<'_>) -> Result<Realm, ImportError> {
    let present = r.bits(1)? != 0;
    let data = if present {
        let mut words = Vec::with_capacity(4);
        for _ in 0..4 {
            words.push(r.bits(32)? as u32);
        }
        Some(words)
    } else {
        None
    };
    Ok(Realm { present, data })
}

fn read_offline_stash_stack(r: &mut Reader<'_>) -> Result<StashStack, ImportError> {
    let present = r.bits(1)? != 0;
    let size = if present { Some(r.bits(8)? as u8) } else { None };
    Ok(StashStack { present, size })
}

fn read_offline_stat_list(r: &mut Reader<'_>, tables: &dyn SaveTables) -> Result<ItemStatList, ImportError> {
    let mut stats = Vec::new();
    loop {
        let id = r.bits(16)? as u16;
        if id == OFFLINE_STAT_TERMINATOR {
            stats.push(ItemStat { id: EXTENDED_STAT_ID_TERMINATOR, ..ItemStat::default() });
            break;
        }
        if id >= EXTENDED_STAT_ID_TERMINATOR {
            return Err(ImportError::Layout(format!("offline item stat id {id} exceeds 10-bit extended limit")));
        }
        let col = tables
            .stat(id)
            .ok_or_else(|| ImportError::Layout(format!("no itemstatcost row for item stat {id}")))?;
        if col.save_bits == 0 || col.save_bits > 32 {
            return Err(ImportError::Layout(format!("item stat {id} has invalid Save Bits {}", col.save_bits)));
        }
        let is_pair = matches!(id, 17 | 48 | 50 | 52 | 54 | 57);
        let is_triple = matches!(id, 54 | 57);
        let param = if !is_pair && col.save_param_bits > 0 {
            let p = r.bits(OFFLINE_STAT_PARAM_BITS)?;
            if col.save_param_bits < 32 && (p >> col.save_param_bits) != 0 {
                return Err(ImportError::Layout(format!(
                    "item stat {id} parameter {p} does not fit {} Save Param Bits",
                    col.save_param_bits
                )));
            }
            Some(p)
        } else {
            None
        };
        let value = Some(r.bits(col.save_bits)?);
        let value2 = if is_pair {
            let c2 = tables
                .stat(id + 1)
                .ok_or_else(|| ImportError::Layout(format!("missing grouped stat {}", id + 1)))?;
            Some(r.bits(c2.save_bits)?)
        } else {
            None
        };
        let value3 = if is_triple {
            let c3 = tables
                .stat(id + 2)
                .ok_or_else(|| ImportError::Layout(format!("missing grouped stat {}", id + 2)))?;
            Some(r.bits(c3.save_bits)?)
        } else {
            None
        };
        stats.push(ItemStat { id, param, value, value2, value3 });
    }
    Ok(ItemStatList { stats })
}

fn read_offline_item(r: &mut Reader<'_>, tables: &dyn SaveTables) -> Result<D2rItem, ImportError> {
    let flags = r.bits(32)? as u32;
    let _b105 = r.bits(8)? as u8;
    let ver_bits = r.bits(3)? as u8;
    let format_high = (ver_bits & 1) != 0;
    let format = (ver_bits >> 1) & 3;
    let mode = r.bits(3)? as u8;
    let (ground, stored) = if mode == 3 || mode == 5 {
        (Some(GroundPos { x: r.bits(16)? as u16, y: r.bits(16)? as u16 }), None)
    } else {
        (
            None,
            Some(StoredPos {
                body_loc: r.bits(4)? as u8,
                x: r.bits(4)? as u8,
                y: r.bits(4)? as u8,
                page: r.bits(3)? as u8,
            }),
        )
    };
    let is_ear = flags & 0x1_0000 != 0;
    let is_compact = flags & 0x20_0000 != 0;
    if is_ear && is_compact {
        let ear = Ear {
            class: r.bits(3)? as u8,
            level: r.bits(7)? as u8,
            name: EarName::Name8(Name8 { chars: read_offline_name(r, 7)? }),
        };
        let _ = r.pad_bits();
        return Ok(D2rItem {
            flags,
            format_high,
            format,
            mode,
            ground,
            stored,
            compact: Some(CompactBody {
                ear: Some(ear),
                coded: None,
                realm: Realm { present: false, data: None },
                stack_size: None,
                stash_stack: Some(StashStack { present: false, size: None }),
            }),
            complete: None,
            trailing: Vec::new(),
            pad_bits: 0,
        });
    }

    let code = r.item_code_huffman_extended("code")? as u32;
    let code_bytes = code.to_le_bytes();
    let base = tables.base(code_bytes).ok_or_else(|| {
        ImportError::Layout(format!("unknown item base code {:?}", String::from_utf8_lossy(&code_bytes)))
    })?;

    if is_compact {
        let gold = if base.gold {
            let big = r.bits(1)? != 0;
            let amount = r.bits(if big { 32 } else { 12 })?;
            let player_gold = r.bits(1)? != 0;
            Some(GoldAmount { big, amount, player_gold })
        } else {
            None
        };
        let quest_difficulty = if base.quest && base.quest_diff_check {
            let bits = tables
                .stat(356)
                .ok_or_else(|| ImportError::Layout("missing stat 356 (questitemdifficulty)".into()))?
                .save_bits;
            Some(r.bits(bits)?)
        } else {
            None
        };
        let realm = read_offline_realm(r)?;
        let stash_stack = Some(read_offline_stash_stack(r)?);
        let _ = r.pad_bits();
        return Ok(D2rItem {
            flags,
            format_high,
            format,
            mode,
            ground,
            stored,
            compact: Some(CompactBody {
                ear: None,
                coded: Some(CompactCoded { code, gold, quest_difficulty }),
                realm,
                stack_size: None,
                stash_stack,
            }),
            complete: None,
            trailing: Vec::new(),
            pad_bits: 0,
        });
    }

    let n_socketed = r.bits(3)? as u8;
    let seed = r.bits(32)? as u32;
    let ilvl = r.bits(7)? as u8;
    let quality = r.bits(4)? as u8;
    if !(1..=9).contains(&quality) {
        return Err(ImportError::Layout(format!("invalid item quality {quality}")));
    }
    let has_gfx = r.bits(1)? != 0;
    let gfx = if has_gfx { Some(r.bits(3)? as u8) } else { None };
    let has_auto_affix = r.bits(1)? != 0;
    let auto_affix = if has_auto_affix { Some(r.bits(16)? as u16) } else { None };
    let mut quality_data = match quality {
        1 | 3 => CompleteRestQualityData::FileIndex(FileIndex { index: r.bits(3)? as u8 }),
        2 => {
            let charm = if base.charm {
                Some(CharmAffix { prefix: r.bits(1)? != 0, affix: r.bits(16)? as u16 })
            } else {
                None
            };
            let body_part = if !base.charm && base.body_part { Some(r.bits(10)? as u16) } else { None };
            CompleteRestQualityData::NormalData(NormalData { charm, body_part, scroll: None })
        }
        4 => CompleteRestQualityData::Magic(Magic { prefix: r.bits(16)? as u16, suffix: r.bits(16)? as u16 }),
        5 | 7 => CompleteRestQualityData::QualityRow(QualityRow { row: r.bits(16)? as u16 }),
        6 | 8 => {
            let name1 = r.bits(16)? as u16;
            let name2 = r.bits(16)? as u16;
            let mut affixes = Vec::with_capacity(8);
            for _ in 0..8 {
                let present = r.bits(1)? != 0;
                let affix = if present { Some(r.bits(16)? as u16) } else { None };
                affixes.push(RareSlot { present, affix });
            }
            CompleteRestQualityData::Rare(Rare { name1, name2, affixes })
        }
        9 => CompleteRestQualityData::Tempered(Tempered { name1: r.bits(16)? as u16, name2: r.bits(16)? as u16 }),
        _ => unreachable!(),
    };
    let runeword = if flags & 0x400_0000 != 0 { Some(r.bits(16)? as u16) } else { None };
    let ear = if is_ear {
        Some(Ear {
            class: r.bits(3)? as u8,
            level: r.bits(7)? as u8,
            name: EarName::Name8(Name8 { chars: read_offline_name(r, 7)? }),
        })
    } else {
        None
    };
    let personal_name = if !is_ear && flags & 0x100_0000 != 0 {
        Some(CompleteRestPersonalName::Name8(Name8 { chars: read_offline_name(r, 8)? }))
    } else {
        None
    };
    if base.scroll_or_book {
        let tome = r.bits(5)? as u8;
        if let CompleteRestQualityData::NormalData(n) = &mut quality_data {
            n.scroll = Some(tome);
        }
    }
    let realm = read_offline_realm(r)?;
    let armor_class = if base.armor {
        let bits = tables
            .stat(31)
            .ok_or_else(|| ImportError::Layout("missing stat 31 (armorclass)".into()))?
            .save_bits;
        Some(r.bits(bits)?)
    } else {
        None
    };
    let durability = if base.armor || base.weapon {
        let s73 = tables.stat(73).ok_or_else(|| ImportError::Layout("missing stat 73 (maxdurability)".into()))?;
        let s72 = tables.stat(72).ok_or_else(|| ImportError::Layout("missing stat 72 (durability)".into()))?;
        let max = r.bits(s73.save_bits)?;
        let current = if (max as i64) != s73.save_add { Some(r.bits(s72.save_bits)?) } else { None };
        Some(Durability { max, current })
    } else {
        None
    };
    let gold = if !base.armor && !base.weapon && base.gold {
        let big = r.bits(1)? != 0;
        let amount = r.bits(if big { 32 } else { 12 })?;
        let player_gold = r.bits(1)? != 0;
        Some(GoldAmount { big, amount, player_gold })
    } else {
        None
    };
    let _ts = r.bits(1)?;
    let counted = if base.stackable {
        Some(CountedQuantity { present: true, quantity: Some(r.bits(9)? as u16) })
    } else {
        Some(CountedQuantity { present: false, quantity: None })
    };
    let sockets = if flags & 0x800 != 0 {
        let bits = tables
            .stat(194)
            .ok_or_else(|| ImportError::Layout("missing stat 194 (item_numsockets)".into()))?
            .save_bits;
        Some(r.bits(bits)?)
    } else {
        None
    };
    let stats = if quality == 5 {
        let mask = r.bits(5)? as u8;
        let base_list = read_offline_stat_list(r, tables)?;
        let set1 = if mask & 1 != 0 { Some(read_offline_stat_list(r, tables)?) } else { None };
        let set2 = if mask & 2 != 0 { Some(read_offline_stat_list(r, tables)?) } else { None };
        let set3 = if mask & 4 != 0 { Some(read_offline_stat_list(r, tables)?) } else { None };
        let set4 = if mask & 8 != 0 { Some(read_offline_stat_list(r, tables)?) } else { None };
        let set5 = if mask & 16 != 0 { Some(read_offline_stat_list(r, tables)?) } else { None };
        let runeword_list = if flags & 0x400_0000 != 0 { Some(read_offline_stat_list(r, tables)?) } else { None };
        CompleteRestStats::SetStatLists(SetStatLists {
            mask,
            base: base_list,
            set1,
            set2,
            set3,
            set4,
            set5,
            runeword: runeword_list,
        })
    } else {
        let base_list = read_offline_stat_list(r, tables)?;
        let runeword_list = if flags & 0x400_0000 != 0 { Some(read_offline_stat_list(r, tables)?) } else { None };
        CompleteRestStats::PlainStatLists(PlainStatLists { base: base_list, runeword: runeword_list })
    };
    let chronicle = if flags & 0x1000_0000 != 0 {
        let source = r.bits(16)? as u16;
        let entry = if flags & 0x2000_0000 != 0 {
            ItemChronicleEntry::ChronicleCompact(ChronicleCompact { recipient: r.bits(64)? })
        } else {
            let time = r.bits(32)? as u32;
            let count = r.bits(4)? as u8;
            if count > 8 {
                return Err(ImportError::Layout(format!("chronicle recipient count {count} exceeds 8")));
            }
            let mut recipients = Vec::with_capacity(usize::from(count));
            for _ in 0..count {
                recipients.push(r.bits(64)?);
            }
            ItemChronicleEntry::ChronicleFull(ChronicleFull { time, count, recipients })
        };
        Some(ItemChronicle { source, entry })
    } else {
        None
    };
    let stash_stack = Some(read_offline_stash_stack(r)?);
    let _ = r.pad_bits();
    Ok(D2rItem {
        flags,
        format_high,
        format,
        mode,
        ground,
        stored,
        compact: None,
        complete: Some(CompleteBody {
            code,
            rest: CompleteRest {
                n_socketed,
                seed,
                ilvl,
                quality,
                has_gfx,
                gfx,
                has_auto_affix,
                auto_affix,
                quality_data,
                runeword,
                ear,
                personal_name,
                realm,
                armor_class,
                durability,
                gold,
                quantity: None,
                counted,
                sockets,
                stats,
                chronicle,
                stack_size: None,
                stash_stack,
            },
        }),
        trailing: Vec::new(),
        pad_bits: 0,
    })
}

/// Ensures `D2rItem` fields match extended expectations cleanly (no-op helper for re-export checks).
#[allow(dead_code)]
fn _assert_types(_: di::Params) {}
