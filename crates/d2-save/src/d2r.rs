//! The D2R character save (.d2s versions 97 to 105), read and written whole through the generated layouts:
//! [`layout::d2r_head`](crate::layout::d2r_head) (header, quests, waypoints, NPC introductions),
//! [`layout::char_stats`](crate::layout::char_stats) ("gf"), [`layout::skills`](crate::layout::skills) ("if") and
//! [`layout::d2r_item_lists`](crate::layout::d2r_item_lists) (the item lists, corpses, mercenary, golem and demon
//! sections). Widths come from the caller's tables ([`SaveTables`]), the ones the save was written with.
//!
//! Only content the loaded tables have is accepted: an item code or stat id without a row is an error
//! ([`D2rError::NotInTables`]), so a caller that leaves the content of a later expansion out of its tables gets a
//! clear error for a save that holds such content. The default reader refuses a Warlock or a bound demon
//! ([`Unsupported`]). Use [`D2rSave::parse_native`] and [`D2rSave::encode_native`] for retail version 105.

use std::{collections::BTreeMap, fmt};

use d2_bits::{Error as LayoutError, ErrorKind, Reader, Writer};
use d2_tables::{BaseColumns, DataProfile, SaveTables, StatColumns};

use crate::layout::char_stats::{self, CharStats};
use crate::layout::d2r_head::{self, D2rHead, HeaderLadder};
use crate::layout::d2r_item_lists::{self, D2rItemLists, Record};
use crate::layout::skills::{self, Skills};
use crate::save_header::{MAGIC, VERSION as CLASSIC_VERSION, checksum};

/// The first D2R save version.
pub const FIRST_VERSION: u32 = 97;
/// The last D2R save version this crate reads and writes.
pub const LAST_VERSION: u32 = 105;
/// The version a new D2R save is written in.
pub const DEFAULT_VERSION: u32 = 105;
/// Distinct save version discriminator for [`DataProfile::D2r34Extended`] saves (`[0x69, 0x00, b'D', b'X']`).
pub const EXTENDED_VERSION: u32 = 0x5844_0069;
/// Raw offline extended save header version (`[0x05, 0x00, b'R', b'D']`), accepted only by the offline importer.
pub const OFFLINE_EXTENDED_VERSION: u32 = 0x4452_0005;
/// Recommended save subdirectory separating extended profile saves and stashes from vanilla/retail saves.
pub const EXTENDED_SAVE_SUBDIR: &str = "extended";
/// Custom extended 16x16 inventory engine page index (stored on disk as [`EXTENDED_CUSTOM_STORED_PAGE`]).
pub const EXTENDED_CUSTOM_ENGINE_PAGE: u8 = 6;
/// Stored `StoredPos::page` value (`engine_page + 1`) for the extended 16x16 custom inventory page.
pub const EXTENDED_CUSTOM_STORED_PAGE: u8 = 7;
/// Extended custom inventory / stash grid width.
pub const EXTENDED_CUSTOM_GRID_WIDTH: u8 = 16;
/// Extended custom inventory / stash grid height.
pub const EXTENDED_CUSTOM_GRID_HEIGHT: u8 = 16;
/// The last class id of the seven classic classes (Amazon 0 to Assassin 6).
pub const LAST_CLASSIC_CLASS: u8 = 6;
/// Magic that opens the skill-spend block of an extended save ([`D2rSave::skill_spends`]).
pub const EXTENDED_SKILL_SPENDS_MAGIC: [u8; 4] = *b"XSK1";
/// Footer magic that closes the skill-spend block, after its total length.
const EXTENDED_SKILL_SPENDS_FOOTER: [u8; 4] = *b"XSKE";
/// Bytes of the block around its payload: magic, payload length, total length and footer magic.
const SKILL_SPENDS_FRAME: usize = 16;

/// Returns the isolated save subdirectory for `profile`, or `None` for vanilla/legacy profiles.
pub const fn save_subdir(profile: DataProfile) -> Option<&'static str> {
    match profile {
        DataProfile::D2r34Extended => Some(EXTENDED_SAVE_SUBDIR),
        DataProfile::Legacy114d | DataProfile::D2r34Vanilla => None,
    }
}

const NATIVE_VERSION: u32 = 105;
const WARLOCK_CLASS: u8 = 7;

/// Header game versions (`game_version`).
pub mod game_version {
    /// A classic (not expansion) character.
    pub const CLASSIC: u8 = 1;
    /// An expansion character.
    pub const EXPANSION: u8 = 2;
    /// A character of the Reign of the Warlock expansion.
    pub const WARLOCK: u8 = 3;
}

/// The format of a save file, from its version.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveFormat {
    /// The classic 1.14d save (version 96).
    Classic,
    /// A D2R save, with its version (97 to 105).
    D2r(u32),
}

impl SaveFormat {
    /// The format of `bytes`, from the magic and the version, using the vanilla/classic rules.
    /// Extended saves and unimported offline `05 'RD'` saves are refused with explicit errors.
    pub fn detect(bytes: &[u8]) -> Result<Self, FormatError> {
        Self::detect_for_profile(bytes, DataProfile::D2r34Vanilla)
    }

    /// The format of `bytes` under an explicit [`DataProfile`].
    /// Vanilla readers refuse extended saves; extended readers refuse raw vanilla/classic and offline `05 'RD'` saves.
    pub fn detect_for_profile(bytes: &[u8], profile: DataProfile) -> Result<Self, FormatError> {
        if bytes.len() < 8 {
            return Err(FormatError::Short(bytes.len()));
        }
        if bytes[..4] != MAGIC {
            return Err(FormatError::Magic);
        }
        let version = u32::from_le_bytes(bytes[4..8].try_into().expect("4 bytes"));
        if (0..=15).contains(&version) && is_shared_stash(bytes) {
            return Err(FormatError::SharedStash);
        }
        if version == OFFLINE_EXTENDED_VERSION {
            return Err(FormatError::OfflineExtended);
        }
        match profile {
            DataProfile::Legacy114d => match version {
                CLASSIC_VERSION => Ok(Self::Classic),
                EXTENDED_VERSION => Err(FormatError::Extended),
                _ => Err(FormatError::Version(version)),
            },
            DataProfile::D2r34Vanilla => match version {
                CLASSIC_VERSION => Ok(Self::Classic),
                FIRST_VERSION..=LAST_VERSION => Ok(Self::D2r(version)),
                EXTENDED_VERSION => Err(FormatError::Extended),
                _ => Err(FormatError::Version(version)),
            },
            DataProfile::D2r34Extended => match version {
                EXTENDED_VERSION => Ok(Self::D2r(EXTENDED_VERSION)),
                CLASSIC_VERSION | FIRST_VERSION..=LAST_VERSION => Err(FormatError::RequiresImport { version }),
                _ => Err(FormatError::Version(version)),
            },
        }
    }

    /// Whether this format is the distinct [`DataProfile::D2r34Extended`] save format.
    pub const fn is_extended(self) -> bool {
        matches!(self, Self::D2r(EXTENDED_VERSION))
    }

    /// The save version.
    pub fn version(self) -> u32 {
        match self {
            Self::Classic => CLASSIC_VERSION,
            Self::D2r(v) => v,
        }
    }
}

/// Whether `bytes` start like a D2R shared stash (.d2i) tab: the magic, a small stash format word, then a D2R
/// save version (retail or extended).
fn is_shared_stash(bytes: &[u8]) -> bool {
    if bytes.len() < 12 {
        return false;
    }
    let ver = u32::from_le_bytes(bytes[8..12].try_into().expect("4 bytes"));
    ver == EXTENDED_VERSION || (FIRST_VERSION..=0xFF).contains(&ver)
}

/// Why a file is not a save this crate reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// Fewer than 8 bytes.
    Short(usize),
    /// Not the save magic.
    Magic,
    /// A version that is not supported for the active profile.
    Version(u32),
    /// A D2R shared stash (.d2i): it has no classic counterpart and is not a character save.
    SharedStash,
    /// An extended save ([`EXTENDED_VERSION`]) opened with a vanilla/legacy reader.
    Extended,
    /// An unimported offline extended save (`05 'RD'`); convert with `d2r_extended_save_import` first.
    OfflineExtended,
    /// A raw retail/classic save opened with an extended reader; convert with `d2r_extended_save_import` first.
    RequiresImport { version: u32 },
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Short(n) => write!(f, "a save needs at least 8 bytes, got {n}"),
            Self::Magic => f.write_str("not a character save (bad magic)"),
            Self::Version(v) => write!(
                f,
                "save version {v} is not supported (classic {CLASSIC_VERSION}, D2R {FIRST_VERSION} to {LAST_VERSION})"
            ),
            Self::SharedStash => {
                f.write_str("a D2R shared stash (.d2i), not a character save; it has no classic counterpart")
            }
            Self::Extended => f.write_str("an extended D2R save; vanilla readers cannot open it"),
            Self::OfflineExtended => f.write_str(
                "an unimported offline extended save (05 'RD'); convert it with d2r_extended_save_import first",
            ),
            Self::RequiresImport { version } => write!(
                f,
                "save version {version} is not an extended save; import it with d2r_extended_save_import first"
            ),
        }
    }
}

impl std::error::Error for FormatError {}

/// Content outside the selected save mode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unsupported {
    /// A class unavailable in this game version or save mode (7 is the Warlock).
    Class(u8),
    /// A bound demon in the demon section.
    Demon,
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Class(7) => f.write_str("the Warlock class (Reign of the Warlock) is not supported"),
            Self::Class(c @ (5 | 6)) => write!(f, "class {c} requires an expansion character"),
            Self::Class(c) => write!(f, "class {c} is not one of the seven classic classes"),
            Self::Demon => f.write_str("a bound demon (Reign of the Warlock) is not supported"),
        }
    }
}

/// A D2R save read or write error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum D2rError {
    /// Not a D2R save.
    Format(FormatError),
    /// A classic version-96 save where a D2R save was expected.
    Classic,
    /// The header size field is not the file length.
    Size { header: u32, file: usize },
    /// The stored checksum is not the checksum of the file.
    Checksum { stored: u32, computed: u32 },
    /// A section does not decode or encode.
    Layout { section: &'static str, error: LayoutError },
    /// An item code or stat id the loaded tables have no row for.
    NotInTables { section: &'static str, error: LayoutError },
    /// Content of a later expansion.
    Unsupported(Unsupported),
}

impl fmt::Display for D2rError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(e) => e.fmt(f),
            Self::Classic => f.write_str("a classic version 96 save, not a D2R save"),
            Self::Size { header, file } => write!(f, "the header size {header} is not the file length {file}"),
            Self::Checksum { stored, computed } => {
                write!(f, "checksum {stored:#010x} stored, {computed:#010x} computed")
            }
            Self::Layout { section, error } => write!(f, "{section}: {error}"),
            Self::NotInTables { section, error } => write!(
                f,
                "{section}: {error}; the loaded tables have no such row (content they leave out, such as Reign of the \
                 Warlock items, is not supported)"
            ),
            Self::Unsupported(u) => u.fmt(f),
        }
    }
}

impl std::error::Error for D2rError {}

impl From<FormatError> for D2rError {
    fn from(e: FormatError) -> Self {
        Self::Format(e)
    }
}

impl From<Unsupported> for D2rError {
    fn from(e: Unsupported) -> Self {
        Self::Unsupported(e)
    }
}

fn layout_error(section: &'static str) -> impl Fn(LayoutError) -> D2rError {
    move |error| match error.kind {
        ErrorKind::Table => D2rError::NotInTables { section, error },
        _ => D2rError::Layout { section, error },
    }
}

fn invalid(section: &'static str, reason: &'static str) -> D2rError {
    D2rError::Layout { section, error: LayoutError::new(ErrorKind::Invalid, reason) }
}

fn take_bytes<const N: usize>(input: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = input.split_first_chunk::<N>()?;
    *input = rest;
    Some(*head)
}

/// Where the skill-spend block starts in `trailing`, if its footer or an opening magic is there. A block that
/// does not frame exactly is an error rather than unrelated trailing bytes.
fn skill_spends_start(trailing: &[u8]) -> Result<Option<usize>, D2rError> {
    let bad = |reason| invalid("skill spends", reason);
    if !trailing.ends_with(&EXTENDED_SKILL_SPENDS_FOOTER) {
        return if trailing.windows(EXTENDED_SKILL_SPENDS_MAGIC.len()).any(|w| w == EXTENDED_SKILL_SPENDS_MAGIC) {
            Err(bad("block lacks its footer"))
        } else {
            Ok(None)
        };
    }
    let end = trailing.len() - 4;
    let total = end
        .checked_sub(4)
        .map(|at| u32::from_le_bytes(trailing[at..end].try_into().expect("four bytes")) as usize)
        .filter(|&total| (SKILL_SPENDS_FRAME..=trailing.len()).contains(&total))
        .ok_or_else(|| bad("invalid block length"))?;
    let start = trailing.len() - total;
    let payload = u32::from_le_bytes(trailing[start + 4..start + 8].try_into().expect("four bytes")) as usize;
    if trailing[start..start + 4] != EXTENDED_SKILL_SPENDS_MAGIC || payload != total - SKILL_SPENDS_FRAME {
        return Err(bad("block framing mismatch"));
    }
    Ok(Some(start))
}

/// Demon stats use the character stat layout with full 32-bit values. Keep the original bytes, including
/// the final padding bits, and use the generated reader to check the list against the installed tables.
struct DemonTables<'a>(&'a dyn SaveTables);

impl SaveTables for DemonTables<'_> {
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

/// A whole D2R save.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct D2rSave {
    /// Header, quests, waypoints and NPC introductions. `header.size` and `header.checksum` are the values read;
    /// [`D2rSave::encode`] writes the ones of the bytes it gives.
    pub head: D2rHead,
    /// The "gf" character stats.
    pub stats: CharStats,
    /// The "if" skill ranks.
    pub skills: Skills,
    /// The item sections to the end of the file (`trailing`: bytes after the last section).
    pub items: D2rItemLists,
}

impl D2rSave {
    /// Reads a D2R save: the version must be 97 to 105, the size field the file length and the checksum right.
    /// Then the content is checked ([`Self::check_supported`]).
    pub fn parse(bytes: &[u8], tables: &dyn SaveTables) -> Result<Self, D2rError> {
        let save = Self::parse_unchecked(bytes, tables)?;
        save.check_file(bytes)?;
        save.check_supported()?;
        Ok(save)
    }

    /// Reads a retail version 105 save (under vanilla tables) or an extended save ([`EXTENDED_VERSION`], under
    /// [`DataProfile::D2r34Extended`]), including Warlocks and their bound demons. Game version 3 requires
    /// a complete demon section even when empty. The monster record and its stat bytes stay in the item tail.
    pub fn parse_native(bytes: &[u8], tables: &dyn SaveTables) -> Result<Self, D2rError> {
        let save = Self::read_sections(bytes, tables, true)?;
        save.check_file(bytes)?;
        save.check_native_items(tables)?;
        Ok(save)
    }

    /// Reads an extended D2R save ([`EXTENDED_VERSION`]); requires [`DataProfile::D2r34Extended`] tables and
    /// refuses raw retail/classic and unimported offline `05 'RD'` saves.
    pub fn parse_extended(bytes: &[u8], tables: &dyn SaveTables) -> Result<Self, D2rError> {
        if !tables.data_profile().is_extended() {
            return Err(invalid("profile", "extended saves require DataProfile::D2r34Extended tables"));
        }
        Self::parse_native(bytes, tables)
    }

    fn check_file(&self, bytes: &[u8]) -> Result<(), D2rError> {
        let file = bytes.len();
        if self.head.header.size as usize != file {
            return Err(D2rError::Size { header: self.head.header.size, file });
        }
        let computed = checksum(bytes);
        if self.head.header.checksum != computed {
            return Err(D2rError::Checksum { stored: self.head.header.checksum, computed });
        }
        Ok(())
    }

    /// Reads a D2R save without the size, checksum and demon checks. Still requires a classic class.
    pub fn parse_unchecked(bytes: &[u8], tables: &dyn SaveTables) -> Result<Self, D2rError> {
        Self::read_sections(bytes, tables, false)
    }

    fn read_sections(bytes: &[u8], tables: &dyn SaveTables, native: bool) -> Result<Self, D2rError> {
        let profile = tables.data_profile();
        match SaveFormat::detect_for_profile(bytes, profile)? {
            SaveFormat::Classic => return Err(D2rError::Classic),
            SaveFormat::D2r(v) if native && !profile.is_extended() && v != NATIVE_VERSION => {
                return Err(invalid("header", "native saves require version 105"));
            }
            SaveFormat::D2r(v) if profile.is_extended() && v != EXTENDED_VERSION => {
                return Err(FormatError::RequiresImport { version: v }.into());
            }
            SaveFormat::D2r(_) => {}
        }
        let r = &mut Reader::new(bytes);
        let head = D2rHead::read(r, &d2r_head::Params {}).map_err(layout_error("header"))?;
        if native {
            check_native_head(&head)?;
        } else if head.header.class > LAST_CLASSIC_CLASS {
            return Err(Unsupported::Class(head.header.class).into());
        }
        let stats = CharStats::read(r, &char_stats::Params {}, tables).map_err(layout_error("character stats"))?;
        let skills = Skills::read(r, &skills::Params { count: i64::from(head.header.skills) })
            .map_err(layout_error("skills"))?;
        let params = item_params(&head);
        let mut items = D2rItemLists::read(r, &params, tables).map_err(layout_error("items"))?;
        items.trailing = r.rest();
        Ok(Self { head, stats, skills, items })
    }

    fn check_native_items(&self, tables: &dyn SaveTables) -> Result<(), D2rError> {
        if self.items.corpses.count > 1 {
            return Err(invalid("corpses", "expected at most one corpse"));
        }
        // A changed game version must not turn a known section into unexamined trailing bytes.
        let trailing = &self.items.trailing;
        if (!self.expansion() && trailing.starts_with(b"jf")) || trailing.starts_with(b"\x01\0lf") {
            return Err(invalid("items", "unexpected expansion or demon section"));
        }
        self.skill_spends()?;
        let Some(tail) = &self.items.tail else { return Ok(()) };
        if tail.golem.present > 1 {
            return Err(invalid("golem", "invalid presence flag"));
        }
        if self.game_version() == game_version::WARLOCK {
            let section = tail.demon.as_ref().ok_or_else(|| invalid("demon", "missing or incomplete section"))?;
            if section.present > 1 {
                return Err(invalid("demon", "invalid presence flag"));
            }
            if let Some(demon) = &section.demon {
                if self.class() != WARLOCK_CLASS {
                    return Err(Unsupported::Demon.into());
                }
                let stats = CharStats::decode(&demon.stats, &char_stats::Params {}, &DemonTables(tables))
                    .map_err(layout_error("demon stats"))?;
                if !stats.trailing.is_empty() {
                    return Err(invalid("demon stats", "stat list ends before its declared length"));
                }
            } else if !trailing.is_empty()
                && let Ok(orphan) = d2r_item_lists::Demon::read(&mut Reader::new(trailing), &item_params(&self.head), tables)
                && orphan.stats.starts_with(b"gf")
            {
                return Err(invalid("demon", "presence flag is clear but a demon record follows"));
            }
        }
        Ok(())
    }

    /// Writes a retail version 105 save with a fresh size and checksum. Refuses inconsistent edits,
    /// including changes that would move demon data into another section or the trailing bytes.
    pub fn encode_native(&self, tables: &dyn SaveTables) -> Result<Vec<u8>, D2rError> {
        let bytes = self.write_sections(tables)?;
        // Generated writers emit the supplied vectors and optional fields verbatim. Check their counts,
        // conditional fields and widths together by requiring the reader to recover the same model.
        let mut read_back = Self::parse_native(&bytes, tables)?;
        read_back.head.header.size = self.head.header.size;
        read_back.head.header.checksum = self.head.header.checksum;
        if &read_back != self {
            return Err(invalid("save", "encoded sections do not match the supplied fields"));
        }
        Ok(bytes)
    }

    /// Writes an extended D2R save ([`EXTENDED_VERSION`]) with a fresh size and checksum, and verifies it
    /// round-trips under `tables`. Requires [`DataProfile::D2r34Extended`] tables.
    pub fn encode_extended(&self, tables: &dyn SaveTables) -> Result<Vec<u8>, D2rError> {
        if !tables.data_profile().is_extended() {
            return Err(invalid("profile", "extended saves require DataProfile::D2r34Extended tables"));
        }
        if self.version() != EXTENDED_VERSION {
            return Err(FormatError::Version(self.version()).into());
        }
        self.encode_native(tables)
    }

    /// Writes a D2R save for one of the seven original classes with a fresh size and checksum.
    /// Use [`Self::encode_native`] for a Warlock.
    pub fn encode(&self, tables: &dyn SaveTables) -> Result<Vec<u8>, D2rError> {
        if self.class() > LAST_CLASSIC_CLASS {
            return Err(Unsupported::Class(self.class()).into());
        }
        self.write_sections(tables)
    }

    fn write_sections(&self, tables: &dyn SaveTables) -> Result<Vec<u8>, D2rError> {
        let version = self.version();
        if tables.data_profile().is_extended() {
            if version != EXTENDED_VERSION {
                return Err(FormatError::Version(version).into());
            }
        } else if version == EXTENDED_VERSION {
            return Err(FormatError::Extended.into());
        } else if !(FIRST_VERSION..=LAST_VERSION).contains(&version) {
            return Err(FormatError::Version(version).into());
        }
        let mut w = Writer::default();
        self.head.write(&mut w);
        self.stats.write(&mut w, tables).map_err(layout_error("character stats"))?;
        self.skills.write(&mut w);
        self.items.write(&mut w, tables).map_err(layout_error("items"))?;
        let mut bytes = w.finish();
        let size = u32::try_from(bytes.len()).map_err(|_| D2rError::Size { header: u32::MAX, file: bytes.len() })?;
        bytes[8..12].copy_from_slice(&size.to_le_bytes());
        let sum = checksum(&bytes);
        bytes[12..16].copy_from_slice(&sum.to_le_bytes());
        Ok(bytes)
    }

    /// The content checks of [`Self::parse`]: a classic class and no bound demon.
    pub fn check_supported(&self) -> Result<(), Unsupported> {
        if self.class() > LAST_CLASSIC_CLASS {
            return Err(Unsupported::Class(self.class()));
        }
        let demon = self.items.tail.as_ref().and_then(|t| t.demon.as_ref());
        if demon.is_some_and(|d| d.present != 0 || d.demon.is_some()) {
            return Err(Unsupported::Demon);
        }
        Ok(())
    }

    /// The exact points spent on each rank of each skill, in purchase order, from the skill-spend block that
    /// closes the trailing bytes of an extended save. `None` when the save carries no block (a vanilla save
    /// or an extended save written before the block existed); an error when the block is malformed.
    ///
    /// Block layout: `XSK1`, payload length (`u32`), payload (`entries: u16`, then per skill ascending
    /// `skill: u16, ranks: u16, cost: i32 * ranks`), total block length (`u32`), `XSKE`.
    pub fn skill_spends(&self) -> Result<Option<BTreeMap<u16, Vec<i32>>>, D2rError> {
        if self.version() != EXTENDED_VERSION {
            return Ok(None);
        }
        let trailing = self.items.trailing.as_slice();
        let Some(start) = skill_spends_start(trailing)? else { return Ok(None) };
        let bad = |reason| invalid("skill spends", reason);
        let mut payload = &trailing[start + 8..trailing.len() - 8];
        let word = |p: &mut &[u8], what| take_bytes::<2>(p).map(u16::from_le_bytes).ok_or_else(|| bad(what));
        let entries = word(&mut payload, "truncated entry count")?;
        let mut spends = BTreeMap::new();
        for _ in 0..entries {
            let skill = word(&mut payload, "truncated skill id")?;
            let ranks = word(&mut payload, "truncated rank count")?;
            let mut costs = Vec::with_capacity(usize::from(ranks));
            for _ in 0..ranks {
                let raw = take_bytes::<4>(&mut payload).ok_or_else(|| bad("truncated rank cost"))?;
                costs.push(i32::from_le_bytes(raw));
            }
            if ranks == 0 || costs.iter().any(|&cost| cost < 0) {
                return Err(bad("empty skill or negative rank cost"));
            }
            if spends.last_key_value().is_some_and(|(&last, _)| last >= skill) {
                return Err(bad("skills not in ascending order"));
            }
            spends.insert(skill, costs);
        }
        if !payload.is_empty() {
            return Err(bad("bytes after the last skill"));
        }
        Ok(Some(spends))
    }

    /// Replaces the skill-spend block ([`Self::skill_spends`]) with one for `spends`, or removes it when no
    /// skill has a recorded rank. Other trailing bytes stay. Only extended saves take a block.
    pub fn set_skill_spends(&mut self, spends: &BTreeMap<u16, Vec<i32>>) -> Result<(), D2rError> {
        let spends: BTreeMap<u16, &[i32]> =
            spends.iter().filter(|(_, ranks)| !ranks.is_empty()).map(|(&skill, ranks)| (skill, ranks.as_slice())).collect();
        if self.version() != EXTENDED_VERSION {
            return if spends.is_empty() { Ok(()) } else { Err(FormatError::Version(self.version()).into()) };
        }
        let bad = |reason| invalid("skill spends", reason);
        if spends.values().any(|ranks| ranks.iter().any(|&cost| cost < 0)) {
            return Err(bad("negative rank cost"));
        }
        if let Some(start) = skill_spends_start(&self.items.trailing)? {
            self.items.trailing.truncate(start);
        }
        if spends.is_empty() {
            return Ok(());
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&u16::try_from(spends.len()).map_err(|_| bad("too many skills"))?.to_le_bytes());
        for (skill, ranks) in spends {
            payload.extend_from_slice(&skill.to_le_bytes());
            payload.extend_from_slice(&u16::try_from(ranks.len()).map_err(|_| bad("too many ranks"))?.to_le_bytes());
            payload.extend(ranks.iter().flat_map(|cost| cost.to_le_bytes()));
        }
        let payload_len = u32::try_from(payload.len()).map_err(|_| bad("block too large"))?;
        let total = payload_len.checked_add(SKILL_SPENDS_FRAME as u32).ok_or_else(|| bad("block too large"))?;
        let trailing = &mut self.items.trailing;
        trailing.extend_from_slice(&EXTENDED_SKILL_SPENDS_MAGIC);
        trailing.extend_from_slice(&payload_len.to_le_bytes());
        trailing.extend_from_slice(&payload);
        trailing.extend_from_slice(&total.to_le_bytes());
        trailing.extend_from_slice(&EXTENDED_SKILL_SPENDS_FOOTER);
        Ok(())
    }

    /// The save version.
    pub fn version(&self) -> u32 {
        self.head.header.version
    }

    /// The character name: the 16-byte header name up to version 97, the UTF-8 preview name from 98.
    pub fn name(&self) -> String {
        let h = &self.head.header;
        let raw = match (&h.name, h.version) {
            (Some(name), ..=97) => name.as_slice(),
            _ => h.preview_name.as_slice(),
        };
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    }

    /// The class id (0 Amazon to 6 Assassin, and 7 Warlock in native mode).
    pub fn class(&self) -> u8 {
        self.head.header.class
    }

    /// The character level of the header.
    pub fn level(&self) -> u8 {
        self.head.header.level
    }

    /// The header game version ([`game_version`]); 0 when the header has no ladder block.
    pub fn game_version(&self) -> u8 {
        header_game_version(&self.head)
    }

    /// Whether the character is an expansion character.
    pub fn expansion(&self) -> bool {
        is_expansion(&self.head)
    }

    /// Whether the header holds a hireling identity.
    pub fn has_mercenary(&self) -> bool {
        has_mercenary(&self.head)
    }

    /// Every item record of the save with where it is: the player list, the corpses, the mercenary list and the
    /// golem item (socketed items follow inside their record).
    pub fn records(&self) -> Vec<(ItemPlace, &Record)> {
        let mut out: Vec<(ItemPlace, &Record)> = self.items.player.items.iter().map(|r| (ItemPlace::Player, r)).collect();
        for (i, c) in self.items.corpses.corpses.iter().enumerate() {
            out.extend(c.items.items.iter().map(|r| (ItemPlace::Corpse(i), r)));
        }
        if let Some(tail) = &self.items.tail {
            if let Some(list) = &tail.mercenary.items {
                out.extend(list.items.iter().map(|r| (ItemPlace::Mercenary, r)));
            }
            out.extend(tail.golem.item.iter().map(|r| (ItemPlace::Golem, r)));
        }
        out
    }
}

/// Where an item record of a save is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemPlace {
    Player,
    Corpse(usize),
    Mercenary,
    Golem,
}

fn header_game_version(head: &D2rHead) -> u8 {
    match &head.header.ladder {
        HeaderLadder::LadderV97(l) => l.game_version,
        HeaderLadder::LadderV104(l) => l.game_version,
        HeaderLadder::NoCase => 0,
    }
}

fn check_native_head(head: &D2rHead) -> Result<(), D2rError> {
    let last_class = match header_game_version(head) {
        game_version::CLASSIC => 4,
        game_version::EXPANSION => LAST_CLASSIC_CLASS,
        game_version::WARLOCK => WARLOCK_CLASS,
        _ => return Err(invalid("header", "unknown game version")),
    };
    if head.header.class > last_class {
        return Err(Unsupported::Class(head.header.class).into());
    }
    if head.header.stats != 16 || head.header.skills != 30 {
        return Err(invalid("header", "invalid retail stat or skill count"));
    }
    if (head.quests.version, head.quests.size) != (6, 298) {
        return Err(invalid("quests", "invalid version or size"));
    }
    if (head.waypoints.unk_02, head.waypoints.size) != (1, 80) {
        return Err(invalid("waypoints", "invalid version or size"));
    }
    if head.intro.size != 52 {
        return Err(invalid("player intro", "invalid size"));
    }
    Ok(())
}

fn is_expansion(head: &D2rHead) -> bool {
    if head.header.version >= 104 {
        header_game_version(head) > game_version::CLASSIC
    } else {
        head.header.status & 0x20 != 0
    }
}

fn has_mercenary(head: &D2rHead) -> bool {
    let m = &head.header.merc;
    m.seed != 0 || m.name != 0 || m.experience != 0
}

/// The parameters of the item sections of a save with this head.
pub fn item_params(head: &D2rHead) -> d2r_item_lists::Params {
    let version = head.header.version;
    d2r_item_lists::Params {
        version: i64::from(version),
        mercenary: has_mercenary(head),
        expansion: is_expansion(head),
        demon: version >= 103 && header_game_version(head) == game_version::WARLOCK,
    }
}
