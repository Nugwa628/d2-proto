//! Extended shared stash (`DataProfile::D2r34Extended`): supports variable regular 10x10 pages,
//! primary and extra stackable advanced tabs, 16x16 extended grid tabs, and the account Chronicle.

use std::io;

use d2_bits::Reader;
use d2_tables::SaveTables;

use crate::layout::d2r_stash::{Chronicle, D2rStash, Header, Params};

use super::chronicle::{self, ChronicleEntry};
use super::{
    EXTENDED_GRID_MAX_ITEMS, EXTENDED_STASH_FORMAT, EXTENDED_STASH_VERSION, SHARED_PAGES, TAB_KIND_ADVANCED,
    TAB_KIND_CHRONICLE, TAB_KIND_EXTENDED_ADVANCED, TAB_KIND_EXTENDED_GRID, TAB_KIND_REGULAR, Tab,
    check_header_version, header_with, invalid,
};

/// One section of an [`ExtendedStash`], preserving section order and per-section header metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtendedSection {
    /// Standard 10x10 shared stash grid page (`kind == 0`).
    Regular(Tab),
    /// Primary advanced stackable stash page (`kind == 1`).
    Advanced(Tab),
    /// Extended 16x16 grid stash page (`kind == 3`).
    ExtendedGrid(Tab),
    /// Additional stackable collectible/orb advanced tab (`kind == 4`).
    ExtendedAdvanced(Tab),
    /// Account Chronicle section (`kind == 2`), stored as raw validated bytes.
    Chronicle(Vec<u8>),
}

impl ExtendedSection {
    pub fn kind(&self) -> u8 {
        match self {
            Self::Regular(_) => TAB_KIND_REGULAR,
            Self::Advanced(_) => TAB_KIND_ADVANCED,
            Self::ExtendedGrid(_) => TAB_KIND_EXTENDED_GRID,
            Self::ExtendedAdvanced(_) => TAB_KIND_EXTENDED_ADVANCED,
            Self::Chronicle(_) => TAB_KIND_CHRONICLE,
        }
    }

    pub fn tab(&self) -> Option<&Tab> {
        match self {
            Self::Regular(t) | Self::Advanced(t) | Self::ExtendedGrid(t) | Self::ExtendedAdvanced(t) => Some(t),
            Self::Chronicle(_) => None,
        }
    }

    pub fn tab_mut(&mut self) -> Option<&mut Tab> {
        match self {
            Self::Regular(t) | Self::Advanced(t) | Self::ExtendedGrid(t) | Self::ExtendedAdvanced(t) => Some(t),
            Self::Chronicle(_) => None,
        }
    }
}

/// Variable-section shared stash for [`d2_tables::DataProfile::D2r34Extended`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtendedStash {
    pub sections: Vec<ExtendedSection>,
}

impl ExtendedStash {
    /// Creates an empty extended stash with `regular_pages` 10x10 pages, one primary advanced page,
    /// `extra_advanced_tabs` extra stackable tabs, `extended_grid_tabs` 16x16 grid pages, and an empty Chronicle.
    pub fn empty(regular_pages: usize, extra_advanced_tabs: usize, extended_grid_tabs: usize) -> Self {
        let mut sections = Vec::with_capacity(regular_pages + extra_advanced_tabs + extended_grid_tabs + 2);
        for _ in 0..regular_pages {
            sections.push(ExtendedSection::Regular(Tab::empty_extended(TAB_KIND_REGULAR)));
        }
        sections.push(ExtendedSection::Advanced(Tab::empty_extended(TAB_KIND_ADVANCED)));
        for _ in 0..extra_advanced_tabs {
            sections.push(ExtendedSection::ExtendedAdvanced(Tab::empty_extended(TAB_KIND_EXTENDED_ADVANCED)));
        }
        for _ in 0..extended_grid_tabs {
            sections.push(ExtendedSection::ExtendedGrid(Tab::empty_extended(TAB_KIND_EXTENDED_GRID)));
        }
        sections.push(ExtendedSection::Chronicle(empty_chronicle_bytes()));
        Self { sections }
    }

    /// Default extended stash: 5 regular 10x10 pages, 1 primary advanced tab, 2 extra stackable tabs, and Chronicle.
    pub fn default_extended() -> Self {
        Self::empty(SHARED_PAGES, 2, 0)
    }

    /// Splits raw extended stash bytes into validated per-section slices.
    pub fn sections(mut bytes: &[u8]) -> io::Result<Vec<&[u8]>> {
        if bytes.is_empty() {
            return Err(invalid("empty extended stash"));
        }
        let mut out = Vec::new();
        let mut chronicle_count = 0usize;
        while !bytes.is_empty() {
            let h = Header::read(&mut Reader::new(bytes), &Params {}).map_err(invalid)?;
            check_header_version(&h, true)?;
            let (part, rest) =
                bytes.split_at_checked(usize::from(h.length)).ok_or_else(|| invalid("truncated stash section"))?;
            let section = D2rStash::decode(part).map_err(invalid)?;
            match h.kind {
                TAB_KIND_CHRONICLE => {
                    chronicle_count += 1;
                    let c = section.chronicle.ok_or_else(|| invalid("missing Chronicle"))?;
                    chronicle::validate(&c, &section.trailing)?;
                }
                TAB_KIND_REGULAR | TAB_KIND_ADVANCED | TAB_KIND_EXTENDED_GRID | TAB_KIND_EXTENDED_ADVANCED => {
                    let list = section.items.ok_or_else(|| invalid("missing stash item list"))?;
                    let max_items = match h.kind {
                        TAB_KIND_REGULAR => Some(100usize),
                        TAB_KIND_EXTENDED_GRID => Some(EXTENDED_GRID_MAX_ITEMS),
                        _ => None,
                    };
                    if max_items.is_some_and(|m| usize::from(list.count) > m)
                        || usize::from(list.count) > section.trailing.len() / 6
                        || (list.count == 0 && !section.trailing.is_empty())
                    {
                        return Err(invalid("invalid stash item count"));
                    }
                }
                _ => return Err(invalid("unknown extended stash section kind")),
            }
            out.push(part);
            bytes = rest;
        }
        if chronicle_count > 1 {
            return Err(invalid("multiple Chronicle sections in extended stash"));
        }
        Ok(out)
    }

    /// Parses an extended stash under [`d2_tables::DataProfile::D2r34Extended`] tables.
    pub fn parse(bytes: &[u8], tables: &dyn SaveTables) -> io::Result<Self> {
        if !tables.data_profile().is_extended() {
            return Err(invalid("ExtendedStash requires DataProfile::D2r34Extended tables"));
        }
        let mut sections = Vec::new();
        for part in Self::sections(bytes)? {
            let section = D2rStash::decode(part).map_err(invalid)?;
            let entry = match section.header.kind {
                TAB_KIND_REGULAR => ExtendedSection::Regular(Tab::parse(section, tables, EXTENDED_STASH_VERSION)?),
                TAB_KIND_ADVANCED => ExtendedSection::Advanced(Tab::parse(section, tables, EXTENDED_STASH_VERSION)?),
                TAB_KIND_EXTENDED_GRID => {
                    ExtendedSection::ExtendedGrid(Tab::parse(section, tables, EXTENDED_STASH_VERSION)?)
                }
                TAB_KIND_EXTENDED_ADVANCED => {
                    ExtendedSection::ExtendedAdvanced(Tab::parse(section, tables, EXTENDED_STASH_VERSION)?)
                }
                TAB_KIND_CHRONICLE => ExtendedSection::Chronicle(part.to_vec()),
                _ => return Err(invalid("unknown extended stash section kind")),
            };
            sections.push(entry);
        }
        Ok(Self { sections })
    }

    /// Encodes this extended stash and verifies lossless round-trip decoding.
    pub fn encode(&self, tables: &dyn SaveTables) -> io::Result<Vec<u8>> {
        if !tables.data_profile().is_extended() {
            return Err(invalid("ExtendedStash requires DataProfile::D2r34Extended tables"));
        }
        if self.sections.is_empty() {
            return Err(invalid("extended stash has no sections"));
        }
        let mut out = Vec::new();
        for section in &self.sections {
            match section {
                ExtendedSection::Regular(tab) => {
                    if tab.kind() != TAB_KIND_REGULAR {
                        return Err(invalid("mismatched regular tab kind"));
                    }
                    check_header_version(&tab.header, true)?;
                    tab.write(&mut out, Some(tables))?;
                }
                ExtendedSection::Advanced(tab) => {
                    if tab.kind() != TAB_KIND_ADVANCED {
                        return Err(invalid("mismatched advanced tab kind"));
                    }
                    check_header_version(&tab.header, true)?;
                    tab.write(&mut out, Some(tables))?;
                }
                ExtendedSection::ExtendedGrid(tab) => {
                    if tab.kind() != TAB_KIND_EXTENDED_GRID {
                        return Err(invalid("mismatched extended grid tab kind"));
                    }
                    check_header_version(&tab.header, true)?;
                    tab.write(&mut out, Some(tables))?;
                }
                ExtendedSection::ExtendedAdvanced(tab) => {
                    if tab.kind() != TAB_KIND_EXTENDED_ADVANCED {
                        return Err(invalid("mismatched extended advanced tab kind"));
                    }
                    check_header_version(&tab.header, true)?;
                    tab.write(&mut out, Some(tables))?;
                }
                ExtendedSection::Chronicle(raw) => {
                    let h = Header::read(&mut Reader::new(raw), &Params {}).map_err(invalid)?;
                    check_header_version(&h, true)?;
                    if h.kind != TAB_KIND_CHRONICLE {
                        return Err(invalid("mismatched Chronicle section kind"));
                    }
                    out.extend_from_slice(raw);
                }
            }
        }
        if &Self::parse(&out, tables)? != self {
            return Err(invalid("extended stash fields changed during encoding"));
        }
        Ok(out)
    }

    pub fn regular_tabs(&self) -> impl Iterator<Item = &Tab> {
        self.sections.iter().filter_map(|s| match s {
            ExtendedSection::Regular(t) => Some(t),
            _ => None,
        })
    }

    pub fn advanced_tabs(&self) -> impl Iterator<Item = &Tab> {
        self.sections.iter().filter_map(|s| match s {
            ExtendedSection::Advanced(t) | ExtendedSection::ExtendedAdvanced(t) => Some(t),
            _ => None,
        })
    }

    pub fn extended_grid_tabs(&self) -> impl Iterator<Item = &Tab> {
        self.sections.iter().filter_map(|s| match s {
            ExtendedSection::ExtendedGrid(t) => Some(t),
            _ => None,
        })
    }

    pub fn chronicle(&self) -> Option<&[u8]> {
        self.sections.iter().find_map(|s| match s {
            ExtendedSection::Chronicle(raw) => Some(raw.as_slice()),
            _ => None,
        })
    }

    pub fn chronicle_entries(&self) -> io::Result<Vec<ChronicleEntry>> {
        let Some(raw) = self.chronicle() else {
            return Ok(Vec::new());
        };
        chronicle::entries_from_bytes(raw)
    }

    pub fn record_discovery(&mut self, entry: ChronicleEntry) -> io::Result<bool> {
        let raw = match self.sections.iter_mut().find_map(|s| match s {
            ExtendedSection::Chronicle(raw) => Some(raw),
            _ => None,
        }) {
            Some(raw) => raw,
            None => {
                self.sections.push(ExtendedSection::Chronicle(empty_chronicle_bytes()));
                match self.sections.last_mut() {
                    Some(ExtendedSection::Chronicle(raw)) => raw,
                    _ => unreachable!(),
                }
            }
        };
        chronicle::record_discovery_bytes(raw, entry)
    }
}

pub(crate) fn empty_chronicle_bytes() -> Vec<u8> {
    D2rStash {
        header: Header { length: 148, ..header_with(EXTENDED_STASH_FORMAT, EXTENDED_STASH_VERSION, TAB_KIND_CHRONICLE) },
        items: None,
        chronicle: Some(Chronicle { reserved: vec![0; 8], ..Chronicle::default() }),
        trailing: vec![0; 64],
    }
    .encode()
}
