use std::collections::HashSet;
use std::path::Path;

use super::{Table, TxtSaveTables, read_tables};
use crate::DataProfile;

impl TxtSaveTables {
    /// Reads the native D2R tables from an extraction root or its `data/global/excel` directory.
    /// The `base` subdirectory belongs to a different game mode.
    pub fn load_d2r(dir: &Path) -> Result<Self, String> {
        Self::load_d2r_with_profile(dir, DataProfile::D2r34Vanilla)
    }

    /// Like [`Self::load_d2r`] under an explicit `profile`.
    pub fn load_d2r_with_profile(dir: &Path, profile: DataProfile) -> Result<Self, String> {
        let excel = dir.join("data/global/excel");
        let [isc, types, weapons, armor, misc] = read_tables(if excel.is_dir() { &excel } else { dir })?;
        Self::from_d2r_with_profile(&isc, &types, [&weapons, &armor, &misc], profile)
    }

    /// Reads the Classic/Expansion (`data/global/excel/base`) native D2R tables from an
    /// extraction root or its `data/global/excel/base` directory.
    pub fn load_d2r_base(dir: &Path) -> Result<Self, String> {
        Self::load_d2r_base_with_profile(dir, DataProfile::D2r34Vanilla)
    }

    /// Like [`Self::load_d2r_base`] under an explicit `profile`.
    pub fn load_d2r_base_with_profile(dir: &Path, profile: DataProfile) -> Result<Self, String> {
        let base = dir.join("data/global/excel/base");
        let [isc, types, weapons, armor, misc] = read_tables(if base.is_dir() { &base } else { dir })?;
        Self::from_d2r_base_with_profile(&isc, &types, [&weapons, &armor, &misc], profile)
    }

    /// Builds native D2R save columns from parsed text (including bytes read directly from CASC).
    /// Supply weapons, armor and misc in that order. Unlike [`Self::from_tables`], this checks
    /// the required columns and references before interpreting blank cells as zero.
    pub fn from_d2r(isc: &Table, types: &Table, items: [&Table; 3]) -> Result<Self, String> {
        Self::from_d2r_with_profile(isc, types, items, DataProfile::D2r34Vanilla)
    }

    /// Like [`Self::from_d2r`] under an explicit `profile`, which sets how many stat rows are allowed.
    pub fn from_d2r_with_profile(isc: &Table, types: &Table, items: [&Table; 3], profile: DataProfile) -> Result<Self, String> {
        validate_stats(isc, profile)?;
        validate_items(types, items, false, profile)?;
        Ok(Self::from_tables_with_profile(isc, types, items, profile))
    }

    /// Like [`Self::from_d2r`], for the `data/global/excel/base` bank used by Classic (edition 1)
    /// and Expansion (edition 2). Disabled Reign of the Warlock placeholder rows (blank `type`
    /// and `type2`) are allowed in the table and omitted from the active item base map.
    pub fn from_d2r_base(isc: &Table, types: &Table, items: [&Table; 3]) -> Result<Self, String> {
        Self::from_d2r_base_with_profile(isc, types, items, DataProfile::D2r34Vanilla)
    }

    /// Like [`Self::from_d2r_base`] under an explicit `profile`.
    pub fn from_d2r_base_with_profile(
        isc: &Table,
        types: &Table,
        items: [&Table; 3],
        profile: DataProfile,
    ) -> Result<Self, String> {
        validate_stats(isc, profile)?;
        let disabled = validate_items(types, items, true, profile)?;
        let mut tables = Self::from_tables_with_profile(isc, types, items, profile);
        if !disabled.is_empty() {
            tables.retain_bases(|code| !disabled.contains(&code));
        }
        Ok(tables)
    }
}

fn require_column(table: &Table, column: &str) -> Result<(), String> {
    match table.header.iter().filter(|s| s.eq_ignore_ascii_case(column)).count() {
        1 => Ok(()),
        0 => Err(format!("{}: missing column {column}", table.name)),
        _ => Err(format!("{}: duplicate column {column}", table.name)),
    }
}

fn records<'a>(table: &'a Table, required: &[&str]) -> Result<Vec<&'a Vec<String>>, String> {
    for column in required {
        require_column(table, column)?;
    }
    let rows = table.records();
    if rows.is_empty() {
        return Err(format!("{}: no records", table.name));
    }
    if let Some(id) = rows.iter().position(|row| row.len() != table.header.len()) {
        return Err(format!("{}: incorrect field count at record {id}", table.name));
    }
    Ok(rows)
}

fn number(table: &Table, row: &[String], column: &str, id: usize) -> Result<i32, String> {
    let value = table.get(row, column).trim();
    if value.is_empty() {
        return Ok(0);
    }
    value.parse().map_err(|_| format!("{}: invalid {column} at record {id}: {value:?}", table.name))
}

fn validate_stats(isc: &Table, profile: DataProfile) -> Result<(), String> {
    // Native stat ids count compiled records. *ID is a comment and can even repeat.
    if isc.col("ID").is_some() {
        return Err(format!("{}: expected implicit D2R stat ids, found an ID column", isc.name));
    }
    let rows = records(isc, &["Stat", "Save Bits", "Save Add", "Save Param Bits", "CSvBits", "CSvParam", "ValShift"])?;
    if rows.len() > profile.max_stat_count() {
        return Err(format!("{}: stat id {} is the end of a stat list", isc.name, profile.stat_id_terminator()));
    }
    let mut names = HashSet::new();
    for (id, row) in rows.iter().enumerate() {
        let name = isc.get(row, "Stat").trim();
        if name.is_empty() || !names.insert(name) {
            return Err(format!("{}: empty or duplicate Stat at record {id}", isc.name));
        }
        number(isc, row, "Save Add", id)?;
        for column in ["Save Bits", "Save Param Bits", "CSvBits", "CSvParam", "ValShift"] {
            let width = number(isc, row, column, id)?;
            if !(0..=32).contains(&width) || (column == "ValShift" && width == 32) {
                return Err(format!("{}: invalid {column} at stat {id}: {width}", isc.name));
            }
        }
        if id < 16 && isc.int(row, "CSvBits") == 0 {
            return Err(format!("{}: missing CSvBits for character stat {id}", isc.name));
        }
    }

    // A missing record can silently renumber every subsequent stat. Check the positions
    // consumed by the item layout and the resistance offsets, keeping the installed widths.
    for (id, name) in [
        (31usize, "armorclass"),
        (36, "damageresist"),
        (37, "magicresist"),
        (39, "fireresist"),
        (41, "lightresist"),
        (43, "coldresist"),
        (45, "poisonresist"),
        (72, "durability"),
        (73, "maxdurability"),
        (194, "item_numsockets"),
        (356, "questitemdifficulty"),
    ] {
        let Some(row) = rows.get(id).copied().filter(|row| isc.get(row, "Stat").trim() == name) else {
            return Err(format!("{}: expected {name} at stat {id}", isc.name));
        };
        if isc.int(row, "Save Bits") == 0 || isc.get(row, "Save Add").trim().is_empty() {
            return Err(format!("{}: missing Save Bits or Save Add for {name} at stat {id}", isc.name));
        }
    }
    Ok(())
}

fn validate_items(
    types: &Table,
    items: [&Table; 3],
    allow_disabled_placeholders: bool,
    profile: DataProfile,
) -> Result<HashSet<[u8; 4]>, String> {
    let rows = records(types, &["Code", "Equiv1", "Equiv2"])?;
    let mut codes = HashSet::new();
    for &row in &rows {
        let code = types.get(row, "Code").trim();
        // Unused type slots have no code.
        if !code.is_empty() && !codes.insert(code) {
            return Err(format!("{}: duplicate type {code}", types.name));
        }
    }
    for row in rows {
        for column in ["Equiv1", "Equiv2"] {
            let parent = types.get(row, column).trim();
            if !parent.is_empty() && !codes.contains(parent) {
                return Err(format!("{}: unknown {column} type {parent}", types.name));
            }
        }
    }

    let mut bases = HashSet::new();
    let mut disabled = HashSet::new();
    for (index, table) in items.into_iter().enumerate() {
        let rows = records(table, &["code", "type", "type2", "stackable", "quest", "questdiffcheck"])?;
        let stash = "AdvancedStashStackable";
        if index == 2 || table.col(stash).is_some() {
            require_column(table, stash)?;
        }
        for (id, row) in rows.into_iter().enumerate() {
            let code = table.get(row, "code").trim();
            let encodable = code.bytes().all(|b| {
                d2_bits::ITEM_CODE_HUFFMAN.iter().any(|entry| entry.0 == b)
                    || (profile.is_extended()
                        && d2_bits::ITEM_CODE_HUFFMAN_EXTENDED.iter().any(|entry| entry.0 == b))
            });
            if code.is_empty() || code.len() > 4 || !encodable || !bases.insert(code) {
                return Err(format!("{}: invalid or duplicate code {code:?} at record {id}", table.name));
            }
            let ty1 = table.get(row, "type").trim();
            let ty2 = table.get(row, "type2").trim();
            if allow_disabled_placeholders && ty1.is_empty() && ty2.is_empty() {
                let mut key = *b"    ";
                key[..code.len()].copy_from_slice(code.as_bytes());
                disabled.insert(key);
            } else {
                for (column, ty) in [("type", ty1), ("type2", ty2)] {
                    if (column == "type" || !ty.is_empty()) && !codes.contains(ty) {
                        return Err(format!("{}: unknown {column} {ty:?} for {code}", table.name));
                    }
                }
            }
            for column in ["stackable", "quest", "questdiffcheck", stash] {
                number(table, row, column, id)?;
            }
        }
    }
    Ok(disabled)
}

#[cfg(test)]
mod tests {
    use std::fmt::Write;

    use super::*;
    use crate::SaveTables;

    fn stats(count: usize) -> Table {
        let mut text = String::from("Stat\tSave Bits\tSave Add\tSave Param Bits\tCSvBits\tCSvParam\tValShift\n");
        for id in 0..count {
            let fallback = format!("stat{id}");
            let name = match id {
                31 => "armorclass",
                36 => "damageresist",
                37 => "magicresist",
                39 => "fireresist",
                41 => "lightresist",
                43 => "coldresist",
                45 => "poisonresist",
                72 => "durability",
                73 => "maxdurability",
                194 => "item_numsockets",
                356 => "questitemdifficulty",
                _ => &fallback,
            };
            let csv = if id < 16 { "10" } else { "" };
            writeln!(text, "{name}\t9\t-1\t\t{csv}\t\t").unwrap();
        }
        Table::parse("itemstatcost.txt", text.as_bytes())
    }

    fn rest() -> [Table; 4] {
        let header = "name\tcode\ttype\ttype2\tstackable\tquest\tquestdiffcheck";
        [
            Table::parse("itemtypes.txt", b"Code\tEquiv1\tEquiv2\nweap\t\t\n"),
            Table::parse("weapons.txt", format!("{header}\nW\tabc\tweap\t\t1\t\t\n").as_bytes()),
            Table::parse("armor.txt", format!("{header}\nA\tdef\tweap\t\t\t\t\n").as_bytes()),
            Table::parse("misc.txt", format!("{header}\tAdvancedStashStackable\nM\tghi\tweap\t\t0\t0\t0\t0\n").as_bytes()),
        ]
    }

    #[test]
    fn the_profile_sets_how_many_stat_rows_are_allowed() {
        let [types, weapons, armor, misc] = rest();
        let items = [&weapons, &armor, &misc];
        let vanilla_full = stats(511);
        let t = TxtSaveTables::from_d2r(&vanilla_full, &types, items).unwrap();
        assert_eq!((t.data_profile(), SaveTables::stat_count(&t), SaveTables::max_stat_id(&t)), (DataProfile::D2r34Vanilla, Some(511), Some(510)));

        let wide = stats(1023);
        let err = TxtSaveTables::from_d2r(&stats(512), &types, items).unwrap_err();
        assert!(err.contains("stat id 511 is the end of a stat list"), "{err}");
        let err = TxtSaveTables::from_d2r_with_profile(&wide, &types, items, DataProfile::D2r34Vanilla).unwrap_err();
        assert!(err.contains("stat id 511 is the end of a stat list"), "{err}");

        let t = TxtSaveTables::from_d2r_with_profile(&wide, &types, items, DataProfile::D2r34Extended).unwrap();
        assert_eq!((t.data_profile(), t.stat_id_bits(), t.stat_id_terminator()), (DataProfile::D2r34Extended, 10, 0x3FF));
        assert_eq!((SaveTables::stat_count(&t), SaveTables::max_stat_id(&t)), (Some(1023), Some(1022)));
        let t = TxtSaveTables::from_d2r_base_with_profile(&stats(600), &types, items, DataProfile::D2r34Extended).unwrap();
        assert_eq!(SaveTables::max_stat_id(&t), Some(599));

        let err = TxtSaveTables::from_d2r_with_profile(&stats(1024), &types, items, DataProfile::D2r34Extended).unwrap_err();
        assert!(err.contains("stat id 1023 is the end of a stat list"), "{err}");
        let err = TxtSaveTables::from_d2r_base_with_profile(&stats(1024), &types, items, DataProfile::D2r34Extended).unwrap_err();
        assert!(err.contains("stat id 1023 is the end of a stat list"), "{err}");
    }

    #[test]
    fn extended_profile_accepts_extended_huffman_item_codes() {
        let [types, _weapons, armor, misc] = rest();
        let header = "name\tcode\ttype\ttype2\tstackable\tquest\tquestdiffcheck";
        let ext_weapons = Table::parse(
            "weapons.txt",
            format!("{header}\nW1\t4@A\tweap\t\t1\t\t\nW2\t&01\tweap\t\t0\t\t\n").as_bytes(),
        );
        let items = [&ext_weapons, &armor, &misc];
        let isc = stats(511);

        let err = TxtSaveTables::from_d2r_with_profile(&isc, &types, items, DataProfile::D2r34Vanilla).unwrap_err();
        assert!(err.contains("invalid or duplicate code"), "{err}");

        let ok = TxtSaveTables::from_d2r_with_profile(&isc, &types, items, DataProfile::D2r34Extended).unwrap();
        assert_eq!(ok.data_profile(), DataProfile::D2r34Extended);
    }
}
