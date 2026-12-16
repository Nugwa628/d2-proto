//! Extended profile (`DataProfile::D2r34Extended`) save/stash round-trips, strict cross-profile
//! rejection, and offline `05 'RD'` + `.d2rl` sidecar importer tests (library and CLI binary).

mod common;

use std::fs;
use std::process::Command;

use common::{CHRONICLE, CHRONICLE_COMPACT, COMPACT, Character, IDENTIFIED, PERSONALIZED, SOCKETED, head, seal};
use d2_bits::{Reader, Writer};
use d2_items::d2r_item_codec::{D2rItemData, d2r_from_item, item_from_d2r};
use d2_items::item_codec::{
    Extended, F_IDENTIFIED, F_RUNEWORD, Item, MODE_STORED, NormalData, Quality, Stat,
};
use d2_items::layout::d2r_item::{
    CompactBody, CompactCoded, D2rItem, Realm, StashStack, StoredPos,
};
use d2_save::character as model;
use d2_save::convert::{ClassicRows, Policy, Row, to_classic};
use d2_save::d2r::{
    D2rError, D2rSave, EXTENDED_CUSTOM_ENGINE_PAGE, EXTENDED_SKILL_SPENDS_MAGIC, EXTENDED_CUSTOM_GRID_HEIGHT, EXTENDED_CUSTOM_GRID_WIDTH,
    EXTENDED_CUSTOM_STORED_PAGE, EXTENDED_SAVE_SUBDIR, EXTENDED_VERSION, FormatError, OFFLINE_EXTENDED_VERSION,
    SaveFormat, game_version, save_subdir,
};
use d2_save::layout::d2r_item_lists::Record;
use d2_save::offline_import::sha256::sha256;
use d2_save::offline_import::{
    ImportError, OFFLINE_STAT_PARAM_BITS, OFFLINE_STAT_TERMINATOR, SIDECAR_MAGIC, import_offline_character,
    import_offline_stash, import_vanilla_character, import_vanilla_stash, verify_d2rl_sidecar,
};
use d2_save::stash::{
    ChronicleEntry, ChronicleKind, EXTENDED_STASH_VERSION, ExtendedSection, ExtendedStash, Stash, TAB_KIND_ADVANCED,
    TAB_KIND_CHRONICLE, TAB_KIND_EXTENDED_ADVANCED, TAB_KIND_EXTENDED_GRID, TAB_KIND_REGULAR, Tab,
    VANILLA_STASH_VERSION, sections as vanilla_stash_sections, set_stack_count, stack_count,
};
use d2_tables::table::Table;
use d2_tables::txt_tables::TxtSaveTables;
use d2_tables::{DataProfile, SaveTables};

const EXT_ISC: &str = "Stat\tID\tSave Bits\tSave Add\tSave Param Bits\tCSvBits\tCSvParam\tValShift
strength\t0\t11\t32\t0\t12\t0\t0
energy\t1\t10\t32\t0\t12\t0\t0
dexterity\t2\t10\t32\t0\t12\t0\t0
vitality\t3\t10\t32\t0\t12\t0\t0
statpts\t4\t0\t0\t0\t11\t0\t0
newskills\t5\t0\t0\t0\t8\t0\t0
hitpoints\t6\t0\t0\t0\t21\t0\t8
maxhp\t7\t11\t250\t0\t21\t0\t8
mana\t8\t0\t0\t0\t21\t0\t8
maxmana\t9\t10\t32\t0\t21\t0\t8
stamina\t10\t0\t0\t0\t21\t0\t8
maxstamina\t11\t10\t32\t0\t21\t0\t8
level\t12\t0\t0\t0\t7\t0\t0
experience\t13\t0\t0\t0\t32\t0\t0
gold\t14\t0\t0\t0\t25\t0\t0
goldbank\t15\t0\t0\t0\t25\t0\t0
item_maxdamage_percent\t17\t9\t161\t0\t0\t0\t0
item_mindamage_percent\t18\t9\t161\t0\t0\t0\t0
armorclass\t31\t16\t500\t0\t0\t0\t0
durability\t72\t10\t0\t0\t0\t0\t0
maxdurability\t73\t10\t0\t0\t0\t0\t0
item_addclassskills\t83\t4\t0\t3\t0\t0\t0
item_nonclassskill\t97\t6\t1\t11\t0\t0\t0
item_numsockets\t194\t4\t0\t0\t0\t0\t0
item_skillonkill\t196\t7\t0\t17\t0\t0\t0
questitemdifficulty\t356\t2\t0\t0\t0\t0\t0
elixir_stat_cap\t370\t0\t0\t0\t12\t0\t0
elixir_skill_cap\t371\t0\t0\t0\t8\t0\t0
ext_stat_511\t511\t9\t0\t0\t10\t0\t0
ext_stat_520\t520\t10\t0\t4\t10\t3\t0
ext_stat_537\t537\t9\t0\t0\t8\t0\t0
ext_stat_538\t538\t10\t0\t0\t12\t0\t0
ext_stat_1022\t1022\t8\t0\t0\t8\t0\t0
";

const EXT_TYPES: &str = "ItemType\tCode\tEquiv1\tEquiv2
Armor\tarmo\t\t
Torso\ttors\tarmo\t
Weapon\tweap\t\t
Axe\taxe\tweap\t
Javelin\tjave\tweap\t
Misc\tmisc\t\t
Gold\tgold\tmisc\t
Potion\tpoti\tmisc\t
Rune\trune\tmisc\t
Charm\tchar\tmisc\t
Small Charm\tscha\tchar\t
Book\tbook\tmisc\t
Quest\tques\t\t
Orb\torbx\tmisc\t
Shrine\tshrn\tmisc\t
";

const EXT_WEAPONS: &str = "name\tcode\ttype\ttype2\tstackable
Hand Axe\thax\taxe\t\t0
Javelin\tjav\tjave\t\t1
Extended Blade\t56!\taxe\t\t0
";

const EXT_ARMOR: &str = "name\tcode\ttype\ttype2
Quilted Armor\tqui\ttors\t
Extended Plate\t@10\ttors\t
";

const EXT_MISC: &str = "name\tcode\ttype\ttype2\tstackable\tquest\tquestdiffcheck\tAdvancedStashStackable
Gold\tgld\tgold\t\t0\t0\t0\t0
Minor Healing Potion\thp1\tpoti\t\t0\t0\t0\t0
El Rune\tr01\trune\t\t0\t0\t0\t1
Small Charm\tcm1\tscha\t\t0\t0\t0\t0
Extended Charm\tx1x\tscha\t\t0\t0\t0\t0
Tome of Town Portal\ttbk\tbook\t\t1\t0\t0\t0
Book of Skill\tass\tques\t\t0\t1\t1\t0
Ear\tear\tmisc\t\t0\t0\t0\t0
Collectible Berry\tb@b\tpoti\t\t0\t0\t0\t1
Collectible Signet\t!@B\tpoti\t\t0\t0\t0\t1
Mystic Orb 01\t&01\torbx\t\t0\t0\t0\t1
Shrine Full\tA0+\tshrn\t\t0\t0\t0\t1
Oil Catalyst\t0o^\tmisc\t\t0\t0\t0\t1
";

fn extended_tables() -> TxtSaveTables {
    let t = |name: &str, text: &str| Table::parse(name, text.as_bytes());
    TxtSaveTables::from_tables_with_profile(
        &t("itemstatcost.txt", EXT_ISC),
        &t("itemtypes.txt", EXT_TYPES),
        [&t("weapons.txt", EXT_WEAPONS), &t("armor.txt", EXT_ARMOR), &t("misc.txt", EXT_MISC)],
        DataProfile::D2r34Extended,
    )
}

fn compact_record(code: &[u8; 4], x: u8, y: u8, page: u8, stack: Option<u8>) -> Record {
    let mut item = D2rItem {
        flags: IDENTIFIED | COMPACT,
        format_high: true,
        format: 2,
        mode: 0,
        ground: None,
        stored: Some(StoredPos { body_loc: 0, x, y, page }),
        compact: Some(CompactBody {
            ear: None,
            coded: Some(CompactCoded { code: u32::from_le_bytes(*code), gold: None, quest_difficulty: None }),
            realm: Realm { present: false, data: None },
            stack_size: None,
            stash_stack: Some(StashStack { present: false, size: None }),
        }),
        complete: None,
        trailing: Vec::new(),
        pad_bits: 0,
    };
    set_stack_count(&mut item, stack).unwrap();
    Record { item, socketed: Vec::new() }
}

fn build_extended_save(tables: &TxtSaveTables) -> Vec<u8> {
    let c = Character {
        version: EXTENDED_VERSION,
        class: 1,
        game_version: game_version::WARLOCK,
        status: 0x20,
        merc_seed: 77,
        name: "ExtHero",
    };
    let mut bytes = head(&c);
    // 10-bit character stats covering 511, 520 (with param), 538, and 1022, terminated by 0x3FF.
    let mut gw = Writer::default();
    gw.bytes(b"gf");
    gw.bits(0, 10);
    gw.bits(4000, 12);
    gw.bits(12, 10);
    gw.bits(120, 7);
    gw.bits(13, 10);
    gw.bits(666_666_666, 32);
    gw.bits(370, 10);
    gw.bits(500, 12);
    gw.bits(511, 10);
    gw.bits(777, 10);
    gw.bits(520, 10);
    gw.bits(5, 3);
    gw.bits(321, 10);
    gw.bits(538, 10);
    gw.bits(2048, 12);
    gw.bits(1022, 10);
    gw.bits(99, 8);
    gw.bits(0x3ff, 10);
    bytes.extend(gw.finish());
    bytes.extend(b"if");
    bytes.extend((0..30).collect::<Vec<u8>>());

    // 1) Wide unique weapon with extended code `56! `, ilvl 127, unique id 2478, stats 511 & 538, socketed child.
    let unique_weapon = Item {
        flags: F_IDENTIFIED | SOCKETED,
        format: 101,
        mode: MODE_STORED,
        ground: None,
        body_loc: 0,
        x: 0,
        y: 0,
        page: 1,
        ear: None,
        code: *b"56! ",
        gold: None,
        quest_diff: None,
        name: None,
        realm: None,
        ext: Some(Extended {
            n_socketed: 1,
            seed: 0x1122_3344,
            ilvl: 127,
            quality: Quality::Unique(2478),
            gfx: None,
            auto_affix: Some(4099),
            runeword: None,
            defense: None,
            max_dur: Some(50),
            cur_dur: Some(42),
            gold: None,
            quantity: None,
            sockets: Some(4),
            set_mask: None,
            lists: vec![vec![
                Stat { id: 17, param: 0, value: 250 },
                Stat { id: 18, param: 0, value: 250 },
                Stat { id: 97, param: 1109, value: 15 },
                Stat { id: 511, param: 0, value: 333 },
                Stat { id: 538, param: 0, value: 900 },
                Stat { id: 1022, param: 0, value: 42 },
            ]],
        }),
        socketed: Vec::new(),
    };
    let unique_d2r = d2r_from_item(&unique_weapon, &D2rItemData::default(), 0, EXTENDED_VERSION, tables).unwrap();
    let socket_orb = compact_record(b"&01 ", 0, 0, 0, None);
    let mut socket_orb_item = socket_orb.item;
    socket_orb_item.mode = 6;

    // 2) Wide rare armor `@10 ` with ilvl 120, 16-bit names (300, 65535), and 8 rare affix slots.
    let rare_armor = Item {
        flags: F_IDENTIFIED,
        format: 101,
        mode: MODE_STORED,
        ground: None,
        body_loc: 0,
        x: 2,
        y: 1,
        page: 1,
        ear: None,
        code: *b"@10 ",
        gold: None,
        quest_diff: None,
        name: None,
        realm: None,
        ext: Some(Extended {
            n_socketed: 0,
            seed: 0x5566_7788,
            ilvl: 120,
            quality: Quality::Rare {
                name1: 300,
                name2: 65535,
                affixes: [Some(747), Some(959), Some(2050), None, Some(4096), Some(5001)],
            },
            gfx: None,
            auto_affix: None,
            runeword: None,
            defense: Some(1234),
            max_dur: Some(80),
            cur_dur: Some(80),
            gold: None,
            quantity: None,
            sockets: None,
            set_mask: None,
            lists: vec![vec![Stat { id: 537, param: 0, value: 123 }]],
        }),
        socketed: Vec::new(),
    };
    let rare_extra = D2rItemData {
        extra_rare_affixes: vec![Some(6000), Some(65535)],
        ..D2rItemData::default()
    };
    let rare_d2r = d2r_from_item(&rare_armor, &rare_extra, 0, EXTENDED_VERSION, tables).unwrap();

    // 3) Custom 16x16 inventory page (engine page 6 -> stored page 7) charm at (15, 15) with ilvl 105.
    let custom_page_charm = Item {
        flags: F_IDENTIFIED,
        format: 101,
        mode: MODE_STORED,
        ground: None,
        body_loc: 0,
        x: 15,
        y: 15,
        page: u32::from(EXTENDED_CUSTOM_STORED_PAGE),
        ear: None,
        code: *b"x1x ",
        gold: None,
        quest_diff: None,
        name: None,
        realm: None,
        ext: Some(Extended {
            n_socketed: 0,
            seed: 0xAABB_CCDD,
            ilvl: 105,
            quality: Quality::Normal(NormalData { charm: Some((1, 4500)), body_part: None, scroll: None }),
            gfx: None,
            auto_affix: None,
            runeword: None,
            defense: None,
            max_dur: None,
            cur_dur: None,
            gold: None,
            quantity: None,
            sockets: None,
            set_mask: None,
            lists: vec![vec![Stat { id: 520, param: 9, value: 444 }]],
        }),
        socketed: Vec::new(),
    };
    let charm_d2r = d2r_from_item(&custom_page_charm, &D2rItemData::default(), 0, EXTENDED_VERSION, tables).unwrap();

    // 4) Compact extended codes in inventory/custom page.
    let berry = compact_record(b"b@b ", 14, 15, EXTENDED_CUSTOM_STORED_PAGE, None);
    let shrine = compact_record(b"A0+ ", 0, 15, EXTENDED_CUSTOM_STORED_PAGE, None);

    let encode_rec = |r: &Record| -> Vec<u8> {
        let mut w = Writer::default();
        r.write(&mut w, tables).unwrap();
        w.finish()
    };
    let player_records = vec![
        Record { item: unique_d2r, socketed: vec![Record { item: socket_orb_item, socketed: Vec::new() }] },
        Record { item: rare_d2r, socketed: Vec::new() },
        Record { item: charm_d2r, socketed: Vec::new() },
        berry,
        shrine,
    ];
    bytes.extend(b"JM");
    bytes.extend((player_records.len() as u16).to_le_bytes());
    for rec in &player_records {
        bytes.extend(encode_rec(rec));
    }
    // Corpses: empty.
    bytes.extend(b"JM\0\0");
    // Mercenary with one extended item.
    bytes.extend(b"jfJM");
    bytes.extend(1u16.to_le_bytes());
    bytes.extend(encode_rec(&compact_record(b"!@B ", 0, 0, 1, None)));
    // Golem: none.
    bytes.extend(b"kf\0");
    // Empty demon section (WARLOCK game version).
    bytes.extend([1, 0, b'l', b'f', 0, 0]);
    seal(&mut bytes);
    bytes
}

#[test]
fn extended_character_save_round_trips_wide_stats_ilvl_codes_and_custom_page6() {
    assert_eq!(save_subdir(DataProfile::D2r34Extended), Some(EXTENDED_SAVE_SUBDIR));
    assert_eq!(save_subdir(DataProfile::D2r34Vanilla), None);
    assert_eq!(save_subdir(DataProfile::Legacy114d), None);
    assert_eq!((EXTENDED_CUSTOM_ENGINE_PAGE, EXTENDED_CUSTOM_STORED_PAGE), (6, 7));
    assert_eq!((EXTENDED_CUSTOM_GRID_WIDTH, EXTENDED_CUSTOM_GRID_HEIGHT), (16, 16));

    let t = extended_tables();
    let bytes = build_extended_save(&t);
    assert_eq!(
        SaveFormat::detect_for_profile(&bytes, DataProfile::D2r34Extended),
        Ok(SaveFormat::D2r(EXTENDED_VERSION))
    );
    assert!(SaveFormat::D2r(EXTENDED_VERSION).is_extended());

    let parsed = D2rSave::parse_extended(&bytes, &t).unwrap();
    assert_eq!(parsed.version(), EXTENDED_VERSION);
    assert_eq!(parsed.encode_extended(&t).unwrap(), bytes);
    assert_eq!(D2rSave::parse_native(&bytes, &t).unwrap(), parsed);
    assert_eq!(parsed.encode_native(&t).unwrap(), bytes);

    // Confirm 10-bit character stats survive intact.
    let stat_ids: Vec<u16> = parsed.stats.stats.iter().map(|s| s.id).collect();
    assert_eq!(stat_ids, [0, 12, 13, 370, 511, 520, 538, 1022, 0x3ff]);
    assert_eq!(parsed.stats.stats[5].param, Some(5));
    assert_eq!(parsed.stats.stats[5].value, Some(321));
    assert_eq!(parsed.stats.stats[6].value, Some(2048));

    // Confirm high-level Character model also round-trips extended saves losslessly.
    let ch = model::read(&bytes, &t).unwrap();
    assert_eq!(ch.format(), SaveFormat::D2r(EXTENDED_VERSION));
    assert_eq!(ch.items.player.len(), 5);
    assert_eq!(ch.items.player[0].item.code_str(), "56!");
    assert_eq!(ch.items.player[0].item.ext.as_ref().unwrap().ilvl, 127);
    assert_eq!(ch.items.player[0].socketed[0].item.code_str(), "&01");
    assert_eq!(ch.items.player[1].item.code_str(), "@10");
    assert_eq!(ch.items.player[1].d2r.extra_rare_affixes, vec![Some(6000), Some(65535)]);
    assert_eq!(
        (ch.items.player[2].item.x, ch.items.player[2].item.y, ch.items.player[2].item.page),
        (15, 15, u32::from(EXTENDED_CUSTOM_STORED_PAGE))
    );
    assert_eq!(model::write(&ch, SaveFormat::D2r(EXTENDED_VERSION), &t).unwrap(), bytes);
}

#[test]
fn extended_stash_round_trips_extra_tabs_collectible_orbs_and_16x16_grid() {
    let t = extended_tables();
    let mut stash = ExtendedStash::empty(6, 2, 1);
    // Regular 10x10 page 0 with gold & extended code item.
    if let ExtendedSection::Regular(tab) = &mut stash.sections[0] {
        tab.gold = 2_000_000;
        tab.items.push(compact_record(b"0o^ ", 9, 9, 5, Some(0)));
    }
    // Primary advanced tab (kind 1) with stacked rune.
    if let ExtendedSection::Advanced(tab) = &mut stash.sections[6] {
        tab.items.push(compact_record(b"r01 ", 0, 0, 5, Some(42)));
    }
    // Extra advanced tabs (kind 4): collectible tab & orb tab.
    if let ExtendedSection::ExtendedAdvanced(tab) = &mut stash.sections[7] {
        tab.items.push(compact_record(b"b@b ", 0, 0, 5, Some(15)));
        tab.items.push(compact_record(b"!@B ", 1, 0, 5, Some(7)));
        tab.items.push(compact_record(b"A0+ ", 2, 0, 5, Some(99)));
    }
    if let ExtendedSection::ExtendedAdvanced(tab) = &mut stash.sections[8] {
        tab.items.push(compact_record(b"&01 ", 0, 0, 5, Some(88)));
    }
    // Extended 16x16 grid tab (kind 3) with items at (0, 0) and (15, 15).
    if let ExtendedSection::ExtendedGrid(tab) = &mut stash.sections[9] {
        tab.items.push(compact_record(b"hp1 ", 0, 0, 5, Some(0)));
        tab.items.push(compact_record(b"b@b ", 15, 15, 5, Some(0)));
    }
    // Chronicle discovery with extended unique id 2478.
    assert!(stash
        .record_discovery(ChronicleEntry { kind: ChronicleKind::Unique, id: 2478, source: 0x1234, minutes: 30_000_000 })
        .unwrap());

    let bytes = stash.encode(&t).unwrap();
    let parsed = ExtendedStash::parse(&bytes, &t).unwrap();
    assert_eq!(parsed, stash);
    assert_eq!(parsed.regular_tabs().count(), 6);
    assert_eq!(parsed.advanced_tabs().count(), 3);
    assert_eq!(parsed.extended_grid_tabs().count(), 1);
    assert_eq!(parsed.chronicle_entries().unwrap().len(), 1);
    assert_eq!(parsed.chronicle_entries().unwrap()[0].id, 2478);

    // Regular 10x10 tab still rejects coordinates >= 10 (e.g., (10, 0)).
    let mut bad_regular = ExtendedStash::empty(1, 0, 0);
    if let ExtendedSection::Regular(tab) = &mut bad_regular.sections[0] {
        tab.items.push(compact_record(b"hp1 ", 10, 0, 5, Some(0)));
    }
    assert!(bad_regular.encode(&t).is_err());
}

#[test]
fn strict_cross_rejection_between_vanilla_extended_and_offline_05rd() {
    let ext_t = extended_tables();
    let van_t = common::tables();

    let ext_save = build_extended_save(&ext_t);
    let van_save = common::save(
        &Character { version: 105, class: 1, game_version: 2, status: 0x20, merc_seed: 0, name: "Van" },
        &[common::potion(105)],
        &[],
    );
    let mut offline_05rd_header = van_save.clone();
    offline_05rd_header[4..8].copy_from_slice(&OFFLINE_EXTENDED_VERSION.to_le_bytes());
    seal(&mut offline_05rd_header);

    // 1) Vanilla readers explicitly refuse extended saves.
    assert_eq!(SaveFormat::detect(&ext_save), Err(FormatError::Extended));
    assert_eq!(D2rSave::parse(&ext_save, &van_t), Err(D2rError::Format(FormatError::Extended)));
    assert_eq!(D2rSave::parse_native(&ext_save, &van_t), Err(D2rError::Format(FormatError::Extended)));
    assert_eq!(model::read(&ext_save, &van_t), Err(model::SaveError::Format(FormatError::Extended)));
    // Calling parse_extended with vanilla tables is also refused.
    assert!(D2rSave::parse_extended(&ext_save, &van_t).is_err());

    // 2) Extended readers explicitly refuse raw vanilla saves (directing to importer).
    assert_eq!(
        SaveFormat::detect_for_profile(&van_save, DataProfile::D2r34Extended),
        Err(FormatError::RequiresImport { version: 105 })
    );
    let err = D2rSave::parse_extended(&van_save, &ext_t).unwrap_err();
    assert_eq!(err, D2rError::Format(FormatError::RequiresImport { version: 105 }));
    assert!(err.to_string().contains("d2r_extended_save_import"), "{err}");
    assert_eq!(
        D2rSave::parse_native(&van_save, &ext_t),
        Err(D2rError::Format(FormatError::RequiresImport { version: 105 }))
    );

    // 3) Both vanilla and extended readers refuse raw offline `05 'RD'` saves with importer hint.
    assert_eq!(SaveFormat::detect(&offline_05rd_header), Err(FormatError::OfflineExtended));
    assert_eq!(
        SaveFormat::detect_for_profile(&offline_05rd_header, DataProfile::D2r34Extended),
        Err(FormatError::OfflineExtended)
    );
    let err = D2rSave::parse_extended(&offline_05rd_header, &ext_t).unwrap_err();
    assert_eq!(err, D2rError::Format(FormatError::OfflineExtended));
    assert!(err.to_string().contains("d2r_extended_save_import"), "{err}");

    // 4) Corrupted magic / checksum refused on extended saves.
    let mut bad_magic = ext_save.clone();
    bad_magic[0] ^= 0xFF;
    assert_eq!(D2rSave::parse_extended(&bad_magic, &ext_t), Err(D2rError::Format(FormatError::Magic)));
    let mut bad_sum = ext_save.clone();
    bad_sum[12] ^= 1;
    assert!(matches!(D2rSave::parse_extended(&bad_sum, &ext_t), Err(D2rError::Checksum { .. })));

    // 5) Stash cross-rejection: vanilla refuses extended stash; extended refuses vanilla stash.
    let ext_stash_bytes = ExtendedStash::default_extended().encode(&ext_t).unwrap();
    let van_stash_bytes = Stash::empty_bytes();
    assert!(vanilla_stash_sections(&ext_stash_bytes).unwrap_err().to_string().contains("extended"));
    assert!(Stash::parse_native(&ext_stash_bytes, &van_t).is_err());
    assert!(ExtendedStash::parse(&van_stash_bytes, &ext_t).unwrap_err().to_string().contains("d2r_extended_save_import"));
    assert!(Stash::parse_native(&van_stash_bytes, &ext_t).unwrap_err().to_string().contains("d2r_extended_save_import"));
    assert_eq!(SaveFormat::detect(&ext_stash_bytes), Err(FormatError::SharedStash));
    assert_eq!(SaveFormat::detect_for_profile(&ext_stash_bytes, DataProfile::D2r34Extended), Err(FormatError::SharedStash));
}

// ---------------------------------------------------------------- offline 05 'RD' fixture builders

fn write_offline_compact(code: &[u8; 4], x: u64, y: u64, page: u64, mode: u64, stack: Option<u8>) -> Vec<u8> {
    let mut w = Writer::default();
    w.bits(u64::from(IDENTIFIED | COMPACT), 32);
    w.bits(5, 8); // b105
    w.bits(5, 3); // version=5 (format_high=1, format=2 -> 101)
    w.bits(mode, 3);
    w.bits(0, 4);
    w.bits(x, 4);
    w.bits(y, 4);
    w.bits(page, 3);
    w.item_code_huffman_extended(u64::from(u32::from_le_bytes(*code)), "code").unwrap();
    // guid present = 1 + 128 bits
    w.bits(1, 1);
    w.bits(0xDEAD_BEEF, 32);
    w.bits(0, 32);
    w.bits(0, 32);
    w.bits(1, 32);
    if let Some(n) = stack {
        w.bits(1, 1);
        w.bits(u64::from(n), 8);
    } else {
        w.bits(0, 1);
    }
    w.finish()
}

fn write_offline_rare_weapon(t: &TxtSaveTables) -> Vec<u8> {
    let mut w = Writer::default();
    let flags = IDENTIFIED | SOCKETED | PERSONALIZED | F_RUNEWORD | CHRONICLE | CHRONICLE_COMPACT;
    w.bits(u64::from(flags), 32);
    w.bits(5, 8); // b105
    w.bits(5, 3); // version 101
    w.bits(0, 3); // stored
    w.bits(0, 4);
    w.bits(3, 4);
    w.bits(4, 4);
    w.bits(1, 3); // inventory
    w.item_code_huffman_extended(u64::from(u32::from_le_bytes(*b"56! ")), "code").unwrap();
    w.bits(1, 3); // n_socketed = 1
    w.bits(0x1234_5678, 32);
    w.bits(120, 7); // ilvl 120
    w.bits(6, 4); // rare
    w.bits(0, 1); // no gfx
    w.bits(1, 1);
    w.bits(4099, 16); // wide auto_affix
    w.bits(300, 16); // rare name1
    w.bits(65535, 16); // rare name2
    let affixes = [Some(747u16), Some(959), Some(2048), None, Some(4095), None, Some(6000), Some(65535)];
    for a in affixes {
        if let Some(v) = a {
            w.bits(1, 1);
            w.bits(u64::from(v), 16);
        } else {
            w.bits(0, 1);
        }
    }
    w.bits(3132, 12); // runeword id
    w.bits(5, 4); // runeword pad
    for &b in b"Tester\0" {
        w.bits(u64::from(b), 8);
    }
    w.bits(0, 1); // no guid
    // Weapon durability (max 50, cur 40).
    let s73 = t.stat(73).unwrap();
    let s72 = t.stat(72).unwrap();
    w.bits((50 + s73.save_add) as u64, s73.save_bits);
    w.bits((40 + s72.save_add) as u64, s72.save_bits);
    w.bits(0, 1); // ts
    w.bits(4, 4); // sockets
    // Base stats: paired 17/18 + parameterized 97 (32-bit param!) + wide 538 + 0xFFFF.
    w.bits(17, 16);
    w.bits((200 + t.stat(17).unwrap().save_add) as u64, t.stat(17).unwrap().save_bits);
    w.bits((200 + t.stat(18).unwrap().save_add) as u64, t.stat(18).unwrap().save_bits);
    w.bits(97, 16);
    w.bits(1109, OFFLINE_STAT_PARAM_BITS);
    w.bits((20 + t.stat(97).unwrap().save_add) as u64, t.stat(97).unwrap().save_bits);
    w.bits(538, 16);
    w.bits(777, t.stat(538).unwrap().save_bits);
    w.bits(u64::from(OFFLINE_STAT_TERMINATOR), 16);
    // Runeword stats: stat 511 + 0xFFFF.
    w.bits(511, 16);
    w.bits(123, t.stat(511).unwrap().save_bits);
    w.bits(u64::from(OFFLINE_STAT_TERMINATOR), 16);
    // Compact chronicle.
    w.bits(4321, 16);
    w.bits(0x0102_0304_0506_0708, 64);
    // No advanced stack.
    w.bits(0, 1);
    w.finish()
}

fn write_offline_custom_charm(t: &TxtSaveTables) -> Vec<u8> {
    let mut w = Writer::default();
    w.bits(u64::from(IDENTIFIED), 32);
    w.bits(5, 8);
    w.bits(5, 3);
    w.bits(0, 3);
    w.bits(0, 4);
    w.bits(15, 4);
    w.bits(15, 4);
    w.bits(u64::from(EXTENDED_CUSTOM_STORED_PAGE), 3);
    w.item_code_huffman_extended(u64::from(u32::from_le_bytes(*b"x1x ")), "code").unwrap();
    w.bits(0, 3); // n_socketed
    w.bits(0x2222_3333, 32);
    w.bits(115, 7); // ilvl 115
    w.bits(2, 4); // normal
    w.bits(0, 1); // gfx
    w.bits(0, 1); // auto_affix
    w.bits(1, 1); // charm prefix flag
    w.bits(3000, 16); // charm affix id
    w.bits(0, 1); // guid
    w.bits(0, 1); // ts
    w.bits(537, 16);
    w.bits(200, t.stat(537).unwrap().save_bits);
    w.bits(u64::from(OFFLINE_STAT_TERMINATOR), 16);
    w.bits(0, 1); // advanced stack
    w.finish()
}

fn build_offline_05rd_save(t: &TxtSaveTables) -> Vec<u8> {
    let c = Character {
        version: OFFLINE_EXTENDED_VERSION,
        class: 4,
        game_version: game_version::WARLOCK,
        status: 0x20,
        merc_seed: 99,
        name: "OffHero",
    };
    let mut b = head(&c);
    // 16-bit gf character stats ending with 0xFFFF.
    let mut gw = Writer::default();
    gw.bytes(b"gf");
    gw.bits(0, 16);
    gw.bits(4000, 12);
    gw.bits(12, 16);
    gw.bits(120, 7);
    gw.bits(538, 16);
    gw.bits(1500, 12);
    gw.bits(u64::from(OFFLINE_STAT_TERMINATOR), 16);
    b.extend(gw.finish());
    b.extend(b"if");
    b.extend((0..30).collect::<Vec<u8>>());

    // Player items: rare weapon (with socketed `&01 ` orb) + custom page 7 charm.
    b.extend(b"JM");
    b.extend(2u16.to_le_bytes());
    b.extend(write_offline_rare_weapon(t));
    b.extend(write_offline_compact(b"&01 ", 0, 0, 0, 6, None));
    b.extend(write_offline_custom_charm(t));
    // One corpse with a berry.
    b.extend(b"JM");
    b.extend(1u16.to_le_bytes());
    b.extend(0u32.to_le_bytes());
    b.extend(5000u32.to_le_bytes());
    b.extend(4000u32.to_le_bytes());
    b.extend(b"JM");
    b.extend(1u16.to_le_bytes());
    b.extend(write_offline_compact(b"b@b ", 0, 0, 1, 0, None));
    // Mercenary with one item.
    b.extend(b"jfJM");
    b.extend(1u16.to_le_bytes());
    b.extend(write_offline_compact(b"A0+ ", 0, 0, 1, 0, None));
    // Iron golem with one item.
    b.extend(b"kf\x01");
    b.extend(write_offline_compact(b"0o^ ", 0, 0, 1, 0, None));
    // Empty demon section.
    b.extend([1, 0, b'l', b'f', 0, 0]);
    seal(&mut b);
    b
}

fn build_sidecar(d2s: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 0x60];
    body[0x08..0x0c].copy_from_slice(&d2s[12..16]);
    body[0x0c..0x10].copy_from_slice(&(d2s.len() as u32).to_le_bytes());
    body[0x10..0x30].copy_from_slice(&sha256(d2s));
    let mut out = Vec::with_capacity(0x2c + body.len());
    out.extend_from_slice(SIDECAR_MAGIC);
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&0x2cu16.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&sha256(&body));
    out.extend_from_slice(&body);
    out
}

fn build_offline_stash() -> Vec<u8> {
    let mut out = Vec::new();
    let push_item_page = |out: &mut Vec<u8>, kind: u8, gold: u32, items: &[Vec<u8>]| {
        let mut body = Vec::new();
        body.extend_from_slice(b"JM");
        body.extend_from_slice(&(items.len() as u16).to_le_bytes());
        for it in items {
            body.extend_from_slice(it);
        }
        let mut hdr = vec![0u8; 64];
        hdr[0..4].copy_from_slice(&[0x55, 0xaa, 0x55, 0xaa]);
        hdr[4..8].copy_from_slice(&2u32.to_le_bytes());
        hdr[8..12].copy_from_slice(&VANILLA_STASH_VERSION.to_le_bytes());
        hdr[12..16].copy_from_slice(&gold.to_le_bytes());
        hdr[16..18].copy_from_slice(&((64 + body.len()) as u16).to_le_bytes());
        hdr[20] = kind;
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&body);
    };
    // 5 regular pages + 1 advanced page + 2 extra regular pages + 1 Chronicle (kinds 0 0 0 0 0 1 0 0 2).
    push_item_page(&mut out, TAB_KIND_REGULAR, 100_000, &[write_offline_compact(b"0o^ ", 1, 2, 5, 0, None)]);
    for _ in 0..4 {
        push_item_page(&mut out, TAB_KIND_REGULAR, 0, &[]);
    }
    push_item_page(
        &mut out,
        TAB_KIND_ADVANCED,
        0,
        &[
            write_offline_compact(b"&01 ", 0, 0, 5, 0, Some(42)),
            write_offline_compact(b"b@b ", 1, 0, 5, 0, Some(15)),
            write_offline_compact(b"A0+ ", 2, 0, 5, 0, Some(9)),
        ],
    );
    push_item_page(&mut out, TAB_KIND_REGULAR, 50_000, &[write_offline_compact(b"!@B ", 4, 5, 5, 0, None)]);
    push_item_page(&mut out, TAB_KIND_REGULAR, 0, &[]);
    // Chronicle page (vanilla v105 header, 1 unique discovery).
    let mut van = Stash::empty();
    van.record_discovery(ChronicleEntry { kind: ChronicleKind::Unique, id: 1440, source: 0x0405, minutes: 29_500_000 })
        .unwrap();
    out.extend_from_slice(van.chronicle());
    out
}

#[test]
fn offline_05rd_sidecar_and_save_stash_import_work_and_reject_tampering() {
    let t = extended_tables();
    let d2s = build_offline_05rd_save(&t);
    let d2rl = build_sidecar(&d2s);

    // Sidecar checks pass on intact pair and fail on any tampering.
    let meta = verify_d2rl_sidecar(&d2s, &d2rl).unwrap();
    assert_eq!((meta.version, meta.save_size as usize), (2, d2s.len()));

    let mut bad_body = d2rl.clone();
    bad_body[0x40] ^= 1;
    assert!(matches!(verify_d2rl_sidecar(&d2s, &bad_body), Err(ImportError::Sidecar(_))));

    let mut bad_save = d2s.clone();
    bad_save[20] ^= 1;
    seal(&mut bad_save);
    assert!(matches!(verify_d2rl_sidecar(&bad_save, &d2rl), Err(ImportError::Sidecar(_))));

    // Character import produces a valid EXTENDED_VERSION save with all items/stats preserved.
    let imported_bytes = import_offline_character(&d2s, &t).unwrap();
    let imported = D2rSave::parse_extended(&imported_bytes, &t).unwrap();
    assert_eq!((imported.version(), imported.name(), imported.level()), (EXTENDED_VERSION, "OffHero".into(), 42));
    let char_stat_ids: Vec<u16> = imported.stats.stats.iter().map(|s| s.id).collect();
    assert_eq!(char_stat_ids, [0, 12, 538, 0x3ff]);
    assert_eq!(imported.stats.stats[2].value, Some(1500));

    let (rare_item, rare_data) = item_from_d2r(&imported.items.player.items[0].item, &t).unwrap();
    assert_eq!(rare_item.code_str(), "56!");
    assert_eq!(rare_item.ext.as_ref().unwrap().ilvl, 120);
    assert_eq!(rare_data.extra_rare_affixes, vec![Some(6000), Some(65535)]);
    assert_eq!(imported.items.player.items[0].socketed.len(), 1);
    let (charm_item, _) = item_from_d2r(&imported.items.player.items[1].item, &t).unwrap();
    assert_eq!((charm_item.code_str().as_str(), charm_item.x, charm_item.y, charm_item.page), ("x1x", 15, 15, 7));
    assert_eq!(imported.items.corpses.corpses.len(), 1);
    assert_eq!(imported.items.tail.as_ref().unwrap().mercenary.items.as_ref().unwrap().items.len(), 1);
    assert!(imported.items.tail.as_ref().unwrap().golem.item.is_some());

    // Offline stash import preserves all 9 sections (7 regular + 1 advanced + 1 Chronicle).
    let offline_stash = build_offline_stash();
    let imported_stash_bytes = import_offline_stash(&offline_stash, &t).unwrap();
    let imported_stash = ExtendedStash::parse(&imported_stash_bytes, &t).unwrap();
    assert_eq!(imported_stash.sections.len(), 9);
    assert_eq!(imported_stash.regular_tabs().count(), 7);
    assert_eq!(imported_stash.advanced_tabs().count(), 1);
    let adv = imported_stash.advanced_tabs().next().unwrap();
    assert_eq!(adv.items.len(), 3);
    assert_eq!(stack_count(&adv.items[0].item).unwrap(), Some(42));
    assert_eq!(stack_count(&adv.items[1].item).unwrap(), Some(15));
    assert_eq!(stack_count(&adv.items[2].item).unwrap(), Some(9));
    assert_eq!(imported_stash.chronicle_entries().unwrap()[0].id, 1440);

    // Vanilla v105 -> extended migration works cleanly even when CSvBits/SaveBits differ.
    let van_t = common::tables();
    let van_save = common::save(
        &Character { version: 105, class: 1, game_version: 2, status: 0x20, merc_seed: 0, name: "Van" },
        &[common::potion(105)],
        &[],
    );
    let upgraded_char = import_vanilla_character(&van_save, &van_t, &t).unwrap();
    assert_eq!(D2rSave::parse_extended(&upgraded_char, &t).unwrap().version(), EXTENDED_VERSION);
    let upgraded_stash = import_vanilla_stash(&Stash::empty_bytes(), &van_t, &t).unwrap();
    assert_eq!(ExtendedStash::parse(&upgraded_stash, &t).unwrap().regular_tabs().count(), 5);
}

#[test]
fn cli_binary_imports_offline_character_and_stash_safely() {
    let t = extended_tables();
    let dir = std::env::temp_dir().join(format!("d2_save_import_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let tables_dir = dir.join("excel");
    fs::create_dir_all(&tables_dir).unwrap();
    fs::write(tables_dir.join("itemstatcost.txt"), EXT_ISC).unwrap();
    fs::write(tables_dir.join("itemtypes.txt"), EXT_TYPES).unwrap();
    fs::write(tables_dir.join("weapons.txt"), EXT_WEAPONS).unwrap();
    fs::write(tables_dir.join("armor.txt"), EXT_ARMOR).unwrap();
    fs::write(tables_dir.join("misc.txt"), EXT_MISC).unwrap();

    let d2s_in = dir.join("Hero.d2s");
    let d2rl_in = dir.join("Hero.d2rl");
    let d2s_out = dir.join("out").join("Hero.d2s");
    let d2i_in = dir.join("SharedStash.d2i");
    let d2i_out = dir.join("out").join("SharedStash.d2i");

    let raw_d2s = build_offline_05rd_save(&t);
    let raw_d2rl = build_sidecar(&raw_d2s);
    let raw_d2i = build_offline_stash();
    fs::write(&d2s_in, &raw_d2s).unwrap();
    fs::write(&d2rl_in, &raw_d2rl).unwrap();
    fs::write(&d2i_in, &raw_d2i).unwrap();

    let bin = env!("CARGO_BIN_EXE_d2r_extended_save_import");
    // 1) Import character with sidecar verification.
    let status = Command::new(bin)
        .args(["--tables", tables_dir.to_str().unwrap(), "--input", d2s_in.to_str().unwrap(), "--output", d2s_out.to_str().unwrap(), "--require-sidecar"])
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(fs::read(&d2s_in).unwrap(), raw_d2s, "input must remain untouched");
    let out_bytes = fs::read(&d2s_out).unwrap();
    assert_eq!(D2rSave::parse_extended(&out_bytes, &t).unwrap().version(), EXTENDED_VERSION);

    // 2) Refuses overwriting existing output without --force; succeeds with --force.
    let dup = Command::new(bin)
        .args(["--tables", tables_dir.to_str().unwrap(), "--input", d2s_in.to_str().unwrap(), "--output", d2s_out.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(!dup.success());
    let forced = Command::new(bin)
        .args(["--tables", tables_dir.to_str().unwrap(), "--input", d2s_in.to_str().unwrap(), "--output", d2s_out.to_str().unwrap(), "--force"])
        .status()
        .unwrap();
    assert!(forced.success());

    // 3) Refuses tampered sidecar.
    let mut bad_d2rl = raw_d2rl.clone();
    bad_d2rl[0x40] ^= 0xFF;
    let bad_sidecar_path = dir.join("Bad.d2rl");
    fs::write(&bad_sidecar_path, &bad_d2rl).unwrap();
    let bad = Command::new(bin)
        .args([
            "--tables",
            tables_dir.to_str().unwrap(),
            "--input",
            d2s_in.to_str().unwrap(),
            "--output",
            dir.join("out").join("ShouldNotExist.d2s").to_str().unwrap(),
            "--sidecar",
            bad_sidecar_path.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(!bad.success());
    assert!(!dir.join("out").join("ShouldNotExist.d2s").exists());

    // 4) Import shared stash.
    let stash_ok = Command::new(bin)
        .args(["--tables", tables_dir.to_str().unwrap(), "--input", d2i_in.to_str().unwrap(), "--output", d2i_out.to_str().unwrap()])
        .status()
        .unwrap();
    assert!(stash_ok.success());
    assert_eq!(fs::read(&d2i_in).unwrap(), raw_d2i, "input stash must remain untouched");
    let out_stash = fs::read(&d2i_out).unwrap();
    assert_eq!(ExtendedStash::parse(&out_stash, &t).unwrap().sections.len(), 9);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extended_stash_header_discriminators_are_distinct() {
    let t = extended_tables();
    let bytes = ExtendedStash::default_extended().encode(&t).unwrap();
    let h = d2_save::layout::d2r_stash::Header::read(&mut Reader::new(&bytes), &d2_save::layout::d2r_stash::Params {})
        .unwrap();
    assert_eq!(h.version, EXTENDED_STASH_VERSION);
    assert_ne!(h.version, VANILLA_STASH_VERSION);
    assert_eq!(h.kind, TAB_KIND_REGULAR);
    assert_eq!(Tab::empty_extended(TAB_KIND_EXTENDED_GRID).kind(), TAB_KIND_EXTENDED_GRID);
    assert_eq!(Tab::empty_extended(TAB_KIND_EXTENDED_ADVANCED).kind(), TAB_KIND_EXTENDED_ADVANCED);
    assert_eq!(TAB_KIND_CHRONICLE, 2);

    // Fixed 5+1+1 Stash::empty_extended round-trips under extended tables and fails under vanilla tables.
    let fixed = Stash::empty_extended();
    let fixed_bytes = fixed.encode_native(&t).unwrap();
    assert_eq!(Stash::parse_native(&fixed_bytes, &t).unwrap(), fixed);
    assert!(Stash::parse_native(&fixed_bytes, &common::tables()).is_err());
}

#[test]
fn vanilla_stash_import_preserves_headers_and_section_order() {
    let van_t = common::tables();
    let ext_t = extended_tables();
    let mut van = Stash::empty();
    van.pages[0].gold = 123_456;
    van.pages[0].items.push(compact_record(b"hp1 ", 2, 3, 5, Some(0)));
    let van_bytes = van.encode_native(&van_t).unwrap();
    let parts = vanilla_stash_sections(&van_bytes).unwrap();

    // Reorder sections to [CHRONICLE, REGULAR(0), ADVANCED, REGULAR(1..=4)] and set header metadata.
    let mut reg0 = d2_save::layout::d2r_stash::D2rStash::decode(parts[0]).unwrap();
    reg0.header.season = 9;
    reg0.header.withdraw_only = 1;
    reg0.header.reserved = vec![0x11, 0x22, 0x33];
    reg0.header.extra[0] = 0xAA;
    reg0.header.extra[35] = 0xBB;
    let mut adv = d2_save::layout::d2r_stash::D2rStash::decode(parts[5]).unwrap();
    adv.header.season = 7;
    adv.header.withdraw_only = 1;
    adv.header.reserved = vec![0x44, 0x55, 0x66];
    adv.header.extra[5] = 0xCC;

    let mut reordered = Vec::new();
    reordered.extend_from_slice(parts[6]); // Chronicle first
    reordered.extend_from_slice(&reg0.encode()); // Regular 0 second
    reordered.extend_from_slice(&adv.encode()); // Advanced third
    for p in &parts[1..5] {
        reordered.extend_from_slice(p);
    }

    let imported_bytes = import_vanilla_stash(&reordered, &van_t, &ext_t).unwrap();
    let imported = ExtendedStash::parse(&imported_bytes, &ext_t).unwrap();
    let kinds: Vec<u8> = imported.sections.iter().map(ExtendedSection::kind).collect();
    assert_eq!(
        kinds,
        [
            TAB_KIND_CHRONICLE,
            TAB_KIND_REGULAR,
            TAB_KIND_ADVANCED,
            TAB_KIND_REGULAR,
            TAB_KIND_REGULAR,
            TAB_KIND_REGULAR,
            TAB_KIND_REGULAR,
        ]
    );
    let raw_sections = ExtendedStash::sections(&imported_bytes).unwrap();
    let out_reg0 = d2_save::layout::d2r_stash::D2rStash::decode(raw_sections[1]).unwrap();
    assert_eq!(out_reg0.header.version, EXTENDED_STASH_VERSION);
    assert_eq!(out_reg0.header.gold, 123_456);
    assert_eq!(out_reg0.header.season, 9);
    assert_eq!(out_reg0.header.withdraw_only, 1);
    assert_eq!(out_reg0.header.reserved, vec![0x11, 0x22, 0x33]);
    assert_eq!((out_reg0.header.extra[0], out_reg0.header.extra[35]), (0xAA, 0xBB));
    let out_adv = d2_save::layout::d2r_stash::D2rStash::decode(raw_sections[2]).unwrap();
    assert_eq!(out_adv.header.season, 7);
    assert_eq!(out_adv.header.withdraw_only, 1);
    assert_eq!(out_adv.header.reserved, vec![0x44, 0x55, 0x66]);
    assert_eq!(out_adv.header.extra[5], 0xCC);
}

struct AllClassicRows;

impl ClassicRows for AllClassicRows {
    fn has(&self, row: Row, index: u32) -> bool {
        match row {
            Row::Skill => index < 300,
            _ => index < 100,
        }
    }
}

#[test]
fn classic_conversion_translates_extended_terminator_and_drops_wide_stats() {
    let ext_t = extended_tables();
    let van_t = common::tables();
    let c = Character {
        version: EXTENDED_VERSION,
        class: 1,
        game_version: game_version::EXPANSION,
        status: 0x20,
        merc_seed: 0,
        name: "ExtConv",
    };
    let mut bytes = head(&c);
    let mut gw = Writer::default();
    gw.bytes(b"gf");
    gw.bits(0, 10);
    gw.bits(50, 12);
    gw.bits(12, 10);
    gw.bits(42, 7);
    // Real extended stat 511 and stat 538, terminated by 0x3FF (1023), with non-zero pad bits.
    gw.bits(511, 10);
    gw.bits(123, 10);
    gw.bits(538, 10);
    gw.bits(456, 12);
    gw.bits(0x3ff, 10);
    gw.pad_bits(0x03);
    bytes.extend(gw.finish());
    bytes.extend(b"if");
    bytes.extend((0..30).collect::<Vec<u8>>());
    bytes.extend(b"JM\0\0JM\0\0jfkf\0");
    seal(&mut bytes);

    let ext_char = model::read(&bytes, &ext_t).unwrap();
    let conv = to_classic(&ext_char, &van_t, &AllClassicRows, Policy::Drop).unwrap();
    let stat_losses: Vec<&str> = conv
        .report
        .losses
        .iter()
        .filter(|l| l.kind == d2_save::convert::LossKind::CharStat)
        .map(|l| l.at.as_str())
        .collect();
    assert!(stat_losses.contains(&"character stat 511"), "{:?}", stat_losses);
    assert!(stat_losses.contains(&"character stat 538"), "{:?}", stat_losses);
    assert!(!stat_losses.contains(&"character stat 1023"), "{:?}", stat_losses);
    let ids: Vec<u16> = conv.character.stats.stats.iter().map(|s| s.id).collect();
    assert_eq!(ids, [0, 12, 511]);
    assert_eq!(conv.character.stats.stats.last().unwrap().value, None);
    assert_eq!(conv.character.stats.pad_bits, 0);

    let classic_bytes = model::write(&conv.character, SaveFormat::Classic, &van_t).unwrap();
    let round_tripped = model::read(&classic_bytes, &van_t).unwrap();
    assert_eq!(round_tripped.stats.stats.iter().map(|s| s.id).collect::<Vec<_>>(), [0, 12, 511]);
}

#[test]
fn classic_write_rejects_extended_tables() {
    let van_t = common::tables();
    let ext_t = extended_tables();
    let van_save = common::save(
        &Character { version: 105, class: 1, game_version: 2, status: 0x20, merc_seed: 0, name: "Classic" },
        &[common::potion(105)],
        &[],
    );
    let m = model::read(&van_save, &van_t).unwrap();
    let classic = to_classic(&m, &van_t, &AllClassicRows, Policy::Drop).unwrap().character;
    let err = model::write(&classic, SaveFormat::Classic, &ext_t).unwrap_err();
    assert!(matches!(err, model::SaveError::Field(_)), "unexpected error: {err}");
}

#[test]
fn offline_import_rejects_nested_sockets_and_bad_socket_filler_mode() {
    let t = extended_tables();
    let make_save = |player_bytes: Vec<u8>| -> Vec<u8> {
        let c = Character {
            version: OFFLINE_EXTENDED_VERSION,
            class: 4,
            game_version: game_version::EXPANSION,
            status: 0x20,
            merc_seed: 0,
            name: "BadSock",
        };
        let mut b = head(&c);
        let mut gw = Writer::default();
        gw.bytes(b"gf");
        gw.bits(u64::from(OFFLINE_STAT_TERMINATOR), 16);
        b.extend(gw.finish());
        b.extend(b"if");
        b.extend((0..30).collect::<Vec<u8>>());
        b.extend(b"JM");
        b.extend(1u16.to_le_bytes());
        b.extend(player_bytes);
        b.extend(b"JM\0\0jfkf\0");
        seal(&mut b);
        b
    };

    // Case 1: socketed child has mode 0 (stored) instead of mode 6 (socketed).
    let mut bad_mode_payload = write_offline_rare_weapon(&t);
    bad_mode_payload.extend(write_offline_compact(b"&01 ", 0, 0, 0, 0, None));
    let err = import_offline_character(&make_save(bad_mode_payload), &t).unwrap_err();
    assert!(matches!(err, ImportError::Layout(ref msg) if msg.contains("socket filler")), "{err}");

    // Case 2: nested socketed child (depth >= 1 with n_socketed = 1).
    let mut nested_child = Writer::default();
    nested_child.bits(u64::from(IDENTIFIED | SOCKETED), 32);
    nested_child.bits(5, 8);
    nested_child.bits(5, 3);
    nested_child.bits(6, 3); // mode = socketed
    nested_child.bits(0, 4);
    nested_child.bits(0, 4);
    nested_child.bits(0, 4);
    nested_child.bits(0, 3);
    nested_child.item_code_huffman_extended(u64::from(u32::from_le_bytes(*b"hax ")), "code").unwrap();
    nested_child.bits(1, 3); // n_socketed = 1 inside a socketed child!
    nested_child.bits(0x1111_2222, 32);
    nested_child.bits(10, 7);
    nested_child.bits(2, 4);
    nested_child.bits(0, 1);
    nested_child.bits(0, 1);
    nested_child.bits(0, 1); // no guid
    let s73 = t.stat(73).unwrap();
    nested_child.bits(s73.save_add as u64, s73.save_bits); // maxdur 0
    nested_child.bits(0, 1); // ts
    nested_child.bits(1, 4); // sockets
    nested_child.bits(u64::from(OFFLINE_STAT_TERMINATOR), 16);
    nested_child.bits(0, 1); // no advanced stack

    let mut nested_payload = write_offline_rare_weapon(&t);
    nested_payload.extend(nested_child.finish());
    nested_payload.extend(write_offline_compact(b"&01 ", 0, 0, 0, 6, None));
    let err = import_offline_character(&make_save(nested_payload), &t).unwrap_err();
    assert!(matches!(err, ImportError::Layout(ref msg) if msg.contains("socket filler")), "{err}");
}

#[test]
fn offline_stash_import_rejects_bad_format_word_and_header_only_pages() {
    let t = extended_tables();

    // Unsupported format word (99) rejected.
    let mut bad_fmt = vec![0u8; 68];
    bad_fmt[0..4].copy_from_slice(&[0x55, 0xaa, 0x55, 0xaa]);
    bad_fmt[4..8].copy_from_slice(&99u32.to_le_bytes());
    bad_fmt[8..12].copy_from_slice(&VANILLA_STASH_VERSION.to_le_bytes());
    bad_fmt[16..18].copy_from_slice(&68u16.to_le_bytes());
    bad_fmt[64..68].copy_from_slice(b"JM\0\0");
    assert!(matches!(import_offline_stash(&bad_fmt, &t), Err(ImportError::Format(_))));

    // Header-only 64-byte item page (missing JM list header) rejected.
    let mut header_only = vec![0u8; 64];
    header_only[0..4].copy_from_slice(&[0x55, 0xaa, 0x55, 0xaa]);
    header_only[4..8].copy_from_slice(&2u32.to_le_bytes());
    header_only[8..12].copy_from_slice(&VANILLA_STASH_VERSION.to_le_bytes());
    header_only[16..18].copy_from_slice(&64u16.to_le_bytes());
    assert!(matches!(import_offline_stash(&header_only, &t), Err(ImportError::Format(_))));
}

#[test]
fn sidecar_verification_rejects_unsupported_version() {
    let t = extended_tables();
    let d2s = build_offline_05rd_save(&t);
    for bad_ver in [0u16, 1, 3, 99] {
        let mut d2rl = build_sidecar(&d2s);
        d2rl[4..6].copy_from_slice(&bad_ver.to_le_bytes());
        let err = verify_d2rl_sidecar(&d2s, &d2rl).unwrap_err();
        assert!(matches!(err, ImportError::Sidecar(ref msg) if msg.contains("unsupported sidecar version")), "{err}");
    }
}

#[test]
fn cli_protects_sidecar_enforces_no_clobber_and_requires_explicit_vanilla_args() {
    let t = extended_tables();
    let dir = std::env::temp_dir().join(format!("d2_save_import_review_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let ext_excel = dir.join("ext_excel");
    let van_excel = dir.join("van_excel");
    fs::create_dir_all(&ext_excel).unwrap();
    fs::create_dir_all(&van_excel).unwrap();

    fs::write(ext_excel.join("itemstatcost.txt"), EXT_ISC).unwrap();
    fs::write(ext_excel.join("itemtypes.txt"), EXT_TYPES).unwrap();
    fs::write(ext_excel.join("weapons.txt"), EXT_WEAPONS).unwrap();
    fs::write(ext_excel.join("armor.txt"), EXT_ARMOR).unwrap();
    fs::write(ext_excel.join("misc.txt"), EXT_MISC).unwrap();

    fs::write(van_excel.join("itemstatcost.txt"), common::ISC).unwrap();
    fs::write(van_excel.join("itemtypes.txt"), common::TYPES).unwrap();
    fs::write(van_excel.join("weapons.txt"), common::WEAPONS).unwrap();
    fs::write(van_excel.join("armor.txt"), common::ARMOR).unwrap();
    fs::write(van_excel.join("misc.txt"), common::MISC).unwrap();

    let d2s_in = dir.join("Hero.d2s");
    let d2rl_in = dir.join("Hero.d2rl");
    let raw_d2s = build_offline_05rd_save(&t);
    let raw_d2rl = build_sidecar(&raw_d2s);
    fs::write(&d2s_in, &raw_d2s).unwrap();
    fs::write(&d2rl_in, &raw_d2rl).unwrap();

    let bin = env!("CARGO_BIN_EXE_d2r_extended_save_import");

    // Finding #2: --force --output Hero.d2rl must NOT overwrite the paired sidecar.
    let clobber_sidecar = Command::new(bin)
        .args([
            "--tables",
            ext_excel.to_str().unwrap(),
            "--input",
            d2s_in.to_str().unwrap(),
            "--output",
            d2rl_in.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(!clobber_sidecar.status.success());
    assert_eq!(fs::read(&d2rl_in).unwrap(), raw_d2rl, "paired sidecar must remain untouched");

    // Finding #2 (R2): nonexistent intermediate directory + `..` traversal must NOT bypass input/sidecar protection.
    let traversal_input = dir.join("newdir_input").join("..").join("Hero.d2s");
    let clobber_input_trav = Command::new(bin)
        .args([
            "--tables",
            ext_excel.to_str().unwrap(),
            "--input",
            d2s_in.to_str().unwrap(),
            "--output",
            traversal_input.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(!clobber_input_trav.status.success());
    assert_eq!(fs::read(&d2s_in).unwrap(), raw_d2s, "input save must remain untouched via traversal");

    let traversal_sidecar = dir.join("newdir_sidecar").join("..").join("Hero.d2rl");
    let clobber_sidecar_trav = Command::new(bin)
        .args([
            "--tables",
            ext_excel.to_str().unwrap(),
            "--input",
            d2s_in.to_str().unwrap(),
            "--output",
            traversal_sidecar.to_str().unwrap(),
            "--force",
        ])
        .output()
        .unwrap();
    assert!(!clobber_sidecar_trav.status.success());
    assert_eq!(fs::read(&d2rl_in).unwrap(), raw_d2rl, "paired sidecar must remain untouched via traversal");

    // Finding #2: even a symlink at --output is not clobbered without --force.
    #[cfg(unix)]
    {
        let victim = dir.join("victim.bin");
        fs::write(&victim, b"precious").unwrap();
        let link = dir.join("out_link.d2s");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let res = Command::new(bin)
            .args([
                "--tables",
                ext_excel.to_str().unwrap(),
                "--input",
                d2s_in.to_str().unwrap(),
                "--output",
                link.to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(!res.status.success());
        assert_eq!(fs::read(&victim).unwrap(), b"precious");
    }

    // Finding #5: vanilla stash under --source auto is refused as ambiguous/vanilla without explicit flags.
    let van_stash_in = dir.join("VanillaStash.d2i");
    fs::write(&van_stash_in, Stash::empty_bytes()).unwrap();
    let van_stash_out = dir.join("out_van.d2i");

    let auto_no_vt = Command::new(bin)
        .args([
            "--tables",
            ext_excel.to_str().unwrap(),
            "--input",
            van_stash_in.to_str().unwrap(),
            "--output",
            van_stash_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!auto_no_vt.status.success());

    // Finding #5: --source vanilla without --vanilla-tables is refused (never silently uses extended tables).
    let van_no_vt = Command::new(bin)
        .args([
            "--tables",
            ext_excel.to_str().unwrap(),
            "--source",
            "vanilla",
            "--input",
            van_stash_in.to_str().unwrap(),
            "--output",
            van_stash_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!van_no_vt.status.success());

    // Finding #5: empty v105 stash with --source auto AND --vanilla-tables is refused as ambiguous.
    let auto_ambig = Command::new(bin)
        .args([
            "--tables",
            ext_excel.to_str().unwrap(),
            "--vanilla-tables",
            van_excel.to_str().unwrap(),
            "--input",
            van_stash_in.to_str().unwrap(),
            "--output",
            van_stash_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!auto_ambig.status.success());

    // Finding #5: explicit --source vanilla --vanilla-tables succeeds cleanly!
    let van_explicit = Command::new(bin)
        .args([
            "--tables",
            ext_excel.to_str().unwrap(),
            "--vanilla-tables",
            van_excel.to_str().unwrap(),
            "--source",
            "vanilla",
            "--input",
            van_stash_in.to_str().unwrap(),
            "--output",
            van_stash_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(van_explicit.status.success(), "stderr: {}", String::from_utf8_lossy(&van_explicit.stderr));
    let out_bytes = fs::read(&van_stash_out).unwrap();
    assert_eq!(ExtendedStash::parse(&out_bytes, &t).unwrap().regular_tabs().count(), 5);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn extended_skill_spends_round_trip_replace_and_strip() {
    use std::collections::BTreeMap;
    let t = extended_tables();
    let legacy = build_extended_save(&t);
    let mut save = D2rSave::parse_extended(&legacy, &t).unwrap();
    assert_eq!(save.skill_spends().unwrap(), None);
    save.set_skill_spends(&BTreeMap::new()).unwrap();
    assert_eq!(save.encode_extended(&t).unwrap(), legacy);

    let mut spends = BTreeMap::from([(36u16, vec![4, 2]), (40, vec![0, 0]), (41, vec![1])]);
    save.set_skill_spends(&spends).unwrap();
    let bytes = save.encode_extended(&t).unwrap();
    assert!(save.items.trailing.starts_with(&EXTENDED_SKILL_SPENDS_MAGIC));
    let reloaded = D2rSave::parse_extended(&bytes, &t).unwrap();
    assert_eq!(reloaded.skill_spends().unwrap(), Some(spends.clone()));
    assert_eq!(reloaded.encode_extended(&t).unwrap(), bytes);

    spends.insert(36, vec![4, 2, 9]);
    spends.remove(&41);
    save.set_skill_spends(&spends).unwrap();
    let replaced = D2rSave::parse_extended(&save.encode_extended(&t).unwrap(), &t).unwrap();
    assert_eq!(replaced.skill_spends().unwrap(), Some(spends));
    assert_eq!(replaced.items.trailing.windows(4).filter(|w| *w == EXTENDED_SKILL_SPENDS_MAGIC).count(), 1);

    save.set_skill_spends(&BTreeMap::from([(7u16, Vec::new())])).unwrap();
    assert_eq!(save.skill_spends().unwrap(), None);
    assert_eq!(save.encode_extended(&t).unwrap(), legacy);
}

#[test]
fn extended_skill_spends_keep_other_trailing_bytes() {
    use std::collections::BTreeMap;
    let t = extended_tables();
    let mut save = D2rSave::parse_extended(&build_extended_save(&t), &t).unwrap();
    save.items.trailing = vec![0xAB, 0xCD, 0xEF];
    save.set_skill_spends(&BTreeMap::from([(5u16, vec![3])])).unwrap();
    let reloaded = D2rSave::parse_extended(&save.encode_extended(&t).unwrap(), &t).unwrap();
    assert_eq!(reloaded.items.trailing[..3], [0xAB, 0xCD, 0xEF]);
    assert_eq!(reloaded.skill_spends().unwrap(), Some(BTreeMap::from([(5u16, vec![3])])));
    save.set_skill_spends(&BTreeMap::new()).unwrap();
    assert_eq!(save.items.trailing, [0xAB, 0xCD, 0xEF]);
}

#[test]
fn extended_skill_spends_malformed_blocks_are_refused() {
    use std::collections::BTreeMap;
    let t = extended_tables();
    let mut save = D2rSave::parse_extended(&build_extended_save(&t), &t).unwrap();
    save.set_skill_spends(&BTreeMap::from([(1u16, vec![2, 3]), (9, vec![1])])).unwrap();
    let good = save.items.trailing.clone();
    let encoded = save.encode_extended(&t).unwrap();
    let body = encoded.len() - good.len();
    let seal_with = |trailing: Vec<u8>| {
        let mut bytes = encoded[..body].to_vec();
        bytes.extend(trailing);
        seal(&mut bytes);
        bytes
    };
    let mut cases = Vec::new();
    cases.push(good[..good.len() - 1].to_vec());
    cases.push(good[..good.len() - 6].to_vec());
    let mut flipped_len = good.clone();
    flipped_len[good.len() - 8] ^= 1;
    cases.push(flipped_len);
    let mut flipped_payload_len = good.clone();
    flipped_payload_len[4] ^= 1;
    cases.push(flipped_payload_len);
    let mut descending = good.clone();
    descending[10] = 20;
    cases.push(descending);
    let mut negative = good.clone();
    negative[good.len() - 9] = 0x80;
    cases.push(negative);
    // Unrelated trailing prefix followed by a truncated expenditure block (missing footer bytes).
    for trim in [1usize, 6, good.len() - 4] {
        let mut prefixed = vec![0xAB, 0xCD, 0xEF];
        prefixed.extend_from_slice(&good[..good.len() - trim]);
        cases.push(prefixed);
    }
    for (i, trailing) in cases.into_iter().enumerate() {
        let bytes = seal_with(trailing);
        assert!(D2rSave::parse_extended(&bytes, &t).is_err(), "case {i}");
    }
    assert!(save.set_skill_spends(&BTreeMap::from([(1u16, vec![-1])])).is_err());
}

#[test]
fn vanilla_save_refuses_skill_spends_and_is_untouched() {
    use std::collections::BTreeMap;
    let van_t = common::tables();
    let bytes = common::save(
        &Character { version: 105, class: 1, game_version: 2, status: 0x20, merc_seed: 0, name: "Van" },
        &[common::potion(105)],
        &[],
    );
    let mut save = D2rSave::parse_native(&bytes, &van_t).unwrap();
    assert_eq!(save.skill_spends().unwrap(), None);
    assert!(save.set_skill_spends(&BTreeMap::from([(1u16, vec![1])])).is_err());
    save.set_skill_spends(&BTreeMap::new()).unwrap();
    assert_eq!(save.encode_native(&van_t).unwrap(), bytes);
}
