//! Table schema and content selection shared by loaders and mods.

use std::{fmt, str::FromStr};

/// Wire and save stat-ID bit width for legacy 1.14d and vanilla D2R 3.4 profiles.
pub const VANILLA_STAT_ID_BITS: u8 = 9;
/// Stat-list terminator sentinel for 9-bit stat IDs (`0x1FF` = 511).
pub const VANILLA_STAT_ID_TERMINATOR: u16 = 0x1FF;
/// Wire and save stat-ID bit width for the extended D2R 3.4 profile.
pub const EXTENDED_STAT_ID_BITS: u8 = 10;
/// Stat-list terminator sentinel for 10-bit stat IDs (`0x3FF` = 1023).
pub const EXTENDED_STAT_ID_TERMINATOR: u16 = 0x3FF;
/// Maximum character level for legacy 1.14d and vanilla D2R 3.4 profiles.
pub const VANILLA_MAX_CHARACTER_LEVEL: u8 = 99;
/// Maximum character level for the extended D2R 3.4 profile (7-bit unsigned stat 12 save ceiling).
pub const EXTENDED_MAX_CHARACTER_LEVEL: u8 = 127;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DataProfile {
    Legacy114d,
    #[default]
    D2r34Vanilla,
    D2r34Extended,
}

impl DataProfile {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Legacy114d => "legacy-114d",
            Self::D2r34Vanilla => "d2r34-vanilla",
            Self::D2r34Extended => "d2r34-extended",
        }
    }

    pub const fn is_legacy_114d(&self) -> bool {
        matches!(self, Self::Legacy114d)
    }

    pub const fn is_d2r_schema(&self) -> bool {
        matches!(self, Self::D2r34Vanilla | Self::D2r34Extended)
    }

    pub const fn is_extended(&self) -> bool {
        matches!(self, Self::D2r34Extended)
    }

    /// Bit width of a stat id on the wire and in saves.
    pub const fn stat_id_bits(self) -> u8 {
        match self {
            Self::Legacy114d | Self::D2r34Vanilla => VANILLA_STAT_ID_BITS,
            Self::D2r34Extended => EXTENDED_STAT_ID_BITS,
        }
    }

    /// The stat id that ends a stat list.
    pub const fn stat_id_terminator(self) -> u16 {
        match self {
            Self::Legacy114d | Self::D2r34Vanilla => VANILLA_STAT_ID_TERMINATOR,
            Self::D2r34Extended => EXTENDED_STAT_ID_TERMINATOR,
        }
    }

    /// The highest stat id a stat list can carry (one below the terminator).
    pub const fn max_stat_id(self) -> u16 {
        self.stat_id_terminator() - 1
    }

    /// The most stat rows the profile can address (ids `0..terminator`).
    pub const fn max_stat_count(self) -> usize {
        self.stat_id_terminator() as usize
    }

    /// Maximum character level supported by the profile's save format.
    pub const fn max_character_level(self) -> u8 {
        match self {
            Self::Legacy114d | Self::D2r34Vanilla => VANILLA_MAX_CHARACTER_LEVEL,
            Self::D2r34Extended => EXTENDED_MAX_CHARACTER_LEVEL,
        }
    }
}

impl fmt::Display for DataProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for DataProfile {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "legacy-114d" | "114d" | "1.14d" => Ok(Self::Legacy114d),
            "d2r34-vanilla" | "d2r34" | "d2r-3.4" => Ok(Self::D2r34Vanilla),
            "d2r34-extended" | "d2r-3.4-extended" | "extended" => Ok(Self::D2r34Extended),
            _ => Err(format!("unknown data profile {raw:?}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DataProfile;

    #[test]
    fn profiles_round_trip_and_select_schema() {
        use DataProfile::*;
        assert_eq!(DataProfile::default(), D2r34Vanilla);
        for (profile, slug, alias) in [
            (Legacy114d, "legacy-114d", "1.14D"),
            (D2r34Vanilla, "d2r34-vanilla", "D2R-3.4"),
            (D2r34Extended, "d2r34-extended", "EXTENDED"),
        ] {
            assert_eq!(profile.to_string(), slug);
            assert_eq!(slug.parse(), Ok(profile));
            assert_eq!(alias.parse(), Ok(profile));
            assert_eq!(profile.is_legacy_114d(), profile == Legacy114d);
            assert_eq!(profile.is_d2r_schema(), profile != Legacy114d);
            assert_eq!(profile.is_extended(), profile == D2r34Extended);
        }
        assert!("unknown".parse::<DataProfile>().is_err());
    }

    #[test]
    fn stat_id_width_follows_the_profile() {
        use DataProfile::*;
        for (profile, bits, terminator, max_id, max_count) in
            [(Legacy114d, 9, 0x1FF, 510, 511), (D2r34Vanilla, 9, 0x1FF, 510, 511), (D2r34Extended, 10, 0x3FF, 1022, 1023)]
        {
            assert_eq!(profile.stat_id_bits(), bits);
            assert_eq!(profile.stat_id_terminator(), terminator);
            assert_eq!(profile.max_stat_id(), max_id);
            assert_eq!(profile.max_stat_count(), max_count);
            assert_eq!(u32::from(profile.stat_id_terminator()), (1u32 << profile.stat_id_bits()) - 1);
        }
    }

    #[test]
    fn max_character_level_follows_the_profile() {
        use DataProfile::*;
        assert_eq!(Legacy114d.max_character_level(), super::VANILLA_MAX_CHARACTER_LEVEL);
        assert_eq!(D2r34Vanilla.max_character_level(), super::VANILLA_MAX_CHARACTER_LEVEL);
        assert_eq!(D2r34Extended.max_character_level(), super::EXTENDED_MAX_CHARACTER_LEVEL);
        assert_eq!(Legacy114d.max_character_level(), 99);
        assert_eq!(D2r34Vanilla.max_character_level(), 99);
        assert_eq!(D2r34Extended.max_character_level(), 127);
    }
}
