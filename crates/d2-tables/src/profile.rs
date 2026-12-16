//! Table schema and content selection shared by loaders and mods.

use std::{fmt, str::FromStr};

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
}
