use vpnctl_inventory::SharingSignals;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharingReason {
    TypicalConcurrentNets(u32),
    DailyNets(u32),
    ImpossibleTravel(u64),
}

impl SharingReason {
    pub fn points(self) -> u8 {
        match self {
            SharingReason::TypicalConcurrentNets(n) => match n {
                0 | 1 => 0,
                2 => 25,
                3 => 45,
                _ => 65,
            },
            SharingReason::DailyNets(n) => match n {
                0..=3 => 0,
                4..=6 => 8,
                7..=10 => 18,
                _ => 28,
            },
            SharingReason::ImpossibleTravel(h) => match h {
                0..=2 => 0,
                3 | 4 => 8,
                _ => 15,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SharingLevel {
    None,
    Low,
    Medium,
    High,
}

pub const FLAG_THRESHOLD: u8 = 35;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharingScore {
    pub score: u8,
    pub level: SharingLevel,
    pub reasons: Vec<SharingReason>,
}

impl SharingScore {
    pub fn is_flagged(&self) -> bool {
        self.score >= FLAG_THRESHOLD
    }
}

pub fn score(s: &SharingSignals) -> SharingScore {
    let candidates = [
        SharingReason::TypicalConcurrentNets(s.typical_concurrent_nets),
        SharingReason::DailyNets(s.max_daily_nets),
        SharingReason::ImpossibleTravel(s.impossible_travel_hops),
    ];
    let mut reasons: Vec<SharingReason> =
        candidates.into_iter().filter(|r| r.points() > 0).collect();
    reasons.sort_by_key(|b| std::cmp::Reverse(b.points()));

    let raw: u32 = reasons.iter().map(|r| u32::from(r.points())).sum();
    let score = raw.min(100) as u8;
    let level = if score >= 60 {
        SharingLevel::High
    } else if score >= FLAG_THRESHOLD {
        SharingLevel::Medium
    } else if score >= 15 {
        SharingLevel::Low
    } else {
        SharingLevel::None
    };
    SharingScore {
        score,
        level,
        reasons,
    }
}
