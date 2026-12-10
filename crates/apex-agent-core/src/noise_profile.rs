use std::fmt::Write as _;
use parking_lot::RwLock;

pub const NOISE_PROFILE_HEADER: &str = "[Noise profile: ";

#[derive(Debug, Clone, Default, PartialEq)]
pub struct NoiseProfile {
    pub name: String,
    pub rps: f64,
    pub max_per_host: usize,
}

impl NoiseProfile {
    pub fn quiet() -> Self {
        Self {
            name: "quiet".to_string(),
            rps: 2.0,
            max_per_host: 1,
        }
    }

    pub fn balanced() -> Self {
        Self {
            name: "balanced".to_string(),
            rps: 5.0,
            max_per_host: 2,
        }
    }

    pub fn aggressive() -> Self {
        Self {
            name: "aggressive".to_string(),
            rps: 20.0,
            max_per_host: 4,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "quiet" => Some(Self::quiet()),
            "balanced" => Some(Self::balanced()),
            "aggressive" => Some(Self::aggressive()),
            "off" | "" => Some(Self {
                name: "off".to_string(),
                rps: 0.0,
                max_per_host: 0,
            }),
            _ => None,
        }
    }
}

static CURRENT_PROFILE: RwLock<NoiseProfile> = RwLock::new(NoiseProfile {
    name: String::new(),
    rps: 0.0,
    max_per_host: 0,
});

pub fn current_profile() -> NoiseProfile {
    CURRENT_PROFILE.read().clone()
}

pub fn set_profile(p: NoiseProfile) {
    *CURRENT_PROFILE.write() = p;
}

pub fn noise_profile_block() -> String {
    render_noise_profile(&current_profile())
}

fn format_delay_sec(rps: usize) -> String {
    let v = 1.0 / (rps as f64);
    let s = format!("{:.6}", v);
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

pub fn render_noise_profile(p: &NoiseProfile) -> String {
    if p.name.is_empty() || p.name == "off" || p.rps <= 0.0 {
        return String::new();
    }
    let rps = ((p.rps + 0.5) as usize).max(1);
    let conc = p.max_per_host.max(1);
    let delay_ms = 1000 / rps;
    let delay_sec = format_delay_sec(rps);
    let in_flight = if conc == 1 {
        "1 request".to_string()
    } else {
        format!("{} requests", conc)
    };
    let timing = match p.name.as_str() {
        "quiet" => "-T2",
        "balanced" => "-T3",
        "aggressive" => "-T4",
        _ => "-T3",
    };
    let retries = if p.name == "aggressive" { "1" } else { "2" };

    let mut b = String::new();
    let _ = writeln!(b, "{}{}. Operator setting, not a target fact.]", NOISE_PROFILE_HEADER, p.name);
    b.push_str("Scan at a reduced rate. When you run one of these scanners, use the flags exactly:\n");
    let _ = writeln!(b, "- nmap: {} --max-rate {} --max-retries {}", timing, rps, retries);
    let _ = writeln!(b, "- nuclei: -rate-limit {} -c {}", rps, conc);
    let _ = writeln!(b, "- httpx: -rl {} -t {}", rps, conc);
    let _ = writeln!(b, "- katana: -rl {} -c {}", rps, conc);
    let _ = writeln!(b, "- ffuf: -rate {} -t {}", rps, conc);
    let _ = writeln!(b, "- dalfox scan: --rate-limit {} --workers {}", rps, conc);
    let _ = writeln!(b, "- sqlmap: --delay={} --threads=1", delay_sec);
    let _ = writeln!(
        b,
        "For any other tool, stay at or below {} requests per second per host, at most {} in flight, and at least {} ms between requests, using the tool's own rate or delay flag. Keep bbot within the same limits with its own rate settings, and do not enable active modules the program policy does not allow.",
        rps, in_flight, delay_ms
    );
    b.push_str("Prefer passive and read-only checks; test one host at a time; do not run two scanners against the same host in parallel; on 429 or 503 stop and back off; never raise the rate to meet a deadline.\n");
    b.push_str("APEX paces its own WebFetch, http custom tool and enrich traffic with this profile. With traffic capture on, Bash commands that use the capture proxy (curl, wget, python-requests) are paced too, by rate and jitter; raw scanners such as nmap and commands that bypass the proxy are not. These flags remain the brake: do not rely on the proxy.\n");
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_noise_profile_off() {
        for p in [
            NoiseProfile::default(),
            NoiseProfile {
                name: "off".to_string(),
                rps: 0.0,
                max_per_host: 0,
            },
            NoiseProfile {
                name: "off".to_string(),
                rps: 5.0,
                max_per_host: 2,
            },
        ] {
            assert_eq!(render_noise_profile(&p), "");
        }
    }

    #[test]
    fn render_noise_profile_table() {
        let cases = [
            (NoiseProfile::quiet(), 2, 1, 500, "-T2", "2", "0.5"),
            (NoiseProfile::balanced(), 5, 2, 200, "-T3", "2", "0.2"),
            (NoiseProfile::aggressive(), 20, 4, 50, "-T4", "1", "0.05"),
        ];
        for (prof, rps, conc, delay, timing, retries, sql) in cases {
            let got = render_noise_profile(&prof);
            for want in [
                format!("{}{}", NOISE_PROFILE_HEADER, prof.name),
                format!("- nmap: {} --max-rate {} --max-retries {}", timing, rps, retries),
                format!("- nuclei: -rate-limit {} -c {}", rps, conc),
                format!("- httpx: -rl {} -t {}", rps, conc),
                format!("- katana: -rl {} -c {}", rps, conc),
                format!("- ffuf: -rate {} -t {}", rps, conc),
                format!("- dalfox scan: --rate-limit {} --workers {}", rps, conc),
                format!("- sqlmap: --delay={} --threads=1", sql),
                format!("at least {} ms between requests", delay),
            ] {
                assert!(got.contains(&want), "{} missing {:?} in:\n{}", prof.name, want, got);
            }
        }
    }
}
