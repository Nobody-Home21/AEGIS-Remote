//! Account listener country policy. Administration is explicitly delegated to
//! one existing root-company administrator by the offline operator.
use crate::{
    ledger::{private_read, write_private_new, Ledger},
    model::{valid_pin, State},
    team,
};
use anyhow::{ensure, Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{BufRead, BufReader, Read},
    net::IpAddr,
    path::{Path, PathBuf},
};

const RECORD: usize = 34;
const CAP: usize = 12_000_000 * RECORD;
const MAPPED: u128 = 0xffff << 32;
const LAST: u128 = MAPPED + u32::MAX as u128;
fn valid_code(s: &str) -> bool {
    s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase())
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub(crate) struct Policy {
    pub owner: String,
    pub database: String,
    pub imported: i64,
    pub revision: u64,
    pub enforce: bool,
    pub allow_only: bool,
    pub countries: Vec<String>,
}

impl Policy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            valid_pin(&self.database)
                && valid_pin(&self.owner)
                && self.imported > 0
                && self.revision > 0,
            "invalid country policy metadata"
        );
        ensure!(
            self.countries.len() <= 676
                && self.countries.iter().all(|s| valid_code(s))
                && self.countries.windows(2).all(|w| w[0] < w[1])
                && !(self.allow_only && self.countries.is_empty()),
            "invalid country selection"
        );
        Ok(())
    }
    pub fn permitted(&self, country: Option<&str>) -> bool {
        country.is_some_and(|cc| {
            self.countries
                .binary_search_by(|s| s.as_str().cmp(cc))
                .is_ok()
                == self.allow_only
        })
    }
    pub fn authorized(&self, s: &State, actor: &str) -> bool {
        self.owner == actor && operator(s, actor)
    }
    pub fn record(&self, s: &mut State, actor: &str, action: &str) -> Result<()> {
        let digest = hex::encode(Sha256::digest(serde_json::to_vec(self)?));
        s.geo = Some(self.clone());
        s.record(Utc::now(), actor, action, &digest)
    }
}
fn operator(s: &State, key: &str) -> bool {
    s.team.users.get(key).is_some_and(|m| {
        m.role == "admin" && !m.disabled && !m.removed && !s.team.clients.contains_key(&m.tenant)
    })
}
fn db_path(path: &Path, hash: &str) -> PathBuf {
    path.with_extension(format!("geo-{hash}"))
}

fn number(field: &str) -> Result<u128> {
    ensure!(
        !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()),
        "expected decimal range"
    );
    Ok(field.parse()?)
}
// Only consume DB1. The country name may contain commas or doubled quotes.
// Do not silently accept an ISP/ASN product with a different record layout.
fn row(mut s: &str) -> Result<(u128, u128, &str)> {
    let mut fields = [""; 3];
    for field in &mut fields {
        let (part, tail) = s.split_once(',').context("expected four CSV fields")?;
        *field = if let Some(p) = part.strip_prefix('"') {
            p.strip_suffix('"').context("invalid quoted field")?
        } else {
            part
        };
        s = tail;
    }
    if let Some(rest) = s.strip_prefix('"') {
        let name = rest
            .strip_suffix('"')
            .context("unterminated country name")?;
        ensure!(
            !name.is_empty() && !name.replace("\"\"", "").contains('"'),
            "invalid country name"
        );
    } else {
        ensure!(
            !s.is_empty() && !s.contains([',', '"']),
            "expected one country name"
        );
    }
    ensure!(
        valid_code(fields[2]) || fields[2] == "-",
        "invalid country code"
    );
    let (lo, hi) = (number(fields[0])?, number(fields[1])?);
    ensure!(lo <= hi, "reversed range");
    Ok((lo, hi, fields[2]))
}
fn append(out: &mut Vec<u8>, lo: u128, hi: u128, cc: &str) -> Result<()> {
    if cc != "-" {
        ensure!(out.len() < CAP, "country index capacity exceeded");
        out.extend_from_slice(&lo.to_be_bytes());
        out.extend_from_slice(&hi.to_be_bytes());
        out.extend_from_slice(cc.as_bytes());
    }
    Ok(())
}
fn parse(reader: impl Read, v4: bool, out: &mut Vec<u8>) -> Result<()> {
    let mut src = BufReader::new(reader);
    let mut line = String::new();
    let mut last = None;
    let before = out.len();
    for i in 1..=12_000_001 {
        line.clear();
        let n = src.by_ref().take(4097).read_line(&mut line)?;
        if n == 0 {
            break;
        }
        ensure!(i <= 12_000_000 && n <= 4096, "CSV bounds exceeded");
        let mut text = line.trim_end_matches(['\r', '\n']);
        if i == 1 {
            text = text.trim_start_matches('\u{feff}');
            if text
                .replace('"', "")
                .eq_ignore_ascii_case("ip_from,ip_to,country_code,country_name")
            {
                continue;
            }
        }
        let (lo, hi, cc) = row(text).with_context(|| format!("invalid DB1 CSV row {i}"))?;
        ensure!(
            last.is_none_or(|p| lo > p),
            "overlap or unsorted DB1 CSV row {i}"
        );
        last = Some(hi);
        if v4 {
            ensure!(hi <= u32::MAX as u128, "not an IPv4 range at row {i}");
            append(out, MAPPED + lo, MAPPED + hi, cc)?;
        } else {
            // IPv4-mapped addresses always use the dedicated IPv4 input.
            if lo < MAPPED {
                append(out, lo, hi.min(MAPPED - 1), cc)?
            }
            if hi > LAST {
                append(out, lo.max(LAST + 1), hi, cc)?
            }
        }
    }
    ensure!(
        out.len() > before && (v4 || last.is_some_and(|x| x > LAST)),
        "no usable ranges for address family"
    );
    Ok(())
}
fn start(r: &[u8]) -> u128 {
    u128::from_be_bytes(r[..16].try_into().expect("fixed record"))
}
fn end(r: &[u8]) -> u128 {
    u128::from_be_bytes(r[16..32].try_into().expect("fixed record"))
}

#[derive(Default)]
pub(crate) struct Database {
    bytes: Vec<u8>,
    pub codes: BTreeSet<String>,
    pub ipv4: usize,
}
impl Database {
    fn checked(bytes: Vec<u8>) -> Result<Self> {
        ensure!(
            !bytes.is_empty() && bytes.len() <= CAP && bytes.len().is_multiple_of(RECORD),
            "invalid country index"
        );
        let mut db = Self {
            bytes,
            ..Default::default()
        };
        let mut last = None;
        for r in db.bytes.as_chunks::<RECORD>().0 {
            let cc = std::str::from_utf8(&r[32..])?;
            ensure!(
                valid_code(cc) && start(r) <= end(r) && last.is_none_or(|p| start(r) > p),
                "invalid country range"
            );
            last = Some(end(r));
            if start(r) >= MAPPED && end(r) <= LAST {
                db.ipv4 += 1
            }
            if !db.codes.contains(cc) {
                db.codes.insert(cc.into());
            }
        }
        Ok(db)
    }
    pub fn open(path: &Path, policy: Option<&Policy>) -> Result<Self> {
        let Some(p) = policy else {
            return Ok(Self::default());
        };
        p.validate()?;
        let data = private_read(&db_path(path, &p.database), CAP)
            .context("required country index unavailable")?;
        ensure!(
            hex::encode(Sha256::digest(&data)) == p.database,
            "country index checksum mismatch"
        );
        let db = Self::checked(data)?;
        ensure!(
            p.countries.iter().all(|s| db.codes.contains(s)),
            "policy includes unavailable country"
        );
        Ok(db)
    }
    pub fn count(&self) -> usize {
        self.bytes.len() / RECORD
    }
    pub fn lookup(&self, ip: IpAddr) -> Option<&str> {
        let x = match ip.to_canonical() {
            IpAddr::V4(v) => MAPPED + u32::from(v) as u128,
            IpAddr::V6(v) => u128::from(v),
        };
        let (mut a, mut b) = (0, self.count());
        while a < b {
            let mid = a + (b - a) / 2;
            let r = &self.bytes[mid * RECORD..(mid + 1) * RECORD];
            if x < start(r) {
                b = mid
            } else if x > end(r) {
                a = mid + 1
            } else {
                return std::str::from_utf8(&r[32..]).ok();
            }
        }
        None
    }
}

// Offline only. The writer lock prevents replacing a running Hub's lookup table.
// Publish an immutable, flushed index before committing its digest to the ledger.
pub fn install(path: &Path, tenant: &str, user: &str, v4: &Path, v6: Option<&Path>) -> Result<()> {
    let ledger = Ledger::open(path)?;
    let key = team::id(tenant, user);
    let state = ledger.snapshot()?;
    ensure!(
        operator(&state, &key),
        "select an enabled top-level company administrator"
    );
    let mut bytes = Vec::new();
    parse(File::open(v4)?, true, &mut bytes)?;
    if let Some(file) = v6 {
        let base = bytes.len();
        parse(File::open(file)?, false, &mut bytes)?;
        let split = bytes[base..]
            .as_chunks::<RECORD>()
            .0
            .iter()
            .take_while(|&r| start(r) < MAPPED)
            .count()
            * RECORD;
        bytes[..base + split].rotate_left(base);
    }
    let db = Database::checked(bytes)?;
    let hash = hex::encode(Sha256::digest(&db.bytes));
    let mut p = state.geo.clone().unwrap_or_else(|| Policy {
        owner: key.clone(),
        database: hash.clone(),
        imported: 0,
        revision: 0,
        enforce: false,
        allow_only: false,
        countries: vec![],
    });
    ensure!(
        p.countries.iter().all(|s| db.codes.contains(s)),
        "new index omits a selected country, policy unchanged"
    );
    p.owner = key;
    p.database = hash;
    p.imported = Utc::now().timestamp();
    p.revision = p.revision.checked_add(1).context("revision exhausted")?;
    p.validate()?;
    let dest = db_path(path, &p.database);
    if dest.try_exists()? {
        ensure!(
            private_read(&dest, CAP)? == db.bytes,
            "existing index damaged, preserve evidence and restore from backup"
        );
    } else {
        write_private_new(&dest, &db.bytes)?;
        #[cfg(unix)]
        File::open(dest.parent().context("index directory")?)?.sync_all()?;
    }
    ledger.update(|s| p.record(s, "offline", "geo_import"))?;
    println!(
        "Imported {} IPv4 plus {} IPv6 ranges across {} countries. Enforcement {}. SHA-256 {}",
        db.ipv4,
        db.count() - db.ipv4,
        db.codes.len(),
        p.enforce,
        p.database
    );
    Ok(())
}
pub fn monitor(path: &Path) -> Result<()> {
    Ledger::open(path)?.update(|s| {
        let mut p = s.geo.clone().context("no country policy installed")?;
        p.enforce = false;
        p.revision = p.revision.checked_add(1).context("revision exhausted")?;
        p.record(s, "offline", "geo_recovery")
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boundaries_and_mapped_v4() {
        let mut b = vec![];
        parse(
            &b"\"0\",\"1\",\"US\",\"Region, A\"\r\n2,3,-,-\n4294967295,4294967295,CA,Canada"[..],
            true,
            &mut b,
        )
        .unwrap();
        let db = Database::checked(b).unwrap();
        for (ip, want) in [
            ("0.0.0.0", Some("US")),
            ("::ffff:0.0.0.1", Some("US")),
            ("0.0.0.2", None),
            ("255.255.255.255", Some("CA")),
            ("::1", None),
        ] {
            assert_eq!(db.lookup(ip.parse().unwrap()), want);
        }
    }
    #[test]
    fn reject_incomplete_or_ambiguous_rows() {
        for csv in [
            "",
            "1,1,US",
            "1,0,US,Name",
            "1,2,US,Name\n2,3,MX,Name",
            "0,4,XXX,Name",
            "0,1,US,X,Y",
            "0,4294967296,US,X",
            "0,1,-,-",
            "1,2,CA,\"broken",
        ] {
            assert!(parse(csv.as_bytes(), true, &mut vec![]).is_err());
        }
    }
}
