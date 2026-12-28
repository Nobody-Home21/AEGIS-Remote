// Disposable offline test fixture. Accept only an empty North lab under the current temporary working directory.
use aegis_hub::{ledger::Ledger, team};
use std::{env, path::Path, time::Instant};
fn main() {
    let n: usize = env::args().nth(1).unwrap().parse().unwrap();
    assert!([10, 1000, 5000].contains(&n));
    let wd = env::current_dir().unwrap();
    assert!(wd
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("aegis-benchmark-"));
    assert!(Path::new("hub/lab-ca.pem").exists());
    let db = Ledger::open(&wd.join("hub/team.json")).unwrap();
    let owner = team::id("North", "owner");
    let secret = team::password_input().unwrap();
    let first = db
        .update(|s| {
            assert!(
                s.team.machines.is_empty()
                    && s.team.users.len() == 1
                    && s.team.users.contains_key(&owner)
            );
            for i in 0..25 {
                team::Member::new("North", &format!("op{i:02}"), "technician", &secret)
                    .unwrap()
                    .add(s, &owner)?;
            }
            let mut first = String::new();
            for i in 0..n {
                let name = if i == 0 {
                    "Harbor-North-Inventory-Workstation-Technical-Operations-Build-87".to_string()
                } else {
                    format!("Studio-{i:05}")
                };
                let result = team::bind(
                    s,
                    &owner,
                    "host",
                    &name,
                    team::random()?.as_str(),
                    team::hash(team::random()?.as_str()),
                )?;
                if i == 0 {
                    first = result.0;
                }
            }
            Ok(first)
        })
        .unwrap();
    for i in 0..15 {
        let now = Instant::now();
        db.update(|s| {
            let record = s.registry.get_mut(&first).unwrap();
            record.alias.replace_range(63.., &format!("{}", i % 10));
            Ok(())
        })
        .unwrap();
        println!("{:.3}", now.elapsed().as_secs_f64() * 1000.0);
    }
}
