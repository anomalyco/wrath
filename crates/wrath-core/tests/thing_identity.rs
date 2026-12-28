//! A device keeps its identity: the same owner mounting the same path again gets the same
//! `ThingId` back, across its integration being turned off and on and across a hub restart.
//!
//! - Off and on in one process: `unmount_owned_by` then `register_owned` at the same path.
//! - A restart: a new `PathTree` seeded from what the old one's journal recorded.
//! - Another owner, a forgotten identity, and replaced hardware all get a new identity.
//! - A Thing that comes back keeps its first mount time, so a grant written after it first
//!   appeared does not treat it as newly mounted.

use std::sync::Arc;

use parking_lot::Mutex;
use wrath_core::{CoreError, IdentityJournal, KnownThing, Path, PathTree, PrincipalId};

fn p(raw: &str) -> Path {
    Path::new(raw).unwrap()
}

fn owner(raw: &str) -> PrincipalId {
    PrincipalId::new(raw).unwrap()
}

/// Records every journal call, in order, the way the hub's state store keeps them.
#[derive(Default)]
struct Recorded(Mutex<Vec<(Path, Option<KnownThing>)>>);

impl IdentityJournal for Recorded {
    fn record(&self, path: &Path, known: Option<&KnownThing>) -> Result<(), CoreError> {
        self.0.lock().push((path.clone(), known.cloned()));
        Ok(())
    }
}

impl Recorded {
    /// What a durable store would hold after replaying the calls.
    fn stored(&self) -> Vec<(Path, KnownThing)> {
        let mut out: std::collections::BTreeMap<Path, KnownThing> = Default::default();
        for (path, known) in self.0.lock().iter() {
            match known {
                Some(known) => {
                    out.insert(path.clone(), known.clone());
                }
                None => {
                    out.remove(path);
                }
            }
        }
        out.into_iter().collect()
    }
}

#[test]
fn turning_an_integration_off_and_on_keeps_each_device_id_and_its_first_mount_time() {
    let tree = PathTree::new();
    let helpers = owner("/adapters/helpers");
    let lamp = p("/helpers/lamp");
    let first = tree
        .register_owned(lamp.clone(), vec![], vec![], helpers.clone())
        .unwrap();
    let first_mounted = tree.mounted_at(first, &lamp).unwrap();

    let gone = tree.unmount_owned_by(&helpers);
    assert_eq!(gone, vec![(first, vec![lamp.clone()])]);
    assert_eq!(tree.resolve(&lamp), None);

    let again = tree
        .register_owned(lamp.clone(), vec![], vec![], helpers.clone())
        .unwrap();
    assert_eq!(again, first, "the same device must keep its id");
    assert_eq!(tree.resolve(&lamp), Some(first));
    assert_eq!(tree.mounted_at(first, &lamp), Some(first_mounted));
    assert_eq!(tree.list().len(), 1);
}

#[test]
fn a_restart_gives_every_device_the_id_it_had() {
    let journal = Arc::new(Recorded::default());
    let before = PathTree::new();
    before.set_identity_journal(Arc::clone(&journal) as Arc<dyn IdentityJournal>);
    let shelly = owner("/adapters/shelly-kitchen-plug");
    let plug = p("/shelly/kitchen-plug");
    let id = before
        .register_owned(plug.clone(), vec![], vec![], shelly.clone())
        .unwrap();
    let mounted = before.mounted_at(id, &plug).unwrap();

    // Remounting the same identity changes nothing worth writing.
    before.unmount_owned_by(&shelly);
    before
        .register_owned(plug.clone(), vec![], vec![], shelly.clone())
        .unwrap();
    let calls = journal.0.lock().clone();
    assert_eq!(calls.len(), 1, "{calls:?}");

    let after = PathTree::new();
    for (path, known) in journal.stored() {
        after.remember(path, known);
    }
    let restarted = after
        .register_owned(plug.clone(), vec![], vec![], shelly)
        .unwrap();
    assert_eq!(restarted, id);
    assert_eq!(after.mounted_at(id, &plug), Some(mounted));
}

#[test]
fn another_owner_a_forgotten_identity_and_new_hardware_each_get_a_new_id() {
    let journal = Arc::new(Recorded::default());
    let tree = PathTree::new();
    tree.set_identity_journal(Arc::clone(&journal) as Arc<dyn IdentityJournal>);
    let wled = owner("/adapters/wled");
    let strip = p("/wled/strip");
    let first = tree
        .register_owned(strip.clone(), vec![], vec![], wled.clone())
        .unwrap();
    tree.unmount_owned_by(&wled);

    // Another owner at the same path never inherits the identity.
    let other = owner("/adapters/other");
    let stranger = tree
        .register_owned(strip.clone(), vec![], vec![], other.clone())
        .unwrap();
    assert_ne!(stranger, first);
    tree.unmount_owned_by(&other);
    // ...and the path now names the stranger, so the first owner does not get `first` back.
    let back = tree
        .register_owned(strip.clone(), vec![], vec![], wled.clone())
        .unwrap();
    assert_ne!(back, first);
    assert_ne!(back, stranger);

    // Forgetting is what removing an integration does: the next mount is a new device.
    tree.unmount_owned_by(&wled);
    assert_eq!(tree.forget_owned_by(&wled), vec![strip.clone()]);
    assert_eq!(tree.known(&strip), None);
    let fresh = tree
        .register_owned(strip.clone(), vec![], vec![], wled.clone())
        .unwrap();
    assert_ne!(fresh, back);

    // A mounted identity is never forgotten.
    assert!(tree.forget_owned_by(&wled).is_empty());

    // Replacing the hardware is a new identity for good.
    let replaced = tree.replace_hardware(&strip).unwrap();
    assert_eq!(replaced.previous_id, fresh);
    tree.unmount_owned_by(&wled);
    let remounted = tree
        .register_owned(strip.clone(), vec![], vec![], wled)
        .unwrap();
    assert_eq!(remounted, replaced.new_id);

    let stored = journal.stored();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].1.thing_id, replaced.new_id);
}

#[test]
fn a_renamed_path_takes_its_identity_with_it() {
    let tree = PathTree::new();
    let hue = owner("/adapters/hue");
    let from = p("/hue/lamp-1");
    let to = p("/hue/desk-lamp");
    let id = tree
        .register_owned(from.clone(), vec![], vec![], hue.clone())
        .unwrap();
    tree.rename(&from, to.clone()).unwrap();
    assert_eq!(tree.known(&from), None);
    assert_eq!(tree.known(&to).map(|known| known.thing_id), Some(id));
    tree.unmount_owned_by(&hue);
    assert_eq!(
        tree.register_owned(to, vec![], vec![], hue.clone()).unwrap(),
        id
    );
    assert_ne!(
        tree.register_owned(from, vec![], vec![], hue).unwrap(),
        id
    );
}

#[test]
fn a_remembered_identity_never_displaces_a_live_mount() {
    let tree = PathTree::new();
    let a = owner("/adapters/a");
    let path = p("/a/one");
    let live = tree
        .register_owned(path.clone(), vec![], vec![], a.clone())
        .unwrap();
    let stale = KnownThing {
        thing_id: wrath_core::ThingId::mint(),
        owner: Some(a),
        since: chrono::Utc::now(),
    };
    tree.remember(path.clone(), stale);
    assert_eq!(tree.known(&path).map(|known| known.thing_id), Some(live));
}

#[test]
fn restore_and_reclaim_do_not_rewrite_unchanged_mounts() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use wrath_core::{MountJournal, SchemaName, ThingRecord};

    #[derive(Default)]
    struct Writes(AtomicUsize);

    impl MountJournal for Writes {
        fn record_mount(&self, _: &ThingRecord) -> Result<(), CoreError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn remove_mount(&self, _: &Path) -> Result<(), CoreError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        fn promote_mount(&self, _: &Path, _: &ThingRecord) -> Result<(), CoreError> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    let tree = PathTree::new();
    let writes = Arc::new(Writes::default());
    tree.set_mount_journal(writes.clone());
    let path = p("/lights/desk");
    let alias = p("/office/lamp");
    let adapter = owner("/adapters/lights");
    let known = KnownThing {
        thing_id: wrath_core::ThingId::mint(),
        owner: Some(adapter.clone()),
        since: chrono::Utc::now(),
    };
    tree.remember(path.clone(), known.clone());
    let id = tree
        .restore_owned_unclaimed(path.clone(), vec![], vec![], adapter.clone(), vec![alias.clone()])
        .unwrap();
    assert_eq!(id, known.thing_id);
    assert_eq!(tree.get(id).unwrap().created_at, known.since);
    assert!(!tree.is_claimed(id));
    assert!(tree
        .register_owned(alias.clone(), vec![], vec![], adapter.clone())
        .is_err());
    assert!(!tree.is_claimed(id));
    for _ in 0..2 {
        assert_eq!(
            tree.register_owned(path.clone(), vec![], vec![], adapter.clone())
                .unwrap(),
            id
        );
        assert!(tree.is_claimed(id));
    }
    assert_eq!(writes.0.load(Ordering::Relaxed), 0);
    tree.register_owned(
        path.clone(),
        vec![],
        vec![SchemaName::parse("switch@1").unwrap()],
        adapter.clone(),
    )
    .unwrap();
    tree.clear_claims_for_owner(&adapter);
    assert_eq!(writes.0.load(Ordering::Relaxed), 1);
    assert_eq!(tree.unmount_unclaimed_owned_by(&adapter).len(), 1);
    assert_eq!(writes.0.load(Ordering::Relaxed), 2);
    assert_eq!(tree.known(&path), Some(known));
    assert!(tree.resolve(&alias).is_none());
}

#[test]
fn forget_owned_path_and_replace_owned_hardware_schemas_are_scoped_and_journaled() {
    use wrath_core::SchemaName;

    let journal = Arc::new(Recorded::default());
    let tree = PathTree::new();
    tree.set_identity_journal(Arc::clone(&journal) as Arc<dyn IdentityJournal>);
    let mqtt = owner("/adapters/mqtt");
    let other = owner("/adapters/other");
    let a = p("/adapters/mqtt/a");
    let b = p("/adapters/mqtt/b");
    let alias = p("/home/b");
    let lock = SchemaName::parse("lock@1").unwrap();
    let switch = SchemaName::parse("switch@1").unwrap();

    let id_a = tree
        .register_owned(a.clone(), vec![], vec![], mqtt.clone())
        .unwrap();
    let id_b = tree
        .register_owned(b.clone(), vec![lock.clone()], vec![lock], mqtt.clone())
        .unwrap();
    tree.mount_alias(id_b, alias.clone()).unwrap();

    // Mounted path and foreign owner are both refused; absent path returns Ok(false).
    assert!(tree.forget_owned_path(&a, &mqtt).is_err());
    tree.unmount_owned_path(&a, &mqtt).unwrap();
    assert!(tree.forget_owned_path(&a, &other).is_err());
    assert!(tree.forget_owned_path(&a, &mqtt).unwrap());
    assert!(!tree.forget_owned_path(&a, &mqtt).unwrap());
    assert_eq!(tree.known(&a), None);
    assert_eq!(tree.known(&b).map(|k| k.thing_id), Some(id_b));
    assert!(journal.stored().iter().all(|(path, _)| path != &a));

    let fresh_a = tree
        .register_owned(a.clone(), vec![], vec![], mqtt.clone())
        .unwrap();
    assert_ne!(fresh_a, id_a);

    // Atomic replacement with new schemas refuses foreign owners and keeps live aliases attached.
    assert!(tree
        .replace_owned_hardware_schemas(&b, &other, vec![switch.clone()], vec![])
        .is_err());
    let replaced = tree
        .replace_owned_hardware_schemas(&b, &mqtt, vec![switch.clone()], vec![])
        .unwrap();
    assert_eq!(replaced.previous_id, id_b);
    assert_eq!(replaced.new_id.generation, id_b.generation + 1);
    assert_eq!(tree.resolve(&b), Some(replaced.new_id));
    assert_eq!(tree.resolve(&alias), Some(replaced.new_id));
    let record = tree.get(replaced.new_id).unwrap();
    assert_eq!(record.primary_path, b);
    assert_eq!(record.aliases, vec![alias]);
    assert_eq!(record.schemas_emitted, vec![switch]);
    assert!(record.schemas_accepted.is_empty());
    assert_eq!(
        journal
            .stored()
            .into_iter()
            .find(|(path, _)| path == &b)
            .map(|(_, k)| k.thing_id),
        Some(replaced.new_id)
    );
}

#[test]
fn forget_and_evict_fail_closed_when_journal_deletion_fails() {
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use wrath_core::{MountJournal, ThingRecord};

    #[derive(Default)]
    struct FallibleIds {
        // LOCK-JUSTIFICATION: synchronous `IdentityJournal::record` trait boundary in tests.
        entries: Mutex<BTreeMap<Path, KnownThing>>,
        fail_deletes: AtomicBool,
    }

    impl IdentityJournal for FallibleIds {
        fn record(&self, path: &Path, known: Option<&KnownThing>) -> Result<(), CoreError> {
            if known.is_none() && self.fail_deletes.load(Ordering::SeqCst) {
                return Err(CoreError::Adapter("identity delete failed".into()));
            }
            let mut entries = self.entries.lock();
            match known {
                Some(known) => {
                    entries.insert(path.clone(), known.clone());
                }
                None => {
                    entries.remove(path);
                }
            }
            Ok(())
        }
    }

    #[derive(Default)]
    struct FallibleMounts {
        // LOCK-JUSTIFICATION: synchronous `MountJournal` trait boundary in tests.
        entries: Mutex<BTreeMap<Path, ThingRecord>>,
        fail_records: AtomicBool,
        fail_removes: AtomicBool,
    }

    impl MountJournal for FallibleMounts {
        fn record_mount(&self, record: &ThingRecord) -> Result<(), CoreError> {
            if self.fail_records.load(Ordering::SeqCst) {
                return Err(CoreError::Adapter("mount record failed".into()));
            }
            self.entries
                .lock()
                .insert(record.primary_path.clone(), record.clone());
            Ok(())
        }

        fn remove_mount(&self, path: &Path) -> Result<(), CoreError> {
            if self.fail_removes.load(Ordering::SeqCst) {
                return Err(CoreError::Adapter("mount remove failed".into()));
            }
            self.entries.lock().remove(path);
            Ok(())
        }

        fn promote_mount(&self, evicted: &Path, promoted: &ThingRecord) -> Result<(), CoreError> {
            if self.fail_records.load(Ordering::SeqCst) {
                return Err(CoreError::Adapter("mount record failed".into()));
            }
            if self.fail_removes.load(Ordering::SeqCst) {
                return Err(CoreError::Adapter("mount remove failed".into()));
            }
            let mut entries = self.entries.lock();
            entries.remove(evicted);
            entries.insert(promoted.primary_path.clone(), promoted.clone());
            Ok(())
        }
    }

    let reconstruct = |ids: &FallibleIds| {
        let rebuilt = PathTree::new();
        for (path, known) in ids.entries.lock().iter() {
            rebuilt.remember(path.clone(), known.clone());
        }
        rebuilt
    };
    let reconstruct_mounts = |ids: &FallibleIds, mounts: &FallibleMounts| {
        let rebuilt = reconstruct(ids);
        for record in mounts.entries.lock().values() {
            if let Some(record_owner) = record.owner.clone() {
                rebuilt
                    .restore_owned_unclaimed(
                        record.primary_path.clone(),
                        record.schemas_emitted.clone(),
                        record.schemas_accepted.clone(),
                        record_owner,
                        record.aliases.clone(),
                    )
                    .unwrap();
            }
        }
        rebuilt
    };

    let ids = Arc::new(FallibleIds::default());
    let mounts = Arc::new(FallibleMounts::default());
    let tree = PathTree::new();
    tree.set_identity_journal(Arc::clone(&ids) as Arc<dyn IdentityJournal>);
    tree.set_mount_journal(Arc::clone(&mounts) as Arc<dyn MountJournal>);

    let mqtt = owner("/adapters/mqtt");
    let other = owner("/adapters/other");
    let a = p("/mqtt/a");
    let b = p("/mqtt/b");
    let c = p("/mqtt/c");
    let c_alias = p("/home/c");

    // 1. Unmounted `forget_owned_path` preserves in-memory identity until both journals ack.
    let id_a = tree
        .register_owned(a.clone(), vec![], vec![], mqtt.clone())
        .unwrap();
    tree.unmount_owned_path(&a, &mqtt).unwrap();

    ids.fail_deletes.store(true, Ordering::SeqCst);
    assert!(tree.forget_owned_path(&a, &mqtt).is_err());
    assert!(tree.forget_owned_path(&a, &mqtt).is_err());
    assert_eq!(tree.known(&a).map(|k| k.thing_id), Some(id_a));
    assert_eq!(reconstruct(&ids).known(&a).map(|k| k.thing_id), Some(id_a));

    ids.fail_deletes.store(false, Ordering::SeqCst);
    mounts.fail_removes.store(true, Ordering::SeqCst);
    assert!(tree.forget_owned_path(&a, &mqtt).is_err());
    assert_eq!(tree.known(&a).map(|k| k.thing_id), Some(id_a));
    // Mount deletion runs first, so a failed mount delete preserves the durable identity row.
    assert_eq!(reconstruct(&ids).known(&a).map(|k| k.thing_id), Some(id_a));

    mounts.fail_removes.store(false, Ordering::SeqCst);
    assert!(tree.forget_owned_path(&a, &mqtt).unwrap());
    assert_eq!(tree.known(&a), None);
    assert!(!ids.entries.lock().contains_key(&a));
    assert!(!mounts.entries.lock().contains_key(&a));
    let fresh_a = reconstruct(&ids)
        .register_owned(a, vec![], vec![], mqtt.clone())
        .unwrap();
    assert_ne!(fresh_a, id_a);

    // 2. Mounted `evict_owned_path` refuses foreign owners and keeps mount + identity on failure.
    let id_b = tree
        .register_owned(b.clone(), vec![], vec![], mqtt.clone())
        .unwrap();
    assert!(matches!(
        tree.evict_owned_path(&b, &other),
        Err(CoreError::Denied(_))
    ));
    assert_eq!(tree.resolve(&b), Some(id_b));

    ids.fail_deletes.store(true, Ordering::SeqCst);
    assert!(tree.evict_owned_path(&b, &mqtt).is_err());
    assert_eq!(tree.resolve(&b), Some(id_b));
    assert_eq!(tree.known(&b).map(|k| k.thing_id), Some(id_b));
    assert_eq!(reconstruct(&ids).known(&b).map(|k| k.thing_id), Some(id_b));

    ids.fail_deletes.store(false, Ordering::SeqCst);
    mounts.fail_removes.store(true, Ordering::SeqCst);
    assert!(tree.evict_owned_path(&b, &mqtt).is_err());
    assert_eq!(tree.resolve(&b), Some(id_b));
    assert_eq!(tree.known(&b).map(|k| k.thing_id), Some(id_b));
    assert_eq!(reconstruct(&ids).known(&b).map(|k| k.thing_id), Some(id_b));
    assert!(mounts.entries.lock().contains_key(&b));

    mounts.fail_removes.store(false, Ordering::SeqCst);
    assert_eq!(tree.evict_owned_path(&b, &mqtt).unwrap(), Some(id_b));
    assert_eq!(tree.resolve(&b), None);
    assert_eq!(tree.known(&b), None);
    assert!(!ids.entries.lock().contains_key(&b));
    assert!(!mounts.entries.lock().contains_key(&b));
    let fresh_b = reconstruct(&ids)
        .register_owned(b, vec![], vec![], mqtt.clone())
        .unwrap();
    assert_ne!(fresh_b, id_b);

    // 3. Mounted primary with a live alias keeps both paths on failure (including a failed
    //    promoted-mount upsert), then promotes the alias and durably drops the evicted primary
    //    path once persistence succeeds.
    let id_c = tree
        .register_owned(c.clone(), vec![], vec![], mqtt.clone())
        .unwrap();
    tree.mount_alias(id_c, c_alias.clone()).unwrap();

    mounts.fail_records.store(true, Ordering::SeqCst);
    assert!(tree.evict_owned_path(&c, &mqtt).is_err());
    assert_eq!(tree.resolve(&c), Some(id_c));
    assert_eq!(tree.resolve(&c_alias), Some(id_c));
    assert_eq!(tree.known(&c).map(|k| k.thing_id), Some(id_c));
    assert!(mounts.entries.lock().contains_key(&c));
    assert!(!mounts.entries.lock().contains_key(&c_alias));
    assert!(!ids.entries.lock().contains_key(&c_alias));
    mounts.fail_records.store(false, Ordering::SeqCst);

    mounts.fail_removes.store(true, Ordering::SeqCst);
    assert!(tree.evict_owned_path(&c, &mqtt).is_err());
    assert_eq!(tree.resolve(&c), Some(id_c));
    assert_eq!(tree.resolve(&c_alias), Some(id_c));
    assert_eq!(tree.known(&c).map(|k| k.thing_id), Some(id_c));
    assert!(mounts.entries.lock().contains_key(&c));
    assert!(!mounts.entries.lock().contains_key(&c_alias));
    assert!(!ids.entries.lock().contains_key(&c_alias));
    mounts.fail_removes.store(false, Ordering::SeqCst);

    ids.fail_deletes.store(true, Ordering::SeqCst);
    assert!(tree.evict_owned_path(&c, &mqtt).is_err());
    assert_eq!(tree.resolve(&c), Some(id_c));
    assert_eq!(tree.resolve(&c_alias), Some(id_c));
    assert_eq!(tree.known(&c).map(|k| k.thing_id), Some(id_c));
    assert!(mounts.entries.lock().contains_key(&c));
    assert!(!mounts.entries.lock().contains_key(&c_alias));
    assert!(!ids.entries.lock().contains_key(&c_alias));

    ids.fail_deletes.store(false, Ordering::SeqCst);
    assert_eq!(tree.evict_owned_path(&c, &mqtt).unwrap(), None);
    assert_eq!(tree.resolve(&c), None);
    assert_eq!(tree.known(&c), None);
    assert_eq!(tree.resolve(&c_alias), Some(id_c));
    assert_eq!(tree.known(&c_alias).map(|k| k.thing_id), Some(id_c));
    assert!(!ids.entries.lock().contains_key(&c));
    assert_eq!(
        ids.entries.lock().get(&c_alias).map(|k| k.thing_id),
        Some(id_c)
    );
    assert!(!mounts.entries.lock().contains_key(&c));
    assert!(mounts.entries.lock().contains_key(&c_alias));

    // 4. Evicting an alias requires an acknowledged rewrite of the primary's mount record so a
    //    failed upsert cannot silently restore the evicted alias on restart.
    let d = p("/mqtt/d");
    let d_alias = p("/home/d");
    let id_d = tree
        .register_owned(d.clone(), vec![], vec![], mqtt.clone())
        .unwrap();
    tree.mount_alias(id_d, d_alias.clone()).unwrap();

    mounts.fail_records.store(true, Ordering::SeqCst);
    assert!(tree.evict_owned_path(&d_alias, &mqtt).is_err());
    assert_eq!(tree.resolve(&d), Some(id_d));
    assert_eq!(tree.resolve(&d_alias), Some(id_d));
    assert_eq!(tree.get(id_d).unwrap().aliases, vec![d_alias.clone()]);
    let rebuilt_after_fail = reconstruct_mounts(&ids, &mounts);
    assert_eq!(rebuilt_after_fail.resolve(&d), Some(id_d));
    assert_eq!(rebuilt_after_fail.resolve(&d_alias), Some(id_d));

    // Seed an orphaned mount row at the alias path (with no remembered identity) to confirm
    // alias eviction also removes it when separate journals are attached.
    let mut orphan = tree.get(id_d).unwrap();
    orphan.primary_path = d_alias.clone();
    orphan.aliases.clear();
    mounts.entries.lock().insert(d_alias.clone(), orphan);

    mounts.fail_records.store(false, Ordering::SeqCst);
    assert_eq!(tree.evict_owned_path(&d_alias, &mqtt).unwrap(), None);
    assert_eq!(tree.resolve(&d), Some(id_d));
    assert_eq!(tree.resolve(&d_alias), None);
    assert!(tree.get(id_d).unwrap().aliases.is_empty());
    assert!(!mounts.entries.lock().contains_key(&d_alias));
    let rebuilt_after_ok = reconstruct_mounts(&ids, &mounts);
    assert_eq!(rebuilt_after_ok.resolve(&d), Some(id_d));
    assert_eq!(rebuilt_after_ok.resolve(&d_alias), None);
}
