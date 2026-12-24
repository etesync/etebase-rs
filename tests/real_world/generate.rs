// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! Writes a recording to `test-vectors/recordings/$ETEBASE_RECORDING`. It needs a test server, and
//! records the data of the version it runs with:
//!
//!   ETEBASE_TEST_HOST=127.0.0.1:3735 ETEBASE_RECORDING=<name> \
//!     cargo test --test real_world generate -- --ignored
//!
//! `ETEBASE_RECORDING_SOURCE` overrides the recording's `generated_by`. Only the read phase is
//! recorded; the write phase sets up the server for it.

use std::collections::{BTreeMap, HashMap};

use etebase::error::Result;
use etebase::utils::{
    randombytes, randombytes_deterministic, MsgPackSerilization, SYMMETRIC_KEY_SIZE,
};
use etebase::{Account, Client, ItemMetadata};

use super::common::test_url;
use super::http::Recorder;
use super::{
    read_account, recordings_dir, AccessLevel, CacheKind, Cached, CollectionData, Invitation,
    ItemData, Recording, Revision, Scenario, Session, User, CLIENT_NAME,
};

const ALICE: &str = "alice";
const BOB: &str = "bob";

const COLLECTION_TYPES: [&str; 3] = ["etebase.vcard", "etebase.vevent", "etebase.md.note"];

fn random(len: usize, seed: u8) -> Vec<u8> {
    let mut key = [0; SYMMETRIC_KEY_SIZE];
    key[0] = seed;
    randombytes_deterministic(len, &key)
}

fn named(name: &str) -> ItemMetadata {
    ItemMetadata::new().set_name(Some(name)).clone()
}

fn meta_raw(meta: &ItemMetadata) -> Vec<u8> {
    meta.to_msgpack().unwrap()
}

struct CollectionSpec {
    col_type: &'static str,
    owner: &'static str,
    meta: ItemMetadata,
    content: Vec<u8>,
    /// Metadata and content before the last update
    history: Vec<(ItemMetadata, Vec<u8>)>,
    deleted: bool,
    items: &'static [&'static str],
}

const COLLECTIONS: [&str; 4] = ["contacts", "calendar", "deleted-collection", "bob-notes"];

fn collection_spec(name: &str) -> CollectionSpec {
    match name {
        "contacts" => CollectionSpec {
            col_type: "etebase.vcard",
            owner: ALICE,
            meta: ItemMetadata::new()
                .set_name(Some("Contacts"))
                .set_description(Some("Shared with Bob"))
                .set_color(Some("#00ff00"))
                .set_mtime(Some(1_700_000_000_000))
                .clone(),
            content: b"Collection content".to_vec(),
            history: vec![],
            deleted: false,
            items: &[
                "contacts/empty",
                "contacts/small",
                "contacts/unicode",
                "contacts/large",
                "contacts/repeated",
                "contacts/edited",
                "contacts/deleted",
                "contacts/raw-meta",
                "contacts/from-bob",
            ],
        },
        "calendar" => CollectionSpec {
            col_type: "etebase.vevent",
            owner: ALICE,
            meta: ItemMetadata::new()
                .set_item_type(Some("calendar"))
                .set_name(Some("Calendar"))
                .clone(),
            content: random(1000, 1),
            history: vec![(named("Calendar draft"), vec![])],
            deleted: false,
            items: &["calendar/event"],
        },
        "deleted-collection" => CollectionSpec {
            col_type: "etebase.md.note",
            owner: ALICE,
            meta: named("Deleted collection"),
            content: b"Deleted collection content".to_vec(),
            history: vec![],
            deleted: true,
            items: &[],
        },
        "bob-notes" => CollectionSpec {
            col_type: "etebase.md.note",
            owner: BOB,
            meta: named("Bob's notes"),
            content: vec![],
            history: vec![],
            deleted: false,
            items: &["bob-notes/note"],
        },
        _ => panic!("Unknown collection {}", name),
    }
}

struct Share {
    collection: &'static str,
    from: &'static str,
    to: &'static str,
    access_level: AccessLevel,
    /// Otherwise the invitation is left for the read phase to accept
    accepted_before_read: bool,
}

const SHARES: [Share; 2] = [
    Share {
        collection: "contacts",
        from: ALICE,
        to: BOB,
        access_level: AccessLevel::ReadWrite,
        accepted_before_read: true,
    },
    Share {
        collection: "calendar",
        from: ALICE,
        to: BOB,
        access_level: AccessLevel::ReadOnly,
        accepted_before_read: false,
    },
];

struct ItemSpec {
    author: &'static str,
    /// None for metadata that isn't an `ItemMetadata`
    meta: Option<ItemMetadata>,
    meta_raw: Vec<u8>,
    content: Vec<u8>,
    /// Metadata and content of the earlier revisions, oldest first
    history: Vec<(Vec<u8>, Vec<u8>)>,
    deleted: bool,
    chunks: Option<usize>,
}

/// Metadata that isn't an `ItemMetadata`: {"kind": "custom", "n": 42}
const RAW_META: &[u8] = b"\x82\xa4kind\xa6custom\xa1n\x2a";

fn item_spec(name: &str) -> ItemSpec {
    let item = |meta: ItemMetadata, content: Vec<u8>| ItemSpec {
        author: ALICE,
        meta_raw: meta_raw(&meta),
        meta: Some(meta),
        content,
        history: vec![],
        deleted: false,
        chunks: None,
    };
    match name {
        "contacts/empty" => item(named("Empty"), vec![]),
        "contacts/small" => item(
            ItemMetadata::new()
                .set_item_type(Some("text/vcard"))
                .set_name(Some("Small"))
                .set_mtime(Some(1_700_000_000_123))
                .set_description(Some("A small item"))
                .set_color(Some("#ff000080"))
                .clone(),
            b"BEGIN:VCARD\r\nVERSION:4.0\r\nFN:Alice\r\nEND:VCARD\r\n".to_vec(),
        ),
        "contacts/unicode" => item(
            ItemMetadata::new()
                .set_name(Some("Ünïcødé 名前 🎉"))
                .set_description(Some("שלום"))
                .clone(),
            "Ünïcødé 名前 🎉 שלום".as_bytes().to_vec(),
        ),
        // Content over 16 KiB is split into chunks, which are stored shuffled
        "contacts/large" => item(named("Large"), random(40_000, 4)),
        // Chunks end where the rolling checksum matches, which these ten bytes make it do after the
        // zeros. Repeating them gives repeated chunks, which are stored once.
        "contacts/repeated" => ItemSpec {
            // Five chunks, three of them the same, plus the one holding their order
            chunks: Some(4),
            ..item(
                named("Repeated"),
                [vec![0; 1 << 14], vec![185; 10]].concat().repeat(4),
            )
        },
        "contacts/edited" => ItemSpec {
            history: vec![
                (meta_raw(&named("Edited v1")), b"v1".to_vec()),
                (meta_raw(&named("Edited v2")), b"Second version".to_vec()),
            ],
            ..item(named("Edited v3"), random(2000, 6))
        },
        "contacts/deleted" => ItemSpec {
            deleted: true,
            ..item(named("Deleted"), b"Deleted content".to_vec())
        },
        "contacts/raw-meta" => ItemSpec {
            meta: None,
            meta_raw: RAW_META.to_vec(),
            ..item(ItemMetadata::new(), b"Raw metadata".to_vec())
        },
        "contacts/from-bob" => ItemSpec {
            author: BOB,
            ..item(named("Added by Bob"), b"Written by a member".to_vec())
        },
        "calendar/event" => item(
            ItemMetadata::new()
                .set_item_type(Some("text/calendar"))
                .set_name(Some("Event"))
                .clone(),
            b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n".to_vec(),
        ),
        "bob-notes/note" => ItemSpec {
            author: BOB,
            ..item(named("Note"), b"# Bob's note".to_vec())
        },
        _ => panic!("Unknown item {}", name),
    }
}

fn item_data(name: &str, uid: &str) -> ItemData {
    let spec = item_spec(name);
    let revision = |meta_raw: &[u8], content: &[u8], deleted| Revision {
        meta_raw: meta_raw.to_vec(),
        content: content.to_vec(),
        deleted,
    };
    // Only fetched when there is more than the current revision
    let revisions = (!spec.history.is_empty() || spec.deleted).then(|| {
        let mut ret: Vec<Revision> = spec
            .history
            .iter()
            .map(|(meta_raw, content)| revision(meta_raw, content, false))
            .collect();
        ret.push(revision(&spec.meta_raw, &spec.content, false));
        if spec.deleted {
            ret.push(revision(&spec.meta_raw, &spec.content, true));
        }
        ret.reverse();
        ret
    });
    ItemData {
        name: name.to_owned(),
        uid: uid.to_owned(),
        author: spec.author.to_owned(),
        meta: spec.meta,
        meta_raw: spec.meta_raw,
        content: spec.content,
        deleted: spec.deleted,
        revisions,
        chunks: spec.chunks,
    }
}

/// The expected state at the start of the read phase, given the uid of every collection and item
fn scenario(
    generated_by: String,
    users: BTreeMap<String, User>,
    uids: &HashMap<String, String>,
) -> Scenario {
    let collections = COLLECTIONS
        .iter()
        .map(|&name| {
            let spec = collection_spec(name);
            let mut access = BTreeMap::new();
            access.insert(spec.owner.to_owned(), AccessLevel::Admin);
            for share in SHARES.iter().filter(|x| x.collection == name) {
                access.insert(share.to.to_owned(), share.access_level);
            }
            CollectionData {
                name: name.to_owned(),
                uid: uids[name].clone(),
                col_type: spec.col_type.to_owned(),
                owner: spec.owner.to_owned(),
                access,
                meta_raw: meta_raw(&spec.meta),
                meta: spec.meta,
                content: spec.content,
                deleted: spec.deleted,
                items: spec
                    .items
                    .iter()
                    .map(|&item| item_data(item, &uids[item]))
                    .collect(),
            }
        })
        .collect();
    let invitations = SHARES
        .iter()
        .filter(|x| !x.accepted_before_read)
        .map(|x| Invitation {
            collection: x.collection.to_owned(),
            from: x.from.to_owned(),
            to: x.to.to_owned(),
            access_level: x.access_level,
        })
        .collect();
    Scenario {
        generated_by,
        collection_types: COLLECTION_TYPES.iter().map(|x| x.to_string()).collect(),
        users,
        invitations,
        collections,
    }
}

fn password(user: &str) -> String {
    format!("{} password", user)
}

const BOB_NEW_PASSWORD: &str = "bob's new password";

/// Both cache formats, or just one when they are the same
fn dedup(cached: [(bool, Vec<u8>); 2]) -> Vec<(bool, Vec<u8>)> {
    let [without, with] = cached;
    if without.1 == with.1 {
        vec![without]
    } else {
        vec![without, with]
    }
}

fn share(
    accounts: &BTreeMap<&str, Account>,
    users: &BTreeMap<String, String>,
    x: &Share,
    uid: &str,
) -> Result<()> {
    let from = accounts[x.from].invitation_manager()?;
    let col = accounts[x.from].collection_manager()?.fetch(uid, None)?;
    let profile = from.fetch_user_profile(&users[x.to])?;
    from.invite(&col, &users[x.to], profile.pubkey(), x.access_level.into())
}

#[test]
#[ignore = "writes a recording; needs a test server, see above"]
fn generate() -> Result<()> {
    etebase::init()?;
    let name = std::env::var("ETEBASE_RECORDING").expect("ETEBASE_RECORDING is not set");
    let generated_by = std::env::var("ETEBASE_RECORDING_SOURCE")
        .unwrap_or_else(|_| format!("etebase-rs {}", env!("CARGO_PKG_VERSION")));
    let upstream = test_url();
    let recorder = Recorder::new(upstream.trim_start_matches("http://"));
    let client = || Client::new(CLIENT_NAME, &recorder.url);

    // Users can't be removed from the server, so every run needs new ones
    let suffix: String = randombytes(4)
        .iter()
        .map(|x| format!("{:02x}", x))
        .collect();
    let users: BTreeMap<String, String> = [ALICE, BOB]
        .iter()
        .map(|user| (user.to_string(), format!("{}_{}", user, suffix)))
        .collect();
    let mut accounts = BTreeMap::new();
    for (user, username) in &users {
        let signup_user = etebase::User::new(username, &format!("{}@localhost", username));
        let account = Account::signup(client()?, &signup_user, &password(user))?;
        accounts.insert(if user == ALICE { ALICE } else { BOB }, account);
    }

    let mut uids = HashMap::new();
    for col_name in COLLECTIONS {
        let spec = collection_spec(col_name);
        let col_mgr = accounts[spec.owner].collection_manager()?;
        let (meta, content) = spec
            .history
            .first()
            .map(|(m, c)| (m, c))
            .unwrap_or((&spec.meta, &spec.content));
        let mut col = col_mgr.create(spec.col_type, meta, content)?;
        col_mgr.upload(&col, None)?;
        for (meta, content) in spec.history.iter().skip(1) {
            col.set_meta(meta)?;
            col.set_content(content)?;
            col_mgr.upload(&col, None)?;
        }
        if !spec.history.is_empty() {
            col.set_meta(&spec.meta)?;
            col.set_content(&spec.content)?;
            col_mgr.upload(&col, None)?;
        }
        if spec.deleted {
            col.delete()?;
            col_mgr.upload(&col, None)?;
        }
        uids.insert(col_name.to_owned(), col.uid().to_owned());
    }

    for x in SHARES.iter().filter(|x| x.accepted_before_read) {
        share(&accounts, &users, x, &uids[x.collection])?;
        let to = accounts[x.to].invitation_manager()?;
        for invitation in to.list_incoming(None)?.data() {
            to.accept(invitation)?;
        }
    }

    for col_name in COLLECTIONS {
        for item_name in collection_spec(col_name).items {
            let spec = item_spec(item_name);
            let col_mgr = accounts[spec.author].collection_manager()?;
            let col = col_mgr.fetch(&uids[col_name], None)?;
            let it_mgr = col_mgr.item_manager(&col)?;
            let (meta, content) = spec
                .history
                .first()
                .map(|(m, c)| (m, c))
                .unwrap_or((&spec.meta_raw, &spec.content));
            let mut item = it_mgr.create_raw(meta, content)?;
            it_mgr.batch(std::iter::once(&item), None)?;
            for (meta, content) in spec.history.iter().skip(1) {
                item.set_meta_raw(meta)?;
                item.set_content(content)?;
                it_mgr.batch(std::iter::once(&item), None)?;
            }
            if !spec.history.is_empty() {
                item.set_meta_raw(&spec.meta_raw)?;
                item.set_content(&spec.content)?;
                it_mgr.batch(std::iter::once(&item), None)?;
            }
            if spec.deleted {
                item.delete()?;
                it_mgr.batch(std::iter::once(&item), None)?;
            }
            uids.insert(item_name.to_string(), item.uid().to_owned());
        }
    }

    for x in SHARES.iter().filter(|x| !x.accepted_before_read) {
        share(&accounts, &users, x, &uids[x.collection])?;
    }

    accounts
        .get_mut(BOB)
        .unwrap()
        .change_password(BOB_NEW_PASSWORD)?;

    let mut user_specs = BTreeMap::new();
    for (user, username) in users {
        let account = &accounts[user.as_str()];
        let password = if user == BOB {
            BOB_NEW_PASSWORD.to_owned()
        } else {
            password(&user)
        };
        let pubkey = account.invitation_manager()?.pubkey().to_vec();
        user_specs.insert(
            user,
            User {
                username,
                password,
                pubkey,
            },
        );
    }
    let scenario = scenario(generated_by, user_specs, &uids);

    *recorder.recording.lock().unwrap() = true;
    let mut reads = vec![];
    for (user, spec) in &scenario.users {
        let account = Account::login(client()?, &spec.username, &spec.password)?;
        let read = read_account(&scenario, user, &account)?;
        reads.push((user, account, read));
    }
    *recorder.recording.lock().unwrap() = false;

    let mut sessions = vec![];
    let mut caches = vec![];
    for (user, account, read) in &reads {
        // One session with an encryption key, and one without
        let encryption_key = (*user == ALICE).then(|| randombytes(SYMMETRIC_KEY_SIZE));
        sessions.push(Session {
            user: user.to_string(),
            saved: account.save(encryption_key.as_deref())?,
            encryption_key,
        });
        let col_mgr = account.collection_manager()?;
        for (col, items) in read {
            let it_mgr = col_mgr.item_manager(col)?;
            let mut cache = |kind, cached: [(bool, Vec<u8>); 2]| {
                for (with_content, data) in dedup(cached) {
                    caches.push(Cached {
                        user: user.to_string(),
                        kind,
                        collection_uid: col.uid().to_owned(),
                        with_content,
                        data,
                    });
                }
            };
            cache(
                CacheKind::Collection,
                [
                    (false, col_mgr.cache_save(col)?),
                    (true, col_mgr.cache_save_with_content(col)?),
                ],
            );
            // A member's copy of an item is the same as the owner's
            if scenario.collection(col.uid()).owner != **user {
                continue;
            }
            for item in items {
                cache(
                    CacheKind::Item,
                    [
                        (false, it_mgr.cache_save(item)?),
                        (true, it_mgr.cache_save_with_content(item)?),
                    ],
                );
            }
        }
    }

    let exchanges = recorder.exchanges.lock().unwrap().clone();
    Recording {
        scenario,
        sessions,
        caches,
        exchanges,
    }
    .save(&recordings_dir().join(name));
    Ok(())
}
