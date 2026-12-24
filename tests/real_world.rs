// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! Reads data that an older etebase wrote, through the public API, and checks that it decrypts to
//! what was put in: logging in with a password, collections, items and their revisions, chunked
//! content, sharing, saved sessions and cached objects.
//!
//! `real_world/recording.txt` was written by `real_world/generate.rs` against a test server, using
//! the last libsodium (sodiumoxide) based version (804e450) with the fix for repeated chunks
//! (0c6ec4d) applied, as without it that version can't read back such content. It holds the
//! server's responses to the reads below, which are replayed here without a server, and the saved
//! sessions and caches.

mod common;

#[path = "real_world/generate.rs"]
mod generate;
#[path = "real_world/http.rs"]
mod http;

use std::collections::HashMap;

use etebase::error::Result;
use etebase::utils::{randombytes_deterministic, MsgPackSerilization};
use etebase::{Account, Client, Collection, CollectionAccessLevel, Item, ItemMetadata};
use etebase::{FetchOptions, PrefetchOption};

use http::{decode, Exchange};

const CLIENT_NAME: &str = "etebase-tests";

const ALICE: &str = "alice";
const BOB: &str = "bob";

const COLLECTION_TYPES: [&str; 3] = ["etebase.vcard", "etebase.vevent", "etebase.md.note"];

fn random(len: usize, seed: u8) -> Vec<u8> {
    let mut key = [0; 32];
    key[0] = seed;
    randombytes_deterministic(len, &key)
}

fn named(name: &str) -> ItemMetadata {
    ItemMetadata::new().set_name(Some(name)).clone()
}

pub struct CollectionSpec {
    pub col_type: &'static str,
    pub owner: &'static str,
    pub meta: ItemMetadata,
    pub content: Vec<u8>,
    /// Metadata and content before the last update
    pub history: Vec<(ItemMetadata, Vec<u8>)>,
    pub deleted: bool,
    pub items: &'static [&'static str],
}

pub const COLLECTIONS: [&str; 4] = ["contacts", "calendar", "deleted-collection", "bob-notes"];

pub fn collection_spec(key: &str) -> CollectionSpec {
    match key {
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
        _ => panic!("Unknown collection {}", key),
    }
}

/// Who can see a collection once all invitations are accepted
pub fn access_level(collection: &str, role: &str) -> Option<CollectionAccessLevel> {
    match (collection, role) {
        (_, role) if collection_spec(collection).owner == role => {
            Some(CollectionAccessLevel::Admin)
        }
        ("contacts", BOB) => Some(CollectionAccessLevel::ReadWrite),
        ("calendar", BOB) => Some(CollectionAccessLevel::ReadOnly),
        _ => None,
    }
}

pub struct ItemSpec {
    pub author: &'static str,
    pub meta: Vec<u8>,
    pub content: Vec<u8>,
    /// Metadata and content of the earlier revisions, oldest first
    pub history: Vec<(Vec<u8>, Vec<u8>)>,
    pub deleted: bool,
}

fn meta_raw(meta: &ItemMetadata) -> Vec<u8> {
    meta.to_msgpack().unwrap()
}

/// Metadata that isn't an `ItemMetadata`: {"kind": "custom", "n": 42}
const RAW_META: &[u8] = b"\x82\xa4kind\xa6custom\xa1n\x2a";

pub fn item_spec(key: &str) -> ItemSpec {
    let item = |meta: ItemMetadata, content: Vec<u8>| ItemSpec {
        author: ALICE,
        meta: meta_raw(&meta),
        content,
        history: vec![],
        deleted: false,
    };
    match key {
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
        "contacts/repeated" => item(
            named("Repeated"),
            [vec![0; 1 << 14], vec![185; 10]].concat().repeat(4),
        ),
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
            meta: RAW_META.to_vec(),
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
        _ => panic!("Unknown item {}", key),
    }
}

pub struct Session {
    pub role: String,
    pub encryption_key: Option<Vec<u8>>,
    pub saved: String,
}

pub struct Cached {
    pub role: String,
    pub kind: String,
    pub col_uid: String,
    pub with_content: bool,
    pub data: Vec<u8>,
}

#[derive(Default)]
pub struct Recording {
    pub users: HashMap<String, (String, String)>,
    pub pubkeys: HashMap<String, Vec<u8>>,
    /// uid to key, for collections and items
    pub keys: HashMap<String, String>,
    pub sessions: Vec<Session>,
    pub caches: Vec<Cached>,
    pub exchanges: Vec<Exchange>,
}

impl Recording {
    fn load() -> Self {
        let mut ret = Self::default();
        for line in include_str!("real_world/recording.txt").lines() {
            let fields: Vec<&str> = line.split(' ').collect();
            match fields.as_slice() {
                ["user", role, username, password] => {
                    let password = String::from_utf8(decode(password)).unwrap();
                    ret.users
                        .insert(role.to_string(), (username.to_string(), password));
                }
                ["pubkey", role, pubkey] => {
                    ret.pubkeys.insert(role.to_string(), decode(pubkey));
                }
                ["uid", uid, key] => {
                    ret.keys.insert(uid.to_string(), key.to_string());
                }
                ["session", role, key, saved] => ret.sessions.push(Session {
                    role: role.to_string(),
                    encryption_key: (*key != ".").then(|| decode(key)),
                    saved: saved.to_string(),
                }),
                ["cache", role, kind, col_uid, with_content, data] => ret.caches.push(Cached {
                    role: role.to_string(),
                    kind: kind.to_string(),
                    col_uid: col_uid.to_string(),
                    with_content: *with_content == "1",
                    data: decode(data),
                }),
                ["http", rest @ ..] => ret.exchanges.push(Exchange::from_fields(rest)),
                _ => panic!("Bad line: {}", line),
            }
        }
        ret
    }

    fn key(&self, uid: &str) -> &str {
        self.keys
            .get(uid)
            .unwrap_or_else(|| panic!("Unknown uid {}", uid))
    }

    fn uid(&self, key: &str) -> &str {
        self.keys
            .iter()
            .find(|(_, x)| *x == key)
            .unwrap_or_else(|| panic!("No uid for {}", key))
            .0
    }
}

fn check_collection(rec: &Recording, role: &str, col: &Collection) -> Result<()> {
    let key = rec.key(col.uid());
    let spec = collection_spec(key);
    assert!(col.verify()?, "{}", key);
    assert_eq!(col.collection_type()?, spec.col_type, "{}", key);
    assert_eq!(col.meta()?, spec.meta, "{}", key);
    assert_eq!(col.meta_raw()?, meta_raw(&spec.meta), "{}", key);
    assert_eq!(col.content()?, spec.content, "{}", key);
    assert_eq!(col.is_deleted(), spec.deleted, "{}", key);
    assert_eq!(Some(col.access_level()), access_level(key, role), "{}", key);
    let item = col.item()?;
    assert_eq!(item.uid(), col.uid());
    assert_eq!(item.meta_raw()?, col.meta_raw()?);
    assert_eq!(item.content()?, spec.content);
    Ok(())
}

fn check_item(rec: &Recording, item: &Item) -> Result<()> {
    let key = rec.key(item.uid());
    let spec = item_spec(key);
    assert!(item.verify()?, "{}", key);
    assert_eq!(item.meta_raw()?, spec.meta, "{}", key);
    if spec.meta != RAW_META {
        assert_eq!(meta_raw(&item.meta()?), spec.meta, "{}", key);
    }
    assert!(!item.is_missing_content(), "{}", key);
    assert_eq!(item.content()?, spec.content, "{}", key);
    assert_eq!(item.is_deleted(), spec.deleted, "{}", key);
    if key == "contacts/repeated" {
        // Five chunks, three of them the same, plus the one holding their order
        assert_eq!(etebase::test_helpers::chunk_uids(item).len(), 4);
    }
    Ok(())
}

/// The collections and items that were read, for caching
pub type Read = Vec<(Collection, Vec<Item>)>;

/// Read and check everything `role` has access to. Bob first accepts the pending invitation.
pub fn read_account(rec: &Recording, role: &str, account: &Account) -> Result<Read> {
    let col_mgr = account.collection_manager()?;
    let invitation_mgr = account.invitation_manager()?;
    assert_eq!(invitation_mgr.pubkey(), rec.pubkeys[role]);

    let incoming = invitation_mgr.list_incoming(None)?;
    if role == BOB {
        assert_eq!(incoming.data().len(), 1);
        let invitation = &incoming.data()[0];
        assert_eq!(rec.key(invitation.collection()), "calendar");
        assert_eq!(invitation.access_level(), CollectionAccessLevel::ReadOnly);
        assert_eq!(
            invitation.sender_username(),
            Some(rec.users[ALICE].0.as_str())
        );
        assert_eq!(invitation.sender_pubkey(), rec.pubkeys[ALICE]);
        invitation_mgr.accept(invitation)?;
    } else {
        assert!(incoming.data().is_empty());
    }

    let visible: Vec<&str> = COLLECTIONS
        .iter()
        .copied()
        .filter(|key| access_level(key, role).is_some())
        .collect();

    let listed = col_mgr.list_multi(COLLECTION_TYPES, None)?;
    for col in listed.data() {
        check_collection(rec, role, col)?;
    }
    let mut listed: Vec<&str> = listed.data().iter().map(|x| rec.key(x.uid())).collect();
    listed.sort_unstable();
    let mut expected = visible.clone();
    expected.sort_unstable();
    assert_eq!(listed, expected);

    let mut ret = vec![];
    for key in visible {
        let spec = collection_spec(key);
        let col = col_mgr.fetch(rec.uid(key), None)?;
        check_collection(rec, role, &col)?;
        let it_mgr = col_mgr.item_manager(&col)?;

        let mut items = vec![];
        if !spec.deleted {
            let listed = it_mgr.list(None)?;
            for item in listed.data() {
                check_item(rec, item)?;
            }
            let mut keys: Vec<&str> = listed.data().iter().map(|x| rec.key(x.uid())).collect();
            keys.sort_unstable();
            let mut expected = spec.items.to_vec();
            expected.sort_unstable();
            assert_eq!(keys, expected);

            let prefetch = PrefetchOption::Medium;
            let options = FetchOptions::new().prefetch(&prefetch);
            for mut item in it_mgr.list(Some(&options))?.data().iter().cloned() {
                if item.is_missing_content() {
                    it_mgr.download_content(&mut item)?;
                }
                check_item(rec, &item)?;
            }

            for item in listed.data() {
                let item_spec = item_spec(rec.key(item.uid()));
                if !item_spec.history.is_empty() || item_spec.deleted {
                    let revisions: Vec<(Vec<u8>, Vec<u8>, bool)> = it_mgr
                        .item_revisions(item, None)?
                        .data()
                        .iter()
                        .map(|x| Ok((x.meta_raw()?, x.content()?, x.is_deleted())))
                        .collect::<Result<_>>()?;
                    let mut expected: Vec<_> = item_spec
                        .history
                        .iter()
                        .map(|(meta, content)| (meta.clone(), content.clone(), false))
                        .collect();
                    expected.push((item_spec.meta.clone(), item_spec.content.clone(), false));
                    if item_spec.deleted {
                        expected.push((item_spec.meta.clone(), item_spec.content.clone(), true));
                    }
                    expected.reverse();
                    assert_eq!(revisions, expected, "{}", rec.key(item.uid()));
                }
            }
            items = listed.data().clone();
        }
        ret.push((col, items));
    }

    Ok(ret)
}

fn replay_client(rec: &Recording) -> Result<Client> {
    Client::new(CLIENT_NAME, &http::replay(&rec.exchanges))
}

fn login_and_read(role: &str) -> Result<()> {
    etebase::init()?;
    let rec = Recording::load();
    let (username, password) = &rec.users[role];
    let account = Account::login(replay_client(&rec)?, username, password)?;
    read_account(&rec, role, &account)?;
    Ok(())
}

#[test]
fn alice_logs_in_and_reads() -> Result<()> {
    login_and_read(ALICE)
}

#[test]
fn bob_accepts_and_reads_shared() -> Result<()> {
    login_and_read(BOB)
}

#[test]
fn saved_sessions_and_caches() -> Result<()> {
    etebase::init()?;
    let rec = Recording::load();
    for session in &rec.sessions {
        let client = Client::new(CLIENT_NAME, "http://127.0.0.1:1/")?;
        let account = Account::restore(client, &session.saved, session.encryption_key.as_deref())?;
        assert_eq!(
            account.invitation_manager()?.pubkey(),
            rec.pubkeys[&session.role]
        );
        let col_mgr = account.collection_manager()?;

        let mut cols = HashMap::new();
        let mut checked = 0;
        for cached in rec.caches.iter().filter(|x| x.role == session.role) {
            if cached.kind == "collection" {
                let col = col_mgr.cache_load(&cached.data)?;
                check_collection(&rec, &session.role, &col)?;
                cols.insert(col.uid().to_owned(), col);
            } else {
                let it_mgr = col_mgr.item_manager(&cols[&cached.col_uid])?;
                let item = it_mgr.cache_load(&cached.data)?;
                check_item(&rec, &item)?;
            }
            checked += 1;
        }
        assert!(checked > 0);
    }
    Ok(())
}
