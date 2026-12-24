// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! Reads data that etebase wrote, possibly an older version or another implementation, through the
//! public API, and checks that it decrypts to what was put in: logging in with a password,
//! collections, items and their revisions, chunked content, sharing, saved sessions and cached
//! objects.
//!
//! Each directory in `test-vectors/recordings` is a recording, described in
//! `test-vectors/README.md`. It holds a server's responses to the reads below, which are replayed
//! here without a server, and saved sessions and caches. `real_world/generate.rs` writes one.

mod common;

#[path = "real_world/generate.rs"]
mod generate;
#[path = "real_world/http.rs"]
mod http;

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use etebase::error::Result;
use etebase::{Account, Client, Collection, CollectionAccessLevel, Item, ItemMetadata};
use etebase::{FetchOptions, PrefetchOption};

use http::Exchange;

const CLIENT_NAME: &str = "etebase-tests";

pub mod b64 {
    use serde::{de::Error, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(buf: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&etebase::utils::to_base64(buf).unwrap())
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        etebase::utils::from_base64(&String::deserialize(d)?)
            .map_err(|err| D::Error::custom(format!("{:?}", err)))
    }

    pub mod option {
        use serde::{Deserialize, Deserializer, Serializer};

        pub fn serialize<S: Serializer>(buf: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
            match buf {
                Some(buf) => super::serialize(buf, s),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
            #[derive(Deserialize)]
            struct Wrapper(#[serde(with = "super")] Vec<u8>);
            Ok(Option::<Wrapper>::deserialize(d)?.map(|x| x.0))
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Debug)]
pub enum AccessLevel {
    Admin,
    ReadWrite,
    ReadOnly,
}

impl From<CollectionAccessLevel> for AccessLevel {
    fn from(x: CollectionAccessLevel) -> Self {
        match x {
            CollectionAccessLevel::Admin => Self::Admin,
            CollectionAccessLevel::ReadWrite => Self::ReadWrite,
            CollectionAccessLevel::ReadOnly => Self::ReadOnly,
        }
    }
}

impl From<AccessLevel> for CollectionAccessLevel {
    fn from(x: AccessLevel) -> Self {
        match x {
            AccessLevel::Admin => Self::Admin,
            AccessLevel::ReadWrite => Self::ReadWrite,
            AccessLevel::ReadOnly => Self::ReadOnly,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct User {
    pub username: String,
    pub password: String,
    #[serde(with = "b64")]
    pub pubkey: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
pub struct Invitation {
    pub collection: String,
    pub from: String,
    pub to: String,
    pub access_level: AccessLevel,
}

#[derive(Serialize, Deserialize)]
pub struct CollectionData {
    pub name: String,
    pub uid: String,
    #[serde(rename = "type")]
    pub col_type: String,
    pub owner: String,
    pub access: BTreeMap<String, AccessLevel>,
    pub meta: ItemMetadata,
    #[serde(with = "b64")]
    pub meta_raw: Vec<u8>,
    #[serde(with = "b64")]
    pub content: Vec<u8>,
    pub deleted: bool,
    pub items: Vec<ItemData>,
}

#[derive(Serialize, Deserialize)]
pub struct ItemData {
    pub name: String,
    pub uid: String,
    pub author: String,
    pub meta: Option<ItemMetadata>,
    #[serde(with = "b64")]
    pub meta_raw: Vec<u8>,
    #[serde(with = "b64")]
    pub content: Vec<u8>,
    pub deleted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revisions: Option<Vec<Revision>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunks: Option<usize>,
}

#[derive(Serialize, Deserialize, PartialEq, Debug)]
pub struct Revision {
    #[serde(with = "b64")]
    pub meta_raw: Vec<u8>,
    #[serde(with = "b64")]
    pub content: Vec<u8>,
    pub deleted: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Scenario {
    pub generated_by: String,
    pub collection_types: Vec<String>,
    pub users: BTreeMap<String, User>,
    pub invitations: Vec<Invitation>,
    pub collections: Vec<CollectionData>,
}

impl Scenario {
    fn collection(&self, uid: &str) -> &CollectionData {
        self.collections
            .iter()
            .find(|x| x.uid == uid)
            .unwrap_or_else(|| panic!("Unknown collection {}", uid))
    }

    fn item(&self, uid: &str) -> &ItemData {
        self.collections
            .iter()
            .flat_map(|x| &x.items)
            .find(|x| x.uid == uid)
            .unwrap_or_else(|| panic!("Unknown item {}", uid))
    }
}

#[derive(Serialize, Deserialize)]
pub struct Session {
    pub user: String,
    #[serde(with = "b64::option")]
    pub encryption_key: Option<Vec<u8>>,
    pub saved: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum CacheKind {
    Collection,
    Item,
}

#[derive(Serialize, Deserialize)]
pub struct Cached {
    pub user: String,
    pub kind: CacheKind,
    pub collection_uid: String,
    pub with_content: bool,
    #[serde(with = "b64")]
    pub data: Vec<u8>,
}

pub struct Recording {
    pub scenario: Scenario,
    pub sessions: Vec<Session>,
    pub caches: Vec<Cached>,
    pub exchanges: Vec<Exchange>,
}

const SCENARIO_FILE: &str = "scenario.json";
const SESSIONS_FILE: &str = "sessions.json";
const CACHES_FILE: &str = "caches.json";
const HTTP_FILE: &str = "http.json";

fn recordings_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("test-vectors/recordings")
}

fn read_json<T: DeserializeOwned>(dir: &Path, name: &str) -> T {
    let path = dir.join(name);
    let data = std::fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "{}: {} (is the submodule checked out?)",
            path.display(),
            err
        )
    });
    serde_json::from_str(&data).unwrap_or_else(|err| panic!("{}: {}", path.display(), err))
}

fn write_json<T: Serialize>(dir: &Path, name: &str, value: &T) {
    let data = serde_json::to_string_pretty(value).unwrap() + "\n";
    std::fs::write(dir.join(name), data).unwrap();
}

impl Recording {
    fn load(dir: &Path) -> Self {
        Self {
            scenario: read_json(dir, SCENARIO_FILE),
            sessions: read_json(dir, SESSIONS_FILE),
            caches: read_json(dir, CACHES_FILE),
            exchanges: read_json(dir, HTTP_FILE),
        }
    }

    fn save(&self, dir: &Path) {
        std::fs::create_dir_all(dir).unwrap();
        write_json(dir, SCENARIO_FILE, &self.scenario);
        write_json(dir, SESSIONS_FILE, &self.sessions);
        write_json(dir, CACHES_FILE, &self.caches);
        write_json(dir, HTTP_FILE, &self.exchanges);
    }

    fn all() -> Vec<(String, Self)> {
        let mut dirs: Vec<PathBuf> = std::fs::read_dir(recordings_dir())
            .expect("test-vectors/recordings is missing; is the submodule checked out?")
            .map(|x| x.unwrap().path())
            .filter(|x| x.is_dir())
            .collect();
        dirs.sort();
        assert!(!dirs.is_empty());
        dirs.into_iter()
            .map(|dir| {
                let name = dir.file_name().unwrap().to_string_lossy().into_owned();
                (name, Self::load(&dir))
            })
            .collect()
    }
}

fn check_collection(sc: &Scenario, user: &str, col: &Collection) -> Result<()> {
    let spec = sc.collection(col.uid());
    let name = &spec.name;
    assert!(col.verify()?, "{}", name);
    assert_eq!(col.collection_type()?, spec.col_type, "{}", name);
    assert_eq!(col.meta()?, spec.meta, "{}", name);
    assert_eq!(col.meta_raw()?, spec.meta_raw, "{}", name);
    assert_eq!(col.content()?, spec.content, "{}", name);
    assert_eq!(col.is_deleted(), spec.deleted, "{}", name);
    assert_eq!(
        Some(AccessLevel::from(col.access_level())),
        spec.access.get(user).copied(),
        "{}",
        name
    );
    let item = col.item()?;
    assert_eq!(item.uid(), col.uid());
    assert_eq!(item.meta_raw()?, spec.meta_raw);
    assert_eq!(item.content()?, spec.content);
    Ok(())
}

fn check_item(sc: &Scenario, item: &Item) -> Result<()> {
    let spec = sc.item(item.uid());
    let name = &spec.name;
    assert!(item.verify()?, "{}", name);
    assert_eq!(item.meta_raw()?, spec.meta_raw, "{}", name);
    if let Some(meta) = &spec.meta {
        assert_eq!(item.meta()?, *meta, "{}", name);
    }
    assert!(!item.is_missing_content(), "{}", name);
    assert_eq!(item.content()?, spec.content, "{}", name);
    assert_eq!(item.is_deleted(), spec.deleted, "{}", name);
    if let Some(chunks) = spec.chunks {
        assert_eq!(
            etebase::test_helpers::chunk_uids(item).len(),
            chunks,
            "{}",
            name
        );
    }
    Ok(())
}

fn sorted<'a>(uids: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut ret: Vec<_> = uids.collect();
    ret.sort_unstable();
    ret
}

/// The collections and items that were read, for caching
pub type Read = Vec<(Collection, Vec<Item>)>;

/// Read and check everything `user` has access to, accepting their pending invitations first
pub fn read_account(sc: &Scenario, user: &str, account: &Account) -> Result<Read> {
    let col_mgr = account.collection_manager()?;
    let invitation_mgr = account.invitation_manager()?;
    assert_eq!(invitation_mgr.pubkey(), sc.users[user].pubkey);

    let incoming = invitation_mgr.list_incoming(None)?;
    let expected: Vec<&Invitation> = sc.invitations.iter().filter(|x| x.to == user).collect();
    assert_eq!(incoming.data().len(), expected.len());
    for invitation in incoming.data() {
        let collection = &sc.collection(invitation.collection()).name;
        let spec = expected
            .iter()
            .find(|x| x.collection == *collection)
            .unwrap_or_else(|| panic!("Unexpected invitation to {}", collection));
        let from = &sc.users[&spec.from];
        assert_eq!(
            AccessLevel::from(invitation.access_level()),
            spec.access_level
        );
        assert_eq!(invitation.sender_username(), Some(from.username.as_str()));
        assert_eq!(invitation.sender_pubkey(), from.pubkey);
        invitation_mgr.accept(invitation)?;
    }

    let visible: Vec<&CollectionData> = sc
        .collections
        .iter()
        .filter(|x| x.access.contains_key(user))
        .collect();

    let listed = col_mgr.list_multi(sc.collection_types.iter().map(String::as_str), None)?;
    for col in listed.data() {
        check_collection(sc, user, col)?;
    }
    assert_eq!(
        sorted(listed.data().iter().map(|x| x.uid())),
        sorted(visible.iter().map(|x| x.uid.as_str()))
    );

    let mut ret = vec![];
    for spec in visible {
        let col = col_mgr.fetch(&spec.uid, None)?;
        check_collection(sc, user, &col)?;
        let it_mgr = col_mgr.item_manager(&col)?;

        let mut items = vec![];
        if !spec.deleted {
            let listed = it_mgr.list(None)?;
            for item in listed.data() {
                check_item(sc, item)?;
            }
            assert_eq!(
                sorted(listed.data().iter().map(|x| x.uid())),
                sorted(spec.items.iter().map(|x| x.uid.as_str()))
            );

            let prefetch = PrefetchOption::Medium;
            let options = FetchOptions::new().prefetch(&prefetch);
            for mut item in it_mgr.list(Some(&options))?.data().iter().cloned() {
                if item.is_missing_content() {
                    it_mgr.download_content(&mut item)?;
                }
                check_item(sc, &item)?;
            }

            for item in listed.data() {
                let item_spec = sc.item(item.uid());
                if let Some(expected) = &item_spec.revisions {
                    let revisions: Vec<Revision> = it_mgr
                        .item_revisions(item, None)?
                        .data()
                        .iter()
                        .map(|x| {
                            Ok(Revision {
                                meta_raw: x.meta_raw()?,
                                content: x.content()?,
                                deleted: x.is_deleted(),
                            })
                        })
                        .collect::<Result<_>>()?;
                    assert_eq!(revisions, *expected, "{}", item_spec.name);
                }
            }
            items = listed.data().clone();
        }
        ret.push((col, items));
    }

    Ok(ret)
}

#[test]
fn login_and_read() -> Result<()> {
    etebase::init()?;
    for (name, rec) in Recording::all() {
        for (user, spec) in &rec.scenario.users {
            println!("{}: {}", name, user);
            let client = Client::new(CLIENT_NAME, &http::replay(&rec.exchanges))?;
            let account = Account::login(client, &spec.username, &spec.password)?;
            read_account(&rec.scenario, user, &account)?;
        }
    }
    Ok(())
}

#[test]
fn saved_sessions_and_caches() -> Result<()> {
    etebase::init()?;
    for (name, rec) in Recording::all() {
        let sc = &rec.scenario;
        assert!(!rec.sessions.is_empty(), "{}", name);
        for session in &rec.sessions {
            println!("{}: {}", name, session.user);
            let client = Client::new(CLIENT_NAME, "http://127.0.0.1:1/")?;
            let account =
                Account::restore(client, &session.saved, session.encryption_key.as_deref())?;
            assert_eq!(
                account.invitation_manager()?.pubkey(),
                sc.users[&session.user].pubkey
            );
            let col_mgr = account.collection_manager()?;

            let mut cols = HashMap::new();
            let mut checked = 0;
            for cached in rec.caches.iter().filter(|x| x.user == session.user) {
                match cached.kind {
                    CacheKind::Collection => {
                        let col = col_mgr.cache_load(&cached.data)?;
                        assert_eq!(col.uid(), cached.collection_uid);
                        check_collection(sc, &session.user, &col)?;
                        cols.insert(col.uid().to_owned(), col);
                    }
                    CacheKind::Item => {
                        let it_mgr = col_mgr.item_manager(&cols[&cached.collection_uid])?;
                        let item = it_mgr.cache_load(&cached.data)?;
                        check_item(sc, &item)?;
                    }
                }
                checked += 1;
            }
            assert!(checked > 0, "{}: {}", name, session.user);
        }
    }
    Ok(())
}
