// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! Writes `recording.txt`. It needs a test server, and has to run with the version whose data is
//! to be recorded:
//!
//!   ETEBASE_TEST_HOST=127.0.0.1:3735 cargo test --test real_world generate -- --ignored
//!
//! Only the read phase is recorded; the write phase sets up the server for it.

use std::fmt::Write;

use etebase::error::Result;
use etebase::utils::randombytes;
use etebase::{Account, Client, CollectionAccessLevel, User};

use super::common::test_url;
use super::http::{encode, Recorder};
use super::{collection_spec, item_spec, read_account, Recording, ALICE, BOB, CLIENT_NAME};

/// Both cache formats, or just one when they are the same
fn dedup(cached: [(bool, Vec<u8>); 2]) -> Vec<(bool, Vec<u8>)> {
    let [without, with] = cached;
    if without.1 == with.1 {
        vec![without]
    } else {
        vec![without, with]
    }
}

fn password(role: &str) -> String {
    format!("{} password", role)
}

const BOB_NEW_PASSWORD: &str = "bob's new password";

#[test]
#[ignore = "writes the recorded data; needs a test server, see above"]
fn generate() -> Result<()> {
    etebase::init()?;
    let upstream = test_url();
    let recorder = Recorder::new(upstream.trim_start_matches("http://"));
    let client = || Client::new(CLIENT_NAME, &recorder.url);

    let mut rec = Recording::default();
    // Users can't be removed from the server, so every run needs new ones
    let suffix: String = randombytes(4)
        .iter()
        .map(|x| format!("{:02x}", x))
        .collect();
    for role in [ALICE, BOB] {
        let username = format!("{}_{}", role, suffix);
        rec.users
            .insert(role.to_owned(), (username, password(role)));
    }
    let signup = |role: &str| {
        let (username, password) = &rec.users[role];
        let user = User::new(username, &format!("{}@localhost", username));
        Account::signup(client()?, &user, password)
    };
    let alice = signup(ALICE)?;
    let mut bob = signup(BOB)?;
    rec.pubkeys.insert(
        ALICE.to_owned(),
        alice.invitation_manager()?.pubkey().to_vec(),
    );
    rec.pubkeys
        .insert(BOB.to_owned(), bob.invitation_manager()?.pubkey().to_vec());

    let create_collection = |account: &Account, key: &str| -> Result<_> {
        let spec = collection_spec(key);
        let col_mgr = account.collection_manager()?;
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
        Ok(col)
    };
    for key in super::COLLECTIONS {
        if collection_spec(key).owner == ALICE {
            let col = create_collection(&alice, key)?;
            rec.keys.insert(col.uid().to_owned(), key.to_owned());
        }
    }

    let alice_cols = alice.collection_manager()?;
    let contacts = alice_cols.fetch(rec.uid("contacts"), None)?;
    let calendar = alice_cols.fetch(rec.uid("calendar"), None)?;

    let upload_items = |account: &Account,
                        col: &etebase::Collection,
                        author: &str,
                        rec: &mut Recording|
     -> Result<()> {
        let col_mgr = account.collection_manager()?;
        let it_mgr = col_mgr.item_manager(col)?;
        for item_key in collection_spec(rec.key(col.uid())).items {
            let spec = item_spec(item_key);
            if spec.author != author {
                continue;
            }
            let (meta, content) = spec
                .history
                .first()
                .map(|(m, c)| (m, c))
                .unwrap_or((&spec.meta, &spec.content));
            let mut item = it_mgr.create_raw(meta, content)?;
            it_mgr.batch(std::iter::once(&item), None)?;
            for (meta, content) in spec.history.iter().skip(1) {
                item.set_meta_raw(meta)?;
                item.set_content(content)?;
                it_mgr.batch(std::iter::once(&item), None)?;
            }
            if !spec.history.is_empty() {
                item.set_meta_raw(&spec.meta)?;
                item.set_content(&spec.content)?;
                it_mgr.batch(std::iter::once(&item), None)?;
            }
            if spec.deleted {
                item.delete()?;
                it_mgr.batch(std::iter::once(&item), None)?;
            }
            rec.keys.insert(item.uid().to_owned(), item_key.to_string());
        }
        Ok(())
    };
    upload_items(&alice, &contacts, ALICE, &mut rec)?;
    upload_items(&alice, &calendar, ALICE, &mut rec)?;

    // Bob accepts the contacts and adds to it; the calendar invitation is left for the read phase
    let alice_invitations = alice.invitation_manager()?;
    let bob_profile = alice_invitations.fetch_user_profile(&rec.users[BOB].0)?;
    alice_invitations.invite(
        &contacts,
        &rec.users[BOB].0,
        bob_profile.pubkey(),
        CollectionAccessLevel::ReadWrite,
    )?;
    let bob_invitations = bob.invitation_manager()?;
    for invitation in bob_invitations.list_incoming(None)?.data() {
        bob_invitations.accept(invitation)?;
    }
    alice_invitations.invite(
        &calendar,
        &rec.users[BOB].0,
        bob_profile.pubkey(),
        CollectionAccessLevel::ReadOnly,
    )?;

    let bob_contacts = bob.collection_manager()?.fetch(rec.uid("contacts"), None)?;
    upload_items(&bob, &bob_contacts, BOB, &mut rec)?;
    let bob_notes = create_collection(&bob, "bob-notes")?;
    rec.keys
        .insert(bob_notes.uid().to_owned(), "bob-notes".to_owned());
    upload_items(&bob, &bob_notes, BOB, &mut rec)?;

    bob.change_password(BOB_NEW_PASSWORD)?;
    rec.users.get_mut(BOB).unwrap().1 = BOB_NEW_PASSWORD.to_owned();

    *recorder.recording.lock().unwrap() = true;
    let mut reads = vec![];
    for role in [ALICE, BOB] {
        let (username, password) = &rec.users[role];
        let account = Account::login(client()?, username, password)?;
        let read = read_account(&rec, role, &account)?;
        reads.push((role, account, read));
    }
    *recorder.recording.lock().unwrap() = false;

    let mut out = String::new();
    for role in [ALICE, BOB] {
        let (username, password) = &rec.users[role];
        writeln!(
            out,
            "user {} {} {}",
            role,
            username,
            encode(password.as_bytes())
        )
        .unwrap();
        writeln!(out, "pubkey {} {}", role, encode(&rec.pubkeys[role])).unwrap();
    }
    let mut keys: Vec<_> = rec.keys.iter().collect();
    keys.sort_unstable_by_key(|(_, key)| key.to_owned());
    for (uid, key) in keys {
        writeln!(out, "uid {} {}", uid, key).unwrap();
    }
    for (role, account, read) in &reads {
        let encryption_key = (*role == ALICE).then(|| randombytes(32));
        writeln!(
            out,
            "session {} {} {}",
            role,
            encryption_key.as_deref().map_or(".".to_owned(), encode),
            account.save(encryption_key.as_deref())?
        )
        .unwrap();
        let col_mgr = account.collection_manager()?;
        for (col, items) in read {
            let it_mgr = col_mgr.item_manager(col)?;
            let cached = [
                (false, col_mgr.cache_save(col)?),
                (true, col_mgr.cache_save_with_content(col)?),
            ];
            for (with_content, data) in dedup(cached) {
                writeln!(
                    out,
                    "cache {} collection {} {} {}",
                    role,
                    col.uid(),
                    with_content as u8,
                    encode(&data)
                )
                .unwrap();
            }
            // A member's copy of an item is the same as the owner's
            if collection_spec(rec.key(col.uid())).owner != *role {
                continue;
            }
            for item in items {
                let cached = [
                    (false, it_mgr.cache_save(item)?),
                    (true, it_mgr.cache_save_with_content(item)?),
                ];
                for (with_content, data) in dedup(cached) {
                    writeln!(
                        out,
                        "cache {} item {} {} {}",
                        role,
                        col.uid(),
                        with_content as u8,
                        encode(&data)
                    )
                    .unwrap();
                }
            }
        }
    }
    for exchange in recorder.exchanges.lock().unwrap().iter() {
        writeln!(out, "http {}", exchange.to_line()).unwrap();
    }

    std::fs::write(
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/real_world/recording.txt"
        ),
        out,
    )?;
    Ok(())
}
