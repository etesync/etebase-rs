// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! The crypto primitives under test, as etebase calls them.

use std::convert::TryInto;

use sodiumoxide::crypto::{aead::xchacha20poly1305_ietf as aead, box_, generichash, kdf};

pub const KEY_SIZE: usize = aead::KEYBYTES;
pub const AEAD_NONCE_SIZE: usize = aead::NONCEBYTES;
pub const AEAD_TAG_SIZE: usize = aead::TAGBYTES;
pub const BOX_NONCE_SIZE: usize = box_::NONCEBYTES;
pub const KDF_CONTEXT_SIZE: usize = kdf::CONTEXTBYTES;
pub const HASH_SIZE: usize = libsodium_sys::crypto_generichash_BYTES as usize;

pub fn generichash(msg: &[u8], key: Option<&[u8]>) -> Option<[u8; HASH_SIZE]> {
    let mut state = generichash::State::new(Some(HASH_SIZE), key).ok()?;
    state.update(msg).unwrap();
    Some(state.finalize().unwrap().as_ref().try_into().unwrap())
}

pub fn kdf(id: u64, context: &[u8; KDF_CONTEXT_SIZE], key: &[u8; KEY_SIZE]) -> [u8; HASH_SIZE] {
    let mut subkey = [0; HASH_SIZE];
    kdf::derive_from_key(&mut subkey, id, *context, &kdf::Key(*key)).unwrap();
    subkey
}

pub fn aead_seal(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; AEAD_NONCE_SIZE],
    msg: &[u8],
    ad: Option<&[u8]>,
) -> Vec<u8> {
    let encrypted = aead::seal(msg, ad, &aead::Nonce(*nonce), &aead::Key(*key));
    [&nonce[..], &encrypted].concat()
}

pub fn aead_open(key: &[u8; KEY_SIZE], cipher: &[u8], ad: Option<&[u8]>) -> Option<Vec<u8>> {
    let nonce = cipher[..AEAD_NONCE_SIZE].try_into().unwrap();
    let cipher = &cipher[AEAD_NONCE_SIZE..];
    aead::open(cipher, ad, &aead::Nonce(nonce), &aead::Key(*key)).ok()
}

pub fn aead_seal_detached(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; AEAD_NONCE_SIZE],
    msg: &[u8],
    ad: Option<&[u8]>,
) -> ([u8; AEAD_TAG_SIZE], Vec<u8>) {
    let mut encrypted = msg.to_vec();
    let tag = aead::seal_detached(&mut encrypted, ad, &aead::Nonce(*nonce), &aead::Key(*key));
    (tag.0, [&nonce[..], &encrypted].concat())
}

pub fn aead_open_detached(
    key: &[u8; KEY_SIZE],
    cipher: &[u8],
    tag: &[u8; AEAD_TAG_SIZE],
    ad: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let nonce = cipher[..AEAD_NONCE_SIZE].try_into().unwrap();
    let mut decrypted = cipher[AEAD_NONCE_SIZE..].to_vec();
    aead::open_detached(
        &mut decrypted,
        ad,
        &aead::Tag(*tag),
        &aead::Nonce(nonce),
        &aead::Key(*key),
    )
    .ok()?;
    Some(decrypted)
}

pub fn box_beforenm(pubkey: &[u8; KEY_SIZE], privkey: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
    box_::precompute(&box_::PublicKey(*pubkey), &box_::SecretKey(*privkey)).0
}

pub fn secretbox_seal(key: &[u8; KEY_SIZE], nonce: &[u8; BOX_NONCE_SIZE], msg: &[u8]) -> Vec<u8> {
    let encrypted = box_::seal_precomputed(msg, &box_::Nonce(*nonce), &box_::PrecomputedKey(*key));
    [&nonce[..], &encrypted].concat()
}

pub fn secretbox_open(key: &[u8; KEY_SIZE], cipher: &[u8]) -> Option<Vec<u8>> {
    let nonce = cipher[..BOX_NONCE_SIZE].try_into().unwrap();
    let cipher = &cipher[BOX_NONCE_SIZE..];
    box_::open_precomputed(cipher, &box_::Nonce(nonce), &box_::PrecomputedKey(*key)).ok()
}
