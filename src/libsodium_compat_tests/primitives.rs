// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! The crypto primitives under test, as etebase calls them.

use crate::crypto;
pub(crate) use crate::crypto::{BOX_NONCE_SIZE, HASH_SIZE, KDF_CONTEXT_SIZE};
pub(crate) use crate::utils::{
    SYMMETRIC_KEY_SIZE as KEY_SIZE, SYMMETRIC_NONCE_SIZE as AEAD_NONCE_SIZE,
    SYMMETRIC_TAG_SIZE as AEAD_TAG_SIZE,
};

pub fn generichash(msg: &[u8], key: Option<&[u8]>) -> Option<[u8; HASH_SIZE]> {
    crypto::generichash_quick(msg, key).ok()
}

pub fn kdf(id: u64, context: &[u8; KDF_CONTEXT_SIZE], key: &[u8; KEY_SIZE]) -> [u8; HASH_SIZE] {
    let mut subkey = [0; HASH_SIZE];
    crypto::kdf_derive_from_key(&mut subkey, id, *context, key).unwrap();
    subkey
}

pub fn aead_seal(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; AEAD_NONCE_SIZE],
    msg: &[u8],
    ad: Option<&[u8]>,
) -> Vec<u8> {
    crypto::aead_seal(key, nonce, msg, ad)
}

pub fn aead_open(key: &[u8; KEY_SIZE], cipher: &[u8], ad: Option<&[u8]>) -> Option<Vec<u8>> {
    crypto::aead_open(key, cipher, ad).ok()
}

pub fn aead_seal_detached(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; AEAD_NONCE_SIZE],
    msg: &[u8],
    ad: Option<&[u8]>,
) -> ([u8; AEAD_TAG_SIZE], Vec<u8>) {
    crypto::aead_seal_detached(key, nonce, msg, ad)
}

pub fn aead_open_detached(
    key: &[u8; KEY_SIZE],
    cipher: &[u8],
    tag: &[u8; AEAD_TAG_SIZE],
    ad: Option<&[u8]>,
) -> Option<Vec<u8>> {
    crypto::aead_open_detached(key, cipher, tag, ad).ok()
}

pub fn box_beforenm(pubkey: &[u8; KEY_SIZE], privkey: &[u8; KEY_SIZE]) -> [u8; KEY_SIZE] {
    *crypto::box_beforenm(pubkey, privkey).unwrap()
}

pub fn secretbox_seal(key: &[u8; KEY_SIZE], nonce: &[u8; BOX_NONCE_SIZE], msg: &[u8]) -> Vec<u8> {
    crypto::secretbox_seal(key, nonce, msg)
}

pub fn secretbox_open(key: &[u8; KEY_SIZE], cipher: &[u8]) -> Option<Vec<u8>> {
    crypto::secretbox_open(key, cipher).ok()
}
