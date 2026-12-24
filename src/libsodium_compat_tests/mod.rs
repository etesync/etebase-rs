// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! Checks the crypto code against values recorded from the original libsodium (sodiumoxide)
//! implementation, so that data written by older versions stays readable. `vectors.rs` was
//! written by `generate.rs`, which needed sodiumoxide and was removed with it; check out the commit
//! that added it to run it.
//!
//! Ignored by default because of the cost of argon2; run with `cargo test -- --ignored`.

use std::convert::TryInto;

use crate::crypto::{
    derive_key, pretty_fingerprint, BoxCryptoManager, CryptoMac, CryptoManager, LoginCryptoManager,
    BOX_PUBLIC_KEY_SIZE,
};
use crate::utils::{
    buffer_pad, buffer_pad_fixed, buffer_pad_small, buffer_unpad, buffer_unpad_fixed, from_base64,
    randombytes_deterministic, randombytes_uniform_with, to_base64, SALT_SIZE,
    SYMMETRIC_NONCE_SIZE, SYMMETRIC_TAG_SIZE,
};

mod primitives;
#[rustfmt::skip]
mod vectors;
use vectors::*;

pub(super) struct CryptoManagerVector {
    pub key: &'static str,
    pub context: &'static [u8; 8],
    pub version: u8,
    pub asym_key_seed: &'static str,
    /// (salt length, derived subkey or None if derivation fails)
    pub subkeys: &'static [(usize, Option<&'static str>)],
    /// (message length, mac)
    pub macs: &'static [(usize, &'static str)],
    /// (message length, additional data length, ciphertext)
    pub deterministic: &'static [(usize, Option<usize>, &'static str)],
    /// (message length, additional data length, ciphertext)
    pub encrypted: &'static [(usize, Option<usize>, &'static str)],
    /// (message length, additional data length, tag, ciphertext)
    pub detached: &'static [(usize, Option<usize>, &'static str, &'static str)],
}

/// (padded input, block size, unpadded output or None if unpadding fails)
pub(super) type UnpadVector = (&'static [u8], usize, Option<&'static [u8]>);

pub(super) struct AeadVector {
    pub key: &'static str,
    pub nonce: &'static str,
    pub msg_len: usize,
    pub ad: Option<usize>,
    /// Combined: nonce, ciphertext and tag
    pub cipher: &'static str,
    pub tag: &'static str,
    /// Detached: nonce and ciphertext
    pub detached: &'static str,
}

/// (key, nonce and ciphertext, tag, additional data length, plaintext or None if opening fails)
pub(super) type AeadOpenDetachedVector = (
    &'static str,
    &'static str,
    &'static str,
    Option<usize>,
    Option<&'static str>,
);

pub(super) struct CryptoMacVector {
    pub key: Option<&'static str>,
    /// (use length prefix, message length)
    pub updates: &'static [(bool, usize)],
    pub mac: &'static str,
}

pub(super) struct LoginVector {
    pub seed: &'static str,
    pub pubkey: &'static str,
    /// (message length, signature)
    pub signatures: &'static [(usize, &'static str)],
}

pub(super) struct BoxKeypairVector {
    pub seed: &'static str,
    pub pubkey: &'static str,
    pub privkey: &'static str,
}

pub(super) struct BoxMessageVector {
    pub sender_seed: &'static str,
    pub receiver_seed: &'static str,
    pub msg_len: usize,
    pub cipher: &'static str,
}

const MSG_TAG: u8 = 1;
const AD_TAG: u8 = 2;
const SALT_TAG: u8 = 3;
const KEY_TAG: u8 = 5;

/// Deterministic test data that doesn't depend on any of the code under test.
pub(super) fn pattern(len: usize, tag: u8) -> Vec<u8> {
    let mut state: u32 = 0x9E37_79B9 ^ (u32::from(tag).wrapping_mul(0x85EB_CA6B));
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 24) as u8
        })
        .collect()
}

fn b64(s: &str) -> Vec<u8> {
    from_base64(s).unwrap()
}

fn b64_array<const N: usize>(s: &str) -> [u8; N] {
    b64(s).try_into().unwrap()
}

fn ad(len: Option<usize>) -> Option<Vec<u8>> {
    len.map(|len| pattern(len, AD_TAG))
}

fn crypto_manager(v: &CryptoManagerVector) -> CryptoManager {
    CryptoManager::new(&b64_array(v.key), v.context, v.version).unwrap()
}

#[test]
#[ignore = "slow; run with --ignored"]
fn argon2_derive_key() {
    crate::init().unwrap();

    for (salt, password, expected) in ARGON2 {
        let salt: [u8; SALT_SIZE] = b64_array(salt);
        let derived = derive_key(&salt, password).unwrap();
        assert_eq!(
            to_base64(&derived).unwrap(),
            *expected,
            "password {:?}",
            password
        );
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn crypto_manager_key_derivation() {
    crate::init().unwrap();

    for v in CRYPTO_MANAGERS {
        let cm = crypto_manager(v);
        assert_eq!(to_base64(&cm.asym_key_seed).unwrap(), v.asym_key_seed);

        for (salt_len, expected) in v.subkeys {
            let subkey = cm.derive_subkey(&pattern(*salt_len, SALT_TAG));
            match expected {
                Some(expected) => {
                    assert_eq!(
                        to_base64(&subkey.unwrap()).unwrap(),
                        *expected,
                        "{}",
                        salt_len
                    )
                }
                None => assert!(subkey.is_err(), "salt length {}", salt_len),
            }
        }

        for (msg_len, expected) in v.macs {
            let mac = cm.calculate_mac(&pattern(*msg_len, MSG_TAG)).unwrap();
            assert_eq!(
                to_base64(&mac).unwrap(),
                *expected,
                "msg length {}",
                msg_len
            );
        }
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn crypto_manager_deterministic_encryption() {
    crate::init().unwrap();

    for v in CRYPTO_MANAGERS {
        let cm = crypto_manager(v);
        for (msg_len, ad_len, expected) in v.deterministic {
            let msg = pattern(*msg_len, MSG_TAG);
            let ad = ad(*ad_len);
            let cipher = cm.deterministic_encrypt(&msg, ad.as_deref()).unwrap();
            assert_eq!(to_base64(&cipher).unwrap(), *expected);
            assert_eq!(
                cm.deterministic_decrypt(&b64(expected), ad.as_deref())
                    .unwrap(),
                msg
            );
        }
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn crypto_manager_decrypt() {
    crate::init().unwrap();

    for v in CRYPTO_MANAGERS {
        let cm = crypto_manager(v);
        for (msg_len, ad_len, cipher) in v.encrypted {
            let msg = pattern(*msg_len, MSG_TAG);
            let ad = ad(*ad_len);
            let mut cipher = b64(cipher);
            assert_eq!(cm.decrypt(&cipher, ad.as_deref()).unwrap(), msg);

            let wrong_ad = ad.as_ref().map_or(vec![0], |ad| [&ad[..], &[0]].concat());
            assert!(cm.decrypt(&cipher, Some(&wrong_ad)).is_err());

            let last = cipher.len() - 1;
            cipher[last] ^= 1;
            assert!(cm.decrypt(&cipher, ad.as_deref()).is_err());
        }
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn crypto_manager_decrypt_detached() {
    crate::init().unwrap();

    for v in CRYPTO_MANAGERS {
        let cm = crypto_manager(v);
        for (msg_len, ad_len, tag, cipher) in v.detached {
            let msg = pattern(*msg_len, MSG_TAG);
            let ad = ad(*ad_len);
            let mut tag: [u8; SYMMETRIC_TAG_SIZE] = b64_array(tag);
            let cipher = b64(cipher);
            assert_eq!(
                cm.decrypt_detached(&cipher, &tag, ad.as_deref()).unwrap(),
                msg
            );
            assert!(cm.verify(&cipher, &tag, ad.as_deref()).unwrap());

            // The detached form is the combined form with the tag moved out
            let combined = [&cipher[..], &tag[..]].concat();
            assert_eq!(cm.decrypt(&combined, ad.as_deref()).unwrap(), msg);

            tag[0] ^= 1;
            assert!(cm.decrypt_detached(&cipher, &tag, ad.as_deref()).is_err());
            assert!(cm.verify(&cipher, &tag, ad.as_deref()).is_err());
        }
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn crypto_manager_round_trip() {
    crate::init().unwrap();

    let cm = crypto_manager(&CRYPTO_MANAGERS[0]);
    for msg_len in [0, 1, 100, 10_000] {
        let msg = pattern(msg_len, MSG_TAG);
        let ad = pattern(7, AD_TAG);

        let cipher = cm.encrypt(&msg, Some(&ad)).unwrap();
        assert_eq!(
            cipher.len(),
            SYMMETRIC_NONCE_SIZE + msg_len + SYMMETRIC_TAG_SIZE
        );
        assert_eq!(cm.decrypt(&cipher, Some(&ad)).unwrap(), msg);

        let (tag, cipher) = cm.encrypt_detached(&msg, Some(&ad)).unwrap();
        let tag: [u8; SYMMETRIC_TAG_SIZE] = tag.try_into().unwrap();
        assert_eq!(cipher.len(), SYMMETRIC_NONCE_SIZE + msg_len);
        assert_eq!(cm.decrypt_detached(&cipher, &tag, Some(&ad)).unwrap(), msg);
        let combined = [&cipher[..], &tag[..]].concat();
        assert_eq!(cm.decrypt(&combined, Some(&ad)).unwrap(), msg);
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn crypto_mac() {
    crate::init().unwrap();

    for v in CRYPTO_MACS {
        let key = v.key.map(b64);
        let mut mac = CryptoMac::new(key.as_deref()).unwrap();
        for (prefix, len) in v.updates {
            let msg = pattern(*len, MSG_TAG);
            if *prefix {
                mac.update_with_len_prefix(&msg).unwrap();
            } else {
                mac.update(&msg).unwrap();
            }
        }
        assert_eq!(to_base64(&mac.finalize().unwrap()).unwrap(), v.mac);
    }

    for len in [0, 15, 65] {
        assert!(CryptoMac::new(Some(&pattern(len, SALT_TAG))).is_err());
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn fingerprint() {
    crate::init().unwrap();

    for (input, expected) in FINGERPRINTS {
        assert_eq!(pretty_fingerprint(&b64(input)), *expected);
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn login_crypto_manager() {
    crate::init().unwrap();

    for v in LOGIN {
        let manager = LoginCryptoManager::keygen(&b64_array(v.seed)).unwrap();
        assert_eq!(to_base64(manager.pubkey()).unwrap(), v.pubkey);
        for (msg_len, expected) in v.signatures {
            let signature = manager.sign_detached(&pattern(*msg_len, MSG_TAG)).unwrap();
            assert_eq!(to_base64(&signature).unwrap(), *expected);
        }
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn box_keypairs() {
    crate::init().unwrap();

    for v in BOX_KEYPAIRS {
        let manager = BoxCryptoManager::keygen(Some(&b64_array(v.seed))).unwrap();
        assert_eq!(to_base64(manager.pubkey()).unwrap(), v.pubkey);
        assert_eq!(to_base64(manager.privkey()).unwrap(), v.privkey);

        let manager = BoxCryptoManager::from_privkey(&b64_array(v.privkey)).unwrap();
        assert_eq!(to_base64(manager.pubkey()).unwrap(), v.pubkey);
        assert_eq!(to_base64(manager.privkey()).unwrap(), v.privkey);
    }

    for (privkey, pubkey) in BOX_FROM_PRIVKEY {
        let manager = BoxCryptoManager::from_privkey(&b64_array(privkey)).unwrap();
        assert_eq!(to_base64(manager.pubkey()).unwrap(), *pubkey);
        assert_eq!(to_base64(manager.privkey()).unwrap(), *privkey);
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn box_decrypt() {
    crate::init().unwrap();

    for v in BOX_MESSAGES {
        let sender = BoxCryptoManager::keygen(Some(&b64_array(v.sender_seed))).unwrap();
        let receiver = BoxCryptoManager::keygen(Some(&b64_array(v.receiver_seed))).unwrap();
        let sender_pubkey: [u8; BOX_PUBLIC_KEY_SIZE] = sender.pubkey().try_into().unwrap();
        let receiver_pubkey: [u8; BOX_PUBLIC_KEY_SIZE] = receiver.pubkey().try_into().unwrap();
        let msg = pattern(v.msg_len, MSG_TAG);
        let mut cipher = b64(v.cipher);

        assert_eq!(receiver.decrypt(&cipher, &sender_pubkey).unwrap(), msg);
        // A box is readable by both parties
        assert_eq!(sender.decrypt(&cipher, &receiver_pubkey).unwrap(), msg);

        let fresh = sender.encrypt(&msg, &receiver_pubkey).unwrap();
        assert_eq!(fresh.len(), cipher.len());
        assert_eq!(receiver.decrypt(&fresh, &sender_pubkey).unwrap(), msg);

        let last = cipher.len() - 1;
        cipher[last] ^= 1;
        assert!(receiver.decrypt(&cipher, &sender_pubkey).is_err());
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn box_top_bit_pubkeys() {
    crate::init().unwrap();

    let sender = BoxCryptoManager::keygen(Some(&b64_array(BOX_KEYPAIRS[1].seed))).unwrap();
    let sender_pubkey: [u8; BOX_PUBLIC_KEY_SIZE] = sender.pubkey().try_into().unwrap();
    let msg = pattern(100, MSG_TAG);
    for ((pubkey, cipher), receiver) in BOX_TOP_BIT_PUBKEYS.iter().zip(&BOX_KEYPAIRS[2..]) {
        let pubkey = b64_array(pubkey);
        let cipher = b64(cipher);
        let receiver = BoxCryptoManager::keygen(Some(&b64_array(receiver.seed))).unwrap();

        assert_eq!(receiver.decrypt(&cipher, &sender_pubkey).unwrap(), msg);
        assert_eq!(sender.decrypt(&cipher, &pubkey).unwrap(), msg);
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn randombytes_deterministic_stream() {
    crate::init().unwrap();

    for (seed, size, expected) in RANDOMBYTES_DETERMINISTIC {
        let out = randombytes_deterministic(*size, &b64_array(seed));
        assert_eq!(to_base64(&out).unwrap(), *expected, "size {}", size);
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn base64() {
    crate::init().unwrap();

    for (len, expected) in BASE64_ENCODE {
        assert_eq!(to_base64(&pattern(*len, MSG_TAG)).unwrap(), *expected);
    }

    for (input, expected) in BASE64_DECODE {
        assert_eq!(
            from_base64(input).ok().as_deref(),
            *expected,
            "input {:?}",
            input
        );
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn padding() {
    crate::init().unwrap();

    for (len, blocksize, expected) in PAD_FIXED {
        let padded = buffer_pad_fixed(&pattern(*len, MSG_TAG), *blocksize).unwrap();
        assert_eq!(to_base64(&padded).unwrap(), *expected);
    }

    for (len, expected) in PAD_SMALL {
        let padded = buffer_pad_small(&pattern(*len, MSG_TAG)).unwrap();
        assert_eq!(to_base64(&padded).unwrap(), *expected);
    }

    for (len, blocksize, expected_len, expected) in PAD_FIXED_LARGE {
        let msg = pattern(*len, MSG_TAG);
        let padded = buffer_pad_fixed(&msg, *blocksize).unwrap();
        assert_eq!(padded.len(), *expected_len);
        assert_eq!(digest(&padded), *expected);
        assert_eq!(buffer_unpad_fixed(&padded, *blocksize).unwrap(), msg);
    }

    for (len, expected_len, expected) in PAD {
        let msg = pattern(*len, MSG_TAG);
        let padded = buffer_pad(&msg).unwrap();
        assert_eq!(padded.len(), *expected_len);
        assert_eq!(digest(&padded), *expected);
        assert_eq!(buffer_unpad(&padded).unwrap(), msg);
    }
}

fn digest(buf: &[u8]) -> String {
    let mut mac = CryptoMac::new(None).unwrap();
    mac.update(buf).unwrap();
    to_base64(&mac.finalize().unwrap()).unwrap()
}

const UNPAD_ALPHABET: [u8; 4] = [0x00, 0x01, 0x80, 0x81];
const UNPAD_EXHAUSTIVE_MAX_LEN: usize = 5;
const UNPAD_RANDOM_BLOCKSIZES: [usize; 10] = [1, 2, 3, 4, 7, 8, 16, 17, 32, 48];
const UNPAD_RANDOM_MAX_LEN: usize = 48;

/// Every buffer of up to `UNPAD_EXHAUSTIVE_MAX_LEN` bytes drawn from `UNPAD_ALPHABET`
fn unpad_exhaustive_inputs() -> Vec<Vec<u8>> {
    let base = UNPAD_ALPHABET.len();
    (0..=UNPAD_EXHAUSTIVE_MAX_LEN)
        .flat_map(|len| {
            (0..base.pow(len as u32)).map(move |idx| {
                (0..len)
                    .map(|i| UNPAD_ALPHABET[(idx / base.pow(i as u32)) % base])
                    .collect()
            })
        })
        .collect()
}

/// A buffer heavy in zeros and padding markers, so that many inputs look almost padded
fn unpad_random_input(i: u8) -> Vec<u8> {
    pattern(usize::from(i) % (UNPAD_RANDOM_MAX_LEN + 1), i)
        .into_iter()
        .map(|b| match b % 5 {
            0 | 1 => 0x00,
            2 => 0x80,
            _ => b,
        })
        .collect()
}

fn unpad_len(input: &[u8], blocksize: usize) -> Option<usize> {
    buffer_unpad_fixed(input, blocksize).ok().map(|out| {
        assert_eq!(out, input[..out.len()]);
        out.len()
    })
}

#[test]
#[ignore = "slow; run with --ignored"]
fn unpadding() {
    crate::init().unwrap();

    for (input, blocksize, expected) in UNPAD {
        assert_eq!(
            buffer_unpad_fixed(input, *blocksize).ok().as_deref(),
            *expected,
            "input {:?} blocksize {}",
            input,
            blocksize
        );
    }

    let inputs = unpad_exhaustive_inputs();
    assert_eq!(UNPAD_EXHAUSTIVE.len(), UNPAD_EXHAUSTIVE_MAX_LEN + 1);
    for (blocksize, expected) in (1..).zip(UNPAD_EXHAUSTIVE) {
        assert_eq!(expected.len(), inputs.len());
        for (input, expected) in inputs.iter().zip(expected.bytes()) {
            let expected = match expected {
                b'-' => None,
                n => Some(usize::from(n - b'0')),
            };
            assert_eq!(
                unpad_len(input, blocksize),
                expected,
                "input {:?} blocksize {}",
                input,
                blocksize
            );
        }
    }

    assert_eq!(UNPAD_RANDOM.len(), 256);
    assert_eq!(UNPAD_WHOLE.len(), 256);
    for ((i, expected), expected_whole) in (0..=u8::MAX).zip(UNPAD_RANDOM).zip(UNPAD_WHOLE) {
        let input = unpad_random_input(i);
        for (blocksize, expected) in UNPAD_RANDOM_BLOCKSIZES.iter().zip(expected) {
            assert_eq!(
                unpad_len(&input, *blocksize),
                *expected,
                "input {:?} blocksize {}",
                input,
                blocksize
            );
        }
        assert_eq!(
            buffer_unpad(&input).ok().map(|x| x.len()),
            *expected_whole,
            "input {:?}",
            input
        );
    }
}

#[test]
fn memcmp() {
    use crate::utils::memcmp;

    assert!(memcmp(b"", b""));
    assert!(memcmp(b"abc", b"abc"));
    assert!(!memcmp(b"abc", b"abd"));
    assert!(!memcmp(b"abc", b"ab"));
    assert!(!memcmp(b"", b"a"));
}

fn opt_b64(x: Option<&str>) -> Option<Vec<u8>> {
    x.map(b64)
}

#[test]
#[ignore = "slow; run with --ignored"]
fn primitive_generichash() {
    crate::init().unwrap();

    for (msg_len, key_len, expected) in GENERICHASH {
        let key = key_len.map(|len| pattern(len, KEY_TAG));
        let hash = primitives::generichash(&pattern(*msg_len, MSG_TAG), key.as_deref());
        assert_eq!(
            hash.map(|x| x.to_vec()),
            opt_b64(*expected),
            "message length {} key length {:?}",
            msg_len,
            key_len
        );
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn primitive_kdf() {
    crate::init().unwrap();

    for (id, context, key, expected) in KDF {
        let subkey = primitives::kdf(*id, context, &b64_array(key));
        assert_eq!(
            subkey.to_vec(),
            b64(expected),
            "id {} context {:?}",
            id,
            context
        );
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn primitive_aead() {
    crate::init().unwrap();

    for v in AEAD {
        let key = b64_array(v.key);
        let nonce = b64_array(v.nonce);
        let msg = pattern(v.msg_len, MSG_TAG);
        let ad = ad(v.ad);
        let cipher = b64(v.cipher);
        let tag = b64_array(v.tag);
        let detached = b64(v.detached);

        assert_eq!(
            primitives::aead_seal(&key, &nonce, &msg, ad.as_deref()),
            cipher
        );
        assert_eq!(
            primitives::aead_open(&key, &cipher, ad.as_deref()),
            Some(msg.clone())
        );
        assert_eq!(
            primitives::aead_seal_detached(&key, &nonce, &msg, ad.as_deref()),
            (tag, detached.clone())
        );
        assert_eq!(
            primitives::aead_open_detached(&key, &detached, &tag, ad.as_deref()),
            Some(msg)
        );
        assert_eq!([&detached[..], &tag[..]].concat(), cipher);
    }

    for (key, cipher, ad_len, expected) in AEAD_OPEN {
        let key = b64_array(key);
        assert_eq!(
            primitives::aead_open(&key, &b64(cipher), ad(*ad_len).as_deref()),
            opt_b64(*expected),
            "cipher {} additional data length {:?}",
            cipher,
            ad_len
        );
    }

    for (key, cipher, tag, ad_len, expected) in AEAD_OPEN_DETACHED {
        let key = b64_array(key);
        let tag = b64_array(tag);
        assert_eq!(
            primitives::aead_open_detached(&key, &b64(cipher), &tag, ad(*ad_len).as_deref()),
            opt_b64(*expected),
            "cipher {} additional data length {:?}",
            cipher,
            ad_len
        );
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn primitive_box_beforenm() {
    crate::init().unwrap();

    for (pubkey, privkey, expected) in BOX_BEFORENM {
        let shared = primitives::box_beforenm(&b64_array(pubkey), &b64_array(privkey));
        assert_eq!(shared.to_vec(), b64(expected), "public key {}", pubkey);
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn primitive_secretbox() {
    crate::init().unwrap();

    for (key, nonce, msg_len, expected) in SECRETBOX {
        let key = b64_array(key);
        let msg = pattern(*msg_len, MSG_TAG);
        let cipher = primitives::secretbox_seal(&key, &b64_array(nonce), &msg);
        assert_eq!(cipher, b64(expected));
        assert_eq!(primitives::secretbox_open(&key, &cipher), Some(msg));
    }

    for (key, cipher, expected) in SECRETBOX_OPEN {
        let key = b64_array(key);
        assert_eq!(
            primitives::secretbox_open(&key, &b64(cipher)),
            opt_b64(*expected),
            "cipher {}",
            cipher
        );
    }
}

#[test]
#[ignore = "slow; run with --ignored"]
fn primitive_randombytes_uniform() {
    for (upper_bound, values, expected) in RANDOMBYTES_UNIFORM {
        let mut values = values.iter();
        let r = randombytes_uniform_with(*upper_bound, || *values.next().unwrap());
        assert_eq!(r, *expected, "upper bound {}", upper_bound);
        assert!(values.next().is_none(), "upper bound {}", upper_bound);
    }
}
