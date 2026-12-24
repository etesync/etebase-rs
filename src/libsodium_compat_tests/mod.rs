// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

//! Checks the crypto code against values recorded from the original libsodium (sodiumoxide)
//! implementation, so that data written by older versions stays readable. The values are in
//! `test-vectors/primitives`, which describes them. They were written by `generate.rs`, which
//! needed sodiumoxide and was removed with it; check out 17f8ed8 to run it.

use std::convert::TryInto;

use serde::de::DeserializeOwned;
use serde::Deserialize;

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

fn load<T: DeserializeOwned>(name: &str) -> T {
    let path = format!(
        "{}/test-vectors/primitives/{}.json",
        env!("CARGO_MANIFEST_DIR"),
        name
    );
    let data = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("{}: {} (is the submodule checked out?)", path, err));
    serde_json::from_str(&data).unwrap_or_else(|err| panic!("{}: {}", path, err))
}

#[derive(Deserialize)]
struct Argon2Vectors {
    derive_key: Vec<Argon2Vector>,
}

#[derive(Deserialize)]
struct Argon2Vector {
    salt: String,
    password: String,
    key: String,
}

#[derive(Deserialize)]
struct CryptoManagerVectors {
    crypto_managers: Vec<CryptoManagerVector>,
}

#[derive(Deserialize)]
struct CryptoManagerVector {
    key: String,
    context: String,
    version: u8,
    asym_key_seed: String,
    subkeys: Vec<SubkeyVector>,
    macs: Vec<MacVector>,
    deterministic: Vec<CipherVector>,
    encrypted: Vec<CipherVector>,
    detached: Vec<DetachedVector>,
}

#[derive(Deserialize)]
struct SubkeyVector {
    salt_len: usize,
    subkey: Option<String>,
}

#[derive(Deserialize)]
struct MacVector {
    msg_len: usize,
    mac: String,
}

#[derive(Deserialize)]
struct CipherVector {
    msg_len: usize,
    ad_len: Option<usize>,
    cipher: String,
}

#[derive(Deserialize)]
struct DetachedVector {
    msg_len: usize,
    ad_len: Option<usize>,
    tag: String,
    cipher: String,
}

#[derive(Deserialize)]
struct CryptoMacVectors {
    crypto_macs: Vec<CryptoMacVector>,
}

#[derive(Deserialize)]
struct CryptoMacVector {
    key: Option<String>,
    updates: Vec<MacUpdate>,
    mac: String,
}

#[derive(Deserialize)]
struct MacUpdate {
    len_prefix: bool,
    msg_len: usize,
}

#[derive(Deserialize)]
struct FingerprintVectors {
    fingerprints: Vec<FingerprintVector>,
}

#[derive(Deserialize)]
struct FingerprintVector {
    input: String,
    fingerprint: String,
}

#[derive(Deserialize)]
struct LoginVectors {
    login: Vec<LoginVector>,
}

#[derive(Deserialize)]
struct LoginVector {
    seed: String,
    pubkey: String,
    signatures: Vec<SignatureVector>,
}

#[derive(Deserialize)]
struct SignatureVector {
    msg_len: usize,
    signature: String,
}

#[derive(Deserialize)]
struct BoxVectors {
    keypairs: Vec<BoxKeypairVector>,
    from_privkey: Vec<BoxFromPrivkeyVector>,
    messages: Vec<BoxMessageVector>,
    top_bit_pubkeys: Vec<BoxTopBitVector>,
    beforenm: Vec<BoxBeforenmVector>,
}

#[derive(Deserialize)]
struct BoxKeypairVector {
    seed: String,
    pubkey: String,
    privkey: String,
}

#[derive(Deserialize)]
struct BoxFromPrivkeyVector {
    privkey: String,
    pubkey: String,
}

#[derive(Deserialize)]
struct BoxMessageVector {
    sender_seed: String,
    receiver_seed: String,
    msg_len: usize,
    cipher: String,
}

#[derive(Deserialize)]
struct BoxTopBitVector {
    sender_seed: String,
    receiver_seed: String,
    receiver_pubkey: String,
    msg_len: usize,
    cipher: String,
}

#[derive(Deserialize)]
struct BoxBeforenmVector {
    pubkey: String,
    privkey: String,
    shared: String,
}

#[derive(Deserialize)]
struct RandombytesVectors {
    deterministic: Vec<DeterministicVector>,
    uniform: Vec<UniformVector>,
}

#[derive(Deserialize)]
struct DeterministicVector {
    seed: String,
    size: usize,
    output: String,
}

#[derive(Deserialize)]
struct UniformVector {
    upper_bound: u32,
    values: Vec<u32>,
    output: u32,
}

#[derive(Deserialize)]
struct Base64Vectors {
    encode: Vec<Base64EncodeVector>,
    decode: Vec<Base64DecodeVector>,
}

#[derive(Deserialize)]
struct Base64EncodeVector {
    msg_len: usize,
    output: String,
}

#[derive(Deserialize)]
struct Base64DecodeVector {
    input: String,
    output: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct PaddingVectors {
    pad_fixed: Vec<PadFixedVector>,
    pad_small: Vec<PadSmallVector>,
    pad_fixed_large: Vec<PadFixedLargeVector>,
    pad: Vec<PadVector>,
    unpad: Vec<UnpadVector>,
    unpad_exhaustive: UnpadExhaustive,
    unpad_random: UnpadRandom,
}

#[derive(Deserialize)]
struct PadFixedVector {
    msg_len: usize,
    block_size: usize,
    output: String,
}

#[derive(Deserialize)]
struct PadSmallVector {
    msg_len: usize,
    output: String,
}

#[derive(Deserialize)]
struct PadFixedLargeVector {
    msg_len: usize,
    block_size: usize,
    padded_len: usize,
    digest: String,
}

#[derive(Deserialize)]
struct PadVector {
    msg_len: usize,
    padded_len: usize,
    digest: String,
}

#[derive(Deserialize)]
struct UnpadVector {
    input: String,
    block_size: usize,
    output: Option<String>,
}

#[derive(Deserialize)]
struct UnpadExhaustive {
    alphabet: Vec<u8>,
    max_len: usize,
    lengths: Vec<String>,
}

#[derive(Deserialize)]
struct UnpadRandom {
    block_sizes: Vec<usize>,
    max_len: usize,
    lengths: Vec<Vec<Option<usize>>>,
    whole: Vec<Option<usize>>,
}

#[derive(Deserialize)]
struct GenerichashVectors {
    generichash: Vec<GenerichashVector>,
}

#[derive(Deserialize)]
struct GenerichashVector {
    msg_len: usize,
    key_len: Option<usize>,
    hash: Option<String>,
}

#[derive(Deserialize)]
struct KdfVectors {
    kdf: Vec<KdfVector>,
}

#[derive(Deserialize)]
struct KdfVector {
    id: String,
    context: String,
    key: String,
    subkey: String,
}

#[derive(Deserialize)]
struct AeadVectors {
    seal: Vec<AeadSealVector>,
    open: Vec<AeadOpenVector>,
    open_detached: Vec<AeadOpenDetachedVector>,
}

#[derive(Deserialize)]
struct AeadSealVector {
    key: String,
    nonce: String,
    msg_len: usize,
    ad_len: Option<usize>,
    /// Combined: nonce, ciphertext and tag
    cipher: String,
    tag: String,
    /// Detached: nonce and ciphertext
    detached: String,
}

#[derive(Deserialize)]
struct AeadOpenVector {
    key: String,
    cipher: String,
    ad_len: Option<usize>,
    output: Option<String>,
}

#[derive(Deserialize)]
struct AeadOpenDetachedVector {
    key: String,
    cipher: String,
    tag: String,
    ad_len: Option<usize>,
    output: Option<String>,
}

#[derive(Deserialize)]
struct SecretboxVectors {
    seal: Vec<SecretboxSealVector>,
    open: Vec<SecretboxOpenVector>,
}

#[derive(Deserialize)]
struct SecretboxSealVector {
    key: String,
    nonce: String,
    msg_len: usize,
    cipher: String,
}

#[derive(Deserialize)]
struct SecretboxOpenVector {
    key: String,
    cipher: String,
    output: Option<String>,
}

const MSG_TAG: u8 = 1;
const AD_TAG: u8 = 2;
const SALT_TAG: u8 = 3;
const KEY_TAG: u8 = 5;

/// Deterministic test data that doesn't depend on any of the code under test.
fn pattern(len: usize, tag: u8) -> Vec<u8> {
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
    let context: &[u8; 8] = v.context.as_bytes().try_into().unwrap();
    CryptoManager::new(&b64_array(&v.key), context, v.version).unwrap()
}

fn crypto_managers() -> Vec<CryptoManagerVector> {
    load::<CryptoManagerVectors>("crypto_manager").crypto_managers
}

#[test]
fn argon2_derive_key() {
    crate::init().unwrap();

    for v in load::<Argon2Vectors>("argon2").derive_key {
        let salt: [u8; SALT_SIZE] = b64_array(&v.salt);
        let derived = derive_key(&salt, &v.password).unwrap();
        assert_eq!(
            to_base64(&derived).unwrap(),
            v.key,
            "password {:?}",
            v.password
        );
    }
}

#[test]
fn crypto_manager_key_derivation() {
    crate::init().unwrap();

    for v in crypto_managers() {
        let cm = crypto_manager(&v);
        assert_eq!(to_base64(&cm.asym_key_seed).unwrap(), v.asym_key_seed);

        for x in &v.subkeys {
            let subkey = cm.derive_subkey(&pattern(x.salt_len, SALT_TAG));
            match &x.subkey {
                Some(expected) => {
                    assert_eq!(
                        to_base64(&subkey.unwrap()).unwrap(),
                        *expected,
                        "{}",
                        x.salt_len
                    )
                }
                None => assert!(subkey.is_err(), "salt length {}", x.salt_len),
            }
        }

        for x in &v.macs {
            let mac = cm.calculate_mac(&pattern(x.msg_len, MSG_TAG)).unwrap();
            assert_eq!(to_base64(&mac).unwrap(), x.mac, "msg length {}", x.msg_len);
        }
    }
}

#[test]
fn crypto_manager_deterministic_encryption() {
    crate::init().unwrap();

    for v in crypto_managers() {
        let cm = crypto_manager(&v);
        for x in &v.deterministic {
            let msg = pattern(x.msg_len, MSG_TAG);
            let ad = ad(x.ad_len);
            let cipher = cm.deterministic_encrypt(&msg, ad.as_deref()).unwrap();
            assert_eq!(to_base64(&cipher).unwrap(), x.cipher);
            assert_eq!(
                cm.deterministic_decrypt(&b64(&x.cipher), ad.as_deref())
                    .unwrap(),
                msg
            );
        }
    }
}

#[test]
fn crypto_manager_decrypt() {
    crate::init().unwrap();

    for v in crypto_managers() {
        let cm = crypto_manager(&v);
        for x in &v.encrypted {
            let msg = pattern(x.msg_len, MSG_TAG);
            let ad = ad(x.ad_len);
            let mut cipher = b64(&x.cipher);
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
fn crypto_manager_decrypt_detached() {
    crate::init().unwrap();

    for v in crypto_managers() {
        let cm = crypto_manager(&v);
        for x in &v.detached {
            let msg = pattern(x.msg_len, MSG_TAG);
            let ad = ad(x.ad_len);
            let mut tag: [u8; SYMMETRIC_TAG_SIZE] = b64_array(&x.tag);
            let cipher = b64(&x.cipher);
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
fn crypto_manager_round_trip() {
    crate::init().unwrap();

    let cm = crypto_manager(&crypto_managers()[0]);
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
fn crypto_mac() {
    crate::init().unwrap();

    for v in load::<CryptoMacVectors>("crypto_mac").crypto_macs {
        let key = v.key.as_deref().map(b64);
        let mut mac = CryptoMac::new(key.as_deref()).unwrap();
        for update in &v.updates {
            let msg = pattern(update.msg_len, MSG_TAG);
            if update.len_prefix {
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
fn fingerprint() {
    crate::init().unwrap();

    for v in load::<FingerprintVectors>("fingerprint").fingerprints {
        assert_eq!(pretty_fingerprint(&b64(&v.input)), v.fingerprint);
    }
}

#[test]
fn login_crypto_manager() {
    crate::init().unwrap();

    for v in load::<LoginVectors>("login").login {
        let manager = LoginCryptoManager::keygen(&b64_array(&v.seed)).unwrap();
        assert_eq!(to_base64(manager.pubkey()).unwrap(), v.pubkey);
        for x in &v.signatures {
            let signature = manager.sign_detached(&pattern(x.msg_len, MSG_TAG)).unwrap();
            assert_eq!(to_base64(&signature).unwrap(), x.signature);
        }
    }
}

fn box_manager(seed: &str) -> BoxCryptoManager {
    BoxCryptoManager::keygen(Some(&b64_array(seed))).unwrap()
}

fn box_pubkey(manager: &BoxCryptoManager) -> [u8; BOX_PUBLIC_KEY_SIZE] {
    manager.pubkey().try_into().unwrap()
}

#[test]
fn box_keypairs() {
    crate::init().unwrap();

    let vectors: BoxVectors = load("box");
    for v in vectors.keypairs {
        let manager = box_manager(&v.seed);
        assert_eq!(to_base64(manager.pubkey()).unwrap(), v.pubkey);
        assert_eq!(to_base64(manager.privkey()).unwrap(), v.privkey);

        let manager = BoxCryptoManager::from_privkey(&b64_array(&v.privkey)).unwrap();
        assert_eq!(to_base64(manager.pubkey()).unwrap(), v.pubkey);
        assert_eq!(to_base64(manager.privkey()).unwrap(), v.privkey);
    }

    for v in vectors.from_privkey {
        let manager = BoxCryptoManager::from_privkey(&b64_array(&v.privkey)).unwrap();
        assert_eq!(to_base64(manager.pubkey()).unwrap(), v.pubkey);
        assert_eq!(to_base64(manager.privkey()).unwrap(), v.privkey);
    }
}

#[test]
fn box_decrypt() {
    crate::init().unwrap();

    for v in load::<BoxVectors>("box").messages {
        let sender = box_manager(&v.sender_seed);
        let receiver = box_manager(&v.receiver_seed);
        let msg = pattern(v.msg_len, MSG_TAG);
        let mut cipher = b64(&v.cipher);

        assert_eq!(
            receiver.decrypt(&cipher, &box_pubkey(&sender)).unwrap(),
            msg
        );
        // A box is readable by both parties
        assert_eq!(
            sender.decrypt(&cipher, &box_pubkey(&receiver)).unwrap(),
            msg
        );

        let fresh = sender.encrypt(&msg, &box_pubkey(&receiver)).unwrap();
        assert_eq!(fresh.len(), cipher.len());
        assert_eq!(receiver.decrypt(&fresh, &box_pubkey(&sender)).unwrap(), msg);

        let last = cipher.len() - 1;
        cipher[last] ^= 1;
        assert!(receiver.decrypt(&cipher, &box_pubkey(&sender)).is_err());
    }
}

#[test]
fn box_top_bit_pubkeys() {
    crate::init().unwrap();

    for v in load::<BoxVectors>("box").top_bit_pubkeys {
        let sender = box_manager(&v.sender_seed);
        let receiver = box_manager(&v.receiver_seed);
        let msg = pattern(v.msg_len, MSG_TAG);
        let cipher = b64(&v.cipher);

        assert_eq!(
            receiver.decrypt(&cipher, &box_pubkey(&sender)).unwrap(),
            msg
        );
        assert_eq!(
            sender
                .decrypt(&cipher, &b64_array(&v.receiver_pubkey))
                .unwrap(),
            msg
        );
    }
}

#[test]
fn randombytes_deterministic_stream() {
    crate::init().unwrap();

    for v in load::<RandombytesVectors>("randombytes").deterministic {
        let out = randombytes_deterministic(v.size, &b64_array(&v.seed));
        assert_eq!(to_base64(&out).unwrap(), v.output, "size {}", v.size);
    }
}

#[test]
fn base64() {
    crate::init().unwrap();

    let vectors: Base64Vectors = load("base64");
    for v in vectors.encode {
        assert_eq!(to_base64(&pattern(v.msg_len, MSG_TAG)).unwrap(), v.output);
    }

    for v in vectors.decode {
        assert_eq!(from_base64(&v.input).ok(), v.output, "input {:?}", v.input);
    }
}

#[test]
fn padding() {
    crate::init().unwrap();

    let vectors: PaddingVectors = load("padding");
    for v in vectors.pad_fixed {
        let padded = buffer_pad_fixed(&pattern(v.msg_len, MSG_TAG), v.block_size).unwrap();
        assert_eq!(to_base64(&padded).unwrap(), v.output);
    }

    for v in vectors.pad_small {
        let padded = buffer_pad_small(&pattern(v.msg_len, MSG_TAG)).unwrap();
        assert_eq!(to_base64(&padded).unwrap(), v.output);
    }

    for v in vectors.pad_fixed_large {
        let msg = pattern(v.msg_len, MSG_TAG);
        let padded = buffer_pad_fixed(&msg, v.block_size).unwrap();
        assert_eq!(padded.len(), v.padded_len);
        assert_eq!(digest(&padded), v.digest);
        assert_eq!(buffer_unpad_fixed(&padded, v.block_size).unwrap(), msg);
    }

    for v in vectors.pad {
        let msg = pattern(v.msg_len, MSG_TAG);
        let padded = buffer_pad(&msg).unwrap();
        assert_eq!(padded.len(), v.padded_len);
        assert_eq!(digest(&padded), v.digest);
        assert_eq!(buffer_unpad(&padded).unwrap(), msg);
    }
}

fn digest(buf: &[u8]) -> String {
    let mut mac = CryptoMac::new(None).unwrap();
    mac.update(buf).unwrap();
    to_base64(&mac.finalize().unwrap()).unwrap()
}

/// Every buffer of up to `max_len` bytes drawn from `alphabet`
fn unpad_exhaustive_inputs(alphabet: &[u8], max_len: usize) -> Vec<Vec<u8>> {
    let base = alphabet.len();
    (0..=max_len)
        .flat_map(|len| {
            (0..base.pow(len as u32)).map(move |idx| {
                (0..len)
                    .map(|i| alphabet[(idx / base.pow(i as u32)) % base])
                    .collect()
            })
        })
        .collect()
}

/// A buffer heavy in zeros and padding markers, so that many inputs look almost padded
fn unpad_random_input(i: u8, max_len: usize) -> Vec<u8> {
    pattern(usize::from(i) % (max_len + 1), i)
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
fn unpadding() {
    crate::init().unwrap();

    let vectors: PaddingVectors = load("padding");
    for v in vectors.unpad {
        let input = b64(&v.input);
        assert_eq!(
            buffer_unpad_fixed(&input, v.block_size).ok(),
            v.output.as_deref().map(b64),
            "input {:?} blocksize {}",
            input,
            v.block_size
        );
    }

    let exhaustive = vectors.unpad_exhaustive;
    let inputs = unpad_exhaustive_inputs(&exhaustive.alphabet, exhaustive.max_len);
    assert_eq!(exhaustive.lengths.len(), exhaustive.max_len + 1);
    for (blocksize, expected) in (1..).zip(exhaustive.lengths) {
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

    let random = vectors.unpad_random;
    assert_eq!(random.lengths.len(), 256);
    assert_eq!(random.whole.len(), 256);
    for ((i, expected), expected_whole) in (0..=u8::MAX).zip(random.lengths).zip(random.whole) {
        let input = unpad_random_input(i, random.max_len);
        assert_eq!(expected.len(), random.block_sizes.len());
        for (blocksize, expected) in random.block_sizes.iter().zip(expected) {
            assert_eq!(
                unpad_len(&input, *blocksize),
                expected,
                "input {:?} blocksize {}",
                input,
                blocksize
            );
        }
        assert_eq!(
            buffer_unpad(&input).ok().map(|x| x.len()),
            expected_whole,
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

fn opt_b64(x: &Option<String>) -> Option<Vec<u8>> {
    x.as_deref().map(b64)
}

#[test]
fn primitive_generichash() {
    crate::init().unwrap();

    for v in load::<GenerichashVectors>("generichash").generichash {
        let key = v.key_len.map(|len| pattern(len, KEY_TAG));
        let hash = primitives::generichash(&pattern(v.msg_len, MSG_TAG), key.as_deref());
        assert_eq!(
            hash.map(|x| x.to_vec()),
            opt_b64(&v.hash),
            "message length {} key length {:?}",
            v.msg_len,
            v.key_len
        );
    }
}

#[test]
fn primitive_kdf() {
    crate::init().unwrap();

    for v in load::<KdfVectors>("kdf").kdf {
        let context = b64_array(&v.context);
        let subkey = primitives::kdf(v.id.parse().unwrap(), &context, &b64_array(&v.key));
        assert_eq!(
            subkey.to_vec(),
            b64(&v.subkey),
            "id {} context {:?}",
            v.id,
            context
        );
    }
}

#[test]
fn primitive_aead() {
    crate::init().unwrap();

    let vectors: AeadVectors = load("aead");
    for v in vectors.seal {
        let key = b64_array(&v.key);
        let nonce = b64_array(&v.nonce);
        let msg = pattern(v.msg_len, MSG_TAG);
        let ad = ad(v.ad_len);
        let cipher = b64(&v.cipher);
        let tag = b64_array(&v.tag);
        let detached = b64(&v.detached);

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

    for v in vectors.open {
        let key = b64_array(&v.key);
        assert_eq!(
            primitives::aead_open(&key, &b64(&v.cipher), ad(v.ad_len).as_deref()),
            opt_b64(&v.output),
            "cipher {} additional data length {:?}",
            v.cipher,
            v.ad_len
        );
    }

    for v in vectors.open_detached {
        let key = b64_array(&v.key);
        let tag = b64_array(&v.tag);
        assert_eq!(
            primitives::aead_open_detached(&key, &b64(&v.cipher), &tag, ad(v.ad_len).as_deref()),
            opt_b64(&v.output),
            "cipher {} additional data length {:?}",
            v.cipher,
            v.ad_len
        );
    }
}

#[test]
fn primitive_box_beforenm() {
    crate::init().unwrap();

    for v in load::<BoxVectors>("box").beforenm {
        let shared = primitives::box_beforenm(&b64_array(&v.pubkey), &b64_array(&v.privkey));
        assert_eq!(shared.to_vec(), b64(&v.shared), "public key {}", v.pubkey);
    }
}

#[test]
fn primitive_secretbox() {
    crate::init().unwrap();

    let vectors: SecretboxVectors = load("secretbox");
    for v in vectors.seal {
        let key = b64_array(&v.key);
        let msg = pattern(v.msg_len, MSG_TAG);
        let cipher = primitives::secretbox_seal(&key, &b64_array(&v.nonce), &msg);
        assert_eq!(cipher, b64(&v.cipher));
        assert_eq!(primitives::secretbox_open(&key, &cipher), Some(msg));
    }

    for v in vectors.open {
        let key = b64_array(&v.key);
        assert_eq!(
            primitives::secretbox_open(&key, &b64(&v.cipher)),
            opt_b64(&v.output),
            "cipher {}",
            v.cipher
        );
    }
}

#[test]
fn primitive_randombytes_uniform() {
    for v in load::<RandombytesVectors>("randombytes").uniform {
        let mut values = v.values.iter();
        let r = randombytes_uniform_with(v.upper_bound, || *values.next().unwrap());
        assert_eq!(r, v.output, "upper bound {}", v.upper_bound);
        assert!(values.next().is_none(), "upper bound {}", v.upper_bound);
    }
}
