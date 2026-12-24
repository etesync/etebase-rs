// SPDX-FileCopyrightText: © 2020 Etebase Authors
// SPDX-License-Identifier: LGPL-2.1-only

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20::{
    cipher::{typenum::Unsigned, KeyIvInit, StreamCipher},
    XChaCha20,
};
use chacha20poly1305::{
    aead::{AeadCore, KeySizeUser},
    XChaCha20Poly1305,
};
use subtle::ConstantTimeEq;
use x25519_dalek::X25519_BASEPOINT_BYTES;

use super::error::{Error, Result};

pub type StrBase64 = str;
pub type StringBase64 = String;

/// The size of the salt added to the password to derive the symmetric encryption key
pub const SALT_SIZE: usize = 16; // libsodium's crypto_pwhash_argon2id_SALTBYTES
/// The size of the private encryption key
pub const PRIVATE_KEY_SIZE: usize = X25519_BASEPOINT_BYTES.len();
/// The size of a symmetric encryption key
pub const SYMMETRIC_KEY_SIZE: usize = <XChaCha20Poly1305 as KeySizeUser>::KeySize::USIZE;
/// The size of a symmetric encryption tag
pub const SYMMETRIC_TAG_SIZE: usize = <XChaCha20Poly1305 as AeadCore>::TagSize::USIZE;
/// The size of a symmetric encryption nonce
pub const SYMMETRIC_NONCE_SIZE: usize = <XChaCha20Poly1305 as AeadCore>::NonceSize::USIZE;

/// The ISO/IEC 7816-4 padding marker, as used by libsodium's sodium_pad
const PADDING_MARKER: u8 = 0x80;

/// Returns a buffer filled with cryptographically random bytes.
///
/// # Examples
///
/// ```
/// use etebase::utils::randombytes;
///
/// let a = randombytes(5);
/// assert_eq!(5, a.len());
///
/// let b = randombytes(0);
/// assert!(b.is_empty());
/// ```
pub fn randombytes(size: usize) -> Vec<u8> {
    let mut ret = vec![0; size];
    getrandom::fill(&mut ret).expect("Failed getting random bytes from the OS");
    ret
}

/// A version of [`randombytes`] that returns a fixed-size array instead of a Vec.
///
/// # Examples
///
/// ```
/// use etebase::utils::randombytes_array;
///
/// // Explicitly specifying the length as a type generic
/// let a = randombytes_array::<5>();
///
/// // Letting the length be inferred from the result type
/// let b: [u8; 10] = randombytes_array();
/// ```
pub fn randombytes_array<const N: usize>() -> [u8; N] {
    let mut ret = [0; N];
    getrandom::fill(&mut ret).expect("Failed getting random bytes from the OS");
    ret
}

/// A uniformly distributed random number in `0..upper_bound`, like libsodium's
/// randombytes_uniform
fn randombytes_uniform(upper_bound: u32) -> u32 {
    randombytes_uniform_with(upper_bound, || u32::from_ne_bytes(randombytes_array()))
}

/// [`randombytes_uniform`], taking its random values from `random`
pub(crate) fn randombytes_uniform_with(upper_bound: u32, mut random: impl FnMut() -> u32) -> u32 {
    if upper_bound < 2 {
        return 0;
    }
    // 2^32 mod upper_bound: rejecting values below it removes the modulo bias
    let min = upper_bound.wrapping_neg() % upper_bound;
    loop {
        let r = random();
        if r >= min {
            return r % upper_bound;
        }
    }
}

/// Return a buffer filled with deterministically cryptographically random bytes
///
/// This function is similar to [`randombytes`] but always returns the same data for the same seed.
/// Useful for testing purposes.
///
/// # Arguments:
/// * `seed` - the seed to generate the random data from
/// * `size` - the size of the returned buffer (in bytes)
///
/// # Examples
///
/// ```
/// use etebase::utils::randombytes_deterministic;
///
/// let seed = [42; 32];
///
/// // Equal seeds produce equal sequences, regardless of length
/// let a = randombytes_deterministic(10, &seed);
/// let b = randombytes_deterministic(5, &seed);
///
/// assert_eq!(a[..5], b);
///
/// // Different seeds produce different sequences
/// let c = randombytes_deterministic(10, &[0; 32]);
///
/// assert_ne!(a, c);
/// assert_eq!(c, &[5, 67, 208, 128, 105, 110, 24, 70, 104, 100]);
/// ```
pub fn randombytes_deterministic(size: usize, seed: &[u8; 32]) -> Vec<u8> {
    // Not exactly like the sodium randombytes_deterministic but close enough
    let nonce = b"LibsodiumDRG\0\0\0\0\0\0\0\0\0\0\0\0";
    let mut ret = vec![0; size];
    XChaCha20::new(seed.into(), nonce.into()).apply_keystream(&mut ret);
    ret
}

/// A constant-time comparison function. Returns `true` if `x` and `y` are equal.
///
/// Use this when comparing secret data in order to prevent side-channel attacks.
///
/// # Examples
///
/// ```
/// use etebase::utils::memcmp;
///
/// fn validate_password(input: &[u8]) -> Result<(), ()> {
///     let password = b"hunter2";
///
///     if memcmp(input, password) {
///         Ok(())
///     } else {
///         Err(())
///     }
/// }
///
/// assert_eq!(Err(()), validate_password(b"letmein"));
/// assert_eq!(Err(()), validate_password(b""));
/// assert_eq!(Ok(()), validate_password(b"hunter2"));
/// ```
pub fn memcmp(x: &[u8], y: &[u8]) -> bool {
    x.len() == y.len() && bool::from(x.ct_eq(y))
}

/// Converts a Base64 URL encoded string to a Vec of bytes.
///
/// # Examples
///
/// ```
/// use etebase::utils::from_base64;
///
/// let data = "SGVsbG8_IFdvcmxkIQ";
/// let decoded = from_base64(data);
///
/// assert_eq!(Ok(b"Hello? World!".to_vec()), decoded);
///
/// assert_eq!(Ok(b"".to_vec()), from_base64(""));
/// ```
pub fn from_base64(string: &StrBase64) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(string)
        .map_err(|_| Error::Base64("Failed decoding base64 string"))
}

/// Convert a buffer to a Base64 URL encoded string
///
/// # Examples
///
/// ```
/// use etebase::utils::to_base64;
///
/// let data = b"Hello? World!";
/// let encoded = to_base64(data);
///
/// assert_eq!(Ok("SGVsbG8_IFdvcmxkIQ"), encoded.as_deref());
///
/// assert_eq!(Ok(""), to_base64(b"").as_deref());
/// ```
pub fn to_base64(bytes: &[u8]) -> Result<StringBase64> {
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Fisher–Yates shuffle - an unbiased shuffler
///
/// Shuffles the passed slice in-place and returns the new indices of all input items.
///
/// # Examples
///
/// ```no_compile
/// let mut data = vec!["foo", "bar", "baz"];
///
/// let ret = shuffle(&mut data);
/// // Let's assume the data was randomly shuffled like this:
/// # data = vec!["bar", "baz", "foo"];
/// assert_eq!(data, &["bar", "baz", "foo"]);
///
/// // The first element (foo) is now at index 2, the second is at index 0, the third is at index 1
/// assert_eq!(ret, &[2, 0, 1]);
/// ```
pub(crate) fn shuffle<T>(a: &mut [T]) -> Vec<usize> {
    let len = a.len();
    let mut shuffled_indices: Vec<usize> = (0..len).collect();

    for i in 0..len {
        let j = i + randombytes_uniform((len - i) as u32) as usize;
        a.swap(i, j);
        shuffled_indices.swap(i, j);
    }

    let mut ret = vec![0; len];
    for i in 0..len {
        ret[shuffled_indices[i]] = i;
    }
    ret
}

/// Return the recommended padding length for a buffer of specific length
///
/// Padding data before encrypting it is important for preventing fingerprint analysis attacks.
/// This function aims to return the optimal balance between space efficiently and fingerprint
/// resistance. The returned values may change between versions.
///
/// # Arguments:
/// * `length` - the length of the buffer to pad
pub fn get_padding(length: u32) -> u32 {
    // Use the padme padding scheme for efficiently
    // https://www.petsymposium.org/2019/files/papers/issue4/popets-2019-0056.pdf

    // We want a minimum pad size of 4k
    if length < (1 << 14) {
        let size = (1 << 10) - 1;
        // We add 1 so we always have some padding
        return (length | size) + 1;
    }

    let e = (length as f64).log2().floor();
    let s = (e.log2().floor() as u32) + 1;
    let last_bits = (e as u32) - s;
    let bit_mask = (1 << last_bits) - 1;

    (length + bit_mask) & !bit_mask
}

// FIXME: we should properly pad the meta and probably change these functions
pub(crate) fn buffer_pad_small(buf: &[u8]) -> Result<Vec<u8>> {
    let len = buf.len();
    let padding = len + 1;

    buffer_pad_fixed(buf, padding)
}

pub(crate) fn buffer_pad(buf: &[u8]) -> Result<Vec<u8>> {
    let len = buf.len();
    let padding = get_padding(len as u32) as usize;

    buffer_pad_fixed(buf, padding)
}

pub(crate) fn buffer_unpad(buf: &[u8]) -> Result<Vec<u8>> {
    let len = buf.len();

    // We pass the buffer's length as the block size because due to padme there's always some variable-sized padding.
    buffer_unpad_fixed(buf, len)
}

pub(crate) fn buffer_pad_fixed(buf: &[u8], blocksize: usize) -> Result<Vec<u8>> {
    let len = buf.len();
    let missing = blocksize - (len % blocksize);
    let padding = len + missing;
    let mut ret = vec![0; padding];
    ret[..len].copy_from_slice(buf);
    ret[len] = PADDING_MARKER;

    Ok(ret)
}

pub(crate) fn buffer_unpad_fixed(buf: &[u8], blocksize: usize) -> Result<Vec<u8>> {
    let len = buf.len();
    if len == 0 {
        return Ok(vec![0; 0]);
    }

    let mut buf = buf.to_vec();

    let new_len = unpad(&buf, blocksize).ok_or(Error::Padding("Failed unpadding"))?;
    buf.truncate(new_len);
    Ok(buf)
}

/// A port of libsodium's constant-time sodium_unpad. Returns the unpadded length.
fn unpad(buf: &[u8], blocksize: usize) -> Option<usize> {
    if blocksize == 0 || buf.len() < blocksize {
        return None;
    }

    let mut acc: u8 = 0;
    let mut valid: u8 = 0;
    let mut pad_len: usize = 0;
    for (i, &c) in buf.iter().rev().take(blocksize).enumerate() {
        let is_barrier = ((usize::from(acc).wrapping_sub(1)
            & pad_len.wrapping_sub(1)
            & usize::from(c ^ PADDING_MARKER).wrapping_sub(1))
            >> 8)
            & 1;
        acc |= c;
        pad_len |= i & is_barrier.wrapping_neg();
        valid |= is_barrier as u8;
    }

    (valid == 1).then(|| buf.len() - 1 - pad_len)
}

/// A trait for serializing and deserializing to MsgPack
pub trait MsgPackSerilization {
    /// The type of the struct implementing this trait
    type Output;

    /// Convert self to a msgpack encoded buffer
    fn to_msgpack(&self) -> Result<Vec<u8>>;

    /// Create the struct from a MsgPack encoded buffer
    ///
    /// # Arguments:
    /// * `data` - the MsgPack buffer
    fn from_msgpack(data: &[u8]) -> Result<Self::Output>;
}

#[cfg(test)]
mod tests {
    #[test]
    fn padding() {
        crate::init().unwrap();

        // Because of how we use padding (unpadding) we need to make sure padding is always larger than the content
        // Otherwise we risk the unpadder to fail thinking it should unpad when it shouldn't.

        for i in 1..(1 << 14) {
            if super::get_padding(i) <= i {
                println!("Yo");
                assert_eq!(format!("Failed for {}", i), "");
            }
        }

        assert_eq!(super::get_padding(2343242), 2359296);
    }

    #[test]
    fn pad_unpad() {
        crate::init().unwrap();

        let buf = [0; 1076];
        let padded = super::buffer_pad(&buf).unwrap();
        let unpadded = super::buffer_unpad(&padded[..]).unwrap();
        assert_eq!(unpadded, &buf[..]);
    }

    #[test]
    fn pad_unpad_fixed() {
        crate::init().unwrap();

        let blocksize = 32;
        for i in 0..(blocksize * 2) {
            let buf = vec![60; i];
            let padded = super::buffer_pad_fixed(&buf, blocksize).unwrap();
            let unpadded = super::buffer_unpad_fixed(&padded[..], blocksize).unwrap();
            assert_eq!(unpadded, &buf[..]);
        }
    }

    #[test]
    fn randombytes() {
        assert!(super::randombytes(0).is_empty());
        let a = super::randombytes(64);
        assert_eq!(a.len(), 64);
        assert_ne!(a, super::randombytes(64));

        let b: [u8; 64] = super::randombytes_array();
        assert_ne!(b, super::randombytes_array::<64>());
    }

    #[test]
    fn shuffle() {
        assert!(super::shuffle::<u8>(&mut []).is_empty());

        let original: Vec<u32> = (0..100).collect();
        let mut shuffled = original.clone();
        let indices = super::shuffle(&mut shuffled);
        assert_ne!(shuffled, original);
        for (i, &new_index) in indices.iter().enumerate() {
            assert_eq!(shuffled[new_index], original[i]);
        }
        let mut sorted = shuffled;
        sorted.sort_unstable();
        assert_eq!(sorted, original);

        let mut counts = std::collections::HashMap::new();
        for _ in 0..60_000 {
            let mut items = [0, 1, 2];
            super::shuffle(&mut items);
            *counts.entry(items).or_insert(0u32) += 1;
        }
        assert_eq!(counts.len(), 6);
        for count in counts.values() {
            assert!((9_000..=11_000).contains(count), "{:?}", counts);
        }
    }
}
