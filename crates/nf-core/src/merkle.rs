//! BEP-52 (BitTorrent v2) merkle hashing, streamed.
//!
//! Rust parity of `packages/core/src/merkle.ts`. Each file is split into
//! 16 KiB blocks; leaves are SHA-256(block); the `pieces root` is the root of
//! the binary tree over the leaves padded to the next power of two; for files
//! larger than one piece the `piece layers` entry is the concatenation of the
//! per-piece subtree roots.

pub const MERKLE_BLOCK_SIZE: usize = 16 * 1024;

fn zero_leaf() -> Vec<u8> {
    vec![0u8; 32]
}

fn sha256(data: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    Sha256::digest(data).to_vec()
}

fn hash_pair(a: &[u8], b: &[u8]) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().to_vec()
}

/// Smallest power of two >= n (n >= 1).
pub fn next_power_of_two(n: usize) -> usize {
    let mut p = 1usize;
    while p < n {
        p *= 2;
    }
    p
}

/// Root of the merkle tree over `leaves`, padded to `width` (a power of two,
/// default the next power of two of `leaves.len()`) with `pad`.
pub fn merkle_root(leaves: &[Vec<u8>], pad: &[u8], width: usize) -> Vec<u8> {
    let width = if width == 0 { next_power_of_two(leaves.len().max(1)) } else { width };
    if width < leaves.len() || (width & (width.wrapping_sub(1))) != 0 {
        panic!("merkleRoot: width must be a power of two >= leaves.length");
    }
    let mut layer: Vec<Vec<u8>> = leaves.to_vec();
    let mut pad_hash: Vec<u8> = pad.to_vec();
    let mut w = width;
    while w > 1 {
        let mut next: Vec<Vec<u8>> = Vec::new();
        let mut i = 0;
        while i < w {
            // past the populated region every pair is (pad, pad): stop early
            if i >= layer.len() {
                break;
            }
            let l = &layer[i];
            let r = if i + 1 < layer.len() { &layer[i + 1] } else { &pad_hash };
            next.push(hash_pair(l, r));
            i += 2;
        }
        pad_hash = hash_pair(&pad_hash, &pad_hash);
        layer = next;
        w /= 2;
    }
    if layer.is_empty() { pad_hash } else { layer.into_iter().next().unwrap() }
}

pub fn merkle_root_default(leaves: &[Vec<u8>]) -> Vec<u8> {
    merkle_root(leaves, &zero_leaf(), next_power_of_two(leaves.len().max(1)))
}

/// Hash of a full piece subtree whose leaves are all zero.
pub fn zero_piece_hash(piece_length: usize) -> Vec<u8> {
    let blocks = piece_length / MERKLE_BLOCK_SIZE;
    let mut h = zero_leaf();
    let mut w = blocks;
    while w > 1 {
        h = hash_pair(&h, &h);
        w /= 2;
    }
    h
}

pub fn assert_v2_piece_length(piece_length: usize) -> Result<(), String> {
    if piece_length < MERKLE_BLOCK_SIZE || (piece_length & (piece_length.wrapping_sub(1))) != 0 {
        return Err(format!(
            "BEP-52: piece length must be a power of two >= {MERKLE_BLOCK_SIZE} (got {piece_length})"
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct MerkleFileDigest {
    pub length: usize,
    /// 32-byte pieces root; `None` for empty files (BEP-52 omits it).
    pub pieces_root: Option<Vec<u8>>,
    /// Concatenated piece hashes; `None` when the file fits in one piece.
    pub piece_layer: Option<Vec<u8>>,
}

/// Incremental BEP-52 hasher for one file.
pub struct MerkleFileHasher {
    pub piece_length: usize,
    blocks_per_piece: usize,
    block: Vec<u8>,
    block_fill: usize,
    leaves: Vec<Vec<u8>>,
    piece_hashes: Vec<Vec<u8>>,
    total: usize,
    done: bool,
}

impl MerkleFileHasher {
    pub fn new(piece_length: usize) -> Result<Self, String> {
        assert_v2_piece_length(piece_length)?;
        Ok(Self {
            piece_length,
            blocks_per_piece: piece_length / MERKLE_BLOCK_SIZE,
            block: vec![0u8; MERKLE_BLOCK_SIZE],
            block_fill: 0,
            leaves: Vec::new(),
            piece_hashes: Vec::new(),
            total: 0,
            done: false,
        })
    }

    pub fn update(&mut self, chunk: &[u8]) {
        if self.done {
            panic!("MerkleFileHasher: update after digest");
        }
        let mut off = 0;
        self.total += chunk.len();
        while off < chunk.len() {
            let n = (MERKLE_BLOCK_SIZE - self.block_fill).min(chunk.len() - off);
            self.block[self.block_fill..self.block_fill + n].copy_from_slice(&chunk[off..off + n]);
            self.block_fill += n;
            off += n;
            if self.block_fill == MERKLE_BLOCK_SIZE {
                self.flush_block();
            }
        }
    }

    fn flush_block(&mut self) {
        self.leaves.push(sha256(&self.block[..self.block_fill]));
        self.block_fill = 0;
        if self.leaves.len() == self.blocks_per_piece {
            let leaves = std::mem::take(&mut self.leaves);
            self.piece_hashes.push(merkle_root(&leaves, &zero_leaf(), self.blocks_per_piece));
        }
    }

    pub fn digest(&mut self) -> MerkleFileDigest {
        if self.done {
            panic!("MerkleFileHasher: digest called twice");
        }
        self.done = true;
        if self.block_fill > 0 {
            self.flush_block();
        }
        if self.total == 0 {
            return MerkleFileDigest {
                length: 0,
                pieces_root: None,
                piece_layer: None,
            };
        }
        if self.piece_hashes.is_empty() {
            // file smaller than one piece: tree over its own leaves only
            let leaves = std::mem::take(&mut self.leaves);
            return MerkleFileDigest {
                length: self.total,
                pieces_root: Some(merkle_root_default(&leaves)),
                piece_layer: None,
            };
        }
        if !self.leaves.is_empty() {
            let leaves = std::mem::take(&mut self.leaves);
            self.piece_hashes.push(merkle_root(&leaves, &zero_leaf(), self.blocks_per_piece));
        }
        if self.piece_hashes.len() == 1 {
            let root = self.piece_hashes[0].clone();
            return MerkleFileDigest {
                length: self.total,
                pieces_root: Some(root),
                piece_layer: None,
            };
        }
        let piece_hashes = std::mem::take(&mut self.piece_hashes);
        let root = merkle_root(
            &piece_hashes,
            &zero_piece_hash(self.piece_length),
            next_power_of_two(piece_hashes.len().max(1)),
        );
        let mut layer = Vec::new();
        for p in &piece_hashes {
            layer.extend_from_slice(p);
        }
        MerkleFileDigest {
            length: self.total,
            pieces_root: Some(root),
            piece_layer: Some(layer),
        }
    }
}

/// One-shot convenience over an in-memory buffer.
pub fn merkle_digest(data: &[u8], piece_length: usize) -> MerkleFileDigest {
    let mut h = MerkleFileHasher::new(piece_length).unwrap();
    h.update(data);
    h.digest()
}