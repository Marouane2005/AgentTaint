use sha2::{Digest, Sha256};

type Hash = [u8; 32];

/// Incremental Merkle tree with RFC 6962 hashing. Keeps only the roots of the
/// complete subtrees, so appending and taking the root are logarithmic.
#[derive(Clone, Default)]
pub(crate) struct Merkle {
    size: u64,
    subtrees: Vec<Hash>,
}

fn node(left: &Hash, right: &Hash) -> Hash {
    Sha256::new().chain_update([1]).chain_update(left).chain_update(right).finalize().into()
}

impl Merkle {
    pub fn push(&mut self, leaf: &[u8]) {
        let mut hash: Hash = Sha256::new().chain_update([0]).chain_update(leaf).finalize().into();
        // Each trailing one bit of the size is a subtree this leaf completes.
        for _ in 0..self.size.trailing_ones() {
            if let Some(left) = self.subtrees.pop() {
                hash = node(&left, &hash);
            }
        }
        self.subtrees.push(hash);
        self.size += 1;
    }

    pub fn root(&self) -> String {
        let root = self.subtrees.iter().rev().copied().reduce(|right, left| node(&left, &right));
        hex::encode(root.unwrap_or_else(|| Sha256::digest([]).into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The recursive definition from RFC 6962, section 2.1.
    fn reference(leaves: &[Vec<u8>]) -> Hash {
        match leaves {
            [] => Sha256::digest([]).into(),
            [leaf] => Sha256::new().chain_update([0]).chain_update(leaf).finalize().into(),
            _ => {
                let split = leaves.len().next_power_of_two() / 2;
                node(&reference(&leaves[..split]), &reference(&leaves[split..]))
            }
        }
    }

    #[test]
    fn incremental_root_matches_the_rfc_definition() {
        let leaves: Vec<Vec<u8>> = (0u8..70).map(|i| vec![i; usize::from(i % 5)]).collect();
        let mut tree = Merkle::default();
        assert_eq!(tree.root(), hex::encode(reference(&[])));
        for count in 1..=leaves.len() {
            tree.push(&leaves[count - 1]);
            assert_eq!(tree.root(), hex::encode(reference(&leaves[..count])), "{count} leaves");
        }
    }
}
