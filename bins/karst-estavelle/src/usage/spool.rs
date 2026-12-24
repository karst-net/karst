// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

//! Signed billing batches in the shared on-disk spool.

use std::io;

pub use karst_usage_report::spool::{BatchId, Spool};
use sha2::{Digest, Sha256};

use super::Window;

/// Persist a randomized signed envelope once so every upload retry replays
/// identical signature bytes. The returned digest covers the stored envelope
/// and is the value a durable acknowledgment must bind to.
///
/// On storage failure the reserved sequence stays consumed and the caller
/// must mark coverage incomplete; it must not retry under another identity.
/// # Errors
/// Returns window, signing, capacity, or filesystem errors.
pub fn seal_signed(
    spool: &mut Spool,
    window: &Window,
    identity: &crate::sign::Identity,
) -> io::Result<(BatchId, [u8; 32])> {
    let payload = window
        .encode()
        .map_err(|message| io::Error::new(io::ErrorKind::InvalidData, message))?;
    let id = spool.reserve()?;
    let signed = super::SignedBatch::create(identity, id, &payload)
        .map_err(|_| io::Error::other("usage batch signing failed"))?;
    spool.put(id, &signed.encoded)?;
    let stored_digest: [u8; 32] = Sha256::digest(&signed.encoded).into();
    Ok((id, stored_digest))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use super::super::{Accumulator, DeliveryUsage, MAX_BATCH_BYTES};
    use super::*;

    struct Temp(std::path::PathBuf);
    impl Temp {
        fn new() -> Self {
            let mut name = [0; 8];
            getrandom::fill(&mut name).expect("random path");
            Self(std::env::temp_dir().join(format!("karst-usage-{:x}", u64::from_ne_bytes(name))))
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn signed_window_is_persisted_once_and_only_its_exact_digest_is_acknowledged() {
        let temp = Temp::new();
        let mut spool = Spool::open(&temp.0).expect("open");
        let identity = crate::sign::Identity::from_seed(&[5; crate::sign::SEED_LEN]);
        let mut acc = Accumulator::new(0).expect("window");
        acc.record(
            1,
            DeliveryUsage {
                mapping: Some(crate::roster::UsageMapping {
                    deployment: "deployment".into(),
                    version: "version".into(),
                    aquifer: "aquifer".into(),
                }),
                payload_bytes: 9,
            },
        );
        let window = acc.seal();

        let (id, digest) = seal_signed(&mut spool, &window, &identity).expect("seal signed");
        assert_eq!(id.sequence, 0);
        let first = spool.read(id).expect("replay");
        assert_eq!(first.get(..6).expect("header"), b"KRUS\0\x01");
        assert_eq!(Sha256::digest(&first).as_slice(), digest.as_slice());
        assert!(spool.acknowledge(id, &[0; 32]).is_err());
        assert_eq!(spool.read(id).expect("wrong ack retains batch"), first);
        drop(spool);
        let mut spool = Spool::open(&temp.0).expect("restart");
        assert_eq!(spool.read(id).expect("replay after restart"), first);
        spool
            .acknowledge(id, &digest)
            .expect("matching durable ack");
        assert_eq!(spool.pending().expect("backlog"), Vec::<BatchId>::new());
    }

    #[test]
    fn the_largest_signed_batch_fits_the_spool() {
        let temp = Temp::new();
        let mut spool = Spool::open(&temp.0).expect("open");
        let id = spool.reserve().expect("reserve");
        let largest = MAX_BATCH_BYTES + 68 + karst_estavelle_proto::consts::SIG_LEN;
        spool.put(id, &vec![1; largest]).expect("fits");
        assert_eq!(spool.read(id).expect("replay").len(), largest);
    }
}
