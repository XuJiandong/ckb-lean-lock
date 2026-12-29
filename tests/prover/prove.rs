// A seed alone returns its public key. One seed/message record returns a raw
// signature, and multiple records return an aggregate proof.
use lean_sphincs::{LeanSphincsExpandedSecretKey, MESSAGE_LEN, Message};
use std::io::{self, Read, Write};

const RECORD_LEN: usize = 1 + MESSAGE_LEN;

fn main() {
    let mut request = Vec::new();
    io::stdin().read_to_end(&mut request).unwrap();
    let mut out = io::stdout().lock();
    let mut claims = vec![];
    for record in request.chunks(RECORD_LEN) {
        let key = LeanSphincsExpandedSecretKey::new(&[record[0]; 32]);
        if request.len() == 1 {
            out.write_all(&key.public_key().to_bytes()).unwrap();
            return;
        }
        let message: Message = record[1..].try_into().unwrap();
        let signature = key.sign(&message);
        if request.len() == RECORD_LEN {
            out.write_all(&signature.to_bytes()).unwrap();
            return;
        }
        claims.push((key.public_key(), message, signature));
    }
    dispatch::TieredProver::init();
    let (claims, proof, _) =
        aggregation::aggregate(&[], vec![], claims, None, aggregation::OutputClaims::All, 1)
            .unwrap();
    assert!(proof.verify(&claims));
    out.write_all(&proof.to_bytes()).unwrap();
}
