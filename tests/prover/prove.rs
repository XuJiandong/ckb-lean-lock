// A seed alone returns its public key. One seed/digest record returns a raw
// signature, and multiple records return an aggregate proof.
use lean_sphincs::LeanSphincsExpandedSecretKey;
use std::io::{self, Read, Write};

fn main() {
    let mut request = Vec::new();
    io::stdin().read_to_end(&mut request).unwrap();
    let mut out = io::stdout().lock();
    let mut claims = vec![];
    for record in request.chunks(33) {
        let key = LeanSphincsExpandedSecretKey::new(&[record[0]; 32]);
        if record.len() == 1 {
            out.write_all(&key.public_key().to_bytes()).unwrap();
            return;
        }
        let mut message = [0; 40];
        message[..32].copy_from_slice(&record[1..]);
        let signature = key.sign(&message);
        if request.len() == 33 {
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
