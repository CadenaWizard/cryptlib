///
///  Sample Rust program to use dlccryptlib.
///

#[cfg(test)]
mod test_lib;

use dlccryptlib;

fn main() {
    println!("Dlccryptlib sample (Rust)");

    let entropy_hex = "00000000000000000000000000000001"; // abandon x 11 actual
    let network = "signet";

    let xpub = dlccryptlib::init_with_entropy(entropy_hex, network).unwrap();
    println!("xpub: {xpub}");

    let pubkey0 = dlccryptlib::get_public_key(0, 0).unwrap();
    println!("pubkey 0: {pubkey0}");

    let hash = "0001020300000000000000000000000000000000000000000000000000010203";
    let sig = dlccryptlib::sign_hash_ecdsa(hash, 0, 0, &pubkey0).unwrap();
    println!("signature: {sig}");

    // Oracle: derived nonces for an event with 4 digits
    let event_id = "btcusd1741474920";
    let nonces = dlccryptlib::create_derived_nonces(0, 0, &pubkey0, event_id, 4).unwrap();
    println!("nonces: {nonces}");

    // Oracle: the attestation of the value 9534 (only with the `attest` feature).
    // An event must be attested only once: signing another outcome for it reveals the Oracle key.
    #[cfg(feature = "attest")]
    {
        let template = "Outcome:btcusd1741474920:{digit_index}:{digit_outcome}";
        let attestation = dlccryptlib::sign_attestation_with_derived_nonces(
            0, 0, &pubkey0, event_id, 4, template, "9534", &nonces,
        )
        .unwrap();
        println!("attestation: {attestation}");
    }
}
