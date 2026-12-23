//! pb-nsm-attest: stdin JSON {nonce_b64, user_data_b64, public_key_b64}
//! -> stdout base64 of the NSM attestation document. Errors exit nonzero
//! with nothing on stdout, so the supervisor fails closed.

use aws_nitro_enclaves_nsm_api::api::{Request, Response};
use aws_nitro_enclaves_nsm_api::driver::{nsm_exit, nsm_init, nsm_process_request};
use base64::Engine;
use serde::Deserialize;
use std::io::{Read, Write};

#[derive(Deserialize)]
struct Input {
    nonce_b64: Option<String>,
    user_data_b64: Option<String>,
    public_key_b64: Option<String>,
}

fn decode(field: &Option<String>) -> Option<Vec<u8>> {
    field.as_ref().map(|text| {
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .expect("invalid base64 in attestation request")
    })
}

fn main() {
    let mut raw = String::new();
    std::io::stdin()
        .read_to_string(&mut raw)
        .expect("reading attestation request");
    let input: Input = serde_json::from_str(&raw).expect("parsing attestation request");

    let fd = nsm_init();
    assert!(fd >= 0, "nsm_init failed (not inside a Nitro Enclave?)");
    let request = Request::Attestation {
        user_data: decode(&input.user_data_b64).map(|bytes| bytes.into()),
        nonce: decode(&input.nonce_b64).map(|bytes| bytes.into()),
        public_key: decode(&input.public_key_b64).map(|bytes| bytes.into()),
    };
    let response = nsm_process_request(fd, request);
    nsm_exit(fd);
    match response {
        Response::Attestation { document } => {
            let encoded = base64::engine::general_purpose::STANDARD.encode(&document);
            std::io::stdout()
                .write_all(encoded.as_bytes())
                .expect("writing attestation document");
        }
        other => panic!("unexpected NSM response: {:?}", other),
    }
}
