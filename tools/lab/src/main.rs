//! Writes vectors/lab-vectors.json: public test vectors (fixed public seeds) for every lab program.
use lab::{falcon512, message, mldsa44, wots};
use serde_json::json;

fn main() {
    let f = falcon512();
    let m = mldsa44();
    let msg = message();
    let w_msg = wots(msg, 7);
    let w_best = wots([0xff; 32], 8);
    let w_worst = wots([0x00; 32], 9);
    let wv = |w: &lab::WotsVector, note: &str| {
        json!({
            "note": note,
            "steps": leaf_wots::verify_steps(&w.digest),
            "payload": hex::encode(w.payload()),
        })
    };
    let out = json!({
        "note": "Public test vectors made from fixed public seeds by tools/lab (cargo run -p lab --bin make-vectors). Test keys only: never use them for anything else.",
        "message": hex::encode(msg),
        "falcon512": { "pk": hex::encode(&f.pk), "sig": hex::encode(&f.sig), "payload": hex::encode(f.payload()) },
        "mldsa44": { "pk": hex::encode(&m.pk), "sig": hex::encode(&m.sig), "payload": hex::encode(m.payload()) },
        "wots": {
            "message": wv(&w_msg, "the lab message"),
            "best": wv(&w_best, "digest 0xff..ff: fewest chain steps"),
            "worst": wv(&w_worst, "digest 0x00..00: most chain steps"),
        },
    });
    let path = std::env::args().nth(1).unwrap_or_else(|| "vectors/lab-vectors.json".into());
    std::fs::write(&path, serde_json::to_string_pretty(&out).unwrap() + "\n").unwrap();
    println!("wrote {path}");
}
