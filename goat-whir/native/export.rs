mod pruned;
mod reference;
mod stark;
use reference::Sponge;
use serde_json::json;
use std::sync::{Arc, Mutex};

// The default uses GOAT's exact example. Optionally read an independently
// generated proof, or prove a second trace starting at the all-zero state.
fn load(p: &Params, source: &str) -> Run {
    let air = KeccakBinaryAir::assuming_boolean_trace();
    let (cfg, packed) = config(p);
    let (pk, vk) = setup(&cfg, &[&air], &mut challenger(false).0).unwrap();
    let proof: MultiStarkProof<Cfg> = if source == "--zero" {
        let words = p3_keccak_air::generate_binary_trace_packed::<BinaryField2>(vec![[0; 25]]);
        let table = Table::<F>::from_packed_bits(words, p.log_height);
        let instances = ProverInstances::new(vec![ProverInstance::new(&air, table, &pk, &[])]);
        prove(&cfg, instances, 0, &mut challenger(false).0).unwrap()
    } else {
        let data = std::fs::read(source).expect("reading Postcard proof");
        let (proof, rest) = postcard::take_from_bytes(&data).expect("decoding proof");
        assert!(rest.is_empty(), "trailing bytes");
        proof
    };
    let (mut ch, log) = challenger(true);
    let instances =
        VerifierInstances::new(vec![VerifierInstance::new(&air, &vk, p.log_height, &[])]);
    verify(&cfg, instances, &proof, 0, &mut ch).expect("Plonky3 verification");
    let log = log.lock().unwrap().clone();
    Run {
        proof,
        log,
        packed,
        whir: whir_config(p, packed),
    }
}

fn main() {
    let p = Params {
        log_height: 5,
        log_inv_rate: 5,
        folding: 4,
        term_bits: 110,
    };
    let run = match std::env::args().nth(1) {
        Some(source) => load(&p, &source),
        None => prove_and_log(&p),
    };
    let inp = inputs(&p, &run);
    let Inputs {
        scfg,
        sdata: d,
        wcfg,
        wdata: w,
        air,
    } = &inp;
    let mut prefix = None;
    let verified = reference::verify_with(wcfg, w, |s| {
        let ch = stark::prefix(scfg, d, s);
        let point = ch.surviving.clone();
        prefix = Some(ch);
        vec![point]
    })
    .expect("GOAT WHIR");
    let ch = prefix.unwrap();
    stark::check(scfg, d, air, &ch).expect("GOAT STARK");
    let mut bad = d.clone();
    bad.values[7] += F::ONE;
    assert!(stark::check(scfg, &bad, air, &ch).is_err());
    let mut bad = w.clone();
    bad.final_opening.rows[0][0] += F::ONE;
    assert!(
        reference::verify_with(wcfg, &bad, |s| vec![stark::prefix(scfg, d, s).surviving]).is_err()
    );

    assert!(wcfg.rounds.is_empty() && !scfg.sends_successor() && ch.prefix == 0);
    assert_eq!(scfg.pow_bits, 0);
    assert_eq!(wcfg.final_folding_pow_bits, 0);
    let queries = &verified.challenges.final_queries;
    let leaves: Vec<_> = w
        .final_opening
        .rows
        .iter()
        .map(|r| reference::leaf(r))
        .collect();
    let cap_height = (w.cap.len() / 32).ilog2() as usize;
    let paths = pruned::expand(
        &w.final_opening.boundaries,
        queries,
        &leaves,
        wcfg.final_index_width,
        cap_height,
    )
    .unwrap();
    let seeds = &scfg.seeds;
    let profile = json!({
        "goat": "82a7b505b668038704ef90ddca1bed2191863d14",
        "log_height": p.log_height, "width": scfg.width, "variables": wcfg.num_variables,
        "log_inv_rate": p.log_inv_rate, "term_bits": p.term_bits,
        "initial_folding": wcfg.initial_folding, "fold_pow": wcfg.initial_folding_pow_bits,
        "final_pow": wcfg.final_pow_bits, "queries": wcfg.final_queries,
        "index_width": wcfg.final_index_width, "cap_height": cap_height,
        "seeds": {
            "commitment": hex::encode(&w.seed_commitment), "zerocheck": hex::encode(&seeds.zerocheck),
            "generic_degree": hex::encode(&seeds.generic_degree), "columns": hex::encode(&seeds.column_batching),
            "switch": hex::encode(&seeds.ring_switch), "quadratic": hex::encode(&seeds.quadratic),
            "virtual": w.seed_virtual.iter().map(hex::encode).collect::<Vec<_>>(),
            "claim": hex::encode(&w.seed_claim[0]), "batching": hex::encode(&w.seed_whir_batching),
            "initial": hex::encode(&w.seed_initial_sumcheck), "final": hex::encode(&w.seed_final_sumcheck),
        }
    });
    let mut data = vec![];
    data.extend(&w.cap);
    data.extend(elem_bytes(d.claimed_sum));
    for r in &d.round_polys {
        data.extend(elems_bytes(r));
    }
    data.extend(elems_bytes(&d.values));
    data.extend(elems_bytes(&d.tensor));
    for r in &d.rs_sumcheck {
        data.extend(elems_bytes(r));
    }
    data.extend(elem_bytes(d.final_eval));
    data.extend(elems_bytes(&w.initial_ood_answers));
    for r in &w.initial_sumcheck {
        data.extend(poly_bytes(r, wcfg.initial_folding_pow_bits));
    }
    data.extend(elems_bytes(&w.final_poly));
    data.extend(elem_bytes(w.final_pow_witness));
    for r in &w.final_sumcheck {
        data.extend(poly_bytes(r, 0));
    }
    for (row, path) in w.final_opening.rows.iter().zip(paths) {
        data.extend(elems_bytes(row));
        for sibling in path.siblings {
            data.extend(sibling);
        }
    }
    let samples: Vec<_> = run
        .log
        .iter()
        .filter_map(|op| match op {
            Op::Sample(b) => Some(*b),
            Op::Observe(_) => None,
        })
        .collect();
    let native = json!({"samples": hex::encode(samples), "queries": queries,
        "claimed": hex::encode(elem_bytes(verified.claimed)),
        "weights": hex::encode(elem_bytes(verified.weights)),
        "final_value": hex::encode(elem_bytes(verified.final_value))});
    std::fs::write(
        "build/native.json",
        serde_json::to_string_pretty(&native).unwrap() + "\n",
    )
    .unwrap();
    std::fs::write(
        "build/profile.json",
        serde_json::to_string_pretty(&profile).unwrap() + "\n",
    )
    .unwrap();
    assert_eq!(
        profile,
        serde_json::from_slice::<serde_json::Value>(
            &std::fs::read("fixtures/profile.json").unwrap()
        )
        .unwrap(),
        "unexpected proof profile"
    );
    std::fs::write("build/proof.bin", data).unwrap();
    std::fs::write(
        "build/native.postcard",
        postcard::to_allocvec(&run.proof).unwrap(),
    )
    .unwrap();
    eprintln!("GOAT and Plonky3 accepted. Queries {queries:?}");
}
