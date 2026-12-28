//! Both spends have one fixed SegWit input. An authorized candidate has exactly
//! one txid even if the external wallet produces a different valid signature.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use bitcoin::{
    absolute, ecdsa,
    hashes::Hash,
    secp256k1::{Message, Secp256k1},
    sighash::SighashCache,
    transaction, Amount, CompressedPublicKey, EcdsaSighashType, Psbt, ScriptBuf, Sequence, TxIn,
    TxOut, Witness,
};

pub(super) struct Plan {
    pub unsigned: Transaction,
    pub prev: TxOut,
    pub fee: u64,
    pub stage: &'static str,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Claim {
    pub key: String,
    pub amount_sat: u64,
    pub signature: String,
}

fn output(network: &str, recipient: &Registration, amount: u64) -> Result<TxOut> {
    Ok(TxOut {
        value: Amount::from_sat(amount),
        script_pubkey: destination(network, &recipient.address)?.script_pubkey(),
    })
}
fn transaction(point: OutPoint, outputs: Vec<TxOut>) -> Transaction {
    Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: point,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outputs,
    }
}
impl Grant {
    pub fn anchor(&self) -> Result<Plan> {
        let t = self.terms();
        let net = t.network();
        let root: [u8; 32] = hex::decode(&self.root)?.try_into().map_err(|_| "root")?;
        let outputs = vec![
            output(net, &t.customer, t.funded_sat - t.anchor_sat)?,
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::new_op_return(root),
            },
        ];
        Ok(Plan {
            unsigned: transaction(t.funding.parse()?, outputs),
            prev: output(net, &t.customer, t.funded_sat)?,
            fee: t.anchor_sat,
            stage: "anchor",
        })
    }
    pub fn settlement(&self, q: &Quote) -> Result<Plan> {
        let anchor = self.anchor()?;
        let t = self.terms();
        let mut outputs = Vec::new();
        for operator in &t.operators {
            outputs.push(output(
                t.network(),
                operator,
                q.payouts[&operator.identity.key],
            )?);
        }
        outputs.push(output(t.network(), &t.auditor, t.review_sat)?);
        if q.refund_sat > 0 {
            outputs.push(output(t.network(), &t.customer, q.refund_sat)?);
        }
        let prev = anchor.unsigned.output[0].clone();
        check(
            outputs.iter().map(|o| o.value.to_sat()).sum::<u64>() + t.settlement_sat
                == prev.value.to_sat(),
            "fee mismatch",
        )?;
        Ok(Plan {
            unsigned: transaction(OutPoint::new(anchor.unsigned.compute_txid(), 0), outputs),
            prev,
            fee: t.settlement_sat,
            stage: "settlement",
        })
    }
    pub fn claims(&self, q: &Quote, claims: &[Claim]) -> Result<()> {
        check(claims.len() == q.payouts.len(), "missing claims")?;
        let mut keys = BTreeSet::new();
        for c in claims {
            check(
                keys.insert(&c.key) && q.payouts.get(&c.key) == Some(&c.amount_sat),
                "duplicate or wrong amount",
            )?;
            verify(&c.key, "claim", &(&self.root, c.amount_sat), &c.signature)?;
        }
        Ok(())
    }
}
impl Plan {
    pub fn txid(&self) -> String {
        self.unsigned.compute_txid().to_string()
    }
    pub fn available(&self, node: &Node, t: &Terms) -> Result<Value> {
        node.unspent(
            self.unsigned.input[0].previous_output,
            self.prev.value.to_sat(),
            &t.customer.address,
            t.depth,
        )
    }
    pub fn psbt(&self) -> Result<Value> {
        let mut psbt = Psbt::from_unsigned_tx(self.unsigned.clone())?;
        psbt.inputs[0].witness_utxo = Some(self.prev.clone());
        psbt.inputs[0].sighash_type = Some(EcdsaSighashType::All.into());
        let outputs: Vec<_> = self
            .unsigned
            .output
            .iter()
            .map(|o| json!({"script":o.script_pubkey.to_hex_string(),"sat":o.value.to_sat()}))
            .collect();
        Ok(
            json!({"psbt":STANDARD.encode(psbt.serialize()),"stage":self.stage,"fee_sat":self.fee,
            "source":self.unsigned.input[0].previous_output.to_string(),"input_sat":self.prev.value.to_sat(),"outputs":outputs,
            "txid":self.txid(),"broadcast":false}),
        )
    }
    pub fn validate(&self, tx: &Transaction) -> Result<()> {
        check(tx.input.len() == 1, "unexpected input count")?;
        let mut template = tx.clone();
        template.input[0].witness.clear();
        check(
            template == self.unsigned,
            "wrong inputs, lock, sequence, fee, change or payout",
        )?;
        witness(tx, &self.prev)
    }
}
pub fn witness(tx: &Transaction, prev: &TxOut) -> Result<()> {
    let w = &tx.input[0].witness;
    check(w.len() == 2, "P2WPKH witness required")?;
    let pk = CompressedPublicKey::from_slice(&w[1])?;
    check(
        ScriptBuf::new_p2wpkh(&pk.wpubkey_hash()) == prev.script_pubkey,
        "wrong signer",
    )?;
    let sig = ecdsa::Signature::from_slice(&w[0])?;
    check(
        sig.sighash_type == EcdsaSighashType::All,
        "SIGHASH_ALL required",
    )?;
    let digest = SighashCache::new(tx).p2wpkh_signature_hash(
        0,
        &prev.script_pubkey,
        prev.value,
        sig.sighash_type,
    )?;
    Secp256k1::verification_only().verify_ecdsa(
        &Message::from_digest(digest.to_byte_array()),
        &sig.signature,
        &pk.0,
    )?;
    Ok(())
}
/// Optional BIP322 simple proof, restricted to a native compressed P2WPKH.
pub fn control(reg: &Registration, proof: &str) -> Result<()> {
    use bitcoin::hashes::sha256;
    let tag = sha256::Hash::hash(b"BIP0322-signed-message");
    let challenge = id("control", reg)?;
    let message = sha256::Hash::hash(
        &[
            tag.as_byte_array().as_slice(),
            tag.as_byte_array(),
            challenge.as_bytes(),
        ]
        .concat(),
    );
    let prev = output(&reg.identity.network, reg, 0)?;
    let mut spend = transaction(OutPoint::null(), vec![prev.clone()]);
    spend.version = transaction::Version(0);
    spend.input[0].sequence = Sequence::ZERO;
    spend.input[0].script_sig = bitcoin::script::Builder::new()
        .push_int(0)
        .push_slice(message.to_byte_array())
        .into_script();
    let mut sign = transaction(
        OutPoint::new(spend.compute_txid(), 0),
        vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: ScriptBuf::from_bytes(vec![0x6a]),
        }],
    );
    sign.version = transaction::Version(0);
    sign.input[0].sequence = Sequence::ZERO;
    check(proof.len() <= 512, "oversize proof")?;
    sign.input[0].witness =
        deserialize(&STANDARD.decode(proof.strip_prefix("smp").unwrap_or(proof))?)?;
    witness(&sign, &prev)
}
