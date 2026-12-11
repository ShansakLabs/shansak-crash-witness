//! EIP-712 encoding shared with CrashModuleV1. The admission attestation is
//! local-service authorization only; it is not an on-chain financial proof.
use secp256k1::{
    ecdsa::{RecoverableSignature, RecoveryId},
    Message, PublicKey, Secp256k1, SecretKey,
};
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

pub type Hash = [u8; 32];
pub type Address = [u8; 20];
pub type Result<T> = std::result::Result<T, String>;
pub fn hash(data: impl AsRef<[u8]>) -> Hash {
    Keccak256::digest(data.as_ref()).into()
}
pub fn hexstr(data: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(data))
}
pub fn parse<const N: usize>(s: &str) -> Result<[u8; N]> {
    let mut b = [0; N];
    hex::decode_to_slice(s.strip_prefix("0x").unwrap_or(s), &mut b)
        .map_err(|_| format!("expected {N}-byte hex"))?;
    Ok(b)
}
pub fn word(n: u64) -> Hash {
    let mut b = [0; 32];
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}
pub fn addr(a: Address) -> Hash {
    let mut b = [0; 32];
    b[12..].copy_from_slice(&a);
    b
}
pub fn struct_hash(ty: &str, words: &[Hash]) -> Hash {
    let mut h = Keccak256::new();
    h.update(hash(ty));
    for w in words {
        h.update(w);
    }
    h.finalize().into()
}
pub fn typed(domain: Hash, body: Hash) -> Hash {
    let mut h = Keccak256::new();
    h.update([0x19, 1]);
    h.update(domain);
    h.update(body);
    h.finalize().into()
}
pub fn domain(chain: u64, dispute: Address) -> Hash {
    struct_hash(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        &[
            hash("ShansakGameDispute"),
            hash("1"),
            word(chain),
            addr(dispute),
        ],
    )
}
pub fn address(pk: &PublicKey) -> Address {
    hash(&pk.serialize_uncompressed()[1..])[12..]
        .try_into()
        .unwrap()
}
pub fn signer(sk: &SecretKey) -> Address {
    address(&PublicKey::from_secret_key(&Secp256k1::new(), sk))
}
pub fn sign(sk: &SecretKey, digest: Hash) -> String {
    let sig = Secp256k1::new().sign_ecdsa_recoverable(&Message::from_digest(digest), sk);
    let (id, raw) = sig.serialize_compact();
    let mut b = [0; 65];
    b[..64].copy_from_slice(&raw);
    b[64] = 27 + id.to_i32() as u8;
    hexstr(b)
}
pub fn recover(digest: Hash, signature: &str) -> Result<Address> {
    let b = parse::<65>(signature)?;
    if !matches!(b[64], 27 | 28) {
        return Err("invalid recovery id".into());
    }
    let id = RecoveryId::from_i32((b[64] - 27) as i32).map_err(|e| e.to_string())?;
    let sig = RecoverableSignature::from_compact(&b[..64], id).map_err(|e| e.to_string())?;
    let std = sig.to_standard();
    let mut normalized = std;
    normalized.normalize_s();
    if normalized != std {
        return Err("non-canonical high-s signature".into());
    }
    let key = Secp256k1::new()
        .recover_ecdsa(&Message::from_digest(digest), &sig)
        .map_err(|e| e.to_string())?;
    Ok(address(&key))
}

// JSON integers here are u64 numbers; the gateway must reject values outside
// JavaScript's safe integer range before conversion from bigint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Header {
    pub round_id: u64,
    pub rules_hash: String,
    pub server_commitment: String,
    pub drand_round: u64,
    pub bet_close_ms: u64,
    pub flight_start_ms: u64,
    pub timing_signer: String,
}
impl Header {
    pub fn digest(&self, d: Hash) -> Result<Hash> {
        Ok(typed(d, struct_hash("CrashRoundHeader(uint64 roundId,bytes32 rulesHash,bytes32 serverCommitment,uint64 drandRound,uint64 betCloseMs,uint64 flightStartMs,address timingSigner)", &[word(self.round_id),parse(&self.rules_hash)?,parse(&self.server_commitment)?,word(self.drand_round),word(self.bet_close_ms),word(self.flight_start_ms),addr(parse(&self.timing_signer)?)])))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Admission {
    pub header: Header,
    pub header_signature: String,
    pub intent_hash: String,
    pub acceptance_hash: String,
    pub player_key: String,
    pub admission_signature: String,
}
impl Admission {
    pub fn digest(&self, d: Hash) -> Result<Hash> {
        Ok(typed(d,struct_hash("CrashWitnessAdmission(bytes32 intentHash,bytes32 acceptanceHash,bytes32 roundHeaderHash,address playerKey)", &[parse(&self.intent_hash)?,parse(&self.acceptance_hash)?,self.header.digest(d)?,addr(parse(&self.player_key)?)])))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Request {
    pub intent_hash: String,
    pub acceptance_hash: String,
    pub round_header_hash: String,
    pub action_seq: u64,
    pub floor_multiplier: u32,
}
impl Request {
    pub fn digest(&self, d: Hash) -> Result<Hash> {
        Ok(typed(d,struct_hash("CrashCashoutRequest(bytes32 intentHash,bytes32 acceptanceHash,bytes32 roundHeaderHash,uint64 actionSeq,uint32 floorMultiplier)",&[parse(&self.intent_hash)?,parse(&self.acceptance_hash)?,parse(&self.round_header_hash)?,word(self.action_seq),word(self.floor_multiplier as u64)])))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Receipt {
    pub request_hash: String,
    pub receipt_time_ms: u64,
    pub log_seq: u64,
    pub prev_log_hash: String,
}
impl Receipt {
    pub fn digest(&self, d: Hash, reason: Option<u8>) -> Result<Hash> {
        let mut words = vec![
            parse(&self.request_hash)?,
            word(self.receipt_time_ms),
            word(self.log_seq),
            parse(&self.prev_log_hash)?,
        ];
        let ty = if let Some(r) = reason {
            words.push(word(r as u64));
            "CrashRejectionReceipt(bytes32 requestHash,uint64 receiptTimeMs,uint64 logSeq,bytes32 prevLogHash,uint8 reasonCode)"
        } else {
            "CrashArrivalReceipt(bytes32 requestHash,uint64 receiptTimeMs,uint64 logSeq,bytes32 prevLogHash)"
        };
        Ok(typed(d, struct_hash(ty, &words)))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedReceipt {
    pub request: Request,
    pub player_signature: String,
    pub receipt: Receipt,
    pub timing_signature: String,
    pub reason_code: Option<u8>,
}
