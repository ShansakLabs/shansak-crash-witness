'use strict';
// Standalone verifier. No private backend modules, native addon, DB, RPC or keys.
const { ethers } = require('ethers');
const { bls12_381: bls } = require('@noble/curves/bls12-381');
const { createHash } = require('node:crypto');
const math = require('./crashMath.cjs');
const sha = bytes => createHash('sha256').update(bytes).digest();
const eq = (a,b) => typeof a==='string' && typeof b==='string' && a.toLowerCase()===b.toLowerCase();
function must(ok,msg){if(!ok)throw Error(msg);}
function hex(v,n){must(typeof v==='string'&&ethers.isHexString(v,n),'Invalid hex field');return v.toLowerCase();}
function u64(v){must(typeof v==='string'&&/^(0|[1-9][0-9]{0,19})$/.test(v)&&BigInt(v)<=0xffffffffffffffffn,'Invalid uint64');return BigInt(v);}
function address(v){must(typeof v==='string'&&ethers.isAddress(v)&&!eq(v,ethers.ZeroAddress),'Invalid address');return ethers.getAddress(v);}
const HEADER_TYPES={CrashRoundHeader:[{name:'roundId',type:'uint64'},{name:'rulesHash',type:'bytes32'},{name:'serverCommitment',type:'bytes32'},{name:'drandRound',type:'uint64'},{name:'betCloseMs',type:'uint64'},{name:'flightStartMs',type:'uint64'},{name:'timingSigner',type:'address'}]};
const HEAD_TYPES={CrashWitnessHead:[{name:'logSeq',type:'uint64'},{name:'logHash',type:'bytes32'}]};
// The trust file must be independently pinned by the observer. A signature
// checked only against a key downloaded alongside it is not an identity proof.
function trustConfig(t){
 must(t&&t.version==='shansak-crash-trust-v1','Unsupported trust version');
 const d=t.domain,p=t.profile;must(d&&p&&d.name==='ShansakGameDispute'&&d.version==='1'&&[421614,42161].includes(d.chainId),'Unsupported domain');
 const domain={name:d.name,version:d.version,chainId:d.chainId,verifyingContract:address(d.verifyingContract)};
 const keeper=address(t.keeper),timingSigner=address(t.timingSigner);must(!eq(keeper,timingSigner),'Shared keeper/timing signer');
 const profile={chainHash:hex(p.chainHash,32),publicKey:hex(p.publicKey,96),scheme:p.scheme,genesisTime:u64(p.genesisTime),periodSeconds:u64(p.periodSeconds),admissionBufferMs:u64(p.admissionBufferMs),launchBufferMs:u64(p.launchBufferMs)};
 must(profile.scheme==='bls-unchained-g1-rfc9380'&&profile.periodSeconds===3n&&profile.genesisTime>0n&&profile.admissionBufferMs>0n&&profile.launchBufferMs>0n,'Unsupported Quicknet rules');
 const rulesHash=ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(['bytes32','bytes32','bytes32','bytes32','uint64','uint64','uint64','uint64'],[ethers.id(math.RULES_DESCRIPTOR),profile.chainHash,ethers.keccak256(profile.publicKey),ethers.id(profile.scheme),profile.genesisTime,profile.periodSeconds,profile.admissionBufferMs,profile.launchBufferMs]));
 must(eq(rulesHash,hex(t.rulesHash,32)),'Rules hash mismatch');
 return {domain,profile,rulesHash,keeper,timingSigner,verifier:address(t.verifier),channels:address(t.channels)};
}
function verifyHeader(c,r){
 must(r&&r.version==='shansak-crash-round-v1'&&['announced','sealed','beacon_ready','missed_launch','settled'].includes(r.status),'Unsupported proof version or status');
 const h=r.header;must(h&&typeof h==='object','Invalid round header');
 const round=u64(h.roundId),drandRound=u64(h.drandRound),close=u64(h.betCloseMs),start=u64(h.flightStartMs);
 must(round>0n&&round===drandRound&&eq(hex(h.rulesHash,32),c.rulesHash)&&eq(address(h.timingSigner),c.timingSigner),'Wrong round or signing rules');
 hex(h.serverCommitment,32);
 const release=(c.profile.genesisTime+(round-1n)*c.profile.periodSeconds)*1000n;
 must(close===release-c.profile.admissionBufferMs&&start===release+c.profile.launchBufferMs&&start+191883n<=0xffffffffffffffffn,'Wrong committed schedule');
 const digest=ethers.TypedDataEncoder.hash(c.domain,HEADER_TYPES,h);
 must(eq(digest,hex(r.headerHash,32))&&eq(ethers.verifyTypedData(c.domain,HEADER_TYPES,h,hex(r.headerSignature,65)),c.keeper),'Invalid keeper header signature');
 return {round,release,close,start,digest};
}
function verifyBeacon(c,round,b){
 must(b&&u64(b.round)===round,'Wrong beacon round');
 const signature=hex(b.signature,48),randomness=hex(b.randomness,32);
 must(eq(ethers.hexlify(sha(ethers.getBytes(signature))),randomness),'Beacon randomness mismatch');
 const S=bls.G1.ProjectivePoint.fromHex(ethers.getBytes(signature)),P=bls.G2.ProjectivePoint.fromHex(ethers.getBytes(c.profile.publicKey));
 must(!S.equals(bls.G1.ProjectivePoint.ZERO)&&!P.equals(bls.G2.ProjectivePoint.ZERO)&&eq(ethers.hexlify(S.toRawBytes(true)),signature),'Invalid beacon point');
 const n=Buffer.alloc(8);n.writeBigUInt64BE(round);
 const H=bls.G1.ProjectivePoint.fromAffine(bls.G1.hashToCurve(sha(n),{DST:'BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_'}).toAffine());
 const F=bls.fields.Fp12;must(F.eql(F.mul(bls.pairing(S,bls.G2.ProjectivePoint.BASE),bls.pairing(H,P.negate())),F.ONE),'Invalid beacon signature');
 return randomness;
}
function verifyRound(trust,proof){
 const c=trustConfig(trust),h=verifyHeader(c,proof);
 if(proof.reveal===null)return {roundId:String(h.round),headerHash:h.digest,verified:'commitment_only',betCloseMs:String(h.close),beaconReleaseMs:String(h.release),flightStartMs:String(h.start)};
 const r=proof.reveal;must(r&&proof.status==='settled','Reveal outside settled export');
 const seed=hex(r.serverSeed,32);must(eq(ethers.keccak256(seed),proof.header.serverCommitment),'Server seed commitment mismatch');
 const randomness=verifyBeacon(c,h.round,r.beacon);
 const crash=math.deriveCrash(seed,h.digest,randomness),at=h.start+BigInt(math.crossingMs(crash));
 must(r.crashMultiplier===crash&&u64(r.crashAtMs)===at,'Crash outcome or time mismatch');
 return {roundId:String(h.round),headerHash:h.digest,verified:'shared_outcome',crashMultiplier:crash,crashAtMs:String(at),betCloseMs:String(h.close),beaconReleaseMs:String(h.release),flightStartMs:String(h.start)};
}
function verifyHead(trust,head){const c=trustConfig(trust),logSeq=u64(head.logSeq),logHash=hex(head.logHash,32);must(eq(ethers.verifyTypedData(c.domain,HEAD_TYPES,{logSeq,logHash},hex(head.headSignature,65)),c.timingSigner),'Invalid Witness head signature');return {logSeq:String(logSeq),logHash};}
module.exports={trustConfig,verifyRound,verifyHead,HEADER_TYPES,HEAD_TYPES};
if(require.main===module){try{const fs=require('node:fs');const [trustFile,proofFile]=process.argv.slice(2);must(trustFile&&proofFile,'Usage: node verifyRound.cjs TRUST.json ROUND.json');const read=f=>{must(fs.statSync(f).size<=65536,'Oversized JSON input');return JSON.parse(fs.readFileSync(f,'utf8'));};console.log(JSON.stringify(verifyRound(read(trustFile),read(proofFile)),null,2));}catch(e){console.error('Verification failed:',e.message);process.exitCode=1;}}
