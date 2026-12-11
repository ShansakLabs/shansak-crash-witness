'use strict';
// Private player evidence verifier: consumes the existing authenticated result
// JSON. Never upload an individual proof to a public watcher or repository.
const {ethers}=require('ethers');
const {bls12_381:bls}=require('@noble/curves/bls12-381');
const {trustConfig,verifyRound}=require('./verifyRound.cjs');
const math=require('./crashMath.cjs');
const abi=ethers.AbiCoder.defaultAbiCoder();
const fields=s=>s.split(',').map(f=>{const [type,name]=f.split(' ');return {name,type};});
const types=(name,s)=>({[name]:fields(s)});
const STATE=types('SharedGameState','address account,uint256 generation,uint256 balance,uint256 version,uint256 keeperEpoch,uint256 grantId,uint256 issuedAt,bytes32 evidenceHash');
const CERT=types('GameplayCertificate','address account,address wallet,address sessionKey,uint256 keeperEpoch,uint256 validFrom,uint256 validUntil,bytes32 salt');
const INTENT=types('DisputedGameIntent','address account,uint256 generation,uint256 version,uint256 keeperEpoch,uint256 certificateId,bytes32 previousStateDigest,bytes32 gameId,bytes32 rulesHash,bytes32 termsHash,uint256 stake,uint256 maxGrossPayout,bytes32 clientSeed,uint256 nonce,bytes32 clientCommitment,bytes32 serverCommitment,uint256 gameEpoch,uint256 issuedAt,uint256 expiresAt');
const ACCEPT=types('DisputedGameAcceptance','bytes32 intentDigest,bytes32 playerSignatureHash,uint256 acceptedAt');
const REQ=types('CrashCashoutRequest','bytes32 intentHash,bytes32 acceptanceHash,bytes32 roundHeaderHash,uint64 actionSeq,uint32 floorMultiplier');
const REC=types('CrashArrivalReceipt','bytes32 requestHash,uint64 receiptTimeMs,uint64 logSeq,bytes32 prevLogHash');
const OBS=types('CrashWitnessObservation','bytes32 intentHash,bytes32 acceptanceHash,bytes32 roundHeaderHash,uint64 observedAtMs,bytes32 receiptHash,uint64 logSeq,bytes32 logHash');
const TERMS='tuple(uint64 roundId,bytes32 rulesHash,bytes32 serverCommitment,uint64 drandRound,uint64 betCloseMs,uint64 flightStartMs,address timingSigner)';
const EVIDENCE='tuple(bytes signaturePoint,tuple(tuple(bytes32 intentHash,bytes32 acceptanceHash,bytes32 roundHeaderHash,uint64 actionSeq,uint32 floorMultiplier) request,bytes playerSignature,tuple(bytes32 requestHash,uint64 receiptTimeMs,uint64 logSeq,bytes32 prevLogHash) receipt,bytes timingSignature)[] manuals)';
const RESULT=ethers.id('CrashResult(bytes32 intentHash,bytes32 acceptanceHash,bytes32 headerHash,bytes32 evidenceHash,bytes32 serverSeed,bytes32 randomness,uint32 crashMultiplier,uint32 effectiveTarget,uint256 grossPayout,uint8 disposition)');
const eq=(a,b)=>typeof a==='string'&&typeof b==='string'&&a.toLowerCase()===b.toLowerCase();
function must(ok,msg){if(!ok)throw Error(msg);}
function uint(v,bits=256){must(typeof v==='string'&&/^(0|[1-9][0-9]{0,77})$/.test(v)&&BigInt(v)<(1n<<BigInt(bits)),'Invalid unsigned integer');return BigInt(v);}
function hex(v,n){must(typeof v==='string'&&ethers.isHexString(v,n),'Invalid hex field');return v;}
const digest=(d,t,v)=>ethers.TypedDataEncoder.hash(d,t,v);
function signed(d,t,v,s,k,label){must(eq(ethers.verifyTypedData(d,t,v,hex(s,65)),k),`Invalid ${label} signature`);}
function certCheck(domain,a,account,epoch){
 const cert=a.certificate;
 must(eq(cert.account,account)&&cert.keeperEpoch===epoch&&ethers.isAddress(cert.wallet)&&ethers.isAddress(cert.sessionKey)&&!eq(cert.wallet,cert.sessionKey)&&!eq(cert.wallet,ethers.ZeroAddress)&&!eq(cert.sessionKey,ethers.ZeroAddress)&&!eq(hex(cert.salt,32),ethers.ZeroHash),'Certificate scope mismatch');
 const from=uint(cert.validFrom),until=uint(cert.validUntil);must(until>from&&until-from<=2592000n,'Certificate lifetime mismatch');
 // Smart-wallet/EIP-1271/6492 proof validity requires historical chain state.
 // A 65-byte proof that does not recover the declared wallet is not certified offline.
 let walletProof='requires_historical_chain_validation';
 must(typeof a.walletSignature==='string'&&ethers.isHexString(a.walletSignature)&&ethers.dataLength(a.walletSignature)>0&&ethers.dataLength(a.walletSignature)<=8192,'Invalid wallet proof encoding');
 if(ethers.dataLength(a.walletSignature)===65){try{if(eq(ethers.verifyTypedData(domain,CERT,cert,a.walletSignature),cert.wallet))walletProof='matching_eoa_signature';}catch{}}
 return {cert,from,until,id:BigInt(digest(domain,CERT,cert)),walletProof};
}
function verifyPlayer(trust,p){
 const c=trustConfig(trust),domain=c.domain,sd={...domain,name:'ShansakShared',verifyingContract:c.channels};
 must(p&&['pending_ack','acknowledged'].includes(p.status),'Only normal resolved player evidence is supported');
 const x=p.originalIntent,o=p.outcome,s=p.message;must(x&&o&&s,'Missing player evidence');
 const h=x.header,i=x.message,a=x.acceptance.message,base=x.baseState;
 // A private resolved result can precede public round closure. This synthetic
 // transcript validates the same signed outcome, not public publication time.
 const rr={version:'shansak-crash-round-v1',header:h,headerHash:x.headerHash,headerSignature:x.headerSignature,status:'settled',reveal:{serverSeed:o.serverSeed,beacon:o.beacon,crashMultiplier:o.crashMultiplier,crashAtMs:o.crashAtMs}};
 const r=verifyRound(trust,rr),start=uint(h.flightStartMs,64),close=uint(h.betCloseMs,64),crashAt=uint(r.crashAtMs,64);
 must(p.eventId===h.roundId&&x.eventId===h.roundId&&p.roundId===x.roundId,'Export round mismatch');
 const cert=certCheck(sd,x.authority,i.account,i.keeperEpoch),key=cert.cert.sessionKey;
 must(!eq(key,c.keeper)&&!eq(key,c.timingSigner),'Invalid player signing identity');
 must(uint(i.certificateId)===cert.id&&eq(i.gameId,ethers.id('crash'))&&eq(i.rulesHash,c.rulesHash)&&eq(i.serverCommitment,h.serverCommitment),'Intent scope mismatch');
 const issued=uint(i.issuedAt),expires=uint(i.expiresAt),accepted=uint(a.acceptedAt);
 must(issued>=cert.from&&issued>=uint(base.issuedAt)&&expires>issued&&expires-issued<=600n&&expires<=cert.until&&accepted>=issued&&accepted<=expires&&accepted*1000n<close&&uint(i.nonce)<=0xffffffffn&&uint(i.gameEpoch)>0n,'Intent chronology mismatch');
 must(eq(i.account,base.account)&&i.generation===base.generation&&i.keeperEpoch===base.keeperEpoch&&uint(i.version)===uint(base.version)+1n&&eq(i.previousStateDigest,digest(sd,STATE,base)),'Previous state binding mismatch');
 const prior=x.baseProof;must(prior&&eq(digest(sd,STATE,prior.state),i.previousStateDigest),'Base proof mismatch');
 let priorWalletProof='opening_state_requires_chain_validation';
 if(uint(base.version)>0n){const pc=certCheck(sd,prior.authority,base.account,base.keeperEpoch);must(uint(base.grantId)===pc.id&&uint(base.issuedAt)>=pc.from&&uint(base.issuedAt)<=pc.until,'Prior certificate mismatch');signed(sd,STATE,base,prior.playerSignature,pc.cert.sessionKey,'prior player');signed(sd,STATE,base,prior.keeperSignature,c.keeper,'prior keeper');priorWalletProof=pc.walletProof;}
 else must(base.grantId==='0'&&eq(base.evidenceHash,ethers.ZeroHash)&&prior.playerSignature==='0x'&&prior.keeperSignature==='0x','Invalid opening state');
 const max=math.maxGrossPayout(i.stake,x.autoTarget),stake=uint(i.stake);
 must(i.maxGrossPayout===max&&stake<=uint(base.balance),'Wager bounds mismatch');
 const terms=abi.encode([TERMS,'bytes','uint128','uint32'],[h,x.headerSignature,i.stake,x.autoTarget]);
 must(eq(terms,x.terms)&&eq(ethers.keccak256(terms),i.termsHash),'Terms mismatch');
 const ih=digest(domain,INTENT,i),ah=digest(domain,ACCEPT,a),hd=r.headerHash;
 must(eq(ih,x.intentDigest)&&eq(ih,a.intentDigest)&&eq(a.playerSignatureHash,ethers.keccak256(hex(x.intentSignature,65))),'Acceptance binding mismatch');
 signed(domain,INTENT,i,x.intentSignature,key,'intent');signed(domain,ACCEPT,a,x.acceptance.signature,c.keeper,'acceptance');
 must(eq(ethers.keccak256(hex(o.clientSecret,32)),i.clientCommitment),'Client commitment mismatch');
 function manual(m){const q=m.request,b=m.receipt;
  must(eq(q.intentHash,ih)&&eq(q.acceptanceHash,ah)&&eq(q.roundHeaderHash,hd)&&q.actionSeq==='1'&&Number.isInteger(q.floorMultiplier)&&q.floorMultiplier>=101&&q.floorMultiplier<=10000000,'Manual request mismatch');
  const t=uint(b.receiptTimeMs,64),seq=uint(b.logSeq,64);must(t>=start&&t<=start+194883n&&seq>0n,'Manual receipt time/sequence mismatch');
  must(eq(b.requestHash,digest(domain,REQ,q)),'Manual request hash mismatch');
  signed(domain,REQ,q,m.playerSignature,key,'manual player');signed(domain,REC,b,m.timingSignature,c.timingSigner,'manual timing');
  const ms=Number(t-start>191883n?191883n:t-start);must(math.multiplierAtMs(ms)>=q.floorMultiplier,'Manual floor mismatch');
  return {ms,floor:q.floorMultiplier,hash:digest(domain,REC,b),t,seq};
 }
 must(Array.isArray(o.manuals)&&o.manuals.length<=2,'Too many manual receipts');
 const mm=o.manuals.map(manual),obs=o.observation,obsTime=uint(obs.observedAtMs,64),obsSeq=uint(obs.logSeq,64);
 must(obsTime>crashAt&&o.observedAtMs===obs.observedAtMs,'Observation has not closed crash boundary');
 if(obs.evidence===null){must(eq(obs.receiptHash,ethers.ZeroHash)&&mm.length===0,'Unexpected manual evidence without observed receipt');}
 else {const m=manual(obs.evidence);must(eq(m.hash,obs.receiptHash)&&m.seq<=obsSeq&&m.t<=obsTime&&mm.length>0&&eq(mm[0].hash,m.hash),'Observation receipt mismatch');}
 signed(domain,OBS,{intentHash:ih,acceptanceHash:ah,roundHeaderHash:hd,observedAtMs:obs.observedAtMs,receiptHash:obs.receiptHash,logSeq:obs.logSeq,logHash:obs.logHash},obs.observationSignature,c.timingSigner,'observation');
 must(mm.length!==2||!eq(mm[0].hash,mm[1].hash),'Duplicate receipt is not equivocation');
 const disposition=mm.length===2?3:0;
 const settled=disposition===3?{effectiveTarget:x.autoTarget,payoutWei:max}:math.settle(i.stake,x.autoTarget,r.crashMultiplier,mm[0]?.ms,mm[0]?.floor);
 const pt=bls.G1.ProjectivePoint.fromHex(ethers.getBytes(o.beacon.signature)).toAffine(),pad=n=>n.toString(16).padStart(128,'0');
 const signaturePoint='0x'+pad(pt.x)+pad(pt.y);must(eq(signaturePoint,o.beacon.signaturePoint),'Beacon point mismatch');
 const evidence=abi.encode([EVIDENCE],[{signaturePoint,manuals:o.manuals}]);
 const resultHash=ethers.keccak256(abi.encode(['bytes32','bytes32','bytes32','bytes32','bytes32','bytes32','bytes32','uint32','uint32','uint256','uint8'],[RESULT,ih,ah,hd,ethers.keccak256(evidence),o.serverSeed,o.beacon.randomness,r.crashMultiplier,settled.effectiveTarget,settled.payoutWei,disposition]));
 must(eq(o.intentHash,ih)&&eq(o.acceptanceHash,ah)&&eq(o.headerHash,hd)&&eq(o.evidence,evidence)&&eq(o.resultHash,resultHash)&&eq(o.evidenceHash,resultHash)&&o.priority===mm.length+1&&o.disposition===disposition&&o.effectiveTarget===settled.effectiveTarget&&o.grossPayoutWei===settled.payoutWei&&o.payoutWei===settled.payoutWei&&o.wagerWei===i.stake,'Settlement evidence or payout mismatch');
 must(eq(s.account,i.account)&&s.generation===i.generation&&s.version===i.version&&s.keeperEpoch===i.keeperEpoch&&s.grantId===i.certificateId&&s.issuedAt===a.acceptedAt&&eq(s.evidenceHash,resultHash)&&uint(s.balance)===uint(base.balance)-stake+uint(settled.payoutWei),'Financial state mismatch');
 signed(sd,STATE,s,p.keeperSignature,c.keeper,'state keeper');
 if(p.status==='acknowledged')signed(sd,STATE,s,p.userStateSignature,key,'state player');else must(p.userStateSignature===null,'Unexpected pending ACK signature');
 return {verified:'signed_normal_settlement',roundId:r.roundId,intentHash:ih,resultHash,crashMultiplier:r.crashMultiplier,effectiveTarget:settled.effectiveTarget,grossPayoutWei:settled.payoutWei,stateBalanceWei:s.balance,acknowledged:p.status==='acknowledged',walletProof:cert.walletProof,priorWalletProof,limitations:['Historical chain collateral, registry, grant validity and smart-wallet authority are not independently established offline.','Signed Witness observation does not establish independent network-arrival time, journal completeness or publication chronology.','Terminal on-chain disputes and timeouts require separate chain evidence.']};
}
module.exports={verifyPlayer};
if(require.main===module){try{const fs=require('node:fs');const [t,p]=process.argv.slice(2);must(t&&p,'Usage: node verifyPlayer.cjs TRUST.json PRIVATE_RESULT.json');const read=f=>{must(fs.statSync(f).size<=262144,'Oversized JSON input');return JSON.parse(fs.readFileSync(f,'utf8'));};console.log(JSON.stringify(verifyPlayer(read(t),read(p)),null,2));}catch(e){console.error('Verification failed:',e.message);process.exitCode=1;}}
