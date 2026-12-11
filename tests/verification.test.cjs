'use strict';
// All signing keys here are deliberately public synthetic fixtures. Never use them in a service.
const {test}=require('node:test');
const assert=require('node:assert/strict');
const {ethers}=require('ethers');
const {bls12_381:bls}=require('@noble/curves/bls12-381');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {createServer}=require('node:http');
const {execFile}=require('node:child_process');
const {promisify}=require('node:util');
const math=require('../transparency/crashMath.cjs');
const {verifyRound,verifyHead,HEADER_TYPES,HEAD_TYPES}=require('../transparency/verifyRound.cjs');
const {verifyPlayer}=require('../transparency/verifyPlayer.cjs');
const watcher=require('../transparency/roundWatcher.cjs');
const abi=ethers.AbiCoder.defaultAbiCoder();
const addr=s=>'0x'+s.repeat(20), wallet=s=>new ethers.Wallet('0x'+s.repeat(32));
const keeper=wallet('11'),player=wallet('22'),timing=wallet('33'),owner=wallet('aa');
const profile={chainHash:'0x52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971',publicKey:'0x83cf0f2896adee7eb8b5f01fcad3912212c437e0073e911fb90022d3e760183c8c4b450b6a0a6c3ac6a5776a2d1064510d1fec758c921cc22b0e17e63aaf4bcb5ed66304de9cf809bd274ca73bab4af5a6e9c76a4bc09e76eae8991ef5ece45a',scheme:'bls-unchained-g1-rfc9380',genesisTime:'1692803367',periodSeconds:'3',admissionBufferMs:'1500',launchBufferMs:'2500'};
const rulesHash=ethers.keccak256(abi.encode(['bytes32','bytes32','bytes32','bytes32','uint64','uint64','uint64','uint64'],[ethers.id(math.RULES_DESCRIPTOR),profile.chainHash,ethers.keccak256(profile.publicKey),ethers.id(profile.scheme),profile.genesisTime,profile.periodSeconds,profile.admissionBufferMs,profile.launchBufferMs]));
const domain={name:'ShansakGameDispute',version:'1',chainId:421614,verifyingContract:addr('44')};
const trust={version:'shansak-crash-trust-v1',domain,profile,rulesHash,keeper:keeper.address,timingSigner:timing.address,verifier:addr('66'),channels:addr('55')};
const beacon={round:'34721976',randomness:'0x282694273dd4d5f631c653a9d27b9ed6132667754d869ac4bf6067a862047d47',signature:'0xaebb04bf046b79b17929bbcdd5dc76f170532565f1988746733f5bd20ed7c3477b00bf395cb423c7306414dfa9f7fdcf'};
const hash=(d,t,v)=>ethers.TypedDataEncoder.hash(d,t,v);
const types=(name,s)=>({[name]:s.split(',').map(f=>{const [type,name]=f.split(' ');return {name,type};})});
async function record(alt=false){
 const release=(BigInt(profile.genesisTime)+(BigInt(beacon.round)-1n)*3n)*1000n;
 for(let n=0;n<1000;n++){
  const serverSeed=ethers.id(`standalone synthetic seed ${alt?'alt':'base'} ${n}`);
  const header={roundId:beacon.round,drandRound:beacon.round,rulesHash,serverCommitment:ethers.keccak256(serverSeed),betCloseMs:String(release-1500n),flightStartMs:String(release+2500n),timingSigner:timing.address};
  const headerHash=hash(domain,HEADER_TYPES,header),crashMultiplier=math.deriveCrash(serverSeed,headerHash,beacon.randomness);
  if(crashMultiplier<=400||crashMultiplier>10000)continue;
  return {version:'shansak-crash-round-v1',header,headerHash,headerSignature:await keeper.signTypedData(domain,HEADER_TYPES,header),status:'settled',reveal:{serverSeed,beacon:{...beacon},crashMultiplier,crashAtMs:String(BigInt(header.flightStartMs)+BigInt(math.crossingMs(crashMultiplier)))}};
 }throw Error('No synthetic seed found');
}
const commitment=p=>({...p,status:'announced',reveal:null});
async function head(label){const h={logSeq:'1',logHash:ethers.id(label)};return {...h,headSignature:await timing.signTypedData(domain,HEAD_TYPES,h)};}
test('canonical historical Quicknet proof, commitment, tamper rejection',async()=>{
 const p=await record();assert.equal(verifyRound(trust,p).verified,'shared_outcome');assert.equal(verifyRound(trust,commitment(p)).verified,'commitment_only');
 assert.throws(()=>verifyRound({...trust,keeper:addr('77')},p),/header signature/);
 assert.throws(()=>verifyRound(trust,{...p,reveal:{...p.reveal,serverSeed:ethers.id('bad')}}),/commitment/);
 assert.throws(()=>verifyRound(trust,{...p,reveal:{...p.reveal,crashMultiplier:p.reveal.crashMultiplier+1}}),/outcome/);
 assert.throws(()=>verifyRound(trust,{...p,reveal:{...p.reveal,beacon:{...beacon,round:'34721977'}}}),/beacon round/);
 assert.throws(()=>verifyRound(trust,{...p,reveal:{...p.reveal,beacon:{...beacon,randomness:ethers.ZeroHash}}}),/randomness/);
 const s=watcher.init(trust);watcher.observeRound(s,trust,commitment(p),Number(p.header.betCloseMs)-1);watcher.observeRound(s,trust,p,Number(p.reveal.crashAtMs)+1);assert.equal(s.rounds[p.header.roundId].firstSeenPhase,'before_bet_close');
 const a=await record(true);assert.throws(()=>watcher.observeRound(s,trust,commitment(a)),/Conflicting round commitment/);
});
test('watcher CLI checkpoint persists across invocations and preserves fork alert',async()=>{
 const p=await record();let proof=commitment(p),h=await head('synthetic head A');const dir=fs.mkdtempSync(path.join(os.tmpdir(),'standalone-watch-'));
 const tf=path.join(dir,'trust.json'),sf=path.join(dir,'state.json');fs.writeFileSync(tf,JSON.stringify(trust),{mode:0o600});
 const server=createServer((req,res)=>{const u=new URL(req.url,'http://127.0.0.1');res.setHeader('content-type','application/json');const v=u.pathname==='/rounds'?{rounds:u.searchParams.get('after')==='0'?[proof]:[],hasMore:false}:u.pathname==='/head'?h:proof;res.end(JSON.stringify(v));});
 try{await new Promise(r=>server.listen(0,'127.0.0.1',r));const run=()=>promisify(execFile)(process.execPath,[path.resolve(__dirname,'../transparency/roundWatcher.cjs'),`http://127.0.0.1:${server.address().port}`,tf,sf],{timeout:15000,maxBuffer:65536});
 await run();const first=JSON.parse(fs.readFileSync(sf,'utf8'));assert.equal(first.cursor,p.header.roundId);proof=p;await run();const second=JSON.parse(fs.readFileSync(sf,'utf8'));assert.equal(second.rounds[p.header.roundId].firstSeenMs,first.rounds[p.header.roundId].firstSeenMs);assert.equal(second.rounds[p.header.roundId].result.verified,'shared_outcome');h=await head('synthetic fork');assert.equal(verifyHead(trust,h).logSeq,'1');await assert.rejects(run(),/Conflicting Witness heads/);assert.equal(JSON.parse(fs.readFileSync(sf,'utf8')).alerts.length,1);
 }finally{await new Promise(r=>server.close(r));fs.rmSync(dir,{recursive:true,force:true});}
});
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
async function playerProof(mode){
 const p=await record(),h=p.header,r=p.reveal,sd={...domain,name:'ShansakShared',verifyingContract:trust.channels};
 const at=BigInt(h.betCloseMs)/1000n-2n,stake='2500000000000000',balance='20000000000000000000',account=addr('ab'),autoTarget=400;
 const certificate={account,wallet:owner.address,sessionKey:player.address,keeperEpoch:'1',validFrom:String(at-20n),validUntil:String(at+3600n),salt:ethers.id('synthetic cert')};
 const authority={certificate,walletSignature:await owner.signTypedData(sd,CERT,certificate)},certificateId=String(BigInt(hash(sd,CERT,certificate)));
 const baseState={account,generation:'1',balance,version:'0',keeperEpoch:'1',grantId:'0',issuedAt:String(at-30n),evidenceHash:ethers.ZeroHash};
 const baseProof={state:baseState,authority,playerSignature:'0x',keeperSignature:'0x'};
 const terms=abi.encode([TERMS,'bytes','uint128','uint32'],[h,p.headerSignature,stake,autoTarget]),clientSecret=ethers.id('synthetic secret'),maxGrossPayout='10000000000000000';
 const message={account,generation:'1',version:'1',keeperEpoch:'1',certificateId,previousStateDigest:hash(sd,STATE,baseState),gameId:ethers.id('crash'),rulesHash,termsHash:ethers.keccak256(terms),stake,maxGrossPayout,clientSeed:ethers.id('synthetic client'),nonce:'1',clientCommitment:ethers.keccak256(clientSecret),serverCommitment:h.serverCommitment,gameEpoch:'1',issuedAt:String(at),expiresAt:String(at+1n)};
 const intentHash=hash(domain,INTENT,message),intentSignature=await player.signTypedData(domain,INTENT,message),am={intentDigest:intentHash,playerSignatureHash:ethers.keccak256(intentSignature),acceptedAt:String(at)},acceptance={message:am,signature:await keeper.signTypedData(domain,ACCEPT,am)},acceptanceHash=hash(domain,ACCEPT,am),headerHash=p.headerHash;
 const manuals=[];async function receipt(ms,seq,floor){const request={intentHash,acceptanceHash,roundHeaderHash:headerHash,actionSeq:'1',floorMultiplier:floor},receipt={requestHash:hash(domain,REQ,request),receiptTimeMs:String(BigInt(h.flightStartMs)+BigInt(ms)),logSeq:String(seq),prevLogHash:ethers.id('synthetic prev '+seq)};return {request,playerSignature:await player.signTypedData(domain,REQ,request),receipt,timingSignature:await timing.signTypedData(domain,REC,receipt)};}
 if(mode!=='auto')manuals.push(await receipt(11553,3,200));if(mode==='conflict')manuals.push(await receipt(11554,4,201-1));
 const observedAtMs=String(BigInt(r.crashAtMs)+1n),logSeq='5',logHash=ethers.id('synthetic durable head'),receiptHash=manuals.length?hash(domain,REC,manuals[0].receipt):ethers.ZeroHash;
 const om={intentHash,acceptanceHash,roundHeaderHash:headerHash,observedAtMs,receiptHash,logSeq,logHash};
 const observation={observedAtMs,receiptHash,logSeq,logHash,evidence:manuals[0]??null,observationSignature:await timing.signTypedData(domain,OBS,om)};
 const pt=bls.G1.ProjectivePoint.fromHex(ethers.getBytes(beacon.signature)).toAffine(),pad=n=>n.toString(16).padStart(128,'0'),signaturePoint='0x'+pad(pt.x)+pad(pt.y);
 const evidence=abi.encode([EVIDENCE],[{signaturePoint,manuals}]);const disposition=mode==='conflict'?3:0,effectiveTarget=mode==='manual'?200:400,grossPayoutWei=mode==='manual'?'5000000000000000':maxGrossPayout;
 const resultHash=ethers.keccak256(abi.encode(['bytes32','bytes32','bytes32','bytes32','bytes32','bytes32','bytes32','uint32','uint32','uint256','uint8'],[RESULT,intentHash,acceptanceHash,headerHash,ethers.keccak256(evidence),r.serverSeed,beacon.randomness,r.crashMultiplier,effectiveTarget,grossPayoutWei,disposition]));
 const state={account,generation:'1',balance:String(BigInt(balance)-BigInt(stake)+BigInt(grossPayoutWei)),version:'1',keeperEpoch:'1',grantId:certificateId,issuedAt:String(at),evidenceHash:resultHash};
 return {status:'acknowledged',eventId:h.roundId,roundId:'synthetic-round',originalIntent:{eventId:h.roundId,roundId:'synthetic-round',header:h,headerHash,headerSignature:p.headerSignature,message,authority,baseState,baseProof,autoTarget,terms,intentDigest:intentHash,intentSignature,acceptance},outcome:{...r,beacon:{...beacon,signaturePoint},clientSecret,manuals,observation,observedAtMs,intentHash,acceptanceHash,headerHash,evidence,resultHash,evidenceHash:resultHash,priority:manuals.length+1,disposition,effectiveTarget,grossPayoutWei,payoutWei:grossPayoutWei,wagerWei:stake},message:state,keeperSignature:await keeper.signTypedData(sd,STATE,state),userStateSignature:await player.signTypedData(sd,STATE,state)};
}
test('standalone individual proof: auto, manual, conflict, ACK and tampering',async()=>{
 for(const mode of ['auto','manual','conflict']){const p=await playerProof(mode);const v=verifyPlayer(trust,p);assert.equal(v.grossPayoutWei,mode==='manual'?'5000000000000000':'10000000000000000');assert.equal(v.acknowledged,true);assert.equal(verifyPlayer(trust,{...p,status:'pending_ack',userStateSignature:null}).acknowledged,false);assert.throws(()=>verifyPlayer(trust,{...p,message:{...p.message,balance:'0'}}),/Financial state mismatch/);}
});
