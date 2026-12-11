// Latency-only benchmark using the same real signed requests as smoke.mjs.
// Requires an opt-in latency-profile build. No changes to settlement or journal durability.
// Uses disposable fixture keys and an isolated temporary journal/socket.
import { createRequire } from 'node:module';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { createConnection } from 'node:net';
import assert from 'node:assert/strict';
import { setTimeout as sleep } from 'node:timers/promises';
import { once } from 'node:events';
const require = createRequire(import.meta.url);
const { ethers } = require('ethers');
const dir = mkdtempSync(join(tmpdir(), 'shansak-witness-'));
const socket = join(dir, 'w.sock');
const binary = resolve(process.env.WITNESS_BINARY || 'target/latency-profile/release/shansak-crash-witness');
const count = Number(process.env.WITNESS_TEST_COUNT || 500);
const batch = Number(process.env.WITNESS_TEST_BATCH || 1);
assert(Number.isInteger(count) && count >= 2 && count <= 500);
assert(Number.isInteger(batch) && batch >= 1 && batch <= count);
const keeper = new ethers.Wallet('0x' + '11'.repeat(32));
const player = new ethers.Wallet('0x' + '22'.repeat(32));
const timing = new ethers.Wallet('0x' + '33'.repeat(32));
const domain = { name:'ShansakGameDispute', version:'1', chainId:421614, verifyingContract:'0x'+'44'.repeat(20) };
const fields = s => s.split(',').map(f => {const [type,name]=f.split(' ');return {type,name};});
const HT={CrashRoundHeader:fields('uint64 roundId,bytes32 rulesHash,bytes32 serverCommitment,uint64 drandRound,uint64 betCloseMs,uint64 flightStartMs,address timingSigner')};
const AT={CrashWitnessAdmission:fields('bytes32 intentHash,bytes32 acceptanceHash,bytes32 roundHeaderHash,address playerKey')};
const QT={CrashCashoutRequest:fields('bytes32 intentHash,bytes32 acceptanceHash,bytes32 roundHeaderHash,uint64 actionSeq,uint32 floorMultiplier')};
const RT={CrashArrivalReceipt:fields('bytes32 requestHash,uint64 receiptTimeMs,uint64 logSeq,bytes32 prevLogHash')};
const XT={CrashRejectionReceipt:[...RT.CrashArrivalReceipt,{name:'reasonCode',type:'uint8'}]};
const HEAD={CrashWitnessHead:fields('uint64 logSeq,bytes32 logHash')};
const descriptor='shansak-crash-v1:scale=100;rtpBps=9700;minTarget=101;maxTarget=10000000;crashCap=10000001;minWagerWei=2500000000000000;amount=u128;hmac=SHA256(seed,ASCII(SHANSAK_CRASH_V1)||headerDigest||SHA256(verifiedDrandSignature));prefix=u64be;cdf=shifted;strict=true;curveQ=1000000000000;curveBase=1000060001800;curve=lsb-square-floor-saturate;maxElapsedMs=191883;payout=floor;auto=finite-ceiling;manual=first-valid-floor;conflict=keeper-fault';
const genesis=1692803367, period=3, admission=1500, launch=2500;
const chainHash=ethers.id('fixture-chain'), publicKey='0x'+'55'.repeat(96), scheme='bls-unchained-g1-rfc9380';
const rulesHash=ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(['bytes32','bytes32','bytes32','bytes32','uint64','uint64','uint64','uint64'],[ethers.id(descriptor),chainHash,ethers.keccak256(publicKey),ethers.id(scheme),genesis,period,admission,launch]));
const keyPath=join(dir,'key');writeFileSync(keyPath,timing.privateKey+'\n',{mode:0o600});
const env={PATH:process.env.PATH,CHAIN_ID:'421614',SHANSAK_GAME_DISPUTE_ADDRESS:domain.verifyingContract,CRASH_WITNESS_RULES_HASH:rulesHash,CRASH_WITNESS_KEEPER_ADDRESS:keeper.address,DRAND_CHAIN_HASH:chainHash,DRAND_PUBLIC_KEY:publicKey,DRAND_SCHEME:scheme,DRAND_GENESIS_TIME:String(genesis),DRAND_PERIOD_SECONDS:String(period),CRASH_ADMISSION_BUFFER_MS:String(admission),CRASH_LAUNCH_BUFFER_MS:String(launch),CRASH_WITNESS_KEY_FILE:keyPath,CRASH_WITNESS_SOCKET:socket,CRASH_WITNESS_JOURNAL:join(dir,'journal.jsonl')};
let child;
function call(command, onSend) {return new Promise((res,rej)=>{const s=createConnection(socket);let text='';s.setTimeout(5000,()=>s.destroy(Error('timeout')));s.on('connect',()=>{const frame=JSON.stringify(command)+'\n';onSend?.(process.hrtime.bigint());s.write(frame);});s.on('data',data=>{text+=data;if(text.includes('\n')){s.end();try{res(JSON.parse(text));}catch(e){rej(e);}}});s.on('error',rej);s.on('end',()=>{if(!text.includes('\n'))rej(Error('no response'));});});}
async function start(){child=spawn(binary,[],{env,stdio:['ignore','ignore','inherit']});for(let i=0;i<100;i++){try{return await call({op:'status'});}catch{if(child.exitCode!==null)throw Error('witness exited');await sleep(30);}}throw Error('startup timeout');}
async function stop(){if(child && child.exitCode===null && child.signalCode===null){const exited=once(child,'exit');child.kill();await exited;}}
function check(r, expected, reason=null){assert.equal(r.ok,true,JSON.stringify(r));assert.equal(r.accepted,expected);const e=r.evidence;assert.equal(e.reasonCode,reason);assert.equal(e.receipt.requestHash,ethers.TypedDataEncoder.hash(domain,QT,e.request));const type=reason===null?RT:XT;const value=reason===null?e.receipt:{...e.receipt,reasonCode:reason};assert.equal(ethers.verifyTypedData(domain,type,value,e.timingSignature),timing.address);return e;}
try {
    const status=await start();assert.equal(status.timingSigner,timing.address.toLowerCase());
    assert(status._profile, 'Use the latency-profile build (see commands in chat)');
    // A client sending an incomplete frame must not block other requests.
    const slow = createConnection(socket);
    let slowClosed = false;
    slow.on('close', () => { slowClosed = true; });
    slow.on('error', () => {});
    try {
        await once(slow, 'connect');
        slow.write('{"op":');
        await sleep(5);
        assert.equal((await call({op:'status'})).ok, true);
        assert.equal(slowClosed, false, 'incomplete client blocked ingress');
    } finally { slow.destroy(); }
    console.log('Incomplete connection isolation: PASSED');
    const drandRound=Math.ceil((Date.now()+20000-genesis*1000)/(period*1000))+1;
    const beacon=(genesis+(drandRound-1)*period)*1000;
    const header={roundId:1,rulesHash,serverCommitment:ethers.id('fixture commitment'),drandRound,betCloseMs:beacon-admission,flightStartMs:beacon+launch,timingSigner:timing.address};
    const headerSignature=await keeper.signTypedData(domain,HT,header), roundHeaderHash=ethers.TypedDataEncoder.hash(domain,HT,header);
    const requests=[];
    for(let i=0;i<count;i++){
        const a={intentHash:ethers.id('intent'+i),acceptanceHash:ethers.id('acceptance'+i),roundHeaderHash,playerKey:player.address};
        const admissionSignature=await keeper.signTypedData(domain,AT,a);
        const {roundHeaderHash:_,...binding}=a;
        const response=await call({op:'register',admission:{header,headerSignature,...binding,admissionSignature}});assert.equal(response.ok,true,JSON.stringify(response));
        const request={intentHash:a.intentHash,acceptanceHash:a.acceptanceHash,roundHeaderHash,actionSeq:1,floorMultiplier:101};
        requests.push({op:'cashout',request,playerSignature:await player.signTypedData(domain,QT,request)});
    }
    // Two identical requests racing before any acknowledgement must share one
    // committed receipt, even if they enter the same uncommitted group.
    const raceBinding={intentHash:ethers.id('race intent'),acceptanceHash:ethers.id('race acceptance'),roundHeaderHash,playerKey:player.address};
    const raceAdmissionSignature=await keeper.signTypedData(domain,AT,raceBinding);
    const {roundHeaderHash:unusedRaceHeader,...raceAdmission}=raceBinding;
    assert.equal((await call({op:'register',admission:{header,headerSignature,...raceAdmission,admissionSignature:raceAdmissionSignature}})).ok,true);
    const raceRequest={intentHash:raceBinding.intentHash,acceptanceHash:raceBinding.acceptanceHash,roundHeaderHash,actionSeq:1,floorMultiplier:101};
    const raceCommand={op:'cashout',request:raceRequest,playerSignature:await player.signTypedData(domain,QT,raceRequest)};
    check(await call(requests[0]),false,1);
    assert.equal((await call({...requests[0],playerSignature:await keeper.signTypedData(domain,QT,requests[0].request)})).ok,false);
    await sleep(Math.max(0,header.flightStartMs+300-Date.now()));
    const high={...requests[0].request,floorMultiplier:10000000};
    check(await call({op:'cashout',request:high,playerSignature:await player.signTypedData(domain,QT,high)}),false,2);
    const raceHead=await call({op:'status'});
    const raceReplies=await Promise.all(Array.from({length:16},()=>call(raceCommand)));
    const raceEvidence=check(raceReplies[0],true);
    for (const reply of raceReplies) assert.deepEqual(check(reply,true),raceEvidence);
    assert.equal(raceReplies.filter(r=>!r.duplicate).length,1);
    assert.equal((await call({op:'status'})).logSeq,raceHead.logSeq+1);
    console.log('Concurrent first-valid receipt uniqueness: PASSED');
    const rows=[]; const responses=[]; const startAt=performance.now();
    for(let i=0;i<count;i+=batch){
        await Promise.all(requests.slice(i,i+batch).map(async (request,j)=>{
            const t=performance.now();let sent;const r=await call(request, ns=>{sent=ns;});
            const received=process.hrtime.bigint();
            const roundtripUs=(performance.now()-t)*1000;
            const p=r._profile;
            assert(p && [p.processingUs,p.journalAppendUs,p.journalSyncUs,p.frameReadUs,p.queueUs,p.handlerUs,p.durabilityWaitUs,p.ingressMonoMs,p.groupSize,p.groupRecords,p.groupEndSeq].every(x=>Number.isSafeInteger(x)&&x>=0));
            // Linux Node hrtime and CLOCK_MONOTONIC share the local monotonic
            // timebase. The diagnostic uses the exact reading from which the
            // signed millisecond timestamp is derived; it is not kernel arrival
            // time or remote player latency. Reject bad clock relationships.
            assert(sent !== undefined);
            assert(typeof p.ingressMonoNs === 'string' && /^\d+$/.test(p.ingressMonoNs));
            const ingressNs=BigInt(p.ingressMonoNs);
            assert.equal(ingressNs/1000000n, BigInt(p.ingressMonoMs));
            assert(ingressNs>=sent && ingressNs<=received, 'monotonic clock mismatch');
            const captureDelayUs=Number(ingressNs-sent)/1000;
            rows.push({captureDelayUs,queueUs:p.queueUs,handlerUs:p.handlerUs,durabilityWaitUs:p.durabilityWaitUs,roundtripUs,processingUs:p.processingUs,journalAppendUs:p.journalAppendUs,journalSyncUs:p.journalSyncUs,
                nonJournalUs:Math.max(0,p.processingUs-p.journalAppendUs),frameReadUs:p.frameReadUs,
                outsideProcessingUs:Math.max(0,roundtripUs-p.processingUs)});
            responses[i+j]=r;
        }));
    }
    const duration=performance.now()-startAt;
    // Verify every signed receipt, but only after measuring the burst. This avoids
    // sharing the pinned CPU with client-side EIP-712 verification during receipt collection.
    const accepted=responses.map(r=>{assert.equal(r.duplicate,false);return check(r,true);});
    assert.equal(new Set(accepted.map(e=>e.receipt.logSeq)).size,count);
    function stats(k){const a=rows.map(r=>r[k]).sort((a,b)=>a-b);const q=p=>(a[Math.ceil(a.length*p)-1]/1000).toFixed(3);return {p50_ms:q(.5),p95_ms:q(.95),p99_ms:q(.99),max_ms:q(1)};}
    console.log(`Latency benchmark: ${count}/${count} unique accepted receipts; batch ${batch}; wall ${duration.toFixed(1)} ms`);
    console.table(Object.fromEntries(['processingUs','journalAppendUs','journalSyncUs','nonJournalUs','frameReadUs','captureDelayUs','queueUs','handlerUs','durabilityWaitUs','roundtripUs','outsideProcessingUs'].map(k=>[k,stats(k)])));
    const groups=new Map(responses.map(r=>[r._profile.groupEndSeq,r._profile.groupRecords]));
    assert.equal([...groups.values()].reduce((a,b)=>a+b,0),count);
    console.log(`Durable groups: ${groups.size}; largest: ${Math.max(...groups.values())}; records: ${count}`);
    const rss=readFileSync(`/proc/${child.pid}/status`,'utf8').match(/^VmRSS:\s+(.+)$/m)?.[1];
    console.log(`RSS: ${rss}; durable receipts/s: ${(count*1000/duration).toFixed(1)}`);
    const duplicates=await Promise.all(Array.from({length:16},()=>call(requests[0])));
    for (const dup of duplicates) {assert.equal(dup.duplicate,true);assert.deepEqual(dup.evidence,accepted[0]);}
    console.log('Concurrent duplicate recovery: PASSED');
    check(await call({op:'cashout',request:high,playerSignature:await player.signTypedData(domain,QT,high)}),false,3);
    const before=await call({op:'status'});assert.equal(ethers.verifyTypedData(domain,HEAD,{logSeq:before.logSeq,logHash:before.logHash},before.headSignature),timing.address);
    await stop();const after=await start();assert.equal(after.logHash,before.logHash);assert.equal(after.logSeq,before.logSeq);
    for(let i=0;i<count;i+=32){
        const recovered=await Promise.all(requests.slice(i,i+32).map(r=>call(r)));
        for(let j=0;j<recovered.length;j++){assert.equal(recovered[j].duplicate,true);assert.deepEqual(recovered[j].evidence,accepted[i+j]);}
    }
    assert.deepEqual((await call(raceCommand)).evidence,raceEvidence);
    const recoveredHead=await call({op:'status'});
    assert.equal(recoveredHead.logHash,before.logHash);assert.equal(recoveredHead.logSeq,before.logSeq);
    console.log(`All ${count} acknowledged receipts recovered after restart: PASSED`);
    console.log('EIP-712, invalid signature, early/floor/duplicate rejection, durable restart and head signature: PASSED');
} finally {await stop();rmSync(dir,{recursive:true,force:true});}
