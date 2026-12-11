// Cross-language EIP-712, durable retry and concurrent receipt test.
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
const binary = resolve(process.env.WITNESS_BINARY || 'target/release/shansak-crash-witness');
const count = Number(process.env.WITNESS_TEST_COUNT || 64);
assert(Number.isInteger(count) && count >= 2 && count <= 500);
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
function call(command) {return new Promise((res,rej)=>{const s=createConnection(socket);let text='';s.setTimeout(5000,()=>s.destroy(Error('timeout')));s.on('connect',()=>s.write(JSON.stringify(command)+'\n'));s.on('data',data=>{text+=data;if(text.includes('\n')){s.end();try{res(JSON.parse(text));}catch(e){rej(e);}}});s.on('error',rej);s.on('end',()=>{if(!text.includes('\n'))rej(Error('no response'));});});}
async function start(){child=spawn(binary,[],{env,stdio:['ignore','ignore','inherit']});for(let i=0;i<100;i++){try{return await call({op:'status'});}catch{if(child.exitCode!==null)throw Error('witness exited');await sleep(30);}}throw Error('startup timeout');}
async function stop(){if(child && child.exitCode===null && child.signalCode===null){const exited=once(child,'exit');child.kill();await exited;}}
function check(r, expected, reason=null){assert.equal(r.ok,true,JSON.stringify(r));assert.equal(r.accepted,expected);const e=r.evidence;assert.equal(e.reasonCode,reason);assert.equal(e.receipt.requestHash,ethers.TypedDataEncoder.hash(domain,QT,e.request));const type=reason===null?RT:XT;const value=reason===null?e.receipt:{...e.receipt,reasonCode:reason};assert.equal(ethers.verifyTypedData(domain,type,value,e.timingSignature),timing.address);return e;}
try {
    const status=await start();assert.equal(status.timingSigner,timing.address.toLowerCase());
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
    check(await call(requests[0]),false,1);
    assert.equal((await call({...requests[0],playerSignature:await keeper.signTypedData(domain,QT,requests[0].request)})).ok,false);
    await sleep(Math.max(0,header.flightStartMs+300-Date.now()));
    const high={...requests[0].request,floorMultiplier:10000000};
    check(await call({op:'cashout',request:high,playerSignature:await player.signTypedData(domain,QT,high)}),false,2);
    const latency=[],accepted=[]; const startAt=performance.now();
    for(let i=0;i<count;i+=32){await Promise.all(requests.slice(i,i+32).map(async (request,j)=>{const t=performance.now();const r=await call(request);latency.push(performance.now()-t);accepted[i+j]=check(r,true);}));}
    const duration=performance.now()-startAt; latency.sort((a,b)=>a-b);
    const p95=latency[Math.ceil(latency.length*0.95)-1];
    const rss=readFileSync(`/proc/${child.pid}/status`,'utf8').match(/^VmRSS:\s+(.+)$/m)?.[1];
    console.log(`Concurrent receipt test: ${count}/${count}; elapsed ${duration.toFixed(1)} ms; client-observed p95 ${p95.toFixed(1)} ms; RSS ${rss}`);
    const dup=await call(requests[0]);assert.equal(dup.duplicate,true);assert.deepEqual(dup.evidence,accepted[0]);
    check(await call({op:'cashout',request:high,playerSignature:await player.signTypedData(domain,QT,high)}),false,3);
    const before=await call({op:'status'});assert.equal(ethers.verifyTypedData(domain,HEAD,{logSeq:before.logSeq,logHash:before.logHash},before.headSignature),timing.address);
    await stop();const after=await start();assert.equal(after.logHash,before.logHash);assert.equal(after.logSeq,before.logSeq);
    assert.deepEqual((await call(requests[0])).evidence,accepted[0]);
    console.log('EIP-712, invalid signature, early/floor/duplicate rejection, durable restart and head signature: PASSED');
} finally {await stop();rmSync(dir,{recursive:true,force:true});}
