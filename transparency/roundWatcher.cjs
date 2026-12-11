'use strict';
// Independent observer, run on the observer's own machine. Each poll keeps
// signed artifacts and the local observation time, not operator timestamps.
// A skipped journal sequence is NOT a verified hash-chain link.
const fs=require('node:fs');
const {createHash}=require('node:crypto');
const {verifyRound,verifyHead,trustConfig}=require('./verifyRound.cjs');
function must(ok,msg){if(!ok)throw Error(msg);}
const digest=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
function init(trust){return {version:1,trustDigest:digest(trust),cursor:'0',head:null,heads:[],rounds:{},alerts:[]};}
function alert(state,kind,old,proof,observedAtMs){state.alerts??=[];must(state.alerts.length<1000,'Observer alert archive full');state.alerts.push({kind,old,proof,observedAtMs});throw Error(kind);}
function observeRound(state,trust,proof,observedAtMs=Date.now()){
 const result=verifyRound(trust,proof),id=result.roundId,prior=state.rounds[id];
 must(Number.isSafeInteger(observedAtMs)&&observedAtMs>0,'Invalid observer clock');
 if(prior){if(prior.proof.headerHash.toLowerCase()!==result.headerHash.toLowerCase())alert(state,`Conflicting round commitment ${id}`,prior.proof,proof,observedAtMs);if(prior.proof.reveal!==null&&proof.reveal===null)alert(state,`Previously published reveal withdrawn ${id}`,prior.proof,proof,observedAtMs);}
 const firstSeenMs=prior?.firstSeenMs??observedAtMs;
 const firstSeenPhase=BigInt(firstSeenMs)<BigInt(result.betCloseMs)?'before_bet_close':BigInt(firstSeenMs)<BigInt(result.beaconReleaseMs)?'before_beacon':'after_beacon';
 const earlyReveal=result.verified==='shared_outcome'&&BigInt(observedAtMs)<=BigInt(result.crashAtMs);
 if(earlyReveal)alert(state,`Reveal observed before claimed crash ${id}`,prior?.proof??null,proof,observedAtMs);
 // Bound the standalone archive without silently deleting commitments.
 must(prior||Object.keys(state.rounds).length<100000,'Watcher archive full; rotate/export explicitly');
 state.rounds[id]={firstSeenMs,firstSeenPhase,lastSeenMs:observedAtMs,proof,result};return state.rounds[id];
}
function observeHead(state,trust,proof,observedAtMs=Date.now()){
 const h=verifyHead(trust,proof),old=state.head;
 if(old){if(BigInt(h.logSeq)<BigInt(old.proof.logSeq))alert(state,'Witness head sequence regressed',old.proof,proof,observedAtMs);if(h.logSeq===old.proof.logSeq&&h.logHash.toLowerCase()!==old.proof.logHash.toLowerCase())alert(state,'Conflicting Witness heads at same sequence',old.proof,proof,observedAtMs);}
 state.head={proof:{...h,headSignature:proof.headSignature},observedAtMs,continuity:'not_proven_by_head_alone'};
 if(!old||h.logSeq!==old.proof.logSeq){state.heads??=[];must(state.heads.length<100000,'Watcher head archive full; rotate/export explicitly');state.heads.push(state.head);}
 return state.head;
}
async function readJson(url){const res=await fetch(url,{headers:{Accept:'application/json'},redirect:'error',signal:AbortSignal.timeout(5000)});must(res.ok,`HTTP ${res.status}`);const reader=res.body?.getReader();must(reader,'Missing response body');let size=0;const chunks=[];try{for(;;){const {done,value}=await reader.read();if(done)break;size+=value.length;must(size<=262144,'Oversized observer response');chunks.push(value);}}finally{await reader.cancel().catch(()=>{});}return JSON.parse(Buffer.concat(chunks).toString('utf8'));}
async function poll(base,trust,state,checkpoint){
 const page=await readJson(`${base}/rounds?after=${encodeURIComponent(state.cursor)}`);must(Array.isArray(page.rounds)&&page.rounds.length<=32,'Invalid transcript page');
 for(const proof of page.rounds){const next=observeRound(state,trust,proof);must(BigInt(next.result.roundId)>BigInt(state.cursor),'Nonmonotonic transcript page');state.cursor=next.result.roundId;checkpoint();}
 // Revisit previously observed commitments until a verified reveal appears.
 const waiting=Object.entries(state.rounds).filter(([,v])=>v.proof.reveal===null).sort((a,b)=>a[1].lastSeenMs-b[1].lastSeenMs).slice(0,3);
 for(const [id] of waiting){const proof=await readJson(`${base}/round/${id}`);must(proof?.header?.roundId===id,'Wrong round from history endpoint');observeRound(state,trust,proof);checkpoint();}
 // Recheck the latest settled commitment too; older artifacts remain independently verifiable.
 const latestSettled=Object.values(state.rounds).filter(v=>v.proof.reveal!==null).at(-1);
 if(latestSettled){const id=latestSettled.result.roundId,proof=await readJson(`${base}/round/${id}`);must(proof?.header?.roundId===id,'Wrong settled round from history endpoint');observeRound(state,trust,proof);checkpoint();}
 observeHead(state,trust,await readJson(`${base}/head`));
 return {cursor:state.cursor,observedRounds:Object.keys(state.rounds).length,pendingReveals:Object.values(state.rounds).filter(v=>v.proof.reveal===null).length,head:state.head.proof.logSeq,more:page.hasMore===true};
}
function writeState(file,state){const temp=`${file}.${process.pid}.tmp`;try{const fd=fs.openSync(temp,'wx',0o600);try{fs.writeFileSync(fd,JSON.stringify(state));fs.fsyncSync(fd);}finally{fs.closeSync(fd);}fs.renameSync(temp,file);}finally{if(fs.existsSync(temp))fs.unlinkSync(temp);}}
async function main(){
 const [url,trustFile,stateFile,mode]=process.argv.slice(2);must(url&&trustFile&&stateFile&&(!mode||mode==='--watch'),'Usage: node roundWatcher.cjs TRANSPARENCY_BASE TRUST.json STATE.json [--watch]');
 const baseUrl=new URL(url);must(!baseUrl.username&&!baseUrl.password&&!baseUrl.search&&!baseUrl.hash&&(baseUrl.protocol==='https:'||(baseUrl.protocol==='http:'&&['127.0.0.1','localhost','[::1]'].includes(baseUrl.hostname))),'Use HTTPS or local test endpoint');
 must(fs.statSync(trustFile).size<=65536,'Oversized trust file');const trust=JSON.parse(fs.readFileSync(trustFile,'utf8'));trustConfig(trust);
 const state=fs.existsSync(stateFile)?JSON.parse(fs.readFileSync(stateFile,'utf8')):init(trust);must(state.version===1&&state.trustDigest===digest(trust),'Observer trust configuration changed; use a new state file');
 const base=baseUrl.href.replace(/\/+$/,'');
 do{try{const summary=await poll(base,trust,state,()=>writeState(stateFile,state));writeState(stateFile,state);console.log(JSON.stringify(summary));}catch(e){writeState(stateFile,state);console.error('Observer failure:',e.message);process.exitCode=1;return;}if(mode==='--watch')await new Promise(r=>setTimeout(r,5000));}while(mode==='--watch');
}
module.exports={init,observeRound,observeHead};
if(require.main===module)main().catch(e=>{console.error('Observer failed:',e.message);process.exitCode=1;});
