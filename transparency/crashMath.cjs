'use strict';
// Independent BigInt reference for differential testing, not a second runtime engine.
const { createHmac } = require('node:crypto');
const N=1n<<64n, Q=10n**12n, BASE=1000060001800n, CAP=10000001n, LIMIT=CAP*Q/100n;
const MIN=2500000000000000n, U128=(1n<<128n)-1n;
const min=(a,b)=>a<b?a:b;
const target=t=>Number.isInteger(t)&&t>=101&&t<=10000000;
function bytes32(x){if(typeof x!=='string'||!/^(0x)?[0-9a-fA-F]{64}$/.test(x))throw Error('bytes32');return Buffer.from(x.replace(/^0x/,''),'hex');}
function fromU64(h){const r=97n*N/(N-h);return Number(r<100n?100n:r>=10000000n?CAP:r+1n);}
function deriveCrash(seed,header,randomness){return fromU64(createHmac('sha256',bytes32(seed)).update('SHANSAK_CRASH_V1').update(bytes32(header)).update(bytes32(randomness)).digest().readBigUInt64BE());}
function multiplierAtMs(ms){if(!Number.isInteger(ms)||ms<0||ms>0xffffffff)throw Error('elapsed');if(ms>=191883)return Number(CAP);let a=Q,b=BASE;while(ms){if(ms%2)a=min(LIMIT,a*b/Q);ms=Math.floor(ms/2);if(ms)b=min(LIMIT,b*b/Q);}return Number(a*100n/Q);}
function crossingMs(t){if(!Number.isInteger(t)||t<100||t>Number(CAP))throw Error('target');let l=0,r=191883;while(l<r){let m=Math.floor((l+r)/2);if(multiplierAtMs(m)>=t)r=m;else l=m+1;}return l;}
function maxGrossPayout(w,t){if(typeof w!=='string'||!/^(0|[1-9][0-9]*)$/.test(w)||!target(t))throw Error('wager/target');let v=BigInt(w);if(v<MIN||v>U128)throw Error('wager');let p=v*BigInt(t)/100n;if(p>U128)throw Error('overflow');return String(p);}
function settle(w,a,c,ms,f){maxGrossPayout(w,a);if(!Number.isInteger(c)||c<100||c>Number(CAP))throw Error('crash');let effectiveTarget=a;if(ms!=null||f!=null){if(ms==null||!target(f))throw Error('manual');let m=multiplierAtMs(ms);if(m<f)throw Error('floor');if(m<c)effectiveTarget=Math.min(a,m);}return {effectiveTarget,payoutWei:effectiveTarget<c?maxGrossPayout(w,effectiveTarget):'0'};}
const RULES_DESCRIPTOR='shansak-crash-v1:scale=100;rtpBps=9700;minTarget=101;maxTarget=10000000;crashCap=10000001;minWagerWei=2500000000000000;amount=u128;hmac=SHA256(seed,ASCII(SHANSAK_CRASH_V1)||headerDigest||SHA256(verifiedDrandSignature));prefix=u64be;cdf=shifted;strict=true;curveQ=1000000000000;curveBase=1000060001800;curve=lsb-square-floor-saturate;maxElapsedMs=191883;payout=floor;auto=finite-ceiling;manual=first-valid-floor;conflict=keeper-fault';
module.exports={RULES_DESCRIPTOR,fromU64,deriveCrash,multiplierAtMs,crossingMs,maxGrossPayout,settle};
