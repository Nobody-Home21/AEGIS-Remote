import assert from 'node:assert/strict';
import {Link,newId,hostKeys,apiClient,hash,unchanged} from '../web/channel.mjs';
import {setTimeout as sleep} from 'node:timers/promises';
const origin=process.env.AEGIS_TEST_URL||'http://127.0.0.1:8765',base=origin+'/assist/api/';
const NativeWS=WebSocket;
globalThis.WebSocket=class extends NativeWS {
  constructor(url,protocols){super(url,{protocols,headers:{origin}})}
};
const client=()=>apiClient(base,newId(32),(u,o)=>fetch(u,{...o,headers:{...o.headers,origin}}));
const H=client(),T=client(),X=client();
const host=(await H('desk')).me,tech=(await T('desk')).me;
const wait=async(fn,label)=>{
  for(let i=0;i<400;i++){if(fn())return;await sleep(15)}
  throw Error('timeout '+label)
};
const support_id=host.support_id;
const data=()=>({support_id,request_id:newId(),allow_control:false});
await assert.rejects(T('sessions','POST',data()));
await H('online','PUT');
const r=data(),s=await T('sessions','POST',r),route='sessions/'+s.id;
assert.equal((await T('sessions','POST',r)).id,s.id);
await assert.rejects(T('sessions','POST',{...r,allow_control:true}));
await assert.rejects(X(route));
await assert.rejects(X(route,'DELETE'));
await assert.rejects(T(route+'/ticket','POST'));
await assert.rejects(T(route+'/decision','POST',{approve:false,allow_control:false,host_identity_sec1:''}));
await H(route+'/decision','POST',{approve:false,allow_control:false,host_identity_sec1:''});
assert.equal((await T(route)).phase,'denied');
console.log('PASS offline, idempotency, request mismatch, third party isolation, consent and decline');
async function pair(mode){
  const requested=await T('sessions','POST',data()),path='sessions/'+requested.id;
  const keys=await hostKeys(),input={approve:true,allow_control:false,host_identity_sec1:keys.publicKey};
  await assert.rejects(H(path+'/decision','POST',{...input,allow_control:true}));
  await assert.rejects(H(path+'/decision','POST',{...input,host_identity_sec1:'04'+'0'.repeat(192)}));
  const approved=await H(path+'/decision','POST',input);
  assert(unchanged(requested,approved));
  await assert.rejects(H(path+'/decision','POST',input));
  const records=[],issues=[],ready=[];
  const create=(asHost,settings)=>new Link({me:asHost?host:tech,host:asHost,api:asHost?H:T,base,s:settings,
    keys:asHost?keys:{code:mode==='wrongCode'?(keys.code[0]==='A'?'B':'A')+keys.code.slice(1):keys.code},
    onend:msg=>issues.push(msg),onready:()=>ready.push(asHost),ondata:msg=>records.push(msg)});
  const a=create(true,approved),b=create(false,mode==='altered'?{...approved,request_id:newId()}:approved);
  await Promise.all([a.connect(),b.connect()]);
  if(mode==='wrongCode'||mode==='altered'){
    await wait(()=>a.closed&&b.closed,'fail closed');assert.equal(ready.length,0);assert.equal(records.length,0);
    console.log('PASS '+mode+' refused before content');return;
  }
  await wait(()=>ready.length===2||issues.length,mode+' ready');assert.deepEqual(issues,[]);
  await assert.rejects(T(path+'/ticket','POST'));
  b.send({type:'chat',content:'Attended session ✓'});
  const picture=crypto.getRandomValues(new Uint8Array(16384)),file=crypto.getRandomValues(new Uint8Array(65536)),id=newId();
  a.picture(1,320,180,picture);
  b.chunk(id,file);
  await wait(()=>records.length===3,'records');
  assert.equal(records.find(m=>m.type==='chat').content,'Attended session ✓');
  assert.equal(await hash(records.find(m=>m.type==='image').data),await hash(picture));
  assert.equal(await hash(records.find(m=>m.type==='bytes').data),await hash(file));
  if(mode==='replay'){
    const packet=await a.cipher.seal(new TextEncoder().encode('\x01{"type":"chat","content":"Once"}'));
    a.ws.send(packet);a.ws.send(packet);
  }else await H(path,'DELETE');
  await wait(()=>a.closed&&b.closed,'teardown');
  assert.equal((await T(path)).phase,'revoked');
  await assert.rejects(T(path+'/ticket','POST'));
  if(mode==='replay')assert.equal(records.filter(m=>m.content==='Once').length,1);
  console.log('PASS '+mode+', mutual proof, binary picture, chat, file block, teardown');
}
for(const mode of ['success','wrongCode','altered','replay'])await pair(mode);
await H('offline','PUT');console.log('PASS offline transition');
