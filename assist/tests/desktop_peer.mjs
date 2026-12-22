import {Link,newId,apiClient,hash} from '../web/channel.mjs';
import assert from 'node:assert/strict';
import {createInterface} from 'node:readline';
import {setTimeout as sleep} from 'node:timers/promises';
const lines=createInterface({input:process.stdin,terminal:false})[Symbol.asyncIterator]();
const read=async()=>JSON.parse((await lines.next()).value);
const {origin,support_id,files}=await read(),base=origin+'/assist/api/';
const Native=WebSocket;
globalThis.WebSocket=class extends Native{
  constructor(url,protocols){super(url,{protocols,headers:{origin}})}
};
const api=apiClient(base,newId(32),(u,o)=>fetch(u,{...o,headers:{...o.headers,origin}}));
const me=(await api('desk')).me;
const {id}=await api('sessions','POST',{support_id,request_id:newId(),allow_control:!files});
console.log(JSON.stringify({id}));
const {code}=await read(),s=await api('sessions/'+id);
assert.equal(s.approved_control,!files);
let seq=0,paused=false,revoked=false,chat=false,rejected=0,ready=false;
const wait=async(fn,what)=>{for(let i=0;i<500;i++){if(fn())return;await sleep(12)}throw Error('Timeout '+what)};
const records=[];
const link=new Link({host:false,api,base,me,s,keys:{code},capabilities:{desk:59},
  onready:hello=>{assert.equal(hello.files,!!files);assert.equal(hello.double,!files);assert.equal(hello.clipboard,!!files);ready=true},
  ondata:m=>{
    if(m.type==='image'){
      assert(m.data[0]===255&&m.data[1]===216&&m.w<=1600&&m.h<=900);
      assert.equal(m.seq,seq+1);seq=m.seq;
    }else if(m.type==='pause')paused=true;
    else if(m.type==='revoke-click')revoked=true;
    else if(m.type==='rejected')rejected++;
    else if(m.type==='chat')chat=m.content==='hello from host';
    else records.push(m);
  },onend:()=>{}});
await link.connect();
await wait(()=>ready&&seq>=2,'native images');
if(files){
  link.send({type:'shared-text',value:'Manual review only'});
  link.send({type:'quality',level:'low'});
  const id=newId(),data=Uint8Array.from({length:150013},(_,i)=>i%251);
  const offer={type:'offer',id,name:'report.txt',size:data.length,digest:await hash(data)};
  link.send({...offer,name:'../unsafe.txt'});
  await wait(()=>records.some(m=>m.type==='reject'&&m.id===id),'decline unsafe name');
  link.send(offer);
  await wait(()=>records.some(m=>m.type==='accept'&&m.id===id),'approval');
  for(let i=0;i<data.length;i+=65536)link.chunk(id,data.slice(i,i+65536));
  await wait(()=>records.some(m=>m.type==='received'&&m.id===id),'verification');
  console.log('verified');
  await wait(()=>records.some(m=>m.type==='offer'),'host offer');
  const other=records.find(m=>m.type==='offer');
  assert.equal(other.digest,offer.digest);
  link.send({type:'accept',id:other.id});
  const received=()=>records.filter(m=>m.type==='bytes'&&m.id===other.id);
  await wait(()=>received().length===3,'host chunks');
  assert.deepEqual(Buffer.concat(received().map(m=>m.data)),Buffer.from(data));
  link.send({type:'received',id:other.id});
  console.log('received');
  await read();
  await api('sessions/'+s.id,'DELETE');
  await wait(()=>link.closed,'closed');
  process.exit(0);
}
link.send({type:'chat',content:'hello from browser'});
link.send({type:'click',seq,x:.85,y:.82,button:'left'});
await wait(()=>chat,'host response');
console.log('pause');
await wait(()=>revoked&&paused,'revocation on pause');
const hold=seq;
await sleep(510);assert.equal(hold,seq);
link.send({type:'click',seq,x:.85,y:.82,button:'left'});
await wait(()=>rejected>=1,'click rejected');
console.log('resume');
await wait(()=>seq>hold,'resume');
link.send({type:'click',seq,x:.85,y:.82,button:'left'});
await wait(()=>rejected>=2,'permission does not return');
await api('sessions/'+id,'DELETE');
await wait(()=>link.closed,'revoke');
console.log('closed');process.exit(0);
