// M61 uses 1 MiB independently acknowledged blocks inside the existing paired channel.
// A file identifier is SHA256(SHA256(block0) || ... || SHA256(blockN)), with a
// fixed block size. It is deliberately distinct from the ordinary whole-file hash.
import {hash, unhex, newId} from './channel.mjs';
export const SMALL = 16 * 1024 ** 2, BLOCK = 1024 ** 2, LIMIT = 4 * 1024 ** 3;
const TTL=86400000;
const valid = (ok,msg='Invalid transfer state.') => {if (!ok) throw Error(msg)};
export const isId=s=>typeof s==='string' && /^[0-9a-f]{32}$/.test(s);
const digestOK=s=>typeof s==='string' && /^[0-9a-f]{64}$/.test(s);
export const safeName=s=>typeof s==='string' && s.length<=120 && s.length>0 &&
  !/[\x00-\x1f\x7f/\\:*?"<>|\u202a-\u202e\u2066-\u2069]/.test(s) &&
  !/[\ud800-\udfff]/u.test(s)&& !/[. ]$/.test(s)&& !/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\.|$)/i.test(s);
export const label=n=>n<1024?n+' B':n<BLOCK?(n/1024).toFixed(1)+' KiB':
  n<1024*BLOCK?(n/BLOCK).toFixed(1)+' MiB':(n/(1024*BLOCK)).toFixed(2)+' GiB';
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const root=parts=>hash(unhex(parts.join('')));
const count=size=>Math.ceil(size/BLOCK);
const part=async(file,offset)=>new Uint8Array(await file.slice(offset,offset+BLOCK).arrayBuffer());
const bytes=s=>new TextEncoder().encode(s);

export async function indexFile(file,stillActive=()=>true,progress=()=>{}){
  valid(Number.isSafeInteger(file.size)&&file.size>0&&file.size<=LIMIT);
  const tags=[];
  for(let offset=0;offset<file.size;offset+=BLOCK){
    if(!stillActive())throw Error('Cancelled');
    const data=await part(file,offset);
    valid(data.length===Math.min(BLOCK,file.size-offset),'The file changed. Choose it again.');
    tags.push(await hash(data));
    progress(offset+data.length);
  }
  return {tags,digest:await root(tags)};
}

// Only the receiving profile stores parts. No filenames, paths, session credentials,
// content keys or client identifiers are stored. A database transaction owns each
// revision. A newer tab cannot silently append to a previously loaded revision.
function openDB(){
  return new Promise((resolve,reject)=>{
    const r=indexedDB.open('aegis-receive-61',1);
    r.onupgradeneeded=()=>{r.result.createObjectStore('sets');r.result.createObjectStore('blocks')};
    r.onerror=r.onblocked=()=>reject(Error('Local storage is unavailable.'));
    r.onsuccess=()=>{r.result.onversionchange=()=>r.result.close();resolve(r.result)};
  });
}
const range=key=>IDBKeyRange.bound([key,0],[key,LIMIT/BLOCK]);
async function transaction(mode,run){
  const db=await openDB();
  try{
    return await new Promise((resolve,reject)=>{
      const tx=db.transaction(['sets','blocks'],mode), meta=tx.objectStore('sets'),blocks=tx.objectStore('blocks');
      let value;
      tx.oncomplete=()=>resolve(value);
      tx.onabort=()=>reject(Error('Local storage is full or progress changed in another tab.'));
      try{run(meta,blocks,v=>{value=v},()=>tx.abort())}catch(e){tx.abort();reject(e)}
    });
  }finally{db.close()}
}
export const cleanup=(all=false)=>transaction('readwrite',(meta,blocks,done)=>{
  let n=0;
  meta.openCursor().onsuccess=e=>{
    const cursor=e.target.result;
    if(!cursor){done(n);return}
    if(all||!(cursor.value.until>Date.now())){blocks.delete(range(cursor.key));cursor.delete();n++}
    cursor.continue();
  };
});
const lookup=k=>transaction('readonly',(meta,blocks,done)=>{
  meta.get(k).onsuccess=e=>done(e.target.result);
});
const read=(k,i)=>transaction('readonly',(_,blocks,done)=>{
  blocks.get([k,i]).onsuccess=e=>done(e.target.result);
});
async function mutate(f,op,blob){
  const k=f.key,revision=newId();
  await transaction('readwrite',(meta,blocks,done,fail)=>{
    meta.get(k).onsuccess=e=>{
      const current=e.target.result;
      if(current?.token!==f.revision || (op==='claim'&&(current?.count||0)!==f.tags.length))return fail();
      if(op==='delete'){meta.delete(k);blocks.delete(range(k));return}
      const i=f.tags.length;
      if(op==='write'){
        if((current?.count||0)!==i)return fail();
        blocks.put(blob,[k,i]);
      }
      meta.put({until:Date.now()+TTL,token:revision,count:i+(op==='write'?1:0)},k);
    };
  });
  f.revision=revision;
}
async function inspect(f,amount,active,blobs=false){
  const parts=[],tags=[];
  for(let i=0;i<amount;i++){
    valid(active());
    const blob=await read(f.key,i);
    valid(blob instanceof Blob && blob.size===Math.min(BLOCK,f.size-i*BLOCK),'Saved part is incomplete.');
    tags.push(await hash(await blob.arrayBuffer()));
    if(blobs)parts.push(blob);
  }
  return {tags,parts};
}
export function batch(c,ui){
  const {chat,note,button,panel,finish,active,allow}=ui;
  const tell=message=>{if(c.link.live)c.link.send(message)};
  const alive=f=>active()&&c.files===f&&c.link.live;
  function reset(f){
    clearTimeout(f.deadline);
    f.deadline=setTimeout(()=>stop(f,'Transfer timed out. Reoffer the same file to resume.'),120000);
  }
  function stop(f,text,drop=false){
    if(!alive(f))return;
    if(f.state!=='index')tell({type:'abort',id:f.id});
    c.fileQueue=[];
    if(drop && f.key)void mutate(f,'delete').catch(()=>note('Use Clear partial files in Settings.',false,'AEGIS'));
    finish(text);
  }
  function display(f,title,running=true){
    if(!alive(f))return;
    panel(f,title);reset(f);
    const box=document.getElementById('transfer');
    f.detail=document.createElement('small');box.append(f.detail);
    if(running)box.append(button('Pause',()=>stop(f,'Transfer paused. Reoffer the same file to resume.')));
    box.append(button('Cancel',()=>stop(f,'Transfer cancelled.',!f.source)));
    update(f);
  }
  function update(f){
    if(!alive(f))return;
    f.bar.value=f.offset;
    f.detail.textContent=label(f.offset)+' of '+label(f.size)+' · '+Math.floor(100*f.offset/f.size)+'%';
    reset(f);
  }
  async function offer(f,file){
    f.bulk=true;f.source=file;f.state='index';
    display(f,'Checking file',false);
    try{
      const result=await indexFile(file,()=>alive(f),n=>{f.offset=n;update(f)});
      if(!alive(f))return;
      Object.assign(f,result,{offset:0,state:'wait'});
      tell({type:'bulk-offer',id:f.id,name:f.name,size:f.size,digest:f.digest});
      display(f,'Waiting for approval',false);
    }catch{stop(f,'Could not read the entire file. Choose it again.')}
  }
  async function send(f,offset,proof){
    valid(f.source&&['wait','ack'].includes(f.state));
    valid(Number.isSafeInteger(offset)&&offset>=0&&offset<=f.size&&(offset%BLOCK===0||offset===f.size));
    if(f.state==='ack')valid(f.offset===offset);
    const i=count(offset);
    const expected=i===0?'':(f.state==='wait'?await root(f.tags.slice(0,i)):f.tags[i-1]);
    valid(proof===expected,'Saved bytes differ. Clear the partial file and retry.');
    if(!alive(f))return;
    f.offset=offset;
    if(offset===f.size){f.state='sent';display(f,'Waiting for verification',false);return}
    if(f.state==='wait')display(f,offset?'Resuming transfer':'Sending');
    const data=await part(f.source,offset);
    valid(await hash(data)===f.tags[i],'Source file changed. Reoffer the new file.');
    for(let pos=0;pos<data.length;pos+=65536){
      while(alive(f)&&c.link.busy)await pause(8);
      if(!alive(f))return;
      c.link.chunk(f.id,data.subarray(pos,pos+65536));
    }
    f.state='ack';f.offset+=data.length;update(f);
  }
  async function complete(f){
    f.state='verifying';display(f,'Checking saved blocks',false);
    const {tags,parts}=await inspect(f,count(f.size),()=>alive(f),true);
    valid(await root(tags)===f.digest,'File verification failed.');
    if(!alive(f))return;
    const file=new Blob(parts,{type:'application/octet-stream'});
    valid(file.size===f.size);
    const url=URL.createObjectURL(file);
    if(!alive(f)){URL.revokeObjectURL(url);return}
    c.urls.push(url);
    const a=document.createElement('a');a.href=url;a.download=f.name;a.rel='noopener';
    a.textContent='Download '+f.name;
    note('File verified · '+label(f.size)+'\n',false,'AEGIS').append(a);
    tell({type:'received',id:f.id});finish();
    try{await mutate(f,'delete')}catch{}
  }
  async function accept(f,previous){
    if(!alive(f)||f.state!=='ask')return;
    f.state='checking';display(f,'Checking resume point',false);
    try{
      const n=previous?.count||0;
      const {tags}=await inspect(f,n,()=>alive(f));
      if(!alive(f))return;
      f.tags=tags;
      await mutate(f,'claim');
      const proof=n?await root(tags):'';
      if(!alive(f))return;
      f.state='receive';f.buffer=new Uint8Array(BLOCK);f.used=0;
      display(f,n?'Resuming transfer':'Receiving');
      tell({type:'bulk-ack',id:f.id,offset:f.offset,proof});
      if(f.offset===f.size)await complete(f);
    }catch{stop(f,'Could not use the saved progress. Free space or clear partial files in Settings.')}
  }
  async function incoming(m){
    if(!allow()||c.files||c.fileQueue.length||!safeName(m.name)||!Number.isSafeInteger(m.size)||
       m.size<=SMALL||m.size>LIMIT||!digestOK(m.digest)||c.urls.length>=6||!globalThis.indexedDB){
      tell({type:'reject',id:m.id});return;
    }
    const f=c.files={bulk:true,name:m.name,id:m.id,size:m.size,digest:m.digest,offset:0,state:'check',tags:[]};
    chat(true);document.getElementById('attach').disabled=true;
    try{
      const s=c.s;
      f.key=await hash(bytes(JSON.stringify([s.tenant,s.host_key,s.technician_key,c.host,m.size,m.digest])));
      const prior=await lookup(f.key);
      if(!alive(f))return;
      f.revision=prior?.token;
      if(prior){
        valid(Number.isInteger(prior.count)&&prior.count>=0&&prior.count<=count(f.size));
        f.offset=Math.min(f.size,prior.count*BLOCK);
      }
      f.state='ask';panel(f,f.offset?'Resume this file?':'Accept large file?');
      const box=document.getElementById('transfer'),hint=document.createElement('small');
      hint.textContent=(f.offset?label(f.offset)+' saved. ':'')+'Partial data stays in this browser for up to 24 h of inactivity, cleared on next use. Only accept on a private device.';
      box.append(hint,button(f.offset?'Resume':'Accept',()=>accept(f,prior),'primary'),
        button('Decline',()=>stop(f,'Transfer declined.')));
      if(prior)box.append(button('Discard progress',()=>stop(f,'Partial copy discarded.',true)));
    }catch{stop(f,'This browser cannot save transfer progress.')}
  }
  async function handle(m){
    valid(isId(m.id));
    if(m.type==='bulk-offer')return incoming(m);
    const f=c.files;
    if(!f?.bulk||f.id!==m.id)return;
    if(m.type==='abort'||m.type==='reject'){finish('Transfer stopped by the other device.');return}
    try{
      if(m.type==='bulk-ack')return await send(f,m.offset,m.proof);
      if(m.type==='received'&&f.state==='sent'){finish('Received and verified · '+f.name);return}
      valid(m.type==='bytes'&&f.state==='receive'&&m.data instanceof Uint8Array);
      const required=Math.min(65536,f.size-f.offset-f.used);
      valid(m.data.length===required&&required>0);
      f.buffer.set(m.data,f.used);f.used+=required;
      if(f.used!==BLOCK&&f.offset+f.used!==f.size)return;
      const data=f.buffer.slice(0,f.used),tag=await hash(data);
      if(!alive(f))return;
      await mutate(f,'write',new Blob([data]));
      if(!alive(f))return;
      f.tags.push(tag);f.offset+=f.used;f.used=0;update(f);
      tell({type:'bulk-ack',id:f.id,offset:f.offset,proof:tag});
      if(f.offset===f.size)await complete(f);
    }catch(e){stop(f,e.message||'Transfer failed. Check the available space.',e.message==='File verification failed.')}
  }
  return {handle,offer};
}
