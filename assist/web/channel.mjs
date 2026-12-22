// Shared browser / Node protocol. The hub receives an ephemeral public key, never the pairing code.
const encoder=new TextEncoder(), decoder=new TextDecoder('utf-8',{fatal:true});
const utf=s=>encoder.encode(s);
const subtle=crypto.subtle;
const ECDH={name:'ECDH',namedCurve:'P-384'};
export const abc='ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
export const hex=data=>Array.from(new Uint8Array(data),b=>b.toString(16).padStart(2,'0')).join('');
export function unhex(s){
  if(!/^([\da-f]{2})+$/.test(s))throw Error('Malformed hexadecimal value');
  return Uint8Array.from(s.match(/../g),v=>parseInt(v,16));
}
const random=n=>crypto.getRandomValues(new Uint8Array(n));
export const newId=(n=16)=>hex(random(n));
export const newCode=()=>Array.from(random(16),b=>abc[b&31]).join('');
export const hash=async b=>hex(await subtle.digest('SHA-256',b));
export const codeOf=s=>s.replace(/[\s-]/g,'').toUpperCase();
export const validCode=s=>s.length===16&&[...s].every(c=>abc.includes(c));
const pinOf=async key=>(await hash(key)).slice(0,20).toUpperCase();
export const pending='pending',approved='host_approved_transport_only';
const bytes=(...parts)=>{
  const output=new Uint8Array(parts.reduce((n,p)=>n+p.byteLength,0));
  let pos=0;for(const part of parts){output.set(new Uint8Array(part),pos);pos+=part.byteLength}
  return output;
};
function ensure(v,msg='The session could not be verified.'){if(!v)throw Error(msg)}
const fields=['id','request_id','tenant','support_id','host_key','technician_key','created_at','requested_control','web_client'];
export function unchanged(before,after){
  return fields.every(f=>before[f]===after[f])&&(!after.access_id)&&after.web_client===true;
}
export async function hostKeys(){
  const pair=await subtle.generateKey(ECDH,false,['deriveBits']);
  const raw=await subtle.exportKey('raw',pair.publicKey);
  return {pair,publicKey:hex(raw),pin:await pinOf(raw),code:newCode()};
}
export function validate(s,me,host){
  ensure(s.phase===approved&&s.approved_control===s.requested_control&&s.web_client===true&&!s.access_id);
  ensure(me.fingerprint===(host?s.host_key:s.technician_key)&&s.tenant===me.tenant);
  ensure(!host||s.support_id===me.support_id);
  ensure(/^[\da-f]{32}$/.test(s.id)&&/^[\da-f]{32}$/.test(s.request_id)&&/^[0-9]{16}$/.test(s.support_id));
  ensure(/^[\da-f]{64}$/.test(s.host_key)&&/^[\da-f]{64}$/.test(s.technician_key)&&s.host_key!==s.technician_key);
  ensure(/^04[\da-f]{192}$/.test(s.attended_public_key)&&/^[A-Za-z0-9._-]{1,64}$/.test(s.tenant));
  ensure(typeof s.requested_control==='boolean'&&Number.isFinite(Date.parse(s.expires_at)));
}
async function establish(s,host,pair,remote,techPublic,code){
  ensure(validCode(code));
  const theirKey=await subtle.importKey('raw',remote,ECDH,false,[]);
  const shared=new Uint8Array(await subtle.deriveBits({name:'ECDH',public:theirKey},pair.privateKey,384));
  const transcript=['AEGIS58',s.id,s.request_id,s.tenant,s.support_id,s.host_key,s.technician_key,
    s.requested_control?'click':'view',s.expires_at,s.attended_public_key,techPublic].join('\n');
  const aad=new Uint8Array(await subtle.digest('SHA-384',utf(transcript)));
  const master=await subtle.importKey('raw',shared,'HKDF',false,['deriveBits']);shared.fill(0);
  const keys=new Uint8Array(await subtle.deriveBits({name:'HKDF',hash:'SHA-384',salt:utf(code),info:aad},master,512));
  const aes=(data,op)=>subtle.importKey('raw',data,'AES-GCM',false,[op]);
  const tx=await aes(host?keys.subarray(0,32):keys.subarray(32),'encrypt');
  const rx=await aes(host?keys.subarray(32):keys.subarray(0,32),'decrypt');
  keys.fill(0);
  const algorithm=n=>{
    ensure(n<0xffffffff,'Session record limit reached.');
    const iv=new Uint8Array(12);new DataView(iv.buffer).setUint32(8,n);
    return {name:'AES-GCM',iv,additionalData:aad,tagLength:128};
  };
  let sent=0,received=0;
  return {
    seal:async data=>new Uint8Array(await subtle.encrypt(algorithm(sent++),tx,data)),
    open:async data=>new Uint8Array(await subtle.decrypt(algorithm(received++),rx,data))
  };
}
export function apiClient(base,local,fetchImpl=fetch){
  return async function api(path,method='GET',data,keepalive=false){
    const headers={'X-Aegis-Web':'58','X-Aegis-Local':local};
    if(data)headers['Content-Type']='application/json';
    const result=await fetchImpl(base+path,{method,headers,cache:'no-store',credentials:'same-origin',
       redirect:'error',body:data?JSON.stringify(data):undefined,keepalive,signal:AbortSignal.timeout(6500)});
    if(!result.ok)throw Error(({400:'Check the session details.',401:'Device authentication required.',
      403:'This device does not have access.',404:'No matching device or session.',409:'Device unavailable, busy or request expired.',
      429:'Too many requests. Try again in a minute.'})[result.status]||'The hub could not complete the request.');
    return result.json();
  };
}
export class Link {
  constructor(options){
    Object.assign(this,options);
    this.inbox=Promise.resolve();this.outbox=Promise.resolve();
    this.queued=0;this.waiting=0;
    this.sentBytes=0;this.receivedBytes=0;this.viewer=!this.host;
    this.partial=null;this.live=false;this.closed=false;this.last=Date.now();
  }
  async connect(){
    const {s,host,keys,me}=this;
    validate(s,me,host);
    ensure(validCode(keys.code),'Enter all 16 characters of the one-time code.');
    const pub=unhex(s.attended_public_key);
    ensure(s.attended_fingerprint===await pinOf(pub));
    if(host)ensure(keys.publicKey===s.attended_public_key);
    const route='sessions/'+s.id;
    const {ticket}=await this.api(route+'/ticket','POST');
    ensure(/^[\da-f]{64}$/.test(ticket));
    if(this.closed)return;
    const ws=this.ws=new WebSocket(this.base.replace(/^http/,'ws')+route+'/stream',['aegis.v58',ticket]);
    ws.binaryType='arraybuffer';
    this.deadline=setTimeout(()=>this.close('The other device did not finish pairing.'),46000);
    ws.onopen=async()=>{
      try{
        ensure(ws.protocol==='aegis.v58');
        if(!host){
          const tech=await hostKeys();
          this.cipher=await establish(s,false,tech.pair,pub,tech.publicKey,keys.code);
          keys.code='';if(this.closed)return;
          ws.send(unhex(tech.publicKey));this.send({type:'confirm',...this.capabilities});
        }
      }catch{this.close('Pairing failed. Start a new request.')}
    };
    ws.onmessage=({data})=>{
      if(!(data instanceof ArrayBuffer)||data.byteLength>262144||++this.waiting>40)return this.close('Invalid or overloaded connection.');
      this.inbox=this.inbox.then(()=>this.read(new Uint8Array(data))).catch(()=>this.close('The session failed verification. Request a new code.')).finally(()=>this.waiting--);
    };
    ws.onclose=ws.onerror=()=>this.close('The other device disconnected or access ended.');
  }
  async read(raw){
    this.receivedBytes+=raw.byteLength;
    if(this.closed)return;
    if(!this.cipher){
      ensure(this.host&&raw.length===97&&raw[0]===4);
      this.cipher=await establish(this.s,true,this.keys.pair,raw,hex(raw),this.keys.code);
      this.keys.code=''; this.keys.pair=null;
      return;
    }
    const b=await this.cipher.open(raw);
    if(this.closed)return;
    this.last=Date.now();
    if(b[0]===1){
      ensure(b.length<=8192);
      const msg=JSON.parse(decoder.decode(b.subarray(1)));
      if(!this.live){
        ensure(msg.type===(this.host?'confirm':'welcome'));
        this.live=true;clearTimeout(this.deadline);
        if(this.host)this.send({type:'welcome',files:true,...this.capabilities});
        this.timer=setInterval(()=>{
          if(Date.now()-this.last>30000)return this.close('Connection timed out.');
          this.send({type:'ping',at:Date.now()});
        },5000);
        this.onready(msg);
        return;
      }
      ensure(typeof msg.type==='string'&&!['image','voice','camera','bytes'].includes(msg.type));
      if(msg.type==='ping'){this.send({type:'pong',at:msg.at});return}
      return this.ondata(msg);
    }
    ensure(this.live);
    if(b[0]===5||b[0]===6){
      ensure(this.collaboration&&b.length>1&&b.length<=(b[0]===5?1921:75001));
      return this.ondata({type:b[0]===5?'voice':'camera',data:b.slice(1),binary:true});
    }
    if(b[0]===4){
      const complete=this.fragment(b);
      if(complete)return this.ondata(complete);
      return;
    }
    if(b[0]===2){
      ensure(this.viewer&&!this.partial&&b.length>10);
      const v=new DataView(b.buffer,b.byteOffset);
      return this.ondata({type:'image',seq:v.getUint32(1),w:v.getUint16(5),h:v.getUint16(7),data:b.slice(9)});
    }
    ensure(b[0]===3&&b.length>17&&b.length<=65553);
    return this.ondata({type:'bytes',id:hex(b.slice(1,17)),data:b.slice(17)});
  }
  fragment(b){
    ensure(this.viewer&&this.largeFrames&&b.length>17&&b.length<=196625);
    const view=new DataView(b.buffer,b.byteOffset,b.length);
    const seq=view.getUint32(1),w=view.getUint16(5),h=view.getUint16(7);
    const total=view.getUint32(9),offset=view.getUint32(13),n=b.length-17;
    ensure(seq&&w>0&&h>0&&w<=3840&&h<=3840&&w*h<=8294400);
    ensure(total>250000&&total<=2097152&&offset+n<=total&&n===Math.min(total-offset,196608));
    if(!this.partial){
      ensure(offset===0);
      this.partial={seq,w,h,total,next:0,data:new Uint8Array(total)};
    }
    const f=this.partial;
    ensure(f.seq===seq&&f.total===total&&f.next===offset&&w===f.w&&h===f.h);
    f.data.set(b.subarray(17),offset);f.next+=n;
    if(f.next===total){
      this.partial=null;
      return {type:'image',seq,w,h,data:f.data};
    }
    return null;
  }
  media(kind,data){
    ensure(this.collaboration&&(kind===5||kind===6));
    if(!this.busy)this.queue(bytes(Uint8Array.of(kind),data));
  }
  send(obj){
    const json=utf(JSON.stringify(obj));ensure(json.length<=8191);this.queue(bytes(Uint8Array.of(1),json));
  }
  picture(seq,w,h,data){
    if(data.byteLength>250000){
      ensure(this.largeFrames&&data.byteLength<=2097152);
      const source=new Uint8Array(data);
      for(let pos=0;pos<source.length;pos+=196608){
        const header=new Uint8Array(17),v=new DataView(header.buffer);
        header[0]=4;v.setUint32(1,seq);v.setUint16(5,w);v.setUint16(7,h);
        v.setUint32(9,source.length);v.setUint32(13,pos);
        this.queue(bytes(header,source.subarray(pos,pos+196608)));
      }
      return;
    }
    const header=new Uint8Array(9),v=new DataView(header.buffer);header[0]=2;
    v.setUint32(1,seq);v.setUint16(5,w);v.setUint16(7,h);
    this.queue(bytes(header,data));
  }
  chunk(id,data){this.queue(bytes(Uint8Array.of(3),unhex(id),data))}
  get busy(){return this.queued>2||(this.ws?.bufferedAmount||0)>300000}
  queue(data){
    if(this.closed)return;
    if(data.byteLength>262128||++this.queued>32||this.ws.bufferedAmount>3145728)return this.close('Connection overloaded. Sharing stopped.');
    this.outbox=this.outbox.then(async()=>{
      if(this.closed)return;
      const packet=await this.cipher.seal(data);
      if(!this.closed){this.ws.send(packet);this.sentBytes+=packet.length}
    }).catch(()=>this.close('The encrypted connection was interrupted.')).finally(()=>this.queued--);
  }
  close(reason){
    if(this.closed)return;
    this.closed=true;this.live=false;clearInterval(this.timer);clearTimeout(this.deadline);
    this.keys.code='';this.keys.pair=null;this.cipher=null;this.partial=null;
    this.ws?.close();this.onend(reason);
  }
}
