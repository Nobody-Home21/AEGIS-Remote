/* AEGIS M42 loopback-only Full password sealing. No remote-control authority. */
'use strict';
(() => {
  const encoder = new TextEncoder();
  const subtle = globalThis.crypto?.subtle;
  const DOMAIN = encoder.encode('AEGIS-M42-full-password-sealed-request-v1');
  const SIGN_DOMAIN = encoder.encode('AEGIS-M42-signed-password-challenge-v1\u0000');
  const required = ['actor_subject','challenge_nonce','expires_at','request_id','scope','target_id'];
  function b64(bytes) {
    let str='';
    for(const byte of bytes)str+=String.fromCharCode(byte);
    return btoa(str).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  }
  function raw(s) {
    if(typeof s!=='string' || !/^[A-Za-z0-9_-]+$/.test(s))throw Error('Invalid base64url');
    const normalized=s.replace(/-/g,'+').replace(/_/g,'/');
    const result=Uint8Array.from(atob(normalized+'='.repeat((4-normalized.length%4)%4)),c=>c.charCodeAt(0));
    if(b64(result)!==s)throw Error('Noncanonical base64url');
    return result;
  }
  function join(...data) {
    const total=data.reduce((n,x)=>n+x.length,0);const out=new Uint8Array(total);let off=0;
    for(const bytes of data){out.set(bytes,off);off+=bytes.length;}
    return out;
  }
  function metadata(key) {
    const c={};for(const k of required){if(!(k in key))throw Error('Incomplete challenge');c[k]=key[k];}
    if(!/^[0-9a-f]{32}$/.test(c.request_id) || !/^[0-9]{16}$/.test(c.target_id)
       || !['view','pointer'].includes(c.scope) || !Number.isSafeInteger(c.expires_at)
       || typeof c.actor_subject!=='string' || c.actor_subject.length>250 || c.actor_subject.length===0
       || raw(c.challenge_nonce).length!==32)throw Error('Invalid challenge context');
    // Same canonical JSON property order as Python json.dumps(sort_keys=True).
    return encoder.encode(JSON.stringify(c));
  }
  async function verify(key) {
    if(!subtle)throw Error('WebCrypto unavailable; secure origin required');
    if(raw(key.challenge_nonce).length!==32 || raw(key.challenge_signature).length!==96)throw Error('Invalid signed challenge');
    const pub=await subtle.importKey('spki',raw(key.device_spki),{name:'ECDSA',namedCurve:'P-384'},false,['verify']);
    const der=raw(key.challenge_spki);
    await subtle.importKey('spki',der,{name:'ECDH',namedCurve:'P-384'},false,[]);
    const transcript=join(SIGN_DOMAIN,metadata(key),new Uint8Array([0]),der);
    if(!await subtle.verify({name:'ECDSA',hash:'SHA-384'},pub,raw(key.challenge_signature),transcript))
      throw Error('Endpoint-signed challenge verification failed');
    const digest=await subtle.digest('SHA-256',raw(key.device_spki));
    return Array.from(new Uint8Array(digest),v=>v.toString(16).padStart(2,'0')).join('');
  }
  async function seal(password,key) {
    if(typeof password!=='string' || password.length<16 || password.length>256)
      throw Error('Full custom password must contain 16-256 characters');
    await verify(key);
    const recipient=await subtle.importKey('spki',raw(key.challenge_spki),{name:'ECDH',namedCurve:'P-384'},false,[]);
    const ephemeral=await subtle.generateKey({name:'ECDH',namedCurve:'P-384'},true,['deriveBits']);
    const shared=await subtle.deriveBits({name:'ECDH',public:recipient},ephemeral.privateKey,384);
    const material=await subtle.importKey('raw',shared,'HKDF',false,['deriveKey']);
    const aes=await subtle.deriveKey({name:'HKDF',hash:'SHA-384',salt:raw(key.challenge_nonce),info:DOMAIN},
                                    material,{name:'AES-GCM',length:256},false,['encrypt']);
    const nonce=globalThis.crypto.getRandomValues(new Uint8Array(12));
    const ciphertext=await subtle.encrypt({name:'AES-GCM',iv:nonce,additionalData:metadata(key),tagLength:128},
                                           aes,encoder.encode(password));
    const spki=await subtle.exportKey('spki',ephemeral.publicKey);
    return {v:1,ephemeral_spki:b64(new Uint8Array(spki)),nonce:b64(nonce),sealed:b64(new Uint8Array(ciphertext))};
  }
  globalThis.AegisM42Seal=Object.freeze({verify,seal});
})();
