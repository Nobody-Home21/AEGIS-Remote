import {SMALL as MAX,LIMIT,safeName,batch,cleanup,isId,label as bytesLabel} from './bulk.mjs';
import {printClient,embedded} from './print.mjs';
import {inputPanel} from './input.mjs';
import {groups,setupDirectory,setupReports} from './library.mjs';
import {Room,coordinates} from './room.mjs';
import {Link,apiClient,hostKeys,newId,unchanged,hash,validCode,codeOf,pending,approved} from './channel.mjs';
const $=id=>document.getElementById(id);
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text!=null)e.textContent=text;if(cls)e.className=cls;return e};
const set=(id,text)=>$(id).textContent=text;
const show=(id,v=true)=>$(id).hidden=!v;
const group=s=>s?.match(/.{1,4}/g)?.join(' ')||'';
const digits=s=>s.replace(/[\s-]/g,'');
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const icon=name=>{
  const ns='http://www.w3.org/2000/svg',s=document.createElementNS(ns,'svg'),use=document.createElementNS(ns,'use');
  use.setAttribute('href','#i-'+name);s.setAttribute('aria-hidden','true');s.classList.add('g');s.append(use);return s;
};
for(const i of document.querySelectorAll('[data-icon]'))i.replaceWith(icon(i.dataset.icon));
function btn(label,fn,cls='flat'){
  const b=el('button',label,cls);b.type='button';b.onclick=fn;return b;
}
if(globalThis.indexedDB)cleanup().catch(()=>{});
$('clearParts').onclick=async()=>{
  if(current||!confirm('Delete all partial downloads in this browser profile? Active transfers in other tabs may stop.'))return;
  try{await cleanup(true);toast('Partial files removed.')}catch{toast('Could not clear partial files.')}
};
const pages={home:['Remote support','Get help with this computer or connect to another device.'],
  devices:['Devices','Find a computer by name or support ID. Star frequently used devices.'],
  history:['Session history','Review recent requests and close any that are still open.'],
  settings:['Settings','Manage your local preferences and check your connection.']};
const ROOT=new URL('api/',location.href).href;
const local=globalThis.crypto?.getRandomValues?newId(32):'';
const api=apiClient(ROOT,local);
const editContact=setupDirectory(api,()=>refresh(true),toast);
setupReports(api,toast);
let me,desk,tab='home',current=null,up=false,busy=false,refreshing=false,advertising=true,nextPulse=0,
    page=0,loaded='',toastTimer,checked=0,sequence=0,ctx;
const defaults={appearance:'light',quality:'normal',allowFiles:true,sound:false,stars:[]};
const preferenceKey='aegis.assist.v1';
let prefs={...defaults,stars:[]};
try{
  const p=JSON.parse(localStorage.getItem(preferenceKey));
  if(p&&Array.isArray(p.stars)&&['light','dark','system'].includes(p.appearance)&&['high','normal','low','ultra'].includes(p.quality))
    prefs={...prefs,...p};
}catch{}
const theme=matchMedia('(prefers-color-scheme: dark)');
function applyPrefs(){
  for(const k of ['appearance','quality'])$(k).value=prefs[k];
  for(const k of ['sound','allowFiles'])$(k).checked=prefs[k];
  const dark=prefs.appearance==='dark'||prefs.appearance==='system'&&theme.matches;
  document.documentElement.classList.toggle('dark',dark);$('theme').setAttribute('aria-pressed',dark);
}
function savePrefs(){
  applyPrefs();try{localStorage.setItem(preferenceKey,JSON.stringify(prefs))}catch{toast('Settings will reset when you leave.')}
}
function toast(message){
  clearTimeout(toastTimer);set('toast',message);show('toast');toastTimer=setTimeout(()=>show('toast',false),4200);
}
function notice(msg=''){set('notice',msg);show('notice',!!msg)}
function popup(topic,...paras){
  set('topic',topic);$('description').replaceChildren(...paras.map(p=>el('p',p)));
  $('popup').showModal();
}
function help(){popup('Connect safely',
  'Give the person helping you your support ID over a trusted call. The helper enters it and selects Connect.',
  'Check the name and requested access. Decline unexpected requests. After approval, compare every fingerprint group by phone. Give the one-time code only to your verified helper.',
  'Select a screen, window or tab when you are ready. Browser sharing allows viewing, chat and accepted files. The desktop host allows file offers in view-only sessions. Remote input requires separate approval and disables transfers. The host can opt into drag, navigation and reviewed typing.',
  embedded?'Use the Print button in the app toolbar with an approved preview. Open the system browser before pairing for file downloads, reports and calls.':'In view-only mode you can reoffer large files to resume. Use Print on partner’s device between browser desks to send a preview for approval.',
  'Both people can draw on a shared browser screen. Use Tools to request a call, switch presenters or request a recording. Recording needs the presenter’s approval.',
  'Pause hides the screen and stops recording. Calls continue until you hang up or end the session. Treat downloaded files as untrusted.')}
function clickSound(){
  if(!prefs.sound)return;
  try{ctx??=new AudioContext();const note=ctx.createOscillator(),vol=ctx.createGain();
    note.connect(vol);vol.connect(ctx.destination);vol.gain.setValueAtTime(.04,ctx.currentTime);
    vol.gain.exponentialRampToValueAtTime(.001,ctx.currentTime+.42);note.frequency.value=680;note.start();note.stop(ctx.currentTime+.45);
  }catch{}
}
$('guide').onclick=$('how').onclick=help;
$('dismiss').onclick=()=>$('popup').close();
theme.addEventListener('change',applyPrefs);applyPrefs();
$('theme').onclick=()=>{prefs.appearance=document.documentElement.classList.contains('dark')?'light':'dark';savePrefs()};
for(const k of ['appearance','quality','sound','allowFiles'])$(k).onchange=e=>{
  prefs[k]=e.target.type==='checkbox'?e.target.checked:e.target.value;savePrefs();if(k==='sound')clickSound();
};
$('reset').onclick=()=>{prefs={...defaults,stars:[]};savePrefs();toast('Preferences reset.')};
$('practice').onclick=()=>window.open(new URL('./',location.href).href,'_blank','noopener,noreferrer');
function navigate(to){
  tab=to;loaded='';page=0;
  for(const b of document.querySelectorAll('[data-page]')){
    if(b.dataset.page===to)b.setAttribute('aria-current','page');else b.removeAttribute('aria-current');
  }
  set('heading',pages[to][0]);set('crumb',pages[to][0]);set('subtitle',pages[to][1]);
  document.title=pages[to][0]+' · AEGIS';
  for(const p of Object.keys(pages))show(p,p===to||(to==='home'&&p==='devices'&&me?.role!=='host')||(to==='home'&&p==='history'&&me?.role==='host'));
  show('practice',!embedded&&to==='home'&&(me?.local||me?.role==='technician'&&desk?.reporting));
  if(me?.role==='technician'&&desk?.reporting)$('practice').lastChild.textContent='New session tab';
  if(to==='home'&&me?.role==='host')set('subtitle','Give your support ID to a trusted helper. Approve only requests you expect.');
  if(to==='home'&&me?.role==='technician')set('subtitle','Connect with an enrolled computer that is ready to receive support.');
  render();window.scrollTo(0,0);
}
for(const b of document.querySelectorAll('[data-page]'))b.onclick=()=>navigate(b.dataset.page);
$('account').onclick=()=>navigate('settings');
function identity(){
  if(embedded){
    for(const item of ['saveChat','saveReport','downloadCSV','clearParts'])show(item,false);
    $('allowFiles').parentElement.firstChild.textContent='Allow incoming print requests';
  }
  show('groupFilter',!!desk.reporting);show('reports',!!desk.reporting);
  set('who',me.alias);set('initial',me.alias.slice(0,1).toUpperCase());
  set('role',me.local?'Local practice':me.role==='host'?'Host':'Technician');
  set('myid',group(me.support_id));show('receive',me.role!=='technician');show('connect',me.role!=='host');
  document.querySelector('[data-page=devices]').hidden=me.role==='host';
  set('location',me.local?'Local practice · This computer only':me.tenant+' · Certificate authenticated');
  $('copy').disabled=!me.support_id;
  $('properties').replaceChildren();
  for(const [name,val] of Object.entries({Hub:location.origin,Mode:me.local?'Local practice':'Client certificate',Workspace:me.tenant,Device:me.alias,'Device fingerprint':me.fingerprint})){
    $('properties').append(el('dt',name),el('dd',val));
  }
  navigate(tab);
}
function status(){
  const ok=up&&advertising;
  $('health').classList.toggle('on',up);set('health',up?'Hub connected':'Hub unavailable');
  $('available').classList.toggle('on',ok);set('available',ok?'Ready to receive requests':up?'You are offline':'Connection interrupted');
  set('toggle',advertising?'Go offline':'Go online');
  $('toggle').disabled=busy||!me||!up||!!current;
  $('request').disabled=busy||!up||!!current;
}
function empty(root,heading,note){
  const box=el('div',null,'empty'),pic=el('img'),text=el('div');pic.src='workspace.svg';pic.alt='';
  text.append(el('b',heading),el('p',note));box.append(pic,text);root.append(box);
}
function labels(cls,items){const d=el('div',null,cls+' labels');for(const item of items)d.append(el('span',item));return d}
function choose(d){
  if(!d.online)return;
  navigate('home');$('remote').value=group(d.support_id);$('remote').focus();
}
function render(){
  if(!desk)return;
  const team=groups(desk.devices);
  const key=JSON.stringify([team,tab,page,$('filter').value,$('search').value,prefs.stars,desk.devices,desk.recent,$('historyFilter').value]);
  if(key===loaded)return;loaded=key;
  const query=$('search').value.trim().toLowerCase(),filter=$('filter').value;
  const star=d=>prefs.stars.includes(me.tenant+'/'+d.support_id);
  const list=desk.devices.filter(d=>(!team||d.team===team)&&(filter==='all'||(filter==='online'?d.online:star(d)))&&
    (!query||[d.alias,d.label,d.team,d.memo].some(v=>v?.toLowerCase().includes(query))||d.support_id.includes(digits(query))))
    .sort((a,b)=>Number(star(b))-Number(star(a))||Number(b.online)-Number(a.online)||a.alias.localeCompare(b.alias));
  const n=tab==='home'?5:12,count=Math.max(1,Math.ceil(list.length/n));page=Math.min(page,count-1);
  const rows=$('rows');rows.replaceChildren();
  if(list.length)rows.append(labels('device',['Device','Support ID','Status','']));
  else if(team||query||filter!=='all')empty(rows,'No devices match','Try another name, support ID or filter.');
  else empty(rows,'No other devices yet',me.local?'Open a second desk to try a local session. Each tab receives its own support ID.':'Enrolled computers appear here when the hub makes them available.');
  for(const d of list.slice(page*n,page*n+n)){
    const row=el('div',null,'device'),label=el('div',null,'row');
    const id=me.tenant+'/'+d.support_id, fav=btn('',()=>{
      prefs.stars=star(d)?prefs.stars.filter(k=>k!==id):[id,...prefs.stars].slice(0,300);savePrefs();render();
    },'icon star');
    fav.append(icon('star'));fav.setAttribute('aria-label','Favorite '+d.alias);fav.setAttribute('aria-pressed',star(d));
    const details=desk.reporting?btn('',()=>editContact(d,desk.persistent),'deviceDetails'):el('div',null,'deviceDetails');
    const summary=el('span');
    summary.append(el('b',d.label||d.alias));
    if(d.team||d.label)summary.append(el('small',[d.team,d.label?d.alias:''].filter(Boolean).join(' · ')));
    details.append(summary);
    if(desk.reporting){details.append(icon('pen'));details.title='Edit device details';details.setAttribute('aria-label','Edit '+d.alias)}
    label.append(fav,icon('screen'),details);label.title=d.alias;
    const action=btn('Select',()=>choose(d));action.append(icon('more'));action.disabled=!d.online;
    row.append(label,el('code',group(d.support_id)),el('span',d.online?'Online':'Offline','state'+(d.online?' on':'')),action);rows.append(row);
  }
  show('pages',count>1);set('page',(page+1)+' / '+count);set('total',list.length+' devices');
  $('prev').disabled=page===0;$('next').disabled=page+1>=count;
  const events=$('events'),f=$('historyFilter').value;
  const items=desk.recent.filter(s=>f==='all'||(f==='open')===[approved,pending].includes(s.phase));
  events.replaceChildren();
  if(items.length)events.append(labels('event',['Device','Requested','Access','Status','']));
  else empty(events,'No matching sessions','Requests you send or receive will appear here.');
  for(const s of items){
    const row=el('div',null,'event'),name=el('div'),open=[approved,pending].includes(s.phase);
    name.append(el('b',s.peer),el('code',group(s.support_id)));
    const state=({pending:'Pending',revoked:'Closed',denied:'Declined',expired:'Expired'})[s.phase]||(s.relay_started?'Paired':'Approved');
    row.append(name,el('span',new Date(s.created_at).toLocaleString()),el('span',s.requested_control?'Remote input':'View only'),el('span',state,'state'+(open?' on':'')));
    if(open)row.append(btn('Close',async()=>{try{await api('sessions/'+s.id,'DELETE');refresh()}catch{notice('Could not confirm closure. Refresh and try again.')}}));
    events.append(row);
  }
}
$('groupFilter').onchange=$('filter').onchange=$('search').oninput=()=>{page=0;render()};
$('historyFilter').onchange=render;
$('prev').onclick=()=>{page--;render()};$('next').onclick=()=>{page++;render()};
async function copy(id){
  try{await navigator.clipboard.writeText($(id).textContent);if(id==='myid')toast('Support ID copied.');else $('copySecret').title='Copied'}
  catch{const r=document.createRange();r.selectNodeContents($(id));const s=getSelection();s.removeAllRanges();s.addRange(r);if(id==='myid')toast('Press Ctrl+C to copy the selection.')}
}
$('copy').onclick=()=>copy('myid');$('copySecret').onclick=()=>copy('secret');
async function pulse(){
  if(me?.role!=='technician'&&advertising&&Date.now()>=nextPulse){
    await api('online','PUT');nextPulse=Date.now()+15000;
  }
}
async function refresh(manual=false){
  if(refreshing||busy||current?.link)return;
  refreshing=true;const run=sequence;
  try{
    const d=await api('desk');
    if(run!==sequence||busy)return;
    if(me&&d.me.fingerprint!==me.fingerprint)throw Error('Identity changed. Reload the workspace.');
    const first=!me;me=d.me;desk=d;
    $('clicks').disabled=d.policy?.allow_control===false;
    if($('clicks').disabled)$('clicks').checked=false;
    if(first)identity();
    await pulse();
    if(run!==sequence||busy)return;
    if(!up||manual)notice();
    up=true;checked=Date.now();render();
    if(current){
      const c=current;
      const s=d.recent.find(x=>x.id===c.s.id);
      if(!s||!unchanged(c.s,s))return end('The session changed or was removed.');
      if(s.phase!==pending&&s.phase!==approved)return end(s.phase==='denied'?'The host declined your request.':'The request closed or expired.',false);
      if(s.phase===approved&&c.s.phase===pending&&!c.host){
        c.s=s;c.joinUntil=Date.parse(s.expires_at)-45000;set('step','Verify the host');set('detail','Compare the fingerprint by phone before entering the code.');
        set('finger',group(s.attended_fingerprint));show('verify');show('unlock');$('match').focus();
      }
    }else if(advertising&&me.role!=='technician'){
      const s=d.recent.find(x=>x.phase===pending&&x.host_key===me.fingerprint);
      if(s)incoming(s);
    }
  }catch(e){
    up=false;notice(e.message+' Check the hub and your certificate.');
    if(current&&Date.now()-checked>10000)end('The hub is unavailable. Request cancelled.');
  }finally{refreshing=false;status()}
}
$('refresh').onclick=()=>refresh(true);
$('toggle').onclick=async()=>{
  if(current||busy)return;
  busy=true;sequence++;status();
  try{await api(advertising?'offline':'online','PUT');advertising=!advertising;nextPulse=Date.now()+15000;notice()}
  catch(e){notice(e.message)}
  finally{busy=false;status();refresh()}
};
function pairing(s,host,peer){
  for(const id of ['popup','deviceModal','workModal','reportModal'])if($(id).open)$(id).close();
  sequence++;current={s,host,peer,urls:[],files:null};
  for(const id of ['verify','displayCode','unlock','approve'])show(id,false);
  $('match').checked=false;$('pass').value='';$('pass').setCustomValidity('');
  set('cancel',host?'Decline':'Cancel request');set('partner',peer+' · '+(s.requested_control?'Remote input':'View only'));
  set('countdown','Pending');set('secret','');set('finger','');
  $('pairing').showModal();status();
}
function incoming(s){
  pairing(s,true,s.peer);clickSound();set('step','Incoming support request');
  const blocked=s.requested_control;
  set('detail',blocked?'This browser cannot grant mouse clicks. Decline this request and ask for view only, or use the desktop host.':
    'Check the helper’s identity by phone. Approval creates a pairing code. You choose what to share after pairing.');
  show('approve',!blocked);$('cancel').focus();
}
$('connect').onsubmit=async e=>{
  e.preventDefault();if(busy||current||!up)return;
  const support_id=digits($('remote').value);
  if(!/^\d{16}$/.test(support_id)||support_id===me.support_id){notice('Enter a different computer’s 16-digit support ID.');$('remote').focus();return}
  busy=true;sequence++;status();notice();
  try{
    const request_id=newId(),allow_control=$('clicks').checked;
    const s=await api('sessions','POST',{request_id,support_id,allow_control});
    if(s.request_id!==request_id||s.technician_key!==me.fingerprint||s.tenant!==me.tenant||s.requested_control!==allow_control||s.support_id!==support_id||s.phase!==pending)throw Error('The request did not match your selection.');
    pairing(s,false,desk.devices.find(d=>d.support_id===support_id)?.alias||group(support_id));
    set('step','Waiting for approval');set('detail','Ask the person at the other computer to review your request. Keep your call connected.');
  }catch(err){notice(err.message)}
  finally{busy=false;status()}
};
$('approve').onclick=async()=>{
  const c=current;if(!c?.host||c.s.requested_control||busy)return;
  busy=true;sequence++;$('approve').disabled=true;
  try{
    const keys=await hostKeys();if(c!==current)return;
    const s=await api('sessions/'+c.s.id+'/decision','POST',{approve:true,allow_control:false,host_identity_sec1:keys.publicKey});
    if(c!==current)return;
    if(!unchanged(c.s,s)||s.attended_public_key!==keys.publicKey||s.phase!==approved)throw Error('Approval changed.');
    c.s=s;c.keys=keys;set('finger',group(keys.pin));set('secret',group(keys.code));
    set('step','Confirm your helper');set('detail','Compare all five fingerprint groups by phone. If they match, read your helper the one-time code.');
    set('cancel','Cancel pairing');show('approve',false);show('verify');show('displayCode');c.joinUntil=Date.now()+44000;connect(c);
  }catch(e){if(current===c)end(e.message)}
  finally{busy=false;$('approve').disabled=false}
};
$('pass').oninput=()=>$('pass').setCustomValidity('');
$('unlock').onsubmit=e=>{
  e.preventDefault();const c=current;if(!c||c.host||busy||c.link||!$('match').checked)return;
  const code=codeOf($('pass').value);
  if(!validCode(code)){$('pass').setCustomValidity('Enter the 16-character code.');$('pass').reportValidity();return}
  $('pass').value='';show('unlock',false);c.keys={code};set('step','Connecting securely');set('detail','Checking the one-time code with the host.');connect(c);
};
function connect(c){
  if(c!==current||c.link)return;
  c.link=new Link({s:c.s,host:c.host,me,keys:c.keys,base:ROOT,api,capabilities:c.host?{desk:59,features:61}:{desk:59},
    onready:hello=>{if(current===c)live(c,hello)},ondata:msg=>{if(current===c)return incomingData(c,msg)},
    onend:msg=>{if(current===c)end(msg)}});
  c.link.connect().catch(e=>{if(current===c)end(e.message)});
}
function cancel(){
  if(!current)return;
  if(current.host&&current.s.phase===pending&&!busy){
    const id=current.s.id;
    busy=true;end('Request declined.',false);
    api('sessions/'+id+'/decision','POST',{approve:false,allow_control:false,host_identity_sec1:''})
      .catch(()=>notice('Decline could not be confirmed.')).finally(()=>{busy=false;refresh()});
  }else end('Session cancelled.');
}
$('cancel').onclick=cancel;$('pairing').oncancel=e=>{e.preventDefault();cancel()};
function closeMedia(c){
  c.generation=(c.generation||0)+1;
  clearTimeout(c.capture);
  for(const track of c.media?.getTracks()||[]){track.onended=null;track.stop()}
  if(c.video){c.video.pause();c.video.srcObject=null;c.video.remove()}
  c.media=null;c.video=null;
}
function end(reason='Session ended.',revoke=true,leaving=false){
  const c=current;if(!c)return;
  c.fileQueue=[];show('dropBox',false);
  current=null;sequence++;c.input?.close();c.print?.close();closeMedia(c);c.room?.dispose();
  c.link?.close(reason);clearTimeout(c.files?.deadline);
  for(const url of c.urls)URL.revokeObjectURL(url);
  if(revoke)api('sessions/'+c.s.id,'DELETE',undefined,true).catch(()=>{if(!leaving)notice('Could not confirm closure with the hub. Check session history.')});
  if(document.fullscreenElement)document.exitFullscreen().catch(()=>{});
  $('pairing').close();show('live',false);show('shell');
  for(const id of ['messages','secret','finger','transfer','partner','liveName'])$(id).replaceChildren();
  for(const id of ['pass','message','file'])$(id).value='';
  $('clicks').checked=false;$('attach').disabled=false;show('transfer',false);$('picture').width=1;$('picture').height=1;
  if(!leaving){toast(reason);status();setTimeout(refresh,180)}
}
$('stop').onclick=()=>end();
window.addEventListener('pagehide',()=>{
  if(current)end('Closed',true,true);
  if(me?.role!=='technician'&&me?.local)api('offline','PUT',undefined,true).catch(()=>{});
});
window.addEventListener('pageshow',e=>{if(e.persisted)location.reload()});
function note(text,mine=false,label=''){
  current?.room?.log(label||(mine?'You':current.peer),text);
  const row=el('p',null,mine?'mine':'');
  row.append(el('small',label||(mine?'You':current.peer)),document.createTextNode(text));
  const feed=$('messages');feed.append(row);while(feed.children.length>150)feed.firstChild.remove();
  feed.scrollTop=feed.scrollHeight;
  if(!mine&&$('sidebar').hidden)set('unread','•');
  return row;
}
function chat(open){
  if(open)current?.room?.tools(false);
  show('sidebar',open);$('showChat').setAttribute('aria-pressed',open);
  if(open){set('unread','');$('messages').scrollTop=$('messages').scrollHeight}
}
$('hideChat').onclick=()=>chat(false);$('showChat').onclick=()=>chat($('sidebar').hidden);
$('talk').onsubmit=e=>{
  e.preventDefault();const content=$('message').value.trim();
  if(content&&current?.link.live){current.link.send({type:'chat',content});note(content,true);$('message').value=''}
};
function arm(v){
  current?.input?.arm(v);
  $('picture').classList.toggle('armed',v);$('mouse').setAttribute('aria-pressed',v);
  show('twice',v&&!!current?.double);$('twice').setAttribute('aria-pressed','false');
}
function cover(heading,detail,share=false){
  current?.room?.hide();
  arm(false);show('picture',false);$('picture').width=1;$('picture').height=1;show('cover');
  set('coverTitle',heading);set('coverNote',detail);show('share',share);
}
function fit(actual=false){
  $('stage').classList.toggle('actual',actual);set('zoom',actual?'Fit to window':'Actual size');
}
$('zoom').onclick=()=>fit(!$('stage').classList.contains('actual'));
$('full').onclick=async()=>{try{if(document.fullscreenElement)await document.exitFullscreen();else await $('live').requestFullscreen()}catch{toast('Full screen is unavailable in this browser.')}};
$('mouse').onclick=()=>{
  const c=current;if(!c||c.host||!c.s.approved_control||$('picture').hidden)return;
  arm(!$('picture').classList.contains('armed'));
};
$('twice').onclick=()=>{
  const active=$('twice').getAttribute('aria-pressed')==='true';
  $('twice').setAttribute('aria-pressed',String(!active));
  if(!active)toast('The next left click will be a double click.');
};
function clickAt(e){
  e.preventDefault();
  const c=current,canvas=$('picture');
  if(c?.input?.blockClick()||!c||c.host||!c.s.approved_control||!c.link.live||!canvas.classList.contains('armed')||canvas.hidden||Date.now()-c.frameAt>1100)return;
  const pt=coordinates(e,canvas);if(!pt)return;
  const [x,y]=pt;
  const double=c.double&&$('twice').getAttribute('aria-pressed')==='true';
  const button=e.type==='wheel'?(e.deltaY<0?'up':'down'):e.type==='contextmenu'?'right':double?'double':'left';
  if(button==='double')$('twice').setAttribute('aria-pressed','false');
  c.link.send({type:'click',seq:c.drawn,x,y,button});

}
$('picture').onclick=clickAt;$('picture').oncontextmenu=clickAt;
$('picture').addEventListener('wheel',e=>{
  const c=current;
  if(!c?.wheel||!$('picture').classList.contains('armed')||!e.deltaY)return;
  e.preventDefault();if(Date.now()-(c.lastWheel||0)<200)return;
  c.lastWheel=Date.now();clickAt(e);
},{passive:false});
function switchSide(c,local){
  if(c!==current||!c.link.collaboration)return;
  closeMedia(c);c.room.hide();c.seq=0;c.frameAt=0;c.paused=false;
  c.presenting=local;c.link.viewer=!local;c.link.partial=null;
  show('pause',false);show('change',false);show('zoom',!local);
  set('scope',local?'Presenting':'Viewing');set('stats','Presenter changed');fit();
  if(local)cover('Your turn to present','Choose a tab, window or screen. Nothing is visible yet.',!!navigator.mediaDevices?.getDisplayMedia);
  else cover('Waiting for a picture','Your partner will choose what to share.');
  c.room.toolbar();
  note('Presenting sides switched. Control permissions are unchanged.',false,'AEGIS');
}
function showPicture(c,source){
  const screen=$('picture'),w=source.width,h=source.height;
  if(screen.width!==w||screen.height!==h){screen.width=w;screen.height=h}
  screen.getContext('2d',{alpha:false}).drawImage(source,0,0);
  c.drawn=c.seq;c.frameAt=Date.now();show('picture');show('cover',false);c.room.picture();
  if(c.autoArm){c.autoArm=false;if(c.s.approved_control&&!document.hidden&&document.hasFocus())arm(true)}
}
function live(c,hello){
  c.started=Date.now();c.seq=0;c.frameAt=0;c.generation=0;c.paused=false;
  c.autoArm=!!(!c.host&&c.s.approved_control);
  c.fileSupport=!c.s.requested_control&&(c.host||hello.files===true);
  c.v61=!c.host&&hello.features===61;
  if(c.v61)c.link.send({type:'features',version:61});
  c.presenting=c.host;c.quality=prefs.quality;c.wheel=hello.wheel===true;c.double=hello.double===true;c.fileQueue=[];
  c.link.collaboration=hello.desk===59;
  c.embedded=embedded;
  $('file').multiple=c.link.collaboration;
  set('dropBox',c.link.collaboration?'Drop up to six files to offer them for review':'Drop one file for review');
  c.link.shareText=c.fileSupport&&(c.link.collaboration||hello.clipboard===true);
  c.link.largeFrames=c.link.collaboration||hello.desktop===59;
  if(!c.link.largeFrames&&c.quality==='ultra')c.quality='high';
  c.room=new Room(c,{chat,note,toast,jpegSize,disarm:()=>arm(false),switchSide:local=>switchSide(c,local)});
  c.bulk=batch(c,{chat,note,button:btn,panel:(f,t)=>fileUI(c,f,t),finish:t=>clearFile(c,t),active:()=>current===c,allow:()=>prefs.allowFiles&&!embedded});
  c.print=printClient(c,{active:()=>current===c,sizeOf:jpegSize,toast,send:job=>queueFiles([job.file],job.pages)});
  c.input=inputPanel(c,hello,{toast,arm,active:()=>current===c,coordinates});
  show('printRequest',c.v61&&c.link.collaboration&&c.fileSupport);
  set('secret','');set('finger','');$('pass').value='';$('pairing').close();show('shell',false);show('live');
  set('clock','00:00');set('liveName',c.peer);set('scope',c.s.approved_control?(hello.advanced?'Extended input':'View & click'):'View only');
  show('mouse',!c.host&&c.s.approved_control);show('pause',false);show('change',false);show('attach',c.fileSupport&&!embedded);
  show('full',!!document.fullscreenEnabled);show('zoom',!c.host);
  set('stats','Encrypted connection');set('unread','');chat(!matchMedia('(max-width:750px)').matches);fit();arm(false);
  note('Session connected. Messages clear when the session ends.',false,'AEGIS');
  if(c.host){
    const supported=!!navigator.mediaDevices?.getDisplayMedia;
    cover('Connected to '+c.peer,supported?'Choose a tab, window or screen. Nothing is visible to your helper until you select a source.':'This browser cannot share a display. Use chat, or reopen the workspace in desktop Chrome or Edge.',supported);
  }else cover('Waiting for the host','The shared screen will appear here. You can use chat while you wait.');
}
const profiles={ultra:[3840,2160,.87,170],normal:[1440,900,.76,115],high:[1920,1080,.86,90],low:[960,600,.62,245]};
async function capture(c,generation){
  if(c!==current||generation!==c.generation||c.paused)return;
  const [w,h,q,interval]=profiles[c.quality];
  const limit=c.link.largeFrames?2097152:250000;
  try{
    const video=c.video;
    if(!c.link.busy&&video.readyState>=2&&video.videoWidth&&video.videoHeight){
      const canvas=c.buffer??=el('canvas');
      let scale=Math.min(1,w/video.videoWidth,h/video.videoHeight),blob;
      for(let i=0;i<4;i++){
        canvas.width=Math.max(1,Math.round(scale*video.videoWidth));
        canvas.height=Math.max(1,Math.round(scale*video.videoHeight));
        canvas.getContext('2d',{alpha:false}).drawImage(video,0,0,canvas.width,canvas.height);
        blob=await new Promise(resolve=>canvas.toBlob(resolve,'image/jpeg',Math.max(.44,q-i*.1)));
        if(!blob)throw Error('No picture');
        if(blob.size<=limit)break;
        scale*=.72;
      }
      const buf=await blob.arrayBuffer();
      if(c!==current||generation!==c.generation||c.paused)return;
      if(buf.byteLength>limit)throw Error('Picture too large');
      c.link.picture(++c.seq,canvas.width,canvas.height,buf);
      showPicture(c,canvas);
      set('stats',canvas.width+' × '+canvas.height+' · Sharing');
    }
    if(c===current&&generation===c.generation)c.capture=setTimeout(()=>capture(c,generation),interval);
  }catch{if(c===current&&generation===c.generation)end('Capture failed. Sharing stopped.')}
}
async function chooseScreen(){
  const c=current;if(!c?.presenting||!c.link.live||c.choosing||c.room.outbound?.kind==='handoff')return;
  c.choosing=true;
  closeMedia(c);c.link.send({type:'pause'});c.paused=true;
  show('pause',false);show('change',false);cover('Select your screen','Use your browser’s sharing dialog to select a source.');
  let stream;
  try{
    stream=await navigator.mediaDevices.getDisplayMedia({audio:false,video:{frameRate:{ideal:12,max:20}},selfBrowserSurface:'exclude'});
    if(c!==current){stream.getTracks().forEach(t=>t.stop());return}
    c.media=stream;
    const track=stream.getVideoTracks()[0];
    track.onended=()=>{if(c===current&&c.media===stream)end('Screen sharing stopped.')};
    // Some WebKit surfaces suspend the first media sink. Reattach the approved
    // stream once. Never repeat the source picker without user interaction.
    for(let attempt=0;attempt<2;attempt++){
      const sink=c.video=el('video');
      sink.muted=true;sink.playsInline=true;sink.autoplay=true;
      sink.className='source';sink.setAttribute('aria-hidden','true');$('live').append(sink);
      sink.srcObject=stream;
      let timer;
      try{
        await Promise.race([sink.play(),new Promise((_,reject)=>{
          timer=setTimeout(()=>reject(Error('Display capture timed out.')),attempt?5000:3000);
        })]);
        break;
      }catch(error){
        if(c!==current||c.media!==stream)return;
        if(attempt||error.message!=='Display capture timed out.')throw error;
        sink.pause();sink.srcObject=null;sink.remove();
      }finally{clearTimeout(timer)}
    }
    if(c!==current||c.media!==stream||track.readyState!=='live'){closeMedia(c);return}
    c.paused=false;set('pause','Pause sharing');show('pause');show('change');
    cover('Your screen is being shared','Your helper can see the selected source. Pause before opening private information.');
    capture(c,c.generation);
  }catch{
    stream?.getTracks().forEach(t=>t.stop());
    if(c===current){closeMedia(c);cover('Nothing is being shared','Selection was cancelled or blocked by the browser. Chat remains available.',true)}
  }finally{c.choosing=false;if(c===current)c.room.toolbar()}
}
$('share').onclick=$('change').onclick=chooseScreen;
$('pause').onclick=()=>{
  const c=current;if(!c?.presenting||!c.media)return;
  c.paused=!c.paused;c.generation++;clearTimeout(c.capture);
  for(const t of c.media.getVideoTracks())t.enabled=!c.paused;
  if(c.paused){
    c.link.send({type:'pause'});cover('Sharing paused','No new pictures are being sent. Chat remains available.');
    set('stats','Paused');set('pause','Resume sharing');
  }else{
    set('pause','Pause sharing');cover('Your screen is being shared','Your helper can see the selected source.');capture(c,c.generation);
  }
};
// Bound compressed size and decoded size before asking the browser to decode.
function jpegSize(b){
  if(b[0]!==255||b[1]!==216)return null;
  for(let i=2;i+9<b.length;){
    if(b[i++]!==255)return null;
    const tag=b[i++],len=(b[i]<<8)+b[i+1];
    if(len<2||i+len>b.length||tag===0xda)return null;
    if(tag===0xc0||tag===0xc2)return [(b[i+5]<<8)+b[i+6],(b[i+3]<<8)+b[i+4]];
    i+=len;
  }
  return null;
}
async function incomingData(c,m){
  const fail=()=>{throw Error('Invalid session message')};
  if(m.type==='features'&&c.host&&c.link.collaboration&&!c.v61&&m.version===61){
    c.v61=true;show('printRequest',c.fileSupport);return;
  }
  if(m.type==='input-status'&&c.input?.status(m))return;
  if(m.type==='image'){
    const size=m.data instanceof Uint8Array&&jpegSize(m.data);
    if(!(m.data instanceof Uint8Array)||c.presenting||!size||m.w!==size[0]||m.h!==size[1]||!m.w||!m.h||m.w>3840||m.h>3840||m.w*m.h>8294400||m.seq!==c.seq+1)fail();
    c.seq=m.seq;
    if(document.hidden){arm(false);return}
    const bitmap=await createImageBitmap(new Blob([m.data],{type:'image/jpeg'}));
    try{
      if(c!==current)return;
      if(bitmap.width!==m.w||bitmap.height!==m.h)fail();
      showPicture(c,bitmap);
      set('stats',m.w+' × '+m.h+(c.delay!=null?' · '+c.delay+' ms':''));
    }finally{bitmap.close()}
  }else if(m.type==='pause'&&!c.presenting){
    if(c.link.partial){if(c.link.partial.seq!==c.seq+1)fail();c.seq++;c.link.partial=null}
    cover('Sharing paused','The host has stopped sending pictures.');set('stats','Paused')}
  else if(m.type==='chat'&&typeof m.content==='string'&&m.content.length<=800)note(m.content);
  else if(m.type==='pong'&&Number.isSafeInteger(m.at))c.delay=Math.max(0,Date.now()-m.at);
  else if(m.type==='rejected'&&!c.host&&c.s.requested_control){arm(false);toast('The host refused this click. Check the current picture.')}
  else if(m.type==='revoke-click'&&!c.host){c.s.approved_control=false;arm(false);show('mouse',false);set('scope','View only');note('Remote input was disabled by the host.',false,'AEGIS')}
  else if(c.v61&&c.fileSupport&&(['bulk-offer','bulk-ack'].includes(m.type)||(c.files?.bulk&&['bytes','received','reject','abort'].includes(m.type))))await c.bulk.handle(m);
  else if(c.fileSupport&&['offer','accept','reject','bytes','received','abort'].includes(m.type))await fileMessage(c,m);
  else await c.room.handle(m);
}
function fileUI(c,f,title){
  const box=$('transfer');show('transfer');box.replaceChildren(el('b',title),el('div',f.name+' · '+bytesLabel(f.size)));
  const bar=el('progress');bar.max=f.size;bar.value=f.offset;box.append(bar);f.bar=bar;
  clearTimeout(f.deadline);f.deadline=setTimeout(()=>{
    if(current===c&&c.files===f){c.link.send({type:'abort',id:f.id});clearFile(c,'Transfer timed out.')}
  },120000);
}
function clearFile(c,text){
  clearTimeout(c.files?.deadline);c.files=null;show('transfer',false);$('transfer').replaceChildren();$('attach').disabled=false;
  if(text)note(text,false,'AEGIS');
  if(current===c&&c.fileQueue.length){$('attach').disabled=true;setTimeout(()=>nextFile(c),180)}
}
$('attach').onclick=()=>$('file').click();
$('file').onchange=()=>{
  const files=[...$('file').files];$('file').value='';
  queueFiles(files);
};
function queueFiles(files,pages=0){
  const c=current;
  if(!c?.link.live||!files.length||(embedded&&!pages))return;
  if(c.files||!c.fileSupport||c.fileQueue.length)return toast('This session is busy or does not allow files.');
  if(!c.link.collaboration&&files.length>1)return toast('This partner can review one file at a time. Wait until they save or discard it before offering another.');
  if(files.length>6||files.some(file=>file.size<1||file.size>(c.v61?LIMIT:MAX)||!safeName(file.name))){
    toast('Choose up to six files with simple names, 1 byte to '+(c.v61?'4 GiB':'16 MiB')+' each.');return;
  }
  c.fileQueue=files;chat(true);nextFile(c,pages);
}
for(const name of ['dragenter','dragover','dragleave','drop']){
  document.addEventListener(name,e=>{
    if(!current?.started||!Array.from(e.dataTransfer?.types||[]).includes('Files'))return;
    e.preventDefault();
    if(name==='drop'){show('dropBox',false);queueFiles([...e.dataTransfer.files]);return}
    if(name==='dragleave'){if(!e.relatedTarget)show('dropBox',false);return}
    const ok=!embedded&&current.fileSupport&&!current.files&&!current.fileQueue.length;
    e.dataTransfer.dropEffect=ok?'copy':'none';show('dropBox',ok);
  });
}
async function nextFile(c,pages=0){
  if(current!==c||c.files||!c.fileQueue.length||!c.link.live)return;
  const file=c.fileQueue.shift();
  const f=c.files={id:newId(),name:file.name,size:file.size,offset:0,state:'preparing'};$('attach').disabled=true;
  if(f.size>MAX)return c.bulk.offer(f,file);
  try{
    f.data=new Uint8Array(await file.arrayBuffer());f.digest=await hash(f.data);
    if(c!==current||c.files!==f)return;
    f.state='offered';c.link.send({type:'offer',id:f.id,name:f.name,size:f.size,digest:f.digest,...(pages?{printPages:pages}:{})});
    fileUI(c,f,'Waiting for acceptance');
    if(c.fileQueue.length)$('transfer').append(el('small',c.fileQueue.length+' more in queue'));
    $('transfer').append(btn(c.fileQueue.length?'Cancel queue':'Cancel',()=>{
      c.fileQueue=[];c.link.send({type:'abort',id:f.id});clearFile(c);
    }));
  }catch{if(current===c)clearFile(c,'Could not read this file.')}
};
async function sendFile(c,f){
  while(current===c&&c.files===f&&f.offset<f.size){
    if(c.link.busy){await delay(28);continue}
    const chunk=f.data.subarray(f.offset,f.offset+65536);c.link.chunk(f.id,chunk);f.offset+=chunk.byteLength;f.bar.value=f.offset;
  }
  if(current===c&&c.files===f)f.state='sent';
}
async function fileMessage(c,m){
  if(!isId(m.id))throw Error('Invalid file id');
  if(m.type==='offer'){
    if((m.printPages!==undefined&&(!c.v61||!c.link.collaboration||!Number.isInteger(m.printPages)||m.printPages<1||m.printPages>12||$('printDialog').open))||
       (embedded&&m.printPages===undefined)||!prefs.allowFiles||c.files||c.fileQueue.length||!safeName(m.name)||!Number.isInteger(m.size)||m.size<1||m.size>MAX||typeof m.digest!=='string'||!/^[a-f0-9]{64}$/.test(m.digest)||c.urls.length>=6){
      c.link.send({type:'reject',id:m.id});return;
    }
    const f=c.files={id:m.id,name:m.name,digest:m.digest,size:m.size,pages:m.printPages,state:'incoming',offset:0};
    chat(true);$('attach').disabled=true;
    fileUI(c,f,f.pages?'Review print request · '+f.pages+' page(s)?':'Accept this file?');
    $('transfer').append(btn(f.pages?'Accept preview':'Accept',()=>{
      f.state='receiving';f.buffer=new Uint8Array(f.size);fileUI(c,f,'Receiving');
      $('transfer').append(btn('Cancel',()=>{c.link.send({type:'abort',id:f.id});clearFile(c)}));
      c.link.send({type:'accept',id:f.id});
    },'primary'),btn('Decline',()=>{c.link.send({type:'reject',id:f.id});clearFile(c)},'secondary'));
    return;
  }
  const f=c.files;
  if(!f||f.id!==m.id)return;
  if(m.type==='reject'||m.type==='abort'){clearFile(c,'Transfer declined or cancelled.');return}
  if(m.type==='accept'&&f.state==='offered'){
    f.state='sending';fileUI(c,f,'Sending');
    $('transfer').append(btn('Cancel',()=>{c.fileQueue=[];c.link.send({type:'abort',id:f.id});clearFile(c)}));
    void sendFile(c,f);return;
  }
  if(m.type==='received'&&f.state==='sent'){clearFile(c,'Received and verified by the other device · '+f.name);return}
  if(m.type!=='bytes'||f.state!=='receiving'||!(m.data instanceof Uint8Array)||m.data.length+f.offset>f.size)throw Error('Transfer state mismatch');
  f.buffer.set(m.data,f.offset);f.offset+=m.data.length;f.bar.value=f.offset;
  if(f.offset===f.size){
    const digest=await hash(f.buffer);if(current!==c||c.files!==f)return;
    if(digest!==f.digest)throw Error('File digest mismatch');
    if(f.pages){
      try{
        await c.print.preview(f.buffer,f.pages,f.name);
        if(current!==c||c.files!==f)return;
        c.link.send({type:'received',id:f.id});clearFile(c,'Print preview received. You choose whether to print.');
      }catch{if(current===c&&c.files===f){c.link.send({type:'abort',id:f.id});clearFile(c,'Invalid or unavailable print preview.')}}return;
    }
    const url=URL.createObjectURL(new Blob([f.buffer],{type:'application/octet-stream'}));c.urls.push(url);
    const a=el('a','Download '+f.name);a.href=url;a.download=f.name;a.rel='noopener';
    note('File verified · '+bytesLabel(f.size)+'\n',false,'AEGIS').append(a);
    c.link.send({type:'received',id:f.id});clearFile(c);
  }
}
document.addEventListener('visibilitychange',()=>{
  if(document.hidden&&current?.started&&!current.presenting)cover('Screen hidden','Waiting for the next picture.');
  if(!document.hidden)refresh();
});
document.addEventListener('keydown',e=>{
  if(e.key==='Escape'&&current?.started){arm(false);current.room.drawing(false);current.room.tools(false)}
  if(e.key==='/'&&!current&&!$('popup').open&&!['INPUT','SELECT'].includes(document.activeElement.tagName)&&!$('devices').hidden){e.preventDefault();$('search').focus()}
});
setInterval(()=>{
  const c=current;if(!c)return;
  if(c.started){
    const sec=Math.floor((Date.now()-c.started)/1000);set('clock',String(Math.floor(sec/60)).padStart(2,'0')+':'+String(sec%60).padStart(2,'0'));
    if(!c.presenting&&!$('picture').hidden&&Date.now()-c.frameAt>3500)cover('Waiting for a new picture','The last frame is no longer current.');
  }else{
    const left=Math.ceil((Math.min(Date.parse(c.s.expires_at),c.joinUntil||Infinity)-Date.now())/1000);
    if(left<=0)end('The pairing window closed. Start a new request.');
    else set('countdown',left+'s left');
  }
},500);
setInterval(()=>{if(!current?.link)refresh()},1800);
if(!globalThis.crypto?.subtle||!window.isSecureContext)notice('Open AEGIS over HTTPS or the local practice URL.');
else refresh();
