'use strict';
const $=id=>document.getElementById(id);
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text!=null)e.textContent=text;if(cls)e.className=cls;return e};
const btn=(label,fn,cls)=>{const b=el('button',label,cls);b.type='button';b.onclick=fn;return b};
let data,members=false,clients=false,client='',page=0,seq=0;
const channel=typeof BroadcastChannel==='function'?new BroadcastChannel('aegis-team-session'):null;
function invalidate(){
 signedIn(false);$('error').textContent='Sign-in changed in another tab. Reopen the directory before making changes.';
 refresh();
}
if(channel)channel.onmessage=invalidate;
function selectPage(key,org=''){
 members=key==='members';clients=key==='clients';client=org;page=0;
 $('query').value='';$('filter').value='';render();
}
const fmt=s=>s.match(/.{4}/g).join(' ');
const status=d=>d.expired?'Expired':d.busy?'Busy':d.ready?'Ready':d.online?'Online':'Offline';
const order=['Ready','Busy','Online','Offline','Expired'];
const role=r=>({admin:'Administrator',technician:'Technician',host:'Host only'})[r];
$('address').textContent=location.origin;
function signedIn(yes){
 document.body.classList.toggle('workspace',yes);
 if(!yes){$('geoDialog').close();$('defenses').close();$('partner').value='';$('overview').replaceChildren();$('portrait').textContent='';$('adminRole').textContent='';$('tenant').textContent='';$('summary').textContent='';}
 for(const k of ['tabs','account','directory'])$(k).hidden=!yes;
 $('welcome').hidden=yes;
 if(!yes){
  seq++;data=null;members=false;clients=false;client='';page=0;$('rows').replaceChildren();$('dialog').close();$('query').value='';
  $('content').replaceChildren();$('login').reset();$('profile').textContent='';$('filter').value='';
 }
}
async function api(path,body){
 const r=await fetch('/team/'+path,{method:body?'POST':'GET',credentials:'same-origin',cache:'no-store',headers:{'x-aegis-team':'1','Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});
 if(r.status===429){
  const seconds=Math.max(1,Math.min(600,Number(r.headers.get('Retry-After'))||60)),m=Math.ceil(seconds/60);
  throw new Error('Too many attempts. Try again in '+m+' minute'+(m===1?'':'s')+' ('+seconds+' seconds remaining).',{cause:429});
 }
 if(path==='geo'&&!r.ok)throw new Error(({400:'Check the IP address and select at least one country for an allow list.',401:'Check your password and sign-in.',403:'Only the designated Hub operator can manage country access.',409:'Policy changed or storage unavailable. Reopen Security and check the Hub.',422:'This would block your current connection. Adjust the rule first.'})[r.status]||'Cannot confirm this change. Check the Hub.');
 if(r.status===412){invalidate();throw new Error('The session changed. Reopen this action.')}
 if(r.ok)return r.status===204?null:r.json();
 if(r.status===401&&path!=='manage')signedIn(false);
 throw new Error(({400:'Use a valid name and a password of 14–256 characters.',401:path==='manage'?'Check your current password.':'Check your sign-in. If your username is shared across companies, use username@company.',403:'This account does not have permission. Host accounts sign in on the computer.',409:'Could not save. Use a new name, keep an enabled administrator and refresh the directory.',429:'Too many attempts.'})[r.status]||'The Hub is unavailable. Try again.');
}
$('direct').onsubmit=e=>{
 e.preventDefault();
 const id=$('partner').value.replace(/[ -]/g,'');
 if(!/^\d{16}$/.test(id)){$('partner').setCustomValidity('Enter a 16-digit partner ID.');$('partner').reportValidity();return}
 location.assign('/web/#'+id);
};
$('partner').oninput=()=>$('partner').setCustomValidity('');
function render(){
 if(!data)return;
 $('computers').setAttribute('aria-pressed',String(!members&&!clients));$('members').setAttribute('aria-pressed',String(members&&!client));
 $('clients').hidden=!data.company;$('clients').setAttribute('aria-pressed',String(clients||!!client));
 const active=data.clients.find(c=>c.tenant===client);
 if(client&&(!active||active.suspended))return selectPage('clients');
 $('back').hidden=!client;

 const admin=data.role==='admin';$('members').hidden=!admin;
 $('title').textContent=clients?'Client companies':client?client+' / Members':members?'Members':'Computers';
 $('tenant').textContent=data.tenant+'   /   Workspace';$('profile').textContent=data.user;
 $('profile').title=role(data.role)+' · Change password';
 const all=clients?data.clients:members?(active?active.users:data.users):data.machines;
 $('summary').textContent=clients?all.length+(all.length===1?' company · ':' companies · ')+all.filter(d=>d.suspended).length+' suspended':members?all.length+(all.length===1?' account · ':' accounts · ')+all.filter(d=>!d.disabled).length+' enabled':all.length+' linked · '+all.filter(d=>d.online).length+' online · '+all.filter(d=>d.ready).length+' ready for support';
 $('portrait').textContent=data.user.slice(0,2).toUpperCase();$('adminRole').textContent=role(data.role);
 $('direct').hidden=members||clients;
 const cards=clients?[['Client companies',all.length],['Enabled',all.filter(x=>!x.suspended).length],['Suspended',all.filter(x=>x.suspended).length]]:
 members?[['Team members',all.length],['Enabled',all.filter(x=>!x.disabled).length],['Administrators',all.filter(x=>x.role==='admin').length]]:
 [['Linked computers',all.length,''],['Available now',all.filter(x=>status(x)==='Ready').length,'Ready'],['Busy',all.filter(x=>status(x)==='Busy').length,'Busy'],['Offline',all.filter(x=>status(x)==='Offline').length,'Offline']];
 $('overview').replaceChildren(...cards.map(([title,n,filter],i)=>{
  const b=el(filter===undefined?'div':'button',null,'metric');
  b.append(el('span',title),el('strong',String(n)));if(filter!==undefined){b.onclick=()=>{$('filter').value=filter;$('query').value='';page=0;render()};b.setAttribute('aria-pressed',String($('filter').value===filter))}
  return b;
 }));
 $('note').hidden=members||clients;$('filter').hidden=members||clients;
 $('query').placeholder=clients?'Search clients':members?'Search members':'Search computers, IDs or owners';
 $('add').textContent=clients?'Add client':members?'Add member':'Link a computer';
 const q=$('query').value.toLowerCase().trim();
 const digits=/^[0-9\s-]+$/.test(q)?q.replace(/\D/g,''):'';
 const filter=$('filter').value;
 const rows=all.filter(d=>clients?d.tenant.toLowerCase().includes(q):members?d.user.toLowerCase().includes(q):
  ([d.name,d.user].some(v=>v.toLowerCase().includes(q))||(digits&&d.support.includes(digits)))&&
  (!filter||(filter==='Online'?d.online:status(d)===filter)));
 rows.sort((a,b)=>clients?a.tenant.localeCompare(b.tenant):members?a.user.localeCompare(b.user):order.indexOf(status(a))-order.indexOf(status(b))||a.name.localeCompare(b.name));
 page=Math.min(page,Math.max(0,Math.ceil(rows.length/10)-1));
 const root=$('rows');root.replaceChildren();
 const label=el('div',null,'row labels'+(members||clients?' user':''));
 for(const h of clients?['Company','Members','Status','']:members?['Username','Role','Status','']:['Computer','Linked by','Support ID','Status',''])label.append(el('span',h));
 root.append(label);
 if(!rows.length)root.append(el('div',all.length?'No matches. Try a different search or filter.':clients?'Add your first client company.':members?'No members.':'No computers linked yet. Sign in on a PC using AEGIS Full or Host.','empty'));
 for(const d of rows.slice(page*10,page*10+10)){
  const row=el('div',null,'row'+(members||clients?' user':'')),actions=el('div',null,'flex actions');
  if(clients){
   const state=d.suspended?'Suspended':'Enabled';
   row.append(el('strong',d.tenant),el('span',String(d.users.length)),el('span',state,'badge '+state));
   if(!d.suspended)actions.append(btn('Members',()=>selectPage('members',d.tenant),'outline'));
   actions.append(btn(d.suspended?'Resume':'Suspend',()=>openForm(d.suspended?'resume_tenant':'suspend_tenant',d)),btn('Remove',()=>openForm('remove_tenant',d),'danger'));
  }else if(members){
   const state=d.disabled?'Disabled':'Enabled';
   row.append(el('strong',d.user),el('span',role(d.role)),el('span',state,'badge '+state));
   if(!client&&d.user===data.user)actions.append(btn('Change password',()=>openForm('change',d)));
   else actions.append(btn('Reset',()=>openForm('reset',d),'outline'),btn(d.disabled?'Enable':'Disable',()=>openForm(d.disabled?'enable':'disable',d),d.disabled?'':'danger'),btn('Remove',()=>openForm('remove',d),'danger'));
  }else{
   const pc=el('div',null,'flex'),tile=el('div',null,'tile'),name=el('div');
   const icon=document.querySelector('#computers svg').cloneNode(true);tile.append(icon);
   name.append(el('strong',d.name),el('small',d.edition==='full'?'Full':'Host'));pc.append(tile,name);
   const state=status(d),badge=el('span',state,'badge '+state);
   badge.title=d.expired?'Sign in again on this PC.':'Sign-in expires '+new Date(d.expires).toLocaleDateString();
   row.append(pc,el('span',d.user),el('code',fmt(d.support)),badge);
   const connect=btn('Connect',()=>location.assign('/web/#'+d.support),'primary');
   connect.disabled=!d.ready;connect.title=d.ready?'Open the remote desk':d.busy?'A request or session is already in progress':'Ask the user to start sharing';
   actions.append(connect);
   if(admin){const opts=btn('•••',()=>openForm('rename',d));opts.setAttribute('aria-label','Manage '+d.name);actions.append(opts);}
  }
  row.append(actions);root.append(row);
 }
 $('prev').disabled=page===0;$('next').disabled=(page+1)*10>=rows.length;
 $('count').textContent=rows.length?(page*10+1)+'–'+Math.min(rows.length,(page+1)*10)+' of '+rows.length:'0 results';
}
async function refresh(){
 const id=++seq;
 try{const next=await api('directory');if(seq!==id)return;
 const changed=data&&next.context!==data.context;if(changed)signedIn(false);
 data=next;data.loaded=Date.now();signedIn(true);$('notice').textContent=changed?'Your sign-in changed. Review the current directory.':'';render()}
 catch(e){if(!data){signedIn(false);if(!e.message.startsWith('Check your sign-in'))$('error').textContent=e.message;}
 else $('notice').textContent='Unable to refresh. Displayed status may be out of date.'}
}
$('login').onsubmit=async e=>{
 e.preventDefault();const f=e.target,b=f.querySelector('button'),body=Object.fromEntries(new FormData(f));b.disabled=true;$('error').textContent='';
 try{await api('login',body);channel?.postMessage('login');await refresh()}catch(e){$('error').textContent=e.message}finally{b.disabled=false;f.elements.password.value=''}
};
$('logout').onclick=async()=>{try{await api('logout',{});channel?.postMessage('logout');signedIn(false);$('error').textContent=''}catch(e){signedIn(false);channel?.postMessage('logout');$('error').textContent='Sign-out could not be confirmed. Close this browser and ask your Hub administrator to check service readiness.'}};
function openForm(action,d={}){
 const snapshot={tenant:data.tenant,context:data.context,client:action==='change'?'':client};
 const text={create_tenant:'Add client',suspend_tenant:'Suspend client',resume_tenant:'Resume client',remove_tenant:'Remove client',remove:'Remove member',link:'Link a computer',add:'Add member',reset:'Reset password',change:'Change password',disable:'Disable member',enable:'Enable member',rename:'Manage computer',revoke:'Unlink computer'};
 $('dialogtitle').textContent=text[action];$('problem').textContent='';
 const root=$('content');root.replaceChildren();
 root.append(el('div',snapshot.client?'COMPANY  /  '+snapshot.tenant+'  →  '+snapshot.client:'COMPANY  /  '+snapshot.tenant,'eyebrow'));
 const add=t=>root.append(el('p',t));
 function input(title,key,value='',secret=false){
  const l=el('label',title),i=el('input');i.type=secret?'password':'text';i.name=key;i.value=value;i.required=true;i.maxLength=secret?256:64;
  if(!secret){i.pattern='[A-Za-z0-9][A-Za-z0-9._\\x2d]{0,63}';i.title='Letters, digits, dots, hyphens and underscores only. Start with a letter or digit.'}
  else{i.autocomplete=key==='current'?'current-password':'new-password';i.minLength=14}
  l.append(i);root.append(l);
 }
 if(action==='create_tenant'){
  input('Client company ID','target');input('First administrator username','name');
  add('This client has a separate directory. Its administrator can manage its own computers and members.');
 }else if(action.endsWith('_tenant')){
  add(d.tenant+' · '+d.users.length+' members');
  add(action==='resume_tenant'?'Previously enabled users can sign in again. Computers must be linked again.':'This signs everyone out, unlinks all computers and ends support sessions for this client.');
  if(action==='remove_tenant')add('Removal is permanent. Its name and audit records are retained.');
 }else if(action==='link'){
  add('On the computer to add, open AEGIS Host or Full. Choose Join your Hub or go to Settings → Account.');
  add('Hub address');root.append(el('code',location.origin));
  add('Have the user sign in with their own username and password. This list refreshes automatically.');
 }else if(action==='rename'){
  add(fmt(d.support)+' · '+d.user);input('Computer name','name',d.name);
  add('Sign-in expires '+new Date(d.expires).toLocaleString());
  root.append(btn('Unlink this computer',()=>openForm('revoke',d),'danger'));
 }else if(action==='revoke'){add('End current sessions and remove '+d.name+' from this tenant? It will need to sign in again.')}
 else if(action==='add'){
  input('Username','target');const l=el('label','Role'),sel=el('select');sel.name='role';
  for(const k of ['host','technician','admin']){const opt=el('option',role(k));opt.value=k;sel.append(opt)}
  l.append(sel);root.append(l);
  add('Host only links receivers. Technicians can also use Full and the remote desk. Administrators manage members and computers.');
 }else{
  add(d.user+' · '+role(d.role));
  if(action==='remove')add('Removal is permanent. The username remains reserved for audit history.');
  if(action==='change')input('Current password','current','',true);
  if(action!=='enable')add('This will sign the user out, unlink their computers and end their sessions.');
 }
 if(['add','reset','change','create_tenant'].includes(action)){input('New password · 14–256 characters','password','',true);input('Confirm password','repeat','',true);}
 $('save').textContent=action==='link'?'Done':action==='rename'?'Save name':text[action];$('save').className=['disable','revoke','remove','remove_tenant','suspend_tenant'].includes(action)?'primary danger':'primary';$('cancel').hidden=action==='link';
 $('action').onsubmit=async e=>{
  e.preventDefault();
  if(action==='link'){$('dialog').close();return}
  const body={...snapshot,action,target:d.id||d.user||d.tenant,...Object.fromEntries(new FormData(e.target))};
  if(body.password!==body.repeat){$('problem').textContent='Passwords do not match.';return}
  delete body.repeat;$('save').disabled=true;
  try{await api('manage',body);$('dialog').close();if(action==='change'){channel?.postMessage('change');signedIn(false);$('error').textContent='Password changed. Sign in again.'}else await refresh()}
  catch(e){$('problem').textContent=e.message}finally{$('save').disabled=false}
 };
 if(!$('dialog').open)$('dialog').showModal();
}
$('dialog').onclose=()=>$('content').replaceChildren();
$('cancel').onclick=()=>$('dialog').close();
$('profile').onclick=()=>openForm('change',data);
$('back').onclick=()=>selectPage('clients');
$('add').onclick=()=>openForm(clients?'create_tenant':members?'add':'link');
for(const k of ['computers','members','clients'])$(k).onclick=()=>selectPage(k);
$('query').oninput=$('filter').onchange=()=>{page=0;render()};
$('prev').onclick=()=>{page--;render()};$('next').onclick=()=>{page++;render()};
$('refresh').onclick=refresh;
setInterval(()=>{if(data&&!document.hidden&&!$('dialog').open&&!$('rows').contains(document.activeElement))refresh()},12000);
window.addEventListener('pageshow',e=>{if(e.persisted)refresh()});
refresh();

function protection(){
 if(!data||!$('defenses').open)return;
 const state=data.security;
 if(!state){$('protection').textContent='Security status unavailable. Update the Hub.';return}
 const left=Math.max(0,Math.ceil(state.retry_after-(Date.now()-data.loaded)/1000));
 $('protection').classList.toggle('limited',!!left);
 const m=Math.ceil(left/60);
 $('protection').textContent=left?'New attempts are temporarily blocked. Try again in '+m+' minute'+(m===1?'':'s')+' ('+left+' seconds).':'No active IP block reported for this connection.';
 const geo=state.geo;
 $('geoSummary').textContent=geo?((geo.enforce?'Enforced':'Monitoring')+' · '+(geo.country||'Unmapped')+' · '+(geo.allowed?'Allowed by policy':'Blocked under enforcement')):'No database loaded. An operator can import an IP2Location DB1 CSV on the Hub.';
 $('geoOpen').hidden=!geo?.admin;
 $('filterState').textContent=state.request_filter?'Active. The Hub checks request paths, headers, methods and payload sizes.':'Status unavailable.';
 $('limitPolicy').textContent=state.failure_limit+' failed requests in '+state.window_seconds+' seconds can block new attempts from this IP for '+state.ban_seconds/60+' minutes. Retrying does not extend the block.'+(state.persistent_bans?' Active blocks survive Hub restarts.':'');
 $('startPolicy').textContent='Up to '+state.start_limit+' session requests per IP per minute. A technician can start three sessions with the same computer in 30 seconds. Additional account and client limits apply.';
}
$('security').onclick=async()=>{if(!data)return;$('defenses').showModal();protection();await refresh();protection()};
$('closeGuard').onclick=()=>$('defenses').close();
setInterval(protection,1000);

// Edits use the original session and policy revision even during directory refresh.
let draft=null;
const territory=code=>{
 try{return new Intl.DisplayNames(['en'],{type:'region'}).of(code)||code}catch{return code}
};
function changedRule(){
 if(!draft)return;
 draft.version++;
 $('geoSave').disabled=true;
 $('geoResult').textContent='Preview this rule before applying it.';
 $('geoTotal').textContent=' · '+draft.codes.size+' selected';
}
function listCountries(){
 if(!draft)return;
 const q=$('geoSearch').value.trim().toLowerCase();
 const rows=draft.names.filter(([code,name])=>(code+' '+name).toLowerCase().includes(q)).map(([code,name])=>{
  const item=el('label'),check=el('input');
  check.type='checkbox';check.value=code;check.checked=draft.codes.has(code);
  check.onchange=()=>{if(check.checked)draft.codes.add(code);else draft.codes.delete(code);changedRule()};
  item.append(check,el('span',name),el('small',code));return item
 });
 $('geoList').replaceChildren(...(rows.length?rows:[el('small','No matching country in the loaded database.')]));
}
$('geoOpen').onclick=()=>{
 const geo=data?.security?.geo,admin=geo?.admin;
 if(!admin)return;
 $('geoForm').reset();
 draft={context:data.context,revision:admin.revision,codes:new Set(admin.countries),version:0,
  names:admin.available.map(c=>[c,territory(c)]).sort((a,b)=>a[1].localeCompare(b[1]))};
 $('geoRule').value=admin.allow_only?'allow':'deny';
 $('geoAction').value=geo.enforce?'enforce':'monitor';
 $('geoInfo').textContent='IP2Location DB1  ·  '+new Date(admin.imported*1000).toLocaleDateString()+'  ·  '+admin.ipv4.toLocaleString()+' IPv4  /  '+admin.ipv6.toLocaleString()+' IPv6 ranges';
 $('geoInfo').title='SHA-256 '+admin.digest;
 const n=admin.counts;
 $('geoCounts').textContent='Since startup  ·  '+n.blocked+' blocked  ·  '+n.observed+' would block  ·  '+n.invalid+' malformed';
 changedRule();listCountries();$('geoDialog').showModal();$('geoDialog').scrollTop=0;
};
$('geoSearch').oninput=listCountries;
for(const id of ['geoRule','geoAction','geoIp'])$(id).oninput=changedRule;
$('geoCancel').onclick=()=>$('geoDialog').close();
$('geoDialog').onclose=()=>{draft=null;$('geoForm').reset();$('geoList').replaceChildren();$('geoResult').textContent=''};
async function submitRule(preview){
 const d=draft;
 if(!d||d.busy||(!preview&&$('geoSave').disabled))return;
 const version=d.version;
 const body={context:d.context,revision:d.revision,countries:[...d.codes],allow_only:$('geoRule').value==='allow',enforce:$('geoAction').value==='enforce',address:$('geoIp').value.trim()||null,preview};
 if(!preview){body.current=$('geoPassword').value;$('geoPassword').value=''}
 d.busy=true;$('geoTry').disabled=true;$('geoSave').disabled=true;
 try{
  const r=await api('geo',body);
  if(draft!==d)return;
  if(!preview){$('geoDialog').close();await refresh();protection();$('notice').textContent='Country policy saved for all companies.';return}
  if(version!==d.version)return;
  const summary=(cc,ok)=>(cc||'Unmapped')+' · '+(ok?'allow':'block');
  $('geoResult').textContent='Test IP  '+summary(r.country,r.allowed)+'   /   Your connection  '+summary(r.peer_country,r.peer_allowed)+(body.enforce&&!r.peer_allowed?'. Change the rule to keep your access.':'');
  $('geoSave').disabled=body.enforce&&!r.peer_allowed;
 }catch(e){if(draft===d)$('geoResult').textContent=e.message}
 finally{d.busy=false;if(!draft||draft===d)$('geoTry').disabled=false}
}
$('geoTry').onclick=()=>submitRule(true);
$('geoForm').onsubmit=e=>{e.preventDefault();submitRule(false)};
