'use strict';
const $=id=>document.getElementById(id);
const el=(tag,text,cls)=>{const e=document.createElement(tag);if(text!=null)e.textContent=text;if(cls)e.className=cls;return e};
const btn=(label,fn,cls)=>{const b=el('button',label,cls);b.type='button';b.onclick=fn;return b};
let formEpoch=0;
let selection='',favorites=new Set(),timer,allLocal=false;
let data,members=false,clients=false,client='',page=0,seq=0;
const compact=matchMedia('(max-width:880px)');
function restoreDetails(){
 if($('inspector').contains($('details')))$('split').append($('details'));
}
$('dismiss').onclick=()=>$('inspector').close();
$('inspector').onclose=restoreDetails;
compact.addEventListener('change',()=>{if(!compact.matches)$('inspector').close()});
document.addEventListener('keydown',event=>{
 if(!data||document.hidden||event.isComposing||event.altKey||document.querySelector('dialog[open]'))return;
 const shortcut=(event.ctrlKey||event.metaKey)&&event.key.toLowerCase()==='k';
 if(!shortcut){
  if(event.ctrlKey||event.metaKey)return;
  if(event.target===$('query')&&event.key==='Escape'&&event.target.value){event.preventDefault();event.target.value='';search();return}
  if(event.target.matches('input,textarea,select'))return;
  if(event.target.matches('.pcChoice')&&['ArrowDown','ArrowUp','Home','End'].includes(event.key)){
   const list=[...$('rows').querySelectorAll('.pcChoice')];
   const i=event.key==='Home'?0:event.key==='End'?list.length-1:list.indexOf(event.target)+(event.key==='ArrowDown'?1:-1);
   event.preventDefault();list[Math.max(0,Math.min(i,list.length-1))]?.focus();return
  }
  if(event.key!=='/')return;
 }
 event.preventDefault();$('query').focus();$('query').select();
});
const channel=typeof BroadcastChannel==='function'?new BroadcastChannel('aegis-team-session'):null;
function invalidate(){
 signedIn(false);$('error').textContent='Sign-in changed in another tab. Reopen the directory before making changes.';
 refresh();
}
if(channel)channel.onmessage=e=>{if(e.data==='logout'){signedIn(false);$('error').textContent='Signed out in another tab.'}else invalidate()};
function selectPage(key,org=''){
 members=key==='members';clients=key==='clients';client=org;page=0;
 $('query').value='';$('filter').value='';selection='';if(members||clients){refresh()}else{render();refresh()}
}
const fmt=s=>s.match(/.{4}/g).join(' ');
const status=d=>d.expired?'Expired':d.busy?'Busy':d.ready?'Ready':d.online?'Online':'Offline';
const order=['Ready','Busy','Online','Offline','Expired'];
const role=r=>({admin:'Administrator',technician:'Technician',host:'Host only'})[r];
$('address').textContent=location.origin;
function signedIn(yes){
 document.body.classList.toggle('workspace',yes);
 if(yes&&document.hidden)document.body.classList.add('locked');
 $('organization').hidden=!yes;
 if(!yes){
  ++verifyEpoch;verifying=false;$('inspector').close();restoreDetails();
  document.body.classList.remove('locked');allLocal=false;
  if(data)try{sessionStorage.removeItem('favorites.'+data.login)}catch{}
  clearTimeout(timer);draft=null;selection='';favorites.clear();$('timeline').close();$('logRows').replaceChildren();$('export').onclick=null;
  for(const k of ['org','deviceName','owner','facts','notice','logsub','countrySummary','geoInfo','geoCounts','geoList','geoResult','routePeer','routeReply','routeKind','routeHint','geoSummary','protection','count','noticeMethod','title','crumb','deviceState'])$(k).replaceChildren();
  $('copyID').querySelector('strong').textContent='';$('details').hidden=true;$('copyID').onclick=null;$('review').onclick=null;$('action').onsubmit=null;$('geoForm').reset();
 }
 if(!yes){$('geoDialog').close();$('defenses').close();$('partner').value='';$('overview').replaceChildren();$('portrait').textContent='';$('adminRole').textContent='';$('tenant').textContent='';$('summary').textContent='';}
 for(const k of ['tabs','account','directory'])$(k).hidden=!yes;
 $('welcome').hidden=yes;
 if(!yes){
  seq++;$('recoveryAlert').hidden=true;data=null;members=false;clients=false;client='';page=0;$('rows').replaceChildren();$('dialog').close();$('query').value='';
  $('content').replaceChildren();$('login').reset();$('profile').textContent='';$('filter').value='';
 }
}
async function api(path,body,extra={}){
 const r=await fetch('/team/'+path,{method:body?'POST':'GET',credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(path==='identity'?4500:12000),headers:{...extra,'x-aegis-team':'1','Content-Type':'application/json'},body:body?JSON.stringify(body):undefined});
 if(r.status===429){

  const seconds=Math.max(1,Math.min(600,Number(r.headers.get('Retry-After'))||60)),m=Math.ceil(seconds/60);
  throw new Error('Too many attempts. Try again in '+m+' minute'+(m===1?'':'s')+' ('+seconds+' seconds remaining).',{cause:429});
 }
 if(path==='geo'&&!r.ok)throw new Error(({400:'Check the IP address and select at least one country for an allow list.',401:'Check your password and sign-in.',403:'Only the designated Hub operator can manage country access.',409:'Policy changed or storage unavailable. Reopen Security and check the Hub.',422:'This would block your current connection. Adjust the rule first.'})[r.status]||'Cannot confirm this change. Check the Hub.');
 if(r.status===409&&path==='manage')throw new Error('This change conflicts with the current directory or a protected account. Your draft is preserved. Cancel and refresh before retrying.',{cause:409});
 if(r.status===412){invalidate();throw new Error('The session changed. Reopen this action.')}
 if(r.ok)return r.status===204?null:r.json();
 if(r.status===401&&!['manage','identity','directory'].includes(path))signedIn(false);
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
 $('rows').removeAttribute('aria-busy');
 $('computers').setAttribute('aria-pressed',String(!members&&!clients));$('members').setAttribute('aria-pressed',String(members&&!client));
 const policy=data.security?.geo,owner=policy?.admin;
 $('countryBar').hidden=!(owner||data.company);
 $('countryMode').textContent=policy?(policy.enforce?'Enforcing':'Monitor only'):'Setup needed';
 $('countryMode').classList.toggle('active',!!policy?.enforce);
 $('countrySummary').textContent=owner?(owner.allow_only?'Allow only':'Block')+' · '+owner.countries.length+' of '+owner.available.length+' countries selected · All companies':policy?'Only the designated Hub administrator can change this policy.':'Import an IP2Location DB1 CSV on the Linux Hub to enable filtering.';
 $('countryAccess').firstChild.textContent='Country access ';$('countryAccess').title=$('countrySummary').textContent;
 $('clients').hidden=!data.company;$('clients').setAttribute('aria-pressed',String(clients||!!client));
 const active=data.clients.find(c=>c.tenant===client);
 if(client&&(!active||active.suspended))return selectPage('clients');
 $('back').hidden=!client;

 const admin=data.role==='admin';$('members').hidden=!admin;
 $('title').textContent=clients?'Client companies':client?client+' / Members':members?'Members':'Computers';
 $('tenant').textContent=$('org').textContent=data.tenant;$('crumb').textContent=$('title').textContent;$('split').classList.toggle('single',members||clients||!data.machines.length);$('profile').textContent=data.user;
 $('profile').title=role(data.role)+' · Change password';
 $('portrait').textContent=data.user.slice(0,2).toUpperCase();$('adminRole').textContent=role(data.role);
 const fleet=!clients&&!members,stats=data.stats;
 const all=clients?data.clients:members?(active?active.users:data.users):data.machines;
 $('summary').textContent=clients?all.length+' companies · '+all.filter(x=>x.suspended).length+' suspended':members?all.length+' accounts · '+all.filter(x=>!x.disabled).length+' enabled':stats.total+' linked · '+stats.ready+' ready for support';
 $('overview').hidden=!fleet;$('details').hidden=true;
 $('overview').replaceChildren(...[['All',stats.total,''],['Ready',stats.ready,'Ready'],['Busy',stats.busy,'Busy'],['Offline',stats.offline,'Offline'],['Saved',null,'Saved']].map(([title,n,filter])=>{
  const b=btn(title,()=>{$('filter').value=filter;$('query').value='';search()},'counter');
  b.dataset.filter=filter;if(n!==null)b.append(el('span',String(n)));
  b.setAttribute('aria-pressed',String($('filter').value===filter));return b;
 }));
 $('note').hidden=!fleet;$('filter').hidden=!fleet;
 $('query').placeholder=clients?'Search clients':members?'Search members':'Search name or ID';
 $('add').textContent=clients?'Add client':members?'Add member':'Link PC';
 const q=$('query').value.toLowerCase().trim(),digits=/^[0-9\s-]+$/.test(q)?q.replace(/\D/g,''):'';
 const filter=$('filter').value;
 const rows=fleet&&!allLocal?all:all.filter(d=>clients?d.tenant.toLowerCase().includes(q):members?d.user.toLowerCase().includes(q):
  ([d.name,d.user].some(v=>v.toLowerCase().includes(q))||(digits&&d.support.includes(digits)))&&
  (!filter||(filter==='Online'?d.online:filter==='Saved'?favorites.has(d.support):status(d)===filter)));
 if(!fleet||allLocal)rows.sort((a,b)=>clients?a.tenant.localeCompare(b.tenant):members?a.user.localeCompare(b.user):order.indexOf(status(a))-order.indexOf(status(b))||a.name.localeCompare(b.name));
 const total=fleet&&!allLocal?stats.matches:rows.length;
 page=Math.min(page,Math.max(0,Math.ceil(total/50)-1));
 const root=$('rows'),focused=document.activeElement,focusId=focused?.closest('[data-device]')?.dataset.device;
 const focusType=focused?.matches('.star')?'.star':focused?.matches('.more')?'.more':focused?.matches('.primary')?'.primary':'.pcChoice';
 root.replaceChildren();
 const label=el('div',null,'row labels'+(fleet?'':' user'));
 for(const h of clients?['Company','Members','Status','']:members?['Username','Role','Status','']:['Computer','Linked by','Status',''])label.append(el('span',h));
 root.append(label);
 if(!rows.length)root.append(el('div',all.length||fleet&&stats.total?'No matches. Try a different search or filter.':clients?'Add your first client company.':members?'No members.':'No computers linked yet. Sign in on a PC using AEGIS Full or Host.','empty'));
 const chosen=rows.find(d=>d.id===selection)||rows[0];
 if(fleet&&chosen)selection=chosen.id;
 if($('inspector').open&&(!fleet||!chosen))$('inspector').close();
 $('split').classList.toggle('single',!fleet||!chosen);
 for(const d of fleet?rows:rows.slice(page*50,page*50+50)){
  const row=el('div',null,'row'+(fleet?'':' user')),actions=el('div',null,'flex actions');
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
   if(!client&&owner&&d.role==='admin'&&!d.disabled&&d.user!==data.user)actions.append(btn('Delegate policy',()=>openForm('handoff',d),'outline'));
  }else{
   row.dataset.device=d.id;
   const tile=el('div',null,'tile'),name=el('div');
   const pc=btn('',()=>{selection=d.id;highlight(d);if(compact.matches){$('inspector').append($('details'));$('inspector').showModal()}},'pcChoice');
   row.dataset.status=status(d);const icon=document.querySelector('#computers svg').cloneNode(true);tile.append(icon);
   name.append(el('strong',d.name),el('small',fmt(d.support)));pc.append(tile,name);
   const state=status(d),badge=el('span',state,'badge '+state);
   badge.title=d.expired?'Sign in again on this PC.':'Sign-in expires '+new Date(d.expires).toLocaleDateString();
   row.append(pc,el('span',d.user,'by'),badge);
   const connect=btn('Connect',()=>location.assign('/web/#'+d.support),'primary');
   connect.disabled=!d.ready;connect.title=d.ready?'Review on the remote desk':d.busy?'Session in progress':'Sharing unavailable';
   const star=btn('',()=>{
     if(favorites.has(d.support))favorites.delete(d.support);
     else if(favorites.size>=80){$('notice').textContent='You can save up to 80 computers per sign-in.';return}
     else favorites.add(d.support);
     try{sessionStorage.setItem('favorites.'+data.login,JSON.stringify([...favorites]))}catch{}
     if(filter==='Saved')search();else{render();document.querySelector('[data-device="'+d.id+'"] .star')?.focus()}
   },'star');star.setAttribute('aria-label','Save '+d.name);star.setAttribute('aria-pressed',String(favorites.has(d.support)));
   const stroke=document.createElementNS('http://www.w3.org/2000/svg','svg');
   stroke.setAttribute('viewBox','0 0 24 24');stroke.setAttribute('aria-hidden','true');
   const shape=document.createElementNS(stroke.namespaceURI,'path');shape.setAttribute('d','M12 2.8l3 6.1 6.7 1-4.9 4.7 1.2 6.7-6-3.2-6 3.2 1.2-6.7-4.9-4.7 6.7-1Z');
   stroke.append(shape);star.replaceChildren(stroke);
   actions.append(connect,star);
   if(admin){const opts=btn('•••',()=>openForm('rename',d),'more');opts.setAttribute('aria-label','Manage '+d.name);actions.append(opts);}
  }
  row.append(actions);root.append(row);
 }
 if(fleet&&chosen)highlight(chosen);
 if(focusId&&fleet&&!document.querySelector('dialog[open]')){
  const row=[...root.querySelectorAll('[data-device]')].find(r=>r.dataset.device===focusId);
  const dest=row?.querySelector(focusType);
  (dest&&!dest.disabled?dest:row?.querySelector('.pcChoice')||$('query')).focus({preventScroll:true})
 }
 $('prev').disabled=page===0;$('next').disabled=(page+1)*50>=total;
 $('count').textContent=total?(page*50+1)+'–'+Math.min(total,(page+1)*50)+' of '+total:'0 results';
}
function highlight(d){
 for(const row of $('rows').querySelectorAll('[data-device]'))row.querySelector('.pcChoice').setAttribute('aria-pressed',String(row.dataset.device===d.id));
 $('details').dataset.state=status(d);$('details').hidden=false;$('deviceName').textContent=d.name;$('owner').textContent='Linked by '+d.user;
 $('deviceState').className='badge '+status(d);$('deviceState').textContent=status(d);
 $('copyID').querySelector('strong').textContent=fmt(d.support);
 $('copyID').onclick=async()=>{try{await navigator.clipboard.writeText(d.support);$('notice').textContent='Partner ID copied.'}catch{$('notice').textContent='Select the ID and copy it manually.'}};
 const method=d.ready&&d.personal?'Personal password available':d.ready?'One-time code':'Unavailable';
 $('facts').replaceChildren(...[['Agent',d.edition==='full'?'Full':'Host'],['Access',method],['Link expires',new Date(d.expires).toLocaleDateString()]].flatMap(([k,v])=>[el('dt',k),el('dd',v)]));
 $('review').onclick=()=>location.assign('/web/#'+d.support);$('review').disabled=!d.ready;
 $('noticeMethod').textContent=d.expired?'Sign in again on this computer to renew its link.':d.ready?'Review access and permissions on the remote desk.':d.busy?'A support session is already in progress.':'Ask the recipient to enable sharing.';
}
function search(){
 seq++;page=0;clearTimeout(timer);
 if(members||clients||allLocal)render();else { $('quality').textContent='Searching…';$('quality').dataset.state='pending';$('rows').setAttribute('aria-busy','true');$('next').disabled=$('prev').disabled=true;timer=setTimeout(refresh,160) }
}
async function refresh(){
 clearTimeout(timer);const id=++seq;
 const local=members||clients||allLocal;
 const body={cursor:!local&&page?data?.cursor||"":"",page:local?0:page,query:local?'':$('query').value,filter:local?'':$('filter').value,saved:[...favorites],admin:members||clients,etag:data?.etag||''};
 try{const next=await api('directory',body);if(seq!==id)return;
 $('quality').textContent='Connected';$('quality').dataset.state='up';
 if(!next){if(data){if($('notice').dataset.network){$('notice').textContent='';delete $('notice').dataset.network}data.loaded=Date.now();if(!local){data.lastQuery=body.query;data.lastFilter=body.filter}if(members||clients||$('rows').getAttribute('aria-busy')==='true')render()}return}
 const changed=data&&next.login!==data.login;
 if(changed){signedIn(false);return refresh()}
 if(!data){try{const saved=JSON.parse(sessionStorage.getItem('favorites.'+next.login)||'[]');favorites=new Set(saved.filter(v=>typeof v==='string'&&/^\d{16}$/.test(v)).slice(0,80))}catch{favorites.clear()}}
 allLocal=next.stats.total<=50&&next.machines.length===next.stats.total;
 if(!members&&!clients)page=next.stats.page;
 data=next;
 const rec=next.security?.recovery;
 $('recoveryAlert').hidden=!rec?.warning;
 $('recoveryAlert').textContent=rec?.warning?'Renew independent administrator grants. Coverage drops below two within 14 days.':'';
 data.lastQuery=body.query;data.lastFilter=body.filter;data.loaded=Date.now();signedIn(true);$('notice').textContent='';render()}
 catch(e){if(seq!==id)return;if(data&&e.cause===429){signedIn(false);location.reload();return}if(!data||e.cause===401){signedIn(false);if(!e.message.startsWith('Check your sign-in'))$('error').textContent=e.message;}
 else{if(!members&&!clients){page=data.stats.page;
 if(!allLocal){$('query').value=data.lastQuery||'';$('filter').value=data.lastFilter||''}}
 render();$('quality').textContent='Offline';$('quality').dataset.state='down';$('notice').dataset.network='1';$('notice').textContent='Unable to refresh. Status may be out of date.'}}
}
$('login').onsubmit=async e=>{
 e.preventDefault();const f=e.target,b=f.querySelector('button'),body=Object.fromEntries(new FormData(f));b.disabled=true;$('error').textContent='';
 try{await api('login',body);channel?.postMessage('login');await refresh()}catch(e){$('error').textContent=e.message}finally{b.disabled=false;f.elements.password.value=''}
};
$('logout').onclick=async()=>{try{await api('logout',{});channel?.postMessage('logout');signedIn(false);$('error').textContent=''}catch(e){signedIn(false);channel?.postMessage('logout');$('error').textContent='Sign-out could not be confirmed. Close this browser and ask your Hub administrator to check service readiness.'}};
function openForm(action,d={}){
 const epoch=++formEpoch,login=data.login,valid=()=>formEpoch===epoch&&data?.login===login&&$('dialog').open;
 $('save').disabled=false;
 $('action').removeAttribute('aria-busy');
 const snapshot={tenant:data.tenant,context:data.context,client:action==='change'?'':client};
 const text={handoff:'Transfer country access',create_tenant:'Add client',suspend_tenant:'Suspend client',resume_tenant:'Resume client',remove_tenant:'Remove client',remove:'Remove member',link:'Link a computer',add:'Add member',reset:'Reset password',change:'Change password',disable:'Disable member',enable:'Enable member',rename:'Manage computer',revoke:'Unlink computer'};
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
 const country=data.security?.geo;
 if(action==='handoff'){
  add('Transfer country policy for every company to '+d.user+'? You will lose permission to change it.');
  input('Your current account password','current','',true);
 }else if(action==='create_tenant'){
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
  if(!valid()||$('save').disabled)return;
  if(action==='link'){$('dialog').close();return}
  const body={...snapshot,action,target:d.id||d.user||d.tenant,...Object.fromEntries(new FormData(e.target))};
  if(body.password!==body.repeat){$('problem').textContent='Passwords do not match.';return}
  delete body.repeat;
  const caption=$('save').textContent;
  $('save').disabled=true;$('save').textContent='Saving…';$('action').setAttribute('aria-busy','true');
  $('problem').textContent='';
  try{
   if(action==='handoff'){
    const a=country.admin;
    await api('geo',{context:snapshot.context,revision:a.revision,delegate:d.user,countries:a.countries,allow_only:a.allow_only,enforce:country.enforce,preview:false,current:body.current});
   }else await api('manage',body);
   if(!valid()){if(data?.login===login)await refresh();return}
   $('dialog').close();if(action==='change'){channel?.postMessage('change');signedIn(false);$('error').textContent='Password changed. Sign in again.'}else await refresh()}
  catch(e){
    if(!valid())return;
    $('problem').textContent=e.message;
    if(e.cause===409&&action==='rename'){
     const current=await api('directory',{query:d.support}).catch(()=>null);
     const entry=current?.machines.find(x=>x.id===d.id);
     if(valid()&&entry&&current.login===data?.login)$('problem').textContent+=' Current name: '+entry.name;
    }
   }finally{if(valid()){$('save').disabled=false;$('save').textContent=caption;$('action').removeAttribute('aria-busy')}}
 };
 if(!$('dialog').open)$('dialog').showModal();
}
$('dialog').onclose=()=>{if(!$('dialog').open){formEpoch++;$('content').replaceChildren();$('action').onsubmit=null;$('action').removeAttribute('aria-busy')}};
$('cancel').onclick=()=>$('dialog').close();
$('profile').onclick=()=>openForm('change',data);
$('back').onclick=()=>selectPage('clients');
$('add').onclick=()=>openForm(clients?'create_tenant':members?'add':'link');
for(const k of ['computers','members','clients'])$(k).onclick=()=>selectPage(k);
$('query').oninput=$('filter').onchange=search;
for(const [key,delta] of [['prev',-1],['next',1]])$(key).onclick=()=>{page+=delta;if(members||clients)render();else{$('rows').setAttribute('aria-busy','true');$('next').disabled=$('prev').disabled=true;refresh()}};
$('refresh').onclick=refresh;
let verifying=false,verifyEpoch=0;
async function checkAccess(){
 if(verifying||document.hidden)return;
 if(!data){document.body.classList.remove('locked');return}
 const original=data.login,epoch=++verifyEpoch;verifying=true;
 try{
  const access=await api('identity');
  if(epoch!==verifyEpoch||document.hidden||data?.login!==original)return;
  if(access.login!==original){signedIn(false);await refresh()}
  else if(!$('inspector').open&&!$('dialog').open&&!$('geoDialog').open&&!$('rows').contains(document.activeElement))await refresh();
 }catch{if(epoch===verifyEpoch&&data?.login===original){signedIn(false);$('error').textContent='Session unavailable. Sign in to continue.'}}
 finally{if(epoch===verifyEpoch){verifying=false;if(!document.hidden)document.body.classList.remove('locked')}}
}
setInterval(checkAccess,6500);
document.addEventListener('visibilitychange',()=>{
 if(!data)return;
 if(document.hidden){verifyEpoch++;verifying=false;document.body.classList.add('locked')}else checkAccess()
});
window.addEventListener('pageshow',e=>{if(e.persisted){document.body.classList.add('locked');if(data)checkAccess();else location.reload()}});
$('everywhere').onclick=async()=>{
 if(!confirm('End support started in every browser for this account and sign those browsers out?'))return;
 try{await api('logout',{}, {'x-aegis-signout':'all'});channel?.postMessage('logout');signedIn(false)}
 catch{$('notice').textContent='Sign-out failed. Verify Hub readiness.'}
};
let logEpoch=0,logPages=[],logIndex=0,logRange={};
function saveEvents(records){
 const a=el('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(records,null,2)],{type:'application/json'}));
 a.download='AEGIS-activity.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1500)
}
async function journal(index=0,all=false){
 if(!data||!$('timeline').open)return;
 const epoch=++logEpoch,login=data.login,range=logRange;
 const valid=()=>epoch===logEpoch&&login===data?.login&&$('timeline').open;
 $('newer').disabled=$('older').disabled=$('export').disabled=$('exportRange').disabled=true;
 $('logsub').textContent=all?'Preparing export…':'Loading…';
 try{
  const events=[];let after=all?'':logPages[index]||'';
  do{
   const result=await api('activity',{...range,after});
   if(!valid()||result.login!==login)return;
   events.push(...result.events);after=result.next;
   if(all&&after){
    if(events.length>=10000)throw Error('Narrow the date range to 10,000 events or fewer.');
    $('logsub').textContent='Preparing export · '+events.length.toLocaleString()+' events';
    await new Promise(resolve=>setTimeout(resolve,400));
   }
  }while(after&&all);
  if(!valid())return;
  if(all){saveEvents(events);return journal(logIndex)}
  logIndex=index;logPages.length=index+1;
  if(after)logPages.push(after);
  $('logsub').textContent=data.tenant+' · '+events.length+' events on this page · Local time';
  $('pageLabel').textContent='Page '+(index+1);
  $('logRows').replaceChildren();
  for(const e of events){
   const line=el('div',null,'event');
   const left=el('div');left.append(el('strong',e.action.replaceAll('_',' ')),el('small',e.user+' · '+new Date(e.at).toLocaleString()));
   const right=el('div');right.append(el('span',e.outcome),el('small',e.correlation.slice(0,12)));
   right.title='Correlation '+e.correlation;line.append(left,right);$('logRows').append(line)
  }
  if(!events.length)$('logRows').append(el('p','No events in this period.','empty'));
  $('logRows').scrollTop=0;$('newer').disabled=index===0;$('older').disabled=!after;
  $('export').disabled=$('exportRange').disabled=!events.length;
  $('export').onclick=()=>{if(valid())saveEvents(events)}
 }catch(e){if(valid()){$('logsub').textContent=e.message||'Could not read activity. Apply the dates again.';$('logRows').replaceChildren();$('pageLabel').textContent=''}}
}
$('newer').onclick=()=>journal(logIndex-1);
$('older').onclick=()=>journal(logIndex+1);
$('exportRange').onclick=()=>journal(0,true);
$('period').onsubmit=e=>{
 e.preventDefault();
 const start=$('since').value,end=$('through').value;
 if(start&&end&&start>end){$('logsub').textContent='Choose an end date on or after the start date.';return}
 const from=start?new Date(start+'T00:00:00'):null,until=end?new Date(end+'T00:00:00'):null;
 if(until)until.setDate(until.getDate()+1);
 logRange={from,until};logPages=[''];journal()
};
$('activity').onclick=()=>{
 if(!data)return;
 $('timeline').showModal();$('period').reset();logRange={};logPages=[''];journal()
};
$('timeline').onclose=()=>{logEpoch++;logRange={};logPages=[];$('logRows').replaceChildren();$('export').onclick=null;$('period').reset()};
$('doneLog').onclick=()=>$('timeline').close();
async function bootstrap(){
 const args=new URLSearchParams(location.hash.slice(1));
 if(location.hash)history.replaceState(null,'','/');
 try{
  const provider=await api('provider');
  $('login').hidden=provider.federated;$('sso').hidden=!provider.federated;
  if(provider.federated&&args.has('code'))await api('sso',{start:false,state:args.get('state'),code:args.get('code')});
  else if(args.has('error'))$('ssoError').textContent='Identity provider declined sign-in.';
 }catch{$('ssoError').textContent='Could not verify sign-in. Try again.'}
 await refresh();
}
$('sso').onclick=async()=>{try{location.assign((await api('sso',{start:true})).url)}catch{$('ssoError').textContent='Enterprise sign-in unavailable.'}};
function protection(){
 if(!data||!$('defenses').open)return;
 const state=data.security;
 if(!state){$('protection').textContent='Security status unavailable. Update the Hub.';return}
 const route=state.connection;
 $('routePeer').textContent=route?.peer||'Unavailable';
 $('routeKind').textContent=route?.verified_edge?'Cloudflare verified':route?.forwarded?'Unverified proxy':route?.internal?'Internal':'External';
 $('routeHint').textContent=route?.verified_edge?'Country rules and rate limits use this visitor IP.':route?.forwarded?'Visitor IP unavailable. Enforcement rejects this route. Configure verified Cloudflare access first.':route?.internal?(route.edge_mode?'Cloudflare protection enabled. ':'')+'Direct internal addresses skip country rules. Sign-in and rate limits still apply.':'The Hub applies network policy to the address above.';
 $('routeCopy').disabled=!route;
 const left=Math.max(0,Math.ceil(state.retry_after-(Date.now()-data.loaded)/1000));
 $('protection').classList.toggle('limited',!!left);
 const m=Math.ceil(left/60);
 $('protection').textContent=left?'New attempts are temporarily blocked. Try again in '+m+' minute'+(m===1?'':'s')+' ('+left+' seconds).':'No active IP block reported for this connection.';
 const geo=state.geo;
 $('geoSummary').textContent=geo?((geo.enforce?'Enforced':'Monitoring')+' · '+(geo.exempt?'Internal network · exempt':geo.country||'Unmapped')+' · '+(geo.allowed?'Allowed by policy':'Blocked under enforcement')):'No database loaded. An operator can import an IP2Location DB1 CSV on the Hub.';
 $('geoOpen').hidden=!geo?.admin;$('geoSetup').hidden=!!geo||!data.company;
 $('filterState').textContent=state.request_filter?'Active. The Hub checks paths, headers, methods and request sizes. Portal limit of '+state.burst_limit+' requests per IP in '+state.burst_seconds+' seconds.':'Status unavailable.';
 $('limitPolicy').textContent=state.failure_limit+' failed or malformed requests in '+state.window_seconds+' seconds can block portal access from this IP for '+state.ban_seconds/60+' minutes. Retrying does not extend the block.'+(state.persistent_bans?' Active blocks survive Hub restarts.':'');
 $('startPolicy').textContent='Up to '+state.start_limit+' session requests per IP per minute. A technician can start three sessions with the same computer in 30 seconds. Additional account and client limits apply.';
}
$('routeCopy').onclick=async()=>{
 const auth=data?.login,peer=data?.security?.connection?.peer;
 if(!peer)return;
 const line='AEGIS · '+location.origin+(data.security.connection.verified_edge?' · Verified visitor ':' · Hub peer ')+peer+' · '+new Date().toISOString();
 let message;
 try{await navigator.clipboard.writeText(line);message='Address, origin and UTC time copied.'}
 catch{message='Clipboard unavailable. Select the address to copy it.'}
 if(auth===data?.login&&$('defenses').open)$('routeReply').textContent=message;
};
$('security').onclick=async()=>{if(!data)return;$('routeReply').textContent='';$('defenses').showModal();protection();await refresh();protection()};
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
 $('geoResult').textContent=$('geoAction').value==='monitor'?'Monitor only records decisions. Select Enforce to block requests.':'Preview this rule before applying it.';
 $('geoClear').disabled=!draft.codes.size;
 $('geoTotal').textContent=' · '+draft.codes.size+' selected';
}
function listCountries(){
 if(!draft)return;
 const q=$('geoSearch').value.trim().toLowerCase();
 const only=$('geoOnly').getAttribute('aria-pressed')==='true';
 const rows=draft.names.filter(([code,name])=>(!only||draft.codes.has(code))&&(code+' '+name).toLowerCase().includes(q)).map(([code,name])=>{
  const item=el('label'),check=el('input');
  check.type='checkbox';check.value=code;check.checked=draft.codes.has(code);
  check.onchange=()=>{if(check.checked)draft.codes.add(code);else draft.codes.delete(code);changedRule();if(only)listCountries()};
  item.append(check,el('span',name),el('small',code));return item
 });
 $('geoList').replaceChildren(...(rows.length?rows:[el('small','No matching country in the loaded database.')]));
}
$('countryAccess').onclick=()=>{if(data?.security?.geo?.admin)$('geoOpen').click();else $('security').click()};
$('geoOnly').onclick=()=>{
 const el=$('geoOnly');el.setAttribute('aria-pressed',String(el.getAttribute('aria-pressed')!=='true'));
 $('geoSearch').value='';listCountries();
};
$('geoClear').onclick=()=>{if(draft){draft.codes.clear();$('geoOnly').setAttribute('aria-pressed','false');changedRule();listCountries()}};
$('geoOpen').onclick=()=>{
 const geo=data?.security?.geo,admin=geo?.admin;
 if(!admin)return;
 $('geoTry').disabled=false;$('geoSave').disabled=true;$('geoForm').reset();$('geoOnly').setAttribute('aria-pressed','false');
 draft={context:data.context,revision:admin.revision,codes:new Set(admin.countries),version:0,
  names:admin.available.map(c=>[c,territory(c)]).sort((a,b)=>a[1].localeCompare(b[1]))};
 $('geoRule').value=admin.allow_only?'allow':'deny';
 $('geoAction').value=geo.enforce?'enforce':'monitor';
 $('geoInfo').textContent='IP2Location DB1  ·  '+new Date(admin.imported*1000).toLocaleDateString()+'  ·  '+admin.ipv4.toLocaleString()+' IPv4  /  '+admin.ipv6.toLocaleString()+' IPv6 ranges'+(!admin.ipv6?' · Public IPv6 will be blocked under enforcement.':'');
 $('geoInfo').title='SHA-256 '+admin.digest;
 const n=admin.counts;
 $('geoCounts').textContent='Since startup  ·  '+n.blocked+' blocked  ·  '+n.observed+' would block  ·  '+n.invalid+' malformed';
 changedRule();listCountries();$('geoDialog').showModal();$('geoDialog').scrollTop=0;
};
$('geoSearch').oninput=listCountries;
for(const id of ['geoRule','geoAction','geoIp'])$(id).oninput=changedRule;
$('geoCancel').onclick=()=>$('geoDialog').close();
$('geoDialog').onclose=()=>{if($('geoDialog').open)return;draft=null;$('geoTry').disabled=false;$('geoForm').reset();$('geoList').replaceChildren();$('geoResult').textContent=''};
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
  if(!preview){$('geoDialog').close();await refresh();protection();$('notice').textContent=body.enforce?'Country rules enforced for all companies.':'Monitoring only. Country rules are not blocking requests.';return}
  if(version!==d.version)return;
  const summary=(cc,ok,local)=>local?'Internal network · exempt':(cc||'Unmapped')+' · '+(ok?'allow':'block');
  $('geoResult').textContent='Test IP  '+summary(r.country,r.allowed,r.exempt)+'   /   Your connection  '+summary(r.peer_country,r.peer_allowed,r.peer_exempt)+(body.enforce&&!r.peer_allowed?'. Change the rule to keep your access.':'');
  $('geoSave').disabled=body.enforce&&!r.peer_allowed;
 }catch(e){if(draft===d)$('geoResult').textContent=e.message}
 finally{d.busy=false;if(!draft||draft===d)$('geoTry').disabled=false}
}
$('geoTry').onclick=()=>submitRule(true);
$('geoForm').onsubmit=e=>{e.preventDefault();submitRule(false)};

for(const item of document.querySelectorAll('#tabs button,#tabs a'))item.title=item.textContent.trim();
bootstrap();
