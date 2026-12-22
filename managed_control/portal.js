/* AEGIS M48 loopback portal; OIDC tokens stay server-side (manual test-token mode in memory). */
'use strict';
let authToken = '';
let tenant = '';
let authMode = 'token';
let csrfToken = '';
let lastSession = null;
let keyClearTimer = null;
const $ = id => document.getElementById(id);
const say = message => { $('message').textContent = String(message); };
const api = async (path, method='GET', data) => {
  const opts = { method, headers: {}, cache: 'no-store', credentials: 'same-origin', redirect: 'error' };
  if (authMode === 'cookie') {
    if (method !== 'GET') opts.headers['X-Aegis-CSRF'] = csrfToken;
  } else opts.headers['Authorization'] = 'Bearer ' + authToken;
  if (data !== undefined) { opts.body = JSON.stringify(data); opts.headers['Content-Type']='application/json'; }
  const res = await fetch(path, opts);
  const payload = await res.json();
  if (!res.ok) throw new Error('HTTP ' + res.status + ' — ' + (payload.error || 'Operation denied'));
  return payload;
};
const base = () => `/api/v2/tenants/${encodeURIComponent(tenant)}`;
function node(tag, content) { const el=document.createElement(tag); el.textContent=String(content??''); return el; }
function addrow(parent, cells, button) {
  const row=document.createElement('tr');
  for (const content of cells) row.appendChild(node('td',content));
  if (button) { const td=node('td',''); td.appendChild(button); row.appendChild(td); }
  parent.appendChild(row);
}
async function refresh() {
  const [devices,groups,users]=await Promise.all([
    api(`${base()}/devices`),api(`${base()}/groups`),api(`${base()}/users`).catch(()=>({users:[]}))]);
  $('countDevices').textContent=devices.devices.length;
  $('countGroups').textContent=groups.groups.length;
  $('countUsers').textContent=users.users.length || '—';
  $('deviceRows').replaceChildren();
  for (const d of devices.devices) {
    const manage=node('button','Manage');manage.className='small';
    manage.addEventListener('click',async()=>{
      const next=window.prompt(`New alias for ${d.id}`,d.alias);
      if (next===null || !next.trim()) return;
      await run(async()=>{await api(`${base()}/devices/${d.id}`,'PATCH',{alias:next.trim()});await refresh();});
    });
    const actions=node('div',''); actions.className='actions';actions.appendChild(manage);
    const grouping=node('button','Group'); grouping.className='small';
    grouping.addEventListener('click',async()=>{
      const selected=window.prompt('Enter group ID (blank to ungroup)',d.group_id||'');
      if(selected===null)return;
      const group=selected.trim();
      if(group && !groups.groups.some(g=>g.id===group)){say('Select a valid group in this tenant.');return;}
      await run(async()=>{await api(`${base()}/devices/${d.id}`,'PATCH',group?{group_id:group}:{clear_group:true});await refresh();});
    });actions.appendChild(grouping);
    const toggle=node('button',d.disabled?'Enable':'Disable');toggle.className='small';
    toggle.addEventListener('click',async()=>{
      if(!window.confirm(`${d.disabled?'Enable':'Disable'} ${d.id}?`))return;
      await run(async()=>{await api(`${base()}/devices/${d.id}`,'PATCH',{disabled:!d.disabled});await refresh();});
    });actions.appendChild(toggle);
    const retire=node('button','Retire');retire.className='small';
    retire.addEventListener('click',async()=>{
      if(window.prompt(`Type the full Support ID ${d.id} to permanently retire this device`)!==d.id)return;
      await run(async()=>{await api(`${base()}/devices/${d.id}`,'DELETE');await refresh();});
    });actions.appendChild(retire);
    addrow($('deviceRows'),[d.id,d.alias,d.edition,d.group_id||'Ungrouped',d.disabled?'Disabled':d.online?'Online':'Offline'],actions);
  }
  $('groupRows').replaceChildren();
  for (const g of groups.groups) {
    const rename=node('button','Rename');rename.className='small';
    rename.addEventListener('click',async()=>{
      const next=window.prompt(`Rename ${g.name}`,g.name);
      if (!next||next===g.name)return;
      await run(async()=>{await api(`${base()}/groups/${g.id}`,'PATCH',{name:next});await refresh();});
    });
    const actions=node('div','');actions.className='actions';actions.appendChild(rename);
    const remove=node('button','Delete');remove.className='small';
    remove.addEventListener('click',async()=>{
      if(window.prompt(`Type group name ${g.name} to delete (blocked if in use)`)!==g.name)return;
      await run(async()=>{await api(`${base()}/groups/${g.id}`,'DELETE');await refresh();});
    });actions.appendChild(remove);
    addrow($('groupRows'),[g.name,g.id],actions);
  }
  $('userRows').replaceChildren();
  for (const u of users.users) {
    const manage=node('button','Edit role');manage.className='small';
    manage.disabled = u.role === 'owner' || Boolean(u.disabled);
    manage.addEventListener('click',async()=>{
      const next=window.prompt(`New role for ${u.subject}`,u.role);
      if(!next || next===u.role)return;
      await run(async()=>{await api(`${base()}/users/change-role`,'POST',
        {subject:u.subject,role:next,...(u.group_scope?{group_scope:u.group_scope}:{})});await refresh();});
    });
    const actions=node('div','');actions.className='actions';actions.appendChild(manage);
    if(u.role!=='owner'&&!u.disabled){
      const disable=node('button','Disable');disable.className='small';
      disable.addEventListener('click',async()=>{
        if(!window.confirm(`Disable user ${u.subject}? Their operator tokens will be denied.`))return;
        await run(async()=>{await api(`${base()}/users/disable`,'POST',{subject:u.subject});await refresh();});
      });actions.appendChild(disable);
    }
    addrow($('userRows'),[u.subject,u.role,u.group_scope||'—',u.disabled?'Disabled':'Active'],actions);
  }
}
async function run(fn) { try { await fn();say('Operation completed.'); } catch(err) { say(err.message||'Operation failed.'); } }
// API tokens are obtained from the approved OIDC client after MFA, never
// minted by this browser. This laboratory UI accepts either a short-lived
// local test token or a verified IdP access token, not an ID token. Every
// API request rechecks signature, tenant, MFA and current registry membership.
$('connect').addEventListener('click',()=>run(async()=>{
  const t=$('tenant').value.trim();
  const secret=$('token').value.trim();
  const local=secret.startsWith('ao1.');
  const external=/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(secret) && secret.length<=16384;
  if(!/^[0-9a-f-]{36}$/.test(t)||(!local&&!external)) {
    throw new Error('Tenant UUID and approved short-lived operator or OIDC API access token required');
  }
  tenant=t;authToken=secret;authMode='token';csrfToken='';lastSession=null;clearIssuedKey();
  $('token').value='';
  try {
    await refresh();
    $('workspace').hidden=false;
    $('identity').textContent=external
      ? 'OIDC API access token in memory only; MFA, tenant and role verified by server.'
      : 'Laboratory operator token in memory only; tab close clears it.';
  } catch(err) {
    authToken='';tenant='';lastSession=null;
    $('workspace').hidden=true;
    $('identity').textContent='';
    throw err;
  }
}));
function clearIssuedKey() {
  $('issuedKey').value='';$('issuedKey').type='password';$('tokenReveal').hidden=true;
  if(keyClearTimer!==null){clearTimeout(keyClearTimer);keyClearTimer=null;}
}
$('logout').addEventListener('click',async()=>{
  if (authMode==='cookie') {
    try { await fetch('/auth/logout',{method:'POST',headers:{'X-Aegis-CSRF':csrfToken},
      credentials:'same-origin',cache:'no-store',redirect:'manual'}); } catch (_) { /* locally clear */ }
  }
  authToken='';tenant='';authMode='token';csrfToken='';lastSession=null;clearIssuedKey();
  $('workspace').hidden=true;$('identity').textContent='';$('sessionState').textContent='No pending request.';say('Session cleared.');
});
// The OAuth2 code+PKCE exchange takes place on the server, not in browser JS.
// This UI never reads or persists the API access token. The cookie is HttpOnly.
async function resumeBrowserLogin(){
  let providers;
  try {
    const res=await fetch('/auth/providers',{cache:'no-store',credentials:'same-origin'});
    if(!res.ok)return;
    providers=await res.json();
  } catch (_) {return;}
  if(!Array.isArray(providers.providers)||!providers.providers.length)return;
  $('ssoArea').hidden=false;
  $('manualLogin').hidden=true;
  const select=$('provider');select.replaceChildren();
  for(const p of providers.providers){
    const option=document.createElement('option');option.value=String(p.index);
    option.textContent=p.issuer;select.appendChild(option);
  }
  try {
    const res=await fetch('/auth/session',{credentials:'same-origin',cache:'no-store'});
    if(!res.ok)return;
    const info=await res.json();
    if (!/^[0-9a-f-]{36}$/.test(info.tenant)||!info.csrf)return;
    tenant=info.tenant;csrfToken=info.csrf;authMode='cookie';authToken='';
    await refresh();$('workspace').hidden=false;
    $('identity').textContent='Signed in with MFA · '+info.subject;
    say('Signed-in tenant workspace loaded.');
  } catch(err){authMode='token';csrfToken='';$('workspace').hidden=true;say('Authentication was not accepted. Sign in again.');}
}
$('ssoLogin').addEventListener('click',()=>{
  const idx=$('provider').value;
  if(!/^[0-9]{1,2}$/.test(idx))return say('Select a configured identity provider.');
  window.location.assign('/auth/start/'+idx);
});
void resumeBrowserLogin();
for(const btn of document.querySelectorAll('nav button'))btn.addEventListener('click',()=>{
  for(const tab of document.querySelectorAll('.tab'))tab.hidden=tab.id!==btn.dataset.tab;
  for(const other of document.querySelectorAll('nav button'))other.classList.toggle('selected',other===btn);
  if(btn.dataset.tab==='audit')run(async()=>{
    const result=await api(`${base()}/audit`);$('auditRows').replaceChildren();
    for(const e of result.events)addrow($('auditRows'),[new Date(e.at*1000).toISOString(),e.actor,e.action,e.target]);
  });
});
$('issueKey').addEventListener('click',()=>run(async()=>{
  const result=await api(`${base()}/enrollment-keys`,'POST',{
    edition:$('edition').value,uses:Number($('uses').value),
    ...($('enrollGroup').value.trim()?{group_id:$('enrollGroup').value.trim()}:{}) });
  clearIssuedKey();$('issuedKey').value=result.token;$('tokenReveal').hidden=false;
  keyClearTimer=setTimeout(clearIssuedKey,60000);say('New enrollment key available in the one-time field for 60 seconds.');
}));
$('addGroup').addEventListener('click',()=>run(async()=>{
  const name=$('groupName').value.trim();if(!name)throw new Error('Group name required');
  await api(`${base()}/groups`,'POST',{name});$('groupName').value='';await refresh();
}));
$('addUser').addEventListener('click',()=>run(async()=>{
  const subject=$('newSubject').value.trim();const role=$('newRole').value;
  if(!subject)throw new Error('Subject required');
  const scope=$('userScope').value.trim();
  await api(`${base()}/users`,'POST',{subject,role,...(scope?{group_scope:scope}:{})});
  $('newSubject').value='';await refresh();
}));

$('showKey').addEventListener('click',()=>{$('issuedKey').type=$('issuedKey').type==='password'?'text':'password';});
$('clearKey').addEventListener('click',clearIssuedKey);
function showSession(s) {
  $('sessionState').textContent=`Request ${s.request_id} — ${s.state} (target ${s.target_id}, scope ${s.scope}).
Expires: ${new Date(s.expires_at*1000).toLocaleString()}.
Remote control: NOT AVAILABLE in this laboratory.`;
}
$('requestSession').addEventListener('click',()=>run(async()=>{
  const id=$('targetId').value.trim();
  if(!/^[0-9]{16}$/.test(id))throw new Error('Enter a 16-digit Support ID');
  const withPassword=$('usePassword').checked;
  let pass=withPassword?$('sessionPassword').value:'';
  $('sessionPassword').value='';
  if(withPassword&&(pass.length<16||pass.length>256))throw new Error('Full password length must be 16-256 characters');
  const request=await api('/api/v2/sessions','POST',
    {target_id:id,scope:$('requestScope').value,...(withPassword?{require_password:true}:{})});
  lastSession=request;showSession(request);
  if(!withPassword){say('Attended consent request sent to enrolled endpoint.');return;}
  say('Waiting for the enrolled Full endpoint to publish a signed ephemeral challenge.');
  let key=null;
  for(let i=0;i<35;i++){
    try { key=await api(`/api/v2/sessions/${request.request_id}/password-key`);break; }
    catch(err) { if(i===34)throw new Error('Endpoint password challenge unavailable or request denied'); }
    await new Promise(resolve=>setTimeout(resolve,700));
  }
  // A server-provided public key is not independently authenticated by the
  // browser. The operator must verify this enrolled fingerprint out of band.
  const fingerprint=await globalThis.AegisM42Seal.verify(key);
  if(!window.confirm('Verify the enrolled device SHA-256 fingerprint independently before sending a password:\n'+fingerprint+'\n\nContinue only if it matches your trusted enrollment record.')){
    pass='';await api(`/api/v2/sessions/${request.request_id}`,'DELETE');
    throw new Error('Unverified target identity; request cancelled.');
  }
  const envelope=await globalThis.AegisM42Seal.seal(pass,key);pass='';
  await api(`/api/v2/sessions/${request.request_id}/sealed-password`,'POST',envelope);
  say('Sealed password sent. Only the enrolled Full endpoint can decrypt and check it. No remote-control grant.');
}));
$('checkSession').addEventListener('click',()=>run(async()=>{
  if(!lastSession)throw new Error('Create a connection request first');
  lastSession=await api(`/api/v2/sessions/${lastSession.request_id}`);
  showSession(lastSession);
  say('Latest endpoint consent status retrieved. Approval does NOT start remote control.');
}));
$('cancelSession').addEventListener('click',()=>run(async()=>{
  if(!lastSession)throw new Error('No request to cancel');
  lastSession=await api(`/api/v2/sessions/${lastSession.request_id}`,'DELETE');
  showSession(lastSession);
}));
