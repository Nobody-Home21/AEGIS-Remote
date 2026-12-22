const by=id=>document.getElementById(id);
let snapshot, identities, revision, busy=false, dirty=false, historyView=false;
async function api(path,method='GET',data){
  const headers={'X-Aegis-Web':'58'};
  if(data)headers['Content-Type']='application/json';
  const r=await fetch('/assist/api/admin/'+path,{method,headers,cache:'no-store',redirect:'error',
    body:data?JSON.stringify(data):undefined,signal:AbortSignal.timeout(12000)});
  if(!r.ok)throw Error(({403:'Access denied. Check your administrator certificate.',409:'Another operator changed this record.',404:'The record is no longer available.'})[r.status]||'The hub refused this operation.');
  return r.json();
}
function element(tag,value,cls=''){
  const e=document.createElement(tag);
  e.textContent=value;e.className=cls;return e;
}
function identity(key){
  const d=identities.get(key);
  const tag=element('strong',d?.alias||'Former device');
  tag.append(element('small',key.slice(0,12)));return tag;
}
function button(text,fn,danger=false){
  const b=element('button',text,danger?'danger':'');
  b.onclick=fn;return b;
}
function table(id,columns,rows,empty){
  const target=by(id);target.replaceChildren();
  if(!rows.length){target.append(element('p',empty));return}
  const t=document.createElement('table'),head=t.createTHead().insertRow();
  for(const name of columns)head.append(element('th',name));
  const body=t.createTBody();
  for(const cells of rows){const row=body.insertRow();for(const cell of cells)row.insertCell().append(cell)}
  target.append(t);
}
function confirmAction(title,text,operation){
  if(busy||by('confirm').open)return;
  by('prompt').textContent=title;by('explain').textContent=text;
  by('cancel').onclick=()=>by('confirm').close();
  by('apply').onclick=()=>{by('confirm').close();sync(operation)};
  by('confirm').showModal();
}
const time=value=>new Date(value).toLocaleString();
const scope=row=>row.requested_control?'Mouse requested':'View only';
function devices(){
  if(!snapshot)return;
  const query=by('search').value.trim().toLowerCase();
  const rows=snapshot.devices.filter(d=>[d.alias,d.role,d.key].join(' ').toLowerCase().includes(query)).map(d=>{
    const action=d.suspended?'Restore':'Suspend';
    const state=d.disabled?'Revoked':d.suspended?'Suspended':d.online?'Online':d.role==='host'?'Offline':'Enrolled';
    const change=()=>confirmAction(action+' '+d.alias+'?',d.suspended?
      'The device can use its valid certificate again. Closed sessions stay closed.':
      'This ends all sessions for the device and blocks new requests.',
      ()=>api('devices/'+d.key,'PUT',{suspended:!d.suspended,revision:d.revision}));
    return [identity(d.key),d.role,element('em',state,d.disabled||d.suspended?'hold':d.online?'ok':''),
      d.disabled||d.role==='administrator'?'—':button(action,change,!d.suspended)];
  });
  table('devices',['Device','Role','Status','Access'],rows,'No devices match this filter.');
}
function activity(){
  by('eventsTab').setAttribute('aria-pressed',String(!historyView));
  by('historyTab').setAttribute('aria-pressed',String(historyView));
  if(historyView)table('audit',['Requested','Technician','Host','Scope','Status'],snapshot.history.map(r=>
    [time(r.created_at),identity(r.tech),identity(r.host),scope(r),r.status]),'No requests recorded.');
  else table('audit',['When','Administrator','Action','Details'],snapshot.events.map(r=>
    [time(r.at),identity(r.actor),r.action,identities.has(r.subject)?identity(r.subject):r.subject]),'No administrative changes recorded.');
}
function display(data){
  if(snapshot&&(data.tenant!==snapshot.tenant||data.operator!==snapshot.operator))throw Error('Identity changed. Reload the console.');
  snapshot=data;identities=new Map(data.devices.map(d=>[d.key,d]));
  by('tenant').textContent=data.tenant;by('operator').textContent=data.operator;
  by('registered').textContent=data.devices.length;
  by('available').textContent=data.devices.filter(d=>d.role==='host'&&d.online).length;
  by('ongoing').textContent=data.active.length;
  if(!dirty){
    by('tabs').value=data.policy.max_tabs;by('minutes').value=data.policy.max_minutes;
    by('control').checked=data.policy.allow_control;revision=data.policy.revision;
  }
  devices();activity();
  table('active',['Technician','Host','Scope','Status','Expires','Action'],data.active.map(r=>
    [identity(r.tech),identity(r.host),scope(r),r.paired?'Connected':r.phase==='pending'?'Pending':'Approved',time(r.expires),
      button('End',()=>confirmAction('End this session?','Both devices will be disconnected.',
        ()=>api('sessions/'+r.id,'DELETE')),true)]),'No open requests or sessions.');
  by('content').hidden=false;
}
async function sync(operation){
  if(busy||by('confirm').open)return;
  busy=true;by('refresh').disabled=true;
  let result;
  try{
    if(operation)result=await operation();
    display(await api('overview'));by('status').className='';
    by('status').textContent=(result?'Saved. ':'')+'Updated at '+new Date().toLocaleTimeString()+' · Refreshes every 15 seconds';
  }catch(error){
    by('content').hidden=true;dirty=false;by('status').className='error';
    by('status').textContent=(result?'Change saved. ':'')+error.message+' Refresh to load the latest values.';
  }finally{
    by('save').disabled=!dirty;by('refresh').disabled=false;busy=false;
  }
}
by('refresh').onclick=()=>sync();
by('search').oninput=devices;
by('eventsTab').onclick=()=>{historyView=false;activity()};
by('historyTab').onclick=()=>{historyView=true;activity()};
by('limits').oninput=()=>{dirty=true;by('save').disabled=false};
by('limits').onsubmit=e=>{
  e.preventDefault();
  const next={max_tabs:by('tabs').valueAsNumber,max_minutes:by('minutes').valueAsNumber,allow_control:by('control').checked,revision};
  confirmAction('Apply the new limits?','Sessions outside the new limits will close immediately.',async()=>{
    const result=await api('policy','PUT',next);dirty=false;return result;
  });
};
setInterval(()=>{if(!document.hidden&&!dirty&&!by('content').hidden)sync()},15000);
sync();
