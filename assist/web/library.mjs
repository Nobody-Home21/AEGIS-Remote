import {download} from './room.mjs';
const $=s=>document.getElementById(s);
const put=(element,value)=>element.textContent=value;
const add=(parent,tag,text,css)=>{
  const element=document.createElement(tag);element.textContent=text;
  if(css)element.className=css;
  parent.append(element);return element;
};
const displayId=id=>id?.match(/.{1,4}/g)?.join(' ')||'';
const plural=(n,label)=>n+' '+label+(n===1?'':'s');
const date=iso=>iso?new Date(iso).toLocaleString():'—';
const statuses={requested:'Requested',approved:'Approved',paired:'Paired',denied:'Declined',revoked:'Closed',expired:'Expired',interrupted:'Interrupted'};
function duration(n){
  if(n==null)return '—';
  const minutes=Math.floor(n/60);
  return (minutes>=60?Math.floor(minutes/60)+'h ':'')+(minutes%60)+'m '+(n%60)+'s';
}
export function csvCell(value){
  let text=value==null?'':String(value);
  if(/^[\s]*[=+\-@]|^[\t\r\n]/.test(text))text="'"+text;
  return '"'+text.replaceAll('"','""')+'"';
}
export function reportCSV(rows,includeWork=false){
  const fields=['id','role','peer','support_id','access','status','created_at','approved_at','connected_at','ended_at','seconds'];
  if(includeWork)fields.push('ticket','summary');
  const data=rows.map(s=>{
    const row={...s,support_id:displayId(s.support_id),access:s.requested_control?'Mouse':'View'};
    return fields.map(k=>csvCell(row[k])).join(',');
  });
  return [fields.join(','),...data].join('\r\n')+'\r\n';
}
export function groups(devices){
  const names=[...new Set(devices.map(d=>d.team).filter(Boolean))].sort((a,b)=>a.localeCompare(b));
  const options=$('groupFilter'),key=JSON.stringify(names);
  if(options.dataset.key!==key){
    const prev=options.value;options.replaceChildren(new Option('All groups',''));
    for(const name of names)options.append(new Option(name,name));
    if(names.includes(prev))options.value=prev;
    options.dataset.key=key;
    $('knownGroups').replaceChildren(...names.map(name=>new Option(name,name)));
  }
  return options.value;
}
export function setupDirectory(api,refresh,toast){
  let editing=null;
  $('cancelDevice').onclick=()=>$('deviceModal').close();
  $('deviceForm').onsubmit=async e=>{
    e.preventDefault();
    if(!editing||$('updateDevice').disabled)return;
    const target=editing;
    $('updateDevice').disabled=true;
    const data={revision:target.revision||0};
    for(const name of ['label','team','memo'])data[name]=$(name).value.trim();
    try{
      await api('contacts/'+target.support_id,'PUT',data);
      $('deviceModal').close();toast('Device details saved.');refresh();
    }catch(e){
      put($('contactError'),e.message.includes('busy')?'This record changed. Close the dialog and refresh before saving.':e.message);
    }finally{$('updateDevice').disabled=false}
  };
  return function edit(d,persistent){
    editing=d;
    for(const name of ['label','team','memo'])$(name).value=d[name]||'';
    put($('originalAlias'),d.alias+' · '+displayId(d.support_id));
    put($('storageHint'),persistent?'Visible to this technician identity. Details are stored on the hub. Keep credentials out of notes.':'Practice data is temporary and belongs to this desk.');
    put($('contactError'),'');
    $('deviceModal').showModal();$('label').focus();
  };
}
export function setupReports(api,toast){
  let report=null,filtered=[],page=0;
  const perPage=10;
  let editing=null;
  function edit(row){
    editing=row;
    put($('workPeer'),row.peer+' · '+date(row.created_at));
    $('workTicket').value=row.ticket;$('workSummary').value=row.summary;put($('workError'),'');
    $('workModal').showModal();$('workTicket').focus();
  }
  $('cancelWork').onclick=()=>$('workModal').close();
  $('workModal').onclose=()=>{editing=null;$('workForm').reset();put($('workPeer'),'')};
  $('workForm').onsubmit=async e=>{
    e.preventDefault();
    const row=editing;
    if(!row||$('saveWork').disabled)return;
    const ticket=$('workTicket').value.trim(),summary=$('workSummary').value.trim();
    $('saveWork').disabled=true;
    try{
      const saved=await api('reports/'+row.id+'/work','PUT',{ticket,summary,revision:row.revision});
      Object.assign(row,{ticket,summary,revision:saved.revision});
      if(editing===row)$('workModal').close();
      if(report?.records.includes(row))render(row.id);
    }catch(error){
      if(editing===row)put($('workError'),error.message.includes('busy')?'These notes changed. Reopen the report before editing again.':error.message);
    }finally{$('saveWork').disabled=false}
  };
  function render(expanded){
    if(!report)return;
    const query=$('reportSearch').value.trim().toLowerCase();
    const start=$('reportStart').value,end=$('reportEnd').value;
    const status=$('reportState').value;
    filtered=report.records.filter(row=>{
      const when=new Date(row.created_at);
      const day=new Date(when.getTime()-when.getTimezoneOffset()*60000).toISOString().slice(0,10);
      return (!start||day>=start)&&(!end||day<=end)&&
        (!query||(row.peer+' '+row.support_id+' '+displayId(row.support_id)+' '+row.id+' '+(row.ticket||'')+' '+(row.summary||'')).toLowerCase().includes(query))&&
        (status==='any'||(status==='connected'&&row.connected_at)||row.status===status);
    });
    const last=Math.max(0,Math.ceil(filtered.length/perPage)-1);page=Math.min(last,page);
    put($('recordCount'),String(filtered.length));
    put($('connectedCount'),String(filtered.filter(r=>!!r.connected_at).length));
    put($('recordTime'),duration(filtered.reduce((n,r)=>n+(r.seconds||0),0)));
    $('downloadCSV').disabled=!filtered.length;
    $('recordNext').disabled=page===last;$('recordPrev').disabled=!page;
    put($('reportPage'),(page+1)+' / '+(last+1));
    const out=$('recordRows');out.replaceChildren();
    if(!filtered.length)add(out,'p','No matching requests. Try a different date or device.','noMatch');
    for(const row of filtered.slice(page*perPage,(page+1)*perPage)){
      const item=add(out,'details','','reportDetail'),summary=add(item,'summary','');
      const peer=add(summary,'span','');add(peer,'b',row.peer);add(peer,'small',displayId(row.support_id));
      add(summary,'span',date(row.created_at));add(summary,'span',statuses[row.status]||row.status);
      add(summary,'span',duration(row.seconds));
      item.open=expanded===row.id;
      const dl=add(item,'dl','');
      for(const [label,entry] of Object.entries({ID:row.id,Role:row.role,Requested:row.requested_control?'Mouse control':'View only',
        Approved:date(row.approved_at),Connected:date(row.connected_at),Closed:date(row.ended_at)})){
        add(dl,'dt',label);add(dl,'dd',entry);
      }
      if(Number.isInteger(row.revision)){
        if(row.ticket){add(dl,'dt','Ticket');add(dl,'dd',row.ticket)}
        if(row.summary){add(dl,'dt','Summary');add(dl,'dd',row.summary)}
        add(item,'button',row.ticket||row.summary?'Edit notes':'Add notes','flat workButton').onclick=()=>edit(row);
      }
    }
    $('workExport').hidden=$('downloadCSV').hidden||!report.records.some(row=>Number.isInteger(row.revision));
    const hint=report.persistent?'The hub retains session metadata for 90 days.':'Temporary practice history.';
    put($('reportCaveat'),hint+(report.limited?' Showing the newest 500 requests.':'')+' Duration counts completed relay connections. Times use this computer’s time zone.');
  }
  for(const id of ['reportSearch','reportStart','reportEnd','reportState']){
    $(id).oninput=()=>{page=0;render()};
  }
  $('recordPrev').onclick=()=>{page=Math.max(0,page-1);render()};
  $('recordNext').onclick=()=>{page++;render()};
  $('downloadCSV').onclick=()=>download('AEGIS-sessions-'+new Date().toISOString().slice(0,10)+'.csv',
                                           '\uFEFF'+reportCSV(filtered,$('withWork').checked),'text/csv;charset=utf-8');
  $('reports').onclick=async()=>{
    $('reports').disabled=true;
    try{
      const result=await api('reports');
      if($('pairing').open||!$('live').hidden)return;
      report=result;page=0;$('withWork').checked=false;render();$('reportModal').showModal();
    }catch(e){toast(e.message)}
    finally{$('reports').disabled=false}
  };
  $('closeReports').onclick=()=>$('reportModal').close();
  $('reportModal').onclose=()=>{report=null;filtered=[];$('recordRows').replaceChildren();$('reportSearch').value='';$('withWork').checked=false};
}
