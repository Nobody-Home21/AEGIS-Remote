// No raw document, HTML, printer command or destination crosses the connection.
// The recipient previews bounded JPEG pages and opens their own system print dialog.
import {safeName,SMALL} from './bulk.mjs';
export const embedded=/\bAEGIS(?:Android|iOS)\/61\b/.test(navigator.userAgent);
const $=id=>document.getElementById(id);
const MAX=12, PIXELS=24_000_000;
const check=(good,why='Invalid print preview.')=>{if(!good)throw Error(why)};
const jpeg=canvas=>new Promise((resolve,reject)=>canvas.toBlob(
  b=>b?resolve(b):reject(Error('Could not prepare this page.')),'image/jpeg',.9));
function page(w,h){
  const c=document.createElement('canvas'),k=Math.min(1,1650/Math.max(w,h));
  c.width=Math.max(1,Math.floor(w*k));c.height=Math.max(1,Math.floor(h*k));
  const ctx=c.getContext('2d',{alpha:false});
  ctx.fillStyle='#fff';ctx.fillRect(0,0,c.width,c.height);return c;
}
async function rasterize(file,sizeOf,alive){
  check(file.size>0&&file.size<=32*1024**2&&safeName(file.name),'Use a PDF, JPEG or PNG up to 32 MiB with a simple name.');
  const data=new Uint8Array(await file.arrayBuffer()),pages=[];
  const prefix=String.fromCharCode(...data.slice(0,5));
  if(prefix==='%PDF-'){
    const pdf=await import('./pdf.min.mjs');
    pdf.GlobalWorkerOptions.workerSrc=new URL('./pdf.worker.min.mjs',import.meta.url).href;
    const task=pdf.getDocument({data,isEvalSupported:false,useWasm:false,enableXfa:false,
      maxImageSize:12_000_000,disableAutoFetch:true,disableRange:true,disableStream:true,stopAtErrors:true});
    task.onPassword=()=>task.destroy();
    const timeout=setTimeout(()=>task.destroy(),45000);
    try{
      const doc=await task.promise;
      check(doc.numPages>0&&doc.numPages<=MAX,'Choose a document of 1–12 pages.');
      for(let i=1;i<=doc.numPages;i++){
        check(alive());
        const p=await doc.getPage(i),base=p.getViewport({scale:1});
        const viewport=p.getViewport({scale:1650/Math.max(base.width,base.height)});
        const canvas=page(viewport.width,viewport.height);
        await p.render({canvas,canvasContext:canvas.getContext('2d'),viewport,annotationMode:pdf.AnnotationMode.DISABLE}).promise;
        pages.push(await jpeg(canvas));p.cleanup();canvas.width=1;
      }
    }finally{clearTimeout(timeout);await task.destroy()}
  }else{
    const png=data.length>=24 && data.slice(0,8).every((n,i)=>n===[137,80,78,71,13,10,26,10][i]);
    const view=new DataView(data.buffer);
    const [w,h]=png?[view.getUint32(16),view.getUint32(20)]:(sizeOf(data)||[]);
    check(w&&h&&w<=12000&&h<=12000&&w*h<=16_000_000,'Choose a supported PDF or an image up to 16 megapixels.');
    const img=await createImageBitmap(new Blob([data],{type:png?'image/png':'image/jpeg'}));
    try{
      const c=page(img.width,img.height);
      c.getContext('2d').drawImage(img,0,0,c.width,c.height);
      pages.push(await jpeg(c));
    }finally{img.close()}
  }
  const packed=[];
  for(const p of pages){
    const len=new Uint8Array(4);new DataView(len.buffer).setUint32(0,p.size);packed.push(len,p);
  }
  const result=new File(packed,file.name,{type:'application/octet-stream'});
  check(result.size<=SMALL,'Preview exceeds 16 MiB. Choose fewer pages.');
  return {file:result,pages:pages.length};
}
export function decodePages(data,n,sizeOf){
  check(Number.isInteger(n)&&n>0&&n<=MAX&&data.length<=SMALL);
  const parts=[],view=new DataView(data.buffer,data.byteOffset,data.byteLength);
  let offset=0,pixels=0;
  for(let i=0;i<n;i++){
    check(offset+4<=data.length);
    const len=view.getUint32(offset);offset+=4;
    check(len>8&&len<=5*1024**2&&offset+len<=data.length);
    const raw=data.subarray(offset,offset+len),[w,h]=sizeOf(raw)||[];
    check(w>0&&h>0&&w<=1650&&h<=1650&&(pixels+=w*h)<=PIXELS);
    parts.push({raw,w,h});offset+=len;
  }
  check(offset===data.length);return parts;
}
export function printClient(c,ui){
  let urls=[],generation=0;
  const dialog=$('printDialog'),tray=$('printPages');
  const clear=()=>{
    generation++;
    if(dialog.open)dialog.close();
    $('printNow').onclick=null;
    document.body.classList.remove('printing');
    for(const url of urls)URL.revokeObjectURL(url);
    urls=[];tray.replaceChildren();$('printFile').value='';
  };
  async function preview(data,n,name,send){
    check(!dialog.open);
    const token=++generation;
    try{
      for(const {raw,w,h} of decodePages(data,n,ui.sizeOf)){
        check(token===generation&&ui.active());
        const src=URL.createObjectURL(new Blob([raw],{type:'image/jpeg'}));
        urls.push(src);
        const img=new Image();img.src=src;img.alt='Page '+urls.length;
        await img.decode();
        check(token===generation&&ui.active()&&img.naturalWidth===w&&img.naturalHeight===h);
        tray.append(img);
      }
      $('printTitle').textContent=send?'Review pages before sending':'Review print request';
      $('printName').textContent=name+' · '+n+(n===1?' page':' pages');
      $('printHint').textContent=send?'Check every page. Only the pictures shown here will be sent. Your partner chooses the printer.':
        'Only these pages will be printed. Choose a local printer or save as PDF in the system dialog.';
      $('printNow').hidden=embedded&&!send;
      if(embedded&&!send)$('printHint').textContent='Check every page, then tap Print in the app toolbar to choose your printer.';
      $('printNow').textContent=send?'Send print request':'Choose printer';
      $('printNow').onclick=()=>{
        if(!ui.active()||token!==generation)return;
        if(send){clear();send();return}
        document.body.classList.add('printing');
        try{window.print()}finally{document.body.classList.remove('printing')}
      };
      dialog.showModal();tray.scrollTop=0;
    }catch(e){if(token===generation)clear();throw e}
  }
  $('printClose').onclick=clear;
  dialog.oncancel=e=>{e.preventDefault();clear()};
  $('printRequest').onclick=()=>{
    if(c.files||c.fileQueue.length)return ui.toast('Finish the current transfer first.');
    $('printFile').click();
  };
  $('printFile').onchange=async()=>{
    const file=$('printFile').files[0];$('printFile').value='';
    if(!file||!ui.active()||c.files||!c.v61||!c.fileSupport||!c.link.collaboration)return;
    const token=generation;
    $('printRequest').disabled=true;ui.toast('Preparing the print preview…');
    try{
      const job=await rasterize(file,ui.sizeOf,()=>ui.active()&&token===generation);
      if(!ui.active()||generation!==token)return;
      await preview(new Uint8Array(await job.file.arrayBuffer()),job.pages,file.name,()=>ui.send(job));
    }catch(e){
      if(ui.active())ui.toast(e.message?.startsWith('Choose')?e.message:'Cannot prepare this document. Use an unlocked PDF of up to 12 pages or a PNG or JPEG.');
    }finally{if(ui.active())$('printRequest').disabled=false}
  };
  return {preview,close(){clear();$('printRequest').disabled=false;$('printRequest').onclick=$('printFile').onchange=null}};
}
