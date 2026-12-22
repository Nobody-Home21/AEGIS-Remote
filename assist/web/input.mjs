// Explicit on-screen commands only. Never capture system or global keyboard events.
const $=id=>document.getElementById(id);
const labels={left:'←',up:'↑',down:'↓',right:'→',home:'Home',end:'End',pageup:'Pg Up',pagedown:'Pg Dn'};
const results={done:'',typed:'Text entered with host approval.',review:'Waiting for the host to review the text.',
  refused:'Input refused. Check the selected window, permission and picture.'};
export function inputPanel(c,hello,ui){
  const enabled=!!(c.v61&&!c.host&&c.s.approved_control&&hello.advanced===true);
  const canvas=$('picture'),pad=$('inputPad'),drag=$('dragMode');
  let start=null,ignoreUntil=0,last=0;
  const signal=new AbortController();
  const listen=(node,name,fn)=>node.addEventListener(name,fn,{signal:signal.signal});
  const ready=()=>enabled&&ui.active()&&c.s.approved_control&&c.link.live&&!document.hidden&&
    !canvas.hidden&&canvas.classList.contains('armed')&&c.drawn>0&&Date.now()-c.frameAt<1100;
  const send=(cmd)=>{
    if(!ready()||Date.now()-last<150){ui.toast('Wait for the next picture.');return false}
    c.link.send({...cmd,seq:c.drawn});last=Date.now();return true;
  };
  function dragging(on){
    drag.setAttribute('aria-pressed',String(on));
    canvas.classList.toggle('dragging',on);
    start=null;
  }
  function panel(on){
    pad.hidden=!on;$('keysToggle').setAttribute('aria-pressed',String(on));
    if(!on)$('typeText').value='';
  }
  function arm(on){
    dragging(false);panel(false);
    $('keysToggle').hidden=drag.hidden=!(enabled&&on);
  }
  arm(false);
  if(enabled){
    listen($('keysToggle'),'click',()=>{
      if(!ready())return;
      dragging(false);panel(pad.hidden);
      if(!pad.hidden){c.room.tools(false);$('hideChat').click()}
    });
    listen($('hidePad'),'click',()=>panel(false));
    $('arrows').replaceChildren();
    for(const [key,text] of Object.entries(labels)){
      const b=document.createElement('button');
      b.type='button';b.textContent=text;b.setAttribute('aria-label','Navigate '+key);
      listen(b,'click',()=>send({type:'navigate',key}));
      $('arrows').append(b);
    }
    listen($('typeForm'),'submit',e=>{
      e.preventDefault();
      const text=$('typeText').value;
      if(!/^[\x20-\x7e]{1,80}$/.test(text)){ui.toast('Use one line with up to 80 printable ASCII characters.');return}
      if(send({type:'type-request',text}))$('typeText').value='';
    });
    listen(drag,'click',()=>{
      if(!ready())return;
      panel(false);dragging(!canvas.classList.contains('dragging'));
      if(canvas.classList.contains('dragging'))ui.toast('Drag across the shared picture. Release to apply once.');
    });
    listen(canvas,'pointerdown',e=>{
      if(!canvas.classList.contains('dragging'))return;
      e.preventDefault();
      if(!ready()||!e.isPrimary||e.button!==0){start=null;return}
      const xy=ui.coordinates(e,canvas);
      if(!xy)return;
      canvas.setPointerCapture(e.pointerId);
      start={id:e.pointerId,xy,at:Date.now(),w:canvas.width,h:canvas.height};
    });
    listen(canvas,'pointercancel',()=>{start=null;ignoreUntil=Date.now()+500});
    listen(canvas,'pointerup',e=>{
      if(!start||start.id!==e.pointerId)return;
      e.preventDefault();ignoreUntil=Date.now()+500;
      const from=start,to=ui.coordinates(e,canvas);
      dragging(false);
      if(!to||Date.now()-from.at>3000||from.w!==canvas.width||from.h!==canvas.height)return;
      const [x,y]=from.xy;
      send({type:'drag',x,y,toX:to[0],toY:to[1]});
    });
    listen(window,'blur',()=>ui.arm(false));
  }
  return {arm,blockClick:()=>!!start||canvas.classList.contains('dragging')||Date.now()<ignoreUntil,
    status(m){
      if(!enabled||!Object.hasOwn(results,m.result))return false;
      if(results[m.result])ui.toast(results[m.result]);return true;
    },close(){signal.abort();arm(false);$('arrows').replaceChildren()}};
}
