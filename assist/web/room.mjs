import {newId} from './channel.mjs';

const $=id=>document.getElementById(id);
const show=(id,on=true)=>$(id).hidden=!on;
const press=(id,on)=>$(id).setAttribute('aria-pressed',String(on));
const valid=condition=>{if(!condition)throw Error('Unexpected session event')};
const colors=['#ff514c','#00dec2','#ffca38','#4988ff'];
const bytelabel=n=>n<1048576?(n/1024).toFixed(1)+' KiB':(n/1048576).toFixed(1)+' MiB';
const idOK=s=>typeof s==='string'&&/^[a-f0-9]{32}$/.test(s);
const number=(x,max)=>Number.isInteger(x)&&x>=0&&x<=max;
export function download(name,text,type='text/plain;charset=utf-8'){
  const url=URL.createObjectURL(new Blob([text],{type})),a=document.createElement('a');
  a.href=url;a.download=name;a.rel='noopener';document.body.append(a);a.click();a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}
export function coordinates(e,canvas){
  const r=canvas.getBoundingClientRect(),scale=Math.min(r.width/canvas.width,r.height/canvas.height);
  const x=(e.clientX-r.left-(r.width-canvas.width*scale)/2)/(scale*canvas.width);
  const y=(e.clientY-r.top-(r.height-canvas.height*scale)/2)/(scale*canvas.height);
  return x>=0&&x<1&&y>=0&&y<1?[x,y]:null;
}
function stamp(){return new Date().toISOString().slice(0,19).replace(/:/g,'-')}
function stopTracks(stream){for(const t of stream?.getTracks()||[]){t.onended=null;t.stop()}}
const resolution=['low','normal','high','ultra'];

function brush(canvas,shape){
  const ctx=canvas.getContext('2d'),w=canvas.width,h=canvas.height;
  const p=shape.points,x=i=>p[i]*w/10000,y=i=>p[i+1]*h/10000;
  ctx.lineWidth=Math.max(3,w/350);ctx.lineCap='round';ctx.lineJoin='round';
  ctx.strokeStyle=colors[shape.color];ctx.shadowColor='#0008';ctx.shadowBlur=3;
  ctx.beginPath();ctx.moveTo(x(0),y(0));
  const i=p.length-2;
  if(shape.tool==='pen'){
    for(let j=2;j<p.length;j+=2)ctx.lineTo(x(j),y(j));
    if(!i)ctx.lineTo(x(0)+.1,y(0)+.1);
  }else if(shape.tool==='arrow'){
    ctx.lineTo(x(i),y(i));
    const t=Math.atan2(y(i)-y(0),x(i)-x(0));
    for(const d of [-.46,.46]){
      ctx.moveTo(x(i),y(i));
      ctx.lineTo(x(i)-Math.cos(t+d)*ctx.lineWidth*5,y(i)-Math.sin(t+d)*ctx.lineWidth*5);
    }
  }else ctx.rect(x(0),y(0),x(i)-x(0),y(i)-y(0));
  ctx.stroke();
}
let savedURL;
function offerRecording(data){
  if(savedURL)URL.revokeObjectURL(savedURL);
  const type=data[0].type||'video/webm',blob=new Blob(data,{type});
  const a=$('downloadRecording');
  a.href=savedURL=URL.createObjectURL(blob);
  a.download='AEGIS-'+stamp()+(type.includes('mp4')?'.mp4':'.webm');
  $('recordingSummary').textContent='Screen only · '+bytelabel(blob.size)+'. Save the video in a private location.';
  $('discardRecording').onclick=()=>$('saveRecording').close();
  a.onclick=()=>setTimeout(()=>$('saveRecording').close(),100);
  $('saveRecording').onclose=()=>{const url=savedURL;savedURL=null;a.removeAttribute('href');setTimeout(()=>URL.revokeObjectURL(url),9000)};
  if(!$('saveRecording').open)$('saveRecording').showModal();
}

export class Room {
  constructor(c,hooks){
    this.c=c;this.h=hooks;this.link=c.link;this.browser=c.link.collaboration;
    this.shapes=[];this.tool='pen';this.transcript=[];this.closed=false;this.frame=false;
    this.call='off';this.frames=0;this.rec='off';this.prompt=null;
    const q=$('streamQuality');
    q.value=c.quality;
    q.onchange=()=>{
      c.quality=q.value;
      if(!c.presenting)this.link.send({type:'quality',level:q.value});
    };
    if(!c.presenting&&this.link.largeFrames)this.link.send({type:'quality',level:q.value});
    this.toolbar();
    this.drawing(false);
    this.bindInk();
    this.infoTimer=setInterval(()=>{if(!$('toolbox').hidden)this.info()},1000);
    this.audioUI();this.recordUI();
    show('toolbox',false);press('tools',false);
    $('tools').onclick=()=>this.tools($('toolbox').hidden);
    $('closeTools').onclick=()=>this.tools(false);
    $('saveChat').onclick=()=>download('AEGIS-chat-'+stamp()+'.txt',this.transcript.join('\n\n'));
    $('saveReport').onclick=()=>download('AEGIS-session-'+stamp()+'.json',JSON.stringify(this.report(),null,2),'application/json');
    $('inviteCall').onclick=()=>this.request('call');
    $('mic').onclick=()=>this.toggleMic();
    $('speaker').onclick=async()=>{
      if(!this.audio||this.call!=='on')return;
      this.silence=this.audio.state==='running'&&!this.silence;
      if(!this.silence)this.audio.resume().catch(()=>this.h.toast('Check the audio output on this device.'));
      this.audioUI();
    };
    $('camera').onclick=()=>this.toggleCam();
    $('hangup').onclick=()=>this.hangup(true);
    $('recordFlag').onclick=()=>this.stopRecording(true);
    $('record').onclick=()=>this.request('record');
    $('offerSwap').onclick=()=>this.request('handoff');
    $('sendText').onclick=()=>this.clipboard();
  }
  tools(open){
    show('toolbox',open);press('tools',open);
    if(open){this.h.chat(false);this.info()}
  }
  toolbar(){
    const {c}=this;
    show('streamSetting',this.link.largeFrames);show('streamQuality',this.link.largeFrames);
    show('annotate',this.browser);
    show('inviteCall',!this.c.embedded&&this.browser&&this.call==='off'&&!!navigator.mediaDevices?.getUserMedia);
    show('offerSwap',!c.embedded&&this.browser&&c.presenting);
    show('record',!c.embedded&&this.browser&&!c.presenting&&typeof MediaRecorder==='function'&&!!$('picture').captureStream);
    show('sendText',this.link.shareText);
    $('record').disabled=!this.frame||this.rec!=='off'||!!this.outbound;
    $('offerSwap').disabled=this.rec!=='off'||!!this.outbound||!!c.choosing;
    $('inviteCall').disabled=!!this.outbound;
    $('annotate').disabled=!this.frame;
  }
  report(){
    const c=this.c;
    return {session:c.s.id,device:c.peer,tenant:c.s.tenant,supportId:c.s.support_id,
      started:new Date(c.started).toISOString(),durationSeconds:Math.floor((Date.now()-c.started)/1000),
      requestedAccess:c.s.requested_control?'mouse':'view',role:c.host?'host':'helper',
      transport:'WebSocket',contentEncryption:'AES-256-GCM',bytesSent:this.link.sentBytes,
      bytesReceived:this.link.receivedBytes,pictures:this.frames,latencyMs:c.delay??null,
      screen:this.frame?$('picture').width+' × '+$('picture').height:'Paused'};
  }
  info(){
    const d=this.report(),dl=$('sessionInfo');dl.replaceChildren();
    for(const [key,value] of Object.entries({Device:d.device,Access:this.c.s.approved_control?'Mouse':'View',
      Screen:d.screen,Latency:d.latencyMs==null?'Measuring':d.latencyMs+' ms',Sent:bytelabel(d.bytesSent),
      Received:bytelabel(d.bytesReceived),Encryption:d.contentEncryption,Session:d.session.slice(0,12)})){
      const k=document.createElement('dt'),v=document.createElement('dd');k.textContent=key;v.textContent=value;dl.append(k,v);
    }
  }
  log(name,message){
    this.transcript.push('['+new Date().toISOString()+'] '+name+'\n'+message);
    if(this.transcript.length>5000)this.transcript.shift();
  }
  drawing(on){
    this.paint=!!on&&this.frame;
    if(this.paint){this.h.disarm();this.tools(false);if(innerWidth<750)this.h.chat(false)}
    press('annotate',this.paint);show('palette',this.paint);
    $('ink').classList.toggle('drawing',this.paint);
    this.pending=null;
  }
  bindInk(){
    $('annotate').onclick=()=>this.drawing(!this.paint);
    $('finishInk').onclick=()=>this.drawing(false);
    for(const tool of ['pen','arrow','box']){
      const id=tool==='pen'?tool:tool+'Tool';
      $(id).onclick=()=>{
        this.tool=tool;
        for(const k of ['pen','arrowTool','boxTool'])press(k,k===id);
      };
    }
    $('pen').click();
    $('undo').onclick=()=>{
      const own=[...this.shapes].reverse().find(s=>s.mine);
      if(own){this.shapes=this.shapes.filter(s=>s!==own);this.renderInk();this.link.send({type:'undo',id:own.id})}
    };
    $('clearBoard').onclick=()=>{this.clear();this.link.send({type:'clear-ink'})};
    const overlay=$('ink');
    const add=e=>{
      if(!this.pending||this.pending.points.length>=480)return;
      const xy=coordinates(e,$('picture'));if(!xy)return;
      const pair=xy.map(v=>Math.round(v*10000));
      if(this.tool!=='pen'&&this.pending.points.length>2)this.pending.points.length=2;
      this.pending.points.push(...pair);this.renderInk();
    };
    overlay.onpointerdown=e=>{
      if(!this.paint||!this.frame||e.button!==0||!coordinates(e,$('picture')))return;
      overlay.setPointerCapture(e.pointerId);
      this.pointer=e.pointerId;
      this.pending={tool:this.tool,color:Number($('inkColor').value),points:[],id:newId()};
      add(e);
    };
    overlay.onpointermove=e=>{if(e.pointerId===this.pointer)add(e)};
    overlay.onpointercancel=()=>{this.pending=null;this.renderInk()};
    overlay.onpointerup=e=>{
      if(!this.pending||e.pointerId!==this.pointer)return;
      add(e);
      const shape=this.pending;this.pending=null;
      this.link.send({type:'ink',...shape});this.addInk(shape,true);
    };
  }
  addInk(m,mine=false){
    valid(idOK(m.id)&&number(m.color,3)&&['pen','box','arrow'].includes(m.tool)
      &&Array.isArray(m.points)&&m.points.length>=2&&m.points.length<=480&&!(m.points.length%2)
      &&m.points.every(x=>number(x,10000)));
    if(!this.frame)return;
    this.shapes.push({...m,mine});if(this.shapes.length>80)this.shapes.shift();
    this.renderInk();
  }
  renderInk(){
    const canvas=$('ink');
    canvas.getContext('2d').clearRect(0,0,canvas.width,canvas.height);
    for(const shape of this.shapes)brush(canvas,shape);
    if(this.pending?.points.length)brush(canvas,this.pending);
  }
  clear(){this.shapes=[];this.pending=null;this.renderInk()}
  picture(){
    this.frames++;const canvas=$('picture'),overlay=$('ink');
    if(overlay.width!==canvas.width||overlay.height!==canvas.height){
      overlay.width=canvas.width;overlay.height=canvas.height;this.renderInk();
    }
    if(!this.frame){
      this.frame=true;show('ink',this.browser);this.toolbar();
    }
    if(this.recorder?.state==='recording')this.drawRecording();
  }
  hide(){
    this.frame=false;this.drawing(false);show('ink',false);this.clear();
    if(this.rec!=='off'||this.outbound?.kind==='record')this.stopRecording(true);
    if(this.prompt?.kind==='record')this.answer(false);
    this.toolbar();
  }
  ask(kind,title,message,label,grant,deny,entry=false){
    if(this.prompt||this.closed){deny();return}
    const dialog=$('permission');
    $('permitTitle').textContent=title;$('permitDetail').textContent=message;
    $('grantPermission').textContent=label;$('declinePermission').textContent=entry?'Cancel':'Decline';
    $('clipboardText').value='';show('clipboardText',entry);
    this.prompt={kind,grant,deny,timer:setTimeout(()=>this.answer(false),entry?120000:30000)};
    $('grantPermission').onclick=()=>this.answer(true);
    $('declinePermission').onclick=()=>this.answer(false);
    dialog.oncancel=e=>{e.preventDefault();this.answer(false)};
    dialog.showModal();$(entry?'clipboardText':'declinePermission').focus();
  }
  answer(ok){
    const p=this.prompt;if(!p)return;
    const text=$('clipboardText').value;
    this.prompt=null;clearTimeout(p.timer);
    $('permission').close();$('clipboardText').value='';
    if(!this.closed){if(ok)p.grant(text);else p.deny()}
  }
  clipboard(){
    this.tools(false);
    this.ask('text','Share clipboard text','Paste only the text you intend to send. Your partner can review and copy it.','Share text',
      text=>{if(text.trim()){this.link.send({type:'shared-text',value:text});this.h.note('Text shared with your partner.',false,'AEGIS')}},
      ()=>{},true);
  }
  copyText(m){
    valid(typeof m.value==='string'&&m.value.length<=1200);
    const row=this.h.note('Shared text\n'+m.value);
    const button=document.createElement('button');button.className='flat';button.textContent='Copy text';
    button.onclick=async()=>{
      try{await navigator.clipboard.writeText(m.value);button.textContent='Copied'}
      catch{this.h.toast('Select the message and copy it manually.')}
    };
    row.append(button);
  }
  request(kind){
    if(!this.browser||this.outbound||this.prompt||this.closed)return;
    if(kind==='record'&&(!this.frame||this.c.presenting||this.rec!=='off'))return;
    if(kind==='handoff'&&(!this.c.presenting||this.rec!=='off'||this.c.choosing))return;
    if(kind==='call'&&this.call!=='off')return;
    const id=newId();
    this.outbound={kind,id,timer:setTimeout(()=>{this.cancelOut(true);this.h.toast('Request expired.')},32000)};
    this.link.send({type:'ask',kind,id});
    this.tools(false);this.toolbar();this.h.toast('Waiting for your partner to approve.');
  }
  cancelOut(signal=false){
    if(!this.outbound)return;
    if(signal)this.link.send({type:'withdraw',id:this.outbound.id});
    clearTimeout(this.outbound.timer);this.outbound=null;this.toolbar();
  }
  offer(m){
    valid(idOK(m.id)&&['handoff','call','record'].includes(m.kind));
    const reply=allowed=>this.link.send({type:'answer',kind:m.kind,id:m.id,allowed});
    if(this.outbound||this.prompt||this.c.choosing||
      (m.kind==='handoff'&&(this.c.embedded||this.c.presenting||this.rec!=='off'))||
      (m.kind==='record'&&(!this.c.presenting||!this.frame||this.rec!=='off'))||
      (m.kind==='call'&&(this.c.embedded||this.call!=='off'||!navigator.mediaDevices?.getUserMedia))){reply(false);return}
    const params={
      handoff:['Present your screen?',this.c.peer+' will stop sharing. You will choose a screen or window. No control rights will be transferred.','Switch sides'],
      record:['Allow screen recording?',this.c.peer+' would like to save the shared screen to a local video. Either person can stop recording. Chat, microphone and camera are excluded.','Allow recording'],
      call:['Join a voice or video call?',this.c.peer+' has invited you. You will join with the microphone and camera off. Turn on only what you want to share.','Join call']
    };
    this.ask(m.kind,...params[m.kind],()=>{
      if(m.kind==='record'&&(!this.frame||this.rec!=='off')){reply(false);return}
      reply(true);
      if(m.kind==='record'){this.rec='peer';this.recordUI()}
      if(m.kind==='call')this.join();
      if(m.kind==='handoff')this.waitHandoff=m.id;
    },()=>reply(false));
    if(this.prompt)this.prompt.id=m.id;
  }
  async accepted(m){
    valid(idOK(m.id)&&typeof m.allowed==='boolean');
    if(this.outbound?.id!==m.id||this.outbound.kind!==m.kind)return;
    this.cancelOut();
    if(!m.allowed){this.h.toast('Your partner declined the request.');return}
    if(m.kind==='call'){this.join();return}
    if(m.kind==='record'){this.startRecording();return}
    if(m.kind==='handoff'){
      this.h.switchSide(false);
      this.link.send({type:'handoff',id:m.id});
    }
  }
  recordUI(){show('recordFlag',this.rec!=='off');this.toolbar()}
  drawRecording(){
    const target=this.videoCanvas,ctx=target.getContext('2d'),src=$('picture');
    if(src.width<2||!this.frame)return;
    const k=Math.min(target.width/src.width,target.height/src.height);
    const w=Math.round(k*src.width),h=Math.round(k*src.height);
    ctx.fillStyle='#091426';ctx.fillRect(0,0,target.width,target.height);
    for(const canvas of [src,$('ink')])ctx.drawImage(canvas,(target.width-w)/2,(target.height-h)/2,w,h);
  }
  startRecording(){
    if(!this.frame||this.c.presenting||this.rec!=='off'){this.link.send({type:'stop-record'});return}
    try{
      const source=$('picture'),canvas=this.videoCanvas=document.createElement('canvas');
      const ratio=Math.min(1,1920/source.width,1080/source.height);
      canvas.width=Math.max(2,Math.floor(ratio*source.width/2)*2);canvas.height=Math.max(2,Math.floor(ratio*source.height/2)*2);
      const kind=['video/webm;codecs=vp8','video/webm','video/mp4'].find(t=>MediaRecorder.isTypeSupported(t));
      if(!kind)throw Error('unsupported');
      const stream=this.recordStream=canvas.captureStream(12);
      const recording=this.recorder=new MediaRecorder(stream,{mimeType:kind,videoBitsPerSecond:2500000});
      const chunks=[];let size=0;
      recording.ondataavailable=e=>{
        if(!e.data?.size)return;
        chunks.push(e.data);size+=e.data.size;
        if(size>128*1048576&&recording===this.recorder)this.stopRecording(true);
      };
      recording.onstop=()=>{
        stopTracks(stream);
        if(recording===this.recorder)this.stopRecording(true);
        if(chunks.length)offerRecording(chunks);else this.h.toast('This browser did not produce a video.');
      };
      recording.onerror=()=>{if(recording===this.recorder)this.stopRecording(true);this.h.toast('Recording was interrupted.')};
      recording.start(1000);this.rec='mine';
      this.recDeadline=setTimeout(()=>this.stopRecording(true),10*60*1000);
      this.drawRecording();this.recordUI();
    }catch{
      stopTracks(this.recordStream);this.recorder=null;this.rec='off';this.recordUI();
      this.link.send({type:'stop-record'});this.h.toast('Video encoding is unavailable on this browser.');
    }
  }
  stopRecording(signal){
    if(this.outbound?.kind==='record')this.cancelOut(signal);
    if(this.rec==='off')return;
    if(signal&&!this.closed)this.link.send({type:'stop-record'});
    const recorder=this.recorder;this.recorder=null;
    clearTimeout(this.recDeadline);this.rec='off';
    if(recorder&&recorder.state!=='inactive')recorder.stop();
    this.videoCanvas=null;this.recordUI();
  }
  audioUI(){
    const active=this.call==='on';
    show('speaker',active&&!!this.audio);
    $('speaker').textContent=this.audio?.state==='running'&&!this.silence?'Mute sound':'Enable sound';
    show('mic',active&&!!window.AudioWorkletNode);show('camera',active);show('hangup',active);
    press('mic',!!this.microphone);press('camera',!!this.camera);
    show('guestVideo',!!this.guest);
    show('cameras',!!(this.guest||this.camera));this.toolbar();
  }
  join(){
    this.call='on';this.audioUI();$('mic').title='Unmute microphone';
    this.h.note('Call connected. Your mic and camera are off.',false,'AEGIS');
    try{
      this.silence=false;
      this.audio=new AudioContext();
      this.audio.onstatechange=()=>this.audioUI();
      this.audio.resume().catch(()=>{});
      this.audioUI();
      this.nextSample=0;
    }catch{this.h.toast('Audio playback unavailable. Camera and chat remain available.')}
  }
  stopMic(){
    this.processor?.disconnect();this.source?.disconnect();
    if(this.processor)this.processor.port.onmessage=null;
    this.processor=this.source=null;$('mic').title='Unmute microphone';
    stopTracks(this.microphone);this.microphone=null;this.audioUI();
  }
  async toggleMic(){
    if(this.call!=='on'||this.micPending)return;
    if(this.microphone){this.stopMic();return}
    this.micPending=true;$('mic').title='Opening microphone';
    const instance=this.audio;
    try{
      if(!instance)throw Error('Audio unavailable');
      if(instance.state!=='running')await Promise.race([instance.resume(),new Promise((_,reject)=>setTimeout(()=>reject(Error('Audio activation timeout')),5000))]);
      $('mic').title='Starting audio processor';
      if(!this.loaded){await instance.audioWorklet.addModule(new URL('sound.mjs',import.meta.url));if(instance===this.audio)this.loaded=true}
      if(this.call!=='on'||instance!==this.audio)return;
      $('mic').title='Waiting for microphone permission';
      const stream=await navigator.mediaDevices.getUserMedia({audio:{echoCancellation:true,noiseSuppression:true},video:false});
      if(instance!==this.audio||this.call!=='on'){stopTracks(stream);return}
      $('mic').title='Mute microphone';this.microphone=stream;
      stream.getAudioTracks()[0].onended=()=>this.stopMic();
      this.source=instance.createMediaStreamSource(stream);
      const node=this.processor=new AudioWorkletNode(instance,'aegis-speech',{numberOfInputs:1,numberOfOutputs:1,outputChannelCount:[1]});
      node.port.onmessage=({data})=>{
        $('mic').dataset.frames=String((Number($('mic').dataset.frames)||0)+1);
        if(stream===this.microphone&&this.call==='on'&&data.byteLength===1280)this.link.media(5,new Uint8Array(data));
      };
      this.source.connect(node);node.connect(instance.destination);this.audioUI();
    }catch{if(this.call==='on'&&instance===this.audio){this.stopMic();this.h.toast('Microphone unavailable. Check permission and audio support.')}}
    finally{this.micPending=false}
  }
  playSpeech(data){
    $('hangup').dataset.incoming=String((Number($('hangup').dataset.incoming)||0)+1);
    if(this.call!=='on'||!this.audio||this.silence||this.audio.state!=='running')return;
    valid(data instanceof Uint8Array&&data.byteLength===1280);
    const ctx=this.audio;
    if(this.nextSample>ctx.currentTime+.24)return;
    const pcm=new Int16Array(data.buffer,data.byteOffset,640),clip=ctx.createBuffer(1,640,16000);
    const samples=clip.getChannelData(0);
    for(let i=0;i<640;i++)samples[i]=pcm[i]/32768;
    const node=ctx.createBufferSource();node.buffer=clip;node.connect(ctx.destination);
    const time=Math.max(ctx.currentTime+.018,this.nextSample);
    node.start(time);this.nextSample=time+.04;
    const v=$('hangup');v.dataset.played=String((Number(v.dataset.played)||0)+1);
  }
  stopCamera(signal){
    clearTimeout(this.snapTimer);stopTracks(this.camera);
    if(this.cameraSource){this.cameraSource.pause();this.cameraSource.srcObject=null;this.cameraSource.remove();this.cameraSource=null}
    $('myVideo').getContext('2d').clearRect(0,0,320,180);this.camera=null;
    this.audioUI();if(signal&&!this.closed)this.link.send({type:'camera-off'});
  }
  async toggleCam(){
    if(this.call!=='on')return;
    if(this.camera){this.stopCamera(true);return}
    if(this.camPending)return;
    this.camPending=true;const token=this.callGeneration;
    try{
      const stream=await navigator.mediaDevices.getUserMedia({video:{width:{ideal:480},height:{ideal:270},frameRate:{ideal:12}},audio:false});
      if(this.call!=='on'||token!==this.callGeneration){stopTracks(stream);return}
      this.camera=stream;this.audioUI();
      stream.getVideoTracks()[0].onended=()=>this.stopCamera(true);
      // Show the actual muted local preview. A tiny occluded video can be suspended
      // by the browser when another screen stream is playing. Reattach the same
      // track once if playback stalls, without requesting the camera again.
      let preview;
      for(let attempt=0;attempt<2;attempt++){
        preview=this.cameraSource=document.createElement('video');
        preview.muted=true;preview.playsInline=true;preview.autoplay=true;
        preview.id='cameraSource';preview.setAttribute('aria-label','Your camera');
        $('cameras').append(preview);preview.srcObject=stream;
        let deadline;
        try{
          await Promise.race([preview.play(),new Promise((_,reject)=>{
            deadline=setTimeout(()=>reject(Error('Camera timeout')),attempt?5000:3000);
          })]);
          if(this.camera!==stream)return;
          break;
        }catch(error){
          if(this.camera!==stream)return;
          if(attempt||error.message!=='Camera timeout')throw error;
          preview.pause();preview.srcObject=null;preview.remove();
        }finally{clearTimeout(deadline)}
      }
      const canvas=$('myVideo');
      const tick=async()=>{
        if(this.camera!==stream)return;
        try{
          if(!this.link.busy&&preview.readyState>=2&&preview.videoWidth){
            const ratio=Math.min(320/preview.videoWidth,180/preview.videoHeight);
            const width=ratio*preview.videoWidth,height=ratio*preview.videoHeight;
            const g=canvas.getContext('2d');g.fillStyle='#0c1628';g.fillRect(0,0,320,180);
            g.drawImage(preview,(320-width)/2,(180-height)/2,width,height);
            const blob=await new Promise(r=>canvas.toBlob(r,'image/jpeg',.69));
            if(blob&&blob.size<75000){
              const data=new Uint8Array(await blob.arrayBuffer());
              if(this.camera===stream)this.link.media(6,data);
            }
          }
          if(this.camera===stream)this.snapTimer=setTimeout(tick,130);
        }catch{if(this.camera===stream)this.stopCamera(true)}
      };
      tick();
    }catch(error){if(this.call==='on'&&token===this.callGeneration){this.stopCamera(true);this.h.toast(error.message==='Camera timeout'?'Camera timed out. Choose an available camera.':'Camera unavailable. Check the browser permission.')}}
    finally{this.camPending=false}
  }
  async remoteCam(data){
    if(this.call!=='on')return;
    const token=this.callGeneration;
    const dim=this.h.jpegSize(data);
    valid(dim&&dim[0]===320&&dim[1]===180);
    const bitmap=await createImageBitmap(new Blob([data],{type:'image/jpeg'}));
    try{
      if(this.closed||this.call!=='on'||token!==this.callGeneration)return;
      valid(bitmap.width===320&&bitmap.height===180);
      $('guestVideo').getContext('2d').drawImage(bitmap,0,0);this.guest=true;this.audioUI();
      clearTimeout(this.videoDeadline);this.videoDeadline=setTimeout(()=>this.clearGuest(),3500);
    }finally{bitmap.close()}
  }
  clearGuest(){
    clearTimeout(this.videoDeadline);this.guest=false;
    $('guestVideo').getContext('2d').clearRect(0,0,320,180);this.audioUI();
  }
  hangup(signal){
    if(this.call==='off')return;
    if(signal)this.link.send({type:'hangup'});
    this.call='off';this.callGeneration=(this.callGeneration||0)+1;
    this.stopMic();this.stopCamera(false);this.clearGuest();
    if(this.audio)this.audio.onstatechange=null;
    this.audio?.close().catch(()=>{});this.audio=null;this.loaded=false;
    if(!this.closed)this.h.note('Call ended. Screen sharing is unchanged.',false,'AEGIS');
  }
  async handle(m){
    if(m.type==='quality'){
      valid(this.browser&&resolution.includes(m.level));
      if(this.c.presenting){this.c.quality=m.level;$('streamQuality').value=m.level}
      return;
    }
    if(m.type==='shared-text'&&this.link.shareText){this.copyText(m);return}
    valid(this.browser);
    switch(m.type){
      case 'ink': this.addInk(m);break;
      case 'undo':
        valid(idOK(m.id));this.shapes=this.shapes.filter(s=>s.mine||s.id!==m.id);this.renderInk();break;
      case 'clear-ink':this.clear();break;
      case 'ask':this.offer(m);break;
      case 'withdraw':
        valid(idOK(m.id));
        if(this.prompt?.id===m.id)this.answer(false);
        if(this.waitHandoff===m.id)this.waitHandoff=null;
        break;
      case 'answer':await this.accepted(m);break;
      case 'handoff':
        valid(idOK(m.id)&&m.id===this.waitHandoff&&!this.c.presenting);
        this.waitHandoff=null;this.h.switchSide(true);break;
      case 'stop-record':this.stopRecording(false);break;
      case 'voice':this.playSpeech(m.data);break;
      case 'camera':await this.remoteCam(m.data);break;
      case 'camera-off':this.clearGuest();break;
      case 'hangup':this.hangup(false);break;
      default:throw Error('Unknown message');
    }
  }
  dispose(){
    this.closed=true;this.answer(false);this.cancelOut();this.hangup(false);
    this.stopRecording(false);clearInterval(this.infoTimer);this.tools(false);
    this.clear();this.drawing(false);show('ink',false);$('ink').width=$('ink').height=1;
    for(const name of ['speaker','mic','camera','hangup','tools','closeTools','saveChat','saveReport','inviteCall','recordFlag',
        'record','offerSwap','sendText','annotate','finishInk','pen','arrowTool','boxTool','undo','clearBoard',
        'declinePermission','grantPermission'])$(name).onclick=null;
    for(const name of ['pointerdown','pointermove','pointerup','pointercancel'])$('ink')['on'+name]=null;
    $('permission').oncancel=null;$('streamQuality').onchange=null;
    this.transcript=[];delete $('hangup').dataset.played;delete $('hangup').dataset.incoming;delete $('mic').dataset.frames;
  }
}
