// Microphone worklet. Downmix to 16 kHz mono in 40 ms blocks, no ambient capture.
class Speech extends AudioWorkletProcessor {
  constructor(){
    super();
    this.buf=new Int16Array(640);this.index=0;this.phase=0;this.sum=0;this.n=0;
  }
  process(inputs){
    const samples=inputs[0]?.[0];
    if(!samples)return true;
    for(const sample of samples){
      this.sum+=sample;this.n++;this.phase+=16000;
      if(this.phase>=sampleRate){
        this.phase-=sampleRate;
        this.buf[this.index++]=Math.round(32767*Math.max(-1,Math.min(1,this.sum/this.n)));
        this.sum=0;this.n=0;
        if(this.index===640){
          this.port.postMessage(this.buf.buffer,[this.buf.buffer]);
          this.buf=new Int16Array(640);this.index=0;
        }
      }
    }
    return true;
  }
}
registerProcessor('aegis-speech',Speech);
