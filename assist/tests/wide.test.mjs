import assert from 'node:assert/strict';
import {Link} from '../web/channel.mjs';
for(const n of [250001,393216,468356,2097152]){
  const bytes=Uint8Array.from({length:n},(_,i)=>i%247);
  const sender=new Link({host:true,largeFrames:true}),receiver=new Link({host:false,largeFrames:true});
  const frames=[];
  sender.queue=b=>frames.push(b);
  sender.picture(12,3840,2160,bytes);
  assert(frames.length>1&&frames.every(v=>v.length<=196625));
  assert.throws(()=>receiver.fragment(frames[1]));
  assert.throws(()=>sender.fragment(frames[0]));
  assert.equal(receiver.fragment(frames[0]),null);
  assert.throws(()=>receiver.fragment(frames[0]));
  const bad=frames[1].slice();bad[4]++;
  assert.throws(()=>receiver.fragment(bad));
  let picture;
  for(const f of frames.slice(1))picture=receiver.fragment(f);
  assert.equal(picture.seq,12);assert.deepEqual(picture.data,bytes);
  assert.equal(receiver.partial,null);
}
const f=new Link({host:true,largeFrames:true});
assert.throws(()=>f.picture(1,3840,2160,new Uint8Array(2097153)));
console.log('PASS 4K chunking, bounded reassembly, duplicate, mismatch and order checks');
const {csvCell,reportCSV}=await import('../web/library.mjs');
assert.equal(csvCell('=1+2'),'"\'=1+2"');
assert.equal(csvCell('Word "quoted"'),'"Word ""quoted"""');
assert.equal(csvCell(' +SUM'),'"\' +SUM"');
assert(reportCSV([{requested_control:true,support_id:'0123456789012345'}]).includes('0123 4567 8901 2345'));
console.log('PASS CSV escaping, formula neutralization and leading zeros');

const work=[{ticket:"IT-9821",summary:"=2+1",support_id:"0000123456789123"}];
assert(!reportCSV(work).includes('IT-9821'));
assert(reportCSV(work,true).includes('"IT-9821","\'=2+1"'));
console.log('PASS work notes excluded by default and escaped when included');
