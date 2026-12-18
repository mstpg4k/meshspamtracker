// MeshSpamTracker browser installer for nRF52 boards with the Adafruit bootloader
// (Heltec T114, Seeed Wio Tracker L1). Sends the application over USB serial with the
// bootloader's own serial update protocol (the one adafruit-nrfutil speaks):
// SLIP framed HCI packets: start, init, data in 512-byte pieces, stop.
(function(root){
function crc16(b,crc){crc=crc===undefined?0xffff:crc;
 for(let i=0;i<b.length;i++){crc=((crc>>8)&0xff)|((crc<<8)&0xff00);crc^=b[i];crc^=(crc&0xff)>>4;crc^=(crc<<12)&0xffff;crc^=((crc&0xff)<<5)&0xffff}
 return crc&0xffff}
function u32(v){return [v&255,(v>>>8)&255,(v>>>16)&255,(v>>>24)&255]}
function u16(v){return [v&255,(v>>>8)&255]}
// One HCI packet. seq is the running sequence number (1..7,0,1..).
function hciPacket(seq,payload){
 const n=payload.length,h=[0,0,0,0];
 h[0]=seq|(((seq+1)%8)<<3)|(1<<6)|(1<<7);h[1]=14|((n&0x00f)<<4);h[2]=(n&0xff0)>>4;h[3]=(~(h[0]+h[1]+h[2])+1)&0xff;
 const raw=new Uint8Array(4+n+2);raw.set(h,0);raw.set(payload,4);
 const c=crc16(raw.subarray(0,4+n));raw[4+n]=c&255;raw[5+n]=c>>8;
 const out=[0xc0];for(const x of raw){if(x==0xc0)out.push(0xdb,0xdc);else if(x==0xdb)out.push(0xdb,0xdd);else out.push(x)}
 out.push(0xc0);return new Uint8Array(out)}
// Application image out of a .uf2 file: {start,img}
function uf2ToImage(buf){
 const d=new DataView(buf),blocks=[];
 if(buf.byteLength<512||buf.byteLength%512)throw new Error('not a UF2 file');
 for(let o=0;o<buf.byteLength;o+=512){
  if(d.getUint32(o,true)!=0x0A324655||d.getUint32(o+4,true)!=0x9E5D5157||d.getUint32(o+508,true)!=0x0AB16F30)throw new Error('not a UF2 file');
  if(d.getUint32(o+8,true)&1)continue;
  const n=d.getUint32(o+16,true);if(n>476)throw new Error('bad UF2 block');
  blocks.push({a:d.getUint32(o+12,true),b:new Uint8Array(buf,o+32,n),f:d.getUint32(o+28,true)})}
 if(!blocks.length)throw new Error('empty UF2 file');
 blocks.sort((x,y)=>x.a-y.a);
 const start=blocks[0].a,last=blocks[blocks.length-1],img=new Uint8Array(last.a+last.b.length-start);
 let pos=0;for(const k of blocks){if(k.a-start!=pos)throw new Error('UF2 file has gaps');img.set(k.b,pos);pos+=k.b.length}
 return {start:start,img:img,family:blocks[0].f}}
// Init packet for an application: device type 0x0052 (Adafruit nRF52), any revision,
// any version, any SoftDevice (0xFFFE), CRC16 of the image.
function initPacket(img){return new Uint8Array([].concat(u16(0x0052),u16(0xffff),u32(0xffffffff),u16(1),u16(0xfffe),u16(crc16(img))))}
// The frames to send, in order, each with the pause (ms) to keep after it.
function plan(img){
 const PAGE=4096,ERASE=89.7,WRITE=102.4;let seq=0;const next=()=>(seq=(seq+1)%8);
 const F=[];
 F.push({d:hciPacket(next(),new Uint8Array([].concat(u32(3),u32(4),u32(0),u32(0),u32(img.length)))),wait:Math.max(500,(Math.floor(img.length/PAGE)+1)*ERASE),kind:'start'});
 const ip=initPacket(img),f=new Uint8Array(4+ip.length+2);f.set(u32(1),0);f.set(ip,4);
 F.push({d:hciPacket(next(),f),wait:0,kind:'init'});
 let count=0;
 for(let i=0;i<img.length;i+=512,count++){const part=img.subarray(i,i+512),p=new Uint8Array(4+part.length);p.set(u32(4),0);p.set(part,4);
  F.push({d:hciPacket(next(),p),wait:count%8==0?WRITE:0,kind:'data',done:Math.min(img.length,i+512)})}
 F[F.length-1].wait+=WRITE;
 F.push({d:hciPacket(next(),new Uint8Array(u32(5))),wait:(Math.floor(img.length/PAGE)+1)*(ERASE+WRITE),kind:'stop'});
 return F}
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
// Sends the image through an open Web Serial port. progress(doneBytes,totalBytes,kind).
async function flash(port,img,progress,opt){
 opt=opt||{};const ackMs=opt.ackMs===undefined?1000:opt.ackMs,scale=opt.timeScale===undefined?1:opt.timeScale;
 const w=port.writable.getWriter(),r=port.readable.getReader();
 let acks=0,got=0,stop=false,waiter=null;
 const pump=(async()=>{try{for(;;){const x=await r.read();if(x.done||stop)break;got+=x.value.length;for(const b of x.value)if(b==0xc0)acks++;if(waiter&&acks>=waiter.n){waiter.r(true);waiter=null}}}catch(e){}})();
 const ack=(n,mul)=>acks>=n?Promise.resolve(true):Promise.race([new Promise(res=>{waiter={n:n,r:res}}),sleep(ackMs*mul*scale).then(()=>false)]);
 try{
  const F=plan(img);let k=0;
  for(const f of F){
   const before=acks;await w.write(f.d);
   const ok=await ack(before+2,f.kind=='start'?3:1);waiter=null;
   if(!ok&&f.kind=='start')throw new Error('NOANSWER');
   if(f.wait)await sleep(f.wait*scale);
   if(progress)progress(f.done||0,img.length,f.kind);k++}
 }finally{stop=true;try{await r.cancel()}catch(e){}try{r.releaseLock()}catch(e){}try{w.releaseLock()}catch(e){}await pump}
}
// Asks the running firmware to restart into the bootloader: open at 1200 baud, drop DTR, close.
async function touch1200(port){
 await port.open({baudRate:1200});
 try{await port.setSignals({dataTerminalReady:true});await sleep(100);await port.setSignals({dataTerminalReady:false})}catch(e){}
 await sleep(100);try{await port.close()}catch(e){}
}
const api={crc16:crc16,hciPacket:hciPacket,uf2ToImage:uf2ToImage,initPacket:initPacket,plan:plan,flash:flash,touch1200:touch1200};
if(typeof module!=='undefined'&&module.exports)module.exports=api;else root.MstDfu=api;
})(typeof self!=='undefined'?self:this);
