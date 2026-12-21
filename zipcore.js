/* =========================================================
   Wortwerk ZIP-Kern: Lesen & Schreiben von ZIP-Dateien
   inkl. Passwort (WinZip-AES 128/192/256 und klassisch ZipCrypto).
   Ohne Fremdbibliothek; Kompression über (De)CompressionStream.
   ========================================================= */
(function(root){
'use strict';
/* ---------- CRC32 ---------- */
const CRC_T=new Uint32Array(256);
for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;CRC_T[n]=c>>>0;}
function crc32(data,crc=0){crc=~crc>>>0;for(let i=0;i<data.length;i++)crc=CRC_T[(crc^data[i])&255]^(crc>>>8);return ~crc>>>0;}
const crcByte=(crc,b)=>(CRC_T[(crc^b)&255]^(crc>>>8))>>>0;

/* ---------- AES (nur Verschlüsselungsrichtung, für CTR) ---------- */
const SBOX=new Uint8Array(256),T0=new Uint32Array(256),T1=new Uint32Array(256),T2=new Uint32Array(256),T3=new Uint32Array(256);
(function(){
  const rotl8=(x,s)=>((x<<s)|(x>>(8-s)))&255;
  let p=1,q=1;
  do{p=(p^(p<<1)^(p&0x80?0x1B:0))&255;q^=q<<1;q^=q<<2;q^=q<<4;q&=255;if(q&0x80)q^=0x09;
    SBOX[p]=(q^rotl8(q,1)^rotl8(q,2)^rotl8(q,3)^rotl8(q,4)^0x63)&255;}while(p!==1);
  SBOX[0]=0x63;
  for(let a=0;a<256;a++){const s=SBOX[a];const s2=((s<<1)^(s&0x80?0x1B:0))&255;const s3=s2^s;
    const w=((s2<<24)|(s<<16)|(s<<8)|s3)>>>0;T0[a]=w;T1[a]=((w>>>8)|(w<<24))>>>0;T2[a]=((w>>>16)|(w<<16))>>>0;T3[a]=((w>>>24)|(w<<8))>>>0;}
})();
function aesExpand(key){
  const Nk=key.length/4,Nr=Nk+6,w=new Uint32Array(4*(Nr+1));
  for(let i=0;i<Nk;i++)w[i]=((key[4*i]<<24)|(key[4*i+1]<<16)|(key[4*i+2]<<8)|key[4*i+3])>>>0;
  let rc=1;
  for(let i=Nk;i<w.length;i++){
    let t=w[i-1];
    if(i%Nk===0){t=((t<<8)|(t>>>24))>>>0;t=((SBOX[t>>>24]<<24)|(SBOX[(t>>>16)&255]<<16)|(SBOX[(t>>>8)&255]<<8)|SBOX[t&255])>>>0;t=(t^(rc<<24))>>>0;rc=((rc<<1)^(rc&0x80?0x1B:0))&255;}
    else if(Nk>6&&i%Nk===4)t=((SBOX[t>>>24]<<24)|(SBOX[(t>>>16)&255]<<16)|(SBOX[(t>>>8)&255]<<8)|SBOX[t&255])>>>0;
    w[i]=(w[i-Nk]^t)>>>0;
  }
  return {w,Nr};
}
function aesBlock(k,inp,out,o){
  const w=k.w,Nr=k.Nr;
  let s0=(((inp[0]<<24)|(inp[1]<<16)|(inp[2]<<8)|inp[3])^w[0])>>>0,s1=(((inp[4]<<24)|(inp[5]<<16)|(inp[6]<<8)|inp[7])^w[1])>>>0,
      s2=(((inp[8]<<24)|(inp[9]<<16)|(inp[10]<<8)|inp[11])^w[2])>>>0,s3=(((inp[12]<<24)|(inp[13]<<16)|(inp[14]<<8)|inp[15])^w[3])>>>0;
  let j=4;
  for(let r=1;r<Nr;r++){
    const t0=T0[s0>>>24]^T1[(s1>>>16)&255]^T2[(s2>>>8)&255]^T3[s3&255]^w[j],
          t1=T0[s1>>>24]^T1[(s2>>>16)&255]^T2[(s3>>>8)&255]^T3[s0&255]^w[j+1],
          t2=T0[s2>>>24]^T1[(s3>>>16)&255]^T2[(s0>>>8)&255]^T3[s1&255]^w[j+2],
          t3=T0[s3>>>24]^T1[(s0>>>16)&255]^T2[(s1>>>8)&255]^T3[s2&255]^w[j+3];
    s0=t0>>>0;s1=t1>>>0;s2=t2>>>0;s3=t3>>>0;j+=4;
  }
  const f=(a,b,c,d,kw)=>(((SBOX[a>>>24]<<24)|(SBOX[(b>>>16)&255]<<16)|(SBOX[(c>>>8)&255]<<8)|SBOX[d&255])^kw)>>>0;
  const r0=f(s0,s1,s2,s3,w[j]),r1=f(s1,s2,s3,s0,w[j+1]),r2=f(s2,s3,s0,s1,w[j+2]),r3=f(s3,s0,s1,s2,w[j+3]);
  out[o]=r0>>>24;out[o+1]=r0>>>16;out[o+2]=r0>>>8;out[o+3]=r0;out[o+4]=r1>>>24;out[o+5]=r1>>>16;out[o+6]=r1>>>8;out[o+7]=r1;
  out[o+8]=r2>>>24;out[o+9]=r2>>>16;out[o+10]=r2>>>8;out[o+11]=r2;out[o+12]=r3>>>24;out[o+13]=r3>>>16;out[o+14]=r3>>>8;out[o+15]=r3;
}
// WinZip-AES: CTR-Modus mit Little-Endian-Zähler ab 1 (symmetrisch für Ver- und Entschlüsseln)
function aesCtrLE(key,data){
  const k=aesExpand(key);const out=new Uint8Array(data.length);const ctr=new Uint8Array(16),ks=new Uint8Array(16);
  for(let pos=0,n=1;pos<data.length;pos+=16,n++){
    let x=n;for(let i=0;i<8;i++){ctr[i]=x&255;x=Math.floor(x/256);}
    aesBlock(k,ctr,ks,0);
    const end=Math.min(16,data.length-pos);for(let i=0;i<end;i++)out[pos+i]=data[pos+i]^ks[i];
  }
  return out;
}
async function aesKeys(password,salt,keyLen){
  const enc=new TextEncoder().encode(password);
  const base=await crypto.subtle.importKey('raw',enc,'PBKDF2',false,['deriveBits']);
  const bits=new Uint8Array(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-1',salt,iterations:1000},base,(2*keyLen+2)*8));
  return {enc:bits.slice(0,keyLen),mac:bits.slice(keyLen,2*keyLen),ver:bits.slice(2*keyLen)};
}
async function hmac10(macKey,data){
  const k=await crypto.subtle.importKey('raw',macKey,{name:'HMAC',hash:'SHA-1'},false,['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC',k,data)).slice(0,10);
}

/* ---------- ZipCrypto (klassisch) ---------- */
function zcKeys(password){
  const k=[0x12345678,0x23456789,0x34567890];
  for(const b of new TextEncoder().encode(password))zcUpdate(k,b);
  return k;
}
function zcUpdate(k,b){k[0]=crcByte(k[0],b);k[1]=(Math.imul((k[1]+(k[0]&255))>>>0,134775813)+1)>>>0;k[2]=crcByte(k[2],k[1]>>>24);}
function zcByte(k){const t=(k[2]|2)&0xFFFF;return (Math.imul(t,t^1)>>>8)&255;}
function zcDecrypt(password,data){const k=zcKeys(password);const out=new Uint8Array(data.length);for(let i=0;i<data.length;i++){const c=data[i]^zcByte(k);out[i]=c;zcUpdate(k,c);}return out;}
function zcEncrypt(password,data){const k=zcKeys(password);const out=new Uint8Array(data.length);for(let i=0;i<data.length;i++){const c=data[i];out[i]=c^zcByte(k);zcUpdate(k,c);}return out;}

/* ---------- Kompression ---------- */
async function pipe(data,ts){return new Uint8Array(await new Response(new Blob([data]).stream().pipeThrough(ts)).arrayBuffer());}
const canStream=typeof DecompressionStream!=='undefined';
async function inflateRaw(data){if(!canStream)throw new Error('Browser kann nicht entpacken (zu alt)');return pipe(data,new DecompressionStream('deflate-raw'));}
async function deflateRaw(data){if(typeof CompressionStream==='undefined')throw new Error('Browser kann nicht packen (zu alt)');return pipe(data,new CompressionStream('deflate-raw'));}

/* ---------- Namen (UTF-8 / CP437) ---------- */
const CP437='ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0';
function decodeName(bytes,utf8){
  if(utf8)return new TextDecoder().decode(bytes);
  try{return new TextDecoder('utf-8',{fatal:true}).decode(bytes);}catch(e){}
  let s='';for(const b of bytes)s+=b<128?String.fromCharCode(b):CP437[b-128];return s;
}

/* ---------- Lesen ---------- */
function readZip(buf){
  const u=new Uint8Array(buf),dv=new DataView(u.buffer,u.byteOffset,u.byteLength);
  let eocd=-1;for(let i=u.length-22;i>=Math.max(0,u.length-65557);i--){if(dv.getUint32(i,true)===0x06054b50){eocd=i;break;}}
  if(eocd<0)throw new Error('Keine gültige ZIP-Datei');
  let count=dv.getUint16(eocd+10,true),cdSize=dv.getUint32(eocd+12,true),cdOff=dv.getUint32(eocd+16,true);
  if(count===0xFFFF||cdOff===0xFFFFFFFF){
    const loc=eocd-20;if(loc>=0&&dv.getUint32(loc,true)===0x07064b50){const z=Number(dv.getBigUint64(loc+8,true));
      if(dv.getUint32(z,true)===0x06064b50){count=Number(dv.getBigUint64(z+32,true));cdSize=Number(dv.getBigUint64(z+40,true));cdOff=Number(dv.getBigUint64(z+48,true));}}
  }
  const entries=[];let p=cdOff;
  for(let n=0;n<count;n++){
    if(dv.getUint32(p,true)!==0x02014b50)throw new Error('ZIP-Verzeichnis beschädigt');
    const flags=dv.getUint16(p+8,true),method=dv.getUint16(p+10,true),time=dv.getUint16(p+12,true),date=dv.getUint16(p+14,true);
    const crc=dv.getUint32(p+16,true);let csize=dv.getUint32(p+20,true),usize=dv.getUint32(p+24,true);
    const nl=dv.getUint16(p+28,true),el=dv.getUint16(p+30,true),cl=dv.getUint16(p+32,true);let off=dv.getUint32(p+42,true);
    const nameB=u.subarray(p+46,p+46+nl);let name=decodeName(nameB,!!(flags&0x800));
    let aes=null;
    for(let q=p+46+nl;q<p+46+nl+el-3;){const id=dv.getUint16(q,true),sz=dv.getUint16(q+2,true);const d=q+4;
      if(id===0x0001){let r=d;if(usize===0xFFFFFFFF){usize=Number(dv.getBigUint64(r,true));r+=8;}if(csize===0xFFFFFFFF){csize=Number(dv.getBigUint64(r,true));r+=8;}if(off===0xFFFFFFFF){off=Number(dv.getBigUint64(r,true));}}
      else if(id===0x9901&&sz>=7)aes={ver:dv.getUint16(d,true),strength:u[d+4],method:dv.getUint16(d+5,true)};
      else if(id===0x7075&&sz>5)name=new TextDecoder().decode(u.subarray(d+5,d+sz));
      q=d+sz;}
    entries.push({name,dir:name.endsWith('/'),flags,method,crc,csize,usize,off,aes,encrypted:!!(flags&1),
      date:new Date(1980+(date>>9),((date>>5)&15)-1,date&31,time>>11,(time>>5)&63,(time&31)*2)});
    p+=46+nl+el+cl;
  }
  return {u,dv,entries};
}
async function extract(z,e,password){
  const {u,dv}=z;
  if(dv.getUint32(e.off,true)!==0x04034b50)throw new Error('Eintrag beschädigt');
  const start=e.off+30+dv.getUint16(e.off+26,true)+dv.getUint16(e.off+28,true);
  let data=u.subarray(start,start+e.csize);let method=e.method;
  if(e.encrypted){
    if(password==null){const er=new Error('Passwort nötig');er.needPw=true;throw er;}
    if(e.aes){
      const kl=[0,16,24,32][e.aes.strength],sl=kl/2;if(!kl)throw new Error('Unbekannte AES-Stärke');
      const salt=data.subarray(0,sl),pv=data.subarray(sl,sl+2),ct=data.subarray(sl+2,data.length-10),auth=data.subarray(data.length-10);
      const k=await aesKeys(password,salt,kl);
      if(k.ver[0]!==pv[0]||k.ver[1]!==pv[1]){const er=new Error('Falsches Passwort');er.badPw=true;throw er;}
      const mac=await hmac10(k.mac,ct);if(mac.some((b,i)=>b!==auth[i]))throw new Error('Datei beschädigt (Prüfsumme)');
      data=aesCtrLE(k.enc,ct);method=e.aes.method;
    }else{
      const dec=zcDecrypt(password,data);
      const check=(e.flags&8)?(dv.getUint16(e.off+10,true)>>>8):(e.crc>>>24);
      if(dec[11]!==check){const er=new Error('Falsches Passwort');er.badPw=true;throw er;}
      data=dec.subarray(12);
    }
  }
  let out;
  if(method===0)out=data.slice();
  else if(method===8)out=await inflateRaw(data);
  else throw new Error('Packverfahren '+method+' wird nicht unterstützt');
  if(!(e.aes&&e.aes.ver===2)&&e.crc&&crc32(out)!==e.crc){const er=new Error(e.encrypted?'Falsches Passwort':'Datei beschädigt (CRC)');if(e.encrypted)er.badPw=true;throw er;}
  return out;
}

/* ---------- Schreiben ---------- */
function dosTime(d){return {time:(d.getHours()<<11)|(d.getMinutes()<<5)|(d.getSeconds()>>1),date:((d.getFullYear()-1980)<<9)|((d.getMonth()+1)<<5)|d.getDate()};}
/* files: [{name, data:Uint8Array, date?}]  opts: {password, mode:'aes'|'zipcrypto'|null, compress:true, onProgress} */
async function writeZip(files,opts={}){
  const parts=[],central=[];let offset=0;const enc=new TextEncoder();
  const store=opts.compress===false;
  for(let i=0;i<files.length;i++){
    const f=files[i];if(opts.onProgress)opts.onProgress(i,files.length,f.name);
    const name=enc.encode(f.name);const raw=f.data;const {time,date}=dosTime(f.date||new Date());
    const crc=crc32(raw);
    let method=0,body=raw;
    if(!store&&raw.length>0&&!/\.(jpe?g|png|gif|webp|mp4|mov|mp3|zip|docx|xlsx|pptx|heic|avif|gz|7z|rar)$/i.test(f.name)){const c=await deflateRaw(raw);if(c.length<raw.length){method=8;body=c;}}
    let flags=0x800,extra=new Uint8Array(0),hdrMethod=method,hdrCrc=crc,ver=20;
    if(opts.password&&opts.mode==='aes'){
      const salt=crypto.getRandomValues(new Uint8Array(16));const k=await aesKeys(opts.password,salt,32);
      const ct=aesCtrLE(k.enc,body);const mac=await hmac10(k.mac,ct);
      const b=new Uint8Array(16+2+ct.length+10);b.set(salt,0);b.set(k.ver,16);b.set(ct,18);b.set(mac,18+ct.length);body=b;
      extra=new Uint8Array([0x01,0x99,7,0,2,0,0x41,0x45,3,method&255,method>>8]);
      flags|=1;hdrMethod=99;hdrCrc=0;ver=51;
    }else if(opts.password&&opts.mode==='zipcrypto'){
      const h=crypto.getRandomValues(new Uint8Array(12));h[11]=crc>>>24;
      const plain=new Uint8Array(12+body.length);plain.set(h,0);plain.set(body,12);body=zcEncrypt(opts.password,plain);flags|=1;
    }
    if(offset+body.length>0xFFFFFFF0)throw new Error('ZIP wird zu groß (über 4 GB)');
    const lh=new Uint8Array(30+name.length+extra.length);const lv=new DataView(lh.buffer);
    lv.setUint32(0,0x04034b50,true);lv.setUint16(4,ver,true);lv.setUint16(6,flags,true);lv.setUint16(8,hdrMethod,true);
    lv.setUint16(10,time,true);lv.setUint16(12,date,true);lv.setUint32(14,hdrCrc,true);lv.setUint32(18,body.length,true);lv.setUint32(22,raw.length,true);
    lv.setUint16(26,name.length,true);lv.setUint16(28,extra.length,true);lh.set(name,30);lh.set(extra,30+name.length);
    parts.push(lh,body);
    const ch=new Uint8Array(46+name.length+extra.length);const cv=new DataView(ch.buffer);
    cv.setUint32(0,0x02014b50,true);cv.setUint16(4,ver,true);cv.setUint16(6,ver,true);cv.setUint16(8,flags,true);cv.setUint16(10,hdrMethod,true);
    cv.setUint16(12,time,true);cv.setUint16(14,date,true);cv.setUint32(16,hdrCrc,true);cv.setUint32(20,body.length,true);cv.setUint32(24,raw.length,true);
    cv.setUint16(28,name.length,true);cv.setUint16(30,extra.length,true);cv.setUint32(42,offset,true);ch.set(name,46);ch.set(extra,46+name.length);
    central.push(ch);offset+=lh.length+body.length;
  }
  const cdSize=central.reduce((s,c)=>s+c.length,0);
  const end=new Uint8Array(22);const ev=new DataView(end.buffer);
  ev.setUint32(0,0x06054b50,true);ev.setUint16(8,files.length,true);ev.setUint16(10,files.length,true);ev.setUint32(12,cdSize,true);ev.setUint32(16,offset,true);
  return new Blob([...parts,...central,end],{type:'application/zip'});
}
root.WWZip={readZip,extract,writeZip,crc32,aesCtrLE,aesExpand,aesBlock,canStream};
})(typeof window!=='undefined'?window:globalThis);
