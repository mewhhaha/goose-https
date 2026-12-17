// Independent, deterministic WebCrypto oracle. All bytes are public test data.
import {webcrypto} from 'node:crypto';
import assert from 'node:assert/strict';

assert.equal(process.version, 'v24.22.3');
assert.equal(process.versions.openssl, '3.5.9');
const {subtle} = webcrypto;
const word = n => {const b = Buffer.alloc(4); b.writeUInt32LE(n); return b;};
const field = b => Buffer.concat([word(b.length), b]);
const seq = (n, start=0) => Buffer.from(Array.from({length:n}, (_,i)=>i+start));
const cases = [];
function add(label, op, parts, result) {
  cases.push([label, op, Buffer.concat(parts).toString('hex'), Buffer.from(result).toString('hex')]);
}
const abc = Buffer.from('abc'), ikm = Buffer.alloc(22,11), salt = seq(13), info = seq(10,240);
for (const [i, hash] of ['SHA-1','SHA-256','SHA-384','SHA-512'].entries()) {
  const id = word(i+1);
  add(hash,i+1,[abc],await subtle.digest(hash,abc));
  for (const raw of [Buffer.alloc(20,11),seq(145)]) {
    const msg = raw.length===20 ? Buffer.from('Hi There') : seq(137,157);
    const key = await subtle.importKey('raw',raw,{name:'HMAC',hash},false,['sign']);
    add('HMAC '+hash+' '+raw.length,5,[id,field(raw),msg],await subtle.sign('HMAC',key,msg));
  }
  const password=Buffer.from('password'), s=Buffer.from('salt');
  const pk=await subtle.importKey('raw',password,'PBKDF2',false,['deriveBits']);
  for (const n of [20,81]) {
    const bytes=await subtle.deriveBits({name:'PBKDF2',hash,salt:s,iterations:2},pk,n*8);
    add('PBKDF2 '+hash+' '+n,8,[id,word(2),word(n),field(password),s],bytes);
  }
  if (i>0) {
    const hk=await subtle.importKey('raw',ikm,'HKDF',false,['deriveBits']);
    for (const [n,s,t] of [[42,salt,info],[97,seq(0),seq(0)]]) {
      const bytes=await subtle.deriveBits({name:'HKDF',hash,salt:s,info:t},hk,n*8);
      add('HKDF '+hash+' '+n,9,[id,word(n),field(ikm),field(s),t],bytes);
    }
  }
}
for (const len of [16,32]) {
  for (const [raw,iv,aad,data] of [[Buffer.alloc(len),Buffer.alloc(12),seq(0),Buffer.alloc(16)],
                                  [seq(len),seq(12,8),seq(17),seq(67)],[seq(len,29),seq(12,63),seq(3),seq(0)]]) {
    const key=await subtle.importKey('raw',raw,'AES-GCM',false,['encrypt','decrypt']);
    const algorithm={name:'AES-GCM',iv,additionalData:aad,tagLength:128};
    const fields=[word(16),field(raw),field(iv),field(aad)];
    const sealed=Buffer.from(await subtle.encrypt(algorithm,key,data));
    const name='GCM '+len+' '+data.length;
    add(name+' seal',6,[...fields,data],sealed);
    add(name+' open',7,[...fields,sealed],await subtle.decrypt(algorithm,key,sealed));
    // Check the prefix rule used by the offline direct profiles.
    for (const tagLength of [32,64,96,104,112,120]) {
      const params={...algorithm,tagLength};
      const short=sealed.subarray(0,data.length+tagLength/8);
      assert.deepEqual(Buffer.from(await subtle.encrypt(params,key,data)),short);
      assert.deepEqual(Buffer.from(await subtle.decrypt(params,key,short)),data);
    }
    sealed[sealed.length-1]^=1;
    await assert.rejects(subtle.decrypt(algorithm,key,sealed),{name:'OperationError'});
  }
}
console.log(JSON.stringify(cases,null,2));
