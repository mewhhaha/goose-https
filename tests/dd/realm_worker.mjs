// The same public fixture module runs under stock Node and native DD.
// Only the module in this isolate holds the key object.
let saved;
const bytes = (n, start) => new Uint8Array(Array.from({length:n}, (_,i) => i+start));
const hex = b => Array.from(new Uint8Array(b)).map(x => ("0"+x.toString(16)).slice(-2)).join("");
const reply = value => new Response(JSON.stringify(value));
async function outcome(p) {
  try { await p; return "accepted"; } catch (e) { return e.name; }
}

export default {
  async fetch(request, env) {
    const path = request.url.split("/").pop();
    const s = crypto.subtle;
    const msg = bytes(33, 235);
    const hashes = ["SHA-1","SHA-256","SHA-384","SHA-512"];
    const result = [];
    if (path === "first" || path === "second") {
      const raw = bytes(32,path === "first" ? 1 : 101);
      saved = await s.importKey("raw",raw,{name:"HMAC",hash:"SHA-256"},false,["sign"]);
      raw.fill(0);
      return reply("imported");
    }
    if (path === "read") {
      if (!saved) return reply("empty");
      return reply(hex(await s.sign("HMAC",saved,msg)));
    }
    if (path === "send") {
      if (!saved) throw new Error("missing key");
      const wire = JSON.stringify({key:saved});
      return env.PEER.fetch("https://worker.test/foreign",{method:"POST",body:wire});
    }
    if (path === "foreign") {
      const wire = await request.text();
      const other = JSON.parse(wire).key;
      const fake = Object.create(Object.getPrototypeOf(saved));
      return reply([wire,await outcome(s.sign("HMAC",other,msg)),
                    await outcome(s.sign("HMAC",fake,msg)),hex(await s.sign("HMAC",saved,msg))]);
    }
    if (path === "hash") {
      for (const hash of hashes) {
        const key = await s.importKey("raw",bytes(24,5),{name:"HMAC",hash},false,["sign","verify"]);
        const mac = await s.sign("HMAC",key,msg);
        result.push(hex(await s.digest(hash,msg)),hex(mac),await s.verify("HMAC",key,mac,msg));
        new Uint8Array(mac)[0] ^= 1;
        result.push(await s.verify("HMAC",key,mac,msg));
      }
    } else if (path === "derive") {
      for (const name of ["PBKDF2","HKDF"]) {
        const base = await s.importKey("raw",bytes(29,76),name,false,["deriveBits","deriveKey"]);
        for (const hash of hashes) {
          if (name === "HKDF" && hash === "SHA-1") continue;
          const p = {name,hash,iterations:3,salt:bytes(13,9),info:bytes(19,33)};
          result.push(hex(await s.deriveBits(p,base,408)));
          const derived = await s.deriveKey(p,base,{name:"AES-GCM",length:128},true,["encrypt"]);
          result.push(hex(await s.exportKey("raw",derived)));
        }
      }
    } else if (path === "aes") {
      for (const n of [16,32]) {
        const key = await s.importKey("raw",bytes(n,132),"AES-GCM",false,["encrypt","decrypt"]);
        const p = {name:"AES-GCM",iv:bytes(12,30),additionalData:bytes(17,250),tagLength:128};
        const wire = await s.encrypt(p,key,msg);
        result.push(hex(wire),hex(await s.decrypt(p,key,wire)));
        p.additionalData[0] ^= 1;
        result.push(await outcome(s.decrypt(p,key,wire)));
        p.additionalData[0] ^= 1;
        new Uint8Array(wire)[wire.byteLength-1] ^= 1;
        result.push(await outcome(s.decrypt(p,key,wire)));
      }
    } else if (path === "errors") {
      result.push(await outcome(s.digest("MD5",msg)),await outcome(s.verify("HMAC",saved,msg,msg)));
      const key = await s.importKey("raw",bytes(16,66),"AES-GCM",false,["encrypt","decrypt"]);
      const p = {name:"AES-GCM",iv:bytes(12,1),tagLength:127};
      result.push(await outcome(s.encrypt(p,key,msg)));
      p.tagLength = 128;
      result.push(await outcome(s.decrypt(p,key,bytes(15,0))));
      const pass = await s.importKey("raw",msg,"PBKDF2",false,["deriveBits"]);
      result.push(await outcome(s.deriveBits({name:"PBKDF2",hash:"SHA-256",iterations:0,salt:msg},pass,128)));
    } else if (path === "limited") {
      const key = await s.importKey("raw",bytes(16,3),"AES-GCM",false,["encrypt"]);
      const p = {name:"AES-GCM",iv:bytes(12,4),tagLength:96};
      result.push(await outcome(s.encrypt(p,key,msg)));
      p.iv = bytes(16,7);
      p.tagLength = 128;
      result.push(await outcome(s.encrypt(p,key,msg)));
      const hk = await s.importKey("raw",msg,"HKDF",false,["deriveBits"]);
      result.push(await outcome(s.deriveBits({name:"HKDF",hash:"SHA-1",salt:msg,info:msg},hk,128)));
    } else {
      throw new Error("unknown test");
    }
    return reply(result);
  }
};
