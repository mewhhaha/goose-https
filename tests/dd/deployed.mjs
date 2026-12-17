// DD's control provider currently requires a local (non-overflow) record.
// Public bytes only. Compare the same handler against Node WebCrypto.
let saved;
const hex = b => Array.from(new Uint8Array(b)).map(x=>("0"+x.toString(16)).slice(-2)).join("");
export default {
  async fetch(request) {
    const path = request.url.split("/").pop();
    const s = crypto.subtle;
    const text = new TextEncoder();
    const reply = v => new Response(JSON.stringify(v));
    if (path === "version") return reply(VERSION);
    if (path === "init") {
      const k = await s.importKey("raw",text.encode(VERSION),"HKDF",false,["deriveKey"]);
      const p = {name:"HKDF",hash:"SHA-256",salt:text.encode("salt"),info:text.encode("test")};
      saved = await s.deriveKey(p,k,{name:"HMAC",hash:"SHA-256",length:256},false,["sign"]);
      return reply("imported");
    }
    if (path === "read") return reply(saved ? hex(await s.sign("HMAC",saved,text.encode("test"))) : "empty");
    if (path === "proxy") {
      try {
        const r = await fetch("https://fixture.test:8443/check?q=1",{
          method:"POST",headers:{"X-Test":"goose"},body:new Uint8Array([97,0,98])
        });
        const b = await r.arrayBuffer();
        return reply([VERSION,r.status,new TextDecoder().decode(b),
                      hex(await s.digest("SHA-256",b)),hex(await s.sign("HMAC",saved,b))]);
      } catch (e) { return reply(String(e.message)); }
    }
    return new Response(null,{status:404});
  }
};
