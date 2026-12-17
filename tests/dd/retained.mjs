let key
export default {
 async fetch(req) {
  let p=req.url.split("/").pop(), s=crypto.subtle, h="HMAC", b=new TextEncoder()
  let r=x=>new Response(JSON.stringify(x))
  let sign=async x=>Array.from(new Uint8Array(await s.sign(h,key,x)))
  if(p=="version")return r(V)
  if(p=="init"){
   key=await s.importKey("raw",b.encode(V),{name:h,hash:"SHA-256"},false,["sign"])
   return r("imported")
  }
  if(p=="read")return r(key?await sign(b.encode("test")):"empty")
  if(p!="proxy")return new Response(null,{status:404})
  let t=await fetch("https://fixture.test:8443/check?q=1",{method:"POST",headers:{"X-Test":"goose"},body:new Uint8Array([97,0,98])})
  return r([V,t.status,await sign(await t.arrayBuffer())])
 }
}
