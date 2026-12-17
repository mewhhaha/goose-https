import assert from "node:assert/strict";
assert.equal(process.version,"v24.22.3");
assert.equal(process.versions.openssl,"3.5.9");
const {default:a} = await import("./realm_worker.mjs?alpha");
const {default:b} = await import("./realm_worker.mjs?beta");
const env = {PEER:{fetch:(url,init) => b.fetch(new Request(url,init),{})}};
async function call(worker,path) {
  const response = await worker.fetch(new Request("https://worker.test/"+path),env);
  assert.equal(response.status,200);
  return response.json();
}
const stock = {empty:await call(a,"read"),imported:await call(a,"first"),first:await call(a,"read")};
assert.equal(await call(b,"read"),"empty");
assert.equal(await call(b,"second"),"imported");
stock.second = await call(b,"read");
assert.notEqual(stock.first,stock.second);
for (const path of ["send","hash","derive","aes","errors","limited"]) stock[path] = await call(a,path);
assert.deepEqual(stock.send,['{"key":{}}',"TypeError","TypeError",stock.second]);
assert.deepEqual(stock.errors,["NotSupportedError","InvalidAccessError","OperationError","OperationError","OperationError"]);
assert.deepEqual(stock.limited,Array(3).fill("accepted"));
console.log(JSON.stringify(stock,null,2));
