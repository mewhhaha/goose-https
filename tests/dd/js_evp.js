  // Public fixtures only. Exercise the real DD CryptoKey implementation,
  // serialization, native op 13, decoder, promise and exception paths.
  hooks.__evp = async id => {
    const subtle = G.crypto.subtle;
    const hex = b => Array.from(new Uint8Array(b)).map(x => ("0"+x.toString(16)).slice(-2)).join("");
    const bytes = s => new Uint8Array(Array.from(s).map(c => c.charCodeAt(0)));
    const sequence = (n, offset) => new Uint8Array(Array.from({length:n}, (_,i) => i+offset));
    const outcome = async promise => {
      try { await promise; return "ok"; } catch (e) { return e.name; }
    };
    const rawKey = (key,alg,usages) => subtle.importKey("raw",key,alg,false,usages);
    const results = [];
    try {
      if (id === 1) {
        for (const hash of ["SHA-1","SHA-256","SHA-384","SHA-512"]) {
          results.push(hex(await subtle.digest(hash,bytes("abc"))));
          const raw = new Uint8Array(20).fill(11);
          const key = await rawKey(raw,{name:"HMAC",hash},["sign","verify"]);
          raw.fill(0);
          const msg = bytes("Hi There");
          const mac = await subtle.sign("HMAC",key,msg);
          results.push(hex(mac),await subtle.verify("HMAC",key,mac,msg));
          msg[0] ^= 1;
          results.push(await subtle.verify("HMAC",key,mac,msg));
        }
      } else if (id === 2) {
        const password = await rawKey(bytes("password"),"PBKDF2",["deriveBits"]);
        const secret = await rawKey(new Uint8Array(22).fill(11),"HKDF",["deriveBits"]);
        for (const hash of ["SHA-1","SHA-256","SHA-384","SHA-512"]) {
          const params = {name:"PBKDF2",hash,iterations:2,salt:bytes("salt")};
          results.push(hex(await subtle.deriveBits(params,password,160)));
          const hk = {name:"HKDF",hash,salt:sequence(13,0),info:sequence(10,240)};
          const promise = subtle.deriveBits(hk,secret,336);
          results.push(hash === "SHA-1" ? await outcome(promise) : hex(await promise));
        }
      } else if (id === 3) {
        for (const n of [16,32]) {
          const key = await rawKey(new Uint8Array(n),"AES-GCM",["encrypt","decrypt"]);
          const params = {name:"AES-GCM",iv:new Uint8Array(12)};
          const sealed = await subtle.encrypt(params,key,new Uint8Array(16));
          results.push(hex(sealed),hex(await subtle.decrypt(params,key,sealed)));
          const corrupt = new Uint8Array(sealed).slice(0);
          corrupt[0] ^= 1;
          results.push(await outcome(subtle.decrypt(params,key,corrupt)));
          params.tagLength = 96;
          results.push(hex(await subtle.decrypt(params,key,new Uint8Array(sealed).slice(0,28))));
          results.push(await outcome(subtle.decrypt(params,key,corrupt.slice(0,28))));
          params.tagLength = 48;
          results.push(await outcome(subtle.encrypt(params,key,new Uint8Array(0))));
          const emptyKey = await rawKey(sequence(n,29),"AES-GCM",["encrypt","decrypt"]);
          const empty = {name:"AES-GCM",iv:sequence(12,63),additionalData:sequence(3,0),tagLength:96};
          const wire = await subtle.encrypt(empty,emptyKey,new Uint8Array(0));
          results.push(hex(wire),hex(await subtle.decrypt(empty,emptyKey,wire)));
        }
      } else if (id === 4) {
        const key = await rawKey(bytes("password"),"PBKDF2",["deriveBits"]);
        const args = {name:"PBKDF2",hash:"SHA-256",iterations:16385,salt:bytes("salt")};
        results.push(await outcome(subtle.exportKey("raw",key)));
        results.push(await outcome(subtle.sign("HMAC",key,bytes("abc"))));
        results.push(await outcome(subtle.digest("MD5",bytes("abc"))));
        results.push(await outcome(subtle.deriveBits(args,key,256)));
        args.iterations = 4294967298;
        results.push(await outcome(subtle.deriveBits(args,key,256)));
        args.iterations = 1.5;
        results.push(await outcome(subtle.deriveBits(args,key,256)));
        args.iterations = 2;
        results.push(await outcome(subtle.deriveBits(args,key,4294967456)));
        results.push(await outcome(subtle.deriveBits(args,key,161)));
        results.push(await outcome(subtle.digest("SHA-256",new Uint8Array(65537))));
        results.push(await outcome(subtle.deriveBits(args,key,16321*8)));
        results.push(hex(await subtle.deriveBits(args,key,160)));
        for (const badSub of [1.5, NaN, Infinity, -1, 0, 10]) {
          results.push(bridge(13, badSub, "", "", "") === null);
        }
      } else if (id === 5) {
        for (let i=0;i<33;i++) results.push(await outcome(subtle.digest("SHA-256",bytes("abc"))));
      } else {
        results.push(hex(await subtle.digest("SHA-256",bytes("abc"))));
      }
      bridge(90, JSON.stringify({id,results}), "", "", "");
    } catch (e) {
      bridge(90, JSON.stringify({id,failed:e.name,at:results.length}), "", "", "");
    }
  };
