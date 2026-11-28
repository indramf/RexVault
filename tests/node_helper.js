// Dipanggil dari test Python: enc <pubPem> <in> <out> | dec <privPem> <in> <out>
const fs = require("fs"); const H = require("../app/static/hybrid.js");
(async () => {
  const [mode, key, inp, out] = process.argv.slice(2);
  const data = fs.readFileSync(inp);
  if (mode === "enc") fs.writeFileSync(out, await H.encrypt(new Uint8Array(data), await H.importPublic(fs.readFileSync(key, "utf8"))));
  else fs.writeFileSync(out, await H.decrypt(new Uint8Array(data), await H.importPrivate(fs.readFileSync(key, "utf8"))));
})().catch(e => { console.error(e.message); process.exit(2); });
