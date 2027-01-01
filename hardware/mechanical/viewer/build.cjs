// Build the offline assembly viewer from the verified STEP re-import.
const path = require("node:path")
const fs = require("node:fs")
const deps = path.resolve(process.env.OSM_NODE_MODULES || path.join(__dirname,"node_modules"))
const es = require(path.join(deps,"esbuild"))
const read = name => fs.readFileSync(name, 'utf8')
const manifest = read("build/mesh.json")
const proof = JSON.parse(read("mechanical/outputs/P63-check.json"))
if (!proof.valid_reimport || proof.revision !== "P63" || JSON.parse(manifest).parts.length !== proof.leaves)
  throw Error("Wrong or incomplete STEP mesh")
const app = es.buildSync({
  entryPoints:[path.join(__dirname, "app.js")], bundle:true, nodePaths:[deps],
  format:"iife",write:false,legalComments:"inline",minify:true
}).outputFiles[0].text
const doc = read(path.join(__dirname, "template.html"))
 .replace("__PAYLOAD__", () => manifest.replaceAll("<","\\u003c"))
 .replace("__APP__", () => app.replace(/<\/script/gi,"<\\/script"))
 .replace("</head>", () => "<!--\n"+read(path.join(deps,"three/LICENSE"))+"\n--></head>")
fs.writeFileSync("mechanical/outputs/OSM-P63.html",doc)
console.log("P63",proof.leaves,doc.length)
