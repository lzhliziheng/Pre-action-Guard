const fs=require('fs');
const html=fs.readFileSync('web/pipeline3d.html','utf8');
const m=html.match(/<script type="module">([\s\S]*?)<\/script>/);
fs.writeFileSync('scripts/_pipe3d.mjs', m[1]);
console.log('written');
