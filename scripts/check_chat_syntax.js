const fs=require('fs');
const html=fs.readFileSync('web/chat.html','utf8');
const m=html.match(/<script>([\s\S]*?)<\/script>/);
if(!m){console.log('NO SCRIPT');process.exit(1)}
try{new Function(m[1]);console.log('JS syntax OK');}
catch(e){console.log('JS ERROR:',e.message)}
