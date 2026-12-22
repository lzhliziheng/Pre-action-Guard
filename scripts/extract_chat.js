const fs=require('fs');
const html=fs.readFileSync('web/chat.html','utf8');
const m=html.match(/<script>([\s\S]*?)<\/script>/);
fs.writeFileSync('scripts/chat_extracted.js', m[1]);
console.log('written', m[1].length);
