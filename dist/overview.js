const svg=document.querySelector('#diagram')
const blue='#2046cc',ink='#102b8a'
const range=(n,draw)=>Array.from({length:n},(_,i)=>draw(i)).join('')
const dot=(x,y,r=3)=>'<circle cx="'+x+'" cy="'+y+'" r="'+r+'" fill="'+blue+'"/>'
let diagram=`<defs>
<pattern id="mesh" width="16" height="16" patternUnits="userSpaceOnUse"><path d="M0 16V0H16" stroke="#244cca" stroke-width=".9" fill="none"/></pattern>
<pattern id="hatch" width="4" height="4" patternUnits="userSpaceOnUse"><path d="M2 0v4" stroke="#203faf" stroke-width="1"/></pattern>
<pattern id="dots" width="9" height="9" patternUnits="userSpaceOnUse"><circle cx="4" cy="4" r="1.3" fill="#acc6ff"/></pattern>
<linearGradient id="glass" x1="0" x2="1" y2=".4"><stop stop-color="#f0f5ff"/><stop offset="1" stop-color="#96b4fc"/></linearGradient>
<linearGradient id="cobalt" x1="0" x2="1" y2=".7"><stop stop-color="#547bfc"/><stop offset="1" stop-color="#173cca"/></linearGradient>
<path id="plane" d="M-124 -124H124V124H-124Z"/>
</defs>
<g fill="none" stroke="#546ebf" stroke-dasharray="4 5"><path d="M258 52V467M72 165V358M444 165V358M258 75V279M258 255V460"/></g>
<g stroke="${blue}" fill="none" stroke-width="1.4"><path d="M258 41V117M258 431v60m0-38-122-60-88 42v26m210-8 122-60 88 42v26"/><path class="signal" stroke="#fafaf7" stroke-width="2" stroke-dasharray="5 20" d="M258 41V117M258 431v60m0-38-122-60-88 42v26m210-8 122-60 88 42v26"/></g>
${dot(258,453,5)}
<g transform="translate(258 40)" stroke="${ink}" stroke-width="1.3"><path d="M-31-11V20L0 36V5Z" fill="#5279f3"/><path d="M31-11V20L0 36V5Z" fill="#1a3cad"/><path d="M0-27 31-11 0 5-31-11Z" fill="#b9ceff"/><path d="M0-18 13-11 0-4-13-11Z" fill="${blue}"/></g>
<path d="M305 41h43" stroke="${blue}"/>${dot(305,41)}<text class="head" x="358" y="45">AI AGENT</text>`
for(let i=3;i>=0;i--){
 let y=169+63*i, solid=i===3
 diagram+=`<g transform="translate(258 ${y})" stroke="${ink}" stroke-linejoin="round">
 <path d="M-186 0v13L0 103 186 13V0L0 90Z" fill="${solid?'#1939b2':'#d5e1ff'}"/>
 <path d="M0 90v13L186 13V0Z" fill="${solid?'#102776':'#9cb5ff'}"/>
 <path d="M-186 0v13L0 103V90Z" fill="url(#hatch)" opacity=".65"/>
 ${range(6,n=>'<path d="M'+(14+n*6)+' '+(87-n*2.9)+'v6" stroke="'+(i===3?'white':ink)+'" stroke-width="2"/>')}
 <g transform="matrix(.75 .3629 -.75 .3629 0 0)">
 <use href="#plane" fill="${solid?'url(#cobalt)':i===0?'#f2f6ff':'url(#glass)'}" stroke-width="2"/>
 <use href="#plane" fill="url(#${solid?'dots':'mesh'})" opacity="${i===0?.45:.86}"/>
 <use href="#plane" transform="scale(.92)" fill="none" stroke="${solid?'#afc5ff':blue}" stroke-width="1.5"/>
 ${[-106,106].map(x=>[-106,106].map(y=>dot(x,y,3.3)).join('')).join('')}
 ${i===0?`<g transform="rotate(-45)"><path d="M0-83 -73-54V-5Q-73 44 0 85 73 44 73-5V-54Z" fill="url(#cobalt)" stroke-width="2"/><path d="M0-71 -62-46V-5Q-62 36 0 73 62 36 62-5V-46Z" stroke="white" fill="none" stroke-width="1.5"/><path d="M-31-4 -9 19 35-25" stroke="white" stroke-width="12" fill="none"/></g>`:''}
 </g></g>
 <path d="M426 ${y-12}l27-15h28" fill="none" stroke="${blue}"/>${dot(426,y-12)}<text x="489" y="${y-22}">${['Schema','DLP scan','Taint flow','Intent'][i]}</text>`
}
const symbols=['M-12-7a12 5 0 1 0 24 0 12 5 0 1 0-24 0v14a12 5 0 1 0 24 0V-7M-12 0a12 5 0 1 0 24 0','M-12-10H12V6H-2L-9 12V6H-12ZM-6-4H6M-6 1H2','M13 0a13 13 0 1 1-26 0 13 13 0 1 1 26 0M-13 0H13M0-13Q-13 0 0 13 13 0 0-13Z']
;[48,258,468].forEach((x,i)=>{
 let y=i===1?511:469
 diagram+=`<g transform="translate(${x} ${y})" stroke="${blue}" stroke-linejoin="round"><path d="M-41 0v7L0 28 41 7V0" fill="#a7bbff"/><path d="M-41 0 0-21 41 0 0 21Z" fill="#f6f8ff"/><path d="${symbols[i]}" transform="scale(1.15 .76)" fill="none" stroke-width="2.3"/></g><text text-anchor="middle" x="${x}" y="${y+46}">${['db.query','slack.post','http.fetch'][i]}</text>`
})
svg.innerHTML=diagram
const edit=document.querySelector('#edit'),chain=document.querySelector('.chain')
async function demoChain(){
 const records=['Lookup allowed','Message blocked','Transfer paused']
 async function digest(input){
  const result=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(input))
  return Array.from(new Uint8Array(result),b=>b.toString(16).padStart(2,'0')).join('')
 }
 const hashes=['0'.repeat(64)]
 for(const value of records)hashes.push(await digest(hashes.at(-1)+value))
 edit.onclick=async()=>{
  edit.disabled=true
  records[1]=records[1]==='Message blocked'?'Message allowed':'Message blocked'
  const invalid=await digest(hashes[1]+records[1])!==hashes[2]
  chain.classList.toggle('broken',invalid)
  edit.textContent=invalid?'Restore record':'Change a record'
  document.querySelector('#status').textContent=invalid?'Record #02 changed from blocked to allowed. Its hash no longer matches.':'All three records verified.'
  edit.disabled=false
 }
}
demoChain()
