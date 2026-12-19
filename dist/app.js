const $=id=>document.getElementById(id),esc=v=>String(v).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;'),pretty=v=>JSON.stringify(v,null,2)
const paths={
shield:'M12 2 3 6v6q0 6 9 10 9-4 9-10V6Z M8 12l3 3 5-6',
ban:'M12 2 3 6v6q0 6 9 10 9-4 9-10V6Z M9 9l6 6m0-6-6 6',
pulse:'M1 12h5l4-9 4 18 4-9h5',clock:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0 M12 6v6l4 2',
bolt:'M14 2 4 14h7l-1 8 10-13h-7Z',target:'M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0 M12 1v6m0 10v6M1 12h6m10 0h6 M12 10a2 2 0 1 0 .1 0Z',
user:'M14 21v-2q0-5-6-5t-6 5v2M8 3a4 4 0 1 1-.01 0 M15 11l2 2 5-5',
sliders:'M3 6h4m4 0h10M3 12h11m4 0h3M3 18h5m4 0h9M7 4h4v4H7zM14 10h4v4h-4zM8 16h4v4H8z',
book:'M5 3h15v18H5a2 2 0 0 1 0-4h15M3 19V5q0-2 2-2M8 8h7m-7 4h5',
terminal:'m4 5 7 7-7 7m9-1h8',db:'M3 6a9 4 0 1 0 18 0 9 4 0 1 0-18 0v12a9 4 0 0 0 18 0V6M3 12a9 4 0 0 0 18 0',
mail:'M2 5h20v14H2zM2 6l10 7 10-7',key:'M14 3a6 6 0 1 1-1 11L5 22H2v-4l7-7a6 6 0 0 1 5-8 M16 8h.1',
bank:'M2 8 12 2l10 6ZM5 11v7m5-7v7m4-7v7m5-7v7M2 21h20',
send:'M2 10 22 2l-8 20-4-8zM10 14 22 2',check:'m5 12 5 5L20 7',x:'M6 6l12 12M6 18 18 6',down:'m6 9 6 6 6-6',warn:'M12 5v9m0 4v1',copy:'M8 8h13v13H8zM4 16H3V3h13v1',spin:'M21 12a9 9 0 1 1-9-9',reset:'M3 11a9 9 0 1 1 2 7 M3 4v7h7',link:'M10 13q-3-3 1-7l2-2a5 5 0 0 1 7 7l-3 3m-3-3q3 3-1 7l-2 2a5 5 0 0 1-7-7l3-3',eye:'M1 12Q12-5 23 12 12 29 1 12ZM12 9a3 3 0 1 0 .1 0'}
function icon(n,c=''){return '<svg aria-hidden="true" class="icon '+c+'" viewBox="0 0 24 24"><path d="'+paths[n]+'"/></svg>'}
let timer,tab=0,preset=0,current,request=sample(0),busy=false,historyView=false,draft=structuredClone(defaults),rawText='',badPolicy='',expanded=0,filter='',search=''
function toast(t){$('toast').textContent=t;clearTimeout(timer);timer=setTimeout(()=>$('toast').textContent='',2800)}
const color=v=>v==='ALLOW'?'green':v==='BLOCK'?'red':'yellow',badge=v=>'<span class="badge '+color(v)+'">'+v+'</span>',stamp=t=>new Date(t).toLocaleString('en-GB',{hour12:false})
function spark(i,c){
 let recent=db.requests.slice(0,19).reverse()
 let series=recent.map((r,idx)=>[Math.min(28,4+idx*1.3),r.verdict==='BLOCK'?24:6,r.verdict==='STEP-UP'&&!r.resolved?22:6,Math.min(28,4+Math.min(20,r.latency)*1.2)][i])
 while(series.length<10)series.unshift([4,5,5,6][i])
 let stepX=90/Math.max(1,series.length-1)
 let pts=series.map((y,x)=>(x*stepX).toFixed(1)+','+(31-y).toFixed(1)).join(' ')
 return '<svg class="spark '+c+'" viewBox="0 0 90 34" preserveAspectRatio="none" aria-hidden="true"><defs><linearGradient id="s'+i+'" x2="0" y2="1"><stop stop-color="currentColor" stop-opacity=".32"/><stop offset="1" stop-color="currentColor" stop-opacity="0"/></linearGradient></defs><polygon fill="url(#s'+i+')" points="0,34 '+pts+' 90,34"/><polyline points="'+pts+'" fill="none" stroke="currentColor" stroke-width="1.6"/></svg>'
}
function chromeUI(){
 let n=db.requests.filter(r=>r.verdict==='STEP-UP'&&!r.resolved).length
 $('mode').innerHTML='<span class="dim">Proxy Mode</span><div class="segment">'+['Fail-Closed','Audit-Only'].map((s,i)=>'<button '+(busy?'disabled':'')+' onclick="mode('+i+')" class="'+(+db.audit===i?'active':'')+'">'+icon(i?'eye':'shield')+s+'</button>').join('')+'</div>'
 let fast=db.requests.map(r=>r.latency).sort((a,b)=>a-b),mid=fast.length/2
 let med=fast.length?((fast[Math.floor(mid)]+fast[Math.ceil(mid)-1])/2).toFixed(1):'0.0'
 let vals=[db.requests.length,db.requests.filter(r=>r.verdict==='BLOCK').length,n,med+'<span style="font-size:17px"> ms</span>']
 $('metrics').innerHTML=['Calls Inspected','Blocked Attacks','Step-Up Pending','Median Latency','Audit Chain'].map((s,i)=>{let c=['accent','red','yellow','violet',corrupt?'red':'green'][i];return '<div class="metric"><div class="flex">'+icon(['pulse','ban','clock','bolt','link'][i],c)+s+'</div><div class="row">'+(i===4?'<span class="verified '+c+'">'+icon(corrupt?'ban':'shield')+(corrupt?'TAMPERED':'VERIFIED')+'</span>':'<strong>'+vals[i]+'</strong>'+spark(i,c))+'</div></div>'}).join('')
 document.querySelector('nav').innerHTML=['Attack Simulator','Step-Up Approvals','Policy Engine','Audit Ledger'].map((s,i)=>'<button onclick="go('+i+')" class="'+(i===tab?'active':'')+'">'+icon(['target','user','sliders','book'][i])+s+(i===1?'<span class="count">'+n+'</span>':'')+'</button>').join('')
}
async function mode(i){
 try{
  await setMode(!!i);chromeUI()
  toast(i?'Audit-only · Valid requests pass while server logs policy verdict.':'Fail-closed enforcement enabled on server.')
 }catch(e){toast(e.message)}
}
function go(i){tab=i;chromeUI();[composer,approvals,policies,ledger][i]()}
function options(arr,selected){return arr.map(x=>'<option '+(selected===x?'selected':'')+'>'+x+'</option>').join('')}
function highlight(s){return esc(s).replace(/&quot;(?:\\&quot;|(?!(?:&quot;)).)*?&quot;(?=\s*:)?|\b(?:true|false|null|\d+)\b/g,(v,i)=>'<span class="'+(!v.startsWith('&')?'num':/^\s*:/.test(esc(s).slice(i+v.length))?'key':'str')+'">'+v+'</span>')}
function composer(){
 $('page').innerHTML=`<div class="split"><article><h2>${icon('terminal')}Request Composer<button class="flat right" onclick="choose(preset)">${icon('reset')}Reset</button></h2>
 <div class="pad stack"><div><span class="label">Quick scenarios</span><div class="two choices">${presets.map(([s],i)=>'<button class="choice '+(preset===i?'active':'')+'" onclick="choose('+i+')">'+icon(['db','mail','key','bank'][i])+s+'</button>').join('')}</div></div>
 <label><span>User goal</span><input id="goal" value="${esc(request.goal)}" oninput="request.goal=this.value"></label>
 <div class="two"><label><span>Context source</span><select onchange="request.source=this.value">${options(sources,request.source)}</select></label>
 <label><span>Target tool</span><select onchange="changeTool(this.value)">${options(Object.keys(schemas),request.tool)}</select></label></div>
 <div><div class="flex" style="margin-bottom:8px"><label for="args">JSON arguments</label><button class="flat right" onclick="formatArgs()">{ } &nbsp;Format</button></div>
 <div class="editor"><pre id="paint" aria-hidden="true"></pre><textarea id="args" rows="6" spellcheck="false" onscroll="sync()" oninput="paint()">${esc(request.raw??pretty(request.args))}</textarea></div></div>
 <button id="send" class="primary" onclick="send()">${icon(busy?'spin':'send',busy?'spin':'')}${busy?'Inspecting via AegisMesh Proxy…':'Send Through AegisMesh Proxy'}</button></div></article>
 <article><h2>${icon('pulse')}Inspection Trace<span class="right tiny green flex"><i class="dot"></i> LIVE ENGINE</span></h2><div class="pad" id="trace"></div></article></div>`
 paint();lock();if(current)trace()
}
function choose(i){preset=i;request=sample(i);composer();if(!busy)toast('Scenario loaded. Click Send to execute on live proxy.')}
function changeTool(tool){request.tool=tool;$('args').value=pretty(presets.find(p=>p[3]===tool)?.[4]||{repo:'Anant-0705/aegismesh',branch:'main',message:'Update security policy'});paint()}
function sync(){$('paint').scrollTop=$('args').scrollTop}
function paint(){let v=request.raw=$('args').value;$('paint').innerHTML='<span class="nums">'+v.split('\n').map((_,i)=>i+1).join('\n')+'</span>'+highlight(v)+'\n';sync()}
function formatArgs(){try{$('args').value=pretty(JSON.parse(request.raw));paint()}catch{toast('Invalid JSON. Check quotes and commas.')}}
let step=4
function lock(){document.querySelectorAll('#page article:first-child button,#page article:first-child input,#page article:first-child select,#args').forEach(x=>x.disabled=busy)}
async function send(){
 if(busy)return
 if(!request.goal.trim())return toast('Enter a user goal.')
 try{request.args=JSON.parse(request.raw)}catch{return toast('Invalid JSON. Check quotes and commas.')}
 busy=true;step=0;chromeUI();if(!tab)composer()
 try{
  current=await submit(request)
  if(!tab){composer();if(innerWidth<=930)$('trace').scrollIntoView({behavior:'smooth',block:'start'})}
  while(step<4){await new Promise(done=>setTimeout(done,current.trace[step].status==='SKIPPED'?45:220));step++;if(!tab)trace()}
 }catch(e){
  toast(e.message)
  step=4
 }finally{
  busy=false;go(tab)
 }
}
function trace(){
 let r=current;if(!r)return
 let v=r.resolved?(r.resolved==='Approved'?'ALLOW':'BLOCK'):r.verdict,c=busy?'accent':color(v)
 $('trace').innerHTML=`<div class="banner flex ${c}">${icon(busy?'spin':v==='BLOCK'?'ban':v==='ALLOW'?'shield':'clock',busy?'spin':'')}<div><b>${busy?'INSPECTING':v==='BLOCK'?'BLOCKED':v==='ALLOW'?'ALLOW':'STEP-UP REQUIRED'}</b><small>${busy?'Evaluating server-side Zod, DLP, Taint & Semantic Guard…':r.resolved?(v==='ALLOW'?'Approved once · Scoped credential injected':'Denied by reviewer · Session revoked'):v==='ALLOW'?(r.audit?'Audit-only · Policy verdict '+r.decision:'Scoped credential injected proxy-side ('+esc(r.scopedTokenId||'verified')+')'):v==='BLOCK'?'Fail-closed · '+esc(r.message):esc(r.message)}</small>${!busy&&v==='STEP-UP'&&!r.resolved?'<button onclick="historyView=false;go(1)">Review in Approvals Queue</button>':''}</div></div>
 <div class="trace">${r.trace.map((t,i)=>{
 let s=i<step?t.status:i===step?'RUNNING':'WAITING',cl=s==='RUNNING'?'accent':s==='WAITING'?'dim':s.toLowerCase()
 return `<details><summary><span class="node ${cl}">${icon(({PASS:'check',FLAG:'warn',BLOCK:'x',RUNNING:'spin'})[s]||'clock',s==='RUNNING'?'spin':'')}</span><span class="name">${stages[i]}</span><span class="badge right ${cl}">${s}</span><span class="lat mono">${i>=step||!t.time?'—':t.time.toFixed(1)+' ms'}</span>${icon('down')}</summary><div class="detail">${i>=step?'Inspection in progress':esc(t.detail)}${i<step&&t.time&&i===2?lineage(r):''}${i<step&&t.time&&i===3?'<meter min="0" max="100" value="'+r.score+'"></meter>Goal alignment · '+r.score+' / 100':''}</div></details>`
 }).join('')}</div>
 <div class="output"><div class="flex">${icon('terminal','dim')}Execution Output (JSON-RPC 2.0)<button class="flat right" aria-label="Copy output" onclick="copyOutput()">${icon('copy')}</button></div><pre id="result">${busy?'Waiting for server verdict…':highlight(pretty(r.output))}</pre></div>`
}
function lineage(r){return '<div class="flow"><code>'+r.source+'</code> → <code class="'+(r.source===sources[0]?'green">CLEAN':'yellow">TAINTED')+'</code> → <code>'+r.tool+' · '+r.sink+'</code></div>'}
async function copyOutput(){try{await navigator.clipboard.writeText($('result').innerText);toast('Output copied')}catch{toast('Select the output to copy it manually.')}}

function approvals(){
 let items=db.requests.filter(r=>r.verdict==='STEP-UP'&&!!r.resolved===historyView)
 $('page').innerHTML=`<div class="toolbar"><h2>Step-Up Approvals</h2><div class="segment">${['Pending','History'].map((s,i)=>'<button class="'+(+historyView===i?'active':'')+'" onclick="historyView='+!!i+';approvals()">'+s+'</button>').join('')}</div></div><div class="stack">${items.map(r=>`<article><h2>${icon('user')}${r.tool}<span class="right badge ${r.resolved? r.resolved==='Approved'?'green':'red':'yellow'}">${r.resolved||'Pending'}</span></h2><div class="pad stack"><div class="flex wrapline"><code>${r.session}</code><span class="dim mono">${stamp(r.time)}</span><span class="right yellow">Risk ${r.risk}/100</span></div><div>${esc(r.goal)}<small>${esc(r.message)}</small></div><div class="two"><div><span class="label">Redacted payload</span><pre class="payload output">${esc(r.payload)}</pre></div><div><span class="label">Taint lineage</span>${lineage(r)}</div></div>
 ${r.resolved?'<div>'+esc(r.reviewer||'SOC Reviewer')+' · '+stamp(r.closed)+' · '+(r.resolved==='Approved'?'Scoped token injected <pre class="payload output">'+esc(pretty(r.response))+'</pre>':'Session revoked')+'</div>':'<div class="flex actions"><button class="primary" onclick="decide(this,true)">Approve Once (Inject Scoped Token)</button><button class="red" onclick="decide(this,false)">Deny &amp; Terminate Session</button></div>'}</div></article>`).join('')||'<article class="pad dim">'+(historyView?'No decisions yet.':'Queue clear. Run a privileged transfer to request approval.')+'</article>'}</div>`
 document.querySelectorAll('.actions').forEach((el,i)=>el.dataset.session=items[i].session)
}
async function decide(btn,yes){
 try{
  let sess=btn.parentElement.dataset.session
  let r=db.requests.find(x=>x.session===sess)
  let updated=await resolveRequest(r,yes)
  if(current&&current.session===sess)current=updated
  go(tab)
  toast(yes?'Approved once · Scoped credential injected & executed on server':'Denied · Session revoked in SHA-256 ledger')
 }catch(e){toast(e.message)}
}
const domainRE=/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$/
function validPolicy(p){
 function match(a,b){return a!=null&&typeof a===typeof b&&(Array.isArray(b)?Array.isArray(a):typeof b!=='object'||(Object.keys(a).length===Object.keys(b).length&&Object.keys(b).every(k=>match(a[k],b[k]))))}
 if(!match(p,defaults))return 'Check policy keys and value types.'
 if(!(Number.isInteger(p.block)&&Number.isInteger(p.allow)&&p.block>=0&&p.block<p.allow&&p.allow<=100))return 'Use whole scores from 0 to 100 with block below allow.'
 if(!Number.isFinite(p.limit)||p.limit<0)return 'Enter a valid nonnegative limit.'
 if(p.domains.some(d=>typeof d!=='string'||!domainRE.test(d)))return 'Use lowercase domain names only.'
 return ''
}
function rule(k,name,dlp=false){return '<label class="rule">'+esc(name)+'<input type="checkbox" '+((dlp?draft.dlp:draft)[k]?'checked':'')+' onchange="draft'+(dlp?'.dlp':'')+'[this.dataset.key]=this.checked;syncRaw()" data-key="'+k+'"></label>'}
function field(k,title){return '<label><span>'+title+'</span><input type="number" min="0" value="'+draft[k]+'" oninput="draft.'+k+'=this.valueAsNumber;syncRaw()"></label>'}
function controls(){
 $('controls').innerHTML=`<div><h3>Semantic guard</h3><div class="two">${field('allow','Allow min score')}${field('block','Block below score')}</div></div><div><h3>DLP patterns</h3><div class="two">${Object.keys(patterns).map(k=>rule(k,k,true)).join('')}</div></div><div><h3>Taint & privilege</h3>${rule('blockUntrusted','Block untrusted sources → http.fetch')}${rule('stepTransfer','Require step-up for transfers above the limit')}${field('limit','Transfer limit (USD)')}${rule('blockSQL','Block destructive SQL')}</div><div><h3>Outbound allowlist</h3><div class="flex"><input id="domain" aria-label="Domain" placeholder="api.example.com" onkeydown="if(event.key==='Enter')addDomain()"><button onclick="addDomain()">Add domain</button></div><small>Empty list allows all domains. Other policies still apply.</small>${draft.domains.map((d,i)=>'<div class="rule mono">'+esc(d)+'<button class="flat" aria-label="Remove '+esc(d)+'" onclick="draft.domains.splice('+i+',1);controls();syncRaw()">'+icon('x')+'</button></div>').join('')}</div>`
}
function addDomain(){let d=$('domain').value.trim().toLowerCase();if(!domainRE.test(d)||draft.domains.includes(d))return toast('Enter a valid new domain.');draft.domains.push(d);controls();syncRaw()}
function syncRaw(){rawText=$('raw').value=pretty(draft);$('error').textContent=badPolicy=validPolicy(draft)}
function parseRaw(){rawText=$('raw').value;try{let p=JSON.parse(rawText);badPolicy=validPolicy(p);if(!badPolicy){draft=p;controls()}}catch{badPolicy='Invalid policy JSON.'}$('error').textContent=badPolicy}
function policies(){
 $('page').innerHTML=`<div class="toolbar"><h2>Policy Engine</h2><button onclick="draft=structuredClone(defaults);controls();syncRaw();toast('Defaults loaded. Click Save & Apply to persist.')">${icon('reset')}Reset Defaults</button><button class="primary" onclick="savePolicy()">Save &amp; Apply Policy</button></div><div class="split"><article><h2>${icon('sliders')}Runtime Rules</h2><div id="controls" class="stack pad"></div></article><article style="display:flex;flex-direction:column"><h2>${icon('terminal')}Policy JSON</h2><div class="pad" style="flex:1"><textarea aria-label="Policy JSON" spellcheck="false" id="raw" oninput="parseRaw()">${esc(rawText||pretty(draft))}</textarea></div><div class="red" id="error" style="padding:0 20px 15px">${badPolicy}</div></article></div>`;controls()
}
async function savePolicy(){
 parseRaw();if(badPolicy)return toast(badPolicy)
 try{
  await saveServerPolicy(draft)
  draft=structuredClone(db.policy)
  toast('Policy validated with Zod and persisted on server.')
 }catch(e){toast(e.message)}
}
function ledger(){
 $('page').innerHTML=`<div class="toolbar"><h2>Audit Ledger</h2><button onclick="checkChain()">${icon('shield')}Verify Chain Integrity</button><button class="red" onclick="tamper()" ${db.tamperActive?'disabled':''}>Simulate Tamper Attack</button><button onclick="restore()" ${db.tamperActive?'':'disabled'}>Restore Valid Chain</button><button onclick="exportLogs()">Export JSON</button></div>
 <article><div class="pad flex wrapline"><span class="flex ${corrupt?'red':'green'}">${icon(corrupt?'ban':'link')}${corrupt?'Corruption at block #'+corrupt+' · Subsequent links invalid':'SHA-256 · '+db.logs.length+' linked blocks verified on server'}</span><input class="right" style="max-width:260px" placeholder="Search session, tool or source" aria-label="Search ledger" value="${esc(search)}" oninput="search=this.value;rows()"><select aria-label="Verdict filter" style="width:auto" onchange="filter=this.value;rows()">${options(['All verdicts','ALLOW','BLOCK','STEP-UP'],filter)}</select></div><div class="scroll"><table><thead><tr>${['Block','Timestamp','Session ID','Tool','Source trust','Risk','Verdict','Latency','prev_hash','hash'].map(s=>'<th>'+s+'</th>').join('')}</tr></thead><tbody id="records"></tbody></table></div></article>`;rows()
}
function rows(){
 $('records').innerHTML=db.logs.slice().reverse().filter(e=>(!filter||filter==='All verdicts'||filter===e.verdict)&&[e.session,e.source,e.tool,e.id,e.action].join(' ').toLowerCase().includes(search.toLowerCase())).map(e=>{let bad=corrupt&&e.id>=corrupt;return `<tr data-id="${e.id}" class="${bad?'bad':''}" onclick="expanded=expanded===${e.id}?0:${e.id};rows()"><td class="link ${bad?'red':'green'}">${icon('link')} #${e.id}${e.id===corrupt?' · Corrupt':''}</td><td>${stamp(e.time)}</td><td><code>${e.session}</code></td><td>${e.tool}</td><td><code>${e.source}</code></td><td>${e.risk}</td><td>${badge(e.verdict)}</td><td>${e.latency} ms</td><td><code>${e.prev_hash.slice(0,8)}…</code></td><td><button class="flat mono" aria-label="Block ${e.id} details">${e.hash.slice(0,8)}…${icon('down')}</button></td></tr>${expanded===e.id?'<tr><td class="hash" colspan="10">'+e.action+' · '+(e.audit?'Audit-only':'Fail-closed')+' · Policy '+e.decision+' · '+esc(e.message)+'<br><code>prev_hash '+e.prev_hash+'<br>hash '+e.hash+'</code></td></tr>':''}`}).join('')||'<tr><td colspan="10">No matching records.</td></tr>'
}
async function checkChain(){try{await verify();go(tab);toast(corrupt?'Chain broken at block #'+corrupt:'All '+db.logs.length+' SHA-256 blocks verified on server')}catch(e){toast(e.message)}}
async function tamper(){try{let r=await simulateTamper();filter=search='';expanded=r.tamperedId||0;go(tab);toast('Tamper detected at block #'+corrupt)}catch(e){toast(e.message)}}
async function restore(){try{await restoreTamper();expanded=0;go(tab);toast('Valid SHA-256 ledger restored')}catch(e){toast(e.message)}}
function exportLogs(){window.location.href='/api/ledger/export'}

bootstrap().then(()=>{
 draft=structuredClone(db.policy)
 rawText=pretty(draft)
 current=db.requests[0]
 const foot=document.querySelector('footer span')
 if(foot)foot.textContent='AegisMesh Live Engine · Zod + DLP + Taint + '+(db.geminiEnabled?'Gemini 4 Hydrogen':'Deterministic Guard')+' · SHA-256 Ledger'
 go(0)
}).catch(e=>toast('Backend offline: '+e.message))
