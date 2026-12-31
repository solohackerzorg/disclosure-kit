import{TEMPLATES,SAMPLE,cvss31,parseCvss40,priority,scanSecrets,redact,readiness,exportReport}from'./core.js';
const $=s=>document.querySelector(s),form=$('#findingForm');let platform='Bugcrowd';
const sel=$('#templateSelect');sel.innerHTML=TEMPLATES.map(t=>`<option value="${t.id}">${t.name}</option>`).join('');
$('#templateCards').innerHTML=TEMPLATES.map(t=>`<article class="tcard"><h3>${t.name}</h3><p>${t.cwe} · ${t.vrt}</p><p>${t.warn}</p></article>`).join('');
const platforms=['Bugcrowd','HackerOne','NASA','MSRC','Intigriti','YesWeHack','Email','Markdown'];
$('#tabs').innerHTML=platforms.map(p=>`<button class="tab${p===platform?' active':''}" data-p="${p}">${p}</button>`).join('');
function data(){return Object.fromEntries(new FormData(form).entries())}
function fill(f){for(const[k,v]of Object.entries(f))if(form.elements[k])form.elements[k].value=v;update()}
function update(){const f=data();localStorage.setItem('disclosure-kit-finding',JSON.stringify(f));$('#autosave').textContent='Saved locally '+new Date().toLocaleTimeString();
 const t=TEMPLATES.find(x=>x.id===f.template);$('#templateWarn').textContent=t?t.warn:'';
 const r=readiness(f);$('#score').textContent=r.score;$('#heroScore').textContent=r.score+' / 100';$('#ring').style.setProperty('--p',r.score);
 $('#scoreText').textContent=r.score>=90?'Triage-ready. Read it once more like a stranger.':r.score>=60?'Close. Fix the missing pieces below.':'Not ready yet. Proof first, adjectives later.';
 $('#missing').innerHTML=r.missing.map(m=>`<li>${m}</li>`).join('');
 const c=cvss31(f.cvss31||'');$('#severity').textContent=c?`CVSS 3.1 ${c.score} ${c.severity} · Bugcrowd ${priority(c.score)}`:'CVSS 3.1 vector incomplete';
 const m=parseCvss40(f.cvss40||'');$('#macro').textContent=m.valid?`CVSS 4.0 vector valid · MacroVector ${m.macro}`:'CVSS 4.0 missing: '+m.missing.join(', ');
 const s=scanSecrets(Object.values(f).join('\n'));$('#secrets').textContent=s.length?'Blocked: '+s.map(x=>`${x.type} x${x.count}`).join(', '):'Clean. No secret patterns found.';
 $('#exportOut').value=exportReport(f,platform)}
form.addEventListener('input',update);
sel.addEventListener('change',()=>{const t=TEMPLATES.find(x=>x.id===sel.value);if(t&&!form.elements.cvss31.value)form.elements.cvss31.value=t.cvss;update()});
$('#tabs').addEventListener('click',e=>{if(e.target.dataset.p){platform=e.target.dataset.p;document.querySelectorAll('.tab').forEach(x=>x.classList.toggle('active',x.dataset.p===platform));update()}});
$('#loadSample').onclick=()=>{fill(SAMPLE);document.querySelector('#workspace').scrollIntoView({behavior:'smooth'})};
$('#redactBtn').onclick=()=>{for(const el of form.elements)if(el.value)el.value=redact(el.value);update()};
$('#copyExport').onclick=async()=>{await navigator.clipboard.writeText($('#exportOut').value);$('#copyExport').textContent='Copied';setTimeout(()=>$('#copyExport').textContent='Copy export',1600)};
function download(name,text,type='text/plain'){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type}));a.download=name;a.click();URL.revokeObjectURL(a.href)}
$('#downloadMd').onclick=()=>download('disclosure-report.md',$('#exportOut').value);
$('#downloadJson').onclick=()=>{const f=data();delete f.private;download('finding.json',JSON.stringify(f,null,2),'application/json')};
$('#printPdf').onclick=()=>window.print();
$('#theme').onclick=()=>{document.body.classList.toggle('paper');$('#theme').textContent=document.body.classList.contains('paper')?'Midnight theme':'Paper theme'};
const canvas=$('#canvas'),ctx=canvas.getContext('2d');ctx.fillStyle='#10243c';ctx.fillRect(0,0,640,360);ctx.fillStyle='#9fb6cc';ctx.font='20px system-ui';ctx.fillText('Drop a screenshot here. It never leaves this browser.',40,180);
$('#evidenceFile').onchange=e=>{const file=e.target.files[0];if(!file)return;const img=new Image();img.onload=()=>{ctx.drawImage(img,0,0,640,360)};img.src=URL.createObjectURL(file)};
$('#blurBtn').onclick=()=>{ctx.filter='blur(14px)';ctx.drawImage(canvas,170,110,300,140,170,110,300,140);ctx.filter='none';ctx.strokeStyle='#fbbf24';ctx.lineWidth=4;ctx.strokeRect(170,110,300,140)};
$('#downloadEvidence').onclick=()=>{const a=document.createElement('a');a.href=canvas.toDataURL('image/png');a.download='evidence-redacted.png';a.click()};
// Humanistic motion: reveal, magnetic buttons, cursor glow. Workspace itself stays calm and clear.
const io=new IntersectionObserver(es=>es.forEach(e=>e.isIntersecting&&e.target.classList.add('in')),{threshold:.08});document.querySelectorAll('.reveal').forEach(el=>io.observe(el));
addEventListener('pointermove',e=>{const g=$('#glow');g.style.left=e.clientX+'px';g.style.top=e.clientY+'px'});
document.querySelectorAll('.magnet').forEach(b=>{b.addEventListener('pointermove',e=>{const r=b.getBoundingClientRect();b.style.transform=`translate(${(e.clientX-r.left-r.width/2)*.12}px,${(e.clientY-r.top-r.height/2)*.18}px) rotate(-.6deg)`});b.addEventListener('pointerleave',()=>b.style.transform='')});
try{fill(JSON.parse(localStorage.getItem('disclosure-kit-finding'))||SAMPLE)}catch{fill(SAMPLE)}

document.querySelectorAll('.tcard').forEach(c=>c.addEventListener('pointermove',e=>{const r=c.getBoundingClientRect();c.style.setProperty('--mx',((e.clientX-r.left)/r.width*100)+'%');c.style.setProperty('--my',((e.clientY-r.top)/r.height*100)+'%')}));
