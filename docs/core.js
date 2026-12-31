// Disclosure Kit core: pure, testable, no network.
export const TEMPLATES=[
{id:'idor',name:'IDOR / Broken Object Level Authorization',cwe:'CWE-639',vrt:'Broken Access Control > Insecure Direct Object Reference',cvss:'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',warn:'Prove another user object was accessed. Your own object is not a bug.',fix:'Enforce object-level authorization on every request. Do not rely on hidden IDs.'},
{id:'access',name:'Broken Access Control',cwe:'CWE-862',vrt:'Broken Access Control > Missing Authorization',cvss:'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N',warn:'Show the privileged action or data, not just a visible button.',fix:'Check role and ownership server-side for every privileged action.'},
{id:'stored-xss',name:'Stored XSS',cwe:'CWE-79',vrt:'Cross-Site Scripting > Stored',cvss:'CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N',warn:'Self-XSS is not reportable. Show victim execution context.',fix:'Context-aware output encoding and a strict Content Security Policy.'},
{id:'reflected-xss',name:'Reflected XSS',cwe:'CWE-79',vrt:'Cross-Site Scripting > Reflected',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N',warn:'Show a realistic victim link and execution, not only reflection.',fix:'Encode reflected values for their output context.'},
{id:'sqli',name:'SQL Injection',cwe:'CWE-89',vrt:'Injection > SQL Injection',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',warn:'Minimal proof only. Do not dump data.',fix:'Parameterized queries everywhere. No string-built SQL.'},
{id:'ssrf',name:'SSRF',cwe:'CWE-918',vrt:'Server-Side Request Forgery',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N',warn:'DNS-only callback is weaker. Show internal response or metadata reach.',fix:'Allowlist destinations, block private ranges, disable redirects to internal hosts.'},
{id:'auth-bypass',name:'Authentication Bypass',cwe:'CWE-287',vrt:'Broken Authentication',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',warn:'Show full session or account access obtained.',fix:'Verify credentials and session state server-side on every route.'},
{id:'password-reset',name:'Password Reset Flaw',cwe:'CWE-640',vrt:'Broken Authentication > Password Reset',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',warn:'Show token predictability, leakage, or reuse with a test account.',fix:'Single-use, expiring, high-entropy reset tokens bound to the account.'},
{id:'jwt',name:'JWT Flaw',cwe:'CWE-347',vrt:'Broken Authentication > JWT',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',warn:'Show forged token accepted by the server, not only decoded claims.',fix:'Verify signature, algorithm allowlist, issuer, audience and expiry.'},
{id:'oauth',name:'OAuth Flaw',cwe:'CWE-346',vrt:'Broken Authentication > OAuth',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N',warn:'Show account takeover or token leakage end to end.',fix:'Strict redirect URI allowlist, state, PKCE, short-lived codes.'},
{id:'csrf',name:'CSRF',cwe:'CWE-352',vrt:'Cross-Site Request Forgery',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N',warn:'Logout CSRF and low-impact actions are usually not accepted.',fix:'Anti-CSRF tokens and SameSite cookies on state-changing requests.'},
{id:'cors',name:'CORS Misconfiguration',cwe:'CWE-942',vrt:'CORS Misconfiguration',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N',warn:'Wildcard without credentials or sensitive data is usually informational.',fix:'Allowlist trusted origins only. Never reflect arbitrary Origin with credentials.'},
{id:'takeover',name:'Subdomain Takeover',cwe:'CWE-350',vrt:'Subdomain Takeover',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:H/A:N',warn:'A dangling 404 alone is not proof. Show claimability evidence without claiming.',fix:'Remove the dangling DNS record or reclaim the service.'},
{id:'info',name:'Information Disclosure',cwe:'CWE-200',vrt:'Information Disclosure',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',warn:'Public data and version banners alone are weak. Show sensitive data.',fix:'Remove sensitive data from responses and restrict access.'},
{id:'secret',name:'Hardcoded / Exposed Secret',cwe:'CWE-798',vrt:'Information Disclosure > Credential Exposure',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N',warn:'Never use or test a found credential. Report location and type only, redacted.',fix:'Rotate the secret, remove it from code, use a secret manager.'},
{id:'upload',name:'File Upload',cwe:'CWE-434',vrt:'Unrestricted File Upload',cvss:'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H',warn:'Show execution or stored active content, not only upload success.',fix:'Allowlist types, store outside web root, random names, scan content.'},
{id:'traversal',name:'Path Traversal / LFI',cwe:'CWE-22',vrt:'Path Traversal',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N',warn:'Minimal file proof only. Do not read sensitive files beyond proof.',fix:'Canonicalize paths and enforce a base directory allowlist.'},
{id:'race',name:'Race Condition',cwe:'CWE-362',vrt:'Race Condition',cvss:'CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:N/I:H/A:N',warn:'Show repeatable double-spend or limit bypass with counts.',fix:'Atomic transactions, locks, idempotency keys.'},
{id:'logic',name:'Business Logic Flaw',cwe:'CWE-840',vrt:'Business Logic',cvss:'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N',warn:'Quantify money, credit, or access gained.',fix:'Enforce business rules server-side with state checks.'},
{id:'open-redirect',name:'Open Redirect',cwe:'CWE-601',vrt:'Open Redirect',cvss:'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N',warn:'Alone this is often low. Chain impact if you have it.',fix:'Allowlist redirect destinations or use relative paths.'},
];
export const SAMPLE={title:'IDOR in invoice download allows a low-privilege user to read other customers invoices',program:'Example Program',platform:'Bugcrowd',asset:'app.example.com',url:'https://app.example.com/api/invoices/1042/download',template:'idor',status:'confirmed',summary:'The invoice download endpoint checks login but not ownership. Changing the invoice ID returns another customer invoice PDF.',prereq:'Two test accounts you own. Account A owns invoice 1041. Account B owns invoice 1042.',steps:'1. Log in as account A.\n2. Download your own invoice 1041 and note it succeeds.\n3. Request invoice 1042 with account A session.\n4. Observe account B invoice PDF is returned.',control:'Account A requesting invoice 1041 returns only account A invoice. A random non-existent ID returns 404.',bypass:'Account A requesting invoice 1042 returns account B invoice with name, address and totals.',impact:'Any authenticated user can read other customers invoices by changing a sequential ID. Names, addresses and payment totals are exposed.',root:'Authorization checks authentication only. Object ownership is never compared with the session user.',fix:'Enforce object-level authorization on every invoice request and add regression tests for cross-account access.',cvss31:'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N',cvss40:'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N',evidence:'control-own-invoice.png, bypass-other-invoice-redacted.png, request-response.txt',scope:'app.example.com listed in scope. Tested with own accounts only.',duplicate:'Searched invoice IDOR and download authorization on 2026-12-31. No matching report found.',private:'',timeline:'2026-12-31 Discovered and confirmed with own test accounts'};
const W={AV:{N:.85,A:.62,L:.55,P:.2},AC:{L:.77,H:.44},PRU:{N:.85,L:.62,H:.27},PRC:{N:.85,L:.68,H:.5},UI:{N:.85,R:.62},CIA:{N:0,L:.22,H:.56}};
export function cvss31(vector){const m={};for(const p of String(vector).replace('CVSS:3.1/','').split('/')){const[k,v]=p.split(':');if(k)m[k]=v}
 for(const k of['AV','AC','PR','UI','S','C','I','A'])if(!m[k])return null;
 const iss=1-(1-W.CIA[m.C])*(1-W.CIA[m.I])*(1-W.CIA[m.A]);if(iss===undefined||Number.isNaN(iss))return null;
 const impact=m.S==='U'?6.42*iss:7.52*(iss-.029)-3.25*Math.pow(iss-.02,15);
 const pr=(m.S==='U'?W.PRU:W.PRC)[m.PR];const expl=8.22*W.AV[m.AV]*W.AC[m.AC]*pr*W.UI[m.UI];
 if(impact<=0)return{score:0,severity:'None'};
 const base=m.S==='U'?Math.min(impact+expl,10):Math.min(1.08*(impact+expl),10);
 const score=Math.ceil(base*10-1e-9)/10;return{score,severity:severity(score)}}
export function severity(s){return s===0?'None':s<4?'Low':s<7?'Medium':s<9?'High':'Critical'}
export function priority(score){return score>=9?'P1':score>=7?'P2':score>=4?'P3':score>0?'P4':'P5'}
export function parseCvss40(vector){const need=['AV','AC','AT','PR','UI','VC','VI','VA','SC','SI','SA'];const m={};for(const p of String(vector).replace('CVSS:4.0/','').split('/')){const[k,v]=p.split(':');if(k)m[k]=v}
 const missing=need.filter(k=>!m[k]);if(missing.length)return{valid:false,missing};
 const eq1=m.AV==='N'&&m.PR==='N'&&m.UI==='N'?0:((m.AV==='N'||m.PR==='N'||m.UI==='N')&&m.AV!=='P'?1:2);
 const eq2=m.AC==='L'&&m.AT==='N'?0:1;
 const eq3=m.VC==='H'&&m.VI==='H'?0:(m.VC==='H'||m.VI==='H'||m.VA==='H'?1:2);
 const eq4=(m.SC==='H'||m.SI==='H'||m.SA==='H')?1:2;
 const eq6=(m.VC==='H'||m.VI==='H'||m.VA==='H')?0:1;
 return{valid:true,macro:`${eq1}${eq2}${eq3}${eq4}0${eq6}`,metrics:m}}
const SECRET_RULES=[
['JWT',/eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}/g],
['AWS access key',/AKIA[0-9A-Z]{16}/g],
['GitHub token',/(ghp|gho|github_pat)_[A-Za-z0-9_]{20,}/g],
['Stripe secret',/sk_(live|test)_[A-Za-z0-9]{16,}/g],
['Private key',/-----BEGIN [A-Z ]*PRIVATE KEY-----/g],
['Authorization header',/Authorization:\s*(Bearer|Basic)\s+\S+/gi],
['Cookie',/(Cookie|Set-Cookie):\s*\S+/gi],
['Password field',/(password|passwd|pwd)\s*[:=]\s*\S+/gi],
['Email',/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g],
];
export function scanSecrets(text){const out=[];for(const[name,re]of SECRET_RULES){const hits=String(text).match(re);if(hits)out.push({type:name,count:hits.length})}return out}
export function redact(text){let t=String(text);for(const[name,re]of SECRET_RULES)t=t.replace(re,`[REDACTED:${name}]`);return t}
export function readiness(f){const checks=[
['Title is specific',f.title&&f.title.length>=30],['Asset and URL recorded',!!(f.asset&&f.url)],['Summary explains the bug',f.summary&&f.summary.length>=60],
['Prerequisites listed',!!f.prereq],['Steps numbered and complete',f.steps&&f.steps.split('\n').filter(Boolean).length>=3],
['Control proof present',!!f.control],['Bypass proof present',!!f.bypass],['Impact demonstrated',f.impact&&f.impact.length>=50],
['Root cause noted',!!f.root],['Remediation specific',!!f.fix],['CVSS 3.1 valid',!!cvss31(f.cvss31||'')],['CVSS 4.0 vector valid',parseCvss40(f.cvss40||'').valid],
['Evidence listed',!!f.evidence],['Scope recorded',!!f.scope],['Duplicate check logged',!!f.duplicate],
['No unredacted secrets',scanSecrets([f.summary,f.steps,f.bypass,f.impact,f.evidence].join('\n')).length===0]];
 const passed=checks.filter(c=>c[1]).length;return{score:Math.round(passed/checks.length*100),checks,missing:checks.filter(c=>!c[1]).map(c=>c[0])}}
function tpl(f){return TEMPLATES.find(t=>t.id===f.template)||TEMPLATES[0]}
export function exportReport(f,platform){const t=tpl(f);const c=cvss31(f.cvss31||'');const sev=c?`${c.score} ${c.severity}`:'not scored';const pri=c?priority(c.score):'P5';
 const head=`# ${f.title}\n\n`;
 const common=`## Summary\n${f.summary}\n\n## Asset\n${f.asset} ${f.url}\n\n## Prerequisites\n${f.prereq}\n\n## Steps to reproduce\n${f.steps}\n\n## Control versus bypass\nControl: ${f.control}\n\nBypass: ${f.bypass}\n\n## Impact\n${f.impact}\n\n## Root cause\n${f.root}\n\n## Remediation\n${f.fix}\n\n## Evidence\n${f.evidence}\n`;
 if(platform==='Bugcrowd')return head+`**Target:** ${f.url}\n**VRT:** ${t.vrt}\n**Priority:** ${pri}\n**CVSS 3.1:** ${f.cvss31} (${sev})\n**CVSS 4.0:** ${f.cvss40}\n\n`+common;
 if(platform==='HackerOne')return head+`**Weakness:** ${t.name} (${t.cwe})\n**Severity:** ${sev}\n**CVSS 3.1:** ${f.cvss31}\n**CVSS 4.0:** ${f.cvss40}\n\n`+common;
 if(platform==='NASA')return head+`NASA VDP via Bugcrowd. Scope note: ${f.scope}\n**VRT:** ${t.vrt}\n**Priority:** ${pri}\n\n`+common+`\n## Duplicate check\n${f.duplicate}\n`;
 if(platform==='MSRC')return head+`**Product/component:** ${f.asset}\n**Vulnerability type:** ${t.name} (${t.cwe})\n**CVSS 3.1:** ${f.cvss31} (${sev})\n\n`+common+`\n## Completeness\nMinimized PoC, prerequisites, root cause and impact are included above.\n`;
 if(platform==='Email')return `Subject: Security report: ${f.title}\n\nHello,\n\nI found a security issue in ${f.asset} and confirmed it with my own test accounts. ${f.summary}\n\nImpact: ${f.impact}\n\nI can share full reproduction steps and redacted evidence through your preferred secure channel. Please confirm where to send them.\n\nThank you,\nMuhammad Naseer\n`;
 return head+`**Platform:** ${platform}\n**Type:** ${t.name} (${t.cwe})\n**CVSS 3.1:** ${f.cvss31} (${sev})\n**CVSS 4.0:** ${f.cvss40}\n\n`+common}
