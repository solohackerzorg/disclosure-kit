import test from 'node:test';import assert from 'node:assert';
import{TEMPLATES,SAMPLE,cvss31,parseCvss40,scanSecrets,redact,readiness,exportReport}from'../docs/core.js';
test('templates at least 20 with warnings',()=>{assert.ok(TEMPLATES.length>=20);assert.ok(TEMPLATES.every(t=>t.warn&&t.cwe&&t.vrt))});
test('cvss31 known scores',()=>{assert.equal(cvss31('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H').score,9.8);assert.equal(cvss31(SAMPLE.cvss31).score,6.5);assert.equal(cvss31('bad'),null)});
test('cvss40 parse macro',()=>{const m=parseCvss40(SAMPLE.cvss40);assert.equal(m.valid,true);assert.equal(m.macro.length,6);assert.equal(parseCvss40('CVSS:4.0/AV:N').valid,false)});
test('redaction flags secrets',()=>{const s='Authorization: Bearer abc.def.ghi token AKIA1234567890ABCDEF a@b.com';assert.ok(scanSecrets(s).length>=3);assert.ok(!redact(s).includes('AKIA'))});
test('sample readiness high',()=>{assert.ok(readiness(SAMPLE).score>=90)});
test('exports exclude private and include platform fields',()=>{const f={...SAMPLE,private:'SECRETNOTE'};for(const p of['Bugcrowd','HackerOne','NASA','MSRC','Email','Markdown']){const out=exportReport(f,p);assert.ok(out.length>200);assert.ok(!out.includes('SECRETNOTE'))}assert.ok(exportReport(f,'Bugcrowd').includes('VRT'));assert.ok(exportReport(f,'HackerOne').includes('CWE-639'))});
