// GF(2^128) panel mutations (same protocol as check-cfb-mutations.mjs).
// Mutations run only on a committed, clean source baseline. Each is built, killed,
// restored byte-for-byte, rebuilt and tested green before the next begins.
import { readFileSync, writeFileSync, readdirSync, mkdirSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { resolve, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..'); process.chdir(root);
const config = process.env.PLAYWRIGHT_CONFIG;
// Titles are regular expressions to both runners; escape them so a literal "(" cannot match nothing.
const literal = title => title.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const browser = title => ['npx', ['playwright','test','e2e/claims.spec.ts','--project=chromium','--grep',literal(title),'--workers=1','--retries=0',...(config ? ['--config',config] : [])]];
const build = ['npm',['run','build']];
const run = ([cmd,args]) => spawnSync(cmd,args,{cwd:root,encoding:'utf8',env:{...process.env,CI:'1'}});
// A green exit with no test counted is NOT RUN (an unmatched -t/--grep exits 0 with every test skipped).
const ran = (cmd,r) => cmd[0]!=='npx' ? true : cmd[1][0]==='vitest' ? /Tests\s+[1-9]\d* passed/.test(r.stdout) : /\b[1-9]\d* passed\b/.test(r.stdout);
const pass = (cmd,label) => { const r=run(cmd); if(r.status!==0||!ran(cmd,r)) throw Error(`${label}\n${r.stdout}\n${r.stderr}`); return r; };
const hash = () => { const h=createHash('sha256'); const walk=d=>{for(const e of readdirSync(d,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))){const p=join(d,e.name); if(e.isDirectory())walk(p);else {h.update(p);h.update(readFileSync(p));}}};walk('dist');return h.digest('hex'); };
const unit = title => ['npx',['vitest','run','src/gf128.test.ts','-t',literal(title)]];
const cases = [
 ["Karatsuba middle omits c xor d","src/gf128.ts","const middle = x(x(e, c, n, work), d, n, work);","const middle = x(e, c, n, work);",unit("GF128 Karatsuba intermediates match the independent derivation (Test Case 2)")],
 ["four products counted as Karatsuba","src/gf128.ts","const middle = x(x(e, c, n, work), d, n, work);","const middle = x(karatsuba(a1, b0, h, levels - 1, work), karatsuba(a0, b1, h, levels - 1, work), n, work);",unit("GF128 Karatsuba counts: 3 and 9 base products against 4 and 16, with more XOR work")],
 ["four products seen in the browser","src/gf128.ts","const middle = x(x(e, c, n, work), d, n, work);","const middle = x(karatsuba(a1, b0, h, levels - 1, work), karatsuba(a0, b1, h, levels - 1, work), n, work);",browser("GF128 product and every intermediate independently re-derived at 1 Karatsuba level")],
 ["fold 1 dropped","src/gf128.ts","const D = X2 ^ A ^ B ^ C;","const D = X2;",unit("GF128 fold 1 is exercised: inputs whose top word overflows still agree")],
 ["fold 2 shifts by 8 not 7","src/gf128.ts","G = (XD << 7n) & M128;","G = (XD << 8n) & M128;",unit("GF128 Algorithm 4 folds match the independent derivation (Test Case 2)")],
 ["fold 2 wrong in the browser","src/gf128.ts","G = (XD << 7n) & M128;","G = (XD << 8n) & M128;",browser("GF128 product and every intermediate independently re-derived at 2 Karatsuba levels")],
 ["reflected product not shifted","src/gf128.ts","const shifted = product << 1n;","const shifted = product;",unit("GF128 Algorithm 5 needs the one-bit left shift (Test Case 2)")],
 ["R in plain bit order","src/gf128.ts","export const R = 0xe1n << 120n;","export const R = 0x87n;",unit("GF128 SP 800-38D Algorithm 1: Test Case 2 X1 = C·H and GHASH")],
 ["length block counts bytes","src/gf128.ts","view.setBigUint64(8, BigInt(ct.length) * 8n, false);","view.setBigUint64(8, BigInt(ct.length), false);",browser("GF128 GHASH over Test Case 3 matches the printed GHASH and the node:crypto AES-GCM tag")],
 ["plain-order multiplier secretly reflects","src/gf128.ts","return intToBlock(reduceAlg4(karatsuba(blockToInt(a), blockToInt(b), 128, 1)).result);","return mulKaratsuba(a, b, 1).product;",browser("GF128 negative claim: the plain-order multiplier passes every property check while its tags are rejected")],
 ["naive identity uses the GCM one","src/gf128.ts","const one = intToBlock(1n);","const one = intToBlock(1n << 127n);",browser("GF128 negative claim: the plain-order multiplier passes every property check while its tags are rejected")],
 ["calm negative verdict","src/gf128Panel.ts","out.className = propsPass && wrong ? 'gf-alarm' : 'gf-output';","out.className = 'gf-output';",browser("GF128 negative claim: the plain-order multiplier passes every property check while its tags are rejected")],
 ["missing limitation text","src/gf128Panel.ts","⚠ PASSES EVERY PROPERTY CHECK — AND COMPUTES THE WRONG GHASH.","The plain-order multiplier behaves differently.",browser("GF128 negative claim: the plain-order multiplier passes every property check while its tags are rejected")],
 ["stepper shows Z as V","src/gf128Panel.ts","hexLine(el('step'), `V after step ${k}`, s.v, 'v');","hexLine(el('step'), `V after step ${k}`, s.z, 'v');",browser("GF128 schoolbook stepper shows Algorithm 1 Z and V, independently recomputed")],
 ["malformed input accepted","src/gf128.ts","if (!/^[0-9a-f]{32}$/.test(h))","if (!/^[0-9a-f]{31,32}$/.test(h))",browser("GF128 malformed input fails closed and retires earlier results")],
];
const dirty=spawnSync('git',['diff','HEAD','--exit-code','--',...new Set(cases.map(x=>x[1]))],{encoding:'utf8'});
if(dirty.status!==0)throw Error('Commit the source baseline before mutation checks.');
pass(build,'baseline build');const baseline=hash();const evidence=[];
mkdirSync('mutation-logs',{recursive:true});
for(const [name,file,before,after,command] of cases){
 pass(command,`${name}: baseline test`);
 const original=readFileSync(file,'utf8');
 const anchors=Array.isArray(before)?before:[before],replacements=Array.isArray(after)?after:[after];
 if(anchors.length!==replacements.length)throw Error(`${name}: mismatched patch lengths`);
 let patched=original;
 for(const [i,anchor] of anchors.entries()){
  if(patched.split(anchor).length!==2)throw Error(`${name}: expected one mutation site for patch ${i+1}`);
  patched=patched.replace(anchor,replacements[i]);
 }
 let mutant;
 try{
  writeFileSync(file,patched);
  const diff=spawnSync('git',['diff','--',file],{encoding:'utf8'}).stdout;if(!diff.trim())throw Error(`${name}: empty diff`);
  pass(build,`${name}: mutant build`); mutant=hash();if(mutant===baseline)throw Error(`${name}: bundle did not move`);
  const r=run(command);writeFileSync(`mutation-logs/${name.replaceAll(' ','-')}.log`,r.stdout+r.stderr);
  if(r.status===0 || !/expect\(|AssertionError|Error: expect/.test(r.stdout+r.stderr))throw Error(`${name}: no assertion kill\n${r.stdout}\n${r.stderr}`);
  evidence.push({name,sourceDiff:diff,baseline,mutant,namedTest:command[1].includes('--grep') ? command[1][command[1].indexOf('--grep')+1] : command[1].at(-1),assertionFailure:true,retries:0});
 }finally{writeFileSync(file,original);pass(build,`${name}: restore build`);if(hash()!==baseline)throw Error(`${name}: restored hash differs`);pass(command,`${name}: restored test`);}
 evidence.at(-1).restoredGreen=true;console.log(`${name}: killed; exact artifact restored; owning test green`);
}
writeFileSync('mutation-evidence-gf128.json',JSON.stringify(evidence,null,2)+'\n');
