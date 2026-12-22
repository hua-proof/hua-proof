// Every document exists in English (reference) and French (twin), with the same structure: a document cannot lose its
// twin, gain a section in one language only, or show a code example that differs between the two.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readdirSync,readFileSync,existsSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';

const library=fileURLToPath(new URL('..',import.meta.url));
const ports=join(library,'..','ports');
const skip=new Set(['node_modules','target','bin','obj','out','build','.gradle','__pycache__','vectors-real']);
function markdown(dir,depth=0) {
  if(!existsSync(dir)) return [];
  return readdirSync(dir).flatMap(name=>{
    const p=join(dir,name);
    if(statSync(p).isDirectory()) return depth<2&&!skip.has(name)&&!name.startsWith('.')?markdown(p,depth+1):[];
    return name.endsWith('.md')?[p]:[];
  });
}
// The front page at the root of the repository follows the same rule as every other document.
const rootDocs=readdirSync(join(library,'..')).filter(n=>n.endsWith('.md')).map(n=>join(library,'..',n));
const all=[...rootDocs,...markdown(library),...markdown(ports)];
const english=all.filter(p=>!p.endsWith('.fr.md'));
const french=all.filter(p=>p.endsWith('.fr.md'));
function shape(text) {
  const lines=text.replace(/\r\n/g,'\n').split('\n');
  const headings={}, blocks=[];let inCode=false, block=[], rows=0;
  for(const line of lines) {
    if(line.startsWith('```')) {if(inCode){blocks.push(block.join('\n'));block=[];}inCode=!inCode;continue;}
    if(inCode){block.push(line);continue;}
    const h=/^(#{1,6}) /.exec(line); if(h) headings[h[1].length]=(headings[h[1].length]??0)+1;
    if(/^\|.*\|\s*$/.test(line)) rows++;
  }
  return {headings,blocks,rows,first:lines[0]};
}
const twinOf=p=>p.replace(/\.md$/,'.fr.md');
const nameOf=p=>p.split(/[\\/]/).at(-1);

test('every document has its French twin and every French document its English original',()=>{
  // Every expected document is discovered by name (a discovery that silently finds fewer would test nothing).
  const rel=english.map(p=>p.slice(join(library,'..').length+1).split(/[\\/]/).join('/'));
  for(const name of ['README.md','library/CHANGELOG.md','library/API.md','library/README.md','library/SECURITY.md','library/FORMAT.md','library/BRIDGE.md','library/TRUST-MANAGED.md',
    'library/AGILITY.md','library/JOURNAL.md','library/OPERATIONS.md','library/HARDWARE.md','library/HARDWARE-ANDROID.md','library/DEPLOYMENT-GATES.md','library/verification-results.md',
    'ports/CONTRACT.md',...['python','java','csharp','go','rust'].map(l=>'ports/'+l+'/README.md')])
    assert.ok(rel.includes(name),'document not discovered: '+name+' among '+rel.join(', '));
  for(const p of english) assert.ok(existsSync(twinOf(p)),'missing French twin of '+p);
  for(const p of french) assert.ok(existsSync(p.replace(/\.fr\.md$/,'.md')),'missing English original of '+p);
});
test('twins share headings, tables and code examples, and link to each other on their first line',()=>{
  for(const p of english) {
    const en=shape(readFileSync(p,'utf8')), fr=shape(readFileSync(twinOf(p),'utf8'));
    // PyPI and NuGet show these two guides and do not resolve a link to a neighbouring file: there the link is the full address.
    const shown=/[\\/]ports[\\/](python|csharp)[\\/]README\.md$/.exec(p);
    const target=shown?'https://github.com/hua-proof/hua-proof/blob/main/ports/'+shown[1]+'/'+nameOf(twinOf(p)):nameOf(twinOf(p));
    assert.equal(en.first,'**English** · [Français]('+target+')',p);
    assert.equal(fr.first,'[English]('+nameOf(p)+') · **Français**',twinOf(p));
    assert.deepEqual(fr.headings,en.headings,'headings differ: '+p);
    assert.equal(fr.rows,en.rows,'table rows differ: '+p);
    assert.deepEqual(fr.blocks,en.blocks,'code examples differ: '+p);
  }
});
// Code examples are shared by both twins, so they must be written in English: identical French blocks once passed
// the parity check unnoticed. Accented French letters or common French words inside a code block are refused.
test('code examples are in English in every document',()=>{
  const french=/[éèàùçêâîôûœÉÈÀ]|\b(avec|pour|dans|sinon|sortie|essais?|côté|clé|cas|écrit|jetons?\w*|exige|sauvegarde|domaine|royaume|cle_?[ab]|paquet|identite|epingles|attendu|maintenant|etat|verificateur|emetteur|graine\w*|corps|magasin|serrure|ouvrir|commande|autorite\w*|chemin|vers)\b/i;
  const hits=[];
  // verification-results.md is captured command output, written in English at its source; a failing run quotes the
  // previous report, so checking it here would make the report feed its own failure forever. Its parity is still checked.
  for(const p of english.filter(p=>nameOf(p)!=='verification-results.md')) shape(readFileSync(p,'utf8')).blocks.forEach(b=>b.split('\n').forEach(l=>{if(french.test(l)) hits.push(nameOf(p)+': '+l.trim());}));
  assert.deepEqual(hits,[]);
});
