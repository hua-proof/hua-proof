// Writes verification-results.md (English) and verification-results.fr.md (French twin) from real runs only: every
// section is the captured output of a command, identical in both files; only the surrounding prose is translated.
// Usage: node tools/make-verification-results.mjs   (HUA_PROOF_PYTHON = interpreter with `cryptography` 51+; Docker for the TPM bench)
import {spawnSync} from 'node:child_process';
import {readFileSync,writeFileSync} from 'node:fs';

const root=new URL('..',import.meta.url);
const cwd=root.pathname.replace(/^\/([A-Za-z]:)/,'$1');
const python=process.env.HUA_PROOF_PYTHON||'python';
const pkg=JSON.parse(readFileSync(new URL('package.json',root),'utf8'));
const failures=[];
let tests=null;
function run([en,fr],cmd,args) {
  const r=spawnSync(cmd==='node'?process.execPath:cmd,args,{cwd,encoding:'utf8',timeout:1_800_000});
  const out=((r.stdout||'')+(r.stderr||'')).replace(/\r\n/g,'\n').split('\n')
    .filter(l=>!/ExperimentalWarning|--trace-warnings|^\s+at /.test(l)).join('\n').trim();
  if(r.status!==0) failures.push(en);
  if(args[0]==='--test') {
    const n=k=>Number((new RegExp('^ℹ '+k+' (\\d+)$','m').exec(out)??[])[1]);
    tests={total:n('tests'),pass:n('pass'),fail:n('fail'),skipped:n('skipped')};
  }
  const shown=cmd===python&&process.env.HUA_PROOF_PYTHON?'$HUA_PROOF_PYTHON':cmd;   // never the local path of the interpreter
  const command='`'+[shown,...args].join(' ')+'`', block='```\n'+out+'\n```\n';
  return {
    en:'## '+en+'\n\nCommand: '+command+' — exit code '+r.status+'\n\n'+block,
    fr:'## '+fr+'\n\nCommande : '+command+' — code de sortie '+r.status+'\n\n'+block,
  };
}
const sections=[
  run(['Versions','Versions'],'node',['--version']),
  run(['Python','Python'],python,['--version']),
  run(['Library tests (including the Python bridge client and document parity)','Essais de la bibliothèque (dont le client Python du pont et la parité des documents)'],'node',['--test','test/*.test.mjs']),
  run(['Types','Typage'],'node',['node_modules/typescript/bin/tsc','--noEmit','-p','tsconfig.json']),
  run(['Mutation check: every hardware, journal and composite-key check seen failing','Vérification par mutation : chaque contrôle matériel, du journal et des clés composites vu en échec'],'node',['--run','check:mutation']),
  run(['Real TPM 2.0 bench (swtpm/libtpms in Docker)','Banc TPM 2.0 réel (swtpm/libtpms dans Docker)'],'node',['--no-warnings','tools/tpm-bench.mjs']),
  run(['Example: getting started','Exemple : premiers pas'],'node',['--no-warnings','examples/getting-started.mjs']),
  run(['Example: two linked systems','Exemple : deux systèmes liés'],'node',['--no-warnings','examples/linked-systems.mjs']),
  run(['Example: post-quantum switch-over','Exemple : bascule post-quantique'],'node',['--no-warnings','examples/migration.mjs']),
  run(['Independent Python verification: origin v1','Vérification Python indépendante : origine v1'],python,['-I','tools/verify-vectors.py']),
  run(['Independent Python verification: distributed trust','Vérification Python indépendante : confiance distribuée'],python,['-I','tools/verify-trust-vectors.py']),
  run(['Independent Python verification: switch-over to ML-DSA-65 and to composite keys','Vérification Python indépendante : bascule vers ML-DSA-65 et vers des clés composites'],python,['-I','tools/verify-agility-vectors.py']),
  run(['Native implementations verified by the reference','Implémentations natives vérifiées par la référence'],'node',['--no-warnings','tools/verify-port-output.mjs',
    ...['python','java','csharp','go','rust'].map(l=>'../ports/'+l+'/out/port-output.json')]),
];
const t=tests??{};
const head={
  en:'**English** · [Français](verification-results.fr.md)\n\n# Verification of release candidate '+pkg.version+'\n\n'+
    'Report produced by `node tools/make-verification-results.mjs`: every section is the real output of the command shown. '+
    'The tests of each native port run in its own folder (see its README); the last section verifies their outputs with the reference.\n\n'+
    'Library tests: '+t.total+' run, '+t.pass+' passed, '+t.fail+' failed, '+t.skipped+' skipped (a skipped test is not evaluated, never passed).\n\n'+
    (failures.length?'**'+failures.length+' command(s) failed:** '+failures.join('; ')+'.':'**All commands succeeded.**')+'\n\n',
  fr:'[English](verification-results.md) · **Français**\n\n# Vérifications de la version candidate '+pkg.version+'\n\n'+
    'Rapport produit par `node tools/make-verification-results.mjs` : chaque section est la sortie réelle de la commande indiquée. '+
    'Les essais de chaque port natif se lancent dans son dossier (voir son README) ; la dernière section vérifie leurs sorties avec la référence.\n\n'+
    'Essais de la bibliothèque : '+t.total+' lancés, '+t.pass+' réussis, '+t.fail+' en échec, '+t.skipped+' sautés (un essai sauté n\'est pas évalué, jamais réussi).\n\n'+
    (failures.length?'**'+failures.length+' commande(s) en échec** (noms en anglais) : '+failures.join(' ; ')+'.':'**Toutes les commandes ont réussi.**')+'\n\n',
};
// The report ships in the package: refuse to write one that reveals an absolute path of this machine.
const absolutePath=/(?:^|[\s`'"(=])(?:[A-Za-z]:[\\/]|\/(?:home|Users|tmp|root)\/)/m;
for(const text of [head.en,head.fr,...sections.flatMap(s=>[s.en,s.fr])]) {
  const m=absolutePath.exec(text);
  if(m) throw new Error('absolute path in the report near: '+text.slice(Math.max(0,m.index-40),m.index+40).replace(/\n/g,' '));
}
writeFileSync(new URL('verification-results.md',root),head.en+sections.map(s=>s.en).join('\n'));
writeFileSync(new URL('verification-results.fr.md',root),head.fr+sections.map(s=>s.fr).join('\n'));
console.log(failures.length?failures.length+' command(s) failed: '+failures.join('; '):'verification-results.md and .fr.md written; all commands succeeded');
process.exitCode=failures.length?1:0;
