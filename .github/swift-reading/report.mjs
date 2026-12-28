// Judges the two result files of read.sh. The silence of the analysis on the helper counts only if every Swift file was
// read, without a reading error, and if the same analysis caught the faults planted next to it.
// Usage: node report.mjs <results folder> <shipped Swift file>...
import {readFileSync} from 'node:fs';
import {basename,join} from 'node:path';
import {pathToFileURL} from 'node:url';

export const PLANTED={'swift/cleartext-storage-preferences':1,'swift/cleartext-logging':2,'swift/weak-sensitive-data-hashing':1};
const LEAST_RULES=28;

function facts(sarif) {
  const [run]=sarif.runs;
  const place=l=>l.physicalLocation;
  const notes=(run.invocations??[]).flatMap(i=>i.toolExecutionNotifications??[]);
  return {
    rules:(run.tool.driver.rules??[]).length+(run.tool.extensions??[]).reduce((n,e)=>n+(e.rules??[]).length,0),
    read:[...new Set(notes.filter(n=>/successfully/.test(n.descriptor?.id??'')).flatMap(n=>(n.locations??[]).map(l=>basename(place(l).artifactLocation.uri))))].sort(),
    findings:run.results.map(r=>({rule:r.ruleId,file:basename(place(r.locations[0]).artifactLocation.uri),line:place(r.locations[0]).region?.startLine})),
  };
}
export function judge({helper,planted,helperErrors,plantedErrors,files}) {
  const a=facts(helper),b=facts(planted),defects=[];
  const same=(x,y)=>JSON.stringify(x)===JSON.stringify([...y].sort());
  if(!files.length) defects.push('no Swift file to read');
  if(!same(a.read,files)) defects.push('files read: '+(a.read.join(', ')||'none')+'; expected: '+files.join(', '));
  if(!same(b.read,[...files,'Planted.swift'])) defects.push('files read with the planted faults: '+(b.read.join(', ')||'none'));
  for(const line of [helperErrors,plantedErrors].join('\n').split('\n').filter(Boolean)) defects.push('not read: '+line.slice(0,300));
  if(Math.min(a.rules,b.rules)<LEAST_RULES) defects.push('only '+Math.min(a.rules,b.rules)+' rules, at least '+LEAST_RULES+' expected');
  for(const [rule,count] of Object.entries(PLANTED)) {
    const caught=b.findings.filter(f=>f.rule===rule&&f.file==='Planted.swift').length;
    if(caught<count) defects.push('planted fault missed: '+rule+' ('+caught+' of '+count+')');
  }
  for(const f of [...a.findings,...b.findings.filter(f=>f.file!=='Planted.swift')]) defects.push('finding: '+f.rule+' in '+f.file+':'+f.line);
  return {defects:[...new Set(defects)],summary:a.rules+' rules, read: '+a.read.join(', ')+', findings: '+a.findings.length+'; planted faults caught: '+b.findings.filter(f=>f.file==='Planted.swift').length};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) {
  const [folder,...files]=process.argv.slice(2);
  const text=name=>readFileSync(join(folder,name),'utf8');
  const {defects,summary}=judge({helper:JSON.parse(text('helper.sarif')),planted:JSON.parse(text('planted.sarif')),
    helperErrors:text('helper.errors'),plantedErrors:text('planted.errors'),files:files.map(f=>basename(f))});
  const line=s=>s.replace(/%/g,'%25').replace(/\r?\n/g,' ');
  for(const defect of defects) console.log('::error title=Swift reading::'+line(defect));
  console.log('::notice title=Swift reading::'+line(summary));
  process.exitCode=defects.length?1:0;
}
