// Judges one security reading of a mobile helper. The silence of the analysis on the shipped files counts only if every
// one of them was read, without a reading error, and if the same analysis, run next to it, caught the planted faults.
// Usage: node report.mjs <planted.json> helper|planted <result.sarif> <file of reading errors, or -> <shipped file>...
import {readFileSync} from 'node:fs';
import {basename} from 'node:path';
import {pathToFileURL} from 'node:url';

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
// settings: {file: name of the planted file, leastRules, caught: {rule: number of findings expected}}
export function judge({settings,content,sarif,errors='',files}) {
  if(!['helper','planted'].includes(content)) throw new Error('content: helper or planted');
  const planted=content==='planted',{rules,read,findings}=facts(sarif),defects=[];
  const expected=[...files,...(planted?[settings.file]:[])].sort();
  if(!files.length) defects.push('no file to read');
  if(read.join()!==expected.join()) defects.push('files read: '+(read.join(', ')||'none')+'; expected: '+expected.join(', '));
  for(const line of errors.split(/\r?\n/).filter(Boolean)) defects.push('not read: '+line.slice(0,300));
  if(rules<settings.leastRules) defects.push('only '+rules+' rules, at least '+settings.leastRules+' expected');
  const inPlanted=findings.filter(f=>planted&&f.file===settings.file);
  if(planted) for(const [rule,count] of Object.entries(settings.caught)) {
    const caught=inPlanted.filter(f=>f.rule===rule).length;
    if(caught<count) defects.push('planted fault missed: '+rule+' ('+caught+' of '+count+')');
  }
  for(const f of findings) if(!inPlanted.includes(f)) defects.push('finding: '+f.rule+' in '+f.file+':'+f.line);
  return {defects:[...new Set(defects)],summary:content+': '+rules+' rules, read: '+(read.join(', ')||'none')+', findings in the shipped files: '
    +(findings.length-inPlanted.length)+(planted?', planted faults caught: '+inPlanted.length:'')};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) {
  const [settings,content,sarif,errors,...files]=process.argv.slice(2);
  const json=path=>JSON.parse(readFileSync(path,'utf8'));
  const {defects,summary}=judge({settings:json(settings),content,sarif:json(sarif),errors:errors==='-'?'':readFileSync(errors,'utf8'),files:files.map(f=>basename(f))});
  const line=s=>s.replace(/%/g,'%25').replace(/\r?\n/g,' ');
  for(const defect of defects) console.log('::error title=Reading::'+line(defect));
  console.log('::notice title=Reading::'+line(summary));
  process.exitCode=defects.length?1:0;
}
