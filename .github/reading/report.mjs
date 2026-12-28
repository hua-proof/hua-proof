// Judges one security reading of a mobile helper. The silence of the analysis counts only if every shipped file was read,
// without a reading error, by the exact version of the tool, and with the rules, whose detection was verified beforehand.
// Another version is refused until its detection has been verified too.
// Usage: node report.mjs <settings.json> <result.sarif> <file of reading errors, or -> <shipped file>...
import {readFileSync} from 'node:fs';
import {basename} from 'node:path';
import {pathToFileURL} from 'node:url';

function facts(sarif) {
  const [run]=sarif.runs;
  const place=l=>l.physicalLocation;
  const notes=(run.invocations??[]).flatMap(i=>i.toolExecutionNotifications??[]);
  return {
    tool:run.tool.driver.semanticVersion,
    rules:[run.tool.driver,...(run.tool.extensions??[])].flatMap(t=>(t.rules??[]).map(r=>r.id)),
    read:[...new Set(notes.filter(n=>/successfully/.test(n.descriptor?.id??'')).flatMap(n=>(n.locations??[]).map(l=>basename(place(l).artifactLocation.uri))))].sort(),
    findings:run.results.map(r=>({rule:r.ruleId,file:basename(place(r.locations[0]).artifactLocation.uri),line:place(r.locations[0]).region?.startLine})),
  };
}
// settings: {tool: verified version, leastRules, rules: those whose detection was verified}
export function judge({settings,sarif,errors='',files}) {
  const {tool,rules,read,findings}=facts(sarif),defects=[];
  const expected=[...files].sort();
  if(!files.length) defects.push('no file to read');
  if(read.join()!==expected.join()) defects.push('files read: '+(read.join(', ')||'none')+'; expected: '+expected.join(', '));
  for(const line of errors.split(/\r?\n/).filter(Boolean)) defects.push('not read: '+line.slice(0,300));
  if(tool!==settings.tool) defects.push('tool '+tool+', verified: '+settings.tool);
  if(rules.length<settings.leastRules) defects.push('only '+rules.length+' rules, at least '+settings.leastRules+' expected');
  for(const rule of settings.rules) if(!rules.includes(rule)) defects.push('verified rule missing: '+rule);
  for(const f of findings) defects.push('finding: '+f.rule+' in '+f.file+':'+f.line);
  return {defects:[...new Set(defects)],summary:'CodeQL '+tool+', '+rules.length+' rules, read: '+(read.join(', ')||'none')+', findings: '+findings.length};
}

if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href) {
  const [settings,sarif,errors,...files]=process.argv.slice(2);
  const json=path=>JSON.parse(readFileSync(path,'utf8'));
  const {defects,summary}=judge({settings:json(settings),sarif:json(sarif),errors:errors==='-'?'':readFileSync(errors,'utf8'),files:files.map(f=>basename(f))});
  const line=s=>s.replace(/%/g,'%25').replace(/\r?\n/g,' ');
  for(const defect of defects) console.log('::error title=Reading::'+line(defect));
  console.log('::notice title=Reading::'+line(summary));
  process.exitCode=defects.length?1:0;
}
