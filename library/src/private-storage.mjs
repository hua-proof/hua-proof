// Private on-disk state on every supported platform. Fails closed: a platform whose
// ownership and access rules cannot be verified is refused, never silently accepted.
import {execFileSync} from 'node:child_process';
import {lstatSync,mkdirSync,realpathSync,statSync} from 'node:fs';
import {resolve,win32} from 'node:path';

const SYSTEM='S-1-5-18', ADMINISTRATORS='S-1-5-32-544';

function powershell() {
  const root=process.env.SystemRoot;
  if(typeof root!=='string'||!win32.isAbsolute(root)) throw new Error('cannot locate the Windows system directory to verify private storage');
  return win32.join(root,'System32','WindowsPowerShell','v1.0','powershell.exe');
}
function runPowerShell(script,env) {
  // The script is a constant of this module; caller data (paths) travels only through the environment,
  // so a path can never become code.
  const encoded=Buffer.from(script,'utf16le').toString('base64');
  try {
    return execFileSync(powershell(),['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand',encoded],
      {env:{...process.env,...env},encoding:'utf8',windowsHide:true,timeout:30_000,maxBuffer:1<<20,stdio:['ignore','pipe','pipe']});
  } catch(error) {
    // The raw failure repeats the whole command line and what Windows printed, folders and account names included:
    // it stays in `cause` for the operator, the message itself says only what failed.
    throw new Error('private storage could not be prepared or verified (Windows access control command failed)',{cause:error});
  }
}
const INSPECT=String.raw`
$ErrorActionPreference='Stop'
$paths=$env:HUA_PROOF_PATHS -split [char]10
$id=[System.Security.Principal.WindowsIdentity]::GetCurrent()
$admin=([System.Security.Principal.WindowsPrincipal]$id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
$items=@()
foreach($p in $paths){
  if(-not (Test-Path -LiteralPath $p)){ $items+=,@{path=$p;exists=$false}; continue }
  $item=Get-Item -LiteralPath $p -Force
  $acl=$item.GetAccessControl()
  $aces=@()
  foreach($r in $acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])){
    $aces+=,@{sid=$r.IdentityReference.Value;allow=($r.AccessControlType -eq 'Allow')}
  }
  $items+=,@{path=$p;exists=$true;dir=[bool]$item.PSIsContainer;
    reparse=[bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint);
    owner=$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value;aces=$aces}
}
ConvertTo-Json -Compress -Depth 6 @{user=$id.User.Value;admin=$admin;items=$items}
`;
const CREATE=String.raw`
$ErrorActionPreference='Stop'
$p=$env:HUA_PROOF_DIR
$id=[System.Security.Principal.WindowsIdentity]::GetCurrent()
$sec=New-Object System.Security.AccessControl.DirectorySecurity
$sec.SetAccessRuleProtection($true,$false)
$sec.SetOwner($id.User)
foreach($s in @($id.User,(New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')))){
  $sec.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($s,'FullControl','ContainerInherit,ObjectInherit','None','Allow')))
}
[void][System.IO.Directory]::CreateDirectory($p,$sec)
`;
const list=x=>x==null?[]:Array.isArray(x)?x:[x];
function inspectWindows(paths) {
  // Windows forbids control characters in names, so a line feed is an unambiguous separator.
  if(!paths.length||paths.some(p=>typeof p!=='string'||!p.length||/[\u0000-\u001f]/.test(p))) throw new TypeError('invalid storage path');
  const report=JSON.parse(runPowerShell(INSPECT,{HUA_PROOF_PATHS:paths.join('\n')}));
  if(list(report.items).length!==paths.length) throw new Error('private storage inspection incomplete');
  const user=report.user, owners=new Set([user,...(report.admin?[ADMINISTRATORS]:[])]);
  const allowed=new Set([user,SYSTEM,ADMINISTRATORS]);
  return list(report.items).map(item=>{
    if(!item.exists) return {path:item.path,exists:false};
    const strangers=list(item.aces).filter(a=>a.allow&&!allowed.has(a.sid)).map(a=>a.sid);
    return {path:item.path,exists:true,dir:item.dir,private:!item.reparse&&owners.has(item.owner)&&strangers.length===0,
      owner:item.owner,strangers};
  });
}
function unixPrivate(stat,uid) { return stat.uid===uid&&(stat.mode&0o077)===0; }
function platformMode() {
  if(process.platform==='win32') return 'windows';
  if(typeof process.getuid==='function') return 'unix';
  return 'unsupported';
}
function refuseUnsupported() {
  throw new Error('private storage cannot be verified on this platform; refusing to persist state');
}

/** Verifies that a directory belongs to this account and that no other account may access it. */
export function assertPrivateDirectory(dir) {
  const mode=platformMode();
  if(mode==='unsupported') refuseUnsupported();
  if(!statSync(dir).isDirectory()) throw new Error('SQLite requires a private directory owned by the application');
  if(mode==='unix') {
    if(!unixPrivate(statSync(dir),process.getuid())) throw new Error('SQLite requires a private directory owned by the application');
    return;
  }
  const [d]=inspectWindows([dir]);
  if(!d.exists||!d.dir||!d.private) throw new Error('SQLite requires a private directory owned by the application');
}
/** Verifies regular private files. Missing optional files are reported as false. */
export function assertPrivateFiles(names) {
  const mode=platformMode();
  if(mode==='unsupported') refuseUnsupported();
  const present=[];
  for(const {name,optional} of names) {
    let file;
    try {file=lstatSync(name);}
    catch(error) {if(optional&&error.code==='ENOENT') continue;throw error;}
    if(!file.isFile()||(mode==='unix'&&!unixPrivate(file,process.getuid())))
      throw new Error('SQLite state must be a private regular file');
    present.push(name);
  }
  if(mode==='windows'&&present.length) {
    for(const f of inspectWindows(present))
      if(f.exists&&(f.dir||!f.private)) throw new Error('SQLite state must be a private regular file');
  }
  return new Set(present);
}
/**
 * Verifies a private directory and the state files inside it in one pass (one system query on Windows).
 * The directory is judged first; files are judged only once the directory is known to be private.
 */
export function assertPrivateStorage(dir,files) {
  const mode=platformMode();
  if(mode==='unsupported') refuseUnsupported();
  if(mode==='unix') {assertPrivateDirectory(dir);return assertPrivateFiles(files);}
  if(!statSync(dir).isDirectory()) throw new Error('SQLite requires a private directory owned by the application');
  const regular=[];
  for(const {name,optional} of files) {
    let file;
    try {file=lstatSync(name);}
    catch(error) {if(optional&&error.code==='ENOENT') continue;throw error;}
    if(!file.isFile()) throw new Error('SQLite state must be a private regular file');
    regular.push(name);
  }
  const [d,...rest]=inspectWindows([dir,...regular]);
  if(!d.exists||!d.dir||!d.private) throw new Error('SQLite requires a private directory owned by the application');
  for(const f of rest) if(!f.exists||f.dir||!f.private) throw new Error('SQLite state must be a private regular file');
  return new Set(regular);
}
/**
 * Creates (or verifies) a directory that only this account can use, on Linux, macOS, BSD and Windows.
 * Returns its real path. An existing directory is accepted only if it is already private.
 */
export function createPrivateDirectory(path) {
  if(typeof path!=='string'||!path.length) throw new TypeError('directory path required');
  const mode=platformMode();
  if(mode==='unsupported') refuseUnsupported();
  const target=resolve(path);
  let exists=true;
  try {lstatSync(target);} catch(error) {if(error.code!=='ENOENT') throw error;exists=false;}
  if(!exists) {
    if(mode==='unix') {
      try {mkdirSync(target,{mode:0o700});} catch(error) {if(error.code!=='EEXIST') throw error;}
    } else runPowerShell(CREATE,{HUA_PROOF_DIR:target});
  }
  if(lstatSync(target).isSymbolicLink()) throw new Error('private directory must not be a link');
  const real=realpathSync(target);
  assertPrivateDirectory(real);
  return real;
}
