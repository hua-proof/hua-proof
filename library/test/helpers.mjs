import {rmSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createPrivateDirectory} from '../src/index.mjs';

/**
 * A private temporary directory for one test. Stores registered with keep() are closed
 * before the directory is removed, whatever order the test registered its own cleanups in:
 * Windows refuses to delete an open SQLite file.
 */
export function privateTestDir(t,prefix='hua-proof-') {
  const dir=createPrivateDirectory(join(tmpdir(),prefix+randomBytes(6).toString('hex')));
  const open=[];
  t.after(()=>{
    for(const store of open.splice(0)) {try {store.close();} catch {/* already closed by the test */}}
    rmSync(dir,{recursive:true,force:true});
  });
  return {dir,keep:store=>{open.push(store);return store;}};
}
