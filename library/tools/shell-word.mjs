// A value placed inside a shell command line of a bench must be one plain word of a known alphabet: a device answer or a
// payload that carried a space, a quote, a semicolon or "$(" would otherwise run as shell code. Used by tools/tpm-bench.mjs.
const ALPHABETS={base64url:/^[A-Za-z0-9_-]{1,65536}$/,hex:/^[0-9a-fA-F]{1,4096}$/};
export function shellWord(value,alphabet,label='value') {
  const re=ALPHABETS[alphabet];
  if(!re) throw new TypeError('unknown alphabet '+alphabet);
  if(typeof value!=='string'||!re.test(value)) throw new TypeError(label+' is not a plain '+alphabet+' word');
  return value;
}
