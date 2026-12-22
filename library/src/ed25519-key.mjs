// Strict Ed25519 public key admission (RFC 8032 point decoding plus a prime-order subgroup check).
// OpenSSL verifies against any 32 bytes; a small-order key (for example the identity point) lets anyone
// forge a signature on any message without a private key. Such keys are refused before they are pinned.
const P=(1n<<255n)-19n, L=(1n<<252n)+27742317777372353535851937790883648493n;
const mod=a=>{const r=a%P;return r<0n?r+P:r;};
function pow(b,e) {let r=1n;b=mod(b);while(e>0n){if(e&1n)r=r*b%P;b=b*b%P;e>>=1n;}return r;}
const D=mod(-121665n*pow(121666n,P-2n)), SQRT_M1=pow(2n,(P-1n)/4n);

function decode(raw) {
  let y=0n;
  for(let i=31;i>=0;i--) y=(y<<8n)|BigInt(raw[i]);
  const sign=y>>255n; y&=(1n<<255n)-1n;
  if(y>=P) return null;                                  // noncanonical y
  const u=mod(y*y-1n), v=mod(D*y*y+1n);
  let x=mod(u*pow(v,3n)*pow(u*pow(v,7n),(P-5n)/8n));     // candidate square root of u/v
  const vx2=mod(v*x*x);
  if(vx2!==u) { if(vx2===mod(-u)) x=mod(x*SQRT_M1); else return null; }   // not on the curve
  if(x===0n&&sign===1n) return null;                     // noncanonical sign of x = 0
  if((x&1n)!==sign) x=mod(-x);
  return [x,y,1n,mod(x*y)];
}
// Extended twisted Edwards coordinates, a = -1.
function add([X1,Y1,Z1,T1],[X2,Y2,Z2,T2]) {
  const A=mod((Y1-X1)*(Y2-X2)), B=mod((Y1+X1)*(Y2+X2)), C=mod(2n*D*T1*T2), E=mod(2n*Z1*Z2);
  const F=mod(B-A), G=mod(E-C), H=mod(E+C), K=mod(B+A);
  return [mod(F*G),mod(K*H),mod(G*H),mod(F*K)];
}
function multiply(point,n) {
  let r=[0n,1n,1n,0n], q=point;
  while(n>0n){if(n&1n)r=add(r,q);q=add(q,q);n>>=1n;}
  return r;
}
const isIdentity=([X,Y,Z])=>mod(X)===0n&&mod(Y-Z)===0n;
const admitted=new Set();
// Throws on any key that is not a canonical encoding of a prime-order point other than the identity.
export function assertStrongEd25519(raw) {
  if(!(raw instanceof Uint8Array)||raw.length!==32) throw new TypeError('invalid Ed25519 key length');
  const text=Buffer.from(raw).toString('base64url');
  if(admitted.has(text)) return;
  const point=decode(raw);
  if(!point) throw new TypeError('invalid Ed25519 public key encoding');
  if(isIdentity(point)||!isIdentity(multiply(point,L))) throw new TypeError('weak Ed25519 public key (not of prime order)');
  if(admitted.size>=4096) admitted.clear();
  admitted.add(text);
}
