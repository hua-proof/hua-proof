import type {RegistrationResponseJSON, AuthenticationResponseJSON,
  PublicKeyCredentialCreationOptionsJSON,PublicKeyCredentialRequestOptionsJSON} from '@simplewebauthn/server';
export type BrowserRole='installation'|'device'|'agent';
/** Profile 1: one Ed25519 key. Profile 3: an ML-DSA-65 key and an Ed25519 key, both non-extractable; every proof carries both signatures. */
export type BrowserIdentity={id:string;role:BrowserRole;privateKey:CryptoKey;publicKey:CryptoKey}|
  {id:string;role:BrowserRole;profile:3;privateKey:{mldsa65:CryptoKey;ed25519:CryptoKey};publicKey:{mldsa65:CryptoKey;ed25519:CryptoKey}};
/** profile 3 needs a WebCrypto that implements ML-DSA-65 with a signing context. */
export interface BrowserIdentityInput {id:string;role?:BrowserRole;profile?:1|3}
export function createBrowserIdentity(input:BrowserIdentityInput,crypto?:Crypto):Promise<BrowserIdentity>;
export function browserPublicKey(identity:BrowserIdentity,crypto?:Crypto):Promise<string>;
export function signBrowserPacket(identity:BrowserIdentity,input:{purpose:string;audience:string;body:Uint8Array;now?:number;ttlMs?:number},crypto?:Crypto):Promise<string>;
export function proveBrowserEnrollment(identity:BrowserIdentity,endorsement:string,input:{audience:string;now?:number},crypto?:Crypto):Promise<string>;
export function signBrowserDeviceBinding(identity:BrowserIdentity,request:{audience:string;devicePayload:string},clock?:{now?:number},crypto?:Crypto):Promise<string>;
export function openBrowserIdentityVault(input?:{name?:string;indexedDB?:IDBFactory;webcrypto?:Crypto}):Promise<Readonly<{
  create(input:BrowserIdentityInput):Promise<BrowserIdentity>;
  get(id:string):Promise<BrowserIdentity|null>;
  close():void;
}>>;
type CredentialOptions={credentials?:CredentialsContainer;signal?:AbortSignal};
export function startBrowserRegistration(options:PublicKeyCredentialCreationOptionsJSON,input?:CredentialOptions):Promise<RegistrationResponseJSON>;
export function startBrowserVerification(options:PublicKeyCredentialRequestOptionsJSON,input?:CredentialOptions):Promise<AuthenticationResponseJSON>;
export function signBrowserManagedPacket(identity:BrowserIdentity,input:{realm:string;purpose:string;audience:string;body:Uint8Array;now?:number;ttlMs?:number},crypto?:Crypto):Promise<string>;
export function proveBrowserManagedRecovery(identity:BrowserIdentity,challenge:{realm:string;subject:string;role:string;issuedAt:number;expiresAt:number;digest:string},crypto?:Crypto):Promise<string>;
