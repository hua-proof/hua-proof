// Internal capability, intentionally absent from the package export map.
const operations=new WeakMap();
export function bindStore(store,transaction) { operations.set(store,transaction); }
// What a read-only look at a store needs: where it lives, how its journal is set, and a transaction that takes no
// write lock. Used by the functions that speak to the operator
// (health check, alerts before expiry, start-up control) and by nothing that decides.
const inspections=new WeakMap();
export function bindInspection(store,inspection) { inspections.set(store,inspection); }
export function inspectStore(store) {
  const inspection=inspections.get(store);
  if(!inspection) throw new TypeError('an IdentityStore created by this library is required');
  return inspection;
}
export function withStore(store,operation) {
  const call=operations.get(store);
  if(!call) throw new TypeError('an IdentityStore created by this library is required');
  return call(operation);
}
/**
 * Wraps an operation that judges documents signed by a quorum: once the verdict is known, each signature presented is
 * journaled with that verdict, in the same transaction. `documents` is read after the decision, so it sees the decision time.
 */
export const traced=(documents,operation)=>tx=>{
  const verdict=operation(tx);
  for(const document of documents()) tx.recordDocument(document,verdict);
  return verdict;
};
