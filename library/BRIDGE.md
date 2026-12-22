**English** · [Français](BRIDGE.fr.md)

# Universal bridge — the whole library from any language

The bridge (`bin/bridge.mjs`, command `hua-proof-bridge` once the package is installed) is a child process that your program starts itself. It exchanges **one JSON line per message** over standard input and output. Any language that can start a process and read lines can use it: C, C++, Swift, Kotlin, PHP, Ruby, Lua, Dart, and others. It gives access to **all** the exported functions of the library, including those the native ports do not carry: enrollment, WebAuthn presence, Android attestation, recovery, post-quantum switch-over, artifacts and media.

Requirement: Node.js 24.24 or newer on the machine. No network, no file specific to the bridge.

To start it from a project where the package is installed: `node --no-warnings node_modules/hua-proof/bin/bridge.mjs` (or the command `hua-proof-bridge`). Without `--no-warnings`, Node.js writes on the error output its expected warning about the built-in SQLite.

## Protocol `hua-proof-bridge-v1`

At startup, the bridge writes:

```json
{"ready":"hua-proof-bridge-v1","functions":["applyTrustSnapshot","createIdentity",…],"classes":["IdentityStore"]}
```

Each request carries an `id` chosen by the host; the response repeats this `id` and contains `result` or `error` (`{"message":"…"}` only: one line of at most 300 characters, with no stack, and any folder or file name replaced by `<path>`). The `id` is a whole number or a text of at most 128 characters; anything else is answered with `{"id":null,"error":{"message":"invalid request id"}}`. `args`, when present, is a list. Responses may arrive in a different order from the requests.

| Request | Effect |
| --- | --- |
| `{"id":1,"call":"createIdentity","args":[{"id":"machine-17","role":"service"}]}` | Calls an exported function. |
| `{"id":2,"new":"IdentityStore","args":[]}` | Creates a store (the only class allowed); returns a reference. |
| `{"id":3,"invoke":{"$ref":"r1"},"method":"enroll","args":[…]}` | Calls a method of a store or of a verifier received from the bridge. |
| `{"id":4,"release":["r1","r2"]}` | Releases references. |

**Special values**:

- `{"$bytes":"<base64url>"}`: bytes, in both directions.
- `{"$ref":"r12"}`: object kept inside the bridge (key, store, verifier). A **key** is never serialised, private or public, and offers no method; only `exportEncryptedKey` (a key file encrypted with a passphrase: scrypt, then AES-256-GCM) can take one out.
- `{"$callback":"name"}`: function provided by the host. When the library calls it, the bridge writes `{"callback":7,"name":"name","args":[…]}` and waits for `{"callbackResult":7,"result":…}` or `{"callbackResult":7,"error":"…"}`. This is how a key held by an HSM, a secure element or the Android Keystore signs without entering the library (`signPacketWithProvider`, `signManagedPacketWithProvider`, etc.).

Closing standard input stops the bridge cleanly: it first answers all the requests already received, then closes the stores. A request that was waiting for a callback the host never answered ends with the error `bridge input closed before the callback was answered`: the bridge never stays behind, waiting for a host that is gone.

## Complete example (Python)

The client `hua_proof_bridge.py` is a single file with no dependency, in the folder `ports/bridge/python` of the source repository. It handles identifiers, references and callbacks. Copied next to your own code, it must be told where the bridge is: `Bridge(script="node_modules/hua-proof/bin/bridge.mjs")`.

```python
from hua_proof_bridge import Bridge, decode_bytes, encode_bytes

with Bridge() as bridge:
    store = bridge.create("IdentityStore")
    centre = bridge.call("createIdentity", {"id": "control-centre", "role": "service"})
    bridge.invoke(store, "enroll", {"id": centre["id"], "role": "service", "publicKey": centre["publicKey"]})
    token = bridge.call("signPacket", centre, {"purpose": "command", "audience": "door-4", "body": encode_bytes(b"open")})
    expected = {"subject": "control-centre", "role": "service", "purpose": "command", "audience": "door-4"}
    verdict = bridge.call("verifyPacket", store, token, expected)
    assert verdict["status"] == "accepted" and decode_bytes(verdict["body"]) == b"open"
```

Tests, in the source repository: `npm test` (file `test/bridge.test.mjs`: complete flow, refusal of everything that leaves the library, signing by callback like an HSM) and `python -m unittest test_bridge` in the folder `ports/bridge/python` (also run by `npm test`, warnings as errors).

## Security

- Whoever writes to the bridge's input controls the library with the rights of the process. The bridge is part of your program: start it yourself and **never** connect its input to a network, a shared file or user input.
- Only the exported functions and `IdentityStore` can be called; a method can only be called on a store or verifier reference, written exactly `{"$ref":"…"}` with no other key, and only a method that the object itself defines (nothing inherited); the names `constructor`, `__proto__`, `prototype` and `then` are refused, as are object keys with these names.
- The number of live references is bounded (100,000); release those you no longer need. A line is bounded to 96 MiB, counted while it is read: a longer one is dropped as it arrives, answered with `message too large`, and the next line is served.
- No request ends the bridge: whatever goes wrong inside one is answered as an error, and the stores it holds stay open for the others.
- The Python client starts Node.js by its full path, found in the absolute folders of `PATH` and never in the current folder (on Windows a program started by its bare name is taken from the current folder first). Do the same in your own client, or give the full path.
- Persistent storage follows the rules of the library: a file-backed `IdentityStore` requires a private folder (`createPrivateDirectory`).

## Choosing between native port and bridge

- **Native port** (Python, Java, C#, Go, Rust): verify and sign proofs, apply distributed trust, without depending on Node.js. Verdicts identical to the reference implementation, proven by 91 cases.
- **Bridge**: everything else, or any language without a native port.
