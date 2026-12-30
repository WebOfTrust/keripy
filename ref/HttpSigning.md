# HTTP message signatures

[`keri.end.httpsigning`](../src/keri/end/httpsigning.py) signs and verifies HTTP requests and responses with RFC 9421 HTTP Message Signatures, under a KERI profile of that RFC, and it still verifies the signed headers Signify clients have always sent. A server such as KERIA uses it to check the requests it receives and to sign its answers. A Python client uses it the other way round. This page says what the module adds, how a server puts it to work, what changes for a server that verifies Signify traffic today, and what each refusal means. It ends with a map of the code, in the order it's easiest to read.

The client's side of the same exchange is described from signify-ts in [`docs/rfc9421-signing.md`](https://github.com/WebOfTrust/signify-ts/blob/6ccea16697079343409a515acade8c9c8744c08f/docs/rfc9421-signing.md). The two pages share their vocabulary and their facts, and each stands alone.

## What it is and why

Signify's legacy signature, which keripy makes with `ending.siginput` and `ending.signature` and KERIA checks in its `SignedHeaderAuthenticator`, covers the method, the path and two headers, `Signify-Resource` and `Signify-Timestamp`. It doesn't cover the query string or the body, nothing checks how old it is, and its signature base differs from RFC 9421's in the quoting of its last line, so a general RFC 9421 verifier can't check it. A request that creates a KERI event carries the event's own signatures in its body, so the event can't be altered unnoticed. Nothing protects the rest of such a body, or a body with no event in it, such as an OOBI to resolve. A server routes on query parameters and acts on bodies, so anything between a client and its agent that can rewrite a request can change what it asks for without breaking the signature. Responses are signed the same thin way. keripy, KERIA and signify-ts all use this one format, so it's consistent everywhere and RFC-conformant nowhere.

Canonical mode, the profile's name for RFC 9421 signing, closes those gaps. A request's signature covers its method, its authority (host and port), its path, its query and, through a `Content-Digest` header ([RFC 9530](https://www.rfc-editor.org/rfc/rfc9530)), its body. A response's signature covers its own status and body, and it also covers the method, path, query and digest of the request it answers.

That last part makes a response trustworthy. A legacy response covers only the method and path of the request it answers, so it's a note that names the shop but not the order. A canonical response is a receipt that quotes the order it answers, query and body digest included, and a server that signs one is writing that receipt. It can't be stapled to a different order, because the quote wouldn't match. It can be stapled to an identical order placed a few minutes later: nothing detects a replayed response to a request with the same method, path, query and body while the copy is still fresh. The profile accepts that limitation in [§3](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#3-covered-components), and leaves a replay cache for a later version ([§1](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#1-why-and-scope)).

The profile, at [`keri-profile-v1.2.1`](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md), uses [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) as written and fills in the choices the RFC leaves to an application. `keyid` is the signer's AID. The only algorithm is Ed25519. Exactly one of the signer's current keys must satisfy its signing threshold by itself (R4 in [§7](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#7-where-the-profile-is-keri-flavoured)). An AID with one key has that key. So does a Signify controller whose passcode has been rotated, whose keys are the new one and the prior next key under threshold `['1', '0']`, because only the new key carries weight. A multisig group has no such key, and neither does an AID with two keys under threshold `1`, where either key would do: a canonical signature names no key, so the verifier has to know which one to expect. And every failure has one neutral code, so that keripy, KERIA and signify-ts refuse the same message with the same code. This page cites the profile by section, as "profile [§6](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#6-freshness)".

## Verifying a request

The module takes plain values rather than a framework's request object, so any server can adapt to it. The examples below share one setup: a controller, `alice`, and the agent that serves her, in one `Habery` for brevity. A real server holds its controllers' key state the same way, in `kevers`.

```python
from keri.app import habbing
from keri.core.signing import Salter
from keri.end import httpsigning as hs

hby = habbing.Habery(name="demo", temp=True,
                     salt=Salter(raw=b"0123456789abcdef").qb64)
alice = hby.makeHab(name="alice")   # a client's AID
agent = hby.makeHab(name="agent")   # the server's AID
```

Here alice signs a request with keripy, standing in for signify-ts, and the server verifies it:

```python
body = b'{"oobi": "http://example.com/oobi"}'
headers = {"Content-Type": "application/json",
           "Content-Length": str(len(body))}
headers.update(hs.signRequest(method="POST", authority="keria.example",
                              path="/oobis", headers=headers, body=body,
                              hab=alice))

policy = hs.Policy(requireAuthority=True, authorities={"keria.example"})
verified = hs.verifyRequest(method="POST", authority="keria.example",
                            path="/oobis", headers=headers, body=body,
                            resolver=hs.keverResolver(hby.kevers),
                            policy=policy)
assert verified.mode == hs.Canonical
assert verified.keyid == alice.pre
```

`verifyRequest` decides the mode from the `Signature` header alone (profile [§8](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#8-legacy-mode-mode-selection-and-transition)). A canonical request then goes through the checks of profile [§9](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#9-refusals) in order, and the first that fails is raised. Pass the path exactly as it arrived, percent-encoding included, and the query the same way without its leading `?`. Take both from the raw request target. A framework that decodes the path, or a server that decodes and re-encodes it, hands over a path the client never signed, and verification fails for any path whose encoding the round trip changes. hio's WSGI server re-encodes, which is why KERIA reads the path from `RAW_URI` instead (profile [§11](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#11-open-implementation-notes)).

The resolver turns a keyid into a key. `keverResolver(kevers)` reads key state the server already holds, including state that is stored but not cached, and applies R4: the key returned is the one current key that satisfies the signing threshold alone. A keyid that starts with `B` is a non-transferable AID, and its key is the prefix itself, so no key state is needed for it.

`Policy` holds the server's choices. By default a request must cover `@method`, `@path` and `@query`, plus `content-digest` when its headers announce a body. They announce one with any `Transfer-Encoding`, or with a `Content-Length` that is anything but a plain zero, so a length that isn't a plain decimal counts as a body. Its `created` time may be up to 300 seconds old, and 60 seconds of clock skew is tolerated either way ([§6](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#6-freshness)). `requireAuthority` adds `@authority` to what must be covered and compares it with the hosts the server lists in `authorities`. Without that comparison, a request signed for one service could be replayed to another, which is why `Policy` refuses to require `@authority` without a list to compare it to ([§3](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#3-covered-components)). A server behind a proxy that rewrites `Host` should pass the authority its clients addressed. One that knows the scheme should pass it too, so that `@authority` drops that scheme's default port.

A server that wants to refuse a forgery before reading a large body can verify the headers first:

```python
owed = hs.verifyRequest(method="POST", authority="keria.example",
                        path="/oobis", headers=headers, body=hs.Deferred,
                        resolver=hs.keverResolver(hby.kevers),
                        policy=policy)
assert owed.bodyOwed
verified = hs.checkBody(owed, headers, body)
```

A result with `bodyOwed` true isn't a completed verification. The request must not reach application code until `checkBody` has returned ([§5](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#5-signature-and-content-digest)).

The result is a `Verified`, and one field of it needs care: `mode`. A legacy request is accepted too, unless the server passes `acceptLegacy=False`, and it authenticates much less. Legacy mode covers no query and no body, so its `bodyOwed` is always false, and that false doesn't mean the body was checked. Only a result with `mode == "canonical"` and `bodyOwed` false authenticates the query and the body. A server that relies on either has to check `mode`.

A verified request proves who signed it, and nothing more. `verified.keyid` is the AID that signed, and whether that AID may do what the request asks is the server's decision. KERIA, for one, checks that it's the controller of the agent the request is addressed to.

A server that has to find the right key store before it can verify anything, as KERIA does when it looks up an agent, can read a request's mode and claimed keyid first. `peekMode(headers)` and `signatureKeyid(headers)` never raise and verify nothing, so what they return isn't trusted until `verifyRequest` returns.

## Signing the response

A canonical request gets a canonical answer, signed by the server's AID:

```python
reply = b'{"done": true}'
replyHeaders = {"Content-Type": "application/json"}
replyHeaders.update(hs.signResponse(status=202, request=verified.request,
                                    headers=replyHeaders, body=reply,
                                    hab=agent))
```

`verified.request` is the request as the server received it, which is what the response has to quote. By default the response covers its status, its own `Content-Digest` when it has content, and the request's method, path, query and digest. Each of the request's components is marked `;req`, which tells the signature base to take its value from the request rather than the response.

A server answers in the mode the request used, and a client refuses a response in the other mode ([§8](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#8-legacy-mode-mode-selection-and-transition)), so `signResponse` must never answer a legacy request. A legacy request gets a legacy answer, made with `ending.siginput` and `ending.signature` over the request's method and path, as KERIA's `SignedHeaderAuthenticator.outbound` makes it. Here alice sends a legacy request, as a Signify client in its default mode does, and the agent answers it:

```python
from keri.end import ending
from keri.help import helping

LEGACY_FIELDS = ["Signify-Resource", "@method", "@path", "Signify-Timestamp"]

def legacySigned(hab, method, path, headers):
    """headers signed in legacy mode, as Signify and KERIA sign them."""
    headers = {**headers, "Signify-Resource": hab.pre,
               "Signify-Timestamp": helping.nowIso8601()}
    header, qsig = ending.siginput("signify", method, path, headers,
                                   fields=LEGACY_FIELDS, hab=hab,
                                   alg="ed25519", keyid=hab.pre)
    headers.update(header)
    headers.update(ending.signature([ending.Signage(
        markers=dict(signify=qsig), indexed=False, signer=None,
        ordinal=None, digest=None, kind=None)]))
    return headers

old = legacySigned(alice, "GET", "/identifiers", {})
legacy = hs.verifyRequest(method="GET", path="/identifiers", headers=old,
                          body=b"", resolver=hs.keverResolver(hby.kevers))
assert legacy.mode == hs.Legacy
legacyReply = legacySigned(agent, legacy.request.method,
                           legacy.request.path,
                           {"Content-Type": "application/json"})
```

## The client's side

A Python client uses the same two calls the other way round. `signRequest`, as in the first example, signs as an AID, and by default covers `@method`, `@authority`, `@path` and `@query`, plus `content-digest` when there is a body. `verifyResponse` checks the answer against the request as the client sent it and against the AID it expects to hear from:

```python
sent = hs.Requestage(method="POST", authority="keria.example",
                     path="/oobis", query=None, headers=headers, body=body)
answered = hs.verifyResponse(status=202, headers=replyHeaders, body=reply,
                             request=sent, keyid=agent.pre,
                             resolver=hs.keverResolver(hby.kevers))
assert answered.keyid == agent.pre
```

`verifyResponse` answers canonical requests only. A legacy response is refused as `mode-mismatch`, and nothing falls back to legacy and retries: an automatic fallback is a downgrade that anyone able to forge one response could trigger. An unsigned 401 is reported as `unauthenticated`, because a server can't sign a refusal it makes before it knows whose request it holds. signify-ts's page describes these rules as a client user meets them.

## Upgrading a server

A server that verifies Signify traffic with its own copy of the legacy check, as KERIA's `SignedHeaderAuthenticator.inbound` does, can route every request through `verifyRequest` instead. Legacy requests keep verifying byte for byte, and canonical requests verify as soon as a client sends one. The refusal codes are the profile's. The messages of failures particular to legacy mode, such as a controller with no key state, are the ones KERIA has always given, but a request with no signature headers at all is refused before its mode is known, in the profile's own words. The answer goes out in the request's mode, as the previous section says.

One thing changes in legacy mode. A legacy signature doesn't say which key made it, and KERIA has always tried the controller's first current key. `verifyRequest` instead accepts the signature under any current key that satisfies the controller's signing threshold alone ([§8](https://github.com/bakobo/fiki/blob/keri-profile-v1.2.1/docs/keri-profile.md#8-legacy-mode-mode-selection-and-transition)). Every Signify controller still verifies: a controller with one key, one whose passcode has been rotated, and an AID with two keys under threshold `1`, which signify-ts's `createSignedRequest` signs with its first key. What no longer verifies is a signature that never authenticated its controller: one member of a 2-of-3 group signing as the group, refused as `unsupported-signer`, or a key with no weight in the threshold, refused as `signature-mismatch`.

The `@authority` requirement doesn't apply to legacy requests, which cover no authority. A deployment that needs the authority comparison, freshness, or the body covered on every request turns legacy off with `acceptLegacy=False` once all its clients sign in canonical mode. Legacy requests are then refused as `malformed-signature`. Turning legacy off is the only way the module refuses a request for being legacy. It can't refuse legacy from one controller while accepting it from another, because that needs per-controller state, and it would break a controller running an old and a new client side by side.

## When something is refused

Every refusal raises a subclass of `kering.HttpSigError`, which is an `AuthNError`, so a server that already turns `AuthNError` into a 401 needs no new code. The exception's `code` is the profile's name for the refusal, and its message says what in particular was wrong. Check `code` in a program, and read the message when debugging. A mistake by the caller rather than by the peer, such as a missing argument, is a `ValueError` or `TypeError`. The exceptions are two refusals a signer reports about the covered list it was given, `insufficient-coverage` and `uncovered-body`, which are `HttpSigError`s like the rest. A server signing its own response shouldn't let either reach the code that turns refusals into 401s, since the fault is its own.

When a request has more than one problem, the code is that of the first check in profile §9's order that fails, which is also the order of this table. It lists the codes as a verifier of requests sees them. Two more, `mode-mismatch` and `unauthenticated`, are raised only to a client checking a response, and `uncovered-body` only to a signer.

| Code | What it usually means for a request |
|---|---|
| `missing-signature` | The request isn't signed. |
| `missing-signature-input` | It has a `Signature` but no `Signature-Input`; something in between dropped a header. |
| `malformed-signature` | The `Signature` header is neither canonical nor legacy, or it's legacy and the server has turned legacy off. |
| `malformed-signature-input` | `Signature-Input` can't be read, names a field in uppercase, or lacks `created` or `keyid`, or carries a parameter the profile doesn't allow. |
| `malformed-signature-label` | Either header carries other than exactly one signature. |
| `missing-signature-label` | `Signature-Input` and `Signature` don't share a label. |
| `malformed-signature-value` | The signature isn't 64 bytes. |
| `duplicate-component` | The covered list names a component twice. |
| `unsupported-component` | The request covers something the profile doesn't allow, such as `@target-uri` or a component parameter. |
| `insufficient-coverage` | The request leaves out part of the server's minimum: a body its headers announce without `content-digest`, or `@authority` when the server requires it. At the end of the checks, it also means content that no header announced arrived without a covered digest. |
| `malformed-key` | The `keyid` isn't a well-formed AID, or names a key outside Ed25519's prime-order subgroup, which no honest signer holds. |
| `unknown-key` | The server holds no key state for the `keyid`. In legacy mode, none for `Signify-Resource`. |
| `unsupported-signer` | No single current key can sign for the AID, as for a multisig group (R4), or in legacy mode no key satisfies the threshold alone. |
| `unsupported-algorithm` | The signature claims an algorithm other than Ed25519, or the key isn't Ed25519. |
| `missing-component` | A covered header isn't there. |
| `signature-mismatch` | The signature doesn't verify, the base couldn't be built (a value with a newline, say), or the covered `@authority` isn't one the server serves. |
| `signature-stale` | `created` is outside the freshness window. Check the clocks on both machines. |
| `signature-expired` | The request carries an `expires` time that has passed. |
| `malformed-digest` | A covered `Content-Digest` can't be read, or names no algorithm the server can check. |
| `digest-mismatch` | The body doesn't match its digest. Something rewrote it in transit. |

signify-ts's page has the same table from a client's side, for responses.

## How the code reads

The module is one file, [`src/keri/end/httpsigning.py`](../src/keri/end/httpsigning.py), with its refusal classes in [`src/keri/kering.py`](../src/keri/kering.py) and its tests in [`tests/end/test_httpsigning.py`](../tests/end/test_httpsigning.py). The tests are grouped in sections marked `# Layer 1:` to `# Layer 9:`, in the order below, and each step builds on the ones before it. Read a step's tests first: each makes one claim and is named for it.

1. The refusals. One `HttpSigError` subclass per code of profile §9, each carrying its code.
2. The body digest. `contentDigest` and `verifyContentDigest` implement RFC 9530, and every recognized member of a `Content-Digest` must match.
3. The signature base. `signatureBase` builds the text [RFC 9421 §2.5](https://www.rfc-editor.org/rfc/rfc9421#section-2.5) says gets signed, with no KERI in it at all. Its tests reproduce the RFC's own examples byte for byte and run `rfc9421.json` from the shared vectors.
4. Who signs for an AID. `effectiveVerfer` finds the single signer R4 asks for, and `KeverResolver` resolves a keyid against key state, refusing one that isn't an AID before any key state is read.
5. Signing. `signRequest` and `signResponse` choose the covered list and the parameters and produce the headers. Their tests check the signatures against the step 3 base and the key, so nothing in the module judges its own output yet.
6. Legacy verification. `verifyLegacy` reproduces KERIA's check of today's signatures, pinned against signatures from KERIA's and keripy's own tests and against `legacy.json`.
7. Verifying a request. `verifyRequest`, `Policy` and `checkBody` are the security core: the checks of profile §9 in order, the server's minimum, freshness and the authority comparison. Most of the tests are refusals, one defect each, and `requests.json` and the request cases of `refusals.json` run here.
8. Verifying a response. `verifyResponse` binds a response to the request it answers and to the AID the client expects. `responses.json` and the response cases of `refusals.json` run here.
9. Routing. `peekMode` and `signatureKeyid` read a request before anything is verified.

## Shared test vectors

The vectors in [`tests/end/vectors/keri/`](../tests/end/vectors/keri/) are verbatim copies of those generated by [fiki](https://github.com/bakobo/fiki), an RFC 9421 implementation that shares no code with keripy, at tag `keri-profile-v1.2.1`. signify-ts carries the same files except `legacy.json`, since it verifies no legacy messages, and KERIA carries its own copy, so a disagreement among the three shows up as a failing case rather than in a deployment. A case that seems wrong is settled against the profile and, if the vector is wrong, fixed in fiki and copied again, never edited here. The [README](../tests/end/vectors/keri/README.md) beside them says what each file holds.
