# Change Log for keripy

## 2.1.0-dev0

*** This branch is meant to allow more accelerated development of the new features
in the v1.0 and v1.1 of the KERI Suite of protocols. Backwards compatibility with
the v0.X and v1.0 of the protocols will be added as needed.
Note the code version and protocol versions are off by one.
The release version of the code was set to v1 but this predated the specifications.
So the v1.0 code is v0.X of the specs. Likewise the v1.0 of the specs if for the
v2.X of the code. But as we are implementing the v1.0 of the specs in v2.0 of the code
we discovered new desireable features for v1.1 of the specs and v2.1 of the code.
The intermediate 2.0.0 branch largely
provides that backwards compatibility but does not fully implement all the new
features.

### IPEX flow-opening messages changed from exn to xip
- A flow-opening Apply, Offer, or Grant is now an xip, while subsequent messages
  in the flow remain exn messages.
- An opening xip has no x transaction identifier or p prior-message field. Its
  own d SAID is the transaction identifier.
- Each subsequent exn carries the opener's SAID in x and its immediate prior
  message's SAID in p.
- Notification consumers must accept /xip/ipex/... for
  opening messages and /exn/ipex/... for subsequent messages.

*** Breaking for callers that catch builtin exceptions: malformed input to several parsers
now raises a keri.kering error (a KeriError) instead of a raw Python exception.
- Tholder: an invalid sith raises kering.ValidationError instead of ValueError,
  ZeroDivisionError, OverflowError or TypeError. Thresholds with more than Tholder.Limit
  clauses, weights per clause, or total weights, and JSON sith strings longer than
  Tholder.MaxSith, are now rejected.
- Pather.resolve: a missing key, traversal into a scalar, or a non-digit list index raises
  kering.InvalidValueError instead of KeyError or ValueError, and paths deeper than
  Pather.MaxDepth are rejected. KERIA's exchange indexer (src/keria/db/basing.py) catches
  KeyError around Pather.resolve to skip messages lacking an indexed field, and needs
  `except (KeyError, kering.InvalidValueError)` before it moves to this version.
- helping.b64ToInt and the Matter/Counter/Indexer/Texter/Labeler decode paths raise
  kering.ConversionError instead of KeyError, UnicodeDecodeError or binascii.Error.
- A truncated variable-size Matter primitive raises kering.ShortageError instead of
  ValueError, matching Indexer.
Code that catches ValueError or KeyError around these calls should catch the kering error
named above, or KeriError.

*** Kevery.fetchWitnessState and Kevery.fetchEstEvent read the last establishment event
of the current key state directly when sn lies between it and the latest event, instead of
walking back to it, so a receipt on an event at or after the last rotation no longer costs a
scan of every event since that rotation. Other sns still walk. When the event at sn is
missing from the store, fetchWitnessState now returns that establishment event's witness list
where the walk raised AttributeError.

*** Kever.update raises ValidationError for a rot or drt whose n or nt is missing or does not
parse, or whose nt cannot be met by its n, before the event is escrowed or logged. Previously
the event was logged as first seen and became the head of the KEL, and then InvalidCodeError,
ValidationError, ValueError or TypeError was raised, leaving the prior next key digests in
force. A store that logged such an event before this change still holds it at the head of the
KEL, with db.states at the prior event.

*** New Parser.parseOneBare: like parseOne, but raises errors to the caller instead of
logging them, for callers that are not internet-facing services and need to know why a
msg failed. Intake errors raised while extracting (ExtractionError, ValidationError) are
raised as ExtractionError with the original on the chain; any other extraction error
propagates unchanged; processing errors are raised as themselves. Which types reach a
caller is therefore part of its contract, so converting a raw raise on the extraction path
to an intake type changes what parseOneBare raises. Parser.parse and parseOne are
unchanged.

*** New keri.end.httpsigning: canonical RFC 9421 HTTP Message Signatures under the KERI
profile of RFC 9421, version 1.2.1, with RFC 9530 Content-Digest, beside a verifier for the
legacy KERI signed-header scheme of keri.end.ending so a server can accept both while
clients upgrade. keri.end.ending is unchanged.
- signRequest and signResponse sign; verifyRequest verifies either mode, verifyResponse
  verifies the response to a canonical request and refuses a legacy one as mode-mismatch,
  and both return a Verified; checkBody completes a verification made before the body was
  read (body=Deferred). Policy sets the verifier's minimum coverage, authorities and
  freshness, and refuses a configuration below the profile's floor with ValueError.
- A refusal raises a kering.HttpSigError, an AuthNError, whose .code is the profile's
  kebab-case refusal code, so a server that maps AuthNError to 401 needs no new except
  clause.
- The refusal classes are defined in keri.kering with keripy's other errors, and named
  HttpSig<Refusal>Error: HttpSigMissingSignatureError, HttpSigMissingSignatureInputError,
  HttpSigMalformedSignatureError, HttpSigMalformedSignatureInputError,
  HttpSigMalformedSignatureLabelError, HttpSigMissingSignatureLabelError,
  HttpSigMalformedSignatureValueError, HttpSigModeMismatchError,
  HttpSigDuplicateComponentError, HttpSigUnsupportedComponentError,
  HttpSigInsufficientCoverageError, HttpSigMalformedKeyError, HttpSigUnknownKeyError,
  HttpSigUnsupportedSignerError, HttpSigUnsupportedAlgorithmError,
  HttpSigMissingComponentError, HttpSigSignatureMismatchError, HttpSigSignatureStaleError,
  HttpSigSignatureExpiredError, HttpSigMalformedDigestError, HttpSigDigestMismatchError,
  HttpSigUncoveredBodyError and HttpSigUnauthenticatedError. keri.end.httpsigning
  imports them, so httpsigning.HttpSigUnknownKeyError and kering.HttpSigUnknownKeyError
  are the same class. Earlier drafts of this module named them without the HttpSig
  prefix and Error suffix (MissingSignature, UnknownKey, ...) and defined them in
  keri.end.httpsigning; those names are gone, with no aliases.
- A signer's own failure (an unsupported or absent component, a hab without a single
  effective signer, a key that is not Ed25519) is a ValueError naming the code, with the
  HttpSigError as its cause. Only the two signer refusals the profile names,
  uncovered-body and insufficient-coverage, are raised as HttpSigError.
- KeverResolver resolves a keyid against kevers. Canonical mode verifies with the key
  state's single effective signer (effectiveVerfer). Legacy mode accepts a signature that
  verifies under any current key that alone satisfies the signing threshold, so '1' over
  two keys verifies from either key, and refuses a key state with no such key, such as a
  2-of-3 group, as unsupported-signer.
  KeverResolver.legacy returns that list, and verifyLegacy takes verfers to try.
- A B keyid's key is its prefix, and no resolver is consulted for it; another
  non-transferable keyid is unsupported-algorithm. A B keyid, a resolved key, or a
  verifyResponse expected keyid whose key is not a point of Ed25519's prime-order
  subgroup is refused (malformed-key, or ValueError for the caller's expected keyid).
- @authority drops only the default port of the scheme the request was sent with:
  signatureBase, signRequest and verifyRequest take scheme, and Requestage carries it.
  With no scheme, as for a verifier with only Host, no port is removed.
- now is floored to whole seconds; one that is not a finite int or float, or is a bool,
  is a TypeError or ValueError. Byte Sequences without '=' padding are accepted in
  Signature and Content-Digest.


## 2.0.0-dev6

*** kli witness start now logs startup/runtime failures at CRITICAL (with traceback) so
they are visible even at the default --loglevel, and closes the Habery on failure so a
failed start leaves no stale LMDB lock. An encrypted keystore started with no passcode on
a non-TTY now fails fast with a logged AuthError instead of stalling on an interactive
getpass prompt. --loglevel is normalized so a lowercase level (e.g. debug) is honored.
See WebOfTrust/keripy#238.

*** kli witness start: --logfile is deprecated in favor of --logdir. The witness writes
its log file under the given directory; --logfile is retained as an alias whose directory
portion is used (it previously mis-set the log head directory to the file path itself).

*** peer.exchange has been replaced with a combination of either core.eventing.exchange
or peer.specialExhange. peer.specialExchange supports the embeds and diger parameters
and returns a tuple of (exn, atc) exn Serder instance and atc attachments bytearray.
Whereas eventing.exchange just returns the exchange Serder instance.


*** peer.exchanging.exchange  normalizing call signature with core.eventing.exchange
so that all KERI message function call signatures are aligned. currently
peer.exchanging.exchange uses a differe signature. So to better support v2 with
backwards compat for v1 want one exchange function.
parameters changes:  date -> stamp, recipient->receiver payload->attributes
No longer has embeds and diger this is for specialExchange
return type is no longer tuple just SerderKERI

*** peer.exchanging.specialExchange  now handles the special exchange with embeds
and or diger  use this for v1 compatibility with old exchange.


*** BaseHab and subclasses .incept alias for .make promoted to default and .make
is alias. Future deprecate .make

*** Kever .init and .update refactored signature to use delsner and delsger instead
of delnum (which was not per convention) and deldiger to better match new convention
for Number and Diger but name indicates sequence number and said diger

### Kevery.processEvent signature change
    delnum is now delsner  short for delegating sequence number
    deldiger is now delsger short for delegating said diger

### app.habbing.BaseHab.makeOwnEvent has been changed to .msgOwnEvent because
it better fits what is does is to messagize its own event.
.makeOwnEvent is now deprecated

### app.habbing.BaseHab.makeOwnInception has been change to .msgOwnInception
because it better fits what is does is to messagize its own inception event.
.makeOwnInception is now deprecated

### app.habbing.BaseHab.makeOtherEvent has been changed to .msgOtherEvent because
it better fits what is does is to messagize some other event.
.makeOtherEvent is now deprecated

### core.eventing.messagize call signature changes: piplined parameter is replaced
with framed and the default is framed=False. This is because the Parser meaning
of piplined has evolved whereas messagize no longer tracks that meansing so
framed is now the accurated parameter. Added other parameters to make it support
verison 2
BasHab methods that call messagize have pass through parameters with same semantics



### OnSuber and OnIoDupSuber remap of method names
change method names to shadow super class methods to avoid confusion and reduce
potential errors

### WASM Support.
Added keri.db.webdbing.py with support for IndexedDB in wasm pyodide pyscript.
as a plugin replacement for LMDB  (see keri.db.webdbing.WebDBer)

## 2.0.0-dev5
### Backwards breaking interface changes
Changes to call signatures that will break dependent libraries

#### keri.vdr subpackage
combined viring into eventing to remove hard circular import now that its a
subpackage using __init__.py
moved dataclasses to vdring as shared imports across vdr.
fixed circular imports with agenting and app subpackage using dynamic imports


#### keri.db.subing
SuberBase.getItemIter and subclasses is changed to .getTopItemIter this is to clearly indicate
that it iterates over the top branch given by keys and uses the topive parameter.

#### keri.db.koming
KomerBase.getItemIter and subclasses is changed to .getTopItemIter this is to clearly indicate
that it iterates over the top branch given by keys and uses the topive parameter.

#### keri.db.dbing
Changed LMDBer.delval to LMDBer.remval

#### keri.core.scheming.py
Replaced deprecated `jsonschema.RefResolver` with `referencing.Registry` in
`CacheResolver.resolver()`. The method now returns a `referencing.Registry`
instance instead of a `jsonschema.RefResolver` instance.
Requires `jsonschema >= 4.18.0` and the `referencing` package.
Users on older versions of `jsonschema` must upgrade.
`JSONSchema.verify_json()` now passes `registry=` instead of `resolver=` to
`jsonschema.validate()`.

#### keri.core.routing.py
Changed `Router.dispatch(self, serder, saider, ...)` to `dispatch(self, serder, diger, ...)`.
Changed `Router.processRouteNotFound(self, *, serder, saider, ...)` to `processRouteNotFound(self, *, serder, diger, ...)`.
Changed `Revery.processReply` local variable from `saider` to `diger`.

#### keri.core.eventing.py
Changed `Kevery.processReplyEndRole(self, *, serder, saider, ...)` to `processReplyEndRole(self, *, serder, diger, ...)`.
Changed `Kevery.processReplyLocScheme(self, *, serder, saider, ...)` to `processReplyLocScheme(self, *, serder, diger, ...)`.
Changed `Kevery.processReplyKeyStateNotice(self, *, serder, saider, ...)` to `processReplyKeyStateNotice(self, *, serder, diger, ...)`.
Renamed local `diger` to `ksr_diger` in `processReplyKeyStateNotice` to avoid shadowing the parameter.
Changed `Kevery.processReplyAddWatched(self, *, serder, saider, ...)` to `processReplyAddWatched(self, *, serder, diger, ...)`.

#### keri.app.oobiing.py
Changed `Oobiery.processReply(self, *, serder, saider, ...)` to `processReply(self, *, serder, diger, ...)`.

#### keri.vdr.eventing.py
Changed `Tvy.processReplyRegistryTxnState(self, *, serder, saider, ...)` to `processReplyRegistryTxnState(self, *, serder, diger, ...)`.
Changed `Tvy.processReplyCredentialTxnState(self, *, serder, saider, ...)` to `processReplyCredentialTxnState(self, *, serder, diger, ...)`.
Removed redundant `diger = saider` alias lines in both functions.

#### keri.db.escrowing.py
Changed `Broker.processEscrowState` dispatch call from `processReply(saider=diger, ...)` to `processReply(diger=diger, ...)`.

#### keri.app.grouping.py
Changed `complete(self, prefixer, seqner, saider=None)` to `complete(self, prefixer, number, diger=None)`.
Renamed `seqner` and `saider` parameter to `number` and `diger` to match the actual type (`Number`, `Diger`) being
passed. All callers functions in `test_grouping.py` are updated.
Fixed stale docstring in `complete()`: `saider (Saider)` → `diger (Diger)`.
Renamed `saiders`/`saider` → `digers`/`diger` local variables in `Counselor.get()` (meids sub-DB returns Diger instances).

## 2.0.0-dev5
### Backwards breaking interface changes
Changes to call signatures that will break dependent libraries

#### keri.app.delegating.py
Changed `start(self, ghab, prefixer, seqner, saider)` to `start(self, ghab, prefixer, number, diger)`.
Changed `startCounselor(self, hab, prefixer, seqner, saider)` to `startCounselor(self, hab, prefixer, number, diger)`.
Renamed `seqner` and `saider` parameter to `number` and `diger` to match the actual type (`Number`, `Diger`) being
passed. All callers for both functions in `test_grouping.py`, `confirm.py`, `incept.py`, `join.py`, `rotate.py` `credentialing.py` and `interact.py` updated.

## 2.0.0-dev5
### Backwards breaking interface changes
Changes to call signatures that will break dependent libraries

#### keri.app.delegating.py
Changed `complete(self, prefixer, seqner, diger=None)` to `complete(self, prefixer, number, diger=None)`.
Renamed `seqner` parameter to `number` to match the actual type (`Number`) being
passed. All callers in `rotate.py`, `incept.py`, and `grouping.py` updated.

## 2.0.0-dev5
### Backwards breaking interface changes
Changes to call signatures that will break dependent libraries

#### keri.core.eventing.Kevery.processEvent
Changed keyword parameter `delseqner` (Seqner) to `delnum` (Number) in the function
signature and all internal call sites. External callers that previously passed
`delseqner` must now pass `delnum` with a `Number` instance.


## 2.0.0-dev5
### Backwards breaking interface changes
Changes to call signatures that will break dependent libraries

#### keri.core.eventing.py
Changed `fetchTsgs(db, saider, snh)` to `fetchTsgs(db, diger, snh)`.
Renamed `saider` parameter to `diger` to match the actual type (`Diger`) being
passed. All callers in `routing.py`, `habbing.py`, and `escrowing.py` updated.


## 2.0.0-dev1
### Backwards breaking interface changes
Changes to call signatures that will break dependent libraries

#### keri.help.helping.py
Changed nonStringIterable() to isNonStringIterable()
Change nonStringSequence() to isNonStringSequence()
Added Metaclasses NonStringIterable and NonStringSequence

#### keri.core.coring.py
Changed Pather class to support both relative and aboslute paths
Now supports relative paths in Base64 using excape sequence.
More thorough checks for valid paths.
Supports both paths for pathed material and paths for routes and return routes
in KERI messages.
Init supports path as '/' delimited string that if otherwise the path parts
are Based64 will compacting encode as StrB64 variable length. If not will encode as
Bytes variable length.
No longer is Pather a subclass of Bexter so .bext is no longer a property
.path property returns a path string this is a breaking change
.parts property returns a list of path parts as either relative or absolute depending
on what the actual path expression
.rparts property returns a list of path parts as a relative path
On init relative (bool) False forces path to be absolute Relative True allows
relative path if expressed as relative.
On init pathive(bool) True forces B64 compliant path parts
raises exception if not. False allows non B64 path parts.

Changed Dicter Class. made randomNonce a statice method. ._randomNonce instead
of module method since only used inside Dicter
Changed init parameter sad to dicter since more accurate.

#### keri.core.serdering.SerderACDC
Changed .regi property to .regid  to avoid confusion with regd regk and other reg
and to avoid the confusion of i meaning a AID, whereas regid is a said
its an identifier for registry but not an aid.  Since regd is already
used to mean something else, we picked the regid which was not previously
used anywhere.

#### keri.core.streaming now keri.core.annotating
Due to circular imports moved Streamer class to keri.core.signing  and
renamed streaming.py and test_streaming.py to annotating.py and test_annotating
from keri.core import Streamer still works.

#### keri.core Tierage and Tiers
moved Tierage and Tiers defintions from keri.core.coring to keri.core.signing
where they more naturally belong (not used in coring)
from keri.core import Tiers still works
