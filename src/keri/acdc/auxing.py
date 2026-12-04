# -*- encoding: utf-8 -*-
"""Auxiliary IPEX messages for blindable state registries.

This module implements the message, validation, and runtime routing described
by Keripy discussion 1740. Key agreement and secret storage remain application
responsibilities. IPEX verifies the TEL/KEL evidence before signing Admit.

Applications retrieve missing KEL evidence and redeliver the signed message.
Only accepted auxiliary messages and their correlation are retained in memory.

Workflow:
    1. A builder creates a signed query and remembers it for reply matching.
    2. The receiving handler checks the Grant, message body, and sender signature.
    3. The peer replies; the receiving handler matches it to the query and vets
       any disclosed registry state blocks.
    4. IPEX uses the retained disclosures when it verifies the Grant or Admit.
"""

from collections import namedtuple
from collections.abc import Mapping

from .. import Kinds, Protocols, Vrsn_2_0
from ..core import Blinder, Matter, MtrDex, Number, Saider, query, reply
from ..help import helping
from ..kering import (ConfigurationError, Ilks, MissingChainError, MissingSenderKeyStateError,
                      MissingSignatureError, ValidationError)
from ..peer.exchanging import (ExchangeMessageTimeWindow, loadParsedNestedSubstreams,
                               serializeParsedSubstream, verifyAttachments)
from . import regeventing


DHKE_ROUTE = "/ipex/dhke"
UNBLIND_ROUTE = "/ipex/unblind"

PendingGrant = namedtuple("PendingGrant", "grant nests deadline")


def _vetSaid(said, error):
    """Require a complete qb64 SAID, using the caller's validation error text."""
    try:
        if Saider(qb64=said).qb64 == said:
            return
    except Exception as ex:
        raise ValidationError(error) from ex
    raise ValidationError(error)


def _grantXid(grant):
    """Return the exchange identifier used by a Grant's auxiliary messages.

    Parameters:
        grant (SerderKERI): Grant initiating or continuing an IPEX exchange.

    Returns:
        str: The Grant's SAID for an ``xip``, or its ``x`` field for an ``exn``.

    Raises:
        ValidationError: If the exchange identifier is missing or invalid.
    """
    xid = grant.said if grant.ilk == Ilks.xip else grant.ked.get("x", "")
    _vetSaid(xid, "Grant has an invalid exchange identifier")
    return xid


def clearAuxiliary(hby, grant):
    """Delete in-memory auxiliary state after an IPEX Grant closes.

    Parameters:
        hby (Habery): Local environment whose handler holds the auxiliary state,
            if auxiliary handling is enabled.
        grant (SerderKERI): Grant whose auxiliary rounds are complete.
    """
    handler = getattr(hby.kvy.queryHandler, "__self__", None)
    if isinstance(handler, AuxiliaryHandler):
        handler.clear(grant)


def _pendingGrantCanRespond(db, pending, now):
    """Check the proof deadline and whether the predecessor can still be answered."""
    if pending is None or now > pending.deadline:
        return False
    prior = pending.grant.ked.get("p")
    return not prior or db.erpy.get(keys=(prior,)) is None


def _grantContext(hby, grant):
    """Load the registry context authorized by a live IPEX Grant.

    Parameters:
        hby (Habery): Local environment containing the authenticated Grant and its
            parsed nested artifacts.
        grant (Serder): Addressed IPEX Grant to use as protocol context.

    Returns:
        tuple: Grant exchange identifier, a mapping from registry SAID to the
            ACDCs disclosed for that registry, and the Grant's origin ACDC.

    Raises:
        ValidationError: If the Grant is malformed, unknown locally, already
            answered, or discloses no valid registry-backed ACDCs.
    """
    # Require an addressed IPEX Grant before trusting any of its context.
    if (grant.proto != Protocols.keri or grant.ilk not in (Ilks.xip, Ilks.exn)
            or grant.ked.get("r") != "/ipex/grant"
            or not grant.pre or not grant.ked.get("ri")):
        raise ValidationError("auxiliary messages require an addressed IPEX Grant")

    # A Grant awaiting registry proof may authorize the auxiliary exchange.
    stored = hby.db.exns.get(keys=(grant.said,))
    nests = None
    if stored is None and hby.db.epse.get(keys=(grant.said,)) is not None:
        handler = getattr(hby.kvy.queryHandler, "__self__", None)
        if isinstance(handler, AuxiliaryHandler):
            pending = handler.grants.get(grant.said)
            if _pendingGrantCanRespond(hby.db, pending, helping.nowUTC()):
                stored, nests = pending.grant, pending.nests
    if stored is None or stored.raw != grant.raw:
        raise ValidationError("auxiliary messages require a locally verified Grant context")
    if hby.db.erpy.get(keys=(grant.said,)) is not None:
        raise ValidationError("auxiliary messages require a live Grant")

    # Normalize the exchange identifier used to correlate every auxiliary message.
    xid = _grantXid(grant)

    # Discover the blindable registries from the validated disclosure plan.
    registries = {}
    nodes = {}
    if nests is None:
        nests = loadParsedNestedSubstreams(hby, grant.said)
    for nest in nests:
        acdc = nest["serder"] if isinstance(nest, Mapping) else nest.serder
        if acdc.proto != Protocols.acdc:
            continue
        if acdc.said in nodes:
            raise ValidationError(f"Grant contains duplicate ACDC {acdc.said}")
        nodes[acdc.said] = acdc
        if acdc.regid:
            _vetSaid(acdc.regid, f"Grant contains invalid registry {acdc.regid!r}")
            registries.setdefault(acdc.regid, []).append(acdc)

    if not registries:
        raise ValidationError("Grant contains no disclosed blindable registries")

    # Keep the disclosure graph's origin to distinguish issuance from presentation.
    attrs = grant.ked.get("a")
    origins = attrs.get("o") if isinstance(attrs, Mapping) else None
    if (not isinstance(origins, list) or len(origins) != 1
            or origins[0] not in nodes):
        raise ValidationError("Grant has no disclosed origin ACDC")
    return xid, registries, nodes[origins[0]]


def _publicKeys(publicKeys):
    """Validate and normalize a registry-to-DH-public-key field map.

    Parameters:
        publicKeys (Mapping): Registry SAIDs mapped to qb64 public-key strings
            or objects exposing a ``qb64`` property.

    Returns:
        dict: Registry SAIDs mapped to canonical qb64 public-key strings.

    Raises:
        ValidationError: If the map is empty, an identifier or key is invalid,
            a key type is unsupported, or a qb64 key value is reused across
            registries.
    """
    if not isinstance(publicKeys, Mapping) or not publicKeys:
        raise ValidationError("pk must be a non-empty field map")

    normalized = {}
    for regid, publicKey in publicKeys.items():
        _vetSaid(regid, f"invalid registry identifier {regid!r}")
        publicKey = getattr(publicKey, "qb64", publicKey)
        if not isinstance(publicKey, str):
            raise ValidationError(f"invalid DH public key for registry {regid}")

        try:
            key = Matter(qb64=publicKey)
        except Exception as ex:
            raise ValidationError(f"invalid DH public key for registry {regid}") from ex
        if key.qb64 != publicKey:
            raise ValidationError(f"non-canonical DH public key for registry {regid}")
        if key.code not in (MtrDex.Ed25519N, MtrDex.Ed25519, MtrDex.X25519):
            raise ValidationError(f"unsupported DH public key for registry {regid}")
        normalized[regid] = publicKey

    # Keep each registry on a distinct DH key agreement path.
    if len(set(normalized.values())) != len(normalized):
        raise ValidationError("each registry requires a distinct DH public key")
    return normalized


def _registryEvents(events, *, nests=None):
    """Normalize ordered registry-event selections to their event SAIDs.

    Parameters:
        events (Mapping): Registry SAIDs mapped to non-empty iterables of bup
            serders, digest objects, or qb64 event SAID strings.
        nests (list | None): When supplied, collect the bup serders as nested
            query records.

    Returns:
        dict: Registry SAIDs mapped to ordered lists of canonical event SAIDs.

    Raises:
        ValidationError: If the map, registry identifiers, event collections,
            or event SAIDs are invalid or contain duplicates.
    """
    if not isinstance(events, Mapping) or not events:
        raise ValidationError("re must be a non-empty field map")

    # Preserve event order while reducing objects to canonical event SAIDs.
    normalized = {}
    for regid, values in events.items():
        _vetSaid(regid, f"invalid registry identifier {regid!r}")

        if isinstance(values, (str, bytes, Mapping)):
            raise ValidationError(f"registry events for {regid} must be a non-empty list")
        try:
            values = list(values)
        except TypeError as ex:
            raise ValidationError(f"registry events for {regid} must be iterable") from ex
        if not values:
            raise ValidationError(f"registry events for {regid} must not be empty")

        saids = []
        for value in values:
            said = value.said if hasattr(value, "said") else getattr(value, "qb64", value)
            _vetSaid(said, f"invalid registry event SAID {said!r}")
            saids.append(said)
            if nests is not None:
                nests.append(dict(serder=value))
        if len(set(saids)) != len(saids):
            raise ValidationError(f"registry events for {regid} contain duplicates")
        normalized[regid] = saids

    return normalized


def _nestedEventSaids(nests):
    """Verify nested bup events and group their SAIDs by registry.

    Parameters:
        nests (Iterable | None): Parsed nested-substream records produced by
            the CESR parser.

    Returns:
        dict: Registry SAIDs mapped to ordered attached event SAIDs.

    Raises:
        ValidationError: If a nested item is not a valid, self-verifying bup.
    """
    events = {}
    for nest in nests or []:
        event = nest["serder"] if isinstance(nest, Mapping) else nest.serder
        if (getattr(event, "proto", None) != Protocols.acdc or event.ilk != Ilks.bup
                or not event.regid or not event.verify()):
            raise ValidationError("unblind query contains an invalid nested registry event")
        events.setdefault(event.regid, []).append(event.said)
    return events


def _vetUnblindReply(requested, returned, requestNests, proofs):
    """Verify one proof per selected event against its blinded commitment.

    This checks the reply's selection and BLIDs. IPEX checks the resulting
    registry state against accepted TEL and KEL evidence before Admit.

    Parameters:
        requested (Mapping): Registry SAIDs mapped to ordered event SAIDs
            from the validated query.
        returned (Mapping): Registry SAIDs mapped to ordered subsets of the
            requested event SAIDs.
        requestNests (Iterable): Parsed bup events attached to the query.
        proofs (list[Blinder]): Disclosures supplied with the reply.

    Raises:
        ValidationError: If the reply changes the selection order, selects
            an unrequested event, or lacks a unique valid proof for each event.
    """
    # A reply can omit requested events, but cannot add or reorder them.
    selected = []
    for regid, saids in returned.items():
        selection = set(saids)
        if regid not in requested or not selection.issubset(requested[regid]):
            raise ValidationError("unblind reply contains an unrequested event")
        if [said for said in requested[regid] if said in selection] != saids:
            raise ValidationError("unblind reply reorders requested events")
        selected.extend(saids)

    if len(proofs) != len(selected):
        raise ValidationError("unblind reply must disclose exactly one block per event")
    byBlid = {proof.said: proof for proof in proofs}
    if len(byBlid) != len(proofs):
        raise ValidationError("unblind reply contains duplicate state disclosures")

    # Every selected event must have one disclosure for its committed BLID.
    events = {}
    for nest in requestNests:
        event = nest["serder"] if isinstance(nest, Mapping) else nest.serder
        events[event.said] = event.sad["b"]
    for said in selected:
        blid = events[said]
        proof = byBlid.pop(blid, None)
        if proof is None:
            raise ValidationError(f"unblind reply has no unique disclosure for event {said}")
        regeventing.vetBlind(proof, blid=blid)


def _makeMessage(hab, route, payload, ilk, *, dt=None, kind=None, gvrsn=None,
                 bonds=None, nests=None):
    """Sign an auxiliary message and retain outgoing queries for correlation.

    Parameters:
        hab (BaseHab): Habitat sending and signing the message.
        route (str): Auxiliary protocol route.
        payload (Mapping): Route-specific query or reply data.
        ilk (str): ``qry`` or ``rpy`` message ilk.
        dt (str | None): RFC-3339 message timestamp, defaulting to now.
        kind (str | None): Serialization kind, defaulting to the Habitat's
            current event kind.
        gvrsn (Versionage | None): CESR attachment grammar version, defaulting
            to v2.0.
        bonds (list | None): Typed blind-state structures to attach.
        nests (list | None): Parsed nested events to serialize and attach.

    Returns:
        tuple[SerderKERI, bytearray]: Message serder and its CESR attachments.

    Raises:
        ValidationError: If the kind or ilk is unsupported, or a query cannot
            open an auxiliary round.
    """
    gvrsn = gvrsn if gvrsn is not None else Vrsn_2_0
    kind = kind if kind is not None else hab.kever.serder.kind
    if kind == Kinds.cesr:
        raise ValidationError("registry-keyed auxiliary maps do not support native CESR bodies")

    kwa = dict(pre=hab.pre,
               route=route,
               stamp=dt,
               pvrsn=Vrsn_2_0,
               gvrsn=gvrsn,
               kind=kind)

    if ilk == Ilks.qry:
        serder = query(replyRoute=route, query=payload, **kwa)
    elif ilk == Ilks.rpy:
        serder = reply(data=payload, **kwa)
    else:
        raise ValidationError(f"unsupported auxiliary message type {ilk}")

    streams = [serializeParsedSubstream(nest, gvrsn=Vrsn_2_0) for nest in nests or ()]
    stream = bytearray(hab.endorse(serder, framed=False,
                                   gvrsn=gvrsn, bonds=bonds, nests=streams))
    del stream[:serder.size]
    if ilk == Ilks.qry:
        handler = getattr(hab.kvy.queryHandler, "__self__", None)
        if not isinstance(handler, AuxiliaryHandler):
            raise ValidationError(
                "IPEX auxiliary handlers must be loaded before creating a query")
        handler._storeRequest(serder, nests=nests)
    return serder, stream


def _vetDhkeGrant(grant, registries, origin, selected):
    """Require DHKE to cover every registry in the direct issuance DAG.

    Parameters:
        grant (Serder): IPEX Grant defining the Issuer and Issuee.
        registries (Mapping): Registry SAIDs mapped to disclosed ACDCs.
        origin (SerderACDC): Origin of the Grant's accepted disclosure DAG.
        selected (Mapping): Registry SAIDs selected for this DHKE message.

    Raises:
        ValidationError: If a selected registry is outside the Grant, belongs
            to a carried credential, the Grant is not direct issuance, or an
            issued registry is omitted.
    """

    issuee = grant.ked["ri"]
    if origin.israid != grant.pre or origin.iseaid != issuee:
        raise ValidationError("DHKE requires a direct issuance Grant")

    # Select only nodes issued by this Grant's Issuer to this Issuee.
    issued = {
        regid for regid, acdcs in registries.items()
        if any(acdc.israid == grant.pre and acdc.iseaid == issuee for acdc in acdcs)
    }
    selected = selected.keys()
    if selected - issued:
        raise ValidationError(
            "DHKE includes a registry outside the direct issuance DAG")
    if issued - selected:
        raise ValidationError(
            "DHKE must include every registry in the direct issuance DAG")


def _vetPayload(serder, grant, context):
    """Validate message shape and participant roles and return its normalized registry map

    Parameters:
        serder (SerderKERI): Auxiliary query or reply to validate.
        grant (SerderKERI): Grant defining the participants.
        context (tuple): Exchange SAID, disclosed registries, and origin ACDC
            from the locally verified Grant.
    """
    xid, registries, origin = context
    route = serder.ked.get("r")
    if (serder.proto != Protocols.keri or serder.pvrsn.major != 2
            or serder.ilk not in (Ilks.qry, Ilks.rpy)
            or route not in (DHKE_ROUTE, UNBLIND_ROUTE)):
        raise ValidationError("unsupported IPEX auxiliary message")
    isQuery = serder.ilk == Ilks.qry
    if isQuery and serder.ked.get("rr") != route:
        raise ValidationError("invalid auxiliary query routing")

    dhke = route == DHKE_ROUTE
    field = "pk" if dhke else "re"
    payload = serder.ked.get("q" if isQuery else "a")
    if not isinstance(payload, Mapping) or set(payload) != {"x", field}:
        raise ValidationError(f"invalid {route} payload fields")
    if payload["x"] != xid:
        raise ValidationError("auxiliary message references the wrong IPEX exchange")

    if dhke:
        expected = grant.pre if isQuery else grant.ked["ri"]
        values = _publicKeys(payload[field])
        _vetDhkeGrant(grant, registries, origin, values)
    else:
        expected = grant.ked["ri"] if isQuery else grant.pre
        values = _registryEvents(payload[field])
        if not set(values).issubset(registries):
            raise ValidationError("unblind message names a registry outside the Grant")

    if serder.pre != expected:
        raise ValidationError("auxiliary message sender has the wrong IPEX role")
    return values


def vetAuxiliary(hby, serder, grant, request=None, *, nests=None,
                 bsqs=None, bsss=None, requestNests=None, proofs=None):
    """Validate auxiliary payloads and attachments against a live IPEX Grant.

    The receiver verifies signatures separately and uses its TEL and KEL
    evidence to verify registry state before Admit.

    Parameters:
        hby (Habery): Local environment containing the Grant.
        serder (SerderKERI): Auxiliary query or reply to validate.
        grant (SerderKERI): Live IPEX Grant authorizing the exchange.
        request (SerderKERI | None): Original query when ``serder`` is a reply.
        nests (Iterable | None): Parsed nested bup events on ``serder``.
        bsqs (Iterable | None): Parsed ``BlindState`` groups on ``serder``.
        bsss (Iterable | None): Parsed ``BoundState`` groups on ``serder``.
        requestNests (Iterable | None): Parsed bup events from the original query.
        proofs (list[Blinder] | None): Decoded proofs in place of bsqs and bsss.

    Returns:
        dict: Registry SAIDs mapped to public keys or ordered event SAIDs.

    Raises:
        ValidationError: If the Grant, message, or attachments are invalid.
    """
    # First establish the live Grant and check the message's route, sender role,
    # exchange identifier, and registry-keyed body.
    context = _grantContext(hby, grant)
    registryMap = _vetPayload(serder, grant, context)
    route = serder.ked["r"]
    if proofs is not None and (bsqs or bsss):
        raise ValidationError("supply either parsed or decoded state disclosures")

    # A query opens the round. DHKE has no registry attachments; unblind binds
    # each requested event SAID to the event nested in the signed query.
    if serder.ilk == Ilks.qry:
        if request is not None:
            raise ValidationError("invalid auxiliary query routing")
        if route == DHKE_ROUTE:
            if nests or bsqs or bsss or proofs:
                raise ValidationError("DHKE messages do not accept registry disclosures")
        else:
            if bsqs or bsss or proofs:
                raise ValidationError("unblind queries attach events, not state disclosures")
            if _nestedEventSaids(nests) != registryMap:
                raise ValidationError("unblind query attachments do not match the requested events")
        return registryMap

    # A reply must answer a query on this route and within the same Grant.
    if request is None or request.ilk != Ilks.qry:
        raise ValidationError("auxiliary replies require their query")
    if request.ked.get("r") != route:
        raise ValidationError("auxiliary reply route does not match its query")
    queryMap = _vetPayload(request, grant, context)
    requestNests = tuple(requestNests or ())

    if route == DHKE_ROUTE:
        if nests or requestNests or bsqs or bsss or proofs:
            raise ValidationError("DHKE messages do not accept registry disclosures")
        if registryMap.keys() != queryMap.keys():
            raise ValidationError("DHKE reply does not match the requested registries")
        if any(key == queryMap[regid] for regid, key in registryMap.items()):
            raise ValidationError("DHKE reply must use the Issuee's public keys")
        return registryMap

    # An unblind reply selects an ordered subset of the requested events and
    # supplies one matching disclosure per selected event.
    if nests:
        raise ValidationError("unblind replies attach state disclosures, not registry events")
    if _nestedEventSaids(requestNests) != queryMap:
        raise ValidationError("unblind query attachments do not match the requested events")
    if proofs is None:
        proofs = regeventing.loadBlindProofs(bsqs, bsss)
    _vetUnblindReply(queryMap, registryMap, requestNests, proofs)
    return registryMap


class AuxiliaryHandler:
    """Authenticate sidecar messages and correlate queries with replies in memory."""

    acceptsAttachments = True

    def __init__(self, hby):
        """Initialize the in-memory state for auxiliary IPEX exchanges.

        Parameters:
            hby (Habery): Local environment used to look up Grant context and
                sender key state.
        """
        self.hby = hby
        self.exc = None  # set by the IPEX route loader
        self.requests = {}
        self.replies = {}
        self.grants = {}  # authenticated Grants awaiting registry proofs
        self.grantProofTimeout = ExchangeMessageTimeWindow
        self.blinders = {}  # locally supplied proofs during a Grant retry

    def registerRoutes(self, kvy, rtr):
        """Register the DHKE and unblind routes on the receiving processors.

        Parameters:
            kvy (Kevery): Processor receiving auxiliary queries and tracking
                which routes bypass KRAM caches.
            rtr (Router): Router dispatching auxiliary replies.

        Raises:
            ConfigurationError: If another handler owns the query callback or
                either reply route.
        """
        if kvy.queryHandler not in (None, self.processQuery):
            raise ConfigurationError("another application query handler is already registered")

        routes = (DHKE_ROUTE, UNBLIND_ROUTE)
        registered = [rtr._find(route)[0] for route in routes]
        for route, existing in zip(routes, registered):
            if existing is not None and existing.resource is not self:
                raise ConfigurationError(f"another reply handler is already registered for {route}")

        for route, existing in zip(routes, registered):
            if existing is None:
                rtr.addRoute(route, self)
        kvy.queryHandler = self.processQuery
        kvy.ephemeralRoutes = tuple(dict.fromkeys((*kvy.ephemeralRoutes, *routes)))

    def issuerBlinders(self, grant, *, extra=(), store=None):
        """Collect supplemental state proofs for Grant or Admit verification.

        Proofs from an unblind reply, the current Grant retry, and the caller
        are combined by BLID. Later sources take precedence on a match.

        Parameters:
            grant (SerderKERI): Grant whose proofs to collect.
            extra (Iterable[Blinder]): Additional proofs supplied by the caller.
            store (RegistryStore | None): When provided, require the updates
                disclosed by the unblind reply to be in the accepted TEL.

        Returns:
            Iterable[Blinder]: One available disclosure per BLID.

        Raises:
            MissingChainError: If the supplied store lacks a disclosed update.
        """
        key = (_grantXid(grant), UNBLIND_ROUTE)
        reply = self.replies.get(key)

        if reply is not None and store is not None:
            disclosed = reply[0].ked["a"]["re"]
            _, nests = self.requests[key]
            # A reply may disclose only a subset of the queried updates.
            for nest in nests:
                event = nest["serder"] if isinstance(nest, Mapping) else nest.serder
                regid = event.regid
                if event.said not in disclosed.get(regid, ()):
                    continue
                sn = Number(numh=event.sad["n"]).num
                head = store.headEvent(regid)
                accepted = store.seqEvent(regid, sn) if head is not None else None
                if (accepted is None or accepted.said != event.said
                        or sn > Number(numh=head.sad["n"]).num):
                    raise MissingChainError(
                        f"missing local TEL update {event.said} at sequence {sn} for registry {regid}")

        proofs = {proof.said: proof for proof in reply[1]} if reply else {}
        proofs.update((proof.said, proof) for proof in self.blinders.get(grant.said, ()))
        proofs.update((proof.said, proof) for proof in extra)
        return proofs.values()

    def retryGrant(self, grant, *, blinders=()):
        """Retry a Grant after learning the proofs for its anchored state.

        For DHKE, the issuer and issuee can each supply locally unblinded
        blocks. Presentation replies already held by this handler are used
        automatically.

        Parameters:
            grant (SerderKERI): Authenticated Grant awaiting registry proof in
                the Exchanger's escrow.
            blinders (Iterable[Blinder]): Locally supplied proofs available
                only for this retry.

        Raises:
            ValidationError: If a supplied proof is invalid.
        """
        pending = self.grants.get(grant.said)
        if self.exc is None or pending is None:
            return

        if self.hby.db.epse.get(keys=(grant.said,)) is None:
            self.clear(pending.grant)
            return

        blinders = tuple(blinders)
        for proof in blinders:
            if not isinstance(proof, Blinder):
                raise ValidationError("Grant state proofs must be Blinder instances")
            regeventing.vetBlind(proof, blid=proof.said)

        self.blinders[grant.said] = blinders
        try:
            self.exc.processEscrowPartialSigned(said=grant.said)
        finally:
            self.blinders.pop(grant.said, None)

    def _storeRequest(self, request, nests=None):
        """Retain one outstanding query per exchange identifier and route.

        Parameters:
            request (SerderKERI): Validated auxiliary query to retain.
            nests (Iterable | None): Parsed nested events attached to the query.

        Returns:
            bool: True if the query was stored, False for a repeat delivery of
                the same outstanding query.

        Raises:
            ValidationError: If the exchange and route already have a
                different query or a reply.
        """
        key = (request.ked["q"]["x"], request.ked["r"])
        if key in self.replies:
            raise ValidationError("auxiliary exchange already has a reply")
        prior = self.requests.get(key)
        if prior is not None:
            if prior[0].raw != request.raw:
                raise ValidationError("auxiliary exchange already has another query")
            return False

        self.requests[key] = (request, list(nests or []))
        return True

    def resetRound(self, grant, route):
        """Clear one auxiliary round while preserving its live Grant context.

        The application coordinates the reset on both peers and excludes
        messages from the previous round. Replies are correlated by Grant
        exchange ID and route.

        Parameters:
            grant (SerderKERI): Live Grant associated with the round.
            route (str): DHKE or unblind route to reset.

        Raises:
            ValidationError: If the route is unsupported or the Grant is no
                longer valid for auxiliary messages.
        """
        if route not in (DHKE_ROUTE, UNBLIND_ROUTE):
            raise ValidationError("unsupported IPEX auxiliary route")
        xid, _, _ = _grantContext(self.hby, grant)
        key = (xid, route)
        self.requests.pop(key, None)
        self.replies.pop(key, None)

    def clear(self, grant):
        """Discard a Grant's pending context and both auxiliary rounds.

        Parameters:
            grant (SerderKERI): Grant whose requests and replies to discard.

        Raises:
            ValidationError: If the Grant's exchange identifier is invalid.
        """
        xid = _grantXid(grant)
        self.grants.pop(grant.said, None)
        for route in (DHKE_ROUTE, UNBLIND_ROUTE):
            key = (xid, route)
            self.requests.pop(key, None)
            self.replies.pop(key, None)

    def pruneGrants(self):
        """Clear auxiliary state for Grants no longer in the Exchanger's escrow."""
        for said, pending in list(self.grants.items()):
            if self.hby.db.epse.get(keys=(said,)) is None:
                self.clear(pending.grant)

    def _grantForXid(self, xid):
        """Find the live Grant in the exchange chain or pending proof state.

        Parameters:
            xid (str): qb64 SAID of the exchange inception.

        Returns:
            SerderKERI: The live Grant for the exchange.

        Raises:
            ValidationError: If the exchange lacks a unique live Grant.
        """
        _vetSaid(xid, "invalid auxiliary exchange identifier")
        db = self.hby.db
        said = xid
        seen = set()
        while said not in seen:
            seen.add(said)
            event = db.exns.get(keys=(said,))
            if event is None or _grantXid(event) != xid:
                break
            response = db.erpy.get(keys=(said,))
            if event.ked.get("r") == "/ipex/grant":
                if response is None:
                    return event
                raise ValidationError(f"auxiliary message requires a live Grant for exchange {xid}")
            if response is None:
                break
            said = response.qb64

        self.pruneGrants()
        now = helping.nowUTC()
        grants = [pending.grant for said, pending in self.grants.items()
                  if _grantXid(pending.grant) == xid
                  and _pendingGrantCanRespond(db, pending, now)
                  and db.erpy.get(keys=(said,)) is None]
        if len(grants) != 1:
            raise ValidationError(f"auxiliary message requires one live Grant for exchange {xid}")
        return grants[0]

    def _authenticate(self, serder, *, tsgs, cigars, cues):
        """Verify current sender signatures or cue the application for KEL evidence.

        Parameters:
            serder (SerderKERI): Auxiliary message signed by its declared sender.
            tsgs (list | None): Transferable signature groups with establishment
                event references.
            cigars (list[Cigar] | None): Non-transferable sender signatures.
            cues (Deck): Queue for a key-state cue naming the sender and the
                highest missing establishment sequence number.

        Raises:
            MissingSignatureError: If the signatures are invalid, belong to a
                different sender, or use a stale establishment event.
            MissingSenderKeyStateError: If the referenced sender KEL evidence
                is missing. The application can fetch it and redeliver.
        """
        sender = serder.pre
        if any(prefixer.qb64 != sender for prefixer, _, _, _ in tsgs or ()):
            raise MissingSignatureError("auxiliary message contains a foreign signature group")
        
        if any(cigar.verfer.qb64 != sender for cigar in cigars or ()):
            raise MissingSignatureError("auxiliary message contains a foreign signature")

        validTsgs, validCigars, _, invalid, missing = verifyAttachments(
            hby=self.hby, serder=serder, tsgs=tsgs, cigars=cigars)
        
        if invalid or not (validTsgs or validCigars or missing):
            raise MissingSignatureError(f"invalid sender signature on auxiliary message {serder.said}")
        
        kever = self.hby.db.kevers.get(sender) if tsgs else None
        if kever is not None and any(number.sn < kever.lastEst.s for _, number, _, _ in tsgs):
            raise MissingSignatureError("auxiliary message uses a stale establishment event")
        
        if missing:
            number = max((number for _, number in missing), key=lambda number: number.sn)
            cues.append(dict(kin="keystate", aid=sender, sn=number.sn))
            raise MissingSenderKeyStateError(f"Sender KEL unavailable for {sender} at sn={number.sn}")

    def processQuery(self, *, serder, route, tsgs=None,
                     cigars=None, nests=None, bsqs=None, bsss=None, cues=None, **kwa):
        """Authenticate an auxiliary query and retain it for a subsequent reply.

        Parameters:
            serder (SerderKERI): Incoming auxiliary query.
            route (str): DHKE or unblind route selected by Kevery.
            tsgs (list | None): Transferable signature groups.
            cigars (list[Cigar] | None): Non-transferable signatures.
            nests (Iterable | None): Parsed bup events on an unblind query.
            bsqs (Iterable | None): Parsed ``BlindState`` groups, rejected on queries.
            bsss (Iterable | None): Parsed ``BoundState`` groups, rejected on queries.
            cues (Deck | None): Queue for key-state and auxiliary acceptance cues,
                defaulting to the Habery's Kevery cues.
            **kwa (dict): Additional parser arguments.

        Returns:
            dict: Normalized registry-to-key or registry-to-event-SAID mapping.

        Raises:
            ValidationError: If the query, its Grant context, or its signatures
                are invalid, or the query conflicts with an existing round.
            MissingSenderKeyStateError: If the sender's establishment event
                is unavailable.
        """
        payload = serder.ked.get("q")
        if not isinstance(payload, Mapping) or not isinstance(payload.get("x"), str):
            raise ValidationError("auxiliary query has no valid exchange identifier")
        xid = payload["x"]
        grant = self._grantForXid(xid)
        registryMap = vetAuxiliary(self.hby, serder, grant,
                                   nests=nests, bsqs=bsqs, bsss=bsss)

        # Only authenticated queries enter the in-memory round.
        cues = self.hby.kvy.cues if cues is None else cues
        self._authenticate(serder, tsgs=tsgs, cigars=cigars, cues=cues)
        if self._storeRequest(serder, nests=nests):
            cues.append(dict(kin="auxiliary", r=f"/{serder.ilk}{route}",
                             d=serder.said, x=xid))
        return registryMap

    def processReply(self, *, serder, diger, route, cigars=None, tsgs=None,
                     nests=None, bsqs=None, bsss=None, cues=None, **kwa):
        """Authenticate a reply, match its pending query, and retain it in memory.

        Parameters:
            serder (SerderKERI): Incoming auxiliary reply.
            diger (Diger): Reply SAID supplied by Revery for route dispatch.
            route (str): DHKE or unblind route selected by the reply router.
            cigars (list[Cigar] | None): Non-transferable signatures.
            tsgs (list | None): Transferable signature groups.
            nests (Iterable | None): Parsed nested substreams, rejected on replies.
            bsqs (Iterable | None): Parsed ``BlindState`` groups for unblinding.
            bsss (Iterable | None): Parsed ``BoundState`` groups for unblinding.
            cues (Deck | None): Queue for key-state and auxiliary acceptance cues,
                defaulting to the Habery's Kevery cues.
            **kwa (dict): Additional reply router arguments.

        Returns:
            dict: Normalized registry-to-key or registry-to-event-SAID mapping.

        Raises:
            ValidationError: If the reply, its Grant context, or its signatures
                are invalid, or the exchange has no outstanding query to answer.
            MissingSenderKeyStateError: If the sender's establishment event
                is unavailable.
        """
        payload = serder.ked.get("a")
        if not isinstance(payload, Mapping) or not isinstance(payload.get("x"), str):
            raise ValidationError("auxiliary reply has no valid exchange identifier")

        xid = payload["x"]
        key = (xid, route)
        # Correlate the reply before decoding any state disclosures.
        if key in self.replies:
            raise ValidationError("auxiliary exchange already has a reply")
        pending = self.requests.get(key)
        if pending is None:
            raise ValidationError("auxiliary reply has no pending query")
        request, requestNests = pending

        grant = self._grantForXid(xid)
        cues = self.hby.kvy.cues if cues is None else cues
        self._authenticate(serder, tsgs=tsgs, cigars=cigars, cues=cues)
        proofs = None
        if route == UNBLIND_ROUTE:
            proofs = regeventing.loadBlindProofs(bsqs, bsss)
            bsqs = bsss = None
        registryMap = vetAuxiliary(
            self.hby, serder, grant, request,
            nests=nests, bsqs=bsqs, bsss=bsss, requestNests=requestNests, proofs=proofs)

        # Keep both sides of the ephemeral exchange available for DHKE or final
        # TEL verification.  Admit or Spurn clears them with the live Grant.
        self.replies[key] = (serder, proofs or [])
        cues.append(dict(kin="auxiliary", r=f"/{serder.ilk}{route}",
                         d=serder.said, x=xid))
        return registryMap


def loadAuxiliaryHandlers(hby):
    """Register IPEX auxiliary routes on the Habery's message processors.

    Parameters:
        hby (Habery): Local environment whose Kevery and reply router receive
            auxiliary messages.

    Returns:
        AuxiliaryHandler: The registered handler, reused on subsequent loads.

    Raises:
        ConfigurationError: If another handler owns the query callback or an
            auxiliary reply route.
    """
    existing = getattr(hby.kvy.queryHandler, "__self__", None)
    if isinstance(existing, AuxiliaryHandler):
        return existing

    handler = AuxiliaryHandler(hby=hby)
    handler.registerRoutes(hby.kvy, hby.rvy.rtr)
    return handler


def dhkeQuery(hab, grant, publicKeys, *, dt=None, kind=None, gvrsn=None):
    """Create the Issuer's signed ``/ipex/dhke`` query.

    The registered auxiliary handler retains the query to match its reply.

    Parameters:
        hab (BaseHab): Grant Issuer's signing Habitat.
        grant (SerderKERI): Live issuance Grant.
        publicKeys (Mapping): Every registry in the direct issuance DAG, each
            mapped to a distinct DH public key.
        dt (str | None): RFC-3339 message timestamp, defaulting to now.
        kind (str | None): Body serialization kind, defaulting to the Habitat's
            current event kind.
        gvrsn (Versionage | None): CESR attachment grammar version, defaulting
            to v2.0.

    Returns:
        tuple[SerderKERI, bytearray]: Query serder and signature attachments.

    Raises:
        ValidationError: If the Grant, sender, or key selection is invalid, or
            the registered handler cannot open the query's auxiliary round.
    """
    xid, registries, origin = _grantContext(hab, grant)
    if hab.pre != grant.pre:
        raise ValidationError("only the Grant Issuer may initiate DHKE")
    publicKeys = _publicKeys(publicKeys)
    _vetDhkeGrant(grant, registries, origin, publicKeys)
    return _makeMessage(
        hab, DHKE_ROUTE, dict(x=xid, pk=publicKeys), Ilks.qry,
        dt=dt, kind=kind, gvrsn=gvrsn)


def dhkeReply(hab, grant, request, publicKeys, *, dt=None, kind=None, gvrsn=None):
    """Create the Issuee's signed ``/ipex/dhke`` reply.

    Parameters:
        hab (BaseHab): Grant Issuee's signing Habitat.
        grant (SerderKERI): Live issuance Grant.
        request (SerderKERI): Valid Issuer DHKE query being answered.
        publicKeys (Mapping): Requested registries mapped to the Issuee's
            distinct DH public keys.
        dt (str | None): RFC-3339 message timestamp, defaulting to now.
        kind (str | None): Body serialization kind, defaulting to the Habitat's
            current event kind.
        gvrsn (Versionage | None): CESR attachment grammar version, defaulting
            to v2.0.

    Returns:
        tuple[SerderKERI, bytearray]: Reply serder and signature attachments.

    Raises:
        ValidationError: If the Grant, query, sender, or key selection is invalid.
    """

    if request.ked.get("r") != DHKE_ROUTE:
        raise ValidationError("DHKE reply requires a DHKE query")
    issuerKeys = vetAuxiliary(hby=hab, serder=request, grant=grant)

    if hab.pre != grant.ked["ri"]:
        raise ValidationError("only the Grant Issuee may reply to DHKE")

    publicKeys = _publicKeys(publicKeys)
    if publicKeys.keys() != issuerKeys.keys():
        raise ValidationError("DHKE reply does not match the requested registries")
    if any(key == issuerKeys[regid] for regid, key in publicKeys.items()):
        raise ValidationError("DHKE reply must use the Issuee's public keys")

    return _makeMessage(hab, DHKE_ROUTE,
                        dict(x=request.ked["q"]["x"], pk=publicKeys), Ilks.rpy,
                        dt=dt, kind=kind, gvrsn=gvrsn)


def unblindQuery(hab, grant, events, *, dt=None, kind=None, gvrsn=None):
    """Create the Disclosee's unblind query with requested bup events nested.

    The registered auxiliary handler retains the query and its nested events
    to verify the disclosures in the reply.

    Parameters:
        hab (BaseHab): Grant Disclosee's signing Habitat.
        grant (SerderKERI): Live Grant containing the relevant registries.
        events (Mapping): Grant registry SAIDs mapped to requested bup serders.
        dt (str | None): RFC-3339 message timestamp, defaulting to now.
        kind (str | None): Body serialization kind, defaulting to the Habitat's
            current event kind.
        gvrsn (Versionage | None): CESR attachment grammar version, defaulting
            to v2.0.

    Returns:
        tuple[SerderKERI, bytearray]: Query serder and attachments containing
            signatures and nested bup events.

    Raises:
        ValidationError: If the Grant, sender, or event selection is invalid, or
            the registered handler cannot open the query's auxiliary round.
    """
    xid, registries, _ = _grantContext(hab, grant)
    if hab.pre != grant.ked["ri"]:
        raise ValidationError("only the Grant Disclosee may request unblinding")

    nests = []
    requested = _registryEvents(events, nests=nests)
    if not set(requested).issubset(registries):
        raise ValidationError("unblind query names a registry outside the Grant")
    if _nestedEventSaids(nests) != requested:
        raise ValidationError("unblind query attachments do not match the requested events")

    return _makeMessage(
        hab, UNBLIND_ROUTE, dict(x=xid, re=requested), Ilks.qry,
        dt=dt, kind=kind, gvrsn=gvrsn, nests=nests)


def unblindReply(hab, grant, request, events, proofs, *, requestNests,
                 dt=None, kind=None, gvrsn=None):
    """Create the Discloser's reply with verified state blocks attached.

    The reply may select an ordered subset of the events in the query, but it
    must provide exactly one valid unblinding proof for every returned event.

    Parameters:
        hab (BaseHab): Grant Discloser's signing Habitat.
        grant (SerderKERI): Live Grant authorizing disclosure.
        request (SerderKERI): Valid unblind query being answered.
        events (Mapping): Registry SAIDs mapped to selected bup serders or SAIDs.
        proofs (Iterable[Blinder]): Disclosures for the returned events.
        requestNests (Iterable): Parsed nested bup events from ``request``.
        dt (str | None): RFC-3339 message timestamp, defaulting to now.
        kind (str | None): Body serialization kind, defaulting to the Habitat's
            current event kind.
        gvrsn (Versionage | None): CESR attachment grammar version, defaulting
            to v2.0.

    Returns:
        tuple[SerderKERI, bytearray]: Reply serder and attachments containing
            signatures and state disclosures.

    Raises:
        ValidationError: If the caller is not the Discloser, the request or
            event selection is invalid, or the proofs do not match the events.
    """
    if request.ked.get("r") != UNBLIND_ROUTE:
        raise ValidationError("unblind reply requires an unblind query")
    requestNests = tuple(requestNests or ())
    requested = vetAuxiliary(hby=hab, serder=request, grant=grant, nests=requestNests)
    if hab.pre != grant.pre:
        raise ValidationError("only the Grant Discloser may reply to unblinding")

    returned = _registryEvents(events)
    try:
        proofs = list(proofs)
    except TypeError as ex:
        raise ValidationError("unblind reply proofs must be iterable") from ex
    if any(not isinstance(proof, Blinder) for proof in proofs):
        raise ValidationError("unblind reply proofs must be Blinder instances")
    _vetUnblindReply(requested, returned, requestNests, proofs)
    return _makeMessage(hab, UNBLIND_ROUTE,
                        dict(x=request.ked["q"]["x"], re=returned), Ilks.rpy,
                        dt=dt, kind=kind, gvrsn=gvrsn,
                        bonds=[proof.data for proof in proofs])
