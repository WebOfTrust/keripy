# -*- encoding: utf-8 -*-
"""
keri.acdc.ipexing module

IPEx protocol service support (Issuance and Presentation Exchange)

"""

from collections import namedtuple
from collections.abc import Mapping
from copy import deepcopy
from datetime import timedelta

from hio.help import ogler

from .. import Kinds, Protocols
from . import auxing, chaining, regeventing
from .evaluating import (EdgeEvaluator, MissingEdgeNodeError, SchemaEvaluator,
                         verifyExpandedSection)
from ..kering import (Colds, DuplicitousRegistryError, Ilks,
                      InvalidCredentialStateError, KeriError,
                      MisanchorError, MisbindingError,
                      MissingAnchorError, MissingChainError, MissingSchemaError,
                      MissingSenderKeyStateError, MisdigestError, MisregistryError,
                      MissequenceError, RootSealError, UnverifiedBlindError,
                      ValidationError, Vrsn_2_0, sniff)
from ..core import (Aggor, Blinder, Compactor, Counter,
                    Codens, Diger, GenDex, Number, Pather, Prefixer, Parser,
                    Saider, Schemer, SealEvent, SealSource, Serdery, Texter, exchange,
                    exchept, messagize)
from ..help import helping
from ..peer.exchanging import (cloneMessage, loadParsedNestedSubstreams,
                               verifyAttachments)
from ..recording import ExchangeRegistryStateRecord

logger = ogler.getLogger()

Ipexage = namedtuple("Ipexage", "apply offer agree grant admit spurn")
Ipex = Ipexage(apply="apply", offer="offer", agree="agree",
               grant="grant", admit="admit", spurn="spurn")

PreviousRoutes = {
    Ipex.offer: (Ipex.apply,),
    Ipex.agree: (Ipex.offer,),
    Ipex.grant: (Ipex.apply, Ipex.agree),
    Ipex.admit: (Ipex.grant,),
    Ipex.spurn: (Ipex.apply, Ipex.offer, Ipex.agree, Ipex.grant),
}

FieldMapIlks = (None, Ilks.acm, Ilks.ace)
DisclosedNodeIlks = FieldMapIlks + (Ilks.act, Ilks.acg)
# Parsed attachment fields forbidden on proposed Apply and Offer ACDC nodes.
NodeAttachmentFields = ("sigers", "wigers", "cigars", "tsgs", "lsgs", "frcs",
                        "sscs", "ssts", "tdcs", "bsqs", "bsss", "tmqs",
                        "essrs", "ptds", "nests")


def _streamSerder(stream):
    """Extract the message serder from a bare or nested artifact stream.

    Parameters:
        stream (Serder | bytes | bytearray): Artifact body, artifact stream, or
            already-parsed serder-like object.

    Returns:
        Serder: Deserialized message serder for the provided artifact.
    """

    # if the input already looks like a serder with .said and .raw, just return it
    if hasattr(stream, "said") and hasattr(stream, "raw"):
        return stream

    # If the input has .raw, use that; otherwise treat the input itself as bytes
    ims = bytearray(stream.raw) if hasattr(stream, "raw") else bytearray(stream)

    # If the input is a nested stream, unwrap it to get the inner message for parsing
    if _isNestedStream(ims):
        ctr = Counter(qb64b=ims, version=Vrsn_2_0, strip=True)
        if ctr.name in (
            Codens.NonNativeBodyGroup,
            Codens.BigNonNativeBodyGroup,
        ):
            return Serdery(version=Vrsn_2_0).reap(ims=Texter(qb64b=ims, strip=True).raw,
                                                  genus=GenDex.KERI,
                                                  svrsn=Vrsn_2_0)
        if ims and sniff(ims) != Colds.msg:
            ctr = Counter(qb64b=ims, version=Vrsn_2_0, strip=True)
            if ctr.name in (
                Codens.NonNativeBodyGroup,
                Codens.BigNonNativeBodyGroup,
            ):
                return Serdery(version=Vrsn_2_0).reap(ims=Texter(qb64b=ims, strip=True).raw,
                                                      genus=GenDex.KERI,
                                                      svrsn=Vrsn_2_0)

    return Serdery(version=Vrsn_2_0).reap(ims=ims,
                                          genus=GenDex.KERI,
                                          svrsn=Vrsn_2_0)


def _isNestedStream(stream):
    """Determine whether a stream already uses a supported nested wrapper.

    Parameters:
        stream (Serder | bytes | bytearray): Candidate artifact stream to inspect.

    Returns:
        bool: True when the stream starts with a nested body wrapper supported
            by the V2 parser, False when it is a bare message body.

    Raises:
        ValueError: If the stream starts with an unsupported leading CESR frame
            that this implementation refuses to reinterpret as a bare artifact.
    """
    ims = bytearray(stream.raw) if hasattr(stream, "raw") else bytearray(stream)
    if not ims or sniff(ims) == Colds.msg:
        return False

    try:
        ctr = Counter(qb64b=ims, version=Vrsn_2_0)
    except Exception as ex:
        raise ValueError("unsupported leading frame for nested artifact stream") from ex

    if ctr.name in (
        Codens.BodyWithAttachmentGroup,
        Codens.BigBodyWithAttachmentGroup,
        Codens.NonNativeBodyGroup,
        Codens.BigNonNativeBodyGroup,
    ):
        return True

    raise ValueError(f"unsupported leading frame code for nested artifact stream: {ctr.name}")


def _normalizeNestedStream(stream):
    """Convert a carried artifact into a parser-friendly V2 nested substream.

    Parameters:
        stream (Serder | bytes | bytearray): Artifact body or artifact stream to
            carry inside an outer IPEX exchange.

    Returns:
        bytearray: V2 nested substream framed as a body-with-attachments group.
    """

    # Check if already a nested CESR substream, if so return as is
    if _isNestedStream(stream):
        return bytearray(stream.raw) if hasattr(stream, "raw") else bytearray(stream)

    # If not make the input into raw bytes
    raw = bytes(stream.raw) if hasattr(stream, "raw") else bytes(stream)

    # Parse the raw bytes into a Serder to get the body and attachments
    serder = _streamSerder(raw)

    body = raw[:serder.size]
    atc = raw[serder.size:]

    # Check if body is NOT CESR, if so wrap it in a NonNativeBodyGroup counter
    if serder.kind != Kinds.cesr:
        body = Counter.enclose(qb64=Texter(raw=body).qb64b,
                               code=Codens.NonNativeBodyGroup,
                               version=Vrsn_2_0)

    # Check if attachments are empty, if so create an empty AttachmentGroup counter
    nested = bytearray(body)
    if atc:
        nested.extend(atc)
    else:
        empty = Counter.enclose(qb64=b'',
                                code=Codens.ControllerIdxSigs,
                                version=Vrsn_2_0)
        nested.extend(Counter.enclose(qb64=empty,
                                      code=Codens.AttachmentGroup,
                                      version=Vrsn_2_0))

    # Return the body and attachments
    return Counter.enclose(qb64=nested,
                           code=Codens.BodyWithAttachmentGroup,
                           version=Vrsn_2_0)


def _normalizeNodeStream(stream, attachment=None, *, allowAttachments=True):
    """Normalize one disclosed ACDC node into a nested V2 substream.

    Parameters:
        stream (Serder | bytes | bytearray): ACDC body, body+attachments
            stream, or already-nested node stream.
        attachment (bytes | bytearray | None): Optional attachment section to
            pair with the ACDC body when ``stream`` is not already a stream
            carrying attachments.
        allowAttachments (bool): False rejects any attachment material carried
            by the normalized node.

    Returns:
        bytearray: Nested V2 body-with-attachments group for one ACDC node.
    """
    # Preserve a caller-supplied node substream when it is already framed the
    # way IPEX expects: one ACDC body plus that node's attachment section.
    if _isNestedStream(stream):
        serder = _streamSerder(stream)
        if serder.proto != Protocols.acdc or serder.ilk not in DisclosedNodeIlks:
            raise ValueError("IPEX node nests must carry disclosed ACDC nodes")
        if attachment:
            raise ValueError("cannot append attachment bytes to a pre-nested ACDC node")
        nested = bytearray(stream.raw) if hasattr(stream, "raw") else bytearray(stream)
    else:
        raw = bytes(stream.raw) if hasattr(stream, "raw") else bytes(stream)
        serder = _streamSerder(raw)
        if serder.proto != Protocols.acdc or serder.ilk not in DisclosedNodeIlks:
            raise ValueError("IPEX node nests must carry disclosed ACDC nodes")

        # Rebuild plain ACDC input into the same per-node framing so later proof
        # groups can live on the owning node without changing the outer layout.
        atc = raw[serder.size:] if attachment is None else bytes(attachment)
        nested = _normalizeNestedStream(raw[:serder.size] + atc)

    if not allowAttachments:
        # Parse only to inspect the CESR groups; do not process or store them.
        ims = bytearray(nested)
        parsed = Parser(version=Vrsn_2_0).parse(ims=ims,
                                                framed=True,
                                                processive=False)
        hasAttachments = False
        if len(parsed) == 1:
            node = parsed[0]
            parsedNode = node if isinstance(node, Mapping) else node.__dict__
            hasAttachments = any(parsedNode.get(field)
                                 for field in NodeAttachmentFields)
        if ims or len(parsed) != 1 or hasAttachments:
            raise ValueError("proposed ACDC nodes must not carry attachments")

    return nested


def _proposalNests(origin, artifacts, verb):
    """Prepare the ACDC origin and optional disclosed nodes for Apply or Offer."""
    nests = None
    if origin is not None:
        if isinstance(origin, str):
            try:
                Saider(qb64=origin)
            except Exception as ex:
                raise ValueError(f"{verb} origin must be a valid ACDC SAID") from ex
            if artifacts is not None:
                raise ValueError(f"a SAID-only {verb} origin cannot carry artifacts")
            said = origin
        else:
            originSerder = _streamSerder(origin)
            if originSerder.proto != Protocols.acdc or originSerder.ilk not in DisclosedNodeIlks:
                raise ValueError(f"{verb} origin must identify a disclosed ACDC node")
            if verb == Ipex.apply and originSerder.sad.get("u") != "":
                raise ValueError("apply origin must be an ACDC template with empty u")
            said = originSerder.said
    else:
        if artifacts:
            raise ValueError(f"{verb} artifacts require an origin")
        said = None

    if artifacts is not None:
        if not isinstance(artifacts, list):
            raise TypeError("artifacts must be a list when provided")
        if origin is not None:
            nests = [_normalizeNodeStream(origin, allowAttachments=False)]
            for artifact in artifacts:
                artifactSerder = _streamSerder(artifact)
                if (artifactSerder.proto != Protocols.acdc or
                        artifactSerder.ilk not in DisclosedNodeIlks):
                    raise ValueError(f"{verb} artifacts must identify disclosed ACDC nodes")
                if verb == Ipex.apply and artifactSerder.sad.get("u") != "":
                    raise ValueError("apply artifacts must be ACDC templates with empty u")
                nests.append(_normalizeNodeStream(artifact,
                                                  allowAttachments=False))

    return said, nests


def _validSingleDagList(value, itemtype):
    """Validate one of the single-item list fields used by single-DAG IPEX.

    Parameters:
        value: Candidate wire value for a single-DAG field such as ``o`` or
            ``ax``.
        itemtype (type): Required Python type for each outer-list entry.
    Returns:
        bool: True when ``value`` matches the current single-DAG wire shape,
            False otherwise.
    """

    # The single-DAG outer-wire contract for `o` and `ax` is a list that can
    # later grow for multi-DAG without changing field type.
    if not isinstance(value, list):
        return False

    # We currently only support one DAG (until Multi DAG), so exactly one entry is required.
    if len(value) != 1:
        return False

    # The inner item type differs by field:
    # - `o` carries one origin SAID string
    # - `ax` carries one boolean
    return all(isinstance(item, itemtype) for item in value)


def _validDisclosurePath(value):
    """Validate one DAG's disclose-path plan.

    Callers interpret an empty plan as inheriting the prior plan when one
    exists and requesting no disclosure otherwise. Within a plan entry, an
    empty field list requires only the selected node and schema and permits any
    valid compaction level. A sole empty-string path requests the whole selected
    ACDC. Any other field list requests the canonical disclosure closure for
    those relative paths.

    Parameters:
        value: Candidate disclose-path list for one DAG.

    Returns:
        bool: True when ``value`` is a list whose entries are disclosure-path
            triples of ``[schema SAID, DAG path, ACDC paths]`` for one DAG.
            The DAG path is either ``"/"`` for the root node or a canonical
            edge-to-node prefix that starts and ends with ``/`` and terminates
            at the far-node hop ``"_/"`` such as ``"/e/holder/_/"``.
    """
    if not isinstance(value, list):
        return False

    for item in value:
        if not isinstance(item, list) or len(item) != 3:
            return False

        schema, path, fields = item
        if not isinstance(schema, str):
            return False
        if not isinstance(path, str):
            return False
        if path == "/":
            pass
        else:
            # Non-root DAG prefixes must point at a far-node hop so later
            # field paths append cleanly beneath that disclosed node.
            if not (path.startswith("/") and path.endswith("/")):
                return False

            segments = path.strip("/").split("/")
            
            # Validation far node edge hop
            if (len(segments) < 3 or segments[0] != "e" or any(not segment for segment in segments)):
                return False
            if segments[-1] != "_":
                return False

        if not isinstance(fields, list):
            return False
        if fields == [""]:
            continue
        if any(not isinstance(field, str) or not field for field in fields):
            return False
        for field in fields:
            if field.startswith("/"):
                return False
            try:
                Pather(path=field, relative=True)
            except Exception:
                return False

    return True


def _sign(hab, serder, *, nests=None, anchor=False, endorsers=None,
          anchorers=None, gvrsn=None):
    """Authenticate and messagize an outer IPEX exchange with optional nests.

    Parameters:
        hab (Hab): Habitat used to sign the outer exchange.
        serder (Serder): Outer exchange serder to sign.
        nests (list[bytes | bytearray] | None): Optional nested substreams to
            append in the outer attachment section.
        anchor (bool): True creates a permitted KEL event sealing
            ``serder.said`` and attaches its source-seal couple instead of a
            redundant sender signature.
        endorsers (list[Hab] | None): Additional local habitats that sign the
            same outer exchange as non-sender endorsers (e.g. principal AIDs).
        anchorers (list[Hab] | None): Additional local transferable habitats
            whose KELs seal the same outer exchange.
        gvrsn (Versionage | None): Optional CESR genus version override for the
            attachment and nesting groups.

    Returns:
        bytearray: Full authenticated exchange stream including the outer message
            body, attachments, and any nested substreams.
    """
    gvrsn = gvrsn if gvrsn is not None else Vrsn_2_0
    nests = nests if nests else None

    # Copy caller lists before filtering or iterating them.
    endorsers = list(endorsers or [])
    anchorers = list(anchorers or [])

    # Collect sender and non-sender source references together.
    bonds = []

    # Validate every additional Grant authentication habitat.
    for endorser in endorsers + anchorers:

        # Local signing requires access to the same hab
        if endorser.db is not hab.db:
            raise ValueError(
                "additional authentication habitats must belong to the sender's Habery")

        # The sender is already authenticated separately
        if endorser.pre == hab.pre:
            raise ValueError(
                "sender must not be repeated as an additional endorser or anchorer")

    if anchor:
        # Only transferable identifiers can append the KEL event that carries the seal.
        if not hab.kever.prefixer.transferable:
            raise ValueError("anchored IPEX exchanges require a transferable sender")

        kwa = dict(data=[dict(d=serder.said)],
                   kind=hab.kever.serder.kind,
                   version=hab.kever.serder.pvrsn,
                   gvrsn=gvrsn)

        anc = None
        if hab.kever.estOnly:
            # Establishment Only KELs reject interactions, so advance key state with a rotation.
            anc = hab.rotate(**kwa)
        else:
            # Normal KELs use a cheaper interaction that leaves key state unchanged.
            anc = hab.interact(**kwa)

        aserder = _streamSerder(anc)

        # Add the seal to the exchange's source-seal list
        bonds.append(SealSource(s=aserder.snh, d=aserder.said))

    # Create one explicit source seal for each additional anchorer.
    for anchorer in anchorers:

        # Non-transferable AIDs cannot create KEL anchors.
        if not anchorer.kever.prefixer.transferable:
            raise ValueError("anchored IPEX endorsements require transferable AIDs")

        # Seal the immutable outer exchange SAID in the anchorer's KEL.
        kwa = dict(data=[dict(d=serder.said)],
                   kind=anchorer.kever.serder.kind,
                   version=anchorer.kever.serder.pvrsn,
                   gvrsn=gvrsn)

        # Respect Establishment Only KEL policy when creating the seal.
        anc = anchorer.rotate(**kwa) if anchorer.kever.estOnly else anchorer.interact(**kwa)

        # Parse the emitted KEL event for attachment coordinates.
        aserder = _streamSerder(anc)

        # Explicitly name the non-sender anchorer in a source triple.
        bonds.append(SealEvent(i=anchorer.pre, s=aserder.snh, d=aserder.said))

    # Collect transferable signature groups separately from cigars.
    tsgs = []
    cigars = []

    # A direct sender KEL anchor already authenticates the outer exchange. Sign only
    # when no sender anchor was created so the wire carries one sender factor.
    if not anchor:
        if hab.kever.prefixer.transferable:
            # Transferable senders produce indexed signatures.
            sigers = hab.sign(ser=serder.raw, indexed=True)

            # Bind those signatures to the sender's latest establishment event.
            tsgs.append((hab.kever.prefixer,
                         Number(sn=hab.kever.lastEst.s),
                         Diger(qb64=hab.kever.lastEst.d),
                         sigers))
        else:
            # Non-transferable senders authenticate with cigars.
            cigars.extend(hab.sign(ser=serder.raw, indexed=False))

    # Add each requested non-sender signature endorsement.
    for endorser in endorsers:

        # Transferable endorsers identify their current establishment state.
        if endorser.kever.prefixer.transferable:
            tsgs.append((endorser.kever.prefixer,
                         Number(sn=endorser.kever.lastEst.s),
                         Diger(qb64=endorser.kever.lastEst.d),
                         endorser.sign(ser=serder.raw, indexed=True)))
        else:
            # Non-transferable endorsers contribute unindexed signatures.
            cigars.extend(endorser.sign(ser=serder.raw, indexed=False))

    # Serialize the exchange with all selected authentication factors and nests.
    return messagize(serder=serder,
                     tsgs=tsgs or None,
                     cigars=cigars or None,
                     bonds=bonds or None,
                     nests=nests,
                     framed=False,
                     gvrsn=gvrsn)


class MissingIssuerRegistryProofError(MissingChainError):
    """An authenticated Grant can obtain its missing proof through IPEX."""


class IpexHandler:
    """Verify and handle a linear V2 IPEX ``xip``/``exn`` workflow."""

    # Receive validated sender source couples from Exchanger.
    acceptsSscs = True
    # Receive route-filtered non-sender evidence from Exchanger.
    acceptsEvidence = True

    # No registry-state policy lives here. A registry's transaction state is "a
    # string from a small finite set of strings" defined *per registry* (ACDC spec,
    # the TEL Transaction state, `ts` field), and whether a given state makes an ACDC
    # acceptable is the EGF's rule, not the protocol's: "Typically, in a given EGF
    # ... all links ... MUST be valid" (Edge Section, provenance chains). So this
    # handler authenticates each registry proof, records the state it carries in
    # `Baser.exrs`, and leaves judging it to an application or EGF evaluator -- the
    # same split the v1 path keeps, where `IpexHandler.verify` checks sequencing
    # and the `Verifier` decides chain validity.

    # The m-ary Operator reducers this handler applies to an Edge-group. Named here
    # rather than reached for inline because ACDC assigns "the actual logic for
    # interpreting the validity of a set of chained or treed ACDCs" to the EGF (ACDC
    # spec, Edge Section > Edge-group > Operator, `o` field); the Kleene lattice in
    # acdc.chaining is keripy's default answer to that deferral, not something the
    # protocol imposes, so a profile overrides this attribute rather than forking the
    # handler.
    MAryReducers = chaining.MAryReducers

    def __init__(self, resource, hby, notifier, rgy=None):
        """Create a handler for one IPEX route.

        Parameters:
            resource (str): Route string handled by this instance.
            hby (Habery): Habitat environment and backing database.
            notifier: Notifier-like object with an ``add`` method.
            rgy (Regery | None): Optional local registry manager used when a
                disclosed node's ``rd`` requires verifier-side issuer-auth checks.

        Returns:
            None
        """
        self.resource = resource
        self.hby = hby
        self.notifier = notifier
        self.rgy = rgy
        self.auxiliary = None
        self.schemaEvaluator = SchemaEvaluator(hby.db)
        self.edgeEvaluator = EdgeEvaluator(
            schemaEvaluator=self.schemaEvaluator,
            verifyNode=self._verifyIssuerAuthNode,
            isDelegated=hby.kvy.isDelegated,
            reducers=self.MAryReducers,
        )
        # Only Grant treats unresolved non-sender evidence as optional. Other
        # IPEX verbs continue rejecting foreign evidence before persistence.
        # Store this policy per route-specific handler instance.
        self.acceptsMissingEvidence = resource == "/ipex/grant"

    def verify(self, serder, attachments=None, nests=None, sscs=None,
               evidence=None):
        """Validate the verb, prior link, and single-response rule.

        Parameters:
            serder (Serder): Incoming IPEX exchange message.
            attachments (list | None): Parsed attachment payloads, unused in the
                current linear workflow validation.
            nests (list | None): Parsed V2 nested artifacts. In the current
                single-DAG workflow ``apply`` and ``offer`` may carry an ACDC
                DAG subset, and ``grant`` may carry the final disclosed DAG.
            sscs (list | None): Sender source-seal couples retained after KRAM.
            evidence (tuple | None): Post-KRAM signature groups, cigars, and
                source-seal triples accepted for route validation.

        Returns:
            bool: True when the message is valid for the linear IPEX workflow,
                False otherwise.

        Raises:
            MissingChainError: When a disclosed ACDC's issuer-auth proof needs
                evidence that is not yet available locally and the exchange
                should be retried from escrow later.
            MissingSchemaError: When a disclosed ACDC names a schema that is not
                yet available locally and the exchange should be retried later.
            MissingSenderKeyStateError: When a required sender anchor refers
                to KEL evidence that is not yet available locally.
        """
        nests = nests if nests is not None else []
        sscs = sscs if sscs is not None else []

        # Normalize absent supplemental evidence to an empty accepted set.
        evidence = evidence if evidence is not None else ([], [], [])
        q = serder.ked.get("q")
        attrs = serder.ked["a"]
        dig = serder.ked.get("p", "")

        route = serder.ked["r"]
        parts = route.split("/")
        if len(parts) != 3 or parts[:2] != ["", "ipex"]:
            return False

        verb = parts[2]
        if verb not in (Ipex.apply, *PreviousRoutes.keys()):
            return False

        # Stage 1: every inbound IPEX message must at least carry an attrs map
        # with a human message and a query/modifier map. `ax` is the only shared
        # optional list field.
        if not isinstance(attrs, dict) or "m" not in attrs or not isinstance(q, dict):
            return False
        if "ax" in attrs and not _validSingleDagList(attrs["ax"], bool):
            return False

        # Stage 2: disclosure messages carry one disclose-path list per DAG.
        # An empty plan inherits from a prior message and means no disclosure
        # when the message opens a thread.
        if verb in (Ipex.apply, Ipex.offer, Ipex.agree, Ipex.grant):
            if ("dp" not in q
                    or not _validSingleDagList(q["dp"], list)
                    or not _validDisclosurePath(q["dp"][0])):
                return False

        # Agree changes no disclosure terms; its empty plan always means ditto.
        if verb == Ipex.agree and q["dp"][0]:
            return False

        if verb in (Ipex.apply, Ipex.offer):
            if "o" in attrs:
                if not _validSingleDagList(attrs["o"], str):
                    return False
                try:
                    Saider(qb64=attrs["o"][0])
                except Exception:
                    return False
            elif nests:
                return False
        # Only Grant may carry other nested ACDC disclosures.
        elif verb != Ipex.grant and nests:
            return False

        # Stage 3: opener flows validate directly from the message itself,
        # while replies must first resolve and validate their prior exchange.
        pserder = None
        if not dig:
            # Apply always opens a thread; Offer and Grant may also open one.
            if (serder.ilk != Ilks.xip
                    or verb not in (Ipex.apply, Ipex.offer, Ipex.grant)
                    or not serder.ked.get("ri", "")):
                return False
        elif serder.ilk != Ilks.exn or verb == Ipex.apply:
            return False
        else:
            # Retrieve prior serder
            pserder = self._verifyReplyChain(verb=verb, serder=serder, dig=dig)
            if pserder is None:
                return False

        # Stage 4: enforce the anchoring negotiation and verify direct sender
        # KEL anchors on the messages that make the binding commitments.
        messageAx = attrs.get("ax", [False])
        messageRequiresAnchor = messageAx[0] is True
        priorRequiresAnchor = False
        if pserder is not None:
            priorAx = pserder.ked.get("a", {}).get("ax", [False])
            priorRequiresAnchor = priorAx[0] is True

            if verb in (Ipex.agree, Ipex.grant, Ipex.admit):
                # Binding replies must exactly preserve the negotiated state.
                if messageRequiresAnchor != priorRequiresAnchor:
                    return False
            elif verb == Ipex.offer:
                # An offer may initiate anchoring, but may not drop it.
                if priorRequiresAnchor and not messageRequiresAnchor:
                    return False

        # Inherit anchoring when either the message or its prior requires it.
        requiresAnchor = messageRequiresAnchor or priorRequiresAnchor

        # Agree and Admit satisfy anchoring directly through their sender.
        if verb in (Ipex.agree, Ipex.admit) and requiresAnchor:
            # Anchored replies must carry a validated sender source couple.
            if not sscs:
                return False
            # Verify the newest supplied sender source reference.
            if not self._verifySourceAnchor(serder=serder,
                                            aid=serder.pre,
                                            number=sscs[-1][0],
                                            diger=sscs[-1][1]):
                return False

        # Stage 5: validate a proposed ACDC subgraph carried by Apply or Offer.
        if verb in (Ipex.apply, Ipex.offer) and nests:
            walked = self._walkGraph(origin=attrs["o"][0], nests=nests, closed=False)
            if walked is None:
                return False

            proposedNodes, proposedOrder = walked
            # Keep issuer proofs on the later Grant.
            for said in proposedOrder:
                node = proposedNodes[said]
                parsed = node if isinstance(node, Mapping) else node.__dict__
                if verb == Ipex.apply and parsed["serder"].sad.get("u") != "":
                    return False
                if any(parsed.get(field) for field in NodeAttachmentFields):
                    return False

            if not self._verifyNodeSchemas(nodes=proposedNodes, order=proposedOrder):
                return False

            if verb == Ipex.apply:
                # Match each carried template node to its requested DAG path.
                plan = q["dp"][0]
                if not plan:
                    return False
                selected = []
                for schema, prefix, _ in plan:
                    resolved = self._disclosedNodeAtPath(
                        origin=attrs["o"][0], nodes=proposedNodes, prefix=prefix)
                    if resolved is None:
                        return False
                    said, nserder = resolved
                    if nserder is None:
                        # A valid edge may name a child omitted from the template.
                        continue
                    nodeSchema = nserder.schema
                    if isinstance(nodeSchema, Mapping):
                        nodeSchema = nodeSchema.get("$id")
                    if nodeSchema != schema:
                        return False
                    selected.append(said)
                if selected != proposedOrder:
                    return False

        # If the message is a Grant, resolve dp if it is empty or not
        elif verb == Ipex.grant:
            plan = self._resolveDisclosurePlan(serder)
            if plan is None:
                return False

            # A Grant may repeat but may not renegotiate an accepted prior plan.
            if pserder is not None:
                priorPlan = self._resolveDisclosurePlan(pserder)
                if priorPlan is None or plan != priorPlan:
                    return False

            origins = attrs.get("o")

            # If dp is empty
            if not plan:
                # With nothing to disclose, both the origin and body are empty.
                if origins != [] or nests:
                    return False

                # With no credential AID, only the sender can satisfy Grant ax.
                if requiresAnchor:
                    if not sscs or not self._verifySourceAnchor(
                            serder=serder,
                            aid=serder.pre,
                            number=sscs[-1][0],
                            diger=sscs[-1][1]):
                        return False
            else:
                # A non-empty dp requires one disclosed origin DAG.
                if not _validSingleDagList(origins, str) or not nests:
                    return False
                try:
                    Saider(qb64=origins[0])
                except Exception:
                    return False

                walked = self._walkGraph(origin=origins[0], nests=nests, closed=False)
                if walked is None:
                    return False
                grantNodes, grantOrder = walked

                # A Grant may not replay field-map metadata as the credential.
                for grantNode in grantNodes.values():
                    grantSerder = (grantNode["serder"] if isinstance(grantNode, dict)
                                   else grantNode.serder)
                    if (grantSerder.ilk in FieldMapIlks
                            and grantSerder.sad.get("u") == ""):
                        return False

                # First enforce what was requested, then enforce what the
                # accepted Offer promised before authenticating the Grant.
                if not self._verifyDisclosurePlan(plan=plan,
                                                  origin=origins[0],
                                                  nodes=grantNodes,
                                                  order=grantOrder):
                    return False
                if not self._verifyOfferFulfillment(agree=pserder,
                                                    grantOrigin=origins[0],
                                                    grantNodes=grantNodes):
                    return False

                # Stage 6: evaluate the disclosed DAG to one verdict, rooted at the
                # origin. A node's verdict is its issuer-auth proof and own-schema
                # result conjoined with its reduced Edge Section. A leaf's verdict is
                # its Operator relation and schema pins conjoined with the far node's
                # verdict --
                # so the far node's status reaches the m-ary reduction as a member
                # rather than as a separate operator-blind sweep beside it. The
                # origin is where the answer is read, and its own node verdict sits
                # outside every Edge-group reduction because no edge points at it.
                records = {}
                pending = None
                if self.auxiliary is not None and self.rgy is not None:
                    pending = self.auxiliary.grants.get(serder.said)
                    if pending is not None and helping.nowUTC() > pending.deadline:
                        return False
                    store = self.rgy.store if pending is not None else None
                    blinders = self.auxiliary.issuerBlinders(serder, store=store)
                    for said, nest in grantNodes.items():
                        parsed = nest if isinstance(nest, dict) else vars(nest)
                        if parsed["serder"].regid:
                            grantNodes[said] = dict(parsed, issuerBlinders=blinders)
                verdict = self.edgeEvaluator.evaluate(
                    origins[0], nodes=grantNodes, records=records)
                if verdict is None:  # malformed shape somewhere in the disclosed DAG
                    return False

                pendingProof = None
                if verdict.verdict != chaining.Verdicts.valid:
                    # An unknown the recipient can still resolve -- a registry whose
                    # TEL has not replicated, a pinned schema not yet cached -- keeps
                    # the exchange retryable through the Exchanger's escrow. An
                    # unknown nothing settles, and anything decided against, refuses
                    # here: escrowing either would promise a retry that cannot
                    # succeed.
                    # A pinned schema goes to the Exchanger's schema escrow, which
                    # asks for it by SAID; any other retryable unknown waits on TEL
                    # or KEL proof. One schema at a time, as that escrow expects.
                    if (verdict.verdict == chaining.Verdicts.unknown and verdict.retryable):
                        # An undisclosed node may be irrelevant under OR. When it
                        # contributes to the final unknown, however, the current
                        # Grant is incomplete and external evidence cannot repair it.
                        if any(isinstance(cause, MissingEdgeNodeError)
                               for cause in verdict.causes):
                            return False
                        for cause in verdict.causes:
                            if isinstance(cause, MissingSchemaError):
                                raise cause
                        pendingProof = next(
                            (cause for cause in verdict.causes
                             if isinstance(cause, MissingIssuerRegistryProofError)), None)
                        if pendingProof is None:
                            raise MissingChainError(verdict.reason)
                    else:
                        return False

                try:
                    tsgs, cigars, extraSeals = evidence
                except (TypeError, ValueError):
                    return False

                origin = grantNodes[origins[0]]
                origin = origin["serder"] if isinstance(origin, dict) else origin.serder

                # Sender is always a Grantor
                grantors = {serder.pre}

                # Use the origin's issuee or issuer as a Grantor when present, add it to the Grantors
                originGrantor = origin.iseaid or origin.israid
                if originGrantor:
                    grantors.add(originGrantor)

                # Add Grantors from the Grant's supplied evidence
                grantors.update(prefixer.qb64 for prefixer, _, _, _ in tsgs)
                grantors.update(cigar.verfer.qb64 for cigar in cigars)
                grantors.update(prefixer.qb64 for prefixer, _, _ in extraSeals)

                # Verify every registry declared for a Grantor in this disclosure.
                tethered = self._verifyPresentationAuthGraph(
                    serder=serder,
                    nodes=grantNodes,
                    order=grantOrder,
                    grantors=grantors,
                )
                if tethered is None:
                    return False

                # A truthy ax requires one permitted Grant anchorer.
                if requiresAnchor:
                    anchorers = set(tethered)

                    if sscs and self._verifySourceAnchor(serder=serder,
                                                        aid=serder.pre,
                                                        number=sscs[-1][0],
                                                        diger=sscs[-1][1]):
                        anchorers.add(serder.pre)

                    for prefixer, number, diger in extraSeals:
                        if self._verifySourceAnchor(serder=serder,
                                                    aid=prefixer.qb64,
                                                    number=number,
                                                    diger=diger):
                            anchorers.add(prefixer.qb64)

                    candidates = (serder.pre, origin.iseaid, origin.israid)
                    if not any(aid and aid in anchorers for aid in candidates):
                        return False

                if pendingProof is not None:
                    if pending is None:
                        self.auxiliary.pruneGrants()
                        deadline = helping.nowUTC() + self.auxiliary.grantProofTimeout
                    else:
                        deadline = pending.deadline
                    self.auxiliary.grants[serder.said] = auxing.PendingGrant(serder, tuple(nests), deadline)
                    raise pendingProof

                # The grant is accepted, so keep what each disclosed node's registry
                # said about it for whoever judges acceptability. Written only
                # here, after every refusal above, so a refused or escrowed grant
                # leaves no rows behind.
                for nodeSaid, record in records.items():
                    self.hby.db.exrs.pin(
                        keys=(serder.said, nodeSaid),
                        val=ExchangeRegistryStateRecord(regid=record.regid,
                                                        said=record.said,
                                                        sn=record.sn,
                                                        state=record.state,
                                                        stamp=record.stamp))

        return True

    def _verifySourceAnchor(self, serder, aid, number, diger):
        """Verify one source reference against the anchorer's accepted KEL."""
        prefixer = Prefixer(qb64=aid)
        _, _, seals, invalid, missing = verifyAttachments(
            hby=self.hby,
            serder=serder,
            sourceSeals=[(prefixer, number, diger)],
        )
        if missing:
            raise MissingSenderKeyStateError(
                f"missing KEL event at sn={number.sn} for {aid}")

        return not invalid and bool(seals)

    def _validNodeNest(self, origin, nests):
        """Validate disclosed node nests and index them by ACDC SAID.

        Parameters:
            origin (str): SAID of the origin node named in ``a.o[0]``.
            nests (list): Parsed nested ACDC node substreams.

        Returns:
            dict | None: Mapping of disclosed node SAID to its parsed nest when
                every nest is a unique ACDC node and the first nest matches the
                origin; otherwise None.
        """
        nodes = {}
        for idx, nest in enumerate(nests):
            nserder = nest["serder"] if isinstance(nest, dict) else nest.serder
            if not nserder.verify():
                return None
            # Each nest must carry a real disclosed credential node, not just
            # any ACDC-protocol message such as a registry TEL event.
            if nserder.proto != Protocols.acdc or nserder.ilk not in DisclosedNodeIlks:
                return None

            # Verify every expanded section SAID, including nested blocks.
            for label in ("a", "e", "r"):
                section = nserder.sad.get(label)
                if not verifyExpandedSection(section, kind=nserder.kind):
                    return None

            # Verify an expanded aggregate's AGID and each element SAID.
            aggregate = nserder.sad.get("A")
            if isinstance(aggregate, list) and aggregate:
                try:
                    aggor = Aggor(ael=deepcopy(aggregate), makify=True,
                                  kind=nserder.kind)
                except Exception:
                    return None
                if aggregate[0] and aggregate[0] != aggor.agid:
                    return None
                for carried, computed in zip(aggregate[1:], aggor.ael[1:]):
                    if (isinstance(carried, Mapping) and carried.get("d") and
                            carried["d"] != computed.get("d")):
                        return None

            if idx == 0 and not nserder.compare(origin):
                return None
            # Each disclosed DAG node must occupy exactly one nest so the node
            # body cannot appear twice with conflicting attachment groups.
            if nserder.said in nodes:
                return None
            nodes[nserder.said] = nest

        return nodes

    def _verifyReplyChain(self, verb, serder, dig):
        """Validate the prior-link rules for a reply inside an IPEX thread.

        Parameters:
            verb (str): IPEX route suffix for the reply being checked.
            serder (Serder): Incoming reply exchange message.
            dig (str): SAID of the prior message named by ``serder.ked["p"]``.

        Returns:
            Serder | None: The accepted prior when the reply points to an
                allowed message, keeps sender/receiver roles consistent, and
                does not duplicate an existing response; otherwise None.
        """
        pserder, _ = cloneMessage(self.hby, said=dig)
        if pserder is None:
            return None

        # Replies must point at the allowed prior verb in the linear IPEX chain.
        proute = pserder.ked["r"]
        pparts = proute.split("/")
        if len(pparts) != 3 or pparts[:2] != ["", "ipex"]:
            return None
        pverb = pparts[2]
        if pverb not in PreviousRoutes[verb]:
            return None
        if pserder.ilk == Ilks.xip:
            if pverb not in (Ipex.apply, Ipex.offer, Ipex.grant):
                return None
        elif pserder.ilk != Ilks.exn or not pserder.ked.get("p", ""):
            return None
        if verb == Ipex.spurn and pverb == Ipex.grant and pserder.ked.get("p", ""):
            return None

        # Replies must target the prior sender and come from the prior receiver
        if serder.ked.get("ri", "") != pserder.ked.get("i", ""):
            return None
        preceiver = pserder.ked.get("ri", "")
        if not preceiver:
            return None
        if serder.ked.get("i", "") != preceiver:
            return None
        xid = pserder.said if pserder.ilk == Ilks.xip else pserder.ked.get("x", "")
        if serder.ked.get("x", "") != xid:
            return None

        if self.response(pserder) is not None:
            return None

        return pserder

    def _resolveDisclosurePlan(self, serder):
        """Resolve one disclosure plan through empty prior-message dittos."""
        seen = set()
        current = serder

        # Walk the prior chain until we find a non-empty dp
        while current is not None:
            if current.said in seen:
                return None
            seen.add(current.said)

            route = current.ked.get("r")
            if route not in ("/ipex/apply", "/ipex/offer",
                             "/ipex/agree", "/ipex/grant"):
                return None

            # Retrieve the current message's dp and validate it
            plan = current.ked.get("q", {}).get("dp")
            if (not _validSingleDagList(plan, list)
                    or not _validDisclosurePath(plan[0])):
                return None

            # If dp is non-empty, return it
            if plan[0]:
                return plan[0]

            # Otherwise continue the chain
            prior = current.ked.get("p", "")
            if not prior:
                return []
            current, _ = cloneMessage(self.hby, said=prior)

        return None

    @staticmethod
    def _disclosedNodeAtPath(origin, nodes, prefix):
        """Resolve a DAG path; return (SAID, None) for an undisclosed far node."""
        said = origin
        nest = nodes.get(said)
        if nest is None:
            return None
        nserder = nest["serder"] if isinstance(nest, dict) else nest.serder
        value = nserder.sad

        # Follow each `_` hop from a near edge to its far ACDC.
        if prefix != "/":
            for part in prefix.strip("/").split("/"):
                if part == "_":
                    if isinstance(value, Mapping):
                        said = value.get("n")
                    elif isinstance(value, str):
                        said = value
                    else:
                        return None
                    if not isinstance(said, str):
                        return None
                    nest = nodes.get(said)
                    if nest is None:
                        return said, None
                    nserder = nest["serder"] if isinstance(nest, dict) else nest.serder
                    value = nserder.sad
                elif isinstance(value, Mapping):
                    if part not in value:
                        return None
                    value = value[part]
                elif isinstance(value, list) and part.isdigit():
                    index = int(part)
                    if index >= len(value):
                        return None
                    value = value[index]
                else:
                    return None

        return said, nserder

    def _verifyDisclosurePlan(self, plan, origin, nodes, order):
        """Verify a disclosed Grant DAG against its negotiated disclose paths.

        Each plan entry must select the corresponding node in breadth-first
        graph order and match that node's schema. An empty field list ([]) permits
        any valid compaction level, a sole empty-string path ([""]) requires the whole
        ACDC, and other paths require their canonical ``Compactor`` disclosure
        closure.
        """
        selected = []
        for schema, prefix, fields in plan:
            resolved = self._disclosedNodeAtPath(origin, nodes, prefix)
            if resolved is None or resolved[1] is None:
                return False
            said, nserder = resolved
            selected.append(said)

            # The tuple's schema must identify the selected disclosed node.
            nodeSchema = nserder.schema
            if isinstance(nodeSchema, Mapping):
                nodeSchema = nodeSchema.get("$id")
            if nodeSchema != schema:
                return False

            # The empty path selects the whole ACDC. Every present compactable
            # section must therefore be carried instead of its bare SAID/AGID.
            if fields == [""]:
                for label in ("a", "e", "r"):
                    section = nserder.sad.get(label)
                    if section and not isinstance(section, Mapping):
                        return False
                aggregate = nserder.sad.get("A")
                if aggregate and not isinstance(aggregate, list):
                    return False
                continue

            # Group paths by top-level section for canonical partial checks.
            sections = {}
            for field in fields:
                try:
                    pather = Pather(path=field, relative=True)
                    pather.resolve(nserder.sad)
                except Exception:
                    return False

                parts = pather.rparts
                if parts:
                    sections.setdefault(parts[0], []).append(field)

            for root, paths in sections.items():
                section = nserder.sad.get(root)
                if not isinstance(section, Mapping):
                    continue
                try:
                    compactor = Compactor(mad=deepcopy(section),
                                          makify=True,
                                          kind=nserder.kind)
                    compactor.compact(paths=paths, root=root)
                    partial = compactor.partials.get(tuple(paths))
                except Exception:
                    return False
                if partial is None:
                    return False
                expected = partial.mad
                if section.get("d") == "" and expected.get("d"):
                    expected = dict(expected)
                    expected["d"] = ""
                if expected != section:
                    return False

        # The plan must account for every disclosed node in canonical BFS order.
        return selected == order

    @staticmethod
    def _canonicalSectionCommitment(label, section, *, kind):
        """Compute the canonical commitment represented by an ACDC section."""
        # Aggregate sections use an AGID instead of a normal section SAID.
        if label == "A":
            if isinstance(section, str):
                try:
                    Diger(qb64=section)
                except Exception:
                    return None
                return section
            if isinstance(section, list):
                try:
                    return Aggor(ael=deepcopy(section), makify=True,
                                 kind=kind).agid
                except Exception:
                    return None
            return None

        # A string is already the compact SAID form of a section.
        if isinstance(section, str):
            try:
                Diger(qb64=section)
            except Exception:
                return None
            return section
        if not isinstance(section, Mapping):
            return None

        # Recompute the commitment from an expanded SAD instead of trusting
        # the SAID carried inside it. Schemas use `$id`; other sections use `d`.
        try:
            if label == "s":
                compactor = Compactor(mad=deepcopy(section), makify=True,
                                      strict=False, saids={"$id": "E"},
                                      kind=kind)
            else:
                compactor = Compactor(mad=deepcopy(section), makify=True,
                                      kind=kind)
                compactor.compact()
        except Exception:
            return None
        return compactor.said

    def _verifyOfferFulfillment(self, agree, grantOrigin, grantNodes):
        """Verify that a Grant fulfills the ACDC accepted in its Offer.

        An exact root SAID fulfills the Offer directly. When a metadata Offer
        names a different root, its section commitments must match the Grant.

        Returns:
            bool: True when the promise is fulfilled or no ACDC-specific Offer
                exists, and False for a permanent contradiction or malformed
                evidence.

        Raises:
            MissingChainError: The accepted Offer names metadata needed for the
                comparison but its body is not locally available yet.
        """
        # Direct Grants have no accepted Offer commitment to compare.
        if agree is None or agree.ked.get("r") != "/ipex/agree":
            return True

        # Follow the Agree to the exact Offer accepted by the disclosee
        offerSaid = agree.ked.get("p", "")
        offer, _ = cloneMessage(self.hby, said=offerSaid)
        if offer is None:
            raise MissingChainError(
                f"missing accepted Offer message {offerSaid}")

        # An Offer without an origin does not promise a particular ACDC
        offerOrigins = offer.ked.get("a", {}).get("o")
        if offerOrigins is None:
            return True
        if not _validSingleDagList(offerOrigins, str):
            return False

        offerOrigin = offerOrigins[0]

        # The same root SAID directly fulfills the Offer.
        if offerOrigin == grantOrigin:
            return True

        # A different root needs the offered metadata body for comparison.
        try:
            offerNests = loadParsedNestedSubstreams(self.hby, offer.said)
        except (KeriError, TypeError, ValueError):
            return False
        if not offerNests:
            raise MissingChainError(
                f"missing metadata ACDC for accepted Offer {offer.said}")

        # Reuse normal graph validation before reading the offered root node.
        walked = self._walkGraph(origin=offerOrigin, nests=offerNests, closed=False)
        if walked is None:
            return False
        offeredNodes, offeredOrder = walked
        offeredNest = offeredNodes[offerOrigin]
        grantNest = grantNodes.get(grantOrigin)
        if grantNest is None:
            return False
        offeredSerder = (offeredNest["serder"] if isinstance(offeredNest, dict)
                         else offeredNest.serder)
        grantSerder = (grantNest["serder"] if isinstance(grantNest, dict)
                       else grantNest.serder)

        # Only field-map metadata can promise a different credential root.
        if (offeredSerder.ilk not in FieldMapIlks
                or offeredSerder.sad.get("u") != ""):
            return False

        # Metadata loaded after the Offer must pass the same schema checks as
        # metadata carried with the original Offer.
        if not self._verifyNodeSchemas(nodes=offeredNodes, order=offeredOrder):
            return False

        # The metadata promises the issuer independently of its sections.
        if offeredSerder.israid != grantSerder.israid:
            return False

        # A non-empty metadata registry SAID is also part of the promise.
        offeredRegistry = offeredSerder.sad.get("rd")
        if offeredRegistry and offeredRegistry != grantSerder.sad.get("rd"):
            return False

        # Every non-empty offered section must have the same canonical
        # commitment in the Grant; empty sections make no disclosure promise.
        for label in ("s", "a", "A", "e", "r"):
            offeredSection = offeredSerder.sad.get(label)

            if offeredSection in (None, "", [], {}):
                continue

            offeredCommitment = self._canonicalSectionCommitment(
                label, offeredSection, kind=offeredSerder.kind)
            grantCommitment = self._canonicalSectionCommitment(
                label, grantSerder.sad.get(label), kind=grantSerder.kind)

            if offeredCommitment is None or offeredCommitment != grantCommitment:
                return False

        return True

    def _walkGraph(self, origin, nests, *, closed):
        """Walk the disclosed origin DAG and return the visited node order.

        Parameters:
            origin (str): SAID of the origin node named by ``a.o[0]``.
            nests (list): Parsed nested ACDC node substreams carried by the
                offer or grant message.
            closed (bool): True requires every referenced edge target to be
                carried in ``nests``. False allows undisclosed far nodes, but
                every carried nest must still be reachable from ``origin``.

        Returns:
            tuple | None: ``(nodes, order)`` when the disclosed nests form one
                reachable disclosed graph rooted at ``origin`` under the
                selected closure rule; otherwise ``None``.
        """
        # Reuse the disclosed-node validation so graph walking starts from a
        # well-formed set of unique ACDC nests.
        nodes = self._validNodeNest(origin=origin, nests=nests)
        if nodes is None:
            return None

        order = self.edgeEvaluator.walk(origin, nodes=nodes, closed=closed)
        if order is None:
            return None
        return nodes, order

    def _verifyNodeSchemas(self, nodes, order):
        """Map independent node-schema verdicts to IPEX disposition."""
        verdict = self.schemaEvaluator.validateSchemas(nodes=nodes, order=order)
        if verdict.verdict == chaining.Verdicts.valid:
            return True
        if verdict.verdict == chaining.Verdicts.unknown and verdict.retryable:
            for cause in verdict.causes:
                if isinstance(cause, MissingSchemaError):
                    raise cause
        return False

    def _verifyIssuerAuthNode(self, serder, nest, *, records=None):
        """Verify one disclosed ACDC node's issuer authentication, as a verdict.

        The node authenticates through its declared factor (see
        ._authenticateIssuer). When that factor is a registry, the transaction
        state the Issuer blinded into the registry's head is recorded, not judged:
        whether a state makes the ACDC acceptable for a use is the EGF's rule, and
        an application or EGF evaluator applies it to what ``records`` keeps.

        Parameters:
            serder (Serder): The disclosed ACDC node being verified.
            nest (dict | object): The parsed nested substream that carried the
                node, with its issuer-auth attachments.
            records (dict | None): Where to record the ``RegStateRecord`` a
                registry factor authenticated, keyed by node SAID.

        Returns:
            EdgeVerdict: valid when the node authenticates; invalid when its
            factor is permanently refused; unknown (retryable) when the verifier
            does not yet hold enough KEL or TEL evidence to conclude.

            A verdict rather than a bool because this is a member of the m-ary
            reduction, so an Operator that does not need this node is not made to
            wait on it or fail because of it.
        """
        try:
            authenticated, record = self._authenticateIssuer(serder=serder, nest=nest)
        except MissingChainError as ex:
            return chaining.unknown(str(ex), retryable=True, cause=ex)

        if not authenticated:
            return chaining.invalid(f"node {serder.said} issuer-auth proof refused")

        if record is None:  # authenticated by a factor that carries no state
            return chaining.valid(f"node {serder.said} issuer-auth proof vets")

        if records is not None:
            records[serder.said] = record
        return chaining.valid(f"node {serder.said} proof vets against registry "
                              f"{record.regid}, which says {record.state!r}")

    def _authenticateIssuer(self, serder, nest):
        """Verify one ACDC using its declared issuer authentication factor.

        Returns:
            tuple: ``(authenticated, record)``, where ``record`` is the vetted
                ``RegStateRecord`` when the registry factor authenticated the node
                and ``None`` for any other factor or a refusal.

        Raises:
            MissingChainError: When an issuer factor names KEL or TEL evidence
                that the verifier has not loaded locally yet.
        """

        # Authentication Factor 1: Registry
        # First check if a registry was declared, if so verify it
        regk = serder.sad.get("rd")
        if regk:
            extras = nest.get("issuerBlinders") if isinstance(nest, dict) else None
            record = self._vetRegistry(regk=regk,
                                       proofs=self._blindProofs(nest, extra=extras),
                                       target=serder.said,
                                       acdc=serder,
                                       awaitProof=extras is not None)
            return record is not None, record

        # An inner rd without a top-level rd selects the unsupported hidden
        # issuer-registry form; it must not fall through to another factor.
        if self._hidesIssuerRegistry(serder):
            return False, None

        # Authentication Factor 2: Seal Anchor
        # Registry-less ACDCs must identify a direct issuer AID.
        issuer = serder.israid

        # Reject a credential with no issuer authentication identity.
        if not issuer:
            return False, None

        # Parse the issuer identifier before processing attachments.
        try:
            prefixer = Prefixer(qb64=issuer)
        except Exception:
            return False, None

        # Normalize object and dictionary nest representations.
        parsed = nest if isinstance(nest, dict) else nest.__dict__

        # Check for any Seal anchor attachments that may be supplied by the issuer.
        # Convert issuer-implied source couples into explicit triples.
        sourceSeals = [(prefixer, number, diger)
                       for number, diger in parsed.get("sscs", [])]

        # Keep only explicit source triples from the issuer.
        sourceSeals.extend((sealer, number, diger)
                           for sealer, number, diger in parsed.get("ssts", [])
                           if sealer.qb64 == issuer)

        # A supplied issuer seal selects anchor authentication.
        if sourceSeals:
            # Verify every candidate seal against local issuer KEL evidence.
            _, _, validSeals, _, missing = verifyAttachments(
                hby=self.hby,
                serder=serder,
                sourceSeals=sourceSeals,
            )
            # Missing KEL evidence makes this node retryable.
            if missing:
                raise MissingChainError(
                    f"missing issuer KEL evidence for ACDC {serder.said}")

            # A supplied issuer anchor is the selected factor. An invalid anchor
            # must not silently downgrade the ACDC to signature authentication.
            return bool(validSeals), None

        # Authentication Factor 3: Signatures
        # Fall back to signature verification when no registry or anchor is supplied
        tsgs = []

        # Resolve the issuer's current key state.
        kever = self.hby.db.kevers.get(issuer)

        # Read bare indexed signatures from the node stream.
        sigers = parsed.get("sigers", [])

        # Keep explicit signature groups belonging to the issuer.
        issuerTsgs = [tsg for tsg in parsed.get("tsgs", [])
                      if tsg[0].qb64 == issuer]

        # Keep last-establishment groups belonging to the issuer.
        issuerLsgs = [lsg for lsg in parsed.get("lsgs", [])
                      if lsg[0].qb64 == issuer]

        # Transferable evidence must resolve against current issuer keys.
        if prefixer.transferable and (sigers or issuerTsgs or issuerLsgs):

            # Missing current state makes signature verification retryable.
            if kever is None:
                raise MissingChainError(
                    f"missing current issuer key state for ACDC {serder.said}")

            # Build the current establishment coordinates once.
            number = Number(sn=kever.lastEst.s)
            diger = Diger(qb64=kever.lastEst.d)

            # Bind bare signatures to the current issuer state.
            if sigers:
                tsgs.append((prefixer, number, diger, sigers))

            # Keep explicit groups that already name the current state.
            tsgs.extend(tsg for tsg in issuerTsgs
                        if tsg[1].sn == kever.lastEst.s
                        and tsg[2].qb64 == kever.lastEst.d)

            # Resolve last-establishment groups to the current state.
            tsgs.extend((sealer, number, diger, lsigers)
                        for sealer, lsigers in issuerLsgs)

        # Keep only non-transferable signatures made by the issuer.
        cigars = [cigar for cigar in parsed.get("cigars", [])
                  if cigar.verfer.qb64 == issuer]

        # Cryptographically verify all selected issuer signatures.
        validTsgs, validCigars, _, _, missing = verifyAttachments(
            hby=self.hby,
            serder=serder,
            tsgs=tsgs,
            cigars=cigars,
        )
        # Missing establishment events make verification retryable.
        if missing:
            raise MissingChainError(
                f"missing current issuer KEL evidence for ACDC {serder.said}")

        # Require at least one valid current issuer signature.
        return bool(validTsgs or validCigars), None

    @staticmethod
    def _blindProofs(nest, *, extra=None):
        """Combine the node's attached and supplemental blind disclosures."""
        if isinstance(nest, dict):
            proofs = regeventing.loadBlindProofs(nest.get("bsqs"), nest.get("bsss"))
        else:
            proofs = regeventing.loadBlindProofs(nest.bsqs, nest.bsss)

        # Supplemental proofs can overlap the original Grant attachments.
        if extra:
            attached = {proof.said for proof in proofs}
            proofs.extend(proof for proof in extra if proof.said not in attached)
        return proofs

    def _registryEvidence(self, regk):
        """Load one complete accepted TEL chain from the injected store."""
        # Registry verification requires an injected local Regery.
        if self.rgy is None:
            return None

        # Load the registry inception and current accepted head.
        rip = self.rgy.store.seqEvent(regk, 0)
        head = self.rgy.store.headEvent(regk)

        # Missing either of them mean the local TEL chain is incomplete.
        if rip is None or head is None:
            raise MissingChainError(f"missing local TEL evidence for registry {regk}")

        # Rebuild the contiguous accepted update chain in sequence order.
        updates = []
        for sn in range(1, Number(numh=head.sad["n"]).num + 1):

            # Load the accepted event at this sequence number.
            update = self.rgy.store.seqEvent(regk, sn)

            # A sequence gap must be retrieved before retrying.
            if update is None:
                raise MissingChainError(f"missing local TEL update {sn} for registry {regk}")

            # Preserve this contiguous update for TEL verification.
            updates.append(update)

        # Return the complete local chain.
        return rip, updates

    def _vetRegistry(self, regk, proofs, target, controller=None, acdc=None,
                     cutoff=None, sourceSeals=None, requireSource=False, awaitProof=False):
        """Vet one issuer or presentation registry using matching BLIDs."""

        if not proofs and not awaitProof:
            return None
        try:
            evidence = self._registryEvidence(regk)
        except MissingChainError as ex:
            if awaitProof:
                raise MissingIssuerRegistryProofError(str(ex)) from ex
            raise
        if evidence is None:
            return None

        try:
            if awaitProof:
                rip, updates = evidence
                if rip.said != regk or rip.sad["i"] != acdc.israid:
                    return None
                if not updates:
                    regeventing.vet(rip=rip, db=self.hby.db)
                    raise MissingIssuerRegistryProofError(f"registry {regk} has no state update")

            # Resolve node-local source triples into exact TEL anchor claims.
            sources = {}
            unresolved = False
            missingUpdate = None
            if requireSource:
                for prefixer, number, diger in sourceSeals or []:
                    if prefixer.qb64 != controller:
                        continue

                    # Resolve the claimed source event from the Issuee's KEL.
                    eventSaid = self.hby.db.kels.getLast(
                        keys=prefixer.qb64b, on=number.sn)
                    if eventSaid is None:
                        unresolved = True
                        continue

                    # A known different event makes this source claim invalid.
                    if eventSaid != diger.qb64:
                        continue

                    # The event body may arrive after its KEL coordinate is known.
                    event = self.hby.db.evts.get(
                        keys=(prefixer.qb64b, diger.qb64b))
                    if event is None:
                        unresolved = True
                        continue

                    # Check the event's anchors
                    for seal in event.ked.get("a", []):
                        if not isinstance(seal, Mapping) or seal.get("i") != regk:
                            continue
                        try:
                            sn = Number(numh=seal["s"]).num
                            Diger(qb64=seal["d"])
                        except (KeyError, TypeError, ValueError, KeriError):
                            sn = None
                        if sn is None:
                            continue

                        # Check the local TEL for the registry update
                        update = self.rgy.store.seqEvent(regk, sn)

                        # If none is found the verifier is behind
                        if update is None:
                            missingUpdate = (sn, seal["d"])

                    # Match the source only to TEL events it actually seals.
                    for update in evidence[1]:
                        if regeventing._verifyAnchorCouple(
                                update,
                                db=self.hby.db,
                                issuer=controller,
                                number=number,
                                diger=diger):
                            sources[update.said] = diger.qb64

                if missingUpdate is not None:
                    sn, said = missingUpdate
                    raise MissingChainError(
                        f"missing presentation registry update {sn} {said} for {regk}")

                # An unavailable attached source is retryable after KEL retrieval.
                if not sources and unresolved:
                    raise MissingChainError(
                        f"missing presentation anchor source for registry {regk}")

            # Verify the TEL and its latest disclosed target binding.
            record = regeventing.vetBinds(rip=evidence[0],
                                          updates=evidence[1],
                                          db=self.hby.db,
                                          blinders=proofs,
                                          target=target,
                                          controller=controller,
                                          acdc=acdc,
                                          cutoff=cutoff,
                                          sources=sources,
                                          requireSource=requireSource,
                                          sitProofs=self.rgy.sitProofs)

            # Require the vetted chain to be the registry named by the ACDC.
            if record.regid != regk:
                raise MisregistryError(
                    f"verified registry {record.regid} does not match "
                    f"declared registry {regk}")

            return record

        # Missing KEL anchors can be resolved by later evidence retrieval.
        except MissingAnchorError as ex:
            error = MissingIssuerRegistryProofError if awaitProof else MissingChainError
            raise error(f"registry {regk} is missing anchored TEL evidence") from ex

        # An unresolved attached source may later prove the selected binding.
        except MisanchorError as ex:
            if requireSource and unresolved:
                raise MissingChainError(
                    f"missing presentation anchor source for registry {regk}") from ex
            return None

        except regeventing.MissingBlindError as ex:
            if awaitProof:
                raise MissingIssuerRegistryProofError(str(ex)) from ex
            return None

        # Structurally invalid or misbound TEL evidence fails permanently.
        except (MisdigestError, MissequenceError, MisregistryError,
                RootSealError, MisbindingError, DuplicitousRegistryError,
                UnverifiedBlindError):
            return None

    @staticmethod
    def _hidesIssuerRegistry(serder):
        """Report whether a disclosed section hides the issuer registry.

        The ACDC spec lets an Issuer omit the top-level ``rd`` and nest it in
        the Attribute or Aggregate section instead. Only disclosed sections can
        be inspected; a compact section or entry gives the verifier no ``rd``.
        """
        if serder.sad.get("rd"):
            return False

        sections = [serder.sad.get("a")]

        # Skip the aggregate root and inspect its disclosed entries.
        aggregate = serder.sad.get("A")
        if isinstance(aggregate, list):
            sections.extend(aggregate[1:])
        else:
            sections.append(aggregate)

        return any(isinstance(section, Mapping) and section.get("rd")
                   for section in sections)

    @staticmethod
    def _presentationRegistries(serder):
        """Extract the disclosed Issuee presentation-registry declaration.

        Return ``None`` for an unsupported hidden issuer registry or when a
        registry-backed ACDC hides the top-level attribute block that carries
        the presentation requirement.
        """
        attribute = serder.sad.get("a")

        if not serder.sad.get("rd"):
            # A disclosed inner rd without top-level rd is an unsupported
            # hidden issuer registry, not a presentation registry.
            if isinstance(attribute, Mapping) and attribute.get("rd"):
                return None

            # A genuinely registry-less ACDC has no presentation declaration.
            return []

        # The presentation signal lives at the top level of the attribute
        # block, so that block must be disclosed for IPEX to enforce it.
        if isinstance(attribute, str):
            return None

        if not isinstance(attribute, Mapping):
            return []

        # Both fields are required to select a presentation registry.
        regk = attribute.get("rd")
        issuee = attribute.get("i")
        if not regk or not issuee:
            return []

        # Validate both identifiers before trusting the declaration.
        try:
            Saider(qb64=regk)
            Prefixer(qb64=issuee)
        except Exception:
            return None

        return [(issuee, regk)]

    def _verifyPresentationAuthGraph(self, serder, nodes, order, grantors):
        """Verify registries declared for Grantors in the disclosed DAG."""

        originSaid = order[0]
        origin = nodes[originSaid]
        origin = origin["serder"] if isinstance(origin, dict) else origin.serder

        recipient = serder.ked.get("ri", "")
        issuance = (serder.pre == origin.israid
                    and recipient == origin.iseaid)

        required = []

        # Walk the already validated DAG in deterministic order.
        for said in order:

            # Resolve this node and its attached proof stream.
            nest = nodes[said]

            # Read the ACDC body from either parsed representation.
            acdc = nest["serder"] if isinstance(nest, dict) else nest.serder

            # Extract this node's Issuee registry declarations.
            declarations = self._presentationRegistries(acdc)

            # Reject hidden or malformed declarations.
            if declarations is None:
                return None

            # Keep each declaration with its node-local proof stream.
            for issuee, regk in declarations:
                # A declaration applies only when its Issuee participates as a
                # Grantor in this IPEX.
                if issuee not in grantors:
                    continue

                # A direct issuance does not present recipient-targeted nodes
                # to an unknown third party.
                if issuance and issuee == recipient:
                    continue

                required.append((issuee, regk, nest))

        # Load the receiver timestamp that freezes registry history.
        xid = serder.said if serder.ilk == Ilks.xip else serder.ked.get("x", "")
        cache = self.hby.db.kramTMSC.get(
            keys=(serder.pre, xid, serder.said))

        # A presentation requirement needs a completed KRAM acceptance.
        if required and (cache is None or not cache.rdt):
            return None

        # Collect Issuees authenticated through presentation registries.
        tethered = set()

        # Vet every declared registry independently.
        for issuee, regk, nest in required:
            # Resolve the latest disclosed binding as of KRAM acceptance.
            sourceSeals = nest.get("ssts", []) if isinstance(nest, dict) else nest.ssts
            record = self._vetRegistry(regk=regk,
                                       proofs=self._blindProofs(nest),
                                       target=serder.said,
                                       controller=issuee,
                                       cutoff=cache.rdt,
                                       sourceSeals=sourceSeals,
                                       requireSource=True)

            # Require a valid binding anchored before the KRAM-accepted send.
            if record is None:
                return None

            # Record the Issuee authenticated by this registry.
            tethered.add(issuee)

        # Return all presentation-authenticated Issuees.
        return tethered

    def verifyEvidence(self, serder, *, tsgs=None, cigars=None, sourceSeals=None,
                       invalid=False, missing=None):
        """Select verified non-sender evidence accepted by this IPEX route.

        Exchanger first removes cryptographically invalid attachments.  Grants
        then require signatures from each endorser's current Kever while keeping
        perpetually verifiable historical seals, and prefer a valid seal over
        signatures from the same AID.
        Grants drop unresolved optional evidence after Exchanger requests the
        missing KEL. Other verbs reject foreign, invalid, or unresolved evidence.
        """
        # Normalize optional evidence collections for filtering.
        tsgs = tsgs if tsgs is not None else []
        cigars = cigars if cigars is not None else []
        sourceSeals = sourceSeals if sourceSeals is not None else []

        # Keep unresolved coordinates distinct from invalid attachments.
        missing = missing if missing is not None else []

        # Derive the policy branch from the concrete IPEX route.
        verb = serder.ked["r"].rsplit("/", 1)[-1]

        # Only Grant accepts supplemental grantor evidence.
        if verb == Ipex.grant:
            # Collect endorsements tied to current endorser key states.
            freshTsgs = []
            for prefixer, number, diger, sigers in tsgs:
                # Resolve the endorser's current verified state.
                kever = self.hby.db.kevers.get(prefixer.qb64)
                # Require exact current establishment coordinates.
                if (kever is not None
                        and number.sn == kever.lastEst.s
                        and diger.qb64 == kever.lastEst.d):
                    # Preserve this current transferable endorsement.
                    freshTsgs.append((prefixer, number, diger, sigers))

            # Exchanger already verified each source seal against the referenced
            # historical KEL event and this exact grant. A later key rotation does
            # not invalidate that permanent commitment.
            validSeals = list(sourceSeals)

            # A valid seal is the stronger factor for an AID, so do not
            # retain a redundant signature endorsement from that same AID.
            sealers = {prefixer.qb64 for prefixer, _, _ in validSeals}
            freshTsgs = [tsg for tsg in freshTsgs if tsg[0].qb64 not in sealers]
            freshCigars = [cigar for cigar in cigars
                           if cigar.verfer.qb64 not in sealers]

            # Return only verified factors; unresolved extras are dropped.
            return freshTsgs, freshCigars, validSeals

        # Reject supplemental evidence on every non-Grant IPEX verb.
        if tsgs or cigars or sourceSeals or invalid or missing:
            return None

        # Accept an evidence-free non-Grant message.
        return [], [], []

    def response(self, serder):
        """Look up the recorded response to a prior IPEX exchange.

        Parameters:
            serder (Serder): Prior IPEX exchange to check for an existing reply.

        Returns:
            Serder | None: The previously recorded response serder, or None when
                no response has been recorded.
        """
        saider = self.hby.db.erpy.get(keys=(serder.said,))
        if saider:
            rserder, _ = cloneMessage(self.hby, saider.qb64)
            return rserder

        return None

    def proofEscrowExpired(self, said, *, now):
        """Check the IPEX deadline and clear auxiliary state at expiry.

        Return None for exchanges that use the Exchanger's signature timeout.
        """
        pending = self.auxiliary.grants.get(said) if self.auxiliary is not None else None
        if pending is None:
            return None
        if now <= pending.deadline:
            return False
        self.auxiliary.clear(pending.grant)
        return True

    def handle(self, serder, attachments=None, nests=None, sscs=None):
        """Emit a notifier record for an accepted IPEX message.

        Parameters:
            serder (Serder): Accepted IPEX exchange message.
            attachments (list | None): Parsed attachment payloads, unused by the
                current notifier path.
            nests (list | None): Parsed V2 nested artifacts, unused by the
                notifier path.
            sscs (list | None): Sender source-seal couples, unused after verify.

        Returns:
            None
        """
        attrs = serder.ked["a"]
        if self.auxiliary is not None:
            self.auxiliary.grants.pop(serder.said, None)
        if serder.ked["r"] in ("/ipex/admit", "/ipex/spurn"):
            prior = self.hby.db.exns.get(keys=(serder.ked.get("p", ""),))
            if prior is not None and prior.ked.get("r") == "/ipex/grant":
                auxing.clearAuxiliary(self.hby, prior)

        self.notifier.add(attrs=dict(
            r=f"/{serder.ilk}{serder.ked['r']}",
            d=serder.said,
            m=attrs["m"],
        ))

def apply(hab, recp, message, modifiers=None, attrs=None, dt=None, kind=None,
          gvrsn=None, *, origin=None, artifacts=None, ax=None):
    """Create a signed V2 IPEX ``apply`` with optional ACDC metadata templates.

    Attached nodes have empty top-level ``u``; their fields may state requested
    constraints but do not authenticate an issued credential.

    Parameters:
        hab (Hab): Habitat creating and signing the exchange.
        recp (str): Recipient AID for the application.
        message (str): Human-readable application message.
        origin (Serder | bytes | bytearray | str | None): Optional requested
            ACDC template root with empty ``u``, or a root SAID. A body
            requires ``artifacts`` to be a list, including an empty list.
        artifacts (list[Serder | bytes | bytearray] | None): Optional further
            requested ACDC template nodes with empty ``u`` carried after
            ``origin``.
        attrs (dict | None): Optional application body payload stored in ``a``.
        dt (str | None): Optional RFC-3339 timestamp override.
        kind (str | None): Optional serialization kind override.
        gvrsn (Versionage | None): Optional CESR genus version override.
        modifiers (dict | None): Query-section fields for ``q``. ``apply``
            requires an explicit single-DAG disclosure plan at
            ``modifiers["dp"]``.
        ax (list[bool] | None): Single-DAG anchoring requirement. None omits
            the field; otherwise exactly one boolean is required.

    Returns:
        tuple[Serder, bytearray]: Outer exchange serder and detached attachment
            bytes for the signed V2 stream.
    """
    if not recp:
        raise ValueError("recp is required when apply starts a flow")
    if attrs is not None and not isinstance(attrs, dict):
        raise TypeError("attrs must be a dict when provided")

    data = dict(attrs) if attrs is not None else {}

    # ax should be passed as a separate parameter, not in the attrs
    if "ax" in data:
        raise ValueError("use the ax parameter instead of attrs['ax']")
    data["m"] = message
    mods = dict(modifiers) if modifiers else {}

    if ("dp" not in mods
            or not _validSingleDagList(mods["dp"], list)
            or not _validDisclosurePath(mods["dp"][0])):
        raise ValueError("modifiers['dp'] is required and must carry one disclose-path list per DAG")

    # Validate ax and add it to the body
    if ax is not None:
        if not _validSingleDagList(ax, bool):
            raise ValueError("ax must be a one-item list of booleans")
        data["ax"] = ax

    if origin is not None and not isinstance(origin, str) and artifacts is None:
        raise ValueError("apply origin body requires artifacts=[] to carry it")

    originSaid, nests = _proposalNests(origin, artifacts, verb="apply")
    if originSaid is not None:
        data["o"] = [originSaid]

    # Build the body
    serder = exchept(
        sender=hab.pre,
        receiver=recp,
        route="/ipex/apply",
        modifiers=mods,
        stamp=dt,
        attributes=data,
        pvrsn=Vrsn_2_0,
        gvrsn=gvrsn if gvrsn is not None else Vrsn_2_0,
        kind=kind if kind is not None else hab.kever.serder.kind,
    )
    
    # Sign the full stream
    atc = bytearray(_sign(hab=hab, serder=serder, nests=nests, gvrsn=gvrsn))
    
    # Strip the body so we only get the attachments
    del atc[:serder.size]

    return serder, atc


def offer(hab, message, origin, artifacts=None, apply=None, recp=None, dt=None,
          kind=None, gvrsn=None, modifiers=None, attrs=None, *, ax=None):
    """Create a signed V2 IPEX ``offer`` exchange.

    Parameters:
        hab (Hab): Habitat creating and signing the exchange.
        message (str): Human-readable offer message.
        origin (Serder | bytes | bytearray | str | None): Optional ACDC root or
            root SAID for the offer DAG. When provided, its SAID is copied into
            ``a.o[0]``. A bare SAID creates a commitment-only Offer and cannot
            be combined with ``artifacts``. When omitted, the offer may
            negotiate only through its disclose-path plan.
        artifacts (list[Serder | bytes | bytearray] | None): Optional
            additional ACDC DAG nodes carried after ``origin``. Passing a list,
            including ``[]``, means the offer carries ``origin`` as a nested
            ACDC, so an expanded origin provides full disclosure in the Offer.
        apply (Serder | None): Optional prior ``apply`` exchange.
        recp (str | None): Recipient AID. Defaults to the prior ``apply``
            sender; must be supplied directly for an offer-first exchange
            opened with no prior.
        dt (str | None): Optional RFC-3339 timestamp override.
        kind (str | None): Optional serialization kind override.
        gvrsn (Versionage | None): Optional CESR genus version override.
        modifiers (dict | None): Optional query-section fields for ``q``.
        attrs (dict | None): Optional extra payload fields.
        ax (list[bool] | None): Single-DAG anchoring requirement. None omits
            the field; otherwise exactly one boolean is required.

    Returns:
        tuple[Serder, bytearray]: Outer exchange serder and detached attachment
            bytes for the signed V2 stream.
    """
    # Get the prior event (apply) and the party to address (its sender)
    prior = apply.said if apply is not None else ""

    # If offer is starting the flow, recp must be provided. Otherwise infer
    # the recipient and transaction ID from the prior apply.
    if apply is None:
        if not recp:
            raise ValueError("recp is required when no prior apply is provided")
        receiver = recp
    else:
        if not apply.ked.get("ri", ""):
            raise ValueError("prior exchange has no explicit receiver")
        if hab.pre != apply.ked["ri"]:
            raise ValueError("sender does not match prior exchange receiver")
        if recp is not None and recp != apply.ked["i"]:
            raise ValueError("recp does not match prior exchange sender")
        receiver = apply.ked["i"]
        xid = apply.said if apply.ilk == Ilks.xip else apply.ked.get("x", "")
    data = dict(attrs) if attrs is not None else {}
    if "ax" in data:
        raise ValueError("use the ax parameter instead of attrs['ax']")
    data["m"] = message

    # Retrieve dp from modifiers if present. When the offer answers an apply,
    # inherit the requested disclose-path plan unless the caller overrides it.
    # Offer-first flows have no earlier disclosure request to inherit, so an
    # explicitly empty plan requests no disclosure.
    mods = dict(modifiers) if modifiers else {}
    if "dp" not in mods:
        if apply is not None:
            aq = apply.ked.get("q")
            if isinstance(aq, dict) and "dp" in aq:
                mods["dp"] = aq["dp"]
        else:
            raise ValueError("modifiers['dp'] is required when no prior apply is provided")

    # Offer uses the same canonical q.dp builder contract as apply.
    if not _validSingleDagList(mods["dp"], list) or not _validDisclosurePath(mods["dp"][0]):
        raise ValueError("modifiers['dp'] must carry one disclose-path list per DAG")

    # Validate ax if present
    if ax is not None:
        if not _validSingleDagList(ax, bool):
            raise ValueError("ax must be a one-item list of booleans")
        data["ax"] = ax

    # If prior apply is present, validate ax consistency between the offer and the prior
    if apply is not None:

        # Retrieve the ax field of the prior
        applyAx = apply.ked.get("a", {}).get("ax", [False])
        offerAx = data.get("ax", [False])
        applyRequiresAnchor = applyAx[0] is True
        offerRequiresAnchor = offerAx[0] is True

        if applyRequiresAnchor and not offerRequiresAnchor:
            raise ValueError("offer must echo the prior apply's anchoring requirement")

    # The usual Offer is metadata or partial, but other ACDC variants work too.
    originSaid, nests = _proposalNests(origin, artifacts, verb="offer")
    if originSaid is not None:
        data["o"] = [originSaid]

    # Build the body
    kwa = dict(sender=hab.pre,
               receiver=receiver,
               route="/ipex/offer",
               modifiers=mods,
               stamp=dt,
               attributes=data,
               pvrsn=Vrsn_2_0,
               gvrsn=gvrsn if gvrsn is not None else Vrsn_2_0,
               kind=kind if kind is not None else hab.kever.serder.kind)
    if apply is None:
        serder = exchept(**kwa)
    else:
        serder = exchange(xid=xid, prior=prior, **kwa)

    atc = bytearray(_sign(hab=hab, serder=serder, nests=nests, gvrsn=gvrsn))
    del atc[:serder.size]
    return serder, atc


def agree(hab, message, offer, recp=None, dt=None, kind=None, gvrsn=None):
    """Create a signed V2 IPEX ``agree`` exchange.

    Parameters:
        hab (Hab): Habitat creating and signing the exchange.
        message (str): Human-readable agreement message.
        offer (Serder): Prior ``offer`` exchange being accepted.
        recp (str | None): Optional recipient AID. Defaults to the prior
            ``offer`` sender.
        dt (str | None): Optional RFC-3339 timestamp override.
        kind (str | None): Optional serialization kind override.
        gvrsn (Versionage | None): Optional CESR genus version override.

    Returns:
        tuple[Serder, bytearray]: Outer exchange serder and detached attachment
            bytes for the signed V2 stream.
    """
    if not offer.ked.get("ri", ""):
        raise ValueError("prior exchange has no explicit receiver")
    if hab.pre != offer.ked["ri"]:
        raise ValueError("sender does not match prior exchange receiver")
    if recp is not None and recp != offer.ked["i"]:
        raise ValueError("recp does not match prior exchange sender")
    receiver = offer.ked["i"]
    xid = offer.said if offer.ilk == Ilks.xip else offer.ked.get("x", "")

    data = dict(m=message)
    
    offerAx = offer.ked.get("a", {}).get("ax", [False])
    offerRequiresAnchor = offerAx[0] is True
    if offerRequiresAnchor:
        data["ax"] = [True]

    serder = exchange(
        sender=hab.pre,
        receiver=receiver,
        xid=xid,
        prior=offer.said,
        route="/ipex/agree",
        modifiers=dict(dp=[[]]),
        stamp=dt,
        attributes=data,
        pvrsn=Vrsn_2_0,
        gvrsn=gvrsn if gvrsn is not None else Vrsn_2_0,
        kind=kind if kind is not None else hab.kever.serder.kind,
    )
    atc = bytearray(_sign(hab=hab, serder=serder,
                          anchor=offerRequiresAnchor, gvrsn=gvrsn))
    del atc[:serder.size]
    return serder, atc


def grant(hab, recp, message, origin=None, artifacts=None, agree=None,
          dt=None, kind=None, gvrsn=None, attrs=None, *, apply=None, ax=None,
          modifiers=None, endorsers=None, anchorers=None):
    """Create a signed V2 IPEX ``grant`` exchange with nested disclosure artifacts.

    Parameters:
        hab (Hab): Habitat creating and signing the exchange.
        recp (str): Recipient AID for the disclosure.
        message (str): Human-readable disclosure message.
        origin (Serder | bytes | bytearray | None): Origin ACDC node identified
            in ``a.o[0]`` and carried as the first nested artifact. None creates
            a vacuous Grant when the effective disclosure plan is empty.
        artifacts (list[Serder | bytes | bytearray] | None): Optional
            additional disclosed ACDC nodes carried after ``origin``.
        agree (Serder | None): Optional prior ``agree`` exchange.
        dt (str | None): Optional RFC-3339 timestamp override.
        kind (str | None): Optional serialization kind override.
        gvrsn (Versionage | None): Optional CESR genus version override.
        attrs (dict | None): Optional extra payload fields.
        apply (Serder | None): Optional prior ``apply`` for a direct
            apply-to-grant flow. Mutually exclusive with ``agree``.
        ax (list[bool] | None): Single-DAG anchoring requirement. None omits
            the field; otherwise exactly one boolean is required.
        modifiers (dict | None): Query-section fields. A prior-linked Grant
            defaults to an empty ``dp`` ditto. A bare one-node Grant derives a
            root-presence plan; a multi-node Grant requires an explicit plan.
        endorsers (list[Hab] | None): Additional local AIDs that sign the Grant.
            The sender remains the Discloser and KRAM-authenticated outer sender.
        anchorers (list[Hab] | None): Explicit local AIDs that KEL-anchor the
            grant. None preserves the truthy-``ax`` sender-anchor default; an
            empty list leaves anchoring to a presentation registry.

    Returns:
        tuple[Serder, bytearray]: Outer exchange serder and detached attachment
            bytes for the signed V2 stream.
    """
    # Make sure there is only one prior
    if agree is not None and apply is not None:
        raise ValueError("agree and apply are mutually exclusive grant priors")

    previous = agree if agree is not None else apply
    prior = previous.said if previous is not None else ""
    
    if previous is None:
        if not recp:
            raise ValueError("recp is required when no prior exchange is provided")
    else:
        if not previous.ked.get("ri", ""):
            raise ValueError("prior exchange has no explicit receiver")
        if hab.pre != previous.ked["ri"]:
            raise ValueError("sender does not match prior exchange receiver")
        if recp != previous.ked["i"]:
            raise ValueError("recp does not match prior exchange sender")
        xid = previous.said if previous.ilk == Ilks.xip else previous.ked.get("x", "")
    data = dict(attrs) if attrs is not None else {}
    if "ax" in data:
        raise ValueError("use the ax parameter instead of attrs['ax']")
    data["m"] = message

    originSerder = None
    if origin is not None:
        originSerder = _streamSerder(origin)
        if (originSerder.proto != Protocols.acdc
                or originSerder.ilk not in DisclosedNodeIlks):
            raise ValueError("grant origin and artifacts must be disclosed ACDC nodes")

    if artifacts is not None:
        if not isinstance(artifacts, list):
            raise TypeError("artifacts must be a list when provided")
        for artifact in artifacts:
            artifactSerder = _streamSerder(artifact)
            if (artifactSerder.proto != Protocols.acdc
                    or artifactSerder.ilk not in DisclosedNodeIlks):
                raise ValueError("grant origin and artifacts must be disclosed ACDC nodes")

    mods = dict(modifiers) if modifiers else {}
    if "dp" not in mods:
        if previous is not None or origin is None:
            mods["dp"] = [[]]   # ditto the prior's dp or empty for a vacuous Grant
        elif not artifacts:
            schema = originSerder.schema
            if isinstance(schema, Mapping):
                schema = schema.get("$id")
            mods["dp"] = [[[schema, "/", []]]]
        else:
            raise ValueError("a bare multi-node Grant requires an explicit disclosure plan")
    if (not _validSingleDagList(mods["dp"], list)
            or not _validDisclosurePath(mods["dp"][0])):
        raise ValueError("modifiers['dp'] must carry one disclose-path list per DAG")

    if previous is None:
        if mods["dp"][0] and origin is None:
            raise ValueError("a non-empty disclosure plan requires an origin")
        if not mods["dp"][0] and (origin is not None or artifacts):
            raise ValueError("a bare Grant with an empty disclosure plan must be vacuous")

    if ax is not None:
        if not _validSingleDagList(ax, bool):
            raise ValueError("ax must be a one-item list of booleans")
        data["ax"] = ax

    grantAx = data.get("ax", [False])
    grantRequiresAnchor = grantAx[0] is True
    if previous is not None:
        previousAx = previous.ked.get("a", {}).get("ax", [False])
        previousRequiresAnchor = previousAx[0] is True
        if grantRequiresAnchor != previousRequiresAnchor:
            raise ValueError("grant must echo the prior exchange's anchoring requirement")

    # A vacuous Grant explicitly names no origin and carries no nested body.
    if origin is None:
        if artifacts:
            raise ValueError("grant artifacts require an origin")
        data["o"] = []
        nests = None
    else:
        data["o"] = [originSerder.said]
        nests = [_normalizeNodeStream(origin)]

    if artifacts is not None:
        for artifact in artifacts:
            nests.append(_normalizeNodeStream(artifact))

    kwa = dict(sender=hab.pre,
               receiver=recp,
               route="/ipex/grant",
               modifiers=mods,
               stamp=dt,
               attributes=data,
               pvrsn=Vrsn_2_0,
               gvrsn=gvrsn if gvrsn is not None else Vrsn_2_0,
               kind=kind if kind is not None else hab.kever.serder.kind)
    if previous is None:
        serder = exchept(**kwa)
    else:
        serder = exchange(xid=xid, prior=prior, **kwa)
    # Preserve None as the signal for default sender anchoring.
    explicitAnchorers = None if anchorers is None else list(anchorers)

    # Anchor with the sender only when ax is true and no list overrides it.
    senderAnchor = grantRequiresAnchor and explicitAnchorers is None

    # Allow callers to name the sender explicitly among anchorers.
    if explicitAnchorers is not None:
        # Iterate over a copy because the sender entry is removed in place.
        for anchorer in list(explicitAnchorers):
            # Convert an explicit sender entry into the implied source couple.
            if anchorer.pre == hab.pre:
                senderAnchor = True

                # Avoid emitting a redundant explicit source triple.
                explicitAnchorers.remove(anchorer)

    # Sign and attach all selected sender, endorser, and anchorer factors.
    atc = bytearray(_sign(hab=hab, serder=serder, nests=nests,
                          anchor=senderAnchor,
                          endorsers=endorsers,
                          anchorers=explicitAnchorers,
                          gvrsn=gvrsn))
    # Return attachments separately from the immutable exchange body.
    del atc[:serder.size]
    return serder, atc


def admit(hab, message, grant, recp=None, dt=None, kind=None, gvrsn=None, *,
          blinders=(), returnStates=False):
    """Create a signed V2 IPEX ``admit`` exchange.

    A Grant with disclosures must be locally accepted. Verify each disclosed
    issuer registry against the local TEL before signing, and require issued
    state for newly issued credentials. The local TEL must include updates
    disclosed in a retained unblind reply. For presentations the caller
    chooses whether to admit the verified state.

    Parameters:
        hab (Hab): Habitat creating and signing the exchange.
        message (str): Human-readable admission message.
        grant (Serder): Prior ``grant`` exchange being acknowledged.
        recp (str | None): Optional recipient AID. Defaults to the prior
            ``grant`` sender.
        dt (str | None): Optional RFC-3339 timestamp override.
        kind (str | None): Optional serialization kind override.
        gvrsn (Versionage | None): Optional CESR genus version override.
        blinders (Iterable[Blinder]): Locally unblinded registry state blocks,
            for example after in-band or out-of-band key agreement. Received
            auxiliary unblinding replies supply their proofs automatically.
        returnStates (bool): Include the final verified registry states in the
            result, keyed by disclosed ACDC SAID.

    Returns:
        tuple: Outer exchange serder and detached attachment bytes. When
            ``returnStates`` is True, the third item is a dict of ACDC SAIDs to
            RegStateRecords verified against the local TEL and KEL. A newer
            update verified using auxiliary proof determines the returned state.
    """
    if not grant.ked.get("ri", ""):
        raise ValueError("prior exchange has no explicit receiver")
    if hab.pre != grant.ked["ri"]:
        raise ValueError("sender does not match prior exchange receiver")
    if recp is not None and recp != grant.ked["i"]:
        raise ValueError("recp does not match prior exchange sender")

    states = {}

    origins = grant.ked["a"].get("o")
    if origins:
        blinders = tuple(blinders)
        if any(not isinstance(proof, Blinder) for proof in blinders):
            raise ValidationError("Admit blinders must be Blinder instances")

        # Give a pending Grant a chance to use the available auxiliary proofs.
        auxiliary = getattr(hab.kvy.queryHandler, "__self__", None)
        handler = None
        if isinstance(auxiliary, auxing.AuxiliaryHandler) and auxiliary.exc is not None:
            handler = auxiliary.exc.routes["/ipex/grant"]
            auxiliary.retryGrant(grant, blinders=blinders)
            store = handler.rgy.store if handler.rgy is not None else None
            try:
                supplemental = auxiliary.issuerBlinders(grant, extra=blinders, store=store)
            except MissingChainError as ex:
                raise ValidationError(str(ex)) from ex

        # Use the accepted Grant's disclosures to verify the current registry states.
        stored = hab.db.exns.get(keys=(grant.said,))
        if stored is None or stored.raw != grant.raw:
            raise ValidationError("Admit requires a locally accepted Grant and its disclosed credentials")

        nests = loadParsedNestedSubstreams(hab, grant.said)
        if not nests or not nests[0].serder.compare(origins[0]):
            raise ValidationError("Admit requires the Grant's disclosed credentials")

        origin = nests[0].serder
        issuance = origin.israid == grant.pre and origin.iseaid == hab.pre
        for nest in nests:
            acdc = nest.serder
            if not acdc.regid:
                continue
            record = None
            if handler is not None:
                try:
                    record = handler._vetRegistry(
                        regk=acdc.regid, target=acdc.said, acdc=acdc,
                        proofs=handler._blindProofs(nest, extra=supplemental))
                except MissingChainError as ex:
                    raise ValidationError(f"Admit requires verified state for registry {acdc.regid}") from ex
            if record is None:
                raise ValidationError(f"Admit requires verified state for registry {acdc.regid}")

            if (issuance and acdc.israid == grant.pre and acdc.iseaid == hab.pre and record.state != "issued"):
                raise InvalidCredentialStateError(f"Admit requires issued state for {acdc.said}")
            states[acdc.said] = record

    receiver = grant.ked["i"]
    xid = grant.said if grant.ilk == Ilks.xip else grant.ked.get("x", "")
    grantAx = grant.ked.get("a", {}).get("ax", [False])
    grantRequiresAnchor = grantAx[0] is True
    data = dict(m=message)
    if grantRequiresAnchor:
        data["ax"] = [True]

    serder = exchange(
        sender=hab.pre,
        receiver=receiver,
        xid=xid,
        prior=grant.said,
        route="/ipex/admit",
        stamp=dt,
        attributes=data,
        pvrsn=Vrsn_2_0,
        gvrsn=gvrsn if gvrsn is not None else Vrsn_2_0,
        kind=kind if kind is not None else hab.kever.serder.kind,
    )
    atc = bytearray(_sign(hab=hab, serder=serder,
                          anchor=grantRequiresAnchor, gvrsn=gvrsn))
    del atc[:serder.size]
    if returnStates:
        return serder, atc, states
    return serder, atc


def spurn(hab, message, spurned, recp=None, dt=None, kind=None, gvrsn=None):
    """Create a signed V2 IPEX ``spurn`` exchange.

    Parameters:
        hab (Hab): Habitat creating and signing the exchange.
        message (str): Human-readable rejection message.
        spurned (Serder): Prior exchange being rejected.
        recp (str | None): Optional recipient AID. Defaults to the spurned
            message's sender.
        dt (str | None): Optional RFC-3339 timestamp override.
        kind (str | None): Optional serialization kind override.
        gvrsn (Versionage | None): Optional CESR genus version override.

    Returns:
        tuple[Serder, bytearray]: Outer exchange serder and detached attachment
            bytes for the signed V2 stream.
    """
    if not spurned.ked.get("ri", ""):
        raise ValueError("prior exchange has no explicit receiver")
    if spurned.ked["r"] == "/ipex/grant" and spurned.ked.get("p", ""):
        raise ValueError("only flow-starting grants may be spurned")
    if hab.pre != spurned.ked["ri"]:
        raise ValueError("sender does not match prior exchange receiver")
    if recp is not None and recp != spurned.ked["i"]:
        raise ValueError("recp does not match prior exchange sender")
    receiver = spurned.ked["i"]
    xid = spurned.said if spurned.ilk == Ilks.xip else spurned.ked.get("x", "")
    serder = exchange(
        sender=hab.pre,
        receiver=receiver,
        xid=xid,
        prior=spurned.said,
        route="/ipex/spurn",
        stamp=dt,
        attributes=dict(m=message),
        pvrsn=Vrsn_2_0,
        gvrsn=gvrsn if gvrsn is not None else Vrsn_2_0,
        kind=kind if kind is not None else hab.kever.serder.kind,
    )
    atc = bytearray(_sign(hab=hab, serder=serder, gvrsn=gvrsn))
    del atc[:serder.size]
    return serder, atc


def loadHandlers(hby, exc, notifier, rgy=None, *, grantProofTimeout=None):
    """Register handlers for the six V2 IPEX verb routes.

    Parameters:
        hby (Habery): Habitat environment and backing database.
        exc (Exchanger): Exchange router to register handlers on.
        notifier: Notifier-like object passed through to each handler.
        rgy (Regery | None): Optional local registry manager reused by every
            IPEX handler for verifier-side registry proof checks.
        grantProofTimeout (timedelta | None): How long an authenticated Grant
            can wait for issuer registry proof. Defaults to exc.delta.

    Returns:
        AuxiliaryHandler: Runtime handler for auxiliary IPEX messages.
    """
    grantProofTimeout = exc.delta if grantProofTimeout is None else grantProofTimeout
    if not isinstance(grantProofTimeout, timedelta) or grantProofTimeout <= timedelta(0):
        raise ValueError("Grant proof timeout must be a positive timedelta")

    exc.addHandler(IpexHandler(resource="/ipex/apply", hby=hby, notifier=notifier, rgy=rgy))
    exc.addHandler(IpexHandler(resource="/ipex/offer", hby=hby, notifier=notifier, rgy=rgy))
    exc.addHandler(IpexHandler(resource="/ipex/agree", hby=hby, notifier=notifier, rgy=rgy))
    grantHandler = IpexHandler(resource="/ipex/grant", hby=hby, notifier=notifier, rgy=rgy)
    exc.addHandler(grantHandler)
    exc.addHandler(IpexHandler(resource="/ipex/admit", hby=hby, notifier=notifier, rgy=rgy))
    exc.addHandler(IpexHandler(resource="/ipex/spurn", hby=hby, notifier=notifier, rgy=rgy))

    # Auxiliary qry/rpy messages remain outside the hash-chained IPEX log.
    auxiliary = auxing.loadAuxiliaryHandlers(hby=hby)
    auxiliary.exc = exc
    auxiliary.grantProofTimeout = grantProofTimeout
    grantHandler.auxiliary = auxiliary
    return auxiliary
