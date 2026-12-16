# -*- encoding: utf-8 -*-
"""
tests.acdc.test_ipexing module

"""
from copy import deepcopy
from datetime import timedelta
from collections import deque
from types import SimpleNamespace

import pysodium
import pytest
from keri import Ilks, Kinds, Vrsn_2_0
from keri.acdc import (IpexHandler, Regery, Registrar, SchemaEvaluator, acdcagg,
                       acdcatt, acdcmap,
                       blindate, apply as ipexApply, admit as ipexAdmit,
                       agree as ipexAgree, dhkeQuery, dhkeReply, grant as ipexGrant,
                       loadHandlers, offer as ipexOffer, regcept,
                       spurn as ipexSpurn)
from keri.acdc.ipexing import _validDisclosurePath
from keri.app import openCF, openHby
from keri.core import (Aggor, Blinder, Codens, Compactor, Counter, Diger, Encrypter, GenDex,
                       Kevery, Kramer, Noncer, Number, Parser, Schemer, SealEvent,
                       SealSource, Salter, messagize, SerderKERI, Serdery, Texter, exchange)
from keri.db import reopenDB
from keri.acdc import chaining
from keri.acdc.chaining import Verdicts
from keri.kering import (Colds, InvalidCredentialStateError,
                         MissingAnchorError, MissingChainError,
                         MissingSignatureError, sniff)
from keri.help import helping
from keri.peer import Exchanger, cloneMessage, serializeMessage
from keri.recording import TxnMsgCacheRecord

# Patch it to a function to assert correct behavior
class Recorder:
    """Collect notifier payloads emitted during dispatch tests."""

    def __init__(self):
        """Initialize an empty recorder."""
        self.items = []

    def add(self, attrs):
        """Append one notifier payload."""
        self.items.append(attrs)

# Helper functions
def _serder(stream):
    """Extract the message serder from a bare or nested artifact stream."""
    ims = bytearray(stream.raw) if hasattr(stream, "raw") else bytearray(stream)
    if ims and sniff(ims) != Colds.msg:
        ctr = Counter(qb64b=ims, version=Vrsn_2_0, strip=True)
        if ctr.name in (
            Codens.NonNativeBodyGroup,
            Codens.BigNonNativeBodyGroup
        ):
            return Serdery(version=Vrsn_2_0).reap(ims=Texter(qb64b=ims, strip=True).raw,
                                                  genus=GenDex.KERI,
                                                  svrsn=Vrsn_2_0)
        if ims and sniff(ims) != Colds.msg:
            ctr = Counter(qb64b=ims, version=Vrsn_2_0, strip=True)
            if ctr.name in (
                Codens.NonNativeBodyGroup,
                Codens.BigNonNativeBodyGroup
            ):
                return Serdery(version=Vrsn_2_0).reap(ims=Texter(qb64b=ims, strip=True).raw,
                                                      genus=GenDex.KERI,
                                                      svrsn=Vrsn_2_0)

    return Serdery(version=Vrsn_2_0).reap(ims=ims,
                                          genus=GenDex.KERI,
                                          svrsn=Vrsn_2_0)


def _nest(stream):
    """Wrap an artifact as a parser-friendly V2 nested substream."""
    raw = bytes(stream.raw) if hasattr(stream, "raw") else bytes(stream)
    serder = _serder(raw)
    body = raw[:serder.size]
    atc = raw[serder.size:]
    if serder.kind != Kinds.cesr:
        body = Counter.enclose(qb64=Texter(raw=body).qb64b,
                               code=Codens.NonNativeBodyGroup,
                               version=Vrsn_2_0)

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
    return Counter.enclose(qb64=nested,
                           code=Codens.BodyWithAttachmentGroup,
                           version=Vrsn_2_0)


def _proofed(acdc, *proofs, anchors=None):
    """Attach one node-local registry proof group to a disclosed ACDC stream."""
    # Start with each disclosed blinded-state proof owned by this ACDC node.
    bonds = [proof.data for proof in proofs]

    # Carry the KEL source that existed before the Grant reached KRAM.
    for hab, stream in anchors or []:
        anchor = _serder(stream)
        bonds.append(SealEvent(i=hab.pre, s=anchor.snh, d=anchor.said))

    # Keep every node-local proof in the ACDC's nested attachment group.
    return messagize(serder=acdc,
                     bonds=bonds,
                     framed=False,
                     gvrsn=Vrsn_2_0)


def _signed(acdc, hab):
    """Attach the issuer's current signature factor to an ACDC."""
    if not hab.kever.prefixer.transferable:
        return messagize(
            serder=acdc,
            cigars=hab.sign(ser=acdc.raw, indexed=False),
            framed=False,
            gvrsn=Vrsn_2_0,
        )

    return messagize(
        serder=acdc,
        tsgs=[(hab.kever.prefixer,
               Number(sn=hab.kever.lastEst.s),
               Diger(qb64=hab.kever.lastEst.d),
               hab.sign(ser=acdc.raw, indexed=True))],
        framed=False,
        gvrsn=Vrsn_2_0,
    )


def _anchor(hab, registry, serder, *, framed=False):
    """Create a KEL interaction event that seals one registry event."""
    seal = dict(i=registry.regk, s=serder.sad["n"], d=serder.said)
    anc = hab.interact(data=[seal], framed=framed, gvrsn=Vrsn_2_0)
    assert registry.anchorMsg(serder.said) is True
    return anc


def _edge(label, node, *, op=None, schema=None):
    """Create a simple edge block that points at another disclosed ACDC node."""
    target = dict(d="", n=node.said)
    if op is not None:
        target["o"] = op
    if schema is not None:
        target["s"] = schema
    return dict(d="", **{label: target})

# Tests
def test_ipex_v2_builders_parse_happypath():
    """Build each V2 IPEX verb and prove the resulting streams parse cleanly."""
    with openHby(name="ipex-v2-builders",
                 base="test") as hby:

        # Create hab
        hab = hby.makeHab(name="test")

        # Build artifacts
        registry = regcept(israid=hab.pre)
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", role="member"),
                       iseaid=hab.pre)
        # Extract schema from acdc
        schema = acdc.sad["s"]["$id"]

        # Build apply message
        applyExn, applyAtc = ipexApply(hab=hab,
                                          recp=hab.pre,
                                          message="Please issue a credential",
                                          attrs=dict(role="member"),
                                          ax=[False],
                                          modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))

        # Build Offer message chained to apply
        offerExn, offerAtc = ipexOffer(hab=hab,
                                       message="Here is the offered credential",
                                       origin=acdc,
                                       ax=[False],
                                       apply=applyExn)

        # Build an agree chained to the offer
        agreeExn, agreeAtc = ipexAgree(hab=hab,
                                          message="I agree to the offer",
                                          offer=offerExn)

        # Build the grant chained to the agree
        grantExn, grantAtc = ipexGrant(hab=hab,
                                          recp=hab.pre,
                                          message="Here is the granted credential",
                                          origin=_signed(acdc, hab),
                                          ax=[False],
                                          agree=agreeExn)

        # Build the admit chained to the grant
        loadHandlers(hby=hby, exc=hby.exc, notifier=Recorder())
        for exn, atc in ((applyExn, applyAtc), (offerExn, offerAtc),
                         (agreeExn, agreeAtc), (grantExn, grantAtc)):
            hby.psr.parse(ims=bytearray(exn.raw) + atc, framed=False)
        admitExn, admitAtc = ipexAdmit(hab=hab,
                                          message="Thanks for the credential",
                                          grant=grantExn)

        # Build the spurn chained to the apply
        spurnExn, spurnAtc = ipexSpurn(hab=hab,
                                          message="No thanks",
                                          spurned=applyExn)

        # Iterate through each message, assert version and receiver field
        for serder in (applyExn, offerExn, agreeExn,
                       grantExn, admitExn, spurnExn):
            assert serder.pvrsn == Vrsn_2_0
            assert "ri" in serder.ked
            assert "rp" not in serder.ked

        # Apply opens the transaction. Every linked response is an EXN whose
        # exchange ID is the opening XIP's SAID.
        assert applyExn.ilk == Ilks.xip
        assert "x" not in applyExn.ked
        assert "p" not in applyExn.ked
        for serder in (offerExn, agreeExn, grantExn, admitExn, spurnExn):
            assert serder.ilk == Ilks.exn
            assert serder.ked["x"] == applyExn.said

        # Assert fields
        assert applyExn.ked["a"]["m"] == "Please issue a credential"    # message
        assert applyExn.ked["a"]["ax"] == [False]
        assert applyExn.ked["q"]["dp"] == [[[schema, "/", ["a/role"]]]]

        assert offerExn.ked["a"]["m"] == "Here is the offered credential"
        assert offerExn.ked["a"]["ax"] == [False]
        assert offerExn.ked["a"]["o"] == [acdc.said]
        assert offerExn.ked["p"] == applyExn.said       # prior
        assert offerExn.ked["q"]["dp"] == applyExn.ked["q"]["dp"]

        assert agreeExn.ked["a"]["m"] == "I agree to the offer"
        assert agreeExn.ked["p"] == offerExn.said
        assert agreeExn.ked["q"]["dp"] == [[]]  # ditto the prior dp

        assert grantExn.ked["a"]["m"] == "Here is the granted credential"
        assert grantExn.ked["a"]["o"] == [acdc.said]
        assert grantExn.ked["a"]["ax"] == [False]
        assert "iss" not in grantExn.ked["a"]
        assert "anc" not in grantExn.ked["a"]
        assert grantExn.ked["p"] == agreeExn.said
        assert grantExn.ked["q"]["dp"] == [[]]  # ditto the prior dp

        assert admitExn.ked["a"]["m"] == "Thanks for the credential"
        assert admitExn.ked["p"] == grantExn.said

        assert spurnExn.ked["a"]["m"] == "No thanks"
        assert spurnExn.ked["p"] == applyExn.said

        # Parse the full stream for each exchange
        # Apply
        applyIms = bytearray(applyExn.raw)
        applyIms.extend(applyAtc)
        applyResults = Parser().parse(ims=applyIms,
                                                      framed=False,
                                                      processive=False)
        assert applyIms == bytearray()
        assert len(applyResults) == 1
        applyResult = applyResults[0]

        assert applyResult.serder.said == applyExn.said
        assert applyResult.serder.ked["r"] == "/ipex/apply"
        assert applyResult.serder.ked["a"] == applyExn.ked["a"]
        assert applyResult.nests == []     # No nested substream

        # Offer
        offerIms = bytearray(offerExn.raw)
        offerIms.extend(offerAtc)
        offerResults = Parser().parse(ims=offerIms,
                                                      framed=False,
                                                      processive=False)
        assert offerIms == bytearray()
        assert len(offerResults) == 1
        offerResult = offerResults[0]

        assert offerResult.serder.said == offerExn.said
        assert offerResult.serder.ked["r"] == "/ipex/offer"
        assert offerResult.serder.ked["a"] == offerExn.ked["a"]
        assert offerResult.serder.ked["p"] == applyExn.said
        assert offerResult.nests == []

        # Agree
        agreeIms = bytearray(agreeExn.raw)
        agreeIms.extend(agreeAtc)
        agreeResults = Parser().parse(ims=agreeIms,
                                                      framed=False,
                                                      processive=False)
        assert agreeIms == bytearray()
        assert len(agreeResults) == 1
        agreeResult = agreeResults[0]

        assert agreeResult.serder.said == agreeExn.said
        assert agreeResult.serder.ked["r"] == "/ipex/agree"
        assert agreeResult.serder.ked["a"] == agreeExn.ked["a"]
        assert agreeResult.serder.ked["p"] == offerExn.said
        assert agreeResult.nests == []

        # Grant
        grantIms = bytearray(grantExn.raw)
        grantIms.extend(grantAtc)
        grantResults = Parser().parse(ims=grantIms,
                                                      framed=False,
                                                      processive=False)
        assert grantIms == bytearray()
        assert len(grantResults) == 1
        grantResult = grantResults[0]

        assert grantResult.serder.said == grantExn.said
        assert grantResult.serder.ked["r"] == "/ipex/grant"
        assert grantResult.serder.ked["a"] == grantExn.ked["a"]
        assert grantResult.serder.ked["p"] == agreeExn.said
        assert [nest.serder.said for nest in grantResult.nests] == [acdc.said]

        # Admit
        admitIms = bytearray(admitExn.raw)
        admitIms.extend(admitAtc)
        admitResults = Parser().parse(ims=admitIms,
                                                      framed=False,
                                                      processive=False)
        assert admitIms == bytearray()
        assert len(admitResults) == 1
        admitResult = admitResults[0]

        assert admitResult.serder.said == admitExn.said
        assert admitResult.serder.ked["r"] == "/ipex/admit"
        assert admitResult.serder.ked["a"] == admitExn.ked["a"]
        assert admitResult.serder.ked["p"] == grantExn.said
        assert admitResult.nests == []

        # Spurn
        spurnIms = bytearray(spurnExn.raw)
        spurnIms.extend(spurnAtc)
        spurnResults = Parser().parse(ims=spurnIms,
                                                      framed=False,
                                                      processive=False)
        assert spurnIms == bytearray()
        assert len(spurnResults) == 1
        spurnResult = spurnResults[0]

        assert spurnResult.serder.said == spurnExn.said
        assert spurnResult.serder.ked["r"] == "/ipex/spurn"
        assert spurnResult.serder.ked["a"] == spurnExn.ked["a"]
        assert spurnResult.serder.ked["p"] == applyExn.said
        assert spurnResult.nests == []


def test_ipex_v2_rejects_empty_ax_list():
    """Single-DAG IPEX requires exactly one boolean when ax is present."""
    with openHby(name="ipex-v2-empty-ax",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        schema = acdcmap(israid=hab.pre,
                         attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                         iseaid=hab.pre).sad["s"]["$id"]

        with pytest.raises(ValueError):
            ipexApply(hab=hab,
                      recp=hab.pre,
                      message="Please issue a credential",
                      ax=[],
                      modifiers=dict(dp=[[[schema, "/", []]]]))


def test_ipex_v2_ax_public_parameter_validation():
    """Builders accept only an optional, one-boolean ax public parameter."""
    with openHby(name="ipex-v2-ax-parameter",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="sender")
        recipient = hby.makeHab(name="recipient")
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=recipient.pre)
        schema = acdc.sad["s"]["$id"]
        dp = dict(dp=[[[schema, "/", []]]])

        sn = hab.kever.sn
        omitted, omittedAtc = ipexApply(hab=hab,
                                        recp=recipient.pre,
                                        message="No anchoring preference",
                                        modifiers=dp)
        optional, optionalAtc = ipexApply(hab=hab,
                                          recp=recipient.pre,
                                          message="Anchoring is optional",
                                          modifiers=dp,
                                          ax=[False])
        assert "ax" not in omitted.ked["a"]
        assert optional.ked["a"]["ax"] == [False]
        assert hab.kever.sn == sn

        for exn, atc in ((omitted, omittedAtc), (optional, optionalAtc)):
            result = Parser(version=Vrsn_2_0).parse(
                ims=bytearray(exn.raw) + atc,
                framed=False,
                processive=False)[0]
            assert result.sscs == []
            assert len(result.tsgs) == 1

        # Test malformed ax values
        malformed = ([], [True, False], True, ["true"])
        for ax in malformed:
            with pytest.raises(ValueError):
                ipexApply(hab=hab,
                          recp=recipient.pre,
                          message="Malformed anchoring preference",
                          modifiers=dp,
                          ax=ax)
            with pytest.raises(ValueError):
                ipexOffer(hab=hab,
                          recp=recipient.pre,
                          message="Malformed anchoring preference",
                          origin=acdc,
                          modifiers=dp,
                          ax=ax)
            with pytest.raises(ValueError):
                ipexGrant(hab=hab,
                          recp=recipient.pre,
                          message="Malformed anchoring preference",
                          origin=acdc,
                          ax=ax)

        # ax is a reserved attribute and cannot be set in attrs
        with pytest.raises(ValueError):
            # Validate Apply
            ipexApply(hab=hab,
                      recp=recipient.pre,
                      message="Reserved attribute",
                      modifiers=dp,
                      attrs=dict(ax=[True]))
        with pytest.raises(ValueError):
            # Validate Offer
            ipexOffer(hab=hab,
                      recp=recipient.pre,
                      message="Reserved attribute",
                      origin=acdc,
                      modifiers=dp,
                      attrs=dict(ax=[True]))
        with pytest.raises(ValueError):
            # Validate Grant
            ipexGrant(hab=hab,
                      recp=recipient.pre,
                      message="Reserved attribute",
                      origin=acdc,
                      attrs=dict(ax=[True]))


def test_ipex_v2_ax_echo_and_anchor_construction():
    """Truthy negotiation is echoed and only binding replies create KEL anchors."""
    with openHby(name="ipex-v2-ax-builders",
                 base="test",
                 version=Vrsn_2_0) as hby:
        grantor = hby.makeHab(name="grantor")
        applicant = hby.makeHab(name="applicant")
        acdc = acdcmap(israid=grantor.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=applicant.pre)
        schema = acdc.sad["s"]["$id"]
        dp = dict(dp=[[[schema, "/", [""]]]])

        # Apply opens a truthy negotiation but does not bind or anchor itself.
        applicantSn = applicant.kever.sn
        applyExn, applyAtc = ipexApply(hab=applicant,
                                       recp=grantor.pre,
                                       message="Please anchor this exchange",
                                       modifiers=dp,
                                       ax=[True])
        assert applicant.kever.sn == applicantSn

        # Prior-linked builders must preserve the truthy anchoring requirement.
        with pytest.raises(ValueError):
            ipexOffer(hab=grantor,
                      message="Missing echo",
                      origin=acdc,
                      apply=applyExn)
        with pytest.raises(ValueError):
            ipexOffer(hab=grantor,
                      message="False echo",
                      origin=acdc,
                      apply=applyExn,
                      ax=[False])
        with pytest.raises(ValueError):
            ipexGrant(hab=grantor,
                      recp=applicant.pre,
                      message="Missing direct-grant echo",
                      origin=acdc,
                      apply=applyExn)

        # Offer echoes ax while remaining a non-binding negotiation message.
        grantorSn = grantor.kever.sn
        offerExn, offerAtc = ipexOffer(hab=grantor,
                                       message="Anchored offer",
                                       origin=acdc,
                                       apply=applyExn,
                                       ax=[True])
        assert grantor.kever.sn == grantorSn

        # Agree inherits ax and creates the applicant's first binding anchor.
        agreeExn, agreeAtc = ipexAgree(hab=applicant,
                                       message="Anchored agreement",
                                       offer=offerExn)
        assert agreeExn.ked["a"]["ax"] == [True]
        assert applicant.kever.sn == applicantSn + 1

        with pytest.raises(ValueError):
            ipexGrant(hab=grantor,
                      recp=applicant.pre,
                      message="Missing agreement echo",
                      origin=acdc,
                      agree=agreeExn)

        # Grant and Admit preserve ax and anchor each party's binding response.
        grantExn, grantAtc = ipexGrant(hab=grantor,
                                       recp=applicant.pre,
                                       message="Anchored grant",
                                       origin=_signed(acdc, grantor),
                                       agree=agreeExn,
                                       ax=[True])
        loadHandlers(hby=hby, exc=hby.exc, notifier=Recorder())
        for exn, atc in ((applyExn, applyAtc), (offerExn, offerAtc),
                         (agreeExn, agreeAtc), (grantExn, grantAtc)):
            hby.psr.parse(ims=bytearray(exn.raw) + atc, framed=False)
        admitExn, admitAtc = ipexAdmit(hab=applicant,
                                       message="Anchored admission",
                                       grant=grantExn)
        assert grantExn.ked["a"]["ax"] == [True]
        assert admitExn.ked["a"]["ax"] == [True]

        # Negotiation messages carry signatures; anchored binding replies use
        # only their stronger KEL source seals for sender authentication.
        signaling = ((applyExn, applyAtc), (offerExn, offerAtc))
        binding = ((agreeExn, agreeAtc), (grantExn, grantAtc), (admitExn, admitAtc))
        for exn, atc in signaling:
            result = Parser(version=Vrsn_2_0).parse(
                ims=bytearray(exn.raw) + atc,
                framed=False,
                processive=False)[0]
            assert result.sscs == []
            assert len(result.tsgs) == 1

        for exn, atc in binding:
            result = Parser(version=Vrsn_2_0).parse(
                ims=bytearray(exn.raw) + atc,
                framed=False,
                processive=False)[0]
            assert len(result.sscs) == 1
            assert result.tsgs == []
            number, diger = result.sscs[0]
            event = hby.db.evts.get(keys=(exn.pre, diger.qb64))
            assert hby.db.kels.getLast(keys=exn.pre, on=number.sn) == diger.qb64
            assert any(seal.get("d") == exn.said for seal in event.seals)

        # A grant may continue exactly one prior branch, never two at once.
        with pytest.raises(ValueError):
            ipexGrant(hab=grantor,
                      recp=applicant.pre,
                      message="Ambiguous prior",
                      origin=acdc,
                      agree=agreeExn,
                      apply=applyExn,
                      ax=[True])

        # A prior-linked grant cannot upgrade an optional negotiation to truthy ax.
        optionalApply, _ = ipexApply(hab=applicant,
                                      recp=grantor.pre,
                                      message="Optional direct grant",
                                      modifiers=dp,
                                      ax=[False])
        with pytest.raises(ValueError):
            ipexGrant(hab=grantor,
                      recp=applicant.pre,
                      message="Direct grant invents anchoring",
                      origin=acdc,
                      apply=optionalApply,
                      ax=[True])

        optionalOffer, _ = ipexOffer(hab=grantor,
                                      message="Optional offer",
                                      origin=acdc,
                                      apply=optionalApply,
                                      ax=[False])
        optionalAgree, _ = ipexAgree(hab=applicant,
                                      message="Optional agreement",
                                      offer=optionalOffer)
        # The same no-upgrade rule holds after an Offer/Agree branch.
        with pytest.raises(ValueError):
            ipexGrant(hab=grantor,
                      recp=applicant.pre,
                      message="Grant invents anchoring after agreement",
                      origin=acdc,
                      agree=optionalAgree,
                      ax=[True])


def test_ipex_v2_establishment_only_anchor_construction():
    """Establishment-only senders anchor binding exchanges with rotations."""
    with openHby(name="ipex-v2-est-only-anchor",
                 base="test",
                 version=Vrsn_2_0) as hby:
        # Only the grantor opts into the establishment-only KEL policy.
        grantor = hby.makeHab(name="grantor", estOnly=True)
        recipient = hby.makeHab(name="recipient")

        # Use a simple single-node DAG so this test isolates anchor construction.
        acdc = acdcmap(israid=grantor.pre,
                       attribute=dict(d="", role="member"),
                       iseaid=recipient.pre)

        # Establishment-only AIDs authenticate direct issuer anchors with a
        # rotation, so seal the disclosed ACDC before constructing the grant.
        issuerAnchor = _serder(grantor.rotate(data=[dict(d=acdc.said)],
                                               gvrsn=Vrsn_2_0))
        authenticatedAcdc = messagize(
            serder=acdc,
            bonds=SealSource(s=issuerAnchor.snh, d=issuerAnchor.said),
            framed=False,
            gvrsn=Vrsn_2_0,
        )
        priorSn = grantor.kever.sn

        # A truthy bare grant requires _sign to create the grantor's KEL anchor.
        grantExn, grantAtc = ipexGrant(hab=grantor,
                                       recp=recipient.pre,
                                       message="Establishment-only anchored grant",
                                       origin=authenticatedAcdc,
                                       ax=[True])

        # EO makes the newly accepted anchor a rotation at the next sequence number.
        anchor = grantor.kever.serder
        assert anchor.ilk == Ilks.rot
        assert anchor.sn == priorSn + 1

        # The rotation must commit to this exact grant rather than the ACDC SAID.
        assert any(seal.get("d") == grantExn.said for seal in anchor.seals)

        # First parse without dispatch so the generated attachment groups are inspectable.
        result = Parser(version=Vrsn_2_0).parse(
            ims=bytearray(grantExn.raw) + grantAtc,
            framed=False,
            processive=False)[0]

        # SealSource identifies the rotation that carries the grant commitment.
        assert len(result.sscs) == 1
        number, diger = result.sscs[0]
        assert number.sn == anchor.sn
        assert diger.qb64 == anchor.said

        # The source seal replaces a redundant sender signature on the EXN.
        assert result.tsgs == []

        # Finally dispatch the stream to prove the V2 handler accepts this proof.
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)
        ims = bytearray(grantExn.raw) + grantAtc
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(grantExn.said,)) is not None


def test_ipex_v2_accepts_historical_anchor_after_rotation():
    """A valid historical source anchor survives a later key rotation."""
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }

    with (openHby(name="ipex-v2-stale-anchor",
                  base="test",
                  version=Vrsn_2_0) as hby,
          openCF(name="ipex-v2-stale-anchor", base="test", temp=True) as cf):
        grantor = hby.makeHab(name="grantor")
        recipient = hby.makeHab(name="recipient")
        acdc = acdcmap(israid=grantor.pre,
                       attribute=dict(d="", role="member"),
                       iseaid=recipient.pre)

        # Give the disclosed ACDC its own durable issuer authentication so the
        # test isolates rotation of the outer grant anchor.
        issuerAnchor = _serder(grantor.interact(data=[dict(d=acdc.said)],
                                                gvrsn=Vrsn_2_0))
        authenticatedAcdc = messagize(
            serder=acdc,
            bonds=SealSource(s=issuerAnchor.snh, d=issuerAnchor.said),
            framed=False,
            gvrsn=Vrsn_2_0,
        )

        # The builder creates an interaction after the current establishment
        # event and points the grant's source couple at that interaction.
        grantExn, grantAtc = ipexGrant(hab=grantor,
                                       recp=recipient.pre,
                                       message="Anchor predates rotation",
                                       origin=authenticatedAcdc,
                                       ax=[True])
        parsed = Parser(version=Vrsn_2_0).parse(
            ims=bytearray(grantExn.raw) + grantAtc,
            framed=False,
            processive=False)[0]
        anchorSn = parsed.sscs[0][0].sn

        # Rotating before first delivery advances lastEst beyond the event that
        # anchored the grant without invalidating the historical commitment.
        grantor.rotate(gvrsn=Vrsn_2_0)
        assert anchorSn < grantor.kever.lastEst.s

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)
        cf.put(kramConfig)
        kvy = Kevery(db=hby.db,
                     lax=False,
                     local=False,
                     kramer=Kramer(db=hby.db, cf=cf),
                     exc=exc)

        # KRAM establishes receipt-time freshness and authenticates the historical
        # seal. IPEX must preserve its perpetual verifiability after rotation.
        ims = bytearray(grantExn.raw) + grantAtc
        Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(grantExn.said,)) is not None
        assert recorder.items == [{"r": "/xip/ipex/grant",
                                   "d": grantExn.said,
                                   "m": "Anchor predates rotation"}]


def test_ipex_v2_anchored_flows_through_kram(fakeHelpingClock):
    """Two parties exchange anchored IPEX messages through their own KRAMs."""
    # Enable KRAM so each receiving party applies replay and timing checks before
    # handing an authenticated EXN to its local IPEX behavior.
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            # Use the wildcard timing policy because this test exercises several
            # IPEX routes and is concerned with valid, current messages.
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }
    # Keep all generated message timestamps deterministic and strictly ordered.
    clock = fakeHelpingClock

    # Give each party an independent database so no KEL or EXN evidence is
    # available to the other party unless this test explicitly transfers it.
    with (openHby(name="ipex-v2-anchored-kram-grantor",
                  base="test",
                  version=Vrsn_2_0) as grantorHby,
          openHby(name="ipex-v2-anchored-kram-applicant",
                  base="test",
                  version=Vrsn_2_0) as applicantHby):
        # The grantor controls the credential and sends offer/grant messages.
        grantor = grantorHby.makeHab(name="grantor")
        # The applicant requests, agrees to, and admits the disclosure.
        applicant = applicantHby.makeHab(name="applicant")

        # Build one non-registry ACDC so this test isolates direct KEL anchoring
        # and does not depend on the separate TEL-evidence workflow.
        acdc = acdcmap(israid=grantor.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=applicant.pre)
        # Reuse the generated schema SAID in each apply/offer disclosure request.
        schema = acdc.sad["s"]["$id"]
        # Request the root of the one-node DAG without selecting extra fields.
        dp = dict(dp=[[[schema, "/", []]]])

        # Install an inbound IPEX handler and notification recorder for the
        # grantor's side of the exchange.
        grantorRecorder = Recorder()
        grantorExc = Exchanger(hby=grantorHby, handlers=[])
        loadHandlers(hby=grantorHby, exc=grantorExc, notifier=grantorRecorder)

        # Install a separate inbound IPEX handler and recorder for the applicant.
        applicantRecorder = Recorder()
        applicantExc = Exchanger(hby=applicantHby, handlers=[])
        loadHandlers(hby=applicantHby, exc=applicantExc, notifier=applicantRecorder)

        # These KEL-only processors model each party learning the other party's
        # public key-event history before authenticating an inbound EXN.
        grantorRemoteKvy = Kevery(db=grantorHby.db, lax=False, local=False)
        applicantRemoteKvy = Kevery(db=applicantHby.db, lax=False, local=False)

        # Each Habery gets its own KRAM configuration and therefore maintains its
        # own replay/timing state for messages received by that party.
        with (openCF(name="ipex-v2-anchored-kram-grantor",
                     base="test", temp=True) as grantorCf,
              openCF(name="ipex-v2-anchored-kram-applicant",
                     base="test", temp=True) as applicantCf):
            # Store the same policy independently for each participant.
            grantorCf.put(kramConfig)
            applicantCf.put(kramConfig)

            # A sender first processes its own outbound EXN so its private
            # database contains the prior when a response later comes back.
            grantorSelfExc = Exchanger(hby=grantorHby, handlers=[])
            applicantSelfExc = Exchanger(hby=applicantHby, handlers=[])
            grantorSelfKvy = Kevery(db=grantorHby.db,
                                    lax=False,
                                    local=False,
                                    kramer=Kramer(db=grantorHby.db, cf=grantorCf),
                                    exc=grantorSelfExc)
            applicantSelfKvy = Kevery(db=applicantHby.db,
                                      lax=False,
                                      local=False,
                                      kramer=Kramer(db=applicantHby.db, cf=applicantCf),
                                      exc=applicantSelfExc)

            # These are the real inbound pipelines: KRAM authenticates and checks
            # the message, then the party's IPEX handler validates the workflow.
            grantorInboundKvy = Kevery(db=grantorHby.db,
                                       lax=False,
                                       local=False,
                                       kramer=Kramer(db=grantorHby.db, cf=grantorCf),
                                       exc=grantorExc)
            applicantInboundKvy = Kevery(db=applicantHby.db,
                                         lax=False,
                                         local=False,
                                         kramer=Kramer(db=applicantHby.db, cf=applicantCf),
                                         exc=applicantExc)

            # Track the last KEL sequence number transferred in each direction so
            # every newly created rotation or interaction is published once.
            synced = {
                (grantor.pre, applicant.pre): -1,
                (applicant.pre, grantor.pre): -1,
            }

            # Map the sender AID to its local-send pipeline and the counterparty's
            # independent receive/KEL pipelines.
            pipelines = {
                grantor.pre: (grantorSelfKvy, applicantHby, applicant,
                              applicantRemoteKvy, applicantInboundKvy),
                applicant.pre: (applicantSelfKvy, grantorHby, grantor,
                                 grantorRemoteKvy, grantorInboundKvy),
            }

            def publishKel(sender, receiver, remoteKvy):
                """Transfer every new sender KEL event to the receiving party."""
                # Resume after the last event already delivered in this direction.
                first = synced[(sender.pre, receiver.pre)] + 1
                # Include the current event because an anchored builder may just
                # have appended the interaction that seals the EXN being sent.
                for sn in range(first, sender.kever.sn + 1):
                    # Clone the sender's event with its controller signatures.
                    event = sender.msgOwnEvent(sn=sn,
                                               framed=True,
                                               gvrsn=Vrsn_2_0)
                    # Ingest that public event into the counterparty's KEL.
                    ims = bytearray(event)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=remoteKvy)
                    # A fully consumed stream proves the event parsed successfully.
                    assert ims == bytearray()
                # Remember the new boundary for the next message in this direction.
                synced[(sender.pre, receiver.pre)] = sender.kever.sn

            def receive(exn, atc, sender):
                """Record an outbound EXN, transfer evidence, and receive it."""
                # Resolve the two independent pipelines from the actual sender.
                senderKvy, receiverHby, receiver, remoteKvy, receiverKvy = (
                    pipelines[sender.pre]
                )
                # Combine the EXN body with signatures, source couples, and nests.
                msg = bytearray(exn.raw) + atc
                # Parse a non-processive copy so assertions can inspect attachments
                # without mutating either party's database.
                result = Parser(version=Vrsn_2_0).parse(
                    ims=bytearray(msg),
                    framed=False,
                    processive=False)[0]

                # Persist the outbound EXN locally so a later inbound reply can
                # resolve this message as its prior in the sender's own database.
                localIms = bytearray(msg)
                Parser(version=Vrsn_2_0).parse(ims=localIms, kvy=senderKvy)
                assert localIms == bytearray()

                # Publish the sender's KEL through the event that may anchor this
                # EXN before the counterparty attempts source-seal verification.
                publishKel(sender=sender, receiver=receiver, remoteKvy=remoteKvy)

                # Deliver the same wire message to the counterparty's KRAM-enabled
                # inbound pipeline, which dispatches it to that party's handler.
                inboundIms = bytearray(msg)
                Parser(version=Vrsn_2_0).parse(ims=inboundIms, kvy=receiverKvy)
                assert inboundIms == bytearray()
                # Successful IPEX verification must persist the EXN remotely.
                assert receiverHby.db.exns.get(keys=(exn.said,)) is not None
                return result

            # The applicant opens the full five-message flow and requests that
            # the later binding messages be anchored (`ax=[True]`).
            applyExn, applyAtc = ipexApply(hab=applicant,
                                           recp=grantor.pre,
                                           message="Request anchored disclosure",
                                           modifiers=dp,
                                           dt=helping.nowIso8601(),
                                           ax=[True])
            # Apply negotiates anchoring but does not itself make a commitment.
            assert receive(applyExn, applyAtc, applicant).sscs == []

            # Give the offer a distinct timestamp within the same KRAM thread.
            clock.advance(milliseconds=1)
            # The grantor echoes the applicant's anchoring requirement.
            offerExn, offerAtc = ipexOffer(hab=grantor,
                                           message="Offer anchored disclosure",
                                           origin=acdc,
                                           apply=applyExn,
                                           dt=helping.nowIso8601(),
                                           ax=[True])
            # Offer also negotiates terms and therefore carries no source couple.
            assert receive(offerExn, offerAtc, grantor).sscs == []

            # Advance before the applicant creates its binding response.
            clock.advance(milliseconds=1)
            # Agree inherits truthy ax from the offer and anchors its own SAID in
            # a new event in the applicant's KEL.
            agreeExn, agreeAtc = ipexAgree(hab=applicant,
                                           message="Agree to anchored disclosure",
                                           offer=offerExn,
                                           dt=helping.nowIso8601())
            # The attached source couple identifies that applicant KEL event.
            assert len(receive(agreeExn, agreeAtc, applicant).sscs) == 1

            # Keep grant later than agree for KRAM's monotonic timing checks.
            clock.advance(milliseconds=1)
            # Grant discloses the ACDC and anchors the grantor's binding response.
            grantExn, grantAtc = ipexGrant(hab=grantor,
                                           recp=applicant.pre,
                                           message="Grant anchored disclosure",
                                           origin=_signed(acdc, grantor),
                                           agree=agreeExn,
                                           dt=helping.nowIso8601(),
                                           ax=[True])
            # Retain the parsed source couple for the later round-trip comparison.
            grantResult = receive(grantExn, grantAtc, grantor)
            assert len(grantResult.sscs) == 1

            # Advance before the final applicant response.
            clock.advance(milliseconds=1)
            # Admit inherits truthy ax and anchors acceptance in the applicant KEL.
            admitExn, admitAtc = ipexAdmit(hab=applicant,
                                           message="Admit anchored disclosure",
                                           grant=grantExn,
                                           dt=helping.nowIso8601())
            assert len(receive(admitExn, admitAtc, applicant).sscs) == 1

            # The applicant, as receiver of the grant, must retain its source
            # seal in the durable exchange-evidence store under the grantor.
            storedSources = applicantHby.db.ests.get(
                keys=(grantExn.said, grantor.pre))
            assert len(storedSources) == 1
            # Rebuild the accepted grant from the applicant's independent store.
            serialized = serializeMessage(applicantHby, grantExn.said, framed=True)
            # Parse the rebuilt wire message without dispatching it again.
            roundTrip = Parser(version=Vrsn_2_0).parse(
                ims=bytearray(serialized),
                framed=True,
                processive=False)[0]
            # Durable replay makes the source couple's implied sender explicit.
            assert len(roundTrip.ssts) == 1
            prefixer, number, diger = roundTrip.ssts[0]
            assert prefixer.qb64 == grantor.pre
            assert number.sn == grantResult.sscs[0][0].sn
            assert diger.qb64 == grantResult.sscs[0][1].qb64

            # Establish fresh current key states before starting another
            # signature-only negotiation after the prior flow's interactions.
            applicant.rotate(gvrsn=Vrsn_2_0)
            grantor.rotate(gvrsn=Vrsn_2_0)
            # Start a new transaction after both rotations.
            clock.advance(milliseconds=1)
            # The applicant opens a direct apply-to-grant path.
            directApply, directApplyAtc = ipexApply(hab=applicant,
                                                     recp=grantor.pre,
                                                     message="Request a direct anchored grant",
                                                     modifiers=dp,
                                                     dt=helping.nowIso8601(),
                                                     ax=[True])
            receive(directApply, directApplyAtc, applicant)

            # Place the direct grant after its apply.
            clock.advance(milliseconds=1)
            # The grantor skips offer/agree and links grant directly to apply.
            directGrant, directGrantAtc = ipexGrant(hab=grantor,
                                                     recp=applicant.pre,
                                                     message="Direct anchored grant",
                                                     origin=_signed(acdc, grantor),
                                                     apply=directApply,
                                                     dt=helping.nowIso8601(),
                                                     ax=[True])
            # The wire-level prior must be the direct apply's SAID.
            assert directGrant.ked["p"] == directApply.said
            # A truthy direct grant is binding and therefore carries one anchor.
            assert len(receive(directGrant, directGrantAtc, grantor).sscs) == 1

            # Place admit after its direct grant.
            clock.advance(milliseconds=1)
            # The applicant accepts the direct grant and echoes truthy ax.
            directAdmit, directAdmitAtc = ipexAdmit(hab=applicant,
                                                     message="Admit direct anchored grant",
                                                     grant=directGrant,
                                                     dt=helping.nowIso8601())
            assert directAdmit.ked["a"]["ax"] == [True]
            assert len(receive(directAdmit, directAdmitAtc, applicant).sscs) == 1

            # ax=False makes anchoring optional, so a valid extra source couple
            # remains acceptable even though the builder does not create one.
            clock.advance(milliseconds=1)
            # Build the optional grant body while discarding its original,
            # signature-only attachment stream.
            optional, _ = ipexGrant(hab=grantor,
                                     recp=applicant.pre,
                                     message="Optionally anchored grant",
                                     origin=acdc,
                                     dt=helping.nowIso8601(),
                                     ax=[False])
            # Manually create a valid grantor interaction that seals this EXN.
            anchor = _serder(grantor.interact(data=[dict(d=optional.said)],
                                               gvrsn=Vrsn_2_0))
            # Sign the unchanged EXN body with the grantor's current key state.
            sigers = grantor.sign(ser=optional.raw, indexed=True)
            # Construct the transferable signature group used by KRAM.
            tsgs = [(grantor.kever.prefixer,
                     Number(sn=grantor.kever.lastEst.s),
                     Diger(qb64=grantor.kever.lastEst.d),
                     sigers)]
            # Package the signature, optional source couple, and disclosed ACDC.
            optionalMsg = messagize(serder=optional,
                                     tsgs=tsgs,
                                     bonds=SealSource(s=anchor.snh, d=anchor.said),
                                     nests=[_nest(_signed(acdc, grantor))],
                                     framed=False,
                                     gvrsn=Vrsn_2_0)
            # `receive` expects only the attachment bytes after the EXN body.
            optionalAtc = bytearray(optionalMsg[optional.size:])
            optionalResult = receive(optional, optionalAtc, grantor)
            # Optional means an anchor is allowed, not that it must be absent.
            assert len(optionalResult.sscs) == 1

            # Rotate both parties before exercising the independent offer-first
            # flow so its signature state is independent of earlier interactions.
            applicant.rotate(gvrsn=Vrsn_2_0)
            grantor.rotate(gvrsn=Vrsn_2_0)
            clock.advance(milliseconds=1)
            # Offer opens this transaction, so it has no prior SAID.
            firstOffer, firstOfferAtc = ipexOffer(
                hab=grantor,
                recp=applicant.pre,
                message="Anchored offer-first exchange",
                origin=acdc,
                modifiers=dp,
                dt=helping.nowIso8601(),
                ax=[True])
            assert firstOffer.ilk == Ilks.xip
            # A bare offer negotiates anchoring but is not itself anchored.
            assert receive(firstOffer, firstOfferAtc, grantor).sscs == []

            # Advance before the applicant's binding agreement.
            clock.advance(milliseconds=1)
            # Agree links to the bare offer and creates an applicant KEL anchor.
            firstAgree, firstAgreeAtc = ipexAgree(
                hab=applicant,
                message="Agree to offer-first exchange",
                offer=firstOffer,
                dt=helping.nowIso8601())
            assert len(receive(firstAgree, firstAgreeAtc, applicant).sscs) == 1

            # Advance before the grantor discloses the credential.
            clock.advance(milliseconds=1)
            # Grant links to agree and commits the grantor to the disclosure.
            offerFirstGrant, offerFirstGrantAtc = ipexGrant(
                hab=grantor,
                recp=applicant.pre,
                message="Grant offer-first exchange",
                origin=_signed(acdc, grantor),
                agree=firstAgree,
                dt=helping.nowIso8601(),
                ax=[True])
            offerFirstGrantResult = receive(offerFirstGrant,
                                            offerFirstGrantAtc,
                                            grantor)
            assert len(offerFirstGrantResult.sscs) == 1

            # Advance before the applicant's final acceptance.
            clock.advance(milliseconds=1)
            # Admit links to the offer-first grant and anchors acceptance.
            offerFirstAdmit, offerFirstAdmitAtc = ipexAdmit(
                hab=applicant,
                message="Admit offer-first exchange",
                grant=offerFirstGrant,
                dt=helping.nowIso8601())
            offerFirstAdmitResult = receive(offerFirstAdmit,
                                            offerFirstAdmitAtc,
                                            applicant)
            assert len(offerFirstAdmitResult.sscs) == 1

            # Rotate again before the final independent grant-first transaction.
            applicant.rotate(gvrsn=Vrsn_2_0)
            grantor.rotate(gvrsn=Vrsn_2_0)
            clock.advance(milliseconds=1)
            # A bare grant both opens the thread and makes a binding disclosure,
            # so unlike a bare offer it immediately requires a source couple.
            bareGrant, bareGrantAtc = ipexGrant(
                hab=grantor,
                recp=applicant.pre,
                message="Anchored grant-first exchange",
                origin=_signed(acdc, grantor),
                dt=helping.nowIso8601(),
                ax=[True])
            assert bareGrant.ilk == Ilks.xip
            assert len(receive(bareGrant, bareGrantAtc, grantor).sscs) == 1

            # Advance before the applicant admits the bare grant.
            clock.advance(milliseconds=1)
            # Admit echoes truthy ax and records the applicant's acceptance anchor.
            bareAdmit, bareAdmitAtc = ipexAdmit(
                hab=applicant,
                message="Admit grant-first exchange",
                grant=bareGrant,
                dt=helping.nowIso8601())
            assert len(receive(bareAdmit, bareAdmitAtc, applicant).sscs) == 1

            # Prove the grantor handler saw only messages sent by the applicant.
            assert [item["r"] for item in grantorRecorder.items] == [
                "/xip/ipex/apply", "/exn/ipex/agree", "/exn/ipex/admit",
                "/xip/ipex/apply", "/exn/ipex/admit", "/exn/ipex/agree",
                "/exn/ipex/admit", "/exn/ipex/admit",
            ]
            # Prove the applicant handler saw only messages sent by the grantor.
            assert [item["r"] for item in applicantRecorder.items] == [
                "/exn/ipex/offer", "/exn/ipex/grant", "/exn/ipex/grant",
                "/xip/ipex/grant", "/xip/ipex/offer", "/exn/ipex/grant",
                "/xip/ipex/grant",
            ]


def test_ipex_v2_anchored_grant_waits_for_sender_kel_event(fakeHelpingClock):
    """An anchored grant remains retryable when its source event arrives later."""
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }

    with (openHby(name="ipex-v2-anchor-order-issuer",
                  base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-v2-anchor-order-recipient",
                  base="test",
                  version=Vrsn_2_0) as recipientHby):
        issuerHab = issuerHby.makeHab(name="issuer")
        recipientHab = recipientHby.makeHab(name="recipient")
        acdc = acdcmap(israid=issuerHab.pre,
                       attribute=dict(d="", role="member"),
                       iseaid=recipientHab.pre)

        remoteKvy = Kevery(db=recipientHby.db, lax=False, local=False)
        issuerInception = issuerHab.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
        Parser(version=Vrsn_2_0).parse(ims=bytearray(issuerInception), kvy=remoteKvy)

        recorder = Recorder()
        exc = Exchanger(hby=recipientHby, handlers=[])
        loadHandlers(hby=recipientHby, exc=exc, notifier=recorder)

        with openCF(name="ipex-v2-anchor-order", base="test", temp=True) as cf:
            cf.put(kramConfig)
            kvy = Kevery(db=recipientHby.db,
                         lax=False,
                         local=False,
                         kramer=Kramer(db=recipientHby.db, cf=cf),
                         exc=exc)

            grantExn, grantAtc = ipexGrant(hab=issuerHab,
                                           recp=recipientHab.pre,
                                           message="Anchor will arrive later",
                                           origin=_signed(acdc, issuerHab),
                                           dt=helping.nowIso8601(),
                                           ax=[True])
            anchorSn = issuerHab.kever.sn

            # Preserve the original wire message so retrieval can trigger an
            # unchanged redelivery after KRAM rejects the first attempt.
            grantMsg = bytearray(grantExn.raw) + grantAtc
            ims = bytearray(grantMsg)
            Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)

            assert ims == bytearray()
            assert recipientHby.db.exns.get(keys=(grantExn.said,)) is None
            # KRAM owns missing sender-key-state handling, so the message has
            # not reached Exchanger or either of its stores yet.
            assert recipientHby.db.epse.get(keys=(grantExn.said,)) is None
            assert recipientHby.db.ests.get(
                keys=(grantExn.said, issuerHab.pre)) == []
            assert list(kvy.cues) == [
                dict(kin="keystate", aid=issuerHab.pre, sn=anchorSn),
            ]
            assert list(exc.cues) == []

            # Simulate fulfillment of KRAM's cue by importing the exact event
            # named by the sender seal reference into the recipient's KEL.
            anchor = issuerHab.msgOwnEvent(sn=anchorSn, framed=True, gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(anchor), kvy=remoteKvy)
            kvy.cues.clear()

            # Redeliver the same grant after its referenced key state becomes
            # available; KRAM can now authenticate and dispatch it.
            ims = bytearray(grantMsg)
            Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)

            assert ims == bytearray()
            assert recipientHby.db.exns.get(keys=(grantExn.said,)) is not None
            assert recipientHby.db.epse.get(keys=(grantExn.said,)) is None
            assert len(recipientHby.db.ests.get(
                keys=(grantExn.said, issuerHab.pre))) == 1
            assert recorder.items == [
                {"r": "/xip/ipex/grant", "d": grantExn.said,
                 "m": "Anchor will arrive later"},
            ]
            assert list(exc.cues) == [
                dict(kin="saved", said=grantExn.said),
            ]


def test_ipex_v2_required_anchors_fail_closed_through_kram(fakeHelpingClock):
    """Required binding messages reject missing, incorrect, or unechoed anchors."""
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }

    with openHby(name="ipex-v2-ax-fail-closed",
                 base="test",
                 version=Vrsn_2_0) as hby:
        # Assign the IPEX roles and keep a third AID for the non-sender proof case.
        grantor = hby.makeHab(name="grantor")
        applicant = hby.makeHab(name="applicant")
        other = hby.makeHab(name="other")

        # Every forged grant below discloses this same valid single-node DAG.
        acdc = acdcmap(israid=grantor.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=applicant.pre)
        # Route authenticated messages into the real V2 IPEX handlers.
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        with openCF(name="ipex-v2-ax-fail-closed", base="test", temp=True) as cf:
            # Enable KRAM so the tests cover authentication before IPEX verification.
            cf.put(kramConfig)
            kvy = Kevery(db=hby.db,
                         lax=False,
                         local=False,
                         kramer=Kramer(db=hby.db, cf=cf),
                         exc=exc)

            def forged(exn, bond=None, hab=grantor):
                """Sign an exchange with a chosen sender source reference."""
                # Give the malformed IPEX body a valid signature from its declared sender.
                sigers = hab.sign(ser=exn.raw, indexed=True)

                # Reference the sender's current establishment state for that signature.
                tsgs = [(hab.kever.prefixer,
                         Number(sn=hab.kever.lastEst.s),
                         Diger(qb64=hab.kever.lastEst.d),
                         sigers)]

                # Grant verification still needs the disclosed ACDC; replies carry no nests.
                nests = ([_nest(_signed(acdc, grantor))]
                         if exn.ked["r"] == "/ipex/grant" else None)

                # Insert the selected bond independently of the valid signature material.
                return messagize(serder=exn,
                                  tsgs=tsgs,
                                  bonds=bond,
                                  nests=nests,
                                  framed=False,
                                  gvrsn=Vrsn_2_0)

            def deliver(msg):
                """Deliver one complete exchange through KRAM."""
                # Parser authenticates through KRAM and then invokes Exchanger/IPEX.
                ims = bytearray(msg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)

                # Consuming the stream proves parsing completed even when IPEX rejects it.
                assert ims == bytearray()

            def reject(exn, msg):
                """Deliver a forged exchange and assert it is not accepted."""
                deliver(msg)

                # A permanent semantic failure must be neither saved nor retryably escrowed.
                assert hby.db.exns.get(keys=(exn.said,)) is None
                assert hby.db.epse.get(keys=(exn.said,)) is None

            def response(verb, prior, message, echo=True):
                """Create an inbound binding reply with an optional ax echo."""
                # Omit ax only for the missing-echo cases; otherwise explicitly require it.
                attrs = dict(m=message)
                if echo:
                    attrs["ax"] = [True]

                # Preserve the prior's participants and transaction identifier.
                xid = prior.said if prior.ilk == Ilks.xip else prior.ked["x"]
                return exchange(sender=applicant.pre,
                                receiver=grantor.pre,
                                xid=xid,
                                prior=prior.said,
                                route=f"/ipex/{verb}",
                                stamp=helping.nowIso8601(),
                                attributes=attrs,
                                pvrsn=Vrsn_2_0,
                                gvrsn=Vrsn_2_0,
                                kind=applicant.kever.serder.kind)

            # Case 1: a truthy grant with only its valid signature lacks required KEL proof.
            missing, _ = ipexGrant(hab=grantor,
                                    recp=applicant.pre,
                                    message="Missing source couple",
                                    origin=acdc,
                                    dt=helping.nowIso8601(),
                                    ax=[True])
            grantor.rotate(gvrsn=Vrsn_2_0)
            reject(missing, forged(missing))

            # Case 2: the source sequence exists, but the supplied digest names no event there.
            badReference, _ = ipexGrant(hab=grantor,
                                         recp=applicant.pre,
                                         message="Wrong event reference",
                                         origin=acdc,
                                         dt=helping.nowIso8601(),
                                         ax=[True])
            grantor.rotate(gvrsn=Vrsn_2_0)
            wrong = SealSource(s=grantor.kever.serder.snh,
                               d=Diger(ser=b"not the referenced event").qb64)
            reject(badReference, forged(badReference, wrong))

            # Case 3: the referenced event exists but does not seal this grant's SAID.
            unsealedEvent, _ = ipexGrant(hab=grantor,
                                          recp=applicant.pre,
                                          message="Event omits the exchange SAID",
                                          origin=acdc,
                                          dt=helping.nowIso8601(),
                                          ax=[True])
            grantor.rotate(gvrsn=Vrsn_2_0)
            noDigest = SealSource(s=grantor.kever.serder.snh,
                                  d=grantor.kever.serder.said)
            reject(unsealedEvent, forged(unsealedEvent, noDigest))

            # Case 4: a valid event from another AID cannot satisfy the sender-KEL rule.
            nonSender, _ = ipexGrant(hab=grantor,
                                      recp=applicant.pre,
                                      message="Non-sender source triple",
                                      origin=acdc,
                                      dt=helping.nowIso8601(),
                                      ax=[True])
            grantor.rotate(gvrsn=Vrsn_2_0)
            otherAnchor = _serder(other.interact(data=[dict(d=nonSender.said)],
                                                  gvrsn=Vrsn_2_0))
            triple = SealEvent(i=other.pre,
                               s=otherAnchor.snh,
                               d=otherAnchor.said)
            reject(nonSender, forged(nonSender, triple))

            # Persist a truthy offer so each forged agree has a valid negotiated prior.
            fakeHelpingClock.advance(milliseconds=1)
            schema = acdc.sad["s"]["$id"]
            offerExn, offerAtc = ipexOffer(
                hab=grantor,
                recp=applicant.pre,
                message="Anchored offer",
                origin=acdc,
                modifiers=dict(dp=[[[schema, "/", [""]]]]),
                dt=helping.nowIso8601(),
                ax=[True])
            deliver(bytearray(offerExn.raw) + offerAtc)
            assert hby.db.exns.get(keys=(offerExn.said,)) is not None

            # Persist a truthy bare grant so each forged admit has a valid prior.
            fakeHelpingClock.advance(milliseconds=1)
            grantExn, grantAtc = ipexGrant(
                hab=grantor,
                recp=applicant.pre,
                message="Anchored grant",
                origin=_signed(acdc, grantor),
                dt=helping.nowIso8601(),
                ax=[True])
            deliver(bytearray(grantExn.raw) + grantAtc)
            assert hby.db.exns.get(keys=(grantExn.said,)) is not None

            # Apply the same three fail-closed checks to disclosee agree and admit replies.
            for verb, prior in (("agree", offerExn), ("admit", grantExn)):
                # A signature authenticates the sender but cannot replace the required anchor.
                fakeHelpingClock.advance(milliseconds=1)
                missingSource = response(verb, prior, f"{verb} missing source")
                reject(missingSource, forged(missingSource, hab=applicant))

                # Point at a real applicant event that seals the prior, not this reply.
                fakeHelpingClock.advance(milliseconds=1)
                wrongSource = response(verb, prior, f"{verb} wrong source")
                unrelated = _serder(applicant.interact(
                    data=[dict(d=prior.said)], gvrsn=Vrsn_2_0))
                bond = SealSource(s=unrelated.snh, d=unrelated.said)
                reject(wrongSource, forged(wrongSource, bond, hab=applicant))

                # Supply a valid anchor so rejection can only be caused by the omitted ax echo.
                fakeHelpingClock.advance(milliseconds=1)
                missingEcho = response(verb, prior, f"{verb} missing echo", echo=False)
                anchor = _serder(applicant.interact(
                    data=[dict(d=missingEcho.said)], gvrsn=Vrsn_2_0))
                bond = SealSource(s=anchor.snh, d=anchor.said)
                reject(missingEcho, forged(missingEcho, bond, hab=applicant))

            # Only the two valid priors should have reached the notification handler.
            assert [(item["r"], item["m"]) for item in recorder.items] == [
                ("/xip/ipex/offer", "Anchored offer"),
                ("/xip/ipex/grant", "Anchored grant"),
            ]


def test_ipex_v2_rejects_reply_only_ax_invention_through_kram(fakeHelpingClock):
    """Prior-linked replies cannot invent anchoring when their prior is false."""
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }

    with openHby(name="ipex-v2-ax-invention",
                 base="test",
                 version=Vrsn_2_0) as hby:
        grantor = hby.makeHab(name="grantor")
        applicant = hby.makeHab(name="applicant")
        acdc = acdcmap(israid=grantor.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=applicant.pre)
        schema = acdc.sad["s"]["$id"]

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        with openCF(name="ipex-v2-ax-invention", base="test", temp=True) as cf:
            cf.put(kramConfig)
            kvy = Kevery(db=hby.db,
                         lax=False,
                         local=False,
                         kramer=Kramer(db=hby.db, cf=cf),
                         exc=exc)

            def deliver(msg):
                """Deliver one complete message through KRAM."""
                ims = bytearray(msg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
                assert ims == bytearray()

            def anchoredReply(exn, hab=applicant, nests=None):
                """Attach the sender's valid source couple and signature."""
                anchor = _serder(hab.interact(data=[dict(d=exn.said)],
                                               gvrsn=Vrsn_2_0))
                sigers = hab.sign(ser=exn.raw, indexed=True)
                tsgs = [(hab.kever.prefixer,
                         Number(sn=hab.kever.lastEst.s),
                         Diger(qb64=hab.kever.lastEst.d),
                         sigers)]
                return messagize(serder=exn,
                                  tsgs=tsgs,
                                  bonds=SealSource(s=anchor.snh, d=anchor.said),
                                  nests=nests,
                                  framed=False,
                                  gvrsn=Vrsn_2_0)

            # Establish a valid optional Offer as the Agree's stored prior.
            offerExn, offerAtc = ipexOffer(hab=grantor,
                                           recp=applicant.pre,
                                           message="Optional offer",
                                           origin=acdc,
                                           modifiers=dict(dp=[[[schema, "/", [""]]]]),
                                           dt=helping.nowIso8601(),
                                           ax=[False])
            deliver(bytearray(offerExn.raw) + offerAtc)
            assert hby.db.exns.get(keys=(offerExn.said,)) is not None

            # A valid anchor cannot authorize Agree to upgrade the prior's ax.
            xid = offerExn.said
            inventedAgree = exchange(sender=applicant.pre,
                                      receiver=grantor.pre,
                                      xid=xid,
                                      prior=offerExn.said,
                                      route="/ipex/agree",
                                      stamp=helping.nowIso8601(),
                                      attributes=dict(m="Invented agree", ax=[True]),
                                      pvrsn=Vrsn_2_0,
                                      gvrsn=Vrsn_2_0,
                                      kind=applicant.kever.serder.kind)
            deliver(anchoredReply(inventedAgree))
            assert hby.db.exns.get(keys=(inventedAgree.said,)) is None

            # Establish a separate optional Apply for the direct Grant path.
            fakeHelpingClock.advance(milliseconds=1)
            applyExn, applyAtc = ipexApply(hab=applicant,
                                           recp=grantor.pre,
                                           message="Optional apply",
                                           modifiers=dict(dp=[[[schema, "/", [""]]]]),
                                           dt=helping.nowIso8601(),
                                           ax=[False])
            deliver(bytearray(applyExn.raw) + applyAtc)
            assert hby.db.exns.get(keys=(applyExn.said,)) is not None

            # A direct Grant linked to that Apply cannot invent truthy ax either.
            fakeHelpingClock.advance(milliseconds=1)
            xid = applyExn.said
            inventedGrant = exchange(sender=grantor.pre,
                                     receiver=applicant.pre,
                                     xid=xid,
                                     prior=applyExn.said,
                                     route="/ipex/grant",
                                     stamp=helping.nowIso8601(),
                                     attributes=dict(m="Invented grant",
                                                     o=[acdc.said],
                                                     ax=[True]),
                                     pvrsn=Vrsn_2_0,
                                     gvrsn=Vrsn_2_0,
                                     kind=grantor.kever.serder.kind)
            deliver(anchoredReply(inventedGrant,
                                  hab=grantor,
                                  nests=[_nest(_signed(acdc, grantor))]))
            assert hby.db.exns.get(keys=(inventedGrant.said,)) is None

            # Store a valid optional Grant as the final Admit's prior.
            grantExn, grantAtc = ipexGrant(hab=grantor,
                                           recp=applicant.pre,
                                           message="Optional grant",
                                           origin=_signed(acdc, grantor),
                                           dt=helping.nowIso8601(),
                                           ax=[False])
            deliver(bytearray(grantExn.raw) + grantAtc)
            assert hby.db.exns.get(keys=(grantExn.said,)) is not None

            # Admit inherits the Grant's optional state and cannot upgrade it.
            xid = grantExn.said
            inventedAdmit = exchange(sender=applicant.pre,
                                      receiver=grantor.pre,
                                      xid=xid,
                                      prior=grantExn.said,
                                      route="/ipex/admit",
                                      stamp=helping.nowIso8601(),
                                      attributes=dict(m="Invented admit", ax=[True]),
                                      pvrsn=Vrsn_2_0,
                                      gvrsn=Vrsn_2_0,
                                      kind=applicant.kever.serder.kind)
            deliver(anchoredReply(inventedAdmit))
            assert hby.db.exns.get(keys=(inventedAdmit.said,)) is None

            # Only the three valid optional messages reached the IPEX handler.
            assert [(item["r"], item["m"]) for item in recorder.items] == [
                ("/xip/ipex/offer", "Optional offer"),
                ("/xip/ipex/apply", "Optional apply"),
                ("/xip/ipex/grant", "Optional grant"),
            ]


def test_ipex_v2_grant_carries_multiple_dag_nodes():
    """Grant can carry multiple disclosed ACDC nodes in one origin DAG."""
    with openHby(name="ipex-v2-grant-updates",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        registry = regcept(israid=hab.pre)
        child = acdcmap(israid=hab.pre,
                        attribute=dict(d="", role="member"),
                        iseaid=hab.pre)
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       edge=_edge("holder", child),
                       iseaid=hab.pre)

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        grantExn, grantAtc = ipexGrant(hab=hab,
                                       recp=hab.pre,
                                       message="Here is the disclosed DAG",
                                       origin=_signed(acdc, hab),
                                       artifacts=[_signed(child, hab)],
                                       modifiers=dict(dp=[[
                                           [acdc.sad["s"]["$id"], "/", []],
                                           [child.sad["s"]["$id"], "/e/holder/_/", []],
                                       ]]))

        assert grantExn.ked["a"]["o"] == [acdc.said]
        assert "iss" not in grantExn.ked["a"]
        assert "anc" not in grantExn.ked["a"]

        grantIms = bytearray(grantExn.raw)
        grantIms.extend(grantAtc)
        grantResults = Parser(version=Vrsn_2_0).parse(ims=grantIms,
                                                      framed=False,
                                                      processive=False)
        assert grantIms == bytearray()
        assert len(grantResults) == 1
        assert [nest.serder.said for nest in grantResults[0].nests] == [
            acdc.said,
            child.said,
        ]

        dispatch = bytearray(grantExn.raw)
        dispatch.extend(grantAtc)
        Parser(version=Vrsn_2_0).parse(ims=dispatch, framed=False, exc=exc)
        assert dispatch == bytearray()

        storedGrant = hby.db.exns.get(keys=(grantExn.said,))
        assert storedGrant is not None
        assert storedGrant.ked["a"]["o"] == [acdc.said]
        assert "iss" not in storedGrant.ked["a"]


def test_ipex_v2_builders_reject_registry_events_as_disclosed_nodes():
    """Offer/grant builders must reject TEL events in disclosed DAG node slots."""
    with openHby(name="ipex-v2-bad-node-builder",
                 base="test",
                 version=Vrsn_2_0) as hby:
        holder = hby.makeHab(name="holder")
        verifier = hby.makeHab(name="verifier")
        acdc = acdcmap(israid=holder.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=holder.pre)
        rip = regcept(israid=holder.pre)

        with pytest.raises(ValueError, match="disclosed ACDC node"):
            ipexOffer(hab=holder,
                      recp=verifier.pre,
                      message="Here is the bad offer",
                      origin=rip,
                      modifiers=dict(dp=[[[acdc.sad["s"]["$id"], "/", []]]]))

        with pytest.raises(ValueError, match="disclosed ACDC nodes"):
            ipexGrant(hab=holder,
                      recp=verifier.pre,
                      message="Here is the bad grant",
                      origin=rip)

        with pytest.raises(ValueError, match="disclosed ACDC nodes"):
            ipexGrant(hab=holder,
                      recp=verifier.pre,
                      message="Here is the bad grant artifact",
                      origin=acdc,
                      artifacts=[rip])


def test_ipex_v2_offer_metadata_dag_binds_grant_nodes():
    """Offer metadata may expand into the same credential DAG in a Grant."""
    with (openHby(name="ipex-v2-offer-metadata-dag-holder",
                  base="test",
                  version=Vrsn_2_0) as holderHby,
          openHby(name="ipex-v2-offer-metadata-dag-verifier",
                  base="test",
                  version=Vrsn_2_0) as verifierHby):
        holder = holderHby.makeHab(name="holder")
        verifier = verifierHby.makeHab(name="verifier")

        # Build the credential DAG promised by the Offer
        child = acdcmap(israid=holder.pre,
                        uuid=Noncer().qb64,
                        attribute=dict(d="", u=Noncer().qb64, role="member"),
                        iseaid=verifier.pre)
        origin = acdcmap(israid=holder.pre,
                         uuid=Noncer().qb64,
                         attribute=dict(d="", u=Noncer().qb64, LEI="254900OPPU84GM83MG36"),
                         edge=_edge("holder", child, op="E1E"),
                         rule=dict(d="", l="Use only for onboarding."),
                         iseaid=verifier.pre)
        schema = origin.sad["s"]["$id"]

        # Build a metadata root and compact child for the Offer. They hide
        # private values but keep the credential DAG's section commitments.
        offerChild = acdcmap(israid=holder.pre,
                             uuid=child.sad["u"],
                             schema=child.sad["s"]["$id"],
                             attribute=Compactor(mad=child.sad["a"], makify=True,
                                                 kind=child.kind).said)
        offerOrigin = acdcmap(israid=holder.pre,
                              uuid="",
                              schema=origin.sad["s"]["$id"],
                              attribute=Compactor(mad=origin.sad["a"], makify=True,
                                                  kind=origin.kind).said,
                              edge=_edge("holder", offerChild, op="E1E"),
                              rule=origin.sad["r"])

        # Feed the verifier the holder's key state
        remoteKvy = Kevery(db=verifierHby.db, lax=False, local=False)
        holderIcp = bytearray(holder.msgOwnEvent(sn=0,
                                                 framed=True,
                                                 gvrsn=Vrsn_2_0))
        Parser(version=Vrsn_2_0).parse(ims=holderIcp, kvy=remoteKvy)
        assert holderIcp == bytearray()

        # Set up IPEX verification and make the schema available.
        recorder = Recorder()
        exc = Exchanger(hby=verifierHby, handlers=[])
        loadHandlers(hby=verifierHby, exc=exc, notifier=recorder)
        verifierHby.db.schema.pin(schema, Schemer(sed=origin.sad["s"]))

        # The verifier asks for both the root credential and its child.
        applyExn, applyAtc = ipexApply(hab=verifier,
                                       recp=holder.pre,
                                       message="Please disclose the credential DAG",
                                       attrs=dict(role="member"),
                                       modifiers=dict(dp=[[[schema, "/", []],
                                                           [schema, "/e/holder/_/", []]]]))

        # The holder offers metadata for the same root and child.
        offerExn, offerAtc = ipexOffer(hab=holder,
                                       recp=verifier.pre,
                                       message="Here are the terms",
                                       origin=offerOrigin,
                                       artifacts=[offerChild],
                                       apply=applyExn)

        # The verifier accepts the exact Offer and its commitments.
        agreeExn, agreeAtc = ipexAgree(hab=verifier,
                                       message="I agree to the terms",
                                       offer=offerExn)

        # The holder fulfills the Offer with the full credential DAG.
        grantExn, grantAtc = ipexGrant(hab=holder,
                                       recp=verifier.pre,
                                       message="Here is the granted credential",
                                       origin=_signed(origin, holder),
                                       artifacts=[_signed(child, holder)],
                                       agree=agreeExn)

        # Process the complete workflow in message order.
        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc),
                         (grantExn, grantAtc)):
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        # Both the metadata Offer and its matching Grant are accepted. Their
        # root SAIDs differ because they are different ACDC variants.
        storedOffer = verifierHby.db.exns.get(keys=(offerExn.said,))
        storedGrant = verifierHby.db.exns.get(keys=(grantExn.said,))
        assert storedOffer is not None
        assert storedGrant is not None
        assert storedOffer.ked["a"]["o"] == [offerOrigin.said]
        assert storedGrant.ked["a"]["o"] == [origin.said]
        assert storedOffer.ked["a"]["o"] != storedGrant.ked["a"]["o"]
        assert storedOffer.ked["q"]["dp"] == [[[schema, "/", []],
                                              [schema, "/e/holder/_/", []]]]

        # The stored Offer still contains the metadata root and child. Private
        # attributes remain compact while the agreed rule is visible.
        offerWire = bytearray(serializeMessage(verifierHby, offerExn.said, framed=True))
        offerResults = Parser(version=Vrsn_2_0).parse(ims=offerWire,
                                                      framed=False,
                                                      processive=False)
        assert offerWire == bytearray()
        assert len(offerResults) == 1
        assert [nest.serder.said for nest in offerResults[0].nests] == [offerOrigin.said, offerChild.said]
        assert offerResults[0].nests[0].serder.sad["u"] == ""
        assert isinstance(offerResults[0].nests[0].serder.sad["a"], str)
        assert isinstance(offerResults[0].nests[0].serder.sad["r"], dict)
        assert offerResults[0].nests[0].serder.sad["r"]["l"] == "Use only for onboarding."
        assert offerResults[0].nests[1].serder.said == child.said
        assert offerResults[0].nests[1].serder.sad["u"] == child.sad["u"]
        assert isinstance(offerResults[0].nests[1].serder.sad["a"], str)

        # The stored Grant contains the full root and child with the originally
        # promised attribute values.
        grantWire = bytearray(serializeMessage(verifierHby, grantExn.said, framed=True))
        grantResults = Parser(version=Vrsn_2_0).parse(ims=grantWire,
                                                      framed=False,
                                                      processive=False)
        assert grantWire == bytearray()
        assert len(grantResults) == 1
        assert [nest.serder.said for nest in grantResults[0].nests] == [origin.said,
                                                                       child.said]
        assert grantResults[0].nests[0].serder.sad["u"] != ""
        assert isinstance(grantResults[0].nests[0].serder.sad["a"], dict)
        assert grantResults[0].nests[0].serder.sad["a"]["LEI"] == "254900OPPU84GM83MG36"
        assert grantResults[0].nests[1].serder.sad["u"] != ""
        assert isinstance(grantResults[0].nests[1].serder.sad["a"], dict)
        assert grantResults[0].nests[1].serder.sad["a"]["role"] == "member"

        assert [item["r"] for item in recorder.items] == [
            "/xip/ipex/apply",
            "/exn/ipex/offer",
            "/exn/ipex/agree",
            "/exn/ipex/grant",
        ]


def test_ipex_v2_offer_metadata_dag_rejects_substituted_child():
    """A Grant cannot substitute a child committed to by Offer metadata."""
    with (openHby(name="ipex-v2-substituted-child-holder",
                  base="test",
                  version=Vrsn_2_0) as holderHby,
          openHby(name="ipex-v2-substituted-child-verifier",
                  base="test",
                  version=Vrsn_2_0) as verifierHby):
        holder = holderHby.makeHab(name="holder")
        verifier = verifierHby.makeHab(name="verifier")

        # Build the credential DAG promised by the Offer. Its child says the
        # holder has the "member" role.
        child = acdcmap(israid=holder.pre,
                        uuid=Noncer().qb64,
                        attribute=dict(d="", u=Noncer().qb64, role="member"),
                        iseaid=verifier.pre)
        origin = acdcmap(israid=holder.pre,
                         uuid=Noncer().qb64,
                         attribute=dict(d="", u=Noncer().qb64, LEI="254900OPPU84GM83MG36"),
                         edge=_edge("holder", child, op="E1E"),
                         rule=dict(d="", l="Use only for onboarding."),
                         iseaid=verifier.pre)
        schema = origin.sad["s"]["$id"]

        # Build a metadata root and compact child for the Offer. They hide
        # private values but keep the promised DAG's section commitments.
        offerChild = acdcmap(israid=holder.pre,
                             uuid=child.sad["u"],
                             schema=child.sad["s"]["$id"],
                             attribute=Compactor(mad=child.sad["a"], makify=True,
                                                 kind=child.kind).said)
        offerOrigin = acdcmap(israid=holder.pre,
                              uuid="",
                              schema=schema,
                              attribute=Compactor(mad=origin.sad["a"], makify=True,
                                                  kind=origin.kind).said,
                              edge=_edge("holder", offerChild, op="E1E"),
                              rule=origin.sad["r"])

        # Build a different Grant DAG. Its child changes the promised role from
        # "member" to "administrator", so its commitment no longer matches.
        grantChild = acdcmap(israid=holder.pre,
                             uuid=Noncer().qb64,
                             attribute=dict(d="", u=Noncer().qb64,
                                            role="administrator"),
                             iseaid=verifier.pre)
        grantOrigin = acdcmap(israid=holder.pre,
                              uuid=origin.sad["u"],
                              schema=schema,
                              attribute=origin.sad["a"],
                              edge=_edge("holder", grantChild, op="E1E"),
                              rule=origin.sad["r"],
                              iseaid=verifier.pre)

        # Feed the verifier the holder's key state
        remoteKvy = Kevery(db=verifierHby.db, lax=False, local=False)
        holderIcp = bytearray(holder.msgOwnEvent(sn=0,
                                                 framed=True,
                                                 gvrsn=Vrsn_2_0))
        Parser(version=Vrsn_2_0).parse(ims=holderIcp, kvy=remoteKvy)
        assert holderIcp == bytearray()

        # Set up IPEX verification and make the schema available
        recorder = Recorder()
        exc = Exchanger(hby=verifierHby, handlers=[])
        loadHandlers(hby=verifierHby, exc=exc, notifier=recorder)
        verifierHby.db.schema.pin(schema, Schemer(sed=origin.sad["s"]))

        # The verifier asks for both the root credential and its child
        applyExn, applyAtc = ipexApply(hab=verifier,
                                       recp=holder.pre,
                                       message="Please disclose the credential DAG",
                                       attrs=dict(role="member"),
                                       modifiers=dict(dp=[[[schema, "/", []],
                                                           [schema, "/e/holder/_/", []]]]))

        # The holder offers the metadata DAG containing the original child.
        offerExn, offerAtc = ipexOffer(hab=holder,
                                       recp=verifier.pre,
                                       message="Here are the terms",
                                       origin=offerOrigin,
                                       artifacts=[offerChild],
                                       apply=applyExn)

        # The verifier accepts the exact Offer and its commitments.
        agreeExn, agreeAtc = ipexAgree(hab=verifier,
                                       message="I agree to the terms",
                                       offer=offerExn)

        # The holder then attempts to Grant the substituted child.
        grantExn, grantAtc = ipexGrant(hab=holder,
                                       recp=verifier.pre,
                                       message="Here is the granted credential",
                                       origin=_signed(grantOrigin, holder),
                                       artifacts=[_signed(grantChild, holder)],
                                       agree=agreeExn)

        # Process the complete workflow in message order.
        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc),
                         (grantExn, grantAtc)):
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        # Apply, Offer, and Agree are accepted, but the mismatched Grant is
        # rejected permanently instead of being stored or escrowed.
        assert verifierHby.db.exns.get(keys=(offerExn.said,)) is not None
        assert verifierHby.db.exns.get(keys=(grantExn.said,)) is None
        assert verifierHby.db.epse.get(keys=(grantExn.said,)) is None
        assert [item["r"] for item in recorder.items] == [
            "/xip/ipex/apply",
            "/exn/ipex/offer",
            "/exn/ipex/agree",
        ]


def test_ipex_v2_rejects_offer_with_unexpected_nested_artifacts():
    """Inbound offer verification rejects invalid nested payloads."""
    with openHby(name="ipex-v2-bad-offer-tel-node",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        rip = regcept(israid=hab.pre)
        origin = acdcmap(israid=hab.pre,
                         attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                         edge=_edge("holder", rip),
                         iseaid=hab.pre)
        schema = origin.sad["s"]["$id"]

        # Build a syntactically valid offer body, then re-endorse it with an
        # invalid nested DAG that points at a TEL event instead of an ACDC node.
        exn, _ = ipexOffer(hab=hab,
                           recp=hab.pre,
                           origin=origin,
                           message="Here is the forged credential DAG",
                           modifiers=dict(dp=[[[schema, "/", []]]]))

        atc = bytearray(hab.endorse(serder=exn,
                                    framed=False,
                                    gvrsn=Vrsn_2_0,
                                    nests=[_nest(origin), _nest(rip)]))
        del atc[:exn.size]

        ims = bytearray(exn.raw)
        ims.extend(atc)

        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(exn.said,)) is None
        assert recorder.items == []


def test_ipex_v2_offer_can_name_origin_without_disclosing_the_dag():
    """Offer may name a DAG origin SAID without carrying any disclosed node nests."""
    with openHby(name="ipex-v2-bad-offer-dangling-edge",
                 base="test",
                 version=Vrsn_2_0) as hby:
        holder = hby.makeHab(name="holder")
        verifier = hby.makeHab(name="verifier")
        child = acdcmap(israid=holder.pre,
                        attribute=dict(d="", role="member"),
                        iseaid=holder.pre)
        origin = acdcmap(israid=holder.pre,
                         attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                         edge=_edge("holder", child),
                         iseaid=holder.pre)
        schema = origin.sad["s"]["$id"]

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        applyExn, applyAtc = ipexApply(hab=verifier,
                                       recp=holder.pre,
                                       message="Prove over-21",
                                       attrs=dict(role="member"),
                                       modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        offerExn, offerAtc = ipexOffer(hab=holder,
                                       message="Here are the terms",
                                       origin=origin.said,
                                       apply=applyExn)

        # A bare SAID can commit to the origin but cannot supply its nested body.
        with pytest.raises(ValueError,
                           match="SAID-only offer origin cannot carry artifacts"):
            ipexOffer(hab=holder,
                      message="Missing origin body",
                      origin=origin.said,
                      artifacts=[],
                      apply=applyExn)

        for exn, atc in ((applyExn, applyAtc), (offerExn, offerAtc)):
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        assert hby.db.exns.get(keys=(applyExn.said,)) is not None
        storedOffer = hby.db.exns.get(keys=(offerExn.said,))
        assert storedOffer is not None
        assert storedOffer.ked["a"]["o"] == [origin.said]
        assert storedOffer.ked["q"]["dp"] == applyExn.ked["q"]["dp"]

        storedOfferMsg = serializeMessage(hby, offerExn.said, framed=True)
        storedOfferIms = bytearray(storedOfferMsg)
        storedOfferResults = Parser(version=Vrsn_2_0).parse(ims=storedOfferIms,
                                                            framed=False,
                                                            processive=False)
        assert storedOfferIms == bytearray()
        assert len(storedOfferResults) == 1
        assert storedOfferResults[0].nests == []
        assert recorder.items == [
            {"r": "/xip/ipex/apply", "d": applyExn.said, "m": "Prove over-21"},
            {"r": "/exn/ipex/offer", "d": offerExn.said, "m": "Here are the terms"},
        ]


def test_ipex_v2_offer_accepts_baseline_content_forms():
    """Offer accepts metadata/schema SADs or SAIDs and partial aggregate disclosure."""
    with openHby(name="ipex-v2-offer-baseline-content",
                 base="test",
                 version=Vrsn_2_0) as hby:
        discloser = hby.makeHab(name="discloser")
        disclosee = hby.makeHab(name="disclosee")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Expand one aggregate element and leave the other represented by its
        # SAID. This is the partial disclosure carried by the metadata ACDC.
        aggor = Aggor(ael=[
            "",
            dict(d="", u=Noncer().qb64, role="member", level="gold"),
            dict(d="", u=Noncer().qb64, role="auditor", level="silver"),
        ], makify=True, kind=Kinds.json)
        partial = [aggor.agid, aggor.ael[1], aggor.ael[2]["d"]]

        schemaBodyMetadata = acdcagg(israid=discloser.pre,
                                     uuid="",
                                     aggregate=partial)
        schemaBody = deepcopy(schemaBodyMetadata.sad["s"])
        schemer = Schemer(sed=schemaBody)
        assert schemer.said == schemaBody["$id"]
        hby.db.schema.pin(schemer.said, schemer)

        schemaSaidMetadata = acdcagg(israid=discloser.pre,
                                     uuid="",
                                     schema=schemer.said,
                                     aggregate=partial)
        assert schemaBodyMetadata.said == schemaSaidMetadata.said
        assert isinstance(schemaBodyMetadata.sad["s"], dict)
        assert schemaSaidMetadata.sad["s"] == schemer.said

        aggregateLabels = ["A/1/role", "A/1/level"]
        modifiers = dict(dp=[[[schemer.said, "/", aggregateLabels]]])
        cases = (
            ("metadata and schema SADs", schemaBodyMetadata, [], True, True),
            ("metadata SAD and schema SAID", schemaSaidMetadata, [], True, False),
            ("metadata SAID", schemaSaidMetadata, None, False, False),
        )

        for message, metadata, artifacts, carriesMetadata, carriesSchema in cases:
            offerExn, offerAtc = ipexOffer(hab=discloser,
                                           recp=disclosee.pre,
                                           message=message,
                                           origin=metadata,
                                           artifacts=artifacts,
                                           modifiers=modifiers)
            assert offerExn.ked["a"]["o"] == [metadata.said]
            assert offerExn.ked["q"]["dp"][0][0][2] == aggregateLabels

            parsed = Parser(version=Vrsn_2_0).parse(
                ims=bytearray(offerExn.raw + offerAtc),
                framed=False,
                processive=False)[0]

            # The Discloser signs the outer Offer. Nested metadata carries no
            # node-local issuer signature or other authentication material.
            assert len(parsed.tsgs) == 1
            prefixer, number, diger, sigers = parsed.tsgs[0]
            assert prefixer.qb64 == discloser.pre
            assert number.sn == discloser.kever.lastEst.s
            assert diger.qb64 == discloser.kever.lastEst.d
            assert all(discloser.kever.verfers[siger.index].verify(
                sig=siger.raw, ser=offerExn.raw) for siger in sigers)

            if carriesMetadata:
                assert len(parsed.nests) == 1
                nest = parsed.nests[0]
                assert nest.serder.sad["u"] == ""
                assert isinstance(nest.serder.sad["s"], dict) is carriesSchema
                assert nest.serder.sad["A"][1]["role"] == "member"
                assert nest.serder.sad["A"][2] == aggor.ael[2]["d"]
                assert nest.tsgs == []
                assert nest.cigars == []
            else:
                assert parsed.nests == []

            ims = bytearray(offerExn.raw + offerAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(offerExn.said,)) is not None

        assert [item["m"] for item in recorder.items] == [
            "metadata and schema SADs",
            "metadata SAD and schema SAID",
            "metadata SAID",
        ]


def test_ipex_v2_offer_accepts_full_disclosure_for_issuance():
    """An Issuee can inspect the complete ACDC before agreeing to issuance."""
    with openHby(name="ipex-v2-full-issuance-offer",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        issuee = hby.makeHab(name="issuee")
        acdc = acdcmap(israid=issuer.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36",
                                      role="member"),
                       rule=dict(d="", l="Use only for onboarding."),
                       iseaid=issuee.pre)
        schema = acdc.sad["s"]["$id"]
        whole = dict(dp=[[[schema, "/", [""]]]])

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        applyExn, applyAtc = ipexApply(
            hab=issuee, recp=issuer.pre,
            message="Show the complete credential before issuance",
            modifiers=whole)
        offerExn, offerAtc = ipexOffer(
            hab=issuer, message="Review the credential",
            origin=acdc, artifacts=[], apply=applyExn)
        agreeExn, agreeAtc = ipexAgree(
            hab=issuee, message="I agree to this credential", offer=offerExn)
        grantExn, grantAtc = ipexGrant(
            hab=issuer, recp=issuee.pre, message="Issue the credential",
            origin=_signed(acdc, issuer), agree=agreeExn)

        parsed = Parser(version=Vrsn_2_0).parse(
            ims=bytearray(offerExn.raw + offerAtc),
            framed=False,
            processive=False)[0]
        assert len(parsed.nests) == 1
        assert parsed.nests[0].serder.said == acdc.said
        assert parsed.nests[0].serder.sad["a"]["role"] == "member"
        assert parsed.nests[0].serder.sad["r"]["l"] == "Use only for onboarding."

        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc),
                         (grantExn, grantAtc)):
            ims = bytearray(exn.raw + atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(exn.said,)) is not None


def test_ipex_v2_offer_accepts_reachable_partial_metadata_subgraph():
    """Offer may disclose a reachable metadata subgraph without full closure."""
    with openHby(name="ipex-v2-offer-partial-subgraph",
                 base="test",
                 version=Vrsn_2_0) as hby:
        holder = hby.makeHab(name="holder")
        verifier = hby.makeHab(name="verifier")

        grandchild = acdcmap(israid=holder.pre,
                             uuid="",
                             attribute=dict(d="", role="member"))
        child = acdcmap(israid=holder.pre,
                        uuid="",
                        attribute=dict(d="", department="kitchen"),
                        edge=_edge("member", grandchild))
        origin = acdcmap(israid=holder.pre,
                         uuid="",
                         attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                         edge=_edge("department", child),
                         iseaid=verifier.pre)
        schema = origin.sad["s"]["$id"]

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        applyExn, applyAtc = ipexApply(hab=verifier,
                                       recp=holder.pre,
                                       message="Show me the metadata path",
                                       attrs={},
                                       modifiers=dict(dp=[[[schema, "/", []],
                                                           [schema, "/e/department/_/", []]]]))
        # Carry only the disclosed root plus one reachable metadata child.
        # The child's farther edge to `grandchild` is intentionally omitted.
        offerExn, offerAtc = ipexOffer(hab=holder,
                                       recp=verifier.pre,
                                       message="Here is the partial metadata DAG",
                                       origin=origin,
                                       artifacts=[child],
                                       apply=applyExn)

        for exn, atc in ((applyExn, applyAtc), (offerExn, offerAtc)):
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        storedOffer = hby.db.exns.get(keys=(offerExn.said,))
        assert storedOffer is not None
        assert storedOffer.ked["a"]["o"] == [origin.said]

        offerWire = bytearray(serializeMessage(hby, offerExn.said, framed=True))
        offerResults = Parser(version=Vrsn_2_0).parse(ims=offerWire,
                                                      framed=False,
                                                      processive=False)
        assert offerWire == bytearray()
        assert len(offerResults) == 1
        assert [nest.serder.said for nest in offerResults[0].nests] == [origin.said, child.said]
        assert recorder.items == [
            {"r": "/xip/ipex/apply", "d": applyExn.said, "m": "Show me the metadata path"},
            {"r": "/exn/ipex/offer", "d": offerExn.said, "m": "Here is the partial metadata DAG"},
        ]


def test_ipex_v2_offer_accepts_compact_edge_section():
    """Offer may commit to an Edge Section without disclosing its contents."""
    with openHby(name="ipex-v2-offer-compact-edge-section",
                 base="test", version=Vrsn_2_0) as hby:
        holder = hby.makeHab(name="holder")
        verifier = hby.makeHab(name="verifier")
        hiddenTarget = regcept(israid=holder.pre).said
        hiddenSection = Compactor(
            mad=dict(d="", source=dict(d="", n=hiddenTarget, o="I1I")),
            makify=True,
        )
        hiddenSection.compact()
        origin = acdcmap(
            israid=holder.pre,
            uuid="",
            attribute=dict(d="", role="metadata"),
            edge=hiddenSection.said,
        )
        schema = origin.sad["s"]["$id"]

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        exn, atc = ipexOffer(
            hab=holder,
            recp=verifier.pre,
            message="Here is the blinded Edge Section commitment",
            origin=origin,
            artifacts=[],
            modifiers=dict(dp=[[[schema, "/", []]]]),
        )
        ims = bytearray(exn.raw + atc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(exn.said,)) is not None
        assert recorder.items == [{
            "r": "/xip/ipex/offer",
            "d": exn.said,
            "m": "Here is the blinded Edge Section commitment",
        }]


def test_ipex_v2_offer_validates_disclosed_node_schema(monkeypatch):
    """Validate metadata schemas without requiring Issuer commitments."""
    with openHby(name="ipex-v2-offer-node-schema",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="issuer")

        # Record when schema validation runs
        stages = []
        validateSchemas = SchemaEvaluator.validateSchemas

        def recordNodeSchemas(self, *args, **kwa):
            stages.append("node-schema")
            return validateSchemas(self, *args, **kwa)

        monkeypatch.setattr(SchemaEvaluator, "validateSchemas", recordNodeSchemas)

        # Set up the IPEX receiver
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Create a schema that requires status
        schemer = Schemer(sed={
            "$id": "",
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "version": "1.0.0",
            "type": "object",
            "required": ["v", "d", "u", "i", "s", "a"],
            "properties": {
                "v": {"type": "string"},
                "t": {"type": "string"},
                "d": {"type": "string"},
                "u": {"type": "string"},
                "i": {"type": "string"},
                "s": {"type": "string"},
                "a": {
                    "type": "object",
                    "required": ["d", "status"],
                    "properties": {
                        "d": {"type": "string"},
                        "status": {"type": "string"},
                    },
                    "additionalProperties": False,
                },
            },
            "additionalProperties": False,
        })
        # Create valid metadata for the Offer
        valid = acdcmap(israid=hab.pre,
                        uuid="",
                        schema=schemer.said,
                        attribute=dict(d="", status="member"))
        modifiers = dict(dp=[[[schemer.said, "/", []]]])

        # Process the Offer without caching its schema
        offer, offerAtc = ipexOffer(
            hab=hab,
            recp=hab.pre,
            message="Metadata waits for its schema",
            origin=valid,
            artifacts=[],
            modifiers=modifiers,
        )
        ims = bytearray(offer.raw + offerAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        escrowKey = (offer.said, schemer.said)
        assert ims == bytearray()
        assert stages == ["node-schema"]
        assert hby.db.exns.get(keys=(offer.said,)) is None

        # Missing Schema escrow entry is created
        assert hby.db.emse.get(keys=escrowKey) is not None

        # Cache the schema and replay the Offer
        hby.db.schema.pin(schemer.said, schemer)
        exc.processEscrow()

        # Offer is accepted and stored
        assert hby.db.exns.get(keys=(offer.said,)) is not None

        # Escrow is processed and cleared
        assert hby.db.emse.get(keys=escrowKey) is None

        # Create metadata without the required status
        stages.clear()
        invalid = acdcmap(israid=hab.pre,
                          uuid="",
                          schema=schemer.said,
                          attribute=dict(d=""))
        rejected, rejectedAtc = ipexOffer(
            hab=hab,
            recp=hab.pre,
            message="Schema-invalid metadata must fail",
            origin=invalid,
            artifacts=[],
            modifiers=modifiers,
        )
        # Reject the invalid Offer without escrowing it because an invalid schema
        # is rejected immediately and cannot be processed afterwards
        ims = bytearray(rejected.raw + rejectedAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert stages == ["node-schema"]
        assert hby.db.exns.get(keys=(rejected.said,)) is None
        assert list(hby.db.emse.getTopItemIter(keys=(rejected.said,))) == []

        # Create a schema whose reference points to data instead of a schema
        malformedSchema = dict(schemer.sed)
        malformedSchema["properties"] = dict(malformedSchema["properties"])
        malformedSchema["properties"]["a"] = {"$ref": "#/notASchema"}
        malformedSchema["notASchema"] = 5
        malformedSchemer = Schemer(sed=malformedSchema)
        hby.db.schema.pin(malformedSchemer.said, malformedSchemer)
        malformed = acdcmap(israid=hab.pre,
                            uuid="",
                            schema=malformedSchemer.said,
                            attribute=dict(d="", status="member"))
        malformedModifiers = dict(
            dp=[[[malformedSchemer.said, "/", []]]],
        )
        rejected, rejectedAtc = ipexOffer(
            hab=hab,
            recp=hab.pre,
            message="Malformed schema references must fail",
            origin=malformed,
            artifacts=[],
            modifiers=malformedModifiers,
        )

        # Reject the malformed schema without leaking a resolver exception
        stages.clear()
        ims = bytearray(rejected.raw + rejectedAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert stages == ["node-schema"]
        assert hby.db.exns.get(keys=(rejected.said,)) is None
        assert list(hby.db.emse.getTopItemIter(keys=(rejected.said,))) == []


def test_ipex_v2_rejects_offer_with_unreachable_nested_node():
    """Offer DAG nests must describe exactly one reachable metadata graph."""
    with openHby(name="ipex-v2-bad-offer-extra-node",
                 base="test",
                 version=Vrsn_2_0) as hby:
        holder = hby.makeHab(name="holder")
        verifier = hby.makeHab(name="verifier")
        child = acdcmap(israid=holder.pre,
                        uuid="",
                        attribute=dict(d="", role="member"),
                        iseaid=holder.pre)
        extra = acdcmap(israid=holder.pre,
                        uuid="",
                        attribute=dict(d="", department="kitchen"),
                        iseaid=holder.pre)
        origin = acdcmap(israid=holder.pre,
                         uuid="",
                         attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                         edge=_edge("holder", child),
                         iseaid=holder.pre)
        schema = origin.sad["s"]["$id"]

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        exn, atc = ipexOffer(hab=holder,
                             recp=verifier.pre,
                             message="Here is the overstuffed DAG",
                             origin=origin,
                             artifacts=[child, extra],
                             modifiers=dict(dp=[[[schema, "/", []],
                                                 [schema, "/e/holder/_/", []]]]))

        ims = bytearray(exn.raw)
        ims.extend(atc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(exn.said,)) is None
        assert recorder.items == []


def test_ipex_v2_accepts_grant_graph_shape_and_semantics():
    """Grant accepts valid edge-group shapes and valid leaf operator/schema semantics."""
    with openHby(name="ipex-v2-grant-graph-semantics",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        subject = hby.makeHab(name="subject")

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)
        handler = exc.routes["/ipex/grant"]

        def assert_accepted(message, origin, artifacts, prefixes):
            plan = [[origin.sad["s"]["$id"], "/", []]]
            plan.extend([artifact.sad["s"]["$id"], prefix, []]
                        for artifact, prefix in zip(artifacts, prefixes, strict=True))
            exn, atc = ipexGrant(hab=issuer,
                                 recp=subject.pre,
                                 message=message,
                                 origin=_signed(origin, issuer),
                                 artifacts=[_signed(artifact, issuer)
                                            for artifact in artifacts],
                                 modifiers=dict(dp=[plan]))
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(exn.said,)) is not None
            assert recorder.items[-1] == {"r": "/xip/ipex/grant",
                                          "d": exn.said,
                                          "m": message}

        # Case 1: an expanded edge section may carry its own nonce, and an edge
        # schema may name a different but still compatible schema that the far
        # node satisfies.
        schemaChild = acdcmap(israid=issuer.pre,
                              attribute=dict(d="", role="member"),
                              iseaid=issuer.pre)
        compatSchema = dict(schemaChild.sad["s"])
        compatSchema["title"] = "ACM Default Schema (compatible grant edge)"
        compatSchemer = Schemer(sed=compatSchema)
        hby.db.schema.pin(compatSchemer.said, compatSchemer)
        schemaOrigin = acdcmap(israid=issuer.pre,
                               attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                               edge=dict(d="",
                                         u=Noncer().qb64,
                                         holder=dict(d="",
                                                     n=schemaChild.said,
                                                     o="I2I",
                                                     s=compatSchemer.said)),
                               iseaid=subject.pre)
        assert_accepted("Here is the schema-pinned DAG",
                        schemaOrigin,
                        [schemaChild],
                        ["/e/holder/_/"])

        # Case 2: the edge schema allows `s` on a nested edge group. IPEX
        # interprets that as one shared far-node schema pin for the group's
        # children unless a leaf provides its own `s`.
        groupedSchemaMember = acdcmap(israid=issuer.pre,
                                      attribute=dict(d="", role="member"),
                                      iseaid=issuer.pre)
        groupedSchemaStaff = acdcmap(israid=issuer.pre,
                                     attribute=dict(d="", role="staff"),
                                     iseaid=issuer.pre)
        groupedSchemaOrigin = acdcmap(israid=issuer.pre,
                                      attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                      edge=dict(d="",
                                                u=Noncer().qb64,
                                                reports=dict(d="",
                                                             s=compatSchemer.said,
                                                             member=dict(d="",
                                                                         n=groupedSchemaMember.said,
                                                                         o="I2I"),
                                                             staff=dict(d="",
                                                                        n=groupedSchemaStaff.said,
                                                                        o="I2I"))),
                                      iseaid=subject.pre)
        assert_accepted("Here is the grouped-schema DAG",
                        groupedSchemaOrigin,
                        [groupedSchemaMember, groupedSchemaStaff],
                        ["/e/reports/member/_/", "/e/reports/staff/_/"])

        # Case 3: a grouped OR succeeds when at least one child edge relation
        # is satisfied, instead of requiring every branch to pass.
        orMember = acdcmap(israid=issuer.pre,
                           attribute=dict(d="", role="member"),
                           iseaid=issuer.pre)
        orStaff = acdcmap(israid=issuer.pre,
                          attribute=dict(d="", department="kitchen"),
                          iseaid=subject.pre)
        groupedOrigin = acdcmap(israid=issuer.pre,
                                attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                edge=dict(d="",
                                          u=Noncer().qb64,
                                          either=dict(d="",
                                                      o="OR",
                                                      member=dict(d="", n=orMember.said, o="I2I"),
                                                      staff=dict(d="", n=orStaff.said, o="I2I"))),
                                iseaid=subject.pre)
        assert_accepted("Here is the grouped-OR DAG",
                        groupedOrigin,
                        [orMember, orStaff],
                        ["/e/either/member/_/", "/e/either/staff/_/"])

        # Case 4: a leaf edge may omit `o`, and the spec's default rule then applies.
        # "If the node pointed to by the Edge is a targeted ACDC, i.e., has an
        # Issuee, then the `I2I` Operator MUST be appended to the Operator, `o`,
        # field's effective list value" (ACDC spec, Edge Section > Edge > Operator;
        # the v1.1 line suppresses the default when the list already includes I2I,
        # NI2I, DI2I or E1E). So a bare edge is not an unconstrained edge.
        # Which default is right is still open on keripy #1556; this is the
        # one that is normative today
        #
        # Here the far node is targeted at issuer, and the near node's issuer is
        # issuer, so the appended I2I holds and the bare edge verifies.
        noOpChild = acdcmap(israid=issuer.pre,
                            attribute=dict(d="", role="member"),
                            iseaid=issuer.pre)
        noOpOrigin = acdcmap(israid=issuer.pre,
                             attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                             edge=_edge("holder", noOpChild),
                             iseaid=subject.pre)
        assert_accepted("Here is the no-operator DAG satisfying the default I2I",
                        noOpOrigin,
                        [noOpChild],
                        ["/e/holder/_/"])

        # Case 5: SEDI edges may combine non-delegative and same-Issuee
        # constraints in one conjunctive unary-operator list.
        listOpChild = acdcmap(israid=issuer.pre,
                              attribute=dict(d="", role="member"),
                              iseaid=subject.pre)
        listOpOrigin = acdcmap(israid=issuer.pre,
                               attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                               edge=_edge("holder", listOpChild,
                                          op=["E1E", "NI2I"]),
                               iseaid=subject.pre)
        assert_accepted("Here is the conjunctive-operator DAG",
                        listOpOrigin,
                        [listOpChild],
                        ["/e/holder/_/"])

        # An untargeted far node takes NI2I as its default, which constrains
        # nothing, so a bare edge to one verifies regardless of the issuer pair.
        untargetedChild = acdcmap(israid=issuer.pre,
                                  attribute=dict(d="", role="member"))
        untargetedOrigin = acdcmap(israid=issuer.pre,
                                   attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                   edge=_edge("holder", untargetedChild),
                                   iseaid=subject.pre)
        assert untargetedChild.iseaid is None
        assert_accepted("Here is the no-operator DAG to an untargeted far node",
                        untargetedOrigin,
                        [untargetedChild],
                        ["/e/holder/_/"])

        # Explicit NI2I still suppresses the default, which is how an Issuer says
        # the relation does not apply -- the same pair the rejection sweep proves
        # is refused when the operator is omitted.
        relaxedChild = acdcmap(israid=issuer.pre,
                               attribute=dict(d="", role="member"),
                               iseaid=subject.pre)
        relaxedOrigin = acdcmap(israid=issuer.pre,
                                attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                edge=_edge("holder", relaxedChild, op="NI2I"),
                                iseaid=subject.pre)
        assert_accepted("Here is the explicitly relaxed no-relation DAG",
                        relaxedOrigin,
                        [relaxedChild],
                        ["/e/holder/_/"])

        # Case 6: `o` may be a list. "When more than one unary Operator is applied
        # to a given Edge, then the value of the Operator, `o`, field is a list of
        # those unary Operators" (ACDC spec, Edge Section > Edge > Operator, `o`
        # field), so the list is the spec's own spelling and not an error. This one
        # resolves to NI2I, which the near issuer/far issuee pair below does not
        # satisfy under I2I.
        listOpChild = acdcmap(israid=issuer.pre,
                              attribute=dict(d="", role="member"),
                              iseaid=issuer.pre)
        listOpOrigin = acdcmap(israid=issuer.pre,
                               attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                               edge=_edge("holder", listOpChild, op=["NI2I"]),
                               iseaid=subject.pre)
        assert_accepted("Here is the list-valued leaf-operator DAG",
                        listOpOrigin,
                        [listOpChild],
                        ["/e/holder/_/"])

        # Latest-wins among the conflicting (delegative) operators, and composition
        # with E1E, asserted directly on the evaluator rather than through six more
        # grants. The far node here is issued by issuer to issuer, and the near node
        # by issuer to subject, so I2I holds on the far pair and E1E does not.
        # The far node's own verdict is seeded as valid: it carries no issuer-auth
        # proof here, and what is under test is the Operator relation alone.
        nodes = {listOpChild.said: {"serder": listOpChild}}

        def evaluate(op):
            edge = dict(d="", n=listOpChild.said, o=op)
            memo = {listOpChild.said: chaining.valid("far node vetted elsewhere")}
            return handler.edgeEvaluator._evaluateLeafEdge(
                edge, nodes=nodes, nserder=listOpOrigin, memo=memo,
                inheritedPins=())

        assert evaluate(["NI2I"]).verdict == Verdicts.valid
        # latest of the conflicting pair
        assert evaluate(["I2I", "NI2I"]).verdict == Verdicts.valid
        # I2I wins, and holds here
        assert evaluate(["NI2I", "I2I"]).verdict == Verdicts.valid
        # E1E composes and fails
        assert evaluate(["I2I", "E1E"]).verdict == Verdicts.invalid
        # empty: no constraint, as absent
        assert evaluate([]).verdict == Verdicts.valid
        # A token this verifier cannot evaluate leaves the edge undecided rather
        # than decided against. It is an unknown no arrival settles, so a section
        # that needs it refuses without escrow -- but a satisfied sibling under OR
        # decides the group without it, which is what the spec's OR row says.
        unevaluable = evaluate(["NI2I", "BOGUS"])
        assert unevaluable.verdict == Verdicts.unknown
        assert unevaluable.retryable is False


def test_ipex_v2_issuer_identity_operator_dispositions():
    """IPEX accepts, refuses, or escrows issuer-identity edge results."""
    with openHby(name="ipex-v2-issuer-identity-operators",
                 base="test", version=Vrsn_2_0) as hby:
        root = hby.makeHab(name="root")
        delegate = hby.makeHab(name="delegate", delpre=root.pre)
        unrelated = hby.makeHab(name="unrelated")
        bounded = hby.makeHab(name="bounded", DnD=True)
        blocked = hby.makeHab(name="blocked", delpre=bounded.pre)
        recipient = hby.makeHab(name="recipient")

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        def send(message, issuer, farIssuer, operator):
            far = acdcmap(israid=farIssuer.pre,
                          attribute=dict(d="", role="far"))
            origin = acdcmap(israid=issuer.pre,
                             attribute=dict(d="", role="near"),
                             edge=_edge("source", far, op=operator),
                             iseaid=recipient.pre)
            exn, atc = ipexGrant(
                hab=issuer,
                recp=recipient.pre,
                message=message,
                origin=_signed(origin, issuer),
                artifacts=[_signed(far, farIssuer)],
                modifiers=dict(dp=[[
                    [origin.sad["s"]["$id"], "/", []],
                    [far.sad["s"]["$id"], "/e/source/_/", []],
                ]]),
            )
            ims = bytearray(exn.raw + atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            return exn

        equal = send("I1I equality", root, root, "I1I")
        assert hby.db.exns.get(keys=(equal.said,)) is not None
        assert hby.db.epse.get(keys=(equal.said,)) is None

        refused = send("DI1I unrelated roots", unrelated, root, "DI1I")
        assert hby.db.exns.get(keys=(refused.said,)) is None
        assert hby.db.epse.get(keys=(refused.said,)) is None

        bounded.interact(data=[SealEvent(i=blocked.pre,
                                         s=blocked.kever.serder.snh,
                                         d=blocked.kever.serder.said)._asdict()])
        refused = send("DI1I honors DND", blocked, bounded, "DI1I")
        assert hby.db.exns.get(keys=(refused.said,)) is None
        assert hby.db.epse.get(keys=(refused.said,)) is None

        pending = send("DI1I awaits an anchor", delegate, root, "DI1I")
        assert hby.db.exns.get(keys=(pending.said,)) is None
        assert hby.db.epse.get(keys=(pending.said,)) is not None

        root.interact(data=[SealEvent(i=delegate.pre,
                                      s=delegate.kever.serder.snh,
                                      d=delegate.kever.serder.said)._asdict()])
        exc.processEscrow()
        assert hby.db.exns.get(keys=(pending.said,)) is not None
        assert hby.db.epse.get(keys=(pending.said,)) is None


def test_ipex_v2_rejects_invalid_grant_graph_shape_and_semantics():
    """Grant rejects malformed graph shapes and false leaf edge semantics."""
    with openHby(name="ipex-v2-bad-grant-graph-semantics",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        subject = hby.makeHab(name="subject")

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)
        handler = exc.routes["/ipex/grant"]

        baseChild = acdcmap(israid=issuer.pre,
                            attribute=dict(d="", role="member"),
                            iseaid=issuer.pre)
        incompatSchema = dict(baseChild.sad["s"])
        incompatSchema["title"] = "ACM Default Schema (incompatible grant edge)"
        incompatSchema["required"] = list(dict.fromkeys([*incompatSchema["required"], "z"]))
        incompatSchemer = Schemer(sed=incompatSchema)
        hby.db.schema.pin(incompatSchemer.said, incompatSchemer)

        def assert_rejected(message, origin, artifacts=None):
            before = len(recorder.items)
            plan = [[origin.sad["s"]["$id"], "/", []]]
            for idx, artifact in enumerate(artifacts or []):
                plan.append([artifact.sad["s"]["$id"],
                             f"/e/rejected{idx}/_/", []])
            exn, atc = ipexGrant(hab=issuer,
                                 recp=subject.pre,
                                 message=message,
                                 origin=origin,
                                 artifacts=artifacts,
                                 modifiers=dict(dp=[plan]))
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(exn.said,)) is None
            assert hby.db.epse.get(keys=(exn.said,)) is None
            assert len(recorder.items) == before

        # Duplicate disclosed node: one DAG node must not appear twice.
        duplicateChild = acdcmap(israid=issuer.pre,
                                 attribute=dict(d="", role="member"),
                                 iseaid=issuer.pre)
        duplicateOrigin = acdcmap(israid=issuer.pre,
                                  attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                  edge=_edge("holder", duplicateChild),
                                  iseaid=subject.pre)
        assert_rejected("Here is the duplicated DAG",
                        duplicateOrigin,
                        [duplicateChild, duplicateChild])

        # A compact Edge Section is well formed but cannot prove the hidden
        # operators required to validate this Grant, so it refuses without escrow.
        compactOrigin = acdcmap(israid=issuer.pre,
                                attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                iseaid=subject.pre)
        compactSad = dict(compactOrigin.sad)
        compactSad["e"] = regcept(israid=issuer.pre).said
        assert_rejected("Here is the compacted DAG",
                        type(compactOrigin)(sad=compactSad, makify=True))

        # The Edge Section is the top-level Edge-group, so it cannot itself be
        # an Edge carrying `n`; Edges must be labeled members of that group.
        topLevelEdgeOrigin = acdcmap(
            israid=issuer.pre,
            attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
            edge=dict(d="", n=baseChild.said, o="I1I"),
            iseaid=subject.pre,
        )
        assert_rejected("Here is an Edge where the Edge-group must be",
                        topLevelEdgeOrigin,
                        [baseChild])

        # An empty field map is the specified empty Edge Section value. Other
        # falsy values are neither an expanded Edge-group nor its compact SAID.
        for value in ("", []):
            malformedEmptyOrigin = acdcmap(
                israid=issuer.pre,
                attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                edge=value,
                iseaid=subject.pre,
            )
            assert_rejected("Here is a malformed empty Edge Section",
                            malformedEmptyOrigin)

        # Extra carried node must still be reachable from the origin.
        reachableChild = acdcmap(israid=issuer.pre,
                                 attribute=dict(d="", role="member"),
                                 iseaid=issuer.pre)
        extraChild = acdcmap(israid=issuer.pre,
                             attribute=dict(d="", department="kitchen"),
                             iseaid=subject.pre)
        extraOrigin = acdcmap(israid=issuer.pre,
                              attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                              edge=_edge("holder", reachableChild),
                              iseaid=subject.pre)
        assert_rejected("Here is the overstuffed DAG",
                        extraOrigin,
                        [reachableChild, extraChild])

        # I2I requires the near issuer to equal the far issuee.
        wrongI2IChild = acdcmap(israid=issuer.pre,
                                attribute=dict(d="", role="member"),
                                iseaid=subject.pre)
        wrongI2IOrigin = acdcmap(israid=issuer.pre,
                                 attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                 edge=_edge("holder", wrongI2IChild, op="I2I"),
                                 iseaid=subject.pre)
        assert_rejected("Here is the I2I-violating DAG",
                        wrongI2IOrigin,
                        [wrongI2IChild])

        # E1E requires the near and far nodes to target the same issuee.
        wrongE1EChild = acdcmap(israid=issuer.pre,
                                attribute=dict(d="", department="kitchen"),
                                iseaid=issuer.pre)
        wrongE1EOrigin = acdcmap(israid=issuer.pre,
                                 attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                 edge=_edge("holder", wrongE1EChild, op="E1E"),
                                 iseaid=subject.pre)
        assert_rejected("Here is the E1E-violating DAG",
                        wrongE1EOrigin,
                        [wrongE1EChild])

        # Recognized but unevaluated operators are well-formed leaves this verifier
        # cannot decide, instead of malformed graph input. A section that needs one
        # refuses without escrow, since no arrival makes an unimplemented Operator
        # implemented; a satisfied sibling under OR decides the group without it.
        notChild = acdcmap(israid=issuer.pre,
                           attribute=dict(d="", role="member"),
                           iseaid=issuer.pre)
        notOrigin = acdcmap(israid=issuer.pre,
                            attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                            edge=_edge("holder", notChild, op="NOT"),
                            iseaid=subject.pre)
        assert_rejected("Here is the NOT-operator DAG",
                        notOrigin,
                        [notChild])
        notVerdict = handler.edgeEvaluator._evaluateLeafEdge(
            notOrigin.sad["e"]["holder"],
            nodes={notChild.said: {"serder": notChild}},
            nserder=notOrigin,
            memo={notChild.said: chaining.valid("far node vetted elsewhere")},
            inheritedPins=())
        assert notVerdict.verdict == Verdicts.unknown
        assert notVerdict.retryable is False

        # DI2I with a far Issuee the near issuer is neither equal to nor delegated
        # from. Decided against, not undecided: issuer was incepted undelegated, and
        # no later event can give it a delegator.
        diChild = acdcmap(israid=issuer.pre,
                          attribute=dict(d="", role="member"),
                          iseaid=subject.pre)
        diOrigin = acdcmap(israid=issuer.pre,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           edge=_edge("holder", diChild, op="DI2I"),
                           iseaid=subject.pre)
        assert_rejected("Here is the DI2I-operator DAG",
                        diOrigin,
                        [diChild])
        diVerdict = handler.edgeEvaluator._evaluateLeafEdge(
            diOrigin.sad["e"]["holder"],
            nodes={diChild.said: {"serder": diChild}},
            nserder=diOrigin,
            memo={diChild.said: chaining.valid("far node vetted elsewhere")},
            inheritedPins=())
        assert diVerdict.verdict == Verdicts.invalid
        assert "is not delegated" in diVerdict.reason

        # A list containing any unknown operator is malformed.
        listOpChild = acdcmap(israid=issuer.pre,
                              attribute=dict(d="", role="member"),
                              iseaid=issuer.pre)
        listOpOrigin = acdcmap(israid=issuer.pre,
                               attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                               edge=_edge("holder", listOpChild,
                                          op=["E1E", "BOGUS"]),
                               iseaid=subject.pre)
        assert_rejected("Here is the invalid list-valued leaf-operator DAG",
                        listOpOrigin,
                        [listOpChild])

        # Unknown edge operators are not supported
        bogusChild = acdcmap(israid=issuer.pre,
                             attribute=dict(d="", role="member"),
                             iseaid=issuer.pre)
        bogusOrigin = acdcmap(israid=issuer.pre,
                              attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                              edge=_edge("holder", bogusChild, op="BOGUS"),
                              iseaid=subject.pre)
        assert_rejected("Here is the unknown-operator DAG",
                        bogusOrigin,
                        [bogusChild])

        # A bare edge is not an unconstrained edge: the spec appends I2I when the far
        # node is targeted (ACDC spec, Edge Section > Edge > Operator, `o` field), and
        # here the far node's issuee is subject while the near node's issuer is issuer,
        # so the appended operator is violated. Before the default was applied on this
        # path, this was the cheapest edge to satisfy -- one pointed at any targeted
        # ACDC the Discloser could obtain, with no relation checked at all.
        defaultedChild = acdcmap(israid=issuer.pre,
                                 attribute=dict(d="", role="member"),
                                 iseaid=subject.pre)
        defaultedOrigin = acdcmap(israid=issuer.pre,
                                  attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                  edge=_edge("holder", defaultedChild),
                                  iseaid=subject.pre)
        assert_rejected("Here is the default-I2I-violating DAG",
                        defaultedOrigin,
                        [defaultedChild])

        # An OR group fails when none of its children satisfy the
        # disclosed relation constraints.
        orLeft = acdcmap(israid=issuer.pre,
                         attribute=dict(d="", role="member"),
                         iseaid=subject.pre)
        orRight = acdcmap(israid=issuer.pre,
                          attribute=dict(d="", department="kitchen"),
                          iseaid=subject.pre)
        badOrOrigin = acdcmap(israid=issuer.pre,
                              attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                              edge=dict(d="",
                                        u=Noncer().qb64,
                                        either=dict(d="",
                                                    o="OR",
                                                    member=dict(d="", n=orLeft.said, o="I2I"),
                                                    staff=dict(d="", n=orRight.said, o="I2I"))),
                              iseaid=subject.pre)
        assert_rejected("Here is the unsatisfied grouped-OR DAG",
                        badOrOrigin,
                        [orLeft, orRight])

        # A pinned edge schema must either match the far node's own schema or
        # be a different compatible schema that the far node still satisfies.
        badSchemaChild = acdcmap(israid=issuer.pre,
                                 attribute=dict(d="", role="member"),
                                 iseaid=issuer.pre)
        badSchemaOrigin = acdcmap(israid=issuer.pre,
                                  attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                  edge=dict(d="",
                                            holder=dict(d="",
                                                        n=badSchemaChild.said,
                                                        o="I2I",
                                                        s=incompatSchemer.said)),
                                  iseaid=subject.pre)
        assert_rejected("Here is the incompatible-schema DAG",
                        badSchemaOrigin,
                        [badSchemaChild])

        # An inherited group pin is a floor, not a default: a member carrying its own
        # compatible `s` must still satisfy the pin its group placed. Composing by
        # override would let any member release itself from a constraint the Issuer
        # put on the whole group. This is the #1534 rule ("two schema validations
        # must be performed and both must be valid") applied one level out.
        floorCompatSchema = dict(baseChild.sad["s"])
        floorCompatSchema["title"] = "ACM Default Schema (compatible, group floor)"
        floorCompatSchemer = Schemer(sed=floorCompatSchema)
        hby.db.schema.pin(floorCompatSchemer.said, floorCompatSchemer)

        floorChild = acdcmap(israid=issuer.pre,
                             attribute=dict(d="", role="member"),
                             iseaid=issuer.pre)
        floorOrigin = acdcmap(israid=issuer.pre,
                              attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                              edge=dict(d="",
                                        u=Noncer().qb64,
                                        reports=dict(d="",
                                                     s=incompatSchemer.said,
                                                     member=dict(d="",
                                                                 n=floorChild.said,
                                                                 o="I2I",
                                                                 s=floorCompatSchemer.said))),
                              iseaid=subject.pre)
        assert_rejected("Here is the group-floor-escaping DAG",
                        floorOrigin,
                        [floorChild])


def test_ipex_v2_rejects_false_attribute_section_said():
    """IPEX rejects an expanded attribute block with a false non-empty SAID."""
    with openHby(name="ipex-v2-false-attribute-said",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # The ACDC serder accepts this false carried value because it computes
        # the credential SAID from the canonical attribute commitment instead.
        falseSaid = Diger(ser=b"not the attribute block").qb64
        credential = acdcmap(
            israid=hab.pre,
            uuid=Noncer().qb64,
            attribute=dict(d=falseSaid, role="member"),
            iseaid=hab.pre,
        )
        assert credential.verify() is True

        # Prove that the carried attribute SAID is not the value computed from
        # the expanded attribute block.
        compactor = Compactor(mad=dict(credential.sad["a"]),
                              makify=True,
                              kind=credential.kind)
        compactor.compact()
        assert credential.sad["a"]["d"] == falseSaid
        assert compactor.said != falseSaid

        # Send the malformed credential as a direct Grant.
        grantExn, grantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Here is the credential",
            origin=_signed(credential, hab),
            modifiers=dict(dp=[[[credential.schema["$id"], "/", []]]]),
        )
        ims = bytearray(grantExn.raw + grantAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()

        # IPEX rejects the Grant before it can be stored or announced.
        assert hby.db.exns.get(keys=(grantExn.said,)) is None
        assert hby.db.epse.get(keys=(grantExn.said,)) is None
        assert recorder.items == []


def test_ipex_v2_rejects_false_nested_attribute_said():
    """IPEX checks SAIDs inside an expanded attribute block recursively."""
    with openHby(name="ipex-v2-false-nested-attribute-said",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Keep the outer attribute SAID correct while falsifying a nested SAID.
        falseSaid = Diger(ser=b"not the nested attribute block").qb64
        attribute = dict(d="",
                         i=hab.pre,
                         profile=dict(d=falseSaid, role="member"))
        compactor = Compactor(mad=attribute, makify=True, kind=Kinds.json)
        compactor.compact()
        attribute["d"] = compactor.said
        credential = acdcmap(israid=hab.pre,
                             uuid=Noncer().qb64,
                             attribute=attribute,
                             iseaid=hab.pre)

        # Ordinary ACDC verification sees the correct outer commitment.
        assert credential.verify() is True
        assert credential.sad["a"]["d"] == compactor.said
        assert credential.sad["a"]["profile"]["d"] == falseSaid
        assert compactor.leaves[".profile"].said != falseSaid

        # IPEX also checks the nested commitment and rejects the Grant.
        grantExn, grantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Here is the credential",
            origin=_signed(credential, hab),
            modifiers=dict(dp=[[[credential.schema["$id"], "/", []]]]),
        )
        ims = bytearray(grantExn.raw + grantAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()

        assert hby.db.exns.get(keys=(grantExn.said,)) is None
        assert hby.db.epse.get(keys=(grantExn.said,)) is None
        assert recorder.items == []


def test_ipex_v2_rejects_false_aggregate_commitments():
    """IPEX checks an expanded aggregate's AGID and element SAIDs."""
    with openHby(name="ipex-v2-false-aggregate-commitments",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # First build an aggregate with a correct element and a false AGID.
        rootElement = dict(d="", u=Noncer().qb64, i=hab.pre, role="member")
        rootAggor = Aggor(ael=["", rootElement], makify=True, kind=Kinds.json)
        falseAgid = Diger(ser=b"not the aggregate block").qb64
        badRoot = acdcagg(israid=hab.pre,
                          uuid=Noncer().qb64,
                          aggregate=[falseAgid, rootAggor.ael[1]])
        assert badRoot.verify() is True
        assert badRoot.sad["A"][0] == falseAgid
        assert rootAggor.agid != falseAgid

        # Then keep the AGID correct while falsifying one aggregate element.
        falseElementSaid = Diger(ser=b"not the aggregate element").qb64
        falseElement = dict(d=falseElementSaid,
                            u=Noncer().qb64,
                            i=hab.pre,
                            role="administrator")
        elementAggor = Aggor(ael=["", falseElement],
                             makify=True,
                             kind=Kinds.json)
        badElement = acdcagg(israid=hab.pre,
                             uuid=Noncer().qb64,
                             aggregate=[elementAggor.agid, falseElement])
        assert badElement.verify() is True
        assert badElement.sad["A"][0] == elementAggor.agid
        assert badElement.sad["A"][1]["d"] == falseElementSaid
        assert elementAggor.ael[1]["d"] != falseElementSaid

        # Both malformed credentials are rejected as direct Grants.
        for message, credential in (("Here is a false aggregate root", badRoot),
                                    ("Here is a false aggregate element", badElement)):
            grantExn, grantAtc = ipexGrant(
                hab=hab,
                recp=hab.pre,
                message=message,
                origin=_signed(credential, hab),
                modifiers=dict(dp=[[[credential.schema["$id"], "/", []]]]),
            )
            ims = bytearray(grantExn.raw + grantAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

            assert hby.db.exns.get(keys=(grantExn.said,)) is None
            assert hby.db.epse.get(keys=(grantExn.said,)) is None

        assert recorder.items == []


@pytest.mark.parametrize("carryMetadata", [False, True])
def test_ipex_v2_requires_grant_to_fulfill_offer_metadata(carryMetadata):
    """A differing Grant must be provable from, and fulfill, accepted metadata."""
    with openHby(name="ipex-v2-offer-metadata-origin",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        offerMeta = acdcmap(israid=hab.pre,
                            uuid="",
                            attribute=dict(d="", rules="club-entry"),
                            iseaid=hab.pre)
        grantOrigin = acdcmap(israid=hab.pre,
                              uuid=Noncer().qb64,
                              attribute=dict(d="", LEI="254900OPPU84GM83MG36",
                                             role="member"),
                              iseaid=hab.pre)
        schema = grantOrigin.sad["s"]["$id"]
        applyExn, applyAtc = ipexApply(hab=hab,
                                       recp=hab.pre,
                                       message="Please issue a credential",
                                       attrs=dict(role="member"),
                                       modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        offerExn, offerAtc = ipexOffer(hab=hab,
                                       message="Here is the metadata offer",
                                       origin=offerMeta,
                                       artifacts=[] if carryMetadata else None,
                                       apply=applyExn,
                                       modifiers=dict(dp=[[]]))
        assert offerExn.ked["q"]["dp"] == [[]]
        agreeExn, agreeAtc = ipexAgree(hab=hab,
                                       message="I agree to the metadata offer",
                                       offer=offerExn)

        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc)):
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        grantExn, grantAtc = ipexGrant(hab=hab,
                                       recp=hab.pre,
                                       message="Here is the granted credential",
                                       origin=_signed(grantOrigin, hab),
                                       agree=agreeExn)
        grantIms = bytearray(grantExn.raw)
        grantIms.extend(grantAtc)
        Parser(version=Vrsn_2_0).parse(ims=grantIms, framed=False, exc=exc)
        assert grantIms == bytearray()
        assert offerExn.ked["a"]["o"] == [offerMeta.said]
        assert grantExn.ked["a"]["o"] == [grantOrigin.said]
        assert offerExn.ked["a"]["o"] != grantExn.ked["a"]["o"]
        assert hby.db.exns.get(keys=(grantExn.said,)) is None
        assert [item["r"] for item in recorder.items] == [
            "/xip/ipex/apply",
            "/exn/ipex/offer",
            "/exn/ipex/agree",
        ]
        if carryMetadata:
            # The available Offer proves that this is the wrong credential, so
            # the Grant is permanently rejected rather than retried.
            assert hby.db.epse.get(keys=(grantExn.said,)) is None
            assert [cue for cue in exc.cues if cue["kin"] == "proof"] == []
        else:
            # A different root might still be a valid expanded variant, but it
            # cannot be proven until the Offer's named metadata SAD is loaded.
            assert hby.db.epse.get(keys=(grantExn.said,)) is not None
            assert [cue for cue in exc.cues if cue["kin"] == "proof"] == [
                dict(kin="proof", said=grantExn.said)
            ]

            # Once the named Offer SAD becomes available, retry resolves the
            # uncertainty and permanently rejects the contradictory Grant.
            hby.db.enst.pin(keys=(offerExn.said,),
                            vals=[bytes(_nest(offerMeta))])
            exc.processEscrow()
            assert hby.db.exns.get(keys=(grantExn.said,)) is None
            assert hby.db.epse.get(keys=(grantExn.said,)) is None


def test_ipex_v2_rejects_metadata_acdc_as_grant():
    """A Grant must disclose a credential, not replay Offer metadata."""
    with openHby(name="ipex-v2-metadata-grant",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # The empty top-level `u` makes this the metadata promised by the Offer.
        metadata = acdcmap(israid=hab.pre,
                           uuid="",
                           attribute=dict(d="", status="member"),
                           iseaid=hab.pre)
        schema = metadata.sad["s"]["$id"]

        # The disclosee requests and accepts the offered metadata commitment.
        applyExn, applyAtc = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Please disclose the credential",
            modifiers=dict(dp=[[[schema, "/", []]]]),
        )
        offerExn, offerAtc = ipexOffer(
            hab=hab,
            message="Here is the metadata Offer",
            origin=metadata,
            artifacts=[],
            apply=applyExn,
        )
        agreeExn, agreeAtc = ipexAgree(
            hab=hab,
            message="I agree to the Offer",
            offer=offerExn,
        )

        # Replaying the same metadata as the Grant discloses no credential.
        grantExn, grantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Here is the same metadata again",
            origin=_signed(metadata, hab),
            agree=agreeExn,
        )
        assert offerExn.ked["a"]["o"] == grantExn.ked["a"]["o"]

        # Apply, Offer, and Agree are accepted; the metadata Grant is rejected.
        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc),
                         (grantExn, grantAtc)):
            ims = bytearray(exn.raw + atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        assert hby.db.exns.get(keys=(grantExn.said,)) is None
        assert hby.db.epse.get(keys=(grantExn.said,)) is None
        assert [item["r"] for item in recorder.items] == [
            "/xip/ipex/apply",
            "/exn/ipex/offer",
            "/exn/ipex/agree",
        ]


@pytest.mark.parametrize("private", [False, True])
@pytest.mark.parametrize("carryBody", [False, True])
@pytest.mark.parametrize("ilk", [Ilks.acm, Ilks.act, Ilks.acg])
def test_ipex_v2_accepts_full_public_or_private_offer(private, carryBody, ilk):
    """Full field-map and fixed-field ACDCs may be offered and granted."""
    variant = "private" if private else "public"
    form = "body" if carryBody else "said"
    with openHby(name=f"ipex-v2-{ilk}-{variant}-offer-{form}",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        uuid = Noncer().qb64 if private else None
        if ilk == Ilks.acm:
            offered = acdcmap(israid=hab.pre,
                              uuid=uuid,
                              attribute=dict(d="", status="member"),
                              iseaid=hab.pre)
        elif ilk == Ilks.act:
            offered = acdcatt(israid=hab.pre,
                              uuid=uuid,
                              attribute=dict(d="", status="member"),
                              iseaid=hab.pre)
        else:
            aggor = Aggor(ael=["", dict(d="", i=hab.pre, status="member")],
                          makify=True, kind=Kinds.json)
            offered = acdcagg(israid=hab.pre, uuid=uuid, aggregate=aggor.ael)
        schema = offered.sad["s"]["$id"]

        applyExn, applyAtc = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Please disclose the credential",
            modifiers=dict(dp=[[[schema, "/", []]]]),
        )
        offerExn, offerAtc = ipexOffer(
            hab=hab,
            message="Here is the full ACDC",
            origin=offered,
            artifacts=[] if carryBody else None,
            apply=applyExn,
        )
        agreeExn, agreeAtc = ipexAgree(
            hab=hab,
            message="I agree to the full ACDC",
            offer=offerExn,
        )
        grantExn, grantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Here is the authenticated ACDC",
            origin=_signed(offered, hab),
            agree=agreeExn,
        )

        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc),
                         (grantExn, grantAtc)):
            ims = bytearray(exn.raw + atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        assert offerExn.ked["a"]["o"] == [offered.said]
        assert grantExn.ked["a"]["o"] == [offered.said]
        assert [item["r"] for item in recorder.items] == [
            "/xip/ipex/apply",
            "/exn/ipex/offer",
            "/exn/ipex/agree",
            "/exn/ipex/grant",
        ]


def test_ipex_v2_public_fixed_field_offer_binds_root_said():
    """An empty fixed UUID slot does not make a full Offer metadata."""
    with openHby(name="ipex-v2-public-fixed-offer-root",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        schemer = Schemer(sed={
            "$id": "",
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "version": "1.0.0",
            "type": "object",
            "required": ["v", "t", "d", "i", "s", "a"],
            "properties": {
                "v": {"type": "string"},
                "t": {"enum": ["acm", "act"]},
                "d": {"type": "string"},
                "u": {"type": "string"},
                "i": {"type": "string"},
                "rd": {"type": "string"},
                "s": {"type": "string"},
                "a": {"type": "object"},
                "e": {"type": "object"},
                "r": {"type": "object"},
            },
            "additionalProperties": False,
        })
        hby.db.schema.pin(schemer.said, schemer)

        offered = acdcatt(israid=hab.pre,
                          uuid=None,
                          schema=schemer.said,
                          attribute=dict(d="", status="member"),
                          iseaid=hab.pre)
        replacement = acdcmap(israid=hab.pre,
                              uuid=None,
                              schema=schemer.said,
                              attribute=dict(d="", status="member"),
                              iseaid=hab.pre)
        assert offered.sad["u"] == ""
        assert offered.said != replacement.said

        applyExn, applyAtc = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Please disclose the credential",
            modifiers=dict(dp=[[[schemer.said, "/", []]]]),
        )
        offerExn, offerAtc = ipexOffer(
            hab=hab,
            message="Here is the public fixed-field ACDC",
            origin=offered,
            artifacts=[],
            apply=applyExn,
        )
        agreeExn, agreeAtc = ipexAgree(
            hab=hab,
            message="I agree to the Offer",
            offer=offerExn,
        )
        grantExn, grantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Here is a different ACDC",
            origin=_signed(replacement, hab),
            agree=agreeExn,
        )

        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc),
                         (grantExn, grantAtc)):
            ims = bytearray(exn.raw + atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        assert hby.db.exns.get(keys=(grantExn.said,)) is None
        assert hby.db.epse.get(keys=(grantExn.said,)) is None
        assert [item["r"] for item in recorder.items] == [
            "/xip/ipex/apply",
            "/exn/ipex/offer",
            "/exn/ipex/agree",
        ]


def test_ipex_v2_rejects_proof_bearing_offer_node():
    """The Offer signature does not permit issuer proofs on nested ACDC nodes."""
    with openHby(name="ipex-v2-proof-bearing-offer",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        offered = acdcmap(israid=hab.pre,
                          uuid=Noncer().qb64,
                          attribute=dict(d="", status="member"),
                          iseaid=hab.pre)
        signed = _signed(offered, hab)
        applyExn, applyAtc = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Please disclose the credential",
            modifiers=dict(dp=[[[offered.sad["s"]["$id"], "/", []]]]),
        )

        with pytest.raises(ValueError, match="must not carry attachments"):
            ipexOffer(hab=hab,
                      message="Here is proof-bearing Offer content",
                      origin=signed,
                      artifacts=[],
                      apply=applyExn)

        ims = bytearray(applyExn.raw + applyAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()

        # Bypass the builder to verify receiver-side enforcement too.
        xid = applyExn.said
        offerExn = exchange(sender=hab.pre,
                            receiver=hab.pre,
                            xid=xid,
                            prior=applyExn.said,
                            route="/ipex/offer",
                            modifiers=applyExn.ked["q"],
                            attributes=dict(m="Here is proof-bearing Offer content",
                                            o=[offered.said]),
                            pvrsn=Vrsn_2_0,
                            gvrsn=Vrsn_2_0,
                            kind=hab.kever.serder.kind)
        sigers = hab.sign(ser=offerExn.raw, indexed=True)
        message = messagize(
            serder=offerExn,
            tsgs=[(hab.kever.prefixer,
                   Number(sn=hab.kever.lastEst.s),
                   Diger(qb64=hab.kever.lastEst.d),
                   sigers)],
            nests=[_nest(signed)],
            framed=False,
            gvrsn=Vrsn_2_0,
        )
        offerAtc = bytearray(message[offerExn.size:])
        ims = bytearray(offerExn.raw + offerAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(offerExn.said,)) is None
        assert hby.db.epse.get(keys=(offerExn.said,)) is None

        assert [item["r"] for item in recorder.items] == [
            "/xip/ipex/apply",
        ]


def test_ipex_v2_validates_offer_metadata_loaded_after_grant():
    """Metadata retrieved for an escrowed Grant must satisfy its schema."""
    with openHby(name="ipex-v2-late-invalid-offer-metadata",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # This schema requires a rule in both metadata and full variants.
        schemer = Schemer(sed={
            "$id": "",
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "version": "1.0.0",
            "type": "object",
            "required": ["v", "t", "d", "u", "i", "s", "a", "r"],
            "properties": {
                "v": {"type": "string"},
                "t": {"const": "acm"},
                "d": {"type": "string"},
                "u": {"type": "string"},
                "i": {"type": "string"},
                "s": {"type": "string"},
                "a": {"type": "object"},
                "r": {"type": "object"},
            },
            "additionalProperties": False,
        })
        hby.db.schema.pin(schemer.said, schemer)

        # The offered metadata omits the required rule. The Grant contains it,
        # while keeping the promised schema and attribute commitments.
        offerMeta = acdcmap(israid=hab.pre,
                            uuid="",
                            schema=schemer.said,
                            attribute=dict(d="", status="member"),
                            iseaid=hab.pre)
        grantOrigin = acdcmap(israid=hab.pre,
                              uuid=Noncer().qb64,
                              schema=schemer.said,
                              attribute=dict(d="", status="member"),
                              iseaid=hab.pre,
                              rule=dict(d="", l="Use only for onboarding."))

        applyExn, applyAtc = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Please disclose the credential",
            modifiers=dict(dp=[[[schemer.said, "/", []]]]),
        )
        offerExn, offerAtc = ipexOffer(
            hab=hab,
            message="Here is the metadata SAID",
            origin=offerMeta,
            apply=applyExn,
        )
        agreeExn, agreeAtc = ipexAgree(
            hab=hab,
            message="I agree to the Offer",
            offer=offerExn,
        )

        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc)):
            ims = bytearray(exn.raw + atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        # The Grant waits until the metadata named by the Offer is available.
        grantExn, grantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Here is the credential",
            origin=_signed(grantOrigin, hab),
            agree=agreeExn,
        )
        ims = bytearray(grantExn.raw + grantAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.epse.get(keys=(grantExn.said,)) is not None

        # Loading the malformed metadata resolves the missing evidence but
        # permanently rejects the Grant instead of accepting it.
        hby.db.enst.pin(keys=(offerExn.said,), vals=[bytes(_nest(offerMeta))])
        exc.processEscrow()
        assert hby.db.exns.get(keys=(grantExn.said,)) is None
        assert hby.db.epse.get(keys=(grantExn.said,)) is None


def test_ipex_v2_offer_fulfillment_allows_compatible_acdc_message_types():
    """Section commitments, not ACDC wire shape, bind Offer to Grant."""
    with openHby(name="ipex-v2-compatible-acdc-types",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # One schema explicitly permits the field-map and fixed-field forms.
        schemer = Schemer(sed={
            "$id": "",
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "version": "1.0.0",
            "type": "object",
            "required": ["v", "t", "d", "u", "i", "s", "a"],
            "properties": {
                "v": {"type": "string"},
                "t": {"enum": ["acm", "act"]},
                "d": {"type": "string"},
                "u": {"type": "string"},
                "i": {"type": "string"},
                "rd": {"type": "string"},
                "s": {"type": "string"},
                "a": {"type": "object"},
                "e": {"type": "object"},
                "r": {"type": "object"},
            },
            "additionalProperties": False,
        })
        hby.db.schema.pin(schemer.said, schemer)

        offerMeta = acdcmap(israid=hab.pre,
                            uuid="",
                            schema=schemer.said,
                            attribute=dict(d="", status="member"),
                            iseaid=hab.pre)
        grantOrigin = acdcatt(israid=hab.pre,
                              uuid=Noncer().qb64,
                              schema=schemer.said,
                              attribute=dict(d="", status="member"),
                              iseaid=hab.pre)
        assert offerMeta.ilk == Ilks.acm
        assert grantOrigin.ilk == Ilks.act

        applyExn, applyAtc = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Please disclose the credential",
            modifiers=dict(dp=[[[schemer.said, "/", []]]]),
        )
        offerExn, offerAtc = ipexOffer(
            hab=hab,
            message="Here is the metadata Offer",
            origin=offerMeta,
            artifacts=[],
            apply=applyExn,
        )
        agreeExn, agreeAtc = ipexAgree(
            hab=hab,
            message="I agree to the Offer",
            offer=offerExn,
        )
        grantExn, grantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Here is the fixed-field credential",
            origin=_signed(grantOrigin, hab),
            agree=agreeExn,
        )

        # Both forms validate against the same schema and section commitments.
        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc),
                         (grantExn, grantAtc)):
            ims = bytearray(exn.raw + atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        assert hby.db.exns.get(keys=(grantExn.said,)) is not None
        assert hby.db.epse.get(keys=(grantExn.said,)) is None


def test_ipex_v2_di2i_climbs_delegation_and_escrows_a_missing_anchor():
    """A v2 grant evaluates DI2I through the same climb the v1 Verifier uses.

    The near ACDC's issuer must be the far node's Issuee or a delegated AID of it, at
    any depth (ACDC spec, Edge Section > Edge > Operator, `o` field). Every dip here is
    accepted through the locallyOwned exemption, so `delpre` is set whether or not the
    delegator anchored anything; only the anchoring seal on the delegator's trunk
    distinguishes an authorized delegate. Registry-less ACDCs authenticated by
    signature, so unlike v1 the path is reachable end to end at v2.
    """
    with openHby(name="ipex-v2-di2i", base="test", version=Vrsn_2_0) as hby:
        gar = hby.makeHab(name="gar")
        qvi = hby.makeHab(name="qvi")
        recipient = hby.makeHab(name="recipient")

        def approve(delegator, delegate):
            kever = delegate.kever
            seal = SealEvent(i=kever.prefixer.qb64, s=kever.serder.snh,
                             d=kever.serder.said)._asdict()
            delegator.interact(data=[seal])

        sub = hby.makeHab(name="sub", delpre=qvi.pre)
        approve(qvi, sub)
        grand = hby.makeHab(name="grand", delpre=sub.pre)
        approve(sub, grand)
        late = hby.makeHab(name="late", delpre=qvi.pre)  # approved only later

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Far node: gar -> qvi. Its Issuee is the AID whose delegates DI2I admits.
        far = acdcmap(israid=gar.pre, attribute=dict(d="", role="qvi"),
                      iseaid=qvi.pre)

        def grantFrom(hab, claim):
            origin = acdcmap(israid=hab.pre, attribute=dict(d="", claim=claim),
                             edge=_edge("qvi", far, op="DI2I"),
                             iseaid=recipient.pre)
            exn, atc = ipexGrant(hab=hab, recp=recipient.pre, message=claim,
                                 origin=_signed(origin, hab),
                                 artifacts=[_signed(far, gar)],
                                 modifiers=dict(dp=[[
                                     [origin.sad["s"]["$id"], "/", []],
                                     [far.sad["s"]["$id"], "/e/qvi/_/", []],
                                 ]]))
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            return exn

        # Accepted: a direct delegate, a delegate's delegate, and the Issuee itself
        # (DI2I is a superset of I2I).
        for hab in (sub, grand, qvi):
            exn = grantFrom(hab, f"issued by {hab.name}")
            assert hby.db.exns.get(keys=(exn.said,)) is not None

        # Refused, not escrowed: gar was incepted undelegated, so no arrival can
        # make it a delegate of qvi.
        exn = grantFrom(gar, "issued by an undelegated AID")
        assert hby.db.exns.get(keys=(exn.said,)) is None
        assert hby.db.epse.get(keys=(exn.said,)) is None

        # Pending: late claims qvi as delegator and qvi has anchored nothing yet, so
        # the grant waits in escrow rather than being refused...
        exn = grantFrom(late, "issued before approval")
        assert hby.kevers[late.pre].delpre == qvi.pre
        assert hby.db.exns.get(keys=(exn.said,)) is None
        assert hby.db.epse.get(keys=(exn.said,)) is not None

        # ...and the delegator's anchoring event alone releases it.
        approve(qvi, late)
        exc.processEscrow()
        assert hby.db.exns.get(keys=(exn.said,)) is not None
        assert hby.db.epse.get(keys=(exn.said,)) is None


def test_ipex_v2_edge_schema_uses_missing_schema_escrow(fakeHelpingClock):
    """A missing edge schema is queried and succeeds after it is cached."""
    # Configure KRAM for the Grant
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }

    with openHby(name="ipex-v2-edge-schema-escrow",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        recipient = hby.makeHab(name="recipient")

        # Set up the IPEX receiver
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Create a child and an uncached edge schema
        child = acdcmap(israid=issuer.pre,
                        attribute=dict(d="", role="member"),
                        iseaid=issuer.pre)
        compatible = dict(child.sad["s"])
        compatible["title"] = "Compatible edge schema loaded after Grant"
        edgeSchemer = Schemer(sed=compatible)

        # Require the edge schema from the origin
        origin = acdcmap(israid=issuer.pre,
                         attribute=dict(d="", purpose="schema escrow"),
                         edge=_edge("member", child, schema=edgeSchemer.said),
                         iseaid=recipient.pre)

        grant, atc = ipexGrant(hab=issuer,
                               recp=recipient.pre,
                               message="Disclose after resolving the edge schema",
                               origin=_signed(origin, issuer),
                               artifacts=[_signed(child, issuer)],
                               dt=helping.nowIso8601(),
                               modifiers=dict(dp=[[
                                   [origin.sad["s"]["$id"], "/", []],
                                   [child.sad["s"]["$id"], "/e/member/_/", []],
                               ]]))

        with openCF(name="ipex-v2-edge-schema-escrow",
                    base="test", temp=True) as cf:
            # Process the Grant through KRAM and IPEX
            cf.put(kramConfig)
            kramer = Kramer(db=hby.db, cf=cf)
            kvy = Kevery(db=hby.db,
                         lax=False,
                         local=False,
                         kramer=kramer,
                         exc=exc)

            # Confirm the Grant waits for the edge schema
            ims = bytearray(grant.raw + atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
            escrowKey = (grant.said, edgeSchemer.said)
            xid = grant.said
            kramKey = (issuer.pre, xid, grant.said)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grant.said,)) is None
            assert hby.db.kramTMSC.get(keys=kramKey) is not None
            assert hby.db.kramXDT.get(keys=(xid,)) is not None

            # Missing Schema escrow entry is created and a query cue is generated
            assert hby.db.emse.get(keys=escrowKey) is not None
            assert hby.db.emsd.get(keys=(grant.said,)) is not None
            assert dict(r="schema", said=edgeSchemer.said) in [
                cue.get("q") for cue in exc.cues if cue.get("kin") == "query"
            ]

            # Cache the schema and replay the Grant
            hby.db.schema.pin(edgeSchemer.said, edgeSchemer)
            exc.processEscrow()

            # Assert Grant was stored and escrow was cleared
            assert hby.db.exns.get(keys=(grant.said,)) is not None
            assert hby.db.emse.get(keys=escrowKey) is None
            assert hby.db.emsd.get(keys=(grant.said,)) is None
            assert hby.db.kramTMSC.get(keys=kramKey) is not None
            assert [item["r"] for item in recorder.items] == [
                "/xip/ipex/grant",
            ]


def test_ipex_v2_edge_schema_escrow_expires_after_kram_timeout(
        fakeHelpingClock):
    """An unresolved edge schema is discarded after its KRAM flow expires."""
    # Configure the KRAM deadline
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 10000, 10000, 5000, 10000, 10000],
            },
        },
    }
    pxl = kramConfig["kram"]["caches"]["~"][6]
    assert pxl < Exchanger.TimeoutMSE * 1000

    with openHby(name="ipex-v2-edge-schema-kram-timeout",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        recipient = hby.makeHab(name="recipient")

        # Set up the IPEX receiver
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Create an edge schema that will stay unavailable
        child = acdcmap(israid=issuer.pre,
                        attribute=dict(d="", role="member"),
                        iseaid=issuer.pre)
        compatible = dict(child.sad["s"])
        compatible["title"] = "Compatible edge schema that never arrives"
        edgeSchemer = Schemer(sed=compatible)
        # Create a Grant that requires the missing schema
        origin = acdcmap(israid=issuer.pre,
                         attribute=dict(d="", purpose="schema timeout"),
                         edge=_edge("member", child, schema=edgeSchemer.said),
                         iseaid=recipient.pre)
        grant, atc = ipexGrant(hab=issuer,
                               recp=recipient.pre,
                               message="Disclose unless schema retrieval times out",
                               origin=_signed(origin, issuer),
                               artifacts=[_signed(child, issuer)],
                               dt=helping.nowIso8601(),
                               modifiers=dict(dp=[[
                                   [origin.sad["s"]["$id"], "/", []],
                                   [child.sad["s"]["$id"], "/e/member/_/", []],
                               ]]))

        with openCF(name="ipex-v2-edge-schema-kram-timeout",
                    base="test", temp=True) as cf:
            # Process the Grant through KRAM and IPEX
            cf.put(kramConfig)
            kramer = Kramer(db=hby.db, cf=cf)
            kvy = Kevery(db=hby.db,
                         lax=False,
                         local=False,
                         kramer=kramer,
                         exc=exc)

            # Confirm the Grant uses the KRAM deadline
            ims = bytearray(grant.raw + atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
            escrowKey = (grant.said, edgeSchemer.said)
            xid = grant.said
            kramKey = (issuer.pre, xid, grant.said)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grant.said,)) is None
            assert hby.db.kramTMSC.get(keys=kramKey) is not None
            assert hby.db.emse.get(keys=escrowKey) is not None
            deadline = hby.db.emsd.get(keys=(grant.said,))
            assert deadline is not None
            cache = hby.db.kramTMSC.get(keys=kramKey)
            assert deadline.datetime == (
                helping.fromIso8601(cache.xdt)
                + timedelta(milliseconds=cache.pxl)
            )

            # Expire the KRAM transaction
            fakeHelpingClock.advance(milliseconds=pxl + 1)
            now = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000
            assert kramer._pruneExchanges(rdt_ms=now)
            assert hby.db.kramTMSC.get(keys=kramKey) is None
            assert hby.db.kramXDT.get(keys=(xid,)) is None

            # Reject the Grant when the schema arrives too late
            hby.db.schema.pin(edgeSchemer.said, edgeSchemer)
            exc.processEscrow()
            assert hby.db.exns.get(keys=(grant.said,)) is None
            assert hby.db.emse.get(keys=escrowKey) is None
            assert hby.db.emsd.get(keys=(grant.said,)) is None
            assert list(hby.db.esigs.getTopItemIter(
                keys=(grant.said, ""))) == []
            assert hby.db.ecigs.get(keys=(grant.said,)) == []
            assert list(hby.db.ests.getTopItemIter(
                keys=(grant.said, ""))) == []
            assert hby.db.epath.get(keys=(grant.said,)) == []
            assert hby.db.enst.get(keys=(grant.said,)) == []
            assert recorder.items == []


def test_ipex_v2_grant_validates_disclosed_node_schema(monkeypatch):
    """Resolve root and referenced schemas before rejecting invalid ACDCs."""
    with openHby(name="ipex-v2-node-schema",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")

        # Record issuer and schema validation order. Issuer-auth runs per node
        # inside the DAG reduction, so hook the per-node check.
        stages = []
        verifyIssuerAuth = IpexHandler._verifyIssuerAuthNode
        evaluateSchema = SchemaEvaluator.evaluate

        def recordIssuerAuth(self, *args, **kwa):
            stages.append("issuer-auth")
            return verifyIssuerAuth(self, *args, **kwa)

        def recordNodeSchema(self, *args, **kwa):
            stages.append("node-schema")
            return evaluateSchema(self, *args, **kwa)

        monkeypatch.setattr(IpexHandler, "_verifyIssuerAuthNode", recordIssuerAuth)
        monkeypatch.setattr(SchemaEvaluator, "evaluate", recordNodeSchema)

        # Set up the IPEX receiver
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Create a referenced attribute schema
        attributeSchemer = Schemer(sed={
            "$id": "",
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "version": "1.0.0",
            "type": "object",
            "required": ["d", "status"],
            "properties": {
                "d": {"type": "string"},
                "status": {"type": "string"},
            },
            "additionalProperties": False,
        })
        # Create a root schema that references it
        schema = {
            "$id": "",
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "version": "1.0.0",
            "type": "object",
            "required": ["v", "d", "i", "s", "a"],
            "properties": {
                "v": {"type": "string"},
                "t": {"type": "string"},
                "d": {"type": "string"},
                "i": {"type": "string"},
                "s": {"type": "string"},
                "a": {"$ref": f"sad:{attributeSchemer.said}"},
            },
            "additionalProperties": False,
        }
        schemer = Schemer(sed=schema)

        # Create a valid ACDC and Grant
        valid = acdcmap(
            israid=hab.pre,
            schema=schemer.said,
            attribute=dict(d="", status="citizen"),
        )
        grant, grantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Disclose a schema-valid credential",
            origin=_signed(valid, hab),
        )

        # Process the Grant without caching its root schema
        ims = bytearray(grant.raw)
        ims.extend(grantAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert stages[:2] == ["issuer-auth", "node-schema"]

        # Assert the Grant is escrowed for its missing root schema
        assert hby.db.exns.get(keys=(grant.said,)) is None
        escrowKey = (grant.said, schemer.said)
        assert hby.db.emse.get(keys=escrowKey) is not None
        deadline = hby.db.emsd.get(keys=(grant.said,))
        assert deadline is not None
        assert hby.db.epse.get(keys=(grant.said,)) is None
        expectedQuery = dict(r="schema", said=schemer.said)
        schemaQueries = [cue.get("q") for cue in exc.cues
                         if cue.get("kin") == "query"]
        assert expectedQuery in schemaQueries

        # Replay without creating another query
        exc.cues.clear()
        exc.processEscrow()
        assert hby.db.emse.get(keys=escrowKey) is not None
        assert hby.db.emsd.get(keys=(grant.said,)).qb64 == deadline.qb64
        assert hby.db.epse.get(keys=(grant.said,)) is None
        schemaQueries = [cue.get("q") for cue in exc.cues
                         if cue.get("kin") == "query"]
        assert expectedQuery not in schemaQueries

        # Cache the root and request its missing dependency
        exc.cues.clear()
        hby.db.schema.pin(schemer.said, schemer)
        exc.processEscrow()
        dependencyEscrowKey = (grant.said, attributeSchemer.said)
        assert hby.db.exns.get(keys=(grant.said,)) is None
        assert hby.db.emse.get(keys=escrowKey) is None
        assert hby.db.emse.get(keys=dependencyEscrowKey) is not None
        assert hby.db.emsd.get(keys=(grant.said,)).qb64 == deadline.qb64
        schemaQueries = [cue.get("q") for cue in exc.cues
                         if cue.get("kin") == "query"]
        assert dict(r="schema", said=attributeSchemer.said) in schemaQueries

        # Cache the dependency and accept the Grant
        hby.db.schema.pin(attributeSchemer.said, attributeSchemer)
        exc.processEscrow()
        assert hby.db.exns.get(keys=(grant.said,)) is not None
        assert hby.db.emse.get(keys=dependencyEscrowKey) is None
        assert hby.db.emsd.get(keys=(grant.said,)) is None

        # Remove a required field
        missingStatus = acdcmap(
            israid=hab.pre,
            schema=schemer.said,
            attribute=dict(d=""),
        )
        assert "status" not in missingStatus.sad["a"]

        # Add a prohibited field
        unexpectedField = acdcmap(
            israid=hab.pre,
            schema=schemer.said,
            attribute=dict(d="", status="citizen", random="unexpected"),
        )
        assert unexpectedField.sad["a"]["random"] == "unexpected"

        invalidCredentials = (
            ("missing its required status", missingStatus),
            ("carrying an unexpected field", unexpectedField),
        )
        for description, credential in invalidCredentials:
            invalidGrant, invalidAtc = ipexGrant(
                hab=hab,
                recp=hab.pre,
                message=f"Disclose a credential {description}",
                origin=_signed(credential, hab),
            )

            # Reject known schema violations without escrow
            ims = bytearray(invalidGrant.raw)
            ims.extend(invalidAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(invalidGrant.said,)) is None
            assert hby.db.epse.get(keys=(invalidGrant.said,)) is None


def test_ipex_v2_empty_opener_disclosure_plan_requests_nothing():
    """An empty opener plan is valid but authorizes no Grant disclosure."""
    with openHby(name="ipex-v2-empty-opener-dp",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Build a credential
        credential = acdcmap(
            israid=hab.pre,
            attribute=dict(d="", status="citizen"),
            iseaid=hab.pre,
        )

        # Build an Apply with an empty dp and send it
        applyExn, applyAtc = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Request no disclosure",
            modifiers=dict(dp=[[]]),
        )
        ims = bytearray(applyExn.raw)
        ims.extend(applyAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(applyExn.said,)) is not None

        # Build a Grant that attempts to disclose the credential even though
        # the Apply requested no disclosure
        applyGrant, applyGrantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Disclose despite empty Apply",
            origin=_signed(credential, hab),
            apply=applyExn,
        )
        ims = bytearray(applyGrant.raw)
        ims.extend(applyGrantAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(applyGrant.said,)) is None
        assert hby.db.epse.get(keys=(applyGrant.said,)) is None

        # Build an Offer with an empty dp
        offerExn, offerAtc = ipexOffer(
            hab=hab,
            recp=hab.pre,
            message="Offer no disclosure",
            origin=None,
            modifiers=dict(dp=[[]]),
        )
        ims = bytearray(offerExn.raw)
        ims.extend(offerAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(offerExn.said,)) is not None

        # Agree to the terms of the Offer
        agreeExn, agreeAtc = ipexAgree(
            hab=hab,
            message="Agree to no disclosure",
            offer=offerExn,
        )
        ims = bytearray(agreeExn.raw)
        ims.extend(agreeAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(agreeExn.said,)) is not None

        # Build a Grant that attempts to disclose the credential
        offerGrant, offerGrantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Disclose despite empty Offer",
            origin=_signed(credential, hab),
            agree=agreeExn,
        )
        ims = bytearray(offerGrant.raw)
        ims.extend(offerGrantAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(offerGrant.said,)) is None
        assert hby.db.epse.get(keys=(offerGrant.said,)) is None

        # Assert that only Apply, Offer and Agree were recorded
        assert [item["r"] for item in recorder.items] == [
            "/xip/ipex/apply",
            "/xip/ipex/offer",
            "/exn/ipex/agree",
        ]


def test_ipex_v2_empty_bare_grant_is_vacuous():
    """An unsolicited empty plan permits interaction but no disclosure."""
    with openHby(name="ipex-v2-vacuous-grant",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        grant, atc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Disclose nothing",
            modifiers=dict(dp=[[]]),    # Empty dp
        )
        assert grant.ilk == Ilks.xip
        assert grant.ked["q"]["dp"] == [[]]
        assert grant.ked["a"]["o"] == []

        ims = bytearray(grant.raw)
        ims.extend(atc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(grant.said,)) is not None
        assert [item["d"] for item in recorder.items] == [grant.said]

        # Create a credential and attempt to disclose it in a Grant with an empty dp
        credential = acdcmap(
            israid=hab.pre,
            attribute=dict(d="", status="citizen"),
            iseaid=hab.pre,
        )
        credentialStream = _signed(credential, hab)
        disclosed, _ = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Disclose a credential",
            origin=credentialStream,
        )
        sad = dict(disclosed.ked)
        sad["q"] = dict(disclosed.ked["q"])
        sad["q"]["dp"] = [[]]
        badGrant = SerderKERI(sad=sad, makify=True, verify=False)
        badAtc = bytearray(hab.endorse(
            serder=badGrant,
            framed=False,
            gvrsn=Vrsn_2_0,
            nests=[_nest(credentialStream)],
        ))
        del badAtc[:badGrant.size]

        # Send the bad Grant and assert that it is rejected
        ims = bytearray(badGrant.raw)
        ims.extend(badAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(badGrant.said,)) is None
        assert [item["d"] for item in recorder.items] == [grant.said]

        with pytest.raises(ValueError, match="non-empty disclosure plan"):
            ipexGrant(
                hab=hab,
                recp=hab.pre,
                message="Missing disclosed origin",
                modifiers=dict(dp=[[[credential.schema["$id"], "/", []]]]),
            )


def test_ipex_v2_grant_must_honor_negotiated_disclosure_plan():
    """Grant rejects over-disclosure and accepts the requested canonical partial."""
    with openHby(name="ipex-v2-disclosure-plan",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        credential = acdcmap(
            israid=hab.pre,
            uuid=Noncer().qb64,
            attribute=dict(
                d="",
                u=Noncer().qb64,
                status=dict(d="", u=Noncer().qb64, value="citizen"),
                private=dict(d="", u=Noncer().qb64, value="hidden"),
            ),
            iseaid=hab.pre,
        )
        schema = credential.sad["s"]["$id"]
        applyExn, applyAtc = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Disclose status only",
            modifiers=dict(dp=[[[schema, "/", ["a/status/"]]]]),
        )

        ims = bytearray(applyExn.raw)
        ims.extend(applyAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()

        overDisclosed, overDisclosedAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Disclose too much",
            origin=_signed(credential, hab),
            apply=applyExn,
        )
        ims = bytearray(overDisclosed.raw)
        ims.extend(overDisclosedAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(overDisclosed.said,)) is None

        compactor = Compactor(mad=dict(credential.sad["a"]),
                              makify=True,
                              kind=Kinds.json)
        paths = ["a/status/"]
        compactor.compact(paths=paths, root="a")
        attributes = dict(compactor.partials[tuple(paths)].mad)
        selective = acdcmap(
            israid=credential.israid,
            uuid=credential.sad["u"],
            schema=credential.sad["s"],
            attribute=attributes,
            kind=Kinds.json,
        )
        assert selective.said == credential.said
        assert isinstance(selective.sad["a"]["private"], str)

        grant, grantAtc = ipexGrant(
            hab=hab,
            recp=hab.pre,
            message="Disclose status only",
            origin=_signed(selective, hab),
            apply=applyExn,
        )
        ims = bytearray(grant.raw)
        ims.extend(grantAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(grant.said,)) is not None


def test_ipex_v2_disclosure_plan_distinguishes_presence_from_whole_node():
    """Empty fields require a node; an empty path requires its full sections."""
    with openHby(name="ipex-v2-whole-node-plan",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")

        compactor = Compactor(
            mad=dict(
                d="",
                status=dict(d="", value="citizen"),
                private=dict(d="", value="hidden"),
            ),
            makify=True,
            kind=Kinds.json,
        )
        compactor.compact(paths=[""])
        attributes = dict(compactor.partials[("",)].mad)

        full = acdcmap(
            israid=hab.pre,
            uuid=Noncer().qb64,
            attribute=attributes,
        )
        compact = acdcmap(
            israid=full.israid,
            uuid=full.sad["u"],
            schema=full.sad["s"],
            attribute=attributes["d"],
        )
        assert compact.said == full.said

        handler = IpexHandler(
            resource="/ipex/grant",
            hby=hby,
            notifier=Recorder(),
        )
        schema = full.sad["s"]["$id"]
        order = [full.said]
        fullNodes = {full.said: dict(serder=full)}
        compactNodes = {compact.said: dict(serder=compact)}

        presencePlan = [[schema, "/", []]]
        assert _validDisclosurePath(presencePlan) is True
        assert handler._verifyDisclosurePlan(
            plan=presencePlan,
            origin=full.said,
            nodes=fullNodes,
            order=order,
        ) is True
        assert handler._verifyDisclosurePlan(
            plan=presencePlan,
            origin=compact.said,
            nodes=compactNodes,
            order=order,
        ) is True

        wholeNodePlan = [[schema, "/", [""]]]
        assert _validDisclosurePath(wholeNodePlan) is True
        assert _validDisclosurePath([[schema, "/", ["", "a/status/"]]]) is False
        assert handler._verifyDisclosurePlan(
            plan=wholeNodePlan,
            origin=full.said,
            nodes=fullNodes,
            order=order,
        ) is True
        assert handler._verifyDisclosurePlan(
            plan=wholeNodePlan,
            origin=compact.said,
            nodes=compactNodes,
            order=order,
        ) is False


def test_ipex_v2_dispatch_linear_and_spurn():
    """Exercise linear routing, rejection, and spurn handling through Exchanger."""
    with openHby(name="ipex-v2-dispatch",
                 base="test") as hby:
        hab = hby.makeHab(name="test")
        endorser = hby.makeHab(name="endorser")
        cigarEndorser = hby.makeHab(name="cigar-endorser",
                                    transferable=False)
        registry = regcept(israid=hab.pre)
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36",
                                      role="member"),
                       iseaid=hab.pre)
        schema = acdc.sad["s"]["$id"]

        # Create recorder
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Non-grant IPEX routes reject otherwise valid foreign evidence before
        # any durable exchange rows are written.
        rejectedApply, _ = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Foreign evidence is not allowed on apply",
            attrs=dict(role="member"),
            modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]),
        )

        def group(signer, serder):
            return (signer.kever.prefixer,
                    Number(sn=signer.kever.lastEst.s),
                    Diger(qb64=signer.kever.lastEst.d),
                    signer.sign(ser=serder.raw, indexed=True))

        exc.processEvent(rejectedApply,
                         tsgs=[group(hab, rejectedApply),
                               group(endorser, rejectedApply)])
        assert hby.db.exns.get(keys=(rejectedApply.said,)) is None
        assert list(hby.db.esigs.getTopItemIter(
            keys=(rejectedApply.said, ""))) == []
        assert recorder.items == []

        # Foreign last-establishment groups must still reach route policy
        # after the sender's signatures have accumulated in exchange escrow.
        partialSender = hby.makeHab(name="partial-sender", isith="2", icount=3)
        partialApply, _ = ipexApply(
            hab=partialSender, recp=hab.pre,
            message="Foreign evidence remains forbidden after escrow",
            attrs=dict(role="member"),
            modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]),
        )
        senderGroup = group(partialSender, partialApply)
        endorserGroup = group(endorser, partialApply)
        for index in (0, 1):
            with pytest.raises(MissingSignatureError):
                exc.processEvent(
                    partialApply,
                    tsgs=[(*senderGroup[:3], [senderGroup[3][index]])],
                    lsgs=[(endorser.kever.prefixer, endorserGroup[3])]
                         if index == 0 else [],
                )
        exc.processEscrow()
        assert hby.db.exns.get(keys=(partialApply.said,)) is None
        assert hby.db.epse.get(keys=(partialApply.said,)) is None
        assert recorder.items == []
        exc.cues.clear()

        rejectedCigarApply, _ = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Foreign cigar is not allowed on apply",
            attrs=dict(role="member"),
            modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]),
        )
        validForeignCigar = cigarEndorser.sign(
            ser=rejectedCigarApply.raw, indexed=False)
        exc.processEvent(rejectedCigarApply,
                         tsgs=[group(hab, rejectedCigarApply)],
                         cigars=validForeignCigar)
        assert hby.db.exns.get(keys=(rejectedCigarApply.said,)) is None
        assert hby.db.ecigs.get(keys=(rejectedCigarApply.said,)) == []

        invalidCigarApply, _ = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Invalid foreign cigar is not allowed on apply",
            attrs=dict(role="member"),
            modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]),
        )
        invalidForeignCigar = cigarEndorser.sign(
            ser=b"different exchange message", indexed=False)
        exc.processEvent(invalidCigarApply,
                         tsgs=[group(hab, invalidCigarApply)],
                         cigars=invalidForeignCigar)
        assert hby.db.exns.get(keys=(invalidCigarApply.said,)) is None
        assert hby.db.ecigs.get(keys=(invalidCigarApply.said,)) == []

        unresolvedApply, _ = ipexApply(
            hab=hab,
            recp=hab.pre,
            message="Unresolved foreign signer is not allowed on apply",
            attrs=dict(role="member"),
            modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]),
        )
        with pytest.raises(MissingSignatureError):
            exc.processEvent(unresolvedApply,
                             tsgs=[group(hab, unresolvedApply)],
                             ulgs=[endorser.kever.prefixer])
        assert hby.db.exns.get(keys=(unresolvedApply.said,)) is None
        assert list(hby.db.esigs.getTopItemIter(
            keys=(unresolvedApply.said, ""))) == []
        assert exc.cues.popleft() == dict(
            kin="query",
            q=dict(r="logs", pre=endorser.pre),
        )
        assert recorder.items == []

        # Build a happy path chain: apply -> offer -> agree -> grant -> admit
        apply0, apply0Atc = ipexApply(hab=hab,
                                        recp=hab.pre,
                                        message="Please issue a credential",
                                        attrs=dict(role="member"),
                                        modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        offer0, offer0Atc = ipexOffer(hab=hab,
                                      message="Here is the offered credential",
                                      origin=acdc,
                                      apply=apply0)
        agree0, agree0Atc = ipexAgree(hab=hab,
                                        message="I agree to the offer",
                                        offer=offer0)
        grant0, grant0Atc = ipexGrant(hab=hab,
                                        recp=hab.pre,
                                        message="Here is the granted credential",
                                        origin=_signed(acdc, hab),
                                        agree=agree0)
        # Try to parse the offer before apply
        offer0Ims = bytearray(offer0.raw)
        offer0Ims.extend(offer0Atc)
        Parser().parse(ims=offer0Ims, framed=False, exc=exc)
        assert offer0Ims == bytearray()

        # Assert it was rejected and not stored in db since its prior was not accepted yet
        assert hby.db.exns.get(keys=(offer0.said,)) is None

        # Parse the apply first
        apply0Ims = bytearray(apply0.raw)
        apply0Ims.extend(apply0Atc)
        Parser().parse(ims=apply0Ims, framed=False, exc=exc)
        assert apply0Ims == bytearray()

        # Assert that the apply was accepted and stored
        storedApply = hby.db.exns.get(keys=(apply0.said,))
        assert storedApply is not None
        assert storedApply.ked["a"]["m"] == "Please issue a credential"
        assert storedApply.ked["a"]["role"] == "member"
        assert storedApply.ked["q"]["dp"] == [[[schema, "/", ["a/role"]]]]

        # Parse the rest of the chain
        offer0Ims = bytearray(offer0.raw)
        offer0Ims.extend(offer0Atc)
        Parser().parse(ims=offer0Ims, framed=False, exc=exc)
        assert offer0Ims == bytearray()

        agree0Ims = bytearray(agree0.raw)
        agree0Ims.extend(agree0Atc)
        Parser().parse(ims=agree0Ims, framed=False, exc=exc)
        assert agree0Ims == bytearray()

        grant0Ims = bytearray(grant0.raw)
        grant0Ims.extend(grant0Atc)
        Parser().parse(ims=grant0Ims, framed=False, exc=exc)
        assert grant0Ims == bytearray()

        admit0, admit0Atc = ipexAdmit(hab=hab,
                                     message="Thanks for the credential",
                                     grant=grant0)
        admit0Ims = bytearray(admit0.raw)
        admit0Ims.extend(admit0Atc)
        Parser().parse(ims=admit0Ims, framed=False, exc=exc)
        assert admit0Ims == bytearray()

        # Assert that they were accepted and stored
        for serder in (offer0, agree0, grant0, admit0):
            assert hby.db.exns.get(keys=(serder.said,)) is not None

        storedOffer = hby.db.exns.get(keys=(offer0.said,))
        assert storedOffer.ked["a"]["m"] == "Here is the offered credential"
        assert storedOffer.ked["a"]["o"] == [acdc.said]
        assert "acdc" not in storedOffer.ked["a"]
        assert storedOffer.ked["q"]["dp"] == apply0.ked["q"]["dp"]
        assert storedOffer.ked["p"] == apply0.said

        storedOfferMsg = serializeMessage(hby, offer0.said, framed=True)
        storedOfferIms = bytearray(storedOfferMsg)
        storedOfferResults = Parser(version=Vrsn_2_0).parse(ims=storedOfferIms,
                                                            framed=False,
                                                            processive=False)
        assert storedOfferIms == bytearray()
        assert len(storedOfferResults) == 1
        assert storedOfferResults[0].nests == []

        storedAgree = hby.db.exns.get(keys=(agree0.said,))
        assert storedAgree.ked["a"]["m"] == "I agree to the offer"
        assert storedAgree.ked["p"] == offer0.said

        storedGrant = hby.db.exns.get(keys=(grant0.said,))
        assert storedGrant.ked["a"]["m"] == "Here is the granted credential"
        assert storedGrant.ked["a"]["o"] == [acdc.said]
        assert "iss" not in storedGrant.ked["a"]
        assert "anc" not in storedGrant.ked["a"]
        assert storedGrant.ked["p"] == agree0.said

        storedAdmit = hby.db.exns.get(keys=(admit0.said,))
        assert storedAdmit.ked["a"]["m"] == "Thanks for the credential"
        assert storedAdmit.ked["p"] == grant0.said

        # Build a spurn against apply
        dupSpurn, dupSpurnAtc = ipexSpurn(hab=hab,
                                              message="This should be rejected",
                                              spurned=apply0)

        # Parse it
        dupSpurnIms = bytearray(dupSpurn.raw)
        dupSpurnIms.extend(dupSpurnAtc)
        Parser().parse(ims=dupSpurnIms, framed=False, exc=exc)
        assert dupSpurnIms == bytearray()

        # Assert it was not accepted
        assert hby.db.exns.get(keys=(dupSpurn.said,)) is None

        # Agree-backed grants are not spurnable, so callers now fail fast.
        with pytest.raises(ValueError):
            ipexSpurn(hab=hab,
                      message="This follow-on grant cannot be spurned",
                      spurned=grant0)

        # Build a bare grant
        grant1, grant1Atc = ipexGrant(hab=hab,
                                        recp=hab.pre,
                                        message="Bare grant without agreement",
                                        origin=_signed(acdc, hab))

        # Build a spurn against that grant
        spurn1, spurn1Atc = ipexSpurn(hab=hab,
                                        message="I reject this grant",
                                        spurned=grant1)

        # Parse both
        grant1Ims = bytearray(grant1.raw)
        grant1Ims.extend(grant1Atc)
        Parser().parse(ims=grant1Ims, framed=False, exc=exc)
        assert grant1Ims == bytearray()

        spurn1Ims = bytearray(spurn1.raw)
        spurn1Ims.extend(spurn1Atc)
        Parser().parse(ims=spurn1Ims, framed=False, exc=exc)
        assert spurn1Ims == bytearray()

        # Assert that a flow-starting grant is valid and can also be explicitly spurned
        assert hby.db.exns.get(keys=(grant1.said,)) is not None
        assert hby.db.exns.get(keys=(spurn1.said,)) is not None

        with pytest.raises(ValueError):
            ipexOffer(hab=hab, message="Bare offer without receiver", origin=acdc)

        with pytest.raises(ValueError):
            ipexOffer(hab=hab,
                      message="Bare offer without disclosure plan",
                      origin=acdc,
                      recp=hab.pre)

        # Build a bare offer with the committed origin and explicit receiver;
        # the starter generates its own xid once it is also given the explicit
        # disclosure plan that an unsolicited offer now requires.
        offer1, offer1Atc = ipexOffer(hab=hab,
                                      message="Bare offer for spurn path",
                                      origin=acdc,
                                      recp=hab.pre,
                                      modifiers=dict(dp=[[[acdc.sad["s"]["$id"], "/", []]]]))
        assert offer1.said != ""
        spurn2, spurn2Atc = ipexSpurn(hab=hab,
                                      message="I reject this offer",
                                      spurned=offer1)

        offer1Ims = bytearray(offer1.raw)
        offer1Ims.extend(offer1Atc)
        Parser().parse(ims=offer1Ims, framed=False, exc=exc)
        assert offer1Ims == bytearray()

        spurn2Ims = bytearray(spurn2.raw)
        spurn2Ims.extend(spurn2Atc)
        Parser().parse(ims=spurn2Ims, framed=False, exc=exc)
        assert spurn2Ims == bytearray()

        assert hby.db.exns.get(keys=(offer1.said,)) is not None
        assert hby.db.exns.get(keys=(spurn2.said,)) is not None

        # Assert routes and their coressponding message
        routes = {item["r"] for item in recorder.items}
        assert routes == {
            "/xip/ipex/apply",
            "/xip/ipex/offer",
            "/xip/ipex/grant",
            "/exn/ipex/offer",
            "/exn/ipex/agree",
            "/exn/ipex/grant",
            "/exn/ipex/admit",
            "/exn/ipex/spurn",
        }
        assert [(item["r"], item["m"]) for item in recorder.items] == [
            ("/xip/ipex/apply", "Please issue a credential"),
            ("/exn/ipex/offer", "Here is the offered credential"),
            ("/exn/ipex/agree", "I agree to the offer"),
            ("/exn/ipex/grant", "Here is the granted credential"),
            ("/exn/ipex/admit", "Thanks for the credential"),
            ("/xip/ipex/grant", "Bare grant without agreement"),
            ("/exn/ipex/spurn", "I reject this grant"),
            ("/xip/ipex/offer", "Bare offer for spurn path"),
            ("/exn/ipex/spurn", "I reject this offer"),
        ]


def test_ipex_v2_nontransferable_nested_artifacts():
    """Exercise the cigar signing path with nested IPEX artifacts."""

    # Set up non-transferable hab, recorder, exchanger and load IPEX handlers
    with openHby(name="ipex-v2-nontrans",
                 base="test") as hby:
        hab = hby.makeHab(name="test", transferable=False)
        assert not hab.kever.prefixer.transferable
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Registry Inception
        registry = regcept(israid=hab.pre)

        # Create one ACDC node for the nested grant body
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36",
                                      role="member"),
                       iseaid=hab.pre)
        schema = acdc.sad["s"]["$id"]

        # Build IPEX messages
        applyExn, applyAtc = ipexApply(hab=hab,
                                       recp=hab.pre,
                                       message="Please issue a credential",
                                       attrs=dict(role="member"),
                                       modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        offerExn, offerAtc = ipexOffer(hab=hab,
                                       message="Here is the offered credential",
                                       origin=acdc,
                                       apply=applyExn)
        agreeExn, agreeAtc = ipexAgree(hab=hab,
                                       message="I agree to the offer",
                                       offer=offerExn)
        grantExn, grantAtc = ipexGrant(hab=hab,
                                       recp=hab.pre,
                                       message="Here is the granted credential",
                                       origin=_signed(acdc, hab),
                                       agree=agreeExn)

        # Parse Offer for assertions
        offerIms = bytearray(offerExn.raw)
        offerIms.extend(offerAtc)
        offerResults = Parser().parse(ims=offerIms,
                                                      framed=False,
                                                      processive=False)
        assert offerIms == bytearray()
        assert len(offerResults) == 1
        offerResult = offerResults[0]
        assert offerResult.nests == []

        # Parse Grant for assertions
        grantIms = bytearray(grantExn.raw)
        grantIms.extend(grantAtc)
        grantResults = Parser().parse(ims=grantIms,
                                                      framed=False,
                                                      processive=False)
        assert grantIms == bytearray()
        assert len(grantResults) == 1
        grantResult = grantResults[0]
        assert grantResult.nests[0].serder.said == acdc.said
        assert len(grantResult.nests) == 1

        # Dispatch the whole chain
        for exn, atc in ((applyExn, applyAtc),
                         (offerExn, offerAtc),
                         (agreeExn, agreeAtc),
                         (grantExn, grantAtc)):
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser().parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        # Assert they were all processed and stored
        for serder in (applyExn, offerExn, agreeExn, grantExn):
            assert hby.db.exns.get(keys=(serder.said,)) is not None

        # Check recorder for correct route/message pairs
        assert [(item["r"], item["m"]) for item in recorder.items] == [
            ("/xip/ipex/apply", "Please issue a credential"),
            ("/exn/ipex/offer", "Here is the offered credential"),
            ("/exn/ipex/agree", "I agree to the offer"),
            ("/exn/ipex/grant", "Here is the granted credential"),
        ]


def test_ipex_v2_rejects_unsupported_nested_frame():
    """Reject a carried artifact that starts with an unsupported CESR frame."""
    with openHby(name="ipex-v2-bad-frame",
                 base="test") as hby:
        hab = hby.makeHab(name="test")
        bad = Counter.enclose(qb64=b'',
                              code=Codens.AttachmentGroup,
                              version=Vrsn_2_0)

        with pytest.raises(ValueError, match="unsupported leading frame"):
            ipexGrant(hab=hab,
                      recp=hab.pre,
                      message="Here is the granted credential",
                      origin=bad)


def test_ipex_v2_rejects_offer_without_dp():
    with openHby(name="ipex-v2-bad-offer-dp",
                 base="test",
                 version=Vrsn_2_0) as hby:
        # Create one local AID that acts as both sender and receiver for the EXN
        hab = hby.makeHab(name="test")

        # Set up recorder, exchanger and load IPEX Handlers
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        registry = regcept(israid=hab.pre)
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=hab.pre)
        schema = acdc.sad["s"]["$id"]

        # Build a normal offer first, then remove q.dp to prove the V2 handler
        # fails closed on the required disclosure-plan field.
        exn, _ = ipexOffer(hab=hab,
                           recp=hab.pre,
                           origin=acdc,
                           message="Here is the offered credential",
                           modifiers=dict(dp=[[[schema, "/", []]]]))
        sad = dict(exn.ked)
        sad["q"] = {}
        badOffer = SerderKERI(sad=sad, makify=True, verify=False)

        atc = bytearray(hab.endorse(serder=badOffer,
                                    framed=False,
                                    gvrsn=Vrsn_2_0))
        del atc[:badOffer.size]

        # Rebuild the tampered wire message with the malformed signed body.
        ims = bytearray(badOffer.raw)
        ims.extend(atc)

        Parser().parse(ims=ims, framed=False, exc=exc)

        # The parser consumed the whole stream even though the handler rejected the EXN
        assert ims == bytearray()

        # Rejected offers must not be persisted as accepted exchange messages
        assert hby.db.exns.get(keys=(badOffer.said,)) is None

        # Rejected offers must also not create user-facing IPEX notifications
        assert recorder.items == []


def test_ipex_v2_accepts_offer_with_missing_origin_attr_without_throwing():
    with openHby(name="ipex-v2-bad-offer-origin",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        registry = regcept(israid=hab.pre)
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=hab.pre)
        schema = acdc.sad["s"]["$id"]

        exn, _ = ipexOffer(hab=hab,
                           recp=hab.pre,
                           origin=acdc,
                           message="Here is the offered credential",
                           modifiers=dict(dp=[[[schema, "/", []]]]))
        sad = dict(exn.ked)
        sad["a"] = dict(exn.ked["a"])
        sad["a"].pop("o")
        badOffer = SerderKERI(sad=sad, makify=True, verify=False)

        atc = bytearray(hab.endorse(serder=badOffer,
                                    framed=False,
                                    gvrsn=Vrsn_2_0))
        del atc[:badOffer.size]

        ims = bytearray(badOffer.raw)
        ims.extend(atc)

        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        stored = hby.db.exns.get(keys=(badOffer.said,))
        assert stored is not None
        assert "o" not in stored.ked["a"]
        assert recorder.items == [{"r": "/xip/ipex/offer", "d": badOffer.said, "m": "Here is the offered credential"}]


def test_ipex_v2_rejects_offer_with_nonstring_origin_without_throwing():
    with openHby(name="ipex-v2-bad-offer-origin-type",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        registry = regcept(israid=hab.pre)
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=hab.pre)
        schema = acdc.sad["s"]["$id"]

        exn, _ = ipexOffer(hab=hab,
                           recp=hab.pre,
                           origin=acdc,
                           message="Here is the offered credential",
                           modifiers=dict(dp=[[[schema, "/", []]]]))
        sad = dict(exn.ked)
        sad["a"] = dict(exn.ked["a"])
        sad["a"]["o"] = 123
        badOffer = SerderKERI(sad=sad, makify=True, verify=False)

        atc = bytearray(hab.endorse(serder=badOffer,
                                    framed=False,
                                    gvrsn=Vrsn_2_0))
        del atc[:badOffer.size]

        ims = bytearray(badOffer.raw)
        ims.extend(atc)

        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(badOffer.said,)) is None
        assert recorder.items == []


def test_ipex_v2_rejects_offer_with_forged_nested_artifact():
    with openHby(name="ipex-v2-bad-offer-origin-nest",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        registry = regcept(israid=hab.pre)
        origin = acdcmap(israid=hab.pre,
                         attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                         iseaid=hab.pre)
        sibling = acdcmap(israid=hab.pre,
                          attribute=dict(d="", rules="club-entry"),
                          iseaid=hab.pre)
        schema = origin.sad["s"]["$id"]

        exn, _ = ipexOffer(hab=hab,
                           recp=hab.pre,
                           origin=origin,
                           message="Here is the offered credential",
                           modifiers=dict(dp=[[[schema, "/", []]]]))

        atc = bytearray(hab.endorse(serder=exn,
                                    framed=False,
                                    gvrsn=Vrsn_2_0,
                                    nests=[_nest(sibling)]))
        del atc[:exn.size]

        ims = bytearray(exn.raw)
        ims.extend(atc)

        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(exn.said,)) is None
        assert recorder.items == []


def test_ipex_v2_rejects_grant_with_invalid_origin_said_without_throwing():
    with openHby(name="ipex-v2-bad-grant-origin-said",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        registry = regcept(israid=hab.pre)
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=hab.pre)
        exn, _ = ipexGrant(hab=hab,
                           recp=hab.pre,
                           message="Here is the granted credential",
                           origin=acdc)
        sad = dict(exn.ked)
        sad["a"] = dict(exn.ked["a"])
        sad["a"]["o"] = ["not-a-said"]
        badGrant = SerderKERI(sad=sad, makify=True, verify=False)

        atc = bytearray(hab.endorse(serder=badGrant,
                                    framed=False,
                                    gvrsn=Vrsn_2_0,
                                    nests=[_nest(acdc)]))
        del atc[:badGrant.size]

        ims = bytearray(badGrant.raw)
        ims.extend(atc)

        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(badGrant.said,)) is None
        assert recorder.items == []


def test_ipex_v2_rejects_grant_without_origin_nested_artifact():
    with openHby(name="ipex-v2-bad-grant-origin",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")

        # Set up recorder, exchanger and load IPEX Handlers
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Create the registry and ACDC referenced by the grant
        registry = regcept(israid=hab.pre)
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=hab.pre)

        sibling = acdcmap(israid=hab.pre,
                          attribute=dict(d="", status="member"),
                          iseaid=hab.pre)

        # Build a correct grant body that carries the origin plus one linked sibling node.
        exn, _ = ipexGrant(hab=hab,
                           recp=hab.pre,
                           message="Here is the granted credential",
                           origin=acdc,
                           artifacts=[sibling],
                           modifiers=dict(dp=[[
                               [acdc.sad["s"]["$id"], "/", []],
                               [sibling.sad["s"]["$id"], "/e/sibling/_/", []],
                           ]]))

        # Re-endorse the same body but omit the origin artifact. In V2 the grant
        # must carry the presentation/ACDC as the first nested artifact matching a.o.
        atc = bytearray(hab.endorse(serder=exn,
                                    framed=False,
                                    gvrsn=Vrsn_2_0,
                                    nests=[_nest(sibling)]))

        # Strip the body returned by `endorse`; we only want the tampered attachments
        del atc[:exn.size]

        # Rebuild the malformed wire message: valid grant body, but the first
        # nested artifact no longer matches the origin SAID in a.o.
        ims = bytearray(exn.raw)
        ims.extend(atc)

        # Parse through the exchanger/IPEX route
        Parser().parse(ims=ims, framed=False, exc=exc)

        # The parser should drain the input even though the IPEX handler rejects it
        assert ims == bytearray()

        # A rejected grant must not be saved as an accepted EXN
        assert hby.db.exns.get(keys=(exn.said,)) is None

        # A rejected grant must not create a user-facing IPEX notification
        assert recorder.items == []


def test_ipex_v2_rejects_grant_with_missing_origin_attr_without_throwing():
    with openHby(name="ipex-v2-bad-grant-acdc",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")

        # Set up recorder, exchanger and load IPEX Handlers
        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Create the registry artifacts carried by the malformed grant.
        registry = regcept(israid=hab.pre)
        acdc = acdcmap(israid=hab.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=hab.pre)

        # Start from a valid grant, then remove `a.o` and re-sign it so the
        # parser reaches the handler with a malformed but otherwise authentic body.
        exn, _ = ipexGrant(hab=hab,
                           recp=hab.pre,
                           message="Here is the granted credential",
                           origin=acdc)
        sad = dict(exn.ked)
        sad["a"] = dict(exn.ked["a"])
        sad["a"].pop("o")
        badGrant = SerderKERI(sad=sad, makify=True, verify=False)

        atc = bytearray(hab.endorse(serder=badGrant,
                                    framed=False,
                                    gvrsn=Vrsn_2_0,
                                    nests=[_nest(acdc)]))
        del atc[:badGrant.size]

        ims = bytearray(badGrant.raw)
        ims.extend(atc)

        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        # The parser should drain the input even though the handler rejects it,
        # proving malformed grant bodies fail closed instead of throwing.
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(badGrant.said,)) is None
        assert recorder.items == []


def test_ipex_v2_responders_set_receiver():
    """Responder verbs address the prior's sender and come from the prior's receiver.

    apply and grant already thread ``receiver=recp``; offer, agree, admit, and
    spurn respond to a prior message whose sender is the party to address, so
    their receiver derives from that prior's ``i`` field. An offer opened with no
    prior (the offer-first bootstrap) takes an explicit ``recp`` instead.
    """
    with openHby(name="ipex-v2-receiver",
                 base="test") as hby:
        holder = hby.makeHab(name="holder")
        verifier = hby.makeHab(name="verifier")

        acdc = acdcmap(israid=holder.pre,
                       attribute=dict(d="", role="member"),
                       iseaid=holder.pre)
        schema = acdc.sad["s"]["$id"]

        # verifier applies to holder
        applyExn, applyAtc = ipexApply(hab=verifier,
                                recp=holder.pre,
                                message="Prove over-21",
                                attrs=dict(role="member"),
                                modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        assert applyExn.ked["i"] == verifier.pre
        assert applyExn.ked["ri"] == holder.pre

        # holder offers, addressing the applicant (apply's sender) by derivation
        offerExn, offerAtc = ipexOffer(hab=holder,
                                message="Here are the terms",
                                origin=acdc,
                                apply=applyExn)
        assert offerExn.ked["i"] == holder.pre
        assert offerExn.ked["ri"] == verifier.pre

        # verifier agrees, addressing the holder (offer's sender)
        agreeExn, agreeAtc = ipexAgree(hab=verifier,
                                message="I agree",
                                offer=offerExn)
        assert agreeExn.ked["ri"] == holder.pre

        # holder grants to verifier
        grantExn, grantAtc = ipexGrant(hab=holder,
                                recp=verifier.pre,
                                message="Disclosure",
                                origin=_signed(acdc, holder),
                                agree=agreeExn)
        assert grantExn.ked["ri"] == verifier.pre

        # verifier admits, addressing the holder (grant's sender)
        loadHandlers(hby=hby, exc=hby.exc, notifier=Recorder())
        for exn, atc in ((applyExn, applyAtc), (offerExn, offerAtc),
                         (agreeExn, agreeAtc), (grantExn, grantAtc)):
            hby.psr.parseOneBare(ims=bytearray(exn.raw) + atc, framed=False)
            assert hby.db.exns.get(keys=(exn.said,)) is not None, exn.route
        admitExn, _ = ipexAdmit(hab=verifier,
                                message="Thanks",
                                grant=grantExn)
        assert admitExn.ked["ri"] == holder.pre

        # holder spurns the apply, addressing its sender (verifier)
        spurnExn, _ = ipexSpurn(hab=holder,
                                message="No thanks",
                                spurned=applyExn)
        assert spurnExn.ked["ri"] == verifier.pre

        # offer-first bootstrap: no prior apply, so the caller supplies the
        # committed origin plus explicit recp, and the builder generates xid.
        bootExn, _ = ipexOffer(hab=holder,
                               message="Opening offer",
                               origin=acdc,
                               recp=verifier.pre,
                               modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        assert bootExn.ilk == Ilks.xip
        assert bootExn.ked["ri"] == verifier.pre
        assert bootExn.said != ""

        # An explicit recp that matches the prior-derived receiver is still valid.
        overrideExn, _ = ipexAgree(hab=verifier,
                                   message="I agree",
                                   offer=offerExn,
                                   recp=holder.pre)
        assert overrideExn.ked["ri"] == holder.pre


def test_ipex_v2_builders_reject_prior_party_mismatches_and_caller_xid():
    """Prior-based builders reject party mismatches and no longer accept caller-supplied xid."""
    with openHby(name="ipex-v2-prior-party-mismatch",
                 base="test",
                 version=Vrsn_2_0) as hby:
        # Create the honest holder, the honest verifier, and an unrelated third party
        holder = hby.makeHab(name="holder")
        verifier = hby.makeHab(name="verifier")
        mallory = hby.makeHab(name="mallory")

        # Create one credential payload so the later grant builder has a real origin artifact
        registry = regcept(israid=holder.pre)
        acdc = acdcmap(israid=holder.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=holder.pre)
        # Reuse the credential schema in the apply disclosure request.
        schema = acdc.sad["s"]["$id"]

        # Start a valid apply-first thread from the verifier to the holder.
        applyExn, _ = ipexApply(hab=verifier,
                                recp=holder.pre,
                                message="Prove over-21",
                                attrs=dict(role="member"),
                                modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        # Continue with the valid holder response that derives its receiver and xid from the apply.
        offerExn, _ = ipexOffer(hab=holder,
                                message="Here are the terms",
                                origin=acdc,
                                apply=applyExn)
        # Continue with the valid verifier response back to the holder.
        agreeExn, _ = ipexAgree(hab=verifier,
                                message="I agree",
                                offer=offerExn)
        # Build one valid grant so the admit-path negative checks have a real prior.
        grantExn, _ = ipexGrant(hab=holder,
                                recp=verifier.pre,
                                message="Disclosure",
                                origin=acdc,
                                agree=agreeExn)

        # Set 1: an unrelated third party cannot consume any response slot in the thread.
        # Mallory cannot answer someone else's apply as if it were the holder.
        with pytest.raises(ValueError):
            ipexOffer(hab=mallory, message="Bad sender", origin=acdc, apply=applyExn)
        # Mallory cannot answer the offer as if it were the verifier.
        with pytest.raises(ValueError):
            ipexAgree(hab=mallory, message="Bad sender", offer=offerExn)
        # Mallory cannot send the grant even if it targets the right verifier.
        with pytest.raises(ValueError):
            ipexGrant(hab=mallory,
                      recp=verifier.pre,
                      message="Bad sender",
                      origin=acdc,
                      agree=agreeExn)
        # Mallory cannot acknowledge the grant as if it were the verifier.
        with pytest.raises(ValueError):
            ipexAdmit(hab=mallory, message="Bad sender", grant=grantExn)
        # Mallory cannot spurn the original apply as if it were the holder.
        with pytest.raises(ValueError):
            ipexSpurn(hab=mallory, message="Bad sender", spurned=applyExn)

        # Set 2: honest participants still cannot redirect replies to an unrelated receiver.
        # The real holder cannot override the derived receiver with a different target.
        with pytest.raises(ValueError):
            ipexOffer(hab=holder,
                      message="Bad receiver",
                      origin=acdc,
                      apply=applyExn,
                      recp=mallory.pre)
        # The verifier cannot redirect the agree to someone other than the prior sender.
        with pytest.raises(ValueError):
            ipexAgree(hab=verifier, message="Bad receiver", offer=offerExn, recp=mallory.pre)
        # The holder cannot point the grant at a recipient other than the agreeing verifier.
        with pytest.raises(ValueError):
            ipexGrant(hab=holder,
                      recp=mallory.pre,
                      message="Bad receiver",
                      origin=acdc,
                      agree=agreeExn)
        # The real verifier cannot redirect the admit to anyone other than the grant sender.
        with pytest.raises(ValueError):
            ipexAdmit(hab=verifier, message="Bad receiver", grant=grantExn, recp=mallory.pre)
        # The holder cannot redirect the spurn away from the original verifier.
        with pytest.raises(ValueError):
            ipexSpurn(hab=holder, message="Bad receiver", spurned=applyExn, recp=mallory.pre)

        # Set 3: callers can no longer override xid on any builder because the
        # builder API owns thread identity completely.
        with pytest.raises(TypeError):
            ipexOffer(hab=holder, message="Bad xid", origin=acdc, apply=applyExn, xid="F" * 44)
        with pytest.raises(TypeError):
            ipexAgree(hab=verifier, message="Bad xid", offer=offerExn, xid="F" * 44)
        with pytest.raises(TypeError):
            ipexGrant(hab=holder,
                      recp=verifier.pre,
                      message="Bad xid",
                      origin=acdc,
                      agree=agreeExn,
                      xid="F" * 44)
        with pytest.raises(TypeError):
            ipexAdmit(hab=verifier, message="Bad xid", grant=grantExn, xid="F" * 44)
        with pytest.raises(TypeError):
            ipexSpurn(hab=holder, message="Bad xid", spurned=applyExn, xid="F" * 44)
        with pytest.raises(TypeError):
            ipexApply(hab=verifier,
                      recp=holder.pre,
                      message="Bad xid",
                      attrs=dict(role="member"),
                      modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]),
                      xid="F" * 44)

        # Set 4: every flow starter still needs a recipient, but now generates
        # xid internally without accepting one from the caller.
        # Offer-first flows reject a starter with no recipient.
        with pytest.raises(ValueError):
            ipexOffer(hab=holder, message="Bare offer", origin=acdc)
        with pytest.raises(ValueError):
            ipexOffer(hab=holder,
                      message="Bare offer",
                      origin=acdc,
                      recp=verifier.pre)
        # Supplying the origin plus recipient and explicit dp is enough for an
        # offer-first opener.
        bareOffer, _ = ipexOffer(hab=holder,
                                 message="Bare offer",
                                 origin=acdc,
                                 recp=verifier.pre,
                                 modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        assert bareOffer.ilk == Ilks.xip
        assert bareOffer.ked["ri"] == verifier.pre
        assert bareOffer.said != ""
        assert bareOffer.ked["a"]["o"] == [acdc.said]
        assert bareOffer.ked["q"]["dp"] == [[[schema, "/", ["a/role"]]]]
        # Supplying xid directly is no longer supported at all.
        with pytest.raises(TypeError):
            ipexOffer(hab=holder,
                      message="Bare offer",
                      origin=acdc,
                      recp=verifier.pre,
                      modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]),
                      xid="E" * 44)
        # Grant-first flows follow the same auto-generated-xid rule.
        bareGrant, _ = ipexGrant(hab=holder,
                                 recp=verifier.pre,
                                 message="Bare grant",
                                 origin=acdc)
        assert bareGrant.ilk == Ilks.xip
        assert bareGrant.ked["ri"] == verifier.pre
        assert bareGrant.said != ""
        # Apply starts a new thread too, so an empty receiver must still be rejected immediately.
        with pytest.raises(ValueError):
            ipexApply(hab=verifier,
                      recp="",
                      message="Missing receiver",
                      attrs=dict(role="member"),
                      modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        # Apply now generates xid internally when the caller omits it.
        bareApply, _ = ipexApply(hab=verifier,
                                 recp=holder.pre,
                                 message="Generated xid",
                                 attrs=dict(role="member"),
                                 modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        assert bareApply.ilk == Ilks.xip
        assert bareApply.ked["ri"] == holder.pre
        assert bareApply.said != ""
        assert bareApply.ked["q"]["dp"] == [[[schema, "/", ["a/role"]]]]

        # Set 5: apply still enforces its own disclosure-plan contract after starter fields pass.
        # Even with recp present and xid auto-generated, apply still requires an explicit disclosure plan.
        with pytest.raises(ValueError):
            ipexApply(hab=verifier,
                      recp=holder.pre,
                      message="Missing disclosure plan",
                      attrs=dict(role="member"))
        # The disclosure-plan field must also have the expected list structure.
        with pytest.raises(ValueError):
            ipexApply(hab=verifier,
                      recp=holder.pre,
                      message="Bad disclosure plan type",
                      modifiers=dict(dp="not-a-list"))
        with pytest.raises(ValueError):
            ipexApply(hab=verifier,
                      recp=holder.pre,
                      message="Flat disclosure plan is no longer accepted",
                      modifiers=dict(dp=[[schema, "/", ["a/role"]]]))
        with pytest.raises(ValueError):
            ipexApply(hab=verifier,
                      recp=holder.pre,
                      message="Bad disclosure plan nesting",
                      modifiers=dict(dp=[[[[schema, "/", ["a/role"]]]]]))
        with pytest.raises(ValueError):
            ipexApply(hab=verifier,
                      recp=holder.pre,
                      message="Bad disclosure plan prefix",
                      modifiers=dict(dp=[[[schema, "/e/holder", ["a/role"]]]]))
        with pytest.raises(ValueError):
            ipexApply(hab=verifier,
                      recp=holder.pre,
                      message="Bad disclosure plan field entries",
                      modifiers=dict(dp=[[[schema, "/", [1, {}]]]]))


def test_ipex_v2_rejects_inbound_apply_with_malformed_disclosure_path():
    """Inbound apply verification rejects forged dp entries with invalid field paths."""
    with openHby(name="ipex-v2-bad-apply-dp",
                 base="test",
                 version=Vrsn_2_0) as hby:
        holder = hby.makeHab(name="holder")
        verifier = hby.makeHab(name="verifier")
        schema = acdcmap(israid=holder.pre,
                         attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                         iseaid=verifier.pre).sad["s"]["$id"]

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        badApply = exchange(sender=verifier.pre,
                            receiver=holder.pre,
                            xid=Noncer().qb64,
                            route="/ipex/apply",
                            modifiers=dict(dp=[[[schema, "/", [1, {}]]]]),
                            attributes=dict(m="Please disclose the forged plan"),
                            pvrsn=Vrsn_2_0,
                            gvrsn=Vrsn_2_0,
                            kind=verifier.kever.serder.kind)
        atc = bytearray(verifier.endorse(serder=badApply, framed=False, gvrsn=Vrsn_2_0))
        del atc[:badApply.size]

        ims = bytearray(badApply.raw)
        ims.extend(atc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(badApply.said,)) is None
        assert recorder.items == []


def test_ipex_v2_rejects_exn_flow_opener():
    """An IPEX transaction opener must be an XIP, not an EXN with no prior."""
    with openHby(name="ipex-v2-exn-opener",
                 base="test",
                 version=Vrsn_2_0) as hby:
        applicant = hby.makeHab(name="applicant")
        discloser = hby.makeHab(name="discloser")
        schema = acdcmap(israid=discloser.pre,
                         attribute=dict(d="", role="member"),
                         iseaid=applicant.pre).sad["s"]["$id"]

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        legacyApply = exchange(
            sender=applicant.pre,
            receiver=discloser.pre,
            xid=Noncer().qb64,
            route="/ipex/apply",
            modifiers=dict(dp=[[[schema, "/", []]]]),
            attributes=dict(m="Legacy EXN opener"),
            pvrsn=Vrsn_2_0,
            gvrsn=Vrsn_2_0,
            kind=applicant.kever.serder.kind,
        )
        msg = applicant.endorse(serder=legacyApply,
                                framed=False,
                                gvrsn=Vrsn_2_0)
        Parser(version=Vrsn_2_0).parse(ims=msg, framed=False, exc=exc)

        assert msg == bytearray()
        assert hby.db.exns.get(keys=(legacyApply.said,)) is None
        assert recorder.items == []


def test_ipex_v2_multikey_xip_signatures_through_kram():
    """KRAM forwards complete and accumulated XIP thresholds to IPEX."""
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000,
                      5000, 60000, 300000],
            },
        },
    }

    with openHby(name="ipex-v2-multikey-xip",
                 base="test",
                 version=Vrsn_2_0) as hby:
        applicant = hby.makeHab(name="applicant", isith="2", icount=3)
        discloser = hby.makeHab(name="discloser")
        schema = acdcmap(israid=discloser.pre,
                         attribute=dict(d="", role="member"),
                         iseaid=applicant.pre).sad["s"]["$id"]

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        with openCF(name="ipex-v2-multikey-xip-kram",
                    base="test", temp=True) as cf:
            cf.put(kramConfig)
            kvy = Kevery(db=hby.db,
                         lax=False,
                         local=False,
                         kramer=Kramer(db=hby.db, cf=cf),
                         exc=exc)

            applyExn, _ = ipexApply(
                hab=applicant,
                recp=discloser.pre,
                message="Please disclose to the group applicant",
                modifiers=dict(dp=[[[schema, "/", []]]]),
            )
            sigers = applicant.sign(ser=applyExn.raw, indexed=True)
            cacheKey = (applicant.pre, applyExn.said, applyExn.said)
            partialKey = (applicant.pre, applyExn.said)

            first = messagize(serder=applyExn,
                               sigers=[sigers[0]],
                               framed=False,
                               gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=first, kvy=kvy)

            cache = hby.db.kramTMSC.get(keys=cacheKey)
            assert cache is not None
            assert cache.rdt == ""
            assert len(hby.db.kramPMKS.get(keys=partialKey)) == 1
            assert hby.db.exns.get(keys=(applyExn.said,)) is None

            second = messagize(serder=applyExn,
                                sigers=[sigers[1]],
                                framed=False,
                                gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=second, kvy=kvy)

            cache = hby.db.kramTMSC.get(keys=cacheKey)
            assert cache is not None
            assert cache.rdt
            assert hby.db.kramPMKM.get(keys=partialKey) is None
            assert hby.db.kramPMKS.get(keys=partialKey) == []
            assert hby.db.exns.get(keys=(applyExn.said,)) is not None
            assert len(list(hby.db.esigs.getTopItemIter(
                keys=(applyExn.said, applicant.pre, "")))) == 2
            assert [(item["r"], item["m"]) for item in recorder.items] == [
                ("/xip/ipex/apply", "Please disclose to the group applicant"),
            ]

            immediateExn, _ = ipexApply(
                hab=applicant,
                recp=discloser.pre,
                message="Please accept the complete group threshold",
                modifiers=dict(dp=[[[schema, "/", []]]]),
            )
            immediateSigers = applicant.sign(
                ser=immediateExn.raw, indexed=True)
            immediate = messagize(serder=immediateExn,
                                   sigers=immediateSigers[:2],
                                   framed=False,
                                   gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=immediate, kvy=kvy)

            assert hby.db.exns.get(keys=(immediateExn.said,)) is not None
            assert len(list(hby.db.esigs.getTopItemIter(
                keys=(immediateExn.said, applicant.pre, "")))) == 2
            assert [(item["r"], item["m"]) for item in recorder.items] == [
                ("/xip/ipex/apply", "Please disclose to the group applicant"),
                ("/xip/ipex/apply",
                 "Please accept the complete group threshold"),
            ]


def test_ipex_v2_rejects_third_party_prior_response_without_throwing():
    """A third party cannot consume the response slot for someone else's IPEX thread."""
    with openHby(name="ipex-v2-third-party-response",
                 base="test",
                 version=Vrsn_2_0) as hby:
        holder = hby.makeHab(name="holder")
        verifier = hby.makeHab(name="verifier")
        mallory = hby.makeHab(name="mallory")

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        registry = regcept(israid=holder.pre)
        acdc = acdcmap(israid=holder.pre,
                       attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                       iseaid=holder.pre)
        schema = acdc.sad["s"]["$id"]

        applyExn, applyAtc = ipexApply(hab=verifier,
                                       recp=holder.pre,
                                       message="Prove over-21",
                                       attrs=dict(role="member"),
                                       modifiers=dict(dp=[[[schema, "/", ["a/role"]]]]))
        offerExn, offerAtc = ipexOffer(hab=holder,
                                       message="Here are the terms",
                                       origin=acdc,
                                       apply=applyExn)

        for exn, atc in ((applyExn, applyAtc), (offerExn, offerAtc)):
            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()

        recorder.items.clear()

        badAgree = exchange(sender=mallory.pre,
                            receiver=holder.pre,
                            prior=offerExn.said,
                            route="/ipex/agree",
                            attributes=dict(m="Mallory cannot accept this"),
                            pvrsn=Vrsn_2_0,
                            gvrsn=Vrsn_2_0,
                            kind=mallory.kever.serder.kind)
        atc = bytearray(mallory.endorse(serder=badAgree, framed=False, gvrsn=Vrsn_2_0))
        del atc[:badAgree.size]

        ims = bytearray(badAgree.raw)
        ims.extend(atc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(badAgree.said,)) is None
        assert recorder.items == []

        selfAgree = exchange(sender=holder.pre,
                             receiver=holder.pre,
                             prior=offerExn.said,
                             route="/ipex/agree",
                             attributes=dict(m="Holder cannot accept its own offer"),
                             pvrsn=Vrsn_2_0,
                             gvrsn=Vrsn_2_0,
                             kind=holder.kever.serder.kind)
        atc = bytearray(holder.endorse(serder=selfAgree, framed=False, gvrsn=Vrsn_2_0))
        del atc[:selfAgree.size]

        ims = bytearray(selfAgree.raw)
        ims.extend(atc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        assert ims == bytearray()
        assert hby.db.exns.get(keys=(selfAgree.said,)) is None
        assert recorder.items == []


def test_ipex_v2_requires_an_issuer_authentication_factor():
    """Registry-less ACDCs require a current signature or perpetual KEL anchor."""
    with openHby(name="ipex-v2-issuer-factors",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        stranger = hby.makeHab(name="stranger")
        acdc = acdcmap(israid=issuer.pre,
                       attribute=dict(d="", entitlement="member"))
        handler = IpexHandler(resource="/ipex/grant",
                              hby=hby,
                              notifier=Recorder())

        # A registry-less node without issuer evidence is unauthenticated.
        unsigned, = Parser(version=Vrsn_2_0).parse(
            ims=bytearray(_nest(acdc)),
            framed=True,
            processive=False,
        )
        assert handler._verifyIssuerAuthNode(serder=acdc, nest=unsigned).verdict == Verdicts.invalid

        # A valid signature from an AID other than the issuer is insufficient.
        wrongSigner, = Parser(version=Vrsn_2_0).parse(
            ims=bytearray(_nest(_signed(acdc, stranger))),
            framed=True,
            processive=False,
        )
        assert handler._verifyIssuerAuthNode(serder=acdc, nest=wrongSigner).verdict == Verdicts.invalid

        # The issuer's current transferable signature authenticates the node.
        signed, = Parser(version=Vrsn_2_0).parse(
            ims=bytearray(_nest(_signed(acdc, issuer))),
            framed=True,
            processive=False,
        )
        assert handler._verifyIssuerAuthNode(serder=acdc, nest=signed).verdict == Verdicts.valid

        # An inner rd without top-level rd declares the unsupported hidden
        # issuer-registry form, so even a valid issuer signature cannot replace it.
        hidden = acdcmap(
            israid=issuer.pre,
            attribute=dict(d="", rd=Diger(ser=b"hidden registry").qb64,
                           entitlement="member"),
        )
        hiddenSigned, = Parser(version=Vrsn_2_0).parse(
            ims=bytearray(_nest(_signed(hidden, issuer))),
            framed=True,
            processive=False,
        )
        assert handler._verifyIssuerAuthNode(
            serder=hidden, nest=hiddenSigned).verdict == Verdicts.invalid

        # A source couple points to the issuer event that permanently seals it.
        anchor = issuer.interact(data=[dict(d=acdc.said)],
                                 gvrsn=Vrsn_2_0)
        anchorSerder = _serder(anchor)
        anchored = messagize(
            serder=acdc,
            bonds=SealSource(s=anchorSerder.snh, d=anchorSerder.said),
            framed=False,
            gvrsn=Vrsn_2_0,
        )
        anchored, = Parser(version=Vrsn_2_0).parse(
            ims=bytearray(_nest(anchored)),
            framed=True,
            processive=False,
        )
        assert handler._verifyIssuerAuthNode(serder=acdc, nest=anchored).verdict == Verdicts.valid

        # Bare signatures expire when the issuer rotates, but the historical KEL
        # event continues to authenticate the ACDC it permanently anchored.
        issuer.rotate(version=Vrsn_2_0,
                      kind=issuer.kever.serder.kind,
                      gvrsn=Vrsn_2_0)
        assert handler._verifyIssuerAuthNode(serder=acdc, nest=signed).verdict == Verdicts.invalid
        assert handler._verifyIssuerAuthNode(serder=acdc, nest=anchored).verdict == Verdicts.valid


def test_ipex_v2_rejects_hidden_issuer_registry_signature_fallback():
    """A Grant cannot replace an unsupported hidden issuer registry with a signature."""
    with openHby(name="ipex-v2-hidden-issuer-registry",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        recipient = hby.makeHab(name="recipient")
        hidden = acdcmap(
            israid=issuer.pre,
            attribute=dict(d="", rd=Diger(ser=b"hidden registry").qb64,
                           entitlement="member"),
        )

        # Give the hidden-registry ACDC an otherwise valid current issuer signature.
        grantExn, grantAtc = ipexGrant(
            hab=issuer,
            recp=recipient.pre,
            message="Hidden issuer registry must not downgrade",
            origin=_signed(hidden, issuer),
        )

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Process the complete Grant through outer and nested authentication.
        ims = bytearray(grantExn.raw)
        ims.extend(grantAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        # The unsupported registry declaration prevents signature fallback.
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(grantExn.said,)) is None
        assert recorder.items == []


def _grantAccepted(hby, issuer, recipient, acdc, message):
    """Process a signed Grant of ``acdc`` and report whether it was accepted."""
    grantExn, grantAtc = ipexGrant(
        hab=issuer,
        recp=recipient.pre,
        message=message,
        origin=_signed(acdc, issuer),
    )

    recorder = Recorder()
    exc = Exchanger(hby=hby, handlers=[])
    loadHandlers(hby=hby, exc=exc, notifier=recorder)

    ims = bytearray(grantExn.raw)
    ims.extend(grantAtc)
    Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
    assert ims == bytearray()

    accepted = hby.db.exns.get(keys=(grantExn.said,)) is not None
    assert (recorder.items != []) == accepted
    return accepted


def _hiddenRegistryAggregate(issuer, compact=False):
    """Build an aggregate ACDC whose only rd hides in an ``A`` entry."""
    nonces = [Noncer(raw=b"hiddenaggregate%01d" % k).qb64 for k in range(3)]
    ael = ["",
           dict(d="", u=nonces[0], rd=Diger(ser=b"hidden registry").qb64),
           dict(d="", u=nonces[1], entitlement="member")]
    aggor = Aggor(ael=ael, makify=True, kind=Kinds.json)
    aggregate = list(aggor.ael)
    if compact:
        # Disclose the registry entry only by its SAID.
        aggregate[1] = aggregate[1]["d"]
    acdc = acdcagg(israid=issuer.pre, uuid=nonces[2], aggregate=aggregate)
    assert not acdc.sad.get("rd")
    return acdc


def test_ipex_v2_rejects_hidden_aggregate_issuer_registry_signature_fallback():
    """A Grant cannot replace an rd hidden in an aggregate entry with a signature."""
    with openHby(name="ipex-v2-hidden-aggregate-registry",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        recipient = hby.makeHab(name="recipient")
        hidden = _hiddenRegistryAggregate(issuer)

        assert not _grantAccepted(hby, issuer, recipient, hidden,
                                  "Hidden aggregate registry must not downgrade")


def test_ipex_v2_compact_aggregate_entry_is_not_a_hidden_issuer_registry():
    """An undisclosed aggregate entry gives the verifier no rd to act on.

    A compact entry looks the same whether or not it hides an rd, so treating
    it as a hidden issuer registry would refuse every registry-less aggregate
    that is partially disclosed. The signature factor still applies.
    """
    with openHby(name="ipex-v2-compact-aggregate-entry",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        recipient = hby.makeHab(name="recipient")
        compact = _hiddenRegistryAggregate(issuer, compact=True)
        assert isinstance(compact.sad["A"][1], str)

        assert _grantAccepted(hby, issuer, recipient, compact,
                              "Compact aggregate entry falls back to signature")


def test_ipex_v2_sit_bulk_registry_grant():
    """IPEX verifies an issued child TEL through the issuer's master SIT."""
    with (openHby(name="ipex-sit-bulk-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-sit-bulk-holder", version=Vrsn_2_0) as holderHby):
        issuer = issuerHby.makeHab(name="issuer")
        holder = holderHby.makeHab(name="holder")
        issuerRgy = Regery(hby=issuerHby, name=issuerHby.name, temp=True)
        holderRgy = Regery(hby=holderHby, name=holderHby.name, temp=True)
        try:
            # Create master registry, anchor its inception in the issuer KEL
            registrar = Registrar(issuerRgy)
            masterReg = registrar.makeRegistry("master", issuer.pre)
            masterRip = issuerRgy.store.event(masterReg.regk)
            _anchor(issuer, masterReg, masterRip)

            # Create the acdc state registry, set up the bulk and anchor the updated tree
            childReg = registrar.makeRegistry("child", issuer.pre)
            childRip = issuerRgy.store.event(childReg.regk)
            created = registrar.stageBulk(masterReg, [childRip])
            issuer.interact(data=[created.seal])
            registrar.finalizeBulk(created)

            # Issue an acdc, create the bup and its disclosure, commit that update to the SIT
            acdc = acdcmap(israid=issuer.pre, regid=childRip.said,
                           attribute=dict(d="", role="holder"), iseaid=holder.pre)
            issuedBlinder, issued = registrar.issue(childReg, acdc)
            updated = registrar.stageBulk(masterReg, [issued])
            issuer.interact(data=[updated.seal])
            registrar.finalizeBulk(updated)

            # An observer cannot accept the batch before learning the issuer KEL.
            published = registrar.publishedBatches(masterReg)
            with pytest.raises(MissingAnchorError):
                holderRgy.ingestSitBatch(published[0])
            assert holderRgy.store.headEvent(childRip.said) is None

            # The holder learns the issuer KEL and the observer's published TELs.
            holderHby.psr.parse(ims=bytearray(issuer.replay()))
            holderRgy.ingestSitBatch(published[0])
            holderRgy.ingestSitBatch(published[1])
            assert holderRgy.store.anchor(issued.said) is None

            # Build and send the Grant containing the blinded disclosure
            recorder = Recorder()
            exc = Exchanger(hby=holderHby, handlers=[])
            loadHandlers(hby=holderHby, exc=exc, notifier=recorder, rgy=holderRgy)
            grantExn, grantAtc = ipexGrant(
                hab=issuer, recp=holder.pre, message="Bulk issued credential",
                origin=_proofed(acdc, issuedBlinder))
            wire = bytearray(grantExn.raw) + grantAtc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=exc)

            assert wire == bytearray()
            assert holderHby.db.exns.get(keys=(grantExn.said,)) is not None
            assert holderHby.db.exrs.get(keys=(grantExn.said, acdc.said)).state == "issued"

            # A later bulk update changes the child state seen by the next Grant.
            revokedBlinder, revoked = registrar.issue(childReg, acdc, state="revoked")
            revocation = registrar.stageBulk(masterReg, [revoked])
            issuer.interact(data=[revocation.seal])
            registrar.finalizeBulk(revocation)
            holderHby.psr.parse(ims=bytearray(issuer.replay()))
            holderRgy.ingestSitBatch(registrar.publishedBatches(masterReg)[2])

            staleGrant, staleAtc = ipexGrant(
                hab=issuer, recp=holder.pre, message="Stale credential state",
                origin=_proofed(acdc, issuedBlinder))
            staleWire = bytearray(staleGrant.raw) + staleAtc
            Parser(version=Vrsn_2_0).parse(ims=staleWire, framed=False, exc=exc)
            assert holderHby.db.exns.get(keys=(staleGrant.said,)) is None

            revokedGrant, revokedAtc = ipexGrant(
                hab=issuer, recp=holder.pre, message="Updated credential state",
                origin=_proofed(acdc, revokedBlinder))
            revokedWire = bytearray(revokedGrant.raw) + revokedAtc
            Parser(version=Vrsn_2_0).parse(ims=revokedWire, framed=False, exc=exc)
            assert revokedWire == bytearray()
            assert holderHby.db.exrs.get(keys=(revokedGrant.said, acdc.said)).state == "revoked"
        finally:
            holderRgy.close()
            issuerRgy.close()


def test_ipex_v2_sit_bulk_presentation_to_independent_verifier():
    """A verifier accepts the holder's Grant using observer SIT evidence."""
    with (openHby(name="ipex-sit-present-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-sit-present-holder", version=Vrsn_2_0) as holderHby,
          openHby(name="ipex-sit-present-verifier", version=Vrsn_2_0) as verifierHby):
        issuer = issuerHby.makeHab(name="issuer")
        holder = holderHby.makeHab(name="holder")
        verifier = verifierHby.makeHab(name="verifier")
        issuerRgy = Regery(hby=issuerHby, name=issuerHby.name, temp=True)
        verifierRgy = Regery(hby=verifierHby, name=verifierHby.name, temp=True)
        try:
            registrar = Registrar(issuerRgy)
            masterReg = registrar.makeRegistry("master", issuer.pre)
            masterRip = issuerRgy.store.event(masterReg.regk)
            _anchor(issuer, masterReg, masterRip)

            childReg = registrar.makeRegistry("child", issuer.pre)
            childRip = issuerRgy.store.event(childReg.regk)
            creation = registrar.stageBulk(masterReg, [childRip])
            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)

            acdc = acdcmap(israid=issuer.pre, regid=childRip.said,
                           attribute=dict(d="", role="holder"), iseaid=holder.pre)
            issuedBlinder, issued = registrar.issue(childReg, acdc)
            issuance = registrar.stageBulk(masterReg, [issued])
            issuer.interact(data=[issuance.seal])
            registrar.finalizeBulk(issuance)

            # The verifier independently learns both issuer and holder KELs.
            verifierHby.psr.parse(ims=bytearray(issuer.replay()))
            verifierHby.psr.parse(ims=bytearray(holder.replay()))
            for batch in registrar.publishedBatches(masterReg):
                verifierRgy.ingestSitBatch(batch)

            exc = Exchanger(hby=verifierHby, handlers=[])
            loadHandlers(hby=verifierHby, exc=exc,
                         notifier=Recorder(), rgy=verifierRgy)
            grantExn, grantAtc = ipexGrant(
                hab=holder, recp=verifier.pre, message="Present bulk credential",
                origin=_proofed(acdc, issuedBlinder))
            wire = bytearray(grantExn.raw) + grantAtc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=exc)

            assert wire == bytearray()
            assert verifierHby.db.exns.get(keys=(grantExn.said,)) is not None
            assert verifierHby.db.exrs.get(keys=(grantExn.said, acdc.said)).state == "issued"
            assert verifierRgy.store.anchor(issued.said) is None
        finally:
            verifierRgy.close()
            issuerRgy.close()


def test_ipex_aux_bulk_two_holders_present_updated_credentials():
    """Two holders receive and present four independently registered copies of credentials."""
    with (openHby(name="ipex-sit-many-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-sit-many-holder-one", version=Vrsn_2_0) as firstHby,
          openHby(name="ipex-sit-many-holder-two", version=Vrsn_2_0) as secondHby,
          openHby(name="ipex-sit-many-verifier", version=Vrsn_2_0) as verifierHby):

        # 1 Issuer, 2 Holders each with 2 separate AIDs, 1 verifier
        issuer = issuerHby.makeHab(name="issuer")
        firstA = firstHby.makeHab(name="first-a")
        firstB = firstHby.makeHab(name="first-b")
        secondA = secondHby.makeHab(name="second-a")
        secondB = secondHby.makeHab(name="second-b")
        verifier = verifierHby.makeHab(name="verifier")

        issuerRgy = Regery(hby=issuerHby, name=issuerHby.name, temp=True)
        firstRgy = Regery(hby=firstHby, name=firstHby.name, temp=True)
        secondRgy = Regery(hby=secondHby, name=secondHby.name, temp=True)
        verifierRgy = Regery(hby=verifierHby, name=verifierHby.name, temp=True)
        try:
            # Issuer creates the master registry
            registrar = Registrar(issuerRgy)
            master = registrar.makeRegistry("master", issuer.pre)
            _anchor(issuer, master, issuerRgy.store.event(master.regk))

            # Create one registry for each holder AID
            recipients = ((firstHby, firstA, firstRgy),
                          (firstHby, firstB, firstRgy),
                          (secondHby, secondA, secondRgy),
                          (secondHby, secondB, secondRgy))

            copies = []

            # Create a registry and an acdc for each holders (4 AIDs) and issue them
            for index, (hby, aid, rgy) in enumerate(recipients):
                child = registrar.makeRegistry(f"copy-{index}", issuer.pre)
                rip = issuerRgy.store.event(child.regk)
                acdc = acdcmap(israid=issuer.pre, regid=rip.said,
                               attribute=dict(d="", role=f"copy-{index}"),
                               iseaid=aid.pre)
                copies.append((hby, aid, rgy, child, rip, acdc))

            # Set up the bulk for those 4 registries
            creation = registrar.stageBulk(master, [copy[4] for copy in copies])
            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)

            _, _, _, firstAReg, firstARip, firstACdc = copies[0]
            _, _, _, firstBReg, firstBRip, firstBCdc = copies[1]
            _, _, _, secondAReg, secondARip, secondACdc = copies[2]
            _, _, _, secondBReg, secondBRip, secondBCdc = copies[3]

            # Holders ingest the issuer KEL
            firstHby.psr.parse(ims=bytearray(issuer.replay()))
            secondHby.psr.parse(ims=bytearray(issuer.replay()))

            # Issuer ingests the registry events both holders
            issuerHby.psr.parse(ims=bytearray(firstA.replay()))
            issuerHby.psr.parse(ims=bytearray(firstB.replay()))
            issuerHby.psr.parse(ims=bytearray(secondA.replay()))
            issuerHby.psr.parse(ims=bytearray(secondB.replay()))

            # Load Exchanger and handlers
            issuerExc = Exchanger(hby=issuerHby, handlers=[])
            issuerAux = loadHandlers(hby=issuerHby, exc=issuerExc,
                                     notifier=Recorder(), rgy=issuerRgy)
            firstExc = Exchanger(hby=firstHby, handlers=[])
            firstAux = loadHandlers(hby=firstHby, exc=firstExc,
                                    notifier=Recorder(), rgy=firstRgy)
            secondExc = Exchanger(hby=secondHby, handlers=[])
            secondAux = loadHandlers(hby=secondHby, exc=secondExc,
                                     notifier=Recorder(), rgy=secondRgy)
            verifierExc = Exchanger(hby=verifierHby, handlers=[])
            loadHandlers(hby=verifierHby, exc=verifierExc,
                         notifier=Recorder(), rgy=verifierRgy)

            # This part shows the exchange of a shared salt for both holder to the Issuer.
            
            # First Issuer Grants Holder 1 the ACDC of registry A
            firstAGrant, firstAAtc = ipexGrant(
                hab=issuer, recp=firstA.pre, message="Bulk issued credential",
                origin=firstACdc, ax=[True])

            # Holder A ingest issuer KEL
            firstHby.psr.parse(ims=bytearray(issuer.replay()))

            # Both Holder A and Issuer ingest the Grant for the ACDC of registry A
            issuerHby.psr.parseOneBare(
                ims=bytearray(firstAGrant.raw) + firstAAtc,
                framed=False, exc=issuerExc)
            firstHby.psr.parseOneBare(
                ims=bytearray(firstAGrant.raw) + firstAAtc,
                framed=False, exc=firstExc)
            
            assert firstAGrant.said in issuerAux.grants
            assert firstAGrant.said in firstAux.grants

            # Do the same for Holder 1 registry B
            firstBGrant, firstBAtc = ipexGrant(
                hab=issuer, recp=firstB.pre, message="Bulk issued credential",
                origin=firstBCdc, ax=[True])
            
            firstHby.psr.parse(ims=bytearray(issuer.replay()))
            
            issuerHby.psr.parseOneBare(
                ims=bytearray(firstBGrant.raw) + firstBAtc,
                framed=False, exc=issuerExc)
            firstHby.psr.parseOneBare(
                ims=bytearray(firstBGrant.raw) + firstBAtc,
                framed=False, exc=firstExc)
            
            assert firstBGrant.said in issuerAux.grants
            assert firstBGrant.said in firstAux.grants

            # Do the same for Holder 2 registry A
            secondAGrant, secondAAtc = ipexGrant(
                hab=issuer, recp=secondA.pre, message="Bulk issued credential",
                origin=secondACdc, ax=[True])
            secondHby.psr.parse(ims=bytearray(issuer.replay()))
            issuerHby.psr.parseOneBare(
                ims=bytearray(secondAGrant.raw) + secondAAtc,
                framed=False, exc=issuerExc)
            secondHby.psr.parseOneBare(
                ims=bytearray(secondAGrant.raw) + secondAAtc,
                framed=False, exc=secondExc)
            assert secondAGrant.said in issuerAux.grants
            assert secondAGrant.said in secondAux.grants

            # Do the same for Holder 2 registry B
            secondBGrant, secondBAtc = ipexGrant(
                hab=issuer, recp=secondB.pre, message="Bulk issued credential",
                origin=secondBCdc, ax=[True])
            secondHby.psr.parse(ims=bytearray(issuer.replay()))
            issuerHby.psr.parseOneBare(
                ims=bytearray(secondBGrant.raw) + secondBAtc,
                framed=False, exc=issuerExc)
            secondHby.psr.parseOneBare(
                ims=bytearray(secondBGrant.raw) + secondBAtc,
                framed=False, exc=secondExc)
            assert secondBGrant.said in issuerAux.grants
            assert secondBGrant.said in secondAux.grants

            # Holder 1 and the issuer each create a keypair for the Diffie-Hellman key exchange
            firstIssuerPublic, firstIssuerPrivate = pysodium.crypto_box_seed_keypair(
                bytes([1]) * 32)
            firstHolderPublic, firstHolderPrivate = pysodium.crypto_box_seed_keypair(
                bytes([2]) * 32)

            # Issuer sends the DHKE Query containing the issuer's public key to Holder 1 for registry A 
            request, atc = dhkeQuery(
                issuer, firstAGrant,
                {firstARip.said: Encrypter(raw=firstIssuerPublic)})
            
            firstHby.psr.parseOneBare(ims=bytearray(request.raw) + atc, framed=False)
            receivedQuery, _ = firstAux.requests[(firstAGrant.said, "/ipex/dhke")]
            
            # Holder 1 replies back with its public key
            reply, atc = dhkeReply(
                firstA, firstAGrant, receivedQuery,
                {firstARip.said: Encrypter(raw=firstHolderPublic)})

            issuerHby.psr.parseOneBare(ims=bytearray(reply.raw) + atc, framed=False)
            receivedReply, _ = issuerAux.replies[(firstAGrant.said, "/ipex/dhke")]
            
            # Create the Salts
            firstIssuerSalt = Salter(raw=pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedReply.ked["a"]["pk"][firstARip.said]).raw,
                firstIssuerPrivate)[:16]).qb64
            
            firstHolderSalt = Salter(raw=pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedQuery.ked["q"]["pk"][firstARip.said]).raw,
                firstHolderPrivate)[:16]).qb64
            
            assert firstIssuerSalt == firstHolderSalt

            # Holder 1's second AID and the Issuer agree on registry B's salt
            firstBIssuerPublic, firstBIssuerPrivate = pysodium.crypto_box_seed_keypair(
                bytes([5]) * 32)
            firstBHolderPublic, firstBHolderPrivate = pysodium.crypto_box_seed_keypair(
                bytes([6]) * 32)
            
            # Issuer sends DHKE Query to Holder 1 for Registry B
            request, atc = dhkeQuery(
                issuer, firstBGrant,
                {firstBRip.said: Encrypter(raw=firstBIssuerPublic)})
            firstHby.psr.parseOneBare(ims=bytearray(request.raw) + atc, framed=False)
            receivedQuery, _ = firstAux.requests[(firstBGrant.said, "/ipex/dhke")]
            
            # Holder 1 replies back
            reply, atc = dhkeReply(
                firstB, firstBGrant, receivedQuery,
                {firstBRip.said: Encrypter(raw=firstBHolderPublic)})
            
            issuerHby.psr.parseOneBare(ims=bytearray(reply.raw) + atc, framed=False)
            receivedReply, _ = issuerAux.replies[(firstBGrant.said, "/ipex/dhke")]
            
            firstBIssuerSalt = Salter(raw=pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedReply.ked["a"]["pk"][firstBRip.said]).raw,
                firstBIssuerPrivate)[:16]).qb64

            firstBHolderSalt = Salter(raw=pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedQuery.ked["q"]["pk"][firstBRip.said]).raw,
                firstBHolderPrivate)[:16]).qb64
            
            assert firstBIssuerSalt == firstBHolderSalt

            # Holder 2 does the same thing for its registry A AID
            secondIssuerPublic, secondIssuerPrivate = pysodium.crypto_box_seed_keypair(
                bytes([3]) * 32)
            secondHolderPublic, secondHolderPrivate = pysodium.crypto_box_seed_keypair(
                bytes([4]) * 32)
            
            # Issuer sends a DHKE Query to Holder 2 for registry A
            request, atc = dhkeQuery(
                issuer, secondAGrant,
                {secondARip.said: Encrypter(raw=secondIssuerPublic)})
            
            secondHby.psr.parseOneBare(ims=bytearray(request.raw) + atc, framed=False)
            receivedQuery, _ = secondAux.requests[(secondAGrant.said, "/ipex/dhke")]
            
            # Holder 2 replies
            reply, atc = dhkeReply(
                secondA, secondAGrant, receivedQuery,
                {secondARip.said: Encrypter(raw=secondHolderPublic)})

            issuerHby.psr.parseOneBare(ims=bytearray(reply.raw) + atc, framed=False)
            receivedReply, _ = issuerAux.replies[(secondAGrant.said, "/ipex/dhke")]

            secondIssuerSalt = Salter(raw=pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedReply.ked["a"]["pk"][secondARip.said]).raw,
                secondIssuerPrivate)[:16]).qb64

            secondHolderSalt = Salter(raw=pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedQuery.ked["q"]["pk"][secondARip.said]).raw,
                secondHolderPrivate)[:16]).qb64
            
            assert secondIssuerSalt == secondHolderSalt

            # Holder 2's second AID agrees on another independent salt
            secondBIssuerPublic, secondBIssuerPrivate = pysodium.crypto_box_seed_keypair(
                bytes([7]) * 32)
            secondBHolderPublic, secondBHolderPrivate = pysodium.crypto_box_seed_keypair(
                bytes([8]) * 32)

            # Issuer sends the DHKE Query to Holder 2 for registry B
            request, atc = dhkeQuery(
                issuer, secondBGrant,
                {secondBRip.said: Encrypter(raw=secondBIssuerPublic)})
            
            secondHby.psr.parseOneBare(ims=bytearray(request.raw) + atc, framed=False)
            receivedQuery, _ = secondAux.requests[(secondBGrant.said, "/ipex/dhke")]
            
            reply, atc = dhkeReply(
                secondB, secondBGrant, receivedQuery,
                {secondBRip.said: Encrypter(raw=secondBHolderPublic)})
            
            issuerHby.psr.parseOneBare(ims=bytearray(reply.raw) + atc, framed=False)
            receivedReply, _ = issuerAux.replies[(secondBGrant.said, "/ipex/dhke")]
            
            secondBIssuerSalt = Salter(raw=pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedReply.ked["a"]["pk"][secondBRip.said]).raw,
                secondBIssuerPrivate)[:16]).qb64
            
            secondBHolderSalt = Salter(raw=pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedQuery.ked["q"]["pk"][secondBRip.said]).raw,
                secondBHolderPrivate)[:16]).qb64
            
            assert secondBIssuerSalt == secondBHolderSalt

            # Issue all four credentials in one master SIT update
            firstABlinder, firstAIssued = registrar.issue(
                firstAReg, firstACdc, salt=firstIssuerSalt)
            firstBBlinder, firstBIssued = registrar.issue(
                firstBReg, firstBCdc, salt=firstBIssuerSalt)
            secondABlinder, secondAIssued = registrar.issue(
                secondAReg, secondACdc, salt=secondIssuerSalt)
            secondBBlinder, secondBIssued = registrar.issue(
                secondBReg, secondBCdc, salt=secondBIssuerSalt)
            
            issuance = registrar.stageBulk(master, [firstAIssued, firstBIssued,
                                                    secondAIssued, secondBIssued])
            issuer.interact(data=[issuance.seal])
            registrar.finalizeBulk(issuance)

            # Assert 4 ACDCs in 4 registries
            assert len({copy[5].said for copy in copies}) == 4
            assert len({copy[4].said for copy in copies}) == 4
            assert [event.sn for event in (firstAIssued, firstBIssued,
                                           secondAIssued, secondBIssued)] == [1, 1, 1, 1]

            # Each holder and the verifier independently ingest the whole batch
            for hby, rgy in ((firstHby, firstRgy),
                             (secondHby, secondRgy),
                             (verifierHby, verifierRgy)):
                hby.psr.parse(ims=bytearray(issuer.replay()))
                for batch in registrar.publishedBatches(master):
                    rgy.ingestSitBatch(batch)

            # The verifier ingest the KEL of the issuer and holders
            for _, aid, _, _, _, _ in copies:
                verifierHby.psr.parse(ims=bytearray(aid.replay()))

            # Holder 1 unblinds its issued TEL event and finishes the pending Grant.
            firstHolderEvent = firstRgy.store.headEvent(firstARip.said)
            firstHolderBlinder = Blinder.unblind(
                said=firstHolderEvent.sad["b"], salt=firstHolderSalt,
                sn=firstHolderEvent.sn, acdc=firstACdc.said, states=["issued"])
            assert firstHolderBlinder.crew == firstABlinder.crew

            # Retry the Grant now with the registry proofs
            issuerAux.retryGrant(firstAGrant, blinders=[firstABlinder])
            firstAux.retryGrant(firstAGrant, blinders=[firstHolderBlinder])
            assert firstHby.db.exrs.get(keys=(firstAGrant.said, firstACdc.said)).state == "issued"

            # Holder admits only after verifying its issued registry state
            firstAdmit, firstAdmitAtc, states = ipexAdmit(
                hab=firstA, message="Accept issued credential", grant=firstAGrant,
                blinders=[firstHolderBlinder], returnStates=True)
            
            assert states[firstACdc.said].state == "issued"
            assert firstAdmit.ked["p"] == firstAGrant.said
            
            issuerHby.psr.parse(ims=bytearray(firstA.replay()))
            issuerHby.psr.parseOneBare(
                ims=bytearray(firstAdmit.raw) + firstAdmitAtc,
                framed=False, exc=issuerExc)
            assert issuerHby.db.exns.get(keys=(firstAdmit.said,)) is not None

            # Holder 1 presents ACDC A to the verifier
            presentation, atc = ipexGrant(
                hab=firstA, recp=verifier.pre, message="Present bulk credential",
                origin=_proofed(firstACdc, firstHolderBlinder))
            
            wire = bytearray(presentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()
            assert verifierHby.db.exrs.get(keys=(presentation.said, firstACdc.said)).state == "issued"
            assert verifierRgy.store.headEvent(firstARip.said).said == firstAIssued.said
            assert verifierRgy.store.anchor(firstAIssued.said) is None

            # Holder 1's second AID completes its Grant and check the state using the shared salt
            firstBHolderEvent = firstRgy.store.headEvent(firstBRip.said)
            firstBHolderBlinder = Blinder.unblind(
                said=firstBHolderEvent.sad["b"], salt=firstBHolderSalt,
                sn=firstBHolderEvent.sn, acdc=firstBCdc.said, states=["issued"])
            assert firstBHolderBlinder.crew == firstBBlinder.crew
            
            issuerAux.retryGrant(firstBGrant, blinders=[firstBBlinder])
            firstAux.retryGrant(firstBGrant, blinders=[firstBHolderBlinder])
            assert firstHby.db.exrs.get(keys=(firstBGrant.said, firstBCdc.said)).state == "issued"

            # The second AID sends the Admit to complete its issuance exchange.
            firstBAdmit, firstBAdmitAtc, states = ipexAdmit(
                hab=firstB, message="Accept issued credential", grant=firstBGrant,
                blinders=[firstBHolderBlinder], returnStates=True)
            
            assert states[firstBCdc.said].state == "issued"
            assert firstBAdmit.ked["p"] == firstBGrant.said
            
            issuerHby.psr.parse(ims=bytearray(firstB.replay()))
            issuerHby.psr.parseOneBare(
                ims=bytearray(firstBAdmit.raw) + firstBAdmitAtc,
                framed=False, exc=issuerExc)
            assert issuerHby.db.exns.get(keys=(firstBAdmit.said,)) is not None

            # Holder 1 presents ACDC B
            presentation, atc = ipexGrant(
                hab=firstB, recp=verifier.pre, message="Present bulk credential",
                origin=_proofed(firstBCdc, firstBHolderBlinder))
            
            wire = bytearray(presentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()
            assert verifierHby.db.exrs.get(keys=(presentation.said, firstBCdc.said)).state == "issued"
            assert verifierRgy.store.headEvent(firstBRip.said).said == firstBIssued.said
            assert verifierRgy.store.anchor(firstBIssued.said) is None

            # Holder 2 unblinds its issued TEL event and finishes the pending Grant.
            secondHolderEvent = secondRgy.store.headEvent(secondARip.said)
            secondHolderBlinder = Blinder.unblind(
                said=secondHolderEvent.sad["b"], salt=secondHolderSalt,
                sn=secondHolderEvent.sn, acdc=secondACdc.said, states=["issued"])
            assert secondHolderBlinder is not None
            assert secondHolderBlinder.crew == secondABlinder.crew

            issuerAux.retryGrant(secondAGrant, blinders=[secondABlinder])
            secondAux.retryGrant(secondAGrant, blinders=[secondHolderBlinder])

            assert secondHby.db.exrs.get(keys=(secondAGrant.said, secondACdc.said)).state == "issued"

            # Holder two admits its first issued copy
            secondAdmit, secondAdmitAtc, states = ipexAdmit(
                hab=secondA, message="Accept issued credential", grant=secondAGrant,
                blinders=[secondHolderBlinder], returnStates=True)
           
            assert states[secondACdc.said].state == "issued"
            assert secondAdmit.ked["p"] == secondAGrant.said
            
            issuerHby.psr.parse(ims=bytearray(secondA.replay()))
            issuerHby.psr.parseOneBare(
                ims=bytearray(secondAdmit.raw) + secondAdmitAtc,
                framed=False, exc=issuerExc)
                        
            # Holder 2 present ACDC A
            presentation, atc = ipexGrant(
                hab=secondA, recp=verifier.pre, message="Present bulk credential",
                origin=_proofed(secondACdc, secondHolderBlinder))

            wire = bytearray(presentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()
            assert verifierHby.db.exrs.get(
                keys=(presentation.said, secondACdc.said)).state == "issued"
            assert verifierRgy.store.headEvent(secondARip.said).said == secondAIssued.said
            assert verifierRgy.store.anchor(secondAIssued.said) is None

            # Holder 2's second AID completes its Grant from its own salt.
            secondBHolderEvent = secondRgy.store.headEvent(secondBRip.said)
            secondBHolderBlinder = Blinder.unblind(
                said=secondBHolderEvent.sad["b"], salt=secondBHolderSalt,
                sn=secondBHolderEvent.sn, acdc=secondBCdc.said, states=["issued"])
            
            assert secondBHolderBlinder is not None
            assert secondBHolderBlinder.crew == secondBBlinder.crew
            
            issuerAux.retryGrant(secondBGrant, blinders=[secondBBlinder])
            secondAux.retryGrant(secondBGrant, blinders=[secondBHolderBlinder])
            
            assert secondHby.db.exrs.get(keys=(secondBGrant.said, secondBCdc.said)).state == "issued"

            # Holder two's second AID completes the last issuance exchange.
            secondBAdmit, secondBAdmitAtc, states = ipexAdmit(
                hab=secondB, message="Accept issued credential", grant=secondBGrant,
                blinders=[secondBHolderBlinder], returnStates=True)
            
            assert states[secondBCdc.said].state == "issued"
            assert secondBAdmit.ked["p"] == secondBGrant.said
            
            issuerHby.psr.parse(ims=bytearray(secondB.replay()))
            issuerHby.psr.parseOneBare(
                ims=bytearray(secondBAdmit.raw) + secondBAdmitAtc,
                framed=False, exc=issuerExc)
            
            assert issuerHby.db.exns.get(keys=(secondBAdmit.said,)) is not None

            # Holder 2 present ACDC B
            presentation, atc = ipexGrant(
                hab=secondB, recp=verifier.pre, message="Present bulk credential",
                origin=_proofed(secondBCdc, secondBHolderBlinder))
            
            wire = bytearray(presentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()
            assert verifierHby.db.exrs.get(keys=(presentation.said, secondBCdc.said)).state == "issued"
            assert verifierRgy.store.headEvent(secondBRip.said).said == secondBIssued.said
            assert verifierRgy.store.anchor(secondBIssued.said) is None

            # Revoke Holder 1 ACDC A and Holder 2 ACDC A
            firstARevBlinder, firstARevoked = registrar.issue(
                firstAReg, firstACdc, state="revoked", salt=firstIssuerSalt)
            secondARevBlinder, secondARevoked = registrar.issue(
                secondAReg, secondACdc, state="revoked", salt=secondIssuerSalt)

            # Run the bulk update
            update = registrar.stageBulk(master, [firstARevoked, secondARevoked])
            issuer.interact(data=[update.seal])
            registrar.finalizeBulk(update)

            # Both holder and verifier ingest the update
            publishedUpdate = registrar.publishedBatches(master)[2]
            
            firstHby.psr.parse(ims=bytearray(issuer.replay()))
            firstRgy.ingestSitBatch(publishedUpdate)
            
            secondHby.psr.parse(ims=bytearray(issuer.replay()))
            secondRgy.ingestSitBatch(publishedUpdate)
            
            verifierHby.psr.parse(ims=bytearray(issuer.replay()))
            verifierRgy.ingestSitBatch(publishedUpdate)

            # Check the sn for each registry, both A registries are at sn=2
            assert [verifierRgy.store.headEvent(copy[4].said).sn for copy in copies] == [
                2, 1, 2, 1]

            # Holder 1 can unblind the published update with its shared salt
            firstHolderEvent = firstRgy.store.headEvent(firstARip.said)
            assert firstHolderEvent.said == firstARevoked.said
            
            firstHolderBlinder = Blinder.unblind(
                said=firstHolderEvent.sad["b"], salt=firstHolderSalt,
                sn=firstHolderEvent.sn,
                acdc=firstACdc.said, states=["revoked"])
            assert firstHolderBlinder.crew == firstARevBlinder.crew
            
            # Holder 1 present ACDC A
            presentation, atc = ipexGrant(
                hab=firstA, recp=verifier.pre, message="Present updated state",
                origin=_proofed(firstACdc, firstHolderBlinder))
            wire = bytearray(presentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()
            
            # Assert the state is revoked
            assert verifierHby.db.exrs.get(keys=(presentation.said, firstACdc.said)).state == "revoked"
            assert verifierRgy.store.headEvent(firstARip.said).said == firstARevoked.said

            # Holder 1's ACDC B remains issued
            presentation, atc = ipexGrant(
                hab=firstB, recp=verifier.pre, message="Present unchanged state",
                origin=_proofed(firstBCdc, firstBHolderBlinder))
            wire = bytearray(presentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()
            assert verifierHby.db.exrs.get(keys=(presentation.said, firstBCdc.said)).state == "issued"

            # Holder 2 unblinds and presents its published update.
            secondHolderEvent = secondRgy.store.headEvent(secondARip.said)
            assert secondHolderEvent.said == secondARevoked.said
            
            secondHolderBlinder = Blinder.unblind(
                said=secondHolderEvent.sad["b"], salt=secondHolderSalt,
                sn=secondHolderEvent.sn,
                acdc=secondACdc.said, states=["revoked"])
            assert secondHolderBlinder is not None
            assert secondHolderBlinder.crew == secondARevBlinder.crew
            
            presentation, atc = ipexGrant(
                hab=secondA, recp=verifier.pre, message="Present updated state",
                origin=_proofed(secondACdc, secondHolderBlinder))
            wire = bytearray(presentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()
            assert verifierHby.db.exrs.get(keys=(presentation.said, secondACdc.said)).state == "revoked"
            assert verifierRgy.store.headEvent(secondARip.said).said == secondARevoked.said

            # Holder 2's other ACDC remains issued after the bulk update
            presentation, atc = ipexGrant(
                hab=secondB, recp=verifier.pre, message="Present unchanged state",
                origin=_proofed(secondBCdc, secondBHolderBlinder))
            wire = bytearray(presentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()
            assert verifierHby.db.exrs.get(
                keys=(presentation.said, secondBCdc.said)).state == "issued"
        finally:
            verifierRgy.close()
            secondRgy.close()
            firstRgy.close()
            issuerRgy.close()


def test_ipex_v2_blindable_registry_roundtrip():
    """Grant a blindable V2 registry update through IPEX and recover it."""
    with openHby(name="ipex-v2-blindable",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="ipex-v2-blindable", temp=True)
        try:
            # Create and anchor a registry before issuing any credential state
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="blindable", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip, framed=True)

            # Build one ACDC that explicitly declares this registry as its governing rd
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)

            # Issue one blindable registry update and capture the anchoring KEL event for it
            issuedBlinder, iss = registrar.issue(registry, acdc=acdc, state="issued")
            _anchor(hab, registry, iss, framed=False)

            # Wire an exchanger with IPEX handlers so the grant can be parsed end to end
            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)

            # Grant the registry-backed ACDC through one IPEX message, carrying
            # its issuer-auth proof group on the same disclosed node.
            grantExn, grantAtc = ipexGrant(hab=hab,
                                           recp=hab.pre,
                                           message="Blindable disclosure",
                                           origin=_proofed(acdc, issuedBlinder))

            # Parse the transmitted EXN stream and ensure the whole message is consumed
            grantIms = bytearray(grantExn.raw)
            grantIms.extend(grantAtc)
            Parser(version=Vrsn_2_0).parse(ims=grantIms, framed=False, exc=exc)
            assert grantIms == bytearray()

            # Reload the stored EXN body and verify the V2 nested artifacts live in enst
            stored, pathed = cloneMessage(hby, grantExn.said)
            assert stored is not None
            assert pathed == {}
            nests = [bytearray(nest.encode("utf-8") if isinstance(nest, str) else nest)
                     for nest in hby.db.enst.get(keys=(grantExn.said,))]
            parsed = Parser(version=Vrsn_2_0).parse(ims=bytearray().join(nests),
                                                    framed=True,
                                                    processive=False)
            assert [nest.serder.said for nest in parsed] == [acdc.said]
            assert len(parsed[0].bsqs) == 1
            proof = parsed[0].bsqs[0]
            assert proof[0].qb64 == issuedBlinder.said
            assert proof[1].nonce == issuedBlinder.ue
            assert proof[2].nonce == acdc.said
            assert proof[3].text == "issued"
            unblinder = Blinder.unblind(said=proof[0].qb64,
                                        ue=proof[1].nonce,
                                        acdc=acdc.said,
                                        states=["issued", "revoked"])
            assert unblinder is not None
            assert unblinder.state == "issued"

            # Serializing the whole stored message should round-trip the same
            # nested node and its proof-group attachment section.
            msg = serializeMessage(hby, grantExn.said, framed=True)
            ims = bytearray(msg)
            results = Parser(version=Vrsn_2_0).parse(ims=ims,
                                                     framed=False,
                                                     processive=False)
            assert ims == bytearray()
            assert len(results) == 1
            assert [nest.serder.said for nest in results[0].nests] == [acdc.said]
            assert len(results[0].nests[0].bsqs) == 1
            proof = results[0].nests[0].bsqs[0]
            assert proof[0].qb64 == issuedBlinder.said
            assert proof[1].nonce == issuedBlinder.ue
            assert proof[2].nonce == acdc.said
            assert proof[3].text == "issued"
            unblinder = Blinder.unblind(said=proof[0].qb64,
                                        ue=proof[1].nonce,
                                        acdc=acdc.said,
                                        states=["issued", "revoked"])
            assert unblinder is not None
            assert unblinder.state == "issued"
        finally:
            rgy.close()


def test_ipex_v2_bound_registry_proof_roundtrip():
    """Grant a bound blind proof through IPEX and keep it as bsss on the node nest."""
    with openHby(name="ipex-v2-bound-blindable",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="ipex-v2-bound-blindable", temp=True)
        try:
            # Create and anchor a real registry so the later proof has accepted
            # TEL evidence to verify against.
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="bound-blindable", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip, framed=True)

            # Build a registry-backed ACDC that will be disclosed through the grant.
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)

            # Issue a bound blind state so the proof lands in the bsss group
            # rather than the simpler bsqs group.
            boundBlinder, issued = registrar.issue(registry,
                                                   acdc=acdc,
                                                   state="issued",
                                                   bound=True,
                                                   bsn=hab.kever.sn,
                                                   bd=hab.kever.serder.said)
            _anchor(hab, registry, issued, framed=False)

            # Wire the normal IPEX verifier path with access to the local Regery.
            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)

            # Grant the ACDC and carry the bound proof on the same node nest.
            grantExn, grantAtc = ipexGrant(hab=hab,
                                           recp=hab.pre,
                                           message="Bound blindable disclosure",
                                           origin=_proofed(acdc, boundBlinder))

            # Parse the inbound grant end to end. Successful acceptance proves
            # the handler can vet bsss-based issuer-auth evidence.
            ims = bytearray(grantExn.raw)
            ims.extend(grantAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grantExn.said,)) is not None

            # Reload the stored message and confirm the disclosed node still
            # carries one bound proof group, not a plain blind proof group.
            msg = serializeMessage(hby, grantExn.said, framed=True)
            ims = bytearray(msg)
            results = Parser(version=Vrsn_2_0).parse(ims=ims,
                                                     framed=False,
                                                     processive=False)
            assert ims == bytearray()
            assert len(results) == 1
            assert [nest.serder.said for nest in results[0].nests] == [acdc.said]
            assert len(results[0].nests[0].bsqs) == 0
            assert len(results[0].nests[0].bsss) == 1
            proof = results[0].nests[0].bsss[0]

            # These fields are the on-wire bound disclosure tuple:
            # blid, uuid, transaction ACDC said, state, bound sn, bound said.
            assert proof[0].qb64 == boundBlinder.said
            assert proof[1].nonce == boundBlinder.ue
            assert proof[2].nonce == acdc.said
            assert proof[3].text == "issued"
            assert proof[4].snh == boundBlinder.bnh
            assert proof[5].nonce == boundBlinder.bd

            # Unblind from the stored tuple to prove the bsss data round-trips
            # through IPEX storage and serialization without losing meaning.
            unblinder = Blinder.unblind(said=proof[0].qb64,
                                        ue=proof[1].nonce,
                                        acdc=acdc.said,
                                        states=["issued", "revoked"],
                                        bound=True,
                                        bounds=[(proof[4].sn, proof[5].nonce)])
            assert unblinder is not None
            assert unblinder.state == "issued"
            assert unblinder.bsn == boundBlinder.bsn
            assert unblinder.bd == boundBlinder.bd
        finally:
            rgy.close()


def test_ipex_v2_rejects_registry_backed_grant_without_node_proof_group():
    """A grant with rd must carry exactly one node-local registry proof group."""
    with openHby(name="ipex-v2-missing-node-proof",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="ipex-v2-missing-node-proof", temp=True)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="missing-proof", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip, framed=True)

            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            issuedBlinder, issued = registrar.issue(registry, acdc=acdc, state="issued")
            _anchor(hab, registry, issued, framed=False)

            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)

            # The nested origin carries the registry-backed ACDC body only, so
            # the handler must fail closed instead of guessing at alternates.
            exn, atc = ipexGrant(hab=hab,
                                 recp=hab.pre,
                                 message="Missing node-local proof",
                                 origin=acdc)

            ims = bytearray(exn.raw)
            ims.extend(atc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

            assert ims == bytearray()
            assert hby.db.exns.get(keys=(exn.said,)) is None
            assert recorder.items == []
        finally:
            rgy.close()


@pytest.mark.parametrize("senderSeal", [False, True])
@pytest.mark.parametrize("validProof", [False, True])
def test_ipex_v2_escrows_registry_backed_grant_until_tel_evidence_arrives(senderSeal, validProof):
    """Recipient keeps a registry-backed grant retryable until TEL evidence is loaded."""
    with (openHby(name="ipex-v2-proof-escrow-issuer",
                  base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-v2-proof-escrow-recipient",
                  base="test",
                  version=Vrsn_2_0) as recipientHby):
        issuerHab = issuerHby.makeHab(name="issuer")
        recipientHab = recipientHby.makeHab(name="recipient")
        endorserHab = recipientHby.makeHab(name="endorser", transferable=False)
        issuerRgy = Regery(hby=issuerHby, name="ipex-v2-proof-escrow-issuer", temp=True)
        recipientRgy = Regery(hby=recipientHby, name="ipex-v2-proof-escrow-recipient", temp=True)
        try:
            registrar = Registrar(rgy=issuerRgy)
            registry = registrar.makeRegistry(name="proof-escrow", prefix=issuerHab.pre)
            rip = issuerRgy.store.event(registry.regk)
            ripAnc = _anchor(issuerHab, registry, rip, framed=True)

            acdc = acdcmap(israid=issuerHab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=recipientHab.pre)
            issuedBlinder, issued = registrar.issue(registry, acdc=acdc, state="issued")
            issuedAnc = _anchor(issuerHab, registry, issued, framed=False)

            recipientRemoteKvy = Kevery(db=recipientHby.db, lax=False, local=False)
            Parser(version=Vrsn_2_0).parse(
                ims=bytearray(issuerHab.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)),
                kvy=recipientRemoteKvy)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(ripAnc), kvy=recipientRemoteKvy)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(issuedAnc),
                                           framed=False,
                                           kvy=recipientRemoteKvy)

            recorder = Recorder()
            exc = Exchanger(hby=recipientHby, handlers=[])
            loadHandlers(hby=recipientHby, exc=exc, notifier=recorder, rgy=recipientRgy)

            node = acdc if validProof else acdcmap(
                israid=issuerHab.pre, regid=registry.regk,
                attribute=dict(d="", LEI="different credential"),
                iseaid=recipientHab.pre)
            grantExn, _ = ipexGrant(hab=issuerHab,
                                         recp=recipientHab.pre,
                                         message="Waiting on observer TEL",
                                         origin=_proofed(node, issuedBlinder),
                                         ax=[True] if senderSeal else None)

            anchorHab = issuerHab if senderSeal else recipientHab
            if senderSeal:
                # Truthy ax made the builder create the issuer's grant anchor.
                anchor = issuerHab.msgOwnEvent(sn=issuerHab.kever.sn,
                                               framed=True,
                                               gvrsn=Vrsn_2_0)
                Parser(version=Vrsn_2_0).parse(ims=bytearray(anchor),
                                               kvy=recipientRemoteKvy)
            else:
                # Falsy ax leaves the recipient seal as optional extra evidence.
                anchor = recipientHab.interact(data=[dict(d=grantExn.said)],
                                                framed=True,
                                                gvrsn=Vrsn_2_0)
            seal = SealEvent(i=anchorHab.pre, s=f"{anchorHab.kever.sn:x}",
                             d=anchorHab.kever.serder.said)
            signers = [recipientHab] if senderSeal else [issuerHab, recipientHab]
            tsgs = [(hab.kever.prefixer, Number(num=hab.kever.lastEst.s),
                     Diger(qb64=hab.kever.lastEst.d), hab.sign(ser=grantExn.raw))
                    for hab in signers]
            cigars = endorserHab.sign(ser=grantExn.raw, indexed=False)
            ims = messagize(grantExn, tsgs=tsgs, cigars=cigars, bonds=[seal],
                             nests=[_nest(_proofed(node, issuedBlinder))],
                             framed=False, gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

            assert ims == bytearray()
            assert recipientHby.db.exns.get(keys=(grantExn.said,)) is None
            assert recipientHby.db.epse.get(keys=(grantExn.said,)) is not None
            assert len(recipientHby.db.ests.get(
                keys=(grantExn.said, anchorHab.pre))) == 1
            assert recorder.items == []
            assert list(exc.cues) == [dict(kin="proof", said=grantExn.said)]

            # Retry twice before the TEL arrives. Each pass retains the
            # selected factors; a valid seal replaces the same AID's sigs.
            for _ in range(2):
                exc.processEscrow()
                assert recipientHby.db.exns.get(keys=(grantExn.said,)) is None
                assert recipientHby.db.epse.get(keys=(grantExn.said,)) is not None
                assert list(recipientHby.db.erpy.getTopItemIter()) == []
                assert recorder.items == []
                assert list(exc.cues) == [dict(kin="proof", said=grantExn.said)]
                signatureSigners = {hab.pre for hab in signers}
                signatureSigners.discard(anchorHab.pre)
                assert len(list(recipientHby.db.esigs.getTopItemIter(
                    keys=(grantExn.said, "")))) == len(signatureSigners)
                assert len(recipientHby.db.ecigs.get(keys=(grantExn.said,))) == 1
                assert len(recipientHby.db.ests.get(
                    keys=(grantExn.said, anchorHab.pre))) == 1
                assert len(recipientHby.db.enst.get(keys=(grantExn.said,))) == 1

            # Simulate the disclosee learning the issuer's TEL later, for
            # example by fetching it from observers after the first grant parse.
            recipientRgy.store.accept(registry.regk, 0, rip)
            recipientRgy.store.accept(registry.regk, 1, issued)

            exc.processEscrow()

            if not validProof:
                # Once TEL evidence is available, the proof for a different
                # credential is a permanent refusal. Remove all escrow rows.
                assert recipientHby.db.exns.get(keys=(grantExn.said,)) is None
                assert list(recipientHby.db.erpy.getTopItemIter()) == []
                assert recipientHby.db.epse.get(keys=(grantExn.said,)) is None
                assert recipientHby.db.epsd.get(keys=(grantExn.said,)) is None
                assert list(recipientHby.db.esigs.getTopItemIter(
                    keys=(grantExn.said, ""))) == []
                assert recipientHby.db.ecigs.get(keys=(grantExn.said,)) == []
                assert list(recipientHby.db.ests.getTopItemIter(
                    keys=(grantExn.said, ""))) == []
                assert recipientHby.db.epath.get(keys=(grantExn.said,)) == []
                assert recipientHby.db.enst.get(keys=(grantExn.said,)) == []
                assert recorder.items == []
                assert list(exc.cues) == [dict(kin="proof", said=grantExn.said)]
                return

            assert recipientHby.db.exns.get(keys=(grantExn.said,)) is not None
            assert recipientHby.db.epse.get(keys=(grantExn.said,)) is None
            assert len(recipientHby.db.ests.get(
                keys=(grantExn.said, anchorHab.pre))) == 1
            assert len(recorder.items) == 1
            assert recorder.items[0]["r"] == "/xip/ipex/grant"
            assert recorder.items[0]["d"] == grantExn.said
            assert recorder.items[0]["m"] == "Waiting on observer TEL"
            assert list(exc.cues) == [
                dict(kin="proof", said=grantExn.said),
                dict(kin="saved", said=grantExn.said),
            ]
            with reopenDB(db=recipientHby.db, reuse=True):
                wire = serializeMessage(recipientHby, grantExn.said, framed=True)
                replay, = Parser(version=Vrsn_2_0).parse(
                    ims=bytearray(wire), framed=True, processive=False)
                assert {prefixer.qb64 for prefixer, _, _, _ in replay.tsgs} == signatureSigners
                assert [(cigar.verfer.qb64, cigar.qb64) for cigar in replay.cigars] == [
                    (endorserHab.pre, cigars[0].qb64)]
                assert [(prefixer.qb64, number.sn, diger.qb64)
                        for prefixer, number, diger in replay.ssts] == [
                    (anchorHab.pre, anchorHab.kever.sn, anchorHab.kever.serder.said)]
                assert [nest.serder.said for nest in replay.nests] == [acdc.said]
                assert len(replay.nests[0].bsqs) == 1
        finally:
            recipientRgy.close()
            issuerRgy.close()


def test_ipex_v2_blind_registry_update_roundtrip():
    """Grant a blind ``bup`` registry update through a full linear V2 IPEX exchange."""
    with openHby(name="ipex-v2-blind-registry",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        verifier = hby.makeHab(name="verifier")
        rgy = Regery(hby=hby, name="ipex-v2-blind-registry", temp=True)
        try:
            # Create and anchor a real registry so the blind update can be accepted into the TEL
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="blind", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip, framed=True)

            # Build one ACDC whose rd points at the new registry
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            schema = acdc.sad["s"]["$id"]

            # Commit one blindable registry update and capture both the blinder and the KEL event that sealed it
            blinder, bup = registrar.issue(registry, acdc=acdc, state="revoked")
            _anchor(hab, registry, bup, framed=False)

            # The accepted TEL should now contain the registry inception followed by the blindable update
            assert rgy.store.seqEvent(registry.regk, 0).said == rip.said
            assert rgy.store.seqEvent(registry.regk, 1).said == bup.said
            assert rgy.store.headEvent(registry.regk).said == bup.said
            assert bup.ilk == "bup"
            assert bup.sad["rd"] == registry.regk
            assert bup.sad["p"] == rip.said
            assert bup.sad["b"] == blinder.said
            assert "td" not in bup.sad
            assert "ts" not in bup.sad

            # Wire an exchanger with the V2 IPEX handlers and build one full apply -> offer -> agree -> grant -> admit chain
            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)

            applyExn, applyAtc = ipexApply(hab=verifier,
                                           recp=hab.pre,
                                           message="Please present the blind credential",
                                           attrs=dict(flow="blind"),
                                           modifiers=dict(dp=[[[schema, "/", [""]]]]))
            offerExn, offerAtc = ipexOffer(hab=hab,
                                           message="Here is the blind credential",
                                           origin=acdc,
                                           apply=applyExn)
            agreeExn, agreeAtc = ipexAgree(hab=verifier,
                                           message="I agree to the blind credential",
                                           offer=offerExn)
            grantExn, grantAtc = ipexGrant(hab=hab,
                                           recp=verifier.pre,
                                           message="Here is the blind registry disclosure",
                                           origin=_proofed(acdc, blinder),
                                           agree=agreeExn)
            for exn, atc in ((applyExn, applyAtc),
                             (offerExn, offerAtc),
                             (agreeExn, agreeAtc),
                             (grantExn, grantAtc)):
                ims = bytearray(exn.raw)
                ims.extend(atc)
                Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
                assert ims == bytearray()

            admitExn, admitAtc = ipexAdmit(hab=verifier,
                                           message="Thanks for the blind credential",
                                           grant=grantExn)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(admitExn.raw) + admitAtc,
                                            framed=False, exc=exc)
            # All accepted EXNs should now exist in the exchange database
            for serder in (applyExn, offerExn, agreeExn, grantExn, admitExn):
                assert hby.db.exns.get(keys=(serder.said,)) is not None

            # The grant body should name the exact artifacts it transported
            storedGrant = hby.db.exns.get(keys=(grantExn.said,))
            assert storedGrant.ked["p"] == agreeExn.said
            assert storedGrant.ked["a"]["o"] == [acdc.said]
            assert "iss" not in storedGrant.ked["a"]
            assert "anc" not in storedGrant.ked["a"]

            # The stored message should round-trip with the same nested ACDC and
            # the node-local blind proof group used to vet it.
            msg = serializeMessage(hby, grantExn.said, framed=True)
            ims = bytearray(msg)
            results = Parser(version=Vrsn_2_0).parse(ims=ims,
                                                     framed=False,
                                                     processive=False)
            assert ims == bytearray()
            assert len(results) == 1
            assert [nest.serder.said for nest in results[0].nests] == [acdc.said]
            assert len(results[0].nests[0].bsqs) == 1
            proof = results[0].nests[0].bsqs[0]
            assert proof[0].qb64 == blinder.said
            assert proof[1].nonce == blinder.ue
            assert proof[2].nonce == acdc.said
            assert proof[3].text == "revoked"
            unblinder = Blinder.unblind(said=proof[0].qb64,
                                        ue=proof[1].nonce,
                                        acdc=acdc.said,
                                        states=["issued", "revoked"])
            assert unblinder is not None
            assert unblinder.state == "revoked"

            # The notifier should report the accepted linear IPEX exchange in send order
            assert [(item["r"], item["m"]) for item in recorder.items] == [
                ("/xip/ipex/apply", "Please present the blind credential"),
                ("/exn/ipex/offer", "Here is the blind credential"),
                ("/exn/ipex/agree", "I agree to the blind credential"),
                ("/exn/ipex/grant", "Here is the blind registry disclosure"),
                ("/exn/ipex/admit", "Thanks for the blind credential"),
            ]
        finally:
            rgy.close()


def test_ipex_v2_blind_registry_update_roundtrip_through_kram(fakeHelpingClock):
    """Route one blind-registry IPEX exchange through Kevery.processMsg and KRAM.

    This covers both the happy path and a recovery case where an IPEX `offer`
    arrives outside the KRAM timeliness window, gets dropped, is resent with a
    fresh in-window timestamp, and the exchange proceeds normally from there.
    """
    # Keep the KRAM cache timings local to this test so the window assertions
    # below read directly against the exact policy in force.
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }

    # Drive all message timestamps and receive-time checks from one mutable
    # clock so the test can create one stale delivery and then recover by
    # retrying from the advanced current time.
    clock = fakeHelpingClock
    assert helping.nowIso8601() == "2021-01-01T00:00:00.000000+00:00"

    # Unpack the cache timings we assert against:
    # d  = allowed clock drift
    # sl = short-lag timeliness window for single-key / current-est auth
    # xl = total exchange lifetime measured from xdt
    d = kramConfig["kram"]["caches"]["~"][0]
    sl = kramConfig["kram"]["caches"]["~"][1]
    xl = kramConfig["kram"]["caches"]["~"][3]

    with openHby(name="ipex-v2-blind-registry-kram",
                 base="test",
                 version=Vrsn_2_0) as hby:
        # Create two habs: sender and recipient
        hab = hby.makeHab(name="test")
        recipient = hby.makeHab(name="recipient")
        rgy = Regery(hby=hby, name="ipex-v2-blind-registry-kram", temp=True)
        try:
            # Build a blindable registry and commit one issuance-state update
            # so the grant can carry actual registry disclosure artifacts.
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="blind-kram", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip, framed=True)

            # Issue one credential bound to that registry for the recipient.
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=recipient.pre)
            schema = acdc.sad["s"]["$id"]

            # Commit one blindable state update and capture the KEL event that
            # anchors it so the IPEX grant can disclose the full package.
            issuedBlinder, issued = registrar.issue(registry, acdc=acdc, state="issued")
            _anchor(hab, registry, issued, framed=False)

            # IPEX builders sign transferable messages against lastEst. After the
            # registry anchors, make current key state an establishment event again
            # so KRAM can authenticate the live IPEX wire with current tsgs.
            hab.rotate(framed=True,
                       version=Vrsn_2_0,
                       kind=hab.kever.serder.kind,
                       gvrsn=Vrsn_2_0)

            # Wire the real IPEX exchanger so accepted messages are both KRAM-
            # authenticated and dispatched through the usual handler path.
            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)

            with openCF(name="ipex-v2-kram", base="test", temp=True) as cf:
                cf.put(kramConfig)
                kvy = Kevery(db=hby.db,
                             lax=False,
                             local=False,
                             kramer=Kramer(db=hby.db, cf=cf),
                             exc=exc)
                assert kvy.kramer.enabled is True

                # Drive each message timestamp from the fake clock directly. The
                # clock starts at the apply, advances to create one stale offer,
                # then continues forward as each accepted message is built.
                applyStamp = helping.nowIso8601()
                applyExn, applyAtc = ipexApply(hab=recipient,
                                               recp=hab.pre,
                                               message="Please issue the blind credential",
                                               attrs={},
                                               modifiers=dict(dp=[[[schema, "/", [""]]]]),
                                               dt=applyStamp)
                xid = applyExn.said
                applyReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                # Deliver apply first so the later offer retry can legally answer
                # it in the IPEX handler chain.
                applyIms = bytearray(applyExn.raw)
                applyIms.extend(applyAtc)
                Parser(version=Vrsn_2_0).parse(ims=applyIms, kvy=kvy)
                assert applyIms == bytearray()

                applyStored = hby.db.exns.get(keys=(applyExn.said,))
                assert applyStored is not None
                assert applyStored.said == xid

                applyCache = hby.db.kramTMSC.get(
                    keys=(recipient.pre, xid, applyExn.said))
                assert applyCache is not None
                assert applyCache.mdt == applyStamp
                assert applyCache.xdt == applyStamp
                assert hby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                applyMdtMs = helping.fromIso8601(applyCache.mdt).timestamp() * 1000
                applyXdtMs = helping.fromIso8601(applyCache.xdt).timestamp() * 1000
                assert (applyReceiveMs - d - sl) <= applyMdtMs <= (applyReceiveMs + d)
                assert applyXdtMs <= applyMdtMs <= (applyXdtMs + xl)

                # Move forward a hair, build the stale offer, then advance past
                # the lower timeliness bound before attempting delivery.
                clock.advance(milliseconds=1)
                staleOfferStamp = helping.nowIso8601()
                staleOfferExn, staleOfferAtc = ipexOffer(hab=hab,
                                                         message="Here is the blind credential",
                                                         origin=acdc,
                                                         apply=applyExn,
                                                         dt=staleOfferStamp)
                clock.advance(milliseconds=d + sl + 1)
                staleOfferReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                # The stale offer still points at the same transaction, but its
                # message timestamp is just outside the lower timeliness bound.
                assert staleOfferExn.ked["x"] == xid
                staleOfferMs = helping.fromIso8601(staleOfferStamp).timestamp() * 1000
                assert staleOfferMs < (staleOfferReceiveMs - d - sl)

                # Send the first offer attempt with the stale timestamp. It must
                # be dropped by KRAM before the exchanger records it as a response
                # to the apply.
                staleOfferIms = bytearray(staleOfferExn.raw)
                staleOfferIms.extend(staleOfferAtc)

                Parser(version=Vrsn_2_0).parse(ims=staleOfferIms, kvy=kvy)

                assert staleOfferIms == bytearray()
                assert hby.db.kramTMSC.get(
                    keys=(hab.pre, xid, staleOfferExn.said)) is None
                assert hby.db.exns.get(keys=(staleOfferExn.said,)) is None
                assert [(item["r"], item["m"]) for item in recorder.items] == [
                    ("/xip/ipex/apply", "Please issue the blind credential"),
                ]

                # Resend the same logical offer from the current fake-clock time.
                clock.advance(milliseconds=1)
                offerRetryStamp = helping.nowIso8601()
                offerExn, offerAtc = ipexOffer(hab=hab,
                                               message="Here is the blind credential",
                                               origin=acdc,
                                               apply=applyExn,
                                               dt=offerRetryStamp)
                offerReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                offerIms = bytearray(offerExn.raw)
                offerIms.extend(offerAtc)
                Parser(version=Vrsn_2_0).parse(ims=offerIms, kvy=kvy)
                assert offerIms == bytearray()

                offerStored = hby.db.exns.get(keys=(offerExn.said,))
                assert offerStored is not None
                assert offerStored.ked["x"] == xid

                offerCache = hby.db.kramTMSC.get(
                    keys=(hab.pre, xid, offerExn.said))
                assert offerCache is not None
                assert offerCache.mdt == offerRetryStamp
                assert offerCache.xdt == applyStamp
                assert hby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                offerMdtMs = helping.fromIso8601(offerCache.mdt).timestamp() * 1000
                offerXdtMs = helping.fromIso8601(offerCache.xdt).timestamp() * 1000
                assert (offerReceiveMs - d - sl) <= offerMdtMs <= (offerReceiveMs + d)
                assert offerXdtMs <= offerMdtMs <= (offerXdtMs + xl)

                clock.advance(milliseconds=1)
                agreeStamp = helping.nowIso8601()
                agreeExn, agreeAtc = ipexAgree(hab=recipient,
                                               message="I agree to the blind credential",
                                               offer=offerExn,
                                               dt=agreeStamp)
                agreeReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                agreeIms = bytearray(agreeExn.raw)
                agreeIms.extend(agreeAtc)
                Parser(version=Vrsn_2_0).parse(ims=agreeIms, kvy=kvy)
                assert agreeIms == bytearray()

                agreeStored = hby.db.exns.get(keys=(agreeExn.said,))
                assert agreeStored is not None
                assert agreeStored.ked["x"] == xid

                agreeCache = hby.db.kramTMSC.get(
                    keys=(recipient.pre, xid, agreeExn.said))
                assert agreeCache is not None
                assert agreeCache.mdt == agreeStamp
                assert agreeCache.xdt == applyStamp
                assert hby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                agreeMdtMs = helping.fromIso8601(agreeCache.mdt).timestamp() * 1000
                agreeXdtMs = helping.fromIso8601(agreeCache.xdt).timestamp() * 1000
                assert (agreeReceiveMs - d - sl) <= agreeMdtMs <= (agreeReceiveMs + d)
                assert agreeXdtMs <= agreeMdtMs <= (agreeXdtMs + xl)

                clock.advance(milliseconds=500)
                grantStamp = helping.nowIso8601()
                grantExn, grantAtc = ipexGrant(hab=hab,
                                               recp=recipient.pre,
                                               message="Here is the blind registry disclosure",
                                               origin=_proofed(acdc, issuedBlinder),
                                               agree=agreeExn,
                                               dt=grantStamp)
                grantReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                grantIms = bytearray(grantExn.raw)
                grantIms.extend(grantAtc)
                Parser(version=Vrsn_2_0).parse(ims=grantIms, kvy=kvy)
                assert grantIms == bytearray()

                grantStored = hby.db.exns.get(keys=(grantExn.said,))
                assert grantStored is not None
                assert grantStored.ked["x"] == xid

                grantCache = hby.db.kramTMSC.get(
                    keys=(hab.pre, xid, grantExn.said))
                assert grantCache is not None
                assert grantCache.mdt == grantStamp
                assert grantCache.xdt == applyStamp
                assert hby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                grantMdtMs = helping.fromIso8601(grantCache.mdt).timestamp() * 1000
                grantXdtMs = helping.fromIso8601(grantCache.xdt).timestamp() * 1000
                assert (grantReceiveMs - d - sl) <= grantMdtMs <= (grantReceiveMs + d)
                assert grantXdtMs <= grantMdtMs <= (grantXdtMs + xl)

                clock.advance(milliseconds=d)
                admitStamp = helping.nowIso8601()
                admitExn, admitAtc = ipexAdmit(hab=recipient,
                                               message="Thanks for the blind credential",
                                               grant=grantExn,
                                               dt=admitStamp)
                admitReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                admitIms = bytearray(admitExn.raw)
                admitIms.extend(admitAtc)
                Parser(version=Vrsn_2_0).parse(ims=admitIms, kvy=kvy)
                assert admitIms == bytearray()

                admitStored = hby.db.exns.get(keys=(admitExn.said,))
                assert admitStored is not None
                assert admitStored.ked["x"] == xid

                admitCache = hby.db.kramTMSC.get(
                    keys=(recipient.pre, xid, admitExn.said))
                assert admitCache is not None
                assert admitCache.mdt == admitStamp
                assert admitCache.xdt == applyStamp
                assert hby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                admitMdtMs = helping.fromIso8601(admitCache.mdt).timestamp() * 1000
                admitXdtMs = helping.fromIso8601(admitCache.xdt).timestamp() * 1000
                assert (admitReceiveMs - d - sl) <= admitMdtMs <= (admitReceiveMs + d)
                assert admitXdtMs <= admitMdtMs <= (admitXdtMs + xl)

                # Re-serialize the stored grant and confirm the exact nested
                # ACDC survives the KRAM + exchanger path.
                grantMsg = serializeMessage(hby, grantExn.said, framed=True)
                grantIms = bytearray(grantMsg)
                grantResults = Parser(version=Vrsn_2_0).parse(ims=grantIms,
                                                              framed=False,
                                                              processive=False)
                assert grantIms == bytearray()
                assert len(grantResults) == 1
                assert [nest.serder.said for nest in grantResults[0].nests] == [acdc.said]
                assert len(grantResults[0].nests[0].bsqs) == 1
                proof = grantResults[0].nests[0].bsqs[0]
                assert proof[0].qb64 == issuedBlinder.said
                assert proof[1].nonce == issuedBlinder.ue
                assert proof[2].nonce == acdc.said
                assert proof[3].text == "issued"
                unblinder = Blinder.unblind(said=proof[0].qb64,
                                            ue=proof[1].nonce,
                                            acdc=acdc.said,
                                            states=["issued", "revoked"])
                assert unblinder is not None
                assert unblinder.state == "issued"

                # Recorder order proves the whole accepted chain actually reached
                # the IPEX handlers after KRAM let each message through.
                assert [(item["r"], item["m"]) for item in recorder.items] == [
                    ("/xip/ipex/apply", "Please issue the blind credential"),
                    ("/exn/ipex/offer", "Here is the blind credential"),
                    ("/exn/ipex/agree", "I agree to the blind credential"),
                    ("/exn/ipex/grant", "Here is the blind registry disclosure"),
                    ("/exn/ipex/admit", "Thanks for the blind credential"),
                ]

                # The stale offer is never persisted, while the retry is, proving
                # the exchange recovered by accepting the second transmission.
                assert hby.db.exns.get(keys=(staleOfferExn.said,)) is None
                assert hby.db.exns.get(keys=(offerExn.said,)) is not None

                # The fake clock now sits at the admit timestamp because each
                # message took its own dt from the current "now" just before build.
                assert helping.nowIso8601() == admitStamp

                assert [(item["r"], item["m"]) for item in recorder.items] == [
                    ("/xip/ipex/apply", "Please issue the blind credential"),
                    ("/exn/ipex/offer", "Here is the blind credential"),
                    ("/exn/ipex/agree", "I agree to the blind credential"),
                    ("/exn/ipex/grant", "Here is the blind registry disclosure"),
                    ("/exn/ipex/admit", "Thanks for the blind credential"),
                ]
        finally:
            rgy.close()


def test_ipex_v2_blind_registry_update_roundtrip_through_kram_two_haberies(fakeHelpingClock):
    """Route the blind-registry IPEX flow through KRAM with distinct Haberys."""
    clock = fakeHelpingClock

    # Keep the KRAM cache timings local to this test so every timeliness and
    # exchange-lifetime assertion below reads against one explicit policy.
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }
    # Start the fake clock at one known instant before the flow begins.
    assert helping.nowIso8601() == "2021-01-01T00:00:00.000000+00:00"

    # Unpack the windows used by the KRAM assertions:
    # d  = allowed clock drift
    # sl = short-lag timeliness window for single-key / current-est auth
    # xl = total exchange lifetime measured from xdt
    d = kramConfig["kram"]["caches"]["~"][0]
    sl = kramConfig["kram"]["caches"]["~"][1]
    xl = kramConfig["kram"]["caches"]["~"][3]

    with (openHby(name="ipex-v2-blind-registry-kram-issuer",
                  base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-v2-blind-registry-kram-recipient",
                  base="test",
                  version=Vrsn_2_0) as recipientHby):
        issuerHab = issuerHby.makeHab(name="issuer")
        endorserHab = issuerHby.makeHab(name="endorser")
        cigarEndorserHab = issuerHby.makeHab(name="cigar-endorser",
                                             transferable=False)
        unknownEndorserHab = issuerHby.makeHab(name="unknown-endorser")
        recipientHab = recipientHby.makeHab(name="recipient")
        issuerRgy = Regery(hby=issuerHby,
                           name="ipex-v2-blind-registry-kram-two-haberies-issuer",
                           temp=True)
        recipientRgy = Regery(hby=recipientHby,
                              name="ipex-v2-blind-registry-kram-two-haberies-recipient",
                              temp=True)
        try:
            # Build the issuer-owned registry inside the issuer's Habery.
            registrar = Registrar(rgy=issuerRgy)
            registry = registrar.makeRegistry(name="blind-kram", prefix=issuerHab.pre)
            rip = issuerRgy.store.event(registry.regk)
            ripAnc = _anchor(issuerHab, registry, rip, framed=True)

            # Issue one credential from the issuer to the recipient so the later
            # grant can disclose a real ACDC plus real registry artifacts.
            acdc = acdcmap(israid=issuerHab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=recipientHab.pre)
            schema = acdc.sad["s"]["$id"]

            # Commit one blindable issuance-state update and capture the KEL
            # event that anchors it so the grant can carry the full package.
            issuedBlinder, issued = registrar.issue(registry, acdc=acdc, state="issued")
            issuedAnc = _anchor(issuerHab, registry, issued, framed=False)

            # Establish the single current key used by the offer flow while
            # committing to the 2-of-3 key state used by the later grant.
            issuerRot = issuerHab.rotate(framed=True,
                                         nsith="2",
                                         ncount=3,
                                         version=Vrsn_2_0,
                                         kind=issuerHab.kever.serder.kind,
                                         gvrsn=Vrsn_2_0)

            recipientRemoteKvy = Kevery(db=recipientHby.db, lax=False, local=False)
            issuerRemoteKvy = Kevery(db=issuerHby.db, lax=False, local=False)

            # Feed the recipient's inception into the issuer's local db so the
            # issuer can authenticate the opener that arrives from the recipient.
            recipientIcp = recipientHab.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(recipientIcp), kvy=issuerRemoteKvy)

            # Feed the issuer's KEL and TEL anchor material into the recipient's
            # local db so the recipient can authenticate the issuer's replies and
            # verify the registry artifacts referenced by the later grant.
            issuerIcp = issuerHab.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(issuerIcp), kvy=recipientRemoteKvy)
            endorserIcp = endorserHab.msgOwnEvent(sn=0, framed=True,
                                                  gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(endorserIcp),
                                           kvy=recipientRemoteKvy)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(ripAnc), kvy=recipientRemoteKvy)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(issuedAnc),
                                           framed=False,
                                           kvy=recipientRemoteKvy)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(issuerRot),
                                           kvy=recipientRemoteKvy)

            # Simulate observer retrieval by preloading the issuer's TEL chain
            # into the recipient's local Regery before the grant is verified.
            recipientRgy.store.accept(registry.regk, 0, rip)
            recipientRgy.store.accept(registry.regk, 1, issued)
            assert recipientRgy.store.seqEvent(registry.regk, 0).said == rip.said
            assert recipientRgy.store.seqEvent(registry.regk, 1).said == issued.said

            # Give each Habery its own IPEX exchanger and recorder so the test
            # can prove which side actually received which messages.
            issuerRecorder = Recorder()
            issuerExc = Exchanger(hby=issuerHby, handlers=[])
            loadHandlers(hby=issuerHby, exc=issuerExc, notifier=issuerRecorder, rgy=issuerRgy)

            recipientRecorder = Recorder()
            recipientExc = Exchanger(hby=recipientHby, handlers=[])
            loadHandlers(hby=recipientHby, exc=recipientExc, notifier=recipientRecorder, rgy=recipientRgy)

            with (openCF(name="ipex-v2-kram-two-haberies-issuer", base="test", temp=True) as issuerCf,
                  openCF(name="ipex-v2-kram-two-haberies-recipient", base="test", temp=True) as recipientCf):
                issuerCf.put(kramConfig)
                recipientCf.put(kramConfig)
                # These "self" exchangers let each sender parse a local copy of
                # its own outbound message first. That seeds local prior-message
                # state and xdt tracking so a later counterparty reply can be
                # verified inside a separate Habery.
                issuerSelfExc = Exchanger(hby=issuerHby, handlers=[])
                recipientSelfExc = Exchanger(hby=recipientHby, handlers=[])
                issuerSelfKvy = Kevery(db=issuerHby.db,
                                       lax=False,
                                       local=False,
                                       kramer=Kramer(db=issuerHby.db, cf=issuerCf),
                                       exc=issuerSelfExc)
                recipientSelfKvy = Kevery(db=recipientHby.db,
                                          lax=False,
                                          local=False,
                                          kramer=Kramer(db=recipientHby.db, cf=recipientCf),
                                          exc=recipientSelfExc)
                issuerKvy = Kevery(db=issuerHby.db,
                                   lax=False,
                                   local=False,
                                   kramer=Kramer(db=issuerHby.db, cf=issuerCf),
                                   exc=issuerExc)
                recipientKvy = Kevery(db=recipientHby.db,
                                      lax=False,
                                      local=False,
                                      kramer=Kramer(db=recipientHby.db, cf=recipientCf),
                                      exc=recipientExc)
                assert issuerKvy.kramer.enabled is True
                assert recipientKvy.kramer.enabled is True

                # Drive each message timestamp from the fake clock directly. The
                # clock starts at the apply, advances to create one stale offer,
                # then continues forward as each accepted message is built.
                applyStamp = helping.nowIso8601()
                applyExn, applyAtc = ipexApply(hab=recipientHab,
                                               recp=issuerHab.pre,
                                               message="Please issue the blind credential",
                                               attrs={},
                                               modifiers=dict(dp=[[[schema, "/", [""]]]]),
                                               dt=applyStamp)
                xid = applyExn.said
                applyReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                # Parse the apply locally on the sender side first so the
                # recipient Habery records its own opener before any reply comes
                # back from the issuer.
                applyMsg = bytearray(applyExn.raw)
                applyMsg.extend(applyAtc)

                ims = bytearray(applyMsg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=recipientSelfKvy)
                assert ims == bytearray()

                # Deliver the apply to the issuer side. This is the first real
                # cross-Habery inbound step in the exchange.
                ims = bytearray(applyMsg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=issuerKvy)

                assert ims == bytearray()

                # The issuer must persist the inbound apply and keep the opener's
                # xid intact because later replies will inherit this xdt.
                applyStored, _ = cloneMessage(issuerHby, applyExn.said)
                assert applyStored is not None
                assert applyStored.said == xid

                # On the receiver side of the apply, KRAM should store both the
                # per-message cache row and the thread-wide opener time.
                applyCache = issuerHby.db.kramTMSC.get(
                    keys=(recipientHab.pre, xid, applyExn.said))
                assert applyCache is not None
                assert applyCache.mdt == applyStamp
                assert applyCache.xdt == applyStamp
                assert issuerHby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                # The sender-side self-parse should also have seeded the same xid
                # opener time locally for future inbound replies.
                assert recipientHby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                # Confirm the accepted apply sits inside both the receiver's
                # timeliness window and the thread's exchange-lifetime window.
                applyMdtMs = helping.fromIso8601(applyCache.mdt).timestamp() * 1000
                applyXdtMs = helping.fromIso8601(applyCache.xdt).timestamp() * 1000
                assert (applyReceiveMs - d - sl) <= applyMdtMs <= (applyReceiveMs + d)
                assert applyXdtMs <= applyMdtMs <= (applyXdtMs + xl)

                # Move forward, build the stale offer, then advance past
                # the lower timeliness bound before attempting delivery.
                clock.advance(milliseconds=1)
                staleOfferStamp = helping.nowIso8601()
                staleOfferExn, staleOfferAtc = ipexOffer(hab=issuerHab,
                                                         message="Here is the blind credential",
                                                         origin=acdc,
                                                         apply=applyExn,
                                                         dt=staleOfferStamp)
                clock.advance(milliseconds=d + sl + 1)
                staleOfferReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                # The stale offer must still target the same transaction, but its
                # mdt should sit just below the lower timeliness bound.
                assert staleOfferExn.ked["x"] == xid
                staleOfferMs = helping.fromIso8601(staleOfferStamp).timestamp() * 1000
                assert staleOfferMs < (staleOfferReceiveMs - d - sl)

                # Now deliver the stale offer to the recipient. KRAM should drop
                # it before the exchanger records or dispatches it.
                staleOfferMsg = bytearray(staleOfferExn.raw)
                staleOfferMsg.extend(staleOfferAtc)
                ims = bytearray(staleOfferMsg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=recipientKvy)

                assert ims == bytearray()
                assert recipientHby.db.kramTMSC.get(
                    keys=(issuerHab.pre, xid, staleOfferExn.said)) is None
                assert recipientHby.db.exns.get(keys=(staleOfferExn.said,)) is None
                assert [(item["r"], item["m"]) for item in issuerRecorder.items] == [
                    ("/xip/ipex/apply", "Please issue the blind credential"),
                ]
                assert recipientRecorder.items == []

                # Resend the same logical offer from the current fake-clock time.
                clock.advance(milliseconds=1)
                offerRetryStamp = helping.nowIso8601()
                offerExn, offerAtc = ipexOffer(hab=issuerHab,
                                               message="Here is the blind credential",
                                               origin=acdc,
                                               apply=applyExn,
                                               dt=offerRetryStamp)
                offerReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                # Parse the fresh offer locally on the issuer side so the issuer
                # Habery retains its own sent message as prior state.
                offerMsg = bytearray(offerExn.raw)
                offerMsg.extend(offerAtc)

                ims = bytearray(offerMsg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=issuerSelfKvy)
                assert ims == bytearray()
                ims = bytearray(offerMsg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=recipientKvy)
                assert ims == bytearray()

                # The recipient must store the accepted offer because the later
                # agree builder replies to this local prior message.
                storedOffer, _ = cloneMessage(recipientHby, offerExn.said)
                assert storedOffer is not None
                assert storedOffer.ked["x"] == xid

                # Even though this is not the opener, KRAM must keep the offer's
                # own mdt while still inheriting the original apply xdt.
                offerCache = recipientHby.db.kramTMSC.get(
                    keys=(issuerHab.pre, xid, offerExn.said))
                assert offerCache is not None
                assert offerCache.mdt == offerRetryStamp
                assert offerCache.xdt == applyStamp
                assert recipientHby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                # The recovered offer should now satisfy the same two KRAM
                # windows the stale one missed.
                offerMdtMs = helping.fromIso8601(offerCache.mdt).timestamp() * 1000
                offerXdtMs = helping.fromIso8601(offerCache.xdt).timestamp() * 1000
                assert (offerReceiveMs - d - sl) <= offerMdtMs <= (offerReceiveMs + d)
                assert offerXdtMs <= offerMdtMs <= (offerXdtMs + xl)

                # The recipient answers the accepted offer with an agree.
                clock.advance(milliseconds=1)
                agreeStamp = helping.nowIso8601()
                agreeExn, agreeAtc = ipexAgree(hab=recipientHab,
                                               message="I agree to the blind credential",
                                               offer=storedOffer,
                                               dt=agreeStamp)
                agreeReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                # Self-parse again so the sender Habery can later verify inbound
                # replies against its own locally stored prior message.
                agreeMsg = bytearray(agreeExn.raw)
                agreeMsg.extend(agreeAtc)

                ims = bytearray(agreeMsg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=recipientSelfKvy)
                assert ims == bytearray()
                ims = bytearray(agreeMsg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=issuerKvy)
                assert ims == bytearray()

                storedAgree, _ = cloneMessage(issuerHby, agreeExn.said)
                assert storedAgree is not None
                assert storedAgree.ked["x"] == xid

                # The reply keeps the same opener xdt even though its own mdt is
                # later in the exchange.
                agreeCache = issuerHby.db.kramTMSC.get(
                    keys=(recipientHab.pre, xid, agreeExn.said))
                assert agreeCache is not None
                assert agreeCache.mdt == agreeStamp
                assert agreeCache.xdt == applyStamp
                assert issuerHby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                agreeMdtMs = helping.fromIso8601(agreeCache.mdt).timestamp() * 1000
                agreeXdtMs = helping.fromIso8601(agreeCache.xdt).timestamp() * 1000
                assert (agreeReceiveMs - d - sl) <= agreeMdtMs <= (agreeReceiveMs + d)
                assert agreeXdtMs <= agreeMdtMs <= (agreeXdtMs + xl)

                # The issuer now grants the disclosed credential node.
                clock.advance(milliseconds=500)
                grantStamp = helping.nowIso8601()
                issuerGrantRot = issuerHab.rotate(
                    framed=True,
                    version=Vrsn_2_0,
                    kind=issuerHab.kever.serder.kind,
                    gvrsn=Vrsn_2_0,
                )
                Parser(version=Vrsn_2_0).parse(
                    ims=bytearray(issuerGrantRot), kvy=recipientRemoteKvy)
                grantExn, _ = ipexGrant(hab=issuerHab,
                                        recp=recipientHab.pre,
                                        message="Here is the blind registry disclosure",
                                        origin=_proofed(acdc, issuedBlinder),
                                        agree=storedAgree,
                                        dt=grantStamp)
                grantReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000

                # A distinct transferable AID endorses the grant with both a
                # signature group and a KEL event that seals the grant SAID.
                endorserAnchor = endorserHab.interact(
                    data=[dict(d=grantExn.said)],
                    framed=True,
                    version=Vrsn_2_0,
                    gvrsn=Vrsn_2_0,
                )
                Parser(version=Vrsn_2_0).parse(
                    ims=bytearray(endorserAnchor), kvy=recipientRemoteKvy)

                senderSigs = issuerHab.sign(ser=grantExn.raw, indexed=True)
                endorserSigs = endorserHab.sign(ser=grantExn.raw,
                                                indexed=True)
                endorserCigars = cigarEndorserHab.sign(
                    ser=grantExn.raw, indexed=False)
                recipientSigs = recipientHab.sign(ser=grantExn.raw,
                                                  indexed=True)
                unknownEndorserSigs = unknownEndorserHab.sign(
                    ser=grantExn.raw, indexed=True)
                grantEstSn = issuerHab.kever.lastEst.s
                grantEstSaid = issuerHab.kever.lastEst.d

                def sigGroup(hab, sigers):
                    return (hab.kever.prefixer,
                            Number(sn=hab.kever.lastEst.s),
                            Diger(qb64=hab.kever.lastEst.d),
                            sigers)

                validSeal = SealEvent(i=endorserHab.pre,
                                      s=f"{endorserHab.kever.sn:x}",
                                      d=endorserHab.kever.serder.said)
                invalidSeal = SealEvent(i=recipientHab.pre,
                                        s=f"{recipientHab.kever.sn:x}",
                                        d=recipientHab.kever.serder.said)
                unknownSeal = SealEvent(i=unknownEndorserHab.pre,
                                        s=f"{unknownEndorserHab.kever.sn:x}",
                                        d=unknownEndorserHab.kever.serder.said)
                nests = [_nest(_proofed(acdc, issuedBlinder))]

                # Deliver a 2-of-3 sender signature threshold in two parser
                # passes. KRAM pools the bare sigers and rehydrates the optional
                # evidence, including two unresolved forms from the unknown AID.
                firstGrant = messagize(
                    grantExn,
                    sigers=[senderSigs[0]],
                    tsgs=[sigGroup(endorserHab, endorserSigs)],
                    lsgs=[(recipientHab.kever.prefixer, recipientSigs),
                          (unknownEndorserHab.kever.prefixer,
                           unknownEndorserSigs)],
                    cigars=endorserCigars,
                    bonds=[validSeal, invalidSeal, unknownSeal],
                    nests=nests,
                    framed=False,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(firstGrant)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=recipientKvy)
                assert ims == bytearray()
                assert recipientHby.db.exns.get(keys=(grantExn.said,)) is None

                partialKey = (issuerHab.pre, grantExn.said)
                assert len(recipientHby.db.kramPMKS.get(keys=partialKey)) == 1
                assert len(recipientHby.db.kramTSGS.get(keys=partialKey)) == 2
                assert [prefixer.qb64 for prefixer in
                        recipientHby.db.kramULGS.get(keys=partialKey)] == [
                    unknownEndorserHab.pre,
                ]
                assert len(recipientHby.db.kramCIGS.get(keys=partialKey)) == 1
                assert len(recipientHby.db.kramSSTS.get(keys=partialKey)) == 3

                secondGrant = messagize(
                    grantExn,
                    sigers=[senderSigs[2]],
                    nests=nests,
                    framed=False,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(secondGrant)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=recipientKvy)
                assert ims == bytearray()
                # The sender threshold now completes the Grant even though one
                # unrelated foreign last-establishment group cannot be resolved.
                assert recipientHby.db.exns.get(keys=(grantExn.said,)) is not None
                assert any(cue.get("kin") == "query" and
                           cue["q"] == dict(r="logs",
                                            pre=unknownEndorserHab.pre)
                           for cue in recipientExc.cues)
                assert recipientHby.db.kramPMKM.get(keys=partialKey) is None
                assert recipientHby.db.kramPMKS.get(keys=partialKey) == []
                assert recipientHby.db.kramPMSK.get(keys=partialKey) is None
                assert recipientHby.db.kramTSGS.get(keys=partialKey) == []
                assert recipientHby.db.kramULGS.get(keys=partialKey) == []
                assert recipientHby.db.kramCIGS.get(keys=partialKey) == []
                assert recipientHby.db.kramSSTS.get(keys=partialKey) == []

                # Preserve the issuer's outbound prior so it can validate the
                # recipient's admit at the end of the real IPEX sequence.
                issuerGrant = messagize(
                    grantExn,
                    tsgs=[sigGroup(issuerHab, senderSigs)],
                    nests=nests,
                    framed=False,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(issuerGrant)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=issuerSelfKvy)
                assert ims == bytearray()

                # The recipient stores this grant locally so the final admit can
                # be built as a real reply to the accepted inbound message.
                storedGrant, _ = cloneMessage(recipientHby, grantExn.said)
                assert storedGrant is not None
                assert storedGrant.ked["x"] == xid

                senderRows = list(recipientHby.db.esigs.getTopItemIter(
                    keys=(grantExn.said, issuerHab.pre, "")))
                endorserRows = list(recipientHby.db.esigs.getTopItemIter(
                    keys=(grantExn.said, endorserHab.pre, "")))
                recipientRows = list(recipientHby.db.esigs.getTopItemIter(
                    keys=(grantExn.said, recipientHab.pre, "")))
                assert len(senderRows) == 2
                # The valid endorser seal is preferred over its redundant TSG.
                assert endorserRows == []
                assert len(recipientRows) == 1
                # The unresolved optional endorsement was never promoted into
                # durable accepted evidence.
                assert list(recipientHby.db.esigs.getTopItemIter(
                    keys=(grantExn.said, unknownEndorserHab.pre, ""))) == []
                storedCigars = recipientHby.db.ecigs.get(
                    keys=(grantExn.said,))
                assert [(verfer.qb64, cigar.qb64)
                        for verfer, cigar in storedCigars] == [
                    (cigarEndorserHab.pre, endorserCigars[0].qb64),
                ]

                validSeals = recipientHby.db.ests.get(
                    keys=(grantExn.said, endorserHab.pre))
                invalidSeals = recipientHby.db.ests.get(
                    keys=(grantExn.said, recipientHab.pre))
                assert [(number.sn, diger.qb64)
                        for number, diger in validSeals] == [
                    (endorserHab.kever.sn, endorserHab.kever.serder.said),
                ]
                assert invalidSeals == []
                assert any(cue.get("kin") == "query" and
                           cue["q"] == dict(r="logs",
                                            pre=unknownEndorserHab.pre)
                           for cue in recipientExc.cues)

                response = recipientHby.db.erpy.get(
                    keys=(grantExn.ked["p"],))
                assert response.qb64 == grantExn.said

                grantCache = recipientHby.db.kramTMSC.get(
                    keys=(issuerHab.pre, xid, grantExn.said))
                assert grantCache is not None
                assert grantCache.mdt == grantStamp
                assert grantCache.xdt == applyStamp
                assert recipientHby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                grantMdtMs = helping.fromIso8601(grantCache.mdt).timestamp() * 1000
                grantXdtMs = helping.fromIso8601(grantCache.xdt).timestamp() * 1000
                assert (grantReceiveMs - d - sl) <= grantMdtMs <= (grantReceiveMs + d)
                assert grantXdtMs <= grantMdtMs <= (grantXdtMs + xl)

                # Close the thread with the recipient's admit.
                clock.advance(milliseconds=d)
                admitStamp = helping.nowIso8601()
                admitExn, admitAtc = ipexAdmit(hab=recipientHab,
                                               message="Thanks for the blind credential",
                                               grant=storedGrant,
                                               dt=admitStamp)
                admitReceiveMs = helping.fromIso8601(helping.nowIso8601()).timestamp() * 1000
                admitMsg = bytearray(admitExn.raw)
                admitMsg.extend(admitAtc)
                ims = bytearray(admitMsg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=issuerKvy)
                assert ims == bytearray()

                # The issuer must store the inbound admit and keep the xid
                # consistent with the opener that started the transaction.
                storedAdmit, _ = cloneMessage(issuerHby, admitExn.said)
                assert storedAdmit is not None
                assert storedAdmit.ked["x"] == xid

                admitCache = issuerHby.db.kramTMSC.get(
                    keys=(recipientHab.pre, xid, admitExn.said))
                assert admitCache is not None
                assert admitCache.mdt == admitStamp
                assert admitCache.xdt == applyStamp
                assert issuerHby.db.kramXDT.get(keys=(xid,)).dts == applyStamp

                admitMdtMs = helping.fromIso8601(admitCache.mdt).timestamp() * 1000
                admitXdtMs = helping.fromIso8601(admitCache.xdt).timestamp() * 1000
                assert (admitReceiveMs - d - sl) <= admitMdtMs <= (admitReceiveMs + d)
                assert admitXdtMs <= admitMdtMs <= (admitXdtMs + xl)

                # Move the sender to a later establishment event after the
                # grant is accepted. Durable replay must still verify the
                # grant against the historical event that supplied its keys.
                issuerPostGrantRot = issuerHab.rotate(
                    framed=True,
                    version=Vrsn_2_0,
                    kind=issuerHab.kever.serder.kind,
                    gvrsn=Vrsn_2_0,
                )
                Parser(version=Vrsn_2_0).parse(
                    ims=bytearray(issuerPostGrantRot), kvy=recipientRemoteKvy)
                assert recipientHby.kevers[issuerHab.pre].lastEst.s > grantEstSn

                # Run the production prune path after the exchange cache
                # expires. It must remove only KRAM's temporary rows.
                pruneMs = (int(helping.fromIso8601(
                    grantCache.xdt).timestamp() * 1000) + grantCache.pxl + 1)
                assert recipientKvy.kramer._pruneExchanges(rdt_ms=pruneMs)
                assert recipientHby.db.kramTMSC.get(
                    keys=(issuerHab.pre, xid, grantExn.said)) is None
                assert recipientHby.db.kramPMKM.get(keys=partialKey) is None
                assert recipientHby.db.kramPMKS.get(keys=partialKey) == []
                assert recipientHby.db.kramTSGS.get(keys=partialKey) == []
                assert recipientHby.db.kramULGS.get(keys=partialKey) == []
                assert recipientHby.db.kramCIGS.get(keys=partialKey) == []
                assert recipientHby.db.kramSSTS.get(keys=partialKey) == []

                # Close and reopen the receiver database before replay. The
                # durable generic evidence and nested streams must survive both
                # KRAM pruning and an LMDB lifecycle boundary.
                with reopenDB(db=recipientHby.db, reuse=True):
                    grantMsg = serializeMessage(recipientHby,
                                                grantExn.said,
                                                framed=True)
                    grantWire = bytearray(grantMsg)
                    grantResults = Parser(version=Vrsn_2_0).parse(
                        ims=grantWire, framed=False, processive=False)
                    assert grantWire == bytearray()
                    assert len(grantResults) == 1

                    replay = grantResults[0]
                    replayGroups = {
                        prefixer.qb64: (number, diger, sigers)
                        for prefixer, number, diger, sigers in replay.tsgs
                    }
                    number, diger, sigers = replayGroups[issuerHab.pre]
                    assert (number.sn, diger.qb64, len(sigers)) == (
                        grantEstSn,
                        grantEstSaid,
                        2,
                    )
                    assert endorserHab.pre not in replayGroups
                    number, diger, sigers = replayGroups[recipientHab.pre]
                    assert (number.sn, diger.qb64, len(sigers)) == (
                        recipientHab.kever.lastEst.s,
                        recipientHab.kever.lastEst.d,
                        1,
                    )
                    assert [(prefixer.qb64, number.sn, diger.qb64)
                            for prefixer, number, diger in replay.ssts] == [
                        (endorserHab.pre,
                         endorserHab.kever.sn,
                         endorserHab.kever.serder.said),
                    ]
                    assert [(cigar.verfer.qb64, cigar.qb64)
                            for cigar in replay.cigars] == [
                        (cigarEndorserHab.pre, endorserCigars[0].qb64),
                    ]
                    assert [nest.serder.said for nest in replay.nests] == [
                        acdc.said,
                    ]
                    assert recipientHby.db.exns.get(
                        keys=(staleOfferExn.said,)) is None
                    assert recipientHby.db.exns.get(
                        keys=(offerExn.said,)) is not None

                    # Process the reconstructed message again after KRAM
                    # pruning. The replay may refresh temporary KRAM state,
                    # but it must not duplicate durable evidence or notify the
                    # route handler a second time.
                    beforeSenderRows = [
                        (keys, siger.qb64)
                        for keys, siger in recipientHby.db.esigs.getTopItemIter(
                            keys=(grantExn.said, issuerHab.pre, ""))
                    ]
                    beforeEndorserRows = [
                        (keys, siger.qb64)
                        for keys, siger in recipientHby.db.esigs.getTopItemIter(
                            keys=(grantExn.said, endorserHab.pre, ""))
                    ]
                    beforeSeals = [
                        (keys, number.qb64, diger.qb64)
                        for keys, (number, diger) in
                        recipientHby.db.ests.getTopItemIter(
                            keys=(grantExn.said, ""))
                    ]
                    beforeItems = list(recipientRecorder.items)

                    replayWire = bytearray(grantMsg)
                    Parser(version=Vrsn_2_0).parse(
                        ims=replayWire, framed=True, kvy=recipientKvy)
                    assert replayWire == bytearray()
                    assert [
                        (keys, siger.qb64)
                        for keys, siger in recipientHby.db.esigs.getTopItemIter(
                            keys=(grantExn.said, issuerHab.pre, ""))
                    ] == beforeSenderRows
                    assert [
                        (keys, siger.qb64)
                        for keys, siger in recipientHby.db.esigs.getTopItemIter(
                            keys=(grantExn.said, endorserHab.pre, ""))
                    ] == beforeEndorserRows
                    assert [
                        (keys, number.qb64, diger.qb64)
                        for keys, (number, diger) in
                        recipientHby.db.ests.getTopItemIter(
                            keys=(grantExn.said, ""))
                    ] == beforeSeals
                    assert recipientRecorder.items == beforeItems

                # Resolve the replayed node's proof against the recipient's
                # accepted TEL. The grant carries the node-local proof, while
                # the recipient's registry store supplies the update history.
                assert len(replay.nests[0].bsqs) == 1
                said, uuid, _, _ = replay.nests[0].bsqs[0]
                assert said.qb64 == issuedBlinder.blid
                carriedBup = recipientRgy.store.seqEvent(registry.regk, 1)
                unblinder = Blinder.unblind(said=carriedBup.sad["b"],
                                            ue=uuid.nonce,
                                            acdc=replay.nests[0].serder.said,
                                            states=["issued", "revoked"])
                assert unblinder is not None
                assert unblinder.state == "issued"
                assert unblinder.acdc == acdc.said
                assert unblinder.crew == issuedBlinder.crew

                # Recorder contents should show the issuer only saw the
                # recipient-originated messages, and the recipient only saw the
                # issuer-originated ones.
                assert [(item["r"], item["m"]) for item in issuerRecorder.items] == [
                    ("/xip/ipex/apply", "Please issue the blind credential"),
                    ("/exn/ipex/agree", "I agree to the blind credential"),
                    ("/exn/ipex/admit", "Thanks for the blind credential"),
                ]
                assert [(item["r"], item["m"]) for item in recipientRecorder.items] == [
                    ("/exn/ipex/offer", "Here is the blind credential"),
                    ("/exn/ipex/grant", "Here is the blind registry disclosure"),
                ]

                # Recovery here means the stale offer never landed, the retry did
                # land, and the fake clock advanced cleanly from apply to admit.
                assert helping.nowIso8601() == admitStamp
        finally:
            recipientRgy.close()
            issuerRgy.close()


def test_ipex_v2_two_node_registry_dag_roundtrip_through_kram_two_haberies(fakeHelpingClock):
    """Run the full IPEX flow for a two-node DAG with node-local issuer-auth."""
    clock = fakeHelpingClock

    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }
    assert helping.nowIso8601() == "2021-01-01T00:00:00.000000+00:00"

    with (openHby(name="ipex-v2-dag-kram-issuer",
                  base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-v2-dag-kram-recipient",
                  base="test",
                  version=Vrsn_2_0) as recipientHby):
        issuerHab = issuerHby.makeHab(name="issuer")
        recipientHab = recipientHby.makeHab(name="recipient")
        issuerRgy = Regery(hby=issuerHby,
                           name="ipex-v2-dag-kram-two-haberies-issuer",
                           temp=True)
        recipientRgy = Regery(hby=recipientHby,
                              name="ipex-v2-dag-kram-two-haberies-recipient",
                              temp=True)
        try:
            # Build the issuer-owned registry and anchor its inception so the
            # recipient can later vet the origin node's blind proof group.
            registrar = Registrar(rgy=issuerRgy)
            registry = registrar.makeRegistry(name="blind-dag-kram", prefix=issuerHab.pre)
            rip = issuerRgy.store.event(registry.regk)
            ripAnc = _anchor(issuerHab, registry, rip, framed=True)

            # The disclosed DAG has a registry-backed origin node that points to
            # one child node.
            child = acdcmap(israid=issuerHab.pre,
                            attribute=dict(d="", role="member"),
                            iseaid=recipientHab.pre)
            origin = acdcmap(israid=issuerHab.pre,
                             regid=registry.regk,
                             attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                             edge=_edge("holder", child, op="E1E"),
                             iseaid=recipientHab.pre)
            schema = origin.sad["s"]["$id"]

            issuedBlinder, issued = registrar.issue(registry, acdc=origin, state="issued")
            issuedAnc = _anchor(issuerHab, registry, issued, framed=False)

            # Rotate after the TEL anchors so the later transferable IPEX
            # messages sign against a fresh establishment event.
            issuerRot = issuerHab.rotate(framed=True,
                                         version=Vrsn_2_0,
                                         kind=issuerHab.kever.serder.kind,
                                         gvrsn=Vrsn_2_0)

            recipientRemoteKvy = Kevery(db=recipientHby.db, lax=False, local=False)
            issuerRemoteKvy = Kevery(db=issuerHby.db, lax=False, local=False)

            # Preload each side with the other side's evidence it will need to
            # authenticate the later cross-Habery exchanges.
            recipientIcp = recipientHab.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(recipientIcp), kvy=issuerRemoteKvy)

            issuerIcp = issuerHab.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(issuerIcp), kvy=recipientRemoteKvy)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(ripAnc), kvy=recipientRemoteKvy)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(issuedAnc),
                                           framed=False,
                                           kvy=recipientRemoteKvy)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(issuerRot), kvy=recipientRemoteKvy)

            # Simulate observer retrieval by preloading the issuer's TEL chain
            # into the recipient's local Regery before the grant is verified.
            recipientRgy.store.accept(registry.regk, 0, rip)
            recipientRgy.store.accept(registry.regk, 1, issued)
            assert recipientRgy.store.seqEvent(registry.regk, 0).said == rip.said
            assert recipientRgy.store.seqEvent(registry.regk, 1).said == issued.said


            # Set up each Habery with its IPEX exchanger and recorder
            issuerRecorder = Recorder()
            issuerInboundExc = Exchanger(hby=issuerHby, handlers=[])
            loadHandlers(hby=issuerHby,
                         exc=issuerInboundExc,
                         notifier=issuerRecorder,
                         rgy=issuerRgy)

            recipientRecorder = Recorder()
            recipientInboundExc = Exchanger(hby=recipientHby, handlers=[])
            loadHandlers(hby=recipientHby,
                         exc=recipientInboundExc,
                         notifier=recipientRecorder,
                         rgy=recipientRgy)

            with (openCF(name="ipex-v2-dag-kram-issuer", base="test", temp=True) as issuerCf,
                  openCF(name="ipex-v2-dag-kram-recipient", base="test", temp=True) as recipientCf):
                issuerCf.put(kramConfig)
                recipientCf.put(kramConfig)

                # Set up local-send ingest for each Habery so each side can
                # parse its own outbound messages first without treating them
                # as true inbound IPEX events.
                issuerLocalSendExc = Exchanger(hby=issuerHby, handlers=[])
                recipientLocalSendExc = Exchanger(hby=recipientHby, handlers=[])
                issuerLocalSendKvy = Kevery(db=issuerHby.db,
                                            lax=False,
                                            local=False,
                                            kramer=Kramer(db=issuerHby.db, cf=issuerCf),
                                            exc=issuerLocalSendExc)
                recipientLocalSendKvy = Kevery(db=recipientHby.db,
                                               lax=False,
                                               local=False,
                                               kramer=Kramer(db=recipientHby.db, cf=recipientCf),
                                               exc=recipientLocalSendExc)
                issuerInboundKvy = Kevery(db=issuerHby.db,
                                          lax=False,
                                          local=False,
                                          kramer=Kramer(db=issuerHby.db, cf=issuerCf),
                                          exc=issuerInboundExc)
                recipientInboundKvy = Kevery(db=recipientHby.db,
                                             lax=False,
                                             local=False,
                                             kramer=Kramer(db=recipientHby.db, cf=recipientCf),
                                             exc=recipientInboundExc)

                # The recipient opens the thread with one disclose-path list
                # whose entries describe the one disclosed DAG.
                applyStamp = helping.nowIso8601()
                applyExn, applyAtc = ipexApply(hab=recipientHab,
                                               recp=issuerHab.pre,
                                               message="Please issue the DAG credential",
                                               attrs={},
                                               modifiers=dict(dp=[[
                                                   [schema, "/", [""]],
                                                   [schema, "/e/holder/_/", [""]],
                                               ]]),
                                               dt=applyStamp)
                xid = applyExn.said

                assert applyExn.ked["q"]["dp"] == [[
                    [schema, "/", [""]],
                    [schema, "/e/holder/_/", [""]],
                ]]

                applyMsg = bytearray(applyExn.raw)
                applyMsg.extend(applyAtc)

                # Feed the apply to the recipient self-ingest pipeline and issuer's real inbound
                localIms = bytearray(applyMsg)
                Parser(version=Vrsn_2_0).parse(ims=localIms, kvy=recipientLocalSendKvy)
                assert localIms == bytearray()
                inboundIms = bytearray(applyMsg)
                Parser(version=Vrsn_2_0).parse(ims=inboundIms, kvy=issuerInboundKvy)
                assert inboundIms == bytearray()

                applyStored, _ = cloneMessage(issuerHby, applyExn.said)
                assert applyStored is not None
                assert applyStored.said == xid

                # The issuer answers with the origin SAID but does not yet
                # disclose any ACDC node bodies.
                clock.advance(milliseconds=1)
                offerStamp = helping.nowIso8601()
                offerExn, offerAtc = ipexOffer(hab=issuerHab,
                                               message="Here is the credential DAG",
                                               origin=origin,
                                               apply=applyExn,
                                               dt=offerStamp)
                assert offerExn.ked["a"]["o"] == [origin.said]

                offerMsg = bytearray(offerExn.raw)
                offerMsg.extend(offerAtc)

                localIms = bytearray(offerMsg)
                Parser(version=Vrsn_2_0).parse(ims=localIms, kvy=issuerLocalSendKvy)
                assert localIms == bytearray()
                inboundIms = bytearray(offerMsg)
                Parser(version=Vrsn_2_0).parse(ims=inboundIms, kvy=recipientInboundKvy)
                assert inboundIms == bytearray()

                storedOffer, _ = cloneMessage(recipientHby, offerExn.said)
                assert storedOffer is not None
                assert storedOffer.ked["x"] == xid

                offerWire = bytearray(serializeMessage(recipientHby, offerExn.said, framed=True))
                offerResults = Parser(version=Vrsn_2_0).parse(ims=offerWire,
                                                              framed=False,
                                                              processive=False)

                # Offer remains SAID-only through the full roundtrip.
                assert len(offerResults) == 1
                assert offerResults[0].nests == []

                # The recipient agrees to the proposed disclosure, and the
                # later grant carries the actual DAG nodes.
                clock.advance(milliseconds=1)
                agreeStamp = helping.nowIso8601()
                agreeExn, agreeAtc = ipexAgree(hab=recipientHab,
                                               message="I agree to the DAG credential",
                                               offer=storedOffer,
                                               dt=agreeStamp)

                agreeMsg = bytearray(agreeExn.raw)
                agreeMsg.extend(agreeAtc)

                localIms = bytearray(agreeMsg)
                Parser(version=Vrsn_2_0).parse(ims=localIms, kvy=recipientLocalSendKvy)
                assert localIms == bytearray()
                inboundIms = bytearray(agreeMsg)
                Parser(version=Vrsn_2_0).parse(ims=inboundIms, kvy=issuerInboundKvy)
                assert inboundIms == bytearray()

                storedAgree, _ = cloneMessage(issuerHby, agreeExn.said)
                assert storedAgree is not None
                assert storedAgree.ked["x"] == xid

                # The issuer grants the same two-node DAG, but now the origin
                # node carries the node-local blind proof group that step 4 vets.
                clock.advance(milliseconds=1)
                grantStamp = helping.nowIso8601()
                grantExn, grantAtc = ipexGrant(hab=issuerHab,
                                               recp=recipientHab.pre,
                                               message="Here is the registry-backed DAG disclosure",
                                               origin=_proofed(origin, issuedBlinder),
                                               artifacts=[_signed(child, issuerHab)],
                                               agree=storedAgree,
                                               dt=grantStamp)
                assert grantExn.ked["a"]["o"] == [origin.said]

                grantMsg = bytearray(grantExn.raw)
                grantMsg.extend(grantAtc)

                localIms = bytearray(grantMsg)
                Parser(version=Vrsn_2_0).parse(ims=localIms, kvy=issuerLocalSendKvy)
                assert localIms == bytearray()
                inboundIms = bytearray(grantMsg)
                Parser(version=Vrsn_2_0).parse(ims=inboundIms, kvy=recipientInboundKvy)
                assert inboundIms == bytearray()

                storedGrant, _ = cloneMessage(recipientHby, grantExn.said)
                assert storedGrant is not None
                assert storedGrant.ked["x"] == xid

                grantWire = bytearray(serializeMessage(recipientHby, grantExn.said, framed=True))
                grantResults = Parser(version=Vrsn_2_0).parse(ims=grantWire,
                                                              framed=False,
                                                              processive=False)
                assert grantWire == bytearray()
                assert len(grantResults) == 1
                assert [nest.serder.said for nest in grantResults[0].nests] == [
                    origin.said,
                    child.said,
                ]
                assert len(grantResults[0].nests[0].bsqs) == 1
                proof = grantResults[0].nests[0].bsqs[0]
                assert proof[0].qb64 == issuedBlinder.said
                assert proof[1].nonce == issuedBlinder.ue
                assert proof[2].nonce == origin.said
                assert proof[3].text == "issued"
                unblinder = Blinder.unblind(said=proof[0].qb64,
                                            ue=proof[1].nonce,
                                            acdc=origin.said,
                                            states=["issued", "revoked"])
                assert unblinder is not None
                assert unblinder.state == "issued"
                assert len(grantResults[0].nests[1].bsqs) == 0

                # The recipient closes the happy path with admit
                clock.advance(milliseconds=1)
                admitStamp = helping.nowIso8601()
                admitExn, admitAtc = ipexAdmit(hab=recipientHab,
                                               message="Thanks for the DAG credential",
                                               grant=storedGrant,
                                               dt=admitStamp)

                admitMsg = bytearray(admitExn.raw)
                admitMsg.extend(admitAtc)
                ims = bytearray(admitMsg)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=issuerInboundKvy)
                assert ims == bytearray()

                storedAdmit, _ = cloneMessage(issuerHby, admitExn.said)
                assert storedAdmit is not None
                assert storedAdmit.ked["x"] == xid

                # The negotiated disclosure plan still requires the child, so a
                # second grant that omits it is refused before Edge evaluation.
                clock.advance(milliseconds=1)
                badGrantExn, badGrantAtc = ipexGrant(hab=issuerHab,
                                                     recp=recipientHab.pre,
                                                     message="Here is the incomplete DAG",
                                                     origin=_proofed(origin, issuedBlinder),
                                                     dt=helping.nowIso8601())
                badGrantMsg = bytearray(badGrantExn.raw)
                badGrantMsg.extend(badGrantAtc)
                Parser(version=Vrsn_2_0).parse(ims=badGrantMsg, kvy=recipientInboundKvy)
                assert badGrantMsg == bytearray()
                assert recipientHby.db.exns.get(keys=(badGrantExn.said,)) is None

                assert [(item["r"], item["m"]) for item in issuerRecorder.items] == [
                    ("/xip/ipex/apply", "Please issue the DAG credential"),
                    ("/exn/ipex/agree", "I agree to the DAG credential"),
                    ("/exn/ipex/admit", "Thanks for the DAG credential"),
                ]
                assert [(item["r"], item["m"]) for item in recipientRecorder.items] == [
                    ("/exn/ipex/offer", "Here is the credential DAG"),
                    ("/exn/ipex/grant", "Here is the registry-backed DAG disclosure"),
                ]
        finally:
            recipientRgy.close()
            issuerRgy.close()


def test_ipex_v2_offer_starts_flow_with_xip_through_kram(fakeHelpingClock):
    """An offer-first IPEX flow starts with an XIP whose SAID is the xid."""
    # Keep the KRAM cache timings local to this test so the window assertions
    # below read directly against the exact policy in force. XIP openers have
    # their own entries because EXN route policies do not apply to XIP messages.
    xipPolicy = [500, 3000, 60000, 240000, 3000, 60000, 240000]
    fallbackPolicy = [1000, 5000, 60000, 300000, 5000, 60000, 300000]
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "xip.R./ipex/apply": xipPolicy,
                "xip.R./ipex/offer": xipPolicy,
                "xip.R./ipex/grant": xipPolicy,
                "~": fallbackPolicy,
            },
        },
    }
    # Hold receiver-side "now" steady so every KRAM timeliness check below uses
    # one fixed clock reference.
    assert helping.nowIso8601() == "2021-01-01T00:00:00.000000+00:00"

    # Unpack the cache timings we assert against:
    # d  = allowed clock drift
    # sl = short-lag timeliness window for single-key / current-est auth
    # xl = total exchange lifetime measured from xdt
    d = xipPolicy[0]

    with openHby(name="ipex-v2-offer-start-kram",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recipient = hby.makeHab(name="recipient")
        rgy = Regery(hby=hby, name="ipex-v2-offer-start-kram", temp=True)
        try:
            # Build a blindable registry and anchor one issued-state update so
            # the later grant can disclose real registry artifacts.
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="blind-kram-offer", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip, framed=True)

            # Issue one credential to the recipient and capture the anchor event
            # that seals the blind update into the sender's KEL.
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=recipient.pre)
            schema = acdc.sad["s"]["$id"]
            issuedBlinder, issued = registrar.issue(registry, acdc=acdc, state="issued")
            _anchor(hab, registry, issued, framed=False)

            # After the anchors, rotate so the transferable IPEX messages below
            # sign against a fresh establishment event KRAM can verify.
            hab.rotate(framed=True,
                       version=Vrsn_2_0,
                       kind=hab.kever.serder.kind,
                       gvrsn=Vrsn_2_0)

            # Wire the real IPEX exchanger so accepted messages are both KRAM-
            # authenticated and dispatched through the usual handler path.
            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)

            with openCF(name="ipex-v2-offer-kram", base="test", temp=True) as cf:
                cf.put(kramConfig)
                kvy = Kevery(db=hby.db,
                             lax=False,
                             local=False,
                             kramer=Kramer(db=hby.db, cf=cf),
                             exc=exc)

                # Freeze one receiver-side "now" and pick message datetimes that
                # all stay inside the accepted timeliness window.
                receiveDt = helping.fromIso8601(helping.nowIso8601())
                receiveMs = receiveDt.timestamp() * 1000
                offerStamp = helping.toIso8601(receiveDt - timedelta(milliseconds=2000))
                agreeStamp = helping.toIso8601(receiveDt)
                grantStamp = helping.toIso8601(receiveDt + timedelta(milliseconds=500))
                admitStamp = helping.toIso8601(receiveDt + timedelta(milliseconds=d))

                # Start a real two-party offer-first flow. The issuer opens the
                # thread with the offer, the recipient agrees, the issuer grants,
                # and the recipient admits receipt.
                offerExn, offerAtc = ipexOffer(hab=hab,
                                               message="Offer starts the blind credential flow",
                                               origin=acdc,
                                               recp=recipient.pre,
                                               modifiers=dict(dp=[[[schema, "/", [""]]]]),
                                               dt=offerStamp)
                agreeExn, agreeAtc = ipexAgree(hab=recipient,
                                               message="I agree to the offer-first credential",
                                               offer=offerExn,
                                               dt=agreeStamp)
                grantExn, grantAtc = ipexGrant(hab=hab,
                                               recp=recipient.pre,
                                               message="Here is the offer-first blind registry disclosure",
                                               origin=_proofed(acdc, issuedBlinder),
                                               agree=agreeExn,
                                               dt=grantStamp)
                for exn, atc in ((offerExn, offerAtc), (agreeExn, agreeAtc),
                                 (grantExn, grantAtc)):
                    Parser(version=Vrsn_2_0).parse(ims=bytearray(exn.raw) + atc, kvy=kvy)
                admitExn, admitAtc = ipexAdmit(hab=recipient,
                                               message="Thanks for the offer-first blind credential",
                                               grant=grantExn,
                                               dt=admitStamp)
                Parser(version=Vrsn_2_0).parse(ims=bytearray(admitExn.raw) + admitAtc, kvy=kvy)

                # Offer-first means the offer is the XIP whose SAID identifies
                # the transaction carried by every subsequent EXN.
                assert offerExn.ilk == Ilks.xip
                xid = offerExn.said
                assert "x" not in offerExn.ked
                assert "p" not in offerExn.ked
                assert all(exn.ilk == Ilks.exn
                           for exn in (agreeExn, grantExn, admitExn))

                # Every accepted exn in the chain should keep the same xid and
                # land inside both the timeliness and exchange-lifetime windows.
                for exn, stamp in ((offerExn, offerStamp), (agreeExn, agreeStamp),
                                   (grantExn, grantStamp), (admitExn, admitStamp)):
                    # Once KRAM accepts the message, the IPEX exchanger should
                    # persist the exn body and preserve the exchange id.
                    stored = hby.db.exns.get(keys=(exn.said,))
                    assert stored is not None
                    storedXid = (stored.said if stored.ilk == Ilks.xip
                                 else stored.ked["x"])
                    assert storedXid == xid

                    # KRAM should also record one transaction-cache row that keeps
                    # the message's own mdt and the original offer xdt.
                    cache = hby.db.kramTMSC.get(
                        keys=(exn.ked["i"], xid, exn.said))
                    assert cache is not None
                    assert cache.mdt == stamp
                    assert cache.xdt == offerStamp
                    assert hby.db.kramXDT.get(keys=(xid,)).dts == offerStamp

                    policy = xipPolicy if exn.ilk == Ilks.xip else fallbackPolicy
                    d, sl, _, xl, _, _, _ = policy
                    assert cache.d == d
                    assert cache.xl == xl

                    mdtMs = helping.fromIso8601(cache.mdt).timestamp() * 1000
                    xdtMs = helping.fromIso8601(cache.xdt).timestamp() * 1000
                    # Each accepted exn must satisfy both KRAM checks:
                    # 1. message time is timely relative to receiver now
                    # 2. message time still lies within the exchange lifetime
                    assert (receiveMs - d - sl) <= mdtMs <= (receiveMs + d)
                    assert xdtMs <= mdtMs <= (xdtMs + xl)

                # Re-serialize the stored grant and confirm the exact nested ACDC
                # survives the KRAM + exchanger path.
                grantMsg = serializeMessage(hby, grantExn.said, framed=True)
                grantIms = bytearray(grantMsg)
                grantResults = Parser(version=Vrsn_2_0).parse(ims=grantIms,
                                                              framed=False,
                                                              processive=False)
                assert grantIms == bytearray()
                assert len(grantResults) == 1
                assert [nest.serder.said for nest in grantResults[0].nests] == [acdc.said]
                assert len(grantResults[0].nests[0].bsqs) == 1
                proof = grantResults[0].nests[0].bsqs[0]
                assert proof[0].qb64 == issuedBlinder.said
                assert proof[1].nonce == issuedBlinder.ue
                assert proof[2].nonce == acdc.said
                assert proof[3].text == "issued"
                unblinder = Blinder.unblind(said=proof[0].qb64,
                                            ue=proof[1].nonce,
                                            acdc=acdc.said,
                                            states=["issued", "revoked"])
                assert unblinder is not None
                assert unblinder.state == "issued"

                # Recorder order proves the whole accepted chain actually reached
                # the IPEX handlers after KRAM let each message through.
                assert [(item["r"], item["m"]) for item in recorder.items] == [
                    ("/xip/ipex/offer", "Offer starts the blind credential flow"),
                    ("/exn/ipex/agree", "I agree to the offer-first credential"),
                    ("/exn/ipex/grant", "Here is the offer-first blind registry disclosure"),
                    ("/exn/ipex/admit", "Thanks for the offer-first blind credential"),
                ]
        finally:
            rgy.close()


def test_ipex_v2_nested_signature_does_not_authenticate_outer_grant(
        fakeHelpingClock):
    """A valid nested signature cannot satisfy outer grant KRAM auth."""
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }

    with openHby(name="ipex-v2-nested-auth", base="test",
                 version=Vrsn_2_0) as hby:
        sender = hby.makeHab(name="sender")
        recipient = hby.makeHab(name="recipient")

        nested = acdcmap(israid=sender.pre,
                         attribute=dict(d="", role="member"),
                         iseaid=recipient.pre)
        nestedTsgs = [(
            sender.kever.prefixer,
            Number(sn=sender.kever.lastEst.s),
            Diger(qb64=sender.kever.lastEst.d),
            sender.sign(ser=nested.raw, indexed=True),
        )]
        nestedMsg = messagize(
            serder=nested,
            tsgs=nestedTsgs,
            framed=False,
            gvrsn=Vrsn_2_0,
        )

        grantExn, _ = ipexGrant(
            hab=sender,
            recp=recipient.pre,
            message="Nested evidence cannot authenticate this grant",
            origin=nestedMsg,
        )
        invalidOuterTsgs = [(
            sender.kever.prefixer,
            Number(sn=sender.kever.lastEst.s),
            Diger(qb64=sender.kever.lastEst.d),
            sender.sign(ser=b"different outer grant", indexed=True),
        )]
        invalidOuterGrant = messagize(
            serder=grantExn,
            tsgs=invalidOuterTsgs,
            nests=[_nest(nestedMsg)],
            framed=False,
            gvrsn=Vrsn_2_0,
        )

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        with openCF(name="ipex-v2-nested-auth-kram", base="test",
                    temp=True) as cf:
            cf.put(kramConfig)
            kvy = Kevery(db=hby.db,
                         lax=False,
                         local=False,
                         kramer=Kramer(db=hby.db, cf=cf),
                         exc=exc)
            ims = bytearray(invalidOuterGrant)
            Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
            assert ims == bytearray()

        assert hby.db.exns.get(keys=(grantExn.said,)) is None
        assert list(hby.db.esigs.getTopItemIter(
            keys=(grantExn.said, ""))) == []
        assert hby.db.enst.get(keys=(grantExn.said,)) == []
        assert hby.db.kramTMSC.get(
            keys=(sender.pre, grantExn.said, grantExn.said)) is None
        assert recorder.items == []


def test_ipex_v2_grant_starts_flow_with_xip_through_kram(fakeHelpingClock):
    """A grant-first IPEX flow starts with an XIP whose SAID is the xid."""

    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }
    assert helping.nowIso8601() == "2021-01-01T00:00:00.000000+00:00"

    # d  = allowed clock drift
    # sl = short-lag timeliness window for single-key / current-est auth
    # xl = total exchange lifetime measured from xdt
    d = kramConfig["kram"]["caches"]["~"][0]
    sl = kramConfig["kram"]["caches"]["~"][1]
    xl = kramConfig["kram"]["caches"]["~"][3]

    with openHby(name="ipex-v2-grant-start-kram",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        recipient = hby.makeHab(name="recipient")
        rgy = Regery(hby=hby, name="ipex-v2-grant-start-kram", temp=True)
        try:
            # Build a blindable registry and anchor one issued-state update
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="blind-kram-grant", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip, framed=True)

            # Issue one credential to the recipient and capture the anchor event
            # that seals the blind update into the sender's KEL.
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=recipient.pre)
            issuedBlinder, issued = registrar.issue(registry, acdc=acdc, state="issued")
            _anchor(hab, registry, issued, framed=False)

            # After the anchors, rotate so the transferable IPEX messages below
            # sign against a fresh establishment event KRAM can verify.
            hab.rotate(framed=True,
                       version=Vrsn_2_0,
                       kind=hab.kever.serder.kind,
                       gvrsn=Vrsn_2_0)

            # Wire the real IPEX exchanger so accepted messages are both KRAM-
            # authenticated and dispatched through the usual handler path.
            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)

            with openCF(name="ipex-v2-grant-kram", base="test", temp=True) as cf:
                cf.put(kramConfig)
                kvy = Kevery(db=hby.db,
                             lax=False,
                             local=False,
                             kramer=Kramer(db=hby.db, cf=cf),
                             exc=exc)

                # Freeze one receiver-side "now" and pick message datetimes that
                # both stay inside the accepted timeliness window.
                receiveDt = helping.fromIso8601(helping.nowIso8601())
                receiveMs = receiveDt.timestamp() * 1000
                grantStamp = helping.toIso8601(receiveDt - timedelta(milliseconds=2000))
                admitStamp = helping.toIso8601(receiveDt)

                # Start a real two-party grant-first flow. The issuer opens the
                # thread with the grant and the recipient answers with admit.
                grantExn, grantAtc = ipexGrant(hab=hab,
                                               recp=recipient.pre,
                                               message="Grant starts the blind credential flow",
                                               origin=_proofed(acdc, issuedBlinder),
                                               dt=grantStamp)
                Parser(version=Vrsn_2_0).parse(ims=bytearray(grantExn.raw) + grantAtc, kvy=kvy)
                admitExn, admitAtc = ipexAdmit(hab=recipient,
                                               message="Thanks for the grant-first blind credential",
                                               grant=grantExn,
                                               dt=admitStamp)
                Parser(version=Vrsn_2_0).parse(ims=bytearray(admitExn.raw) + admitAtc, kvy=kvy)

                # Grant-first means the grant is the XIP whose SAID identifies
                # the transaction carried by the subsequent Admit EXN.
                assert grantExn.ilk == Ilks.xip
                xid = grantExn.said
                assert "x" not in grantExn.ked
                assert "p" not in grantExn.ked
                assert admitExn.ilk == Ilks.exn

                # Every accepted exn in the chain should keep the same xid and
                # land inside both the timeliness and exchange-lifetime windows.
                for exn, stamp in ((grantExn, grantStamp), (admitExn, admitStamp)):
                    # Once KRAM accepts the message, the IPEX exchanger should
                    # persist the exn body and preserve the exchange id.
                    stored = hby.db.exns.get(keys=(exn.said,))
                    assert stored is not None
                    storedXid = (stored.said if stored.ilk == Ilks.xip
                                 else stored.ked["x"])
                    assert storedXid == xid

                    # KRAM should also record one transaction-cache row that keeps
                    # the message's own mdt and the original grant xdt.
                    cache = hby.db.kramTMSC.get(
                        keys=(exn.ked["i"], xid, exn.said))
                    assert cache is not None
                    assert cache.mdt == stamp
                    assert cache.xdt == grantStamp
                    assert hby.db.kramXDT.get(keys=(xid,)).dts == grantStamp

                    mdtMs = helping.fromIso8601(cache.mdt).timestamp() * 1000
                    xdtMs = helping.fromIso8601(cache.xdt).timestamp() * 1000
                    # Each accepted exn must satisfy both KRAM checks:
                    # 1. message time is timely relative to receiver now
                    # 2. message time still lies within the exchange lifetime
                    assert (receiveMs - d - sl) <= mdtMs <= (receiveMs + d)
                    assert xdtMs <= mdtMs <= (xdtMs + xl)

                # Re-serialize the stored grant and confirm the exact nested ACDC
                # survives the KRAM + exchanger path.
                grantMsg = serializeMessage(hby, grantExn.said, framed=True)
                grantIms = bytearray(grantMsg)
                grantResults = Parser(version=Vrsn_2_0).parse(ims=grantIms,
                                                              framed=False,
                                                              processive=False)
                assert grantIms == bytearray()
                assert len(grantResults) == 1
                assert [nest.serder.said for nest in grantResults[0].nests] == [acdc.said]
                assert len(grantResults[0].nests[0].bsqs) == 1
                proof = grantResults[0].nests[0].bsqs[0]
                assert proof[0].qb64 == issuedBlinder.said
                assert proof[1].nonce == issuedBlinder.ue
                assert proof[2].nonce == acdc.said
                assert proof[3].text == "issued"
                unblinder = Blinder.unblind(said=proof[0].qb64,
                                            ue=proof[1].nonce,
                                            acdc=acdc.said,
                                            states=["issued", "revoked"])
                assert unblinder is not None
                assert unblinder.state == "issued"

                # Recorder order proves the whole accepted chain actually reached
                # the IPEX handlers after KRAM let each message through.
                assert [(item["r"], item["m"]) for item in recorder.items] == [
                    ("/xip/ipex/grant", "Grant starts the blind credential flow"),
                    ("/exn/ipex/admit", "Thanks for the grant-first blind credential"),
                ]
        finally:
            rgy.close()


def test_ipex_v2_successive_blind_registry_updates_roundtrip():
    """Grant both successive blind ``bup`` registry updates through full linear V2 IPEX exchanges."""
    with openHby(name="ipex-v2-successive-blind-registry",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="ipex-v2-successive-blind-registry", temp=True)
        try:
            # Create and anchor one real registry before issuing any blind state updates
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="successive-blind", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip, framed=True)

            # Build one ACDC whose rd points at this registry for both successive disclosures
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            schema = acdc.sad["s"]["$id"]

            # Commit an issued blind update first and anchor it before any later lifecycle state exists
            issuedBlinder, issued = registrar.issue(registry, acdc=acdc, state="issued")
            _anchor(hab, registry, issued, framed=False)

            assert rgy.store.seqEvent(registry.regk, 0).said == rip.said
            assert rgy.store.seqEvent(registry.regk, 1).said == issued.said
            assert rgy.store.headEvent(registry.regk).said == issued.said
            assert issued.sad["b"] == issuedBlinder.said

            # Wire one exchanger with the V2 IPEX handlers, then disclose the issued update first
            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)

            # First disclose the issued-state credential through one full linear IPEX exchange
            issuedApplyExn, issuedApplyAtc = ipexApply(hab=hab,
                                                       recp=hab.pre,
                                                       message="Please issue the issued blind credential",
                                                       attrs=None,
                                                       modifiers=dict(dp=[[[schema, "/", [""]]]]))
            issuedOfferExn, issuedOfferAtc = ipexOffer(hab=hab,
                                                       message="Here is the issued blind credential",
                                                       origin=acdc,
                                                       apply=issuedApplyExn)
            issuedAgreeExn, issuedAgreeAtc = ipexAgree(hab=hab,
                                                       message="I agree to the issued blind credential",
                                                       offer=issuedOfferExn)
            issuedGrantExn, issuedGrantAtc = ipexGrant(hab=hab,
                                                       recp=hab.pre,
                                                       message="Here is the issued blind registry disclosure",
                                                       origin=_proofed(acdc, issuedBlinder),
                                                       agree=issuedAgreeExn)
            for exn, atc in ((issuedApplyExn, issuedApplyAtc),
                             (issuedOfferExn, issuedOfferAtc),
                             (issuedAgreeExn, issuedAgreeAtc),
                             (issuedGrantExn, issuedGrantAtc)):
                ims = bytearray(exn.raw)
                ims.extend(atc)
                Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
                assert ims == bytearray()

            issuedAdmitExn, issuedAdmitAtc = ipexAdmit(hab=hab,
                                                       message="Thanks for the issued blind credential",
                                                       grant=issuedGrantExn)
            Parser(version=Vrsn_2_0).parse(ims=bytearray(issuedAdmitExn.raw) + issuedAdmitAtc,
                                            framed=False, exc=exc)
            for serder in (issuedApplyExn, issuedOfferExn, issuedAgreeExn, issuedGrantExn, issuedAdmitExn):
                assert hby.db.exns.get(keys=(serder.said,)) is not None

            issuedStoredGrant = hby.db.exns.get(keys=(issuedGrantExn.said,))
            assert issuedStoredGrant.ked["p"] == issuedAgreeExn.said
            assert issuedStoredGrant.ked["a"]["o"] == [acdc.said]
            assert "iss" not in issuedStoredGrant.ked["a"]
            assert "anc" not in issuedStoredGrant.ked["a"]

            issuedMsg = serializeMessage(hby, issuedGrantExn.said, framed=True)
            issuedIms = bytearray(issuedMsg)
            issuedResults = Parser(version=Vrsn_2_0).parse(ims=issuedIms,
                                                           framed=False,
                                                           processive=False)
            assert issuedIms == bytearray()
            assert len(issuedResults) == 1
            assert [nest.serder.said for nest in issuedResults[0].nests] == [acdc.said]
            assert len(issuedResults[0].nests[0].bsqs) == 1
            proof = issuedResults[0].nests[0].bsqs[0]
            assert proof[0].qb64 == issuedBlinder.said
            assert proof[1].nonce == issuedBlinder.ue
            assert proof[2].nonce == acdc.said
            assert proof[3].text == "issued"
            unblinder = Blinder.unblind(said=proof[0].qb64,
                                        ue=proof[1].nonce,
                                        acdc=acdc.said,
                                        states=["issued", "revoked"])
            assert unblinder is not None
            assert unblinder.state == "issued"

            # Commit a revoked blind update that follows the issued state
            revokedBlinder, revoked = registrar.issue(registry, acdc=acdc, state="revoked")
            _anchor(hab, registry, revoked, framed=False)

            # The accepted TEL should now show the full rip -> bup -> bup lifecycle
            assert rgy.store.seqEvent(registry.regk, 0).said == rip.said
            assert rgy.store.seqEvent(registry.regk, 1).said == issued.said
            assert rgy.store.seqEvent(registry.regk, 2).said == revoked.said
            assert rgy.store.headEvent(registry.regk).said == revoked.said
            assert revoked.sad["p"] == issued.said
            assert revoked.sad["b"] == revokedBlinder.said

            # The later revoked-state disclosure can authenticate but blocks issuance Admit.
            revokedApplyExn, revokedApplyAtc = ipexApply(hab=hab,
                                                         recp=hab.pre,
                                                         message="Please issue the revoked blind credential",
                                                         attrs=dict(flow="revoked"),
                                                         modifiers=dict(dp=[[[schema, "/", [""]]]]))
            revokedOfferExn, revokedOfferAtc = ipexOffer(hab=hab,
                                                         message="Here is the revoked blind credential",
                                                         origin=acdc,
                                                         apply=revokedApplyExn)
            revokedAgreeExn, revokedAgreeAtc = ipexAgree(hab=hab,
                                                         message="I agree to the revoked blind credential",
                                                         offer=revokedOfferExn)
            revokedGrantExn, revokedGrantAtc = ipexGrant(hab=hab,
                                                         recp=hab.pre,
                                                         message="Here is the revoked blind registry disclosure",
                                                         origin=_proofed(acdc, revokedBlinder),
                                                         agree=revokedAgreeExn)
            for exn, atc in ((revokedApplyExn, revokedApplyAtc),
                             (revokedOfferExn, revokedOfferAtc),
                             (revokedAgreeExn, revokedAgreeAtc),
                             (revokedGrantExn, revokedGrantAtc)):
                ims = bytearray(exn.raw)
                ims.extend(atc)
                Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
                assert ims == bytearray()

            for serder in (revokedApplyExn, revokedOfferExn, revokedAgreeExn, revokedGrantExn):
                assert hby.db.exns.get(keys=(serder.said,)) is not None
            with pytest.raises(InvalidCredentialStateError, match="requires issued state"):
                ipexAdmit(hab=hab, message="Cannot admit issuance", grant=revokedGrantExn)

            revokedStoredGrant = hby.db.exns.get(keys=(revokedGrantExn.said,))
            assert revokedStoredGrant.ked["p"] == revokedAgreeExn.said
            assert revokedStoredGrant.ked["a"]["o"] == [acdc.said]
            assert "iss" not in revokedStoredGrant.ked["a"]
            assert "anc" not in revokedStoredGrant.ked["a"]

            revokedMsg = serializeMessage(hby, revokedGrantExn.said, framed=True)
            revokedIms = bytearray(revokedMsg)
            revokedResults = Parser(version=Vrsn_2_0).parse(ims=revokedIms,
                                                             framed=False,
                                                             processive=False)
            assert revokedIms == bytearray()
            assert len(revokedResults) == 1
            assert [nest.serder.said for nest in revokedResults[0].nests] == [acdc.said]
            assert len(revokedResults[0].nests[0].bsqs) == 1
            proof = revokedResults[0].nests[0].bsqs[0]
            assert proof[0].qb64 == revokedBlinder.said
            assert proof[1].nonce == revokedBlinder.ue
            assert proof[2].nonce == acdc.said
            assert proof[3].text == "revoked"
            unblinder = Blinder.unblind(said=proof[0].qb64,
                                        ue=proof[1].nonce,
                                        acdc=acdc.said,
                                        states=["issued", "revoked"])
            assert unblinder is not None
            assert unblinder.state == "revoked"

            # The notifier should reflect both full disclosures in the order they were sent
            assert [(item["r"], item["m"]) for item in recorder.items] == [
                ("/xip/ipex/apply", "Please issue the issued blind credential"),
                ("/exn/ipex/offer", "Here is the issued blind credential"),
                ("/exn/ipex/agree", "I agree to the issued blind credential"),
                ("/exn/ipex/grant", "Here is the issued blind registry disclosure"),
                ("/exn/ipex/admit", "Thanks for the issued blind credential"),
                ("/xip/ipex/apply", "Please issue the revoked blind credential"),
                ("/exn/ipex/offer", "Here is the revoked blind credential"),
                ("/exn/ipex/agree", "I agree to the revoked blind credential"),
                ("/exn/ipex/grant", "Here is the revoked blind registry disclosure"),
            ]
        finally:
            rgy.close()


def test_ipex_v2_finds_attribute_presentation_registry():
    """Only the top-level attribute pair declares a presentation registry."""
    with openHby(name="ipex-v2-presentation-declarations",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuee = hby.makeHab(name="issuee")
        issuerReg = Diger(ser=b"issuer registry").qb64
        presentationReg = Diger(ser=b"presentation registry").qb64

        # Model the canonical expanded attribute declaration for one Issuee.
        attribute = SimpleNamespace(
            sad=dict(rd=issuerReg,
                     a=dict(i=issuee.pre, rd=presentationReg),
                     A=Diger(ser=b"hidden aggregate").qb64))

        # Aggregate registries have application-specific semantics and do not
        # become presentation requirements merely from an i/rd pair.
        aggregate = SimpleNamespace(
            sad=dict(rd=issuerReg,
                     A=["", dict(i=issuee.pre, rd=presentationReg)]))
        selectiveAggregate = SimpleNamespace(
            sad=dict(rd=issuerReg,
                     A=[Diger(ser=b"aggregate").qb64,
                        dict(i=issuee.pre, rd=presentationReg),
                        Diger(ser=b"hidden aggregate element").qb64]))

        # Model missing issuer context and compact or partial disclosures.
        hiddenIssuer = SimpleNamespace(
            sad=dict(a=dict(i=issuee.pre, rd=presentationReg)))
        compactAttribute = SimpleNamespace(
            sad=dict(rd=issuerReg, a=Diger(ser=b"attribute section").qb64))
        compactAggregate = SimpleNamespace(
            sad=dict(rd=issuerReg, A=Diger(ser=b"aggregate section").qb64))
        partialAggregate = SimpleNamespace(
            sad=dict(rd=issuerReg,
                     A=[Diger(ser=b"aggregate").qb64,
                        Diger(ser=b"aggregate element").qb64]))

        # The attribute pair selects the registry. Aggregate disclosure state
        # cannot add, remove, or hide that presentation requirement.
        expected = [(issuee.pre, presentationReg)]
        assert IpexHandler._presentationRegistries(attribute) == expected
        assert IpexHandler._presentationRegistries(aggregate) == []
        assert IpexHandler._presentationRegistries(selectiveAggregate) == []
        assert IpexHandler._presentationRegistries(hiddenIssuer) is None
        assert IpexHandler._presentationRegistries(compactAttribute) is None
        assert IpexHandler._presentationRegistries(compactAggregate) == []
        assert IpexHandler._presentationRegistries(partialAggregate) == []


def test_ipex_v2_presentation_registry_binds_proxy_grant():
    """A proxy signature or KEL anchor and Issuee TEL authenticate the Grant."""
    with openHby(name="ipex-v2-presentation-registry",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        issuee = hby.makeHab(name="issuee")
        proxy = hby.makeHab(name="proxy")
        recipient = hby.makeHab(name="recipient")
        rgy = Regery(hby=hby, name="ipex-v2-presentation-registry", temp=True)
        try:
            registrar = Registrar(rgy=rgy)

            # The credential's top-level rd authenticates issuance by the issuer.
            issuerRegistry = registrar.makeRegistry(name="issuer-registry",
                                                     prefix=issuer.pre)
            _anchor(issuer, issuerRegistry, rgy.store.event(issuerRegistry.regk))

            # The attribute-level rd is a separate registry controlled by issuee.
            presentationRegistry = registrar.makeRegistry(
                name="presentation-registry", prefix=issuee.pre)
            _anchor(issuee, presentationRegistry,
                    rgy.store.event(presentationRegistry.regk))

            acdc = acdcmap(
                israid=issuer.pre,
                regid=issuerRegistry.regk,
                attribute=dict(d="", rd=presentationRegistry.regk,
                               entitlement="member"),
                iseaid=issuee.pre,
            )
            issuerProof, issued = registrar.issue(issuerRegistry, acdc=acdc)
            _anchor(issuer, issuerRegistry, issued)

            # Build the grant first because the presentation TEL binds its SAID.
            grantExn, _ = ipexGrant(
                hab=proxy,
                recp=recipient.pre,
                message="Proxy presents issuee entitlement",
                origin=acdc,
                ax=[True],
                anchorers=[],
            )
            presentationProof, presented = registrar.present(
                presentationRegistry, grant=grantExn)
            presentedAnchor = _anchor(issuee, presentationRegistry, presented)

            # A trailing vacuous update preserves the latest non-vacuous binding
            # and therefore requires its own proof alongside the presentation.
            vacuousProof, vacuous = registrar.vacate(presentationRegistry)
            _anchor(issuee, presentationRegistry, vacuous)

            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)
            kvy = Kevery(db=hby.db, lax=False, local=False, exc=exc)

            # The proxy signs the Grant as its sender.
            senderTsg = (proxy.kever.prefixer,
                         Number(sn=proxy.kever.lastEst.s),
                         Diger(qb64=proxy.kever.lastEst.d),
                         proxy.sign(ser=grantExn.raw, indexed=True))
            issueeTsg = (issuee.kever.prefixer,
                         Number(sn=issuee.kever.lastEst.s),
                         Diger(qb64=issuee.kever.lastEst.d),
                         issuee.sign(ser=grantExn.raw, indexed=True))

            # Omitting the trailing vacuous disclosure cannot establish that
            # the earlier presentation remains the registry's effective state.
            incompleteNode = _proofed(acdc, issuerProof, presentationProof)
            incomplete = messagize(grantExn,
                                   tsgs=[senderTsg, issueeTsg],
                                   nests=[_nest(incompleteNode)],
                                   framed=False,
                                   gvrsn=Vrsn_2_0)
            ims = bytearray(incomplete)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grantExn.said,)) is None

            unreferencedNode = _proofed(
                acdc, issuerProof, presentationProof, vacuousProof)
            node = _proofed(
                acdc,
                issuerProof,
                presentationProof,
                vacuousProof,
                anchors=[(issuee, presentedAnchor)],
            )

            complete = messagize(grantExn,
                                 tsgs=[senderTsg],
                                 nests=[_nest(node)],
                                 framed=False,
                                 gvrsn=Vrsn_2_0)

            directAnchor = proxy.interact(
                data=[dict(d=grantExn.said)],
                kind=proxy.kever.serder.kind,
                version=proxy.kever.serder.pvrsn,
                gvrsn=Vrsn_2_0,
            )
            directAnchor = _serder(directAnchor)

            # A direct sender anchor can authenticate the outer Grant while the
            # Issuee's presentation registry supplies its separate fresh proof.
            anchorOnly = messagize(
                grantExn,
                bonds=[SealEvent(i=proxy.pre,
                                 s=directAnchor.snh,
                                 d=directAnchor.said)],
                nests=[_nest(node)],
                framed=False,
                gvrsn=Vrsn_2_0,
            )

            # Complete TEL evidence still fails closed without KRAM acceptance.
            ims = bytearray(complete)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grantExn.said,)) is None

            # Direct Exchanger dispatch has no KRAM decision unless the test
            # supplies it; presentation timing must not fail open in that case.
            stamp = grantExn.ked["dt"]
            xid = grantExn.said
            hby.db.kramTMSC.pin(
                keys=(grantExn.pre, xid, grantExn.said),
                val=TxnMsgCacheRecord(mdt=stamp,
                                      xdt=stamp,
                                      rdt=helping.nowIso8601(),
                                      d=1000,
                                      ml=5000),
            )

            # KRAM context does not excuse an incomplete historical TEL chain.
            ims = bytearray(incomplete)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grantExn.said,)) is None

            # A TEL timestamp and a currently visible KEL anchor do not prove
            # that the anchor existed when KRAM accepted this Grant.
            unreferenced = messagize(grantExn,
                                     tsgs=[senderTsg, issueeTsg],
                                     nests=[_nest(unreferencedNode)],
                                     framed=False,
                                     gvrsn=Vrsn_2_0)
            ims = bytearray(unreferenced)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grantExn.said,)) is None

            # KRAM accepts either sender authentication factor before IPEX
            # validates the Issuee's presentation registry.
            ims = bytearray(anchorOnly)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, kvy=kvy)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grantExn.said,)) is not None
            assert len(hby.db.ests.get(keys=(grantExn.said, proxy.pre))) == 1

            # The proxy signature authenticates the sender while the timely
            # Issuee TEL supplies Bob's fresh proof without multiple endorsement.
            ims = bytearray(complete)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grantExn.said,)) is not None
            assert len(hby.db.ests.get(keys=(grantExn.said, proxy.pre))) == 1
            assert hby.db.ests.get(keys=(grantExn.said, issuee.pre)) == []
            assert len(list(hby.db.esigs.getTopItemIter(
                keys=(grantExn.said, proxy.pre, "")))) == 1
            assert list(hby.db.esigs.getTopItemIter(
                keys=(grantExn.said, issuee.pre, ""))) == []
            storedNests = hby.db.enst.get(keys=(grantExn.said,))
            parsed = Parser(version=Vrsn_2_0).parse(
                ims=bytearray(storedNests[0].encode("utf-8")
                              if isinstance(storedNests[0], str)
                              else storedNests[0]),
                framed=True,
                processive=False)
            assert len(parsed[0].bsqs) == 3
            assert len(parsed[0].ssts) == 1
            sourcePrefix, sourceNumber, sourceDiger = parsed[0].ssts[0]
            presentedAnchorSerder = _serder(presentedAnchor)
            assert sourcePrefix.qb64 == issuee.pre
            assert sourceNumber.sn == presentedAnchorSerder.sn
            assert sourceDiger.qb64 == presentedAnchorSerder.said

            # The disclosed Issuee registry makes its proof mandatory for this
            # proxy presentation; omitting it must not disable the check.
            missingExn, missingAtc = ipexGrant(
                hab=proxy,
                recp=recipient.pre,
                message="Proxy-only presentation",
                origin=_proofed(acdc, issuerProof),
            )
            stamp = missingExn.ked["dt"]
            missingXid = missingExn.said
            hby.db.kramTMSC.pin(
                keys=(missingExn.pre, missingXid, missingExn.said),
                val=TxnMsgCacheRecord(mdt=stamp,
                                      xdt=stamp,
                                      rdt=helping.nowIso8601(),
                                      d=1000,
                                      ml=5000),
            )
            ims = bytearray(missingExn.raw)
            ims.extend(missingAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(missingExn.said,)) is None

            # The same declaration is inactive while the Issuer grants the
            # credential to its Issuee. Additional Issuee authentication does
            # not turn the original issuance into a presentation.
            issuanceExn, issuanceAtc = ipexGrant(
                hab=issuer,
                recp=issuee.pre,
                message="Issue credential to its Issuee",
                origin=_proofed(acdc, issuerProof),
                endorsers=[issuee],
            )
            ims = bytearray(issuanceExn.raw)
            ims.extend(issuanceAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(issuanceExn.said,)) is not None

            # When the Issuer discloses the credential to someone other than
            # its Issuee, it is a presentation and the declaration applies.
            issuerPresentationExn, issuerPresentationAtc = ipexGrant(
                hab=issuer,
                recp=recipient.pre,
                message="Issuer presents credential to a third party",
                origin=_proofed(acdc, issuerProof),
            )
            stamp = issuerPresentationExn.ked["dt"]
            presentationXid = issuerPresentationExn.said
            hby.db.kramTMSC.pin(
                keys=(issuerPresentationExn.pre,
                      presentationXid,
                      issuerPresentationExn.said),
                val=TxnMsgCacheRecord(mdt=stamp,
                                      xdt=stamp,
                                      rdt=helping.nowIso8601(),
                                      d=1000,
                                      ml=5000),
            )
            ims = bytearray(issuerPresentationExn.raw)
            ims.extend(issuerPresentationAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(issuerPresentationExn.said,)) is None

            # In contrast, the registry is mandatory when the Issuee itself is
            # the Grant sender and therefore acts as the Presentor.
            holderExn, holderAtc = ipexGrant(
                hab=issuee,
                recp=recipient.pre,
                message="Issuee presents its credential",
                origin=_proofed(acdc, issuerProof),
            )
            ims = bytearray(holderExn.raw)
            ims.extend(holderAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(holderExn.said,)) is None

            # A compact attribute commits to the same ACDC but hides whether
            # the issuer mandated this presentation registry. It cannot be
            # used to downgrade the expanded credential's requirement.
            compact = acdcmap(
                israid=issuer.pre,
                regid=issuerRegistry.regk,
                attribute=dict(d="", rd=presentationRegistry.regk,
                               entitlement="member"),
                iseaid=issuee.pre,
                compactify=True,
            )
            assert compact.said == acdc.said
            assert isinstance(compact.sad["a"], str)
            compactExn, compactAtc = ipexGrant(
                hab=proxy,
                recp=recipient.pre,
                message="Compacted policy must not disappear",
                origin=_proofed(compact, issuerProof),
            )
            ims = bytearray(compactExn.raw)
            ims.extend(compactAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(compactExn.said,)) is None

            # A later presentation in the same issuee registry must not replace
            # the independently anchored proof for this already accepted grant.
            laterGrant = Diger(ser=b"later presentation grant").qb64
            laterProof, laterPresented = registrar.present(
                presentationRegistry, grant=laterGrant)
            _anchor(issuee, presentationRegistry, laterPresented)

            handler = exc.routes["/ipex/grant"]
            earlierRecord = handler._vetRegistry(
                regk=presentationRegistry.regk,
                proofs=[presentationProof, vacuousProof],
                target=grantExn.said,
                controller=issuee.pre,
                cutoff=hby.db.kramTMSC.get(
                    keys=(grantExn.pre, xid, grantExn.said)).rdt,
            )
            assert earlierRecord.acdc == grantExn.said

            laterRecord = handler._vetRegistry(
                regk=presentationRegistry.regk,
                proofs=[laterProof],
                target=laterGrant,
                controller=issuee.pre,
                cutoff=helping.nowIso8601(),
            )
            assert laterRecord.acdc == laterGrant
        finally:
            rgy.close()


def test_ipex_v2_rejects_substituted_presentation_registry():
    """A valid registry cannot replace the registry declared by the issuer."""
    with openHby(name="ipex-v2-substituted-presentation-registry",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuee = hby.makeHab(name="issuee")
        rgy = Regery(hby=hby,
                     name="ipex-v2-substituted-presentation-registry",
                     temp=True)
        try:
            registrar = Registrar(rgy=rgy)

            # Create and anchor a genuine registry controlled by the Issuee.
            actualRegistry = registrar.makeRegistry(
                name="actual-presentation-registry", prefix=issuee.pre)
            rip = rgy.store.event(actualRegistry.regk)
            _anchor(issuee, actualRegistry, rip)

            # Bind the genuine registry to the exact Grant under verification.
            grant = Diger(ser=b"presentation grant").qb64
            proof, presented = registrar.present(actualRegistry, grant=grant)
            _anchor(issuee, actualRegistry, presented)

            # Simulate foreign evidence indexed under the issuer-declared key.
            declaredRegk = Diger(ser=b"declared presentation registry").qb64
            rgy.store.accept(declaredRegk, 0, rip)
            rgy.store.accept(declaredRegk, 1, presented)

            # Vet the substituted chain through the production registry path.
            handler = IpexHandler(resource="/ipex/grant",
                                  hby=hby,
                                  notifier=Recorder(),
                                  rgy=rgy)

            # Confirm the evidence verifies under its genuine registry key.
            actualRecord = handler._vetRegistry(regk=actualRegistry.regk,
                                                proofs=[proof],
                                                target=grant,
                                                controller=issuee.pre)
            assert actualRecord.regid == actualRegistry.regk

            # Request the same evidence through the substituted registry key.
            record = handler._vetRegistry(regk=declaredRegk,
                                          proofs=[proof],
                                          target=grant,
                                          controller=issuee.pre)

            # Reject Registry B even though its chain and binding are valid.
            assert record is None
        finally:
            rgy.close()


def test_ipex_v2_issuance_exempts_linked_recipient_registry():
    """Linked credentials targeted to the issuance recipient need no presentation proof."""
    with openHby(name="ipex-v2-recipient-registry-exemption",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        issuee = hby.makeHab(name="issuee")
        issuerRegistry = Diger(ser=b"issuer registry").qb64
        presentationRegistry = Diger(ser=b"presentation registry").qb64

        child = acdcmap(
            israid=issuer.pre,
            regid=issuerRegistry,
            attribute=dict(d="", rd=presentationRegistry,
                           entitlement="child"),
            iseaid=issuee.pre,
        )
        origin = acdcmap(
            israid=issuer.pre,
            regid=issuerRegistry,
            attribute=dict(d="", rd=presentationRegistry,
                           entitlement="origin"),
            edge=_edge("child", child),
            iseaid=issuee.pre,
        )
        grant = SimpleNamespace(
            pre=issuer.pre,
            ilk=Ilks.xip,
            said=Diger(ser=b"issuance grant").qb64,
            ked=dict(ri=issuee.pre),
        )
        nodes = {
            origin.said: dict(serder=origin),
            child.said: dict(serder=child),
        }
        handler = IpexHandler(resource="/ipex/grant",
                              hby=hby,
                              notifier=Recorder())

        assert handler._verifyPresentationAuthGraph(
            serder=grant,
            nodes=nodes,
            order=[origin.said, child.said],
            grantors={issuer.pre, issuee.pre},
        ) == set()


def test_ipex_v2_verifies_presentation_registries_for_different_grantors():
    """Every participating Grantor's presentation registry binds the grant."""
    with openHby(name="ipex-v2-multiple-presentation-registries",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        originIssuee = hby.makeHab(name="origin-issuee")
        childIssuee = hby.makeHab(name="child-issuee")
        proxy = hby.makeHab(name="proxy")
        recipient = hby.makeHab(name="recipient")
        rgy = Regery(hby=hby,
                     name="ipex-v2-multiple-presentation-registries",
                     temp=True)
        try:
            registrar = Registrar(rgy=rgy)

            # Give each DAG node its own issuer and presentation registry.
            originIssuerRegistry = registrar.makeRegistry(
                name="origin-issuer-registry", prefix=issuer.pre)
            _anchor(issuer, originIssuerRegistry,
                    rgy.store.event(originIssuerRegistry.regk))
            childIssuerRegistry = registrar.makeRegistry(
                name="child-issuer-registry", prefix=issuer.pre)
            _anchor(issuer, childIssuerRegistry,
                    rgy.store.event(childIssuerRegistry.regk))

            originPresentationRegistry = registrar.makeRegistry(
                name="origin-presentation-registry", prefix=originIssuee.pre)
            _anchor(originIssuee, originPresentationRegistry,
                    rgy.store.event(originPresentationRegistry.regk))
            childPresentationRegistry = registrar.makeRegistry(
                name="child-presentation-registry", prefix=childIssuee.pre)
            _anchor(childIssuee, childPresentationRegistry,
                    rgy.store.event(childPresentationRegistry.regk))

            # Link the origin and child into one two-node disclosure DAG. The edge
            # is explicitly NI2I: the child's issuee is not the origin's issuer, so
            # the default I2I the spec appends to a bare edge would refuse it, and
            # what is under test here is the presentation registries.
            child = acdcmap(
                israid=issuer.pre,
                regid=childIssuerRegistry.regk,
                attribute=dict(d="",
                               rd=childPresentationRegistry.regk,
                               entitlement="child"),
                iseaid=childIssuee.pre,
            )
            origin = acdcmap(
                israid=issuer.pre,
                regid=originIssuerRegistry.regk,
                attribute=dict(d="",
                               rd=originPresentationRegistry.regk,
                               entitlement="origin"),
                edge=_edge("child", child, op="NI2I"),
                iseaid=originIssuee.pre,
            )

            # Issue and anchor both nodes in their independent issuer registries.
            originIssuerProof, originIssued = registrar.issue(
                originIssuerRegistry, acdc=origin)
            _anchor(issuer, originIssuerRegistry, originIssued)
            childIssuerProof, childIssued = registrar.issue(
                childIssuerRegistry, acdc=child)
            _anchor(issuer, childIssuerRegistry, childIssued)

            # Build the immutable grant body before either presentation TEL binds
            # it; replacing nests later does not change the outer grant SAID.
            grantStamp = helping.nowIso8601()
            draftGrant, _ = ipexGrant(
                hab=proxy,
                recp=recipient.pre,
                message="Present both credentials",
                origin=origin,
                artifacts=[child],
                dt=grantStamp,
                modifiers=dict(dp=[[
                    [origin.sad["s"]["$id"], "/", []],
                    [child.sad["s"]["$id"], "/e/child/_/", []],
                ]]),
            )
            originPresentationProof, originPresented = registrar.present(
                originPresentationRegistry, grant=draftGrant)
            originPresentedAnchor = _anchor(
                originIssuee, originPresentationRegistry, originPresented)
            childPresentationProof, childPresented = registrar.present(
                childPresentationRegistry, grant=draftGrant)
            childPresentedAnchor = _anchor(
                childIssuee, childPresentationRegistry, childPresented)

            # Attach the matching issuer and presentation proof to each node.
            proofedOrigin = _proofed(origin,
                                     originIssuerProof,
                                     originPresentationProof,
                                     anchors=[(originIssuee,
                                               originPresentedAnchor)])
            proofedChild = _proofed(child,
                                    childIssuerProof,
                                    childPresentationProof,
                                    anchors=[(childIssuee,
                                              childPresentedAnchor)])
            grantExn = draftGrant
            stamp = grantExn.ked["dt"]
            xid = grantExn.said
            hby.db.kramTMSC.pin(
                keys=(grantExn.pre, xid, grantExn.said),
                val=TxnMsgCacheRecord(mdt=stamp,
                                      xdt=stamp,
                                      rdt=helping.nowIso8601(),
                                      d=1000,
                                      ml=5000),
            )

            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)
            senderTsg = (proxy.kever.prefixer,
                         Number(sn=proxy.kever.lastEst.s),
                         Diger(qb64=proxy.kever.lastEst.d),
                         proxy.sign(ser=grantExn.raw, indexed=True))
            childTsg = (childIssuee.kever.prefixer,
                        Number(sn=childIssuee.kever.lastEst.s),
                        Diger(qb64=childIssuee.kever.lastEst.d),
                        childIssuee.sign(ser=grantExn.raw, indexed=True))

            # A declaration belonging to a disclosed but non-participating
            # Issuee does not require that Issuee's registry proof.
            handler = exc.routes["/ipex/grant"]
            originNest = Parser(version=Vrsn_2_0).parse(
                ims=_nest(proofedOrigin), framed=True, processive=False)[0]
            childNest = Parser(version=Vrsn_2_0).parse(
                ims=_nest(_proofed(child, childIssuerProof)),
                framed=True,
                processive=False,
            )[0]
            assert handler._verifyPresentationAuthGraph(
                serder=grantExn,
                nodes={origin.said: originNest, child.said: childNest},
                order=[origin.said, child.said],
                grantors={proxy.pre, originIssuee.pre},
            ) == {originIssuee.pre}

            # One valid presentation registry cannot replace the child's proof.
            incompleteChild = _proofed(child, childIssuerProof)
            ims = messagize(
                grantExn,
                tsgs=[senderTsg, childTsg],
                nests=[_nest(proofedOrigin), _nest(incompleteChild)],
                framed=False,
                gvrsn=Vrsn_2_0,
            )
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grantExn.said,)) is None

            # The origin Issuee is the principal presenter, while the child's
            # endorsement makes it another Grantor. Both registries are required.
            ims = messagize(
                grantExn,
                tsgs=[senderTsg, childTsg],
                nests=[_nest(proofedOrigin), _nest(proofedChild)],
                framed=False,
                gvrsn=Vrsn_2_0,
            )
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(grantExn.said,)) is not None
            assert list(hby.db.esigs.getTopItemIter(
                keys=(grantExn.said, originIssuee.pre, ""))) == []
            assert len(list(hby.db.esigs.getTopItemIter(
                keys=(grantExn.said, childIssuee.pre, "")))) == 1
            assert len(recorder.items) == 1
            assert recorder.items[0]["r"] == "/xip/ipex/grant"
            assert recorder.items[0]["d"] == grantExn.said
            assert recorder.items[0]["m"] == "Present both credentials"

            # The linked child targets a different Issuee, so issuing the
            # origin directly exempts only the origin declaration.
            issuanceExn, _ = ipexGrant(
                hab=issuer,
                recp=originIssuee.pre,
                message="Issue origin with supporting credential",
                origin=origin,
                artifacts=[child],
                modifiers=dict(dp=[[
                    [origin.sad["s"]["$id"], "/", []],
                    [child.sad["s"]["$id"], "/e/child/_/", []],
                ]]),
            )
            childProof, childPresented = registrar.present(
                childPresentationRegistry, grant=issuanceExn)
            childAnchor = _anchor(
                childIssuee, childPresentationRegistry, childPresented)
            stamp = issuanceExn.ked["dt"]
            issuanceXid = issuanceExn.said
            hby.db.kramTMSC.pin(
                keys=(issuanceExn.pre,
                      issuanceXid,
                      issuanceExn.said),
                val=TxnMsgCacheRecord(mdt=stamp,
                                      xdt=stamp,
                                      rdt=helping.nowIso8601(),
                                      d=1000,
                                      ml=5000),
            )
            issuanceTsg = (issuer.kever.prefixer,
                           Number(sn=issuer.kever.lastEst.s),
                           Diger(qb64=issuer.kever.lastEst.d),
                           issuer.sign(ser=issuanceExn.raw, indexed=True))
            childIssuanceTsg = (
                childIssuee.kever.prefixer,
                Number(sn=childIssuee.kever.lastEst.s),
                Diger(qb64=childIssuee.kever.lastEst.d),
                childIssuee.sign(ser=issuanceExn.raw, indexed=True),
            )

            # The other Issuee explicitly co-grants this issuance, so its
            # declared registry remains mandatory.
            missing = messagize(
                issuanceExn,
                tsgs=[issuanceTsg, childIssuanceTsg],
                nests=[_nest(_proofed(origin, originIssuerProof)),
                       _nest(_proofed(child, childIssuerProof))],
                framed=False,
                gvrsn=Vrsn_2_0,
            )
            Parser(version=Vrsn_2_0).parse(ims=missing,
                                           framed=False,
                                           exc=exc)
            assert missing == bytearray()
            assert hby.db.exns.get(keys=(issuanceExn.said,)) is None

            # The child registry binds this issuance Grant while the origin's
            # own presentation registry remains correctly exempt.
            complete = messagize(
                issuanceExn,
                tsgs=[issuanceTsg, childIssuanceTsg],
                nests=[_nest(_proofed(origin, originIssuerProof)),
                       _nest(_proofed(child,
                                      childIssuerProof,
                                      childProof,
                                      anchors=[(childIssuee, childAnchor)]))],
                framed=False,
                gvrsn=Vrsn_2_0,
            )
            Parser(version=Vrsn_2_0).parse(ims=complete,
                                           framed=False,
                                           exc=exc)
            assert complete == bytearray()
            assert hby.db.exns.get(keys=(issuanceExn.said,)) is not None
        finally:
            rgy.close()


def test_ipex_v2_origin_issuee_seal_satisfies_proxy_grant_ax():
    """A proxy grant may use the origin issuee's direct KEL anchor."""
    with openHby(name="ipex-v2-origin-issuee-anchor",
                 base="test",
                 version=Vrsn_2_0) as hby:
        proxy = hby.makeHab(name="proxy")
        issuee = hby.makeHab(name="issuee")
        recipient = hby.makeHab(name="recipient")
        acdc = acdcmap(israid=proxy.pre,
                       attribute=dict(d="", entitlement="member"),
                       iseaid=issuee.pre)

        recorder = Recorder()
        exc = Exchanger(hby=hby, handlers=[])
        loadHandlers(hby=hby, exc=exc, notifier=recorder)

        # Carry both factors to exercise precedence: IPEX keeps the stronger
        # issuee seal and drops that same AID's redundant signature.
        grantExn, grantAtc = ipexGrant(
            hab=proxy,
            recp=recipient.pre,
            message="Issuee anchors proxy grant",
            origin=_signed(acdc, proxy),
            ax=[True],
            endorsers=[issuee],
            anchorers=[issuee],
        )
        ims = bytearray(grantExn.raw)
        ims.extend(grantAtc)
        Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)

        # The complete grant stream is consumed and persisted.
        assert ims == bytearray()
        assert hby.db.exns.get(keys=(grantExn.said,)) is not None

        # The issuee seal supersedes its redundant signature in durable evidence.
        assert list(hby.db.esigs.getTopItemIter(
            keys=(grantExn.said, issuee.pre, ""))) == []
        assert len(hby.db.ests.get(keys=(grantExn.said, issuee.pre))) == 1

        # The proxy is the sender, but it is not the qualifying anchorer.
        assert hby.db.ests.get(keys=(grantExn.said, proxy.pre)) == []

        # The reverse index makes the grant discoverable by its issuee endorser.
        assert [diger.qb64 for diger in hby.db.eidx.get(keys=(issuee.pre,))] == [
            grantExn.said,
        ]


def test_ipex_v2_sign_endorsers_anchorers_through_kram_three_haberies():
    """Route `_sign` output from a proxy presenter through a remote KRAM."""
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }

    with (openHby(name="ipex-v2-sign-issuer",
                  base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-v2-sign-presenter",
                  base="test",
                  version=Vrsn_2_0) as presenterHby,
          openHby(name="ipex-v2-sign-verifier",
                  base="test",
                  version=Vrsn_2_0) as verifierHby):
        issuer = issuerHby.makeHab(name="issuer")
        presenter = presenterHby.makeHab(name="presenter")
        proxy = presenterHby.makeHab(name="proxy")
        verifier = verifierHby.makeHab(name="verifier")

        # The credential crosses an issuer boundary and names the presenter's
        # principal AID, while the proxy remains absent from the ACDC itself.
        acdc = acdcmap(israid=issuer.pre,
                       attribute=dict(d="", entitlement="member"),
                       iseaid=presenter.pre)

        # Preload the remote key states needed to authenticate the proxy sender,
        # the non-sender presenter, and the otherwise independent ACDC issuer.
        remoteKvy = Kevery(db=verifierHby.db, lax=False, local=False)
        for hab in (issuer, presenter, proxy):
            ims = bytearray(hab.msgOwnEvent(sn=0,
                                            framed=True,
                                            gvrsn=Vrsn_2_0))
            Parser(version=Vrsn_2_0).parse(ims=ims, kvy=remoteKvy)
            assert ims == bytearray()

        # grant() calls _sign() with the presenter in both roles. It emits a
        # presenter TSG and creates a presenter KEL interaction sealing the
        # grant, while the proxy supplies the mandatory sender authentication.
        grantExn, grantAtc = ipexGrant(
            hab=proxy,
            recp=verifier.pre,
            message="Proxy presents principal's entitlement",
            origin=_signed(acdc, issuer),
            ax=[True],
            endorsers=[presenter],
            anchorers=[presenter],
        )

        # The verifier must learn the newly-created anchoring interaction before
        # it can resolve the non-sender SealSourceTriple carried by the grant.
        anchorSn = presenter.kever.sn
        anchorSaid = presenter.kever.serder.said
        anchor = bytearray(presenter.msgOwnEvent(sn=anchorSn,
                                                 framed=True,
                                                 gvrsn=Vrsn_2_0))
        Parser(version=Vrsn_2_0).parse(ims=anchor, kvy=remoteKvy)
        assert anchor == bytearray()

        # Rotate after anchoring but before delivery. The presenter's attached
        # signature is now stale, while its historical source seal remains a
        # perpetually verifiable grant authentication factor.
        rotation = bytearray(presenter.rotate(framed=True,
                                              version=Vrsn_2_0,
                                              gvrsn=Vrsn_2_0))
        Parser(version=Vrsn_2_0).parse(ims=rotation, kvy=remoteKvy)
        assert rotation == bytearray()
        assert anchorSn < verifierHby.db.kevers[presenter.pre].lastEst.s

        recorder = Recorder()
        exc = Exchanger(hby=verifierHby, handlers=[])
        loadHandlers(hby=verifierHby, exc=exc, notifier=recorder)
        with openCF(name="ipex-v2-sign-three-haberies",
                    base="test",
                    temp=True) as cf:
            cf.put(kramConfig)
            kvy = Kevery(db=verifierHby.db,
                         lax=False,
                         local=False,
                         kramer=Kramer(db=verifierHby.db, cf=cf),
                         exc=exc)

            # Deliver the untouched constructor output through KRAM and the
            # verifier-side Exchanger/IPEX handler stack.
            ims = bytearray(grantExn.raw)
            ims.extend(grantAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
            assert ims == bytearray()

        assert verifierHby.db.exns.get(keys=(grantExn.said,)) is not None
        assert recorder.items == [{"r": "/xip/ipex/grant",
                                   "d": grantExn.said,
                                   "m": "Proxy presents principal's entitlement"}]

        # The source triple resolves to the presenter's interaction and that
        # event really seals this grant, satisfying the origin-issuee ax rule.
        seals = verifierHby.db.ests.get(keys=(grantExn.said, presenter.pre))
        assert [(number.sn, diger.qb64) for number, diger in seals] == [
            (anchorSn, anchorSaid),
        ]
        anchorEvent = verifierHby.db.evts.get(
            keys=(presenter.pre, anchorSaid.encode("utf-8")))
        assert any(seal.get("d") == grantExn.said for seal in anchorEvent.seals)

        # _sign emitted both presenter factors. IPEX drops the now-stale
        # signature but keeps the stronger historical seal for durable storage.
        assert list(verifierHby.db.esigs.getTopItemIter(
            keys=(grantExn.said, presenter.pre, ""))) == []
        assert len(list(verifierHby.db.esigs.getTopItemIter(
            keys=(grantExn.said, proxy.pre, "")))) == 1
        assert verifierHby.db.ests.get(keys=(grantExn.said, proxy.pre)) == []
        assert [diger.qb64 for diger in verifierHby.db.eidx.get(
            keys=(presenter.pre,))] == [grantExn.said]

        xid = grantExn.said if grantExn.ilk == Ilks.xip else grantExn.ked["x"]
        cache = verifierHby.db.kramTMSC.get(
            keys=(proxy.pre, xid, grantExn.said))
        assert cache is not None


def test_ipex_v2_full_authentication_flow_across_three_haberies():
    """Exercise issuer, proxy-presenter, and verifier authentication together."""
    kramConfig = {
        "kram": {
            "enabled": True,
            "denials": [],
            "caches": {
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
            },
        },
    }

    with (openHby(name="ipex-v2-full-auth-issuer",
                  base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-v2-full-auth-presenter",
                  base="test",
                  version=Vrsn_2_0) as presenterHby,
          openHby(name="ipex-v2-full-auth-verifier",
                  base="test",
                  version=Vrsn_2_0) as verifierHby):
        issuer = issuerHby.makeHab(name="issuer")
        presenter = presenterHby.makeHab(name="presenter")
        proxy = presenterHby.makeHab(name="proxy")
        verifier = verifierHby.makeHab(name="verifier")

        issuerRgy = Regery(hby=issuerHby,
                           name="ipex-v2-full-auth-issuer",
                           temp=True)
        presenterRgy = Regery(hby=presenterHby,
                              name="ipex-v2-full-auth-presenter",
                              temp=True)
        verifierRgy = Regery(hby=verifierHby,
                             name="ipex-v2-full-auth-verifier",
                             temp=True)
        try:
            issuerRegistrar = Registrar(rgy=issuerRgy)
            issuerRegistry = issuerRegistrar.makeRegistry(
                name="issuer-registry", prefix=issuer.pre)
            issuerRip = issuerRgy.store.event(issuerRegistry.regk)
            issuerRipAnchor = _anchor(issuer,
                                      issuerRegistry,
                                      issuerRip,
                                      framed=True)

            presenterRegistrar = Registrar(rgy=presenterRgy)
            presentationRegistry = presenterRegistrar.makeRegistry(
                name="presentation-registry", prefix=presenter.pre)
            presentationRip = presenterRgy.store.event(
                presentationRegistry.regk)
            presentationRipAnchor = _anchor(presenter,
                                            presentationRegistry,
                                            presentationRip,
                                            framed=True)

            # The issuer registry authenticates the credential. The inner rd
            # independently requires the issuee's presentation registry.
            acdc = acdcmap(
                israid=issuer.pre,
                regid=issuerRegistry.regk,
                attribute=dict(d="",
                               rd=presentationRegistry.regk,
                               entitlement="member"),
                iseaid=presenter.pre,
            )
            issuerProof, issued = issuerRegistrar.issue(issuerRegistry,
                                                         acdc=acdc)
            issuedAnchor = _anchor(issuer,
                                   issuerRegistry,
                                   issued,
                                   framed=True)
            schema = acdc.sad["s"]["$id"]

            presenterRecorder = Recorder()
            presenterExc = Exchanger(hby=presenterHby, handlers=[])
            loadHandlers(hby=presenterHby,
                         exc=presenterExc,
                         notifier=presenterRecorder,
                         rgy=presenterRgy)

            verifierRecorder = Recorder()
            verifierExc = Exchanger(hby=verifierHby, handlers=[])
            loadHandlers(hby=verifierHby,
                         exc=verifierExc,
                         notifier=verifierRecorder,
                         rgy=verifierRgy)

            with (openCF(name="ipex-v2-full-auth-presenter",
                         base="test",
                         temp=True) as presenterCf,
                  openCF(name="ipex-v2-full-auth-verifier",
                         base="test",
                         temp=True) as verifierCf):
                presenterCf.put(kramConfig)
                verifierCf.put(kramConfig)

                # Set up presenter and verifier Kevery with KRAM
                presenterKvy = Kevery(
                    db=presenterHby.db,
                    lax=False,
                    local=False,
                    kramer=Kramer(db=presenterHby.db, cf=presenterCf),
                    exc=presenterExc,
                )
                verifierKvy = Kevery(
                    db=verifierHby.db,
                    lax=False,
                    local=False,
                    kramer=Kramer(db=verifierHby.db, cf=verifierCf),
                    exc=verifierExc,
                )

                # Issuer inception event
                issuerIcp = issuer.msgOwnEvent(sn=0,
                                               framed=True,
                                               gvrsn=Vrsn_2_0)

                # Feed the issuer inception and registry events to both presenter and verifier
                for stream in (issuerIcp, issuerRipAnchor, issuedAnchor):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims,
                                                  kvy=presenterKvy)
                    assert ims == bytearray()
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims,
                                                  kvy=verifierKvy)
                    assert ims == bytearray()

                # Presenter and proxy inception events
                presenterIcp = presenter.msgOwnEvent(sn=0,
                                                     framed=True,
                                                     gvrsn=Vrsn_2_0)
                proxyIcp = proxy.msgOwnEvent(sn=0,
                                             framed=True,
                                             gvrsn=Vrsn_2_0)

                # Feed the presenter and proxy inception and presentation registry to
                # verifier
                for stream in (presenterIcp, presentationRipAnchor, proxyIcp):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims,
                                                  kvy=verifierKvy)
                    assert ims == bytearray()


                # Feed verifier inception to presenter
                verifierIcp = verifier.msgOwnEvent(sn=0,
                                                   framed=True,
                                                   gvrsn=Vrsn_2_0)
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims,
                                              kvy=presenterKvy)
                assert ims == bytearray()

                # Simulate the future observer retrieval layer by preloading the
                # foreign TEL events that each IPEX verifier must independently vet.
                presenterRgy.store.accept(issuerRegistry.regk, 0, issuerRip)
                presenterRgy.store.accept(issuerRegistry.regk, 1, issued)
                verifierRgy.store.accept(issuerRegistry.regk, 0, issuerRip)
                verifierRgy.store.accept(issuerRegistry.regk, 1, issued)
                verifierRgy.store.accept(presentationRegistry.regk, 0, presentationRip)

                # Define a helper to simulate exchange
                def exchangeBetween(exn, atc, senderKvy, receiverKvy):
                    """Process the same exchange once locally and once remotely."""
                    msg = bytearray(exn.raw)
                    msg.extend(atc)
                    ims = bytearray(msg)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=senderKvy)
                    assert ims == bytearray()
                    ims = bytearray(msg)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=receiverKvy)
                    assert ims == bytearray()

                # Create Apply exchange from verifier to proxy
                applyExn, applyAtc = ipexApply(
                    hab=verifier,
                    recp=proxy.pre,
                    message="Please disclose the entitlement",
                    modifiers=dict(dp=[[[schema, "/", [""]]]]),
                    ax=[True],
                )

                # Send that Apply to the presenter Habery
                exchangeBetween(applyExn,
                                applyAtc,
                                verifierKvy,
                                presenterKvy)

                # Retrieve the Apply and assert it was stored
                storedApply, _ = cloneMessage(presenterHby, applyExn.said)
                assert storedApply is not None

                # Build the Offer exchange response from proxy AID
                offerExn, offerAtc = ipexOffer(
                    hab=proxy,
                    message="I can disclose the entitlement",
                    origin=acdc,
                    apply=storedApply,
                    ax=[True],
                )

                # Send that Offer
                exchangeBetween(offerExn,
                                offerAtc,
                                presenterKvy,
                                verifierKvy)

                # Retrieve and Assert the Offer was stored
                storedOffer, _ = cloneMessage(verifierHby, offerExn.said)
                assert storedOffer is not None

                # Build the Agree exchange response
                agreeExn, agreeAtc = ipexAgree(
                    hab=verifier,
                    message="I agree to the disclosure",
                    offer=storedOffer,
                )

                # Retrieve the Agree anchor and feed it to the presenter
                agreeAnchor = verifier.msgOwnEvent(
                    sn=verifier.kever.sn,
                    framed=True,
                    gvrsn=Vrsn_2_0)
                ims = bytearray(agreeAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims,
                                              kvy=presenterKvy)
                assert ims == bytearray()

                # Send the Agree to the presenter and assert it was stored
                exchangeBetween(agreeExn,
                                agreeAtc,
                                verifierKvy,
                                presenterKvy)
                storedAgree, _ = cloneMessage(presenterHby, agreeExn.said)
                assert storedAgree is not None

                # First create the immutable grant body so its SAID can become
                # the target of the presentation-registry update.
                grantStamp = helping.nowIso8601()
                draftGrant, _ = ipexGrant(
                    hab=proxy,
                    recp=verifier.pre,
                    message="Proxy grants the presenter's entitlement",
                    origin=acdc,
                    agree=storedAgree,
                    dt=grantStamp,
                    ax=[True],
                    anchorers=[],
                )

                # Create presentation evidence for the grant
                presentationProof, presented = presenterRegistrar.present(
                    presentationRegistry, grant=draftGrant)

                # Anchor the presentation in the presentation registry
                presentedAnchor = _anchor(presenter,
                                          presentationRegistry,
                                          presented,
                                          framed=True)

                # Create a vacuous update and anchor it to the presentation registry
                vacuousProof, vacuous = presenterRegistrar.vacate(
                    presentationRegistry)
                vacuousAnchor = _anchor(presenter,
                                        presentationRegistry,
                                        vacuous,
                                        framed=True)

                # Recreate the same grant body with all proofs. This
                # final constructor call is the production `_sign` path under
                # test and adds both presenter endorsement factors.
                proofedOrigin = _proofed(acdc,
                                         issuerProof,   # issued proof from issuer registry
                                         presentationProof, # presenter's proof from presentation registry
                                         vacuousProof,
                                         anchors=[(presenter, presentedAnchor)])

                # Build Grant exchange from proxy to verifier with all proofs and anchors
                grantExn, grantAtc = ipexGrant(
                    hab=proxy,
                    recp=verifier.pre,
                    message="Proxy grants the presenter's entitlement",
                    origin=proofedOrigin,
                    agree=storedAgree,
                    dt=grantStamp,
                    ax=[True],
                    endorsers=[presenter],
                    anchorers=[presenter],
                )
                assert grantExn.said == draftGrant.said     # Assert the SAID is unchanged

                # Replicate the two presentation TEL anchors and the final
                # direct grant anchor in their actual presenter-KEL order.
                grantAnchor = presenter.msgOwnEvent(
                    sn=presenter.kever.sn,
                    framed=True,
                    gvrsn=Vrsn_2_0)
                for stream in (presentedAnchor, vacuousAnchor, grantAnchor):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims,
                                                  kvy=verifierKvy)
                    assert ims == bytearray()

                # The Grant may beat the presentation TEL to the verifier even
                # though its KEL source already anchors the missing update.
                # Keep it retryable while an observer catches the local TEL up.
                exchangeBetween(grantExn,
                                grantAtc,
                                presenterKvy,
                                verifierKvy)
                assert verifierHby.db.exns.get(keys=(grantExn.said,)) is None
                assert verifierHby.db.epse.get(keys=(grantExn.said,)) is not None
                assert list(verifierExc.cues)[-1] == dict(
                    kin="proof", said=grantExn.said)

                verifierRgy.store.accept(presentationRegistry.regk, 1, presented)
                verifierRgy.store.accept(presentationRegistry.regk, 2, vacuous)
                verifierExc.processEscrow()

                storedGrant, _ = cloneMessage(verifierHby, grantExn.said)
                assert storedGrant is not None
                assert verifierHby.db.epse.get(keys=(grantExn.said,)) is None

                admitExn, admitAtc = ipexAdmit(
                    hab=verifier,
                    message="I received the entitlement",
                    grant=storedGrant,
                )
                admitAnchor = verifier.msgOwnEvent(
                    sn=verifier.kever.sn,
                    framed=True,
                    gvrsn=Vrsn_2_0)
                ims = bytearray(admitAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims,
                                              kvy=presenterKvy)
                assert ims == bytearray()
                exchangeBetween(admitExn,
                                admitAtc,
                                verifierKvy,
                                presenterKvy)

            expectedMessages = [
                "Please disclose the entitlement",
                "I can disclose the entitlement",
                "I agree to the disclosure",
                "Proxy grants the presenter's entitlement",
                "I received the entitlement",
            ]
            assert [item["m"] for item in presenterRecorder.items] == expectedMessages
            assert [item["m"] for item in verifierRecorder.items] == expectedMessages

            # The verifier retained the sender signature, selected the stronger
            # presenter seal over its signature, and indexed that endorsement.
            assert len(list(verifierHby.db.esigs.getTopItemIter(
                keys=(grantExn.said, proxy.pre, "")))) == 1
            assert list(verifierHby.db.esigs.getTopItemIter(
                keys=(grantExn.said, presenter.pre, ""))) == []
            presenterSeals = verifierHby.db.ests.get(
                keys=(grantExn.said, presenter.pre))
            assert len(presenterSeals) == 1
            assert verifierHby.db.ests.get(
                keys=(grantExn.said, proxy.pre)) == []
            assert [diger.qb64 for diger in verifierHby.db.eidx.get(
                keys=(presenter.pre,))] == [grantExn.said]

            # The persisted ACDC nest contains issuer, presentation, and
            # trailing-vacuous disclosures selected by their distinct BLIDs.
            storedNests = verifierHby.db.enst.get(keys=(grantExn.said,))
            parsed = Parser(version=Vrsn_2_0).parse(
                ims=bytearray(storedNests[0].encode("utf-8")
                              if isinstance(storedNests[0], str)
                              else storedNests[0]),
                framed=True,
                processive=False)
            assert len(parsed[0].bsqs) == 3
            assert {proof[0].qb64 for proof in parsed[0].bsqs} == {
                issuerProof.said,
                presentationProof.said,
                vacuousProof.said,
            }
            xid = (grantExn.said if grantExn.ilk == Ilks.xip
                   else grantExn.ked["x"])
            assert verifierHby.db.kramTMSC.get(
                keys=(proxy.pre, xid, grantExn.said)) is not None
        finally:
            issuerRgy.close()
            presenterRgy.close()
            verifierRgy.close()


def test_ipex_v2_reduces_far_node_status_inside_the_edge_operator():
    """A far node's own verdict is a member of the reduction, not a separate sweep.

    ``verify()`` ran two flat passes over the same breadth-first walk order.
    ``_verifyGraphSemantics`` reduced the edge Operators correctly, and then
    ``_verifyIssuerAuthGraph`` visited every walked node **with no knowledge of which
    Operator reached it**, refusing or escrowing the whole grant on account of any
    node whose issuer-auth proof did not vet. So a grant carrying ``OR(a -> X, b ->
    Y)`` was escrowed and queried on Y's account even though the reduction had
    already concluded the group was satisfied without Y -- and was refused outright
    if Y's proof was permanently bad, although the Issuer wrote Y as optional.

    The two passes are one recursive evaluation now. A node's verdict is its own
    issuer-auth conjoined with its reduced Edge Section, a leaf's verdict is its
    Operator relation and pins conjoined with the far node's verdict, and the origin
    is where the answer is read. That makes the far-node axis a member of the
    reduction instead of a sweep beside it, which is the only way an m-ary Operator
    aggregates what the ACDC specification says it aggregates.

    A far node's status here is whether its issuer-auth proof authenticates. What its
    registry says about it -- issued, revoked, or a state keripy has no word for --
    is recorded in ``Baser.exrs`` and never judged, because which states make an
    ACDC acceptable is the EGF's rule rather than the protocol's.
    """
    with (openHby(name="ipex-v2-status-axis-issuer",
                  base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-v2-status-axis-recipient",
                  base="test",
                  version=Vrsn_2_0) as recipientHby):
        issuerHab = issuerHby.makeHab(name="issuer")
        recipientHab = recipientHby.makeHab(name="recipient")
        issuerRgy = Regery(hby=issuerHby, name="ipex-v2-status-axis-issuer", temp=True)
        recipientRgy = Regery(hby=recipientHby, name="ipex-v2-status-axis-recipient",
                              temp=True)
        try:
            registrar = Registrar(rgy=issuerRgy)
            kvy = Kevery(db=recipientHby.db, lax=False, local=False)
            Parser(version=Vrsn_2_0).parse(
                ims=bytearray(issuerHab.msgOwnEvent(sn=0, framed=True,
                                                    gvrsn=Vrsn_2_0)),
                kvy=kvy)

            def makeRegistry(name):
                """Create an anchored registry and replicate its KEL anchor."""
                registry = registrar.makeRegistry(name=name, prefix=issuerHab.pre)
                rip = issuerRgy.store.event(registry.regk)
                Parser(version=Vrsn_2_0).parse(
                    ims=bytearray(_anchor(issuerHab, registry, rip, framed=True)),
                    kvy=kvy)
                return registry, rip

            issuedNodes = {}  # SAID to ACDC, for deriving disclosure plans

            def issue(registry, role):
                """Issue one registry-backed ACDC targeted at the issuer itself."""
                acdc = acdcmap(israid=issuerHab.pre,
                               regid=registry.regk,
                               attribute=dict(d="", role=role),
                               iseaid=issuerHab.pre)
                issuedNodes[acdc.said] = acdc
                blinder, serder = registrar.issue(registry, acdc=acdc, state="issued")
                Parser(version=Vrsn_2_0).parse(
                    ims=bytearray(_anchor(issuerHab, registry, serder, framed=False)),
                    framed=False,
                    kvy=kvy)
                return acdc, blinder, serder

            # One registry per credential, because a blinded state proof is
            # disclosed against its registry's head and a later issuance into the
            # same registry supersedes it. `alpha` and `gamma` are registries whose
            # TELs the recipient has fetched from observers; `beta` is one it has
            # not, which is the ordinary state of affairs for a far node that has
            # just been disclosed.
            alpha, alphaRip = makeRegistry("alpha")
            gamma, gammaRip = makeRegistry("gamma")
            beta, betaRip = makeRegistry("beta")

            good, goodBlinder, goodIssued = issue(alpha, "trusted")
            spare, spareBlinder, spareIssued = issue(gamma, "spare")
            pending, pendingBlinder, pendingIssued = issue(beta, "pending")
            undisclosed = acdcmap(israid=issuerHab.pre,
                                  attribute=dict(d="", role="undisclosed"),
                                  iseaid=issuerHab.pre)

            recipientRgy.store.accept(alpha.regk, 0, alphaRip)
            recipientRgy.store.accept(alpha.regk, 1, goodIssued)
            recipientRgy.store.accept(gamma.regk, 0, gammaRip)
            recipientRgy.store.accept(gamma.regk, 1, spareIssued)

            # A far node the issuer has revoked, in a registry the recipient has
            # fully loaded. Its blinded head discloses "revoked" rather than
            # "issued", and that state is the other half of what the ACDC
            # specification decides an edge on -- so it must reach the reduction as
            # a member verdict, not be computed and thrown away.
            delta, deltaRip = makeRegistry("delta")
            revoked, _, revokedIssued = issue(delta, "revoked later")
            revokedBlinder, revokedUpdate = registrar.issue(delta, acdc=revoked,
                                                            state="revoked")
            Parser(version=Vrsn_2_0).parse(
                ims=bytearray(_anchor(issuerHab, delta, revokedUpdate, framed=False)),
                framed=False,
                kvy=kvy)
            recipientRgy.store.accept(delta.regk, 0, deltaRip)
            recipientRgy.store.accept(delta.regk, 1, revokedIssued)
            recipientRgy.store.accept(delta.regk, 2, revokedUpdate)

            # A node whose proof belongs to a different credential in a registry the
            # recipient *has* loaded: vet refuses it by name, permanently.
            forged = acdcmap(israid=issuerHab.pre,
                             regid=alpha.regk,
                             attribute=dict(d="", role="never issued"),
                             iseaid=issuerHab.pre)

            def origin(edge, schema=None):
                return acdcmap(israid=issuerHab.pre,
                               schema=schema,
                               attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                               edge=edge,
                               iseaid=recipientHab.pre)

            def planFor(originSerder, artifacts):
                """Disclosure plan selecting every node, in the walk's BFS order."""
                known = dict(issuedNodes)
                known[forged.said] = forged
                known.update((node.said, node) for node in artifacts
                             if hasattr(node, "sad"))
                disclosed = {_serder(node).said for node in artifacts}

                def schemaId(node):
                    schema = node.sad["s"]
                    return schema if isinstance(schema, str) else schema["$id"]

                plan = [[schemaId(originSerder), "/", []]]
                seen = {originSerder.said}
                groups = deque([(originSerder.sad["e"], "/e/")])
                while groups:
                    grp, path = groups.popleft()
                    if "n" in grp:
                        if grp["n"] in disclosed and grp["n"] not in seen:
                            seen.add(grp["n"])
                            plan.append([schemaId(known[grp["n"]]),
                                         f"{path}_/", []])
                        continue
                    for label, node in grp.items():
                        if label in ("d", "u", "s", "o", "w"):
                            continue
                        if isinstance(node, dict):
                            groups.append((node, f"{path}{label}/"))
                        elif isinstance(node, str) and node in disclosed:
                            if node not in seen:
                                seen.add(node)
                                plan.append([schemaId(known[node]),
                                             f"{path}{label}/_/", []])
                return plan

            def run(originStream, artifacts, message, originSerder=None):
                """Parse one grant and return its exn.

                A multi-node grant carries an explicit disclosure plan, derived from
                ``originSerder``; a one-node grant takes the derived root plan.
                """
                recorder = Recorder()
                exc = Exchanger(hby=recipientHby, handlers=[])
                loadHandlers(hby=recipientHby, exc=exc, notifier=recorder,
                             rgy=recipientRgy)
                modifiers = (dict(dp=[planFor(originSerder, artifacts)])
                             if artifacts else None)
                exn, atc = ipexGrant(hab=issuerHab,
                                     recp=recipientHab.pre,
                                     message=message,
                                     origin=originStream,
                                     artifacts=artifacts,
                                     modifiers=modifiers)
                ims = bytearray(exn.raw)
                ims.extend(atc)
                Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
                assert ims == bytearray()
                return exn

            def accepted(edge, artifacts, message, schema=None):
                originSerder = origin(edge, schema=schema)
                exn = run(_signed(originSerder, issuerHab), artifacts, message,
                          originSerder=originSerder)
                assert recipientHby.db.exns.get(keys=(exn.said,)) is not None
                assert recipientHby.db.epse.get(keys=(exn.said,)) is None
                return exn

            def escrowed(edge, artifacts, message):
                originSerder = origin(edge)
                exn = run(_signed(originSerder, issuerHab), artifacts, message,
                          originSerder=originSerder)
                assert recipientHby.db.exns.get(keys=(exn.said,)) is None
                assert recipientHby.db.epse.get(keys=(exn.said,)) is not None

            def refused(edge, artifacts, message, schema=None):
                originSerder = origin(edge, schema=schema)
                exn = run(_signed(originSerder, issuerHab), artifacts, message,
                          originSerder=originSerder)
                assert recipientHby.db.exns.get(keys=(exn.said,)) is None
                assert recipientHby.db.epse.get(keys=(exn.said,)) is None
                return exn

            def leaf(node, op="I2I"):
                return dict(d="", n=node.said, o=op)

            def group(op, **members):
                return dict(d="", o=op, **members)

            def edgeSchema(properties):
                schema = deepcopy(good.schema)
                schema["$id"] = ""
                schema["properties"]["e"] = {
                    "type": "object",
                    "properties": properties,
                }
                return Schemer(sed=schema).sed

            compactBlock = {
                "oneOf": [
                    {"type": "string"},
                    {
                        "type": "object",
                        "required": ["d", "n"],
                        "properties": {
                            "d": {"type": "string"},
                            "n": {"type": "string"},
                        },
                    },
                ],
            }
            opaqueSchema = edgeSchema({
                "either": {
                    "type": "object",
                    "properties": {"compact": compactBlock},
                },
            })
            simpleSchema = edgeSchema({"compact": {"type": "string"}})

            goodNest = _proofed(good, goodBlinder)
            pendingNest = _proofed(pending, pendingBlinder)
            forgedNest = _proofed(forged, goodBlinder)

            # The driving case. The reduction is satisfied by `good` on evidence
            # already in hand, so the grant is accepted without escrow -- `pending`'s
            # registry never having replicated is a member verdict the OR absorbs,
            # not a reason to park the whole disclosure and query for a node the
            # Issuer said was optional.
            accepted(dict(d="", either=group("OR", a=leaf(good), b=leaf(pending))),
                     [goodNest, pendingNest],
                     "OR satisfied while a far node's TEL has not replicated")

            # A valid disclosed branch satisfies OR without forcing disclosure
            # of an irrelevant far ACDC.
            accepted(dict(d="", either=group("OR", a=leaf(good),
                                             b=leaf(undisclosed))),
                     [goodNest],
                     "OR satisfied while an optional far node is undisclosed")

            # AND refuses the same incomplete presentation rather than escrowing
            # it as though external evidence could supply the omitted ACDC.
            refused(dict(d="", both=group("AND", a=leaf(good),
                                          b=leaf(undisclosed))),
                    [goodNest],
                    "AND cannot wait on an undisclosed far node")

            # The schema declares this string to be an opaque compact Edge-block.
            # A satisfied sibling may carry the OR group without guessing that the
            # SAID names a far node.
            accepted(dict(d="", either=group("OR", a=leaf(good),
                                              compact=spare.said)),
                     [goodNest],
                     "OR satisfied beside a valid compact Edge",
                     schema=opaqueSchema)

            # The schema declares this string to be the far-node SAID form of a
            # simple Edge, so it is evaluated as an Edge containing only `n`.
            accepted(dict(d="", compact=good.said),
                     [goodNest],
                     "simple Edge to a disclosed far node",
                     schema=simpleSchema)
            refused(dict(d="", compact=undisclosed.said),
                    [], # No artifact
                    "simple Edge cannot wait on an undisclosed far node",
                    schema=simpleSchema)

            refused(dict(d="", w=1, holder=leaf(good)),
                    [goodNest],
                    "top-level Edge-group cannot carry a weight")

            refused(dict(d=spare.said, holder=leaf(good)),
                    [goodNest],
                    "false Edge Section commitment")
            refused(dict(d="", holder=dict(d=spare.said, n=good.said,
                                            o="I2I")),
                    [goodNest],
                    "false Edge block commitment")

            # An arbitrary string is neither compact form. It is malformed structure,
            # not an unknown verdict that a satisfied OR member may absorb.
            refused(dict(d="", either=group("OR", a=leaf(good),
                                             compact="garbage")),
                    [goodNest],
                    "OR cannot absorb a malformed compact Edge")

            # The contrast under AND: `pending` is exactly what the group waits on,
            # so the grant stays retryable, which is the behaviour that must survive
            # the merge of the two passes.
            escrowed(dict(d="", both=group("AND", a=leaf(good), b=leaf(pending))),
                     [goodNest, pendingNest],
                     "AND waiting on a far node's TEL")

            # A far node whose proof is permanently refused is an invalid member, and
            # a valid sibling under OR carries the group over it. Before this, a node
            # reachable only through the discarded branch still had to vet, so the
            # Issuer could not write an optional branch at all.
            accepted(dict(d="", either=group("OR", a=leaf(good), b=leaf(forged))),
                     [goodNest, forgedNest],
                     "OR over a far node whose proof is refused")

            # ...and under AND it still refuses, without escrow: no arrival makes a
            # proof for a different credential vet against this one.
            refused(dict(d="", both=group("AND", a=leaf(good), b=leaf(forged))),
                    [goodNest, forgedNest],
                    "AND over a far node whose proof is refused")

            # The registry state is authenticated and recorded, never judged here.
            # Whether a revoked far node makes the chain unacceptable is the EGF's
            # rule, so IPEX accepts the grant and keeps what the registry said, for
            # an application or EGF evaluator to apply its own state policy to.
            revokedNest = _proofed(revoked, revokedBlinder)
            exn = accepted(dict(d="", both=group("AND", a=leaf(good),
                                                 b=leaf(revoked))),
                           [goodNest, revokedNest],
                           "AND over a revoked far node")
            record = recipientHby.db.exrs.get(keys=(exn.said, revoked.said))
            assert record.state == "revoked"
            assert record.regid == delta.regk
            assert record.sn == 2
            assert recipientHby.db.exrs.get(keys=(exn.said, good.said)).state == "issued"
            assert len(list(recipientHby.db.exrs.getTopItemIter(keys=(exn.said, "")))) == 2

            # The grant's origin is recorded the same way as a far node, since the
            # handler no longer distinguishes them by whether it judges the state.
            exn = run(revokedNest, [], "the origin's own registry state is recorded")
            assert recipientHby.db.exns.get(keys=(exn.said,)) is not None
            assert recipientHby.db.epse.get(keys=(exn.said,)) is None
            assert recipientHby.db.exrs.get(keys=(exn.said, revoked.said)).state == "revoked"

            # A refused grant leaves no record behind.
            exn = refused(dict(d="", both=group("AND", a=leaf(good), b=leaf(forged))),
                          [goodNest, forgedNest], "refused, so nothing is recorded")
            assert list(recipientHby.db.exrs.getTopItemIter(keys=(exn.said, ""))) == []

            # An Operator this verifier cannot evaluate is an unknown in the lattice,
            # so a satisfied sibling decides the group without it. NOT is recognized
            # and unimplemented; BOGUS is not recognized at all; neither can change a
            # verdict its siblings already decide.
            accepted(dict(d="", either=group("OR", a=leaf(good),
                                             b=leaf(spare, op="NOT"))),
                     [goodNest, _proofed(spare, spareBlinder)],
                     "OR over an unimplemented unary Operator")
            accepted(dict(d="", either=group("OR", a=leaf(good),
                                             b=leaf(spare, op="BOGUS"))),
                     [goodNest, _proofed(spare, spareBlinder)],
                     "OR over an unrecognized unary Operator")

            # ...and an m-ary Operator this verifier does not reduce is the same kind
            # of unknown.
            accepted(dict(d="", either=group("OR", a=leaf(good),
                                             nor=group("NOR", b=leaf(spare)))),
                     [goodNest, _proofed(spare, spareBlinder)],
                     "OR over a group whose Operator is not reduced")

            # Malformed input is where the lattice stops. An Edge-group's `o` is a
            # single Operator token, so a list there says the ACDC is not well-formed
            # rather than that a member's validity is unknown. If it entered the
            # lattice, OR(valid, malformed) would accept -- a well-formedness failure
            # outvoted by a sibling -- so it aborts before any reduction runs.
            refused(dict(d="", either=group("OR", a=leaf(good),
                                            broken=dict(d="", o=["AND"],
                                                        b=leaf(spare)))),
                    [goodNest, _proofed(spare, spareBlinder)],
                    "OR cannot outvote a malformed group shape")

            # ...and a leaf whose Operator this verifier cannot evaluate must still
            # have its far node evaluated. The leaf's own verdict is already
            # unknown and nothing below can change that, but the far node's
            # *shape* is not a truth value, and returning before reaching it lets
            # a malformed subtree ride in behind an unevaluable token.
            malformedChild = acdcmap(israid=issuerHab.pre,
                                     attribute=dict(d="", role="member"),
                                     iseaid=issuerHab.pre)
            malformedFar = acdcmap(israid=issuerHab.pre,
                                   attribute=dict(d="", role="hides a bad shape"),
                                   edge=dict(d="", broken=dict(d="", o=["AND"],
                                                               b=leaf(malformedChild))),
                                   iseaid=issuerHab.pre)
            refused(dict(d="", either=group("OR", a=leaf(good),
                                            b=leaf(malformedFar, op="BOGUS"))),
                    [goodNest, malformedFar, malformedChild],
                    "an unevaluable Operator must not hide a malformed far subtree")

            # A compact Edge -- the spec-legal form whose value is the Edge block's
            # SAID rather than the block -- cannot be dereferenced by either path,
            # since keripy does not store Edge blocks apart from the ACDC carrying
            # them. That is an unknown no arrival settles, not a malformed shape, so
            # a satisfied sibling under OR decides the group. The v1 path deleted
            # such a member from the reduction entirely and saved the ACDC having
            # checked nothing about it; both now give the same answer.
            accepted(dict(d="", either=group("OR", a=leaf(good),
                                             compact=spare.said)),
                     [goodNest],
                     "OR over a compact Edge")

            # ...and a section that depends on one still refuses.
            refused(dict(d="", both=group("AND", a=leaf(good),
                                           compact=spare.said)),
                    [goodNest],
                    "AND over a compact Edge")

            # A schema pinned on the Edge Section binds every edge below it, exactly
            # as one pinned on a nested Edge-group does -- the Section is itself an
            # Edge-group. This path read `s` only on a nested group and treated it
            # as a child block at the top, so the same bytes were refused as
            # malformed here and silently unenforced on v1.
            goodSchema = dict(good.sad["s"])
            goodSchema["title"] = "ACM Default Schema (compatible, section floor)"
            sectionSchemer = Schemer(sed=goodSchema)
            recipientHby.db.schema.pin(sectionSchemer.said, sectionSchemer)
            accepted(dict(d="", s=sectionSchemer.said, holder=leaf(good)),
                     [goodNest],
                     "a satisfiable pin on the Edge Section itself")

            unsatisfiable = deepcopy(good.sad["s"])
            unsatisfiable["$id"] = ""
            unsatisfiable["properties"]["a"]["oneOf"][1]["required"] = ["d", "i", "nope"]
            unsatisfiableSchemer = Schemer(sed=unsatisfiable)
            recipientHby.db.schema.pin(unsatisfiableSchemer.said, unsatisfiableSchemer)
            refused(dict(d="", s=unsatisfiableSchemer.said, holder=leaf(good)),
                    [goodNest],
                    "an unsatisfiable pin on the Edge Section itself")

            # A registry's transaction state is "a string from a small finite set"
            # defined *per registry*, with issued/revoked only the spec's example.
            # A state keripy has no word for is recorded verbatim, like any other,
            # for a policy that knows that registry's vocabulary to judge.
            epsilon, epsilonRip = makeRegistry("epsilon")
            withdrawn, _, withdrawnIssued = issue(epsilon, "withdrawn later")
            withdrawnBlinder, withdrawnUpdate = registrar.issue(
                epsilon, acdc=withdrawn, state="withdrawn")
            Parser(version=Vrsn_2_0).parse(
                ims=bytearray(_anchor(issuerHab, epsilon, withdrawnUpdate,
                                      framed=False)),
                framed=False,
                kvy=kvy)
            recipientRgy.store.accept(epsilon.regk, 0, epsilonRip)
            recipientRgy.store.accept(epsilon.regk, 1, withdrawnIssued)
            recipientRgy.store.accept(epsilon.regk, 2, withdrawnUpdate)
            withdrawnNest = _proofed(withdrawn, withdrawnBlinder)

            exn = accepted(dict(d="", both=group("AND", a=leaf(good),
                                                 b=leaf(withdrawn))),
                           [goodNest, withdrawnNest],
                           "AND over a far node in a registry-specific state")
            assert recipientHby.db.exrs.get(
                keys=(exn.said, withdrawn.said)).state == "withdrawn"

            # An edge's `s` pin must be enforced by validation, not by the far node
            # asserting its own type. Nothing on this path ever validates a
            # disclosed node against its schema -- v1's identical short-circuit is
            # safe only because a far node had to be saved, and saving runs the
            # schema check -- so a pin satisfied by declared-SAID equality is
            # satisfied by saying so.
            strict = deepcopy(good.sad["s"])
            strict["$id"] = ""
            strict["properties"]["a"]["oneOf"][1]["required"] = ["d", "i", "role"]
            strictSchemer = Schemer(sed=strict)
            recipientHby.db.schema.pin(strictSchemer.said, strictSchemer)

            liar = acdcmap(israid=issuerHab.pre,
                           schema=strictSchemer.sed,
                           attribute=dict(d="", notRole="absent"),
                           iseaid=issuerHab.pre)
            assert liar.sad["s"]["$id"] == strictSchemer.said

            refused(dict(d="", holder=dict(d="", n=liar.said, o="I2I",
                                           s=strictSchemer.said)),
                    [liar],
                    "a pin the far node satisfies only by declaring it")

            # The lesson from the leaf path applies to a group: an Operator this
            # verifier does not reduce says nothing about whether the members below
            # it are well-formed, and a malformed shape is not a truth value. The
            # group returned its unknown before looking at a single child, so a
            # list-valued `o` -- the exact shape asserted above to be refused even
            # under OR -- rode in behind a NOR.
            refused(dict(d="", either=group("OR", a=leaf(good),
                                            nor=dict(d="", o="NOR",
                                                     c=dict(d="", o=["AND"],
                                                            b=leaf(good))))),
                    [goodNest],
                    "an unreduced group Operator must not hide a malformed child")

            # The origin's own issuer-auth is not a member of anything: no edge
            # points at it, so nothing can outvote it however satisfied its Edge
            # Section is.
            forgedOrigin = acdcmap(israid=issuerHab.pre,
                                   regid=alpha.regk,
                                   attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                                   edge=dict(d="", holder=leaf(good)),
                                   iseaid=recipientHab.pre)
            exn = run(_proofed(forgedOrigin, goodBlinder), [goodNest],
                      "the origin's own proof is refused", originSerder=forgedOrigin)
            assert recipientHby.db.exns.get(keys=(exn.said,)) is None
            assert recipientHby.db.epse.get(keys=(exn.said,)) is None
        finally:
            recipientRgy.close()
            issuerRgy.close()
