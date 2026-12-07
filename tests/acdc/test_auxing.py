# -*- encoding: utf-8 -*-
"""Tests for blindable-registry IPEX auxiliary message bodies."""

from contextlib import closing
from datetime import timedelta
from unittest.mock import Mock

import pysodium
import pytest

from keri import Vrsn_2_0
from keri.acdc import (IpexHandler, Regery, acdcmap, admit as ipexAdmit,
                       apply as ipexApply, blindate,
                       dhkeQuery, dhkeReply, grant as ipexGrant, loadHandlers,
                       regeventing, regcept, spurn as ipexSpurn, unblindQuery, unblindReply,
                       vetAuxiliary)
from keri.acdc.auxing import loadAuxiliaryHandlers
from keri.app import MailboxDirector, openHby
from keri.core import (Blinder, Diger, Encrypter, Number, Parser, Saider, Salter, Signer,
                       messagize, query)
from keri.core.kraming import Kramer
from keri.help import helping
from keri.kering import (ConfigurationError, MissingSenderKeyStateError,
                         MissingSignatureError, ValidationError)
from keri.peer.exchanging import loadParsedNestedSubstreams


def _acceptedGrant(hbys, issuer, issuee, acdcIssuer=None, childIssuer=None,
                   acdcIssuee=None, childIssuee=None, regids=None):
    """Store one live issuance Grant in each participant's local database."""
    acdcIssuer = acdcIssuer if acdcIssuer is not None else issuer
    childIssuer = childIssuer if childIssuer is not None else acdcIssuer
    acdcIssuee = acdcIssuee if acdcIssuee is not None else issuee
    childIssuee = childIssuee if childIssuee is not None else acdcIssuee
    if regids is None:

        # Create two regid values
        regids = (Diger(ser=b"auxiliary-registry-0").qb64,
                  Diger(ser=b"auxiliary-registry-1").qb64)

    # Create a two-level issuance DAG with one root and one child credential
    child = acdcmap(israid=childIssuer.pre,
                    regid=regids[1],
                    attribute=dict(d="", role="member"),
                    iseaid=childIssuee.pre)
    root = acdcmap(israid=acdcIssuer.pre,
                   regid=regids[0],
                   attribute=dict(d="", role="member"),
                   edge=dict(d="", child=dict(d="", n=child.said)),
                   iseaid=acdcIssuee.pre)

    # Endorse the root and child credentials to create streams for the Grant's origin and artifacts
    rootStream = acdcIssuer.endorse(root,
                                    last=True,
                                    framed=False,
                                    gvrsn=Vrsn_2_0)
    childStream = childIssuer.endorse(child,
                                      last=True,
                                      framed=False,
                                      gvrsn=Vrsn_2_0)

    # Build the Grant with the root stream as the origin and the child stream as an artifact
    grant, _ = ipexGrant(hab=issuer,
                         recp=issuee.pre,
                         message="Issue two blindable ACDCs",
                         origin=rootStream,
                         artifacts=[childStream],
                         modifiers=dict(dp=[[
                             [root.sad["s"]["$id"], "/", []],
                             [child.sad["s"]["$id"], "/e/child/_/", []],
                         ]]))

    # Attach the nested streams to the Grant in each participant's local database for verification
    nests = [bytes(acdcIssuer.endorse(root,
                                      last=True,
                                      nested=True,
                                      gvrsn=Vrsn_2_0)),
             bytes(childIssuer.endorse(child,
                                       last=True,
                                       nested=True,
                                       gvrsn=Vrsn_2_0))]
    for hby in hbys:
        hby.db.exns.put(keys=(grant.said,), val=grant)
        hby.db.enst.pin(keys=(grant.said,), vals=nests)
    return grant, regids


def _publicKeys(seed):
    """Create distinct supported public keys for two registries."""
    return (Signer(raw=bytes([seed]) * 32).verfer,
            Encrypter(raw=bytes([seed + 1]) * 32))


def test_auxiliary_handler_loading_is_idempotent():
    """Keep query and reply routing on one auxiliary handler."""
    with openHby(name="aux-loading", base="test", version=Vrsn_2_0) as hby:
        # Load the handlers twice and check that both calls return the same instance.
        first = loadAuxiliaryHandlers(hby=hby)
        second = loadAuxiliaryHandlers(hby=hby)

        assert second is first

        # The Kevery query callback and both Revery reply routes use that instance.
        assert hby.kvy.queryHandler.__self__ is first
        dhkeRoute, _ = hby.rtr._find("/ipex/dhke")
        unblindRoute, _ = hby.rtr._find("/ipex/unblind")
        assert dhkeRoute.resource is first
        assert unblindRoute.resource is first

        # Do not silently replace another application's query callback.
        hby.kvy.queryHandler = Mock()
        with pytest.raises(ConfigurationError, match="already registered"):
            loadAuxiliaryHandlers(hby=hby)


def test_dhke_auxiliary_query_and_reply():
    """Exchange DHKE keys across isolated issuer and issuee Haberies."""
    with (openHby(name="aux-dhke-issuer", base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="aux-dhke-issuee", base="test",
                  version=Vrsn_2_0) as issueeHby):
        issuer = issuerHby.makeHab(name="issuer")
        issuee = issueeHby.makeHab(name="issuee")
        grant, regids = _acceptedGrant((issuerHby, issueeHby), issuer, issuee)

        # Load Handlers for both issuee and issuer
        issuerAux = loadHandlers(hby=issuerHby, exc=issuerHby.exc, notifier=Mock())
        issueeAux = loadHandlers(hby=issueeHby, exc=issueeHby.exc, notifier=Mock())

        # Each receiver needs the other participant's KEL to verify signatures.
        issueeHby.psr.parse(ims=bytearray(issuer.replay()))
        issuerHby.psr.parse(ims=bytearray(issuee.replay()))

        # The issuer offers one ephemeral public key per disclosed registry
        issuerPublicKeys = _publicKeys(1)

        # Issuer sends a DHKE query with 2 distint public keys for the 2 registries in the Grant
        issuerKeys = {
            regids[0]: issuerPublicKeys[0],
            regids[1]: issuerPublicKeys[1],
        }
        
        # Send the DHKE query and assert the request
        request, requestAtc = dhkeQuery(issuer, grant, issuerKeys)
        assert request.ked["r"] == request.ked["rr"] == "/ipex/dhke"
        assert request.ked["q"] == dict(
            x=grant.said,
            pk={
                regids[0]: issuerPublicKeys[0].qb64,
                regids[1]: issuerPublicKeys[1].qb64,
            },
        )
        assert requestAtc

        # Reassemble and parse the signed request as the issuee receives it.
        requestStream = bytearray(request.raw) + requestAtc
        requestParsed = Parser(version=Vrsn_2_0).parse(ims=bytearray(requestStream), framed=False, processive=False)
        
        issueeHby.psr.parse(ims=requestStream, framed=False)
        assert requestStream == bytearray()
        assert len(requestParsed) == 1
        assert requestParsed[0].serder.said == request.said
        assert requestParsed[0].tsgs
        key = (grant.said, "/ipex/dhke")

        # Assert that the issuee received the request
        assert issueeAux.requests[key][0].said == request.said

        # Assert that the issuee can vet the auxiliary request and retrieve the issuer's public keys
        assert vetAuxiliary(issueeHby, request, grant) == request.ked["q"]["pk"]

        # The issuee answers with distinct keys for the same registries.
        issueePublicKeys = _publicKeys(3)
        issueeKeys = {
            regids[0]: issueePublicKeys[0],
            regids[1]: issueePublicKeys[1],
        }
        response, responseAtc = dhkeReply(issuee, grant, request, issueeKeys)
        assert response.ked["r"] == "/ipex/dhke"
        assert response.ked["a"] == dict(
            x=grant.said,
            pk={
                regids[0]: issueePublicKeys[0].qb64,
                regids[1]: issueePublicKeys[1].qb64,
            },
        )
        assert responseAtc

        # Reassemble and parse the signed response as the issuer receives it.
        responseStream = bytearray(response.raw) + responseAtc
        responseParsed = Parser(version=Vrsn_2_0).parse(
            ims=bytearray(responseStream), framed=False, processive=False)
        issuerHby.psr.parse(ims=responseStream, framed=False)
        assert responseStream == bytearray()
        assert len(responseParsed) == 1
        assert responseParsed[0].serder.said == response.said
        assert responseParsed[0].tsgs
        assert issuerAux.requests[key][0].said == request.said
        storedResponse, responseProofs = issuerAux.replies[key]
        assert storedResponse.said == response.said
        assert responseProofs == []
        assert issuerHby.db.rpys.get(keys=(response.said,)) is None
        assert vetAuxiliary(issuerHby, response, grant, request) == response.ked["a"]["pk"]


def test_dhke_query_cannot_be_replaced_under_the_same_grant():
    """Keep one signed query and reply per Grant so old replies cannot change rounds."""
    with (openHby(name="aux-one-round-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="aux-one-round-issuee", version=Vrsn_2_0) as issueeHby):
        issuer = issuerHby.makeHab(name="issuer")
        issuee = issueeHby.makeHab(name="issuee")
        grant, regids = _acceptedGrant((issuerHby, issueeHby), issuer, issuee)
        loadHandlers(issuerHby, issuerHby.exc, Mock())
        loadHandlers(issueeHby, issueeHby.exc, Mock())
        issueeHby.psr.parse(ims=bytearray(issuer.replay()))
        issuerHby.psr.parse(ims=bytearray(issuee.replay()))

        # Sending a different query is blocked while the first awaits its reply.
        issuerPublic = _publicKeys(1)
        issuerKeys = {regids[0]: issuerPublic[0], regids[1]: issuerPublic[1]}
        request, requestAtc = dhkeQuery(issuer, grant, issuerKeys)
        replacementPublic = _publicKeys(3)
        replacementKeys = {regids[0]: replacementPublic[0], regids[1]: replacementPublic[1]}
        with pytest.raises(ValidationError, match="already has another query"):
            dhkeQuery(issuer, grant, replacementKeys)
        issueeHby.psr.parseOneBare(ims=bytearray(request.raw) + requestAtc, framed=False)

        # The receiver also rejects a second signed query for this Grant.
        replacement = query(pre=issuer.pre, route="/ipex/dhke", replyRoute="/ipex/dhke",
                            query=dict(x=grant.said,
                                       pk={regids[0]: replacementPublic[0].qb64,
                                           regids[1]: replacementPublic[1].qb64}),
                            pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0,
                            kind=issuer.kever.serder.kind)
        with pytest.raises(ValidationError, match="already has another query"):
            issueeHby.psr.parseOneBare(ims=issuer.endorse(replacement, gvrsn=Vrsn_2_0),
                                        framed=False)

        # A reply completes the one permitted round; it does not reopen it.
        issueePublic = _publicKeys(5)
        issueeKeys = {regids[0]: issueePublic[0], regids[1]: issueePublic[1]}
        response, responseAtc = dhkeReply(issuee, grant, request, issueeKeys)
        issuerHby.psr.parseOneBare(ims=bytearray(response.raw) + responseAtc, framed=False)
        anotherPublic = _publicKeys(7)
        anotherKeys = {regids[0]: anotherPublic[0], regids[1]: anotherPublic[1]}
        with pytest.raises(ValidationError, match="already has a reply"):
            dhkeQuery(issuer, grant, anotherKeys)


def test_dhke_auxiliary_mailbox_round_trip():
    """Use one auxiliary handler per participant across builders and mailbox parsers."""
    with (openHby(name="aux-mailbox-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="aux-mailbox-issuee", version=Vrsn_2_0) as issueeHby):
        issuer = issuerHby.makeHab(name="issuer")
        issuee = issueeHby.makeHab(name="issuee")

        # Seed the same accepted Grant at both peers and register auxiliary handling.
        grant, regids = _acceptedGrant((issuerHby, issueeHby), issuer, issuee)
        issuerAux = loadHandlers(issuerHby, issuerHby.exc, Mock())
        issueeAux = loadHandlers(issueeHby, issueeHby.exc, Mock())

        # Use each mailbox director's own parser and enable KRAM for the issuee.
        issuerMailbox = MailboxDirector(issuerHby, topics=["/reply"], exc=issuerHby.exc,
                                       version=Vrsn_2_0)
        issueeMailbox = MailboxDirector(issueeHby, topics=["/reply"], exc=issueeHby.exc,
                                       version=Vrsn_2_0)
        issueeHby.cf.put(dict(kram=dict(enabled=True, denials=[], caches={
            "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000]})))
        issueeMailbox.kvy.kramer = Kramer(db=issueeHby.db, cf=issueeHby.cf,
                                          cues=issueeMailbox.cues)

        # Send the issuer's query before the issuee has the issuer's inception event.
        request, atc = dhkeQuery(issuer, grant, dict(zip(regids, _publicKeys(1))))
        requestStream = request.raw + atc
        with pytest.raises(MissingSenderKeyStateError):
            issueeMailbox.parser.parseOneBare(ims=bytearray(requestStream), framed=False)
        assert issueeMailbox.cues[-1] == dict(kin="keystate", aid=issuer.pre, sn=0)

        # Import the issuer's KEL and redeliver the same query. The mailbox records
        # it on the shared handler and emits an auxiliary cue without caching it in KRAM.
        issueeMailbox.parser.parse(ims=bytearray(issuer.replay()))
        issueeMailbox.parser.parseOneBare(ims=bytearray(requestStream), framed=False)
        key = (grant.said, "/ipex/dhke")
        assert issueeAux.requests[key][0].said == request.said
        assert issueeMailbox.cues[-1] == dict(
            kin="auxiliary", r="/qry/ipex/dhke", d=request.said, x=grant.said)
        assert issueeHby.db.kramMSGC.get((issuer.pre, request.said)) is None

        # Send the issuee's reply before the issuer has the issuee's inception event.
        response, atc = dhkeReply(issuee, grant, request, dict(zip(regids, _publicKeys(3))))
        responseStream = response.raw + atc
        with pytest.raises(MissingSenderKeyStateError):
            issuerMailbox.parser.parseOneBare(ims=bytearray(responseStream), framed=False)
        assert issuerMailbox.cues[-1] == dict(kin="keystate", aid=issuee.pre, sn=0)

        # Redeliver with the issuee's KEL available. The mailbox correlates the reply
        # with the query in memory and leaves the generic reply store empty.
        issuerMailbox.parser.parse(ims=bytearray(issuee.replay()))
        issuerMailbox.parser.parseOneBare(ims=bytearray(responseStream), framed=False)
        assert issuerAux.replies[key][0].said == response.said
        assert issuerMailbox.cues[-1] == dict(
            kin="auxiliary", r="/rpy/ipex/dhke", d=response.said, x=grant.said)
        assert issuerHby.db.rpys.get(keys=(response.said,)) is None


def test_dhke_auxiliary_validation_rejects_invalid_messages():
    """Reject invalid DHKE roles, registry selections, and responses."""
    with (openHby(name="aux-dhke-invalid-issuer", base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="aux-dhke-invalid-issuee", base="test",
                  version=Vrsn_2_0) as issueeHby,
          openHby(name="aux-dhke-invalid-outsider", base="test",
                  version=Vrsn_2_0) as outsiderHby):
        issuer = issuerHby.makeHab(name="issuer")
        issuee = issueeHby.makeHab(name="issuee")
        outsider = outsiderHby.makeHab(name="outsider")

        # Give all three peers the same Grant context and the issuer the issuee's KEL.
        grant, regids = _acceptedGrant(
            (issuerHby, issueeHby, outsiderHby), issuer, issuee)
        issuerAux = loadHandlers(
            hby=issuerHby, exc=issuerHby.exc, notifier=Mock())
        issuerHby.psr.parse(ims=bytearray(issuee.replay()))

        # Build a valid query and reply with separate keys for each party and registry.
        issuerPublicKeys = _publicKeys(1)
        issuerKeys = {
            regids[0]: issuerPublicKeys[0],
            regids[1]: issuerPublicKeys[1],
        }
        request, _ = dhkeQuery(issuer, grant, issuerKeys)

        issueePublicKeys = _publicKeys(3)
        issueeKeys = {
            regids[0]: issueePublicKeys[0],
            regids[1]: issueePublicKeys[1],
        }
        response, responseAtc = dhkeReply(
            issuee, grant, request, issueeKeys)
        key = (grant.said, "/ipex/dhke")

        # Only the Grant participants may initiate and answer DHKE.
        with pytest.raises(ValidationError, match="Grant Issuer"):
            dhkeQuery(outsider, grant, issuerKeys)
        with pytest.raises(ValidationError, match="Grant Issuee"):
            dhkeReply(outsider, grant, request, issueeKeys)

        # Direct issuance must cover every issued registry with distinct keys.
        with pytest.raises(ValidationError, match="include every registry"):
            dhkeQuery(issuer, grant, {regids[0]: issuerKeys[regids[0]]})
        with pytest.raises(ValidationError, match="Issuee's public keys"):
            dhkeReply(issuee, grant, request, issuerKeys)

        # Another issuer's registry is outside this direct issuance DAG.
        mixed, mixedRegids = _acceptedGrant(
            (issuerHby, issueeHby), issuer, issuee, childIssuer=outsider)
        mixedRequest, _ = dhkeQuery(
            issuer, mixed, {mixedRegids[0]: issuerKeys[mixedRegids[0]]})
        assert set(mixedRequest.ked["q"]["pk"]) == {mixedRegids[0]}
        with pytest.raises(ValidationError, match="outside the direct issuance DAG"):
            dhkeQuery(issuer, mixed, {
                mixedRegids[0]: issuerKeys[mixedRegids[0]],
                mixedRegids[1]: issuerKeys[mixedRegids[1]],
            })

        # A credential carried for another issuee is not part of this issuance.
        carried, carriedRegids = _acceptedGrant(
            (issuerHby, issueeHby), issuer, issuee, childIssuee=outsider)
        carriedRequest, _ = dhkeQuery(
            issuer, carried, {carriedRegids[0]: issuerKeys[carriedRegids[0]]})
        assert set(carriedRequest.ked["q"]["pk"]) == {carriedRegids[0]}
        with pytest.raises(ValidationError, match="outside the direct issuance DAG"):
            dhkeQuery(issuer, carried, {
                carriedRegids[0]: issuerKeys[carriedRegids[0]],
                carriedRegids[1]: issuerKeys[carriedRegids[1]],
            })

        # A foreign signer cannot authenticate the Issuee's reply.
        forgedResponse = outsider.endorse(
            response, last=False, framed=False, gvrsn=Vrsn_2_0)
        with pytest.raises(MissingSignatureError, match="foreign signature group"):
            issuerHby.psr.parseOneBare(ims=forgedResponse, framed=False)
        assert issuerAux.requests[key][0].said == request.said

        # A valid reply closes correlation and makes a duplicate invalid.
        issuerHby.psr.parseOneBare(
            ims=bytearray(response.raw) + responseAtc, framed=False)
        with pytest.raises(ValidationError, match="already has a reply"):
            issuerHby.psr.parseOneBare(
                ims=bytearray(response.raw) + responseAtc, framed=False)


@pytest.mark.parametrize("inBand, proofDelay", [(True, 11), (False, 11), (True, 21)],
                         ids=["dhke-derived-salt", "out-of-band", "expired"])
def test_issuance_admit_waits_for_anchored_state(inBand, proofDelay, monkeypatch):
    # Fix the clock so proof arrival can be tested on either side of the Grant deadline.
    now = Mock(return_value=helping.nowUTC())
    monkeypatch.setattr(helping, "nowUTC", now)
    timeout = timedelta(seconds=20)
    deadline = now.return_value + timeout
    with (openHby(name="aux-issuance-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="aux-issuance-issuee", version=Vrsn_2_0) as issueeHby,
          closing(Regery(hby=issuerHby, name=issuerHby.name, temp=True)) as issuerRgy,
          closing(Regery(hby=issueeHby, name=issueeHby.name, temp=True)) as issueeRgy):
        issuer = issuerHby.makeHab(name="issuer")
        issuee = issueeHby.makeHab(name="issuee")
        issuerAux = loadHandlers(issuerHby, issuerHby.exc, Mock(), rgy=issuerRgy,
                                grantProofTimeout=timeout)
        issueeAux = loadHandlers(issueeHby, issueeHby.exc, Mock(), rgy=issueeRgy,
                                grantProofTimeout=timeout)

        # Anchor the registry inception and send a Grant that still needs issuance proof.
        rip = regcept(israid=issuer.pre)
        acdc = acdcmap(israid=issuer.pre, iseaid=issuee.pre, regid=rip.said,
                       attribute=dict(d="", role="member"))
        issuer.interact(data=[dict(i=rip.said, s="0", d=rip.said)])
        grant, atc = ipexGrant(issuer, issuee.pre, "Issue", origin=acdc, ax=[True])
        issueeHby.psr.parse(ims=bytearray(issuer.replay()))
        issuerHby.psr.parse(ims=bytearray(issuee.replay()))

        # The issuee can process DHKE before the registry reaches its local TEL.
        issuerRgy.store.accept(rip.said, 0, rip)
        for hby, auxiliary in ((issuerHby, issuerAux), (issueeHby, issueeAux)):
            hby.psr.parseOneBare(ims=bytearray(grant.raw) + atc, framed=False)
            assert auxiliary.grants[grant.said].deadline == deadline
            assert hby.db.exns.get(keys=(grant.said,)) is None

        # An unsigned Grant stays in signature escrow without opening auxiliary context.
        unsigned, _ = ipexGrant(issuer, issuee.pre, "Incomplete delivery", origin=acdc)
        with pytest.raises(MissingSignatureError):
            issueeHby.exc.processEvent(unsigned)
        assert unsigned.said not in issueeAux.grants

        # An early Admit must fail before adding an anchor to the issuee's KEL.
        sn = issuee.kever.sn
        with pytest.raises(ValidationError, match="locally accepted Grant"):
            ipexAdmit(issuee, "Too early", grant)
        assert issuee.kever.sn == sn

        # Each wallet derives the salt from its private key and the parsed peer key.
        if inBand:
            issuerPublic, issuerPrivate = pysodium.crypto_box_seed_keypair(bytes([1]) * 32)
            issueePublic, issueePrivate = pysodium.crypto_box_seed_keypair(bytes([2]) * 32)
            request, atc = dhkeQuery(issuer, grant, {rip.said: Encrypter(raw=issuerPublic)})
            issueeHby.psr.parseOneBare(ims=bytearray(request.raw) + atc, framed=False)
            key = (grant.said, "/ipex/dhke")
            receivedQuery, _ = issueeAux.requests[key]
            reply, atc = dhkeReply(issuee, grant, receivedQuery,
                                   {rip.said: Encrypter(raw=issueePublic)})
            issuerHby.psr.parseOneBare(ims=bytearray(reply.raw) + atc, framed=False)
            receivedReply, _ = issuerAux.replies[key]
            issuerShared = pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedReply.ked["a"]["pk"][rip.said]).raw, issuerPrivate)
            issueeShared = pysodium.crypto_box_beforenm(
                Encrypter(qb64=receivedQuery.ked["q"]["pk"][rip.said]).raw, issueePrivate)
            issuerSalt = Salter(raw=issuerShared[:16]).qb64
            issueeSalt = Salter(raw=issueeShared[:16]).qb64
            assert issuerSalt == issueeSalt

            # The Grant deadline remains in force after the DHKE round.
            assert issueeAux.grants[grant.said].deadline == deadline
        else:
            issuerSalt = issueeSalt = Salter().qb64

        # Anchor the issued-state commitment and give the issuee the KEL and TEL evidence.
        issued = Blinder.blind(salt=issuerSalt, sn=1, acdc=acdc.said, state="issued")
        bup = blindate(regid=rip.said, prior=rip.said, blid=issued.said, sn=1)
        issuer.interact(data=[dict(i=rip.said, s="1", d=bup.said)])
        issueeHby.psr.parse(ims=bytearray(issuer.replay()))
        issueeRgy.store.accept(rip.said, 0, rip)
        issueeRgy.store.accept(rip.said, 1, bup)

        now.return_value += timedelta(seconds=proofDelay)
        issuerHby.exc.processEscrow()
        if now.return_value > deadline:
            # After expiration, a reply and Admit fail against the old Grant.
            assert issuerHby.db.epse.get(keys=(grant.said,)) is None
            assert not issuerAux.replies
            with pytest.raises(ValidationError, match="locally verified Grant context"):
                dhkeReply(issuee, grant, request, {rip.said: _publicKeys(3)[0]})
            with pytest.raises(ValidationError, match="locally accepted Grant"):
                ipexAdmit(issuee, "Proof arrived too late", grant, blinders=[issued])
            assert issuee.kever.sn == sn
            assert issueeHby.db.epse.get(keys=(grant.said,)) is None
            assert not issueeAux.grants and not issueeAux.requests

            # The unrelated unsigned Grant is removed by the normal escrow sweep.
            assert issueeHby.db.epse.get(keys=(unsigned.said,)) is not None
            issueeHby.exc.processEscrow()
            assert issueeHby.db.epse.get(keys=(unsigned.said,)) is None
            return

        # Before the deadline, the anchored update still needs its unblinding proof.
        assert issuerAux.grants[grant.said].deadline == deadline
        assert issuerHby.db.epse.get(keys=(grant.said,)) is not None
        with pytest.raises(ValidationError, match="locally accepted Grant"):
            ipexAdmit(issuee, "Still blinded", grant)
        assert issuee.kever.sn == sn
        assert issueeAux.grants[grant.said].deadline == deadline

        # Recover the proof at the issuee using its salt and the replicated TEL head.
        head = issueeRgy.store.headEvent(rip.said)
        proof = Blinder.unblind(said=head.sad["b"], acdc=acdc.said,
                                states=["issued", "revoked"], salt=issueeSalt,
                                sn=int(head.sad["n"], 16))
        assert proof is not None
        assert proof.crew == issued.crew

        # Check that Admit anchors exactly once after the peers supply their proofs.
        issuerRgy.store.accept(rip.said, 1, bup)
        issuerAux.retryGrant(grant, blinders=[issued])
        assert issuerHby.db.exns.get(keys=(grant.said,)) is not None
        admit, atc = ipexAdmit(issuee, "Accepted", grant, blinders=[proof])
        assert issuee.kever.sn == sn + 1
        assert issueeHby.db.epse.get(keys=(unsigned.said,)) is not None
        issueeHby.exc.processEscrow()
        assert issueeHby.db.epse.get(keys=(unsigned.said,)) is None

        # Accept the Admit on both peers, clear auxiliary state, and keep the original
        # Grant attachments free of the proof that arrived later.
        issuerHby.psr.parse(ims=bytearray(issuee.replay()))
        issuerHby.psr.parseOneBare(ims=bytearray(admit.raw) + atc, framed=False)
        issueeHby.psr.parseOneBare(ims=bytearray(admit.raw) + atc, framed=False)
        assert issuerHby.db.exns.get(keys=(admit.said,)) is not None
        assert issueeHby.db.exns.get(keys=(admit.said,)) is not None
        assert grant.said not in issueeAux.grants
        assert not issueeAux.requests and not issueeAux.blinders
        assert not issuerAux.requests and not issuerAux.replies
        assert not loadParsedNestedSubstreams(issueeHby, grant.said)[0].bsqs


def test_auxiliary_rejects_pending_grant_after_spurn():
    """A reply to Apply can close the thread while its Grant waits for proof."""
    with (openHby(name="aux-spurn-pending", version=Vrsn_2_0) as hby,
          closing(Regery(hby=hby, name=hby.name, temp=True)) as rgy):
        issuer = hby.makeHab(name="issuer")
        issuee = hby.makeHab(name="issuee")
        auxiliary = loadHandlers(hby, hby.exc, Mock(), rgy=rgy)

        # Accept Apply and put its authenticated Grant in the proof wait.
        rip = regcept(israid=issuer.pre)
        acdc = acdcmap(israid=issuer.pre, iseaid=issuee.pre, regid=rip.said,
                       attribute=dict(d="", role="member"))
        apply, atc = ipexApply(issuee, issuer.pre, "Request issuance",
                                     modifiers=dict(dp=[[[acdc.sad["s"]["$id"], "/", [""]]]]))
        hby.psr.parseOneBare(ims=bytearray(apply.raw) + atc, framed=False)
        grant, atc = ipexGrant(issuer, issuee.pre, "Issue", origin=acdc, apply=apply)
        hby.psr.parseOneBare(ims=bytearray(grant.raw) + atc, framed=False)
        assert grant.said in auxiliary.grants

        # Build a query while Apply is unanswered, then close the thread with Spurn.
        keys = {rip.said: _publicKeys(1)[0]}
        request, requestAtc = dhkeQuery(issuer, grant, keys)
        spurn, atc = ipexSpurn(issuer, "Cancel issuance", apply)
        hby.psr.parseOneBare(ims=bytearray(spurn.raw) + atc, framed=False)
        assert hby.db.erpy.get(keys=(apply.said,)).qb64 == spurn.said
        assert hby.db.epse.get(keys=(grant.said,)) is not None

        # Refuse new and incoming queries before the escrow sweep removes the Grant.
        with pytest.raises(ValidationError, match="locally verified Grant context"):
            dhkeQuery(issuer, grant, keys)
        with pytest.raises(ValidationError, match="requires one live Grant"):
            hby.psr.parseOneBare(ims=bytearray(request.raw) + requestAtc, framed=False)


def test_presentation_admit_uses_newer_registry_proof():
    """Accept a pending Grant after the auxiliary proof verifies the current state."""
    with (openHby(name="aux-presentation-sender", version=Vrsn_2_0) as senderHby,
          openHby(name="aux-presentation-verifier", version=Vrsn_2_0) as verifierHby,
          closing(Regery(hby=senderHby, name=senderHby.name, temp=True)) as senderRgy,
          closing(Regery(hby=verifierHby, name=verifierHby.name, temp=True)) as verifierRgy):
        
        # Create Habs for sender and verifier
        sender = senderHby.makeHab(name="sender")
        verifier = verifierHby.makeHab(name="verifier")
        
        # Load handlers for both
        senderAux = loadHandlers(senderHby, senderHby.exc, Mock(), rgy=senderRgy)
        verifierAux = loadHandlers(verifierHby, verifierHby.exc, Mock(), rgy=verifierRgy)

        # Anchor the issued update and give both peers the initial registry history.
        rip = regcept(israid=sender.pre)
        acdc = acdcmap(israid=sender.pre, iseaid=sender.pre, regid=rip.said,
                       attribute=dict(d="", role="member"))
        issued = Blinder.blind(sn=1, acdc=acdc.said, state="issued")
        first = blindate(regid=rip.said, prior=rip.said, blid=issued.said, sn=1)
        sender.interact(data=[dict(i=rip.said, s=event.sad["n"], d=event.said)
                              for event in (rip, first)])
        
        # Ingest the registry history into both
        for rgy in (senderRgy, verifierRgy):
            rgy.store.accept(rip.said, 0, rip)
            rgy.store.accept(rip.said, 1, first)
        verifierHby.psr.parse(ims=bytearray(sender.replay()))

        # Send an Apply and answer it with a Grant carrying the original issued-state proof.
        apply, atc = ipexApply(verifier, sender.pre, "Present credential",
                                     modifiers=dict(dp=[[[acdc.sad["s"]["$id"], "/", [""]]]]))
        senderHby.psr.parse(ims=bytearray(verifier.replay()))
        for hby in (senderHby, verifierHby):
            hby.psr.parseOneBare(ims=bytearray(apply.raw) + atc, framed=False)
        
        # Build the Grant and have the sender parse it
        artifact = sender.endorse(acdc, bonds=[issued.data], gvrsn=Vrsn_2_0)
        grant, grantAtc = ipexGrant(sender, verifier.pre, "Present", origin=artifact, apply=apply)
        senderHby.psr.parseOneBare(ims=bytearray(grant.raw) + grantAtc, framed=False)
        assert senderHby.db.exns.get(keys=(grant.said,)) is not None

        # Revoke the acdc before the verifier receives the Grant.
        updated = Blinder.blind(sn=2, acdc=acdc.said, state="revoked")
        latest = blindate(regid=rip.said, prior=first.said, blid=updated.said, sn=2)
        sender.interact(data=[dict(i=rip.said, s="2", d=latest.said)])

        # Verifier ingests the latest registry state and tries to accept the Grant
        verifierHby.psr.parse(ims=bytearray(sender.replay()))
        verifierRgy.store.accept(rip.said, 2, latest)
        verifierHby.psr.parseOneBare(ims=bytearray(grant.raw) + grantAtc, framed=False)

        # Assert the Grant is pending because the verifier has not yet 
        # received the proof for the latest state, so the verifier cannot send
        # an Admit until the proof is received
        assert grant.said in verifierAux.grants
        with pytest.raises(ValidationError, match="locally accepted Grant"):
            ipexAdmit(verifier, "Incomplete presentation", grant)

        # Request the disclosure and deliver the signed reply to the sender.
        events = {rip.said: [latest]}
        request, atc = unblindQuery(verifier, grant, events)
        assert request.ked["q"]["x"] == apply.said
        
        # Parse the request and build the reply
        senderHby.psr.parseOneBare(ims=bytearray(request.raw) + atc, framed=False)
        _, nests = senderAux.requests[(apply.said, "/ipex/unblind")]
        reply, atc = unblindReply(sender, grant, request, events, [updated], requestNests=nests)
        
        # Verifier parses the reply
        verifierHby.psr.parseOneBare(ims=bytearray(reply.raw) + atc, framed=False)

        # The proof allows Grant acceptance and supplies the state returned with Admit.
        admit, _, states = ipexAdmit(verifier, "Verified the presentation", grant, returnStates=True)
        assert admit.ked["p"] == grant.said
        
        # Assert that the final state of the acdc is the latest revoked state
        # and not the one from the Grant snapshot, which was the issued state
        state = states[acdc.said]
        assert state.said == latest.said and state.state == "revoked"
        snapshot = verifierHby.db.exrs.get(keys=(grant.said, acdc.said))
        assert snapshot.said == latest.said and snapshot.state == "revoked"
        assert len(loadParsedNestedSubstreams(verifierHby, grant.said)[0].bsqs) == 1


def test_presentation_admit_returns_newer_state_after_grant_acceptance():
    """Return the newer state while keeping the original Grant snapshot."""
    with (openHby(name="aux-presentation-refresh-sender", version=Vrsn_2_0) as senderHby,
          openHby(name="aux-presentation-refresh-verifier", version=Vrsn_2_0) as verifierHby,
          closing(Regery(hby=senderHby, name=senderHby.name, temp=True)) as senderRgy,
          closing(Regery(hby=verifierHby, name=verifierHby.name, temp=True)) as verifierRgy):
        sender = senderHby.makeHab(name="sender")
        verifier = verifierHby.makeHab(name="verifier")
        senderAux = loadHandlers(senderHby, senderHby.exc, Mock(), rgy=senderRgy)
        loadHandlers(verifierHby, verifierHby.exc, Mock(), rgy=verifierRgy)

        # Anchor the issued update and give both peers the initial registry history.
        rip = regcept(israid=sender.pre)
        acdc = acdcmap(israid=sender.pre, iseaid=sender.pre, regid=rip.said,
                       attribute=dict(d="", role="member"))
        issued = Blinder.blind(sn=1, acdc=acdc.said, state="issued")
        first = blindate(regid=rip.said, prior=rip.said, blid=issued.said, sn=1)
        sender.interact(data=[dict(i=rip.said, s=event.sad["n"], d=event.said)
                              for event in (rip, first)])
        
        # Both peers ingest the registry history
        for rgy in (senderRgy, verifierRgy):
            rgy.store.accept(rip.said, 0, rip)
            rgy.store.accept(rip.said, 1, first)
        
        # Both ingest the other's KEL
        verifierHby.psr.parse(ims=bytearray(sender.replay()))
        senderHby.psr.parse(ims=bytearray(verifier.replay()))

        # Send an Apply
        apply, atc = ipexApply(verifier, sender.pre, "Present credential",
                                     modifiers=dict(dp=[[[acdc.sad["s"]["$id"], "/", [""]]]]))
        
        # Both peers parse the Apply
        for hby in (senderHby, verifierHby):
            hby.psr.parseOneBare(ims=bytearray(apply.raw) + atc, framed=False)
        
        # Build the Grant
        artifact = sender.endorse(acdc, bonds=[issued.data], gvrsn=Vrsn_2_0)
        grant, grantAtc = ipexGrant(sender, verifier.pre, "Present", origin=artifact, apply=apply)
        
        # Both peers parse the Grant
        for hby in (senderHby, verifierHby):
            hby.psr.parseOneBare(ims=bytearray(grant.raw) + grantAtc, framed=False)
            assert hby.db.exns.get(keys=(grant.said,)) is not None
        
        # Assert the current state of the acdc based on the Grant
        snapshotKey = (grant.said, acdc.said)
        snapshot = verifierHby.db.exrs.get(keys=snapshotKey)
        assert snapshot.said == first.said and snapshot.state == "issued"

        # Revoke the acdc after the Grant has been accepted
        updated = Blinder.blind(sn=2, acdc=acdc.said, state="revoked")
        latest = blindate(regid=rip.said, prior=first.said, blid=updated.said, sn=2)
        sender.interact(data=[dict(i=rip.said, s="2", d=latest.said)])

        # Learn the anchor and request the disclosure before importing the update.
        verifierHby.psr.parse(ims=bytearray(sender.replay()))

        # Request the disclosure and deliver the signed reply to the verifier.
        events = {rip.said: [latest]}
        request, atc = unblindQuery(verifier, grant, events)
        assert request.ked["q"]["x"] == apply.said
        senderHby.psr.parseOneBare(ims=bytearray(request.raw) + atc, framed=False)
        _, nests = senderAux.requests[(apply.said, "/ipex/unblind")]
        reply, atc = unblindReply(sender, grant, request, events, [updated],
                                  requestNests=nests)
        verifierHby.psr.parseOneBare(ims=bytearray(reply.raw) + atc, framed=False)

        # A valid disclosure for sequence two cannot authorize Admit at sequence one.
        assert verifierRgy.store.headEvent(rip.said).said == first.said
        with pytest.raises(ValidationError, match=f"missing local TEL update {latest.said}"):
            ipexAdmit(verifier, "Incomplete presentation", grant, returnStates=True)

        # Import the update and reuse the reply to verify revocation.
        verifierRgy.store.accept(rip.said, 2, latest)
        admit, _, states = ipexAdmit(verifier, "Verified the presentation", grant,
                                     returnStates=True)
        assert admit.ked["p"] == grant.said
        state = states[acdc.said]
        assert state.said == latest.said and state.state == "revoked"
        assert verifierHby.db.exrs.get(keys=snapshotKey) == snapshot
        assert len(loadParsedNestedSubstreams(verifierHby, grant.said)[0].bsqs) == 1


def test_unblind_reply_consumes_each_proof_once():
    with openHby(name="aux-blid-reuse", version=Vrsn_2_0) as hby:
        sender = hby.makeHab(name="sender")
        verifier = hby.makeHab(name="verifier")
        grant, (regid, _) = _acceptedGrant((hby,), sender, verifier)
        handler = loadHandlers(hby, hby.exc, Mock())

        # Build two successive registry updates that commit to the same BLID.
        proof = Blinder.blind(sn=1)
        first = blindate(regid=regid, prior=regid, blid=proof.said, sn=1)
        second = blindate(regid=regid, prior=first.said, blid=proof.said, sn=2)
        selection = {regid: [first, second]}
        request, _ = unblindQuery(verifier, grant, selection)
        _, nests = handler.requests[(grant.said, "/ipex/unblind")]

        # One matching proof cannot satisfy both updates, even with a second block attached.
        with pytest.raises(ValidationError, match="no unique disclosure"):
            unblindReply(sender, grant, request, selection,
                         [proof, Blinder.blind(sn=2)], requestNests=nests)


def test_unblind_auxiliary_query_and_reply(monkeypatch):
    """Request state across isolated discloser, disclosee, and outsider Haberies."""
    with (openHby(name="aux-unblind-discloser", base="test",
                  version=Vrsn_2_0) as discloserHby,
          openHby(name="aux-unblind-disclosee", base="test",
                  version=Vrsn_2_0) as discloseeHby,
          openHby(name="aux-unblind-outsider", base="test",
                  version=Vrsn_2_0) as outsiderHby,
          closing(Regery(hby=discloseeHby, name=discloseeHby.name, temp=True)) as rgy):
        discloser = discloserHby.makeHab(name="discloser")
        disclosee = discloseeHby.makeHab(name="disclosee")
        outsider = outsiderHby.makeHab(name="outsider")

        # The verifier obtains two real credential-issuer registries from its observer path.
        reg0 = regcept(
            israid=outsider.pre,
            stamp="2026-01-01T00:00:00.000000+00:00")
        reg1 = regcept(
            israid=outsider.pre,
            stamp="2026-01-02T00:00:00.000000+00:00")
        regids = (reg0.said, reg1.said)
        outsider.interact(data=[
            dict(i=reg0.said, s=reg0.sad["n"], d=reg0.said),
            dict(i=reg1.said, s=reg1.sad["n"], d=reg1.said),
        ])

        # Present the outsider's credentials and enable KRAM on the disclosee.
        grant, regids = _acceptedGrant(
            (discloserHby, discloseeHby, outsiderHby), discloser, disclosee,
            acdcIssuer=outsider, childIssuer=outsider,
            acdcIssuee=discloser, childIssuee=discloser, regids=regids)
        discloserAux = loadHandlers(
            hby=discloserHby, exc=discloserHby.exc, notifier=Mock())
        discloseeAux = loadHandlers(
            hby=discloseeHby, exc=discloseeHby.exc, notifier=Mock(), rgy=rgy)
        discloseeHby.cf.put(dict(kram=dict(enabled=True, denials=[], caches={
            "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000]})))
        discloseeHby.kvy.kramer = Kramer(db=discloseeHby.db, cf=discloseeHby.cf,
                                         cues=discloseeHby.kvy.cues)
        assert discloseeHby.kvy.kramer.enabled

        # The discloser needs the disclosee's KEL to authenticate the query.
        discloserHby.psr.parse(ims=bytearray(disclosee.replay()))

        # Use the actual registry-bound ACDCs disclosed by the accepted Grant.
        grantAcdcs = {}
        for nest in loadParsedNestedSubstreams(discloseeHby, grant.said):
            acdc = nest["serder"] if isinstance(nest, dict) else nest.serder
            grantAcdcs[acdc.regid] = acdc
        reg0Acdc = grantAcdcs[regids[0]]
        reg1Acdc = grantAcdcs[regids[1]]

        # Registry zero ends in a newer non-vacuous issued event.
        reg0Issued = Blinder.blind(sn=1, acdc=reg0Acdc.said, state="issued")
        reg0Event1 = blindate(
            regid=regids[0], prior=regids[0], blid=reg0Issued.said, sn=1)
        reg0Updated = Blinder.blind(sn=2, acdc=reg0Acdc.said, state="issued")
        reg0Event2 = blindate(
            regid=regids[0], prior=reg0Event1.said,
            blid=reg0Updated.said, sn=2)

        # Registry one ends in a vacuous event that leaves its issued binding in effect.
        reg1Issued = Blinder.blind(sn=1, acdc=reg1Acdc.said, state="issued")
        reg1Event1 = blindate(
            regid=regids[1], prior=regids[1], blid=reg1Issued.said, sn=1)
        reg1Vacuous = Blinder.blind(sn=2)
        reg1Event2 = blindate(
            regid=regids[1], prior=reg1Event1.said,
            blid=reg1Vacuous.said, sn=2)

        # The credential issuer anchors every registry update in its KEL.
        outsider.interact(data=[
            dict(i=regids[0], s=reg0Event1.sad["n"], d=reg0Event1.said),
            dict(i=regids[0], s=reg0Event2.sad["n"], d=reg0Event2.said),
            dict(i=regids[1], s=reg1Event1.sad["n"], d=reg1Event1.said),
            dict(i=regids[1], s=reg1Event2.sad["n"], d=reg1Event2.said),
        ])

        # The verifier already has the issuer's KEL for the registry anchors.
        discloseeHby.psr.parse(ims=bytearray(outsider.replay()))
        for rip, updates in ((reg0, (reg0Event1, reg0Event2)),
                             (reg1, (reg1Event1, reg1Event2))):
            for sn, event in enumerate((rip, *updates)):
                rgy.store.accept(rip.said, sn, event)

        # The anchored events still need disclosures before the verifier can Admit.
        with pytest.raises(ValidationError, match="verified state"):
            ipexAdmit(disclosee, "Too early", grant)

        events = {
            regids[0]: [reg0Event1, reg0Event2],
            regids[1]: [reg1Event1, reg1Event2],
        }

        # The disclosee requests and nests every registry event it cannot unblind.
        request, requestAtc = unblindQuery(disclosee, grant, events)
        requested = {
            regids[0]: [reg0Event1.said, reg0Event2.said],
            regids[1]: [reg1Event1.said, reg1Event2.said],
        }
        assert request.ked["r"] == request.ked["rr"] == "/ipex/unblind"
        assert request.ked["q"] == dict(x=grant.said, re=requested)
        assert requestAtc

        # Process the signed request and retain its events until the Grant closes.
        requestStream = bytearray(request.raw) + requestAtc
        discloserHby.psr.parse(ims=requestStream, framed=False)
        assert requestStream == bytearray()
        key = (grant.said, "/ipex/unblind")
        storedRequest, discloserRequestNests = discloserAux.requests[key]
        assert storedRequest.said == request.said
        assert len(discloserRequestNests) == 4
        assert vetAuxiliary(
            discloserHby, request, grant,
            nests=discloserRequestNests) == requested
        with pytest.raises(ValidationError, match="attachments do not match"):
            vetAuxiliary(discloserHby, request, grant)

        # Registry zero needs only the head proof. Registry one's vacuous head
        # also needs the preceding issued-state proof.
        returned = {
            regids[0]: [reg0Event2.said],
            regids[1]: [reg1Event1.said, reg1Event2.said],
        }
        proofs = [reg0Updated, reg1Issued, reg1Vacuous]
        response, responseAtc = unblindReply(
            discloser, grant, request, returned, proofs,
            requestNests=discloserRequestNests)
        disclosed = {
            regids[0]: [reg0Event2.said],
            regids[1]: [reg1Event1.said, reg1Event2.said],
        }
        assert response.ked["a"] == dict(x=grant.said, re=disclosed)
        assert responseAtc

        # The reply arrives before the verifier has the presenter's signing KEL.
        decode = Mock(wraps=regeventing.loadBlindProofs)
        monkeypatch.setattr(regeventing, "loadBlindProofs", decode)
        responseStream = bytearray(response.raw) + responseAtc
        with pytest.raises(MissingSenderKeyStateError):
            discloseeHby.psr.parseOneBare(ims=responseStream, framed=False)
        assert responseStream == bytearray()
        assert key not in discloseeAux.replies
        assert discloseeHby.kvy.cues[-1] == dict(kin="keystate", aid=discloser.pre, sn=0)

        # Only redelivery after learning the signer's KEL accepts the reply.
        discloseeHby.psr.parse(ims=bytearray(discloser.replay()))
        discloseeHby.kvy.processEscrows()
        assert key not in discloseeAux.replies
        discloseeHby.psr.parseOneBare(
            ims=bytearray(response.raw) + responseAtc, framed=False)
        storedRequest, verifierRequestNests = discloseeAux.requests[key]
        storedResponse, storedProofs = discloseeAux.replies[key]
        assert storedRequest.said == request.said
        assert storedResponse.said == response.said
        assert len(verifierRequestNests) == 4
        assert len(storedProofs) == 3

        # Decode proofs once on acceptance. Keep the reply and proofs in memory.
        decode.assert_called_once()
        db = discloseeHby.db
        msgKey = (discloser.pre, response.said)
        assert db.kramMSGC.get(msgKey) is None
        assert db.kramPMKM.get(msgKey) is None
        assert not db.kramBSQS.get(msgKey)
        assert not db.kramBSSS.get(msgKey)
        assert db.rpys.get(keys=(response.said,)) is None

        # The query retains both histories. Only the first registry's older proof is absent.
        reg0Updates = [nest["serder"] for nest in verifierRequestNests[:2]]
        reg1Updates = [nest["serder"] for nest in verifierRequestNests[2:]]
        retainedProofs = {proof.said: proof for proof in storedProofs}
        assert retainedProofs.keys() == {event.sad["b"] for event in reg0Updates[1:] + reg1Updates}
        reg1VacuousState = retainedProofs[reg1Updates[-1].sad["b"]]
        assert reg1VacuousState.acdc == ""
        assert reg1VacuousState.state == ""

        # Registry verification checks the chain, the KEL anchors, and the effective state.
        reg0State = regeventing.vetBinds(
            rip=reg0,
            updates=reg0Updates,
            db=discloseeHby.db,
            blinders=storedProofs,
            target=reg0Acdc.said,
            controller=outsider.pre,
            acdc=reg0Acdc)
        reg1State = regeventing.vetBinds(
            rip=reg1,
            updates=reg1Updates,
            db=discloseeHby.db,
            blinders=storedProofs,
            target=reg1Acdc.said,
            controller=outsider.pre,
            acdc=reg1Acdc)
        assert reg0State.state == reg1State.state == "issued"
        assert reg0State.binding == reg1State.binding == "mutual"

        # Admit after verifying both registry states and check cleanup on each peer.
        admission, _ = ipexAdmit(
            disclosee, "Accept presentation", grant, recp=discloser.pre)
        IpexHandler(resource="/ipex/admit", hby=discloserHby,
                    notifier=Mock()).handle(admission)
        IpexHandler(resource="/ipex/admit", hby=discloseeHby,
                    notifier=Mock()).handle(admission)
        assert key not in discloserAux.requests
        assert key not in discloserAux.replies
        assert key not in discloseeAux.requests
        assert key not in discloseeAux.replies

        # A reply body needs its attached disclosures to pass validation.
        with pytest.raises(ValidationError, match="exactly one block"):
            vetAuxiliary(
                discloseeHby, response, grant, request,
                requestNests=verifierRequestNests)

        # A nonparticipant cannot request or disclose registry state.
        with pytest.raises(ValidationError, match="Grant Disclosee"):
            unblindQuery(outsider, grant, events)
        with pytest.raises(ValidationError, match="Grant Discloser"):
            unblindReply(outsider, grant, request, returned, proofs,
                         requestNests=verifierRequestNests)

        # A proof for a later event cannot expand the signed request's selection.
        unrequestedProof = Blinder.blind(sn=3)
        unrequestedEvent = blindate(
            regid=regids[0], prior=reg0Event2.said,
            blid=unrequestedProof.said, sn=3)
        unrequested = {regids[0]: [unrequestedEvent]}
        with pytest.raises(ValidationError, match="unrequested event"):
            unblindReply(discloser, grant, request, unrequested,
                         [unrequestedProof],
                         requestNests=verifierRequestNests)

        # Check both a missing disclosure and one with the wrong commitment.
        with pytest.raises(ValidationError, match="exactly one block"):
            unblindReply(discloser, grant, request, returned, proofs[:-1],
                         requestNests=verifierRequestNests)

        wrongProofs = [Blinder.blind(sn=4), reg1Issued, reg1Vacuous]
        with pytest.raises(ValidationError, match="no unique disclosure"):
            unblindReply(discloser, grant, request, returned, wrongProofs,
                         requestNests=verifierRequestNests)


def test_auxiliary_validation_rejects_wrong_context():
    """Reject invalid context across issuer, issuee, and presenter Haberies."""
    with (openHby(name="aux-invalid-issuer", base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="aux-invalid-issuee", base="test",
                  version=Vrsn_2_0) as issueeHby,
          openHby(name="aux-invalid-presenter", base="test",
                  version=Vrsn_2_0) as presenterHby):
        issuer = issuerHby.makeHab(name="issuer")
        issuee = issueeHby.makeHab(name="issuee")
        presenter = presenterHby.makeHab(name="presenter")

        # Seed the issuance Grant and build an event from an unrelated registry.
        grant, regids = _acceptedGrant(
            (issuerHby, issueeHby), issuer, issuee)
        foreign = Diger(ser=b"foreign-registry").qb64
        foreignProof = Blinder.blind(sn=1)
        foreignEvent = blindate(
            regid=foreign, prior=foreign, blid=foreignProof.said, sn=1)

        # A request cannot reach outside registries disclosed by the Grant.
        with pytest.raises(ValidationError, match="outside the Grant"):
            unblindQuery(issuee, grant, {foreign: [foreignEvent]})

        # Queries must attach bup event bodies, not SAIDs or other objects.
        with pytest.raises(ValidationError, match="requires bup serders"):
            unblindQuery(issuee, grant, {regids[0]: [foreignEvent.said]})
        with pytest.raises(ValidationError, match="requires bup serders"):
            unblindQuery(issuee, grant, {regids[0]: [foreignEvent.diger]})
        credential = acdcmap(israid=issuer.pre, regid=regids[0],
                             attribute=dict(d="", role="member"))
        with pytest.raises(ValidationError, match="requires bup serders"):
            unblindQuery(issuee, grant, {regids[0]: [credential]})

        # Keep the keys and registries valid but point the query at a different exchange.
        malformedPublicKeys = _publicKeys(7)
        malformed = query(pre=issuer.pre,
                          route="/ipex/dhke",
                          replyRoute="/ipex/dhke",
                          query=dict(x=Diger(ser=b"wrong-exchange").qb64,
                                     pk={
                                         regids[0]: malformedPublicKeys[0].qb64,
                                         regids[1]: malformedPublicKeys[1].qb64,
                                     }),
                          pvrsn=Vrsn_2_0,
                          gvrsn=Vrsn_2_0,
                          kind=issuer.kever.serder.kind)
        with pytest.raises(ValidationError, match="wrong IPEX exchange"):
            vetAuxiliary(issueeHby, malformed, grant)

        # A presenter may disclose an ACDC but cannot perform issuance DHKE.
        presentation, presentationRegids = _acceptedGrant(
            (presenterHby, issueeHby), presenter, issuee, acdcIssuer=issuer)
        presentationPublicKeys = _publicKeys(9)
        with pytest.raises(ValidationError, match="direct issuance Grant"):
            dhkeQuery(presenter, presentation, {
                presentationRegids[0]: presentationPublicKeys[0],
                presentationRegids[1]: presentationPublicKeys[1],
            })

        # An issuer presenting an existing ACDC to a verifier is not issuance.
        issuerPresentation, issuerPresentationRegids = _acceptedGrant(
            (issuerHby, presenterHby), issuer, presenter,
            acdcIssuee=issuee, childIssuee=issuee)
        with pytest.raises(ValidationError, match="direct issuance Grant"):
            dhkeQuery(issuer, issuerPresentation, {
                issuerPresentationRegids[0]: presentationPublicKeys[0],
                issuerPresentationRegids[1]: presentationPublicKeys[1],
            })

        # Once answered, the Grant is closed to new auxiliary exchanges.
        issuerHby.db.erpy.pin(keys=(grant.said,),
                              val=Saider(qb64=Diger(ser=b"response").qb64))
        closedPublicKeys = _publicKeys(11)
        with pytest.raises(ValidationError, match="live Grant"):
            dhkeQuery(issuer, grant, {
                regids[0]: closedPublicKeys[0],
                regids[1]: closedPublicKeys[1],
            })


@pytest.mark.parametrize("enableKram", [False, True], ids=["no-kram", "kram"])
def test_auxiliary_runtime_authenticates_query_sender(enableKram):
    """Reject unsigned and foreign queries, and drop deliveries with stale local state."""
    with (openHby(name="aux-auth-issuer", base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="aux-auth-issuee", base="test",
                  version=Vrsn_2_0) as issueeHby,
          openHby(name="aux-auth-outsider", base="test",
                  version=Vrsn_2_0) as outsiderHby):
        
        # Require both issuer signatures so a later delivery can test the threshold.
        issuer = issuerHby.makeHab(name="issuer", icount=2, isith="2", ncount=2, nsith="2")
        issuee = issueeHby.makeHab(name="issuee")
        outsider = outsiderHby.makeHab(name="outsider")
        
        # Set up Grant and registries
        grant, regids = _acceptedGrant((issuerHby, issueeHby), issuer, issuee)
        loadHandlers(hby=issuerHby, exc=issuerHby.exc, notifier=Mock())

        # Set up fake notifier and load handlers for issuee
        notifier = Mock()
        issueeAux = loadHandlers(hby=issueeHby, exc=issueeHby.exc, notifier=notifier)

        # Share the issuer's inception, and have the issuer rotate 
        # to create a new key state for the issuee to fetch.
        issueeHby.psr.parse(ims=bytearray(issuer.replay()))
        issuer.rotate()

        # Set up public keys for the issuer and build a DHKE query
        issuerPublicKeys = _publicKeys(13)
        request, requestAtc = dhkeQuery(issuer, grant, {
            regids[0]: issuerPublicKeys[0],
            regids[1]: issuerPublicKeys[1],
        })

        # Reject a query endorsed by the outsider and one delivered without attachments
        forgedRequest = outsider.endorse(request, framed=False, gvrsn=Vrsn_2_0)

        with pytest.raises(MissingSignatureError, match="foreign signature group"):
            issueeHby.psr.parseOneBare(ims=forgedRequest, framed=False)

        with pytest.raises(ValidationError, match="Missing attached requester"):
            issueeHby.kvy.processMsg(dict(serder=request))

        # Run the remaining deliveries with and without KRAM.
        db = issueeHby.db
        if enableKram:
            issueeHby.cf.put(dict(kram=dict(enabled=True, denials=[], caches={
                "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000]})))
            issueeHby.kvy.kramer = Kramer(db=db, cf=issueeHby.cf, cues=issueeHby.kvy.cues)
            assert issueeHby.kvy.kramer.enabled

        # A copied signature with a forged distant KEL reference can request
        # only the next event beyond the verifier's accepted inception.
        stream = bytes(request.raw) + requestAtc
        parsed = issueeHby.psr.parseOneBare(
            ims=bytearray(stream), framed=False, processive=False)
        prefixer, _, diger, sigers = parsed.tsgs[0]
        futureGroup = (prefixer, Number(num=0x10000), diger, sigers)
        futureStream = messagize(request, tsgs=[futureGroup], gvrsn=Vrsn_2_0)
        with pytest.raises(MissingSenderKeyStateError):
            issueeHby.psr.parseOneBare(ims=futureStream, framed=False)
        assert issueeHby.kvy.cues[-1] == dict(kin="keystate", aid=issuer.pre, sn=1)
        assert not issueeAux.requests

        # A known but invalid signature group cannot use the future group to
        # force another fetch.
        known = issueeHby.db.kevers[issuer.pre].lastEst
        knownGroup = (prefixer, Number(num=known.s), Diger(qb64=known.d), sigers)
        invalidStream = messagize(request, tsgs=[knownGroup, futureGroup], gvrsn=Vrsn_2_0)
        cueCount = len(issueeHby.kvy.cues)
        if enableKram:
            issueeHby.psr.parseOneBare(ims=invalidStream, framed=False)
        else:
            with pytest.raises(MissingSignatureError, match="invalid sender signature"):
                issueeHby.psr.parseOneBare(ims=invalidStream, framed=False)
        assert len(issueeHby.kvy.cues) == cueCount
        assert not issueeAux.requests

        if enableKram:
            # KRAM drops an expired message before its unverified KEL hint.
            stale = query(pre=issuer.pre, route="/ipex/dhke",
                          replyRoute="/ipex/dhke", query=request.ked["q"],
                          stamp="2020-01-01T00:00:00.000000+00:00",
                          pvrsn=Vrsn_2_0, gvrsn=Vrsn_2_0, kind=request.kind)
            staleStream = messagize(stale, tsgs=[futureGroup], gvrsn=Vrsn_2_0)
            issueeHby.psr.parseOneBare(ims=staleStream, framed=False)
            assert len(issueeHby.kvy.cues) == cueCount

        # The query cues the issuee to fetch the missing rotation at sn=1
        with pytest.raises(MissingSenderKeyStateError):
            issueeHby.psr.parseOneBare(ims=bytearray(stream), framed=False)
        
        # Assert no requests are pending and the cue is here
        assert not issueeAux.requests
        assert issueeHby.kvy.cues[-1] == dict(kin="keystate", aid=issuer.pre, sn=1)

        # Importing the KEL and processing escrows leaves redelivery to the application.
        issueeHby.psr.parse(ims=bytearray(issuer.replay()))
        issueeHby.kvy.processEscrows()
        assert not issueeAux.requests   # Still no requests pending

        msgKey = (issuer.pre, request.said)
        if enableKram:
            # Send each signature separately and check that KRAM accumulates neither.
            parsed = issueeHby.psr.parseOneBare(ims=bytearray(stream), framed=False, processive=False)
            prefixer, number, diger, sigers = parsed.tsgs[0]
            for siger in sigers:
                partial = messagize(request, tsgs=[(prefixer, number, diger, [siger])],
                                    gvrsn=Vrsn_2_0)
                issueeHby.psr.parseOneBare(ims=partial, framed=False)
            assert not issueeAux.requests
            assert db.kramPMKM.get(msgKey) is None
            assert not db.kramPMKS.get(msgKey)
            assert db.kramPMSK.get(msgKey) is None

        # Redeliver both signatures and check for an in-memory cue without a stored notice.
        issueeHby.psr.parseOneBare(ims=bytearray(stream), framed=False)
        key = (grant.said, "/ipex/dhke")
        assert issueeAux.requests[key][0].said == request.said
        assert issueeHby.kvy.cues[-1] == dict(
            kin="auxiliary", r="/qry/ipex/dhke", d=request.said, x=grant.said)
        assert db.kramMSGC.get(msgKey) is None
        notifier.add.assert_not_called()

        # A duplicate query does not emit another auxiliary cue.
        cueCount = len(issueeHby.kvy.cues)
        issueeHby.psr.parseOneBare(ims=bytearray(stream), framed=False)
        assert len(issueeHby.kvy.cues) == cueCount

        # Database lifecycle does not own or erase process-local correlation.
        issueeHby.db.close()
        issueeHby.db.reopen(reuse=True)
        assert issueeAux.requests[key][0].said == request.said
