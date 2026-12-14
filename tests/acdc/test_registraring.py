# -*- encoding: utf-8 -*-
"""tests.acdc.test_registraring module"""

from dataclasses import replace
from types import SimpleNamespace

import pytest

from keri import Vrsn_2_0
from keri.acdc import (Registry, Regery, Registrar, acdcmap,
                       blindate as regbup, regcept, regeventing)
from keri.acdc.regbasing import RegBaser
from keri.app import openHby
from keri.core import Blinder, BoundState, Diger, Noncer, Number, Parser, SerderACDC
from keri.kering import (ConfigurationError, MissingAnchorError,
                         MisregistryError, ValidationError)
from keri.sit import Siter


def _anchor(hab, registry, serder):
    """Seal one registry event in the habitat KEL and commit it to the registry store."""

    # Build the KEL seal that points at this registry event
    seal = dict(i=registry.regk, s=serder.sad["n"], d=serder.said)

    # Commit that seal into the habitat's KEL as a real anchoring event
    hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)

    # Feed the new KEL event back through the registry service
    assert registry.anchorMsg(serder.said) is True

    # Return the original registry event for test setup
    return serder


def test_bulk_registrar_publishes_only_finalized_events(monkeypatch):
    """Published reads hide staged TELs until the master batch is final."""
    with openHby(name="bulk-registrar-publication", version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="issuer")
        rgy = Regery(hby=hby, name=hby.name, temp=True)
        try:
            registrar = Registrar(rgy)

            # Anchor the master registry
            masterReg = registrar.makeRegistry("master", hab.pre)
            master = rgy.store.event(masterReg.regk)
            _anchor(hab, masterReg, master)

            # makeRegistry ingests each child rip, but leaves it unpublished.
            firstReg = registrar.makeRegistry("first", hab.pre)
            secondReg = registrar.makeRegistry("second", hab.pre)
            first, firstPublished = registrar.privateHead(masterReg, firstReg)
            second, secondPublished = registrar.privateHead(masterReg, secondReg)

            assert first.said == firstReg.regk and firstPublished is False
            assert second.said == secondReg.regk and secondPublished is False
            assert registrar.publishedTel(masterReg, firstReg) == ()
            assert registrar.publishedTel(masterReg, secondReg) == ()

            # Reject duplicate leaves, then stage both child inceptions.
            with pytest.raises(ValidationError, match="inception is already accepted"):
                registrar.stageBulk(masterReg, [first, first])
            batch = registrar.stageBulk(
                masterReg, [first, second], tuid=Noncer(raw=b"bulk-registrar-1"))

            # No TEL heads are published until the master batch is finished
            assert registrar.publishedBulk(masterReg, batch.event.said) is None
            assert registrar.publishedBatches(masterReg) == ()
            assert registrar.bulkStatus(masterReg, batch.event.said).phase == "awaiting-anchor"
            with pytest.raises(ConfigurationError, match="pending batch"):
                registrar.stageBulk(masterReg, [first, second])
            with pytest.raises(MissingAnchorError):
                registrar.finalizeBulk(batch)
            assert registrar.publishedTel(masterReg, masterReg) == ()

            # The KEL seal commit the master before the batch is public.
            hab.interact(data=[batch.seal])
            masterReg.processEscrows()
            assert registrar.bulkStatus(masterReg, batch.event.said).phase == "anchored"
            assert rgy.store.headEvent(master.said).said == batch.event.said
            assert registrar.publishedTel(masterReg, firstReg) == ()
            assert registrar.publishedTel(masterReg, masterReg) == ()

            # Finalization releases the signed batch and both child TELs.
            response, stream = registrar.finalizeBulk(batch)
            parsed = Parser(version=Vrsn_2_0).parse(
                ims=bytearray(stream), framed=False, processive=False)[0]
            assert parsed.serder.said == response.said
            assert len(parsed.tabs) == 1
            assert [tab.info.qb64 for tab in parsed.tabs[0][1:]] == [first.said, second.said]
            assert registrar.publishedBulk(masterReg, batch.event.said) == bytes(stream)
            assert registrar.bulkStatus(masterReg, batch.event.said).phase == "published"
            assert registrar.publishedBatches(masterReg)[0].children == (first, second)
            assert [event.said for event in registrar.publishedTel(masterReg, masterReg)] == [
                master.said, batch.event.said]
            assert [event.said for event in registrar.publishedTel(masterReg, firstReg)] == [first.said]
            assert [event.said for event in registrar.publishedTel(masterReg, secondReg)] == [second.said]
            assert rgy.store.anchor(first.said) is None
            assert rgy.store.anchor(second.said) is None
            private, published = registrar.privateHead(masterReg, firstReg)
            assert private.said == first.said and published is True

            # Create two issuance events for the next batch.
            firstAcdc = acdcmap(israid=hab.pre, regid=first.said,
                                attribute=dict(d="", role="first"), iseaid=hab.pre)
            secondAcdc = acdcmap(israid=hab.pre, regid=second.said,
                                 attribute=dict(d="", role="second"), iseaid=hab.pre)
            _, firstIssue = registrar.issue(firstReg, firstAcdc)
            _, secondIssue = registrar.issue(secondReg, secondAcdc)
            oldRoot = rgy._bulkStates[master.said].tree.root.said.qb64

            # A failed staged insertion must leave the committed tree alone.
            mainTree = rgy._bulkStates[master.said].tree
            insert = Siter.insert

            def rejectSecondLeaf(tree, *, info):
                if info.qb64 == secondIssue.said:
                    return None
                return insert(tree, info=info)

            with monkeypatch.context() as patch:
                patch.setattr(Siter, "insert", rejectSecondLeaf)
                with pytest.raises(ValidationError, match="repeats a SIT leaf"):
                    registrar.stageBulk(masterReg, [firstIssue, secondIssue])
            assert mainTree.root.said.qb64 == oldRoot
            assert master.said not in rgy._bulkPending

            # A failed master update must restore the working SIT.
            def failMasterBlind(target, state, **kwa):
                raise RuntimeError("master update failed")

            with monkeypatch.context() as patch:
                patch.setattr(masterReg._eventer, "_blind", failMasterBlind)
                with pytest.raises(RuntimeError, match="master update failed"):
                    registrar.stageBulk(masterReg, [firstIssue, secondIssue])
            assert rgy._bulkStates[master.said].tree.root.said.qb64 == oldRoot
            assert master.said not in rgy._bulkPending

            # Staging advances only the pending SIT; the committed root stays put.
            update = registrar.stageBulk(masterReg, [firstIssue, secondIssue])
            assert update.mainRoot != batch.mainRoot
            assert rgy._bulkStates[master.said].tree.root.said.qb64 == oldRoot
            assert rgy._bulkPending[master.said][1].root.said.qb64 == update.mainRoot
            assert rgy._bulkPending[master.said][1].cntLeaf() == 4
            assert rgy._bulkStates[master.said].tree.getNode(
                Diger(qb64=update.mainRoot)) is None
            assert rgy._bulkStates[master.said].head == batch.event.said
            assert registrar.publishedBulk(masterReg, batch.event.said) == bytes(stream)
            assert registrar.publishedBulk(masterReg, update.event.said) is None
            assert [item.event.said for item in registrar.publishedBatches(masterReg)] == [
                batch.event.said]

            # Issuer can still read the private head of the first child TEL
            private, published = registrar.privateHead(masterReg, firstReg)
            assert private.said == firstIssue.said and published is False

            # publishedTel still returns only the first child TEL not the issued updates
            assert [event.said for event in registrar.publishedTel(masterReg, firstReg)] == [first.said]

            # The second batch becomes public only after finalization.
            hab.interact(data=[update.seal])
            masterReg.processEscrows()
            assert [event.said for event in registrar.publishedTel(masterReg, masterReg)] == [
                master.said, batch.event.said]
            registrar.finalizeBulk(update)
            publishedBatches = registrar.publishedBatches(masterReg)
            assert [item.event.said for item in publishedBatches] == [
                batch.event.said, update.event.said]
            assert registrar.publishedBatches(masterReg, afterMasterSn=1) == (publishedBatches[1],)
            assert registrar.publishedBatches(masterReg, afterMasterSn=2) == ()
            assert [event.said for event in registrar.publishedTel(masterReg, firstReg)] == [
                first.said, firstIssue.said]
            assert [event.said for event in registrar.publishedTel(masterReg, secondReg, sn=1)] == [
                secondIssue.said]
            assert rgy.store.anchor(firstIssue.said) is None
            assert rgy.store.anchor(secondIssue.said) is None

            # Issuer can still read the private head of the first child TEL
            private, published = registrar.privateHead(masterReg, firstReg)
            assert private.said == firstIssue.said and published is True

            # The master proof binds the cumulative SIT root.
            assert update.blinder.clan is BoundState
            assert update.blinder.bd == update.mainRoot
            assert rgy._bulkStates[master.said].tree.root.said.qb64 == update.mainRoot

            # An independent observer verifies both batches from published data.
            with openHby(name="bulk-registrar-observer", version=Vrsn_2_0) as observer:
                observer.makeHab(name="observer")
                with pytest.raises(MissingAnchorError):
                    regeventing.ingestSitBatch(publishedBatches[0], db=observer.db)
                observer.psr.parse(ims=bytearray(hab.replay()))
                initial = regeventing.ingestSitBatch(publishedBatches[0], db=observer.db)
                assert initial.mainRoot == batch.mainRoot
                oldProof, kind = initial.tree.prove(
                    info=Noncer(nonce=first.said), full=False)
                assert kind is True
                with pytest.raises(ValidationError, match="previous SIT frontier"):
                    regeventing.ingestSitBatch(
                        publishedBatches[1], db=observer.db,
                        previous=replace(initial, mainRoot=first.said))
                assert initial.tree.root.said.qb64 == batch.mainRoot
                current = regeventing.ingestSitBatch(
                    publishedBatches[1], db=observer.db, previous=initial)
                assert current is initial
                assert current.mainRoot == update.mainRoot
                assert {regid: head.said for regid, (_, head) in current.registries.items()} == {
                    first.said: firstIssue.said, second.said: secondIssue.said}

                # A verifier checks one inclusion branch using its own KEL.
                with openHby(name="bulk-sit-proof-verifier", version=Vrsn_2_0) as verifier:
                    verifier.makeHab(name="verifier")
                    proof, kind = current.tree.prove(
                        info=Noncer(nonce=firstIssue.said), full=False)
                    assert kind is True
                    with pytest.raises(MissingAnchorError):
                        regeventing.vetSitProof(
                            firstIssue, proof, master=master,
                            updates=(batch.event, update.event),
                            blinder=update.blinder, db=verifier.db)
                    verifier.psr.parse(ims=bytearray(hab.replay()))
                    with pytest.raises(MissingAnchorError):
                        regeventing.vetAnchor(firstIssue, db=verifier.db,
                                              issuer=hab.pre)
                    assert regeventing.vetSitProof(
                        firstIssue, proof, master=master,
                        updates=(batch.event, update.event),
                        blinder=update.blinder, db=verifier.db) is True
                    assert regeventing.vetSitProof(
                        first, oldProof, master=master,
                        updates=(batch.event,),
                        blinder=batch.blinder, db=verifier.db) is True
                    with pytest.raises(ValidationError, match="authenticated root"):
                        regeventing.vetSitProof(
                            first, oldProof, master=master,
                            updates=(batch.event, update.event),
                            blinder=update.blinder, db=verifier.db)
                    with pytest.raises(ValidationError, match="child event"):
                        regeventing.vetSitProof(
                            secondIssue, proof, master=master,
                            updates=(batch.event, update.event),
                            blinder=update.blinder, db=verifier.db)
                with pytest.raises(ValidationError, match="SIT leaves"):
                    regeventing.ingestSitBatch(
                        replace(publishedBatches[0], children=(second, first)),
                        db=observer.db)
                with pytest.raises(ValidationError, match="first SIT batch"):
                    regeventing.ingestSitBatch(publishedBatches[1], db=observer.db)
        finally:
            rgy.close()


def test_bulk_publication_and_observer_state_reopen(tmp_path):
    """Finalized batches restore issuer reads and observer proofs after reopen."""
    with (openHby(name="bulk-durable-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="bulk-durable-observer", version=Vrsn_2_0) as observerHby):
        issuer = issuerHby.makeHab(name="issuer")
        observerHby.makeHab(name="observer")
        issuerRgy = Regery(hby=issuerHby, baser=RegBaser(
            name="bulk-durable-issuer-reg", temp=False,
            headDirPath=str(tmp_path)))
        observerRgy = Regery(hby=observerHby, baser=RegBaser(
            name="bulk-durable-observer-reg", temp=False,
            headDirPath=str(tmp_path)))
        try:
            registrar = Registrar(issuerRgy)
            master = registrar.makeRegistry("master", issuer.pre)
            _anchor(issuer, master, issuerRgy.store.event(master.regk))
            child = registrar.makeRegistry("child", issuer.pre)
            childRip = issuerRgy.store.event(child.regk)
            creation = registrar.stageBulk(master, [childRip])
            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)

            acdc = acdcmap(israid=issuer.pre, regid=child.regk,
                           attribute=dict(d="", role="durable"), iseaid=issuer.pre)
            _, issued = registrar.issue(child, acdc)
            issuance = registrar.stageBulk(master, [issued])
            issuer.interact(data=[issuance.seal])
            registrar.finalizeBulk(issuance)

            observerHby.psr.parse(ims=bytearray(issuer.replay()))
            first, second = registrar.publishedBatches(master)
            observerRgy.ingestSitBatch(first)
            observerRgy.ingestSitBatch(second)
            masterId, childId = master.regk, child.regk
        finally:
            observerRgy.close()
            issuerRgy.close()

        reopenedIssuer = Regery(hby=issuerHby, baser=RegBaser(
            name="bulk-durable-issuer-reg", temp=False,
            headDirPath=str(tmp_path)))
        reopenedObserver = Regery(hby=observerHby, baser=RegBaser(
            name="bulk-durable-observer-reg", temp=False,
            headDirPath=str(tmp_path)))
        try:
            registrar = Registrar(reopenedIssuer)
            master = reopenedIssuer.registryByName("master")
            child = reopenedIssuer.registryByName("child")
            assert master.regk == masterId and child.regk == childId
            assert [batch.event.said for batch in registrar.publishedBatches(master)] == [
                creation.event.said, issuance.event.said]
            assert [event.said for event in registrar.publishedTel(master, child)] == [
                childRip.said, issued.said]
            assert registrar.publishedSitProof(master, issued.said) is not None
            assert reopenedIssuer._bulkStates[masterId].tree.store is reopenedIssuer.baser.sits
            assert reopenedObserver.sitStates[masterId].mainRoot == issuance.mainRoot
            assert reopenedObserver.sitStates[masterId].tree.store is reopenedObserver.baser.sits
            assert reopenedObserver.store.headEvent(childId).said == issued.said

            proof = reopenedObserver.sitProofs[issued.said]
            assert regeventing.vetSitProof(
                issued, proof.path, master=proof.master,
                updates=proof.updates, blinder=proof.blinder,
                db=observerHby.db) is True

            # The restored main tree can accept the next batch.
            _, revoked = registrar.issue(child, acdc, state="revoked")
            revocation = registrar.stageBulk(master, [revoked])
            issuer.interact(data=[revocation.seal])
            registrar.finalizeBulk(revocation)
            assert len(registrar.publishedBatches(master)) == 3
            observerHby.psr.parse(ims=bytearray(issuer.replay()))
            reopenedObserver.ingestSitBatch(registrar.publishedBatches(master)[2])
            assert reopenedObserver.sitStates[masterId].mainRoot == revocation.mainRoot
            assert reopenedObserver.store.headEvent(childId).said == revoked.said
        finally:
            reopenedObserver.baser.close(clear=True)
            reopenedIssuer.baser.close(clear=True)


def test_bulk_reopen_infers_local_and_observed_masters(tmp_path):
    """One store restores owned batches as issuer and foreign batches as observer."""
    with (openHby(name="bulk-mixed-local", version=Vrsn_2_0) as localHby,
          openHby(name="bulk-mixed-foreign", version=Vrsn_2_0) as foreignHby):
        local = localHby.makeHab(name="local")
        foreign = foreignHby.makeHab(name="foreign")
        localRgy = Regery(hby=localHby, baser=RegBaser(
            name="bulk-mixed-store", temp=False, headDirPath=str(tmp_path)))
        foreignRgy = Regery(hby=foreignHby, name="bulk-mixed-foreign", temp=True)
        try:
            localRegistrar = Registrar(localRgy)
            localMaster = localRegistrar.makeRegistry("local-master", local.pre)
            _anchor(local, localMaster, localRgy.store.event(localMaster.regk))
            localChild = localRegistrar.makeRegistry("local-child", local.pre)
            localBatch = localRegistrar.stageBulk(
                localMaster, [localRgy.store.event(localChild.regk)])
            local.interact(data=[localBatch.seal])
            localRegistrar.finalizeBulk(localBatch)

            foreignRegistrar = Registrar(foreignRgy)
            foreignMaster = foreignRegistrar.makeRegistry("foreign-master", foreign.pre)
            _anchor(foreign, foreignMaster,
                    foreignRgy.store.event(foreignMaster.regk))
            foreignChild = foreignRegistrar.makeRegistry("foreign-child", foreign.pre)
            foreignBatch = foreignRegistrar.stageBulk(
                foreignMaster, [foreignRgy.store.event(foreignChild.regk)])
            foreign.interact(data=[foreignBatch.seal])
            foreignRegistrar.finalizeBulk(foreignBatch)

            # The local manager also observes a foreign issuer's published batch.
            localHby.psr.parse(ims=bytearray(foreign.replay()))
            localRgy.ingestSitBatch(
                foreignRegistrar.publishedBatches(foreignMaster)[0])
        finally:
            localRgy.close()
            foreignRgy.close()

        reopened = Regery(hby=localHby, baser=RegBaser(
            name="bulk-mixed-store", temp=False, headDirPath=str(tmp_path)))
        try:
            assert localMaster.regk in reopened._bulkStates
            assert foreignMaster.regk in reopened.sitStates
            assert localMaster.regk not in reopened.sitStates
            assert foreignMaster.regk not in reopened._bulkStates
            assert reopened._bulkStates[localMaster.regk].tree.store is reopened.baser.sits
            assert reopened.sitStates[foreignMaster.regk].tree.store is reopened.baser.sits
        finally:
            reopened.baser.close(clear=True)


def test_bulk_child_updates_stay_with_their_inception_master():
    """A child TEL can only advance through the master that published its rip."""
    with (openHby(name="bulk-master-owner-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="bulk-master-owner-observer", version=Vrsn_2_0) as observerHby):
        issuer = issuerHby.makeHab(name="issuer")
        observerHby.makeHab(name="observer")
        issuerRgy = Regery(hby=issuerHby, name=issuerHby.name, temp=True)
        observerRgy = Regery(hby=observerHby, name=observerHby.name, temp=True)
        try:
            registrar = Registrar(issuerRgy)
            firstMaster = registrar.makeRegistry("first-master", issuer.pre)
            secondMaster = registrar.makeRegistry("second-master", issuer.pre)
            _anchor(issuer, firstMaster, issuerRgy.store.event(firstMaster.regk))
            _anchor(issuer, secondMaster, issuerRgy.store.event(secondMaster.regk))

            child = registrar.makeRegistry("child", issuer.pre)
            childRip = issuerRgy.store.event(child.regk)
            creation = registrar.stageBulk(firstMaster, [childRip])

            # A pending child inception cannot be staged under another master.
            with pytest.raises(ValidationError, match="pending under another master"):
                registrar.stageBulk(secondMaster, [childRip])

            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)

            # A second master cannot reuse the committed tree's storage keys.
            otherChild = registrar.makeRegistry("other-child", issuer.pre)
            otherRip = issuerRgy.store.event(otherChild.regk)
            with pytest.raises(ConfigurationError, match="share a SIT tree identifier"):
                registrar.stageBulk(secondMaster, [otherRip], tuid=creation.tuid)

            acdc = acdcmap(israid=issuer.pre, regid=childRip.said,
                           attribute=dict(d="", role="holder"), iseaid=issuer.pre)
            _, issued = registrar.issue(child, acdc)

            # The other master cannot publish an update to this child TEL.
            with pytest.raises(ValidationError, match="no inception in this master SIT"):
                registrar.stageBulk(secondMaster, [issued])
            assert registrar.publishedBatches(secondMaster) == ()

            # The original master can publish it, and an observer can ingest it.
            update = registrar.stageBulk(firstMaster, [issued])
            issuer.interact(data=[update.seal])
            registrar.finalizeBulk(update)
            observerHby.psr.parse(ims=bytearray(issuer.replay()))
            observerRgy.ingestSitBatch(registrar.publishedBatches(firstMaster)[0])
            observerRgy.ingestSitBatch(registrar.publishedBatches(firstMaster)[1])
            assert observerRgy.store.headEvent(child.regk).said == issued.said

            # A directly anchored child update cannot become a hidden predecessor
            # of the SIT tree
            _, direct = registrar.issue(child, acdc, state="revoked")
            _anchor(issuer, child, direct)
            _, later = registrar.vacate(child)
            mainRoot = issuerRgy._bulkStates[firstMaster.regk].tree.root.said.qb64
            with pytest.raises(ConfigurationError, match="outside its master SIT"):
                registrar.stageBulk(firstMaster, [later])
            assert issuerRgy._bulkStates[firstMaster.regk].tree.root.said.qb64 == mainRoot
            assert firstMaster.regk not in issuerRgy._bulkPending
        finally:
            observerRgy.close()
            issuerRgy.close()


def test_observer_retries_failed_child_without_rolling_back_other_registries(monkeypatch, tmp_path):
    """A failed child can be retried while earlier child writes remain accepted."""
    with (openHby(name="bulk-partial-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="bulk-partial-observer", version=Vrsn_2_0) as observerHby):
        issuer = issuerHby.makeHab(name="issuer")
        observerHby.makeHab(name="observer")
        issuerRgy = Regery(hby=issuerHby, name=issuerHby.name, temp=True)
        observerRgy = Regery(hby=observerHby, baser=RegBaser(
            name=observerHby.name, temp=False, headDirPath=str(tmp_path)))
        try:
            registrar = Registrar(issuerRgy)
            master = registrar.makeRegistry("master", issuer.pre)
            _anchor(issuer, master, issuerRgy.store.event(master.regk))

            first = registrar.makeRegistry("first", issuer.pre)
            second = registrar.makeRegistry("second", issuer.pre)
            firstRip = issuerRgy.store.event(first.regk)
            secondRip = issuerRgy.store.event(second.regk)

            creation = registrar.stageBulk(master, [firstRip, secondRip])
            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)
            observerHby.psr.parse(ims=bytearray(issuer.replay()))

            # Fail on B after A has been accepted independently.
            accept = observerRgy.store.accept

            def failSecondChild(regk, sn, event):
                if regk == second.regk:
                    raise RuntimeError("second child write failed")
                return accept(regk, sn, event)

            with monkeypatch.context() as patch:
                patch.setattr(observerRgy.store, "accept", failSecondChild)
                with pytest.raises(RuntimeError, match="second child write failed"):
                    observerRgy.ingestSitBatch(registrar.publishedBatches(master)[0])

            # The verified master tree advances, while A is accepted and B is pending.
            assert observerRgy.store.headEvent(first.regk).said == firstRip.said
            assert observerRgy.store.headEvent(second.regk) is None
            assert observerRgy.store.event(firstRip.said).said == firstRip.said
            assert observerRgy.store.event(secondRip.said).said == secondRip.said
            initial = observerRgy.sitStates[master.regk]
            assert initial.mainRoot == creation.mainRoot

            # Restart with A committed and B pending, then fetch only B's TEL.
            observerRgy.close()
            observerRgy = Regery(hby=observerHby, baser=RegBaser(
                name=observerHby.name, temp=False, headDirPath=str(tmp_path)))
            accept = observerRgy.store.accept
            assert observerRgy.sitStates[master.regk].mainRoot == creation.mainRoot
            assert observerRgy.store.headEvent(first.regk).said == firstRip.said
            assert observerRgy.store.headEvent(second.regk) is None
            observerRgy.ingestSitTel(
                secondRip, (), sitProofs={secondRip.said: observerRgy.sitProofs[secondRip.said]})
            initial = observerRgy.sitStates[master.regk]
            assert observerRgy.store.headEvent(first.regk).said == firstRip.said
            assert observerRgy.store.headEvent(second.regk).said == secondRip.said

            firstAcdc = acdcmap(israid=issuer.pre, regid=first.regk,
                                attribute=dict(d="", role="first"), iseaid=issuer.pre)
            secondAcdc = acdcmap(israid=issuer.pre, regid=second.regk,
                                 attribute=dict(d="", role="second"), iseaid=issuer.pre)
            _, firstIssue = registrar.issue(first, firstAcdc)
            _, secondIssue = registrar.issue(second, secondAcdc)
            issuance = registrar.stageBulk(master, [firstIssue, secondIssue])
            issuer.interact(data=[issuance.seal])
            registrar.finalizeBulk(issuance)
            observerHby.psr.parse(ims=bytearray(issuer.replay()))

            # A later failed B write still leaves the verified new root available.
            with monkeypatch.context() as patch:
                patch.setattr(observerRgy.store, "accept", failSecondChild)
                with pytest.raises(RuntimeError, match="second child write failed"):
                    observerRgy.ingestSitBatch(registrar.publishedBatches(master)[1])

            current = observerRgy.sitStates[master.regk]
            assert current is not initial
            assert initial.head.said == creation.event.said
            assert initial.mainRoot == initial.tree.root.said.qb64 == creation.mainRoot
            assert current.mainRoot == issuance.mainRoot
            assert observerRgy.store.headEvent(first.regk).said == firstIssue.said
            assert observerRgy.store.headEvent(second.regk).said == secondRip.said
            assert observerRgy.store.seqEvent(first.regk, 1).said == firstIssue.said
            assert observerRgy.store.seqEvent(second.regk, 1) is None
            assert firstIssue.said in observerRgy.sitProofs
            assert secondIssue.said in observerRgy.sitProofs

            # The observer retries only B's TEL, without reprocessing A or the tree.
            observerRgy.ingestSitTel(secondRip, (secondIssue,), sitProofs={
                secondRip.said: observerRgy.sitProofs[secondRip.said],
                secondIssue.said: observerRgy.sitProofs[secondIssue.said],
            })
            assert observerRgy.store.headEvent(first.regk).said == firstIssue.said
            assert observerRgy.store.headEvent(second.regk).said == secondIssue.said
        finally:
            observerRgy.baser.close(clear=True)
            issuerRgy.close()


def test_observer_follows_one_child_from_bulk(tmp_path):
    """A child TEL and its proofs are enough without the other batch children."""
    with (openHby(name="bulk-selective-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="bulk-selective-observer", version=Vrsn_2_0) as observerHby):
        issuer = issuerHby.makeHab(name="issuer")
        observerHby.makeHab(name="observer")
        issuerRgy = Regery(hby=issuerHby, name=issuerHby.name, temp=True)
        observerRgy = Regery(hby=observerHby, baser=RegBaser(
            name=observerHby.name, temp=False, headDirPath=str(tmp_path)))
        try:
            registrar = Registrar(issuerRgy)
            master = registrar.makeRegistry("master", issuer.pre)
            _anchor(issuer, master, issuerRgy.store.event(master.regk))

            first = registrar.makeRegistry("first", issuer.pre)
            second = registrar.makeRegistry("second", issuer.pre)
            firstRip = issuerRgy.store.event(first.regk)
            secondRip = issuerRgy.store.event(second.regk)

            creation = registrar.stageBulk(master, [firstRip, secondRip])
            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)

            acdc = acdcmap(israid=issuer.pre, regid=first.regk,
                           attribute=dict(d="", role="first"), iseaid=issuer.pre)
            _, firstIssue = registrar.issue(first, acdc)
            _, secondVacuous = registrar.vacate(second)

            # Process the bulk update
            update = registrar.stageBulk(master, [firstIssue, secondVacuous])
            issuer.interact(data=[update.seal])
            registrar.finalizeBulk(update)

            # The registrar publishes both child registries updates
            published = registrar.publishedBatches(master)
            assert len(published) == 2
            assert published[0].children == (firstRip, secondRip)
            assert published[1].children == (firstIssue, secondVacuous)
            assert registrar.publishedTel(master, second)[-1].said == secondVacuous.said

            # Follow only A using its public TEL and per-event SIT proofs.
            observerHby.psr.parse(ims=bytearray(issuer.replay()))
            firstTel = registrar.publishedTel(master, first)
            proofs = {
                firstRip.said: registrar.publishedSitProof(master, firstRip.said),
                firstIssue.said: registrar.publishedSitProof(master, firstIssue.said),
            }

            # The observer ingest the TEL event and proofs for the 1st registry only
            record = observerRgy.ingestSitTel(firstTel[0], firstTel[1:],
                                              sitProofs=proofs)
            assert record.regid == first.regk
            assert record.sn == 1
            assert observerRgy.store.headEvent(first.regk).said == firstIssue.said
            assert observerRgy.store.headEvent(second.regk) is None

            # The observer does not retain the full SIT, it only uses
            # the first registry's proofs
            assert master.regk not in observerRgy.sitStates

            # Reopen the selected child view without retrieving the full batch.
            observerRgy.close()
            observerRgy = Regery(hby=observerHby, baser=RegBaser(
                name=observerHby.name, temp=False, headDirPath=str(tmp_path)))
            assert master.regk not in observerRgy.sitStates
            assert observerRgy.store.headEvent(first.regk).said == firstIssue.said
            assert observerRgy.store.headEvent(second.regk) is None
            assert regeventing.vet(firstTel[0], firstTel[1:],
                                   db=observerHby.db,
                                   sitProofs=observerRgy.sitProofs).sn == 1
            proof = observerRgy.sitProofs[firstIssue.said]
            assert regeventing.vetSitProof(
                firstIssue, proof.path, master=proof.master,
                updates=proof.updates, blinder=proof.blinder,
                db=observerHby.db) is True
        finally:
            observerRgy.baser.close(clear=True)
            issuerRgy.close()


def test_sit_proof_rejects_created_master_update_after_inception():
    """A selected proof cannot treat a later master update as tree creation."""
    with openHby(name="bulk-invalid-master-state", version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        rgy = Regery(hby=hby, name=hby.name, temp=True)
        try:
            registrar = Registrar(rgy)
            master = registrar.makeRegistry("master", issuer.pre)
            masterRip = rgy.store.event(master.regk)
            _anchor(issuer, master, masterRip)
            child = registrar.makeRegistry("child", issuer.pre)
            childRip = rgy.store.event(child.regk)
            creation = registrar.stageBulk(master, [childRip])
            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)

            acdc = acdcmap(israid=issuer.pre, regid=child.regk,
                           attribute=dict(d="", role="holder"), iseaid=issuer.pre)
            _, issued = registrar.issue(child, acdc)
            tree = Siter(tuid=creation.tuid)
            tree.insert(info=Noncer(nonce=issued.said))
            path, included = tree.prove(info=Noncer(nonce=issued.said), full=False)
            assert included is True

            # The second master event is KEL anchored, but repeats "created".
            blinder, invalid = master._eventer._blind(
                target=tree.root.said.qb64, state="created")
            issuer.interact(data=[dict(i=master.regk, s=invalid.sad["n"],
                                       d=invalid.said)])
            with pytest.raises(ValidationError, match="master disclosure is not a SIT root update"):
                regeventing.vetSitProof(
                    issued, path, master=masterRip,
                    updates=(creation.event, invalid), blinder=blinder, db=hby.db)
        finally:
            rgy.close()


def test_selected_child_rejects_proofs_from_another_master():
    """A child already enrolled under one master keeps that master."""
    with (openHby(name="bulk-master-check-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="bulk-master-check-observer", version=Vrsn_2_0) as observerHby):
        issuer = issuerHby.makeHab(name="issuer")
        observerHby.makeHab(name="observer")
        issuerRgy = Regery(hby=issuerHby, name=issuerHby.name, temp=True)
        observerRgy = Regery(hby=observerHby, name=observerHby.name, temp=True)
        try:
            registrar = Registrar(issuerRgy)
            firstMaster = registrar.makeRegistry("first-master", issuer.pre)
            secondMaster = registrar.makeRegistry("second-master", issuer.pre)
            firstRip = issuerRgy.store.event(firstMaster.regk)
            secondRip = issuerRgy.store.event(secondMaster.regk)
            _anchor(issuer, firstMaster, firstRip)
            _anchor(issuer, secondMaster, secondRip)
            child = registrar.makeRegistry("child", issuer.pre)
            childRip = issuerRgy.store.event(child.regk)
            creation = registrar.stageBulk(firstMaster, [childRip])
            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)

            acdc = acdcmap(israid=issuer.pre, regid=child.regk,
                           attribute=dict(d="", role="holder"), iseaid=issuer.pre)
            _, issued = registrar.issue(child, acdc)
            issuance = registrar.stageBulk(firstMaster, [issued])
            issuer.interact(data=[issuance.seal])
            registrar.finalizeBulk(issuance)
            observerHby.psr.parse(ims=bytearray(issuer.replay()))
            published = registrar.publishedBatches(firstMaster)
            observerRgy.ingestSitBatch(published[0])
            observerRgy.ingestSitBatch(published[1])

            # A different anchored master can prove the same event SAIDs.
            tree = Siter()
            tree.insert(info=Noncer(nonce=childRip.said))
            tree.insert(info=Noncer(nonce=issued.said))
            blinder, secondUpdate = secondMaster._eventer._blind(
                target=tree.root.said.qb64, state="created")
            issuer.interact(data=[dict(i=secondMaster.regk,
                                       s=secondUpdate.sad["n"], d=secondUpdate.said)])
            observerHby.psr.parse(ims=bytearray(issuer.replay()))
            ripPath, ripIncluded = tree.prove(info=Noncer(nonce=childRip.said),
                                              full=False)
            issuePath, issueIncluded = tree.prove(info=Noncer(nonce=issued.said),
                                                  full=False)
            assert ripIncluded is issueIncluded is True
            foreignRip = regeventing.SitEventProof(
                path=tuple(ripPath), master=secondRip,
                updates=(secondUpdate,), blinder=blinder)
            foreignIssue = regeventing.SitEventProof(
                path=tuple(issuePath), master=secondRip,
                updates=(secondUpdate,), blinder=blinder)
            assert regeventing.vetSitProof(
                issued, issuePath, master=secondRip,
                updates=(secondUpdate,), blinder=blinder,
                db=observerHby.db) is True

            # Selected ingestion cannot replace the accepted first master.
            with pytest.raises(ConfigurationError, match="changes its SIT master"):
                observerRgy.ingestSitTel(childRip, (issued,), sitProofs={
                    childRip.said: foreignRip, issued.said: foreignIssue})
            assert observerRgy.sitProofs[childRip.said].master.said == firstMaster.regk

            # Direct TEL verification cannot combine A's rip with B's update.
            with pytest.raises(MisregistryError, match="different SIT masters"):
                regeventing.vet(childRip, (issued,), db=observerHby.db,
                                sitProofs={
                                    childRip.said: observerRgy.sitProofs[childRip.said],
                                    issued.said: foreignIssue})
        finally:
            observerRgy.close()
            issuerRgy.close()


def test_observer_switches_between_selected_and_full_batches(tmp_path):
    """An observer can promote a selected TEL to a full SIT and back again."""
    with (openHby(name="bulk-switch-issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="bulk-switch-observer", version=Vrsn_2_0) as observerHby):
        issuer = issuerHby.makeHab(name="issuer")
        observerHby.makeHab(name="observer")
        issuerRgy = Regery(hby=issuerHby, name=issuerHby.name, temp=True)
        observerRgy = Regery(hby=observerHby, baser=RegBaser(
            name="bulk-switch-observer-reg", temp=False,
            headDirPath=str(tmp_path)))
        try:
            registrar = Registrar(issuerRgy)
            master = registrar.makeRegistry("master", issuer.pre)
            _anchor(issuer, master, issuerRgy.store.event(master.regk))
            first = registrar.makeRegistry("first", issuer.pre)
            second = registrar.makeRegistry("second", issuer.pre)
            firstRip = issuerRgy.store.event(first.regk)
            secondRip = issuerRgy.store.event(second.regk)

            # Publish the two child inceptions under the first master root.
            creation = registrar.stageBulk(master, [firstRip, secondRip])
            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)

            acdc = acdcmap(israid=issuer.pre, regid=first.regk,
                           attribute=dict(d="", role="first"), iseaid=issuer.pre)
            _, firstIssue = registrar.issue(first, acdc)
            _, secondVacuous = registrar.vacate(second)
            issuance = registrar.stageBulk(master, [firstIssue, secondVacuous])
            issuer.interact(data=[issuance.seal])
            registrar.finalizeBulk(issuance)
            observerHby.psr.parse(ims=bytearray(issuer.replay()))

            # Start with just the first child; the second child is unknown.
            observerRgy.ingestSitTel(firstRip, (firstIssue,), sitProofs={
                firstRip.said: registrar.publishedSitProof(master, firstRip.said),
                firstIssue.said: registrar.publishedSitProof(master, firstIssue.said),
            })
            assert master.regk not in observerRgy.sitStates
            assert observerRgy.store.headEvent(first.regk).said == firstIssue.said
            assert observerRgy.store.headEvent(second.regk) is None

            # Restored selected proofs still permit promotion to the full SIT.
            observerRgy.close()
            observerRgy = Regery(hby=observerHby, baser=RegBaser(
                name="bulk-switch-observer-reg", temp=False,
                headDirPath=str(tmp_path)))
            assert master.regk not in observerRgy.sitStates
            assert observerRgy.store.headEvent(first.regk).said == firstIssue.said

            # Replay the full history. The earlier first-child event cannot
            # roll its accepted TEL head back from issuance to inception.
            published = registrar.publishedBatches(master)
            observerRgy.ingestSitBatch(published[0])
            assert observerRgy.store.headEvent(first.regk).said == firstIssue.said
            assert observerRgy.store.headEvent(second.regk).said == secondRip.said
            observerRgy.ingestSitBatch(published[1])
            assert observerRgy.sitStates[master.regk].mainRoot == issuance.mainRoot
            assert observerRgy.store.headEvent(second.regk).said == secondVacuous.said

            # Follow only the first child again while the full SIT stays at
            # the previous master root.
            _, firstRevoked = registrar.issue(first, acdc, state="revoked")
            _, secondLater = registrar.vacate(second)
            revocation = registrar.stageBulk(master, [firstRevoked, secondLater])
            issuer.interact(data=[revocation.seal])
            registrar.finalizeBulk(revocation)
            observerHby.psr.parse(ims=bytearray(issuer.replay()))
            observerRgy.ingestSitTel(firstRip, (firstIssue, firstRevoked), sitProofs={
                firstRip.said: observerRgy.sitProofs[firstRip.said],
                firstIssue.said: observerRgy.sitProofs[firstIssue.said],
                firstRevoked.said: registrar.publishedSitProof(master, firstRevoked.said),
            })
            assert observerRgy.store.headEvent(first.regk).said == firstRevoked.said
            assert observerRgy.store.headEvent(second.regk).said == secondVacuous.said
            assert observerRgy.sitStates[master.regk].mainRoot == issuance.mainRoot

            # Catch up the full tree; it accepts the already proven first
            # child and advances the second child from the same batch.
            observerRgy.ingestSitBatch(registrar.publishedBatches(master)[2])
            assert observerRgy.sitStates[master.regk].mainRoot == revocation.mainRoot
            assert observerRgy.store.headEvent(first.regk).said == firstRevoked.said
            assert observerRgy.store.headEvent(second.regk).said == secondLater.said
        finally:
            observerRgy.baser.close(clear=True)
            issuerRgy.close()


def test_bulk_finality_waits_for_master_witnesses(monkeypatch):
    """No child TEL may commit before the master KEL seal is final."""
    with openHby(name="bulk-witness-finality", version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="issuer")
        rgy = Regery(hby=hby, name=hby.name, temp=True)
        try:
            registrar = Registrar(rgy)
            masterReg = registrar.makeRegistry("master", hab.pre)
            master = rgy.store.event(masterReg.regk)
            _anchor(hab, masterReg, master)
            childReg = registrar.makeRegistry("child", hab.pre)
            child = rgy.store.event(childReg.regk)
            batch = registrar.stageBulk(masterReg, [child])
            hab.interact(data=[batch.seal])

            witnessed = hby.db.fullyWitnessed
            monkeypatch.setattr(hby.db, "fullyWitnessed", lambda event: False)
            with pytest.raises(ValidationError, match="invalid anchor"):
                registrar.finalizeBulk(batch)
            assert rgy.store.headEvent(master.said).said == master.said
            assert rgy.store.headEvent(child.said) is None
            assert rgy._bulkPending[master.said][1].root.said.qb64 == batch.mainRoot
            assert registrar.publishedTel(masterReg, childReg) == ()

            monkeypatch.setattr(hby.db, "fullyWitnessed", witnessed)
            registrar.finalizeBulk(batch)
            assert rgy.store.headEvent(child.said).said == child.said
        finally:
            rgy.close()


def test_registrar_blindable_registry_state_updates():
    """Commit a rip and two blind updates through the public registrar facade."""
    with openHby(name="acdc-registry-service",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-service", temp=True)
        try:
            # Create one registry through the public facade and load its staged rip
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="blindable", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)

            # Anchor the rip so the registry can accept later updates
            _anchor(hab, registry, rip)

            # Build an ACDC whose declared registry is this new registry
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)

            # Issue one blindable update via the default public path and anchor it
            first_blinder, issued = registrar.issue(registry, acdc=acdc, state="issued")
            _anchor(hab, registry, issued)

            # Then issue a second blindable update and anchor that too
            blinder, bup = registrar.issue(registry, acdc=acdc,
                                           state="revoked")
            _anchor(hab, registry, bup)

            # The accepted TEL should now show a clean rip -> bup -> bup chain
            assert rgy.store.headEvent(registry.regk).said == bup.said
            assert rgy.store.seqEvent(registry.regk, 0).ilk == "rip"
            assert rgy.store.seqEvent(registry.regk, 1).said == issued.said
            assert rgy.store.seqEvent(registry.regk, 2).said == bup.said

            # The second blindable update should point back to the first and
            # carry the generated blinded-state SAID
            assert issued.sad["b"] == first_blinder.said
            assert bup.sad["p"] == issued.said
            assert bup.sad["b"] == blinder.said
        finally:
            rgy.close()


def test_registry_create_and_issue_staged_without_real_seal():
    """Stage a rip and blind update first, then prove they wait for later KEL anchoring."""
    with openHby(name="acdc-registry-staged",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-staged", temp=True)
        try:
            # Create the registry but do not provide a real anchoring KEL event yet
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="staged", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)

            # The rip body should be stored, but the registry should still be uncommitted
            assert rip is not None
            assert registry.head is None
            assert rgy.store.baser.maes.get(keys=registry.regk, on=0) == [(rip.said,)]

            # Once the rip is anchored, the registry can accept later blind state updates
            _anchor(hab, registry, rip)
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)

            # A new blind update should be stored immediately but remain in missing-anchor
            # escrow until its own KEL seal arrives
            _, bup = registrar.issue(registry, acdc=acdc, state="issued")
            assert rgy.store.event(bup.said).said == bup.said
            assert rgy.store.headEvent(registry.regk).said == rip.said
            assert rgy.store.baser.maes.get(keys=registry.regk, on=1) == [(bup.said,)]

            # Once the update is anchored, it should leave escrow and become the new head.
            _anchor(hab, registry, bup)
            assert rgy.store.headEvent(registry.regk).said == bup.said
            assert rgy.store.seqEvent(registry.regk, 1).said == bup.said
            assert rgy.store.baser.maes.get(keys=registry.regk, on=1) == []
        finally:
            rgy.close()


def test_registry_issue_pipelines_from_staged_tip_before_anchor():
    """Build a local sn=1 -> sn=2 chain before either update is anchored."""
    with openHby(name="acdc-registry-pipelined",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-pipelined", temp=True)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="pipelined", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip)
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)

            # The second blind issuance should extend the first staged update
            # instead of creating a competing sibling at sn=1.
            _, issued = registrar.issue(registry, acdc=acdc, state="issued")
            _, revoked = registrar.issue(registry, acdc=acdc, state="revoked")

            assert issued.sad["n"] == "1"
            assert issued.sad["p"] == rip.said
            assert revoked.sad["n"] == "2"
            assert revoked.sad["p"] == issued.said
            assert rgy.store.headEvent(registry.regk).said == rip.said
            assert rgy.store.baser.maes.get(keys=registry.regk, on=1) == [(issued.said,)]
            assert rgy.store.baser.maes.get(keys=registry.regk, on=2) == [(revoked.said,)]

            # If the later event is anchored first it should wait in the
            # out-of-order queue until the earlier state commits.
            seal = dict(i=registry.regk, s=revoked.sad["n"], d=revoked.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            assert registry.anchorMsg(revoked.said) is False
            assert rgy.store.baser.ooes.get(keys=registry.regk, on=2) == [(revoked.said,)]

            # Anchoring the first staged update should then commit both slots
            # into the accepted TEL in sequence.
            _anchor(hab, registry, issued)
            assert rgy.store.seqEvent(registry.regk, 1).said == issued.said
            assert rgy.store.seqEvent(registry.regk, 2).said == revoked.said
            assert rgy.store.headEvent(registry.regk).said == revoked.said
        finally:
            rgy.close()


def test_registry_rejects_malformed_inception_before_mutation():
    """Reject a rip with an impossible sequence number before mutating store state."""
    with openHby(name="acdc-registry-bad-rip",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-bad-rip", temp=True)
        try:
            # Create one valid rip only to borrow its field layout for a malformed copy.
            registry = Registry(hab=hab, store=rgy.store, name="bad-rip")
            rip = registry.make()

            # Force an impossible inception sequence number.
            bad = dict(rip.sad)
            bad["n"] = "1"
            badrip = SerderACDC(sad=bad, makify=True)
            badreg = Registry(hab=hab, store=rgy.store, name="bad-rip-check")

            # The malformed rip should fail before it binds state or touches storage.
            with pytest.raises(ValidationError):
                badreg.processEvent(badrip)

            assert badreg.regk is None
            assert rgy.store.event(badrip.said) is None
            assert rgy.store.baser.maes.get(keys=badrip.said, on=1) == []
        finally:
            rgy.close()


def test_registry_rejects_foreign_issuer_inception_before_mutation():
    """Reject a rip whose issuer does not match the controlling habitat."""
    with openHby(name="acdc-registry-bad-issuer",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-bad-issuer", temp=True)
        try:
            # Build a rip that claims a different issuer AID
            registry = Registry(hab=hab, store=rgy.store, name="bad-issuer")
            badrip = regcept(israid="EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")

            # The registry service should reject it before storing or escrowing it
            with pytest.raises(ValidationError):
                registry.processEvent(badrip)

            assert registry.regk is None
            assert rgy.store.event(badrip.said) is None
            assert rgy.store.baser.maes.get(keys=badrip.said, on=0) == []
        finally:
            rgy.close()


def test_registry_anchor_msg_discovers_prior_sealing_event():
    """Find an older sealing KEL event even after the habitat head has advanced."""
    with openHby(name="acdc-registry-anchor-discovery",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-anchor-discovery", temp=True)
        try:
            # Stage a rip and create the correct sealing interaction
            registry = Registry(hab=hab, store=rgy.store, name="anchor-discovery")
            rip = registry.make()

            seal = dict(i=rip.said, s=rip.sad["n"], d=rip.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            sealing = hab.kever.serder.said

            # Advance the KEL again so the sealing event is no longer the current head
            hab.interact(framed=True, gvrsn=Vrsn_2_0)
            assert hab.kever.serder.said != sealing

            # anchorMsg should still discover and use the older sealing event by seal lookup
            assert registry.anchorMsg(rip.said) is True
            assert rgy.store.anchor(rip.said)[1].qb64 == sealing
        finally:
            rgy.close()


def test_registry_rejects_bad_prior_before_mutation():
    """Reject a blind update whose declared prior does not match the accepted head."""
    with openHby(name="acdc-registry-bad-prior",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-bad-prior", temp=True)
        try:
            # Commit a real rip first so sn=1 prior validation has an accepted predecessor
            registry = Registry(hab=hab, store=rgy.store, name="bad-prior")
            rip = registry.make()
            _anchor(hab, registry, rip)
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)

            # Point the update at the wrong prior SAID on purpose
            badupd = regbup(regid=registry.regk,
                            prior=acdc.said,
                            blid=Blinder.blind(acdc=acdc.said,
                                               state="issued",
                                               sn=1).said,
                            sn=1)

            # The bad prior should fail before the event body or escrow state is written
            with pytest.raises(ValidationError):
                registry.processEvent(badupd)

            assert rgy.store.event(badupd.said) is None
            assert rgy.store.baser.maes.get(keys=registry.regk, on=1) == []
        finally:
            rgy.close()


def test_registry_anchor_msg_rejects_bad_prior_without_storing_anchor():
    """Reject an anchored bad-prior event without leaving a stored anchor behind."""
    with openHby(name="acdc-registry-anchor-bad-prior",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-anchor-bad-prior", temp=True)
        try:
            # Commit one real rip so sn=1 validation has an accepted predecessor to compare.
            registry = Registry(hab=hab, store=rgy.store, name="anchor-bad-prior")
            rip = registry.make()
            _anchor(hab, registry, rip)
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)

            # Seed a malformed blind update body directly into storage with the wrong prior SAID.
            badupd = regbup(regid=registry.regk,
                            prior=acdc.said,
                            blid=Blinder.blind(acdc=acdc.said,
                                               state="issued",
                                               sn=1).said,
                            sn=1)
            rgy.store.putEvent(badupd)

            # Even if the KEL seal is real, anchorMsg should reject it before storing the anchor.
            seal = dict(i=registry.regk, s=badupd.sad["n"], d=badupd.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            with pytest.raises(ValidationError):
                registry.anchorMsg(badupd.said)

            assert rgy.store.anchor(badupd.said) is None
            assert rgy.store.headEvent(registry.regk).said == rip.said
        finally:
            rgy.close()


def test_registry_issue_requires_full_acdc_object():
    """Reject bare SAIDs and duck-typed stand-ins on the blind issuance path."""
    with openHby(name="acdc-registry-full-acdc",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-full-acdc", temp=True)
        try:
            registry = Registry(hab=hab, store=rgy.store, name="full-acdc")
            rip = registry.make()
            _anchor(hab, registry, rip)
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)

            # Bare SAID strings are no longer accepted on the blind path
            with pytest.raises(ConfigurationError):
                registry.blind(acdc.said, state="issued")

            # Duck-typed objects with the right attributes should also be rejected
            fake = SimpleNamespace(said=acdc.said,
                                   sad=dict(rd=registry.regk, i=hab.pre))

            with pytest.raises(ConfigurationError):
                registry.blind(fake, state="issued")
        finally:
            rgy.close()


def test_registry_issue_requires_valid_acdc_object():
    """Reject tampered ACDCs that fail internal verification before issuance."""
    with openHby(name="acdc-registry-valid-acdc",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-valid-acdc", temp=True)
        try:
            registry = Registry(hab=hab, store=rgy.store, name="valid-acdc")
            rip = registry.make()
            _anchor(hab, registry, rip)
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            acdc._sad["a"]["LEI"] = "tampered"

            # Sanity-check the fixture so the later ConfigurationError is meaningful
            assert not acdc.verify()

            # Blind issuance should reject an invalid serialized artifact
            with pytest.raises(ConfigurationError):
                registry.blind(acdc, state="issued")
        finally:
            rgy.close()


def test_registry_blind_rejects_caller_supplied_blinder():
    """Reject external blinder overrides so blind issuance always derives its own blinder."""
    with openHby(name="acdc-registry-no-blinder-override",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-no-blinder-override", temp=True)
        try:
            # Commit the registry and build one valid ACDC/blinder pair
            registry = Registry(hab=hab, store=rgy.store, name="no-blinder-override")
            rip = registry.make()
            _anchor(hab, registry, rip)
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            blinder = Blinder.blind(acdc=acdc.said, state="issued", sn=1)

            # The blind path now derives the blinder internally and rejects overrides
            with pytest.raises(ConfigurationError):
                registry.blind(acdc, state="issued", blinder=blinder)
        finally:
            rgy.close()


def test_registry_rejects_acdc_from_different_registry():
    """Reject issuance when the supplied ACDC declares a different governing registry."""
    with openHby(name="acdc-registry-cross-regid",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-cross-regid", temp=True)
        try:
            # Create and anchor two separate registries under the same habitat
            registrar = Registrar(rgy=rgy)
            first = registrar.makeRegistry(name="first", prefix=hab.pre)
            second = registrar.makeRegistry(name="second", prefix=hab.pre)
            _anchor(hab, first, rgy.store.event(first.regk))
            _anchor(hab, second, rgy.store.event(second.regk))

            # Build an ACDC that belongs to the second registry
            foreign = acdcmap(israid=hab.pre,
                              regid=second.regk,
                              attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                              iseaid=hab.pre)

            # The first registry should reject blind issuance for it.
            with pytest.raises(ConfigurationError):
                registrar.issue(first, acdc=foreign, state="issued")
        finally:
            rgy.close()


def test_registry_anchor_msg_rejects_other_registry_without_mutation():
    """Fail cross-registry anchor attempts before they mutate shared anchor state."""
    with openHby(name="acdc-registry-cross-anchor",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-cross-anchor", temp=True)
        try:
            # Create two registries so we can try to anchor one through the other
            registrar = Registrar(rgy=rgy)
            first = registrar.makeRegistry(name="first", prefix=hab.pre)
            second = registrar.makeRegistry(name="second", prefix=hab.pre)
            second_rip = rgy.store.event(second.regk)

            # Create a real KEL seal for the second registry's rip
            seal = dict(i=second.regk, s=second_rip.sad["n"], d=second_rip.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)

            # The wrong Registry object should reject the anchor before mutating shared state
            with pytest.raises(ValidationError):
                first.anchorMsg(second_rip.said)

            assert rgy.store.anchor(second_rip.said) is None
            assert rgy.store.headEvent(second.regk) is None
        finally:
            rgy.close()


def test_registry_rejects_issue_from_foreign_issuer():
    """Reject blind issuance for an ACDC whose issuer differs from the habitat."""
    with openHby(name="acdc-registry-blind-foreign-issuer",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        other = hby.makeHab(name="other")
        rgy = Regery(hby=hby, name="acdc-registry-blind-foreign-issuer", temp=True)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="blind-foreign-issuer", prefix=hab.pre)
            _anchor(hab, registry, rgy.store.event(registry.regk))
            foreign = acdcmap(israid=other.pre,
                              regid=registry.regk,
                              attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                              iseaid=hab.pre)

            with pytest.raises(ConfigurationError):
                registrar.issue(registry, acdc=foreign, state="issued")
        finally:
            rgy.close()


def test_registry_rejects_non_inception_sn_zero_before_mutation():
    """Reject non-rip registry events that incorrectly try to reuse sequence number zero."""
    with openHby(name="acdc-registry-bad-sn-zero",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-bad-sn-zero", temp=True)
        try:
            # Stage a rip so we have a registry id to target with an impossible update
            registry = Registry(hab=hab, store=rgy.store, name="bad-sn-zero")
            rip = registry.make()
            acdc = acdcmap(israid=hab.pre,
                           regid=rip.said,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)

            # Force a non-rip event to reuse sn=0, which should never be valid
            with pytest.raises(ValueError):  #blindate now raise ValueError on sn=0
                badupd = regbup(regid=rip.said,
                            prior=rip.said,
                            blid=Blinder.blind(acdc=acdc.said,
                                               state="issued",
                                               sn=0).said,
                            sn=0)

            # The bad event should fail before overwriting the staged rip slot.
            #with pytest.raises(ValidationError):
                #registry.processEvent(badupd)

            #assert rgy.store.event(badupd.said) is None
            #assert rgy.store.baser.maes.get(keys=rip.said, on=0) == [(rip.said,)]
        finally:
            rgy.close()


def test_registry_anchor_msg_requires_complete_explicit_couple():
    """Require both explicit anchor components together or fall back to pure discovery."""
    with openHby(name="acdc-registry-anchor-explicit",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-anchor-explicit", temp=True)
        try:
            # Stage and seal a rip so anchorMsg has a real explicit-anchor target
            registry = Registry(hab=hab, store=rgy.store, name="anchor-explicit")
            rip = registry.make()
            seal = dict(i=rip.said, s=rip.sad["n"], d=rip.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)

            # Supplying only half of the explicit couple should be rejected
            with pytest.raises(ValidationError):
                registry.anchorMsg(rip.said, number=Number(num=hab.kever.sn))

            assert rgy.store.anchor(rip.said) is None

            # With no partial explicit input, normal discovery should still work
            assert registry.anchorMsg(rip.said) is True
        finally:
            rgy.close()


def test_registry_anchor_msg_accepts_complete_explicit_couple():
    """Accept a fully supplied explicit anchor couple and commit the staged event."""
    with openHby(name="acdc-registry-anchor-explicit-happy",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-anchor-explicit-happy", temp=True)
        try:
            registry = Registry(hab=hab, store=rgy.store, name="anchor-explicit-happy")
            rip = registry.make()
            seal = dict(i=rip.said, s=rip.sad["n"], d=rip.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            number = Number(num=hab.kever.sn)
            diger = Diger(qb64=hab.kever.serder.said)

            # A complete explicit couple should validate, store the anchor, and commit the rip.
            assert registry.anchorMsg(rip.said, number=number, diger=diger) is True
            stored_number, stored_diger = rgy.store.anchor(rip.said)
            assert stored_number.sn == number.sn
            assert stored_diger.qb64 == diger.qb64
            assert rgy.store.headEvent(rip.said).said == rip.said
        finally:
            rgy.close()


def test_regery_process_escrows_replays_missing_anchors():
    """Auto-discover and commit staged rip and bup events during escrow replay."""
    with openHby(name="acdc-registry-escrows",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-escrows", temp=True)
        try:
            # Stage a registry rip, then create its KEL seal without calling anchorMsg directly
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="replayable", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            seal = dict(i=registry.regk, s=rip.sad["n"], d=rip.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)

            # Manager-level escrow processing should discover and commit that staged rip
            rgy.processEscrows()
            assert rgy.store.headEvent(registry.regk).said == rip.said

            # Stage one blind update the same way: body stored now, seal arrives separately
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            _, bup = registrar.issue(registry, acdc=acdc, state="issued")
            assert rgy.store.headEvent(registry.regk).said == rip.said

            seal = dict(i=registry.regk, s=bup.sad["n"], d=bup.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)

            # The second escrow replay pass should discover and commit the update too
            rgy.processEscrows()
            assert rgy.store.headEvent(registry.regk).said == bup.said
        finally:
            rgy.close()


def test_registry_purges_bad_queued_prior_when_prior_arrives():
    """Drop a queued successor whose prior pointer is still wrong once replay can inspect it."""
    with openHby(name="acdc-registry-bad-queued-prior",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-bad-queued-prior", temp=True)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="bad-queued-prior", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip)

            # Build an ACDC for this registry, then craft a queued event with a bad prior
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            badqueued = regbup(regid=registry.regk,
                               prior=acdc.said,
                               blid=Blinder.blind(acdc=acdc.said,
                                                  state="accepted",
                                                  sn=2).said,
                               sn=2)

            # With sn=1 still missing, the event should stage as out-of-order for now
            assert registry.processEvent(badqueued) is False

            # Once its own seal exists, the event should move from maes into ooes
            seal = dict(i=registry.regk, s=badqueued.sad["n"], d=badqueued.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            assert registry.anchorMsg(badqueued.said) is False
            assert rgy.store.baser.ooes.get(keys=registry.regk, on=2) == [(badqueued.said,)]

            # Commit the real sn=1 update so queued replay can examine the bad sn=2 entry
            _, bup = registrar.issue(registry, acdc=acdc, state="issued")
            _anchor(hab, registry, bup)

            # The malformed queued entry should be purged instead of blocking progress
            assert rgy.store.headEvent(registry.regk).said == bup.said
            assert rgy.store.baser.ooes.get(keys=registry.regk, on=2) == []
        finally:
            rgy.close()


def test_regery_process_escrows_clears_malformed_missing_anchor_entry():
    """Purge malformed missing-anchor junk during manager-level escrow replay."""
    with openHby(name="acdc-registry-bad-escrow",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-bad-escrow", temp=True)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="bad-escrow", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip)

            # Build a bad blind update whose prior points at the ACDC instead of the accepted rip
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            badupd = regbup(regid=registry.regk,
                            prior=acdc.said,
                            blid=Blinder.blind(acdc=acdc.said,
                                               state="issued",
                                               sn=1).said,
                            sn=1)

            # Seed the malformed body directly into missing-anchor escrow like legacy junk data
            rgy.store.putEvent(badupd)
            rgy.store.escrowMissingAnchor(registry.regk, 1, badupd.said)

            # Escrow replay should drop the malformed entry
            rgy.processEscrows()

            assert rgy.store.baser.maes.get(keys=registry.regk, on=1) == []
            assert rgy.store.headEvent(registry.regk).said == rip.said
        finally:
            rgy.close()


def test_registry_clears_conflicting_missing_anchor_siblings():
    """When missing-anchor siblings race, the earliest anchored sibling wins."""
    with openHby(name="acdc-registry-sibling-maes",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-sibling-maes", temp=True)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="siblings", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip)

            # Stage one sibling first, then a competing sibling second for the same slot.
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            _, stagedFirst = registrar.issue(registry, acdc=acdc, state="issued")
            anchoredFirst = regbup(regid=registry.regk,
                                   prior=rip.said,
                                   blid=Blinder.blind(acdc=acdc.said,
                                                      state="revoked",
                                                      sn=1).said,
                                   sn=1)
            assert registry.processEvent(anchoredFirst) is False

            # Both siblings should sit in missing-anchor escrow until one is committed.
            assert sorted(said for (said,) in rgy.store.baser.maes.get(keys=registry.regk, on=1)) == \
                   sorted([stagedFirst.said, anchoredFirst.said])

            # Create real KEL seals without calling anchorMsg so replay must discover
            # both anchors from local KEL and choose by earliest seal, not stage order.
            seal = dict(i=registry.regk, s=anchoredFirst.sad["n"], d=anchoredFirst.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            seal = dict(i=registry.regk, s=stagedFirst.sad["n"], d=stagedFirst.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)

            rgy.processEscrows()
            assert rgy.store.seqEvent(registry.regk, 1).said == anchoredFirst.said
            assert rgy.store.baser.maes.get(keys=registry.regk, on=1) == []

            # Reintroducing the stale sibling should let replay purge it defensively as junk.
            rgy.store.escrowMissingAnchor(registry.regk, 1, stagedFirst.said)
            rgy.processEscrows()
            assert rgy.store.baser.maes.get(keys=registry.regk, on=1) == []
        finally:
            rgy.close()


def test_registry_clears_conflicting_out_of_order_siblings():
    """When queued siblings race, the earliest anchored sibling wins."""
    with openHby(name="acdc-registry-sibling-ooes",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-sibling-ooes", temp=True)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="queued-siblings", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip)

            # Create one real sn=1 blind update plus two competing sn=2 successors
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            _, bup = registrar.issue(registry, acdc=acdc, state="issued")
            stagedFirst = regbup(regid=registry.regk,
                                 prior=bup.said,
                                 blid=Blinder.blind(acdc=acdc.said,
                                                    state="accepted",
                                                    sn=2).said,
                                 sn=2)
            anchoredFirst = regbup(regid=registry.regk,
                                   prior=bup.said,
                                   blid=Blinder.blind(acdc=acdc.said,
                                                      state="revoked",
                                                      sn=2).said,
                                   sn=2)

            # Both successors should stage as out-of-order because sn=1 is not committed
            assert registry.processEvent(stagedFirst) is False
            assert registry.processEvent(anchoredFirst) is False

            # Anchor the second-staged sibling first, then the first-staged sibling.
            seal = dict(i=registry.regk, s=anchoredFirst.sad["n"], d=anchoredFirst.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            assert registry.anchorMsg(anchoredFirst.said) is False

            seal = dict(i=registry.regk, s=stagedFirst.sad["n"], d=stagedFirst.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            assert registry.anchorMsg(stagedFirst.said) is False
            assert sorted(said for (said,) in rgy.store.baser.ooes.get(keys=registry.regk, on=2)) == \
                   sorted([stagedFirst.said, anchoredFirst.said])

            # Committing the real sn=1 update should now choose the earliest anchored
            # sn=2 sibling, regardless of which one was staged first.
            _anchor(hab, registry, bup)
            assert rgy.store.seqEvent(registry.regk, 2).said == anchoredFirst.said
            assert rgy.store.baser.ooes.get(keys=registry.regk, on=2) == []
        finally:
            rgy.close()


def test_registry_preserves_first_verified_anchor_across_reseal():
    """A later re-seal must not overwrite the first verified anchor for sibling ordering."""
    with openHby(name="acdc-registry-first-anchor-wins",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-first-anchor-wins", temp=True)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="first-anchor-wins", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip)

            # Stage one real sn=1 update plus two competing sn=2 siblings.
            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            _, bup = registrar.issue(registry, acdc=acdc, state="issued")
            firstAnchored = regbup(regid=registry.regk,
                                   prior=bup.said,
                                   blid=Blinder.blind(acdc=acdc.said,
                                                      state="accepted",
                                                      sn=2).said,
                                   sn=2)
            secondAnchored = regbup(regid=registry.regk,
                                    prior=bup.said,
                                    blid=Blinder.blind(acdc=acdc.said,
                                                       state="revoked",
                                                       sn=2).said,
                                    sn=2)

            # Both siblings queue behind the still-uncommitted sn=1 update.
            assert registry.processEvent(firstAnchored) is False
            assert registry.processEvent(secondAnchored) is False

            # The first sibling seals first and should keep that earlier anchor forever.
            seal = dict(i=registry.regk, s=firstAnchored.sad["n"], d=firstAnchored.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            first_number = Number(num=hab.kever.sn)
            first_diger = Diger(qb64=hab.kever.serder.said)
            assert registry.anchorMsg(firstAnchored.said, number=first_number, diger=first_diger) is False

            # A later sibling seal should not change who currently wins the slot.
            seal = dict(i=registry.regk, s=secondAnchored.sad["n"], d=secondAnchored.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            assert registry.anchorMsg(secondAnchored.said) is False

            # Re-sealing the already-winning first sibling later used to overwrite its stored anchor.
            seal = dict(i=registry.regk, s=firstAnchored.sad["n"], d=firstAnchored.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            later_number = Number(num=hab.kever.sn)
            later_diger = Diger(qb64=hab.kever.serder.said)
            assert registry.anchorMsg(firstAnchored.said, number=later_number, diger=later_diger) is False

            # The earliest verified anchor should still be the one kept on record.
            stored_number, stored_diger = rgy.store.anchor(firstAnchored.said)
            assert stored_number.sn < later_number.sn
            assert stored_number.sn == first_number.sn
            assert stored_diger.qb64 != later_diger.qb64

            # Once sn=1 commits, sibling resolution should still pick the event anchored first.
            _anchor(hab, registry, bup)
            assert rgy.store.seqEvent(registry.regk, 2).said == firstAnchored.said
            assert rgy.store.baser.ooes.get(keys=registry.regk, on=2) == []
        finally:
            rgy.close()


def test_regery_reloads_persisted_registry_records():
    """Reload persisted registry alias records and accepted TEL state after reopen."""
    with openHby(name="acdc-registry-reload",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby,
                     name="acdc-registry-reload-store",
                     base="test",
                     temp=False)
        try:
            # Persist one registry record and anchor its rip so reopen has durable state to reload
            registry = Registrar(rgy=rgy).makeRegistry(name="reloadable",
                                                       prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip)
            regk = registry.regk
        finally:
            rgy.close()

        # Reopen the same non-temp store and reload the manager view from persisted records
        reopened = Regery(hby=hby,
                          name="acdc-registry-reload-store",
                          base="test",
                          temp=False)
        try:
            # The alias lookup, regk lookup, and accepted TEL head should all survive reopen
            reloaded = reopened.registryByName("reloadable")
            assert reloaded is not None
            assert reloaded.regk == regk
            assert reopened.regs[regk] is reloaded
            assert reopened.store.headEvent(regk).said == rip.said
        finally:
            reopened.baser.close(clear=True)


def test_regery_reload_uses_stored_rip_issuer_for_reopened_issuance():
    """Derive reopened registry ownership from the stored rip issuer."""
    with openHby(name="acdc-registry-reload-rip-authority",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        other = hby.makeHab(name="other")
        rgy = Regery(hby=hby,
                     name="acdc-registry-reload-rip-authority-store",
                     base="test",
                     temp=False)
        try:
            # Create and anchor one registry under the first habitat
            registry = Registrar(rgy=rgy).makeRegistry(name="reloadable",
                                                       prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip)
            regk = registry.regk
        finally:
            rgy.close()

        # Reopen the store and ensure ownership still comes from the stored rip issuer
        reopened = Regery(hby=hby,
                          name="acdc-registry-reload-rip-authority-store",
                          base="test",
                          temp=False)
        try:
            reloaded = reopened.registryByName("reloadable")
            assert reloaded is not None
            assert reloaded.hab.pre == hab.pre

            # The reopened registry should still issue from the original controller
            acdc = acdcmap(israid=hab.pre,
                           regid=regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            _, bup = Registrar(rgy=reopened).issue(reloaded, acdc=acdc, state="issued")
            assert reopened.store.headEvent(regk).said == rip.said
            _anchor(hab, reloaded, bup)
            assert reopened.store.headEvent(regk).said == bup.said

            # A different loaded habitat should still be rejected as a foreign issuer
            foreign = acdcmap(israid=other.pre,
                              regid=regk,
                              attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                              iseaid=hab.pre)
            with pytest.raises(ConfigurationError):
                Registrar(rgy=reopened).issue(reloaded, acdc=foreign, state="issued")

            assert reopened.store.records.get(keys="reloadable").registryKey == regk
        finally:
            reopened.baser.close(clear=True)


def test_regery_reload_retains_staged_tip_for_follow_on_issuance():
    """Continue a staged local chain after reopening the same durable registry store."""
    with openHby(name="acdc-registry-reload-staged-tip",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby,
                     name="acdc-registry-reload-staged-tip-store",
                     base="test",
                     temp=False)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="reloadable", prefix=hab.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(hab, registry, rip)

            acdc = acdcmap(israid=hab.pre,
                           regid=registry.regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            _, issued = registrar.issue(registry, acdc=acdc, state="issued")
            regk = registry.regk
        finally:
            rgy.close()

        reopened = Regery(hby=hby,
                          name="acdc-registry-reload-staged-tip-store",
                          base="test",
                          temp=False)
        try:
            reloaded = reopened.registryByName("reloadable")
            assert reloaded is not None
            assert reloaded.regk == regk
            assert reopened.store.event(issued.said).said == issued.said
            assert reopened.store.baser.maes.get(keys=regk, on=1) == [(issued.said,)]

            acdc = acdcmap(israid=hab.pre,
                           regid=regk,
                           attribute=dict(d="", LEI="254900OPPU84GM83MG36"),
                           iseaid=hab.pre)
            _, revoked = Registrar(rgy=reopened).issue(reloaded, acdc=acdc, state="revoked")

            assert revoked.sad["n"] == "2"
            assert revoked.sad["p"] == issued.said
            assert reopened.store.headEvent(regk).said == rip.said

            # Reopened stores should still be able to anchor the later event
            # first and let it queue behind the persisted staged predecessor.
            seal = dict(i=regk, s=revoked.sad["n"], d=revoked.said)
            hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
            assert reloaded.anchorMsg(revoked.said) is False

            _anchor(hab, reloaded, issued)
            assert reopened.store.seqEvent(regk, 1).said == issued.said
            assert reopened.store.seqEvent(regk, 2).said == revoked.said
            assert reopened.store.headEvent(regk).said == revoked.said
        finally:
            reopened.baser.close(clear=True)


def test_regery_reload_normalizes_duplicate_registry_alias_records():
    """Collapse legacy duplicate alias records onto one in-memory Registry object on reopen."""
    with openHby(name="acdc-registry-duplicate-reload",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby,
                     name="acdc-registry-duplicate-reload-store",
                     base="test",
                     temp=False)
        try:
            registry = Registrar(rgy=rgy).makeRegistry(name="one",
                                                       prefix=hab.pre)
            rgy.store.records.pin(keys="two",
                                  val=rgy.store.records.klas(registryKey=registry.regk))
            regk = registry.regk
        finally:
            rgy.close()

        # Reopen the store and ensure both aliases collapse onto one in-memory Registry object
        reopened = Regery(hby=hby,
                          name="acdc-registry-duplicate-reload-store",
                          base="test",
                          temp=False)
        try:
            one = reopened.registryByName("one")
            two = reopened.registryByName("two")
            assert one is not None
            assert one is two
            assert reopened.regs[regk] is one
        finally:
            reopened.baser.close(clear=True)


def test_regery_rejects_duplicate_registry_key_creation():
    """Reject a second alias create that would deterministically reproduce the same regk."""
    with openHby(name="acdc-registry-duplicate-regk",
                 base="test",
                 version=Vrsn_2_0) as hby:
        hab = hby.makeHab(name="test")
        rgy = Regery(hby=hby, name="acdc-registry-duplicate-regk", temp=True)
        try:
            # Reuse deterministic rip inputs so a second create would reproduce the same regk
            kwa = dict(uuid="0AAAAAAAAAAAAAAAAAAAAAAA",
                       stamp="2026-08-10T00:00:00+00:00")
            first = Registrar(rgy=rgy).makeRegistry(name="one",
                                                    prefix=hab.pre,
                                                    **kwa)

            # The manager should now reject a second alias that would map to the same registry key
            with pytest.raises(ConfigurationError):
                Registrar(rgy=rgy).makeRegistry(name="two",
                                                prefix=hab.pre,
                                                **kwa)

            # The original alias should remain the only live registry record
            assert rgy.registryByName("one") is first
            assert rgy.registryByName("two") is None
            assert list(rgy.regs.keys()) == [first.regk]
        finally:
            rgy.close()
