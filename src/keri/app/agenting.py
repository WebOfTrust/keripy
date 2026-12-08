# -*- encoding: utf-8 -*-
"""
KERI
keri.app.agenting module

"""
import datetime
import json
import random
from urllib.parse import urlencode, urlparse, urljoin

from hio.base import doing
from hio.core import http
from hio.core.tcp import clienting
from hio.help import decking, Hict

from socket import gaierror

from . import httping, forwarding
from .. import help
from ..help import helping
from .. import kering
from ..core import eventing, parsing, coring, serdering, indexing
from ..db import dbing
from ..kering import Roles

logger = help.ogler.getLogger()


class Receiptor(doing.DoDoer):
    """DoDoer for synchronous witness receipting and receipt queries over HTTP.

    Drains `msgs` for witness receipt submissions and `gets` for receipt
    queries, pushing processed request dicts to `cues`.
    """

    TimeoutReceipt = 3  # seconds a witness may stay silent before it is skipped for the rest of the round

    def __init__(self, hby, msgs=None, gets=None, cues=None, timeout=None):
        """Initialize with shared queues and an HTTP client.

        Parameters:
            hby (Habery): Habitat environment for identifier lookups.
            msgs (Deck): receipt requests with `pre`, optional `sn`, optional `auths`.
            gets (Deck): receipt query requests with `pre`, optional `sn`.
            cues (Deck): completed request cues.
            timeout (float | None): seconds to wait on a silent witness, defaults to TimeoutReceipt.
        """

        self.msgs = msgs if msgs is not None else decking.Deck()
        self.gets = gets if gets is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()
        self.hby = hby
        self.timeout = timeout if timeout is not None else self.TimeoutReceipt
        self.clienter = httping.Clienter()

        doers = [self.clienter,
                 doing.doify(self.witDo, tock=hby.tocks["receiptor"]),
                 doing.doify(self.gitDo, tock=hby.tocks["receiptor"])]

        super(Receiptor, self).__init__(doers=doers)

    def receipt(self, pre, sn=None, auths=None, tock=0.0):
        """Yield while getting the event receipted by every witness.

        Witnesses can be up and down at different times, so what is still missing is read from the
        database on every call.

        Only the witnesses of the event that are still witnesses now are contacted: one cut since is
        no longer worth reaching, and one added since cannot receipt an event it was not a witness of.

        1. Post the event to the witnesses we hold no receipt from and wait for all of them, or the
           deadline. A 202 means the witness is missing earlier events: it gets the KEL and the event
           once more.
        2. Once toad receipts are stored, send the full set to every witness and wait for their acks.

        Parameters:
            pre (str): qb64 identifier to receipt for.
            sn (int | None): sequence number, defaults to latest.
            auths (dict | None): optional map of wit AID to 2FA auth header value.

        Returns:
            bool: True when every such witness has receipted the event and acknowledged the full set.
        """
        auths = auths if auths is not None else dict()
        if pre not in self.hby.prefixes:
            raise kering.MissingEntryError(f"{pre} not a valid AID")

        hab = self.hby.habs[pre]
        sn = sn if sn is not None else hab.kever.sner.num
        msg = hab.makeOwnEvent(sn=sn)
        ser = serdering.SerderKERI(raw=msg)

        witnesses, toad = eventWitnesses(hab, ser)
        wits = [wit for wit in witnesses if wit in hab.kever.wits]
        if len(wits) == 0:
            return True

        headers = {wit: Hict([("Authorization", auth)]) for wit, auth in auths.items()}

        clients = dict()
        doers = []
        try:
            for wit in wits:
                try:
                    client, clientDoer = httpClient(hab, wit)
                except (kering.MissingEntryError, gaierror) as e:
                    logger.error(f"unable to create http client for witness {wit}: {e}")
                    continue
                clients[wit] = client
                doers.append(clientDoer)
            self.extend(doers)

            behind = set()

            def onLastAnswer(wit, rep):  # stored as it arrives, so a dead witness does not delay the others
                if rep.status == 200:
                    if not parseWhole(hab.psr, rep.body):
                        logger.error(f"unusable receipt from witness {wit} for {pre} sn={sn}")
                elif rep.status == 202:
                    behind.add(wit)
                else:
                    logger.error(f"invalid response {rep.status} from witness {wit} for {pre} sn={sn}")

            stored = witnessSigs(hab.db, ser, witnesses)
            answers = yield from self.exchange(clients, msgs={wit: msg for wit in clients if wit not in stored},
                                               path="receipts", headers=headers, onLastAnswer=onLastAnswer,
                                               tock=tock)
            self.dropSilent(clients, answers, pre, sn)

            if behind:
                kel = kelMsgs(hab)
                answers = yield from self.exchange(clients, msgs={wit: kel for wit in behind}, tock=tock)
                self.dropSilent(clients, answers, pre, sn)

                # a witness answering 202 again is left to the next round
                answers = yield from self.exchange(clients, msgs={wit: msg for wit in behind if wit in clients},
                                                   path="receipts", headers=headers, onLastAnswer=onLastAnswer,
                                                   tock=tock)
                self.dropSilent(clients, answers, pre, sn)

            stored = witnessSigs(hab.db, ser, witnesses)
            if len(stored) < toad:
                logger.error(f"only {len(stored)} of toad={toad} receipts for {pre} sn={sn}")
                return False

            acks = yield from self.exchange(clients, msgs={wit: fullSet(hab, ser, stored, wit) for wit in clients},
                                            tock=tock)
            # a response the client could not read as HTTP has no status
            acked = {wit for wit, reps in acks.items()
                     if reps is not None and all(rep.status is not None and 200 <= rep.status < 300 for rep in reps)}
            # stored may also hold the receipt of a witness cut since the event
            return set(wits) <= set(stored) and acked == set(wits)
        finally:
            self.remove(doers)

    @staticmethod
    def dropSilent(clients, answers, pre, sn):
        """Remove from clients the witnesses that stopped answering an exchange.

        They are not waited on again this round, and what they still owe cannot pass for the answer
        to a later request on the same connection.

        Parameters:
            clients (dict): witness AID to http client, of the round.
            answers (dict): witness AID to its responses, as returned by exchange.
            pre (str): qb64 identifier of the event of the round.
            sn (int): sequence number of the event of the round.
        """
        for wit in [wit for wit, reps in answers.items() if reps is None]:
            logger.error(f"witness {wit} stopped answering for {pre} sn={sn}")
            del clients[wit]

    def exchange(self, clients, msgs, path=None, headers=None, onLastAnswer=None, tock=0.0):
        """Yield while streaming each witness its messages at once and waiting for all of them.

        Each witness has its own deadline, pushed back by every response it sends, so a long KEL
        streamed one event per request does not run out of time while the witness keeps answering.

        Parameters:
            clients (dict): witness AID to http client, holding at least the witnesses of msgs.
            msgs (dict): witness AID to the messages to send it, which may be empty.
            path (str | None): path to post to.
            headers (dict | None): witness AID to extra headers for its requests.
            onLastAnswer (callable | None): called with the witness AID and its last response, as soon
                as it has answered every request.

        Returns:
            dict: witness AID to its responses, or None when it stopped answering before the end.
        """
        headers = headers if headers is not None else dict()
        expected = dict()
        for wit, ims in msgs.items():
            expected[wit] = httping.streamCESRRequests(client=clients[wit], dest=wit, ims=bytearray(ims), path=path,
                                                       headers=headers.get(wit)) if ims else 0

        answers = {wit: [] for wit in msgs}
        window = datetime.timedelta(seconds=self.timeout)
        deadlines = {wit: helping.nowUTC() + window for wit in msgs}
        while True:
            now = helping.nowUTC()
            for wit in msgs:
                client = clients[wit]
                # the deadline is only checked below, so that a response which arrived in time is not
                # discarded because this generator was resumed late
                if len(answers[wit]) >= expected[wit] or not client.responses:
                    continue
                deadlines[wit] = now + window
                while client.responses and len(answers[wit]) < expected[wit]:
                    answers[wit].append(client.respond())
                if onLastAnswer is not None and expected[wit] and len(answers[wit]) >= expected[wit]:
                    onLastAnswer(wit, answers[wit][-1])

            if all(len(answers[wit]) >= expected[wit] or now >= deadlines[wit] for wit in msgs):
                return {wit: (reps if len(reps) >= expected[wit] else None) for wit, reps in answers.items()}

            yield tock

    def get(self, pre, sn=None, tock=0.0):
        """Yield while querying a witness for receipts of an event identified by pre and sn.

        Picks one witness and issues GET /receipts?pre=&sn=. Parses any
        returned receipts into the local parser.

        Returns:
            bool: True if the witness answered in time with receipts that parsed.
        """
        if pre not in self.hby.prefixes:
            raise kering.MissingEntryError(f"{pre} not a valid AID")

        hab = self.hby.habs[pre]
        sn = sn if sn is not None else hab.kever.sner.num
        wits = hab.kever.wits

        if len(wits) == 0:
            return

        wit = random.choice(hab.kever.wits)
        urls = hab.fetchUrls(eid=wit, scheme=kering.Schemes.http) or hab.fetchUrls(eid=wit, scheme=kering.Schemes.https)
        if not urls:
            raise kering.MissingEntryError(f"unable to query witness {wit}, no http endpoint")

        base = urls[kering.Schemes.http] if kering.Schemes.http in urls else urls[kering.Schemes.https]
        url = urljoin(base, f"/receipts?pre={pre}&sn={sn}")

        headers = Hict([(httping.CESR_DESTINATION_HEADER, wit)])
        client = self.clienter.request("GET", url, headers=headers)
        deadline = helping.nowUTC() + datetime.timedelta(seconds=self.timeout)
        while not client.responses:
            if helping.nowUTC() >= deadline:
                logger.error(f"witness {wit} did not answer for receipts of {pre} sn={sn}")
                self.clienter.remove(client)
                return False
            yield tock

        rep = client.respond()
        self.clienter.remove(client)
        return rep.status == 200 and parseWhole(hab.psr, rep.body)

    def ksn(self, pre, wit, src, tock=0.0):
        """Yield while querying a witness for the key state of an identifier.

        Parameters:
            pre (str): qb64 identifier whose key state is requested.
            wit (str): qb64 witness identifier to query.
            src (str): qb64 local identifier issuing the query.

        Returns:
            bool: True if the witness returned HTTP 200.
        """
        if src not in self.hby.prefixes:
            raise kering.MissingEntryError(f"{pre} not a valid AID")

        hab = self.hby.habs[src]
        kever = hab.kevers[pre]

        if wit not in kever.wits:
            return

        urls = hab.fetchUrls(eid=wit, scheme=kering.Schemes.http) or \
            hab.fetchUrls(eid=wit, scheme=kering.Schemes.https)
        if not urls:
            raise kering.MissingEntryError(f"unable to query witness {wit}, no http endpoint")

        base = urls[kering.Schemes.http] if kering.Schemes.http in urls else urls[kering.Schemes.https]
        url = urljoin(base, f"/ksn?pre={pre}&src={src}")
        headers = Hict([(httping.CESR_DESTINATION_HEADER, wit)])

        client = self.clienter.request("GET", url, headers=headers)
        while not client.responses:
            yield tock

        rep = client.respond()
        if rep.status == 200:
            hab.psr.parseOne(bytearray(rep.body))

        self.clienter.remove(client)
        return rep.status == 200

    def logs(self, pre, wit, src, sn=None, fn=None, anchor=None, tock=0.0):
        """Yield while retrieving an identifier's event log from a witness.

        Parameters:
            pre (str): qb64 identifier whose event log is requested.
            wit (str): qb64 witness identifier to query.
            src (str): qb64 local identifier issuing the query.
            sn (int | None): optional minimum witnessed sequence number.
            fn (int | None): optional first ordinal for the cloned log.
            anchor (dict | None): optional event seal with `i`, `s`, and `d` fields.

        Returns:
            bool: True if the witness returned HTTP 200.
        """
        if src not in self.hby.prefixes:
            raise kering.MissingEntryError(f"{pre} not a valid AID")

        hab = self.hby.habs[src]
        kever = hab.kevers[pre]

        if wit not in kever.wits:
            return

        urls = hab.fetchUrls(eid=wit, scheme=kering.Schemes.http) or \
            hab.fetchUrls(eid=wit, scheme=kering.Schemes.https)
        if not urls:
            raise kering.MissingEntryError(f"unable to query witness {wit}, no http endpoint")

        params = {"pre": pre}
        if sn is not None:
            params["s"] = f"{sn:X}"
        if fn is not None:
            params["fn"] = f"{fn:X}"
        if anchor is not None:
            params["a"] = json.dumps(anchor, separators=(",", ":"))

        base = urls[kering.Schemes.http] if kering.Schemes.http in urls else urls[kering.Schemes.https]
        url = urljoin(base, f"/log?{urlencode(params)}")
        headers = Hict([(httping.CESR_DESTINATION_HEADER, wit)])

        client = self.clienter.request("GET", url, headers=headers)
        while not client.responses:
            yield tock

        rep = client.respond()
        if rep.status == 200:
            hab.psr.parse(bytearray(rep.body))
        else:
            logger.info(f"Failed to retrieve log from {wit}: {rep.status} {rep.body}")

        self.clienter.remove(client)
        return rep.status == 200

    def catchup(self, pre, wit, tock=0.0):
        """
        Yield while replaying the full KEL for `pre` to the witness.
        When adding a new Witness, use this method to catch the witness up to the current state of the KEL

        Parameters:
            pre (str): qualified base64 AID of the KEL to send
            wit (str): qualified base64 AID of the witness to send the KEL to
        """
        if pre not in self.hby.prefixes:
            raise kering.MissingEntryError(f"{pre} not a valid AID")

        hab = self.hby.habs[pre]

        client, clientDoer = httpClient(hab, wit)
        self.extend([clientDoer])

        for fmsg in hab.db.clonePreIter(pre=pre):
            httping.streamCESRRequests(client=client, dest=wit, ims=bytearray(fmsg))
            while not client.responses:
                yield tock
            client.respond()

        self.remove([clientDoer])

    def witDo(self, tymth=None, tock=0.0, **kwa):
        """Doer loop that drains `msgs` and runs witness receipt flow."""
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.msgs:
                msg = self.msgs.popleft()
                pre = msg["pre"]
                sn = msg["sn"] if "sn" in msg else None
                auths = msg["auths"] if "auths" in msg else None

                yield from self.receipt(pre, sn, auths, tock=tock)
                self.cues.push(msg)

            yield tock

    def gitDo(self, tymth=None, tock=0.0, **kwa):
        """Doer loop that drains `gets` and runs witness receipt queries."""
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.gets:
                msg = self.gets.popleft()
                pre = msg["pre"]
                sn = msg["sn"] if "sn" in msg else None

                yield from self.get(pre, sn, tock=tock)

            yield tock


class WitnessReceiptor(doing.DoDoer):
    """Witness receipt doer that sends events and propagates receipts.

    Uses messenger doers to asynchronously send the event to each witness,
    waits for receipts to arrive in `hab.db` (via mailbox processing), then
    propagates the full receipt set across the witness group.

    Could be enhanced to have a `once` method that runs once and cleans up
    and an `all` method that runs and waits for more messages to receipt.
    """

    def __init__(self, hby, msgs=None, cues=None, force=False, auths=None, **kwa):
        """Initialize with queues and optional auth for witness endpoints.

        Parameters:
            hby (Habery): Habitat environment for identifier lookups.
            msgs (Deck): receipt requests with `pre` and optional `sn`.
            cues (Deck): completed request cues.
            force (bool): resend receipts even if already complete.
            auths (dict | None): optional map of wit AID to auth header value.
        """
        self.hby = hby
        self.force = force
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()
        self.auths = auths if auths is not None else dict()
        self.idleTock = hby.tocks["witnessReceiptorIdle"]

        super(WitnessReceiptor, self).__init__(
            doers=[doing.doify(self.receiptDo,
                               tock=hby.tocks["witnessReceiptor"])], **kwa)

    def receiptDo(self, tymth=None, tock=0.0, **kwa):
        """Doer loop that sends events to witnesses and propagates receipts.


        Asynchronously processes witness receipt requests from self.msgs queue.
        Sends any required delegation context, replays KEL for new witnesses,
        posts the event, waits for receipts to be stored in `hab.db`, then
        shares the full receipt set across witnesses. If `force` is false and
        all receipts already exist, it skips resubmission.
        Pushes the original request to self.cues to signal completion
        """
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.msgs:
                evt = self.msgs.popleft()
                pre = evt["pre"]

                if pre not in self.hby.habs:
                    continue

                hab = self.hby.habs[pre]

                sn = evt["sn"] if "sn" in evt else hab.kever.sner.num
                wits = hab.kever.wits

                if len(wits) == 0:
                    continue

                msg = hab.makeOwnEvent(sn=sn)
                ser = serdering.SerderKERI(raw=msg)

                dgkey = dbing.dgKey(ser.preb, ser.saidb)

                # Check before scheduling messenger children so a completed
                # request does not leak no-work doers on resubmission.
                wigs = hab.db.getWigs(dgkey)
                completed = len(wigs) == len(wits)
                if completed and not self.force:
                    self.cues.push(evt)
                    continue

                witers = []
                for wit in wits:
                    auth = self.auths[wit] if wit in self.auths else None
                    witer = messenger(hab, wit, auth=auth)
                    witers.append(witer)
                    self.extend([witer])

                if len(wigs) != len(wits):  # Send only when receipts are incomplete
                    for idx, witer in enumerate(witers):
                        wit = wits[idx]

                        for dmsg in hab.db.cloneDelegation(hab.kever):
                            witer.msgs.append(bytearray(dmsg))

                        if ser.ked['t'] in (coring.Ilks.icp, coring.Ilks.dip) or \
                                "ba" in ser.ked and wit in ser.ked["ba"]:  # Newly added witness, must catch up
                            for fmsg in hab.db.clonePreIter(pre=pre):
                                witer.msgs.append(bytearray(fmsg))

                        witer.msgs.append(bytearray(msg))  # make a copy
                        _ = (yield tock)

                    while True: # wait for all receipts to arrive
                        wigs = hab.db.getWigs(dgkey)
                        if len(wigs) == len(wits):
                            break
                        _ = yield tock

                # generate all rct msgs to send to all witnesses
                awigers = [indexing.Siger(qb64b=bytes(wig)) for wig in wigs]

                # make sure all witnesses have fully receipted KERL and know about each other
                for witer in witers:
                    ewits = []
                    wigers = []
                    for i, wit in enumerate(wits):
                        if wit == witer.wit:
                            continue
                        ewits.append(wit)
                        wigers.append(awigers[i])

                    if len(wigers) == 0:
                        continue

                    rctMsg = bytearray()

                    # Now that the witnesses have not met each other, send them each other's receipts
                    if ser.ked['t'] in (coring.Ilks.icp, coring.Ilks.dip):  # introduce new witnesses
                        rctMsg.extend(schemes(self.hby.db, eids=ewits))
                    elif ser.ked['t'] in (coring.Ilks.rot, coring.Ilks.drt) and \
                            ("ba" in ser.ked and witer.wit in ser.ked["ba"]):  # Newly added witness, introduce to all
                        rctMsg.extend(schemes(self.hby.db, eids=ewits))

                    rserder = eventing.receipt(pre=ser.pre,
                                               sn=sn,
                                               said=ser.said)
                    rctMsg.extend(eventing.messagize(serder=rserder, wigers=wigers))

                    witer.msgs.append(rctMsg)
                    _ = (yield tock)

                while True:
                    done = True
                    for witer in witers:
                        if not witer.idle:
                            yield self.idleTock
                            done = False
                            break
                    if done:
                        break

                self.remove(witers)

                self.cues.push(evt)
                yield tock

            yield tock


class WitnessInquisitor(doing.DoDoer):
    """
    Sends messages to all current witnesses of given identifier (from hab) and waits
    for receipts from each of those witnesses and propagates those receipts to each
    of the other witnesses after receiving the complete set.

    Builds and sends qry/tel queries, pushing the raw sent message to `sent`.
    The response parsing happens elsewhere (e.g. mailbox or HTTP response handlers).

    Could be enhanced to have a `once` method that runs once and cleans up
    and an `all` method that runs and waits for more messages to receipt.
    """

    def __init__(self, hby, reger=None, msgs=None, klas=None, **kwa):
        """Initialize with a message queue and optional messenger class.

        Parameters:
            hby (Habery): Habitat environment for endpoint and kever lookup.
            reger (Reger | None): optional registry database handle.
            msgs (Deck): query requests built by `query`/`telquery`.
            klas (type | None): messenger class, defaults to `HTTPMessenger`.
        """
        self.hby = hby
        self.reger = reger
        self.klas = klas if klas is not None else HTTPMessenger
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.sent = decking.Deck()

        super(WitnessInquisitor, self).__init__(
            doers=[doing.doify(self.msgDo,
                               tock=hby.tocks["witnessInquisitor"])], **kwa)

    def msgDo(self, tymth=None, tock=0.0, **opts):
        """
        Doer loop that sends one query to one selected endpoint.

        For all msgs, select a random witness from Habitat's current set of witnesses
        send the msg and process all responses (KEL replays, RCTs, etc)
        Pushes the raw sent message to self.sent to signal completion.
        """
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while not self.msgs:
                yield tock

            evt = self.msgs.popleft()
            pre = evt["pre"]
            target = evt["target"]
            src = evt["src"]
            r = evt["r"]
            q = evt["q"]
            wits = evt["wits"] if "wits" in evt else None

            if "hab" in evt:
                hab = evt["hab"]
            elif (hab := self.hby.habByPre(src)) is None:
                continue

            if not wits and pre not in self.hby.kevers:
                logger.error(f"must have KEL for identifier to query {pre}")
                continue

            if not wits:
                ends = hab.endsFor(pre=pre)
                if Roles.controller in ends:
                    end = ends[Roles.controller]
                elif Roles.agent in ends:
                    end = ends[Roles.agent]
                elif Roles.witness in ends:
                    end = ends[Roles.witness]
                else:
                    logger.error(f"unable query: can not find a valid role for {pre}")
                    continue

                if len(end.items()) == 0:
                    logger.error(f"must have endpoint to query for pre={pre}")
                    continue

                ctrl, locs = random.choice(list(end.items()))
                if len(locs.items()) == 0:
                    logger.error(f"must have location in endpoint to query for pre={pre}")
                    continue

                witer = messengerFrom(hab=hab, pre=ctrl, urls=locs)
            else:
                wit = random.choice(wits)
                witer = messenger(hab, wit)

            self.extend([witer])

            msg = hab.query(target, src=witer.wit, route=r, query=q)  # Query for remote pre Event

            kel = forwarding.introduce(hab, witer.wit)
            if kel:
                witer.msgs.append(bytearray(kel))

            witer.msgs.append(bytearray(msg))

            while not witer.sent:
                yield tock

            self.sent.append(witer.sent.popleft())

            yield tock

    def query(self, pre, r="logs", sn='0', fn='0', src=None, hab=None, anchor=None, wits=None, **kwa):
        """Create, sign, and queue a `qry` KEL query request against the attester for the prefix for later sending.

        Parameters:
            pre (str): qb64 identifier being queried.
            r (str): query route (e.g. "logs").
            sn (str): optional hex sequence number to query for.
            fn (str): optional hex start sequence number.
            src (str | None): qb64 source identifier (ignored if `hab` provided).
            hab (Hab | None): habitat used to sign and route the query.
            anchor (Seal | None): anchored seal to search for.
            wits (list | None): explicit witnesses to target; otherwise uses endpoints.
        """
        qry = dict(s=sn, fn=fn)
        if anchor is not None:
            qry["a"] = anchor

        msg = dict(src=src, pre=pre, target=pre, r=r, q=qry, wits=wits)
        if hab is not None:
            msg["hab"] = hab

        self.msgs.append(msg)

    def telquery(self, ri, src=None, i=None, r="tels", hab=None, pre=None, wits=None, **kwa):
        """Queue a TEL query request for later sending."""
        qry = dict(ri=ri)
        msg = dict(src=src, pre=pre, target=i, r=r, wits=wits, q=qry)
        if hab is not None:
            msg["hab"] = hab

        self.msgs.append(msg)


class WitnessPublisher(doing.DoDoer):
    """DoDoer that publishes messages to all witnesses for an identifier.

    Could be enhanced to have a `once` method that runs once and cleans up
    and an `all` method that runs and waits for more messages to receipt.
    """

    def __init__(self, hby, msgs=None, cues=None, **kwa):
        """Initialize with publish queue and completion cues.

        Parameters:
            hby (Habery): Habitat environment for identifier lookups.
            msgs (Deck): publish requests with `pre` and `msg`.
            cues (Deck): completed request cues.
        """
        self.hby = hby
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.cues = cues if cues is not None else decking.Deck()
        self.witers = []
        super(WitnessPublisher, self).__init__(
            doers=[doing.doify(self.sendDo,
                               tock=hby.tocks["witnessPublisher"])], **kwa)

    def sendDo(self, tymth=None, tock=0.0, **opts):
        """Doer loop that sends queued messages to each witness.

        Pushes the original request to self.cues to signal completion
        """
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.msgs:
                evt = self.msgs.popleft()
                pre = evt["pre"]
                msg = evt["msg"]

                if pre not in self.hby.habs:
                    continue

                hab = self.hby.habs[pre]
                wits = hab.kever.wits

                for wit in wits:
                    witer = messenger(hab, wit)
                    self.witers.append(witer)
                    witer.msgs.append(bytearray(msg))  # make a copy so everyone munges their own
                    self.extend([witer])

                    _ = (yield tock)

                while self.witers:
                    witer = self.witers[0]
                    while not witer.idle:
                        _ = (yield tock)

                    self.remove([witer])
                    self.witers.remove(witer)

                self.cues.push(evt)

                yield tock

            yield tock

    def sent(self, said):
        """ Check if message with given SAID was sent

        Parameters:
            said (str): qb64 SAID of message to check for
        """

        for cue in self.cues:
            if cue["said"] == said:
                return True

        return False

    @property
    def idle(self):
        return not self.msgs and not self.witers


class TCPMessenger(doing.DoDoer):
    """Send outbound CESR messages to a witness via TCP and parse inbound receipts.

    ``sent`` is a consumable notification queue, so lifecycle accounting is
    kept separately in ``msgs`` and ``messageInProgress``.
    """

    def __init__(self, hab, wit, url, msgs=None, sent=None, doers=None, **kwa):
        """Initialize TCP messenger with queues and parser wiring.

        Parameters:
            hab (Hab): habitat for KEL parsing and db access.
            wit (str): qb64 witness identifier.
            url (str): tcp endpoint URL for the witness.
            msgs (Deck | None): outbound message queue.
            sent (Deck | None): sent message queue.
        """
        self.hab = hab
        self.wit = wit
        self.url = url
        self.messageInProgress = False
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.sent = sent if sent is not None else decking.Deck()
        self.parser = None
        doers = doers if doers is not None else []
        doers.extend([doing.doify(self.receiptDo)])

        self.kevery = eventing.Kevery(db=self.hab.db,
                                      **kwa)

        super(TCPMessenger, self).__init__(doers=doers)

    def receiptDo(self, tymth=None, tock=0.0, **kwa):
        """Doer loop that sends queued messages over TCP."""
        self.wind(tymth)
        _ = (yield tock)

        up = urlparse(self.url)
        if up.scheme != kering.Schemes.tcp:
            raise ValueError(f"invalid scheme {up.scheme} for TcpWitnesser")

        client = clienting.Client(host=up.hostname, port=up.port)
        self.parser = parsing.Parser(ims=client.rxbs,
                                     framed=True,
                                     kvy=self.kevery)

        clientDoer = clienting.ClientDoer(client=client)
        self.extend([clientDoer, doing.doify(self.msgDo)])

        while True:
            while not self.msgs:
                yield tock

            msg = self.msgs.popleft()
            self.messageInProgress = True

            client.tx(msg)  # send to connected remote

            while client.txbs:
                yield tock

            self.sent.append(msg)
            self.messageInProgress = False
            yield tock

    def msgDo(self, tymth=None, tock=0.0, **opts):
        """Doer loop that parses inbound TCP messages into the Kevery."""
        parser = self.parser.parsator(local=True)
        while True:
            try:
                next(parser)
            except StopIteration as ex:
                return ex.value
            yield tock

    @property
    def idle(self):
        return not self.msgs and not self.messageInProgress


class TCPStreamMessenger(doing.DoDoer):
    """Stream a CESR message to a witness via TCP and parse inbound receipts.

    ``sent`` is a consumable notification queue, so lifecycle accounting is
    kept separately in ``msgs`` and ``messageInProgress``. This messenger
    remains recurrent after a successful send; terminal stream lifecycle is a
    separate transport concern.
    """

    def __init__(self, hab, wit, url, msgs=None, sent=None, doers=None, **kwa):
        """Initialize TCP stream messenger with queues and parser wiring.

        Parameters:
            hab (Hab): habitat for KEL parsing and db access.
            wit (str): qb64 witness identifier.
            url (str): tcp endpoint URL for the witness.
            msgs (Deck | None): outbound message queue.
            sent (Deck | None): sent message queue.
        """
        self.hab = hab
        self.wit = wit
        self.url = url
        self.messageInProgress = False
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.sent = sent if sent is not None else decking.Deck()
        self.parser = None
        doers = doers if doers is not None else []
        doers.extend([doing.doify(self.receiptDo)])

        self.kevery = eventing.Kevery(db=self.hab.db,
                                      **kwa)

        super(TCPStreamMessenger, self).__init__(doers=doers)

    def receiptDo(self, tymth=None, tock=0.0, **kwa):
        """Doer loop that sends queued messages over TCP.

        Pushes the original request to self.sent to signal completion
        """
        self.wind(tymth)
        _ = (yield tock)

        up = urlparse(self.url)
        if up.scheme != kering.Schemes.tcp:
            raise ValueError(f"invalid scheme {up.scheme} for TcpWitnesser")

        client = clienting.Client(host=up.hostname, port=up.port)
        self.parser = parsing.Parser(ims=client.rxbs,
                                     framed=True,
                                     kvy=self.kevery)

        clientDoer = clienting.ClientDoer(client=client)
        self.extend([clientDoer, doing.doify(self.msgDo)])

        while True:
            while not self.msgs:
                yield tock

            msg = self.msgs.popleft()
            self.messageInProgress = True

            client.tx(msg)  # send to connected remote

            while client.txbs:
                yield tock

            self.sent.append(msg)
            self.messageInProgress = False
            yield tock

    def msgDo(self, tymth=None, tock=0.0, **opts):
        """Doer loop that parses inbound TCP messages into the Kevery."""
        parser = self.parser.parsator(local=True)
        while True:
            try:
                next(parser)
            except StopIteration as ex:
                return ex.value
            yield tock

    @property
    def idle(self):
        return not self.msgs and not self.messageInProgress


class HTTPMessenger(doing.DoDoer):
    """Send CESR messages to a witness over HTTP and capture responses.

    ``sent`` is a consumable response-notification queue, so outstanding
    requests are tracked separately in ``pending``.
    """

    def __init__(self, hab, wit, url, msgs=None, sent=None, doers=None, auth=None, **kwa):
        """Initialize HTTP messenger with queues and optional auth.

        Parameters:
            hab (Hab): habitat for KEL parsing and db access.
            wit (str): qb64 witness identifier.
            url (str): http/https endpoint URL for the witness.
            msgs (Deck | None): outbound message queue.
            sent (Deck | None): response queue.
            auth (str | None): optional 2FA auth codes for witnesses.
        """
        self.hab = hab
        self.wit = wit
        self.pending = 0
        self.msgs = msgs if msgs is not None else decking.Deck()
        self.sent = sent if sent is not None else decking.Deck()
        self.parser = None
        self.auth = auth
        doers = doers if doers is not None else []

        up = urlparse(url)
        if up.scheme != kering.Schemes.http and up.scheme != kering.Schemes.https:
            raise ValueError(f"invalid scheme {up.scheme} for HTTPMessenger")

        self.client = http.clienting.Client(scheme=up.scheme, hostname=up.hostname, port=up.port)
        clientDoer = http.clienting.ClientDoer(client=self.client)

        # Queue work, service the transport, then read its current state.
        doers.extend([doing.doify(self.msgDo),
                      clientDoer,
                      doing.doify(self.responseDo)])

        super(HTTPMessenger, self).__init__(doers=doers, **kwa)

    def msgDo(self, tymth=None, tock=0.0, **kwa):
        """Doer loop that sends queued messages over HTTP."""
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while not self.msgs:
                yield tock

            msg = self.msgs.popleft()
            headers = dict()
            if self.auth is not None:
                headers["Authorization"] = self.auth

            self.pending += httping.streamCESRRequests(client=self.client, dest=self.wit, ims=msg, headers=headers)
            while self.client.requests:
                yield tock

            yield tock

    def responseDo(self, tymth=None, tock=0.0, **kwa):
        """Doer loop that processes HTTP responses from the client and adds them into `sent` cues."""
        self.wind(tymth)
        _ = (yield tock)

        while True:
            while self.client.responses:
                rep = self.client.respond()
                self.sent.append(rep)
                self.pending -= 1
                yield
            yield

    @property
    def idle(self):
        return not self.msgs and self.pending == 0


class HTTPStreamMessenger(doing.DoDoer):
    """Send a single CESR message via HTTP PUT and capture the response."""

    def __init__(self, hab, wit, url, msg=b'', headers=None, **kwa):
        """Initialize a single-request HTTP messenger.

        Parameters:
            hab (Hab): habitat for KEL parsing and db access.
            wit (str): qb64 witness identifier.
            url (str): http/https endpoint URL for the witness.
            msg (bytes): CESR message body to send.
            headers (dict | None): extra HTTP headers.
        """
        self.hab = hab
        self.wit = wit
        self.rep = None
        headers = headers if headers is not None else {}

        up = urlparse(url)
        if up.scheme != kering.Schemes.http and up.scheme != kering.Schemes.https:
            raise ValueError(f"invalid scheme {up.scheme} for HTTPMessenger")

        self.client = http.clienting.Client(scheme=up.scheme, hostname=up.hostname, port=up.port)
        clientDoer = http.clienting.ClientDoer(client=self.client)

        headers = Hict([
            ("Content-Type", "application/cesr"),
            ("Content-Length", len(msg)),
            (httping.CESR_DESTINATION_HEADER, self.wit),
        ] + list(headers.items()))

        self.client.request(
            method="PUT",
            path="/",
            headers=headers,
            body=bytes(msg)
        )

        doers = [clientDoer]

        super(HTTPStreamMessenger, self).__init__(doers=doers, **kwa)

    def recur(self, tyme, deeds=None):
        """Service the client, then stop when its current response is ready."""
        done = super(HTTPStreamMessenger, self).recur(tyme, deeds)

        if self.client.responses:
            self.rep = self.client.respond()
            self.remove([self.client])
            return True

        return done


def mailbox(hab, cid):
    for (_, erole, eid), end in hab.db.ends.getItemIter(keys=(cid, kering.Roles.mailbox)):
        if end.allowed:
            return eid

    if cid not in hab.kevers:
        return None

    kever = hab.kevers[cid]
    if not kever.wits:
        return None

    mbx = random.choice(kever.wits)
    return mbx


def messenger(hab, pre, auth=None):
    """ Create a Messenger (tcp or http) based on available endpoints

    Parameters:
        hab (Habitat): Environment to use to look up witness URLs
        pre (str): qb64 identifier prefix of recipient to create a messanger for
        auth (str): optional auth code to send with any request for messenger

    Returns:
        Optional(TcpWitnesser, HTTPMessenger): witnesser for ensuring full reciepts
    """
    urls = hab.fetchUrls(eid=pre)
    return messengerFrom(hab, pre, urls, auth)


def messengerFrom(hab, pre, urls, auth=None):
    """ Create a Witnesser (tcp or http) based on provided endpoints

    Parameters:
        hab (Habitat): Environment to use to look up witness URLs
        pre (str): qb64 identifier prefix of recipient to create a messanger for
        urls (dict): map of schemes to urls of available endpoints
        auth (str): optional auth code to send with any request for messenger

    Returns:
        Optional(TcpWitnesser, HTTPMessenger): witnesser for ensuring full reciepts
    """
    if kering.Schemes.http in urls or kering.Schemes.https in urls:
        url = urls[kering.Schemes.http] if kering.Schemes.http in urls else urls[kering.Schemes.https]
        witer = HTTPMessenger(hab=hab, wit=pre, url=url, auth=auth)
    elif kering.Schemes.tcp in urls:
        url = urls[kering.Schemes.tcp]
        witer = TCPMessenger(hab=hab, wit=pre, url=url)
    else:
        raise kering.ConfigurationError(f"unable to find a valid endpoint for witness {pre}")

    return witer


def streamMessengerFrom(hab, pre, urls, msg, headers=None):
    """Create a stream messenger (HTTP or TCP) for a single outbound message.

    Parameters:
        hab (Habitat): Environment to use to look up witness URLs
        pre (str): qb64 identifier prefix of recipient to create a messanger for
        urls (dict): map of schemes to urls of available endpoints
        msg (bytes): bytes of message to send
        headers (dict): optional headers to send with HTTP requests

    Returns:
        Optional(TcpWitnesser, HTTPMessenger): witnesser for ensuring full reciepts
    """
    if kering.Schemes.http in urls or kering.Schemes.https in urls:
        url = urls[kering.Schemes.http] if kering.Schemes.http in urls else urls[kering.Schemes.https]
        witer = HTTPStreamMessenger(hab=hab, wit=pre, url=url, msg=msg, headers=headers)
    elif kering.Schemes.tcp in urls:
        url = urls[kering.Schemes.tcp]
        witer = TCPStreamMessenger(hab=hab, wit=pre, url=url)
        witer.msgs.append(bytearray(msg))
    else:
        raise kering.ConfigurationError(f"unable to find a valid endpoint for witness {pre}")

    return witer


def httpClient(hab, wit):
    """ Create and return a http.client and http.ClientDoer for the witness

    Parameters:
        hab (Habitat): Environment to use to look up witness URLs
        wit (str): qb64 identifier prefix of witness for which to create a client

    Returns:
        Client: Http client for connecting to remote identifier
        ClientDoer: Doer for client

    """
    urls = hab.fetchUrls(eid=wit, scheme=kering.Schemes.http) or hab.fetchUrls(eid=wit, scheme=kering.Schemes.https)
    if not urls:
        raise kering.MissingEntryError(f"unable to query witness {wit}, no http endpoint")

    url = urls[kering.Schemes.http] if kering.Schemes.http in urls else urls[kering.Schemes.https]
    up = urlparse(url)
    client = http.clienting.Client(scheme=up.scheme, hostname=up.hostname, port=up.port, path=up.path)
    clientDoer = http.clienting.ClientDoer(client=client)

    return client, clientDoer


def eventWitnesses(hab, serder):
    """ Returns: tuple of the witnesses and the toad in force at hab's own event

    They are those of the last establishment event at or before it. Receipts of the event are indexed
    into and counted against these, not the current ones, which a later rotation may have changed.
    """
    kever = hab.kever
    if serder.sn >= kever.lastEst.s:
        return list(kever.wits), kever.toader.num

    for dig in hab.db.getKelBackIter(serder.preb, serder.sn):
        dgkey = dbing.dgKey(serder.preb, bytes(dig))
        evt = serdering.SerderKERI(raw=bytes(hab.db.getEvt(dgkey)))
        if evt.estive:
            return [prefixer.qb64 for prefixer in hab.db.wits.get(keys=dgkey)], evt.bn

    raise kering.MissingEntryError(f"no establishment event at or before {serder.pre} sn={serder.sn}")


def witnessSigs(db, serder, witnesses):
    """ Returns: dict of witness AID to its stored receipt signature (Siger) of the event

    Parameters:
        db (Baser): database holding the receipts
        serder (SerderKERI): the event
        witnesses (list): witnesses in force at the event, which its receipts are indexed into
    """
    dgkey = dbing.dgKey(serder.preb, serder.saidb)
    sigers = [indexing.Siger(qb64b=bytes(wig)) for wig in db.getWigs(dgkey)]
    return {witnesses[siger.index]: siger for siger in sigers if siger.index < len(witnesses)}


def parseWhole(psr, ims):
    """ Returns: True when ims held one whole message, which is then parsed

    Parser.parseOne never returns on a body that is empty or not CESR, as it waits for bytes that a
    finished HTTP response will not bring. A whole message parses without the parser asking for more.
    """
    parsator = psr.onceParsator(ims=bytearray(ims))
    try:
        next(parsator)
    except StopIteration:
        return True
    parsator.close()
    return False


def kelMsgs(hab):
    msgs = bytearray()
    for fmsg in hab.db.clonePreIter(pre=hab.pre):
        msgs.extend(fmsg)
    return msgs


def fullSet(hab, serder, stored, wit):
    """ Returns: the receipts of the other witnesses for wit, and their endpoints when wit is new to them """
    others = [eid for eid in stored if eid != wit]
    if not others:
        return bytearray()

    msg = bytearray()
    if serder.ked['t'] in (coring.Ilks.icp, coring.Ilks.dip) or \
            (serder.ked['t'] in (coring.Ilks.rot, coring.Ilks.drt) and wit in serder.ked.get("ba", [])):
        msg.extend(schemes(hab.db, eids=others))

    msg.extend(eventing.messagize(serder=eventing.receipt(pre=serder.pre, sn=serder.sn, said=serder.said),
                                  wigers=[stored[eid] for eid in others]))
    return msg


def schemes(db, eids):
    msgs = bytearray()
    for eid in eids:
        for scheme in kering.Schemes:
            keys = (eid, scheme)
            said = db.lans.get(keys=keys)
            if said is not None:
                serder = db.rpys.get(keys=(said.qb64,))
                cigars = db.scgs.get(keys=(said.qb64,))

                if len(cigars) == 1:
                    (verfer, cigar) = cigars[0]
                    cigar.verfer = verfer
                else:
                    cigar = None
                msgs.extend(eventing.messagize(serder=serder,
                                               cigars=[cigar],
                                               pipelined=True))
    return msgs
