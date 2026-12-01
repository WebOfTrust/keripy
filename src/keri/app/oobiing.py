# -*- encoding: utf-8 -*-
"""
keri.kli.common.oobiing module
"""
import datetime
import json
import logging
from collections import namedtuple
from urllib import parse
from urllib.parse import urlparse

import falcon
from hio.base import doing
from hio.help import decking, ogler

from .httping import Clienter,CESR_CONTENT_TYPE
from .organizing import Organizer
from .. import (Vrsn_2_0, Version, Roles, Schemes, Ilks, Kinds,
                ValidationError, UnverifiedReplyError,
                ConfigurationError)
from ..help import nowIso8601, fromIso8601, toIso8601, nowUTC
from ..core import (Prefixer, Router, Revery, Kevery,
                    Parser, Schemer, SerderKERI, exchange)
from ..end import OOBI_RE, DOOBI_RE, WOOBI_RE, OOBI_AID_HEADER
from ..recording import OobiRecord, WellKnownAuthN

logger = ogler.getLogger()

Resultage = namedtuple("Resultage", 'resolved failed')  # stream cold start status
Result = Resultage(resolved='resolved', failed='failed')


def loadEnds(app, *, hby, prefix=""):
    oobiEnd = OobiResource(hby=hby)
    app.add_route(prefix + "/oobi", oobiEnd)
    return []


def loadHandlers(hby, exc, notifier):
    """ Load handlers for the peer-to-peer delegation protocols

    Parameters:
        hby (Habery): Database and keystore for environment
        exc (Exchanger): Peer-to-peer message router
        notifier (Notifier): Outbound notifications"""
    oobireq = OobiRequestHandler(hby=hby, notifier=notifier)
    exc.addHandler(oobireq)


class OobiResource:
    """
    Resource for managing OOBIs"""

    def __init__(self, hby):
        """ Create Endpoints for discovery and resolution of OOBIs

        Parameters:
            hby (Habery): identifier database environment"""
        self.hby = hby

    def on_get_alias(self, req, rep, alias=None):
        """ OOBI GET endpoint

        Parameters:
            req: falcon.Request HTTP request
            rep: falcon.Response HTTP response
            alias: option route parameter for specific identifier to get

        .. code-block:: none

            ---
            summary:  Get OOBI for specific identifier
            description:  Generate OOBI for the identifier of the specified alias and role
            tags:
               - OOBIs
            parameters:
              - in: path
                name: alias
                schema:
                  type: string
                required: true
                description: human readable alias for the identifier generate OOBI for
              - in: query
                name: role
                schema:
                  type: string
                required: true
                description: role for which to generate OOBI
            responses:
                200:
                  description: An array of Identifier key state information
                  content:
                      application/json:
                        schema:
                            description: Key state information for current identifiers
                            type: object"""

        hab = self.hby.habByName(alias)
        if hab is None:
            rep.status = falcon.HTTP_400
            rep.text = "Invalid alias to generate OOBI"
            return

        role = req.params["role"]

        res = dict(role=role)
        if role in (Roles.witness,):  # Fetch URL OOBIs for all witnesses
            oobis = []
            for wit in hab.kever.wits:
                urls = hab.fetchUrls(eid=wit, scheme=Schemes.http) \
                       or hab.fetchUrls(eid=wit, scheme=Schemes.https)
                if not urls:
                    rep.status = falcon.HTTP_404
                    rep.text = f"unable to query witness {wit}, no http endpoint"
                    return

                url = urls[Schemes.https] if Schemes.https in urls else urls[Schemes.http]
                oobis.append(f"{url.rstrip("/")}/oobi/{hab.pre}/witness/{wit}")
            res["oobis"] = oobis
        elif role in (Roles.controller,):  # Fetch any controller URL OOBIs
            oobis = []
            urls = hab.fetchUrls(eid=hab.pre, scheme=Schemes.https) or hab.fetchUrls(eid=hab.pre,
                                                                                           scheme=Schemes.http)
            if not urls:
                rep.status = falcon.HTTP_404
                rep.text = f"unable to query controller {hab.pre}, no http endpoint"
                return
            url = urls[Schemes.https] if Schemes.https in urls else urls[Schemes.http]
            oobis.append(f"{url.rstrip("/")}/oobi/{hab.pre}/controller")
            res["oobis"] = oobis
        else:
            rep.status = falcon.HTTP_404
            return

        rep.status = falcon.HTTP_200
        rep.content_type = "application/json"
        rep.data = json.dumps(res).encode("utf-8")

    def on_post(self, req, rep):
        """ Resolve OOBI endpoint.

        Parameters:
            req: falcon.Request HTTP request
            rep: falcon.Response HTTP response

        .. code-block:: none

            ---
            summary: Resolve OOBI and assign an alias for the remote identifier
            description: Resolve OOBI URL or rpy message by process results of request
                and assign alias in contact data for resolved identifier
            tags:
               - OOBIs
            requestBody:
                required: true
                content:
                  application/json:
                    schema:
                        description: OOBI
                        properties:
                            oobialias:
                              type: string
                              description: alias to assign to the identifier resolved from this OOBI
                              required: false
                            url:
                              type: string
                              description:  URL OOBI
                            rpy:
                              type: object
                              description: unsigned KERI rpy event message with endpoints
            responses:
               202:
                  description: OOBI resolution to key state successful"""
        body = req.get_media()

        if "url" in body:
            oobi = body["url"]

            obr = OobiRecord(date=nowIso8601())
            if "oobialias" in body:
                obr.oobialias = body["oobialias"]

            self.hby.db.oobis.pin(keys=(oobi,), val=obr)

        elif "rpy" in body:
            rep.status = falcon.HTTP_501
            rep.text = "'rpy' support not implemented yet'"
            return

        else:
            rep.status = falcon.HTTP_400
            rep.text = "invalid OOBI request body, either 'rpy' or 'url' is required"
            return

        rep.status = falcon.HTTP_202


class OobiRequestHandler:
    """
    Handler for oobi notification EXN messages"""
    resource = "/oobis"

    def __init__(self, hby, notifier):
        """

        Parameters:
            hby (Habery) database environment of the controller
            notifier (Notifier) notifier to convert OOBI request exn messages to controller notifications"""
        self.hby = hby
        self.notifier = notifier

    def handle(self, serder, attachments=None):
        """  Do route specific processsing of OOBI request messages

        Parameters:
            serder (Serder): Serder of the exn OOBI request message
            attachments (list): list of tuples of pather, CESR SAD path attachments to the exn event"""
        src = serder.pre
        pay = serder.ked['a']
        if "oobi" not in pay:
            print(f"invalid oobi message, missing oobi.  evt={serder.ked}")
            return
        oobi = pay["oobi"]

        obr = OobiRecord(date=nowIso8601())
        self.hby.db.oobis.pin(keys=(oobi,), val=obr)

        data = dict(
            r="/oobi",
            src=src,
            oobi=oobi
        )

        purl = parse.urlparse(oobi)
        params = parse.parse_qs(purl.query)
        if "name" in params:
            data["oobialias"] = params["name"][0]

        self.notifier.add(attrs=data)


def oobiRequestExn(hab, dest, oobi, version=Version, pvrsn=None, gvrsn=Version,
                   framed=True, nested=False, genusify=False):
    """Create oobi request exn and attachments

    Parameters:
        hab (Hab): identifier habitat creating the OOBI request
        dest (str): qb64 AID of recipient
        oobi (str): OOBI to request
        version (Versionage): KERI protocol default version if psvrsn is None
        pvrsn (Versionage): KERI protocol version
        gvrsn (Versionage): CESR Genus version for attachment group codes or nesting
            group code (useful when serder.gvrsn < 2). gvrsn = max(svrsn, gvrsn)
            where svrsn = serder.gvrsn if serder.gvrsn else serder.pvrsn.
        framed (bool): True means may assume each message plus its attachments is
            isolated as frame when parsing so do not need attachment group when
            messagizing. False means may not assume eash message plus its
            attachments is isolated as frame when parsing so do need attachment
            group when messagizing.
        nested (bool): True means messagize for non-top level. This forces
            non-native serializion to be embedded in non-native group code. False
            means messagize for top level of stream. This allows bare non-native
            serialization of message.
        genusify (bool): True means prepend genus version code from gvrsn before
            serder to override default stream genus version. False means do
            nothing.

    Returns:
        tuple: ``(exn, ims)`` where ``exn`` is the OOBI request exchange
            message and ``ims`` is the endorsed attachment stream
    """

    data = dict(
        dest=dest,
        oobi=oobi
    )

    pvrsn = pvrsn if pvrsn is not None else version
    kind = Kinds.cesr if pvrsn.major >= Vrsn_2_0.major else Kinds.json

    # Create `exn` peer to peer message to notify other participants UI
    exn = exchange(sender=hab.pre,
                      route=OobiRequestHandler.resource,
                      modifiers=dict(),
                      attributes=data,
                      version=version,
                      pvrsn=pvrsn,
                      gvrsn=gvrsn,
                      kind=kind)
    ims = hab.endorse(serder=exn, last=False, gvrsn=gvrsn, framed=framed,
                      nested=nested, genusify=genusify)
    del ims[:exn.size]

    return exn, ims


class Oobiery:
    """ Resolver for OOBIs"""

    RetryDelay = 30

    def __init__(self, hby, rvy=None, clienter=None, cues=None, version=None):
        """  DoDoer to handle the request and parsing of OOBIs

        Parameters:
            hby (Habery): database environment
            clienter (Clienter): DoDoer client provider responsible for managing HTTP client requests
            cues (decking.Deck): outbound cues from processing oobis"""

        self.hby = hby
        self.rvy = rvy
        if self.rvy is not None:
            self.registerReplyRoutes(self.rvy.rtr)

        self.clienter = clienter or Clienter()
        self.org = Organizer(hby=self.hby)
        self.version = version if version is not None else self.hby.version

        # Set up a local parser for returned events from OOBI queries.
        rtr = Router()
        rvy = Revery(db=self.hby.db, rtr=rtr)
        kvy = Kevery(db=self.hby.db, lax=True, local=False, rvy=rvy)
        kvy.registerReplyRoutes(router=rtr)
        self.parser = Parser(framed=True, kvy=kvy, rvy=rvy, version=self.version)

        self.cues = cues if cues is not None else decking.Deck()
        self.clients = dict()
        self.hints = dict()  # name hint of a multi-OOBI, keyed by each URL it lists
        self.passed = dict()  # when an answer last bought a Kevery escrow pass, by AID
        self.doers = [self.clienter, doing.doify(self.scoobiDo)]

    def registerReplyRoutes(self, router):
        """ Register the routes for processing messages embedded in `rpy` event messages

        The Oobiery handles rpy messages with the /introduce route by processing the contained oobi

        Parameters:
            router (Router): reply message router"""
        router.addRoute("/introduce", self)

    def processReply(self, *, serder, diger, route, cigars=None, tsgs=None, **kwargs):
        """
        Process one reply message for route = /introduce
        with either attached nontrans receipt couples in cigars or attached trans
        indexed sig groups in tsgs.
        Assumes already validated diger, dater, and route from serder.ked

        Parameters:
            serder (SerderKERI): instance of reply msg (SAD)
            diger (Diger): instance from said in serder (SAD)
            route (str): reply route
            cigars (list): of Cigar instances that contain nontrans signing couple
                signature in .raw and public key in .verfer
            tsgs (list): tuples (quadruples) of form
                (prefixer, seqner, diger, [sigers]) where:
                prefixer is pre of trans endorser
                seqner is sequence number of trans endorser's est evt for keys for sigs
                diger is digest of trans endorser's est evt for keys for sigs
                [sigers] is list of indexed sigs from trans endorser's keys from est evt

        OobiRecord:
            date: str = date time of reply message of the introduction

        Reply Message::

            {
              "v" : "KERI10JSON00011c_",
              "t" : "rpy",
              "d": "EZ-i0d8JZAoTNZH3ULaU6JR2nmwyvYAfSVPzhzS6b5CM",
              "dt": "2020-08-22T17:50:12.988921+00:00",
              "r" : "/introduce",
              "a" :
              {
                 "cid": "ENcOes8_t2C7tck4X4j61fSm0sWkLbZrEZffq7mSn8On",
                 "oobi":  "http://localhost:5632/oobi/ENcOes8_t2C7tck4X4j61fSm0sWkLbZrEZffq7mSn8On/witness",
              }
            }"""
        if route != "/introduce":
            raise ValidationError(f"Usupported route={route} in {Ilks.rpy} "
                                  f"msg={serder.ked}.")

        data = serder.ked['a']
        dt = serder.ked["dt"]

        for k in ("cid", "oobi"):
            if k not in data:
                raise ValidationError(f"Missing element={k} from attributes in"
                                      f" {Ilks.rpy} msg={serder.ked}.")

        cider = Prefixer(qb64=data["cid"])  # raises error if unsupported code
        cid = cider.qb64  # controller authorizing eid at role
        aid = cid  # authorizing attribution id

        oobi = data["oobi"]
        url = urlparse(oobi)
        if url.scheme not in ("http", "https"):
            raise ValidationError(f"Invalid url scheme for introduced OOBI scheme={url.scheme}")

        if self.rvy is None:
            raise ConfigurationError("this oobiery is not configured to handle rpy introductions")

        # Process BADA RUN but with no previous reply message, always process introductions
        accepted = self.rvy.acceptReply(serder=serder, saider=diger, route=route,
                                        aid=aid, osaider=None, cigars=cigars,
                                        tsgs=tsgs)
        if not accepted:
            raise UnverifiedReplyError(f"Unverified introduction reply. {serder.ked}")

        obr = OobiRecord(cid=cid, date=dt)
        self.hby.db.oobis.put(keys=(oobi,), val=obr)

    def scoobiDo(self, tymth=None, tock=0.0, **kwa):
        """
        Returns doifiable Doist compatibile generator method (doer dog) to process
            .exc responses and pass them on to the HTTPRespondant

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        Usage:
            add result of doify on this method to doers list"""
        _ = (yield tock)

        while True:
            self.processFlows()
            yield tock

    def processFlows(self):
        """
        Process OOBI URLs by requesting from the endpoint and parsing the results"""
        self.processOobis()
        self.processClients()
        self.processRetries()
        self.processMOOBIs()

    def processOobis(self):
        """ Process OOBI records loaded for discovery

        There should be only one OOBIERY that minds the OOBI table, this should read from the table like an escrow"""
        for (url,), obr in self.hby.db.oobis.getTopItemIter():
            try:
                # Skip only an OOBI that is resolved and also waiting in the retry escrow.
                # A resolved OOBI queued again is fetched again: that is how a caller
                # refreshes its key state, as KERIA's POST /oobis and config OOBIs at boot do.
                # recordVerdict keeps a failed refresh from undoing the resolved verdict.
                if ((fnd := self.hby.db.roobi.get(keys=(url,))) is not None and fnd.state == Result.resolved) and \
                        self.hby.db.eoobi.get(keys=(url,)) is not None:
                    logging.info(f"OOBI {url} already resolved, skipping")
                    self.hby.db.oobis.rem(keys=(url,))
                    continue

                purl = parse.urlparse(url)

                # A name in the URL's query is only a hint from whoever wrote the URL. It
                # stays out of obr.oobialias, which holds an alias the caller chose, and
                # nameHint reads it when the answer is in.
                if purl.path == "/oobi":  # Self and Blinded Introductions
                    self.request(url, obr)

                elif (match := OOBI_RE.match(purl.path)) is not None:  # Full CID and optional EID
                    obr.cid = match.group("cid")
                    obr.eid = match.group("eid")
                    obr.role = match.group("role")
                    self.request(url, obr)

                elif (match := DOOBI_RE.match(purl.path)) is not None:  # Full CID and optional EID
                    obr.said = match.group("said")
                    self.request(url, obr)

                elif (match := WOOBI_RE.match(purl.path)) is not None:  # Well Known
                    obr.cid = match.group("cid")
                    self.request(url, obr)

            except ValueError as ex:
                print(f"error requesting invalid OOBI URL {ex}", url)

    # event escrows keyed by (pre, sn) whose events may yet be accepted
    EventEscrows = ("ooes", "pses", "pwes", "pdes", "ldes")
    # state of an OOBI waiting in the retry escrow for its escrowed events
    Escrowed = "escrowed"

    def nameHint(self, url):
        """Return the name hinted in url's query, or in the query of the multi-OOBI that
        listed url, or None.

        Parameters:
            url (str): the OOBI
        """
        names = parse.parse_qs(parse.urlparse(url).query).get("name")
        return names[0] if names else self.hints.get(url)

    # reply routes an OOBI answer carries that escrow when they precede their signer's KEL
    ReplyRoutes = ("/end/role/add", "/end/role/cut", "/loc/scheme")

    def evaluateAnswer(self, obr, body, aid=None):
        """Return why a parsed CESR OOBI answer left the OOBI unresolved, or None.

        The parser logs and discards what it cannot extract or verify, so success is evaluated
        by what the answer left in the database, and an answer resolves only when a check
        passes. It needs key state for the AID the OOBI names. When the OOBI names an
        endpoint eid in a role, the AID must have authorized that eid in the role, and the
        eid must have a location. A witness is authorized by the AID's key state, and any
        other role by an end-role authorization. A witness OOBI that names no eid must
        locate at least one of the AID's witnesses. An empty answer never resolves, nor does
        a blind introduction whose answer names no AID. A data OOBI whose SAID names an
        artifact other than an AID is not evaluated as a KEL.

        Limitation: key state already held before the answer satisfies the check, so an
        answer to a re-resolved OOBI that was discarded cannot be told from one that had
        nothing new. Detecting stale key state is a watcher's job, not resolution's.

        Parameters:
            obr (OobiRecord): record of the OOBI whose answer was just parsed
            body (bytes): the answer as received
            aid (str|None): AID to evaluate the answer by, when the OOBI's record names none

        Returns:
            str|None: reason the OOBI is unresolved, or None when it resolved
        """
        if not body:
            return "answer was empty"

        aid = obr.cid or aid
        if not aid:
            if obr.said:  # a data OOBI naming an artifact other than an AID
                return None
            return "answer named no AID"

        if aid not in self.hby.kevers:
            return f"answer gave no key state for {aid}"

        if obr.eid:
            if not self.isAuthorized(aid, obr.role, obr.eid):
                return f"{aid} has not authorized {obr.eid} as its {obr.role}"
            if not self.isLocated(obr.eid):
                return f"answer gave no location for {obr.role} {obr.eid}"

        elif obr.role == Roles.witness and not any(
                self.isLocated(wit) for wit in self.hby.kevers[aid].wits):
            return f"answer gave no location for any witness of {aid}"

        return None

    def mayProcessEscrows(self, aid):
        """Return whether an answer for aid may run a Kevery escrow pass now, and if so
        record that it did. OOBIs for one AID get one pass per RetryDelay between them,
        however many URLs a multi-OOBI lists for it.

        Parameters:
            aid (str): qb64 identifier prefix the answer is evaluated by
        """
        now = nowUTC()
        last = self.passed.get(aid)
        if last is not None and (now - last) <= datetime.timedelta(seconds=self.RetryDelay):
            return False
        self.passed[aid] = now
        return True

    def isAuthorized(self, cid, role, eid):
        """Return whether cid has authorized eid as its endpoint in role.

        Parameters:
            cid (str): qb64 identifier prefix of the controller
            role (str): endpoint role the OOBI names
            eid (str): qb64 identifier prefix of the endpoint provider
        """
        if role == Roles.witness:
            return eid in self.hby.kevers[cid].wits
        if role == Roles.controller and eid == cid:
            return True
        end = self.hby.db.ends.get(keys=(cid, role, eid))
        return bool(end and end.allowed)

    def isLocated(self, eid):
        """Return whether eid has an accepted location for any scheme.

        Parameters:
            eid (str): qb64 identifier prefix of the endpoint provider
        """
        return any(loc.url for _, loc in self.hby.db.locs.getTopItemIter(keys=(eid, "")))

    def countEscrowedReplies(self):
        """Return how many replies on the routes an OOBI answer carries wait in the reply
        escrow for their signer's key state."""
        return sum(1 for route in self.ReplyRoutes
                   for _ in self.hby.db.rpes.getTopItemIter(keys=(route,)))

    def recordVerdict(self, url, obr):
        """Record obr as the verdict on the OOBI at url, unless obr failed and the OOBI is
        already resolved. A resolved OOBI is fetched again to refresh key state, and a
        failed refresh doesn't undo key state already accepted.

        Parameters:
            url (str): the OOBI
            obr (OobiRecord): record carrying the new verdict in its state
        """
        self.hints.pop(url, None)
        prior = self.hby.db.roobi.get(keys=(url,))
        if (obr.state != Result.resolved and prior is not None
                and prior.state == Result.resolved):
            logger.error("OOBI %s: a refresh failed, keeping its resolved verdict", url)
            return
        self.hby.db.roobi.pin(keys=(url,), val=obr)

    def countEscrowed(self, pre):
        """Return how many events of pre are held in event escrows, whose key state may yet
        arrive without a new answer, as when receipts or a delegator's seal come late or out
        of order.

        Parameters:
            pre (str): qb64 identifier prefix
        """
        return sum(1 for name in self.EventEscrows
                   for _ in getattr(self.hby.db, name).getAllItemIter(keys=pre))

    def processClients(self):
        """ Process Client responses by parsing the messages and removing the client/doer"""
        for (url,), obr in self.hby.db.coobi.getTopItemIter():
            if url not in self.clients:
                self.request(url, obr)
                continue

            client = self.clients[url]

            if client.responses:
                response = client.responses.popleft()
                self.clienter.remove(client)

                if response["status"] == 404:
                    print(f"{url} not found")
                    self.hby.db.coobi.rem(keys=(url,))
                    self.hby.db.eoobi.pin(keys=(url,), val=obr)
                    continue

                elif not response["status"] == 200:
                    print("invalid status for oobi response: {}".format(response["status"]))
                    self.hby.db.coobi.rem(keys=(url,))
                    obr.state = Result.failed
                    self.recordVerdict(url, obr)

                elif response["headers"]["Content-Type"] in (
                    CESR_CONTENT_TYPE,
                    "application/json+cesr",
                    "application/cesr+json",
                ):  # CESR Stream response to OOBI (canonical + legacy variants)
                    # Each answer is its own CESR stream, so a genus/version code at the
                    # head of an earlier answer must not govern this one; within the answer
                    # it still governs every later message. Reset here rather than pass
                    # version to parse: allParsator hands version to each groupParsator
                    # call, and after an error in one message that would reset the version
                    # for the rest of this answer.
                    body = bytes(response["body"])
                    header = (response["headers"].get(OOBI_AID_HEADER)
                              if obr.cid is None else None)
                    before = {pre: (pre in self.hby.kevers, self.countEscrowed(pre))
                              for pre in (obr.cid, obr.said, header) if pre}
                    rbefore = self.countEscrowedReplies()
                    signers = {pre: pre in self.hby.kevers for pre in (obr.cid, obr.eid, header)
                               if pre}  # AIDs whose escrowed replies this answer may complete
                    self.parser.version = self.version
                    self.parser.parse(ims=bytearray(body))

                    def delivered(pre):  # did this answer give key state or escrow for pre
                        held, escrowed = before[pre]
                        return ((pre in self.hby.kevers and not held)
                                or self.countEscrowed(pre) > escrowed)

                    evaluated = None  # AID the answer is evaluated by when the record names none
                    if obr.cid is None and obr.said and (obr.said in self.hby.kevers
                                                         or delivered(obr.said)):
                        # /oobi/{aid} matches the data-OOBI pattern, so its AID arrives as
                        # obr.said. Evaluate the answer as that AID's KEL only when the SAID
                        # proves to be an AID, since a data OOBI may name another artifact.
                        obr.cid = obr.said
                    elif obr.cid is None and header:
                        # The header is unsigned, so it may only name the AID of an OOBI
                        # whose URL names none, never replace the one the URL names. It
                        # binds an alias only to an AID this answer delivered: one already
                        # held is used to evaluate the answer but stays out of the record.
                        if before[header][0]:
                            evaluated = header
                        else:
                            obr.cid = header

                    aid = obr.cid or evaluated
                    self.hby.db.coobi.rem(keys=(url,))
                    reason = self.evaluateAnswer(obr, body, aid=aid)
                    if reason is not None and body and aid:
                        # Escrow processing is global: each pass walks every escrow the node
                        # holds. So an answer triggers at most one Kevery pass, and only for
                        # events of its own AID that it escrowed, or on the one retry an
                        # earlier escrowed answer earned. OOBIs for one AID get one Kevery
                        # pass per RetryDelay between them. An answer triggers at most one
                        # Revery pass, and only when it escrowed replies and also gave new key
                        # state to the AID or endpoint that could have signed them. Kevery
                        # goes first, since the key state it accepts may complete those replies.
                        retried = obr.state == self.Escrowed
                        rerun = False
                        if (aid not in self.hby.kevers and (retried or delivered(aid))
                                and self.mayProcessEscrows(aid)):
                            self.parser.kvy.processEscrows()
                            rerun = True
                        if (self.countEscrowedReplies() > rbefore
                                and any(pre in self.hby.kevers and not held
                                        for pre, held in signers.items())):
                            self.parser.rvy.processEscrowReply()
                            rerun = True
                        if rerun:
                            reason = self.evaluateAnswer(obr, body, aid=aid)

                        if reason is not None and aid not in self.hby.kevers:
                            if not retried and delivered(aid):
                                # this answer's events escrowed: not failed yet. Retry once
                                # after RetryDelay, by when receipts or seals may have arrived.
                                logger.info("OOBI %s: events of %s escrowed, will retry",
                                            url, aid)
                                obr.state = self.Escrowed
                                obr.date = toIso8601(nowUTC())
                                self.hby.db.eoobi.pin(keys=(url,), val=obr)
                                continue
                            elif retried:
                                reason = f"events of {aid} still escrowed after a retry"

                    self.hby.db.eoobi.rem(keys=(url,))
                    if reason is None:
                        hint = self.nameHint(url)
                        if obr.cid and obr.oobialias is not None:  # the caller's own choice
                            self.org.update(pre=obr.cid, data=dict(alias=obr.oobialias, oobi=url))
                        elif (obr.cid and hint is not None
                              and not (before[obr.cid][0]
                                       and self.org.get(obr.cid) is not None)):
                            # A hint comes from whoever wrote the URL, and an answer for an
                            # AID already held proves nothing new, so the hint names only a
                            # new contact. It never renames one or repoints its OOBI.
                            self.org.update(pre=obr.cid, data=dict(alias=hint, oobi=url))
                        obr.state = Result.resolved
                    else:
                        logger.error("OOBI %s did not resolve: %s", url, reason)
                        obr.state = Result.failed
                    self.recordVerdict(url, obr)

                elif response["headers"]["Content-Type"] == "application/schema+json":  # Schema response to data OOBI
                    try:
                        schemer = Schemer(raw=bytearray(response["body"]))
                        if schemer.said == obr.said:
                            self.hby.db.schema.pin(keys=(schemer.said,), val=schemer)
                            result = Result.resolved
                        else:
                            result = Result.failed

                    except (ValidationError, ValueError):
                        result = Result.failed

                    obr.state = result
                    self.hby.db.coobi.rem(keys=(url,))
                    self.recordVerdict(url, obr)

                elif response["headers"]["Content-Type"].startswith("application/json"):  # Unsigned rpy OOBI or Schema

                    try:
                        schemer = Schemer(raw=bytearray(response["body"]))
                        if schemer.said == obr.said:
                            self.hby.db.schema.pin(keys=(schemer.said,), val=schemer)
                            result = Result.resolved
                        else:
                            result = Result.failed

                        obr.state = result
                        self.hby.db.coobi.rem(keys=(url,))
                        self.recordVerdict(url, obr)
                        continue

                    except (ValidationError, ValueError):
                        pass

                    try:
                        serder = SerderKERI(raw=bytearray(response["body"]))
                    except ValueError:
                        obr.state = Result.failed
                        self.hby.db.coobi.rem(keys=(url,))
                        self.recordVerdict(url, obr)
                        continue
                    if not serder.ked['t'] == Ilks.rpy:
                        obr.state = Result.failed
                        self.hby.db.coobi.rem(keys=(url,))
                        self.recordVerdict(url, obr)

                    elif serder.ked['r'] in ('/oobi/witness', '/oobi/controller'):
                        self.processMultiOobiRpy(url, serder, obr)

                    else:
                        obr.state = Result.failed
                        self.hby.db.coobi.rem(keys=(url,))
                        self.recordVerdict(url, obr)

                else:
                    self.hby.db.coobi.rem(keys=(url,))
                    obr.state = Result.failed
                    self.recordVerdict(url, obr)
                    logger.error("invalid content type for oobi response: {}"
                                 .format(response["headers"]["Content-Type"]))

                self.cues.append(dict(kin=obr.state, oobi=url))

    def processMOOBIs(self):
        """ Process Client responses by parsing the messages and removing the client/doer"""
        for (url,), obr in self.hby.db.moobi.getTopItemIter():
            result = Result.resolved
            complete = True
            for oobi in obr.urls:
                robr = self.hby.db.roobi.get(keys=(oobi,))
                if not robr:
                    complete = False
                    break
                if robr.state == Result.failed:
                    result = Result.failed

            if complete:
                obr.state = result
                self.hby.db.coobi.rem(keys=(url,))
                self.recordVerdict(url, obr)

    def processRetries(self):
        """ Process Client responses by parsing the messages and removing the client/doer"""
        for (url,), obr in self.hby.db.eoobi.getTopItemIter():
            last = fromIso8601(obr.date)
            now = nowUTC()
            if (now - last) > datetime.timedelta(seconds=self.RetryDelay):
                obr.date = toIso8601(now)
                self.hby.db.eoobi.rem(keys=(url,))
                self.hby.db.oobis.pin(keys=(url,), val=obr)

    def request(self, url, obr):
        client = self.clienter.request("GET", url=url)
        if client is None:
            self.hby.db.oobis.rem(keys=(url,))
            print(f"error getting client for {url}, aborting OOBI")
            return

        self.clients[url] = client
        self.hby.db.oobis.rem(keys=(url,))
        self.hby.db.coobi.pin(keys=(url,), val=obr)

    def processMultiOobiRpy(self, url, serder, mobr):
        data = serder.ked["a"]
        cid = data["aid"]

        if cid != mobr.cid:
            return Result.failed

        urls = data["urls"]
        mobr.urls = urls

        hint = self.nameHint(url)
        for murl in urls:
            obr = OobiRecord(date=nowIso8601())
            obr.oobialias = mobr.oobialias
            if hint is not None:
                self.hints[murl] = hint
            obr.cid = mobr.cid
            self.hby.db.oobis.put(keys=(murl,), val=obr)

        self.hby.db.coobi.rem(keys=(url,))
        self.hby.db.moobi.put(keys=(url,), val=mobr)


class Authenticator:

    def __init__(self, hby, clienter=None):
        """

        Parameters:
            hby (Habery): Identifier database environment
            clienter (Clienter): DoDoer client provider responsible for managing HTTP client requests"""
        self.hby = hby
        self.clienter = clienter if clienter is not None else Clienter()
        self.clients = dict()
        self.doers = [self.clienter, doing.doify(self.authzDo)]

    def request(self, wurl, obr):
        client = self.clienter.request("GET", wurl)

        self.clients[wurl] = client
        self.hby.db.woobi.rem(keys=(wurl,))
        self.hby.db.mfa.pin(keys=(wurl,), val=obr)

    def addAuthToAid(self, cid, url):
        now = nowIso8601()
        wkan = WellKnownAuthN(url=url, dt=now)
        self.hby.db.wkas.add(keys=(cid,), val=wkan)

    def authzDo(self, tymth=None, tock=0.0, **kwa):
        """
        Returns doifiable Doist compatibile generator method (doer dog) to process
            .exc responses and pass them on to the HTTPRespondant

        Parameters:
            tymth (function): injected function wrapper closure returned by .tymen() of
                Tymist instance. Calling tymth() returns associated Tymist .tyme.
            tock (float): injected initial tock value

        Usage:
            add result of doify on this method to doers list"""
        _ = (yield tock)

        while True:
            self.processFlows()
            yield tock

    def processFlows(self):
        """ Process well-known authentication URLs"""

        self.processWoobis()
        self.processMultiFactorAuth()

    def processWoobis(self):
        """ Process well-known OOBIs saved as multi-factor auth records

        Process wOOBI URLs by requesting from the endpoint and confirming the results"""
        for (wurl,), obr in self.hby.db.woobi.getTopItemIter():
            # Find any woobis that match and can be used to perform MFA for this resolved AID
            purl = urlparse(wurl)
            if (match := WOOBI_RE.match(purl.path)) is not None:
                cid = match.group("cid")
                # print(cid, cid in self.hby.kevers)
                if cid in self.hby.kevers:
                    obr.cid = match.group("cid")
                    self.request(wurl, obr)
            else:
                logging.error(f"wurl {wurl} is not a valid well known OOBI for multi-factor auth")
                self.hby.db.woobi.rem(keys=(wurl,))

    def processMultiFactorAuth(self):
        """ Process Client responses by parsing the messages and removing the client"""
        for (wurl,), obr in self.hby.db.mfa.getTopItemIter():
            if wurl not in self.clients:
                self.request(wurl, obr)
                continue

            client = self.clients[wurl]
            if client.responses:
                response = client.responses.popleft()

                if 200 >= response["status"] <= 399:
                    print(wurl, "succeeded")
                    self.addAuthToAid(obr.cid, wurl)
                    state = Result.resolved
                else:
                    state = Result.failed

                obr.state = state
                self.clienter.remove(client)
                self.hby.db.mfa.rem(keys=(wurl,))
                self.hby.db.rmfa.pin(keys=(wurl,), val=obr)
