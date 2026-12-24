# -*- coding: utf-8 -*-
"""Worked IPEX presentations for the current SEDI credential design."""

from contextlib import contextmanager
from copy import deepcopy
from types import SimpleNamespace

import pysodium
import pytest
from jsonschema import Draft202012Validator as SchemaValidator

from keri import Ilks, Kinds, Vrsn_2_0
from keri.acdc import (
    IpexHandler,
    Regery,
    Registrar,
    acdcagg,
    acdcmap,
    admit as ipexAdmit,
    agree as ipexAgree,
    apply as ipexApply,
    blindate,
    dhkeQuery,
    dhkeReply,
    grant as ipexGrant,
    loadHandlers,
    offer as ipexOffer,
)
from keri.acdc.chaining import Verdicts
from keri.app import openCF, openHby
from keri.core import (
    Aggor,
    Blinder,
    Compactor,
    Diger,
    Encrypter,
    Kevery,
    Kramer,
    Mapper,
    Noncer,
    Number,
    Parser,
    Salter,
    Schemer,
    SealEvent,
    SerderKERI,
    messagize,
)
from keri.help import helping
from keri.kering import FailedSchemaValidationError
from keri.peer import Exchanger, cloneMessage
from keri.peer.exchanging import loadParsedNestedSubstreams

from tests.sedi.test_sedi import (
    AgentSchema,
    AgentSchemaSaid,
    AgeSchema,
    AgeSchemaSaid,
    BespokeSchema,
    BespokeSchemaSaid,
    BulkIssueAuthSchema,
    BulkIssueAuthSchemaSaid,
    CoreSchema,
    CoreSchemaSaid,
    GuardianSchema,
    GuardianSchemaSaid,
    IarSchema,
    IarSchemaSaid,
    ResidenceSchema,
    ResidenceSchemaSaid,
    SocialSchema,
    SocialSchemaSaid,
    UnitSchema,
    UnitSchemaSaid,
)


_KRAM_CONFIG = {
    "kram": {
        "enabled": True,
        "denials": [],
        "caches": {
            "~": [1000, 5000, 60000, 300000, 5000, 60000, 300000],
        },
    },
}

_SEDI_SCHEMAS = (
    (IarSchemaSaid, IarSchema),
    (UnitSchemaSaid, UnitSchema),
    (AgentSchemaSaid, AgentSchema),
    (CoreSchemaSaid, CoreSchema),
    (ResidenceSchemaSaid, ResidenceSchema),
    (GuardianSchemaSaid, GuardianSchema),
    (AgeSchemaSaid, AgeSchema),
    (SocialSchemaSaid, SocialSchema),
    (BespokeSchemaSaid, BespokeSchema),
)


class Recorder:
    """Collect accepted IPEX notices for workflow assertions."""

    def __init__(self):
        self.items = []

    def add(self, attrs):
        self.items.append(attrs)


def _cacheSediSchemas(db):
    """Cache every schema used by the SEDI presentation workflows."""
    for said, schema in _SEDI_SCHEMAS:
        db.schema.pin(said, Schemer(sed=dict(schema)))


@contextmanager
def _openSediHaberies(name):
    """Open one independent Habery for each SEDI workflow role."""
    with (
        openHby(name=f"{name}-root", base="test", version=Vrsn_2_0) as rootHby,
        openHby(name=f"{name}-org", base="test", version=Vrsn_2_0) as orgHby,
        openHby(name=f"{name}-proofer", base="test", version=Vrsn_2_0) as prooferHby,
        openHby(name=f"{name}-issuer", base="test", version=Vrsn_2_0) as issuerHby,
        openHby(name=f"{name}-holder", base="test", version=Vrsn_2_0) as holderHby,
        openHby(name=f"{name}-verifier", base="test", version=Vrsn_2_0) as verifierHby,
    ):
        root = rootHby.makeHab(name="roy-state-root")
        org = orgHby.makeHab(name="deb-sedi-program")
        proofer = prooferHby.makeHab(name="pat-proofer")
        issuer = issuerHby.makeHab(name="sue-issuing-agent")
        holder = holderHby.makeHab(name="guy-holder")
        verifier = verifierHby.makeHab(name="vic-verifier")
        yield (
            rootHby,
            orgHby,
            prooferHby,
            issuerHby,
            holderHby,
            verifierHby,
            root,
            org,
            proofer,
            issuer,
            holder,
            verifier,
        )


@contextmanager
def _openSediRegistries(
    name, rootHby, orgHby, issuerHby, holderHby, verifierHby
):
    """Open registry stores for every SEDI issuer and relying role."""
    rootRgy = Regery(hby=rootHby, name=f"{name}-root", temp=True)
    orgRgy = Regery(hby=orgHby, name=f"{name}-org", temp=True)
    issuerRgy = Regery(hby=issuerHby, name=f"{name}-issuer", temp=True)
    holderRgy = Regery(hby=holderHby, name=f"{name}-holder", temp=True)
    verifierRgy = Regery(hby=verifierHby, name=f"{name}-verifier", temp=True)
    try:
        yield rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy
    finally:
        rootRgy.close()
        orgRgy.close()
        issuerRgy.close()
        holderRgy.close()
        verifierRgy.close()


@contextmanager
def _openIpexProcessors(name, holderHby, verifierHby, holderRgy, verifierRgy):
    """Open the independent holder and verifier IPEX/KRAM processors."""
    _cacheSediSchemas(holderHby.db)
    _cacheSediSchemas(verifierHby.db)

    holderRecorder = Recorder()
    holderExc = Exchanger(hby=holderHby, handlers=[])
    loadHandlers(hby=holderHby, exc=holderExc, notifier=holderRecorder, rgy=holderRgy)
    verifierRecorder = Recorder()
    verifierExc = Exchanger(hby=verifierHby, handlers=[])
    loadHandlers(
        hby=verifierHby, exc=verifierExc, notifier=verifierRecorder, rgy=verifierRgy
    )

    with (
        openCF(name=f"{name}-holder", base="test", temp=True) as holderCf,
        openCF(name=f"{name}-verifier", base="test", temp=True) as verifierCf,
    ):
        holderCf.put(_KRAM_CONFIG)
        verifierCf.put(_KRAM_CONFIG)
        holderKvy = Kevery(
            db=holderHby.db,
            lax=False,
            local=False,
            kramer=Kramer(db=holderHby.db, cf=holderCf),
            exc=holderExc,
        )
        verifierKvy = Kevery(
            db=verifierHby.db,
            lax=False,
            local=False,
            kramer=Kramer(db=verifierHby.db, cf=verifierCf),
            exc=verifierExc,
        )
        yield holderRecorder, verifierRecorder, holderKvy, verifierKvy


def _anchor(hab, registry, event):
    """Anchor one registry event and return its framed KEL stream."""
    seal = dict(i=registry.regk, s=event.sad["n"], d=event.said)
    stream = hab.interact(data=[seal], framed=True, gvrsn=Vrsn_2_0)
    assert registry.anchorMsg(event.said) is True
    return stream


def _proofed(acdc, *proofs, source=None):
    """Attach node-local TEL disclosures and an optional KEL source."""
    bonds = [proof.data for proof in proofs]
    if source is not None:
        hab, stream = source
        anchor = SerderKERI(raw=stream)
        bonds.append(SealEvent(i=hab.pre, s=anchor.snh, d=anchor.said))
    return messagize(serder=acdc, bonds=bonds, framed=False, gvrsn=Vrsn_2_0)


def _coreSedi(issuerAid, regid, issueeAid, agentSaid, *, primary,
              givenName=None, template=None, salt=None, index=None):
    """Build Core SEDI; derive every private UUID for a bulk copy from its index."""
    if template is None:
        values = dict(
            givenName=givenName, middleName="", familyName="Holder",
            nameSuffix="", birthDate="2000-01-01T00:00:00.000000+00:00",
            facialImageProof=Diger(ser=givenName.encode()).qb64,
            legalPresenceStatus="citizen",
            issuedDate="2026-09-01T00:00:00.000000+00:00",
            expirationDate="2028-09-01T00:00:00.000000+00:00")
        edgeSchema, edgeOperator = AgentSchemaSaid, "I2I"
        ruleText = "Use only for identity verification."
    else:
        values = {field: template["a"][field]["value"] for field in (
            "givenName", "middleName", "familyName", "nameSuffix",
            "birthDate", "facialImageProof", "legalPresenceStatus",
            "issuedDate", "expirationDate")}
        agentSaid = template["e"]["utahAgent"]["n"]
        edgeSchema = template["e"]["utahAgent"]["s"]
        edgeOperator = template["e"]["utahAgent"]["o"]
        ruleText = template["r"]["l"]

    if salt is None:
        uuids = [Noncer().qb64 for _ in range(13)]
    else:
        salter = Salter(qb64=salt)
        path = f"{index:x}"

        # The spec fixes k and k/0; nested paths here follow block order.
        paths = [path, f"{path}/0"]
        paths.extend(f"{path}/0/{slot:x}" for slot in range(9))
        paths.extend((f"{path}/1", f"{path}/1/0"))
        uuids = [Noncer(raw=salter.stretch(size=16, path=member, slow=False)).qb64 for member in paths]

    attributes = dict(
        d="", u=uuids[1], i=issueeAid, primary=primary,
        givenName=dict(d="", u=uuids[2], value=values["givenName"]),
        middleName=dict(d="", u=uuids[3], value=values["middleName"]),
        familyName=dict(d="", u=uuids[4], value=values["familyName"]),
        nameSuffix=dict(d="", u=uuids[5], value=values["nameSuffix"]),
        birthDate=dict(d="", u=uuids[6], value=values["birthDate"]),
        facialImageProof=dict(d="", u=uuids[7], value=values["facialImageProof"]),
        legalPresenceStatus=dict(d="", u=uuids[8], value=values["legalPresenceStatus"]),
        issuedDate=dict(d="", u=uuids[9], value=values["issuedDate"]),
        expirationDate=dict(d="", u=uuids[10], value=values["expirationDate"]),
    )
    attributes = Compactor(mad=attributes, makify=True, compactify=True,
                           saidive=True, kind=Kinds.json).partials[
        (".givenName", ".middleName", ".familyName", ".nameSuffix",
         ".birthDate", ".facialImageProof", ".legalPresenceStatus",
         ".issuedDate", ".expirationDate")].mad

    edge = dict(d="", u=uuids[11],
                utahAgent=dict(d="", u=uuids[12], n=agentSaid,
                               s=edgeSchema, o=edgeOperator))

    edge = Compactor(mad=edge, makify=True, compactify=True,
                     saidive=True, kind=Kinds.json).partials[(".utahAgent",)].mad

    rule = Mapper(mad=dict(d="", l=ruleText),
                  makify=True, saidive=True, kind=Kinds.json).mad

    return acdcmap(israid=issuerAid, uuid=uuids[0],
                   regid=regid, schema=CoreSchemaSaid,
                   attribute=attributes, edge=edge, rule=rule, kind=Kinds.json)


def _coreSediTemplate(acdc):
    """Keep a primary SEDI's fixed content and remove every per-copy identifier."""
    template = deepcopy(acdc.sad)

    # The independent registry SAID and secondary issuee AID also vary by copy.
    template["d"] = template["u"] = template["rd"] = ""
    template["a"]["d"] = template["a"]["u"] = template["a"]["i"] = ""
    template["a"]["primary"] = False

    for field in ("givenName", "middleName", "familyName", "nameSuffix",
                  "birthDate", "facialImageProof", "legalPresenceStatus",
                  "issuedDate", "expirationDate"):
        template["a"][field]["d"] = template["a"][field]["u"] = ""

    template["e"]["d"] = template["e"]["u"] = ""
    template["e"]["utahAgent"]["d"] = template["e"]["utahAgent"]["u"] = ""
    template["r"]["d"] = ""

    return template


def _signed(acdc, hab):
    """Attach the issuer's current transferable signature to an ACDC."""
    return messagize(
        serder=acdc,
        tsgs=[(
            hab.kever.prefixer,
            Number(sn=hab.kever.lastEst.s),
            Diger(qb64=hab.kever.lastEst.d),
            hab.sign(ser=acdc.raw, indexed=True),
        )],
        framed=False,
        gvrsn=Vrsn_2_0,
    )


def _edgeSection(nonce, **edges):
    """Saidify an expanded Edge Section and all of its named edges."""
    compactor = Compactor(
        mad=dict(d="", u=nonce, **edges),
        makify=True,
        compactify=True,
        saidive=True,
        kind=Kinds.json,
    )
    return compactor.partials[tuple(f".{label}" for label in edges)].mad


def _issue(registrar, registry, issuer, acdc):
    """Issue and anchor one registry-backed ACDC, returning its proofed stream."""
    proof, event = registrar.issue(registry, acdc=acdc)
    _anchor(issuer, registry, event)
    return _proofed(acdc, proof)


def _exchange(exn, atc, senderKvy, receiverKvy):
    """Process one IPEX message in both parties' independent stores."""
    message = bytearray(exn.raw)
    message.extend(atc)
    for kvy in (senderKvy, receiverKvy):
        ims = bytearray(message)
        Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
        assert ims == bytearray()


def _buildSediCredentials(
    root,
    org,
    proofer,
    issuer,
    holder,
    unitRegistry,
    agentRegistry,
    coreRegistry,
    residenceRegistry,
    presentationRegistry,
    corePresentation=True,
    residencePresentation=True,
    residenceOperators=None,
):
    """Build the Unit, Agent, IAR, Core, and Residence DAG."""
    salter = Salter(raw=b"sedi-ipex-tests!")
    nonces = [
        Noncer(raw=salter.stretch(size=16, path=f"{index:x}", temp=True)).qb64
        for index in range(40)
    ]

    # The holder proves control of its SMAID challenge during identity proofing.
    challenge = nonces[0]
    challengeEvent = holder.interact(
        data=[dict(nd=challenge)], framed=True, gvrsn=Vrsn_2_0
    )

    # The proofing agent signs this registry-less receipt after checking identity.
    iarAttributes = Mapper(
        mad=dict(
            d="",
            i=holder.pre,
            givenName="Guy",
            middleName="Marty McFly",
            familyName="Brown",
            nameSuffix="Jr",
            birthDate="2002-08-22T00:00:00.000000+00:00",
            facialImageProof=Diger(ser=b"Guy facial image").qb64,
            legalPresenceStatus="citizen",
            residence=dict(
                street="157 E 300 N",
                city="Beaver",
                county="Beaver",
                state="Utah",
                postcode="84713",
                country="United States",
            ),
            proofingDatetime="2026-09-01T09:30:00.000000+00:00",
            sediURL="https://example.com/sedi/guy",
        ),
        makify=True,
        saidive=True,
        kind=Kinds.json,
    ).mad

    # Build the registry-less IAR issued by the identity proofer.
    iar = acdcmap(
        israid=proofer.pre,
        uuid=challenge,
        schema=IarSchemaSaid,
        attribute=iarAttributes,
        kind=Kinds.json,
    )

    # Reuse one policy block across the authority and SEDI credentials.
    rule = Mapper(
        mad=dict(d="", l="Use only for identity verification."),
        makify=True,
        saidive=True,
        kind=Kinds.json,
    ).mad

    # The State root authorizes the organizational SEDI program.
    unitAttributes = Mapper(
        mad=dict(
            d="",
            u=nonces[27],
            i=org.pre,
            issuedDate="2026-09-01T00:00:00.000000+00:00",
            unit="SediProgramOffice",
        ),
        makify=True,
        saidive=True,
        kind=Kinds.json,
    ).mad
    unit = acdcmap(
        israid=root.pre,
        uuid=nonces[26],
        regid=unitRegistry.regk,
        schema=UnitSchemaSaid,
        attribute=unitAttributes,
        rule=rule,
        kind=Kinds.json,
    )

    # The organizational unit authorizes Sue as its issuing agent.
    agentAttributesMad = dict(
        d="",
        u=nonces[29],
        i=issuer.pre,
        issuedDate="2026-09-01T00:00:00.000000+00:00",
        role="SediIssuingAgent",
        name=dict(d="", u=nonces[30], value="Susan Park"),
    )
    agentAttributesCompactor = Compactor(
        mad=agentAttributesMad,
        makify=True,
        compactify=True,
        saidive=True,
        kind=Kinds.json,
    )
    agentAttributes = agentAttributesCompactor.partials[(".name",)].mad
    agentEdgeMad = dict(
        d="",
        u=nonces[31],
        orgUnit=dict(
            d="",
            u=nonces[32],
            n=unit.said,
            s=UnitSchemaSaid,
            o="I2I",
        ),
    )
    agentEdgeCompactor = Compactor(
        mad=agentEdgeMad,
        makify=True,
        compactify=True,
        saidive=True,
        kind=Kinds.json,
    )
    agentEdge = agentEdgeCompactor.partials[(".orgUnit",)].mad
    agent = acdcmap(
        israid=org.pre,
        uuid=nonces[28],
        regid=agentRegistry.regk,
        schema=AgentSchemaSaid,
        attribute=agentAttributes,
        edge=agentEdge,
        rule=rule,
        kind=Kinds.json,
    )

    # Core SEDI contains independently saidified identity attribute blocks.
    coreAttributesMad = dict(
        d="",
        u=nonces[3],
        i=holder.pre,
        primary=True,
        givenName=dict(d="", u=nonces[4], value="Guy"),
        middleName=dict(d="", u=nonces[5], value="Marty McFly"),
        familyName=dict(d="", u=nonces[6], value="Brown"),
        nameSuffix=dict(d="", u=nonces[7], value="Jr"),
        birthDate=dict(d="", u=nonces[8], value="2002-08-22T00:00:00.000000+00:00"),
        facialImageProof=dict(
            d="", u=nonces[9], value=Diger(ser=b"Guy facial image").qb64
        ),
        legalPresenceStatus=dict(d="", u=nonces[10], value="citizen"),
        issuedDate=dict(d="", u=nonces[11], value="2026-09-01T00:00:00.000000+00:00"),
        expirationDate=dict(
            d="", u=nonces[12], value="2028-09-01T00:00:00.000000+00:00"
        ),
    )
    if corePresentation:
        coreAttributesMad["rd"] = presentationRegistry.regk
    coreAttributePaths = [
        ".givenName",
        ".middleName",
        ".familyName",
        ".nameSuffix",
        ".birthDate",
        ".facialImageProof",
        ".legalPresenceStatus",
        ".issuedDate",
        ".expirationDate",
    ]
    coreAttributesCompactor = Compactor(
        mad=coreAttributesMad,
        makify=True,
        compactify=True,
        saidive=True,
        kind=Kinds.json,
    )
    coreAttributes = coreAttributesCompactor.partials[tuple(coreAttributePaths)].mad

    # Core delegates issuer authority through Sue's Agent credential.
    coreEdgeMad = dict(
        d="",
        u=nonces[13],
        utahAgent=dict(
            d="",
            u=nonces[14],
            n=agent.said,
            s=AgentSchemaSaid,
            o="I2I",
        ),
    )
    coreEdgePaths = [".utahAgent"]
    coreEdgeCompactor = Compactor(
        mad=coreEdgeMad, makify=True, compactify=True, saidive=True, kind=Kinds.json
    )
    coreEdge = coreEdgeCompactor.partials[tuple(coreEdgePaths)].mad

    # Build Core with Sue as issuer and Guy as issuee.
    core = acdcmap(
        israid=issuer.pre,
        uuid=nonces[2],
        regid=coreRegistry.regk,
        schema=CoreSchemaSaid,
        attribute=coreAttributes,
        edge=coreEdge,
        rule=rule,
        kind=Kinds.json,
    )

    # Residence SEDI narrows disclosure and links back to the same holder's Core credential
    residenceAttributesMad = dict(
        d="",
        u=nonces[16],
        i=holder.pre,
        street=dict(d="", u=nonces[17], value="157 E 300 N"),
        city=dict(d="", u=nonces[18], value="Beaver"),
        county=dict(d="", u=nonces[19], value="Beaver"),
        state=dict(d="", u=nonces[20], value="Utah"),
        postcode=dict(d="", u=nonces[21], value="84713"),
        country=dict(d="", u=nonces[22], value="United States"),
        issuedDate=dict(d="", u=nonces[23], value="2026-09-01T00:00:00.000000+00:00"),
    )
    if residencePresentation:
        residenceAttributesMad["rd"] = presentationRegistry.regk
    residenceAttributePaths = [
        ".street",
        ".city",
        ".county",
        ".state",
        ".postcode",
        ".country",
        ".issuedDate",
    ]
    residenceAttributesCompactor = Compactor(
        mad=residenceAttributesMad,
        makify=True,
        compactify=True,
        saidive=True,
        kind=Kinds.json,
    )
    residenceAttributes = residenceAttributesCompactor.partials[
        tuple(residenceAttributePaths)
    ].mad

    # Create a nested edge that references the holder's Core SEDI
    residenceEdgeMad = dict(
        d="",
        u=nonces[24],
        coreIdentity=dict(
            d="",
            u=nonces[25],
            n=core.said,
            s=CoreSchemaSaid,
            o=(
                ["E1E", "I1I"]
                if residenceOperators is None
                else residenceOperators
            ),
        ),
    )
    residenceEdgePaths = [".coreIdentity"]
    residenceEdgeCompactor = Compactor(
        mad=residenceEdgeMad,
        makify=True,
        compactify=True,
        saidive=True,
        kind=Kinds.json,
    )
    residenceEdge = residenceEdgeCompactor.partials[tuple(residenceEdgePaths)].mad

    # Build residence ACDC
    residence = acdcmap(
        israid=issuer.pre,
        uuid=nonces[15],
        regid=residenceRegistry.regk,
        schema=ResidenceSchemaSaid,
        attribute=residenceAttributes,
        edge=residenceEdge,  # nested edge referencing the holder's Core SEDI credential
        rule=rule,
        kind=Kinds.json,
    )

    # Prove each example conforms to the exact schema committed in its s field.
    SchemaValidator(schema=IarSchema).validate(iar.sad)
    SchemaValidator(schema=UnitSchema).validate(unit.sad)
    SchemaValidator(schema=AgentSchema).validate(agent.sad)
    SchemaValidator(schema=CoreSchema).validate(core.sad)
    SchemaValidator(schema=ResidenceSchema).validate(residence.sad)
    return iar, unit, agent, core, residence, challengeEvent


def _setupSediCredentials(
    root,
    org,
    proofer,
    issuer,
    holder,
    rootRgy,
    orgRgy,
    issuerRgy,
    holderRgy,
    corePresentation=True,
    residencePresentation=True,
    residenceOperators=None,
):
    """Issue the canonical Unit -> Agent -> Core/Residence credential chain."""
    rootRegistrar = Registrar(rgy=rootRgy)
    unitRegistry = rootRegistrar.makeRegistry(
        name="unit-issuer-registry",
        prefix=root.pre,
    )
    unitRip = rootRgy.store.event(unitRegistry.regk)
    unitRipAnchor = _anchor(root, unitRegistry, unitRip)

    orgRegistrar = Registrar(rgy=orgRgy)
    agentRegistry = orgRegistrar.makeRegistry(
        name="agent-issuer-registry",
        prefix=org.pre,
    )
    agentRip = orgRgy.store.event(agentRegistry.regk)
    agentRipAnchor = _anchor(org, agentRegistry, agentRip)

    issuerRegistrar = Registrar(rgy=issuerRgy)
    coreRegistry = issuerRegistrar.makeRegistry(
        name="core-issuer-registry",
        prefix=issuer.pre,
    )
    coreRip = issuerRgy.store.event(coreRegistry.regk)
    coreRipAnchor = _anchor(issuer, coreRegistry, coreRip)
    residenceRegistry = issuerRegistrar.makeRegistry(
        name="residence-issuer-registry",
        prefix=issuer.pre,
    )
    residenceRip = issuerRgy.store.event(residenceRegistry.regk)

    holderRegistrar = Registrar(rgy=holderRgy)
    presentationRegistry = holderRegistrar.makeRegistry(
        name="holder-presentation-registry",
        prefix=holder.pre,
    )
    presentationRip = holderRgy.store.event(presentationRegistry.regk)
    presentationRipAnchor = _anchor(holder, presentationRegistry, presentationRip)

    iar, unit, agent, core, residence, challengeEvent = _buildSediCredentials(
        root,
        org,
        proofer,
        issuer,
        holder,
        unitRegistry,
        agentRegistry,
        coreRegistry,
        residenceRegistry,
        presentationRegistry,
        corePresentation=corePresentation,
        residencePresentation=residencePresentation,
        residenceOperators=residenceOperators,
    )

    # Issuers must have external schemas before creating registry state.
    for hab in (root, org, issuer):
        _cacheSediSchemas(hab.db)

    unitProof, unitIssued = rootRegistrar.issue(unitRegistry, acdc=unit)
    unitIssuedAnchor = _anchor(root, unitRegistry, unitIssued)
    agentProof, agentIssued = orgRegistrar.issue(agentRegistry, acdc=agent)
    agentIssuedAnchor = _anchor(org, agentRegistry, agentIssued)
    coreProof, coreIssued = issuerRegistrar.issue(coreRegistry, acdc=core)
    coreIssuedAnchor = _anchor(issuer, coreRegistry, coreIssued)
    residenceRipAnchor = _anchor(issuer, residenceRegistry, residenceRip)
    residenceProof, residenceIssued = issuerRegistrar.issue(
        residenceRegistry,
        acdc=residence,
    )
    residenceIssuedAnchor = _anchor(
        issuer,
        residenceRegistry,
        residenceIssued,
    )

    return SimpleNamespace(
        rootRegistrar=rootRegistrar,
        orgRegistrar=orgRegistrar,
        issuerRegistrar=issuerRegistrar,
        holderRegistrar=holderRegistrar,
        unitRegistry=unitRegistry,
        agentRegistry=agentRegistry,
        coreRegistry=coreRegistry,
        residenceRegistry=residenceRegistry,
        presentationRegistry=presentationRegistry,
        unitRip=unitRip,
        agentRip=agentRip,
        coreRip=coreRip,
        residenceRip=residenceRip,
        presentationRip=presentationRip,
        unitRipAnchor=unitRipAnchor,
        agentRipAnchor=agentRipAnchor,
        coreRipAnchor=coreRipAnchor,
        residenceRipAnchor=residenceRipAnchor,
        presentationRipAnchor=presentationRipAnchor,
        challengeEvent=challengeEvent,
        iar=iar,
        unit=unit,
        agent=agent,
        core=core,
        residence=residence,
        unitProof=unitProof,
        agentProof=agentProof,
        coreProof=coreProof,
        residenceProof=residenceProof,
        unitIssued=unitIssued,
        agentIssued=agentIssued,
        coreIssued=coreIssued,
        residenceIssued=residenceIssued,
        unitIssuedAnchor=unitIssuedAnchor,
        agentIssuedAnchor=agentIssuedAnchor,
        coreIssuedAnchor=coreIssuedAnchor,
        residenceIssuedAnchor=residenceIssuedAnchor,
        proofedUnit=_proofed(unit, unitProof),
        proofedAgent=_proofed(agent, agentProof),
    )


def test_sedi_issuer_rejects_schema_invalid_credential():
    """Reject malformed SEDI before creating its issuer-registry update."""
    with openHby(name="invalid-sedi-issuance",
                 base="test",
                 version=Vrsn_2_0) as hby:
        issuer = hby.makeHab(name="issuer")
        issuee = hby.makeHab(name="issuee")

        # Create the issuer registry
        rgy = Regery(hby=hby, name="invalid-sedi-issuance", temp=True)
        try:
            registrar = Registrar(rgy=rgy)
            registry = registrar.makeRegistry(name="sedi-unit", prefix=issuer.pre)
            rip = rgy.store.event(registry.regk)
            _anchor(issuer, registry, rip)

            # Cache the Unit schema
            schemer = Schemer(sed=dict(UnitSchema))
            assert schemer.said == UnitSchemaSaid
            hby.db.schema.pin(schemer.said, schemer)

            # Omit the required unit attribute
            malformed = acdcmap(
                israid=issuer.pre,
                uuid=Noncer().qb64,
                regid=registry.regk,
                schema=UnitSchemaSaid,
                attribute=dict(
                    d="",
                    u=Noncer().qb64,
                    issuedDate="2026-09-01T00:00:00.000000+00:00",
                ),
                iseaid=issuee.pre,
                rule=dict(d="", l="Use only for identity verification."),
            )
            assert "unit" not in malformed.sad["a"]

            # Reject issuance before creating an update
            with pytest.raises(FailedSchemaValidationError):
                registrar.issue(registry, acdc=malformed, state="issued")

            # Assert the registry hasn't stored the malformed credential
            assert rgy.store.headEvent(registry.regk).said == rip.said
            assert rgy.store.seqEvent(registry.regk, 1) is None
        finally:
            rgy.close()


def test_ipex_v2_rejects_schema_invalid_sedi_with_valid_issuer_registry():
    """A maliciously constructed issuer TEL cannot authenticate invalid SEDI."""
    with (openHby(name="ipex-v2-invalid-sedi-issuer",
                  base="test",
                  version=Vrsn_2_0) as issuerHby,
          openHby(name="ipex-v2-invalid-sedi-recipient",
                  base="test",
                  version=Vrsn_2_0) as recipientHby):
        issuer = issuerHby.makeHab(name="issuer")
        recipient = recipientHby.makeHab(name="recipient")

        # Create separate issuer and recipient registries
        issuerRgy = Regery(hby=issuerHby,
                           name="ipex-v2-invalid-sedi-issuer",
                           temp=True)
        recipientRgy = Regery(hby=recipientHby,
                              name="ipex-v2-invalid-sedi-recipient",
                              temp=True)
        try:
            registrar = Registrar(rgy=issuerRgy)
            registry = registrar.makeRegistry(name="sedi-unit", prefix=issuer.pre)
            rip = issuerRgy.store.event(registry.regk)
            ripAnchor = _anchor(issuer, registry, rip)

            # Create a Unit without its required unit attribute
            malformed = acdcmap(
                israid=issuer.pre,
                uuid=Noncer().qb64,
                regid=registry.regk,
                schema=UnitSchemaSaid,
                attribute=dict(
                    d="",
                    u=Noncer().qb64,
                    issuedDate="2026-09-01T00:00:00.000000+00:00",
                ),
                iseaid=recipient.pre,
                rule=dict(d="", l="Use only for identity verification."),
            )
            assert "unit" not in malformed.sad["a"]

            # Bypass the validating Registrar API
            issuedProof = Blinder.blind(
                sn=1,
                acdc=malformed.said,
                state="issued",
            )
            issued = blindate(
                regid=registry.regk,
                prior=rip.said,
                blid=issuedProof.said,
                sn=1,
            )
            assert registry.processEvent(issued) is False
            issuedAnchor = _anchor(issuer, registry, issued)

            # Give the recipient the issuer KEL
            recipientKvy = Kevery(db=recipientHby.db, lax=False, local=False)
            issuerInception = issuer.msgOwnEvent(
                sn=0,
                framed=True,
                gvrsn=Vrsn_2_0,
            )
            for stream in (issuerInception, ripAnchor, issuedAnchor):
                ims = bytearray(stream)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=recipientKvy)
                assert ims == bytearray()

            # Give the recipient the issuer TEL
            recipientRgy.store.accept(registry.regk, 0, rip)
            recipientRgy.store.accept(registry.regk, 1, issued)

            # Cache the Unit schema for the recipient
            schemer = Schemer(sed=dict(UnitSchema))
            assert schemer.said == UnitSchemaSaid
            recipientHby.db.schema.pin(schemer.said, schemer)

            # Grant the malformed Unit to the recipient
            grant, grantAtc = ipexGrant(
                hab=issuer,
                recp=recipient.pre,
                message="Disclose malformed SEDI Unit",
                origin=_proofed(malformed, issuedProof),
            )
            parsed, = Parser(version=Vrsn_2_0).parse(
                ims=bytearray(grant.raw + grantAtc),
                framed=False,
                processive=False,
            )

            # Confirm the issuer proof is valid
            handler = IpexHandler(
                resource="/ipex/grant",
                hby=recipientHby,
                notifier=Recorder(),
                rgy=recipientRgy,
            )
            node = parsed.nests[0]
            assert handler._verifyIssuerAuthNode(
                serder=node.serder,
                nest=node,
            ).verdict == Verdicts.valid

            # Set up the recipient's IPEX processor
            recorder = Recorder()
            exc = Exchanger(hby=recipientHby, handlers=[])
            loadHandlers(
                hby=recipientHby,
                exc=exc,
                notifier=recorder,
                rgy=recipientRgy,
            )

            # Reject the schema-invalid Grant without escrow
            ims = bytearray(grant.raw)
            ims.extend(grantAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert recipientHby.db.exns.get(keys=(grant.said,)) is None
            assert recipientHby.db.epse.get(keys=(grant.said,)) is None
            assert recorder.items == []
        finally:
            issuerRgy.close()
            recipientRgy.close()


def test_signed_iar_through_ipex():
    """Present a registry-less IAR authenticated by its proofer's signature."""
    # Keep the proofer, holder, and verifier in independent stores.
    with (
        openHby(name="ipex-iar-proofer", base="test", version=Vrsn_2_0) as prooferHby,
        openHby(name="ipex-iar-holder", base="test", version=Vrsn_2_0) as holderHby,
        openHby(name="ipex-iar-verifier", base="test", version=Vrsn_2_0) as verifierHby,
    ):
        proofer = prooferHby.makeHab(name="pat-proofer")
        holder = holderHby.makeHab(name="guy-holder")
        verifier = verifierHby.makeHab(name="vic-verifier")

        # Bind Pat's receipt to a nonce Guy publishes from his SMAID.
        challenge = Noncer(
            raw=Salter(raw=b"sedi-iar-test!!!").stretch(
                size=16,
                path="0",
                temp=True,
            )
        ).qb64
        challengeEvent = holder.interact(
            data=[dict(nd=challenge)], framed=True, gvrsn=Vrsn_2_0
        )

        # Guy's identity attributes
        attributes = Mapper(
            mad=dict(
                d="",
                i=holder.pre,
                givenName="Guy",
                middleName="Marty McFly",
                familyName="Brown",
                nameSuffix="Jr",
                birthDate="2002-08-22T00:00:00.000000+00:00",
                facialImageProof=Diger(ser=b"Guy facial image").qb64,
                legalPresenceStatus="citizen",
                residence=dict(
                    street="157 E 300 N",
                    city="Beaver",
                    county="Beaver",
                    state="Utah",
                    postcode="84713",
                    country="United States",
                ),
                proofingDatetime="2026-09-01T09:30:00.000000+00:00",
                sediURL="https://example.com/sedi/guy",
            ),
            makify=True,
            saidive=True,
            kind=Kinds.json,
        ).mad

        # Build the IAR ACDC and validate it
        iar = acdcmap(
            israid=proofer.pre,
            uuid=challenge,
            schema=IarSchemaSaid,
            attribute=attributes,
            kind=Kinds.json,
        )
        SchemaValidator(schema=IarSchema).validate(iar.sad)
        _cacheSediSchemas(holderHby.db)
        _cacheSediSchemas(verifierHby.db)

        # Set up Ipex
        holderRecorder = Recorder()
        holderExc = Exchanger(hby=holderHby, handlers=[])
        loadHandlers(hby=holderHby, exc=holderExc, notifier=holderRecorder)
        verifierRecorder = Recorder()
        verifierExc = Exchanger(hby=verifierHby, handlers=[])
        loadHandlers(hby=verifierHby, exc=verifierExc, notifier=verifierRecorder)

        # Set up Kram and Kevery
        with (
            openCF(name="ipex-iar-holder", base="test", temp=True) as holderCf,
            openCF(name="ipex-iar-verifier", base="test", temp=True) as verifierCf,
        ):
            holderCf.put(_KRAM_CONFIG)
            verifierCf.put(_KRAM_CONFIG)
            holderKvy = Kevery(
                db=holderHby.db,
                lax=False,
                local=False,
                kramer=Kramer(db=holderHby.db, cf=holderCf),
                exc=holderExc,
            )
            verifierKvy = Kevery(
                db=verifierHby.db,
                lax=False,
                local=False,
                kramer=Kramer(db=verifierHby.db, cf=verifierCf),
                exc=verifierExc,
            )

            # Feed Both verifier and holder Pat's keys to verify the nested IAR.
            prooferIcp = proofer.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
            for kvy in (holderKvy, verifierKvy):
                ims = bytearray(prooferIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
                assert ims == bytearray()

            # Vic receives Guy's complete KEL through the challenge event.
            holderIcp = holder.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
            for stream in (holderIcp, challengeEvent):
                ims = bytearray(stream)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()

            # Guy needs Vic's inception event to authenticate the Admit.
            verifierIcp = verifier.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
            ims = bytearray(verifierIcp)
            Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
            assert ims == bytearray()

            # Pat authenticates the registry-less IAR; Guy presents it.
            signedIar = proofer.endorse(serder=iar, framed=False, gvrsn=Vrsn_2_0)
            grant, grantAtc = ipexGrant(
                hab=holder,
                recp=verifier.pre,
                message="Present signed identity assurance receipt",
                origin=signedIar,
            )

            # Send the Grant to the verifier and assert it is stored
            _exchange(grant, grantAtc, holderKvy, verifierKvy)

            storedGrant, grantPathed = cloneMessage(verifierHby, grant.said)
            assert storedGrant is not None
            assert storedGrant.raw == grant.raw
            assert grantPathed == {}
            assert storedGrant.pre == holder.pre
            assert storedGrant.ked["ri"] == verifier.pre
            assert storedGrant.ked["r"] == "/ipex/grant"
            assert storedGrant.ilk == Ilks.xip
            assert storedGrant.said == grant.said
            assert storedGrant.ked["a"]["o"] == [iar.said]
            iarNests = loadParsedNestedSubstreams(verifierHby, grant.said)
            assert len(iarNests) == 1
            assert iarNests[0].serder.said == iar.said

            # Build and send the Admit message
            admit, admitAtc = ipexAdmit(
                hab=verifier,
                message="Identity assurance receipt received",
                grant=storedGrant,
            )
            _exchange(admit, admitAtc, verifierKvy, holderKvy)

        expected = [
            "Present signed identity assurance receipt",
            "Identity assurance receipt received",
        ]
        assert [item["m"] for item in holderRecorder.items] == expected
        assert [item["m"] for item in verifierRecorder.items] == expected
        assert prooferHby.db.exns.get(keys=(grant.said,)) is None


def test_core_sedi_offer_to_admit_flow_with_interleaved_kel_events():
    """Complete IPEX while synchronizing only new KEL suffixes between messages."""
    # Give every production role its own Habery and database.
    with _openSediHaberies("ipex-core") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-core",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry
            presentationRipAnchor = sedi.presentationRipAnchor
            challengeEvent = sedi.challengeEvent

            # Set up the holder's and verifier's independent IPEX pipelines.
            with _openIpexProcessors(
                "ipex-core", holderHby, verifierHby, holderRgy, verifierRgy
            ) as (holderRecorder, verifierRecorder, holderKvy, verifierKvy):

                # Replicate every authority issuer's required KEL prefix.
                rootIcp = root.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                orgIcp = org.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                issuerIcp = issuer.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)

                # Feed the necessary anchors and events to the Holder and Verifier
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                ):
                    for kvy in (holderKvy, verifierKvy):
                        ims = bytearray(stream)
                        Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
                        assert ims == bytearray()

                # Feed the holder's icp, presentation registry anchor and challenge to the verifier
                holderIcp = holder.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                for stream in (holderIcp, presentationRipAnchor, challengeEvent):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                # Feed the verifier's icp to the holder
                verifierIcp = verifier.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                # Simulate delivery of issuer and presentation TEL evidence.
                for store in (holderRgy.store, verifierRgy.store):
                    store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                    store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                    store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                    store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                    store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                    store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                verifierRgy.store.accept(
                    presentationRegistry.regk,
                    0,
                    sedi.presentationRip,
                )

                # Build Apply message from the verifier to the holder
                coreApply, coreApplyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Please present Core SEDI",
                    modifiers=dict(
                        dp=[
                            [
                                [CoreSchemaSaid, "/", [""]],
                                [AgentSchemaSaid, "/e/utahAgent/_/", [""]],
                                [UnitSchemaSaid, "/e/utahAgent/_/e/orgUnit/_/", [""]],
                            ]
                        ]
                    ),
                    ax=[True],
                )

                # Send the Apply message to the holder and assert it is stored
                _exchange(coreApply, coreApplyAtc, verifierKvy, holderKvy)
                storedApply, applyPathed = cloneMessage(holderHby, coreApply.said)
                assert storedApply is not None
                assert storedApply.raw == coreApply.raw
                assert applyPathed == {}
                assert storedApply.pre == verifier.pre
                assert storedApply.ked["ri"] == holder.pre
                assert storedApply.ked["r"] == "/ipex/apply"
                assert storedApply.ilk == Ilks.xip
                assert storedApply.said == coreApply.said
                assert storedApply.ked["q"] == coreApply.ked["q"]
                assert storedApply.ked["a"]["ax"] == [True]

                # Advance Guy's KEL with an event unrelated to this exchange.
                holderEventBeforeOffer = holder.interact(
                    data=[dict(note="unrelated holder activity before Offer")],
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Offer the Core credential by reference without disclosing it.
                offer, offerAtc = ipexOffer(
                    hab=holder,
                    message="Offer Core SEDI",
                    origin=core,
                    apply=storedApply,
                    ax=[True],
                )
                _exchange(offer, offerAtc, holderKvy, verifierKvy)
                storedOffer, offerPathed = cloneMessage(verifierHby, offer.said)
                assert storedOffer is not None
                assert storedOffer.raw == offer.raw
                assert offerPathed == {}
                assert storedOffer.ked["r"] == "/ipex/offer"
                assert storedOffer.ked["p"] == storedApply.said
                assert storedOffer.ked["a"]["o"] == [core.said]
                assert storedOffer.ked["a"]["ax"] == [True]

                # Offer uses Guy's establishment keys, so Vic does not need the
                # unrelated interaction when no source seal references it.
                remoteHolder = verifierHby.db.kevers.get(holder.pre)
                assert remoteHolder.sn < holder.kever.sn
                assert remoteHolder.lastEst.s == holder.kever.lastEst.s
                assert remoteHolder.lastEst.d == holder.kever.lastEst.d

                # Advance Vic's KEL before Agree creates its source anchor.
                verifierEventBeforeAgree = verifier.interact(
                    data=[dict(note="unrelated verifier activity before Agree")],
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Agree to the offer and publish the new verifier KEL anchor.
                agree, agreeAtc = ipexAgree(
                    hab=verifier,
                    message="Agree to Core SEDI disclosure",
                    offer=storedOffer,
                )
                agreeAnchor = verifier.msgOwnEvent(
                    sn=verifier.kever.sn,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Guy already has Vic's inception, so send only the new
                # contiguous suffix through the source event used by Agree.
                for stream in (verifierEventBeforeAgree, agreeAnchor):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                    assert ims == bytearray()
                remoteVerifier = holderHby.db.kevers.get(verifier.pre)
                assert remoteVerifier.sn == verifier.kever.sn

                # Send the Agree message and assert it is stored
                _exchange(agree, agreeAtc, verifierKvy, holderKvy)
                storedAgree, agreePathed = cloneMessage(holderHby, agree.said)
                assert storedAgree is not None
                assert storedAgree.raw == agree.raw
                assert agreePathed == {}
                assert storedAgree.ked["r"] == "/ipex/agree"
                assert storedAgree.ked["p"] == storedOffer.said
                assert storedAgree.ked["a"]["ax"] == [True]

                # Add another unrelated holder event before the presentation
                # registry update creates the Grant's source event.
                holderEventBeforeGrant = holder.interact(
                    data=[dict(note="unrelated holder activity before Grant")],
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Build a draft Grant first for the presentation registry
                stamp = helping.nowIso8601()
                draftGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Core SEDI",
                    origin=core,
                    artifacts=[agent, unit],
                    agree=storedAgree,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )

                # Retrieve the registry proofs and anchor it in the holder's KEL
                presentationProof, presented = holderRegistrar.present(
                    presentationRegistry,
                    grant=draftGrant,
                )
                presentedAnchor = _anchor(holder, presentationRegistry, presented)

                # Vic was last synchronized through Guy's challenge event.
                # Send only the interactions created since that point.
                for stream in (
                    holderEventBeforeOffer,
                    holderEventBeforeGrant,
                    presentedAnchor,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()
                remoteHolder = verifierHby.db.kevers.get(holder.pre)
                assert remoteHolder.sn == holder.kever.sn

                # Verifier receives the event in their local-store
                verifierRgy.store.accept(presentationRegistry.regk, 1, presented)

                proofedCore = _proofed(
                    core,
                    sedi.coreProof,
                    presentationProof,
                    source=(holder, presentedAnchor),
                )

                # Build the final grant with all the proofs
                grant, grantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Core SEDI",
                    origin=proofedCore,
                    artifacts=[sedi.proofedAgent, sedi.proofedUnit],
                    agree=storedAgree,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )

                # Assert that both Grants have the same SAID
                assert grant.said == draftGrant.said

                # Send the exchange and assert it was stored
                _exchange(grant, grantAtc, holderKvy, verifierKvy)
                storedGrant, grantPathed = cloneMessage(verifierHby, grant.said)
                assert storedGrant is not None
                assert storedGrant.raw == grant.raw
                assert grantPathed == {}
                assert storedGrant.pre == holder.pre
                assert storedGrant.ked["ri"] == verifier.pre
                assert storedGrant.ked["r"] == "/ipex/grant"
                assert storedGrant.ked["p"] == storedAgree.said
                assert storedGrant.ked["x"] == storedApply.said
                assert storedGrant.ked["a"]["ax"] == [True]
                assert storedGrant.ked["a"]["o"] == [core.said]

                # The authority nodes carry their node-local registry proofs.
                coreNests = loadParsedNestedSubstreams(
                    verifierHby,
                    grant.said,
                )
                assert [nest.serder.said for nest in coreNests] == [
                    core.said,
                    agent.said,
                    unit.said,
                ]
                assert len(coreNests[1].bsqs) == 1
                assert len(coreNests[2].bsqs) == 1

                # Advance Vic's KEL again before Admit creates its anchor.
                verifierEventBeforeAdmit = verifier.interact(
                    data=[dict(note="unrelated verifier activity before Admit")],
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Build the Admit message
                admit, admitAtc = ipexAdmit(
                    hab=verifier,
                    message="Core SEDI received",
                    grant=storedGrant,
                )
                admitAnchor = verifier.msgOwnEvent(
                    sn=verifier.kever.sn,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Send only Vic's suffix after the already accepted Agree anchor.
                for stream in (verifierEventBeforeAdmit, admitAnchor):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                    assert ims == bytearray()
                remoteVerifier = holderHby.db.kevers.get(verifier.pre)
                assert remoteVerifier.sn == verifier.kever.sn

                # Send the Admit message
                _exchange(admit, admitAtc, verifierKvy, holderKvy)

                # Assert KRAM cache was created
                xid = grant.ked["x"]
                assert (
                    verifierHby.db.kramTMSC.get(
                        keys=(holder.pre, xid, grant.said)
                    )
                    is not None
                )

            expected = [
                "Please present Core SEDI",
                "Offer Core SEDI",
                "Agree to Core SEDI disclosure",
                "Present Core SEDI",
                "Core SEDI received",
            ]
            assert [item["m"] for item in holderRecorder.items] == expected
            assert [item["m"] for item in verifierRecorder.items] == expected
            assert rootHby.db.exns.get(keys=(grant.said,)) is None
            assert orgHby.db.exns.get(keys=(grant.said,)) is None
            assert prooferHby.db.exns.get(keys=(grant.said,)) is None
            assert issuerHby.db.exns.get(keys=(grant.said,)) is None


def test_core_sedi_rejects_missing_authority_chain():
    """Reject Core SEDI when its Agent and Unit authority chain is not disclosed."""
    with _openSediHaberies("ipex-missing-authority") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-missing-authority",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry

            with _openIpexProcessors(
                "ipex-missing-authority", holderHby, verifierHby, holderRgy, verifierRgy
            ) as (holderRecorder, recorder, holderKvy, verifierKvy):
                rootIcp = root.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                orgIcp = org.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                issuerIcp = issuer.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                holderIcp = holder.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                    holderIcp,
                    sedi.presentationRipAnchor,
                    sedi.challengeEvent,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                verifierIcp = verifier.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                verifierRgy.store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                verifierRgy.store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                verifierRgy.store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                verifierRgy.store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                verifierRgy.store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                verifierRgy.store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                verifierRgy.store.accept(presentationRegistry.regk, 0, sedi.presentationRip)

                apply, applyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Request Core SEDI",
                    modifiers=dict(
                        dp=[
                            [
                                [CoreSchemaSaid, "/", [""]],
                                [AgentSchemaSaid, "/e/utahAgent/_/", [""]],
                                [UnitSchemaSaid, "/e/utahAgent/_/e/orgUnit/_/", [""]],
                            ]
                        ]
                    ),
                    ax=[True],
                )
                _exchange(apply, applyAtc, verifierKvy, holderKvy)
                storedApply, _ = cloneMessage(holderHby, apply.said)
                assert storedApply is not None

                stamp = helping.nowIso8601()
                draftGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present incomplete Core SEDI",
                    origin=core,
                    artifacts=[agent, unit],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                presentationProof, presented = holderRegistrar.present(
                    presentationRegistry,
                    grant=draftGrant,
                )
                presentedAnchor = _anchor(holder, presentationRegistry, presented)
                ims = bytearray(presentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                verifierRgy.store.accept(presentationRegistry.regk, 1, presented)

                proofedCore = _proofed(
                    core,
                    sedi.coreProof,
                    presentationProof,
                    source=(holder, presentedAnchor),
                )
                incompleteGrant, incompleteGrantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present incomplete Core SEDI",
                    origin=proofedCore,
                    artifacts=[],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                assert incompleteGrant.said == draftGrant.said

                ims = bytearray(incompleteGrant.raw)
                ims.extend(incompleteGrantAtc)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()

                assert verifierHby.db.exns.get(keys=(incompleteGrant.said,)) is None
                assert verifierHby.db.epse.get(keys=(incompleteGrant.said,)) is None
                assert all(item["d"] != incompleteGrant.said for item in recorder.items)


def test_sedi_rejects_presentation_proof_for_different_grant():
    """Reject a Grant carrying presentation evidence bound to another Grant."""
    with _openSediHaberies("ipex-wrong-binding") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-wrong-binding",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry

            with _openIpexProcessors(
                "ipex-wrong-binding", holderHby, verifierHby, holderRgy, verifierRgy
            ) as (_holderRecorder, recorder, _holderKvy, verifierKvy):
                rootIcp = root.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                orgIcp = org.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                issuerIcp = issuer.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                holderIcp = holder.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                    holderIcp,
                    sedi.presentationRipAnchor,
                    sedi.challengeEvent,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                verifierRgy.store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                verifierRgy.store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                verifierRgy.store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                verifierRgy.store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                verifierRgy.store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                verifierRgy.store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                verifierRgy.store.accept(presentationRegistry.regk, 0, sedi.presentationRip)

                modifiers = dict(dp=[[
                    [CoreSchemaSaid, "/", [""]],
                    [AgentSchemaSaid, "/e/utahAgent/_/", [""]],
                    [UnitSchemaSaid, "/e/utahAgent/_/e/orgUnit/_/", [""]],
                ]])
                boundGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Grant bound by the presentation registry",
                    origin=core,
                    artifacts=[agent, unit],
                    ax=[True],
                    modifiers=modifiers,
                    anchorers=[],
                )
                presentationProof, presented = holderRegistrar.present(
                    presentationRegistry,
                    grant=boundGrant,
                )
                presentedAnchor = _anchor(holder, presentationRegistry, presented)
                ims = bytearray(presentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                verifierRgy.store.accept(presentationRegistry.regk, 1, presented)

                proofedCore = _proofed(
                    core,
                    sedi.coreProof,
                    presentationProof,
                    source=(holder, presentedAnchor),
                )
                wrongGrant, wrongGrantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Different unbound Grant",
                    origin=proofedCore,
                    artifacts=[sedi.proofedAgent, sedi.proofedUnit],
                    ax=[True],
                    modifiers=modifiers,
                    anchorers=[],
                )
                assert wrongGrant.said != boundGrant.said

                ims = bytearray(wrongGrant.raw)
                ims.extend(wrongGrantAtc)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()

                assert verifierHby.db.exns.get(keys=(wrongGrant.said,)) is None
                assert verifierHby.db.epse.get(keys=(wrongGrant.said,)) is None
                assert recorder.items == []


def test_sedi_flow_survives_holder_and_verifier_rotations():
    """Complete graduated Residence disclosures across both parties' rotations."""
    # Keep every authority and exchange role in a separate store.
    with _openSediHaberies("ipex-location") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-location",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            residence = sedi.residence
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry

            # Compact Core so its supporting edge and issuee remain usable
            # without disclosing unrelated identity attributes.
            coreCompactor = Compactor(
                mad=dict(core.sad["a"]), makify=True, kind=Kinds.json
            )
            coreCompactor.compact()
            coreCompactor.expand(greedy=True)
            compactCoreAttributes = dict(coreCompactor.partials[("",)].mad)
            compactCore = acdcmap(
                israid=core.israid,
                uuid=core.sad["u"],
                regid=core.sad["rd"],
                schema=core.sad["s"],
                attribute=compactCoreAttributes,
                edge=core.sad["e"],
                rule=core.sad["r"],
                kind=Kinds.json,
            )
            assert compactCore.said == core.said

            # Start both location variants from the same compact attributes.
            residenceCompactor = Compactor(
                mad=dict(residence.sad["a"]), makify=True, kind=Kinds.json
            )
            residenceCompactor.compact()
            residenceCompactor.expand(greedy=True)
            compactResidenceAttributes = dict(residenceCompactor.partials[("",)].mad)

            # The first level reveals only the state voting jurisdiction.
            stateAttributes = dict(compactResidenceAttributes)
            stateAttributes["state"] = dict(residence.sad["a"]["state"])
            stateCheck = Compactor(
                mad=dict(stateAttributes, d=""), makify=True, kind=Kinds.json
            )
            stateCheck.compact()
            assert stateCheck.said == residence.sad["a"]["d"]
            stateResidence = acdcmap(
                israid=residence.israid,
                uuid=residence.sad["u"],
                regid=residence.sad["rd"],
                schema=residence.sad["s"],
                attribute=stateAttributes,
                edge=residence.sad["e"],
                rule=residence.sad["r"],
                kind=Kinds.json,
            )

            # The second level adds county and postcode but still hides street.
            districtAttributes = dict(compactResidenceAttributes)

            for field in ("state", "county", "postcode"):
                districtAttributes[field] = dict(residence.sad["a"][field])

            districtCheck = Compactor(
                mad=dict(districtAttributes, d=""), makify=True, kind=Kinds.json
            )
            districtCheck.compact()
            assert districtCheck.said == residence.sad["a"]["d"]
            districtResidence = acdcmap(
                israid=residence.israid,
                uuid=residence.sad["u"],
                regid=residence.sad["rd"],
                schema=residence.sad["s"],
                attribute=districtAttributes,
                edge=residence.sad["e"],
                rule=residence.sad["r"],
                kind=Kinds.json,
            )

            # Both compacted forms remain the originally issued credential.
            assert stateResidence.said == residence.said
            assert districtResidence.said == residence.said
            assert stateResidence.sad["a"]["state"]["value"] == "Utah"
            assert isinstance(stateResidence.sad["a"]["county"], str)
            assert districtResidence.sad["a"]["county"]["value"] == "Beaver"
            assert districtResidence.sad["a"]["postcode"]["value"] == "84713"
            assert isinstance(districtResidence.sad["a"]["street"], str)
            assert b"157 E 300 N" not in districtResidence.raw

            with _openIpexProcessors(
                "ipex-location", holderHby, verifierHby, holderRgy, verifierRgy
            ) as (holderRecorder, verifierRecorder, holderKvy, verifierKvy):
                # Replicate the KEL prefixes needed for every nested proof.
                rootIcp = root.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                orgIcp = org.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                issuerIcp = issuer.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)

                # Feed every authority issuer's KEL to Holder and Verifier.
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                    sedi.residenceRipAnchor,
                    sedi.residenceIssuedAnchor,
                ):
                    for kvy in (holderKvy, verifierKvy):
                        ims = bytearray(stream)
                        Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
                        assert ims == bytearray()

                holderIcp = holder.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)

                # Feed Guy's inception, presentation-registry anchor, and
                # challenge event to Vic.
                for stream in (
                    holderIcp,
                    sedi.presentationRipAnchor,
                    sedi.challengeEvent,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                # Feed the verifier's inception event to the holder
                verifierIcp = verifier.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                # Ingest the registry and issuance events into both stores.
                for store in (holderRgy.store, verifierRgy.store):
                    store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                    store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                    store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                    store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                    store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                    store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                    store.accept(sedi.residenceRegistry.regk, 0, sedi.residenceRip)
                    store.accept(sedi.residenceRegistry.regk, 1, sedi.residenceIssued)

                verifierRgy.store.accept(presentationRegistry.regk, 0, sedi.presentationRip)

                # First request and disclose only the state-level jurisdiction.
                stateApply, stateApplyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Prove state residence for voting-rights review",
                    modifiers=dict(
                        dp=[
                            [
                                [ResidenceSchemaSaid, "/", ["a/state/"]],
                                [CoreSchemaSaid, "/e/coreIdentity/_/", []],
                                [AgentSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/", []],
                                [UnitSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/e/orgUnit/_/", []],
                            ]
                        ]
                    ),
                    ax=[True],
                )

                # Send the Apply message and assert it was stored
                _exchange(stateApply, stateApplyAtc, verifierKvy, holderKvy)
                storedStateApply, stateApplyPathed = cloneMessage(
                    holderHby, stateApply.said
                )
                assert storedStateApply is not None
                assert storedStateApply.raw == stateApply.raw
                assert stateApplyPathed == {}
                assert storedStateApply.pre == verifier.pre
                assert storedStateApply.ked["ri"] == holder.pre
                assert storedStateApply.ked["r"] == "/ipex/apply"
                assert storedStateApply.ilk == Ilks.xip
                assert storedStateApply.said == stateApply.said
                assert storedStateApply.ked["a"]["ax"] == [True]

                # Guy rotates before signing and presenting the first Grant.
                holderRotation = holder.rotate(
                    framed=True,
                    version=Vrsn_2_0,
                    kind=Kinds.json,
                    gvrsn=Vrsn_2_0,
                )

                # Feed Guy's rotation event to Vic so it is up to date with Guy's key state
                ims = bytearray(holderRotation)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                holderState = verifierHby.db.kevers.get(holder.pre)
                assert holderState.lastEst.s == holder.kever.lastEst.s
                assert holderState.lastEst.d == holder.kever.lastEst.d

                # Build draft Grant for the presentation registry
                stateStamp = helping.nowIso8601()
                draftStateGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Disclose Utah residence",
                    origin=stateResidence,
                    artifacts=[compactCore, agent, unit],
                    apply=storedStateApply,
                    dt=stateStamp,
                    ax=[True],
                    anchorers=[],
                )
                statePresentationProof, statePresented = holderRegistrar.present(
                    presentationRegistry,
                    grant=draftStateGrant,
                )
                statePresentedAnchor = _anchor(
                    holder, presentationRegistry, statePresented
                )
                ims = bytearray(statePresentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                verifierRgy.store.accept(presentationRegistry.regk, 1, statePresented)

                proofedStateResidence = _proofed(
                    stateResidence,
                    sedi.residenceProof,
                    statePresentationProof,
                    source=(holder, statePresentedAnchor),
                )
                proofedStateCore = _proofed(
                    compactCore,
                    sedi.coreProof,
                    statePresentationProof,
                    source=(holder, statePresentedAnchor),
                )

                # Build the Final Grant with the proofs
                stateGrant, stateGrantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Disclose Utah residence",
                    origin=proofedStateResidence,
                    artifacts=[
                        proofedStateCore,
                        sedi.proofedAgent,
                        sedi.proofedUnit,
                    ],
                    apply=storedStateApply,
                    dt=stateStamp,
                    ax=[True],
                    anchorers=[],
                )
                assert stateGrant.said == draftStateGrant.said

                # Send the Final Grant and assert it was stored
                _exchange(stateGrant, stateGrantAtc, holderKvy, verifierKvy)
                storedStateGrant, stateGrantPathed = cloneMessage(
                    verifierHby,
                    stateGrant.said,
                )
                assert storedStateGrant is not None
                assert storedStateGrant.raw == stateGrant.raw
                assert stateGrantPathed == {}
                assert storedStateGrant.pre == holder.pre
                assert storedStateGrant.ked["ri"] == verifier.pre
                assert storedStateGrant.ked["r"] == "/ipex/grant"
                assert storedStateGrant.ked["p"] == storedStateApply.said
                assert storedStateGrant.ked["x"] == storedStateApply.said
                assert storedStateGrant.ked["a"]["ax"] == [True]
                assert storedStateGrant.ked["a"]["o"] == [residence.said]
                stateNests = loadParsedNestedSubstreams(
                    verifierHby,
                    stateGrant.said,
                )
                assert [nest.serder.said for nest in stateNests] == [
                    residence.said,
                    core.said,
                    agent.said,
                    unit.said,
                ]
                carriedState = stateNests[0].serder
                assert carriedState.said == residence.said
                assert carriedState.sad["a"]["state"]["value"] == "Utah"
                assert isinstance(carriedState.sad["a"]["county"], str)
                assert isinstance(stateNests[1].serder.sad["a"]["givenName"], str)

                # Vic rotates before anchoring the Admit with the new keys.
                verifierRotation = verifier.rotate(
                    framed=True,
                    version=Vrsn_2_0,
                    kind=Kinds.json,
                    gvrsn=Vrsn_2_0,
                )

                # Feed the rotation event to the holder
                ims = bytearray(verifierRotation)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()
                verifierState = holderHby.db.kevers.get(verifier.pre)
                assert verifierState.lastEst.s == verifier.kever.lastEst.s
                assert verifierState.lastEst.d == verifier.kever.lastEst.d

                stateAdmit, stateAdmitAtc = ipexAdmit(
                    hab=verifier,
                    message="State residence received",
                    grant=storedStateGrant,
                )
                stateAdmitAnchor = verifier.msgOwnEvent(
                    sn=verifier.kever.sn,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(stateAdmitAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                # Send the Admit message
                _exchange(stateAdmit, stateAdmitAtc, verifierKvy, holderKvy)

                # A new thread graduates disclosure to county and postcode.
                districtApply, districtApplyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Prove local district for voting-rights review",
                    modifiers=dict(
                        dp=[
                            [
                                [ResidenceSchemaSaid, "/", ["a/state/", "a/county/", "a/postcode/"]],
                                [CoreSchemaSaid, "/e/coreIdentity/_/", []],
                                [AgentSchemaSaid,"/e/coreIdentity/_/e/utahAgent/_/", []],
                                [UnitSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/e/orgUnit/_/", []],
                            ]
                        ]
                    ),
                    ax=[True],
                )
                _exchange(districtApply, districtApplyAtc, verifierKvy, holderKvy)
                storedDistrictApply, districtApplyPathed = cloneMessage(
                    holderHby,
                    districtApply.said,
                )
                assert storedDistrictApply is not None
                assert storedDistrictApply.raw == districtApply.raw
                assert districtApplyPathed == {}
                assert storedDistrictApply.pre == verifier.pre
                assert storedDistrictApply.ked["ri"] == holder.pre
                assert storedDistrictApply.ked["r"] == "/ipex/apply"
                assert storedDistrictApply.ilk == Ilks.xip
                assert storedDistrictApply.said == districtApply.said
                assert storedDistrictApply.ked["q"] == districtApply.ked["q"]
                assert storedDistrictApply.ked["a"]["ax"] == [True]

                districtStamp = helping.nowIso8601()
                draftDistrictGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Disclose county and postcode",
                    origin=districtResidence,
                    artifacts=[compactCore, agent, unit],
                    apply=storedDistrictApply,
                    dt=districtStamp,
                    ax=[True],
                    anchorers=[],
                )
                districtPresentationProof, districtPresented = holderRegistrar.present(
                    presentationRegistry,
                    grant=draftDistrictGrant,
                )
                districtPresentedAnchor = _anchor(
                    holder,
                    presentationRegistry,
                    districtPresented,
                )
                ims = bytearray(districtPresentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                verifierRgy.store.accept(
                    presentationRegistry.regk, 2, districtPresented
                )

                proofedDistrictResidence = _proofed(
                    districtResidence,
                    sedi.residenceProof,
                    districtPresentationProof,
                    source=(holder, districtPresentedAnchor),
                )
                proofedDistrictCore = _proofed(
                    compactCore,
                    sedi.coreProof,
                    districtPresentationProof,
                    source=(holder, districtPresentedAnchor),
                )
                districtGrant, districtGrantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Disclose county and postcode",
                    origin=proofedDistrictResidence,
                    artifacts=[
                        proofedDistrictCore,
                        sedi.proofedAgent,
                        sedi.proofedUnit,
                    ],
                    apply=storedDistrictApply,
                    dt=districtStamp,
                    ax=[True],
                    anchorers=[],
                )
                assert districtGrant.said == draftDistrictGrant.said
                assert districtGrant.said != stateGrant.said
                _exchange(districtGrant, districtGrantAtc, holderKvy, verifierKvy)
                storedDistrictGrant, districtGrantPathed = cloneMessage(
                    verifierHby,
                    districtGrant.said,
                )
                assert storedDistrictGrant is not None
                assert storedDistrictGrant.raw == districtGrant.raw
                assert districtGrantPathed == {}
                assert storedDistrictGrant.pre == holder.pre
                assert storedDistrictGrant.ked["ri"] == verifier.pre
                assert storedDistrictGrant.ked["r"] == "/ipex/grant"
                assert storedDistrictGrant.ked["p"] == storedDistrictApply.said
                assert storedDistrictGrant.ked["x"] == storedDistrictApply.said
                assert storedDistrictGrant.ked["a"]["ax"] == [True]
                assert storedDistrictGrant.ked["a"]["o"] == [residence.said]
                districtNests = loadParsedNestedSubstreams(
                    verifierHby,
                    districtGrant.said,
                )
                assert [nest.serder.said for nest in districtNests] == [
                    residence.said,
                    core.said,
                    agent.said,
                    unit.said,
                ]
                carriedDistrict = districtNests[0].serder
                assert carriedDistrict.said == carriedState.said
                assert carriedDistrict.sad["a"]["state"]["value"] == "Utah"
                assert carriedDistrict.sad["a"]["county"]["value"] == "Beaver"
                assert carriedDistrict.sad["a"]["postcode"]["value"] == "84713"
                assert isinstance(carriedDistrict.sad["a"]["street"], str)
                assert b"157 E 300 N" not in carriedDistrict.raw

                districtAdmit, districtAdmitAtc = ipexAdmit(
                    hab=verifier,
                    message="Local district received",
                    grant=storedDistrictGrant,
                )
                districtAdmitAnchor = verifier.msgOwnEvent(
                    sn=verifier.kever.sn,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(districtAdmitAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()
                _exchange(districtAdmit, districtAdmitAtc, verifierKvy, holderKvy)

                # Each disclosure has its own timely presentation binding.
                stateXid = stateGrant.ked["x"]
                assert (
                    verifierHby.db.kramTMSC.get(
                        keys=(holder.pre, stateXid, stateGrant.said)
                    )
                    is not None
                )
                districtXid = districtGrant.ked["x"]
                assert (
                    verifierHby.db.kramTMSC.get(
                        keys=(holder.pre, districtXid, districtGrant.said)
                    )
                    is not None
                )

            expected = [
                "Prove state residence for voting-rights review",
                "Disclose Utah residence",
                "State residence received",
                "Prove local district for voting-rights review",
                "Disclose county and postcode",
                "Local district received",
            ]
            assert [item["m"] for item in holderRecorder.items] == expected
            assert [item["m"] for item in verifierRecorder.items] == expected


def test_selective_sedi_grant_does_not_leak_hidden_fields():
    """Reveal citizenship without leaking hidden Core values on the wire."""
    # Keep every authority and exchange role in an independent store.
    with _openSediHaberies("ipex-citizenship") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-citizenship",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry

            # Collapse every independently saidified Core attribute block.
            compactor = Compactor(mad=dict(core.sad["a"]), makify=True, kind=Kinds.json)
            compactor.compact()
            compactor.expand(greedy=True)
            citizenshipAttributes = dict(compactor.partials[("",)].mad)

            # Reveal citizenship while every unrelated identity value stays hidden.
            citizenshipAttributes["legalPresenceStatus"] = dict(
                core.sad["a"]["legalPresenceStatus"]
            )
            check = Compactor(
                mad=dict(citizenshipAttributes, d=""), makify=True, kind=Kinds.json
            )
            check.compact()
            assert check.said == core.sad["a"]["d"]

            selectiveCore = acdcmap(
                israid=core.israid,
                uuid=core.sad["u"],
                regid=core.sad["rd"],
                schema=core.sad["s"],
                attribute=citizenshipAttributes,
                edge=core.sad["e"],
                rule=core.sad["r"],
                kind=Kinds.json,
            )
            assert selectiveCore.said == core.said
            assert selectiveCore.sad["a"]["legalPresenceStatus"]["value"] == "citizen"
            for field in (
                "givenName",
                "middleName",
                "familyName",
                "nameSuffix",
                "birthDate",
                "facialImageProof",
                "issuedDate",
                "expirationDate",
            ):
                assert isinstance(selectiveCore.sad["a"][field], str)
            assert b"Marty McFly" not in selectiveCore.raw
            assert b"2002-08-22" not in selectiveCore.raw

            with _openIpexProcessors(
                "ipex-citizenship", holderHby, verifierHby, holderRgy, verifierRgy
            ) as (holderRecorder, verifierRecorder, holderKvy, verifierKvy):
                rootIcp = root.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                orgIcp = org.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                issuerIcp = issuer.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                ):
                    for kvy in (holderKvy, verifierKvy):
                        ims = bytearray(stream)
                        Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
                        assert ims == bytearray()

                holderIcp = holder.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                for stream in (
                    holderIcp,
                    sedi.presentationRipAnchor,
                    sedi.challengeEvent,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                verifierIcp = verifier.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                for store in (holderRgy.store, verifierRgy.store):
                    store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                    store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                    store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                    store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                    store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                    store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                verifierRgy.store.accept(
                    presentationRegistry.regk,
                    0,
                    sedi.presentationRip,
                )

                # Vic asks only for the citizenship factor needed by policy.
                apply, applyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Prove citizenship for voting-rights review",
                    modifiers=dict(
                        dp=[
                            [
                                [CoreSchemaSaid, "/", ["a/legalPresenceStatus/"]],
                                [AgentSchemaSaid, "/e/utahAgent/_/", []],
                                [UnitSchemaSaid, "/e/utahAgent/_/e/orgUnit/_/", []],
                            ]
                        ]
                    ),
                    ax=[True],
                )

                # Send the Apply message and assert it was stored
                _exchange(apply, applyAtc, verifierKvy, holderKvy)
                storedApply, applyPathed = cloneMessage(holderHby, apply.said)
                assert storedApply is not None
                assert storedApply.raw == apply.raw
                assert applyPathed == {}
                assert storedApply.pre == verifier.pre
                assert storedApply.ked["ri"] == holder.pre
                assert storedApply.ked["r"] == "/ipex/apply"
                assert storedApply.ilk == Ilks.xip
                assert storedApply.said == apply.said
                assert storedApply.ked["q"] == apply.ked["q"]
                assert storedApply.ked["a"]["ax"] == [True]

                # First build the draft Grant for the presentation registry
                stamp = helping.nowIso8601()
                draftGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Disclose citizenship status",
                    origin=selectiveCore,
                    artifacts=[agent, unit],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                presentationProof, presented = holderRegistrar.present(
                    presentationRegistry,
                    grant=draftGrant,
                )
                presentedAnchor = _anchor(holder, presentationRegistry, presented)
                ims = bytearray(presentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                verifierRgy.store.accept(presentationRegistry.regk, 1, presented)

                proofedCore = _proofed(
                    selectiveCore,
                    sedi.coreProof,
                    presentationProof,
                    source=(holder, presentedAnchor),
                )

                # Build the final Grant
                grant, grantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Disclose citizenship status",
                    origin=proofedCore,
                    artifacts=[sedi.proofedAgent, sedi.proofedUnit],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )

                # Assert privacy is preserved while legal status is disclosed
                assert grant.said == draftGrant.said
                grantWire = bytes(grant.raw) + bytes(grantAtc)
                assert b"citizen" in grantWire
                assert b'"value":"Guy"' not in grantWire
                assert b"Marty McFly" not in grantWire
                assert b'"value":"Brown"' not in grantWire
                assert b'"value":"Jr"' not in grantWire
                assert b"2002-08-22" not in grantWire

                # Send the Grant and assert it was stored
                _exchange(grant, grantAtc, holderKvy, verifierKvy)
                storedGrant, grantPathed = cloneMessage(verifierHby, grant.said)
                assert storedGrant is not None
                assert storedGrant.raw == grant.raw
                assert grantPathed == {}
                assert storedGrant.pre == holder.pre
                assert storedGrant.ked["ri"] == verifier.pre
                assert storedGrant.ked["r"] == "/ipex/grant"
                assert storedGrant.ked["p"] == storedApply.said
                assert storedGrant.ked["x"] == storedApply.said
                assert storedGrant.ked["a"]["ax"] == [True]
                assert storedGrant.ked["a"]["o"] == [core.said]
                selectiveNests = loadParsedNestedSubstreams(
                    verifierHby,
                    grant.said,
                )
                assert [nest.serder.said for nest in selectiveNests] == [
                    core.said,
                    agent.said,
                    unit.said,
                ]
                carriedCore = selectiveNests[0].serder
                assert carriedCore.said == core.said
                assert carriedCore.sad["a"]["legalPresenceStatus"]["value"] == "citizen"
                assert isinstance(carriedCore.sad["a"]["nameSuffix"], str)
                assert isinstance(carriedCore.sad["a"]["birthDate"], str)
                assert b"Marty McFly" not in carriedCore.raw
                assert b'"value":"Jr"' not in carriedCore.raw
                assert b"2002-08-22" not in carriedCore.raw

                admit, admitAtc = ipexAdmit(
                    hab=verifier,
                    message="Citizenship evidence received",
                    grant=storedGrant,
                )
                admitAnchor = verifier.msgOwnEvent(
                    sn=verifier.kever.sn,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(admitAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()
                _exchange(admit, admitAtc, verifierKvy, holderKvy)

            expected = [
                "Prove citizenship for voting-rights review",
                "Disclose citizenship status",
                "Citizenship evidence received",
            ]
            assert [item["m"] for item in holderRecorder.items] == expected
            assert [item["m"] for item in verifierRecorder.items] == expected


def test_residence_sedi_requires_every_rd_node_to_bind_grant():
    """Reject a DAG when one rd-bearing node omits presentation evidence."""
    with _openSediHaberies("ipex-missing-node-proof") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-missing-node-proof",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            residence = sedi.residence
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry

            # Set up the Ipex
            with _openIpexProcessors(
                "ipex-missing-node-proof",
                holderHby,
                verifierHby,
                holderRgy,
                verifierRgy,
            ) as (holderRecorder, verifierRecorder, holderKvy, verifierKvy):
                rootIcp = root.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                orgIcp = org.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                issuerIcp = issuer.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                holderIcp = holder.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)

                # Feed every authority issuer's KEL events to the verifier.
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                    sedi.residenceRipAnchor,
                    sedi.residenceIssuedAnchor,
                    holderIcp,
                    sedi.presentationRipAnchor,
                    sedi.challengeEvent,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                # Feed the verifier's icp to the holder
                verifierIcp = verifier.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                # Feed both parties local registry store with the registry events
                for store in (holderRgy.store, verifierRgy.store):
                    store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                    store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                    store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                    store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                    store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                    store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                    store.accept(sedi.residenceRegistry.regk, 0, sedi.residenceRip)
                    store.accept(
                        sedi.residenceRegistry.regk,
                        1,
                        sedi.residenceIssued,
                    )
                verifierRgy.store.accept(
                    presentationRegistry.regk,
                    0,
                    sedi.presentationRip,
                )

                # Build the Apply Ipex message
                apply, applyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Request Residence SEDI",
                    modifiers=dict(
                        dp=[
                            [
                                [ResidenceSchemaSaid, "/", [""]],
                                [CoreSchemaSaid, "/e/coreIdentity/_/", [""]],
                                [AgentSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/", [""]],
                                [UnitSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/e/orgUnit/_/", [""]],
                            ]
                        ]
                    ),
                    ax=[True],  # Anchor required for the next messages
                )

                # Send the Apply message to the holder and assert it was stored by the holder
                _exchange(apply, applyAtc, verifierKvy, holderKvy)
                storedApply, _ = cloneMessage(holderHby, apply.said)
                assert storedApply is not None

                # First build the draft Grant to anchor it to the presentation registry
                stamp = helping.nowIso8601()
                draftGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present incomplete Residence DAG",
                    origin=residence,
                    artifacts=[core, agent, unit],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                presentationProof, presented = holderRegistrar.present(
                    presentationRegistry,
                    grant=draftGrant,
                )
                presentedAnchor = _anchor(holder, presentationRegistry, presented)

                # Feed the KEL event to the verifier db
                ims = bytearray(presentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()

                # Feed the registry event to the verifier local registry
                verifierRgy.store.accept(presentationRegistry.regk, 1, presented)

                proofedResidence = _proofed(
                    residence,
                    sedi.residenceProof,
                    presentationProof,
                    source=(holder, presentedAnchor),
                )
                # Build an incomplete core proof
                # missing presentationProof and source=(holder, presentedAnchor)
                issuerOnlyCore = _proofed(core, sedi.coreProof)
                incompleteGrant, incompleteGrantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present incomplete Residence DAG",
                    origin=proofedResidence,
                    artifacts=[
                        issuerOnlyCore,
                        sedi.proofedAgent,
                        sedi.proofedUnit,
                    ],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                assert incompleteGrant.said == draftGrant.said

                ims = bytearray(incompleteGrant.raw)
                ims.extend(incompleteGrantAtc)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()

                # Core declares the holder's presentation registry (see _buildSediCredentials())
                # but carries only its issuer proof, not the presentation-registry proof
                # _verifyPresentationAuthGraph() returns a failure
                assert verifierHby.db.exns.get(keys=(incompleteGrant.said,)) is None
                assert verifierHby.db.epse.get(keys=(incompleteGrant.said,)) is None
                assert all(
                    item["d"] != incompleteGrant.said for item in verifierRecorder.items
                )


def test_residence_sedi_uses_nested_core_presentation_registry():
    """Validate Core a.rd when its Residence origin does not declare one."""
    with _openSediHaberies("ipex-nested-core-registry") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-nested-core-registry",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
                residencePresentation=False,
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            residence = sedi.residence
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry

            assert residence.sad["rd"] == sedi.residenceRegistry.regk
            assert "rd" not in residence.sad["a"]
            assert core.sad["a"]["rd"] == presentationRegistry.regk

            with _openIpexProcessors(
                "ipex-nested-core-registry",
                holderHby,
                verifierHby,
                holderRgy,
                verifierRgy,
            ) as (_holderRecorder, verifierRecorder, holderKvy, verifierKvy):
                # Give the verifier each controller's contiguous KEL prefix.
                rootIcp = root.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                orgIcp = org.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                issuerIcp = issuer.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                holderIcp = holder.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                    sedi.residenceRipAnchor,
                    sedi.residenceIssuedAnchor,
                    holderIcp,
                    sedi.presentationRipAnchor,
                    sedi.challengeEvent,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                # Give the holder the verifier's key state for incoming Applies.
                verifierIcp = verifier.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                # Simulate observer delivery of the issuer and presentation TELs.
                verifierRgy.store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                verifierRgy.store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                verifierRgy.store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                verifierRgy.store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                verifierRgy.store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                verifierRgy.store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                verifierRgy.store.accept(sedi.residenceRegistry.regk, 0, sedi.residenceRip)
                verifierRgy.store.accept(sedi.residenceRegistry.regk, 1, sedi.residenceIssued)
                verifierRgy.store.accept(presentationRegistry.regk, 0, sedi.presentationRip)

                # Start one Apply-to-Grant flow to keep the draft body immutable.
                apply, applyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Request Residence with supporting Core",
                    modifiers=dict(
                        dp=[
                            [
                                [ResidenceSchemaSaid, "/", [""]],
                                [CoreSchemaSaid, "/e/coreIdentity/_/", [""]],
                                [AgentSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/", [""]],
                                [UnitSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/e/orgUnit/_/", [""]],
                            ]
                        ]
                    ),
                    ax=[True],
                )
                _exchange(apply, applyAtc, verifierKvy, holderKvy)
                storedApply, _ = cloneMessage(holderHby, apply.said)
                assert storedApply is not None

                # Fix the Grant before binding it in Core's presentation registry.
                stamp = helping.nowIso8601()
                draftGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Residence with Core registry binding",
                    origin=residence,
                    artifacts=[core, agent, unit],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                presentationProof, presented = holderRegistrar.present(
                    presentationRegistry,
                    grant=draftGrant,
                )
                presentedAnchor = _anchor(
                    holder,
                    presentationRegistry,
                    presented,
                )

                # Deliver the Core presentation event and its KEL anchor.
                ims = bytearray(presentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                verifierRgy.store.accept(
                    presentationRegistry.regk,
                    1,
                    presented,
                )

                # Residence needs only issuer proof; Core owns the presentation proof.
                proofedResidence = _proofed(residence, sedi.residenceProof)
                proofedCore = _proofed(
                    core,
                    sedi.coreProof,
                    presentationProof,
                    source=(holder, presentedAnchor),
                )
                grant, grantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Residence with Core registry binding",
                    origin=proofedResidence,
                    artifacts=[
                        proofedCore,
                        sedi.proofedAgent,
                        sedi.proofedUnit,
                    ],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                assert grant.said == draftGrant.said

                # The nested Core binding satisfies the Grant's anchoring requirement.
                ims = bytearray(grant.raw)
                ims.extend(grantAtc)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                assert verifierHby.db.exns.get(keys=(grant.said,)) is not None
                assert any(item["d"] == grant.said for item in verifierRecorder.items)

                # Open another flow whose Grant is not bound by the TEL event.
                wrongApply, wrongApplyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Request another Residence presentation",
                    modifiers=apply.ked["q"],
                    ax=[True],
                )
                _exchange(wrongApply, wrongApplyAtc, verifierKvy, holderKvy)
                storedWrongApply, _ = cloneMessage(holderHby, wrongApply.said)
                assert storedWrongApply is not None

                # Reusing the authentic Core proof for another Grant must fail.
                wrongGrant, wrongGrantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present a different unbound Residence Grant",
                    origin=proofedResidence,
                    artifacts=[
                        proofedCore,
                        sedi.proofedAgent,
                        sedi.proofedUnit,
                    ],
                    apply=storedWrongApply,
                    ax=[True],
                    anchorers=[],
                )
                assert wrongGrant.said != grant.said

                acceptedNotices = list(verifierRecorder.items)
                ims = bytearray(wrongGrant.raw)
                ims.extend(wrongGrantAtc)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()

                # The TEL event targets the first Grant, so validation rejects this one.
                assert verifierHby.db.exns.get(keys=(wrongGrant.said,)) is None
                assert verifierHby.db.epse.get(keys=(wrongGrant.said,)) is None
                assert verifierRecorder.items == acceptedNotices


def test_sedi_grant_escrows_for_presentation_anchor():
    """Accept an escrowed Grant after its presentation-anchor KEL event arrives."""
    with _openSediHaberies("ipex-missing-presentation-anchor") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-missing-presentation-anchor",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry

            with _openIpexProcessors(
                "ipex-missing-presentation-anchor",
                holderHby,
                verifierHby,
                holderRgy,
                verifierRgy,
            ) as (holderRecorder, verifierRecorder, holderKvy, verifierKvy):
                rootIcp = root.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                orgIcp = org.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                issuerIcp = issuer.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                holderIcp = holder.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Give Vic every prerequisite except the later presentation anchor.
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                    holderIcp,
                    sedi.presentationRipAnchor,
                    sedi.challengeEvent,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                verifierIcp = verifier.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                verifierRgy.store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                verifierRgy.store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                verifierRgy.store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                verifierRgy.store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                verifierRgy.store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                verifierRgy.store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                verifierRgy.store.accept(presentationRegistry.regk, 0, sedi.presentationRip)

                apply, applyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Request Core SEDI before anchor delivery",
                    modifiers=dict(
                        dp=[
                            [
                                [CoreSchemaSaid, "/", [""]],
                                [AgentSchemaSaid, "/e/utahAgent/_/", [""]],
                                [UnitSchemaSaid, "/e/utahAgent/_/e/orgUnit/_/", [""]],
                            ]
                        ]
                    ),
                    ax=[True],
                )
                _exchange(apply, applyAtc, verifierKvy, holderKvy)
                storedApply, _ = cloneMessage(holderHby, apply.said)
                assert storedApply is not None

                stamp = helping.nowIso8601()
                draftGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Core SEDI after anchor retrieval",
                    origin=core,
                    artifacts=[agent, unit],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                presentationProof, presented = holderRegistrar.present(
                    presentationRegistry,
                    grant=draftGrant,
                )
                presentedAnchor = _anchor(
                    holder,
                    presentationRegistry,
                    presented,
                )

                # Vic has the TEL update but not the KEL event that authenticates it.
                verifierRgy.store.accept(
                    presentationRegistry.regk,
                    1,
                    presented,
                )
                proofedCore = _proofed(
                    core,
                    sedi.coreProof,
                    presentationProof,
                    source=(holder, presentedAnchor),
                )
                grant, grantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Core SEDI after anchor retrieval",
                    origin=proofedCore,
                    artifacts=[sedi.proofedAgent, sedi.proofedUnit],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                assert grant.said == draftGrant.said

                verifierKvy.exc.cues.clear()
                ims = bytearray(grant.raw)
                ims.extend(grantAtc)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()

                # Missing KEL evidence keeps the complete Grant in proof escrow.
                assert verifierHby.db.exns.get(keys=(grant.said,)) is None
                assert verifierHby.db.epse.get(keys=(grant.said,)) is not None
                assert all(item["d"] != grant.said for item in verifierRecorder.items)
                assert list(verifierKvy.exc.cues) == [
                    dict(kin="proof", said=grant.said)
                ]

                # Deliver the referenced KEL event and replay the preserved Grant.
                ims = bytearray(presentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                verifierKvy.exc.processEscrow()

                assert verifierHby.db.exns.get(keys=(grant.said,)) is not None
                assert verifierHby.db.epse.get(keys=(grant.said,)) is None
                assert any(item["d"] == grant.said for item in verifierRecorder.items)
                assert list(verifierKvy.exc.cues) == [
                    dict(kin="proof", said=grant.said),
                    dict(kin="saved", said=grant.said),
                ]
                assert [item["m"] for item in holderRecorder.items] == [
                    "Request Core SEDI before anchor delivery"
                ]


def test_residence_sedi_rejects_invalid_issuee_relationship():
    """Reject authentic SEDI nodes whose declared I2I relationship is false."""
    with _openSediHaberies("ipex-invalid-sedi-edge") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-invalid-sedi-edge",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
                residenceOperators=["I2I"],
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            invalidResidence = sedi.residence
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry

            SchemaValidator(schema=ResidenceSchema).validate(invalidResidence.sad)
            assert invalidResidence.israid == issuer.pre
            assert core.iseaid == holder.pre
            assert invalidResidence.israid != core.iseaid

            with _openIpexProcessors(
                "ipex-invalid-sedi-edge",
                holderHby,
                verifierHby,
                holderRgy,
                verifierRgy,
            ) as (_holderRecorder, verifierRecorder, holderKvy, verifierKvy):
                rootIcp = root.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                orgIcp = org.msgOwnEvent(sn=0, framed=True, gvrsn=Vrsn_2_0)
                issuerIcp = issuer.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                holderIcp = holder.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                    sedi.residenceRipAnchor,
                    sedi.residenceIssuedAnchor,
                    holderIcp,
                    sedi.presentationRipAnchor,
                    sedi.challengeEvent,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                verifierIcp = verifier.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                for store in (holderRgy.store, verifierRgy.store):
                    store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                    store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                    store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                    store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                    store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                    store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                    store.accept(sedi.residenceRegistry.regk, 0, sedi.residenceRip)
                    store.accept(
                        sedi.residenceRegistry.regk,
                        1,
                        sedi.residenceIssued,
                    )
                verifierRgy.store.accept(
                    presentationRegistry.regk,
                    0,
                    sedi.presentationRip,
                )

                apply, applyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Request Residence SEDI with invalid relationship",
                    modifiers=dict(
                        dp=[
                            [
                                [ResidenceSchemaSaid, "/", [""]],
                                [CoreSchemaSaid, "/e/coreIdentity/_/", [""]],
                                [AgentSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/", [""]],
                                [UnitSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/e/orgUnit/_/", [""]],
                            ]
                        ]
                    ),
                    ax=[True],
                )
                _exchange(apply, applyAtc, verifierKvy, holderKvy)
                storedApply, _ = cloneMessage(holderHby, apply.said)
                assert storedApply is not None

                stamp = helping.nowIso8601()
                draftGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Residence SEDI with false I2I edge",
                    origin=invalidResidence,
                    artifacts=[core, agent, unit],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                presentationProof, presented = holderRegistrar.present(
                    presentationRegistry,
                    grant=draftGrant,
                )
                presentedAnchor = _anchor(
                    holder,
                    presentationRegistry,
                    presented,
                )
                ims = bytearray(presentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                verifierRgy.store.accept(
                    presentationRegistry.regk,
                    1,
                    presented,
                )

                proofedResidence = _proofed(
                    invalidResidence,
                    sedi.residenceProof,
                    presentationProof,
                    source=(holder, presentedAnchor),
                )
                proofedCore = _proofed(
                    core,
                    sedi.coreProof,
                    presentationProof,
                    source=(holder, presentedAnchor),
                )
                grant, grantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Residence SEDI with false I2I edge",
                    origin=proofedResidence,
                    artifacts=[
                        proofedCore,
                        sedi.proofedAgent,
                        sedi.proofedUnit,
                    ],
                    apply=storedApply,
                    dt=stamp,
                    ax=[True],
                    anchorers=[],
                )
                assert grant.said == draftGrant.said

                ims = bytearray(grant.raw)
                ims.extend(grantAtc)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()

                # All evidence is available, so the false edge is a permanent refusal.
                assert verifierHby.db.exns.get(keys=(grant.said,)) is None
                assert verifierHby.db.epse.get(keys=(grant.said,)) is None
                assert all(item["d"] != grant.said for item in verifierRecorder.items)


def test_residence_sedi_supporting_dag_through_ipex():
    """Present Residence through the complete Unit and Agent authority DAG."""
    # Open one independent Habery for every authority and exchange role.
    with _openSediHaberies("ipex-sedi") as (
        rootHby,
        orgHby,
        prooferHby,
        issuerHby,
        holderHby,
        verifierHby,
        root,
        org,
        proofer,
        issuer,
        holder,
        verifier,
    ):
        with _openSediRegistries(
            "ipex-sedi",
            rootHby,
            orgHby,
            issuerHby,
            holderHby,
            verifierHby,
        ) as (rootRgy, orgRgy, issuerRgy, holderRgy, verifierRgy):
            sedi = _setupSediCredentials(
                root,
                org,
                proofer,
                issuer,
                holder,
                rootRgy,
                orgRgy,
                issuerRgy,
                holderRgy,
            )
            unit = sedi.unit
            agent = sedi.agent
            core = sedi.core
            residence = sedi.residence
            holderRegistrar = sedi.holderRegistrar
            presentationRegistry = sedi.presentationRegistry

            # Set up each exchange party's independent IPEX/KRAM pipeline.
            with _openIpexProcessors(
                "ipex-sedi", holderHby, verifierHby, holderRgy, verifierRgy
            ) as (holderRecorder, verifierRecorder, holderKvy, verifierKvy):
                rootIcp = root.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                orgIcp = org.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                issuerIcp = issuer.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Both exchange parties need every authority issuer's KEL.
                for stream in (
                    rootIcp,
                    sedi.unitRipAnchor,
                    sedi.unitIssuedAnchor,
                    orgIcp,
                    sedi.agentRipAnchor,
                    sedi.agentIssuedAnchor,
                    issuerIcp,
                    sedi.coreRipAnchor,
                    sedi.coreIssuedAnchor,
                    sedi.residenceRipAnchor,
                    sedi.residenceIssuedAnchor,
                ):
                    for kvy in (holderKvy, verifierKvy):
                        ims = bytearray(stream)
                        Parser(version=Vrsn_2_0).parse(ims=ims, kvy=kvy)
                        assert ims == bytearray()

                holderIcp = holder.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Replicate Guy's complete KEL so Vic can authenticate Guy's
                # messages, verify the presentation-registry inception, and receive
                # the SMAID proofing challenge before processing later KEL anchors.
                for stream in (
                    holderIcp,
                    sedi.presentationRipAnchor,
                    sedi.challengeEvent,
                ):
                    ims = bytearray(stream)
                    Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                    assert ims == bytearray()

                verifierIcp = verifier.msgOwnEvent(
                    sn=0,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )

                # Guy needs Vic's KEL to authenticate incoming replies.
                ims = bytearray(verifierIcp)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                # Simulate observer delivery of foreign TEL evidence.
                # Give both parties every issuer-registry TEL chain.
                for store in (holderRgy.store, verifierRgy.store):
                    store.accept(sedi.unitRegistry.regk, 0, sedi.unitRip)
                    store.accept(sedi.unitRegistry.regk, 1, sedi.unitIssued)
                    store.accept(sedi.agentRegistry.regk, 0, sedi.agentRip)
                    store.accept(sedi.agentRegistry.regk, 1, sedi.agentIssued)
                    store.accept(sedi.coreRegistry.regk, 0, sedi.coreRip)
                    store.accept(sedi.coreRegistry.regk, 1, sedi.coreIssued)
                    store.accept(sedi.residenceRegistry.regk, 0, sedi.residenceRip)
                    store.accept(sedi.residenceRegistry.regk, 1, sedi.residenceIssued)

                # Feed the verifier with Guy's presentation registry inception
                verifierRgy.store.accept(
                    presentationRegistry.regk,
                    0,
                    sedi.presentationRip,
                )

                # Request Residence and every credential in its supporting DAG.
                residenceApply, residenceApplyAtc = ipexApply(
                    hab=verifier,
                    recp=holder.pre,
                    message="Please present Residence SEDI",
                    modifiers=dict(
                        dp=[
                            [
                                [ResidenceSchemaSaid, "/", [""]],
                                [CoreSchemaSaid, "/e/coreIdentity/_/", [""]],
                                [AgentSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/", [""]],
                                [UnitSchemaSaid, "/e/coreIdentity/_/e/utahAgent/_/e/orgUnit/_/", [""]],
                            ]
                        ]
                    ),
                    ax=[True],
                )

                # Send the Residence Apply message to the holder and verify it is stored
                _exchange(residenceApply, residenceApplyAtc, verifierKvy, holderKvy)
                storedResidenceApply, residenceApplyPathed = cloneMessage(
                    holderHby,
                    residenceApply.said,
                )
                assert storedResidenceApply is not None
                assert storedResidenceApply.raw == residenceApply.raw
                assert residenceApplyPathed == {}
                assert storedResidenceApply.pre == verifier.pre
                assert storedResidenceApply.ked["ri"] == holder.pre
                assert storedResidenceApply.ked["r"] == "/ipex/apply"
                assert storedResidenceApply.ilk == Ilks.xip
                assert storedResidenceApply.said == residenceApply.said
                assert storedResidenceApply.ked["q"] == residenceApply.ked["q"]
                assert storedResidenceApply.ked["a"]["ax"] == [True]

                # Build the Residence Grant message
                residenceStamp = helping.nowIso8601()

                # Start with the draft Grant which will be used for anchoring in the presentation registry
                # before the final Grant is built with the proofs
                draftResidenceGrant, _ = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Residence and supporting Core SEDI",
                    origin=residence,
                    artifacts=[core, agent, unit],
                    apply=storedResidenceApply,
                    dt=residenceStamp,
                    ax=[True],
                    anchorers=[],
                )

                # Bind that grant to the presentation registry and anchor it in the holder's KEL
                residencePresentationProof, residencePresented = (
                    holderRegistrar.present(
                        presentationRegistry,
                        grant=draftResidenceGrant,
                    )
                )
                residencePresentedAnchor = _anchor(
                    holder,
                    presentationRegistry,
                    residencePresented,
                )

                # Feed the verifier with the presentation registry event for that Grant
                ims = bytearray(residencePresentedAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=verifierKvy)
                assert ims == bytearray()
                verifierRgy.store.accept(
                    presentationRegistry.regk, 1, residencePresented
                )

                # Each rd-bearing node carries its node-local Grant binding.
                proofedResidence = _proofed(
                    residence,
                    sedi.residenceProof,  # proof of issuance from Sue's registry
                    residencePresentationProof,  # proof of presentation from Guy's registry
                    source=(
                        holder,
                        residencePresentedAnchor,
                    ),  # proof of anchoring in Guy's KEL
                )
                proofedSupportingCore = _proofed(
                    core,
                    sedi.coreProof,  # proof of issuance from Sue's registry
                    residencePresentationProof,  # proof of presentation from Guy's registry
                    source=(
                        holder,
                        residencePresentedAnchor,
                    ),  # proof of anchoring in Guy's KEL
                )

                # Now Build the final Residence Grant message with the proofs and anchors
                residenceGrant, residenceGrantAtc = ipexGrant(
                    hab=holder,
                    recp=verifier.pre,
                    message="Present Residence and supporting Core SEDI",
                    origin=proofedResidence,
                    artifacts=[
                        proofedSupportingCore,
                        sedi.proofedAgent,
                        sedi.proofedUnit,
                    ],
                    apply=storedResidenceApply,
                    dt=residenceStamp,
                    ax=[True],
                    anchorers=[],
                )

                # Assert that the final Residence Grant has the same SAID as the draft Residence Grant
                assert residenceGrant.said == draftResidenceGrant.said

                # Send the Residence Grant message to the verifier and verify it is stored
                _exchange(residenceGrant, residenceGrantAtc, holderKvy, verifierKvy)
                storedResidenceGrant, residenceGrantPathed = cloneMessage(
                    verifierHby,
                    residenceGrant.said,
                )
                assert storedResidenceGrant is not None
                assert storedResidenceGrant.raw == residenceGrant.raw
                assert residenceGrantPathed == {}
                assert storedResidenceGrant.pre == holder.pre
                assert storedResidenceGrant.ked["ri"] == verifier.pre
                assert storedResidenceGrant.ked["r"] == "/ipex/grant"
                assert storedResidenceGrant.ked["p"] == storedResidenceApply.said
                assert storedResidenceGrant.ked["x"] == storedResidenceApply.said
                assert storedResidenceGrant.ked["a"]["ax"] == [True]
                assert storedResidenceGrant.ked["a"]["o"] == [residence.said]

                # Load nested substreams for assertions
                residenceNests = loadParsedNestedSubstreams(
                    verifierHby,
                    residenceGrant.said,
                )
                assert [nest.serder.said for nest in residenceNests] == [
                    residence.said,
                    core.said,
                    agent.said,
                    unit.said,
                ]

                # Build Admit message
                residenceAdmit, residenceAdmitAtc = ipexAdmit(
                    hab=verifier,
                    message="Residence SEDI received",
                    grant=storedResidenceGrant,
                )
                residenceAdmitAnchor = verifier.msgOwnEvent(
                    sn=verifier.kever.sn,
                    framed=True,
                    gvrsn=Vrsn_2_0,
                )
                ims = bytearray(residenceAdmitAnchor)
                Parser(version=Vrsn_2_0).parse(ims=ims, kvy=holderKvy)
                assert ims == bytearray()

                # Send the Admit message to the holder and verify it is stored
                _exchange(residenceAdmit, residenceAdmitAtc, verifierKvy, holderKvy)

                # KRAM records when Vic accepted the authenticated Grant.
                xid = residenceGrant.ked["x"]
                assert (
                    verifierHby.db.kramTMSC.get(
                        keys=(holder.pre, xid, residenceGrant.said)
                    )
                    is not None
                )

            expectedMessages = [
                "Please present Residence SEDI",
                "Present Residence and supporting Core SEDI",
                "Residence SEDI received",
            ]
            assert [item["m"] for item in holderRecorder.items] == expectedMessages
            assert [item["m"] for item in verifierRecorder.items] == expectedMessages

            # Only the two exchange parties store the IPEX messages.
            assert rootHby.db.exns.get(keys=(residenceGrant.said,)) is None
            assert orgHby.db.exns.get(keys=(residenceGrant.said,)) is None
            assert (
                prooferHby.db.exns.get(keys=(residenceGrant.said,)) is None
            )  # Pat is not a party to the IPEX exchange
            assert (
                issuerHby.db.exns.get(keys=(residenceGrant.said,)) is None
            )  # Sue is not a party to the IPEX exchange
            assert holderHby.db.exns.get(keys=(residenceGrant.said,)) is not None
            assert verifierHby.db.exns.get(keys=(residenceGrant.said,)) is not None

            # The final Grant reaches the verifier after all checks pass.
            notice = next(
                item
                for item in verifierRecorder.items
                if item["d"] == residenceGrant.said
            )
            assert notice == dict(
                r="/exn/ipex/grant",
                d=residenceGrant.said,
                m="Present Residence and supporting Core SEDI",
            )

def test_gal_and_wyn_bespoke_sedi_dags_through_ipex():
    """Present the same-agent Gal and multi-agent Wyn bespoke DAGs."""
    with openHby(name="ipex-bespoke-sedi", base="test", version=Vrsn_2_0) as hby:
        root = hby.makeHab(name="roy-state-root")
        org = hby.makeHab(name="deb-sedi-program")
        proofer = hby.makeHab(name="pat-proofer")
        sue = hby.makeHab(name="sue-issuing-agent")
        stu = hby.makeHab(name="stu-issuing-agent")
        guy = hby.makeHab(name="guy-guardian")
        gal = hby.makeHab(name="gal-holder")
        wyn = hby.makeHab(name="wyn-holder")
        verifier = hby.makeHab(name="vic-verifier")

        rgy = Regery(hby=hby, name="ipex-bespoke-sedi", temp=True)
        try:
            _cacheSediSchemas(hby.db)
            registrar = Registrar(rgy=rgy)
            registries = {}
            for name, controller in (
                ("unit", root),
                ("sue-agent", org),
                ("stu-agent", org),
                ("gal-core", sue),
                ("gal-residence", sue),
                ("gal-guardian", sue),
                ("wyn-core", sue),
                ("guy-guardian", sue),
                ("wyn-age", stu),
                ("wyn-social", guy),
            ):
                registry = registrar.makeRegistry(
                    name=f"{name}-issuer-registry",
                    prefix=controller.pre,
                )
                _anchor(controller, registry, rgy.store.event(registry.regk))
                registries[name] = registry

            # Reuse the worked SEDI builder for the common Unit -> Sue Agent
            # authority chain and each holder's Core credential. Presentation
            # registry tethers are omitted here because the bespoke ACDC itself
            # is what the test presents and authenticates.
            _, unit, sueAgent, galCore, galResidence, _ = _buildSediCredentials(
                root,
                org,
                proofer,
                sue,
                gal,
                registries["unit"],
                registries["sue-agent"],
                registries["gal-core"],
                registries["gal-residence"],
                None,
                corePresentation=False,
                residencePresentation=False,
                residenceOperators=["E1E", "DI1I", "NI2I"],
            )
            _, wynUnit, wynSueAgent, wynCore, _, _ = _buildSediCredentials(
                root,
                org,
                proofer,
                sue,
                wyn,
                registries["unit"],
                registries["sue-agent"],
                registries["wyn-core"],
                registries["gal-residence"],
                None,
                corePresentation=False,
                residencePresentation=False,
            )
            assert wynUnit.said == unit.said
            assert wynSueAgent.said == sueAgent.said

            salter = Salter(raw=b"bespoke-sedi!!!!")
            nonces = [
                Noncer(raw=salter.stretch(size=16, path=f"{index:x}", temp=True)).qb64
                for index in range(32)
            ]
            rule = Mapper(
                mad=dict(d="", l="Use only for the disclosed SEDI presentation."),
                makify=True,
                saidive=True,
                kind=Kinds.json,
            ).mad
            blockSaid = Diger(ser=b"SEDI compact attribute block").qb64

            stuAgentAttributes = Mapper(
                mad=dict(
                    d="",
                    u=nonces[0],
                    i=stu.pre,
                    issuedDate="2026-09-01T00:00:00.000000+00:00",
                    role="SediIssuingAgent",
                    name=blockSaid,
                ),
                makify=True,
                saidive=True,
                kind=Kinds.json,
            ).mad
            stuAgent = acdcmap(
                israid=org.pre,
                uuid=nonces[1],
                regid=registries["stu-agent"].regk,
                schema=AgentSchemaSaid,
                attribute=stuAgentAttributes,
                edge=_edgeSection(
                    nonces[2],
                    orgUnit=dict(
                        d="",
                        u=nonces[3],
                        n=unit.said,
                        s=UnitSchemaSaid,
                        o="I2I",
                    ),
                ),
                rule=rule,
                kind=Kinds.json,
            )

            def guardianCredential(issuee, registry, nonceOffset):
                attributes = Mapper(
                    mad=dict(
                        d="",
                        u=nonces[nonceOffset],
                        i=issuee.pre,
                        role="guardian",
                        ward=wyn.pre,
                        issuedDate=blockSaid,
                    ),
                    makify=True,
                    saidive=True,
                    kind=Kinds.json,
                ).mad
                return acdcmap(
                    israid=sue.pre,
                    uuid=nonces[nonceOffset + 1],
                    regid=registry.regk,
                    schema=GuardianSchemaSaid,
                    attribute=attributes,
                    edge=_edgeSection(
                        nonces[nonceOffset + 2],
                        utahAgent=dict(
                            d="",
                            u=nonces[nonceOffset + 3],
                            n=sueAgent.said,
                            s=AgentSchemaSaid,
                            o="DI2I",
                        ),
                    ),
                    rule=rule,
                    kind=Kinds.json,
                )

            galGuardian = guardianCredential(gal, registries["gal-guardian"], 4)
            guyGuardian = guardianCredential(guy, registries["guy-guardian"], 8)

            ageAggregate = Aggor(
                ael=["", dict(d="", u=nonces[12], i=wyn.pre)],
                makify=True,
                kind=Kinds.json,
            ).ael
            wynAge = acdcagg(
                israid=stu.pre,
                uuid=nonces[13],
                regid=registries["wyn-age"].regk,
                schema=AgeSchemaSaid,
                aggregate=ageAggregate,
                edge=_edgeSection(
                    nonces[14],
                    coreIdentity=dict(
                        d="",
                        u=nonces[15],
                        n=wynCore.said,
                        s=CoreSchemaSaid,
                        o=["E1E", "NI2I"],
                    ),
                    utahAgent=dict(
                        d="",
                        u=nonces[16],
                        n=stuAgent.said,
                        s=AgentSchemaSaid,
                        o="DI2I",
                    ),
                ),
                rule=rule,
                kind=Kinds.json,
            )

            socialAttributes = Mapper(
                mad=dict(
                    d="",
                    u=nonces[17],
                    i=wyn.pre,
                    issued="2026-10-24T09:30:00.000000+00:00",
                    expires="2026-10-31T22:00:00.000000+00:00",
                    rc={"myEmptySpace": ["all"]},
                ),
                makify=True,
                saidive=True,
                kind=Kinds.json,
            ).mad
            wynSocial = acdcmap(
                israid=guy.pre,
                uuid=nonces[18],
                regid=registries["wyn-social"].regk,
                schema=SocialSchemaSaid,
                attribute=socialAttributes,
                edge=_edgeSection(
                    nonces[19],
                    guardian=dict(
                        d="",
                        u=nonces[20],
                        n=guyGuardian.said,
                        s=GuardianSchemaSaid,
                        o="I2I",
                    ),
                ),
                rule=rule,
                kind=Kinds.json,
            )

            galBespokeAttributes = Mapper(
                mad=dict(d="", u=nonces[21], i=gal.pre),
                makify=True,
                saidive=True,
                kind=Kinds.json,
            ).mad

            # Gal's bespoke ACDC
            galBespoke = acdcmap(
                israid=gal.pre,
                uuid=nonces[22],
                schema=BespokeSchemaSaid,
                attribute=galBespokeAttributes,
                edge=_edgeSection(
                    nonces[23],
                    residence=dict( # Edge pointing to Residence SEDI
                        d="",
                        u=nonces[24],
                        n=galResidence.said,
                        s=ResidenceSchemaSaid,
                        o="I2I",
                    ),
                    guardian=dict(  # Edge pointing to Guardian SEDI
                        d="",
                        u=nonces[25],
                        n=galGuardian.said,
                        s=GuardianSchemaSaid,
                        o="I2I",
                    ),
                ),
                rule=rule,
                kind=Kinds.json,
            )
            wynBespokeAttributes = Mapper(
                mad=dict(d="", u=nonces[26], i=wyn.pre),
                makify=True,
                saidive=True,
                kind=Kinds.json,
            ).mad

            # Wyn's bespoke ACDC
            wynBespoke = acdcmap(
                israid=wyn.pre,
                uuid=nonces[27],
                schema=BespokeSchemaSaid,
                attribute=wynBespokeAttributes,
                edge=_edgeSection(
                    nonces[28],
                    age=dict(   # Edge pointing to Age SEDI
                        d="",
                        u=nonces[29],
                        n=wynAge.said,
                        s=AgeSchemaSaid,
                        o="I2I",
                    ),
                    social=dict(    # Edge pointing to Social SEDI
                        d="",
                        u=nonces[30],
                        n=wynSocial.said,
                        s=SocialSchemaSaid,
                        o="I2I",
                    ),
                ),
                rule=rule,
                kind=Kinds.json,
            )

            # Registry proofs of the State authority's issuance
            proofedUnit = _issue(registrar, registries["unit"], root, unit)
            proofedSueAgent = _issue(
                registrar, registries["sue-agent"], org, sueAgent)
            proofedStuAgent = _issue(
                registrar, registries["stu-agent"], org, stuAgent)

            # Registry proofs of the Core, Residence
            proofedGalCore = _issue(
                registrar, registries["gal-core"], sue, galCore)
            proofedGalResidence = _issue(
                registrar, registries["gal-residence"], sue, galResidence)
            proofedWynCore = _issue(
                registrar, registries["wyn-core"], sue, wynCore)

            # Registry proofs of the Age, Social, and Guardian credentials
            proofedGalGuardian = _issue(
                registrar, registries["gal-guardian"], sue, galGuardian)
            proofedGuyGuardian = _issue(
                registrar, registries["guy-guardian"], sue, guyGuardian)
            proofedWynAge = _issue(
                registrar, registries["wyn-age"], stu, wynAge)
            proofedWynSocial = _issue(
                registrar, registries["wyn-social"], guy, wynSocial)

            recorder = Recorder()
            exc = Exchanger(hby=hby, handlers=[])
            loadHandlers(hby=hby, exc=exc, notifier=recorder, rgy=rgy)

            # Build Gal's Grant message with all supporting artifacts
            galArtifacts = [
                proofedGalResidence,
                proofedGalGuardian,
                proofedGalCore,
                proofedSueAgent,
                proofedUnit,
            ]
            galPlan = [
                [BespokeSchemaSaid, "/", []],
                [ResidenceSchemaSaid, "/e/residence/_/", []],
                [GuardianSchemaSaid, "/e/guardian/_/", []],
                [CoreSchemaSaid, "/e/residence/_/e/coreIdentity/_/", []],
                [AgentSchemaSaid, "/e/guardian/_/e/utahAgent/_/", []],
                [
                    UnitSchemaSaid,
                    "/e/guardian/_/e/utahAgent/_/e/orgUnit/_/",
                    [],
                ],
            ]

            # Gal's Grant message
            galGrant, galGrantAtc = ipexGrant(
                hab=gal,
                recp=verifier.pre,
                message="Present Gal's residence and guardianship SEDI",
                origin=_signed(galBespoke, gal),
                artifacts=galArtifacts,
                modifiers=dict(dp=[galPlan]),
            )
            ims = bytearray(galGrant.raw + galGrantAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            storedGalGrant, _ = cloneMessage(hby, galGrant.said)
            assert storedGalGrant is not None
            assert hby.db.epse.get(keys=(galGrant.said,)) is None

            galAdmit, galAdmitAtc = ipexAdmit(
                hab=verifier,
                message=f"Accepted: Present Gal's residence and guardianship SEDI",
                grant=storedGalGrant,
            )
            ims = bytearray(galAdmit.raw + galAdmitAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(galAdmit.said,)) is not None

            # Build Wyn's Grant message with all supporting artifacts
            wynArtifacts = [
                proofedWynAge,
                proofedWynSocial,
                proofedWynCore,
                proofedStuAgent,
                proofedGuyGuardian,
                proofedSueAgent,
                proofedUnit,
            ]
            wynPlan = [
                [BespokeSchemaSaid, "/", []],
                [AgeSchemaSaid, "/e/age/_/", []],
                [SocialSchemaSaid, "/e/social/_/", []],
                [CoreSchemaSaid, "/e/age/_/e/coreIdentity/_/", []],
                [AgentSchemaSaid, "/e/age/_/e/utahAgent/_/", []],
                [GuardianSchemaSaid, "/e/social/_/e/guardian/_/", []],
                [
                    AgentSchemaSaid,
                    "/e/age/_/e/coreIdentity/_/e/utahAgent/_/",
                    [],
                ],
                [
                    UnitSchemaSaid,
                    "/e/age/_/e/utahAgent/_/e/orgUnit/_/",
                    [],
                ],
            ]

            # Wyn's Grant message
            wynGrant, wynGrantAtc = ipexGrant(
                hab=wyn,
                recp=verifier.pre,
                message="Present Wyn's age and social-media authorization SEDI",
                origin=_signed(wynBespoke, wyn),
                artifacts=wynArtifacts,
                modifiers=dict(dp=[wynPlan]),
            )
            ims = bytearray(wynGrant.raw + wynGrantAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            storedWynGrant, _ = cloneMessage(hby, wynGrant.said)
            assert storedWynGrant is not None
            assert hby.db.epse.get(keys=(wynGrant.said,)) is None

            wynAdmit, wynAdmitAtc = ipexAdmit(
                hab=verifier,
                message=f"Accepted: Present Wyn's age and social-media authorization SEDI",
                grant=storedWynGrant,
            )
            ims = bytearray(wynAdmit.raw + wynAdmitAtc)
            Parser(version=Vrsn_2_0).parse(ims=ims, framed=False, exc=exc)
            assert ims == bytearray()
            assert hby.db.exns.get(keys=(wynAdmit.said,)) is not None

            assert [
                nest.serder.said
                for nest in loadParsedNestedSubstreams(hby, galGrant.said)
            ] == [
                galBespoke.said,
                galResidence.said,
                galGuardian.said,
                galCore.said,
                sueAgent.said,
                unit.said,
            ]
            assert [
                nest.serder.said
                for nest in loadParsedNestedSubstreams(hby, wynGrant.said)
            ] == [
                wynBespoke.said,
                wynAge.said,
                wynSocial.said,
                wynCore.said,
                stuAgent.said,
                guyGuardian.said,
                sueAgent.said,
                unit.said,
            ]
            notified = {item["d"] for item in recorder.items}
            assert {galGrant.said, wynGrant.said}.issubset(notified)
        finally:
            rgy.close()


def _dhke(issuer, issuerAux, holder, holderAux, grant, rip,
          issuerSeed, holderSeed):
    """Exchange DHKE messages and derive matching issuer and holder salts."""

    # Create the two key pairs for the DHKE
    issuerPublic, issuerPrivate = pysodium.crypto_box_seed_keypair(issuerSeed)
    holderPublic, holderPrivate = pysodium.crypto_box_seed_keypair(holderSeed)

    # Issuer sends the Query with its public key pair
    request, atc = dhkeQuery(
        issuer, grant, {rip.said: Encrypter(raw=issuerPublic)})
    holderAux.hby.psr.parseOneBare(ims=bytearray(request.raw) + atc,
                                   framed=False)
    xid = grant.ked.get("x") or grant.said
    query, _ = holderAux.requests[(xid, "/ipex/dhke")]

    # Holder replies with its public key pair
    response, atc = dhkeReply(
        holder, grant, query, {rip.said: Encrypter(raw=holderPublic)})
    issuerAux.hby.psr.parseOneBare(ims=bytearray(response.raw) + atc,
                                   framed=False)
    reply, _ = issuerAux.replies[(xid, "/ipex/dhke")]

    # Create the two salts
    issuerSalt = Salter(raw=pysodium.crypto_box_beforenm(
        Encrypter(qb64=reply.ked["a"]["pk"][rip.said]).raw,
        issuerPrivate)[:16]).qb64
    holderSalt = Salter(raw=pysodium.crypto_box_beforenm(
        Encrypter(qb64=query.ked["q"]["pk"][rip.said]).raw,
        holderPrivate)[:16]).qb64

    assert issuerSalt == holderSalt
    return issuerSalt, holderSalt


def test_bulk_registry_salt_derivation():
    """Pin the SEDI registry-salt path and separate registries at the same sn."""
    bulkSalt = Salter(raw=b"bulkissuancesalt").qb64
    regid = "EDeRpzFV5mHB2Vlk5JYgftT7sJq3QbgkN-8JlTegDyLn"
    path = f"BulkRegistrySalt.{1:x}.{regid}"
    first = Noncer(raw=Salter(qb64=bulkSalt).stretch(
        size=16, path=path, slow=False)).qb64

    otherRegid = Diger(ser=b"another registry").qb64
    otherPath = f"BulkRegistrySalt.{1:x}.{otherRegid}"
    second = Noncer(raw=Salter(qb64=bulkSalt).stretch(
        size=16, path=otherPath, slow=False)).qb64

    assert first == "0AC4isRyrstkKn-ctSbtU0bG"
    assert first != second
    assert Blinder.makeUE(salt=first, sn=1, slow=False) != Blinder.makeUE(
        salt=second, sn=1, slow=False)
    assert Blinder.makeUE(salt=first, sn=1, slow=False) != Blinder.makeUE(
        salt=first, sn=2, slow=False)


def test_ipex_aux_bulk_two_holders_present_updated_credentials():
    """Two holders with primary SEDI credential authorize indexed copies, then present updated SEDI."""
    with (openHby(name="issuer", version=Vrsn_2_0) as issuerHby,
          openHby(name="holder-one", version=Vrsn_2_0) as firstHby,
          openHby(name="holder-two", version=Vrsn_2_0) as secondHby,
          openHby(name="verifier", version=Vrsn_2_0) as verifierHby):

        # 1 Root of Trust, 1 Organizational Unit,
        # 1 Issuer, 2 Holders each with 2 AIDs, 1 Verifier
        root = issuerHby.makeHab(name="state-root")
        org = issuerHby.makeHab(name="state-unit")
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
            registrar = Registrar(issuerRgy)

            # Have the Holders, Verifier and Issuer ingest the SEDI schemas first
            for hby in (issuerHby, firstHby, secondHby, verifierHby):
                for said, schema in ((UnitSchemaSaid, UnitSchema),
                                     (AgentSchemaSaid, AgentSchema),
                                     (CoreSchemaSaid, CoreSchema),
                                     (BulkIssueAuthSchemaSaid, BulkIssueAuthSchema)):
                    hby.db.schema.pin(said, Schemer(sed=dict(schema)))

            # Create ROT's registry for the unit's credential and anchor its inception in its KEL
            unitReg = registrar.makeRegistry("sedi-unit", root.pre)
            unitRip = issuerRgy.store.event(unitReg.regk)
            _anchor(root, unitReg, unitRip)

            # State Root authorizes a unit, that unit authorizes the state agent.
            unitAttribute = Mapper(
                mad=dict(d="", u=Noncer().qb64, i=org.pre,
                         issuedDate="2026-09-01T00:00:00.000000+00:00",
                         unit="SediProgramOffice"),
                makify=True, saidive=True, kind=Kinds.json).mad

            rule = Mapper(mad=dict(d="", l="Use only for identity verification."),
                          makify=True, saidive=True, kind=Kinds.json).mad
            unit = acdcmap(israid=root.pre, uuid=Noncer().qb64,
                           regid=unitReg.regk, schema=UnitSchemaSaid,
                           attribute=unitAttribute, rule=rule, kind=Kinds.json)

            # Issue that credential to the Org and anchor in the ROT KEL
            unitProof, unitIssued = registrar.issue(unitReg, unit)
            _anchor(root, unitReg, unitIssued)

            # State agent creates a registry for the citizens SEDI credential
            agentReg = registrar.makeRegistry("sedi-agent", org.pre)
            agentRip = issuerRgy.store.event(agentReg.regk)
            _anchor(org, agentReg, agentRip)

            agentAttribute = Compactor(
                mad=dict(d="", u=Noncer().qb64, i=issuer.pre,
                         issuedDate="2026-09-01T00:00:00.000000+00:00",
                         role="SediIssuingAgent",
                         name=dict(d="", u=Noncer().qb64, value="State Agent")),
                makify=True, compactify=True, saidive=True,
                kind=Kinds.json).partials[(".name",)].mad

            # Create the Edge pointing to the Org
            agentEdge = Compactor(
                mad=dict(d="", u=Noncer().qb64,
                         orgUnit=dict(d="", u=Noncer().qb64, n=unit.said,
                                      s=UnitSchemaSaid, o="I2I")),
                makify=True, compactify=True, saidive=True,
                kind=Kinds.json).partials[(".orgUnit",)].mad

            agent = acdcmap(israid=org.pre, uuid=Noncer().qb64,
                            regid=agentReg.regk, schema=AgentSchemaSaid,
                            attribute=agentAttribute, edge=agentEdge,
                            rule=rule, kind=Kinds.json)

            # Issue the credential and anchor it in the Org's KEL
            agentProof, agentIssued = registrar.issue(agentReg, agent)
            _anchor(org, agentReg, agentIssued)

            # Create a registry for Holder 1 and anchor it in the issuer's KEL
            firstCoreReg = registrar.makeRegistry("first-primary", issuer.pre)
            firstCoreRip = issuerRgy.store.event(firstCoreReg.regk)
            _anchor(issuer, firstCoreReg, firstCoreRip)

            # Create a registry for Holder 2
            secondCoreReg = registrar.makeRegistry("second-primary", issuer.pre)
            secondCoreRip = issuerRgy.store.event(secondCoreReg.regk)
            _anchor(issuer, secondCoreReg, secondCoreRip)

            # Build primary credentials before issuance so each holder can agree on its salt.
            firstCore = _coreSedi(issuer.pre, firstCoreReg.regk, firstA.pre,
                                  agent.said, primary=True, givenName="First")

            secondCore = _coreSedi(issuer.pre, secondCoreReg.regk, secondA.pre,
                                   agent.said, primary=True, givenName="Second")

            # Give each IPEX verifier the authority KEL and relevant direct TEL.
            for hby, rgy in ((firstHby, firstRgy),
                             (secondHby, secondRgy),
                             (verifierHby, verifierRgy)):
                hby.psr.parse(ims=bytearray(root.replay())) # Root's KEL
                hby.psr.parse(ims=bytearray(org.replay()))  # Org's KEL
                hby.psr.parse(ims=bytearray(issuer.replay()))   # Issuer's KEL

                rgy.store.accept(unitRip.said, 0, unitRip)  # Root's registry
                rgy.store.accept(unitRip.said, 1, unitIssued) # Org's credential
                rgy.store.accept(agentRip.said, 0, agentRip) # Org's registry
                rgy.store.accept(agentRip.said, 1, agentIssued) # Issuer's credential

            # Both holders ingest the rip and issuance events of their credential registries
            firstRgy.store.accept(firstCoreRip.said, 0, firstCoreRip)
            secondRgy.store.accept(secondCoreRip.said, 0, secondCoreRip)

            # The issuer knows both holders' AIDs before sending primary grants.
            issuerHby.psr.parse(ims=bytearray(firstA.replay()))
            issuerHby.psr.parse(ims=bytearray(firstB.replay()))
            issuerHby.psr.parse(ims=bytearray(secondA.replay()))
            issuerHby.psr.parse(ims=bytearray(secondB.replay()))

            # Load Exchanger and Handlers for the Issuer, Holders and Verifier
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

            sediPlan = [[CoreSchemaSaid, "/", [""]],
                        [AgentSchemaSaid, "/e/utahAgent/_/", [""]],
                        [UnitSchemaSaid, "/e/utahAgent/_/e/orgUnit/_/", [""]]]
            authority = [_proofed(agent, agentProof), _proofed(unit, unitProof)]

            # Issuer issues the primary SEDI credential to Holder 1
            firstPrimaryGrant, atc = ipexGrant(
                hab=issuer, recp=firstA.pre, message="Issue primary Core SEDI",
                origin=firstCore, artifacts=authority,
                modifiers=dict(dp=[sediPlan]), ax=[True])

            firstHby.psr.parse(ims=bytearray(issuer.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(firstPrimaryGrant.raw) + atc, framed=False, exc=issuerExc)
            firstHby.psr.parseOneBare(ims=bytearray(firstPrimaryGrant.raw) + atc, framed=False, exc=firstExc)

            # Assert retention for DHKE
            assert firstPrimaryGrant.said in issuerAux.grants
            assert firstPrimaryGrant.said in firstAux.grants

            # Do the Diffie-Hellman Key Exchange between Issuer and Holder 1
            firstCoreIssuerSalt, firstCoreHolderSalt = _dhke(
                issuer, issuerAux, firstA, firstAux, firstPrimaryGrant,
                firstCoreRip, bytes([1]) * 32, bytes([2]) * 32)

            # Holder 1's primary SEDI Core credential gets issued
            firstCoreProof, firstCoreIssued = registrar.issue(firstCoreReg, firstCore, salt=firstCoreIssuerSalt)
            _anchor(issuer, firstCoreReg, firstCoreIssued)

            firstHby.psr.parse(ims=bytearray(issuer.replay()))
            firstRgy.store.accept(firstCoreRip.said, 1, firstCoreIssued)
            firstCoreHolderEvent = firstRgy.store.headEvent(firstCoreRip.said)

            # Holder 1 checks the state of the credential using the shared salt
            # before sending the Admit
            firstCoreHolderProof = Blinder.unblind(
                said=firstCoreHolderEvent.sad["b"], salt=firstCoreHolderSalt,
                sn=firstCoreHolderEvent.sn, acdc=firstCore.said, states=["issued", "revoked"])

            # Retry the Grant with the registry proof
            issuerAux.retryGrant(firstPrimaryGrant, blinders=[firstCoreProof])
            firstAux.retryGrant(firstPrimaryGrant, blinders=[firstCoreHolderProof])

            # Assert Authority chain
            assert firstHby.db.exrs.get(keys=(firstPrimaryGrant.said, firstCore.said)).state == "issued"
            assert firstHby.db.exrs.get(keys=(firstPrimaryGrant.said, agent.said)).state == "issued"
            assert firstHby.db.exrs.get(keys=(firstPrimaryGrant.said, unit.said)).state == "issued"

            # Holder 1A replies with the Admit
            firstPrimaryAdmit, atc = ipexAdmit(
                hab=firstA, message="Accept primary Core SEDI",
                grant=firstPrimaryGrant, blinders=[firstCoreHolderProof])

            issuerHby.psr.parse(ims=bytearray(firstA.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(firstPrimaryAdmit.raw) + atc, framed=False, exc=issuerExc)
            assert issuerHby.db.exns.get(keys=(firstPrimaryAdmit.said,)) is not None

            # Holder 2A completes its primary SEDI credential issuance
            secondPrimaryGrant, atc = ipexGrant(
                hab=issuer, recp=secondA.pre, message="Issue primary Core SEDI",
                origin=secondCore, artifacts=authority,
                modifiers=dict(dp=[sediPlan]), ax=[True])

            secondHby.psr.parse(ims=bytearray(issuer.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(secondPrimaryGrant.raw) + atc, framed=False, exc=issuerExc)
            secondHby.psr.parseOneBare(ims=bytearray(secondPrimaryGrant.raw) + atc, framed=False, exc=secondExc)

            assert secondPrimaryGrant.said in issuerAux.grants
            assert secondPrimaryGrant.said in secondAux.grants

            # Do the Diffie-Hellman Key Exchange with Issuer and Holder 2
            secondCoreIssuerSalt, secondCoreHolderSalt = _dhke(
                issuer, issuerAux, secondA, secondAux, secondPrimaryGrant,
                secondCoreRip, bytes([3]) * 32, bytes([4]) * 32)

            # Issue Holder 2's primary CORE SEDI credential
            secondCoreProof, secondCoreIssued = registrar.issue(secondCoreReg, secondCore, salt=secondCoreIssuerSalt)
            _anchor(issuer, secondCoreReg, secondCoreIssued)

            secondHby.psr.parse(ims=bytearray(issuer.replay()))
            secondRgy.store.accept(secondCoreRip.said, 1, secondCoreIssued)
            secondCoreHolderEvent = secondRgy.store.headEvent(secondCoreRip.said)

            # Holder 2 checks the state of the acdc before sending the Admit
            secondCoreHolderProof = Blinder.unblind(
                said=secondCoreHolderEvent.sad["b"], salt=secondCoreHolderSalt,
                sn=secondCoreHolderEvent.sn, acdc=secondCore.said, states=["issued", "revoked"])

            assert secondCoreHolderProof.crew == secondCoreProof.crew

            issuerAux.retryGrant(secondPrimaryGrant, blinders=[secondCoreProof])
            secondAux.retryGrant(secondPrimaryGrant, blinders=[secondCoreHolderProof])

            # Assert chain of authority
            assert secondHby.db.exrs.get(keys=(secondPrimaryGrant.said, secondCore.said)).state == "issued"
            assert secondHby.db.exrs.get(keys=(secondPrimaryGrant.said, agent.said)).state == "issued"
            assert secondHby.db.exrs.get(keys=(secondPrimaryGrant.said, unit.said)).state == "issued"

            # Holder 2A replies with the Admit
            secondPrimaryAdmit, atc = ipexAdmit(
                hab=secondA, message="Accept primary Core SEDI",
                grant=secondPrimaryGrant, blinders=[secondCoreHolderProof])

            issuerHby.psr.parse(ims=bytearray(secondA.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(secondPrimaryAdmit.raw) + atc, framed=False, exc=issuerExc)
            assert issuerHby.db.exns.get(keys=(secondPrimaryAdmit.said,)) is not None

            # The State and citizens create the presentation registries named in the authorization.
            statePresentation = registrar.makeRegistry("state-presentation", issuer.pre)
            statePresentationRip = issuerRgy.store.event(statePresentation.regk)
            _anchor(issuer, statePresentation, statePresentationRip)

            # Holder 1 uses their primary AID to authorize
            # the State to issue a copy to their secondary AID
            firstAuthRegistrar = Registrar(firstRgy)
            firstPresentation = firstAuthRegistrar.makeRegistry("first-presentation", firstA.pre)
            firstPresentationRip = firstRgy.store.event(firstPresentation.regk)
            _anchor(firstA, firstPresentation, firstPresentationRip)

            firstAuthReg = firstAuthRegistrar.makeRegistry("first-bulk-auth", firstA.pre)
            firstAuthRip = firstRgy.store.event(firstAuthReg.regk)
            _anchor(firstA, firstAuthReg, firstAuthRip)

            # Build the Bulk authorization, issue it and anchor in the Holder KEL
            firstAuthAttributes = Mapper(
                mad=dict(d="", u=Noncer().qb64, i=issuer.pre,
                         rd=statePresentation.regk, # Issuee's presentation registry
                         index="0", # 1st AID so index 0
                         aids=[firstB.pre], # Secondary AID that will receive the bulk issued copy
                         prds=[firstPresentation.regk], # Optional citizen's presentation registry
                         issued="2026-09-01T00:00:00.000000+00:00",
                         expires="2028-09-01T00:00:00.000000+00:00"),
                makify=True, saidive=True, kind=Kinds.json).mad

            # Edge Section points to Holder 1's primary CORE SEDI credential
            firstAuthEdge = _edgeSection(
                Noncer().qb64,
                primary=dict(d="", u=Noncer().qb64, n=firstCore.said,   # Holder 1 Primary Core Sedi
                             s=CoreSchemaSaid, o="I2I"))

            authRule = Mapper(
                mad=dict(d="", l="Authorize the named SEDI copies."),
                makify=True, saidive=True, kind=Kinds.json).mad

            firstAuth = acdcmap(
                israid=firstA.pre, uuid=Noncer().qb64,
                regid=firstAuthReg.regk, schema=BulkIssueAuthSchemaSaid,
                attribute=firstAuthAttributes, edge=firstAuthEdge,
                rule=authRule, kind=Kinds.json)

            # Validate the bulk auth acdc, issue it in the registry and anchor that reg event in the Holder 1 KEL
            SchemaValidator(BulkIssueAuthSchema).validate(firstAuth.sad)
            firstAuthProof, firstAuthIssued = firstAuthRegistrar.issue(firstAuthReg, firstAuth)
            _anchor(firstA, firstAuthReg, firstAuthIssued)

            # The State receives the primary AID's KEL and authorization TEL.
            issuerHby.psr.parse(ims=bytearray(firstA.replay()))
            issuerRgy.store.accept(firstPresentation.regk, 0, firstPresentationRip)
            issuerRgy.store.accept(firstAuthRip.said, 0, firstAuthRip)
            issuerRgy.store.accept(firstAuthRip.said, 1, firstAuthIssued)

            authPlan = [[BulkIssueAuthSchemaSaid, "/", [""]],
                        [CoreSchemaSaid, "/e/primary/_/", [""]],
                        [AgentSchemaSaid, "/e/primary/_/e/utahAgent/_/", [""]],
                        [UnitSchemaSaid, "/e/primary/_/e/utahAgent/_/e/orgUnit/_/", [""]]]

            # Holder 1 presents its Bulk authorization to the Issuer
            firstAuthGrant, atc = ipexGrant(
                hab=firstA, recp=issuer.pre, message="Authorize bulk SEDI copy",
                origin=_proofed(firstAuth, firstAuthProof),
                artifacts=[_proofed(firstCore, firstCoreHolderProof), *authority],
                modifiers=dict(dp=[authPlan]))

            firstHby.psr.parseOneBare(ims=bytearray(firstAuthGrant.raw) + atc, framed=False, exc=firstExc)
            issuerHby.psr.parseOneBare(ims=bytearray(firstAuthGrant.raw) + atc, framed=False, exc=issuerExc)

            # Assert the Holder 1's primary AID is the presentor
            assert firstAuthGrant.pre == firstAuth.israid == firstA.pre

            # The authorization names Holder 1's secondary AID, state registry
            # and citizen's presentation registry
            assert firstAuth.sad["a"]["aids"] == [firstB.pre]
            assert firstAuth.sad["a"]["rd"] == statePresentation.regk
            assert firstAuth.sad["a"]["prds"] == [firstPresentation.regk]

            # Exchange the bulk-copy salt during the authorization Grant.
            firstBulkHolderSalt, firstBulkIssuerSalt = _dhke(
                firstA, firstAux, issuer, issuerAux, firstAuthGrant,
                firstAuthRip, bytes([9]) * 32, bytes([10]) * 32)

            assert firstBulkIssuerSalt != firstCoreIssuerSalt

            # The State admits the holder-issued authorization.
            firstAuthAdmit, atc = ipexAdmit(
                hab=issuer, message="Accept bulk issuance authorization",
                grant=firstAuthGrant)

            issuerHby.psr.parseOneBare(ims=bytearray(firstAuthAdmit.raw) + atc, framed=False, exc=issuerExc)
            firstHby.psr.parseOneBare(ims=bytearray(firstAuthAdmit.raw) + atc, framed=False, exc=firstExc)

            assert firstAuthAdmit.ked["p"] == firstAuthGrant.said
            assert issuerHby.db.exns.get(keys=(firstAuthAdmit.said,)) is not None

            # Holder 2 separately authorizes its own secondary AID
            secondAuthRegistrar = Registrar(secondRgy)
            secondPresentation = secondAuthRegistrar.makeRegistry("second-presentation", secondA.pre)
            secondPresentationRip = secondRgy.store.event(secondPresentation.regk)
            _anchor(secondA, secondPresentation, secondPresentationRip)

            secondAuthReg = secondAuthRegistrar.makeRegistry("second-bulk-auth", secondA.pre)
            secondAuthRip = secondRgy.store.event(secondAuthReg.regk)
            _anchor(secondA, secondAuthReg, secondAuthRip)

            # Build Holder 2's authorization from its own primary SEDI and AID list.
            secondAuthAttributes = Mapper(
                mad=dict(d="", u=Noncer().qb64, i=issuer.pre,
                         rd=statePresentation.regk,
                         index="a",    # Note here that we set index = "a" to test hexadecimal string
                         aids=[secondB.pre],
                         prds=[secondPresentation.regk],
                         issued="2026-09-01T00:00:00.000000+00:00",
                         expires="2028-09-01T00:00:00.000000+00:00"),
                makify=True, saidive=True, kind=Kinds.json).mad

            secondAuthEdge = _edgeSection(
                Noncer().qb64,
                primary=dict(d="", u=Noncer().qb64, n=secondCore.said,
                             s=CoreSchemaSaid, o="I2I"))

            secondAuth = acdcmap(
                israid=secondA.pre, uuid=Noncer().qb64,
                regid=secondAuthReg.regk, schema=BulkIssueAuthSchemaSaid,
                attribute=secondAuthAttributes, edge=secondAuthEdge,
                rule=authRule, kind=Kinds.json)

            SchemaValidator(BulkIssueAuthSchema).validate(secondAuth.sad)
            secondAuthProof, secondAuthIssued = secondAuthRegistrar.issue(secondAuthReg, secondAuth)
            _anchor(secondA, secondAuthReg, secondAuthIssued)

            issuerHby.psr.parse(ims=bytearray(secondA.replay()))
            issuerRgy.store.accept(secondPresentation.regk, 0, secondPresentationRip)
            issuerRgy.store.accept(secondAuthRip.said, 0, secondAuthRip)
            issuerRgy.store.accept(secondAuthRip.said, 1, secondAuthIssued)

            # Holder 2 presents its authorization to the Issuer
            secondAuthGrant, atc = ipexGrant(
                hab=secondA, recp=issuer.pre, message="Authorize bulk SEDI copy",
                origin=_proofed(secondAuth, secondAuthProof),
                artifacts=[_proofed(secondCore, secondCoreHolderProof), *authority],
                modifiers=dict(dp=[authPlan]))

            secondHby.psr.parseOneBare(ims=bytearray(secondAuthGrant.raw) + atc, framed=False, exc=secondExc)
            issuerHby.psr.parseOneBare(ims=bytearray(secondAuthGrant.raw) + atc, framed=False, exc=issuerExc)

            assert secondAuthGrant.pre == secondAuth.israid == secondA.pre
            assert secondAuth.sad["a"]["aids"] == [secondB.pre]
            assert secondAuth.sad["a"]["rd"] == statePresentation.regk
            assert secondAuth.sad["a"]["prds"] == [secondPresentation.regk]

            # Holder 2 exchanges its own bulk-copy salt.
            secondBulkHolderSalt, secondBulkIssuerSalt = _dhke(
                secondA, secondAux, issuer, issuerAux, secondAuthGrant,
                secondAuthRip, bytes([11]) * 32, bytes([12]) * 32)
         
            assert secondBulkIssuerSalt != secondCoreIssuerSalt

            # Issuer sends the Admit of the bulk authorization
            secondAuthAdmit, atc = ipexAdmit(
                hab=issuer, message="Accept bulk issuance authorization",
                grant=secondAuthGrant)

            issuerHby.psr.parseOneBare(ims=bytearray(secondAuthAdmit.raw) + atc, framed=False, exc=issuerExc)
            secondHby.psr.parseOneBare(ims=bytearray(secondAuthAdmit.raw) + atc, framed=False, exc=secondExc)

            assert secondAuthAdmit.ked["p"] == secondAuthGrant.said
            assert issuerHby.db.exns.get(keys=(secondAuthAdmit.said,)) is not None

            # Each authorized secondary AID applies for its own SEDI copy.
            firstApply, atc = ipexApply(
                hab=firstB, recp=issuer.pre, message="Apply for secondary SEDI",
                modifiers=dict(dp=[sediPlan]), ax=[True])
            
            issuerHby.psr.parse(ims=bytearray(firstB.replay()))
            firstHby.psr.parseOneBare(ims=bytearray(firstApply.raw) + atc, framed=False, exc=firstExc)
            issuerHby.psr.parseOneBare(ims=bytearray(firstApply.raw) + atc, framed=False, exc=issuerExc)

            secondApply, atc = ipexApply(
                hab=secondB, recp=issuer.pre, message="Apply for secondary SEDI",
                modifiers=dict(dp=[sediPlan]), ax=[True])
            issuerHby.psr.parse(ims=bytearray(secondB.replay()))

            secondHby.psr.parseOneBare(ims=bytearray(secondApply.raw) + atc, framed=False, exc=secondExc)
            issuerHby.psr.parseOneBare(ims=bytearray(secondApply.raw) + atc, framed=False, exc=issuerExc)

            # The Issuer creates the master registry and anchor its rip
            master = registrar.makeRegistry("master", issuer.pre)
            _anchor(issuer, master, issuerRgy.store.event(master.regk))

            # Create the registry for Holder 1's secondary AID (Holder 1B)
            firstBReg = registrar.makeRegistry("first-secondary", issuer.pre)
            firstBRip = issuerRgy.store.event(firstBReg.regk)

            # Create the registry for Holder 2B
            secondBReg = registrar.makeRegistry("second-secondary", issuer.pre)
            secondBRip = issuerRgy.store.event(secondBReg.regk)

            # Create the SIT tree using the registry inceptions, anchor it in the issuer KEL
            creation = registrar.stageBulk(master, [firstBRip, secondBRip])
            issuer.interact(data=[creation.seal])
            registrar.finalizeBulk(creation)

            firstHby.psr.parse(ims=bytearray(issuer.replay()))
            secondHby.psr.parse(ims=bytearray(issuer.replay()))

            # The State reads the admitted authorization before offering a copy.
            authorized = loadParsedNestedSubstreams(issuerHby, firstAuthGrant.said)[0].serder
            assert authorized.said == firstAuth.said
            assert authorized.israid == firstCore.iseaid == firstA.pre
            assert authorized.iseaid == issuer.pre
            assert authorized.sad["e"]["primary"]["n"] == firstCore.said
            assert authorized.sad["e"]["primary"]["s"] == CoreSchemaSaid
            assert authorized.sad["e"]["primary"]["o"] == "I2I"

            # Retrieve the attribute section from the authorization ACDC
            firstAttributes = authorized.sad["a"]

            # Holder 1 request 1 bulk issued copy
            assert len(firstAttributes["aids"]) == len(firstAttributes["prds"]) == 1

            # Retrieve that AID
            firstSecondaryAid = firstAttributes["aids"][0]
            assert issuerHby.db.exns.get(keys=(firstApply.said,)).pre == firstSecondaryAid

            firstCopyIndex = (int(firstAttributes["index"], 16)
                              + firstAttributes["aids"].index(firstSecondaryAid))
            assert firstCopyIndex == 0

            # The copy index and registry SAID isolate this registry's BAB salt.
            firstIssuerPath = f"BulkRegistrySalt.{firstCopyIndex:x}.{firstBReg.regk}"
            
            firstIssuerSalt = Noncer(raw=Salter(qb64=firstBulkIssuerSalt).stretch(
                size=16, path=firstIssuerPath, slow=False)).qb64
            
            assert firstIssuerSalt != firstBulkIssuerSalt

            # The Issuer clear the primary SEDI into a template. We assume it gets issued
            # to the Holder
            firstIssuerTemplate = _coreSediTemplate(firstCore)

            assert firstIssuerTemplate["u"] == ""
            assert firstIssuerTemplate["a"]["givenName"]["d"] == ""
            assert firstIssuerTemplate["a"]["givenName"]["u"] == ""

            # Both can generate the copy from the template, salt, index, AID, and registry.
            firstBCdc = _coreSedi(
                issuer.pre, firstBReg.regk, firstSecondaryAid, agent.said,
                primary=False, template=firstIssuerTemplate,
                salt=firstBulkIssuerSalt, index=firstCopyIndex)

            # The bulk salt determines each copy UUID by its derivation path.
            assert firstBCdc.sad["u"] == Noncer(raw=Salter(
                qb64=firstBulkIssuerSalt).stretch(
                    size=16, path=f"{firstCopyIndex:x}", slow=False)).qb64

            assert firstBCdc.sad["a"]["u"] == Noncer(raw=Salter(
                qb64=firstBulkIssuerSalt).stretch(
                    size=16, path=f"{firstCopyIndex:x}/0", slow=False)).qb64

            assert firstBCdc.sad["a"]["givenName"]["u"] == Noncer(raw=Salter(
                qb64=firstBulkIssuerSalt).stretch(
                    size=16, path=f"{firstCopyIndex:x}/0/0", slow=False)).qb64

            assert firstBCdc.sad["e"]["u"] == Noncer(raw=Salter(
                qb64=firstBulkIssuerSalt).stretch(
                    size=16, path=f"{firstCopyIndex:x}/1", slow=False)).qb64

            identityFields = ("givenName", "middleName", "familyName",
                              "nameSuffix", "birthDate", "facialImageProof",
                              "legalPresenceStatus", "issuedDate", "expirationDate")

            # Issuer offers the full copy and authority ACDCs before Holder 1 agrees
            firstOffer, atc = ipexOffer(
                hab=issuer, message="Offer secondary SEDI",
                origin=firstBCdc, artifacts=[agent, unit],
                apply=firstApply, ax=[True])

            issuerHby.psr.parseOneBare(ims=bytearray(firstOffer.raw) + atc, framed=False, exc=issuerExc)
            firstHby.psr.parseOneBare(ims=bytearray(firstOffer.raw) + atc, framed=False, exc=firstExc)

            assert firstHby.db.exns.get(keys=(firstOffer.said,)) is not None
            assert firstOffer.ked["p"] == firstApply.said

            # Holder can verify the offer and make sure the copy matches
            firstOffered = loadParsedNestedSubstreams(firstHby, firstOffer.said)
            firstOfferedCopy = firstOffered[0].serder

            # The holder learns the State's registry SAID from the Offer.
            firstHolderPath = f"BulkRegistrySalt.{firstCopyIndex:x}.{firstOfferedCopy.regid}"
          
            firstHolderSalt = Noncer(raw=Salter(qb64=firstBulkHolderSalt).stretch(
                size=16, path=firstHolderPath, slow=False)).qb64
         
            assert firstHolderSalt == firstIssuerSalt
          
            firstHolderCopy = _coreSedi(
                issuer.pre, firstOfferedCopy.regid, firstB.pre, agent.said,
                primary=False, template=firstIssuerTemplate,
                salt=firstBulkHolderSalt, index=firstCopyIndex)
            assert firstHolderCopy.raw == firstOfferedCopy.raw == firstBCdc.raw

            assert firstOfferedCopy.iseaid == firstB.pre  # Secondary AID
            assert firstOfferedCopy.sad["a"]["primary"] is False
            assert tuple(firstOfferedCopy.sad["a"][field]["value"]
                         for field in identityFields) == tuple(
                firstCore.sad["a"][field]["value"] for field in identityFields)

            # Holder 1's secondary AID sends the Agree
            firstAgree, atc = ipexAgree(hab=firstB, message="Agree to secondary SEDI", offer=firstOffer)

            firstHby.psr.parseOneBare(ims=bytearray(firstAgree.raw) + atc, framed=False, exc=firstExc)
            issuerHby.psr.parse(ims=bytearray(firstB.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(firstAgree.raw) + atc, framed=False, exc=issuerExc)

            # The State separately checks Holder 2's authorization
            authorized = loadParsedNestedSubstreams(issuerHby, secondAuthGrant.said)[0].serder
            assert authorized.said == secondAuth.said
            assert authorized.israid == secondCore.iseaid == secondA.pre
            assert authorized.iseaid == issuer.pre
            assert authorized.sad["e"]["primary"]["n"] == secondCore.said
            assert authorized.sad["e"]["primary"]["s"] == CoreSchemaSaid
            assert authorized.sad["e"]["primary"]["o"] == "I2I"

            secondAttributes = authorized.sad["a"]
            assert len(secondAttributes["aids"]) == len(secondAttributes["prds"]) == 1

            secondSecondaryAid = secondAttributes["aids"][0]
            assert issuerHby.db.exns.get(keys=(secondApply.said,)).pre == secondSecondaryAid

            secondCopyIndex = (int(secondAttributes["index"], 16)
                               + secondAttributes["aids"].index(secondSecondaryAid))

            # Copy index is 10 because of index="a" set in the Bulk Authorization earlier
            assert secondCopyIndex == 10

            secondIssuerPath = f"BulkRegistrySalt.{secondCopyIndex:x}.{secondBReg.regk}"
            secondIssuerSalt = Noncer(raw=Salter(qb64=secondBulkIssuerSalt).stretch(
                size=16, path=secondIssuerPath, slow=False)).qb64
        
            assert secondIssuerSalt != secondBulkIssuerSalt
            assert firstIssuerSalt != secondIssuerSalt

            # Issuer issues the template for Holder 2
            secondIssuerTemplate = _coreSediTemplate(secondCore)

            # Issuer can generate the acdc
            secondBCdc = _coreSedi(
                issuer.pre, secondBReg.regk, secondSecondaryAid, agent.said,
                primary=False, template=secondIssuerTemplate,
                salt=secondBulkIssuerSalt, index=secondCopyIndex)

            # Again note the path "a"
            assert secondBCdc.sad["u"] == Noncer(raw=Salter(
                qb64=secondBulkIssuerSalt).stretch(
                    size=16, path="a", slow=False)).qb64

            # The holders have different bulk salts.
            assert secondBCdc.sad["u"] != firstBCdc.sad["u"]

            # Issuer offers the full copy and authority ACDCs before Holder 2 agrees
            secondOffer, atc = ipexOffer(
                hab=issuer, message="Offer secondary SEDI",
                origin=secondBCdc, artifacts=[agent, unit],
                apply=secondApply, ax=[True])

            assert secondOffer.ked["ri"] == secondSecondaryAid

            issuerHby.psr.parseOneBare(ims=bytearray(secondOffer.raw) + atc, framed=False, exc=issuerExc)
            secondHby.psr.parseOneBare(ims=bytearray(secondOffer.raw) + atc, framed=False, exc=secondExc)

            assert secondHby.db.exns.get(keys=(secondOffer.said,)) is not None
            assert secondOffer.ked["p"] == secondApply.said

            # Holder 2 can verify the offer and make sure the copy matches
            secondOffered = loadParsedNestedSubstreams(secondHby, secondOffer.said)
            secondOfferedCopy = secondOffered[0].serder

            # Holder 2 also takes its registry SAID from the received Offer.
            secondHolderPath = f"BulkRegistrySalt.{secondCopyIndex:x}.{secondOfferedCopy.regid}"
          
            secondHolderSalt = Noncer(raw=Salter(qb64=secondBulkHolderSalt).stretch(
                size=16, path=secondHolderPath, slow=False)).qb64
         
            assert secondHolderSalt == secondIssuerSalt
        
            secondHolderCopy = _coreSedi(
                issuer.pre, secondOfferedCopy.regid, secondB.pre, agent.said,
                primary=False, template=secondIssuerTemplate,
                salt=secondBulkHolderSalt, index=secondCopyIndex)
            assert secondHolderCopy.raw == secondOfferedCopy.raw == secondBCdc.raw

            assert secondOfferedCopy.iseaid == secondB.pre
            assert secondOfferedCopy.sad["a"]["primary"] is False
            assert tuple(secondOfferedCopy.sad["a"][field]["value"]
                         for field in identityFields) == tuple(
                secondCore.sad["a"][field]["value"] for field in identityFields)

            # Holder 2's secondary AID sends the Agree
            secondAgree, atc = ipexAgree(hab=secondB, message="Agree to secondary SEDI", offer=secondOffer)

            secondHby.psr.parseOneBare(ims=bytearray(secondAgree.raw) + atc, framed=False, exc=secondExc)
            issuerHby.psr.parse(ims=bytearray(secondB.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(secondAgree.raw) + atc, framed=False, exc=issuerExc)

            # Issuer sends the Grant of Bulk issued copy to Holder 1's secondary AID
            firstBGrant, atc = ipexGrant(
                hab=issuer, recp=firstSecondaryAid, message="Bulk issued credential",
                origin=firstBCdc, artifacts=authority, agree=firstAgree,
                modifiers=dict(dp=[sediPlan]), ax=[True])

            firstHby.psr.parse(ims=bytearray(issuer.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(firstBGrant.raw) + atc, framed=False, exc=issuerExc)
            firstHby.psr.parseOneBare(ims=bytearray(firstBGrant.raw) + atc, framed=False, exc=firstExc)

            # The Grant waits for its registry issuance proof.
            assert firstBGrant.said in issuerAux.grants
            assert firstBGrant.said in firstAux.grants

            # Issuer sends the Grant of Bulk issued copy to Holder 2
            secondBGrant, atc = ipexGrant(
                hab=issuer, recp=secondSecondaryAid, message="Bulk issued credential",
                origin=secondBCdc, artifacts=authority, agree=secondAgree,
                modifiers=dict(dp=[sediPlan]), ax=[True])

            secondHby.psr.parse(ims=bytearray(issuer.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(secondBGrant.raw) + atc, framed=False, exc=issuerExc)
            secondHby.psr.parseOneBare(ims=bytearray(secondBGrant.raw) + atc, framed=False, exc=secondExc)

            # The second Grant also waits for its registry issuance proof.
            assert secondBGrant.said in issuerAux.grants
            assert secondBGrant.said in secondAux.grants

            # Issue both copies
            firstBBlinder, firstBIssued = registrar.issue(firstBReg, firstBCdc, salt=firstIssuerSalt, slow=False)
            secondBBlinder, secondBIssued = registrar.issue(secondBReg, secondBCdc, salt=secondIssuerSalt, slow=False)

            # Stage the bulk, anchor the update and finalize it
            issuance = registrar.stageBulk(master, [firstBIssued, secondBIssued])
            issuer.interact(data=[issuance.seal])
            registrar.finalizeBulk(issuance)

            # Retrieve the published update
            published = registrar.publishedBatches(master)
            assert published[0].children == (firstBRip, secondBRip)
            assert published[1].children == (firstBIssued, secondBIssued)

            # Holder 1, Holder 2 and the Verifier ingest the Issuer KEL,
            # the whole batch and each other's KEL
            firstHby.psr.parse(ims=bytearray(issuer.replay()))
            verifierHby.psr.parse(ims=bytearray(issuer.replay()))
            secondHby.psr.parse(ims=bytearray(issuer.replay()))

            firstRgy.ingestSitBatch(published[0])
            firstRgy.ingestSitBatch(published[1])

            secondRgy.ingestSitBatch(published[0])
            secondRgy.ingestSitBatch(published[1])

            verifierRgy.ingestSitBatch(published[0])
            verifierRgy.ingestSitBatch(published[1])

            # Verifier ingest both Holder's AIDs KEL
            verifierHby.psr.parse(ims=bytearray(firstA.replay()))
            verifierHby.psr.parse(ims=bytearray(firstB.replay()))
            verifierHby.psr.parse(ims=bytearray(secondA.replay()))
            verifierHby.psr.parse(ims=bytearray(secondB.replay()))

            # Each secondary AID completes its issuance Grant and Admit.
            firstBHolderEvent = firstRgy.store.headEvent(firstBRip.said)
            firstBHolderBlinder = Blinder.unblind(
                said=firstBHolderEvent.sad["b"], salt=firstHolderSalt,
                sn=firstBHolderEvent.sn, acdc=firstBCdc.said,
                states=["issued", "revoked"], slow=False)
            assert firstBHolderBlinder.crew == firstBBlinder.crew

            # Retry the Grant with the registry proofs
            issuerAux.retryGrant(firstBGrant, blinders=[firstBBlinder])
            firstAux.retryGrant(firstBGrant, blinders=[firstBHolderBlinder])

            # Holder 1 sends the Admit and checks that the copy's state is "issued"
            assert firstHby.db.exrs.get(keys=(firstBGrant.said, firstBCdc.said)).state == "issued"
            firstBAdmit, atc, states = ipexAdmit(
                hab=firstB, message="Accept bulk Core SEDI", grant=firstBGrant,
                blinders=[firstBHolderBlinder], returnStates=True)

            # Issuer parses the Admit
            issuerHby.psr.parse(ims=bytearray(firstB.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(firstBAdmit.raw) + atc, framed=False, exc=issuerExc)
            assert issuerHby.db.exns.get(keys=(firstBAdmit.said,)) is not None

            # Holder 2 does the same thing
            secondBHolderEvent = secondRgy.store.headEvent(secondBRip.said)
            secondBHolderBlinder = Blinder.unblind(
                said=secondBHolderEvent.sad["b"], salt=secondHolderSalt,
                sn=secondBHolderEvent.sn, acdc=secondBCdc.said,
                states=["issued", "revoked"], slow=False)
            assert secondBHolderBlinder.crew == secondBBlinder.crew

            # Retry the Grant with the registry proofs
            issuerAux.retryGrant(secondBGrant, blinders=[secondBBlinder])
            secondAux.retryGrant(secondBGrant, blinders=[secondBHolderBlinder])

            # Holder 2 sends the Admit
            assert secondHby.db.exrs.get(keys=(secondBGrant.said, secondBCdc.said)).state == "issued"
            secondBAdmit, atc, states = ipexAdmit(
                hab=secondB, message="Accept bulk Core SEDI", grant=secondBGrant,
                blinders=[secondBHolderBlinder], returnStates=True)

            # Issuer parses the Admit
            issuerHby.psr.parse(ims=bytearray(secondB.replay()))
            issuerHby.psr.parseOneBare(ims=bytearray(secondBAdmit.raw) + atc, framed=False, exc=issuerExc)
            assert issuerHby.db.exns.get(keys=(secondBAdmit.said,)) is not None

            # Holder 1's secondary AID presents its issued copy to the verifier
            firstIssuedPresentation, atc = ipexGrant(
                hab=firstB, recp=verifier.pre, message="Present issued bulk SEDI",
                origin=_proofed(firstBCdc, firstBHolderBlinder),
                artifacts=authority, modifiers=dict(dp=[sediPlan]))

            wire = bytearray(firstIssuedPresentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()

            # Retrieve the grant from the verifier
            firstIssuedState = verifierHby.db.exrs.get(keys=(firstIssuedPresentation.said, firstBCdc.said))
            assert firstIssuedState.state == "issued"
            assert firstIssuedState.sn == 1
            assert firstIssuedState.said == firstBIssued.said

            # Holder 2's secondary AID presents it to the verifier
            secondIssuedPresentation, atc = ipexGrant(
                hab=secondB, recp=verifier.pre, message="Present issued bulk SEDI",
                origin=_proofed(secondBCdc, secondBHolderBlinder),
                artifacts=authority, modifiers=dict(dp=[sediPlan]))

            wire = bytearray(secondIssuedPresentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()

            # Retrieve the grant from the verifier
            secondIssuedState = verifierHby.db.exrs.get(keys=(secondIssuedPresentation.said, secondBCdc.said))
            assert secondIssuedState.state == "issued"
            assert secondIssuedState.sn == 1
            assert secondIssuedState.said == secondBIssued.said

            # Bulk issued copy updates are done through SIT, primary credentials are done directly.
            # Let's revoke Holder 2's copy
            secondBRevBlinder, secondBRevoked = registrar.issue(
                secondBReg, secondBCdc, state="revoked",
                salt=secondIssuerSalt, slow=False)

            # Let's do a vacuous update on Holder 1's copy
            firstBVacBlinder, firstBVacuous = registrar.vacate(firstBReg, salt=firstIssuerSalt, slow=False)

            # Stage the bulk update, anchor it in the issuer KEL and finalize it
            update = registrar.stageBulk(master, [firstBVacuous, secondBRevoked])
            issuer.interact(data=[update.seal])
            registrar.finalizeBulk(update)

            # Run a vacuous update on Holder 1's primary credential, anchor it directly
            firstCoreVacBlinder, firstCoreVacuous = registrar.vacate(
                firstCoreReg, salt=firstCoreIssuerSalt)
            _anchor(issuer, firstCoreReg, firstCoreVacuous)

            # Revoke Holder 2's primary credential, anchor it directly
            secondCoreRevBlinder, secondCoreRevoked = registrar.issue(
                secondCoreReg, secondCore, state="revoked", salt=secondCoreIssuerSalt)
            _anchor(issuer, secondCoreReg, secondCoreRevoked)

            # Retrieve the published bulk updates
            publishedUpdate = registrar.publishedBatches(master)[2]

            assert publishedUpdate.children == (firstBVacuous, secondBRevoked)

            # Both Holder and the verifier ingest the Issuer KEL and the whole batch update
            firstHby.psr.parse(ims=bytearray(issuer.replay()))
            verifierHby.psr.parse(ims=bytearray(issuer.replay()))
            secondHby.psr.parse(ims=bytearray(issuer.replay()))

            firstRgy.ingestSitBatch(publishedUpdate)
            secondRgy.ingestSitBatch(publishedUpdate)
            verifierRgy.ingestSitBatch(publishedUpdate)

            firstRgy.store.accept(firstCoreRip.said, 2, firstCoreVacuous)
            secondRgy.store.accept(secondCoreRip.said, 2, secondCoreRevoked)
            verifierRgy.store.accept(firstCoreRip.said, 0, firstCoreRip)
            verifierRgy.store.accept(firstCoreRip.said, 1, firstCoreIssued)
            verifierRgy.store.accept(firstCoreRip.said, 2, firstCoreVacuous)
            verifierRgy.store.accept(secondCoreRip.said, 0, secondCoreRip)
            verifierRgy.store.accept(secondCoreRip.said, 1, secondCoreIssued)
            verifierRgy.store.accept(secondCoreRip.said, 2, secondCoreRevoked)

            assert verifierRgy.store.headEvent(firstBRip.said).said == firstBVacuous.said
            assert verifierRgy.store.headEvent(secondBRip.said).said == secondBRevoked.said
            assert verifierRgy.store.headEvent(firstCoreRip.said).said == firstCoreVacuous.said
            assert verifierRgy.store.headEvent(secondCoreRip.said).said == secondCoreRevoked.said

            # The shared salts let each holder disclose its secondary update
            # for the bulk issued copies
            firstBHolderEvent = firstRgy.store.headEvent(firstBRip.said)
            firstBHolderVac = Blinder.unblind(
                said=firstBHolderEvent.sad["b"], salt=firstHolderSalt,
                sn=firstBHolderEvent.sn, acdc=firstBCdc.said,
                states=["issued", "revoked"], slow=False)
            assert firstBHolderVac.state == ""
            assert firstBHolderVac.crew == firstBVacBlinder.crew
            assert (firstBHolderVac.crew.td, firstBHolderVac.crew.ts) == ("", "")

            secondBHolderEvent = secondRgy.store.headEvent(secondBRip.said)
            secondBHolderRev = Blinder.unblind(
                said=secondBHolderEvent.sad["b"], salt=secondHolderSalt,
                sn=secondBHolderEvent.sn, acdc=secondBCdc.said,
                states=["issued", "revoked"], slow=False)
            assert secondBHolderRev.state == "revoked"
            assert secondBHolderRev.crew == secondBRevBlinder.crew

            # For the Primary credential holders can also derive their 
            # update proofs from their own DHKE salts.
            firstCoreHolderEvent = firstRgy.store.headEvent(firstCoreRip.said)
            firstCoreHolderVac = Blinder.unblind(
                said=firstCoreHolderEvent.sad["b"], salt=firstCoreHolderSalt,
                sn=firstCoreHolderEvent.sn, acdc=firstCore.said,
                states=["issued", "revoked"])
            assert firstCoreHolderVac.crew == firstCoreVacBlinder.crew
            assert firstCoreHolderVac.state == ""

            secondCoreHolderEvent = secondRgy.store.headEvent(secondCoreRip.said)
            secondCoreHolderRev = Blinder.unblind(
                said=secondCoreHolderEvent.sad["b"], salt=secondCoreHolderSalt,
                sn=secondCoreHolderEvent.sn, acdc=secondCore.said,
                states=["issued", "revoked"])
            assert secondCoreHolderRev.crew == secondCoreRevBlinder.crew
            assert secondCoreHolderRev.state == "revoked"

            # Holder 1 present its primary credential to the verifier
            firstPrimaryPresentation, atc = ipexGrant(
                hab=firstA, recp=verifier.pre, message="Present primary SEDI",
                origin=_proofed(firstCore, firstCoreHolderProof, firstCoreHolderVac),
                artifacts=authority, modifiers=dict(dp=[sediPlan]))

            wire = bytearray(firstPrimaryPresentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()

            # Retrieve the Grant from the verifier
            firstPrimaryState = verifierHby.db.exrs.get(keys=(firstPrimaryPresentation.said, firstCore.said))
            assert firstPrimaryState.state == "issued"
            assert firstPrimaryState.sn == 2

            # Holder 1 present its bulk issued copy to the verifier
            firstBulkPresentation, atc = ipexGrant(
                hab=firstB, recp=verifier.pre, message="Present bulk SEDI",
                origin=_proofed(firstBCdc, firstBHolderBlinder, firstBHolderVac),
                artifacts=authority, modifiers=dict(dp=[sediPlan]))

            wire = bytearray(firstBulkPresentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()

            # Retrieve the Grant from the verifier
            firstBulkState = verifierHby.db.exrs.get(keys=(firstBulkPresentation.said, firstBCdc.said))
            assert firstBulkState.state == "issued"
            assert firstBulkState.sn == 2

            # Holder 2 present its primary credential to the verifier
            secondPrimaryPresentation, atc = ipexGrant(
                hab=secondA, recp=verifier.pre, message="Present primary SEDI",
                origin=_proofed(secondCore, secondCoreHolderProof, secondCoreHolderRev),
                artifacts=authority, modifiers=dict(dp=[sediPlan]))

            wire = bytearray(secondPrimaryPresentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()

            # Retrieve the Grant from the verifier
            secondPrimaryState = verifierHby.db.exrs.get(keys=(secondPrimaryPresentation.said, secondCore.said))
            assert secondPrimaryState.state == "revoked"
            assert secondPrimaryState.sn == 2

            # Holder 2 present its bulk issued copy to the verifier
            secondBulkPresentation, atc = ipexGrant(
                hab=secondB, recp=verifier.pre, message="Present bulk SEDI",
                origin=_proofed(secondBCdc, secondBHolderBlinder, secondBHolderRev),
                artifacts=authority, modifiers=dict(dp=[sediPlan]))

            wire = bytearray(secondBulkPresentation.raw) + atc
            Parser(version=Vrsn_2_0).parse(ims=wire, framed=False, exc=verifierExc)
            assert wire == bytearray()

            # Retrieve the Grant from the verifier
            secondBulkState = verifierHby.db.exrs.get(keys=(secondBulkPresentation.said, secondBCdc.said))
            assert secondBulkState.state == "revoked"
            assert secondBulkState.sn == 2
        finally:
            verifierRgy.close()
            secondRgy.close()
            firstRgy.close()
            issuerRgy.close()

