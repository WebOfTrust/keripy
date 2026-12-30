"""Signed declarations a witness makes about itself: /decl/tags and /decl/attribs.

A witness AID is non-transferable, so its prefix is its public key and does not commit to the
contents of its inception event — and nothing in the ecosystem fetches that KEL anyway, because
verifying a witness receipt needs the prefix alone. A configuration trait therefore cannot carry a
fact about a witness to anybody. Reply messages can: they are signed by the witness's own key,
ordered under BADA, and already replayed through its OOBI, which is why /loc/scheme and
/end/role/{action} live there. These two routes follow that pattern exactly.

Tags and attribs are separate routes rather than one, because BADA orders each route independently.
A witness's tags change almost never and its contact address changes often; sharing a route would
mean re-signing and re-timestamping a `testnet` assertion in order to correct a typo in an email.
"""

import pytest

from keri.kering import Vrsn_1_0, Kinds, ValidationError
from keri.core import Salter, Diger, Signer
from keri.core.serdering import SerderKERI
from keri.app import openHby
from keri.db.basing import reopenDB


def _witness_and_validator(withby, valhby):
    """A non-transferable witness, and a separate validator that has seen its inception.

    The validator is a hab so that its own parser is used, already wired to a Kevery and a Revery
    the way any real node's is. Hand-assembling that wiring in a test proves less than reusing it.
    """
    withab = withby.makeHab(
        name="wit", isith="1", icount=1, transferable=False, version=Vrsn_1_0, kind=Kinds.json
    )
    assert not withab.kever.prefixer.transferable

    valhab = valhby.makeHab(
        name="val", isith="1", icount=1, transferable=True, version=Vrsn_1_0, kind=Kinds.json
    )
    valhab.psr.parse(bytearray(withab.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)))
    assert withab.pre in valhab.kevers

    return withab, valhab


def _decl(hab, **kwa):
    """A declaration reply at this repo's v1 test settings."""
    return bytearray(hab.makeDeclTags(version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0, **kwa)) \
        if "tags" in kwa else \
        bytearray(hab.makeDeclAttribs(version=Vrsn_1_0, kind=Kinds.json, gvrsn=Vrsn_1_0, **kwa))


def test_a_witness_declares_a_tag_and_a_validator_records_it():
    """The whole point, end to end: the witness says testnet and a stranger can read it back."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        valhab.psr.parse(_decl(withab, tags=["testnet"]))

        record = valhby.db.decls.get(keys=(withab.pre, "tags"))
        assert record is not None
        assert record.tags == ["testnet"]


def test_a_witness_declares_attribs_under_a_separate_route():
    """Separate route, separate BADA ordering: correcting a contact must not touch the tag."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        valhab.psr.parse(_decl(withab, tags=["testnet"]))
        tagged = valhby.db.dans.get(keys=(withab.pre, "tags"))

        valhab.psr.parse(_decl(withab, attribs={"operator": "Bakobo"}))
        assert valhby.db.decls.get(keys=(withab.pre, "attribs")).attribs == {"operator": "Bakobo"}

        # The tag declaration's own authorization is untouched by the attrib declaration.
        assert valhby.db.dans.get(keys=(withab.pre, "tags")).qb64 == tagged.qb64


@pytest.mark.parametrize("posture", ["strict", "hybrid"])
def test_a_witness_declares_its_fips_posture(posture):
    """The fips-posture convention round-trips as an attrib, beside the testnet tag."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        valhab.psr.parse(_decl(withab, tags=["testnet"]))
        valhab.psr.parse(_decl(withab, attribs={"operator": "Example Org",
                                                "fips-posture": posture}))

        attribs = valhby.db.decls.get(keys=(withab.pre, "attribs")).attribs
        assert attribs == {"operator": "Example Org", "fips-posture": posture}
        assert valhby.db.decls.get(keys=(withab.pre, "tags")).tags == ["testnet"]


def test_a_later_declaration_supersedes_an_earlier_one():
    """BADA: a newer timestamp from the same AID replaces the older reply."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        valhab.psr.parse(_decl(withab, attribs={"contact": "old@example.test"},
                               stamp="2026-01-01T00:00:00.000000+00:00"))
        valhab.psr.parse(_decl(withab, attribs={"contact": "new@example.test"},
                               stamp="2026-02-01T00:00:00.000000+00:00"))
        record = valhby.db.decls.get(keys=(withab.pre, "attribs"))
        assert record.attribs == {"contact": "new@example.test"}


def test_an_earlier_declaration_does_not_supersede_a_later_one():
    """The other half of BADA, and the one that makes a rollback attack fail."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        valhab.psr.parse(_decl(withab, tags=["testnet"],
                               stamp="2026-02-01T00:00:00.000000+00:00"))
        valhab.psr.parse(_decl(withab, tags=[],
                               stamp="2026-01-01T00:00:00.000000+00:00"))
        assert valhby.db.decls.get(keys=(withab.pre, "tags")).tags == ["testnet"]


#: What a witness that serves TLS and signs a change feed says about itself, in a form a consumer
#: pins against rather than shows a person: a TLS certificate fingerprint, the key that signs its
#: feed pages, and a FIPS posture with the SAID of the document that defines it. keripy defines no
#: ``fips-posture-def`` convention; it is here as a key some consumers will not understand.
FEED_KEY = Signer(raw=b"feed-key-seed-0123456789abcdef!!", transferable=False).verfer.qb64
ROTATED_FEED_KEY = Signer(raw=b"feed-key-seed-rotated-0123456789", transferable=False).verfer.qb64
ACTIONABLE = {
    "fips-posture": "strict",
    "fips-posture-def": Diger(ser=b"fips posture definition").qb64,
    "tls-url": "https://wit.example.test:5643/",
    "tls-cert-sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "feed-key": FEED_KEY,
}


def _accepted_attribs(hby, eid):
    """What a consumer may act on: the attribs of the reply BADA accepted for this declarer, or
    None when none has been accepted. The map is read from the store that only an accepted reply
    writes, never from a reply the consumer merely received."""
    record = hby.db.decls.get(keys=(eid, "attribs"))
    return None if record is None else record.attribs


def test_a_consumer_reads_an_accepted_attrib():
    """An attrib a consumer acts on comes from an accepted reply, and the store says which one.

    A consumer pinning TLS to a fingerprint needs more than the value: it needs to know the value
    is the one the witness signed most recently. The accepted map is keyed to the SAID of the
    reply it came from, and that reply is held with the witness's own signature, so a consumer can
    show anybody why it trusts the pin.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        valhab.psr.parse(_decl(withab, attribs=ACTIONABLE))

        assert _accepted_attribs(valhby, withab.pre) == ACTIONABLE

        said = valhby.db.dans.get(keys=(withab.pre, "attribs"))
        reply = valhby.db.rpys.get(keys=(said.qb64,))
        assert reply.ked["r"] == "/decl/attribs"
        assert reply.ked["a"]["attribs"] == ACTIONABLE
        [(verfer, _)] = valhby.db.scgs.get(keys=(said.qb64,))
        assert verfer.qb64 == withab.pre  # signed by the witness it is about


def test_a_newer_attrib_declaration_replaces_the_whole_map():
    """A newer reply is the witness's whole statement, not a patch to the last one.

    A key the newer reply leaves out is no longer claimed. Merging instead would keep a retired
    feed key or certificate fingerprint alive after the witness stopped vouching for it.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        valhab.psr.parse(_decl(withab, attribs=ACTIONABLE,
                               stamp="2026-01-01T00:00:00.000000+00:00"))
        valhab.psr.parse(_decl(withab, attribs={"tls-url": "https://wit.example.test:5643/"},
                               stamp="2026-02-01T00:00:00.000000+00:00"))

        assert _accepted_attribs(valhby, withab.pre) == {"tls-url": "https://wit.example.test:5643/"}


def test_an_empty_attrib_declaration_withdraws_earlier_claims():
    """Enact-anul: an empty map is how a witness stops claiming anything at all."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        valhab.psr.parse(_decl(withab, attribs=ACTIONABLE,
                               stamp="2026-01-01T00:00:00.000000+00:00"))
        valhab.psr.parse(_decl(withab, attribs={},
                               stamp="2026-02-01T00:00:00.000000+00:00"))

        assert _accepted_attribs(valhby, withab.pre) == {}


def test_an_attrib_declaration_signed_by_another_key_is_ignored():
    """BADA's first half: a reply naming a witness but signed by someone else changes nothing.

    Without this, anybody could hand a consumer a fingerprint of their own choosing for a witness
    they do not control, and the consumer would pin TLS to the attacker.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)
        valhab.psr.parse(_decl(withab, attribs=ACTIONABLE,
                               stamp="2026-01-01T00:00:00.000000+00:00"))

        other = withby.makeHab(
            name="other", isith="1", icount=1, transferable=False, version=Vrsn_1_0,
            kind=Kinds.json
        )
        assert other.pre != withab.pre
        valhab.psr.parse(bytearray(other.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)))

        forged = dict(ACTIONABLE, **{"tls-cert-sha256": "00" * 32})
        valhab.psr.parse(_decl(other, eid=withab.pre, attribs=forged,
                               stamp="2026-02-01T00:00:00.000000+00:00"))

        assert _accepted_attribs(valhby, withab.pre) == ACTIONABLE


def test_an_older_attrib_declaration_is_ignored():
    """BADA's second half: once a consumer holds the newer reply, replaying a superseded one
    restores none of it.

    A rollback is the attack that matters once consumers act on attribs, because the old reply
    carries a genuine signature: an attacker holding a retired feed key replays the reply that
    named it. BADA only protects a consumer that has already accepted the newer reply, which is
    why DeclRecord tells a consumer to get declarations from the declarer itself.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        old = _decl(withab, attribs=ACTIONABLE, stamp="2026-01-01T00:00:00.000000+00:00")
        rotated = dict(ACTIONABLE, **{"feed-key": ROTATED_FEED_KEY})
        valhab.psr.parse(_decl(withab, attribs=rotated,
                               stamp="2026-02-01T00:00:00.000000+00:00"))
        valhab.psr.parse(old)

        assert _accepted_attribs(valhby, withab.pre) == rotated


def test_a_consumer_that_never_saw_the_newer_attribs_accepts_an_older_one():
    """The limit DeclRecord states: BADA orders what a consumer has seen, and no further.

    A first-contact consumer handed only the witness's superseded reply accepts it, because there
    is nothing newer to compare against. That is why a consumer that pins should fetch from the
    declarer itself. Pinned here so the documented limit and the code cannot drift apart.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        old = _decl(withab, attribs=ACTIONABLE, stamp="2026-01-01T00:00:00.000000+00:00")
        withab.psr.parse(_decl(withab, attribs={"feed-key": ROTATED_FEED_KEY},
                               stamp="2026-02-01T00:00:00.000000+00:00"))

        valhab.psr.parse(old)

        assert _accepted_attribs(valhby, withab.pre) == ACTIONABLE


def test_a_future_dated_attribs_reply_holds_until_a_later_one():
    """The other limit DeclRecord states: a reply stamped in the future refuses every correction
    stamped before it, including a withdrawal."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        valhab.psr.parse(_decl(withab, attribs=ACTIONABLE,
                               stamp="2099-01-01T00:00:00.000000+00:00"))
        valhab.psr.parse(_decl(withab, attribs={},
                               stamp="2026-02-01T00:00:00.000000+00:00"))

        assert _accepted_attribs(valhby, withab.pre) == ACTIONABLE


def test_an_attrib_declaration_with_the_same_dt_does_not_replace_the_accepted_one():
    """Equal is not newer, so the first reply accepted at a given dt stands."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)
        stamp = "2026-01-01T00:00:00.000000+00:00"

        valhab.psr.parse(_decl(withab, attribs=ACTIONABLE, stamp=stamp))
        valhab.psr.parse(_decl(withab, attribs={}, stamp=stamp))

        assert _accepted_attribs(valhby, withab.pre) == ACTIONABLE


def test_an_attrib_declaration_whose_signature_does_not_verify_is_ignored():
    """The right key over the wrong bytes: the body of one reply with the signature of another."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)
        valhab.psr.parse(_decl(withab, attribs=ACTIONABLE,
                               stamp="2026-01-01T00:00:00.000000+00:00"))

        signed = _decl(withab, attribs={"tls-url": "https://wit.example.test:5643/"},
                       stamp="2026-02-01T00:00:00.000000+00:00")
        tampered = _decl(withab, attribs=dict(ACTIONABLE, **{"tls-cert-sha256": "00" * 32}),
                         stamp="2026-02-01T00:00:00.000000+00:00")
        body = SerderKERI(raw=bytes(tampered))
        spliced = bytearray(tampered[:body.size]) + signed[SerderKERI(raw=bytes(signed)).size:]

        valhab.psr.parse(spliced)

        assert _accepted_attribs(valhby, withab.pre) == ACTIONABLE


@pytest.mark.parametrize(
    "attribs",
    [
        {"tls-cert-sha256": ["9f86", "d081"]},  # a list value
        {"feed-key": {"k": "v"}},               # a map value
        {"port": 5643},                         # a number value
    ],
)
def test_an_attrib_declaration_with_a_value_that_is_not_a_string_is_refused(attribs):
    """A consumer acting on an attrib compares or parses a string, so every value is one.

    Refusing the shape at ingest means the stored map is the one that was signed, and a consumer
    never meets a value of a type it did not expect.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        msg = _decl(withab, attribs=attribs)
        serder = SerderKERI(raw=bytes(msg))
        # Matched on the shape error, since a handler call with no signatures also fails BADA and
        # raises a ValidationError of its own.
        with pytest.raises(ValidationError, match="Invalid attribs"):
            valhab.kvy.processReplyDeclAttribs(
                serder=serder, diger=Diger(qb64=serder.said), route=serder.ked["r"]
            )

        valhab.psr.parse(msg)
        assert _accepted_attribs(valhby, withab.pre) is None


#: ``EID`` is replaced with the declaring witness's real prefix at run time. Using a placeholder
#: prefix instead would make the last case pass for the wrong reason: an unparseable eid raises
#: out of Prefixer before the tags check is ever reached, so the test would be asserting the eid
#: check twice and never exercising the one it names.
@pytest.mark.parametrize(
    "data",
    [
        {"tags": ["testnet"]},                  # no eid
        {"eid": "EID"},                         # no tags
        {"eid": "EID", "tags": "testnet"},      # tags present but not a list
    ],
)
def test_a_malformed_tag_declaration_is_refused(data):
    """The route's own shape check, before BADA and before anything is written."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        data = {k: (withab.pre if v == "EID" else v) for k, v in data.items()}
        msg = withab.reply(route="/decl/tags", data=data, version=Vrsn_1_0,
                           kind=Kinds.json, gvrsn=Vrsn_1_0)

        # Driven at the handler rather than through the parser, which logs a bad message and moves
        # on rather than propagating: the contract under test is that the route refuses the shape.
        serder = SerderKERI(raw=bytes(msg))
        with pytest.raises(ValidationError):
            valhab.kvy.processReplyDeclTags(
                serder=serder, diger=Diger(qb64=serder.said), route=serder.ked["r"]
            )

        # And the refusal leaves nothing behind, so a retry is honest rather than hopeful.
        valhab.psr.parse(bytearray(msg))
        assert valhby.db.decls.get(keys=(withab.pre, "tags")) is None


def test_a_declaration_is_keyed_on_the_normalized_eid():
    """Prefixer ignores trailing characters, so the raw eid field is not always the prefix it parses
    to. The handler keys on the parsed prefix, as /loc/scheme does, so junk after a valid eid can
    neither mint a second key for the same declarer nor fail BADA's signer-is-aid check."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)

        junked = withab.pre + "JUNK"
        valhab.psr.parse(_decl(withab, eid=junked, tags=["testnet"]))

        assert valhby.db.decls.get(keys=(junked, "tags")) is None
        assert valhby.db.decls.get(keys=(withab.pre, "tags")).tags == ["testnet"]


def test_a_witness_declares_from_its_config_file():
    """How a live witness gets its declarations: from its own section of the config file, the same
    way it gets its curls, so an operator never has to write code to say testnet."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby:
        withby.cf.put(dict(wit=dict(dt="2021-01-01T00:00:00.000000+00:00",
                                    curls=["tcp://localhost:5632/"],
                                    tags=["testnet"],
                                    attribs={"operator": "Example Org"})))
        withab = withby.makeHab(
            name="wit", isith="1", icount=1, transferable=False, version=Vrsn_1_0, kind=Kinds.json
        )

        assert withby.db.decls.get(keys=(withab.pre, "tags")).tags == ["testnet"]
        assert withby.db.decls.get(keys=(withab.pre, "attribs")).attribs == \
            {"operator": "Example Org"}


def test_a_declaration_travels_over_oobi_to_a_third_party():
    """The step that makes this a broadcast rather than a private answer.

    A consumer who never contacts the witness resolves an OOBI for a controller the witness
    witnesses, and the witness's own declaration rides along with the loc scheme and key state it
    was already sending. Without this the routes would exist and reach nobody.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="ctl", base="test", salt=salt, version=Vrsn_1_0) as ctlhby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab = withby.makeHab(
            name="wit", isith="1", icount=1, transferable=False, version=Vrsn_1_0, kind=Kinds.json
        )
        # The witness declares itself test infrastructure, into its own database.
        withab.psr.parse(_decl(withab, tags=["testnet"]))
        assert withby.db.decls.get(keys=(withab.pre, "tags")).tags == ["testnet"]

        # A controller this witness witnesses.
        ctlhab = ctlhby.makeHab(
            name="ctl", isith="1", icount=1, transferable=True, wits=[withab.pre], toad=1,
            version=Vrsn_1_0, kind=Kinds.json
        )
        withab.psr.parse(bytearray(ctlhab.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)))

        # What the witness would serve for an OOBI on that controller, in the witness role.
        stream = withab.replyToOobi(aid=ctlhab.pre, role="witness", version=Vrsn_1_0,
                                    kind=Kinds.json, gvrsn=Vrsn_1_0)
        assert b"/decl/tags" in bytes(stream)

        # A third party that has never spoken to the witness ingests the stream and ends up
        # holding the declaration.
        valhab = valhby.makeHab(
            name="val", isith="1", icount=1, transferable=True, version=Vrsn_1_0, kind=Kinds.json
        )
        valhab.psr.parse(bytearray(withab.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)))
        valhab.psr.parse(bytearray(stream))

        assert valhby.db.decls.get(keys=(withab.pre, "tags")).tags == ["testnet"]


def test_an_old_v2_declaration_survives_kram_as_a_location_does():
    """A relay furnishes another party's OOBI replies as originally signed, so their stamps are old.

    KRAM would drop such a reply as stale, which is why Kramer.OobiDenials exempts v2 /loc/scheme
    and /end/role from it. Declarations travel in the same replay and need the same exemption.
    """
    from keri.core import Kramer
    from keri.kering import Vrsn_2_0

    stamp = "2021-01-01T00:00:00.000000+00:00"
    opts = dict(version=Vrsn_2_0, kind=Kinds.json, gvrsn=Vrsn_2_0, stamp=stamp)
    salt = Salter(raw=b"abcdef0123456789").qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_2_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_2_0) as valhby:
        withab = withby.makeHab(name="wit", isith="1", icount=1, transferable=False,
                                version=Vrsn_2_0, kind=Kinds.json)
        valhab = valhby.makeHab(name="val", isith="1", icount=1, transferable=True,
                                version=Vrsn_2_0, kind=Kinds.json)
        valhab.psr.parse(bytearray(withab.msgOwnInception(framed=True, gvrsn=Vrsn_2_0)))

        valhby.cf.put({"kram": {"enabled": True, "denials": [],
                                "caches": {"~": [1000, 5000, 60000, 300000, 5000, 60000, 300000]}}})
        valhab.kvy.kramer = Kramer(db=valhby.db, cf=valhby.cf, cues=valhab.kvy.cues)

        for msg in (withab.makeDeclTags(tags=["testnet"], **opts),
                    withab.makeLocScheme(url="http://localhost:5632/", **opts)):
            withab.psr.parse(bytearray(msg))

        valhab.psr.parse(withab.loadDecls(eid=withab.pre, gvrsn=Vrsn_2_0))
        valhab.psr.parse(withab.loadLocScheme(eid=withab.pre, gvrsn=Vrsn_2_0))

        assert valhby.db.locs.get(keys=(withab.pre, "http")) is not None
        decl = valhby.db.decls.get(keys=(withab.pre, "tags"))
        assert decl is not None and decl.tags == ["testnet"]

        # Denials match by string prefix, so the trailing slash keeps /declare and the like out.
        assert any(d.endswith(".rpy./decl/") for d in valhab.kvy.kramer.denials)
        assert not any("/declare".startswith(d.split(".rpy.")[-1])
                       for d in valhab.kvy.kramer.denials if ".rpy." in d)


def test_a_declaration_travels_over_the_declarer_s_own_oobi():
    """The door a consumer actually knocks on when it wants to know about the witness itself.

    A controller designating a witness learns it by resolving the witness's own OOBI --
    /oobi/<eid>/controller -- because that is the only address it has for it. Without this the
    declaration reaches only a third party resolving somebody the witness witnesses, so the
    party choosing whether to designate a laboratory witness is the one party who cannot see
    that it is one.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)
        withab.psr.parse(_decl(withab, tags=["testnet"]))

        stream = withab.replyToOobi(aid=withab.pre, role="controller", version=Vrsn_1_0,
                                    kind=Kinds.json, gvrsn=Vrsn_1_0)
        assert b"/decl/tags" in bytes(stream)

        valhab.psr.parse(bytearray(stream))
        assert valhby.db.decls.get(keys=(withab.pre, "tags")).tags == ["testnet"]


def test_a_relay_replays_a_declaration_on_the_declarer_s_own_oobi():
    """A party that holds somebody else's declaration passes it on with its own signature intact.

    The same split replyEndRole already makes for loc scheme: the declarer re-signs, and anybody
    else replays what they were given, so a declaration crossing a third party is still the
    declarer's own signed statement rather than a repetition of it.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="rly", base="test", salt=salt, version=Vrsn_1_0) as rlyhby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0) as valhby:
        withab, rlyhab = _witness_and_validator(withby, rlyhby)
        rlyhab.psr.parse(_decl(withab, tags=["testnet"]))

        stream = rlyhab.replyToOobi(aid=withab.pre, role="controller", version=Vrsn_1_0,
                                    kind=Kinds.json, gvrsn=Vrsn_1_0)
        assert b"/decl/tags" in bytes(stream)

        valhab = valhby.makeHab(
            name="val", isith="1", icount=1, transferable=True, version=Vrsn_1_0, kind=Kinds.json
        )
        valhab.psr.parse(bytearray(withab.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)))
        valhab.psr.parse(bytearray(stream))
        assert valhby.db.decls.get(keys=(withab.pre, "tags")).tags == ["testnet"]


def test_a_declaration_survives_a_database_clean(tmp_path):
    """Baser.clean re-verifies stored declarations into its copy rather than dropping them.

    Every sub-db needs a clean policy. Declarations are signed replies, so clean replays each one
    with its original signatures and BADA rebuilds .dans and .decls, the way it rebuilt them the
    first time. A transferable declarer covers the tsgs path, the witness the cigar path.
    """
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="ctl", base="test", salt=salt, version=Vrsn_1_0) as ctlhby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0,
                    headDirPath=str(tmp_path)) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)
        ctlhab = ctlhby.makeHab(
            name="ctl", isith="1", icount=1, transferable=True, version=Vrsn_1_0, kind=Kinds.json
        )
        valhab.psr.parse(bytearray(ctlhab.msgOwnInception(framed=True, gvrsn=Vrsn_1_0)))

        valhab.psr.parse(_decl(withab, tags=["testnet"]))
        valhab.psr.parse(_decl(withab, attribs={"operator": "Bakobo"}))
        valhab.psr.parse(_decl(ctlhab, tags=["mainnet"]))
        before = {keys: said.qb64 for keys, said in valhby.db.dans.getTopItemIter()}
        assert len(before) == 3

        valhby.db.clean()

        with reopenDB(db=valhby.db, reuse=True):
            after = {keys: said.qb64 for keys, said in valhby.db.dans.getTopItemIter()}
            assert after == before
            decls = valhby.db.decls
            assert decls.get(keys=(withab.pre, "tags")).tags == ["testnet"]
            assert decls.get(keys=(withab.pre, "attribs")).attribs == {"operator": "Bakobo"}
            assert decls.get(keys=(ctlhab.pre, "tags")).tags == ["mainnet"]

            # Re-verified rather than copied: the signatures came back with the records, so the
            # declaration can still be relayed with the declarer's own signature after a clean.
            assert b"/decl/attribs" in bytes(valhab.loadDecls(eid=withab.pre))
            assert b"/decl/tags" in bytes(valhab.loadDecls(eid=ctlhab.pre))


def test_a_clean_drops_a_declaration_that_no_longer_verifies(tmp_path):
    """A stored declaration whose signature is gone is not carried over on trust."""
    salt = Salter(raw=b'abcdef0123456789').qb64
    with openHby(name="wit", base="test", salt=salt, version=Vrsn_1_0) as withby, \
            openHby(name="val", base="test", salt=salt, version=Vrsn_1_0,
                    headDirPath=str(tmp_path)) as valhby:
        withab, valhab = _witness_and_validator(withby, valhby)
        valhab.psr.parse(_decl(withab, tags=["testnet"]))
        said = valhby.db.dans.get(keys=(withab.pre, "tags"))
        assert valhby.db.scgs.rem(keys=(said.qb64,))

        valhby.db.clean()

        with reopenDB(db=valhby.db, reuse=True):
            assert valhby.db.dans.get(keys=(withab.pre, "tags")) is None
            assert valhby.db.decls.get(keys=(withab.pre, "tags")) is None
