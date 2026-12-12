# -*- encoding: utf-8 -*-
"""
tests.sit.test_storing module

"""
import pytest

from keri.core import (MtrDex, Noncer, Number, Tagger, Structor,
                       Nodage, Leafage, Tabs)
from keri.sit import Partage, Store


def test_store():
    """Test basic function of Store"""

    code = MtrDex.Blake3_256

    nstore = Store(clan=Nodage, strict=True)
    assert isinstance(nstore, Store)
    assert nstore.clan == Nodage
    assert nstore.strict

    lstore = Store(clan=Leafage, strict=True)
    assert isinstance(lstore, Store)
    assert lstore.clan == Leafage
    assert lstore.strict

    store = Store()
    assert isinstance(store, Store)
    assert store.clan is None
    assert not store.strict

    tuid = '0AAKbe-QRrZVxTMgs7gVAfp1'
    tuider = Noncer(nonce=tuid)
    assert tuider.nonce == tuid

    ntagger = Tagger(tag=Tabs.node)
    ltagger = Tagger(tag=Tabs.leaf)

    # Make leaves
    spanner = Number(num=256)  # root
    limber = Noncer(nonce = 'EKE_SPb9j35_FOnE649CPQfWNRYAq4JaklV-08uPpGP5')
    leafage = Leafage(span=spanner, limb=limber)
    saider = Noncer(nonce='EEg3acFSwntGOgT81WZPlcqup7ix1w9GTqDnVsXK3Mgr')
    leaf0 = Partage(said=saider, part=leafage)

    spanner = Number(num=256)  # root
    limber = Noncer(nonce='EKKDHvefxLQO_OGhjDAxf22fJVDsvTOYZqzo5mBhskbR')
    leafage = Leafage(span=spanner, limb=limber)
    saider = Noncer(nonce='EMOv2iXtQ43LBLXVs6xXrlH5ldjGCAHF-tMc0UqWA4sB')
    leaf1 = Partage(said=saider, part=leafage)

    # Make Nodes
    spanner = Number(num=1)
    limber = Noncer(nonce='EEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA')
    left = leaf0.said
    right = leaf1.said
    nodage = Nodage(span=spanner, limb=limber, left=left, right=right)
    saider = Noncer(nonce='ECD_U3STi9BvTJc5RSsBJubJtAFD-UTtS10biijM1hLE')
    node1 = Partage(said=saider, part=nodage)

    spanner = Number(num=0)  # root
    limber = Noncer(num=0, code=code)  # root
    left = node1.said
    right = Noncer(nonce="")  # empty child
    nodage = Nodage(span=spanner, limb=limber, left=left, right=right)
    saider = Noncer(nonce='ELljrgeKAYxXg0YW3jR3lGRZ7sBSZU6JCq6VgvBO4rmF')
    node0 = Partage(said=saider, part=nodage)

    # setup keys
    misskeys = (tuider, ntagger, Noncer(nonce='ECHQjWDNTZw2V4pwnEOzNP_kxVW6LY2jr6t8huDu-mCY'))
    keys0 = (tuider, ntagger, node0.said)
    keys1 = (tuider, ntagger, node1.said)
    keys2 = (tuider, ltagger, leaf0.said)
    keys3 = (tuider, ltagger, leaf1.said)

    # node0
    assert store.put(keys0, node0.part)
    actuals = store.get(keys0)
    actual = Structor(data=actuals)
    part = Structor(data=node0.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert not store.put(keys0, node0.part)  # put idempotent

    assert store.pin(keys0, node0.part)  # pin not idempotent
    assert store.rem(keys0)
    assert not store.get(keys0)
    assert store.pin(keys0, node0.part)
    actuals = store.get(keys0)
    actual = Structor(data=actuals)
    part = Structor(data=node0.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert store.pin(keys0, node1.part)
    actuals = store.get(keys0)
    actual = Structor(data=actuals)
    part = Structor(data=node1.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert store.pin(keys0, node0.part)
    actuals = store.get(keys0)
    actual = Structor(data=actuals)
    part = Structor(data=node0.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert store.cnt() == 1

    # node1
    assert store.put(keys1, node1.part)
    actuals = store.get(keys1)
    actual = Structor(data=actuals)
    part = Structor(data=node1.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert not store.put(keys1, node1.part)  # put idempotent

    assert store.pin(keys1, node1.part)  # pin not idempotent
    assert store.rem(keys1)
    assert not store.get(keys1)
    assert store.pin(keys1, node1.part)
    actuals = store.get(keys1)
    actual = Structor(data=actuals)
    part = Structor(data=node1.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert store.pin(keys1, node0.part)
    actuals = store.get(keys1)
    actual = Structor(data=actuals)
    part = Structor(data=node0.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert store.pin(keys1, node1.part)
    actuals = store.get(keys1)
    actual = Structor(data=actuals)
    part = Structor(data=node1.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert store.cnt() == 2

    # leaf0
    assert store.put(keys2, leaf0.part)
    actuals = store.get(keys2)
    actual = Structor(data=actuals)
    part = Structor(data=leaf0.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert store.cnt() == 3

    # leaf1
    assert store.put(keys3, leaf1.part)
    actuals = store.get(keys3)
    actual = Structor(data=actuals)
    part = Structor(data=leaf1.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64
    assert store.cnt() == 4

    # missing
    assert not store.get(misskeys)

    # use serializations of Matter instances
    keys4 = (tuider.qb2, ntagger.qb2, node0.said.qb2)  # keys0 as qb2
    assert store.get(keys4)
    keys5 = (tuider.qb2, ntagger.qb2, node1.said.qb2)  # keys1 as qb2
    assert store.get(keys5)

    # use serializations of Matter instances with stern
    keys4 = (tuider.qb2, ntagger.qb2, node0.said.qb2)  # keys0 as qb2
    assert store.get(keys4, stern=True)
    keys5 = (tuider.qb2, ntagger.qb2, node1.said.qb2)  # keys1 as qb2
    assert store.get(keys5, stern=True)

    gang0 = Structor(data=node0.part).gang
    assert gang0 == Nodage(span='MAAA',
                                limb='EAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                                left='ECD_U3STi9BvTJc5RSsBJubJtAFD-UTtS10biijM1hLE',
                                right='1AAP')
    assert store.rem(keys4)
    assert not store.get(keys0)
    assert store.pin(keys4, gang0)
    actuals = store.get(keys0)
    actual = Structor(data=actuals)
    part = Structor(data=node0.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64

    items = [items for items in store.getTopItemIter()]
    assert len(items) == 4
    assert items[0][0][0].qb64 == tuid
    assert items[0][1].span.num == 1

    topkeys = (tuider, ntagger)
    items = [items for items in  store.getTopItemIter(keys=topkeys)]
    assert len(items) == 2
    assert items[0][0][0].qb64 == tuid
    assert items[0][1].span.num == 1

    # test strict with clan
    assert nstore.put(keys0, node0.part)
    actuals = nstore.get(keys0)
    actual = Structor(data=actuals)
    part = Structor(data=node0.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64

    with pytest.raises(TypeError) as ex:
        assert nstore.put(keys1, leaf0.part)

    # test strict with clan
    assert lstore.put(keys2, leaf0.part)
    actuals = lstore.get(keys2)
    actual = Structor(data=actuals)
    part = Structor(data=leaf0.part)
    assert actual.asdict == part.asdict
    assert actual.qb64 == part.qb64

    with pytest.raises(TypeError) as ex:
        assert lstore.put(keys3, node0.part)

    """Done Test"""

if __name__ == "__main__":
    test_store()

