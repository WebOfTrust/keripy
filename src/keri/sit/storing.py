# -*- encoding: utf-8 -*-
"""
keri.sit.storing module

In memory db storage for SIT parts namely leafs and nodes  mimics StructSuber
interface
"""

from typing import Type, Union, NamedTuple
from collections.abc import Iterable
from ..help import helping, NonStringIterable, isNamedtuple

from keri.core.coring import Matter, Noncer
from keri.core.structing import Structor, Tabs


def tobytey(x: str|memoryview|bytes|bytearray):
    """Converts x to bytey (bytes or bytearray) and returns. Enables a single
    function to ensure a value is bytey

    Returns::
        xb (bytes|bytearray): convert x to bytes is not bytey and return

    Parameters::
        x (str|memoryview|bytes|bytearray): to be converted
    """
    if isinstance(x, memoryview):
        return bytes(x)
    if hasattr(x, "encode"):
        return x.encode()
    if isinstance(x, (bytes, bytearray)):
        return x
    raise TypeError(f"Incompatible type={type(x)} with bytey")




class Store():
    """Store provides speedy in memory storage of SIT parts, namely leaves and
    nodes as Leafages and Nodages respectively. Serializes to the more memory
    efficient qb2 format instead of more user friendly qb64

    Class Attributes:
        Sep (str): separator for combining key iterables. Defalut is '.'

    Attributes:
        sep (str): separator for combining keys tuple of strs into key bytes
        clan (Type[NamedTuple]|None): namedtuple class object reference of data
                            from  Structor.Clans/Structor.Casts. Applicable when
                            .strict. Must not be None when .strict
        strict (bool): True means enforce val isinstance of .clan
                       False means do not enforce. Default False
        store (dict): key value storage
    """
    Sep = '.'  # separator for combining key iterables

    def __init__(self, sep: str=None, clan: Type[NamedTuple|None]=None,
                       strict: bool=False, **kwa):
        """Initialize Instance

        Parameters:
            sep (str): separator to convert keys iterator to key bytes for db key
                default is self.Sep == '.'
            clan (Type[NamedTuple]|None): namedtuple class object reference of data
                                          from Structor.Clans/Structor.Casts.
                                          Applicable when .strict
                                          Must not be None when .strict
            strict (bool): True means enforce val isinstance of .clan
                           False means do not enforce. Default False

        """
        self.sep = sep if sep is not None else self.Sep
        if clan is not None and clan not in Structor.Clans:
            raise TypeError("Invalid type of {clan=}")
        self.clan = clan
        self.strict = bool(strict)
        if self.strict and self.clan is None:
            raise ValueError(f"Missing clan when strict")

        self.store = dict()


    def _tokey(self, keys: Iterable|Matter|str|bytes|memoryview, *,
                     stern: bool = False, **kwa):
        """Converts keys to key bytes and returns key bytes.
        The keys must be either a Matter instance, an Iterable of Matter instances,
        a qb2 serialized Matter instance, an Iterable of qb2 serialized Matter
        instances.

        The resulting key bytes is a concatenation of qb2 serialized Matter instances.

        Returns:
            key (bytes): each element of keys concatenated

        Parameters:
            keys (Iterable|Matter|str|bytes|memoryview):  must be either:
                                Matter instance,
                                Iterable of Matter instances,
                                qb2 serialized Matter instance,
                                Iterable of qb2 serialized Matter instances.
            stern (bool): True means enforce each key in keys is serialized
                               Matter instance
                          False means do not enforce.
                          Default False

        """
        if isinstance(keys, NonStringIterable):
            keys = tuple((key.qb2 if isinstance(key, Matter)
                                    else Matter(qb2=tobytey(key)).qb2 if stern
                                        else tobytey(key)
                                            for key in keys))
        elif isinstance(keys, Matter):
            keys = (keys.qb2, )  # make tuple
        else:  # could be serialized Matter instance so des and re-ser to verify
            # make tuple of ser/des if stern else make tuple
            keys = (Matter(qb2=tobytey(keys)).qb2,) if stern else (keys, )
        return (b''.join(key for key in keys))  # concatenate keys


    def _tokeys(self, key: str|bytes|memoryview|bytearray):
        """Converts key bytes to keys tuple of strs by decoding and then splitting
        at separator .sep.

        Returns:
            keys (tuple[str]): makes tuple by splitting key at sep

        Parameters:
            key (str|bytes|memoryview|bytearray): db key.
        """
        if isinstance(key, memoryview):  # memoryview of bytes
            key = bytes(key)
        if hasattr(key, "encode"):  # str
            key = key.encode()  # convert to bytes
        key = bytearray(key)  # make copy so can strip
        keys = list()
        while key:
            keys.append(Matter(qb2=key, strip=True))

        return keys


    def _ser(self, val: NamedTuple):
        """Serialize value to bytes to store in db

        Parameters:
            val (NamedTuple): instance whose class is in Structor.Clans

        Returns:
            bytes: serialized qb64b bytes suitable for db storage.

        Raises:
            TypeError: wrong instance class
        """
        if not isNamedtuple(val):
            raise TypeError(f"Invalid type={type(val)} not NamedTuple")

        if self.strict and not isinstance(val, self.clan):
            raise TypeError(f"Expected {self.clan}, got {type(val)}.")

        # we could make StructSuber more general by allowing the val's class
        # be looked up and use it instead of .clan then .clan is the default
        # but not forced
        clan = val.__class__
        if clan not in Structor.Clans:
            raise TypeError(f"Invalid type of {clan=} for {val=}")

        if isinstance(getattr(val, val._fields[0]), str):
            structor = Structor(gang=val, clan=clan)
        else:
            structor = Structor(data=val, clan=clan)
        sep = self.sep.encode()  # make bytes

        return sep.join((clan.__name__.encode(), structor.qb2))  # make bytes


    def _des(self, val: memoryview | bytes):
        """Deserialize val to NamedTuple instance from Structor.Clans given by
        Structor instance .data with field values as Matter instances

        Parameters:
            val (memoryview | bytes): convertable to Structor data namedtuple
                                      whose class in in Structor.Clans
        """
        if isinstance(val, memoryview):  # memoryview is always bytes
            val = bytes(val)  # convert to bytes

        clan, qb2 = val.split(self.sep.encode(), maxsplit=1)  # left split
        clan = clan.decode()  # make str
        try:
            clan = Structor.Clans[clan]  # convert from .__name__ to class
        except KeyError as ex:
            raise TypeError(f"Invalid type of {clan=}") from ex

        if self.strict and not issubclass(clan, self.clan):
            raise TypeError(f"Expected type={self.clan}, got {clan}")

        # we could make StructSuber more general by allowing the clan stored
        # to be the orginally serialized val's class instead of .clan
        # then .clan is the default but not forced
        return Structor(clan=clan, qb2=qb2).data


    def put(self, keys: Matter|str|bytes|memoryview|Iterable, val: NamedTuple,
                  *, stern: bool=False):
        """Puts val at key made from keys. Does not overwrite

        Returns:
            result (bool): True If successful, False otherwise, such as key
                           already in database.
        Parameters:
            keys (Matter|str|bytes|memoryview|Iterable): to be combined into key
            val (NamedTuple): value with fields as either Matter instances or qb64
            stern (bool): True means enforce each key in keys is serialized
                               Matter instance
                          False means do not enforce.
                          Default False
        """
        key=self._tokey(keys, stern=stern)  # convert to qb2 for compact storage
        val=self._ser(val)  # convert to qb2 for compact storage

        if key in self.store:
            return False  # already in .store

        self.store[key] = val
        return True



    def pin(self, keys: Matter|str|bytes|memoryview|Iterable, val: NamedTuple,
                  *, stern: bool=False):
        """Pins (sets) val at key made from keys. Overwrites.

        Returns:
            result (bool): True If successful. False otherwise.

        Parameters:
            keys (Matter|str|bytes|memoryview|Iterable): to be combined into key
            val (NamedTuple): value with fields as either Matter instances or qb64
            stern (bool): True means enforce each key in keys is serialized
                               Matter instance
                          False means do not enforce.
                          Default False
        """
        key=self._tokey(keys, stern=stern)  # convert to qb2 for compact storage
        val=self._ser(val)  # convert to qb2 for compact storage
        self.store[key] = val
        return True


    def get(self, keys: Union[str, Iterable], *, stern: bool=False):
        """Gets val at keys

        Returns:
            val (NamedTuple|None): value with fields as Matter instances
                                   None if no entry at keys
        Parameters:
            keys (Matter|str|bytes|memoryview|Iterable): to be combined into key
            stern (bool): True means enforce each key in keys is serialized
                               Matter instance
                          False means do not enforce.
                          Default False
        Usage:
            Use walrus operator to catch and raise missing entry
            if (data := mydb.get(keys)) is None:
            raise ExceptionHere
            use data here
        """
        key=self._tokey(keys, stern=stern)
        val = self.store.get(key)
        return (self._des(val) if val is not None else None)


    def rem(self, keys: Union[str, Iterable], *, stern: bool=False):
        """Removes entry at keys

        Returns:
            result (bool): True if key exists so delete successful.
                           False if key empty or missing from db
        Parameters:
            keys (Matter|str|bytes|memoryview|Iterable): to be combined into key
            stern (bool): True means enforce each key in keys is serialized
                               Matter instance
                          False means do not enforce.
                          Default False

        Raises KeyError if key to big or otherwise bad
        """
        key=self._tokey(keys, stern=stern)
        try:
            del self.store[key]
        except KeyError as ex:
            return False
        return True


    def cnt(self):
        """Counts all the entries in .store.

        Returns:
            cnt (int): count of all entries
        """
        return len(self.store)


    def getTopItemIter(self, keys: str|bytes|memoryview|Matter|Iterable=b'', *,
                             stern: bool = False, **kwa):
        """Iterates over all the items in top branch of store's key space
        defined by keys where keys may be a truncation of a full key.

        The keys must be either a Matter instance, an Iterable of Matter instances,
        a qb2 serialized Matter instance, an Iterable of qb2 serialized Matter
        instances.

        The resulting key bytes is a concatenation of qb2 serialized Matter instances.

        Returns:
            items (Iterator[tuple[key, val]]): (key, val) tuples of each item
                over the all the items in store whose key startswith key made from
                keys. Keys may be keyspace prefix to return branches of key space.
                When keys is empty then returns all items in subdb

        Parameters:
            keys (str|bytes|memoryview|Iterable): must be either:
                                Matter instance,
                                Iterable of Matter instances,
                                qb2 serialized Matter instance,
                                Iterable of qb2 serialized Matter instances.
                                When empty then iterate over whole store

        The resulting key bytes is a concatenation of qb2 serialized Matter instances.
                If keys is empty then gets all items in store.

        """
        top = self._tokey(keys, stern=stern) if keys else b''  # concatenated qb2 of keys
        for key, val in self.store.items():
            if key.startswith(top):
                yield (self._tokeys(key), self._des(val))
