# -*- encoding: utf-8 -*-
"""
keri.sit.siting module

Siter functionality

"""

import math
from collections import deque

from .. import Versionage, InvalidCodeError
from ..help import isNamedtuple
from ..core import (MtrDex, DigDex, Noncer, Tagger, Number, Truther, Structor,
                    Tabs, Nodage, Leafage, HierLeafage, Proofage, Treeage,
                    FullNode, FullLeaf, HierFullLeaf,
                    PartNode, PartLeaf, HierPartLeaf, Infoage)

from ..db.subing import StructSuber
from .parting import Partage
from .storing import Store

Version = Versionage(major=0, minor=0)
MaxSpan = 256 # 256 bits or forks == leaf limb span
MaxSpanBytes = 32  # MaxSpan in bytes equivalent

NodeTagger = Tagger(tag=Tabs.node)  # used in keys to store Nodes
LeafTagger = Tagger(tag=Tabs.leaf)  # using in keys to store Leaves


class Siter:
    """Siter manages a SAIDed Info Tree (SIT) that implements a compact optimized
    sparse Merkle tree compatible with the KERI CESR cryptographically agile
    serializations.

    Provides the property that the same set of leaves results in the same root
    said (hash digest).

    Uses node space stretching technique so that the number of nodes is always
    the theoretical minimum (1 less than the number of leaves except for the case
    where a root node as one or two empty leaves)

    This node space stretching also ensures that the average depth of leaves int
    the tree approaches the theoretical minimum of log2(L) where L is the number
    of leaves. This maximizes performance by minimizing the number of hashes
    (digest operations) and reads for inclusion/exclusion proofs. This is
    particularly beneficial when the leaf key space is dense at low elevations
    as is the case for sequential keys.

    Each new leaf effectively stretches the node space as needed to fill in/out
    the new leaf. Once a node is created is stays in place and other nodes
    are inserted above it or below it in order to hold new leaves. A given
    set of leaves no matter the order of insertion always produces the same
    root said (hash, digest), thus preserving the most important property of
    a sparse Merkle tree.

    Except for the root node, all real nodes have two non-empty children.
    Thus the number of nodes is always 1 less than the number of leaves
    (except when the root has one or more empty leaves). This minimizes the
    number of real nodes to its theoretical limit.

    The keys or indices for each leaf is called its limb. All limbs
    are of length MaxSpan (256). Each node also has a limb whose span is less
    than MaxSpan. Thus any node limb is a prefix to some set of potential
    leaf limbs. The node's limb and span is stored along with its children's
    limbs.

    A new leaf is inserted by climbing down a branch where at each fork
    the leaf follows child nodes whose limb is a prefix of the leaf and if
    not then creates a new forking node to accomodate the leaf.

    When the leaf hits child node with a non-matching prefix then a new
    forking node is inserted above the non-matching node and below the parent
    node of the non-matching node. The new forking node's prefix is set to
    the maximally length common span of the new leaf's limb and the old
    non-matching node's limb. The children of the new forking node are the
    leaf and the old node attached at the appropriate child as determined
    by the bit where their limbs differ. The new forking node replaces the
    old node as a child of the prior partent node.

    When the leaf hits a child leaf attached to a node, then a new forking
    node is created whose prefix is the common span of both leaves. The
    new forking node replaces the old child leaf as the parent node's child
    and the two leaves are attached at the appropriate child as determined by
    the bit where their limbs differ.

    The insert logic is elegantly simple. The tree streches by adding new
    nodes between existing nodes as needed to fit leaves without expanding
    any empty or half-empty ancestor nodes (nodes with two or one empty children).

    Because each node includes its prefix, its position within the virtual
    sparse Merkle tree is fixed. Nodes with different prefixes are placed above
    or below it.

    This lack of ancestor expansion means that the average depth for any
    given set of leaves is always minimized and for uniformly distributed
    leaf limbs (keys) the average depth always approaches the theoretical
    minimum of log2(L) where L is the number of inserted leaves.  Stretching
    without ancestor expansion means that dense subtrees such as subtrees
    with sequential leaf limbs (keys) that reside at the bottom of the
    leaf limb (key) space, do not explode the average depth of the whole tree.

    Thus the second important property of a SIT is that the number of hashes
    and/or database reads to verify an inclusion/exclusion proof for a leaf
    is always about log2(L) where L is the number of leaves. The maximizes
    performance for the most common operations.

    Attributes::

    Properties:
        tuider (Noncer): instance encoding crypto 16 byte4 tree unique identifier
                       this ensures separation of digests within each unique tree.
        tuid (str): qb64 of .tuider
        code (str): qb64 digest code shared by all node/leaf SAIDs
        root (Partage: instance of root Partage as (said, nodage)) where
                       values are matter instances:
                       said is Diger instance, part is Nodage instance whose
                           values are Matter instances
        store (Store|StructSuber):  instance of storage interface adapter either:
                                Store for fast in memory or
                                SructSuber for persistent on disk


    Hidden Attributes:
        _tuider (Noncer): instance encoding crypto 16 byte4 tree unique identifier
                       this ensures separation of digests within each unique tree.
        _code (str): qb64 digest code shared by all node/leaf SAIDs
        _root (Partage: instance of root Partage as (said, nodage)) where
                       values are matter instances:
                       said is Diger instance, part is Nodage instance whose
                           values are Matter instances
        _store (Store|StructSuber):  instance of storage interface adapter either:
                                Store for fast in memory or
                                SructSuber for persistent on disk
    """
    Dummy = '#'  # default dummy for computing SAIDs
    Code = MtrDex.Blake3_256  # class default code for computing SAIDs

    @classmethod
    def saidify(cls, full, label='said', code=None):
        """Computes said of full and returns saidified copy of it where
        said field value given by label is replaced with computed said as saider.

        Returns::
            full (namedtuple): instance as saidified replacement of full

        Parameters::
            full (namedtuple): instance from which to compute and replace said
                                  field given by label
            label (str): field to hold said
            code (str|None): digest code for computing said. None means cls.Code


        Eventually when we have a Structor subclass with group code we can
        use a Structor instance to calculate the said
        """

        code = code if code is not None else cls.Code

        dqb64b = {l: v.qb64b for l, v in full._asdict().items()}  # get .qb64b of each field
        try:
            # create  dumied said field as bytes
            dqb64b[label] = (cls.Dummy * Noncer._fullSize(code)).encode()
        except KeyError as ex:
            raise ValueError(f"Invalid said field {label=}") from ex

        ser = b''.join(dqb64b.values())  # dummied ser
        saider = Noncer(ser=ser, code=code)
        if saider.code not  in DigDex:  # reforce strict so must be valid digest
            raise InvalidCodeError(f"Unsupported Digest code={saider.code}.")

        rkwa = dict()  # dict for namedtuple replace of said field with saider
        rkwa[label] = saider
        return full._replace(**rkwa)


    @staticmethod
    def rightAtSpanInt(limb, span):
        """Returns which side of limb at span where:
        True is right and False is left
        Usually applied to leaf limbs so uses leaf convention:
        Convention MSb at span 1 and LSb at span 256.
        Minimum span allowed is 1 and maximum is 256.
        span is how many bits into limb either node or leaf.
        A leaf is always attached as a child of a parent node. The leaf child
        side is determined by bit position in leave limb that must be greater
        that span of parent node's span

        Returns:
            side (bool): False if bit at span is  0 (side is left)
                         True if bit at span is 1 (side is right)

        Parameters:
            limb (int): 256 bit int where MSbits are forks (0 left, 1 right)
            span (int): get bit at span where:
                            span = 1 is MSb of limb
                            span = 256 is LSb of limb
        """
        if span <= 0 or span > MaxSpan:
            raise ValueError(f"Invalid span, not 0<{span=}<={MaxSpan}")

        return True if (limb >> (MaxSpan - span) & 1) else False


    @staticmethod
    def rightAtSpan(limber, spanner):
        """Returns which side of limber at spanner where:
        True is right and False is left
        where limber and spanner are Matter primitives.
        Wrapper around Siter.rightAtSpanInt
        Convention MSb at span 1 and LSb at span 256.
        Minimum allowed span is 1 and maximum is 256.

        Returns:
            side (bool): False if bit at span is  0 (side is left)
                         True if bit at span is 1 (side is right)

        Parameters:
            limber (Diger): instance .num is 256 bit int where MSbits
                            are forks (0 left, 1 right)
            spanner (Number): instane .num is span where:
                         span = 1 is MSb of limb
                         span = 256 is LSb of limb
        """
        return Siter.rightAtSpanInt(limb=limber.num, span=spanner.num)


    @staticmethod
    def twigAtSpanInt(limb, span):
        """Returns right shifted masked limb with span MS bits in order
        to match limb prefixes (twigs). Values are ints.

        Returns:
            twig (int|None): right shifted masked limb with span MS bits.
                             None if root with empty twig at span = 0

        Parameters:
            limb (int): 256 bit int where MSbits are forks (0 left, 1 right)
            span (int): number of MS bits in limb to shift and mask where:
                            span = 1 is MSb of limb
                            span = 256 is LSb of limb
        """
        if span < 0 or span >= MaxSpan:
            raise ValueError(f"Invalid twig span, not 0<={span=}<{MaxSpan}")
        elif span == 0:  # root so empty twig
            return None
        mask = ((1 << span) - 1)
        return ((limb >> (MaxSpan-span)) & mask)


    @staticmethod
    def twigAtSpan(limber, spanner):
        """Returns right shifted masked limb with span MS bits in order
        to match limb prefixes (twigs).
        Values are Matter instances
        Wrapper around Siter.twigAtSpanInt

        Returns:
            twigger (Diger): instance .num right shifted masked limb with
                             span MS bits.

        Parameters:
            limber (Diger): instance .num is 256 bit int where MSbits are forks
                            (0 left, 1 right)
            spanner (Number): instance .num  is number of MS bits in limb to
                              shift and mask where:
                                span = 1 is MSb of limb
                                span = 256 is LSb of limb
        """
        return Number(num=Siter.twigAtSpanInt(limb=limber.num, span=spanner.num))


    @staticmethod
    def fitLeafNodeInt(leaf, node, span):
        """Determines if node limb twig of size span is prefix of leaf limb
        i.e. leaf limb would fit at or below node twig on child branch of node
        Values are int

        Returns::
            fit (bool): True means leaf limb would fit on node. i.e. node twig
                            is prefix of leaf limb so same branch
                        False means leaf limb not fit on node i.e. node twig
                            is not prefix of leaf limb so not same branch
        Parameters::
            leaf (int): limb
            node (int): limb
            span (int): span of node limb used to get node twig.
        """
        return Siter.twigAtSpanInt(node, span) == Siter.twigAtSpanInt(leaf, span)


    @staticmethod
    def fitLeafNode(leafer, noder, spanner):
        """Determines if node limb twig of node of size spanner is prefix of leaf limb
        i.e. leaf limb would fit at or below node twig
        Parameters are Matter instances

        Returns::
            fit (bool): True means leaf limb would fit on node. i.e. node twig
                            is prefix of leaf limb so same branch
                        False means leaf limb not fit on node i.e. node twig
                            is not prefix of leaf limb so not same branch
        Parameters::
            leafer (Diger): limb
            noder (Diger): limb
            spanner (Number): span of node limb used to get node twig
        """
        return Siter.fitLeafNodeInt(leafer.num, noder.num, spanner.num)


    @staticmethod
    def sameLeafNodeSpan(leafer, noder, spanner):
        """Returns span of bits for which prefix for leaf and node limbs are the
        same.  Values are Matter instances

        Returns:
            samer (Number): instance span of prefix for which leaf and node
                            limbs are same
                        O when first bit differs. same is <= span of node

        Parameters:
            leafer (Number): instance limb of leaf with MaxSpan MSbits
            noder (Number): instance limb of node with span MSbits
            spanner (Number): instance span of node limb (max MaxSpan-1, min 0)
        """
        same = self.sameLeafNodeSpanInt(leaf=leafer.num, node=noder.num, span=spanner.num)
        return(Number(num=same))


    @staticmethod
    def forkSpanSwapInt(left, right):
        """Computes and returns tuple (span, swap) where:
        span is int of shallowest fork (bit position) where limbs differ
            (1 is shallest, 256 is deepest)
        swap is boolean True means left and right need to swap at fork
                            because left limb is 1 and right limb is 0 at fork
                        False means left and right do not need to swap at fork
                            because left limb is 0 and right limb is 1 at fork
        Values are ints

        Returns::
            fork (tuple): of form (span, swap) where:
                span is int of shallowest fork (bit position) where
                    limbs differ (1 is shallest, 256 is deepest)
                swap is boolean
                    True means left and right need to swap at fork
                        because left limb is 1 and right limb is 0 at fork
                    False means left and right do not need to swap at fork
                        because left limb is 0 and right limb is 1 at fork

        Parameters::
            left (int): 256 bit limb on left side
            right (int): 256 bit limb on right side
        """
        if left == right:
            raise ValueError(f"Bad pair left={right=}")
        for span in range(1, 257):  # maxrange==256, one less than upper limit
            leftbit = (left >> (MaxSpan - span)) & 1
            rightbit = (right >> (MaxSpan - span)) & 1
            if leftbit != rightbit:  # shallowest fork found at span
                swap = bool(leftbit)
                break

        return (span, swap)


    @staticmethod
    def forkSpanSwap(lefter, righter):
        """Computes and returns tuple (span, swap) where:
        span is int of shallowest fork (bit position) where limbs differ
            (1 is shallest, 256 is deepest)
        swap is boolean True means left and right need to swap at fork
                            because left limb is 1 and right limb is 0 at fork
                        False means left and right do not need to swap at fork
                            because left limb is 0 and right limb is 1 at fork
        Values are matter instances

        Returns::
            fork (tuple): of form (spanner, swap) where:
                spanner is Number of shallowest fork (bit position) where
                    limbs differ (1 is shallest, 256 is deepest)
                swap is boolean
                    True means left and right need to swap at fork
                        because left limb is 1 and right limb is 0 at fork
                    False means left and right do not need to swap at fork
                        because left limb is 0 and right limb is 1 at fork

        Parameters::
            lefter (Diger): instance of 256 bit limb on left side
            righter (Diger): instance of 256 bit limb on right side
        """
        span, swap = Siter.forkSpanSwapInt(lefter.num, righter.num)
        return (Number(num=span), swap)


    @staticmethod
    def fullize(part, tuid, code):
        """Populates and saidifys an appropriate FullNode, FullLeaf, or HierFullLeaf
        derived from part where part is respectively a PartNode, PartLeaf, or
        HierPartLeaf

        Returns::
            full (FullNode|FullLeaf|HierFullLeaf): instance where said is computed
                    from full tabbed namedtuple (typed attribute block) as derived
                    from part with code

        Parameters::
            part (PartNode|PartLeaf|HierPartLeaf): instance with Matter instance
                                                   field values
            tuid (str): qb64 of tree wide tuid
            code (str): tree wide digest code for computing said digest
        """
        if isinstance(part, PartNode):
            full = FullNode(tab=Tagger(tag=Tabs.node),
                            tuid=Noncer(nonce=tuid),
                            said=Noncer(nonce=""),
                            span=part.span,
                            limb=part.limb,
                            left=part.left,
                            right=part.right)

        elif isinstance(part, PartLeaf):
            full = FullLeaf(tab=Tagger(tag=Tabs.leaf),
                            tuid=Noncer(nonce=tuid),
                            said=Noncer(nonce=""),
                            span=part.span,
                            limb=part.limb)
        elif isinstance(part, HierPartLeaf):
            full = HierFullLeaf(tab=Tagger(tag=Tabs.hleaf),
                                tuid=Noncer(nonce=tuid),
                                said=Noncer(nonce=""),
                                span=part.span,
                                limb=part.limb,
                                stem=part.stem)

        else:
            raise ValueError(f"Unrecognized {part=} class")

        return Siter.saidify(full, code=code)


    @staticmethod
    def verify(proof, kind=None, root=None, leaf=None, tuid=None):
        """verify proof (inclusion/exclusion) with root said for leaf

        Returns::
            result (bool|None):  True if proof verifies of kind for leaf
                                 False if proof does not verify as kind for leaf
                                 None if problem with proof verification
        Parameters::
            proof (iterable[FullNode|FullLeaf|HierFullLeaf|PartNode|PartLeaf|HierPartLeaf|Proofage]):
                of parts of branch (full or not) from  root down to bottom.
                first element of proof may be a Proofage that
                provides tree wide tuid and digest code as well as proof kind
            kind (bool|None): of proof True means inclusion False meams exclusion
                              None means use default or get from proofage if any
            root (Partage|Noncer|Diger|str|None): said polymorphic used to get
                        root saider where:
                    None means assume top node of proof is valid root so root
                         saider is top.said or supplied proofage root
                    Noncer then root said is instance.qb64
                    Partage  instance with Matter instance values with root said
                        instance.said.qb64
                    str then root said is in qb64 form

            leaf (Partage|Noncer|str|None): used to get leaf limb to compare
                        for proof instance is polymorphic where:
                    None means use last part of proof as target since all proofs
                        inclusion and exclusion end in target leaf of proof
                        use target.limb as leafer
                    Noncer instance uses instance as leafer
                    Partage instance with Matter instance values whose
                        instance.part.limb as leafer
                    str qb64 use to create leafer from Noncer(qb64=leaf)
            tuid (Noncer|str|None): used to compare tuid's in proof parts
                    None means assume top node of proof is valid root so root
                         tuid is tuid or supplied proofage tuid
                    Noncer then tuid is instance.qb64
                    str then tuid is in qb64 form


        FullNode = (tab, tuid, said, span, limb, left, right)
        FullLeaf = (tab, tuid, said, span, limb)
        HierFullLeaf = (tab, tuid, said, span, limb, stem)
        PartNode = (tab, span, limb, left, right)
        PartLeaf = (tab, span, limb)
        HierPartLeaf = (tab, span, limb, stem)
        """
        code = None

        proof = deque(proof)  # make copy as deque since destructive
        proofage = proof[0]
        if isinstance(proofage, Proofage):  # use its tuid, code, and kind
            proof.popleft() # remove proofage from proof
            tuid = proofage.tuid.qb64
            root = proofage.root if root is None else root  # prefer arg root
            kind = proofage.kind.truth if kind is None else kind  # prefer arg kind
            code = proofage.root.code  # tree wide code from root
        else:
            kind = kind if kind is not None else True  # default

        if tuid is not None:  # use provided tuid parameter
            try:  # tuid from parameter
                if isinstance(tuid, Noncer):  # tuid is Noncer
                    tuid = tuid.qb64  # prefer provided tuid
                elif isinstance(tuid, str):
                    tuid = Noncer(qb64=tuid).qb64  # force matter check
                else:
                    return None  # bad tuid
            except Exception as ex:  # invalid tuid
                return None  # bad provided tuid

        # start verification
        top = proof.popleft()  # top which should be the root
        try:
            if isinstance(top, PartNode):
                if not tuid:
                    return None  # invalid proof with top PartNode but no proofage
                top = Siter.fullize(part=top, tuid=tuid, code=code)  # computes said
            else:
                node = Siter.saidify(full=top, code=code)  # verify top node said
                if node.said.qb64 != top.said.qb64:
                    return None  # invalid top node in proof said does not verify
        except Exception as ex:
            return None  # bad top

        if not tuid:
            tuid = top.tuid.qb64

        try:  # rooter provides Noncer instance of proof target root said
            if root is None:  # use top of proof
                rooter = top.said  # use said from top of proof as rooter
                code = code if code is not None else rooter.code  # prefer proofage
            elif isinstance(root, Noncer):  # rooter is root as Noncer
                rooter = root
                code = rooter.code  # prefer provided root
            elif isinstance(root, Partage):  # root.part.said is rooter
                rooter = root.said
                code = rooter.code  # prefer provided root
            elif isinstance(root, str):  # rooter is Noncer using root as qb64
                rooter = Noncer(qb64=root)
                code = rooter.code  # prefer provided root
            else:
                return None  # bad root
            if not rooter.nonce:  # empty rooter so bad verify request
                return None  # bad empty target root
        except Exception as ex:  # invalid rooter maybe empty
            return None  # not provable include nor exclude

        try:  # leafer provides Noncer instance of proof target leaf limb
            if leaf is None:  # use bottom of proof
                leafer = proof[-1].limb  # last always target of proof
            elif isinstance(leaf, Noncer):  # leaf is leafer
                leafer = leaf
            elif isinstance(leaf, Partage):  # leaf.part.limb is leafer
                leafer = leaf.part.limb
            elif isinstance(leaf, str):  # leaf is qb64 of leafer
                leafer = Noncer(qb64=leaf)
            else:
                return None  # bad leaf
            if not leafer.nonce:  # empty leafer so bad verify request
                return None  # bad empty target leaf
            if leafer.code != code:
                return None  # bad code not match tree wide
        except Exception as ex:  # invalid leafer maybe empty
            return None  # not provable include nor exclude


        if top.span.num != 0:
            return None  # invalid top as root node in proof must have span 0

        if not tuid:  # no proofage so use tops tuid
            tuid = top.tuid.qb64  # all full parts must use same tuid

        if top.said.qb64 != rooter.qb64:
            return None  # mismatch between target and proof roots
        try:
            return Siter._verify(proof, kind, top, leafer, tuid, code)
        except Exception as ex:
            return None  # bad proof

    @staticmethod
    def _verify(proof, kind, node, leafer, tuid, code):
        """Recursive descent of proof or kind with target leafer

        Returns::
            result (bool|None):  True if proof verifies of kind for leaf
                                 False if proof does not verify as kind for leaf
                                 None if problem with proof verification


        Parameters::
            proof (deque[FullNode|FullLeaf|HierFullLeaf|PartNode|PartLeaf|HierPartLeaf|Proofize]):
                of parts of branch after node down to bottom with last part leaf target
            kind (bool): of proof True means inclusion False meams exclusion
            node (FullNode): current node
            leafer(Noncer): instance of target leaf said
            tuid (str): qb64 value of tree wide tuid
            code (str): qb64 value of tree wide digest code


        FullNode = (tab, tuid, said, span, limb, left, right)
        FullLeaf = (tab, tuid, said, span, limb)
        HierFullLeaf = (tab, tuid, said, span, limb, stem)
        PartNode = (tab, span, limb, left, right)
        PartLeaf = (tab, span, limb)
        HierPartLeaf = (tab, span, limb, stem)
        """
        # get childer on side of node that matches limb of leafer
        try:
            if Siter.rightAtSpanInt(leafer.num, node.span.num + 1):  # go right
                # get child on right side
                childer = node.right   # empty or leaf saider or node saider
            else:  # go left
                # get child on left side
                childer = node.left  # empty or leaf saider or node saider
        except ValueError as ex:
            return None  # badly formed Node or Limb span

        if not proof:  # no target or child remaining so bad proof
            return None

        if not childer.nonce:  # empty child of node can only happen at root
            if node.span.num != 0:  # empty child but not root so bad proof
                return None  # bad proof
            if not proof:  # missing last so bad proof
                return None
            last = proof.popleft()
            if (last.tuid.qb64 != tuid or
                    last.limb.code != code or
                    last.limb.qb64 != leafer.qb64):  # bad last
                # last not match tree wide tuid or tree wide code or targe
                return None  # bad proof
            full = Siter.saidify(full=last, code=code)  # verify last said
            if full.said.qb64 != last.said.qb64:  # last said  does not verify
                return None  # bad last so bad proof

            if kind:  # inclusion
                return False   # invalid inclusion when empty child of root
            else:  # exclusion
                return True  # valid exclusion when empty child of root

        child = proof.popleft()
        if child.limb.code != code:
            return None  # mismatch limb code with tree wide code
        if isinstance(child, (PartNode, PartLeaf, HierPartLeaf)):
            child = Siter.fullize(part=child, tuid=tuid, code=code)  # computes said
        else:
            if child.tuid.qb64 != tuid:
                return None  # bad child proof
            full = Siter.saidify(full=child, code=code)  # verify child said
            if full.said.qb64 != child.said.qb64:
                return None  # invalid child in proof, said does not verify

        if child.said.qb64 != childer.qb64:  # bad link down tree
            # node's child said given by childer does not match said of child
            # full provided as next proof part so branch broken
            return None  # bad proof

        if child.tab.tag in (Tabs.leaf, Tabs.hleaf):  # child is leaf not node
            if not kind:  # exclusion get last as target leaf
                if not proof:  # missing last so bad proof
                    return None
                last = proof.popleft()
                if last.limb.code != code or last.limb.qb64 != leafer.qb64:
                    # last limb not tree wide code or not match target
                    return None  # bad proof
                if isinstance(last, (PartNode, PartLeaf, HierPartLeaf)):
                    last = Siter.fullize(part=last, tuid=tuid, code=code)  # computes said
                else:
                    if last.tuid.qb64 != tuid:
                        return None  # bad proof
                    full = Siter.saidify(full=last, code=code)  # verify last said
                    if full.said.qb64 != last.said.qb64:
                        return None  # bad last in proof, so bad proof

                if (child.limb.qb64 != leafer.qb64 and
                        child.said.qb64 != last.said.qb64):  # child not match target
                    return True  # valid exclusion
                return False  # invalid exclusion

            else:  # inclusion child is target
                if child.limb.qb64 == leafer.qb64:  # child matches target
                    return True
                return False

        # else child is node so attempt to walkdown node based on its prefix
        #  walkdown means span of limb of node is longer than common span
        #  between node and leaf
        # if cannot  walk down child node on side:
        #      then target is excluded
        # else: can  walk down past child node
        #       recurse with with child node on side
        try:
            if not Siter.fitLeafNode(leafer=leafer,
                                     noder=child.limb,
                                     spanner=child.span):  # cannot walk down
                # leaf cannot walk down child node path so leaf not in tree
                if not kind:  # exclusion get last as target leaf
                    if not proof:  # missing last so invalid proof
                        return None
                    last = proof.popleft()
                    if last.limb.code != code or last.limb.qb64 != leafer.qb64:
                        # last limb not tree wide code or not match target
                        return None  # bad proof
                    if isinstance(last, (PartNode, PartLeaf, HierPartLeaf)):
                        last = Siter.fullize(part=last, tuid=tuid, code=code)  # computes said
                    else:
                        if last.tuid.qb64 != tuid:
                            return None  # bad proof
                        full = Siter.saidify(full=last, code=code)  # verify last said
                        if full.said.qb64 != last.said.qb64:
                            return None  # bad last in proof, so bad proof

                    if (child.said.qb64 == last.said.qb64):  # child node match last
                        return None  # bad proof node must never match last leaf said
                    return True  # valid exclusion

                else:  # inclusion child is node so can't match target leaf
                    return None  # bad inclusion proof
        except ValueError as ex:
            return None  # badly formed leaf or node

        # can walk down child node, so recurse
        if child.span.num <= node.span.num:
            return None  # bad child, child node's span must be > parent's
        return Siter._verify(proof=proof, kind=kind, node=child, leafer=leafer,
                             tuid=tuid, code=code)


    def __init__(self, tuid=None, code=MtrDex.Blake3_256, store=None, **kwa):
        """Initialize instance

        Parameters::
            tuid (str|bytes|Noncer|None): qb64 or qb64b or Noncer instance of
                                   16 byte tree unique identifier.
                                   None means generate random crypto strength
                                   value using a Noncer.
            code (str|bytes): tree wide digest code (qb64 or qb64b) for saids
            store (Store|StructSuber|None):  instance of storage class for
                                node and leaf storage. Keyspace is composed of
                                (tuid, node/leaf tag, part said). Which allows
                                extracing only nodes or only leaves based on
                                node/leaf tag in key.
                                When None defaults to Store which is fast
                                in-memory storage
            nodeStore (Store|StructSuber|None):  instance of storage class for
                                leaf storage. When None defaults to Store which
                                is fast in-memory storage
        """
        if isinstance(tuid, Noncer):
            if tuid.code == MtrDex.Empty:  # empty so generate from random
                # None generates crypto random value
                tuid = Noncer(nonce=None).qb64  # get str as qb64
            else:
                tuid = tuid.qb64  # get str as qb64
        self._tuider = Noncer(nonce=tuid)

        self._code = code if code is not None else self.Code
        if self.code not in DigDex:
            raise ValueError(f"Invalid digest code={self.code}")

        self._store = store if store is not None else Store()

        # make and insert root node in .store
        # span is 0, limb is all zeros, left is empty, right is empty
        nodage = Nodage(span=Number(num=0),
                         limb=Noncer(raw=bytes(MaxSpanBytes), code=self.code),
                         left=Noncer(nonce=""),
                         right=Noncer(nonce=""))
        self._root = Partage(self.sayNode(nodage), nodage)
        self.pinNode(saider=self.root.said, nodage=self.root.part)


    @property
    def tuider(self):
        """Property tuider (tree wide tuid)

        Returns:
            tuider (Noncer): ._tuider of Tree Unique IDentifier (TUID)

        Getter for ._tuider makes it read only
        """
        return self._tuider


    @property
    def tuid(self):
        """Property tuid tree wide tuid)

        Returns:
            tuid (tre): qb64 of .tuider
        """
        return self._tuider.qb64

    @property
    def code(self):
        """Property code (tree wide code)

        Returns:
            code (str): qb64 hard part tree wide digest algorithm code

        Getter for ._code makes it read only
        """
        return self._code

    @property
    def store(self):
        """Property store, data storage adapter for tree, store nodes and leaves

        Returns:
            store (Store|StructSuber): instance of storage adapter

        Getter for ._store makes it read only
        """
        return self._store

    @property
    def root(self):
        """Property root, tree root

        Returns:
            root (Partage): instance namedtuple (said, nodage)

        Getter for ._root makes it read only unless use setter
        """
        return self._root

    @root.setter
    def root(self, root):
        """ root property setter"""
        if (not isNamedtuple(root) or
                not isinstance(root, Partage) or
                not isinstance(root.part, Nodage)):
            raise TypeError(f"Unexpected root type={type(root)}")
        self._root = root


    def fullify(self, partage, sayit=False):
        """Populates and saidifys an appropriate FullNode, FullLeaf, or HierFullLeaf
        derived from partage as determined by type of part in partage, Nodage,
        Leafage, or HierLeafage.

        Returns::
            full (FullNode|FullLeaf|HierFullNode): instance where said is computed
                    from full tabbed namedtuple (typed attribute block) as derived
                    from partage and supplemented with tree fields from .self.

        Parameters::
            partage (Partage): instance with Matter instance field values
            sayit (bool): True means recompute said of resultant full
                          False means use said from partage. default False
                            for use case of generating proofs from already
                            saided parts.

        """
        if isinstance(partage.part, Nodage):
            full = FullNode(tab=Tagger(tag=Tabs.node),
                               tuid=self.tuider,
                               said=partage.said,
                               span=partage.part.span,
                               limb=partage.part.limb,
                               left=partage.part.left,
                               right=partage.part.right)

        elif isinstance(partage.part, Leafage):
            full = FullLeaf(tab=Tagger(tag=Tabs.leaf),
                               tuid=self.tuider,
                               said=partage.said,
                               span=partage.part.span,
                               limb=partage.part.limb)

        elif isinstance(partage.part, HierLeafage):
            full = HierFullLeaf(tab=Tagger(tag=Tabs.hleaf),
                                tuid=self.tuider,
                                said=partage.said,
                                span=partage.part.span,
                                limb=partage.part.limb,
                                stem=partage.part.stem)

        else:
            raise ValueError(f"Unrecognized {partage=} class")

        if sayit:
            full = self.saidify(full, code=self.code)

        return full


    def partify(self, partage):
        """Populates an appropriate PartNode, PartLeaf, or HierPartLeaf derived
        from partage as determined by type of part in partage, Nodage, Leafage,
        or HierLeafage.
        The main distinction of a PartNode, PartLeaf, or HierPartLeaf from a
        Nodage, Leafage, or HierLeafage respextively is the precense of the
        tab field in the former whose tag value when serialized enables a parser
        to detect the part type as befitting a TypedStructs group of TABs
        (TypedAttributeBlockss)

        Returns::
            part (PartNode|PartLeaf|HierPartLeaf): instance with appropriate
                    tab tag field from part TAB namedtuple
                    (typed attribute block) as derived from partage

        Parameters::
            partage (Partage): instance with Matter instance field values
            sayit (bool): True means recompute said of resultant full
                          False means use said from partage. default False
                            for use case of generating proofs from already
                            saided parts.

        """
        if isinstance(partage.part, Nodage):
            part = PartNode(tab=Tagger(tag=Tabs.pnode),
                            span=partage.part.span,
                            limb=partage.part.limb,
                            left=partage.part.left,
                            right=partage.part.right)

        elif isinstance(partage.part, Leafage):
            part = PartLeaf(tab=Tagger(tag=Tabs.pleaf),
                            span=partage.part.span,
                            limb=partage.part.limb)

        elif isinstance(partage.part, HierLeafage):
            part = HierPartLeaf(tab=Tagger(tag=Tabs.hpleaf),
                                span=partage.part.span,
                                limb=partage.part.limb,
                                stem=partage.part.stem)

        else:
            raise ValueError(f"Unrecognized {partage=}")

        return part


    def say(self, sayage):
        """Computes and returns said as Matter primitive of part given by sayage
        (either Nodage, Leafage, or HierLeafage) where said is computed with
        from sayage supplemented with per tree and per part field values taken
        from .self (Siter instance).

        To 'say' is to 'hash' or to 'digest' the part.

        Returns::
            saider (Noncer): instance where said is computed from full
                            derived from sayage as supplemented with tree fields

        Parameters::
            sayage (Nodage|Leafage|HierLeafage): instance whose field values are
                                                 Matter instances

        """
        if isinstance(sayage, Nodage):
            return self.sayNode(sayage)
        elif isinstance(sayage, (Leafage, HierLeafage)):
            return self.sayLeaf(sayage)
        else:
            raise TypeError(f"Unrecognized sayage type={type(sayage)}")


    def sayNode(self, nodage):
        """Computes and returns said as Matter primitive of node given by nodage
        where said is computed with a FullNode derived from nodage
        supplemented with per tree and per part field values taken from .self
        (Siter instance).
        To 'say' is to 'hash' or to 'digest' the node.

        Returns::
            saider (Noncer): instance where said is computed from FullNode
                            derived from nodage as supplemented with tree fields

        Parameters::
            nodage (Nodage): instance whose field values are Matter instances
        """
        if not isinstance(nodage, Nodage):
            raise TypeError(f"Unrecognized nodage type={type(nodage)}")

        full = FullNode(tab=Tagger(tag=Tabs.node),
                       tuid=self.tuider,
                       said=Noncer(nonce=""),
                       span=nodage.span,
                       limb=nodage.limb,
                       left=nodage.left,
                       right=nodage.right)

        full = self.saidify(full, code=self.code)
        return full.said


    def sayLeaf(self, leafage):
        """Computes and returns said of leaf as Matter primitive where said is
        computed with a FullLeaf, or HierFullLeaf derived from leafage
        supplemented with per tree and per part field values taken from self
        (Siter instance)

        To 'say' is to 'hash' or to 'digest' the leaf.

        Returns::
            saider (Noncer): instance where said is computed from FullLeaf or
                             HierFullLeaf derived from leafage as supplemented
                             with tree wide fields

        Parameters::
            leafage (Leafage|HierLeafage): instance whose field values are Matter
                             instances
        """
        if isinstance(leafage, Leafage):
            full = FullLeaf(tab=Tagger(tag=Tabs.leaf),
                               tuid=self.tuider,
                               said=Noncer(nonce=""),
                               span=leafage.span,
                               limb=leafage.limb)
        elif isinstance(leafage, HierLeafage):
            full = HierFullLeaf(tab=Tagger(tag=Tabs.hleaf),
                               tuid=self.tuider,
                               said=Noncer(nonce=""),
                               span=leafage.span,
                               limb=leafage.limb,
                               stem=leafage.stem)
        else:
            raise TypeError(f"Unrecognized leafage type={type(leafage)}")

        full = self.saidify(full, code=self.code)
        return full.said


    def isNode(self, saider):
        """Given said returns True if said belongs to node, False otherwise
        Checks for presence in .store and that 0 <= span < MaxSpan

        Returns::
            result (bool):  True means said given by saider corresponds to leaf
                            False otherwise

        Parameters::
            saider (Noncer): instance encoding said of nodage
        """
        if (nodage := self.getNode(saider)) is not None:
            if (isinstance(nodage, Nodage) and
                    0 <= nodage.span.num < MaxSpan):
                return True
        return False


    def isLeaf(self, saider):
        """Given said returns True if said belongs to leaf, False otherwise
        Checks for presence in .store and that span is MaxSpan

        Returns::
            result (bool):  True means said given by saider corresponds to leaf
                            False otherwise

        Parameters::
            saider (Noncer): instance encoding said of leafage
        """
        if (leafage := self.getLeaf(saider)) is not None:
            if (isinstance(leafage, (Leafage, HierLeafage)) and
                    leafage.span.num == MaxSpan):
                return True
        return False


    def putNode(self, saider, nodage):
        """Puts node given by nodage into .store at said given by .saider
        Put is idempotent. If node already exists put does not overwrite it.

        Abstract interface to .store storage of Nodage for each node indexed
        by (tuid, node tag, said). Interface uses Matter instances for said and
        Nodage field values that hide the underlying serialization used by the
        storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            result (bool): True if nodage added to .store
                           False if entry at saider said already exists do
                               does not overwrite

        Parameters::
            saider (Noncer): instance encoding said of nodage
            nodage (Nodage): instance whose field values are Matter instances

        """
        return self.store.put((self.tuider, NodeTagger, saider), nodage)


    def pinNode(self, saider, nodage):
        """Pins node given by nodage into .store at said given by .saider
        Pin is not idempotent. If node already exists pin overwrites it.

        Abstract interface to .store storage of Nodage for each node indexed
        by (tuid, node tag, said). Interface uses Matter instances for said and
        Nodage field values that hide the underlying serialization used by the
        storage.
        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Parameters::
            saider (Noncer): instance encoding said of nodage
            nodage (Nodage): instance whose field values are Matter instances

        """
        return self.store.pin((self.tuider, NodeTagger, saider), nodage)


    def getNode(self, saider):
        """Gets node from .store at said given by saider.

        Abstract interface to .store storage of Nodage for each node indexed
        by (tuid, node tag, said). Interface uses Matter instances for said and
        Nodage field values that hide the underlying serialization used by the
        storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            nodage (Nodage|None): instance whose values are Matter instances.
                                  None when not found

        Parameters::
            saider (Noncer): instance encoding said of nodage

        """
        return self.store.get((self.tuider, NodeTagger, saider))


    def remNode(self, saider):
        """Removes node from .store at said given by saider.

        Abstract interface to .store storage of Nodage for each node indexed
        by (tuid, node tag, said). Interface uses Matter instances for said and
        Nodage field values that hide the underlying serialization used by the
        storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            result (bool): True if entry at saider in .store found and removed
                           False if no entry at saider in .store

        Parameters::
            saider (Noncer): instance encoding said of nodage

        """
        return self.store.rem((self.tuider, NodeTagger, saider))


    def cntNode(self):
        """Returns count of nodes in .store

        Abstract interface to .store storage of Nodage for each node indexed
        by (tuid, node tag, said). Interface uses Matter instances for said and
        Nodage field values that hide the underlying serialization used by the
        storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            count (int):  number of node entries in .store.

        Parameters::
        """
        cnt = 0
        for item in self.store.getTopItemIter(keys=(self.tuider, NodeTagger)):
            cnt += 1
        return cnt


    def getNodeItemIter(self):
        """Iterator of node items from .store. where item is (saider, nodage)
        and nodage fields have Matter instance values

        Abstract interface to .store storage of Nodage for each node indexed
        by is (tuid, node tag, said). Interface uses Matter instances for said
        and Nodage field values that hide the underlying serialization used
        by the storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            iterator (tuple): of form (saider, nodage) where:
                              saider (Noncer): of node and
                              nodage (Nodage): with Matter instance field values

        Parameters::

        """
        top = (self.tuider, NodeTagger)
        for keys, nodage in self.store.getTopItemIter(keys=top):
            yield (keys[-1], nodage)  # strip of top from keys



    def putLeaf(self, saider, leafage):
        """Puts leaf given by leafage into .store at said given by .saider
        Put is idempotent. If leaf already exists put does not overwrite it.

        Abstract interface to .store storage of leafage for each leaf indexed
        by (tuid, leaf tag, said). Interface uses Matter instances for saider and
        leafage field values that hide the underlying serialization used by
        the storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            result (bool): True if leafage added to .store
                           False if entry at saider said already exists do
                               does not overwrite

        Parameters::
            saider (Noncer): instance encoding said of leafage
            leafage (Leafage|HierLeafage): instance whose field values are
                                           Matter instances

        """
        return self.store.put((self.tuider, LeafTagger, saider), leafage)


    def pinLeaf(self, saider, leafage):
        """Pins leaf given by leafage into .store at said given by .saider
        Pin is not idempotent. If leaf already exists pin overwrites it.

        Abstract interface to .store storage of leafage for each leaf indexed
        by (tuid, leaf tag, said). Interface uses Matter instances for saider and
        leafage field values that hide the underlying serialization used by
        the storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Parameters::
            saider (Noncer): instance encoding said of leafage
            leafage (Leafage|HierLeafage): instance whose field values are
                                           Matter instances

        """
        return self.store.pin((self.tuider, LeafTagger, saider), leafage)


    def getLeaf(self, saider):
        """Gets leaf from .store at said given by saider.

        Abstract interface to .store storage of leafage for each leaf indexed
        by (tuid, leaf tag, said). Interface uses Matter instances for saider and
        leafage field values that hide the underlying serialization used by
        the storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            leafage (Leafage|HierLeafage|None): instance with Matter instance
                                                values. None when not found.

        Parameters::
            saider (Noncer): instance encoding said of leafage

        """
        return self.store.get((self.tuider, LeafTagger, saider))


    def remLeaf(self, saider):
        """Removes leaf from .store at said given by saider.

        Abstract interface to .store storage of leafage for each leaf indexed
        by (tuid, leaf tag, said). Interface uses Matter instances for saider and
        leafage field values that hide the underlying serialization used by
        the storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            result (bool): True if entry at saider in .store found and removed
                           False if no entry at saider in .store

        Parameters::
            saider (Noncer): instance encoding said of leafage

        """
        return self.store.rem((self.tuider, LeafTagger, saider))


    def cntLeaf(self):
        """Returns count of leaves in .store

        Abstract interface to .store storage of leafage for each leaf indexed
        by (tuid, leaf tag, said). Interface uses Matter instances for saider and
        leafage field values that hide the underlying serialization used by
        the storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            count (int):  number of leaf entries in .store.

        Parameters::
        """
        cnt = 0
        for item in self.store.getTopItemIter(keys=(self.tuider, LeafTagger)):
            cnt += 1
        return cnt


    def getLeafItemIter(self):
        """Iterator of leaf items from .store. where item is (saider, leafage)
        and leafage fields have Matter instance values

        AAbstract interface to .store storage of leafage for each leaf indexed
        by (tuid, leaf tag, said). Interface uses Matter instances for saider and
        leafage field values that hide the underlying serialization used by
        the storage.

        For in memory use compact .qb2 values.
        For archival on disk use .qb64 values.

        Returns::
            iterator (tuple): of form (saider, leafage) where:
                              saider (Noncer): of leaf and
                              leafage (Leafage|HierLeafage): with Matter instance
                                                             field values

        Parameters::

        """
        top = (self.tuider, LeafTagger)
        for keys, leafage in self.store.getTopItemIter(keys=top):
            yield (keys[-1], leafage)  # strip of top from keys


    def updateNode(self, node, childer, side=False):
        """Updage node said given new child said childer at side given by right
        remove old node entry in .store at old said and pin new node entry at
        new said.  Values are Matter instances

        Raises error if unsuccessful

        Returns::
            new (Partage):  instance (said, nodage) with Matter instance values
                        as new node with updated said and child part of nodage

        Parameters::
            node (Partage): instance old node to be update
            childer (Noncer): instance of new child said
            side (bool):  True means replace right child said
                           False means replace left child said
        """
        if not self.remNode(node.said):  # first remove old node
            raise ValueError(f"Attempt to remove missing node="
                             f"{node.said.qb64}")
        # now replace
        side = 'right' if side else 'left'
        kwa = dict()
        kwa[side] = childer
        nodage = node.part._replace(**kwa)
        saider = self.sayNode(nodage)  # update said of node
        self.pinNode(saider, nodage)  # update .store with replacement
        return Partage(saider, nodage)  # return new node


    def forkNode(self, node, left, right, side=False):
        """Attach new forking node to  side (right/left) of node where
        left and right are forking node's left and right children. The limb of
        forking node is set to shallowest common twig of left and right limbs.

        Parameters:
            node (Partage): instance (said, part) of node where:
                            said is Noncer instance of node said
                            part is Nodage instance with Matter instance values
            left (Partage): instance of left child for new forking node
                            (said, part) with Matter instance values.
                            part may be Nodage, Leafage, or HierLeafage instance
            right (Partage): instance of right child for new forking node
                            (said, part) with Matter instance values.
                            part may be Nodage, Leafage, or HierLeafage instance
            side (bool):  False means put forking node on left child of node
                          True means put forking node on right child of node

        Returns:
            newnode (Partage): instance (said, part) of updated node where:
                            said (Noncer): instance of new nodes said
                            part is Nodage instance with Matter instance values

        """
        # create new forking node of left and right with limb at shallowest
        # common span of limbs
        span, swap = self.forkSpanSwapInt(left.part.limb.num, right.part.limb.num)
        span = span - 1  # common span is 1 less than diff bit span
        # since common does not matter if we use left or right limb to get twig
        limb = self.twigAtSpanInt(left.part.limb.num, span) << MaxSpan - span
        if swap:  # swap left and right
            save = left
            left = right
            right = save

        # create nodage of new forking node
        nodage = Nodage(span=Number(num=span),
                        limb=Noncer(num=limb, code=self.code),
                        left=left.said,
                        right=right.said)
        saider = self.sayNode(nodage)  # update said of forking node
        self.pinNode(saider, nodage)  # update .store with forking node
        return self.updateNode(node, saider, side=side)


    def leafFromLeafer(self, leafer, stemmer=None, hier=None):
        """Create leaf to insert from leafer (limber) of leaf limb.
        Creates limb from leafage from limb given by leafer

        Returns::
            leaf (Partage): instance (said, part) where:
                            said is Noncer instance generated from leafage
                            part is Leafage or HierLeafage  instance with Matter
                            instance values based on stemmer and hier

        Parameters::
            leafer (Noncer): instance only per leaf limb unique value used to
                             generate leafage and then said of leaf
            stemmer (Noncer|None): instance of per leaf hier sub tree root.
                            Not None means use HierLeafage instead of Leafage.
            hier (bool|None): True means use HierLeafage instead of Leafage.
                              When True and not stemmer than use empty
                              Noncer(nonce="") for stemmer.
                              Otherwise use Leafage
        """
        if not isinstance(leafer, Noncer) or not leafer.nonce: # bad or empty leafer
            raise ValueError(f"Invalid {leafer=}")

        if hier and stemmer is None:
            stemmer = Noncer(nonce="")  # make Stemmer empty Noncer value

        if stemmer and isinstance(stemmer, Noncer):
            leafage = HierLeafage(span=Number(num=256),
                                  limb=leafer,
                                  stem=stemmer)
        else:
            leafage = Leafage(span=Number(num=256), limb=leafer)

        saider = self.sayLeaf(leafage)  # compute leaf said
        return Partage(said=saider, part=leafage)  # matter primitives


    def leafFromInfoer(self, infoer, stemmer=None, hier=None):
        """Create leaf to insert from infoer. Computes leaf limb and said.

        Returns::
            leaf (Partage): instance (said, part) where:
                            said is Noncer instance generated from leafage
                            part is Leafage instance with Matter instance values

        Parameters::
            infoer (Noncer): instance of unique said of info source for leaf
                    used to generate leaf's limb as leafer which is then
                    used to generate leafage then used to generate said of leaf
            stemmer (Noncer|None): instance of per leaf hier sub tree root.
                            Not None means use HierLeafage instead of Leafage.
            hier (bool|None): True means use HierLeafage instead of Leafage.
                              When True and not stemmer than use empty
                              Noncer(nonce="") for stemmer.
                              Otherwise use Leafage
        """
        leafer = Noncer(ser=infoer.qb64b, code=self.code)  # limb for leaf
        return self.leafFromLeafer(leafer, stemmer=stemmer, hier=hier)


    def insert(self, info=None, leaf=None, stem=None, hier=None):
        """Insert idempotently leaf derived from info if any else leaf into tree
        with Leafage or HierLeafage based on stem and hier values

        Returns::
            leaf (Partage|None)): of inserted leaf corresponding to infoer
                When insert successful, Partage instance (said, part) where:
                        said is Noncer instance of leaf said
                        part is Leafage instance with Matter instance values
                Otherwise:  None

        Parameters::
            info (Noncer|str|None): instance encoding of external source info said for
                        the derived leaf which external said is digest of actual
                        leaf information. info instance is polymorphic where:
                    Noncer then instance is infoer for leafer
                        The infoer (said) digest code may differ from .code.
                        Thus a Siter instance is compatible with all external
                        info saids for its leaves while ensuring partitioning
                        of a common digest space for all its internal saids
                        including leaf limbs, leaf saids, and node saids.
                    str qb64 to generate Noncer for infoer for leafer
                    None then use leafer
            leaf (Noncer|str|None): instance encoding of leaf limb as derived
                        from leaf info said which said is digest of actual leaf
                        information.  Only applies when infoer is None
                        leaf instance is polymorphic where:
                    Noncer then instance is leafer whose .num is leaf limb
                    Leafage or HierLeafage then instance .part.limb is leafer
                         whose .num is leaf limb and stem if provided
                    str qb64 to generate Noncer for leafer whose .num is leaf limb
            stem (Noncer|str|None): instance of per leaf hier sub tree root.
                            Not None means use HierLeafage instead of Leafage.
                            When str then qb64 of Noncer
                            When None ignore unless hier
            hier (bool|None): True means use HierLeafage instead of Leafage.
                              When True and not stemmer than use empty
                              Noncer(nonce="") for stemmer.
                              Otherwise use Leafage

        """
        # setup for ._insert
        # return None if ._insert fails

        try:
            if hier and stem is None:
                stem = Noncer(nonce="")  # use empty stem
            if isinstance(stem, Noncer):  # stem is stemmer
                stemmer = stem
            elif isinstance(stem, str):
                stemmer = Noncer(qb64=stem)
            else:
                stemmer = None # ignore do not use HierLeafage
        except Exception as ex:  # invalid stem
            return None

        if info:
            try:
                if isinstance(info, Noncer):  # info is infoer
                    infoer = info
                elif isinstance(info, str):  # info is qb64 of infoer
                    infoer = Noncer(qb64=info)
                else:
                    return None  # bad info
                leaf = self.leafFromInfoer(infoer, stemmer=stemmer)  # prevents infoer being empty
            except Exception as ex:  # invalid infoer maybe empty
                return None  # not provable include nor exclude
        elif leaf:
            try:
                if isinstance(leaf, Noncer):  # leaf is leafer
                    leafer = leaf
                elif isinstance(leaf, Partage):  # leaf.part.limb is leafer
                    leafer = leaf.part.limb
                elif isinstance(leaf, str):  # leaf is qb64 of leafer
                    leafer = Noncer(qb64=leaf)
                else:
                    return None  # bad leaf
                leaf = self.leafFromLeafer(leafer, stemmer=stemmer)  # prevents leafer being empty
            except Exception as ex:  # invalid leafer maybe empty
                return None  # not provable include nor exclude
        else:
            return None  # missing leaf to prove against

        if self.getLeaf(leaf.said):
            return None  # already inserted

        # start at root (values as matter primitives) raise error if ._insert fails
        try:
            self.root = self._insert(leaf, self.root)  # new root with inserted leaf
        except ValueError as ex:
            return None  # problem with insertion
        self.pinLeaf(leaf.said, leaf.part)  # add leaf
        return leaf



    def _insert(self, leaf, node):
        """Recursive insert of leaf starting at node. The act of insertion of
        a new leaf effectively stretches the node space as needed to fill in/out
        the new leaf. Once a node is created is stays in place and other nodes
        are inserted above it or below it in order to hold new leaves. A given
        set of leaves no matter the order of insertion always produces the same
        root said (hash, digest), thus preserving the most important property of
        a sparse Merkle tree.

        Except for the root node, all real nodes have two non-empty children.
        Thus the number of nodes is always 1 less than the number of leaves
        (except when the root has one or more empty leaves). This minimizes the
        number of real nodes to its theoretical limit.

        The keys or indices for each leaf is called its limb. All limbs
        are of length MaxSpan (256). Each node also has a limb whose span is less
        than MaxSpan. Thus any node limb is a prefix to some set of potential
        leaf limbs. The node's limb and span is stored along with its children's
        limbs.

        A new leaf is inserted by climbing down a branch by following the child
        node whose limb is a prefix of the leaf.

        When the leaf hits child node with a non-matching prefix then a new
        forking node is inserted above the non-matching node and below the parent
        node of the non-matching node. The new forking node's prefix is set to
        the maximally length common span of the new leaf's limb and the old
        non-matching node's limb. The children of the new forking node are the
        leaf and the old node attached at the appropriate child as determined
        by the bit where their limbs differ. The new forking node replaces the
        old node as a child of the prior partent node.

        When the leaf hits a child leaf attached to a node, then a new forking
        node is created whose prefix is the common span of both leaves. The
        new forking node replaces the old child leaf as the parent node's child
        and the two leaves are attached at the appropriate child as determined by
        the bit where their limbs differ.


        Values are Matter instances


        Returns::
            new (Partage): instance (said, part) of new updated node replacing
                           old node where recursive ._insert began where:
                           said is Noncer instance of node said
                           part is Nodage instance with Matter instance values

        Parameters::
            leaf (Partage): instance (said, part) of leaf to be inserted where:
                            said is leaf said Noncer instance
                            part is Leafage or HierLeafage of leaf with Matter
                            instance values

            node (Partage): instance of (said, part) as part of tree to
                            begin/resume recursive insert where:
                            said is node said Noncer instance
                            part is Nodage of node with Matter instance values

        """
        # Walk leaf down appropriate node child branch.
        # assumes node limb is prefix of leaf limb. leaf fits below node.
        # Root limb is empty so always prefix of any leaf limb. leaf fits below root.
        # figure out which side of node, leaf must go
        if self.rightAtSpanInt(leaf.part.limb.num, node.part.span.num + 1):  # go right
            side = True  # set side to right
            # get child on right
            childer = node.part.right   # empty or leaf saider or node saider
        else:  # go left
            side = False  # set side to left
            # get child on left
            childer = node.part.left  # empty or leaf saider or node saider

        if not childer.nonce:  # child is empty (should only happen at root node)
            # attach leaf to side of node, update node and return
            if node.part.span.num != 0:  # not root
                raise ValueError(f"Invalid node={node.said.qb64}, not root "
                                 f"but empty child on {side=}")
            # remove, replace, and return updated node with new child on side
            return self.updateNode(node, leaf.said, side=side)

        if (leafage := self.getLeaf(childer)) is not None:  # child is leaf
            # fork node on side.  set limb of new node to common span before
            # shallowest diff and put leafs on side at diff bit at common span +1
            # update node and return
            child = Partage(childer, leafage)  # make child
            # need to updage forkNode to use common limb not just extension
            return self.forkNode(node, left=leaf, right=child, side=side)


        if (nodage := self.getNode(childer)) is not None:  # child is node
            #  walkdown means span of limb of node is longer than common span
            #  between node and leaf
            # if cannot walk down on side:
            #    fork  between node and its child node on side.
            #     above child node and below node.
            #    fork at shallowest span diff of leaf and child node on side
            #    child node should stay on same side of new fork node as it
            #    was on node and leaf should go on other side of new fork node
            #
            #    return updated node with forked child
            # else: cannot walk down past child node:
            #     recurse with child node on side
            #     update node and return
            child = Partage(childer, nodage)  # make child
            if not self.fitLeafNode(leafer=leaf.part.limb,
                                    noder=child.part.limb,
                                    spanner=child.part.span):  # cannot walk down
                # leaf cannot recurese down child node path
                return self.forkNode(node, left=leaf, right=child, side=side)

            # can walk down child node, so recurse
            child = self._insert(leaf=leaf, node=child)  # recursion updates child
            # remove, replace, and return updated node with new child on side
            return self.updateNode(node, child.said, side=side)

        raise ValueError(f"Should never get here")



    def delete(self, info=None, leaf=None, stem=None, hier=None, strict=False):
        """Delete leaf corresponding to infoer from tree

        Returns::
            result (Partage|None): when leaf from leafer was found and deleted
                                   otherwise None means problem deleting

        Parameters::
            info (Noncer|str|None): instance encoding of external source info said for
                        the derived leaf which external said is digest of actual
                        leaf information. info instance is polymorphic where:
                    Noncer then instance is infoer for leafer
                        The infoer (said) digest code may differ from .code.
                        Thus a Siter instance is compatible with all external
                        info saids for its leaves while ensuring partitioning
                        of a common digest space for all its internal saids
                        including leaf limbs, leaf saids, and node saids.
                    str qb64 to generate Noncer for infoer for leafer
                    None then use leafer
            leaf (Noncer|str|None): instance encoding of leaf limb as derived
                        from leaf info said which said is digest of actual leaf
                        information.  Only applies when infoer is None
                        leaf instance is polymorphic where:
                    Noncer then instance is leafer whose .num is leaf limb
                    Leafage then instance .part.limb is leafer whose .num is leaf limb
                    str qb64 to generate Noncer for leafer whose .num is leaf limb
            stem (Noncer|str|None): instance of per leaf hier sub tree root.
                            Not None means use HierLeafage instead of Leafage.
                            When str then qb64 of Noncer
                            When None ignore unless hier
            hier (bool|None): True means use HierLeafage instead of Leafage.
                              When True and not stemmer than use empty
                              Noncer(nonce="") for stemmer.
                              Otherwise use Leafage
            strict (bool): False means check for presence of leaf in .store
                               If not present in .store return False
                               Else traverse tree to find and delete
                           True means ignore presence and always attempt to find
                               leaf in tree to delete.
        """
        # setup for ._delete
        try:
            if hier and stem is None:
                stem = Noncer(nonce="")  # use empty stem
            if isinstance(stem, Noncer):  # stem is stemmer
                stemmer = stem
            elif isinstance(stem, str):
                stemmer = Noncer(qb64=stem)
            else:
                stemmer = None # ignore do not use HierLeafage
        except Exception as ex:  # invalid stem
            return None

        if info:
            try:
                if isinstance(info, Noncer):  # info is infoer
                    infoer = info
                elif isinstance(info, str):  # info is qb64 of infoer
                    infoer = Noncer(qb64=info)
                else:
                    return None  # bad info
                leaf = self.leafFromInfoer(infoer, stemmer=stemmer)  # prevents infoer being empty
            except Exception as ex:  # invalid infoer maybe empty
                return None  # not provable include nor exclude
        elif leaf:
            try:
                if isinstance(leaf, Noncer):  # leaf is leafer
                    leafer = leaf
                elif isinstance(leaf, Partage):  # leaf.part.limb is leafer
                    leafer = leaf.part.limb
                elif isinstance(leaf, str):  # leaf is qb64 of leafer
                    leafer = Noncer(qb64=leaf)
                else:
                    return None  # bad leaf
                leaf = self.leafFromLeafer(leafer, stemmer=stemmer)  # prevents leafer being empty
            except Exception as ex:  # invalid leafer maybe empty
                return None  # not provable include nor exclude
        else:
            return None  # missing leaf to prove against

        if not self.getLeaf(leaf.said) and not strict:
            return None  # already deleted

        # start at root (values as matter primitives)
        # return None if ._delete fails due to error
        try:
            root = self._delete(leaf, self.root)  # new root with deleted leaf
            if not root:  # None returned  so leaf not found
                return None  # nothing to delete
            self.root = root  # deleted so update root
        except Exception as ex:  # problem deleting tree may be broken
            return None

        if not self.remLeaf(leaf.said) and not strict:  # remove leaf from .store
            return None  # delete not clean

        return leaf # deleted leaf or None


    def _delete(self, leaf, node, parent=None):
        """Recursive delete of leaf starting at node.

        Values are Matter instances


        Returns::
            new (Partage|None): instance (said, part) of new updated node replacing
                           old node where recursive ._delet began where:
                           said is Noncer instance of node said
                           part is Nodage instance with Matter instance values
                           None means leaf not found in tree

        Parameters::
            leaf (Partage): instance (said, part) of leaf to be deleted where:
                            said is leaf said Noncer instance
                            part is Leafage of leaf with Matter instance values

            node (Partage): instance of (said, part) as part of tree to
                            begin/resume recursive delete where:
                            said is node said Noncer instance
                            part is Nodage of node with Matter instance values
            parent (Partage): parent node of node if any.
                              None means no parent as when node is root

        """
        # Walk leaf down appropriate node child branch.
        # assumes node limb is prefix of leaf limb. leaf fits below node.
        # Root limb is empty so always prefix of any leaf limb. leaf fits below root.
        # figure out which side of node, leaf must go
        if self.rightAtSpanInt(leaf.part.limb.num, node.part.span.num + 1):  # go right
            side = True  # set side to right
            # get child on right
            childer = node.part.right   # empty or leaf saider or node saider
        else:  # go left
            side = False  # set side to left
            # get child on left
            childer = node.part.left  # empty or leaf saider or node saider

        if not childer.nonce:  # child is empty (should only happen at root node)
            return None  # empty side so leaf not in tree

        if (leafage := self.getLeaf(childer)) is not None:  # child is leaf
            if leafage.limb.num != leaf.part.limb.num:   # leaf not in tree
                return None  # nothing to delete

            #else leafage.limb.num == leaf.part.limb.num found leaf
            if not parent:  # node is root
                # no parent so node is root, update node on side with empty
                childer = Noncer(nonce="")  # replace child with empty
                return self.updateNode(node, childer, side=side)

            # has parent so shift other side child of node upto parent and
            # remove node
            if side:  # leaf on right of node so left child shifts up
                childer = node.part.left  # other child on left
            else:  # leaf on left of node so right child shifts up
                childer = node.part.right

            # which side of parent was node
            if node.said == parent.part.left:  # node was on left of parent
                nside = False  # replace on left of parent
            else:  # node was on right of parent
                nside = True   # replace on right of parent

            self.remNode(node.said)  # remove node, leaf gets removed in .delete
            return self.updateNode(parent, childer, side=nside)  # update parent


        if (nodage := self.getNode(childer)) is not None:  # child is node
            #  walkdown means span of limb of node is longer than common span
            #  between node and leaf
            # if cannot  walk down on side:
            #      return None  leaf not in tree
            # else: can  walk down past child node
            #       recurse with with child node on side
            #       update node and return
            child = Partage(childer, nodage)  # make child to examine
            if not self.fitLeafNode(leafer=leaf.part.limb,
                                    noder=child.part.limb,
                                    spanner=child.part.span):  # cannot walk down
                # leaf cannot recurese down child node path so leaf not in tree
                return None  # nothing to delete

            # can walk down child node, so recurse
            child = self._delete(leaf=leaf, node=child, parent=node)  # recursion updates child
            if not self.getNode(node.said):   # was removed as part of removing leaf
                return child  # child is already updated parent so skip node update
            # remove, replace, and return updated node after deleted leaf in subtree
            return self.updateNode(node, child.said, side=side)

        raise ValueError(f"Should never get here")


    def prove(self, info=None, leaf=None, stem=None, hier=None, full=True):
        """Return proof of leaf derived from infoer in tree,
        either inclusion or exclusion where:
            proof is branch down from root of saidages (FullNode|FullLeaf)
                where:
                    inclusion proof ends with full matching leaf from infoer
                    exclusion proof ends with either full of
                        node with uncommon prefix to leaf created from infoer or
                        leaf that does not match leaf from infoer

        Returns::
            result (tuple):  of form (proof, kind) with values:
                    kind (bool|None): True means infoer leaf is included
                                        branch contains proof of inclusion
                                     False means infoer leaf is excluded
                                        branch contains proof of exclusion
                                     None means not provable bad infoer
                    proof (list|None): of parts (nodes and leaves) from
                            root down to bottom of branch.
                            When inclusion proof then bottom of branch is
                                 leaf or leaf from infoer or leafer
                            When exclusion proof then bottom of branch is
                                 either some other non matching leaf
                                 or node whose prefix is not common to leaf and
                                 the target leaf is attached at the end
                            In either case the last item in the proof is the
                            target leaf of the proof. This makes the proof self
                            contained. A verifier can confirm what the proof was
                            proving given the root at the top and the target leaf
                            at the end.

        Parameters::
            info (Noncer|str|None): instance encoding of external source info said for
                        the derived leaf which external said is digest of actual
                        leaf information. info instance is polymorphic where:
                    Noncer then instance is infoer for leafer
                        The infoer (said) digest code may differ from .code.
                        Thus a Siter instance is compatible with all external
                        info saids for its leaves while ensuring partitioning
                        of a common digest space for all its internal saids
                        including leaf limbs, leaf saids, and node saids.
                    str qb64 to generate Noncer for infoer for leafer
                    None then use leafer
            leaf (Noncer|None): instance encoding of leaf limb as derived
                        from leaf info said which said is digest of actual leaf
                        information.  Only applies when infoer is None
                        leaf instance is polymorphic where:
                    Noncer then instance is leafer whose .num is leaf limb
                    Leafage then instance .part.limb is leafer whose .num is leaf limb
                    str qb64 to generate Noncer for leafer whose .num is leaf limb
            stem (Noncer|str|None): instance of per leaf hier sub tree root.
                            Not None means use HierLeafage instead of Leafage.
                            When str then qb64 of Noncer
                            When None ignore unless hier
            hier (bool|None): True means use HierLeafage instead of Leafage.
                              When True and not stemmer than use empty
                              Noncer(nonce="") for stemmer.
                              Otherwise use Leafage
            full (boolean): True (default) means use FullNode and FullLeaf for
                                proof elements
                            False means use the more compact PartNode, PartLeaf
                                or HierPartLeaf proof components with a header
                                Proofage to supply the tree wide tuid, root,
                                and proof kind. The root's code also provides
                                the tree wide code. The latter enables more
                                compact serializations of the proofs that are
                                sent over the wire.
        """
        # setup for ._prove
        try:
            if hier and stem is None:
                stem = Noncer(nonce="")  # use empty stem
            if isinstance(stem, Noncer):  # stem is stemmer
                stemmer = stem
            elif isinstance(stem, str):
                stemmer = Noncer(qb64=stem)
            else:
                stemmer = None # ignore do not use HierLeafage
        except Exception as ex:  # invalid stem
            return None

        if info:
            try:
                if isinstance(info, Noncer):  # info is infoer
                    infoer = info
                elif isinstance(info, str):  # info is qb64 of infoer
                    infoer = Noncer(qb64=info)
                else:
                    return (None, None)  # bad info
                leaf = self.leafFromInfoer(infoer, stemmer)  # prevents infoer being empty
            except Exception as ex:  # invalid infoer maybe empty
                return (None, None)  # not provable include nor exclude
        elif leaf:
            try:
                if isinstance(leaf, Noncer):  # leaf is leafer
                    leafer = leaf
                elif isinstance(leaf, Partage):  # leaf.part.limb is leafer
                    leafer = leaf.part.limb
                elif isinstance(leaf, str):  # leaf is qb64 of leafer
                    leafer = Noncer(qb64=leaf)
                else:
                    return (None, None)  # bad leaf
                leaf = self.leafFromLeafer(leafer, stemmer)  # prevents leafer being empty
            except Exception as ex:  # invalid leafer maybe empty
                return (None, None)  # not provable include nor exclude
        else:
            return (None, None)  # missing leaf to prove against

        proof = deque()  # mutable so gets populated by recursive descent
        try:
            # populate proof and return kind of proof
            kind = self._prove(leaf, self.root, proof, full)  # recursive proof
            if kind is not None:  # compact so prepend Proofage
                proof.appendleft(Proofage(tab=Tagger(tag=Tabs.proof),
                                          tuid=self.tuider,
                                          root=self.root.said,
                                          kind=Truther(truth=kind)))

        except ValueError as ex:  # problem proofing
            return (None, None)

        return (proof, kind) if kind is not None else (None, None)


    def _prove(self, leaf, node, proof, full):
        """Recursive descent to populate branch from bottom up and to determine
        proof kind (inclusion or exclusion) for leaf starting at node.

        Values are Matter instances

        Returns::
            kind (bool|None): True means infoer leaf is included
                                proof of inclusion
                              False means infoer leaf is excluded
                                proof of exclusion
                              None means not provable bad infoer

        Parameters::
            leaf (Partage): instance (said, part) of leaf to be proven where:
                            said is leaf said Noncer instance
                            part is Leafage of leaf with Matter instance values
            node (Partage): instance of (said, part) as part of tree to
                            begin/resume recursive descent where:
                            said is node said Noncer instance
                            part is Nodage of node with Matter instance values
            proof (list):  of parts in branch in top down order including node.
                            proof is mutable and is populated on the way down.
                            When leaf included then bottom of proof is
                                 leaf of infoer
                            When leaf excluded then bottom of proof is
                                 either a node whose prefix is uncommon with leaf
                                 or some other leaf that is not leaf of infoer
            full (boolean): True (default) means use FullNode and FullLeaf for
                                proof elements
                            False means use the more compact PartNode and PartLeaf
                                proof components with a header Proofage to supply
                                the tree wide tuid, root, and proof kind. The
                                root's code provides the tree wide code. The
                                latter enables more compact serializations of
                                proofs that are sent over the wire.
        """
        # Walk leaf down appropriate node child branch.
        # assumes node limb is prefix of leaf limb. leaf fits below node.
        # Root limb is empty so always prefix of any leaf limb. leaf fits below root.
        # figure out which side of node, leaf must go
        if full:
            proof.append(self.fullify(node))  # add node to proof
        else:
            proof.append(self.partify(node))  # add node to proof

        if self.rightAtSpanInt(leaf.part.limb.num, node.part.span.num + 1):  # go right
            # get child on right other on left
            childer = node.part.right   # empty or leaf saider or node saider
        else:  # go left
            # get child on left other on right
            childer = node.part.left  # empty or leaf saider or node saider

        if not childer.nonce:  # child is empty (should only happen at root node)
            if node.part.span.num != 0:  # not root
                return None  # bad tree can't generate proof
            if full:
                proof.append(self.fullify(leaf))  # valid proof includes leaf target
            else:
                proof.append(self.partify(leaf))  # valid proof includes leaf target
            return False  # empty on leaf side so leaf not in tree exclusion proof

        if (leafage := self.getLeaf(childer)) is not None:  # child is leaf
            if leafage.limb.num != leaf.part.limb.num:   # leaf not in tree
                kind = False  # bottom leaf not match leaf so exclusion proof
            else:
                kind = True  # bottom leaf matches leaf so inclusion proof
            child = Partage(said=childer, part=leafage)  # bottom leaf
            if full:
                proof.append(self.fullify(child))  # if True then child is leaf target
            else:
                proof.append(self.partify(child))  # if True then child is leaf target
            if not kind:
                if full:
                    proof.append(self.fullify(leaf))  # valid proof includes leaf target
                else:
                    proof.append(self.partify(leaf))  # valid proof includes leaf target
            return kind  # of proof

        if (nodage := self.getNode(childer)) is not None:  # child is node
            #  walkdown means span of limb of node is longer than common span
            #  between node and leaf
            # if cannot  walk down child node on side:
            #      return None  leaf not in tree
            # else: can  walk down past child node
            #       recurse with child node on side
            child = Partage(childer, nodage)  # make child to examine
            if not self.fitLeafNode(leafer=leaf.part.limb,
                                    noder=child.part.limb,
                                    spanner=child.part.span):  # cannot walk down
                # leaf cannot recurse down child node path so leaf not in tree
                if full:
                    proof.append(self.fullify(child))  # child is unwalkable node
                    proof.append(self.fullify(leaf))  # valid proof includes leaf target
                else:
                    proof.append(self.partify(child)) # child is unwalkable node
                    proof.append(self.partify(leaf))  # valid proof includes leaf target
                return False  # exclusion proof

            # can walk down child node, so recurse
            return self._prove(leaf=leaf, node=child, proof=proof, full=full)  # recursion

        raise ValueError(f"Should never get here")


    def fetchLeaf(self, leaf=None):
        """Fetches leaf from .store using the leaf's limb to climb down tree to
        find leaf in tree which provides leaf said with which to index leaf
        in .store to return it or None if not found.

        Returns::
            leaf (Partage|None): as stored in .store with its said
                                 as index. None if not found
                                 Partage.part is either Leafage or HierLeafage
                                 instance with Matter instance field values

        Parameters::
            leaf (Noncer|None): instance encoding of leaf limb. Parameter is
                        polymorphic where:
                            Noncer instance whose .num is leaf limb
                            Leafage instance whose .part.limb.num is leaf limb
                            str qb64 of Noncer whose .num is leaf limb
        """
        # setup for ._fetchLeaf

        if isinstance(leaf, Partage):  # leaf.part.limb is leafer
            leaf = leaf.part.limb
        elif isinstance(leaf, str):  # leaf is qb64 of leafer
            leaf = Noncer(qb64=leaf)

        if not isinstance(leaf, Noncer):
            return None  # bad leaf

        try:
            partage = self._fetchLeaf(leaf=leaf, node=self.root)  # recursive descent
        except ValueError as ex:  # problem fetching
            return None

        return partage


    def _fetchLeaf(self, leaf, node):
        """Recursive descent of tree from root down to find leaf and
        fetch it from .store if found

        Returns::
            partage (Partage|None): as stored in .store with its said
                                 as index. None if not found
                                 Partage.part is either Leafage or HierLeafage
                                 instance with Matter instance field values

        Parameters::
            leaf (Noncer): instance providing leaf limb to be found
            node (Partage): instance of (said, part) as part of tree to
                            begin/resume recursive descent where:
                            said is node said Noncer instance
                            part is Nodage of node with Matter instance values
        """
        # Walk leaf down appropriate node child branch to find leaf.
        # When node limb is prefix of leaf limb then leaf fits below node.
        # Root limb is empty so always prefix of any leaf limb.
        # Any leaf fits below root one one side or the other.
        # Figure out which side of node, leaf fits
        if self.rightAtSpanInt(leaf.num, node.part.span.num + 1):  # go right
            # get child on right other on left
            childer = node.part.right   # empty or leaf saider or node saider
        else:  # go left
            # get child on left other on right
            childer = node.part.left  # empty or leaf saider or node saider

        if not childer.nonce:  # child is empty (should only happen at root node)
            if node.part.span.num != 0:  # not root
                return None  # bad tree
            return None  # empty on leaf side so leaf not in tree

        if (leafage := self.getLeaf(childer)) is not None:  # child is a leaf
            if leafage.limb.num == leaf.num:   # leaf in tree
                return Partage(said=childer, part=leafage)  # fetched leaf partage
            return None  # some other leaf  so leaf at lim not in tree

        if (nodage := self.getNode(childer)) is not None:  # child is node
            #  walkdown means span of limb of node is longer than common span
            #  between node and leaf
            # if cannot  walk down child node on side:
            #      return None  leaf not in tree
            # else: can  walk down past child node
            #       recurse with child node on side
            child = Partage(childer, nodage)  # make child to examine
            if not self.fitLeafNode(leafer=leaf,
                                    noder=child.part.limb,
                                    spanner=child.part.span):  # cannot walk down
                # leaf cannot recurse down child node path so leaf not in tree
                return None  # not found

            # can walk down child node, so recurse
            return self._fetchLeaf(leaf=leaf, node=child)  # recursion

        raise ValueError(f"Should never get here")


    def shake(self, top=None, full=True):
        """Returns list of leaves from recursive descent depth-first traversal
        of subtree attached to top node.

        Useful for consistency testing of leaves in tree vs. leaves in database

        Returns:
            leaves (list[FullLeaf]): should be lexocrographic by leaf limb

        Parameters:
            node (Partage|None): top node in subtree to shake. When None then
                                 use self.root at top node.
            full (boolean): True (default) means FullLeaf for leaves
                            False means use the more compact PartLeaf for leaves
                               with a header Treeage to supply
                               the tree wide tuid, and root which root supplies
                               the tree wide code. The latter enables more compact
                               serializations of leaf sets sent over the wire.

        """
        leaves = deque()  # mutable holds leaves in depth first search order
        branch = deque()  # mutable nodes on a given branch to leaf
        top = top if top is not None else self.root
        branch.appendleft(top)
        self._shake(top, leaves, branch, full)
        # prepend treeage
        leaves.appendleft(Treeage(tab=Tagger(tag=Tabs.tree),
                                  tuid=self.tuider,
                                  root=self.root.said))
        return leaves


    def _shake(self, node, leaves, branch, full):
        """Recursive descent depth-first traversal of tree attached to node.
        Populates leaves list with leaves as encountered in traversal.
        Each node's children are traversed in order left then right.

        populates passed in mutable leaves

        Parameters:
            node (Partage): instance of node at current level of trace
                            has Matter instance values
            leaves (list[FullLeaf]): append leave as encountered via depth first traversal
                           mutable so can update via recursive calls
            branch (deque): nodes in current branch to leaf
                           mutable so can update via recursive calls
            full (boolean): True (default) means FullLeaf for leaves
                            False means use the more compact PartLeaf for leaves
        """
        lefter = node.part.left
        if lefter.nonce:  # left child not empty
            if (leafage := self.getLeaf(lefter)) is not None: # left child is leaf
                leaf = Partage(lefter, leafage)  # make leaf Partage
                if full:
                    leaves.append(self.fullify(leaf))  # make FullLeaf
                else:
                    leaves.append(self.partify(leaf))  # make PartLeaf

            else: # left child is node so recurse
                nodage = self.getNode(lefter)
                child = Partage(lefter, nodage)
                branch.appendleft(child)
                self._shake(child, leaves, branch, full)
                branch.popleft()

        righter = node.part.right
        if righter.nonce:  # right child not empty
            if (leafage := self.getLeaf(righter)) is not None:  # right child is leaf
                leaf = Partage(righter, leafage)  # make leaf Partage
                if full:
                    leaves.append(self.fullify(leaf))  # make FullLeaf
                else:
                    leaves.append(self.partify(leaf))  # make PartLeaf

            else:  # right child is node so recurse
                nodage = self.getNode(righter)
                child = Partage(righter, nodage)
                branch.appendleft(child)
                self._shake(child, leaves, branch, full)
                branch.popleft()


    def trace(self, terse=True, leafive=True):
        """Returns list of leaves in depth first search order.
        Children firt left then right.

        Returns:
            result (tuple): of form (leaves, metrics) where:
                            leaves (list); str rep in depth first order.
                                should be lexocrographic by leaf limb
                                Each entry leaf limb with branch of node twigs
                                and leaf depth = # nodes in branch including root

                            metrics (dict):  of leaves  with fields:
                                depthmax (int): maximum depth among leaves
                                depthmin (int): minimum depth among leaves
                                depthsum (int): sum of leaf depths for depthave
                                depthave (float): average depth for L leaves
                                leafcount (int): count of leaves

        Parameters:
            terse (bool): True means leaf limb and node twig in string are
                            represented as 8 bits of binary for debugging
                          False means leaf limb and node twig in string are
                            represented in hex
            leafive(bool):  True fill leaves list (default)
                             False do not fill leaves list

        """
        leaves = []  # mutable holds leaves in depth first search order
        branch = deque()  # mutable nodes on a given branch to leaf
        branch.appendleft(self.root)
        metrics = dict(depthmax=0, depthmin=0, depthsum=0, depthave=0.0, leafcount=0)  # mutable of leves
        self._trace(self.root, leaves, branch, metrics, terse=terse, leafive=leafive)
        if metrics['leafcount']:
            metrics['depthave'] = metrics['depthsum'] / metrics['leafcount']
        return (leaves, metrics)


    def _trace(self, node, leaves, branch, metrics, terse=True, leafive=True):
        """Recursive descent depth first trace starting at node to find attached
        leaves where chidren are searched first left then right

        Parameters:
            node (Partage): instance of node at current level of trace
                            has Matter instance values
            leaves (list): append leave as encountered via depth first traversal
                           mutable so can update via recursive calls
            branch (deque): nodes in current branch to leaf
                           mutable so can update via recursive calls
            metrics (dict):  fields are metrics
                            mutable so can update via recursive
                                depthmax (int): maximum depth among leaves
                                depthmin (int): minimum depth among leaves
                                depthsum (int): sum of leaf depths for depthave
                                depthave (float): average depth for L leaves
                                leafcount (int): count of leaves
            terse (bool): True means leaf limb and node twig in string are
                            represented as 8 bits of binary for debugging
                          False means leaf limb and node twig in string are
                            represented in hex
            leafive(bool):  True fill leaves list (default)
                             False do not fill leaves list


        """
        depth = len(branch)
        lefter = node.part.left
        side = 'left'
        if leafive and not lefter.nonce:  # left leaf empty
            leaves.append(f"{side}#{depth}=empty@{self._showtwig(node, terse=terse)}")

        elif (leafage := self.getLeaf(lefter)) is not None: # left leaf
            if leafive:
                shows = '@'.join(self._showtwig(n, terse) for n in branch)
                if terse:
                    #size = min(leafage.span.num, 16)
                    leaves.append(f"{side}#{depth}={(leafage.limb.num>>248):08b}@{shows}")
                else:
                    leaves.append(f"{side}#{depth}={leafage.limb.num:032x}@{shows}")
            metrics['depthsum'] += depth
            if depth > metrics['depthmax']:
                metrics['depthmax'] = depth
            if metrics['depthmin'] == 0 or metrics['depthmin'] > depth:
                metrics['depthmin'] = depth
            metrics['leafcount'] += 1

        else: #left node so recurse
            nodage = self.getNode(lefter)
            child = Partage(lefter, nodage)
            branch.appendleft(child)
            self._trace(child, leaves, branch, metrics, terse, leafive)
            branch.popleft()


        righter = node.part.right
        side = "rght"
        if leafive and not righter.nonce:  # right leaf empty
            leaves.append(f"{side}#{depth}=empty@{self._showtwig(node, terse=terse)}")

        elif (leafage := self.getLeaf(righter)) is not None: # right leaf
            if leafive:
                shows = '@'.join(self._showtwig(n, terse) for n in branch)
                if terse:
                    #size = min(leafage.span.num, 16)
                    leaves.append(f"{side}#{depth}={(leafage.limb.num>>248):08b}@{shows}")
                else:
                    leaves.append(f"{side}#{depth}={leafage.limb.num:032x}@{shows}")
            metrics['depthsum'] += depth
            if depth > metrics['depthmax']:
                metrics['depthmax'] = depth
            if metrics['depthmin'] == 0 or metrics['depthmin'] > depth:
                metrics['depthmin'] = depth
            metrics['leafcount'] += 1

        else: #right node so recurse
            nodage = self.getNode(righter)
            child = Partage(righter, nodage)
            branch.appendleft(child)
            self._trace(child, leaves, branch, metrics, terse, leafive)
            branch.popleft()



    def _showtwig(self, node, terse=True):
        """Create string of node twig for trace display purposes

        Returns:
            show (str):  string representation of node twig modified by terse

        Parameters:
            node (Partage): instace whose values are Matter primitive instances
            terse (bool):  True means compact display in bits may cut off longer twigs
                           False means full display in hex
        """
        if (twig := self.twigAtSpanInt(node.part.limb.num, node.part.span.num)) is not None:
            if terse:
                size = min(node.part.span.num, 8)
                show = f"{twig:0{size}b}"
                if size < node.part.span.num:
                    show += "..."
            else:
                size = node.part.span.num
                if size <= 8:
                    show = f"s{node.part.span.num}:b.{twig:0{size}b}"
                else:
                    size = math.ceil(size / 4)  # 4 bits per hex digit
                    show = f"s{node.part.span.num}:x.{twig:0{size}x}"
                #show = node.part.limb.numh

        else:
            show = f"root"


        return show


