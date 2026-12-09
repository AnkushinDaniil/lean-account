// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice A leanSphincs signer for the tests, so that they sign the hash of a real user operation without
///         leaving the EVM. Its signatures are leanSphincs signatures (github.com/ethereum/lean-sphincs: the
///         verifier at 7f27d80, formal/Scheme/Spec.lean at 898685d): src/LeanSphincs.sol accepts them, which is
///         what the tests check.
/// @dev    It is not the signer of the specification and must not hold a real key. The specification derives
///         the public seed, the randomizer and every secret from the seed with SHAKE256; this one uses
///         Keccak-256, so a seed gives another key here than there, and it keeps any number 2^b of leaves of
///         the top tree, not only the 2^10 and 2^18 of the two profiles. A verifier sees neither choice. For
///         signatures of the specification's signer, see test/fixtures/kat.json (script/kat.py).
///         It is written to hold little on the stack (a `Writer` in memory, addresses in one word, a name for
///         each result before it is used): written otherwise, it compiled or ran out of stack ("stack too deep")
///         according to changes elsewhere in the contracts under test.
library LeanSphincsSigner {
    uint256 internal constant N = 18; // the bytes of a hash value
    uint256 internal constant K = 16; // FORS: K trees of height A
    uint256 internal constant A = 10;
    uint256 internal constant V = 36; // WOTS+C: V chains of W positions, digits of sum T
    uint256 internal constant W = 16;
    uint256 internal constant T = 340;
    uint256 internal constant TOP = 18; // the height of the top tree; the two trees below are of height LOWER
    uint256 internal constant LOWER = 5;
    uint256 internal constant SIG = 5646; // N + K (A + 1) N + 3 (4 + V N) + (5 + 5 + 18) N

    // the address types
    uint256 private constant WOTS_PK = 1;
    uint256 private constant TREE = 2;
    uint256 private constant FORS_TREE = 3;
    uint256 private constant FORS_ROOTS = 4;
    uint256 private constant WOTS_PRF = 5;
    uint256 private constant FORS_PRF = 6;
    uint256 private constant ENCODING = 7;
    uint256 private constant SURROGATE = 8;

    struct Key {
        bytes32 seed;
        bytes18 pkSeed; // P
        bytes18 pkRoot;
        uint256 b; // the signer keeps the first 2^b leaves of the top tree
        bytes18[][] kept; // the levels of the tree over them, leaves first
        bytes18[] surrogates; // the siblings of its root, up to the root of the top tree
    }

    /// What a signature is written with: the seed, the public seed, the signature and how much of it is written.
    /// One pointer on the stack, where its four fields would be four values.
    struct Writer {
        bytes32 seed;
        bytes18 P;
        bytes sig;
        uint256 at;
    }

    /// The key of `seed` that keeps the first 2^b leaves of the top tree.
    function keygen(bytes32 seed, uint256 b) internal pure returns (Key memory key) {
        require(b <= TOP, "b");
        key.seed = seed;
        key.b = b;
        key.pkSeed = bytes18(keccak256(abi.encodePacked(seed, "P")));
        Writer memory w = Writer({seed: seed, P: key.pkSeed, sig: "", at: 0});
        uint256 top = position(2, 0, 0);
        bytes18[] memory leaves = new bytes18[](1 << b);
        for (uint256 j = 0; j < leaves.length; j++) {
            bytes18 leaf = wotsPk(w, top | (j << 64));
            leaves[j] = leaf;
        }
        key.kept = merkle(key.pkSeed, top | (TREE << 96), 0, leaves, b);
        key.surrogates = new bytes18[](TOP - b);
        bytes18 root = key.kept[b][0];
        for (uint256 z = b + 1; z <= TOP; z++) {
            bytes18 surrogate = secret(seed, top | (SURROGATE << 96) | (z << 32));
            key.surrogates[z - b - 1] = surrogate;
            root = th2(key.pkSeed, top | (TREE << 96) | (z << 32), root, surrogate);
        }
        key.pkRoot = root;
    }

    /// The signature of the 36-byte message `m0 || m1`.
    function sign(Key memory key, bytes32 m0, bytes4 m1) internal pure returns (bytes memory) {
        Writer memory w = Writer({seed: key.seed, P: key.pkSeed, sig: new bytes(SIG), at: 0});
        (uint256 d, uint256 index) = randomizer(key, w, m0, m1);
        bytes18 M = forsSign(w, d, index);
        // the three layers: a one-time signature of M, and the path of its key in its tree, whose root is the next M
        for (uint256 layer = 0; layer < 2; layer++) {
            M = lowerLayer(w, layer, index >> (LOWER * layer), M);
        }
        topLayer(key, w, index >> (2 * LOWER), M);
        assert(w.at == SIG);
        return w.sig;
    }

    /// The randomizer: the first from a pseudorandom start whose leaf of the top tree is a kept one. Returns the
    /// digest and the leaf of the hypertree it gives (28 bits, the bottom layer lowest).
    function randomizer(Key memory key, Writer memory w, bytes32 m0, bytes4 m1)
        private
        pure
        returns (uint256 d, uint256 index)
    {
        uint256 start = uint256(keccak256(abi.encodePacked(key.seed, "R", m0, m1)));
        for (uint256 i = 0;; i++) {
            bytes18 R;
            unchecked {
                R = bytes18(uint144(start + i));
            }
            d = digest(R, key.pkSeed, key.pkRoot, m0, m1);
            index = (((d >> 72) & 0x7fffff) << LOWER) | ((d >> 64) & 0x1f);
            if (index >> (2 * LOWER) < 1 << key.b) {
                write(w, R, N);
                return (d, index);
            }
        }
    }

    // ------------------------------------------------------------------ FORS

    /// FORS, under the leaf (tree, leaf) of the bottom layer: tree c opens the secret of its leaf s. Returns the
    /// FORS key.
    function forsSign(Writer memory w, uint256 d, uint256 index) private pure returns (bytes18) {
        uint256 where = position(0, index >> LOWER, index & 0x1f);
        bytes18[] memory roots = new bytes18[](K);
        for (uint256 c = 0; c < K; c++) {
            bytes18 root = forsTree(w, where, c, (d >> (256 - A * (c + 1))) & ((1 << A) - 1));
            roots[c] = root;
        }
        return th(w.P, where | (FORS_ROOTS << 96), roots);
    }

    /// Tree `c` of the FORS instance at `where`: writes the secret of its leaf `s` and the path of that leaf, and
    /// returns its root.
    function forsTree(Writer memory w, uint256 where, uint256 c, uint256 s) private pure returns (bytes18 root) {
        uint256 free = mark();
        bytes18[] memory leaves = forsLeaves(w, where, c);
        bytes18[][] memory levels = merkle(w.P, where | (FORS_TREE << 96), c, leaves, A);
        bytes18 opened = secret(w.seed, where | (FORS_PRF << 96) | ((c << A) + s));
        write(w, opened, N);
        writePath(w, levels, s, A);
        root = levels[A][0];
        release(free);
    }

    /// The leaves of tree `c` of the FORS instance at `where`: the hashes of its secrets.
    function forsLeaves(Writer memory w, uint256 where, uint256 c) private pure returns (bytes18[] memory leaves) {
        leaves = new bytes18[](1 << A);
        for (uint256 j = 0; j < 1 << A; j++) {
            uint256 number = (c << A) + j;
            bytes18 opened = secret(w.seed, where | (FORS_PRF << 96) | number);
            bytes18 leaf = th1(w.P, where | (FORS_TREE << 96) | number, opened);
            leaves[j] = leaf;
        }
    }

    // ------------------------------------------------------------------ the layers

    /// A lower layer, at the leaf `e` of the layer (its tree, then its leaf in it): the one-time signature of `M`,
    /// then the path of its key in its tree, which is rebuilt. Returns the root of that tree.
    function lowerLayer(Writer memory w, uint256 layer, uint256 e, bytes18 M) private pure returns (bytes18 root) {
        uint256 tree = position(layer, e >> LOWER, 0);
        uint256 leaf = e & ((1 << LOWER) - 1);
        wotsSign(w, tree | (leaf << 64), M);
        uint256 free = mark();
        bytes18[] memory leaves = new bytes18[](1 << LOWER);
        for (uint256 j = 0; j < 1 << LOWER; j++) {
            bytes18 oneTimeKey = wotsPk(w, tree | (j << 64));
            leaves[j] = oneTimeKey;
        }
        bytes18[][] memory levels = merkle(w.P, tree | (TREE << 96), 0, leaves, LOWER);
        writePath(w, levels, leaf, LOWER);
        root = levels[LOWER][0];
        release(free);
    }

    /// The top layer, at its leaf `leaf`: the one-time signature of `M`, then the path of its key, in the kept
    /// part of the tree and then the surrogates.
    function topLayer(Key memory key, Writer memory w, uint256 leaf, bytes18 M) private pure {
        wotsSign(w, position(2, 0, leaf), M);
        writePath(w, key.kept, leaf, key.b);
        for (uint256 z = key.b; z < TOP; z++) {
            bytes18 node = key.surrogates[z - key.b];
            write(w, node, N);
        }
    }

    /// The path of the leaf `leaf` in a tree of height `height` whose levels are `levels`.
    function writePath(Writer memory w, bytes18[][] memory levels, uint256 leaf, uint256 height) private pure {
        for (uint256 z = 0; z < height; z++) {
            bytes18 node = levels[z][(leaf >> z) ^ 1];
            write(w, node, N);
        }
    }

    // ------------------------------------------------------------------ WOTS+C

    /// The signature of `M` by the one-time key at `where`: the least counter whose digits sum to T, then the V
    /// chain values.
    function wotsSign(Writer memory w, uint256 where, bytes18 M) private pure {
        uint256 x;
        uint256 counter = 0;
        while (true) {
            x = digits(w.P, where | (ENCODING << 96), M, uint32(counter));
            if (digitSum(x) == T) break;
            counter++;
        }
        write(w, bytes4(uint32(counter)), 4);
        for (uint256 i = 0; i < V; i++) {
            bytes18 value = chain(w, where, i, digit(x, i));
            write(w, value, N);
        }
    }

    /// The leaf of the one-time key at `where`: the hash of its V chain ends.
    function wotsPk(Writer memory w, uint256 where) private pure returns (bytes18 pk) {
        uint256 free = mark();
        bytes18[] memory ends = new bytes18[](V);
        for (uint256 i = 0; i < V; i++) {
            bytes18 end = chain(w, where, i, W - 1);
            ends[i] = end;
        }
        pk = th(w.P, where | (WOTS_PK << 96), ends);
        release(free);
    }

    /// The value at position `end` of chain `i` of the one-time key at `where`, from its secret.
    function chain(Writer memory w, uint256 where, uint256 i, uint256 end) private pure returns (bytes18 value) {
        value = secret(w.seed, where | (WOTS_PRF << 96) | (i << 32));
        uint256 base = where | (i << 32); // the type of a chain is 0
        for (uint256 j = 0; j < end; j++) {
            value = th1(w.P, base | j, value);
        }
    }

    /// The hash whose first V digits of 4 bits a one-time key signs.
    function digits(bytes18 P, uint256 a, bytes18 M, uint32 counter) private pure returns (uint256 x) {
        uint256 free = mark();
        x = uint256(keccak256(abi.encodePacked(P, bytes22(uint176(a)), M, counter)));
        release(free);
    }

    function digit(uint256 x, uint256 i) private pure returns (uint256) {
        return (x >> (252 - 4 * i)) & 15;
    }

    function digitSum(uint256 x) private pure returns (uint256 sum) {
        for (uint256 i = 0; i < V; i++) {
            sum += digit(x, i);
        }
    }

    // ------------------------------------------------------------------ hashes

    /// The digest of a message: Keccak-256(R || P || root || 0x00 || 40 || context || m).
    function digest(bytes18 R, bytes18 P, bytes18 root, bytes32 m0, bytes4 m1) private pure returns (uint256 d) {
        uint256 free = mark();
        d = uint256(
            keccak256(abi.encodePacked(R, P, root, hex"0028", "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340", m0, m1))
        );
        release(free);
    }

    /// The 22-byte address of the one-time key `leaf` of the tree `tree` of a layer, without its type and its last
    /// two words: layer (1 byte), tree (8), type (1), key pair (4), then two words of 4 bytes. The caller sets the
    /// type (`<< 96`) and the words (`<< 32`, and as they are).
    function position(uint256 layer, uint256 tree, uint256 leaf) private pure returns (uint256) {
        return (layer << 168) | (tree << 104) | (leaf << 64);
    }

    /// Th(P, address, x): Keccak-256(P || address || x) cut to N bytes.
    function th1(bytes18 P, uint256 a, bytes18 x) private pure returns (bytes18 h) {
        uint256 free = mark();
        h = bytes18(keccak256(abi.encodePacked(P, bytes22(uint176(a)), x)));
        release(free);
    }

    function th2(bytes18 P, uint256 a, bytes18 x, bytes18 y) private pure returns (bytes18 h) {
        uint256 free = mark();
        h = bytes18(keccak256(abi.encodePacked(P, bytes22(uint176(a)), x, y)));
        release(free);
    }

    function th(bytes18 P, uint256 a, bytes18[] memory xs) private pure returns (bytes18 h) {
        uint256 free = mark();
        bytes memory input = new bytes(40 + N * xs.length);
        put(input, 0, P, N);
        put(input, N, bytes22(uint176(a)), 22);
        for (uint256 i = 0; i < xs.length; i++) {
            bytes18 x = xs[i];
            put(input, 40 + N * i, x, N);
        }
        h = bytes18(keccak256(input));
        release(free);
    }

    /// The signer's secret at an address (the specification's is a block of a SHAKE256 output).
    function secret(bytes32 seed, uint256 a) private pure returns (bytes18 s) {
        uint256 free = mark();
        s = bytes18(keccak256(abi.encodePacked(seed, bytes22(uint176(a)))));
        release(free);
    }

    /// The levels of a tree of height `height`, leaves first. Node i at height z has the address `base` with z
    /// and (c << (height - z)) + i as its two words: c is 0 in a tree of one-time keys, the tree's number in FORS.
    function merkle(bytes18 P, uint256 base, uint256 c, bytes18[] memory leaves, uint256 height)
        private
        pure
        returns (bytes18[][] memory levels)
    {
        levels = new bytes18[][](height + 1);
        levels[0] = leaves;
        for (uint256 z = 1; z <= height; z++) {
            bytes18[] memory low = levels[z - 1];
            bytes18[] memory high = new bytes18[](low.length / 2);
            for (uint256 i = 0; i < high.length; i++) {
                bytes18 left = low[2 * i];
                bytes18 right = low[2 * i + 1];
                bytes18 node = th2(P, base | (z << 32) | ((c << (height - z)) + i), left, right);
                high[i] = node;
            }
            levels[z] = high;
        }
    }

    // ------------------------------------------------------------------ memory

    /// Writes the first `length` bytes of `value` at `at` of `out`, and nothing else.
    function put(bytes memory out, uint256 at, bytes32 value, uint256 length) private pure {
        require(at + length <= out.length, "put");
        assembly ("memory-safe") {
            let p := add(add(out, 32), at)
            let rest := shr(mul(8, length), not(0))
            mstore(p, or(and(value, not(rest)), and(mload(p), rest)))
        }
    }

    /// Writes the first `length` bytes of `value` where the signature ends, and moves that end.
    function write(Writer memory w, bytes32 value, uint256 length) private pure {
        put(w.sig, w.at, value, length);
        w.at += length;
    }

    /// The free-memory pointer. `release` sets it back: what was allocated since `mark` is given up, so that a
    /// signature (about 100,000 hashes, each with its input in memory) runs in a few kilobytes.
    function mark() private pure returns (uint256 free) {
        assembly ("memory-safe") {
            free := mload(0x40)
        }
    }

    function release(uint256 free) private pure {
        assembly ("memory-safe") {
            mstore(0x40, free)
        }
    }
}
