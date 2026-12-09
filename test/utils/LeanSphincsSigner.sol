// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice A leanSphincs signer for the tests, so that they sign the hash of a real user operation without
///         leaving the EVM. Its signatures are leanSphincs signatures (github.com/ethereum/lean-sphincs: the
///         verifier at 43aca8f, formal/Scheme/Spec.lean at 898685d): src/LeanSphincs.sol accepts them, which is
///         what the tests check.
/// @dev    It is not the signer of the specification and must not hold a real key. The specification derives
///         the public seed, the randomizer and every secret from the seed with SHAKE256; this one uses
///         Keccak-256, so a seed gives another key here than there, and it keeps any number 2^b of leaves of
///         the top tree, not only the 2^10 and 2^18 of the two profiles. A verifier sees neither choice. For
///         signatures of the specification's signer, see test/fixtures/kat.json (script/kat.py).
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
    uint256 private constant CHAIN = 0;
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

    /// The key of `seed` that keeps the first 2^b leaves of the top tree.
    function keygen(bytes32 seed, uint256 b) internal pure returns (Key memory key) {
        require(b <= TOP, "b");
        key.seed = seed;
        key.b = b;
        key.pkSeed = bytes18(keccak256(abi.encodePacked(seed, "P")));
        bytes18[] memory leaves = new bytes18[](1 << b);
        for (uint256 j = 0; j < leaves.length; j++) {
            leaves[j] = wotsPk(key, 2, 0, j);
        }
        uint256 base = adrs(2, 0, TREE, 0);
        key.kept = merkle(key.pkSeed, base, 0, leaves, b);
        key.surrogates = new bytes18[](TOP - b);
        bytes18 root = key.kept[b][0];
        for (uint256 z = b + 1; z <= TOP; z++) {
            bytes18 surrogate = secret(seed, adrs(2, 0, SURROGATE, 0) | (z << 32));
            key.surrogates[z - b - 1] = surrogate;
            root = th2(key.pkSeed, base | (z << 32), root, surrogate);
        }
        key.pkRoot = root;
    }

    /// The signature of the 36-byte message `m0 || m1`.
    function sign(Key memory key, bytes32 m0, bytes4 m1) internal pure returns (bytes memory sig) {
        sig = new bytes(SIG);
        bytes18 P = key.pkSeed;

        // the randomizer: the first from a pseudorandom start whose leaf of the top tree is a kept one
        uint256 d;
        uint256 index;
        uint256 start = uint256(keccak256(abi.encodePacked(key.seed, "R", m0, m1)));
        for (uint256 i = 0;; i++) {
            bytes18 R;
            unchecked {
                R = bytes18(uint144(start + i));
            }
            d = digest(R, P, key.pkRoot, m0, m1);
            // the leaf of the hypertree, 28 bits, the bottom layer lowest
            index = (((d >> 72) & 0x7fffff) << LOWER) | ((d >> 64) & 0x1f);
            if (index >> (2 * LOWER) < 1 << key.b) {
                put(sig, 0, R, N);
                break;
            }
        }
        uint256 at = N;

        // FORS, under the leaf (tree, leaf) of the bottom layer: tree c opens the secret of its leaf s
        bytes18 M;
        {
            uint256 base = adrs(0, index >> LOWER, FORS_TREE, index & 0x1f);
            bytes18[] memory roots = new bytes18[](K);
            for (uint256 c = 0; c < K; c++) {
                uint256 s = (d >> (256 - A * (c + 1))) & ((1 << A) - 1);
                roots[c] = forsTree(key, base, c, s, sig, at);
                at += N * (A + 1);
            }
            M = th(P, base ^ adrs(0, 0, FORS_TREE ^ FORS_ROOTS, 0), roots);
        }

        // the three layers: a one-time signature of M, and the path of its key in its tree, whose root is the next M
        for (uint256 layer = 0; layer < 3; layer++) {
            uint256 height = layer == 2 ? TOP : LOWER;
            uint256 tree = (index >> (LOWER * layer)) >> height;
            uint256 leaf = (index >> (LOWER * layer)) & ((1 << height) - 1);
            at = wotsSign(key, layer, tree, leaf, M, sig, at);
            if (layer < 2) {
                M = lowerTree(key, layer, tree, leaf, sig, at);
            } else {
                for (uint256 z = 0; z < TOP; z++) {
                    put(sig, at + N * z, z < key.b ? key.kept[z][(leaf >> z) ^ 1] : key.surrogates[z - key.b], N);
                }
            }
            at += N * height;
        }
        assert(at == SIG);
    }

    // ------------------------------------------------------------------ FORS and the lower trees

    /// Tree `c` of the FORS instance whose FORS_TREE address is `base`: writes the secret of its leaf `s` and the
    /// path of that leaf at `at` of `sig`, and returns its root.
    function forsTree(Key memory key, uint256 base, uint256 c, uint256 s, bytes memory sig, uint256 at)
        private
        pure
        returns (bytes18 root)
    {
        uint256 free = mark();
        bytes18[] memory secrets = new bytes18[](1 << A);
        bytes18[] memory leaves = new bytes18[](1 << A);
        for (uint256 j = 0; j < 1 << A; j++) {
            uint256 number = (c << A) + j;
            secrets[j] = secret(key.seed, (base ^ adrs(0, 0, FORS_TREE ^ FORS_PRF, 0)) | number);
            leaves[j] = th1(key.pkSeed, base | number, secrets[j]);
        }
        bytes18[][] memory levels = merkle(key.pkSeed, base, c, leaves, A);
        put(sig, at, secrets[s], N);
        for (uint256 z = 0; z < A; z++) {
            put(sig, at + N * (z + 1), levels[z][(s >> z) ^ 1], N);
        }
        root = levels[A][0];
        release(free);
    }

    /// The tree `tree` of a lower layer, rebuilt: writes the path of its leaf `leaf` at `at` of `sig`, and
    /// returns its root.
    function lowerTree(Key memory key, uint256 layer, uint256 tree, uint256 leaf, bytes memory sig, uint256 at)
        private
        pure
        returns (bytes18 root)
    {
        uint256 free = mark();
        bytes18[] memory leaves = new bytes18[](1 << LOWER);
        for (uint256 j = 0; j < 1 << LOWER; j++) {
            leaves[j] = wotsPk(key, layer, tree, j);
        }
        bytes18[][] memory levels = merkle(key.pkSeed, adrs(layer, tree, TREE, 0), 0, leaves, LOWER);
        for (uint256 z = 0; z < LOWER; z++) {
            put(sig, at + N * z, levels[z][(leaf >> z) ^ 1], N);
        }
        root = levels[LOWER][0];
        release(free);
    }

    // ------------------------------------------------------------------ WOTS+C

    /// The signature of `M` by the one-time key at (layer, tree, leaf), written at `at` of `sig`: the least counter
    /// whose digits sum to T, then the V chain values. Returns the offset after it.
    function wotsSign(
        Key memory key,
        uint256 layer,
        uint256 tree,
        uint256 leaf,
        bytes18 M,
        bytes memory sig,
        uint256 at
    ) private pure returns (uint256) {
        uint256 x;
        uint256 counter = 0;
        while (true) {
            x = digits(key.pkSeed, adrs(layer, tree, ENCODING, leaf), M, uint32(counter));
            uint256 sum = 0;
            for (uint256 i = 0; i < V; i++) {
                sum += digit(x, i);
            }
            if (sum == T) break;
            counter++;
        }
        put(sig, at, bytes4(uint32(counter)), 4);
        for (uint256 i = 0; i < V; i++) {
            put(sig, at + 4 + N * i, chain(key, layer, tree, leaf, i, digit(x, i)), N);
        }
        return at + 4 + N * V;
    }

    /// The leaf of the one-time key at (layer, tree, leaf): the hash of its V chain ends.
    function wotsPk(Key memory key, uint256 layer, uint256 tree, uint256 leaf) private pure returns (bytes18 pk) {
        uint256 free = mark();
        bytes18[] memory ends = new bytes18[](V);
        for (uint256 i = 0; i < V; i++) {
            ends[i] = chain(key, layer, tree, leaf, i, W - 1);
        }
        pk = th(key.pkSeed, adrs(layer, tree, WOTS_PK, leaf), ends);
        release(free);
    }

    /// The value at position `end` of chain `i` of the one-time key at (layer, tree, leaf), from its secret.
    function chain(Key memory key, uint256 layer, uint256 tree, uint256 leaf, uint256 i, uint256 end)
        private
        pure
        returns (bytes18 value)
    {
        value = secret(key.seed, adrs(layer, tree, WOTS_PRF, leaf) | (i << 32));
        uint256 base = adrs(layer, tree, CHAIN, leaf) | (i << 32);
        for (uint256 j = 0; j < end; j++) {
            value = th1(key.pkSeed, base | j, value);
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

    // ------------------------------------------------------------------ hashes

    /// The digest of a message: Keccak-256(R || P || root || 0x00 || 40 || context || m).
    function digest(bytes18 R, bytes18 P, bytes18 root, bytes32 m0, bytes4 m1) private pure returns (uint256 d) {
        uint256 free = mark();
        d = uint256(
            keccak256(abi.encodePacked(R, P, root, hex"0028", "leanSPHINCS:n18:h5.5.18:k16a10w16v36T340", m0, m1))
        );
        release(free);
    }

    /// A 22-byte address without its last two words: layer (1 byte), tree (8), type (1), key pair (4). The two
    /// words (4 bytes each) are or-ed in by the caller.
    function adrs(uint256 layer, uint256 tree, uint256 typ, uint256 keypair) private pure returns (uint256) {
        return (layer << 168) | (tree << 104) | (typ << 96) | (keypair << 64);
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
            put(input, 40 + N * i, xs[i], N);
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
                high[i] = th2(P, base | (z << 32) | ((c << (height - z)) + i), low[2 * i], low[2 * i + 1]);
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
