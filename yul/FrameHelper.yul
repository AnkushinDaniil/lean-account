/// The instructions of EIP-8141 that the frame accounts need, and SETSELFDELEGATE of EIP-7851, one per call.
/// Solidity cannot emit them (`verbatim` exists in standalone Yul only), so an account reaches this code by
/// DELEGATECALL: ADDRESS stays the account, which APPROVE requires and which SETSELFDELEGATE acts on. It has no
/// logic of its own, no storage, no call and no value.
///
/// Written against ethereum/EIPs master 7dbd3287 (2026-12-10). Operand orders, from the top of the stack:
///   TXPARAM (0xb0): param
///   FRAMEPARAM (0xb3): frameIndex, param
///   HASCLAIM (0xb4): verifier, key, msg
///   APPROVE (0xaa): offset, length, scope
///   SETSELFDELEGATE (0xa7): delegate_address; it pushes 1, or 0 when the address is zero
/// The first argument of a `verbatim` is the top of the stack.
///
/// calldata: op (1 byte) || a (32) || b (32) || c (32)
///   0x01  TXPARAM(a)                                    -> 32 bytes
///   0x02  FRAMEPARAM(param = a, frameIndex = b)         -> 32 bytes
///   0x03  HASCLAIM(verifier = a, key = b, msg = c)      -> 32 bytes
///   0x04  APPROVE(offset = 0, length = 0, scope = a)    exits this call successfully, with no data
///   0x05  SETSELFDELEGATE(delegate_address = a)         -> 32 bytes
/// Anything else reverts. Outside a frame transaction the instructions of EIP-8141 halt, and so does the call;
/// SETSELFDELEGATE halts in an account that is not a delegated EOA.
object "FrameHelper" {
    code {
        datacopy(0, dataoffset("runtime"), datasize("runtime"))
        return(0, datasize("runtime"))
    }
    object "runtime" {
        code {
            let a := calldataload(1)
            switch shr(248, calldataload(0))
            case 1 {
                mstore(0, verbatim_1i_1o(hex"b0", a))
                return(0, 32)
            }
            case 2 {
                mstore(0, verbatim_2i_1o(hex"b3", calldataload(33), a))
                return(0, 32)
            }
            case 3 {
                mstore(0, verbatim_3i_1o(hex"b4", a, calldataload(33), calldataload(65)))
                return(0, 32)
            }
            case 4 {
                verbatim_3i_0o(hex"aa", 0, 0, a)
            }
            case 5 {
                mstore(0, verbatim_1i_1o(hex"a7", a))
                return(0, 32)
            }
            default {
                revert(0, 0)
            }
        }
    }
}
