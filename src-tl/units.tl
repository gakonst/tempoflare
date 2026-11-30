// The domain units for programs that do not list rt.tl (store drivers,
// canaries and other small test programs). rt.tl declares the same units
// for every program that lists it; a program lists exactly one of the two
// (both is error 114, a unit declared twice). scripts/lint-tree.sh checks
// that the two declare the same units, line for line.
unit Gas;                    // gas
unit GasPrice;               // wei per gas as a u64 (a base fee, a tip)
unit Wei = Gas * GasPrice;   // a fee in wei as a u64
unit Nonce;                  // an account's (or a 2D key's) nonce
unit BlockNum;               // a block's number, its height in the chain
unit View;                   // a consensus view (round)
unit Epoch;                  // a consensus epoch
unit Timestamp;              // seconds since the Unix epoch
unit Millis;                 // milliseconds (a timestamp or a duration)
unit Micros;                 // microseconds
unit Nanos;                  // nanoseconds
unit ChainId;                // an EIP-155 chain id
unit Len;                    // a length: bytes or items
unit Off + Len;              // an offset into a buffer: Off + Len and Off - Len are Off, Off - Off is Len
// The addresses of 32- and 20-byte values, named for what the bytes are:
// a state root where a block hash goes is 112.
unit BlockHash;
unit StateRoot;
unit StorageRoot;            // an account's storage trie root
unit TxRoot;
unit RcptRoot;
unit TxHash;
unit CodeHash;
unit AmountW;                // a 256-bit amount word
unit PriceW;                 // a 256-bit price word
unit Addr20;                 // an account's 20 bytes
// A storage slot's key word and a packed struct key (node/pc.tl: np_sstore
// takes a Slot, which a Packed key cannot be), and a slot's value word.
unit Slot;
unit Packed;
unit SlotVal;
