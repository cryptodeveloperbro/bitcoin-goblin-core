#!/usr/bin/env python3
"""
Bitcoin Goblin Genesis Block Mining Script
Generates a valid genesis block with the specified parameters.
Run: python3 mine_genesis.py
"""

import hashlib
import struct
import time
import binascii
import sys

# Genesis block parameters
TIMESTAMP = "November 15, 2025 – Bitcoin Goblin rises from the ashes of censorship"
COINBASE_SCRIPT = "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f"
NBITS = 0x1e00ffff
INITIAL_REWARD = int(2.5 * 100000000)  # 2.5 GOBL in satoshis
GENESIS_TIME = 1731667200  # November 15, 2025, 00:00:00 UTC
BLOCK_VERSION = 1


def dsha256(data):
    """Double SHA256 hash"""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def calculate_target(nbits):
    """Convert nBits to target"""
    exponent = nbits >> 24
    mantissa = nbits & 0xffffff
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    return target


def create_coinbase_tx():
    """Create the coinbase transaction"""
    tx = b""

    # Version (4 bytes, little-endian)
    tx += struct.pack("<I", 1)

    # Input count (varint)
    tx += b"\x01"

    # Previous output hash (32 bytes, all zeros for coinbase)
    tx += b"\x00" * 32

    # Previous output index (4 bytes, all 0xff for coinbase)
    tx += b"\xff\xff\xff\xff"

    # Script length (varint)
    script = struct.pack("<I", 486604799) + struct.pack("<I", 4) + TIMESTAMP.encode()
    tx += bytes([len(script)])

    # Script
    tx += script

    # Sequence (4 bytes)
    tx += b"\xff\xff\xff\xff"

    # Output count
    tx += b"\x01"

    # Output value (8 bytes, little-endian)
    tx += struct.pack("<Q", INITIAL_REWARD)

    # Output script length
    pubkey = binascii.unhexlify(COINBASE_SCRIPT)
    tx += bytes([len(pubkey) + 1])

    # Output script (pubkey + OP_CHECKSIG)
    tx += pubkey
    tx += b"\xac"  # OP_CHECKSIG

    # Locktime (4 bytes)
    tx += b"\x00\x00\x00\x00"

    return tx


def create_block_header(merkle_root, nonce):
    """Create block header"""
    header = b""

    # Version
    header += struct.pack("<I", BLOCK_VERSION)

    # Previous block hash (all zeros for genesis)
    header += b"\x00" * 32

    # Merkle root
    header += merkle_root

    # Time
    header += struct.pack("<I", GENESIS_TIME)

    # nBits
    header += struct.pack("<I", NBITS)

    # nNonce
    header += struct.pack("<I", nonce)

    return header


def mine_genesis():
    """Mine the genesis block"""
    print("Bitcoin Goblin Genesis Block Mining")
    print("=" * 60)
    print(f"Timestamp: {TIMESTAMP}")
    print(f"Coinbase Reward: {INITIAL_REWARD / 100000000} GOBL")
    print(f"nBits: 0x{NBITS:08x}")
    print(f"Target Difficulty: 2^216")
    print("=" * 60)
    print()

    target = calculate_target(NBITS)

    # Create coinbase transaction
    coinbase_tx = create_coinbase_tx()

    # Calculate merkle root
    tx_hash = dsha256(coinbase_tx)
    merkle_root = tx_hash  # Only one transaction in genesis block

    print(f"Coinbase TX Hash: {tx_hash.hex()}")
    print(f"Merkle Root: {merkle_root.hex()}")
    print()
    print("Mining genesis block (this may take a few minutes)...")
    print()

    nonce = 0
    start_time = time.time()

    while True:
        # Create block header
        header = create_block_header(merkle_root, nonce)

        # Calculate hash
        block_hash = dsha256(header)
        block_hash_int = int.from_bytes(block_hash, 'big')

        # Check if hash is below target
        if block_hash_int < target:
            elapsed = time.time() - start_time
            print()
            print("=" * 60)
            print("GENESIS BLOCK FOUND!")
            print("=" * 60)
            print(f"Time to mine: {elapsed:.2f} seconds")
            print(f"Nonce: {nonce}")
            print(f"Hash: {block_hash.hex()}")
            print()
            print("Update chainparams.cpp with:")
            print()
            print(f"genesis = CreateGenesisBlock({GENESIS_TIME}, {nonce}, 0x{NBITS:08x}, {BLOCK_VERSION}, {INITIAL_REWARD});")
            print()
            print(f"consensus.hashGenesisBlock = uint256S(\"0x{block_hash.hex()}\");")
            print(f"consensus.hashMerkleRoot = uint256S(\"0x{merkle_root.hex()}\");")
            print()
            return nonce, block_hash, merkle_root

        nonce += 1

        if nonce % 1000000 == 0:
            elapsed = time.time() - start_time
            rate = nonce / elapsed
            print(f"Nonce: {nonce:,} (Rate: {rate:,.0f} H/s)")


if __name__ == "__main__":
    mine_genesis()
