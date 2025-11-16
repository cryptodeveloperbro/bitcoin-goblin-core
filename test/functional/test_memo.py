#!/usr/bin/env python3
"""
Test for Bitcoin Goblin On-Chain Encrypted Messaging (Memo) feature

Tests encryption, decryption, and RPC commands for on-chain memos.
"""

import pytest
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_raises_rpc_error, assert_equal


class MemoTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True

    def setup_network(self):
        self.setup_nodes()

    def test_encryptmemo_basic(self):
        """Test basic memo encryption"""
        node = self.nodes[0]

        # Get a valid public key
        addr_info = node.getaddressinfo(node.getnewaddress())
        pubkey = addr_info['pubkey']

        # Encrypt a simple memo
        message = "Hello, Bitcoin Goblin!"
        result = node.encryptmemo(pubkey, message)

        # Verify result contains required fields
        assert 'encrypted_memo' in result
        assert 'ephemeral_pubkey' in result
        assert 'size' in result

        # Verify the encrypted memo is not the original message
        assert result['encrypted_memo'] != message
        assert result['size'] > 0

    def test_encryptmemo_max_size(self):
        """Test memo encryption at maximum size"""
        node = self.nodes[0]

        addr_info = node.getaddressinfo(node.getnewaddress())
        pubkey = addr_info['pubkey']

        # Create a message at max size (80 bytes)
        max_message = "A" * 80
        result = node.encryptmemo(pubkey, max_message)

        assert 'encrypted_memo' in result
        assert result['size'] > 80  # Should be larger due to IV and tag

    def test_encryptmemo_empty_message(self):
        """Test that empty message is rejected"""
        node = self.nodes[0]

        addr_info = node.getaddressinfo(node.getnewaddress())
        pubkey = addr_info['pubkey']

        # Empty message should fail
        with pytest.raises(Exception):
            node.encryptmemo(pubkey, "")

    def test_encryptmemo_too_long(self):
        """Test that oversized message is rejected"""
        node = self.nodes[0]

        addr_info = node.getaddressinfo(node.getnewaddress())
        pubkey = addr_info['pubkey']

        # Message over 80 bytes should fail
        long_message = "A" * 81
        with pytest.raises(Exception):
            node.encryptmemo(pubkey, long_message)

    def test_encryptmemo_invalid_pubkey(self):
        """Test that invalid pubkey is rejected"""
        node = self.nodes[0]

        # Invalid pubkey should fail
        with pytest.raises(Exception):
            node.encryptmemo("invalidpubkey", "test message")

    def test_encryptmemo_wrong_pubkey_length(self):
        """Test that pubkey with wrong length is rejected"""
        node = self.nodes[0]

        # Pubkey must be 33 bytes (66 hex chars)
        short_pubkey = "02a1b2c3"  # Too short
        with pytest.raises(Exception):
            node.encryptmemo(short_pubkey, "test message")

    def test_decryptmemo_valid(self):
        """Test decrypting a memo"""
        node = self.nodes[0]

        # Create an address to receive memo
        addr = node.getnewaddress()
        addr_info = node.getaddressinfo(addr)
        pubkey = addr_info['pubkey']

        # Encrypt a message for this address
        message = "Secret message"
        enc_result = node.encryptmemo(pubkey, message)

        # Decrypt it
        decrypt_result = node.decryptmemo(enc_result['encrypted_memo'], addr)

        assert_equal(decrypt_result['message'], message)
        assert_equal(decrypt_result['size'], len(message))

    def test_decryptmemo_wrong_address(self):
        """Test that decryption fails with wrong address"""
        node = self.nodes[0]

        # Create two addresses
        addr1 = node.getnewaddress()
        addr2 = node.getnewaddress()

        # Encrypt memo for addr1
        addr_info = node.getaddressinfo(addr1)
        pubkey = addr_info['pubkey']
        message = "Secret"
        enc_result = node.encryptmemo(pubkey, message)

        # Try to decrypt with addr2 (should fail)
        with pytest.raises(Exception):
            node.decryptmemo(enc_result['encrypted_memo'], addr2)

    def test_getmemoinfo_no_memos(self):
        """Test getmemoinfo on transaction with no memos"""
        node = self.nodes[0]

        # Create a simple transaction
        addr = node.getnewaddress()
        txid = node.sendtoaddress(node.getnewaddress(), 0.1)

        # Check memo info (should show no memos)
        result = node.getmemoinfo(txid)
        assert_equal(result['memo_count'], 0)
        assert_equal(len(result['memos']), 0)

    def test_roundtrip_encryption(self):
        """Test full roundtrip: encrypt and decrypt multiple messages"""
        node = self.nodes[0]

        test_messages = [
            "Hello",
            "Bitcoin Goblin!",
            "Testing 1 2 3",
            "A" * 50,  # Longer message
            "Special chars: !@#$%^&*()",
        ]

        for msg in test_messages:
            # Encrypt
            addr = node.getnewaddress()
            addr_info = node.getaddressinfo(addr)
            pubkey = addr_info['pubkey']

            enc_result = node.encryptmemo(pubkey, msg)

            # Decrypt
            dec_result = node.decryptmemo(enc_result['encrypted_memo'], addr)

            assert_equal(dec_result['message'], msg)

    def test_memo_with_different_pubkeys(self):
        """Test that different pubkeys produce different encrypted outputs"""
        node = self.nodes[0]

        message = "Test message"

        # Get two different pubkeys
        addr1 = node.getnewaddress()
        addr2 = node.getnewaddress()

        addr_info1 = node.getaddressinfo(addr1)
        addr_info2 = node.getaddressinfo(addr2)

        pubkey1 = addr_info1['pubkey']
        pubkey2 = addr_info2['pubkey']

        # Encrypt same message to both pubkeys
        enc1 = node.encryptmemo(pubkey1, message)
        enc2 = node.encryptmemo(pubkey2, message)

        # Encrypted memos should be different
        assert enc1['encrypted_memo'] != enc2['encrypted_memo']

        # But both should decrypt to same message
        dec1 = node.decryptmemo(enc1['encrypted_memo'], addr1)
        dec2 = node.decryptmemo(enc2['encrypted_memo'], addr2)

        assert_equal(dec1['message'], message)
        assert_equal(dec2['message'], message)


if __name__ == '__main__':
    MemoTest().main()
