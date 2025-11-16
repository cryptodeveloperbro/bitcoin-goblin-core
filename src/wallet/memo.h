// Copyright (c) 2025 The Bitcoin Goblin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_WALLET_MEMO_H
#define BITCOIN_WALLET_MEMO_H

#include <string>
#include <vector>
#include <cstddef>
#include <optional>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <key.h>
#include <serialize.h>

namespace wallet {

/**
 * Bitcoin Goblin On-Chain Encrypted Messaging
 *
 * Allows users to encrypt and send private 80-byte memos in transactions.
 * Uses AES-GCM encryption with ECDH-derived keys from sender's ephemeral
 * key and recipient's public key.
 *
 * Memos are stored in OP_RETURN outputs and are immutable once on-chain.
 * Only the intended recipient can decrypt the message.
 */

/** Maximum size of unencrypted memo in satoshis (fits in OP_RETURN) */
const size_t MAX_MEMO_SIZE = 80;

/** Maximum encrypted memo size (plaintext + tag + IV) */
const size_t MAX_ENCRYPTED_MEMO_SIZE = 112;

/**
 * Structure for encrypted memo data
 * Format: [ephemeral_pubkey (33 bytes)] [iv (16 bytes)] [ciphertext+tag (65+ bytes)]
 */
struct EncryptedMemo
{
    std::vector<unsigned char> ephemeral_pubkey;  // Sender's ephemeral public key (33 bytes)
    std::vector<unsigned char> iv;                 // Initialization vector for GCM (16 bytes)
    std::vector<unsigned char> ciphertext;         // Encrypted message + auth tag

    SERIALIZE_METHODS(EncryptedMemo, obj)
    {
        READWRITE(obj.ephemeral_pubkey, obj.iv, obj.ciphertext);
    }

    size_t GetSerializedSize() const
    {
        return 33 + 16 + ciphertext.size();
    }

    bool IsValid() const
    {
        // Ephemeral pubkey must be 33 bytes (compressed)
        if (ephemeral_pubkey.size() != 33) return false;
        // IV must be 16 bytes
        if (iv.size() != 16) return false;
        // Ciphertext + tag must be between plaintext + 16 (tag) and MAX_MEMO_SIZE + 16
        if (ciphertext.size() < 16 || ciphertext.size() > MAX_MEMO_SIZE + 16) return false;

        return true;
    }
};

/**
 * Utility class for memo encryption and decryption
 */
class MemoEncryption
{
public:
    /**
     * Encrypt a memo message
     *
     * @param plaintext The message to encrypt (up to MAX_MEMO_SIZE bytes)
     * @param recipient_pubkey The recipient's public key (33 bytes compressed format)
     * @param ephemeral_key The sender's ephemeral private key (generated internally)
     * @param encrypted_memo Output: The encrypted memo structure
     * @return true if encryption succeeded
     */
    static bool EncryptMemo(
        const std::string& plaintext,
        const CPubKey& recipient_pubkey,
        CKey& ephemeral_key,
        EncryptedMemo& encrypted_memo);

    /**
     * Encrypt a memo message (internal key generation)
     *
     * @param plaintext The message to encrypt
     * @param recipient_pubkey The recipient's public key
     * @param encrypted_memo Output: The encrypted memo structure
     * @return true if encryption succeeded
     */
    static bool EncryptMemo(
        const std::string& plaintext,
        const CPubKey& recipient_pubkey,
        EncryptedMemo& encrypted_memo);

    /**
     * Decrypt a memo message
     *
     * @param encrypted_memo The encrypted memo structure
     * @param recipient_privkey The recipient's private key (required to decrypt)
     * @param plaintext Output: The decrypted message
     * @return true if decryption succeeded
     */
    static bool DecryptMemo(
        const EncryptedMemo& encrypted_memo,
        const CKey& recipient_privkey,
        std::string& plaintext);

    /**
     * Create OP_RETURN output with encrypted memo
     *
     * @param encrypted_memo The encrypted memo
     * @return A CTxOut containing the OP_RETURN script with memo data
     */
    static CTxOut CreateMemoOutput(const EncryptedMemo& encrypted_memo);

    /**
     * Extract encrypted memo from OP_RETURN output
     *
     * @param txout The transaction output to check
     * @param encrypted_memo Output: The extracted memo (if output contains a memo)
     * @return true if a valid memo was found in the output
     */
    static bool ExtractMemoFromOutput(const CTxOut& txout, EncryptedMemo& encrypted_memo);

    /**
     * Check if an output is a memo OP_RETURN
     *
     * @param txout The transaction output to check
     * @return true if the output contains an encrypted memo
     */
    static bool IsMemoOutput(const CTxOut& txout);

private:
    /**
     * Derive shared secret using ECDH
     *
     * @param ephemeral_key The sender's ephemeral private key
     * @param recipient_pubkey The recipient's public key
     * @param shared_secret Output: The derived shared secret (32 bytes)
     * @return true if derivation succeeded
     */
    static bool DeriveSharedSecret(
        const CKey& ephemeral_key,
        const CPubKey& recipient_pubkey,
        std::vector<unsigned char>& shared_secret);

    /**
     * Perform ECDH key agreement
     *
     * @param ephemeral_pubkey The sender's ephemeral public key
     * @param recipient_privkey The recipient's private key
     * @param shared_secret Output: The derived shared secret (32 bytes)
     * @return true if agreement succeeded
     */
    static bool PerformECDH(
        const CPubKey& ephemeral_pubkey,
        const CKey& recipient_privkey,
        std::vector<unsigned char>& shared_secret);

    /**
     * Encrypt data using AES-GCM
     *
     * @param plaintext The data to encrypt
     * @param key The encryption key (32 bytes)
     * @param iv The initialization vector (16 bytes)
     * @param ciphertext Output: Encrypted data + authentication tag
     * @return true if encryption succeeded
     */
    static bool AES_GCM_Encrypt(
        const std::string& plaintext,
        const std::vector<unsigned char>& key,
        const std::vector<unsigned char>& iv,
        std::vector<unsigned char>& ciphertext);

    /**
     * Decrypt data using AES-GCM
     *
     * @param ciphertext The data to decrypt (includes authentication tag)
     * @param key The decryption key (32 bytes)
     * @param iv The initialization vector (16 bytes)
     * @param plaintext Output: Decrypted data
     * @return true if decryption succeeded and tag was valid
     */
    static bool AES_GCM_Decrypt(
        const std::vector<unsigned char>& ciphertext,
        const std::vector<unsigned char>& key,
        const std::vector<unsigned char>& iv,
        std::string& plaintext);
};

} // namespace wallet

#endif // BITCOIN_WALLET_MEMO_H
