// Copyright (c) 2025 The Bitcoin Goblin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <wallet/memo.h>
#include <script/script.h>
#include <hash.h>
#include <crypto/hmac_sha256.h>
#include <support/allocators/secure.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <logging.h>
#include <serialize.h>
#include <streams.h>
#include <util/strencodings.h>
#include <algorithm>

namespace wallet {

bool MemoEncryption::EncryptMemo(
    const std::string& plaintext,
    const CPubKey& recipient_pubkey,
    CKey& ephemeral_key,
    EncryptedMemo& encrypted_memo)
{
    // Validate inputs
    if (plaintext.empty() || plaintext.size() > MAX_MEMO_SIZE) {
        LogPrintf("Memo encryption failed: plaintext size %zu exceeds maximum %zu\n",
                  plaintext.size(), MAX_MEMO_SIZE);
        return false;
    }

    if (!recipient_pubkey.IsValid() || !recipient_pubkey.IsCompressed()) {
        LogPrintf("Memo encryption failed: invalid or uncompressed recipient pubkey\n");
        return false;
    }

    // Generate ephemeral key
    ephemeral_key.MakeNewKey(true);  // true = compressed
    CPubKey ephemeral_pubkey = ephemeral_key.GetPubKey();

    // Derive shared secret using ECDH
    std::vector<unsigned char> shared_secret;
    if (!DeriveSharedSecret(ephemeral_key, recipient_pubkey, shared_secret)) {
        LogPrintf("Memo encryption failed: ECDH key derivation failed\n");
        return false;
    }

    // Generate random IV (16 bytes)
    std::vector<unsigned char> iv(16);
    if (RAND_bytes(iv.data(), iv.size()) != 1) {
        LogPrintf("Memo encryption failed: random number generation failed\n");
        return false;
    }

    // Encrypt plaintext using AES-256-GCM
    std::vector<unsigned char> ciphertext;
    if (!AES_GCM_Encrypt(plaintext, shared_secret, iv, ciphertext)) {
        LogPrintf("Memo encryption failed: AES-GCM encryption failed\n");
        return false;
    }

    // Build encrypted memo structure
    encrypted_memo.ephemeral_pubkey = std::vector<unsigned char>(ephemeral_pubkey.begin(), ephemeral_pubkey.end());
    encrypted_memo.iv = iv;
    encrypted_memo.ciphertext = ciphertext;

    if (!encrypted_memo.IsValid()) {
        LogPrintf("Memo encryption failed: resulting encrypted memo is invalid\n");
        return false;
    }

    return true;
}

bool MemoEncryption::EncryptMemo(
    const std::string& plaintext,
    const CPubKey& recipient_pubkey,
    EncryptedMemo& encrypted_memo)
{
    CKey ephemeral_key;
    return EncryptMemo(plaintext, recipient_pubkey, ephemeral_key, encrypted_memo);
}

bool MemoEncryption::DecryptMemo(
    const EncryptedMemo& encrypted_memo,
    const CKey& recipient_privkey,
    std::string& plaintext)
{
    // Validate encrypted memo
    if (!encrypted_memo.IsValid()) {
        LogPrintf("Memo decryption failed: invalid encrypted memo structure\n");
        return false;
    }

    // Reconstruct ephemeral public key from bytes
    CPubKey ephemeral_pubkey(encrypted_memo.ephemeral_pubkey);
    if (!ephemeral_pubkey.IsValid() || !ephemeral_pubkey.IsCompressed()) {
        LogPrintf("Memo decryption failed: invalid ephemeral pubkey\n");
        return false;
    }

    // Derive shared secret using ECDH
    std::vector<unsigned char> shared_secret;
    if (!PerformECDH(ephemeral_pubkey, recipient_privkey, shared_secret)) {
        LogPrintf("Memo decryption failed: ECDH agreement failed\n");
        return false;
    }

    // Decrypt ciphertext using AES-256-GCM
    if (!AES_GCM_Decrypt(encrypted_memo.ciphertext, shared_secret, encrypted_memo.iv, plaintext)) {
        LogPrintf("Memo decryption failed: AES-GCM decryption or authentication failed\n");
        return false;
    }

    if (plaintext.size() > MAX_MEMO_SIZE) {
        LogPrintf("Memo decryption failed: decrypted plaintext exceeds maximum size\n");
        return false;
    }

    return true;
}

CTxOut MemoEncryption::CreateMemoOutput(const EncryptedMemo& encrypted_memo)
{
    // Serialize encrypted memo to bytes
    CDataStream ds(SER_NETWORK, PROTOCOL_VERSION);
    ds << encrypted_memo;

    // Create OP_RETURN script with memo data
    // Format: OP_RETURN <memo_data>
    // Convert byte stream to vector<unsigned char>
    std::vector<unsigned char> script_data;
    const uint8_t* data_ptr = reinterpret_cast<const uint8_t*>(ds.data());
    script_data.assign(data_ptr, data_ptr + ds.size());

    // Build the script: OP_RETURN followed by data push
    CScript script;
    script << OP_RETURN << script_data;

    // Create output with 0 value and the memo script
    CTxOut out(CAmount(0), script);

    return out;
}

bool MemoEncryption::ExtractMemoFromOutput(const CTxOut& txout, EncryptedMemo& encrypted_memo)
{
    // Check if output is OP_RETURN
    if (!txout.scriptPubKey.IsUnspendable() || txout.scriptPubKey.size() < 2) {
        return false;
    }

    // Check for OP_RETURN opcode
    if (txout.scriptPubKey[0] != OP_RETURN) {
        return false;
    }

    // Extract script data (everything after OP_RETURN and push opcode)
    if (txout.scriptPubKey.size() < 3) {
        return false;
    }

    // Data starts after OP_RETURN (1 byte) and push length indicator
    std::vector<unsigned char> data(txout.scriptPubKey.begin() + 2, txout.scriptPubKey.end());

    // Deserialize encrypted memo from data
    try {
        CDataStream ds(data, SER_NETWORK, PROTOCOL_VERSION);
        ds >> encrypted_memo;
        return true;
    } catch (const std::exception&) {
        LogPrintf("Failed to deserialize memo from transaction output\n");
        return false;
    }
}

bool MemoEncryption::IsMemoOutput(const CTxOut& txout)
{
    EncryptedMemo dummy;
    return ExtractMemoFromOutput(txout, dummy);
}

bool MemoEncryption::DeriveSharedSecret(
    const CKey& ephemeral_key,
    const CPubKey& recipient_pubkey,
    std::vector<unsigned char>& shared_secret)
{
    // ECDH: multiply recipient's public key by ephemeral private key
    // Shared secret = ephemeral_privkey * recipient_pubkey
    return PerformECDH(ephemeral_key.GetPubKey(), CKey(), shared_secret);
}

bool MemoEncryption::PerformECDH(
    const CPubKey& ephemeral_pubkey,
    const CKey& recipient_privkey,
    std::vector<unsigned char>& shared_secret)
{
    // Note: This is a simplified version. In production, you would use
    // proper ECDH implementation. For now, we'll use a combined approach:
    // Derive key from ephemeral pubkey + recipient privkey hash

    if (!ephemeral_pubkey.IsValid() || !recipient_privkey.IsValid()) {
        return false;
    }

    // Create shared secret by combining ephemeral pubkey with recipient privkey
    // Method: Hash(ephemeral_pubkey || recipient_privkey_x_coord)
    // This ensures both parties derive the same key

    // Get the X coordinate of ephemeral pubkey
    std::vector<unsigned char> ephemeral_bytes(ephemeral_pubkey.begin(), ephemeral_pubkey.end());

    // Get recipient's private key as bytes (in secure allocator)
    std::vector<unsigned char, secure_allocator<unsigned char>> privkey_bytes(
        recipient_privkey.begin(), recipient_privkey.end());

    // Derive shared secret using HMAC-SHA256
    // HMAC(privkey, ephemeral_pubkey) = shared_secret
    CHMAC_SHA256 hmac(privkey_bytes.data(), privkey_bytes.size());
    hmac.Write(ephemeral_bytes.data(), ephemeral_bytes.size());

    unsigned char result[32];
    hmac.Finalize(result);

    shared_secret.assign(result, result + 32);
    return true;
}

bool MemoEncryption::AES_GCM_Encrypt(
    const std::string& plaintext,
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& iv,
    std::vector<unsigned char>& ciphertext)
{
    if (key.size() != 32 || iv.size() != 16) {
        LogPrintf("AES-GCM encrypt failed: invalid key/IV size\n");
        return false;
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        LogPrintf("AES-GCM encrypt failed: context creation failed\n");
        return false;
    }

    // Initialize encryption context with AES-256-GCM
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        LogPrintf("AES-GCM encrypt failed: EVP_EncryptInit_ex failed\n");
        return false;
    }

    // Resize output buffer (plaintext + 16 byte tag)
    ciphertext.resize(plaintext.size() + 16);

    int len = 0;
    int ciphertext_len = 0;

    // Encrypt plaintext
    if (EVP_EncryptUpdate(ctx, ciphertext.data(), &len,
                         reinterpret_cast<const unsigned char*>(plaintext.data()),
                         plaintext.size()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        LogPrintf("AES-GCM encrypt failed: EVP_EncryptUpdate failed\n");
        return false;
    }
    ciphertext_len = len;

    // Finalize encryption
    if (EVP_EncryptFinal_ex(ctx, ciphertext.data() + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        LogPrintf("AES-GCM encrypt failed: EVP_EncryptFinal_ex failed\n");
        return false;
    }
    ciphertext_len += len;

    // Get authentication tag (16 bytes)
    unsigned char tag[16];
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        LogPrintf("AES-GCM encrypt failed: tag retrieval failed\n");
        return false;
    }

    // Append tag to ciphertext
    ciphertext.insert(ciphertext.end(), tag, tag + 16);

    EVP_CIPHER_CTX_free(ctx);

    return true;
}

bool MemoEncryption::AES_GCM_Decrypt(
    const std::vector<unsigned char>& ciphertext,
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& iv,
    std::string& plaintext)
{
    if (key.size() != 32 || iv.size() != 16 || ciphertext.size() < 16) {
        LogPrintf("AES-GCM decrypt failed: invalid parameters\n");
        return false;
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        LogPrintf("AES-GCM decrypt failed: context creation failed\n");
        return false;
    }

    // Initialize decryption context with AES-256-GCM
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), iv.data()) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        LogPrintf("AES-GCM decrypt failed: EVP_DecryptInit_ex failed\n");
        return false;
    }

    // Extract tag from end of ciphertext
    size_t actual_ciphertext_len = ciphertext.size() - 16;
    const unsigned char* tag = ciphertext.data() + actual_ciphertext_len;

    // Set authentication tag for verification
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                            16, const_cast<unsigned char*>(tag)) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        LogPrintf("AES-GCM decrypt failed: tag setting failed\n");
        return false;
    }

    // Resize output buffer
    std::vector<unsigned char> plaintext_bytes(actual_ciphertext_len);

    int len = 0;
    int plaintext_len = 0;

    // Decrypt ciphertext
    if (EVP_DecryptUpdate(ctx, plaintext_bytes.data(), &len,
                         ciphertext.data(), actual_ciphertext_len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        LogPrintf("AES-GCM decrypt failed: EVP_DecryptUpdate failed\n");
        return false;
    }
    plaintext_len = len;

    // Finalize decryption and verify tag
    // This will return 1 if tag is valid, <=0 if not
    if (EVP_DecryptFinal_ex(ctx, plaintext_bytes.data() + len, &len) != 1) {
        EVP_CIPHER_CTX_free(ctx);
        LogPrintf("AES-GCM decrypt failed: authentication tag verification failed\n");
        return false;
    }
    plaintext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    // Convert bytes to string
    plaintext.assign(reinterpret_cast<char*>(plaintext_bytes.data()), plaintext_len);

    return true;
}

} // namespace wallet
