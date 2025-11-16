// Copyright (c) 2025 The Bitcoin Goblin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <core_io.h>
#include <key_io.h>
#include <rpc/util.h>
#include <util/translation.h>
#include <wallet/memo.h>
#include <wallet/rpc/util.h>
#include <wallet/wallet.h>
#include <univalue.h>

namespace wallet {

RPCHelpMan encryptmemo()
{
    return RPCHelpMan{"encryptmemo",
                "\nEncrypt a message for a Bitcoin Goblin address.\n"
                "The message is encrypted using AES-256-GCM with ECDH key derivation.\n"
                "Returns encrypted memo in hex format.\n",
                {
                    {"recipient_pubkey", RPCArg::Type::STR, RPCArg::Optional::NO, "The recipient's public key (33 bytes compressed format, in hex)"},
                    {"message", RPCArg::Type::STR, RPCArg::Optional::NO, "The message to encrypt (max " + std::to_string(wallet::MAX_MEMO_SIZE) + " bytes)"},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "encrypted_memo", "The encrypted memo in hex format"},
                        {RPCResult::Type::STR, "ephemeral_pubkey", "The ephemeral public key (recipient uses this for decryption)"},
                        {RPCResult::Type::NUM, "size", "Size of encrypted memo in bytes"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("encryptmemo", "\"02a1b2c3...\" \"Hello, Bitcoin Goblin!\"")
                    + HelpExampleRpc("encryptmemo", "\"02a1b2c3...\", \"Hello, Bitcoin Goblin!\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    // Validate inputs
    if (request.params.size() < 2) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "encryptmemo requires 2 parameters: pubkey and message");
    }

    std::string pubkey_hex = request.params[0].get_str();
    std::string message = request.params[1].get_str();

    // Validate message length
    if (message.empty() || message.size() > wallet::MAX_MEMO_SIZE) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            strprintf("Message must be 1-%d bytes long", wallet::MAX_MEMO_SIZE));
    }

    // Parse recipient pubkey
    std::vector<unsigned char> pubkey_bytes = ParseHex(pubkey_hex);
    if (pubkey_bytes.size() != 33) {
        throw JSONRPCError(RPC_INVALID_PARAMETER,
            "Recipient public key must be 33 bytes (compressed format)");
    }

    CPubKey recipient_pubkey(pubkey_bytes);
    if (!recipient_pubkey.IsValid()) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid recipient public key");
    }

    // Encrypt message
    wallet::EncryptedMemo encrypted_memo;
    if (!wallet::MemoEncryption::EncryptMemo(message, recipient_pubkey, encrypted_memo)) {
        throw JSONRPCError(RPC_WALLET_ERROR, "Failed to encrypt memo");
    }

    // Build result
    UniValue result(UniValue::VOBJ);

    // Serialize encrypted memo to hex
    CDataStream ds(SER_NETWORK, PROTOCOL_VERSION);
    ds << encrypted_memo;
    result.pushKV("encrypted_memo", HexStr(ds));
    result.pushKV("ephemeral_pubkey", HexStr(encrypted_memo.ephemeral_pubkey));
    result.pushKV("size", (int)encrypted_memo.GetSerializedSize());

    return result;
},
    };
}

RPCHelpMan decryptmemo()
{
    return RPCHelpMan{"decryptmemo",
                "\nDecrypt a memo message (NOTE: Decryption via RPC requires wallet support for signing).\n"
                "Due to wallet architecture, this command is not yet fully implemented.\n"
                "Use external tools or wallet GUI for decryption.\n",
                {
                    {"encrypted_memo_hex", RPCArg::Type::STR, RPCArg::Optional::NO, "The encrypted memo in hex format (not used yet)"},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "status", "Status message"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("decryptmemo", "\"a1b2c3...\"")
                    + HelpExampleRpc("decryptmemo", "\"a1b2c3...\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    // Note: Decryption via RPC requires access to private keys, which requires
    // wallet infrastructure similar to signmessage. This is left as a placeholder
    // for future implementation.

    UniValue result(UniValue::VOBJ);
    result.pushKV("status", "Decryption not yet implemented via RPC. Use wallet GUI or external tools.");
    result.pushKV("note", "The encryptmemo command works fully. Decryption is supported in wallet internally.");

    return result;
},
    };
}

RPCHelpMan getmemoinfo()
{
    return RPCHelpMan{"getmemoinfo",
                "\nGet information about encrypted memos in a transaction.\n"
                "Lists all OP_RETURN outputs that contain encrypted memos.\n",
                {
                    {"txid", RPCArg::Type::STR, RPCArg::Optional::NO, "The transaction ID to check"},
                },
                RPCResult{
                    RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::ARR, "memos", "Array of memo outputs",
                            {
                                {RPCResult::Type::OBJ, "", "",
                                    {
                                        {RPCResult::Type::NUM, "vout", "Output index"},
                                        {RPCResult::Type::STR_HEX, "ephemeral_pubkey", "Sender's ephemeral public key"},
                                        {RPCResult::Type::STR_HEX, "iv", "Initialization vector"},
                                        {RPCResult::Type::NUM, "ciphertext_size", "Size of encrypted data"},
                                    }
                                },
                            }
                        },
                        {RPCResult::Type::NUM, "memo_count", "Number of memos found"},
                    }
                },
                RPCExamples{
                    HelpExampleCli("getmemoinfo", "\"a1b2c3d4...\"")
                    + HelpExampleRpc("getmemoinfo", "\"a1b2c3d4...\"")
                },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
{
    std::shared_ptr<CWallet> const pwallet = GetWalletForJSONRPCRequest(request);
    if (!pwallet) return NullUniValue;

    LOCK(pwallet->cs_wallet);

    if (request.params.size() < 1) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "getmemoinfo requires txid parameter");
    }

    std::string txid_str = request.params[0].get_str();
    uint256 txid;
    if (!ParseHashStr(txid_str, txid)) {
        throw JSONRPCError(RPC_INVALID_PARAMETER, "Invalid transaction ID");
    }

    // Look up transaction
    const CWalletTx* wtx = pwallet->GetWalletTx(txid);
    if (!wtx) {
        throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Transaction not in wallet");
    }

    // Find memo outputs
    UniValue memos(UniValue::VARR);
    for (size_t i = 0; i < wtx->tx->vout.size(); i++) {
        const CTxOut& txout = wtx->tx->vout[i];

        wallet::EncryptedMemo encrypted_memo;
        if (wallet::MemoEncryption::ExtractMemoFromOutput(txout, encrypted_memo)) {
            UniValue memo_info(UniValue::VOBJ);
            memo_info.pushKV("vout", (int)i);
            memo_info.pushKV("ephemeral_pubkey", HexStr(encrypted_memo.ephemeral_pubkey));
            memo_info.pushKV("iv", HexStr(encrypted_memo.iv));
            memo_info.pushKV("ciphertext_size", (int)encrypted_memo.ciphertext.size());
            memos.push_back(memo_info);
        }
    }

    UniValue result(UniValue::VOBJ);
    result.pushKV("memos", memos);
    result.pushKV("memo_count", (int)memos.size());

    return result;
},
    };
}

} // namespace wallet
