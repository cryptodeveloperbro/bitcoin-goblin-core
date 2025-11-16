// Copyright (c) 2025 Bitcoin Goblin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow/dual_algo.h>
#include <crypto/scrypt.h>
#include <util/strencodings.h>

namespace DualAlgo {

bool IsKawPoWHeight(int nHeight)
{
    // Even blocks use KawPoW
    return (nHeight % 2) == 0;
}

bool IsRandomXHeight(int nHeight)
{
    // Odd blocks use RandomX
    return (nHeight % 2) == 1;
}

bool CheckProofOfWorkKawPoW(const uint256& hash, uint32_t nBits, const Consensus::Params& params)
{
    // Check the hash matches the claimed amount of work
    bool fNegative;
    bool fOverflow;
    uint256 bnTarget;
    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > params.powLimit)
        return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > UintToArith256(bnTarget))
        return false;

    return true;
}

bool CheckProofOfWorkRandomX(const uint256& hash, uint32_t nBits, const Consensus::Params& params)
{
    // Check the hash matches the claimed amount of work
    bool fNegative;
    bool fOverflow;
    uint256 bnTarget;
    bnTarget.SetCompact(nBits, &fNegative, &fOverflow);

    // Check range
    if (fNegative || bnTarget == 0 || fOverflow || bnTarget > params.powLimit)
        return false;

    // Check proof of work matches claimed amount
    if (UintToArith256(hash) > UintToArith256(bnTarget))
        return false;

    return true;
}

bool CheckDualAlgoProofOfWork(const CBlockHeader& block, const Consensus::Params& params)
{
    const uint256 hash = block.GetHash();

    if (IsKawPoWHeight(block.nHeight)) {
        return CheckProofOfWorkKawPoW(hash, block.nBits, params);
    } else if (IsRandomXHeight(block.nHeight)) {
        return CheckProofOfWorkRandomX(hash, block.nBits, params);
    } else {
        return false;  // Invalid block height
    }
}

std::string GetAlgoName(int nHeight)
{
    if (IsKawPoWHeight(nHeight)) {
        return "KawPoW";
    } else if (IsRandomXHeight(nHeight)) {
        return "RandomX";
    } else {
        return "Unknown";
    }
}

}  // namespace DualAlgo
