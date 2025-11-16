// Copyright (c) 2024-2025 Bitcoin Goblin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pow/lwma5.h>
#include <chain.h>
#include <primitives/block.h>
#include <util/strencodings.h>
#include <math.h>

namespace LWMA {

uint32_t CalculateNextWorkRequired(const CBlockIndex* pindexPrev, const CBlockHeader* pblock,
                                    const Consensus::Params& params)
{
    // Bitcoin Goblin uses LWMA-5 with 150-block window
    // Target: 30 seconds per block
    // Adjustment period: every 150 blocks (~75 minutes)

    if (pindexPrev == nullptr)
        return pblock->nBits;

    // Genesis block
    if (pindexPrev->nHeight == 0)
        return pblock->nBits;

    // Regtest can have special handling
    if (params.fPowNoRetargeting)
        return pindexPrev->nBits;

    const int WINDOW_SIZE = 150;
    const int LWMA_WEIGHT = 5;
    const int DESIRED_TIMESPAN = WINDOW_SIZE * params.nPowTargetSpacing;  // 150 * 30 = 4500 seconds

    // Get the 150 blocks before current
    arith_uint256 bnAvg{0};
    int nLwmaWeight = 0;
    int blockcount = 0;

    const CBlockIndex* pindex = pindexPrev;
    for (int i = 0; i < WINDOW_SIZE && pindex != nullptr; i++) {
        // Assign weight (5 most recent blocks get higher weight)
        int weight = std::max(1, LWMA_WEIGHT - (i / (WINDOW_SIZE / 5)));

        // Accumulate weighted average
        arith_uint256 bnDiff;
        bnDiff.SetCompact(pindex->nBits);
        bnAvg += (bnDiff * weight);

        nLwmaWeight += weight;
        blockcount++;

        pindex = pindex->pprev;
    }

    if (blockcount < WINDOW_SIZE / 2)
        return pindexPrev->nBits;  // Not enough blocks, don't adjust

    // Calculate average difficulty
    arith_uint256 bnAvgFinal = bnAvg / nLwmaWeight;

    // Get time span
    int64_t nActualTimespan = pindexPrev->GetBlockTime() - pindex->GetBlockTime();

    // Enforce minimum timespan (avoid wild swings)
    // Min adjustment: 50% (timespan can be at minimum half of desired)
    // Max adjustment: 200% (timespan can be at maximum 2x desired)
    if (nActualTimespan < DESIRED_TIMESPAN / 2)
        nActualTimespan = DESIRED_TIMESPAN / 2;
    if (nActualTimespan > DESIRED_TIMESPAN * 2)
        nActualTimespan = DESIRED_TIMESPAN * 2;

    // Calculate new target
    // New_Target = Avg_Target * (Actual_Timespan / Desired_Timespan)
    arith_uint256 bnNew = bnAvgFinal;
    bnNew *= nActualTimespan;
    bnNew /= DESIRED_TIMESPAN;

    // Check limits
    if (bnNew > params.powLimit)
        bnNew = params.powLimit;

    // Return as compact bits
    return bnNew.GetCompact();
}

double GetDifficulty(const CBlockIndex* pindex, const Consensus::Params& params)
{
    if (pindex == nullptr)
        return 1.0;

    arith_uint256 bnTarget;
    bool fNegative;
    bool fOverflow;
    bnTarget.SetCompact(pindex->nBits, &fNegative, &fOverflow);

    if (fNegative || fOverflow || bnTarget == 0)
        return 0.0;

    arith_uint256 bnMaxTarget;
    bnMaxTarget.SetCompact(params.powLimit, &fNegative, &fOverflow);

    if (fNegative || fOverflow || bnMaxTarget == 0)
        return 0.0;

    // Difficulty = MaxTarget / CurrentTarget
    arith_uint256 bnDifficulty = bnMaxTarget / bnTarget;

    // Convert to double for display (with precision loss but suitable for most purposes)
    return (double)(bnDifficulty.GetCompact()) / (double)(params.powLimit);
}

}  // namespace LWMA
