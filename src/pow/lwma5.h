// Copyright (c) 2024-2025 Bitcoin Goblin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_LWMA5_H
#define BITCOIN_POW_LWMA5_H

#include <consensus/params.h>
#include <primitives/block.h>
#include <uint256.h>

/**
 * LWMA-5 Difficulty Retarget Algorithm
 *
 * Linearly Weighted Moving Average with 5 blocks at the end having highest weight.
 * Used by Bitcoin Goblin for stable difficulty adjustments.
 *
 * Algorithm:
 * - Looks at last 150 blocks
 * - Weights the most recent 5 blocks heavily
 * - Target time: 30 seconds per block
 * - Adjustment period: 150 blocks (~75 minutes at 30s blocks)
 */

namespace LWMA {

/**
 * Calculate the next difficulty target using LWMA-5 algorithm
 * @param pindexPrev Previous block index
 * @param pblock Current block being validated
 * @param params Consensus parameters
 * @return New difficulty target or -1 on error
 */
uint32_t CalculateNextWorkRequired(const CBlockIndex* pindexPrev, const CBlockHeader* pblock,
                                    const Consensus::Params& params);

/**
 * Get LWMA difficulty for display/logging
 * @param pindex Block index
 * @param params Consensus parameters
 * @return Difficulty as a decimal number
 */
double GetDifficulty(const CBlockIndex* pindex, const Consensus::Params& params);

}  // namespace LWMA

#endif  // BITCOIN_POW_LWMA5_H
