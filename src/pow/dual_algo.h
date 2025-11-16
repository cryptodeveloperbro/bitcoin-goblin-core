// Copyright (c) 2025 Bitcoin Goblin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POW_DUAL_ALGO_H
#define BITCOIN_POW_DUAL_ALGO_H

#include <consensus/params.h>
#include <primitives/block.h>
#include <uint256.h>

/**
 * Bitcoin Goblin Dual-Algorithm Proof of Work
 * - Even block heights: KawPoW (GPU mining algorithm)
 * - Odd block heights: RandomX (CPU mining algorithm)
 */

namespace DualAlgo {

/**
 * Check if a block height uses KawPoW algorithm
 */
bool IsKawPoWHeight(int nHeight);

/**
 * Check if a block height uses RandomX algorithm
 */
bool IsRandomXHeight(int nHeight);

/**
 * Validate proof-of-work for KawPoW (GPU mining)
 * @param hash Block header hash
 * @param nBits Difficulty target
 * @param params Consensus parameters
 * @return true if valid
 */
bool CheckProofOfWorkKawPoW(const uint256& hash, uint32_t nBits, const Consensus::Params& params);

/**
 * Validate proof-of-work for RandomX (CPU mining)
 * @param hash Block header hash
 * @param nBits Difficulty target
 * @param params Consensus parameters
 * @return true if valid
 */
bool CheckProofOfWorkRandomX(const uint256& hash, uint32_t nBits, const Consensus::Params& params);

/**
 * Check dual-algorithm proof of work based on block height
 * Automatically selects the appropriate algorithm
 * @param block Block to validate
 * @param params Consensus parameters
 * @return true if valid
 */
bool CheckDualAlgoProofOfWork(const CBlockHeader& block, const Consensus::Params& params);

/**
 * Get the PoW algorithm name for a given height
 */
std::string GetAlgoName(int nHeight);

}  // namespace DualAlgo

#endif  // BITCOIN_POW_DUAL_ALGO_H
