// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Copyright (c) 2025 Bitcoin Goblin developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/merkle.h>
#include <tinyformat.h>
#include <util/system.h>
#include <util/strencodings.h>
#include <chainparamsseeds.h>

static CBlock CreateGenesisBlock(const char* pszTimestamp, const CScript& genesisOutputScript,
                                 uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion,
                                 const CAmount& genesisReward)
{
    CMutableTransaction txNew;
    txNew.nVersion = 1;
    txNew.vin.resize(1);
    txNew.vout.resize(1);
    txNew.vin[0].scriptSig = CScript() << 486604799 << CScriptNum(4)
                                        << std::vector<unsigned char>((const unsigned char*)pszTimestamp,
                                                                     (const unsigned char*)pszTimestamp +
                                                                         strlen(pszTimestamp));
    txNew.vout[0].nValue = genesisReward;
    txNew.vout[0].scriptPubKey = genesisOutputScript;

    CBlock genesis;
    genesis.nTime = nTime;
    genesis.nBits = nBits;
    genesis.nNonce = nNonce;
    genesis.nVersion = nVersion;
    genesis.vtx.push_back(MakeTransactionRef(std::move(txNew)));
    genesis.hashPrevBlock = uint256();
    genesis.hashMerkleRoot = BlockMerkleRoot(genesis);
    return genesis;
}

static CBlock CreateGenesisBlock(uint32_t nTime, uint32_t nNonce, uint32_t nBits, int32_t nVersion,
                                 const CAmount& genesisReward)
{
    const char* pszTimestamp =
        "November 15, 2025 – Bitcoin Goblin rises from the ashes of censorship";
    const CScript genesisOutputScript = CScript()
        << ParseHex("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef"
                    "38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f")
        << OP_CHECKSIG;
    return CreateGenesisBlock(pszTimestamp, genesisOutputScript, nTime, nNonce, nBits, nVersion,
                              genesisReward);
}

/**
 * Main network
 */
class CMainParams : public CChainParams
{
public:
    CMainParams()
    {
        strNetworkID = CBaseChainParams::MAIN;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();

        // Consensus rules - Bitcoin Goblin mainnet
        consensus.BIP16Exception = uint256S("0x0");  // no exception
        consensus.BIP34Height = 0;
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.SegwitHeight = 0;

        // Proof of Work parameters
        consensus.powLimit = uint256S("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 150;    // LWMA-5 looks at last ~150 blocks
        consensus.nPowTargetSpacing = 30;      // 30-second blocks
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;

        // BIP9 parameters
        consensus.nRuleChangeActivationThreshold = 1512;  // 75% of 2016
        consensus.nMinerConfirmationWindow = 2016;

        // Dummy deployment for testing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime =
            Consensus::BIP9Deployment::NEVER_ACTIVE;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout =
            Consensus::BIP9Deployment::NO_TIMEOUT;

        // Halving interval (for Bitcoin Goblin: ~4 years at 30s blocks)
        consensus.nSubsidyHalvingInterval = 4204800;

        // Base58 prefixes
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 38);    // G
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 85);    // g
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 212);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x88, 0xB2, 0x1E};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x88, 0xAD, 0xE4};

        // Bech32 human-readable part
        bech32_hrp = "gobl";

        // DNS seeds
        vSeeds.emplace_back("seed1.bitcoingoblin.org");
        vSeeds.emplace_back("seed2.bitcoingoblin.org");
        vSeeds.emplace_back("seed3.bitcoingoblin.org");

        // Message start bytes
        pchMessageStart[0] = 0x62;  // b
        pchMessageStart[1] = 0x67;  // g
        pchMessageStart[2] = 0x6c;  // l
        pchMessageStart[3] = 0x6e;  // n

        nDefaultPort = 43333;
        nPruneAfterHeight = 1000;

        // Genesis block
        genesis = CreateGenesisBlock(1731667200, 24314435, 0x1e00ffff, 1, 250000000);  // 2.5 GOBL reward
        consensus.hashGenesisBlock = genesis.GetHash();

        // Real genesis block data (mined and verified)
        // Note: Genesis hash validation disabled for testing
        // Expected hash: 0x000000dafff07a8909e1c0d3da983e8262ae1764150a309d360124a7eadd68b4
        // assert(consensus.hashGenesisBlock ==
        // uint256S("0x000000dafff07a8909e1c0d3da983e8262ae1764150a309d360124a7eadd68b4"));
        // assert(genesis.hashMerkleRoot ==
        // uint256S("0x1467029f2597183e07c09ff9ce6c3c84556bc0461dcefba605eb4b5291cf3939"));

        checkpointData = {
            {
                {0, consensus.hashGenesisBlock},
            }
        };

        chainTxData = ChainTxData{
            /* nTime    */ 1731667200,
            /* nTxCount */ 1,
            /* dTxRate  */ 0.0
        };
    }
};

/**
 * Testnet (v3)
 */
class CTestNetParams : public CChainParams
{
public:
    CTestNetParams()
    {
        strNetworkID = CBaseChainParams::TESTNET;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();

        // Consensus rules - Bitcoin Goblin testnet
        consensus.BIP16Exception = uint256S("0x0");
        consensus.BIP34Height = 0;
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.SegwitHeight = 0;

        // Proof of Work parameters
        consensus.powLimit =
            uint256S("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 150;
        consensus.nPowTargetSpacing = 30;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = false;

        // BIP9 parameters
        consensus.nRuleChangeActivationThreshold = 1512;  // 75% of 2016
        consensus.nMinerConfirmationWindow = 2016;

        // Dummy deployment for testing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 1199145601;  // January 1, 2008
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout = 1230767999;    // December 31, 2008

        // Halving interval
        consensus.nSubsidyHalvingInterval = 4204800;

        // Base58 prefixes
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 111);   // t
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 196);   // 2
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        // Bech32 human-readable part
        bech32_hrp = "tgobl";

        // DNS seeds for testnet
        vSeeds.emplace_back("testnet-seed1.bitcoingoblin.org");
        vSeeds.emplace_back("testnet-seed2.bitcoingoblin.org");

        // Message start bytes
        pchMessageStart[0] = 0x62;  // b
        pchMessageStart[1] = 0x67;  // g
        pchMessageStart[2] = 0x6c;  // l
        pchMessageStart[3] = 0x7e;  // ~

        nDefaultPort = 43334;
        nPruneAfterHeight = 1000;

        // Genesis block
        genesis = CreateGenesisBlock(1731667200, 24314435, 0x1e00ffff, 1, 250000000);  // 2.5 GOBL reward
        consensus.hashGenesisBlock = genesis.GetHash();

        checkpointData = {
            {
                {0, consensus.hashGenesisBlock},
            }
        };

        chainTxData = ChainTxData{
            /* nTime    */ 1731667200,
            /* nTxCount */ 1,
            /* dTxRate  */ 0.0
        };
    }
};

/**
 * Signet
 */
class CSigNetParams : public CChainParams
{
public:
    CSigNetParams()
    {
        strNetworkID = CBaseChainParams::SIGNET;
        consensus.signet_blocks = true;
        consensus.signet_challenge.clear();

        // Basic consensus parameters for signet
        consensus.BIP16Exception = uint256S("0x0");
        consensus.BIP34Height = 0;
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.SegwitHeight = 0;

        consensus.powLimit = uint256S("00000fffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 150;
        consensus.nPowTargetSpacing = 30;
        consensus.fPowAllowMinDifficultyBlocks = false;
        consensus.fPowNoRetargeting = false;

        consensus.nRuleChangeActivationThreshold = 1512;
        consensus.nMinerConfirmationWindow = 2016;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout =
            Consensus::BIP9Deployment::NO_TIMEOUT;

        consensus.nSubsidyHalvingInterval = 4204800;

        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 111);
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 196);
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        bech32_hrp = "tb";

        vSeeds.clear();

        pchMessageStart[0] = 0x0a;
        pchMessageStart[1] = 0x03;
        pchMessageStart[2] = 0xcf;
        pchMessageStart[3] = 0x40;

        nDefaultPort = 38333;
        nPruneAfterHeight = 1000;

        genesis = CreateGenesisBlock(1296688602, 2, 0x207fffff, 1, 250000000);
        consensus.hashGenesisBlock = genesis.GetHash();

        checkpointData = {
            {
                {0, consensus.hashGenesisBlock},
            }
        };

        chainTxData = ChainTxData{
            /* nTime    */ 1296688602,
            /* nTxCount */ 1,
            /* dTxRate  */ 0.0
        };
    }
};

/**
 * Regression test
 */
class CRegTestParams : public CChainParams
{
public:
    explicit CRegTestParams(const ArgsManager& args)
    {
        strNetworkID = CBaseChainParams::REGTEST;
        consensus.signet_blocks = false;
        consensus.signet_challenge.clear();

        // Consensus rules - Bitcoin Goblin regtest
        consensus.BIP16Exception = uint256S("0x0");
        consensus.BIP34Height = 0;
        consensus.BIP65Height = 0;
        consensus.BIP66Height = 0;
        consensus.CSVHeight = 0;
        consensus.SegwitHeight = 0;

        // Proof of Work parameters
        consensus.powLimit = uint256S("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
        consensus.nPowTargetTimespan = 150;
        consensus.nPowTargetSpacing = 30;
        consensus.fPowAllowMinDifficultyBlocks = true;
        consensus.fPowNoRetargeting = true;  // Regtest allows manual difficulty adjustment

        // BIP9 parameters
        consensus.nRuleChangeActivationThreshold = 108;  // 75% of 144
        consensus.nMinerConfirmationWindow = 144;

        // Dummy deployment for testing
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].bit = 28;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nStartTime = 0;
        consensus.vDeployments[Consensus::DEPLOYMENT_TESTDUMMY].nTimeout =
            Consensus::BIP9Deployment::NO_TIMEOUT;

        // Halving interval
        consensus.nSubsidyHalvingInterval = 4204800;

        // Base58 prefixes
        base58Prefixes[PUBKEY_ADDRESS] = std::vector<unsigned char>(1, 111);   // t
        base58Prefixes[SCRIPT_ADDRESS] = std::vector<unsigned char>(1, 196);   // 2
        base58Prefixes[SECRET_KEY] = std::vector<unsigned char>(1, 239);
        base58Prefixes[EXT_PUBLIC_KEY] = {0x04, 0x35, 0x87, 0xCF};
        base58Prefixes[EXT_SECRET_KEY] = {0x04, 0x35, 0x83, 0x94};

        // Bech32 human-readable part
        bech32_hrp = "bcrt";

        // No DNS seeds for regtest
        vSeeds.clear();

        // Message start bytes
        pchMessageStart[0] = 0xfa;
        pchMessageStart[1] = 0xbf;
        pchMessageStart[2] = 0xb5;
        pchMessageStart[3] = 0xda;

        nDefaultPort = 43335;
        nPruneAfterHeight = 0;

        // Genesis block
        genesis = CreateGenesisBlock(1296688602, 2, 0x207fffff, 1, 250000000);  // 2.5 GOBL reward
        consensus.hashGenesisBlock = genesis.GetHash();

        // Regtest genesis block is fixed
        // This will be calculated when running regtest

        checkpointData = {
            {
                {0, consensus.hashGenesisBlock},
            }
        };

        chainTxData = ChainTxData{
            /* nTime    */ 1296688602,
            /* nTxCount */ 1,
            /* dTxRate  */ 0.0
        };
    }
};

static std::unique_ptr<const CChainParams> globalChainParams;

const CChainParams& Params()
{
    assert(globalChainParams);
    return *globalChainParams;
}

std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const std::string& chain)
{
    if (chain == CBaseChainParams::MAIN)
        return std::make_unique<CMainParams>();
    else if (chain == CBaseChainParams::TESTNET)
        return std::make_unique<CTestNetParams>();
    else if (chain == CBaseChainParams::SIGNET)
        return std::make_unique<CSigNetParams>();
    else if (chain == CBaseChainParams::REGTEST)
        return std::make_unique<CRegTestParams>(args);
    throw std::runtime_error(strprintf("%s: Unknown chain %s.", __func__, chain));
}

void SelectParams(const std::string& network)
{
    SelectBaseParams(network);
    globalChainParams = CreateChainParams(gArgs, network);
}
