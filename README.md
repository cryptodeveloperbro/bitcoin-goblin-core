Bitcoin Goblin Core integration/staging tree
==============================================

https://bitcoingoblin.org

What is Bitcoin Goblin?
-----------------------

Bitcoin Goblin is a privacy-focused cryptocurrency designed to enable secure, decentralized mining
and transaction privacy for everyone.

**Core Features:**
- 30-second block targets for fast confirmations
- Dual-algorithm mining (KawPoW GPU + RandomX CPU) for ASIC resistance
- On-chain encrypted messaging via OP_RETURN
- Stealth addresses for enhanced privacy
- CoinJoin protocol support for transaction mixing
- Proof-of-Send lottery mechanism
- LWMA-5 difficulty adjustment for fast retargeting
- P2Pool integration for decentralized mining pools

For more information and updates, visit https://bitcoingoblin.org

License
-------

Bitcoin Goblin Core is released under the terms of the MIT license. See [COPYING](COPYING) for more
information or see https://opensource.org/licenses/MIT.

Development Process
-------------------

The `main` branch is regularly built and tested, but is not guaranteed to be
completely stable. [Releases](https://github.com/bitcoin-goblin/bitcoin-goblin-core/releases) are
created to indicate new official, stable release versions of Bitcoin Goblin Core.

Developers work on their own forks and submit pull requests in order to merge
changes with `main`. Bitcoin Goblin welcomes community contributions. Anyone is allowed to contribute
and useful pull requests will be reviewed and accepted based on code quality and project alignment.

For discussions about features, architectural decisions, or controversial changes, please use
GitHub issues or discussions before working on a patch set.

Testing
-------

Bitcoin Goblin includes comprehensive test suites and relies on Bitcoin Core for many baseline
testcases. The codebase is based on well-tested Bitcoin Core versions. Contributions to improve
test coverage are welcome.

Translations
------------

Changes to translations as well as new translations can be submitted to as pull
requests to this repo or to upstream Bitcoin Core.
