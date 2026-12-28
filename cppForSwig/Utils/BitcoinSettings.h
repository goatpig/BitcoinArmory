////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2018-2026, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

/*defines Bitcoin network mode config, has nothing to do with socketing*/

#pragma once

#include <string>
#include <map>

#include "BinaryData.h"

#define TESTNET_MAGIC_BYTES "0b110907"
#define TESTNET_GENESIS_HEADER \
   "01000000" \
   "0000000000000000000000000000000000000000000000000000000000000000" \
   "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" \
   "dae5494d" "ffff001d" "1aa4ae18"

#define TESTNET4_MAGIC_BYTES "1c163f28"
#define TESTNET4_GENESIS_HEADER \
   "01000000" \
   "0000000000000000000000000000000000000000000000000000000000000000" \
   "4e7b2b9128fe0291db0693af2ae418b767e657cd407e80cb1434221eaea7a07a" \
   "046f3566" "ffff001d" "bb0c7817"

//the default signet, a custom one (-signetchallenge) has its own magic bytes
#define SIGNET_MAGIC_BYTES "0a03cf40"
#define SIGNET_GENESIS_HEADER \
   "01000000" \
   "0000000000000000000000000000000000000000000000000000000000000000" \
   "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" \
   "008f4d5f" "ae77031e" "8ad22203"

#define REGTEST_MAGIC_BYTES "fabfb5da"
#define REGTEST_GENESIS_HEADER \
   "01000000" \
   "0000000000000000000000000000000000000000000000000000000000000000" \
   "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" \
   "dae5494d" "ffff7f20" "02000000"

#define MAINNET_MAGIC_BYTES "f9beb4d9"
#define MAINNET_GENESIS_HEADER \
   "01000000" \
   "0000000000000000000000000000000000000000000000000000000000000000" \
   "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" \
   "29ab5f49" "ffff001d" "1dac2b7c"

#define SEGWIT_ADDRESS_MAINNET_HEADER "bc"
#define SEGWIT_ADDRESS_TESTNET_HEADER "tb"

struct btc_chainparams_;

namespace Armory
{
   enum class ScriptPrefix : uint8_t
   {
      HASH160 = 0x00,
      P2SH = 0x05,
      HASH160_TESTNET = 0x6f,
      PRIVKEY = 0x80,
      P2WPKH = 0x90,
      P2WSH = 0x95,
      P2SH_TESTNET = 0xc4,
      PRIVKEY_TESTNET = 0xef,
      MULTISIG = 0xfe,
      NONSTD = 0xff,
      OPRETURN = 0x6a
   };

   namespace Config
   {
      typedef enum
      {
         NETWORK_MODE_NA = 0,
         NETWORK_MODE_MAINNET,
         NETWORK_MODE_TESTNET,
         NETWORK_MODE_REGTEST,
         NETWORK_MODE_TESTNET4,
         NETWORK_MODE_SIGNET,
      } NETWORK_MODE;

      class BitcoinSettings
      {
      private:
         static BinaryData genesisHeader_;
         static BinaryData magicBytes_;

         static uint8_t pubkeyHashPrefix_;
         static uint8_t scriptHashPrefix_;
         static uint8_t privKeyPrefix_;

         static NETWORK_MODE mode_;
         static const btc_chainparams_* chainParams_;
         static std::string bech32Prefix_;
         static uint32_t BIP32_CoinType_;

         static std::string networkFlag_;
         static std::string networkSubdir_;

      private:
         static void selectNetwork(NETWORK_MODE);

      public:
         static void processArgs(const std::map<std::string, std::string>&);

         static uint8_t getPubkeyHashPrefix(void);
         static uint8_t getScriptHashPrefix(void);
         static uint8_t getPrivKeyPrefix(void);

         static const BinaryData& getGenesisHeader(void);
         static const BinaryData& getMagicBytes(void);
         static BinaryData getMainnetMagicBytes(void);

         static NETWORK_MODE getMode(void);
         static bool isInitialized(void);
         static const btc_chainparams_* getChainParams(void);
         static uint32_t getCoinType(void);

         //the network's command line flag, without the dashes, and its
         //subfolder in the datadir. Both are the same in Armory and Bitcoin
         //Core, and empty on mainnet
         static const std::string& getNetworkFlag(void);
         static const std::string& getNetworkSubdir(void);
      };
   } //namespace Config
} //namespace ArmoryConfig
