////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2017-2025, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#pragma once

#include "btc/bip32.h"
#include "Utils/SecureBinaryData.h"

namespace Armory
{
   namespace BIP32
   {
      class Node
      {
      private:
         SecureBinaryData chaincode_;
         SecureBinaryData privkey_;
         SecureBinaryData pubkey_;

         uint32_t depth_ = 0;
         uint32_t parentFingerprint_ = 0;
         uint32_t child_num_ = 0;

      private:
         SecureBinaryData encodeBase58(void) const;
         void decodeBase58(const char*);
         void init(void);

         btc_hdnode toHdnode(void) const;
         void setupFromHdNode(btc_hdnode&);

      public:
         Node(void)
         {}

         //init
         void initFromSeed(const SecureBinaryData&);
         void initFromBase58(BinaryDataRef);
         void initFromPrivateKey(
            uint8_t depth, unsigned leaf_id, unsigned fingerprint,
            const SecureBinaryData& privKey, const SecureBinaryData& chaincode);
         void initFromPublicKey(
            uint8_t depth, unsigned leaf_id, unsigned fingerprint,
            const SecureBinaryData& pubKey, const SecureBinaryData& chaincode);

         //gets
         SecureBinaryData getBase58(void) const;
         uint8_t getDepth(void) const;
         uint32_t getParentFingerprint(void) const;
         uint32_t getThisFingerprint(void) const;
         unsigned getLeafID(void) const;
         Node getPublicCopy(void) const;

         const SecureBinaryData& getChaincode(void) const;
         const SecureBinaryData& getPrivateKey(void) const;
         const SecureBinaryData& getPublicKey(void) const;

         bool isPublic(void) const;

         //moves
         SecureBinaryData&& moveChaincode(void);
         SecureBinaryData&& movePrivateKey(void);
         SecureBinaryData&& movePublicKey(void);

         //derivation
         void derivePrivate(unsigned);
         void derivePublic(unsigned);

         //static
         static void wipeHdNode(btc_hdnode&);
         static btc_hdnode getHDNodeFromPrivateKey(
            uint8_t depth, unsigned leaf_id, unsigned fingerprint,
            const SecureBinaryData& privKey, const SecureBinaryData& chaincode);
      };
   } //namespace BIP32
} //namespace Armory
