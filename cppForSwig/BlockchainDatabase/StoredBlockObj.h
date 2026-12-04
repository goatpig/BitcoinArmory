////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2011-2015, Armory Technologies, Inc.                        //
//  Distributed under the GNU Affero General Public License (AGPL v3)         //
//  See LICENSE-ATI or http://www.gnu.org/licenses/agpl.html                  //
//                                                                            //
//                                                                            //
//  Copyright (C) 2016-2026, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#pragma once

#include <vector>
#include <map>
#include <functional>

#include <Utils/BinaryData.h>
#include "BlockObj.h"
#include "TxClasses.h"
#include "bdmenums.h"

#define ARMORY_DB_VERSION   0x9702

enum class DB_SELECT : int
{
   HEADERS,
   SCRADDR,
   TXOUTS,
   TXINS,
   TXHINTS,
   TXFILTERS,
   KNOWNHASHES,
   ZERO_CONF,
};

enum class SPENTNESS : int
{
   UNSPENT = 1,
   SPENT,
   SPENTUNK,
};

namespace Armory
{
   class BlockHeader;
}

////////////////////////////////////////////////////////////////////////////////
struct StoredDBInfo
{
   StoredDBInfo(void);

   bool isInitialized(void) const;
   static BinaryData getDBKey(uint16_t = 0);

   void unserializeDBValue(BinaryRefReader&);
   void serializeDBValue(BinaryWriter&) const;
   void unserializeDBValue(const BinaryData&);
   void unserializeDBValue(BinaryDataRef);

public:
   Armory::Hash32 metaHash; //32 bytes
   Armory::Hash32 topScannedBlkHash; //32 bytes
   uint64_t metaInt = UINT64_MAX;
   uint32_t armoryVer = ARMORY_DB_VERSION;
   BinaryData magicBytes;
   ARMORY_DB_TYPE armoryType = ARMORY_DB_TYPE::Bare; //default db mode
};

////////////////////////////////////////////////////////////////////////////////
struct TxOutData
{
   const Armory::Types::Amount amount;
   const Armory::Types::BlockId blockID;
   const Armory::Types::TxId txId;
   const Armory::Types::TxIOId txOutId;
};

////////////////////////////////////////////////////////////////////////////////
struct StoredHeader
{
   bool isInitialized(void) const;
   Armory::BlockHeader getBlockHeaderCopy(void) const;
   BinaryData getSerializedBlockHeader(void) const;
   void createFromBlockHeader(const Armory::BlockHeader&);
   uint32_t getNumTx(void);
   bool haveFullBlock(void) const;

   void setHeaderData(const BinaryData&);
   void serializeDBValue(BinaryWriter&) const;

   void pprintOneLine(uint32_t = 3) const;
   void pprintFullBlock(uint32_t = 3) const;

   //TODO: rename these, they both deser transactions, but fullblock checks the merkle root
   void unserializeSimple(BinaryRefReader);
   void unserializeFullBlock(BinaryDataRef, bool = false);
   void unserializeFullBlock(BinaryRefReader, bool = false);

   const Tx& getTx(Armory::Types::TxId) const;
   const BinaryData& getSerializedTx(Armory::Types::TxId) const;

public:
   BinaryData dataCopy;
   BinaryData thisHash;
   std::vector<Tx> txs;

   size_t                  offset = SIZE_MAX;
   size_t                  numBytes = UINT32_MAX;
   uint32_t                numTx = UINT32_MAX;
   Armory::Types::BlockId  uniqueID = Armory::Types::INVALID_BLOCK_ID;
   uint32_t                unserArmVer;
   uint16_t                fileID;
   bool                    merkleValid = true;
};
