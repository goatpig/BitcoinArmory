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

#include <cstring>

#include "StoredBlockObj.h"
#include <Utils/BtcUtils.h>
#include <Utils/Cryptography.h>
#include <Utils/varint.h>
#include <Utils/DBUtils.h>
#include <Utils/ArmoryErrors.h>
#include <Utils/ArmoryConfig.h>
#include <TxClasses.h>
#include "txio.h"

using namespace Armory;

namespace {
   void pprintTx(uint32_t indent, const Tx& tx, Types::TxId id)
   {
      //TODO: copy over the code from BlockUtilsBare.PPrintTestChain
      throw std::runtime_error("[pprintTx] implement me");
   }
}

/////////////////////////////////////////////////////////////////////////////
// SDBI
StoredDBInfo::StoredDBInfo() :
   metaHash{BtcUtils::EmptyHash}
{}

bool StoredDBInfo::isInitialized() const
{
   return !magicBytes.empty();
}

BinaryData StoredDBInfo::getDBKey(uint16_t id)
{
   BinaryWriter bw(4);
   bw.put_uint32_t(0xFFFF0000 | id, BE);
   return bw.getData();
}

////////
void StoredDBInfo::unserializeDBValue(BinaryRefReader& brr)
{
   if (brr.getSizeRemaining() != 82) {
      magicBytes.resize(0);
      return;
   }
   armoryVer = brr.get_uint32_t();
   if (armoryVer != (uint32_t)ARMORY_DB_VERSION) {
      std::string error{"DB version mismatch. Use another dbdir or empty the current one!"};
      LOGERR << error;
      throw DbErrorMsg(error);
   }
   armoryType = (ARMORY_DB_TYPE)brr.get_uint16_t();
   brr.get_BinaryData(magicBytes, 4);

   auto topHashRef = brr.get_BinaryDataRef(32);
   std::memcpy(topScannedBlkHash.data, topHashRef.getPtr(), 32);
   auto metaRef = brr.get_BinaryDataRef(32);
   std::memcpy(metaHash.data, metaRef.getPtr(), 32);
   metaInt = brr.get_uint64_t();
}

void StoredDBInfo::serializeDBValue(BinaryWriter& bw) const
{
   bw.put_uint32_t((uint32_t)armoryVer);
   bw.put_uint16_t((uint16_t)armoryType);
   bw.put_BinaryData(magicBytes);
   bw.put_BinaryDataRef(topScannedBlkHash.getRef());
   bw.put_BinaryDataRef(metaHash.getRef());
   bw.put_uint64_t(metaInt);
}

void StoredDBInfo::unserializeDBValue(const BinaryData& bd)
{
   BinaryRefReader brr(bd);
   unserializeDBValue(brr);
}

void StoredDBInfo::unserializeDBValue(BinaryDataRef bdr)
{
   BinaryRefReader brr(bdr);
   unserializeDBValue(brr);
}

/////////////////////////////////////////////////////////////////////////////
// StoredHeader
StoredHeader::StoredHeader()
{}

bool StoredHeader::isValid() const
{
   return rawHeader_.getSize() == HEADER_SIZE && merkleValid;
}

bool StoredHeader::hasFullBlock() const
{
   return numTx_ != 0 && txs_.size() == numTx_;
}

////////
const Hash32& StoredHeader::getThisHash() const
{
   return thisHash_;
}

const Tx& StoredHeader::getTx(Types::TxId txId) const
{
   if (!hasFullBlock() || txId >= txs_.size()) {
      throw std::runtime_error(std::format("no tx for index {}", txId));
   }
   return txs_[txId];
}

const BinaryData& StoredHeader::getSerializedTx(Types::TxId txId) const
{
   const auto& tx = getTx(txId);
   return tx.serialize();
}

////////
void StoredHeader::unserializeHeader(BinaryRefReader brr,
   bool withPrefix)
{
   if (!rawHeader_.empty()) {
      throw std::runtime_error("StoredHeader already initialized");
   }

   if (withPrefix) {
      BinaryData magic  = brr.get_BinaryData(4);
      uint32_t   nBytes = brr.get_uint32_t();
      if (brr.getSizeRemaining() < nBytes) {
         LOGERR << "Not enough bytes remaining in BRR to read block";
         return;
      }
   }

   try {
      rawHeader_ = brr.get_BinaryDataRef(HEADER_SIZE);
      Cryptography::Hash::getHash256(rawHeader_, (uint8_t*)&thisHash_.data);

      numTx_ = brr.get_var_int();
      if (numTx_ > 0x3FFF) {
         throw std::runtime_error(std::format("numTx > 16383"));
      }
      for (size_t i = 0; i < numTx_; i++) {
         auto txSize = BtcUtils::TxCalcLength(
            brr.getCurrPtr(), brr.getSizeRemaining(),
            nullptr, nullptr, nullptr);
         brr.advance(txSize);
      }
      numBytes = brr.getPosition() - (withPrefix ? 8 : 0);
   } catch (const std::exception& e) {
      LOGERR << "failed to parse block with error: " << e.what();
      merkleValid = false;
      numTx_ = UINT32_MAX;
      rawHeader_.clear();
   }
}

void StoredHeader::unserializeFullBlock(BinaryRefReader brr,
   bool withPrefix)
{
   if (!rawHeader_.empty()) {
      throw std::runtime_error("StoredHeader already initialized");
   }

   if (withPrefix) {
      BinaryData magic  = brr.get_BinaryData(4);
      uint32_t   nBytes = brr.get_uint32_t();

      if (brr.getSizeRemaining() < nBytes) {
         LOGERR << "Not enough bytes remaining in BRR to read block";
         return;
      }
   }

   rawHeader_ = brr.get_BinaryData(HEADER_SIZE);
   Cryptography::Hash::getHash256(rawHeader_, (uint8_t*)&thisHash_.data);

   std::vector<Types::TxHash> allTxHashes;
   try {
      numTx_ = brr.get_var_int();
      if (numTx_ > 0x3FFF) {
         throw std::runtime_error(std::format("numTx > 16383"));
      }
      allTxHashes.reserve(numTx_);
      txs_.reserve(numTx_);
      for (uint32_t tx = 0; tx < numTx_; tx++) {
         //deser the tx
         Tx thisTx(brr);

         //save the hash for merkle computation
         allTxHashes.emplace_back(thisTx.getThisHash());

         //add tx to the vector
         txs_.emplace_back(std::move(thisTx));
      }
      numBytes = brr.getPosition() - (withPrefix ? 8 : 0);
   } catch (const std::exception& e) {
      LOGERR << "failed to parse block with error: " << e.what();
      merkleValid = false;
      numTx_ = UINT32_MAX;
      rawHeader_.clear();
      txs_.clear();
      return;
   }

   if (numTx_ == 0 || numTx_ != txs_.size()) {
      LOGERR << "Mismatch between numtx and allTxHashes.size() or 0 tx in block";
      merkleValid = false;
      return;
   }

   //compute the merkle root and compare to the header's
   BinaryDataRef merkleRoot = rawHeader_.getSliceRef(36, 32);
   BinaryData computedMerkleRoot = BtcUtils::calculateMerkleRoot(allTxHashes);
   if (computedMerkleRoot != merkleRoot) {
      merkleValid = false;
      LOGERR << "Merkle root mismatch! Raw block data is corrupt!";
   }
}

////////
void StoredHeader::pprintOneLine(uint32_t indent) const
{
   for (uint32_t i = 0; i < indent; i++) {
      std::cout << " ";
   }
   std::cout << "HEADER: " << thisHash_.toHexStr()
      << "     #Tx: " << numTx_
      << std::endl;
}

void StoredHeader::pprintFullBlock(uint32_t indent) const
{
   pprintOneLine(indent);
   if (numTx_ > 10000) {
      std::cout << "      <No tx to print>" << std::endl;
      return;
   }

   for (Types::TxId i = 0; i < txs_.size(); i++) {
      pprintTx(indent + 3, txs_[i], i);
   }
}

////////
uint32_t StoredHeader::getNumTx() const
{
   return numTx_;
}
