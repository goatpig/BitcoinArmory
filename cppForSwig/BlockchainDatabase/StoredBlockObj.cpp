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
      std::cout << std::format("{:{}}* Tx {}: {}...", "", indent,
         id, tx.getThisHash().getSliceRef(0, 7).toHexStr()) << std::endl;
      std::cout << std::format("{:{}}inputs: {}, outputs: {}", "", indent * 2,
         tx.getNumTxIn(), tx.getNumTxOut()) << std::endl << std::endl;

      //inputs
      if (id == 0) {
         std::cout << std::format("{:{}}+ Coinbase", "", indent * 2) << std::endl;
      } else {
         for (Types::TxIOId txInId = 0; txInId < tx.getNumTxIn(); txInId++) {
            auto txIn = tx.getTxInCopy(txInId);
            std::cout << std::format("{:{}}+ TxIn #{}", "", indent * 2,
               txInId) << std::endl;

            auto outpoint = txIn.getOutPoint();
            auto opHash = outpoint.getTxHash();
            std::cout << std::format("{:{}}Outpoint: {}...|{}", "", indent * 3,
               opHash.getSliceRef(0, 7).toHexStr(), outpoint.getTxOutIndex()) << std::endl;
         }
      }
      std::cout << std::endl;

      //outputs
      for (Types::TxIOId txOutId = 0; txOutId < tx.getNumTxOut(); txOutId++) {
         auto txOut = tx.getTxOutCopy(txOutId);
         std::cout << std::format("{:{}}- TxOut #{}", "", indent * 2,
            txOutId) << std::endl;

         auto scrTypeStr = BtcUtils::getTxOutScriptTypeName(txOut.getScriptType());
         std::string addrStr;
         try {
            addrStr = std::format("{} ({})",
               BtcUtils::getAddressStrFromScrAddr(txOut.getScrAddress()), scrTypeStr);
         } catch (const std::exception&) {
            auto txOutScript = txOut.getScript();
            auto scriptFragment = txOutScript.getSliceRef(
               0, std::min(size_t(10), txOutScript.getSize()));
            addrStr = std::format("{}... ({})",
               scriptFragment.toHexStr(), scrTypeStr);
         }
         std::cout << std::format("{:{}}dest: {}", "", indent * 3,
            addrStr) << std::endl;
         auto amount = txOut.getAmount() / COIN;
         std::cout << std::format("{:{}}amount: {}", "", indent * 3,
            amount) << std::endl;
      }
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
StoredHeader::StoredHeader(Types::BlockId blockId) :
   uniqueID{blockId}
{}

bool StoredHeader::isValid() const
{
   return rawHeader_.getSize() == HEADER_SIZE && merkleValid_;
}

bool StoredHeader::hasFullBlock() const
{
   return numTx_ != 0 && txs_.size() == numTx_;
}

////////
size_t StoredHeader::getBlockSize() const
{
   return numBytes_;
}

const Hash32& StoredHeader::getThisHash() const
{
   return thisHash_;
}

const Tx& StoredHeader::getTx(Types::TxId txId) const
{
   if (!isValid()) {
      throw std::runtime_error("StoredHeader is invalid");
   } else if (!hasFullBlock()) {
      throw std::runtime_error("StoredHeader is not carrying tx data");
   } else if (txId >= txs_.size()) {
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
      if (numTx_ > Types::TX_KEY_MAX) {
         throw std::runtime_error(std::format("numTx > TX_KEY_MAX"));
      }
      for (size_t i = 0; i < numTx_; i++) {
         auto txSize = BtcUtils::TxCalcLength(
            brr.getCurrPtr(), brr.getSizeRemaining(),
            nullptr, nullptr, nullptr);
         brr.advance(txSize);
      }
      numBytes_ = brr.getPosition() - (withPrefix ? 8 : 0);
   } catch (const std::exception& e) {
      LOGERR << "failed to parse block with error: " << e.what();
      merkleValid_ = false;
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
      if (numTx_ > Types::TX_KEY_MAX) {
         throw std::runtime_error(std::format("numTx > TX_KEY_MAX"));
      }
      allTxHashes.reserve(numTx_);
      txs_.reserve(numTx_);
      for (uint32_t tx = 0; tx < numTx_; tx++) {
         //deser the tx
         Tx thisTx(brr);
         thisTx.setTxKey(Types::constructTxKey(uniqueID, txs_.size()));

         //save the hash for merkle computation
         allTxHashes.emplace_back(thisTx.getThisHash());

         //add tx to the vector
         txs_.emplace_back(std::move(thisTx));
      }
      numBytes_ = brr.getPosition() - (withPrefix ? 8 : 0);
   } catch (const std::exception& e) {
      LOGERR << "failed to parse block with error: " << e.what();
      merkleValid_ = false;
      numTx_ = UINT32_MAX;
      rawHeader_.clear();
      txs_.clear();
      return;
   }

   if (numTx_ == 0 || numTx_ != txs_.size()) {
      LOGERR << "Mismatch between numtx and allTxHashes.size() or 0 tx in block";
      merkleValid_ = false;
      return;
   }

   //compute the merkle root and compare to the header's
   BinaryDataRef merkleRoot = rawHeader_.getSliceRef(36, 32);
   BinaryData computedMerkleRoot = BtcUtils::calculateMerkleRoot(allTxHashes);
   if (computedMerkleRoot != merkleRoot) {
      merkleValid_ = false;
      LOGERR << "Merkle root mismatch! Raw block data is corrupt!";
   }
}

////////
void StoredHeader::pprintHeader(uint32_t indent) const
{
   std::cout << std::format("Block #{}, hash: {}...",
      uniqueID, thisHash_.getRef().getSliceRef(0, 7).toHexStr()) << std::endl;
   if (isValid()) {
      std::cout << std::format("{:{}}Prev Hash: {}...", "", indent,
         rawHeader_.getSliceRef(4, 7).toHexStr()) << std::endl;
      std::cout << std::format("{:{}}Num Txs: {}", "", indent,
         numTx_) << std::endl;
      std::cout << std::format("{:{}}Size: {} bytes", "", indent,
         numBytes_) << std::endl;

      uint32_t timestamp;
      memcpy(&timestamp, rawHeader_.getPtr() + 68, sizeof(uint32_t));
      auto timepoint = std::chrono::system_clock::from_time_t(timestamp);
      std::cout << std::format("{:{}}Timestamp: {:%F %T}", "", indent,
         timepoint) << std::endl;
   }
}

void StoredHeader::pprintFullBlock(uint32_t indent) const
{
   pprintHeader(indent);
   std::cout << std::endl;
   if (numTx_ > 1000) {
      std::cout << "<Too many txs to print>" << std::endl;
      return;
   }

   for (Types::TxId i = 0; i < txs_.size(); i++) {
      pprintTx(indent, txs_[i], i);
   }
}

////////
uint32_t StoredHeader::getNumTx() const
{
   return numTx_;
}
