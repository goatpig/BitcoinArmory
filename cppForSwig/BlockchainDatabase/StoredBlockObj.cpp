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
bool StoredHeader::haveFullBlock() const
{
   if (dataCopy.getSize() != HEADER_SIZE) {
      return false;
   }
   return numTx != UINT32_MAX && txs.size() == numTx;
}

////////
const Tx& StoredHeader::getTx(Types::TxId txId) const
{
   if (txId >= txs.size()) {
      throw std::runtime_error(std::format("no tx for index {}", txId));
   }
   return txs[txId];
}

const BinaryData& StoredHeader::getSerializedTx(Types::TxId txId) const
{
   const auto& tx = getTx(txId);
   return tx.serialize();
}

////////
void StoredHeader::unserializeFullBlock(BinaryDataRef block,
   bool withPrefix)
{
   BinaryRefReader brr(block);
   unserializeFullBlock(brr, withPrefix);
}

////////
void StoredHeader::unserializeSimple(BinaryRefReader brr)
{
   std::vector<BinaryData> allTxHashes;
   BlockHeader bh(brr.get_BinaryDataRef(HEADER_SIZE));
   uint32_t nTx = (uint32_t)brr.get_var_int();

   createFromBlockHeader(bh);
   numTx = nTx;

   numBytes = HEADER_SIZE + BtcUtils::calcVarIntSize(numTx);
   if (dataCopy.getSize() != HEADER_SIZE) {
      LOGERR << "Unserializing header did not produce 80-byte object!";
      return;
   }

   if (numBytes > brr.getSize()) {
      LOGERR << "Anticipated size of block header is more than what we have";
      throw BtcUtils::BlockDeserializingException();
   }
   BtcUtils::getHash256(dataCopy, thisHash);

   txs.reserve(nTx);
   for (uint32_t tx = 0; tx < nTx; tx++) {
      txs.emplace_back(Tx{brr});
   }
}

void StoredHeader::unserializeFullBlock(BinaryRefReader brr,
   bool withPrefix)
{
   if (withPrefix) {
      BinaryData magic  = brr.get_BinaryData(4);
      uint32_t   nBytes = brr.get_uint32_t();

      if (brr.getSizeRemaining() < nBytes) {
         LOGERR << "Not enough bytes remaining in BRR to read block";
         return;
      }
   }

   std::vector<Types::TxHash> allTxHashes;
   auto rawHeader = brr.get_BinaryData(HEADER_SIZE);
   BlockHeader bh(rawHeader.getRef());
   bh.setRawData(std::move(rawHeader));
   createFromBlockHeader(bh);

   uint32_t nTx = (uint32_t)brr.get_var_int();
   numBytes = HEADER_SIZE + BtcUtils::calcVarIntSize(nTx);
   if (dataCopy.getSize() != HEADER_SIZE) {
      LOGERR << "Unserializing header did not produce 80-byte object!";
      return;
   }

   if (numBytes > brr.getSize()) {
      LOGERR << "Anticipated size of block header is more than what we have";
      throw BtcUtils::BlockDeserializingException();
   }

   allTxHashes.reserve(nTx);
   txs.reserve(nTx);
   BtcUtils::getHash256(dataCopy, thisHash);
   for (uint32_t tx = 0; tx < nTx; tx++) {
      // We're going to have to come back to the beginning of the tx, later
      size_t txStart = brr.getPosition();

      // Read a regular tx and then convert it
      Tx thisTx(brr);
      numBytes += thisTx.getSize();

      //save the hash for merkle computation
      allTxHashes.emplace_back(thisTx.getThisHash());

      //add it tx to the map
      txs.emplace_back(std::move(thisTx));
   }

   if (nTx == 0 || nTx != allTxHashes.size()) {
      LOGERR << "Mismatch between numtx and allTxHashes.size() or 0 tx in block";
      throw BtcUtils::BlockDeserializingException();
   }

   //compute the merkle root and compare to the header's
   BinaryData computedMerkleRoot = BtcUtils::calculateMerkleRoot(allTxHashes);
   if (computedMerkleRoot != bh.getMerkleRoot()) {
      LOGERR << "Merkle root mismatch! Raw block data is corrupt!";
      throw BtcUtils::BlockDeserializingException();
   }
}

////////
void StoredHeader::pprintOneLine(uint32_t indent) const
{
   for (uint32_t i = 0; i < indent; i++) {
      std::cout << " ";
   }
   std::cout << "HEADER: " << thisHash.getSliceCopy(0, 4).toHexStr()
      << "     #Tx: " << numTx
      << std::endl;
}

void StoredHeader::pprintFullBlock(uint32_t indent) const
{
   pprintOneLine(indent);
   if (numTx > 10000) {
      std::cout << "      <No tx to print>" << std::endl;
      return;
   }

   for (Types::TxId i = 0; i < txs.size(); i++) {
      pprintTx(indent + 3, txs[i], i);
   }
}

////////
bool StoredHeader::isInitialized() const
{
   return dataCopy.getSize() == 80;
}

uint32_t StoredHeader::getNumTx()
{
   return isInitialized() ? numTx : 0;
}

void StoredHeader::createFromBlockHeader(const BlockHeader& bh)
{
   const auto& rawHeader = bh.getRawData();
   if (rawHeader.empty()) {
      throw std::runtime_error("header does not carry data");
   }
   setHeaderData(bh.getRawData());
   numTx = bh.getNumTx();
   numBytes = bh.getBlockSize();

   fileID = bh.getBlockFileId();
   offset = bh.getOffset();
   uniqueID = bh.getUniqueID();
   merkleValid = bh.isMerkleValid();
}

////////
void StoredHeader::setHeaderData(const BinaryData& header80B)
{
   if (header80B.getSize() != HEADER_SIZE) {
      LOGERR << "Asked to unserialize a non-80-byte header";
      return;
   }
   dataCopy.copyFrom(header80B);
   BtcUtils::getHash256(header80B, thisHash);
}

BlockHeader StoredHeader::getBlockHeaderCopy() const
{
   if (!isInitialized()) {
      throw std::runtime_error("SBH is no initialized");
   }

   BlockHeader bh(dataCopy);
   bh.setNumTx(numTx);
   bh.setBlockSize(numBytes);
   bh.setBlockFileId(fileID);
   bh.setBlockFileOffset(offset);
   return bh;
}

BinaryData StoredHeader::getSerializedBlockHeader() const
{
   if (!isInitialized()) {
      return {};
   }
   return dataCopy;
}

void StoredHeader::serializeDBValue(BinaryWriter& bw) const
{
   if (!isInitialized()) {
      LOGERR << "Attempted to serialize uninitialized block header";
      return;
   }

   bw.put_BinaryData(dataCopy);
   bw.put_uint32_t(numBytes);
   bw.put_uint32_t(numTx);
   bw.put_uint64_t(offset);
   bw.put_uint16_t(fileID);
   //set valid merkle by default, update it on failed check
   bw.put_uint8_t(merkleValid);
}
