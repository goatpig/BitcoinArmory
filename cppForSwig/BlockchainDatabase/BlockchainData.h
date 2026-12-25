////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2026, goatpig                                               //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#pragma once

#include <memory>
#include <optional>
#include <vector>
#include <string>

#include <Utils/Types.h>
#include <TxClasses.h>

class LMDBBlockDatabase;
class StoredHeader;

namespace Armory
{
   class Blockchain;
   struct Hash32;
   class BlockHeader;

   ////////
   struct BlockchainDataException : public std::runtime_error
   {
      BlockchainDataException(const std::string&);
   };

   ////////
   struct NoSolutionException
   {};

   struct TxHintSolution
   {
      const Types::TxKey txKey;
      Tx tx;
   };

   ////////
   class BlockchainData
   {
   private:
      std::shared_ptr<Blockchain> blockchain_;

   public:
      BlockchainData(std::shared_ptr<Blockchain>);

      Tx getTx(const Types::TxKey&) const;
      Tx getTx(const Types::BlockId&, Types::TxId) const;

      Hash32 getTxHashForTxKey(const Types::TxKey&) const;
      bool isTxKeyOnMainBranch(const Types::TxKey&) const;
      TxHintSolution resolveTxHintCollision(const TxHintCollision&) const;

      //the mined tx carrying this hash, if there is one on the main branch
      std::optional<TxHintSolution> getMinedTx(
         const LMDBBlockDatabase*, const Types::TxHash&) const;

      std::pair<std::vector<uint8_t>, size_t> getRawBlockForId(
         Types::BlockId) const;
      std::pair<std::vector<uint8_t>, size_t> getRawBlockForHeader(
         std::shared_ptr<BlockHeader>) const;
      bool getStoredHeader(StoredHeader&,
         std::shared_ptr<Armory::BlockHeader>, bool=true) const;
   };
}
