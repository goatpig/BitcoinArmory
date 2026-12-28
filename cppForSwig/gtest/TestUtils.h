////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//                                                                            //
//  Copyright (C) 2016-2026, goatpig                                          //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#pragma once

#include <limits.h>
#include <iostream>
#include <stdlib.h>
#include <stdint.h>
#include <thread>
#include <algorithm>
#include <chrono>
#include <gtest/gtest.h>
#include <btc/ecc.h>

#include <Utils/log.h>
#include <Utils/ArmoryErrors.h>
#include <Utils/BinaryData.h>
#include <Utils/BtcUtils.h>
#include <Utils/Cryptography.h>
#include <Utils/BitcoinSettings.h>

#include <Signer/Script.h>
#include <Signer/Signer.h>
#include <Signer/ResolverFeed_Wallets.h>

#include <BlockchainDatabase/BlockObj.h>
#include <BlockchainDatabase/lmdb_wrapper.h>
#include <BlockchainDatabase/BlockUtils.h>
#include <BlockchainDatabase/txio.h>
#include <BlockchainDatabase/StoredBlockObj.h>
#include <AsyncClient.h>
#include <ScrAddrObj.h>
#include <BtcWallet.h>
#include <BlockDataViewer.h>
#include <Node/BitcoinP2P.h>

#include <Progress.h>
#include <BDM_Server.h>
#include <TxClasses.h>
#include <bdmenums.h>
#include <Wallets/Wallets.h>
#include <Wallets/BIP32_Node.h>

#include "MockedNode.h"

#define HASH160PREFIX WRITE_UINT8_LE((uint8_t)Armory::ScriptPrefix::HASH160)

namespace Armory
{
   namespace Assets
   {
      class AssetEntry;
   };
   struct Hash32;

   namespace Network
   {
      class WebSocketMessagePartial;
      class CapnpReader;
   }
};

class BlockDataManagerThread;

template<class T, typename ...Args>
static BinaryData serializeDBValue(const T &o, const Args &...a)
{
   BinaryWriter wr;
   o.serializeDBValue(wr, a...);
   return wr.getData();
}

namespace TestUtils
{
   const std::filesystem::path dataDir("../reorgTest");

   // This function assumes src to be a zero terminated sanitized string with
   // an even number of [0-9a-f] characters, and target to be sufficiently large
   void hex2bin(const char* src, unsigned char* target);

   int char2int(char input);

   bool searchFile(const std::filesystem::path&, BinaryData&);
   uint32_t getTopBlockHeightInDB(BlockDataManager*, DB_SELECT);

   void concatFile(const std::vector<std::filesystem::path>&,
      const std::filesystem::path&);
   void appendBlocks(const std::vector<std::string>&,
      const std::filesystem::path&);
   void setBlocks(const std::vector<std::string>&,
      const std::filesystem::path&);
   uint64_t xorTheBlockFolder(const std::filesystem::path,
      uint64_t=UINT64_MAX);
   BinaryData getTx(unsigned, unsigned);

   std::shared_ptr<Armory::Assets::AssetEntry> getMainAccountAssetForIndex(
      std::shared_ptr<Armory::Wallets::AssetWallet>, Armory::Wallets::AssetKeyType);
   size_t getMainAccountAssetCount(std::shared_ptr<Armory::Wallets::AssetWallet>);
   BinaryData zeroedBytes(size_t);

   /*
   Checks a romix kdf calibrated for 'target' against what
   KdfRomix::computeKdfParams does: it measures the cost p of one pass and
   sets iterations = target/p + 1, so a derivation costs about target to
   target+p (a single pass when p exceeds the target).
   Both bounds only rule out gross errors. computeKdfParams can sample p
   too slow and pick too few iterations (0.63*target seen on a quiet
   machine), and a derivation can run well slower than the sample it was
   calibrated on (1.5*target for all iterations but one seen). Returns the
   derived key.
   Kdf is a template parameter so this header does not need KDF.h.
   */
   template<typename Kdf>
   SecureBinaryData checkKdfTarget(const Kdf& kdf,
      std::chrono::milliseconds target, const SecureBinaryData& key)
   {
      const unsigned iterations = kdf.iterations();
      SCOPED_TRACE(testing::Message() << "kdf target " << target.count()
         << "ms, " << iterations << " iterations, " << kdf.memTarget()
         << " bytes");

      //best of 2 runs: other processes can only make a run slower
      SecureBinaryData derivedKey;
      double ms = 0;
      for (unsigned i=0; i<2; i++) {
         auto start = std::chrono::steady_clock::now();
         derivedKey = kdf.deriveKey(key);
         std::chrono::duration<double, std::milli> runMs =
            std::chrono::steady_clock::now() - start;
         ms = (i == 0) ? runMs.count() : std::min(ms, runMs.count());
      }
      EXPECT_NE(derivedKey, key);

      const double targetMs = (double)target.count();
      EXPECT_GE(ms, 0.5 * targetMs) << "derivation: " << ms << "ms";
      EXPECT_LE((iterations - 1.0) * ms, 3 * targetMs * iterations)
         << "derivation: " << ms << "ms";
      return derivedKey;
   }
}

namespace DBTestUtils
{
   extern unsigned commandCtr_;
   extern std::deque<unsigned> zcDelays_;

   void init(void);

   Armory::Hash32 getTopBlockHash(LMDBBlockDatabase*, DB_SELECT);

   Armory::Types::BdvId registerBDV(Clients*, const BinaryData&);
   void goOnline(Clients*, Armory::Types::BdvId);
   const std::shared_ptr<BdvClient> getBDV(Clients*, Armory::Types::BdvId);
   void registerWallet(Clients*, Armory::Types::BdvId,
      const std::vector<BinaryData>&, const std::string&, bool);

   std::map<Armory::Types::TxIOKey, TxOutData> getTxOutHistory(
      const  Armory::Types::ScrAddr&, std::shared_ptr<BlockDataManager>);
   std::map< Armory::Types::TxIOKey, std::shared_ptr<const TxIOPair>> getZcHistory(
      const  Armory::Types::ScrAddr&, std::shared_ptr<BlockDataManager>);
   Armory::Types::Amount getScrAddrBalance(const  Armory::Types::ScrAddr&,
      std::shared_ptr<BlockDataManager>);
   Tx getTx(const Armory::Types::TxHash&, std::shared_ptr<BlockDataManager>);

   std::vector<UTXO> getUTXOsForScrAddrs(std::shared_ptr<BlockDataManager>,
      const std::set<Armory::Types::ScrAddr>&);
   std::vector<UTXO> getZCUTXOs(std::shared_ptr<BlockDataManager>,
      const std::set<Armory::Types::ScrAddr>&);
   std::vector<UTXO> getRBFUTXOs(std::shared_ptr<BlockDataManager>,
      const std::set<Armory::Types::ScrAddr>&);

   std::tuple<BinaryData, unsigned> waitOnSignal(
      Clients*, Armory::Types::BdvId, int);
   void waitOnBDMSignal(std::shared_ptr<BlockDataManager>, BDV_Action);
   void waitOnBDVReady(Clients*, Armory::Types::BdvId);
   void waitOnBDMError(std::shared_ptr<BlockDataManager>);

   std::tuple<BinaryData, unsigned> waitOnNewBlockSignal(Clients*, Armory::Types::BdvId);
   std::pair<std::vector<TxIOPair>, std::set<Armory::Types::TxHash>>
   waitOnNewZcSignal(Clients*, Armory::Types::BdvId);
   void waitOnWalletRefresh(Clients*, Armory::Types::BdvId, const std::string&);
   void triggerNewBlockNotification(BlockDataManagerThread*);
   void mineNewBlock(BlockDataManagerThread*, const BinaryData&,
      unsigned);

   struct ZcVector
   {
      std::vector<std::pair<Tx, unsigned>> zcVec_;

      void push_back(BinaryData rawZc, unsigned zcTime, unsigned blocksToMine = 0)
      {
         Tx zctx(rawZc);
         zctx.setTxTime(zcTime);
         zcVec_.push_back(std::move(std::make_pair(zctx, blocksToMine)));
      }

      void clear(void) { zcVec_.clear(); }
   };

   void pushNewZc(BlockDataManagerThread*, const ZcVector&, bool = false);
   void setNextZcPushDelay(unsigned);
   std::pair<BinaryData, BinaryData> getAddrAndPubKeyFromPrivKey(
      BinaryData, bool = false);

   Tx getTxByHash(Clients*, Armory::Types::BdvId, const Armory::Types::TxHash&);
   std::vector<Tx> getTxsByHash(Clients*, Armory::Types::BdvId,
      const std::vector<Armory::Types::TxHash>&);
   Tx getTxByKey(Clients*, Armory::Types::BdvId, const Armory::Types::TxKey&);

   BinaryData processCommand(Clients*, Armory::Types::BdvId, BinaryData);

   AsyncClient::TxResult getTxByHash(
      std::shared_ptr<AsyncClient::BlockDataViewer>,
      const BinaryData&);

   /////////////////////////////////////////////////////////////////////////////
   std::vector<UnitTestBlock> getMinedBlocks(BlockDataManagerThread*);
   void setReorgBranchingPoint(BlockDataManagerThread*, const BinaryData&);

   /////////////////////////////////////////////////////////////////////////////
   class UTCallback : public ServerPushHandler
   {
   public:
      enum BDMAction
      {
         BDMAction_Ready=1,
         BDMAction_Registered,
         BDMAction_NewBlock,
         BDMAction_ZC,
         BDMAction_InvalidatedZC,
         BDMAction_Refresh,
         BDMAction_Exited,
         BDMAction_ErrorMsg,
         BDMAction_NodeStatus,
         BDMAction_BDV_Error
      };

      struct BdmNotif
      {
         const BDMAction action;
         std::set<std::string> idSet;
         std::vector<TxIOPair> txios;
         std::set<BinaryData> invalidatedTxHashes;
         NewBlockNotif newTop;
         std::unique_ptr<BdvError> error;
      };

   private:
      using NotifPtr = std::unique_ptr<BdmNotif>;
      mutable Armory::Threading::BlockingQueue<NotifPtr> actionStack_;
      std::deque<NotifPtr> actionDeque_;
      std::vector<NotifPtr> zcNotifVec_;

   public:
      UTCallback() :
         ServerPushHandler{}
      {}

      ////////
      void pushReady(const SocketName&, const NewBlockNotif&) const override;
      void pushNewBlock(const SocketName&, const NewBlockNotif&) const override;
      void pushRefresh(const SocketName&, const std::set<std::string>&) const override;
      void pushZeroConf(
         const SocketName&, const std::string&,
         std::vector<TxIOPair>,
         std::set<Armory::Types::TxHash>) const override;
      void pushError(const BdvError&) const override;

      ////////
      void pushRegistered(const SocketName&) const override {};
      void pushDisconnected(const SocketName&) const override {}
      void pushNodeStatus(const Node::Status&) const override {}
      void pushProgress(
         const Armory::BDMProgress::Tick&,
         const std::vector<std::string>&
      ) const override {}

      ////////
      NotifPtr waitOnNotification(BDMAction actionType)
      {
         {
            auto iter = actionDeque_.begin();
            while (iter != actionDeque_.end()) {
               if ((*iter)->action == actionType) {
                  auto result = std::move(*iter);
                  actionDeque_.erase(iter);
                  return result;
               }
               ++iter;
            }
         }

         while (true) {
            auto action = actionStack_.pop_front();
            if (action->action == actionType) {
               return action;
            }
            actionDeque_.push_back(std::move(action));
         }
      }

      unsigned waitOnReorg()
      {
         while (true) {
            auto&& action = actionStack_.pop_front();
            if (action->action == BDMAction_NewBlock)
            {
               if (action->newTop.isReorg())
                  return action->newTop.getBranchHeight();
            }
         }
      }

      void waitOnSignal(BDMAction signal, std::string id = "")
      {
         while (true) {
            auto action = actionStack_.pop_front();
            if (action->action == signal) {
               if (!id.empty()) {
                  for (const auto& notifId : action->idSet) {
                     if (notifId == id) {
                        return;
                     }
                  }
               } else {
                  return;
               }
            }
         }
      }

      void waitOnManySignals(BDMAction signal, std::vector<std::string> ids)
      {
         std::set<std::string> idSet;
         for (auto& id : ids) {
            idSet.emplace(id);
         }
         unsigned count = 0;
         while (true) {
            if (count >= ids.size()) {
               break;
            }

            auto action = actionStack_.pop_front();
            if (action->action == signal) {
               for (auto& id : action->idSet) {
                  if (idSet.find(id) != idSet.end()) {
                     ++count;
                  }
               }
            }
         }
      }

      void waitOnZc(
         std::shared_ptr<Armory::ZeroConf::ZeroConfContainer>,
         const std::set<BinaryData>&);
      void waitOnZc_OutOfOrder(
         std::shared_ptr<Armory::ZeroConf::ZeroConfContainer>,
         const std::set<BinaryData>&);

      void waitOnError(const BinaryData& hash, ArmoryErrorCodes errorCode)
      {
         while (true) {
            auto action = waitOnNotification(BDMAction_BDV_Error);

            if (action->error->errorData == hash &&
               action->error->errorCode == (int)errorCode) {
               break;
            }
         }
      }

      void waitOnErrors(const std::map<BinaryData, ArmoryErrorCodes>& errorMap)
      {
         auto mapCopy = errorMap;
         while (true) {
            if (mapCopy.empty()) {
               return;
            }

            auto action = waitOnNotification(BDMAction_BDV_Error);
            auto iter = mapCopy.find(action->error->errorData);
            if (iter == mapCopy.end()) {
               continue;
            }
            if ((int)iter->second == action->error->errorCode) {
               mapCopy.erase(iter);
            }
         }
      }
   };

   /////////////////////////////////////////////////////////////////////////////
   class BdvPayloadNinja
   {
      /*
      Target one bdv by id out of a Clients object and funnel all of its
      packets into a local queue
      */

   private:
      const std::shared_ptr<Clients> clients_;
      const Armory::Types::BdvId bdvId_;

      std::vector<std::pair<uint32_t, std::unique_ptr<Armory::Network::CapnpReader>>> payouts_;
      Armory::Threading::BlockingQueue<std::shared_ptr<BDV_Payload>> payloadQueue_;
      std::atomic<bool> run_;
      std::thread captureThread_;

   public:
      BdvPayloadNinja(std::shared_ptr<Clients>, Armory::Types::BdvId);
      ~BdvPayloadNinja(void);

      void beginPayloadCapture(void);
      void stopPayloadCapture(void);
      std::pair<uint32_t, std::unique_ptr<capnp::MessageReader>> getRequestReader(void);
      void failMessage(uint32_t);
      void passMessageToBDM(uint32_t);
   };
}

namespace ResolverUtils
{
   struct TestResolverFeed : public Armory::Signing::ResolverFeed
   {
   private:
      std::map<BinaryData, BinaryData> hashToPreimage_;
      std::map<BinaryData, SecureBinaryData> pubKeyToPrivKey_;

      std::map<BinaryData, Armory::Signing::BIP32_AssetPath> bip32Paths_;

   public:
      BinaryData getByVal(const BinaryData& val) override
      {
         auto iter = hashToPreimage_.find(val);
         if (iter == hashToPreimage_.end())
            throw std::runtime_error("invalid value");

         return iter->second;
      }

      const SecureBinaryData& getPrivKeyForPubkey(const BinaryData& pubkey) override
      {
         auto iter = pubKeyToPrivKey_.find(pubkey);
         if (iter == pubKeyToPrivKey_.end())
            throw std::runtime_error("invalid pubkey");

         return iter->second;
      }

      void addPrivKey(const SecureBinaryData& key, bool compressed = false)
      {
         auto&& datapair = DBTestUtils::getAddrAndPubKeyFromPrivKey(key, compressed);
         hashToPreimage_.insert(datapair);
         pubKeyToPrivKey_[datapair.second] = key;
      }

      void addValPair(const BinaryData& key, const BinaryData& val)
      {
         hashToPreimage_.emplace(key, val);
      }

      Armory::Signing::BIP32_AssetPath resolveBip32PathForPubkey(
         const BinaryData& pubkey) override
      {
         auto iter = bip32Paths_.find(pubkey);
         if (iter == bip32Paths_.end())
            throw std::runtime_error("missing path");

         return iter->second;
      }

      void setBip32PathForPubkey(
         const BinaryData& pubkey, const Armory::Signing::BIP32_AssetPath& path)
      {
         bip32Paths_.emplace(pubkey, path);
      }
   };

   ////////////////////////////////////////////////////////////////////////////////
   class HybridFeed : public Armory::Signing::ResolverFeed
   {
   private:
      std::shared_ptr<Armory::Signing::ResolverFeed_AssetWalletSingle> feedPtr_;

   public:
      TestResolverFeed testFeed_;

   public:
      HybridFeed(std::shared_ptr<Armory::Wallets::AssetWallet_Single> wltPtr)
      {
         feedPtr_ = std::make_shared<
            Armory::Signing::ResolverFeed_AssetWalletSingle>(wltPtr);
      }

      BinaryData getByVal(const BinaryData& val) override
      {
         try
         {
            return testFeed_.getByVal(val);
         }
         catch (std::runtime_error&)
         {}

         return feedPtr_->getByVal(val);
      }

      const SecureBinaryData& getPrivKeyForPubkey(const BinaryData& pubkey) override
      {
         try
         {
            return testFeed_.getPrivKeyForPubkey(pubkey);
         }
         catch (std::runtime_error&)
         {}

         return feedPtr_->getPrivKeyForPubkey(pubkey);
      }

      Armory::Signing::BIP32_AssetPath resolveBip32PathForPubkey(const BinaryData&) override
      {
         throw std::runtime_error("invalid pubkey");
      }

      void setBip32PathForPubkey(const BinaryData&,
         const Armory::Signing::BIP32_AssetPath&) override
      {}
   };

   /////////////////////////////////////////////////////////////////////////////
   struct CustomFeed : public Armory::Signing::ResolverFeed
   {
      std::map<BinaryDataRef, BinaryDataRef> hash_to_preimage_;
      std::shared_ptr<ResolverFeed> wltFeed_;

   private:
      void addAddressEntry(std::shared_ptr<AddressEntry> addrPtr)
      {
         try
         {
            BinaryDataRef hash(addrPtr->getHash());
            BinaryDataRef preimage(addrPtr->getPreimage());
            hash_to_preimage_.insert(std::make_pair(hash, preimage));
         }
         catch (const std::exception&)
         {
            return;
         }

         auto addr_nested = std::dynamic_pointer_cast<AddressEntry_Nested>(addrPtr);
         if (addr_nested != nullptr)
            addAddressEntry(addr_nested->getPredecessor());
      }

   public:
      CustomFeed(std::shared_ptr<AddressEntry> addrPtr,
         std::shared_ptr<Armory::Wallets::AssetWallet_Single> wlt) :
         wltFeed_(std::make_shared<
            Armory::Signing::ResolverFeed_AssetWalletSingle>(wlt))
      {
         addAddressEntry(addrPtr);
      }

      CustomFeed(std::shared_ptr<AddressEntry> addrPtr,
         std::shared_ptr<Armory::Signing::ResolverFeed> feed) :
         wltFeed_(feed)
      {
         addAddressEntry(addrPtr);
      }

      BinaryData getByVal(const BinaryData& key) override
      {
         auto keyRef = BinaryDataRef(key);
         auto iter = hash_to_preimage_.find(keyRef);
         if (iter == hash_to_preimage_.end())
            throw std::runtime_error("invalid value");

         return iter->second;
      }

      const SecureBinaryData& getPrivKeyForPubkey(
         const BinaryData& pubkey) override
      {
         return wltFeed_->getPrivKeyForPubkey(pubkey);
      }

      Armory::Signing::BIP32_AssetPath resolveBip32PathForPubkey(
         const BinaryData&) override
      {
         throw std::runtime_error("invalid pubkey");
      }

      void setBip32PathForPubkey(
         const BinaryData&, const Armory::Signing::BIP32_AssetPath&) override
      {}
   };
}
