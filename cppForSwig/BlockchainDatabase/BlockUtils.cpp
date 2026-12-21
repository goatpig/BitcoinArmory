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

#include <algorithm>
#include <time.h>
#include <stdio.h>

#include "BlockUtils.h"
#include <Utils/BtcUtils.h>
#include <Utils/ArmoryConfig.h>
#include <Utils/BitcoinSettings.h>
#include <ZeroConf/Parser.h>
#include <ZeroConf/Notifications.h>
#include <ZeroConf/Utils.h>
#include <gtest/MockedNode.h>

#include "Progress.h"
#include "lmdb_wrapper.h"
#include "ScannerBare.h"
#include "BlockchainScanner.h"
#include "DatabaseBuilder.h"
#include "BDV_Notification.h"
#include "txio.h"
#include "StoredBlockObj.h"
#include "BlockchainData.h"

using namespace Armory;
using namespace std::chrono_literals;

class BlockDataManager::BDM_ScrAddrFilter : public ScrAddrFilter
{
private:
   BlockDataManager *const bdm_;

public:
   BDM_ScrAddrFilter(BlockDataManager *bdm, unsigned sdbiID=0)
      : ScrAddrFilter(bdm->getIFace(), sdbiID), bdm_(bdm)
   {}

protected:
   bool bdmIsRunning() const override
   {
      return bdm_->isRunning();
   }

   BDMState waitOnBDMReady(std::chrono::milliseconds dur) const override
   {
      return bdm_->waitUntilReady(dur);
   }

   Hash32 applyBlockRangeToDB(
      uint32_t startBlock, const std::vector<std::string>& wltIDs,
      bool reportProgress) override
   {
      const auto progress = [&](const BDMProgress::Tick& tick)
      {
         if (!reportProgress) {
            return;
         }
         auto notifPtr = std::make_unique<BDV_Notification_Progress>(tick, wltIDs);
         bdm_->notificationQueue->push_back(std::move(notifPtr));
      };
      auto result = bdm_->applyBlockRangeToDB(progress, startBlock, *this);
      if (!result.valid()) {
         LOGERR << "ArmoryDB encountered a fatal error while scanning the chain";
         LOGERR << "It will now terminate. Restart it to auto-repair";

         auto notifPtr = std::make_unique<BDV_Notification_Error>(
            BDV_NOTIF_BROADCAST, BDM_FATAL_ERROR_CODE, BinaryData{},
            std::string{"fatal error while scanning"}
         );
         bdm_->notificationQueue->push_back(std::move(notifPtr));
      }
      return result;
   }

   std::shared_ptr<Blockchain> blockchain() const override
   {
      return bdm_->blockchain();
   }

   std::shared_ptr<ScrAddrFilter> getNew(unsigned sdbiID) override
   {
      return std::make_shared<BDM_ScrAddrFilter>(bdm_, sdbiID);
   }
};

////////////////////////////////////////////////////////////////////////////////
// BlockDataManager
BlockDataManager::BlockDataManager()
{
   BDMstate_.store((int)BDMState::Uninitialized, std::memory_order_relaxed);
   blockchain_ = std::make_shared<Blockchain>(
      Config::BitcoinSettings::getGenesisBlockHash());
   blockchainData_ = std::make_shared<BlockchainData>(blockchain_);
   blockFiles_ = std::make_shared<BlockFiles>(Config::Pathing::blkFilePath());
   iface_ = new LMDBBlockDatabase(Config::Pathing::dbDir());
   startFuture_ = startPromise_.get_future();
   notificationQueue = std::make_shared<
      Threading::TimedQueue<std::unique_ptr<BDV_Notification>>>();

   try {
      processNode = Config::NetworkSettings::bitcoinNodes().first;
      watchNode = Config::NetworkSettings::bitcoinNodes().second;
      nodeRPC = Config::NetworkSettings::rpcNode();
      if (processNode == nullptr) {
         throw DbErrorMsg("invalid node type in bdmConfig");
      }

      zeroConfCont_ = std::make_shared<ZeroConf::ZeroConfContainer>(
         iface_, blockchain_, blockchainData_, processNode,
         Config::DBSettings::zcThreadCount());
      zeroConfCont_->setWatcherNode(watchNode);

      scrAddrData_ = std::make_shared<BDM_ScrAddrFilter>(this);
   } catch (...) {
      exceptPtr_ = std::current_exception();
   }
}

BlockDataManager::~BlockDataManager()
{
   cleanup();
}

////////
void BlockDataManager::cleanup()
{
   zeroConfCont_.reset();
   blockFiles_.reset();
   dbBuilder_.reset();
   processNode.reset();
   watchNode.reset();
   scrAddrData_.reset();

   if (iface_ != nullptr) {
      iface_->closeDatabases();
   }
   delete iface_;
   iface_ = nullptr;
}

////////
void BlockDataManager::signalStart(bool success)
{
   try {
      startPromise_.set_value(success);
   } catch (const std::future_error&) {
      //promise already set, nothing to do
   }
}

bool BlockDataManager::waitOnStartSignal()
{
   auto fut = startFuture_;
   return fut.get();
}

////////
void BlockDataManager::shutdown()
{
   signalStart(false);
   disableZeroConf();
   notificationQueue->terminate();

   if (nodeRPC) {
      nodeRPC->disable();
   }
   if (processNode) {
      processNode->shutdown();
   }
   if (watchNode) {
      watchNode->shutdown();
   }
   if (scrAddrData_) {
      scrAddrData_->shutdown();
   }
}

////////
void BlockDataManager::openDatabase()
{
   LOGINFO << "blkfile dir: " << Config::Pathing::blkFilePath().string();
   LOGINFO << "lmdb dir: " << Config::Pathing::dbDir().string();
   if (!Config::BitcoinSettings::isInitialized()) {
      LOGERR << "ERROR: Genesis Block Hash not set!";
      throw std::runtime_error("ERROR: Genesis Block Hash not set!");
   }
   iface_->openDatabases();
}

void BlockDataManager::resetDatabases(BdmInitMode mode)
{
   if (mode == BdmInitMode::RESUME) {
      return;
   }

   switch (mode)
   {
      case BdmInitMode::RESCAN:
      {
         LOGINFO << "init mode: rescan";
         iface_->resetHistoryDatabases();
         try {
            scrAddrData_->updateScannedHash(Hash32{});
         } catch (const LmdbWrapperException&) {
            //no addresses yet in the filter, reset it entirely
            scrAddrData_->resetSDBI();
         }
         break;
      }

      case BdmInitMode::REBUILD:
      {
         LOGINFO << "init mode: rebuild";
         iface_->destroyAndResetDatabases();
         scrAddrData_->resetSDBI();
         break;
      }

      default:
         break;
   }
}

////////
bool BlockDataManager::doInitialSyncOnLoad(BdmInitMode mode,
   const BDMProgress::ReportFunc &progress)
{
   LOGINFO << "Executing: doInitialSyncOnLoad";
   resetDatabases(mode);
   return loadDiskState(progress);
}

bool BlockDataManager::loadDiskState(const BDMProgress::ReportFunc& progress)
{
   scrAddrData_->start();
   BDMstate_.store((int)BDMState::Initializing, std::memory_order_relaxed);
   dbBuilder_ = std::make_shared<Database::Builder>(*this, progress);
   if (!dbBuilder_->init()) {
      //fatal error in db startup, terminate bdm
      return false;
   }

   if (Config::DBSettings::checkChain()) {
      checkTransactionCount_ = dbBuilder_->getCheckedTxCount();
   }

   BDMstate_.store((int)BDMState::Ready, std::memory_order_relaxed);
   LOGINFO << "BDM is ready, top block: " << blockchain_->top()->getBlockHeight();
   return true;
}

ReorganizationState BlockDataManager::readBlkFileUpdate()
{
   return dbBuilder_->update();
}

Hash32 BlockDataManager::applyBlockRangeToDB(
   const BDMProgress::ReportFunc& prog, uint32_t blk0,
   ScrAddrFilter& scrAddrData)
{
   // Start scanning and timer
   /*
   BlockchainScanner bcs(blockchain_, iface_, &scrAddrData,
      blockFiles_,
      Config::DBSettings::threadCount(), Config::DBSettings::ramUsage(),
      Config::DBSettings::reportProgress() ? prog : nullptr);

   //no need to setup a context for a side scan, it assumes
   //address history is fresh
   ScannerContext ctx;
   if (!bcs.scan(ctx, blk0)) {
      return Hash32{};
   }

   //need to merge hashmap with main context now
   dbBuilder_->mergeContext(ctx);
   return bcs.getTopScannedBlockHash();
   */

   Scanner scanner{
      iface_, blockFiles_,
      Config::DBSettings::threadCount(),
      Config::DBSettings::reportProgress() ? prog : nullptr};

   //we expect empty address history for a side scan, we only
   //need to init the scanner context with the saf address map
   auto ctx = std::make_unique<ScannerContext>();
   ctx->update(&scrAddrData);

   auto startHeader = blockchain_->getHeaderByHeight(blk0);
   auto result = scanner.run(startHeader, blockchain_, ctx);
   if (!result.success) {
      LOGERR << std::format("scan failed with error: {}", result.error);
      return Hash32{};
   } else {
      dbBuilder_->mergeContext(*ctx);
      return result.topScannedBlockHash;
   }
}

std::pair<Hash32, Hash32> BlockDataManager::getLastScannedRange() const
{
   return dbBuilder_->lastScanRange;
}

////////
void BlockDataManager::registerZcCallbacks(
   std::unique_ptr<ZeroConf::ZeroConfCallbacks> ptr)
{
   zeroConfCont_->setZeroConfCallbacks(std::move(ptr));
}

void BlockDataManager::enableZeroConf(bool clearMempool)
{
   if (zeroConfCont_ == nullptr) {
      throw std::runtime_error("null zc object");
   }
   zeroConfCont_->init(scrAddrData_, clearMempool);
}

bool BlockDataManager::isZcEnabled() const
{
   if (zeroConfCont_ == nullptr) {
      return false;
   }
   return zeroConfCont_->isEnabled();
}

void BlockDataManager::disableZeroConf()
{
   if (zeroConfCont_ == nullptr) {
      return;
   }
   zeroConfCont_->shutdown();
}

////////
std::shared_ptr<Node::Status> BlockDataManager::getNodeStatus() const
{
   if (processNode == nullptr) {
      return nullptr;
   }

   auto nodeState = processNode->connected() ?
      Node::NodeState::Online : Node::NodeState::Offline;

   auto rpcState = Node::RpcState::Disabled;
   if (nodeRPC != nullptr) {
      rpcState = nodeRPC->testConnection();
   }

   if (rpcState != Node::RpcState::Online) {
      return std::make_shared<Node::Status>(
         nodeState, rpcState, Node::ChainStatus{}, processNode->isSegWit());
   } else {
      return std::make_shared<Node::Status>(
         nodeState, rpcState, nodeRPC->getChainStatus(), processNode->isSegWit());
   }
}

////////
BDMState BlockDataManager::waitUntilReady(std::chrono::milliseconds dur) const
{
   //for thread safety, shared_future should be copied before use
   try {
      auto futCopy = isReadyFuture;
      if (!futCopy.valid()) {
         return BDMState::Uninitialized;
      }
      auto state = futCopy.wait_for(dur);
      if (state != std::future_status::ready) {
         return BDMState::Initializing;
      } else {
         auto valid = futCopy.get();
         return valid ? BDMState::Ready : BDMState::InitializationFailed;
      }
   } catch (const std::future_error&) {
      return BDMState::Uninitialized;
   }
}

bool BlockDataManager::isReady() const
{
   return (BDMState)BDMstate_.load(std::memory_order_relaxed) ==
      BDMState::Ready;
}

bool BlockDataManager::isRunning() const
{
   return (BDMState)BDMstate_.load(std::memory_order_relaxed) !=
      BDMState::Uninitialized;
}

////////
void BlockDataManager::registerOneTimeHook(
   std::shared_ptr<BDVNotificationHook> hook)
{
   oneTimeHooks_.push_back(move(hook));
}

void BlockDataManager::triggerOneTimeHooks(BDV_Notification* notifPtr)
{
   try {
      while (true) {
         auto hookPtr = oneTimeHooks_.pop_front();
         if (hookPtr == nullptr) {
            continue;
         }
         hookPtr->func(notifPtr);
      }
   } catch (const Threading::IsEmpty&) {}
}

////////
std::shared_ptr<Blockchain> BlockDataManager::blockchain() const
{
   return blockchain_;
}

std::shared_ptr<BlockchainData> BlockDataManager::blockchainData() const
{
   return blockchainData_;
}

LMDBBlockDatabase* BlockDataManager::getIFace() const
{
   return iface_;
}

std::shared_ptr<BlockFiles> BlockDataManager::blockFiles() const
{
   return blockFiles_;
}

std::shared_ptr<ScrAddrFilter> BlockDataManager::getScrAddrFilter() const
{
   return scrAddrData_;
}

std::shared_ptr<ZeroConf::ZeroConfContainer>
BlockDataManager::zeroConfCont() const
{
   return zeroConfCont_;
}

////////
bool BlockDataManager::hasException() const
{
   return exceptPtr_ != nullptr;
}

std::exception_ptr BlockDataManager::getException() const
{
   return exceptPtr_;
}

////////
unsigned BlockDataManager::getCheckedTxCount() const
{
   return checkTransactionCount_;
}
