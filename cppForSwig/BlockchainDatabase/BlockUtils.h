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

#include <iostream>
#include <fstream>
#include <vector>
#include <set>
#include <future>
#include <exception>
#include <functional>

#include <Progress.h>
#include "ScrAddrFilter.h"

class BlockFiles;
struct BDV_Notification;
struct BDVNotificationHook;
struct StoredHeader;

namespace Armory
{
   namespace ZeroConf
   {
      class ZeroConfCallbacks;
   }

   struct ReorganizationState;

   namespace Database
   {
      class Builder;
   }
   struct Hash32;
   class Blockchain;
   class BlockchainData;
}

namespace Node
{
   struct Status;
   namespace Core
   {
      namespace RPC
      {
         class Iface;
      }

      namespace P2P
      {
         class Iface;
      }
   }
}

////////////////////////////////////////////////////////////////////////////////
class BlockDataManager
{
   class BDM_ScrAddrFilter;

private:
   LMDBBlockDatabase* iface_ = nullptr;
   std::shared_ptr<BDM_ScrAddrFilter> scrAddrData_;
   std::shared_ptr<Armory::Blockchain> blockchain_;
   std::shared_ptr<Armory::BlockchainData> blockchainData_;
   std::shared_ptr<BlockFiles> blockFiles_;
   std::shared_ptr<Armory::Database::Builder> dbBuilder_;
   std::shared_ptr<Armory::ZeroConf::ZeroConfContainer> zeroConfCont_;

   std::atomic_int32_t BDMstate_;
   std::exception_ptr exceptPtr_ = nullptr;

   unsigned checkTransactionCount_ = 0;
   std::shared_ptr<Armory::Threading::ThreadPool> threadPool_;
   Armory::Threading::Queue<std::shared_ptr<BDVNotificationHook>> oneTimeHooks_;
   std::promise<bool> startPromise_;
   std::shared_future<bool> startFuture_;

public:
   std::shared_ptr<Node::Core::P2P::Iface> processNode, watchNode;
   std::shared_future<bool> isReadyFuture;
   mutable std::shared_ptr<Node::Core::RPC::Iface> nodeRPC;

   std::shared_ptr<Armory::Threading::TimedQueue<
      std::unique_ptr<BDV_Notification>>> notificationQueue;

private:
   bool loadDiskState(const Armory::BDMProgress::ReportFunc&);

public:
   BlockDataManager(void);
   ~BlockDataManager(void);

   std::shared_ptr<Armory::Blockchain> blockchain(void) const;
   std::shared_ptr<Armory::BlockchainData> blockchainData(void) const;
   LMDBBlockDatabase *getIFace(void) const;
   std::shared_ptr<BlockFiles> blockFiles(void) const;
   std::shared_ptr<ScrAddrFilter> getScrAddrFilter(void) const;

   void openDatabase(void);
   bool doInitialSyncOnLoad(BdmInitMode, const Armory::BDMProgress::ReportFunc&);
   bool hasException(void) const;
   std::exception_ptr getException(void) const;

   Armory::ReorganizationState readBlkFileUpdate(void);
   Armory::Hash32 applyBlockRangeToDB(const Armory::BDMProgress::ReportFunc&,
      uint32_t, ScrAddrFilter&);
   std::pair<Armory::Hash32, Armory::Hash32> getLastScannedRange(void) const;

   void enableZeroConf(bool=false);
   void registerZcCallbacks(
      std::unique_ptr<Armory::ZeroConf::ZeroConfCallbacks>);
   void disableZeroConf(void);
   bool isZcEnabled(void) const;
   std::shared_ptr<Armory::ZeroConf::ZeroConfContainer> zeroConfCont(void) const;

   void signalStart(bool);
   bool waitOnStartSignal(void);
   void shutdown(void);
   void cleanup(void);
   bool isRunning(void) const;
   BDMState waitUntilReady(std::chrono::milliseconds) const;
   bool isReady(void) const;
   void resetDatabases(BdmInitMode);

   unsigned getCheckedTxCount(void) const;
   std::shared_ptr<Node::Status> getNodeStatus(void) const;

   void registerOneTimeHook(std::shared_ptr<BDVNotificationHook>);
   void triggerOneTimeHooks(BDV_Notification*);
};
