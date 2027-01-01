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

#include "BDM_mainthread.h"
#include <Utils/ArmoryConfig.h>
#include <BlockchainDatabase/BlockUtils.h>
#include <ZeroConf/Parser.h>
#include <Node/BitcoinP2P.h>
#include <Node/RPC.h>
#include "BDV_Notification.h"

using namespace Armory;

BlockDataManagerThread::BlockDataManagerThread()
{
   pimpl = std::make_unique<BlockDataManagerThreadImpl>();
   pimpl->bdm = std::make_shared<BlockDataManager>();
}

BlockDataManagerThread::~BlockDataManagerThread()
{
   if (pimpl == nullptr) {
      return;
   }
   if (pimpl->run) {
      LOGERR << "Destroying BlockDataManagerThread without shutting down first";
   } else {
      pimpl.reset();
   }
}

void BlockDataManagerThread::start(BdmInitMode mode)
{
   pimpl->mode = mode;
   pimpl->run = true;
   pimpl->bdm->isReadyFuture = pimpl->readyPromise.get_future();
   pimpl->tID = std::thread([this](){ this->run(); });
}

std::shared_ptr<BlockDataManager> BlockDataManagerThread::bdm()
{
   return pimpl->bdm;
}

bool BlockDataManagerThread::shutdown()
{
   if (pimpl == nullptr) {
      return false;
   }
   if (pimpl->tID.joinable()) {
      //the thread clears the run flag when the init fails, the nodes and the
      //other threads still have to be stopped then
      pimpl->run = false;
      pimpl->bdm->shutdown();

      //let the bdm thread exit before its db and builder are freed
      join();
      pimpl->bdm->cleanup();
   }

   join();
   return true;
}

bool BlockDataManagerThread::failed() const
{
   return pimpl->failure;
}

void BlockDataManagerThread::join()
{
   if (pimpl->tID.joinable()) {
      pimpl->tID.join();
   }
}

void BlockDataManagerThread::run()
{
   const auto bdm = this->bdm();

   //node status notif callback
   auto updateNodeStatusLambda = [queue=bdm->notificationQueue]()
   {
      try {
         auto notifPtr = std::make_unique<BDV_Notification_UpdateNodeStatus>();
         queue->push_back(std::move(notifPtr));
      } catch (const std::exception& e) {
         LOGERR << "Can't get node status: " << e.what();
      }
   };

   //new block parsing helper
   auto updateChainLambda = [bdm]()
   {
      LOGDEBUG << "readBlkFileUpdate";
      auto reorgState = bdm->readBlkFileUpdate();
      if (reorgState.hasNewTop) {
         //purge zc container
         std::shared_ptr<ZeroConf::ZcPurgePacket> purgePacket = nullptr;
         if (Config::DBSettings::enableZC()) {
            auto purgeFuture = bdm->zeroConfCont()->pushNewBlockNotification(
               reorgState);
            try {
               purgePacket = purgeFuture.get();
            } catch (const std::future_error&) {
               //zc was shut down before the purge was queued
            }
         }

         //notify bdvs
         auto notifPtr = std::make_unique<BDV_Notification_NewBlock>(
            std::move(reorgState), purgePacket);
         bdm->triggerOneTimeHooks(notifPtr.get());
         bdm->notificationQueue->push_back(std::move(notifPtr));

         LOGINFO << std::format("found new top!\n  hash: {}\n  height: {}",
            reorgState.newTop->getThisHash().toHexStr(),
            reorgState.newTop->getBlockHeight());
      }
   };

   //tell the clients the db can't start, this shuts it down too
   auto reportError = [this, queue=bdm->notificationQueue](
      const std::string& errStr)
   {
      LOGERR << errStr;
      pimpl->failure = true;
      queue->push_back(std::make_unique<BDV_Notification_Error>(
         BDV_NOTIF_BROADCAST, BDM_FATAL_ERROR_CODE, BinaryData{}, errStr));
   };

   //state enum
   enum class Sequence : int
   {
      INIT,
      WAIT_ON_CHAIN_SYNC,
      CONNECT_P2P,
      WAIT_ON_START_SIGNAL,
      SYNC_DB,
      ENABLE_ZC,
      BDM_ERROR,
      //the db is ready in the states from here on
      BDM_READY,
      EXIT
   };

   //bdmThread star sequence
   auto bdmStep = Sequence::INIT;
   while (pimpl->run) {
      switch (bdmStep)
      {
         case Sequence::INIT:
         {
            try {
               if (bdm->hasException()) {
                  std::rethrow_exception(bdm->getException());
               }
               bdm->openDatabase();
            } catch (const std::exception& e) {
               if (Config::NetworkSettings::ephemeralPeers()) {
                  //the client of an automated db isn't there yet. If it never
                  //comes the server shuts down, which signals this too
                  bdm->waitOnStartSignal();
               }
               reportError(std::format("error during bdm init: {}", e.what()));
               bdmStep = Sequence::BDM_ERROR;
               break;
            }

            //connect to node as async, no need to wait for a succesful
            //connection to init the DB
            bdmStep = Sequence::WAIT_ON_CHAIN_SYNC;
            break;
         }

         case Sequence::WAIT_ON_CHAIN_SYNC:
         {
            //try to connect to RPC, wait on chain sync if successful
            try {
               LOGINFO << "Waiting on node sync";
               bdm->nodeRPC->waitOnChainSync(
                  updateNodeStatusLambda,
                  Config::DBSettings::automatedNode()
               );
            } catch (const std::exception& e) {
               LOGWARN << "Error occured while querying the RPC for sync status";
               LOGWARN << "Message: " << e.what();
            }

            bdmStep = Sequence::CONNECT_P2P;
            break;
         }

         case Sequence::CONNECT_P2P:
         {
            bdm->processNode->connectToNode(true);
            bdm->processNode->registerNodeStatusCallback(
               updateNodeStatusLambda);
            bdm->watchNode->connectToNode(true);

            bdmStep = Sequence::WAIT_ON_START_SIGNAL;
            break;
         }

         case Sequence::WAIT_ON_START_SIGNAL:
         {
            if (Config::NetworkSettings::ephemeralPeers()) {
               //this is an automated db instance, wait on the master's signal
               //to start the db scan
               LOGINFO << "waiting on start signal from master";
               if (!bdm->waitOnStartSignal()) {
                  LOGINFO << "master signaled to shutdown";
                  bdmStep = Sequence::BDM_ERROR;
                  break;
               } else {
                  LOGINFO << "master signaled to start operations";
               }
            }
            bdmStep = Sequence::SYNC_DB;
            break;
         }

         case Sequence::SYNC_DB:
         {
            const auto loadProgress = [queue=bdm->notificationQueue](
               const BDMProgress::Tick& tick)
            {
               //pass empty walletID for main build&scan calls
               auto notifPtr = std::make_unique<BDV_Notification_Progress>(
                  tick, std::vector<std::string>{}
               );
               queue->push_back(std::move(notifPtr));
            };

            try {
               if (!bdm->doInitialSyncOnLoad(pimpl->mode, loadProgress)) {
                  throw std::runtime_error("scan failed, restart to repair");
               }
               bdmStep = Sequence::ENABLE_ZC;
            } catch (const std::exception& e) {
               reportError(std::format("failed to load the chain from {}: {}",
                  Config::Pathing::blkFilePath().string(), e.what()));
               bdmStep = Sequence::BDM_ERROR;
            }
            break;
         }

         case Sequence::ENABLE_ZC:
         {
            if (Config::DBSettings::enableZC()) {
               if (Config::DBSettings::clearMempool()) {
                  LOGINFO << "clear mempool: on";
               }
               bdm->enableZeroConf(Config::DBSettings::clearMempool());
            }
            pimpl->readyPromise.set_value(true);
            bdmStep = Sequence::BDM_READY;
            break;
         }

         case Sequence::BDM_READY:
         {
            auto newBlockStack = bdm->processNode->getInvBlockStack();
            try {
               //wait on a new block InvEntry, blocking is on
               auto invVec = newBlockStack->pop_front();

               bool hasNewBlocks = true;
               while (hasNewBlocks) {
                  //check blocks on disk, update chain state accordingly
                  updateChainLambda();
                  hasNewBlocks = false;

                  while (true) {
                     /*
                     More new blocks may have appeared while we were parsing the
                     current batch. The chain update code will grab as many blocks
                     as it sees in a single call. Therefor, while N new blocks
                     generate N new block notifications, a single call to
                     updateChainLambda would cover them all.

                     updateChainLambda is an expensive call and it is unnecessary to
                     run it as many times as we have pending new block notifications.
                     The notifications just indicate that updateChainLamda should be
                     ran, not how often. Hence after a run to updateChainLambda, we
                     want to deplete the block notification queue, run
                     updateChainLambda one more time for good measure, and break out
                     of the inner, non blocking queue wait loop once it is empty.

                     The outer blocking queue wait will then once again act as the
                     signal to check the chain and deplete the queue
                     */

                     try {
                        //wait on new block entry, do not block for the inner loop
                        invVec = move(newBlockStack->pop_front(false));
                        hasNewBlocks = true;
                     } catch (const Threading::IsEmpty&) {
                        break;
                     }
                  }
               }
            } catch (const Threading::StopBlockingLoop&) {
               bdmStep = Sequence::EXIT;
            }
            break;
         }

         case Sequence::BDM_ERROR:
         case Sequence::EXIT:
         {
            pimpl->run = false;
            break;
         }
      }
   }

   /*
   ENABLE_ZC sets the ready promise on the way to BDM_READY. shutdown()
   clears the run flag before it terminates the new block queue, so a busy
   thread can leave the loop in BDM_READY as well as EXIT: the promise is
   set by then. Ending before BDM_READY means the db never got ready (an
   init error, or a shutdown before ENABLE_ZC).
   */
   if (bdmStep < Sequence::BDM_READY) {
      pimpl->readyPromise.set_value(false);
      LOGERR << "bdm thread failed with status: " << (int)bdmStep;
   } else {
      LOGINFO << "bdm thread exited gracefully";
   }
}
