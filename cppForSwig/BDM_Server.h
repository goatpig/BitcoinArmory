////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2016-2026, goatpig.                                         //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#pragma once

#include <vector>
#include <map>
#include <mutex>
#include <thread>
#include <future>

#include <Utils/ArmoryErrors.h>
#include <Utils/ThreadSafeClasses.h>
#include "BlockDataViewer.h"
#include "BDV_Notification.h"

#define MAX_CONTENT_LENGTH 1024*1024*1024
#define CALLBACK_EXPIRE_COUNT 5

class BdvClient;
using BdvPtr = std::shared_ptr<BdvClient>;

namespace Armory
{
   namespace ZeroConf
   {
      class ZeroConfCallbacks_BDV;
   }

   namespace Network
   {
      class WebSocketMessagePartial;
      class Socket_WritePayload;
   }
}

struct RegistrationBatch;

///////////////////////////////////////////////////////////////////////////////
struct RpcBroadcastPacket
{
   BdvPtr bdvPtr_;
   std::shared_ptr<BinaryData> rawTx_;
};

///////////////////////////////////////////////////////////////////////////////
class BDV_Payload
{
private:
   const uint32_t messageId_;
   const bool isFlag_;
   BinaryData packetData_;
   BdvPtr bdvPtr_;
   const Armory::Types::BdvId bdvID_;
   const BinaryDataRef pubkey_;
   uint32_t messageID_ = UINT32_MAX;

public:
   BDV_Payload(BinaryData, BdvPtr, Armory::Types::BdvId, const BinaryDataRef&);
   //no data: process message msgId, already complete in the bdv's map
   BDV_Payload(uint32_t msgId, BdvPtr, Armory::Types::BdvId,
      const BinaryDataRef&);

   uint32_t getMessageID(void) const;
   uint64_t getBdvID(void) const;
   bool isFlag(void) const;
   const BinaryDataRef& getPubkey(void) const;

   const BinaryData& getData(void) const;
   BinaryData&& moveData(void);

   BdvPtr getBdvPtr(void) const;
   BdvPtr&& moveBdvPtr(void);
};

///////////////////////////////////////////////////////////////////////////////
class PushToClient
{
public:
   virtual ~PushToClient() = 0;

   virtual void push(std::unique_ptr<Armory::Network::Socket_WritePayload>) = 0;
   virtual bool isValid(void) = 0;
   virtual void shutdown(void) = 0;
};

///////////////////////////////////////////////////////////////////////////////
class PushToWSClient : public PushToClient
{
private:
   const Armory::Types::BdvId bdvID_;

public:
   PushToWSClient(const uint64_t& bdvid) :
      bdvID_(bdvid)
   {}

   void push(std::unique_ptr<Armory::Network::Socket_WritePayload>) override;
   bool isValid(void) override { return true; }
   void shutdown(void) override {}
};

///////////////////////////////////////////////////////////////////////////////
class PushToTestClient : public PushToClient
{
private:
   Armory::Threading::BlockingQueue<
      std::unique_ptr<Armory::Network::Socket_WritePayload>> notifQueue_;

public:
   void push(std::unique_ptr<Armory::Network::Socket_WritePayload>) override;
   bool isValid(void) override { return true; }
   void shutdown(void) override {}

   BinaryData getNotification(void);
};

///////////////////////////////////////////////////////////////////////////////
class BdvClient : public BlockDataViewer
{
   using NotifQueue = Armory::Threading::BlockingQueue<
      std::shared_ptr<BDV_Notification>>;
   friend class Clients;

private:
   const std::shared_ptr<NotifQueue> notifQueue_;
   std::atomic<int> running_;
   std::thread initT_;
   std::condition_variable bdmReadyCV_;
   std::mutex cvMutex_;

   const Armory::Types::BdvId bdvID_;
   std::mutex registerWalletMutex_;
   std::mutex processPacketMutex_;
   std::deque<WalletRegistrationRequest> walletRegistrationQueue_;
   std::shared_ptr<RegistrationBatch> registrationBatch_;

   std::promise<void> isReadyPromise_;
   std::shared_future<void> isReadyFuture_;

   std::atomic<unsigned> notificationProcessSpinLock_;

   std::map<unsigned, Armory::Network::WebSocketMessagePartial> messageMap_;
   std::vector<uint8_t> scratchPad_;

public:
   std::atomic<unsigned> packetProcessSpinLock;
   std::unique_ptr<PushToClient> pushToClient;

private:
   BdvClient(BdvClient&) = delete; //no copies
   void setup(void);
   std::unique_ptr<BDV_Notification_ZC> createZcNotification(
      const std::set<Armory::Types::ScrAddr>&);
   bool waitOnBDMReady(void);

public:
   BdvClient(Armory::Types::BdvId,
      std::shared_ptr<BlockDataManager>,
      std::shared_ptr<NotifQueue>);
   ~BdvClient(void);

   void startThreads(void);
   Armory::Types::BdvId getID(void) const;
   void registerWallet(WalletRegistrationRequest&);
   void processNotification(std::shared_ptr<BDV_Notification>);
   void init(void);
   void haltThreads(void);
   std::vector<uint8_t>& getScratchPad(void);
   void flagRefresh(BDV_refresh, const std::string&);
   Armory::Network::WebSocketMessagePartial preparePayload(
      std::shared_ptr<BDV_Payload>);
   uint32_t nextReadyMessageId(void) const;
};

///////////////////////////////////////////////////////////////////////////////
struct BDVMap
{
   std::map<uint64_t, BdvPtr> bdvs;
   mutable std::mutex mu;

   void add(BdvPtr);
   void del(Armory::Types::BdvId);
   BdvPtr get(Armory::Types::BdvId) const;
   std::map<Armory::Types::BdvId, BdvPtr> get(void) const;
};

////
class Clients
{
   friend class Armory::ZeroConf::ZeroConfCallbacks_BDV;

private:
   BDVMap BDVs_;
   mutable Armory::Threading::BlockingQueue<bool> gcCommands_;
   std::shared_ptr<BlockDataManager> bdm_;
   std::atomic<bool> run_;

   std::unordered_map<std::string, std::thread> controlThreads_;
   std::thread unregThread_;

   std::shared_ptr<BdvClient::NotifQueue> outerBDVNotifStack_;
   Armory::Threading::BlockingQueue<std::shared_ptr<BDV_Notification_Packet>> innerBDVNotifStack_;
   Armory::Threading::BlockingQueue<std::shared_ptr<BDV_Payload>> payloadQueue_;
   Armory::Threading::BlockingQueue<Armory::Types::BdvId> unregBDVQueue_;
   Armory::Threading::BlockingQueue<RpcBroadcastPacket> rpcBroadcastQueue_;

   std::mutex shutdownMutex_;

private:
   void bdmNotificationLoop(void);
   void bdvOuterNotificationLoop(void);
   void bdvInnerNotificationLoop(void);
   void messageParserThread(void);
   void unregisterBDVThread(void);
   void unregisterAllBDVs(void);

   void broadcastThroughRPC(void);
   void parseStandAlonePayload(std::shared_ptr<BDV_Payload>);

public:
   Clients(std::shared_ptr<BlockDataManager>);

   void init(void);
   BdvPtr get(Armory::Types::BdvId) const;
   std::set<Armory::Types::BdvId> getBdvIds(void) const;
   bool registerBDV(const std::string&, Armory::Types::BdvId);
   void unregisterBDV(Armory::Types::BdvId);
   void shutdown(void);
   std::shared_ptr<BlockDataManager> bdm(void) const;

   std::shared_ptr<BDV_Payload> snoopOnPayloadQueue(void);
   void queuePayload(std::shared_ptr<BDV_Payload>&);
   std::unique_ptr<Armory::Network::Socket_WritePayload> processCommand(
      std::shared_ptr<BDV_Payload>);
   void rpcBroadcast(RpcBroadcastPacket&);
   void p2pBroadcast(Armory::Types::BdvId, std::vector<BinaryDataRef>&);
};
