////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2016-2026, goatpig.                                         //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#pragma once

#include <string>
#include <memory>
#include <atomic>
#include <vector>
#include <list>

#include <Utils/ThreadSafeClasses.h>
#include <Utils/BinaryData.h>
#include <Network/SocketService.h>
#include <libwebsockets.h>

#define SERVER_AUTH_PEER_FILENAME "server.peers"

class SecureBinaryData;
class Clients;
class BlockDataManager;
class BIP151Connection;
struct AuthPeersLambdas;
struct btc_pubkey_;

namespace Armory
{
   namespace Wallets
   {
      namespace IO
      {
         struct ReadOnlyFileParams;
      }
   }

   namespace Network
   {
      class Socket_WritePayload;
      class SerializedMessage;
   }

   namespace NetworkPeers
   {
      class ServerStore;
      class PeerStoreView;
   }
}

///////////////////////////////////////////////////////////////////////////////
struct per_session_data__http {
   lws_fop_fd_t fop_fd;
};

struct per_session_data__bdv {
   static const unsigned rcv_size = 8000;
   uint64_t id_;
};

enum demo_protocols {
   /* always first */
   PROTOCOL_HTTP = 0,

   PROTOCOL_ARMORY_BDM,

   /* always last */
   DEMO_PROTOCOL_COUNT
};

int callback_http(struct lws *wsi, enum lws_callback_reasons reason, void *user,
   void *in, size_t len);

///////////////////////////////////////////////////////////////////////////////
struct BDV_packet
{
   uint64_t bdvID_;
   BinaryData data_;

   BDV_packet(const uint64_t& id) :
      bdvID_(id)
   {}
};

///////////////////////////////////////////////////////////////////////////////
struct PendingMessage
{
   const uint64_t id;
   std::unique_ptr<Armory::Network::Socket_WritePayload> payload;

   PendingMessage(uint64_t,
      std::unique_ptr<Armory::Network::Socket_WritePayload>);
};

///////////////////////////////////////////////////////////////////////////////
class WebSocketServer;

class ClientConnection
{
public:
   struct lws *wsiPtr_ = nullptr;

private:
   const uint64_t id_;

   //the connection map stores copies of this object: the state that is
   //written after the connection is set up lives behind shared_ptrs, so
   //every copy sees it
   std::shared_ptr<BinaryData> readLeftOverData_;

public:
   std::shared_ptr<BIP151Connection> bip151Connection_;
   std::shared_ptr<std::atomic<unsigned>> writeLock_, readLock_;
   std::shared_ptr<std::chrono::time_point<std::chrono::system_clock>>
      outKeyTimePoint_;
   std::shared_ptr<std::atomic<int>> run_;

   std::shared_ptr<Armory::Threading::Queue<BinaryData>> readQueue_;

private:
   void processAEADHandshake(BinaryData, WebSocketServer*);

public:
   ClientConnection(struct lws*, uint64_t,
      std::unique_ptr<Armory::NetworkPeers::PeerStoreView>, bool);

   void closeConnection(WebSocketServer*) const;
   void processReadQueue(std::shared_ptr<Clients>, WebSocketServer*);
   bool isMaster(void) const;
};

////////
class WebSocketServer
{
   friend class ClientConnection;

private:
   Armory::Threading::BlockingQueue<std::shared_ptr<BDV_packet>> packetQueue_;
   Armory::Threading::TransactionalMap<uint64_t, ClientConnection> clientStateMap_;
   Armory::Threading::BlockingQueue<uint64_t> clientConnectionInterruptQueue_;

   static BinaryData masterPubkey_;
   static std::atomic<WebSocketServer*> instance_;
   static std::mutex mu_;
   static BinaryData encInitPacket_;
   static Armory::Threading::BlockingQueue<std::unique_ptr<PendingMessage>> writeHeap_;

   std::shared_ptr<Clients> clients_;
   std::atomic<unsigned> run_;


   std::shared_ptr<Armory::NetworkPeers::ServerStore> peerStore_;
   std::map<struct lws*, std::list<std::list<BinaryData>>> writeMap_;
   lws_context* contextPtr_ = nullptr;
   lws_log_cx_t logCx_{};
   Armory::Threading::Queue<std::pair<struct lws*, std::list<BinaryData>>> writeQueue_;

   std::set<struct lws*> pendingWrites_;
   std::set<struct lws*>::const_iterator pendingWritesIter_;

   //ids of the connections to close, filled by closeConnection
   Armory::Threading::Queue<uint64_t> closeQueue_;

   //default to 2-way auth
   bool oneWayAuth_ = false;
   std::atomic<bool> masterIsConnected_;

private:
   void initPeerStore(std::shared_ptr<Armory::NetworkPeers::ServerStore>);
   void webSocketService(int);
   void commandThread(void);

   void prepareWriteThread(void);
   void closeClientConnection(uint64_t);
   void clientInterruptThread(void);
   void updateWriteMap(void);
   void closeDroppedConnections(void);
   void writeToSocket(struct lws*, Armory::Network::SerializedMessage&);

   static WebSocketServer* getInstance(void);

public:
   WebSocketServer(void);

   static int lwsServiceHandler(
      struct lws*, enum lws_callback_reasons,
      void*, void*, size_t);

   static void init(void);
   static void initPeerStore(const Armory::Wallets::IO::ReadOnlyFileParams&);
   static void start(std::shared_ptr<Clients>);
   static void shutdown(void);
   static bool isMasterKey(BinaryDataRef);

   static void write(const uint64_t&,
      std::unique_ptr<Armory::Network::Socket_WritePayload>);
   static void dropConnection(const uint64_t&);

   std::shared_ptr<const std::map<uint64_t, ClientConnection>>
      getConnectionStateMap(void) const;
   void addId(const uint64_t&, struct lws*);
   void eraseId(const uint64_t&, struct lws*);
};
