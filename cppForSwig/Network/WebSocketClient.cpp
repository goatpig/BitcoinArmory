////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2018-2026, goatpig.                                         //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include "WebSocketClient.h"
#include "LWSContext.h"
#include <Utils/BIP15x_Handshake.h>
#include <Utils/ArmoryConfig.h>
#include <Wallets/AuthorizedPeers.h>
#include "DBClientClasses.h"
#include "bdmenums.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include "capnp/BDV.capnp.h"

using namespace Armory;
using namespace Armory::Network;

////////////////////////////////////////////////////////////////////////////////
static struct lws_protocols protocols[] = {
   {
      "armory-bdm-protocol",
      WebSocketClient::lwsServiceHandler,
      sizeof(struct per_session_data__client),
      per_session_data__client::rcv_size,
      1,
      NULL,
      0
   },
   /* terminator */
   { NULL, NULL, 0, 0, 0, NULL, 0 }
};

////////////////////////////////////////////////////////////////////////////////
// WebSocketClient
WebSocketClient::WebSocketClient(const std::string& addr, port_t port,
   std::shared_ptr<NetworkPeers::ClientStore> peers, bool oneWayAuth,
   std::shared_ptr<ServerPushHandler> cbPtr) :
   SocketPrototype(addr, port, std::format("wsclient_{}", addr), false),
   servName_(std::format("{}:{}", addr, port)),
   callbackPtr_(cbPtr), peerStore_(peers)
{
   count_.store(0, std::memory_order_relaxed);
   contextPtr_.store(0, std::memory_order_release);

   if (peerStore_ == nullptr) {
      throw std::runtime_error("null peer store");
   }
   auto view = peerStore_->getView(oneWayAuth ?
      NetworkPeers::PeerType::ServerOneWay :
      NetworkPeers::PeerType::ServerTwoWay);
   bip151Connection_ = std::make_shared<BIP151Connection>(
      std::move(view), oneWayAuth);
}

WebSocketClient::~WebSocketClient()
{
   //shutdown and wait on service thread
   shutdown();
   if (serviceThr_.joinable()) {
      serviceThr_.join();
   }

   //cleanup read and write queues
   //push error message to all outstanding callbacks
   cleanup();
}

////////
SocketType WebSocketClient::type() const
{
   return SocketType::WS;
}

std::pair<unsigned, unsigned> WebSocketClient::getRekeyCount() const
{
   return std::make_pair(outerRekeyCount_, innerRekeyCount_);
}

bool WebSocketClient::running() const
{
   return run_.load(std::memory_order_relaxed) != 0;
}

////////
void WebSocketClient::pushPayload(
   std::unique_ptr<Socket_WritePayload> write_payload,
   std::shared_ptr<Socket_ReadPayload> read_payload)
{
   if (!running()) {
      throw LWS_Error("lws client down");
   }
   if (write_payload == nullptr) {
      return;
   }

   if (read_payload != nullptr) {
      //create response object
      auto response = std::make_shared<WriteAndReadPacket>(
         write_payload->id, read_payload);

      //set response id
      readPackets_.insert(make_pair(write_payload->id, move(response)));
   }
   writeSerializationQueue_.push_back(std::move(write_payload));
}

void WebSocketClient::writeService()
{
   while (true) {
      std::unique_ptr<Socket_WritePayload> message;
      try {
         message = std::move(writeSerializationQueue_.pop_front());
      } catch (const Threading::StopBlockingLoop&) {
         break;
      }

      //push packets to write queue
      if (!bip151Connection_->connectionComplete()) {
         throw LWS_Error("invalid aead state");
      }

      //check for rekey
      {
         bool needs_rekey = false;
         auto rightnow = std::chrono::system_clock::now();

         if (bip151Connection_->rekeyNeeded(message->getSerializedSize())) {
            needs_rekey = true;
         } else {
            auto time_sec = std::chrono::duration_cast<std::chrono::seconds>(
               rightnow - outKeyTimePoint_);
            if (time_sec.count() >= AEAD_REKEY_INTVERVAL_SECONDS) {
               needs_rekey = true;
            }
         }

         if (needs_rekey) {
            BinaryData rekeyPacket;
            rekeyPacket.resize(BIP151PUBKEYSIZE);
            memset(rekeyPacket.getPtr(), 0, BIP151PUBKEYSIZE);

            SerializedMessage rekey_msg;
            rekey_msg.construct(
               rekeyPacket.getDataVector(),
               bip151Connection_.get(),
               ArmoryAEAD::BIP151_PayloadType::Rekey);

            writeQueue_->push_back(rekey_msg);
            bip151Connection_->rekeyOuterSession();
            outKeyTimePoint_ = rightnow;
            ++outerRekeyCount_;
         }
      }

      SerializedMessage ws_msg;
      ws_msg.construct(std::move(message), bip151Connection_.get());
      writeQueue_->push_back(ws_msg);
   }
}

////////
struct lws_context* WebSocketClient::init()
{
   run_.store(1, std::memory_order_relaxed);
   currentReadMessage_.reset();

   //setup context
   struct lws_context_creation_info info;
   memset(&info, 0, sizeof info);

   info.port = CONTEXT_PORT_NO_LISTEN;
   info.protocols = protocols;
   info.gid = -1;
   info.uid = -1;

   //1 min ping/pong
   //info.ws_ping_pong_interval = 60;

   auto contextptr = createLwsContext(info, logCx_);
   if (contextptr == nullptr) {
      throw LWS_Error(std::format(
         "failed to create LWS context for {}", name_));
   }

   //connect to server
   struct lws_client_connect_info i;
   memset(&i, 0, sizeof(i));
   i.port = port_ == UINT16_MAX ? WEBSOCKET_PORT : port_;

   const char *prot, *p;
   char path[300];
   if (lws_parse_uri((char*)addr_.c_str(), &prot, &i.address, &i.port, &p) != 0) {
      auto errStr = std::format("failed to parse URI for {}", name_);
      LOGERR << errStr;
      throw LWS_Error(errStr);
   }

   path[0] = '/';
   lws_strncpy(path + 1, p, sizeof(path) - 1);
   i.path = path;
   i.host = i.address;
   i.origin = i.address;
   i.ietf_version_or_minus_one = -1;

   i.context = contextptr;
   i.method = nullptr;
   i.protocol = protocols[PROTOCOL_ARMORY_CLIENT].name;
   i.userdata = this;

   struct lws* wsiptr;
   //i.pwsi = &wsiptr;
   wsiptr = lws_client_connect_via_info(&i);
   wsiPtr_.store(wsiptr, std::memory_order_release);
   return contextptr;
}

bool WebSocketClient::connectToRemote()
{
   auto connectedFut = connectionReadyProm_.get_future();
   auto serviceLBD = [this](void)->void
   {
      readThr_ = std::thread([this](){ readService(); });
      writeThr_ = std::thread([this](){ writeService(); });

      auto contextPtr = init();
      contextPtr_.store(contextPtr, std::memory_order_release);
      writeQueue_ = std::make_unique<WSClientWriteQueue>(contextPtr);
      this->service(contextPtr);
   };

   serviceThr_ = std::thread(serviceLBD);
   return connectedFut.get();
}

////////
void WebSocketClient::service(lws_context* contextPtr)
{
   int n = 0;
   auto wsiPtr = (struct lws*)wsiPtr_.load(std::memory_order_acquire);
   while (run_.load(std::memory_order_relaxed) != 0 && n >= 0) {
      n = lws_service(contextPtr, 500);
      if (!currentWriteMessage_.isDone() || !writeQueue_->empty()) {
         lws_callback_on_writable(wsiPtr);
      }
   }

   contextPtr_.store(nullptr, std::memory_order_release);
   destroyLwsContext(contextPtr);
}

////////
void WebSocketClient::shutdown()
{
   if (run_.exchange(0, std::memory_order_relaxed) == 0) {
      return;
   }
   auto context = (struct lws_context*)contextPtr_.load(std::memory_order_acquire);
   if (context == nullptr) {
      return;
   }
   lws_cancel_service(context);
}

void WebSocketClient::cleanupPendingRequests()
{
   //create error message to send to all outsanding read callbacks
   capnp::MallocMessageBuilder message;
   auto payload = message.initRoot<Codec::BDV::Reply>();
   payload.setSuccess(false);
   payload.setError(std::format("{} was disconnected", name_));

   auto flat = capnp::messageToFlatArray(message);
   auto bytes = flat.asBytes();
   BinaryDataRef errPacket(bytes.begin(), bytes.end());

   BinaryWriter msgBW;
   msgBW.put_uint32_t(12 + errPacket.getSize());
   msgBW.put_uint64_t(0);
   msgBW.put_uint8_t((uint8_t)ArmoryAEAD::BIP151_PayloadType::SinglePacket);
   msgBW.put_uint8_t(0);
   msgBW.put_uint8_t(0);
   msgBW.put_uint8_t(0);
   msgBW.put_BinaryDataRef(errPacket);
   auto errMsg = msgBW.getData();

   //trigger callbacks for all outstanding query operations
   std::vector<std::thread> threads;
   auto readMap = readPackets_.clear();
   for (auto& readPair : readMap) {
      auto& msgObjPtr = readPair.second;
      auto callbackPtr = dynamic_cast<CallbackReturn_WebSocket*>(
         msgObjPtr->payload_->callbackReturn_.get());
      if (callbackPtr == nullptr) {
         continue;
      }

      //run each callback in its own thread
      threads.push_back(std::thread(
         [callbackPtr](BinaryData errReply) {
            WebSocketMessagePartial errObj;
            errObj.parsePacket(errReply);
            callbackPtr->callback(errObj);
         }, errMsg));
   }

   //wait on callback threads
   for (auto& thr : threads) {
      if (thr.joinable()) {
         thr.join();
      }
   }
}

void WebSocketClient::cleanup()
{
   writeSerializationQueue_.terminate();
   readQueue_.terminate();
   writeQueue_.reset();

   try {
      if (writeThr_.joinable()) {
         writeThr_.join();
      }
      if (readThr_.joinable()) {
         readThr_.join();
      }
   } catch (const std::system_error& e) {
      auto errStr = std::format(
         "error while joining threads during {} cleaning up: {}",
         name_, e.what());
      LOGERR << errStr;
      throw errStr;
   }

   cleanupPendingRequests();
   LOGINFO << std::format("{} was cleaned up", name_);
}

////////
int WebSocketClient::lwsServiceHandler(struct lws* wsi,
   enum lws_callback_reasons reason, void* user, void* in, size_t len)
{
   auto instance = (WebSocketClient*)user;
   switch (reason)
   {
      case LWS_CALLBACK_CLIENT_ESTABLISHED:
      {
         //ws connection established with server
         if (instance != nullptr) {
            instance->connected_.store(true, std::memory_order_release);
         }
         break;
      }

      case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
      {
         if (instance != nullptr) {
            LOGERR << std::format("connection error in {}",
               instance->name_);
         } else {
            LOGERR << "LWS connection error in unknown instance!";
         }

         if (len > 0) {
            auto errstr = (char*)in;
            LOGERR << " . error message: " << errstr;
         } else {
            LOGERR << "no error message was provided by LWS";
         }
         [[fallthrough]];
      }

      case LWS_CALLBACK_CLIENT_CLOSED:
      case LWS_CALLBACK_CLOSED:
      {
         try {
            instance->connected_.store(false, std::memory_order_release);
            try {
               instance->connectionReadyProm_.set_value(false);
            } catch (const std::future_error&) {
               //promise already set, notify of disconnection
               if (instance->callbackPtr_ != nullptr) {
                  instance->callbackPtr_->pushDisconnected(instance->name());
               }
            }
            instance->shutdown();
            instance->cleanupPendingRequests();
         } catch (const LWS_Error&) {}
         break;
      }

      case LWS_CALLBACK_CLIENT_RECEIVE:
      {
         BinaryData bdData;
         bdData.resize(len);
         memcpy(bdData.getPtr(), in, len);

         instance->readQueue_.push_back(std::move(bdData));
         break;
      }

      case LWS_CALLBACK_CLIENT_WRITEABLE:
      {
         if (instance->currentWriteMessage_.isDone()) {
            try {
               instance->currentWriteMessage_ =
                  std::move(instance->writeQueue_->pop_front());
            } catch (const Threading::IsEmpty&) {
               break;
            }
         }

         auto packet = instance->currentWriteMessage_.consumeNextPacket();
         auto body = (uint8_t*)packet.getPtr() + LWS_PRE;
         auto bytesWritten = lws_write(wsi,
            body, packet.getSize() - LWS_PRE,
            LWS_WRITE_BINARY);

         if (bytesWritten != (int)packet.getSize() - (int)LWS_PRE) {
            LOGERR << std::format(
               "{} failed to write packet of size {} bytes, sent {} instead",
               instance->name_, packet.getSize() - LWS_PRE, bytesWritten);
         }

         if (instance->currentWriteMessage_.isDone()) {
            instance->currentWriteMessage_.clear();
            instance->count_.fetch_add(1, std::memory_order_relaxed);
         }
         break;
      }

      default:
         break;
   }

   return 0;
}

////////
void WebSocketClient::readService()
{
   while (true) {
      BinaryData payload;
      try {
         payload = std::move(readQueue_.pop_front());
      } catch (const Threading::StopBlockingLoop&) {
         break;
      }

      if (!leftOverData_.empty()) {
         leftOverData_.append(payload);
         payload = std::move(leftOverData_);
         leftOverData_.clear();
      }

      if (bip151Connection_->connectionComplete()) {
         //decrypt packet
         auto result = bip151Connection_->decryptPacket(
            payload.getRef(), payload);
         if (result != 0) {
            //see WebSocketServer::processReadQueue for the explaination
            if (result <= 1048576 && result > -1) {
               leftOverData_ = std::move(payload);
               continue;
            }
            shutdown();
            return;
         }
         payload.resize(payload.getSize() - POLY1305MACLEN);
      }

      //deser packet
      if (!currentReadMessage_.parsePacket(payload)) {
         currentReadMessage_.reset();
         continue;
      }

      if (!currentReadMessage_.isReady()) {
         continue;
      }

      if (currentReadMessage_.getType() >
         ArmoryAEAD::BIP151_PayloadType::Threshold_Begin) {
         if (!processAEADHandshake(currentReadMessage_)) {
            //invalid AEAD message, kill connection
            shutdown();
            return;
         }

         currentReadMessage_.reset();
         continue;
      }

      if (bip151Connection_->getBIP150State() != BIP150State::SUCCESS) {
         LOGWARN << std::format(
            "AEAD for {} is in invalid state, dropping socket", name_);
         shutdown();
         return;
      }

      //figure out request id, fulfill promise
      auto msgid = currentReadMessage_.getId();
      switch (msgid)
      {
         case WEBSOCKET_CALLBACK_ID:
         {
            if (callbackPtr_ == nullptr) {
               currentReadMessage_.reset();
               continue;
            }

            auto msgReader = currentReadMessage_.getReader();
            callbackPtr_->parseCapnPayload(
               msgReader->getReader(), name());
            currentReadMessage_.reset();
            break;
         }

         default:
            auto readMap = readPackets_.get();
            auto iter = readMap->find(msgid);
            if (iter != readMap->end()) {
               auto& msgObjPtr = iter->second;
               auto callbackPtr = dynamic_cast<CallbackReturn_WebSocket*>(
                  msgObjPtr->payload_->callbackReturn_.get());
               if (callbackPtr == nullptr) {
                  continue;
               }

               //cleanupPendingRequests can release this request from another
               //thread, only fire the callback if we're the one removing it
               if (readPackets_.erase(msgid)) {
                  callbackPtr->callback(currentReadMessage_);
               }
               currentReadMessage_.reset();
            } else {
               LOGWARN << std::format(
                  "{} has no callback registered for msg id {}", name_, msgid);
               currentReadMessage_.reset();
            }
      }
   }
}

bool WebSocketClient::processAEADHandshake(const WebSocketMessagePartial& msgObj)
{
   auto writeData = [this](const BinaryData& payload,
      ArmoryAEAD::BIP151_PayloadType type, bool encrypt)
   {
      SerializedMessage msg;
      BIP151Connection* connPtr = nullptr;
      if (encrypt) {
         connPtr = bip151Connection_.get();
      }
      msg.construct(payload.getDataVector(), connPtr, type);
      writeQueue_->push_back(msg);
   };

   if (serverPubkeyProm_ != nullptr) {
      //wait on server pubkey announce ACK/nACK
      auto fut = serverPubkeyProm_->get_future();
      valid1WayServerKey_ = fut.get();
      serverPubkeyProm_.reset();
   }

   //auth type sanity checks & setup
   auto msgbdr = msgObj.getSingleBinaryMessage();
   switch (msgObj.getType())
   {
      case ArmoryAEAD::BIP151_PayloadType::PresentPubKey:
      {
         serverPubkeyAnnounce_ = true;

         /*packet is server's pubkey, do we have it?*/
         if (!bip151Connection_->isOneWayAuth()) {
            LOGERR << std::format(
               "{} is trying to connect to 1-way server as a 2-way client!",
               name_);
            return false;
         }

         if (!bip151Connection_->havePublicKey(msgbdr, servName_)) {
            //we don't have this key, setup promise and prompt user
            serverPubkeyProm_ = std::make_shared<std::promise<bool>>();
            promptUser(msgbdr, servName_);
         }
         return true;
      }

      case ArmoryAEAD::BIP151_PayloadType::EncInit:
      {
         if (bip151Connection_->isOneWayAuth() && !serverPubkeyAnnounce_) {
            LOGERR << std::format(
               "{} is trying to connect to 2-way server as 1-way client!", name_);
            return false;
         }
         break;
      }

      default:
         break;
   }

   //regular client side AEAD handshake processing
   auto status = ArmoryAEAD::BIP15x_Handshake::clientSideHandshake(
      bip151Connection_.get(), servName_,
      msgObj.getType(), msgbdr, writeData);

   switch (status)
   {
      case ArmoryAEAD::HandshakeState::StepSuccessful:
         return true;

      case ArmoryAEAD::HandshakeState::RekeySuccessful:
      {
         ++innerRekeyCount_;
         return true;
      }

      case ArmoryAEAD::HandshakeState::Completed:
      {
         outKeyTimePoint_ = std::chrono::system_clock::now();

         //flag connection as ready
         connectionReadyProm_.set_value(true);
         return true;
      }

      default:
         return false;
   }
}

////////
void WebSocketClient::addPublicKey(const SecureBinaryData& pubkey, bool oneWay)
{
   NetworkPeers::PeerKey serverKey{pubkey, oneWay ?
      NetworkPeers::PeerType::ServerOneWay :
      NetworkPeers::PeerType::ServerTwoWay
   };
   peerStore_->addPeer(serverKey, {std::format("{}:{}", addr_, port_)}, {});
}

void WebSocketClient::setPubkeyPromptLambda(
   const std::function<bool(const BinaryData&)>& lbd)
{
   userPromptLambda_ = lbd;
}

bool WebSocketClient::valid1WayServerKey() const
{
   return valid1WayServerKey_;
}

void WebSocketClient::promptUser(
   const BinaryDataRef& keyRef, const std::string& name)
{
   //is prompt lambda set?
   if (!userPromptLambda_) {
      serverPubkeyProm_->set_value(false);
      return;
   }

   //create lambda to handle user prompt
   auto promptLbd = [this, key_copy=SecureBinaryData{keyRef}, name]()
   {
      if (this->userPromptLambda_(key_copy)) {
         //the lambda returns true, the user accepted the key, add it to peers
         this->addPublicKey(key_copy, true);
         serverPubkeyProm_->set_value(true);
      } else {
         //otherwise, we still have to set the promise so that the auth
         //challenge leg can progress
         serverPubkeyProm_->set_value(false);
      }
   };

   //run prompt in new thread
   std::thread thr(promptLbd);
   if (thr.joinable()) {
      thr.detach();
   }
}

///////////////////////////////////////////////////////////////////////////////
// WSClientWriteQueue
void WSClientWriteQueue::push_back(SerializedMessage& msg)
{
   writeQueue_.push_back(std::move(msg));
   lws_cancel_service(contextPtr_);
}

SerializedMessage WSClientWriteQueue::pop_front()
{
   return writeQueue_.pop_front();
}

bool WSClientWriteQueue::empty() const
{
   return writeQueue_.count() == 0;
}
