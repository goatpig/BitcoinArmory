////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2016-2026, goatpig.                                         //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include "BDM_Server.h"
#include <Utils/ArmoryErrors.h>
#include <Utils/ArmoryConfig.h>
#include <Utils/DBUtils.h>
#include <BlockchainDatabase/BlockUtils.h>
#include <BlockchainDatabase/lmdb_wrapper.h>
#include <BlockchainDatabase/BlockchainData.h>
#include <BlockchainDatabase/txio.h>
#include <BlockchainDatabase/StoredBlockObj.h>
#include <ZeroConf/Parser.h>
#include <ZeroConf/Utils.h>
#include <ZeroConf/Notifications.h>
#include <Network/SocketWritePayload.h>
#include <Network/WebSocketMessage.h>
#include <Node/Status.h>
#include <Node/RPC.h>

#include "Server.h"
#include "BtcWallet.h"

#include <capnp/message.h>
#include <capnp/serialize.h>
#include <kj/exception.h>
#include "capnp/BDV.capnp.h"

using namespace Armory;
using namespace std::chrono_literals;

#define BDVID_LENGTH    8
#define SCRATCHPAD_SIZE 4048

namespace {
   uint32_t readMessageId(const BinaryData& packet) {
      if (!packet.empty()) {
         return Network::WebSocketMessagePartial::readMessageId(packet);
      }
      return UINT32_MAX;
   }

   std::unique_ptr<Network::Socket_WritePayload> makeErrorReply(
      uint32_t msgId, const std::string& errStr)
   {
      auto builder = std::make_unique<capnp::MallocMessageBuilder>();
      auto reply = builder->initRoot<Codec::BDV::Reply>();
      reply.setMsgId(msgId);
      reply.setSuccess(false);
      reply.setError(errStr);
      return std::make_unique<Network::WritePayload_Capnp>(
         msgId, std::move(builder), std::vector<uint8_t>{});
   }

   //a request whose message does not decode, see decodeRequest
   class UndecodableRequest : public std::runtime_error
   {
   public:
      using std::runtime_error::runtime_error;
   };

   struct DecodedRequest
   {
      std::unique_ptr<capnp::MessageReader> reader;
      Codec::BDV::Request::Reader request;
   };

   /*
   capnp only checks the parts of a message that get read, so a request
   that does not decode would fail somewhere down its handler, among the
   handler's own errors. Walk all of it before anything acts on it.

   The walk checks the structure of the message (segment table, pointer
   bounds, nesting, size), not that each pointer is of the kind its field
   has in the schema: that still fails in the handler, with an error reply.
   */
   DecodedRequest decodeRequest(const Network::CapnpReader& msgReader)
   {
      try {
         DecodedRequest result;
         result.reader = msgReader.getReader();
         result.request = result.reader->getRoot<Codec::BDV::Request>();
         result.request.totalSize();
         return result;
      } catch (const kj::Exception& e) {
         throw UndecodableRequest(e.getDescription().cStr());
      }
   }

   /////////////////////////////////////////////////////////////////////////////
   using namespace Armory::Codec::BDV;

   void txioToCapn(const TxIOPair& txio,
      Codec::Types::TxioPair::Builder& capnTxio)
   {
      capnTxio.setAmount(txio.getAmount());
      capnTxio.setTxOut(txio.getTxIOKeyOfOutput());
      capnTxio.setTxIn(txio.getTxIOKeyOfInput());
      capnTxio.setTxTime(txio.getTxTime());
      const auto& scrAddr = txio.getScrAddr();
      capnTxio.setScrAddr(capnp::Data::Builder(
         (uint8_t*)scrAddr.getPtr(), scrAddr.getSize()));
      capnTxio.setRbf(txio.isRBF());
      capnTxio.setChained(txio.isChained());
   }

   ////
   struct ReplyBuilder
   {
      std::unique_ptr<capnp::MallocMessageBuilder> builder = nullptr;

      static ReplyBuilder getNew(std::shared_ptr<BdvClient> bdv)
      {
         if (bdv == nullptr) {
            throw std::runtime_error("null bdv");
         }
         auto& scratchPad = bdv->getScratchPad();
         kj::ArrayPtr arrayPtr(
            reinterpret_cast<capnp::word*>(scratchPad.data()),
            scratchPad.size() / sizeof(capnp::word));
         return ReplyBuilder {
            std::make_unique<capnp::MallocMessageBuilder>(
               arrayPtr, capnp::AllocationStrategy::FIXED_SIZE),
         };
      }

      void setError(const std::string& errStr)
      {
         if (builder == nullptr) {
            throw std::runtime_error("builder is not initialized");
         }
         auto reply = builder->getRoot<Codec::BDV::Reply>();
         reply.setError(errStr);
         reply.setSuccess(false);
      }

      bool isValid() const
      {
         return builder != nullptr;
      }
   };

   ////
   ReplyBuilder parseBDVCommand(
      BdvRequest::Reader request,
      std::shared_ptr<BdvClient> bdv,
      uint32_t msgId)
   {
      auto prepareReply = [&msgId](ReplyBuilder& rp)
         ->Codec::BDV::BdvReply::Builder
      {
         auto reply = rp.builder->initRoot<Codec::BDV::Reply>();
         reply.setMsgId(msgId);
         reply.setSuccess(true);
         return reply.initBdv();
      };

      switch (request.which())
      {
         case BdvRequest::Which::GET_TXS_BY_HASH:
         case BdvRequest::Which::GET_TXS_BY_KEY:
         case BdvRequest::Which::GET_TXIOS:
         {
            //these read the chain and the db, reject them until the bdm is
            //ready. Wallet registration and goOnline are queued until then
            if (bdv->bdm()->waitUntilReady(0ms) != BDMState::Ready) {
               auto builder = ReplyBuilder::getNew(bdv);
               prepareReply(builder);
               builder.setError("bdm is not ready");
               return builder;
            }
            break;
         }

         default:
            break;
      }

      switch (request.which())
      {
         case BdvRequest::Which::REGISTER_WALLET:
         {
            auto walletRequest = request.getRegisterWallet();
            std::string walletId{walletRequest.getWalletId()};

            auto capnAddresses = walletRequest.getAddresses();
            std::vector<Types::ScrAddr> addresses;
            addresses.reserve(capnAddresses.size());
            for (auto capnAddr : capnAddresses) {
               auto addrBody = capnAddr.getBody();
               addresses.emplace_back(
                  Types::ScrAddr{addrBody.begin(), addrBody.end()});
            }

            WalletRegistrationRequest regReq(walletId,
               addresses, walletRequest.getIsNew()
            );
            bdv->registerWallet(regReq);
            auto builder = ReplyBuilder::getNew(bdv);
            prepareReply(builder);
            return builder;
         }

         case BdvRequest::Which::UNREGISTER_WALLET:
         {
            auto wltId = std::string(request.getUnregisterWallet());
            bdv->unregisterWallet(wltId);
            break;
         }

         case BdvRequest::Which::GO_ONLINE:
         {
            bdv->startThreads();
            break;
         }

         case BdvRequest::Which::GET_TXS_BY_HASH:
         {
            auto db = bdv->getDB();
            auto blockData = bdv->bdm()->blockchainData();
            auto txHashList = request.getGetTxsByHash();
            std::map<Types::TxKey, Tx> results;
            std::set<Types::TxHash> possibleZcHashes;
            for (auto txHash : txHashList) {
               BinaryDataRef hashBdr(txHash.begin(), txHash.end());
               try {
                  auto txKey = db->getDBKeyForHash(hashBdr);
                  if (!Types::isTxKeyValid(txKey)) {
                     //no known mined tx for this hash, maybe it's a zc?
                     possibleZcHashes.emplace(hashBdr);
                     continue;
                  }
                  auto tx = bdv->bdm()->blockchainData()->getTx(txKey);
                  results.emplace(txKey, std::move(tx));
               } catch (const TxHintCollision& collision) {
                  //multiple candidates for this hash, look for a match
                  try {
                     auto solution = blockData->resolveTxHintCollision(collision);
                     //we have a hard match
                     results.emplace(solution.txKey, std::move(solution.tx));
                  } catch (const NoSolutionException&) {
                     //no known mined tx for this hash, maybe it's a zc?
                     possibleZcHashes.emplace(hashBdr);
                  }
               }
            }

            //there is no snapshot until the first zc
            auto mempool = bdv->zcContainer()->getSnapshot();
            if (!possibleZcHashes.empty() && mempool != nullptr) {
               for (const auto& txHash : possibleZcHashes) {
                  auto zcKey = mempool->getKeyForHash(txHash);
                  if (!Types::isTxKeyValid(zcKey)) {
                     //we don't know this txhash, ignore
                     continue;
                  }
                  auto zcTx = mempool->getTxByKey(zcKey);
                  results.emplace(zcKey, zcTx->getTxObj());
               }
            }

            auto builder = ReplyBuilder::getNew(bdv);
            auto bdvReply = prepareReply(builder);
            auto capnTxs = bdvReply.initGetTxsByHash(results.size());
            unsigned txCount = 0;
            for (const auto& tx : results) {
               auto capnTx = capnTxs[txCount++];
               capnTx.setRaw(capnp::Data::Builder(
                  (uint8_t*)tx.second.getPtr(), tx.second.getSize()
               ));
               capnTx.setKey(tx.first);
               capnTx.setIsChainedZc(tx.second.isChained());
               capnTx.setIsRbf(tx.second.isRBF());
               capnTx.setTxTime(tx.second.getTxTime());
            }
            return builder;
         }

         case BdvRequest::GET_TXS_BY_KEY:
         {
            auto txKeyList = request.getGetTxsByKey();
            std::map<Types::TxKey, Tx> results;
            std::vector<Types::TxKey> zcKeys;
            zcKeys.reserve(txKeyList.size());
            for (auto txKey : txKeyList) {
               if (Types::isThisATxIOKey(txKey)) {
                  continue;
               }
               if (!Types::isThisAZCKey(txKey)) {
                  try {
                     auto tx = bdv->bdm()->blockchainData()->getTx(txKey);
                     results.emplace(txKey, std::move(tx));
                  } catch (const std::exception&) {
                     //could not get the tx, ignore
                  }
               } else {
                  zcKeys.emplace_back(txKey);
               }
            }

            auto mempool = bdv->zcContainer()->getSnapshot();
            if (!zcKeys.empty() && mempool != nullptr) {
               for (auto zcKey : zcKeys) {
                  auto tx = mempool->getTxByKey(zcKey);
                  if (tx != nullptr) {
                     results.emplace(zcKey, tx->getTxObj());
                  }
               }
            }

            auto builder = ReplyBuilder::getNew(bdv);
            auto bdvReply = prepareReply(builder);
            auto capnTxs = bdvReply.initGetTxsByKey(results.size());
            unsigned txCount = 0;
            for (const auto& tx : results) {
               auto capnTx = capnTxs[txCount++];
               capnTx.setRaw(capnp::Data::Builder(
                  (uint8_t*)tx.second.getPtr(), tx.second.getSize()
               ));
               capnTx.setKey(tx.first);
               capnTx.setIsChainedZc(tx.second.isChained());
               capnTx.setIsRbf(tx.second.isRBF());
               capnTx.setTxTime(tx.second.getTxTime());
            }
            return builder;
         }

         case BdvRequest::Which::GET_TXIOS:
         {
            auto fromHeight = request.getGetTxios();
            auto txioMap = bdv->getTxioForRange(fromHeight);
            auto zcTxioMap = bdv->getZcTxios();

            auto builder = ReplyBuilder::getNew(bdv);
            auto bdvReply = prepareReply(builder);
            auto txiosReply = bdvReply.initGetTxios(
               txioMap.size() + zcTxioMap.size());
            unsigned i=0;
            for (const auto& txioPair : txioMap) {
               auto capnTxio = txiosReply[i++];
               txioToCapn(txioPair.second, capnTxio);
            }
            for (const auto& txioPair : zcTxioMap) {
               auto capnTxio = txiosReply[i++];
               txioToCapn(*txioPair.second, capnTxio);
            }
            return builder;
         }

         default:
            auto builder = ReplyBuilder::getNew(bdv);
            prepareReply(builder);
            builder.setError("invalid bdv request");
            return builder;
      }

      return {};
   }

   ReplyBuilder parseWalletCommand(
      WalletRequest::Reader request,
      std::shared_ptr<BdvClient> bdv,
      uint32_t msgId)
   {
      auto prepareReply = [&msgId](ReplyBuilder& rp)
         ->Codec::BDV::WalletReply::Builder
      {
         auto reply = rp.builder->initRoot<Codec::BDV::Reply>();
         reply.setMsgId(msgId);
         reply.setSuccess(true);
         return reply.initWallet();
      };

      //get the wallet ptr, doubles as a sanity check
      std::string walletId(request.getWalletId());
      auto wltPtr = bdv->getWallet(walletId);
      if (wltPtr == nullptr) {
         auto builder = ReplyBuilder::getNew(bdv);
         prepareReply(builder);
         builder.setError("unknown wallet");
         return builder;
      }

      //switch on the method
      switch (request.which())
      {
         case WalletRequest::Which::UNREGISTER_ADDRESSES:
         {
            auto capnAddrs = request.getUnregisterAddresses();
            std::set<BinaryDataRef> addresses;
            for (auto capnAddr : capnAddrs) {
               auto addrBody = capnAddr.getBody();
               addresses.emplace(addrBody.begin(), addrBody.end());
            }

            //unregister the addresses
            wltPtr->unregisterAddresses(addresses);

            //push refersh notif for the wallet
            bdv->flagRefresh(BDV_registrationCompleted, walletId);
            break;
         }

         default:
            auto builder = ReplyBuilder::getNew(bdv);
            prepareReply(builder);
            builder.setError("invalid wallet request");
            return builder;
      }

      return {};
   }

   ////
   ReplyBuilder parseRequest(Request::Reader& request,
      unsigned msgId, std::shared_ptr<BdvClient> bdv)
   {
      switch (request.which())
      {
         case Request::Which::BDV:
            return parseBDVCommand(request.getBdv(), bdv,
               request.getMsgId());

         case Request::Which::WALLET:
            return parseWalletCommand(request.getWallet(), bdv,
               request.getMsgId());

         default:
            auto builder = ReplyBuilder::getNew(bdv);
            auto reply = builder.builder->initRoot<Codec::BDV::Reply>();
            reply.setMsgId(msgId);
            reply.setSuccess(false);
            reply.setError("invalid request");
            return builder;
      }
   }

   ////
   std::unique_ptr<capnp::MessageBuilder> parseStaticRequest(
      StaticRequest::Reader& request, unsigned msgId, Clients* clients,
      Types::BdvId bdvId, BinaryDataRef pubkey)
   {
      auto result = std::make_unique<capnp::MallocMessageBuilder>();
      auto reply = result->initRoot<Codec::BDV::Reply>();
      reply.setMsgId(msgId);
      reply.setSuccess(true);
      auto staticReply = reply.getStatic();

      switch (request.which())
      {
         case StaticRequest::Which::START:
         {
            if (!WebSocketServer::isMasterKey(pubkey)) {
               //only a client that completed a 2-way AEAD handshake with
               //the peers db master key can call this method
               break;
            }
            clients->bdm()->signalStart(true);
            return nullptr;
         }

         case StaticRequest::Which::SHUTDOWN:
         {
            if (!WebSocketServer::isMasterKey(pubkey)) {
               //only a client that completed a 2-way AEAD handshake with
               //the peers db master key can call this method
               break;
            }

            //run shutdown sequence in its own thread so that the server listen
            //loop can exit properly.
            clients->bdm()->signalStart(false);
            std::thread shutdownThr([]{ WebSocketServer::shutdown(); });
            if (shutdownThr.joinable()) {
               shutdownThr.detach();
            }
            return nullptr;
         }

         case StaticRequest::Which::REGISTER:
         {
            std::string magicWord(request.getMagicWord());
            if (!clients->registerBDV(magicWord, bdvId)) {
               reply.setSuccess(false);
               reply.setError("failed registration");
            } else {
               //we should NOT return the bdvId, it's the
               //lws context ptr for the connection
            }
            break;
         }

         case StaticRequest::Which::GET_NODE_STATUS:
         {
            auto nodeStatus = clients->bdm()->getNodeStatus();
            auto nodeReply = staticReply.initGetNodeStatus();
            nodeReply.setNode(
               (Codec::Types::NodeStatus::NodeState)nodeStatus->state);
            nodeReply.setIsSW(nodeStatus->segWitEnabled);
            nodeReply.setRpc(
               (Codec::Types::NodeStatus::RpcState)nodeStatus->rpcState);

            auto chainNotif = nodeReply.initChain();
            chainNotif.setChainState((Codec::Types::ChainStatus::ChainState)
               nodeStatus->chainStatus.state);
            chainNotif.setBlockSpeed(nodeStatus->chainStatus.blockSpeed);
            chainNotif.setEta(nodeStatus->chainStatus.etaSeconds);
            chainNotif.setProgress(nodeStatus->chainStatus.progressPct);
            chainNotif.setBlocksLeft(nodeStatus->chainStatus.blocksLeft);
            break;
         }

         default:
            reply.setError("invalid static request");
            reply.setSuccess(false);
      }
      return result;
   }

   ////
   std::unique_ptr<capnp::MessageBuilder> parseChainRequest(
      ChainRequest::Reader& request, unsigned msgId, Clients* clients,
      Types::BdvId bdvId)
   {
      auto result = std::make_unique<capnp::MallocMessageBuilder>();
      auto reply = result->initRoot<Codec::BDV::Reply>();
      reply.setMsgId(msgId);

      //these requests need the chain and the db, reject them until the
      //bdm is ready
      if (clients->bdm()->waitUntilReady(0ms) != BDMState::Ready) {
         reply.setSuccess(false);
         reply.setError("bdm is not ready");
         return result;
      }

      reply.setSuccess(true);
      auto chainReply = reply.initChain();

      switch (request.which())
      {
         case ChainRequest::Which::GET_FEE_SCHEDULE:
         {
            try {
               std::string strat = request.getGetFeeSchedule();
               auto nodePtr = clients->bdm()->nodeRPC;
               auto feeSchedule = nodePtr->getFeeSchedule(strat);

               auto count = 0;
               for (const auto& fee : feeSchedule.estimates) {
                  if (fee.second.error.empty()) {
                     ++count;
                  }
               }
               if (count == 0) {
                  throw std::runtime_error("could not fetch valid fees");
               }

               auto capnFeeSchedule = chainReply.initGetFeeSchedule(count);
               unsigned i=0;
               for (const auto& fee : feeSchedule.estimates) {
                  if (!fee.second.error.empty()) {
                     continue;
                  }
                  auto capnFee = capnFeeSchedule[i++];
                  capnFee.setTarget(fee.first);
                  capnFee.setFeeByte(fee.second.feeByte);
                  capnFee.setSmartFee(fee.second.smartFee);
               }
            } catch (const std::exception& e) {
               reply.setError(e.what());
               reply.setSuccess(false);
            }
            break;
         }

         case ChainRequest::Which::GET_HEADERS_BY_HEIGHT:
         {
            auto bcPtr = clients->bdm()->blockchain();
            if (bcPtr == nullptr) {
               reply.setSuccess(false);
               reply.setError("invalid bcPtr");
               break;
            }

            auto headersRequest = request.getGetHeadersByHeight();
            std::vector<std::shared_ptr<BlockHeader>> headers;
            headers.reserve(headersRequest.size());
            for (const auto height : headersRequest) {
               try {
                  auto header = bcPtr->getHeaderByHeight(height);
                  headers.emplace_back(std::move(header));
               } catch (const std::exception&) {
                  continue;
               }
            }

            auto capnHeaders = chainReply.initGetHeadersByHeight(headers.size());
            unsigned i = 0;
            for (const auto& header : headers) {
               auto capnHeader = capnHeaders[i++];
               const auto& thisHash = header->getThisHash();
               capnHeader.setThisHash(capnp::Data::Builder(
                  (uint8_t*)thisHash.data, 32));
               const auto& prevHash = header->getPrevHash();
               capnHeader.setPrevHash(capnp::Data::Builder(
                  (uint8_t*)prevHash.data, 32));

               capnHeader.setTimestamp(header->getTimestamp());
               capnHeader.setBlockSize(header->getBlockSize());
               capnHeader.setNumTxs(header->getNumTx());
               capnHeader.setHeight(header->getBlockHeight());
               capnHeader.setBlockId(header->getUniqueID());
               capnHeader.setMainBranch(header->isMainBranch());
            }
            break;
         }

         case ChainRequest::Which::GET_HEADERS_BY_ID:
         {
            auto bcPtr = clients->bdm()->blockchain();
            if (bcPtr == nullptr) {
               reply.setSuccess(false);
               reply.setError("invalid bcPtr");
               break;
            }

            auto headersRequest = request.getGetHeadersById();
            std::vector<std::shared_ptr<BlockHeader>> headers;
            headers.reserve(headersRequest.size());
            for (const auto blockId : headersRequest) {
               try {
                  auto header = bcPtr->getHeaderById(blockId);
                  headers.emplace_back(std::move(header));
               } catch (const std::exception&) {
                  continue;
               }
            }

            auto capnHeaders = chainReply.initGetHeadersById(headers.size());
            unsigned i = 0;
            for (const auto& header : headers) {
               auto capnHeader = capnHeaders[i++];
               const auto& thisHash = header->getThisHash();
               capnHeader.setThisHash(capnp::Data::Builder(
                  (uint8_t*)thisHash.data, 32));
               const auto& prevHash = header->getPrevHash();
               capnHeader.setPrevHash(capnp::Data::Builder(
                  (uint8_t*)prevHash.data, 32));

               capnHeader.setTimestamp(header->getTimestamp());
               capnHeader.setBlockSize(header->getBlockSize());
               capnHeader.setNumTxs(header->getNumTx());
               capnHeader.setHeight(header->getBlockHeight());
               capnHeader.setBlockId(header->getUniqueID());
               capnHeader.setMainBranch(header->isMainBranch());
            }
            break;
         }

         case ChainRequest::Which::GET_TOP_BLOCK_HEIGHT:
         {
            auto bcPtr = clients->bdm()->blockchain();
            if (bcPtr != nullptr) {
               auto top = bcPtr->top();
               chainReply.setGetTopBlockHeight(top->getBlockHeight());
            } else {
               reply.setSuccess(false);
               reply.setError("invalid bcPtr");
            }
            break;
         }

         case ChainRequest::Which::RPC_BROADCAST:
         {
            auto bdv = clients->get(bdvId);
            if (bdv == nullptr) {
               reply.setError("need bdv to broadcast");
               reply.setSuccess(false);
               break;
            }

            auto txData = request.getRpcBroadcast();
            if (txData.size() == 0) {
               reply.setError("invalid tx data");
               reply.setSuccess(false);
               break;
            }

            auto bdPtr = std::make_shared<BinaryData>(
               txData.begin(), txData.end()
            );
            RpcBroadcastPacket packet;
            packet.rawTx_ = bdPtr;
            packet.bdvPtr_ = bdv;
            clients->rpcBroadcast(packet);
            break;
         }

         case ChainRequest::Which::BROADCAST:
         {
            auto txList = request.getBroadcast();
            std::vector<BinaryDataRef> rawZcVec;
            rawZcVec.reserve(txList.size());
            for (auto txData : txList) {
               rawZcVec.emplace_back(txData.begin(), txData.end());
            }
            clients->p2pBroadcast(bdvId, rawZcVec);
            return nullptr;
         }

         default:
            reply.setError("invalid chain request");
            reply.setSuccess(false);
      }
      return result;
   }
}

///////////////////////////////////////////////////////////////////////////////
// BDV_Payload
BDV_Payload::BDV_Payload(BinaryData packet, BdvPtr bdv,
   Types::BdvId id, const BinaryDataRef& key) :
   messageId_{readMessageId(packet)}, packetData_(std::move(packet)),
   bdvPtr_(bdv), bdvID_(id), pubkey_(key)
{}

BDV_Payload::BDV_Payload(uint32_t msgId, BdvPtr bdv,
   Types::BdvId id, const BinaryDataRef& key) :
   messageId_{msgId}, bdvPtr_(bdv), bdvID_(id), pubkey_(key)
{}

uint32_t BDV_Payload::getMessageID() const
{
   return messageId_;
}

uint64_t BDV_Payload::getBdvID() const
{
   return bdvID_;
}

////
const BinaryDataRef& BDV_Payload::getPubkey() const
{
   return pubkey_;
}

////////
const BinaryData& BDV_Payload::getData() const
{
   return packetData_;
}

BinaryData&& BDV_Payload::moveData()
{
   return std::move(packetData_);
}

////////
BdvPtr BDV_Payload::getBdvPtr() const
{
   return bdvPtr_;
}

BdvPtr&& BDV_Payload::moveBdvPtr()
{
   return std::move(bdvPtr_);
}

///////////////////////////////////////////////////////////////////////////////
// BdvClient
BdvClient::BdvClient(
   Types::BdvId id, std::shared_ptr<BlockDataManager> bdm,
   std::shared_ptr<NotifQueue> queue) :
   BlockDataViewer(bdm), bdvID_(id), notifQueue_(queue)
{
   setup();
}

BdvClient::~BdvClient()
{
   haltThreads();
}

////////
void BdvClient::setup()
{
   running_.store(0, std::memory_order_relaxed);
   packetProcessSpinLock.store(0, std::memory_order_relaxed);
   notificationProcessSpinLock_.store(0, std::memory_order_relaxed);
   isReadyFuture_ = isReadyPromise_.get_future();

   switch (Config::DBSettings::getServiceType())
   {
      case SERVICE_WEBSOCKET:
      case SERVICE_UNITTEST_WITHWS:
      {
         pushToClient = std::make_unique<PushToWSClient>(getID());
         break;
      }

      case SERVICE_UNITTEST:
         pushToClient = std::make_unique<PushToTestClient>();
         break;

      default:
         throw std::runtime_error("unexpected service type");
   }
}

Types::BdvId BdvClient::getID() const
{
   return bdvID_;
}

////////
void BdvClient::startThreads()
{
   if (running_.fetch_or(1, std::memory_order_relaxed) != 0) {
      return;
   }
   initT_ = std::thread([this]{ this->init(); });
}

void BdvClient::haltThreads()
{
   running_.store(-1, std::memory_order_relaxed);
   bdmReadyCV_.notify_all();
   if (registrationBatch_ != nullptr) {
      //this object is instantiated only while the registration mutex is held
      registrationBatch_->halt();
   }
   if (pushToClient != nullptr) {
      pushToClient->shutdown();
   }
   if (initT_.joinable()) {
      initT_.join();
   }
}

////////
std::vector<uint8_t>& BdvClient::getScratchPad()
{
   if (scratchPad_.empty()) {
      scratchPad_.resize(SCRATCHPAD_SIZE);
   }
   return scratchPad_;
}

////////
bool BdvClient::waitOnBDMReady()
{
   while (running_.load(std::memory_order_relaxed) == 1) {
      //check if bdm is ready
      auto state = bdm_->waitUntilReady(0ms);
      switch (state)
      {
         case BDMState::Uninitialized:
         case BDMState::Initializing:
         {
            std::unique_lock<std::mutex> lock(cvMutex_);
            bdmReadyCV_.wait_for(lock, 1s);
            break;
         }

         case BDMState::Ready:
            return true;

         case BDMState::InitializationFailed:
            return false;
      }
   }
   return false;
}

void BdvClient::init()
{
   auto notifyBdv = [this](bool ready)
   {
      /*
      This runs on initT_, while the worker threads can be building a reply
      for this bdv in its scratchpad (processCommand only serializes the
      workers), so use a buffer of our own.
      */
      std::vector<uint8_t> firstSegment(SCRATCHPAD_SIZE);
      kj::ArrayPtr<capnp::word> arrayPtr(
         reinterpret_cast<capnp::word*>(firstSegment.data()),
         SCRATCHPAD_SIZE / sizeof(capnp::word)
      );
      capnp::MallocMessageBuilder message(arrayPtr,
         capnp::AllocationStrategy::FIXED_SIZE);

      auto notifs = message.initRoot<Codec::BDV::Notifications>();
      auto notifList = notifs.initNotifs(1);
      auto notif = notifList[0];
      if (ready) {
         auto readyNotif = notif.initConnectionIsReady();
         readyNotif.setHeight(blockchain().top()->getBlockHeight());
         readyNotif.setBranchHeight(UINT32_MAX);
      } else {
         notif.setRegistrationDone();
      }

      //we expect this message to be smaller than our scratchpad
      auto flat = capnp::messageToFlatArray(message);
      auto bytes = flat.asBytes();
      std::vector<uint8_t> replyRaw(bytes.begin(), bytes.end());
      pushToClient->push(std::make_unique<Network::WritePayload_Raw>(
         WEBSOCKET_CALLBACK_ID, replyRaw));
   };

   //grab all pending wallet registration requests
   std::unique_lock<std::mutex> lock(registerWalletMutex_);
   if (!walletRegistrationQueue_.empty()) {
      auto regQueue = std::move(walletRegistrationQueue_);
      LOGINFO << "registering " << regQueue.size() << " wallets";

      //gather all addresses across each request
      std::vector<Types::ScrAddr> addresses;
      std::vector<std::string> walletIds;
      bool isNew = false;
      for (const auto& regReq : regQueue) {
         addresses.insert(addresses.end(),
            regReq.addresses.begin(), regReq.addresses.end());
         walletIds.emplace_back(regReq.walletId);
         isNew |= regReq.isNew;
      }

      //finality callback
      auto promRegister = std::make_shared<std::promise<bool>>();
      auto futRegister = promRegister->get_future();
      auto callback = [promRegister](bool success){
         try {
            promRegister->set_value(success);
         } catch (const std::future_error&) {
            //prom already set, nothing to do
         }
      };

      //push one big batch to scraddr filter
      if (registrationBatch_ != nullptr) {
         LOGERR << "bdv already has a pending registration batch!";
         isReadyPromise_.set_value();
         return;
      }
      registrationBatch_ = std::make_shared<RegistrationBatch>(
         walletIds, std::move(addresses), isNew, callback);
      saf_->pushAddressBatch(registrationBatch_);

      //wait on registration callback
      bool registrationSuccess = false;
      if (!bdm_->isRunning()) {
         /*
         BDM isn't running, signal caller registration is done.
         We have to do it in this order because address registration
         cannot complete until the BDM is running.
         In automated DB operations, the caller will not start the
         BDM until it receives the registration signal.
         */
         notifyBdv(false);
         registrationSuccess = futRegister.get();
      } else {
         //BDM is running, wait on registration to complete before
         //signaling the caller
         registrationSuccess = futRegister.get();
         notifyBdv(false);
      }
      registrationBatch_.reset();

      if (!registrationSuccess) {
         //TODO: should notify client and disconnect it
         LOGERR << "failed to register addresses for bdv!";
         isReadyPromise_.set_value();
         return;
      }

      //addresses are now registered, populate the wallet maps
      auto promMerge = std::make_shared<std::promise<bool>>();
      auto futMerge = promMerge->get_future();
      size_t count = 0; bool success = true;
      auto regCallback = [promMerge, &count, &success, total=regQueue.size()](bool s)
      {
         success |= s;
         if (++count == total) {
            promMerge->set_value(success);
         }
      };
      for (const auto& regRequest : regQueue) {
         registerAWallet(regRequest, regCallback);
      }

      //wait on address population process
      //TODO: notify on failure
      futMerge.get();
   } else {
      //nothing to register, signal registration to progress the flow
      notifyBdv(false);
   }

   //signal bdv that registration is done, then wait on bdm ready
   auto isReady = waitOnBDMReady();

   //mark bdv object as ready and send ready notif
   isReadyPromise_.set_value();
   notifyBdv(isReady);
}

///////////////////////////////////////////////////////////////////////////////
void BdvClient::processNotification(
   std::shared_ptr<BDV_Notification> notifPtr)
{
   auto action = notifPtr->actionType();
   if (action < BDV_Progress) {
      //skip all but progress notifications if BDV isn't ready
      auto sharedFut = isReadyFuture_;
      if (sharedFut.wait_for(0s) != std::future_status::ready) {
         return;
      }
   }

   std::vector<uint8_t> firstSegment(SCRATCHPAD_SIZE);
   kj::ArrayPtr<capnp::word> arrayPtr(
      reinterpret_cast<capnp::word*>(firstSegment.data()),
      SCRATCHPAD_SIZE / sizeof(capnp::word)
   );
   auto message = std::make_unique<capnp::MallocMessageBuilder>(
      arrayPtr, capnp::AllocationStrategy::FIXED_SIZE);
   auto notifs = message->initRoot<Codec::BDV::Notifications>();

   switch (action)
   {
      case BDV_NewBlock:
      {
         auto payload =
            std::dynamic_pointer_cast<BDV_Notification_NewBlock>(notifPtr);

         //init notif builder
         bool haveZcs = false;
         if (payload->zcPurgePacket != nullptr &&
            !payload->zcPurgePacket->invalidatedZcKeys.empty()) {
            notifs.initNotifs(2);
            haveZcs = true;
         } else {
            notifs.initNotifs(1);
         }

         //new block height
         auto notifList = notifs.getNotifs();
         auto heightNotif = notifList[0];
         auto blockData = heightNotif.initNewBlock();

         blockData.setHeight(payload->reorgState.newTop->getBlockHeight());
         if (!payload->reorgState.prevTopStillValid) {
            blockData.setBranchHeight(
               payload->reorgState.reorgBranchPoint->getBlockHeight());

            //for reorgs, we have to provide the set of blocks ids
            //that were moved on and off branch
            unsigned idCount = 0;
            auto invalidIds = blockData.initInvalidatedIds(
               payload->reorgState.invalidatedBlockIds.size());
            for (auto invalidId : payload->reorgState.invalidatedBlockIds) {
               invalidIds.set(idCount++, invalidId);
            }

            idCount = 0;
            auto validIds = blockData.initNewMainBranchIds(
               payload->reorgState.newMainBranchIds.size());
            for (auto validId : payload->reorgState.newMainBranchIds) {
               validIds.set(idCount++, validId);
            }
         } else {
            blockData.setBranchHeight(UINT32_MAX);
         }

         //invalidated zc ids
         if (haveZcs) {
            auto zcNotif = notifList[1];
            auto zcIdList = zcNotif.initInvalidatedZc(
               payload->zcPurgePacket->invalidatedZcKeys.size());

            unsigned i=0;
            for (const auto& zcId : payload->zcPurgePacket->invalidatedZcKeys) {
               zcIdList.set(i++, capnp::Data::Builder(
                  (uint8_t*)zcId.second.getPtr(), zcId.second.getSize()));
            }
         }

         break;
      }

      case BDV_Refresh:
      {
         auto notifList = notifs.initNotifs(1);
         auto notif = notifList[0];
         auto refreshNotif = notif.initRefresh();

         auto payload =
            std::dynamic_pointer_cast<BDV_Notification_Refresh>(notifPtr);
         refreshNotif.setType((uint32_t)payload->refresh);
         auto refreshIds = refreshNotif.initIds(1);
         refreshIds.set(0, payload->refreshID);
         break;
      }

      case BDV_ZC:
      {
         unsigned notifCount = 1;
         auto payload = std::dynamic_pointer_cast<BDV_Notification_ZC>(notifPtr);
         if (payload->packet->purgePacket != nullptr &&
            !payload->packet->purgePacket->invalidatedZcKeys.empty()) {
            notifCount = 2;
         }

         //new zc txios
         auto notifList = notifs.initNotifs(notifCount);
         auto notif = notifList[0];
         auto zcNotif = notif.initZc(payload->txios.size());
         unsigned i = 0;
         for (const auto& txio : payload->txios) {
            auto capnTxio = zcNotif[i++];
            txioToCapn(*txio, capnTxio);
         }

         if (notifCount == 2) {
            //invalidated zc hashes
            const auto& invalidatedHashes =
               payload->packet->purgePacket->invalidatedZcKeys;
            auto capnNotif = notifList[1];
            auto invalNotif = capnNotif.initInvalidatedZc(
               invalidatedHashes.size());

            unsigned i=0;
            for (const auto& zcHash : invalidatedHashes) {
               invalNotif.set(i++, capnp::Data::Builder(
                  (uint8_t*)zcHash.second.getPtr(), zcHash.second.getSize()
               ));
            }
         }
         break;
      }

      case BDV_Progress:
      {
         auto notifList = notifs.initNotifs(1);
         auto notif = notifList[0];
         auto progressNotif = notif.initProgress();
         auto payload =
            std::dynamic_pointer_cast<BDV_Notification_Progress>(notifPtr);

         progressNotif.setPhase((Codec::Types::ScanProgress::Phase)payload->tick.phase);
         progressNotif.setProgress(payload->tick.progress);
         progressNotif.setEtaSec(payload->tick.etaSec);

         if (payload->walletIDs.empty()) {
            break;
         }
         auto progressIds = progressNotif.initIds(payload->walletIDs.size());
         unsigned i=0;
         for (const auto& id : payload->walletIDs) {
            progressIds.set(i++, id);
         }
         break;
      }

      case BDV_NodeStatus:
      {
         auto notifList = notifs.initNotifs(1);
         auto notif = notifList[0];
         auto nodeNotif = notif.initNodeStatus();

         auto payload =
            std::dynamic_pointer_cast<BDV_Notification_NodeStatus>(notifPtr);
         auto& nodeStatus = payload->status;

         nodeNotif.setNode((Codec::Types::NodeStatus::NodeState)nodeStatus->state);
         nodeNotif.setIsSW(nodeStatus->segWitEnabled);
         nodeNotif.setRpc((Codec::Types::NodeStatus::RpcState)nodeStatus->rpcState);

         auto chainNotif = nodeNotif.getChain();
         chainNotif.setChainState((Codec::Types::ChainStatus::ChainState)
            nodeStatus->chainStatus.state);
         chainNotif.setBlockSpeed(nodeStatus->chainStatus.blockSpeed);
         chainNotif.setEta(nodeStatus->chainStatus.etaSeconds);
         chainNotif.setProgress(nodeStatus->chainStatus.progressPct);
         chainNotif.setBlocksLeft(nodeStatus->chainStatus.blocksLeft);
         break;
      }

      case BDV_Error:
      {
         auto notifList = notifs.initNotifs(1);
         auto notif = notifList[0];
         auto errorNotif = notif.initError();

         auto payload =
            std::dynamic_pointer_cast<BDV_Notification_Error>(notifPtr);

         errorNotif.setCode(payload->errStruct.errorCode);
         if (!payload->errStruct.errorData.empty()) {
            errorNotif.setErrData(capnp::Data::Builder(
               (uint8_t*)payload->errStruct.errorData.getPtr(),
               payload->errStruct.errorData.getSize()
            ));
         }

         if (!payload->errStruct.errorStr.empty()) {
            errorNotif.setErrStr(payload->errStruct.errorStr);
         }
         break;
      }

      default:
         return;
   }

   pushToClient->push(
      std::make_unique<Network::WritePayload_Capnp>(
         WEBSOCKET_CALLBACK_ID,
         std::move(message), std::move(firstSegment)));
}

///////////////////////////////////////////////////////////////////////////////
void BdvClient::registerWallet(WalletRegistrationRequest& regReq)
{
   std::unique_lock<std::mutex> lock(registerWalletMutex_);
   auto sharedFut = isReadyFuture_;
   if (sharedFut.wait_for(0s) != std::future_status::ready) {
      //the bdv maintenance thread hasn't started yet, queue the request
      walletRegistrationQueue_.emplace_back(std::move(regReq));
      return;
   }

   auto notifyLbd =
   [notifQueue=notifQueue_, bdvId=getID(), wId=regReq.walletId]
   (bool success)->void {
      if (!success) {
         return;
      }
      notifQueue->push_back(std::make_shared<BDV_Notification_Refresh>(
         bdvId, BDV_registrationCompleted, wId));
   };

   //TODO: notify on failed registration too
   registerAWallet(regReq, notifyLbd);
}

void BdvClient::flagRefresh(BDV_refresh refresh,
   const std::string& refreshID)
{
   notifQueue_->push_back(std::make_unique<BDV_Notification_Refresh>(
      getID(), refresh, refreshID));
}

////////////////////////////////////////////////////////////////////////////////
Network::WebSocketMessagePartial BdvClient::preparePayload(
   std::shared_ptr<BDV_Payload> payload)
{
   /*
   Only ever one thread gets this far at any given time, therefor none of the
   underlying objects need to be thread safe
   */

   if (payload == nullptr) {
      LOGWARN << "null payload";
      return {};
   }

   auto msgId = payload->getMessageID();
   if (msgId != UINT32_MAX && !payload->getData().empty()) {
      //get the PartialMessage object for this id
      auto msgIter = messageMap_.find(msgId);
      if (msgIter == messageMap_.end()) {
         //create this PartialMessage if it's missing
         msgIter = messageMap_.emplace(
            msgId, Network::WebSocketMessagePartial()).first;
      }
      auto& msgRef = msgIter->second;

      //try to reconstruct the message
      auto payloadData = payload->moveData();
      /*
      A message that can never get ready would sit in the map and hold
      back every later message of this client: treat it as a request
      that does not decode, which drops the client.
      */
      if (!msgRef.parsePacket(payloadData)) {
         throw UndecodableRequest("packet does not parse");
      }
      if (msgRef.cannotComplete()) {
         throw UndecodableRequest("message can never be complete");
      }

      //some verbose, this can be removed later
      if (!msgIter->second.isReady()) {
         return {};
      }
   }

   //ensure we process messages in order
   auto msgIter = messageMap_.begin();
   if (msgIter == messageMap_.end() || msgIter->first != msgId) {
      return {};
   }

   //or the message isn't complete
   if (!msgIter->second.isReady()) {
      return {};
   }

   //move in the completed message, it now lives within this scope
   auto msgObj = std::move(msgIter->second);

   //clean up from message map
   messageMap_.erase(msgIter);
   return msgObj;
}

////////////////////////////////////////////////////////////////////////////////
uint32_t BdvClient::nextReadyMessageId() const
{
   //preparePayload only hands out the first message in the map
   auto msgIter = messageMap_.begin();
   if (msgIter == messageMap_.end() || !msgIter->second.isReady()) {
      return UINT32_MAX;
   }
   return msgIter->first;
}

///////////////////////////////////////////////////////////////////////////////
std::unique_ptr<BDV_Notification_ZC> BdvClient::createZcNotification(
   const std::set<Types::ScrAddr>& addrSet)
{
   auto packet = std::make_shared<ZeroConf::ZcNotificationPacket>(getID());

   //grab zc map
   auto ss = zeroConfCont_->getSnapshot();
   std::vector<std::shared_ptr<const TxIOPair>> txios;
   if (ss != nullptr) {
      for (auto& addr : addrSet) {
         auto txioMap = ss->getTxioMapForScrAddr(addr);
         auto iter = packet->scrAddrToTxioKeys.emplace(
            addr, std::set<Types::TxIOKey>{});

         for (const auto& txioPair : txioMap) {
            iter.first->second.emplace(txioPair.first);
            txios.emplace_back(txioPair.second);
         }
      }
   }

   packet->ssPtr = ss;
   return std::make_unique<BDV_Notification_ZC>(packet, std::move(txios));
}

///////////////////////////////////////////////////////////////////////////////
// Clients
Clients::Clients(std::shared_ptr<BlockDataManager> bdm) :
   bdm_(bdm)
{
   outerBDVNotifStack_ = std::make_shared<BdvClient::NotifQueue>();
}

std::shared_ptr<BlockDataManager> Clients::bdm() const
{
   return bdm_;
}

void Clients::init()
{
   run_.store(true, std::memory_order_relaxed);

   auto unregistrationThread = [this](void)->void {
      this->unregisterBDVThread();
   };

   controlThreads_.emplace("bdm_notif_loop",
      std::thread([this](){ bdmNotificationLoop(); }));
   controlThreads_.emplace("bdv outer notif loop",
      std::thread([this](){ bdvOuterNotificationLoop(); }));
   controlThreads_.emplace("rpc broadcast thread",
      std::thread([this](){ this->broadcastThroughRPC(); }));
   unregThread_ = std::thread([this](){ this->unregisterBDVThread(); });

   unsigned innerThreadCount = 2;
   if (Config::DBSettings::getDbType() == ARMORY_DB_TYPE::Super &&
      Config::DBSettings::getServiceType() != SERVICE_UNITTEST) {
      innerThreadCount = std::thread::hardware_concurrency();
   }
   for (unsigned i = 0; i < innerThreadCount; i++) {
      controlThreads_.emplace(
         std::format("bdv inner notif loop #{}/{}", i, innerThreadCount),
         std::thread([this](){ bdvInnerNotificationLoop(); }));
      controlThreads_.emplace(
         std::format("bdv parser thread #{}/{}", i, innerThreadCount),
         std::thread([this](){ this->messageParserThread(); }));
   }

   auto callbackPtr = std::make_unique<ZeroConf::ZeroConfCallbacks_BDV>(this);
   bdm_->registerZcCallbacks(std::move(callbackPtr));
}

///////////////////////////////////////////////////////////////////////////////
std::shared_ptr<BdvClient> Clients::get(Types::BdvId id) const
{
   return BDVs_.get(id);
}

std::set<Armory::Types::BdvId> Clients::getBdvIds() const
{
   std::set<Armory::Types::BdvId> ids;
   auto bdvMap = BDVs_.get();
   for (auto& mapEntry : bdvMap) {
      ids.emplace(mapEntry.first);
   }
   return ids;
}

///////////////////////////////////////////////////////////////////////////////
void Clients::bdvOuterNotificationLoop()
{
   /* grabs a bdv and passes it the target notification */

   while (true) {
      std::shared_ptr<BDV_Notification> notifPtr;
      try {
         notifPtr = std::move(outerBDVNotifStack_->pop_front());
      } catch (const Threading::StopBlockingLoop&) {
         LOGINFO << "Exiting BDV event loop";
         break;
      }

      if (notifPtr->broadcast()) {
         if (notifPtr->actionType() == BDV_UpdateNodeStatus) {
            //replace notif ptr with actual node status notif
            auto nodeStatus = bdm()->getNodeStatus();
            LOGINFO << "bdm node status broadcast:\n" << nodeStatus->toString();
            notifPtr = std::make_shared<BDV_Notification_NodeStatus>(
               nodeStatus);
         }
         auto bdvs = BDVs_.get();
         for (const auto& bdv_pair : bdvs) {
            auto notifPacket = std::make_shared<BDV_Notification_Packet>();
            notifPacket->bdvPtr = bdv_pair.second;
            notifPacket->notifPtr = notifPtr;
            innerBDVNotifStack_.push_back(std::move(notifPacket));
         }
      } else {
         //grab bdv
         auto bdvPtr = BDVs_.get(notifPtr->bdvID());
         auto notifPacket = std::make_shared<BDV_Notification_Packet>();
         notifPacket->bdvPtr = bdvPtr;
         notifPacket->notifPtr = notifPtr;
         innerBDVNotifStack_.push_back(std::move(notifPacket));
      }
   }
}

void Clients::bdvInnerNotificationLoop()
{
   /* processes individual bdv notifs */

   while (true) {
      std::shared_ptr<BDV_Notification_Packet> notifPtr;
      try {
         notifPtr = std::move(innerBDVNotifStack_.pop_front());
      } catch (const Threading::StopBlockingLoop&) {
         break;
      }

      if (notifPtr->bdvPtr == nullptr) {
         LOGWARN << "null bdvPtr in notification";
         continue;
      }

      auto bdvPtr = notifPtr->bdvPtr;
      unsigned zero = 0;
      if (!bdvPtr->notificationProcessSpinLock_.compare_exchange_weak(
         zero, 1)) {
         //Failed to grab lock, there's already a thread processing a payload
         //for this bdv. Insert the payload back into the queue. Another 
         //thread will eventually pick it up and successfully grab the lock 
         if (notifPtr == nullptr) {
            LOGERR << "!!!!!! empty notif at reinsertion";
         }

         innerBDVNotifStack_.push_back(std::move(notifPtr));
         continue;
      }

      bdvPtr->processNotification(notifPtr->notifPtr);
      bdvPtr->notificationProcessSpinLock_.store(0);
   }
}

///////////////////////////////////////////////////////////////////////////////
void Clients::shutdown()
{
   /*shutdown sequence*/
   std::unique_lock<std::mutex> lock(shutdownMutex_);
   if (!run_.load(std::memory_order_relaxed)) {
      return;
   }

   //prevent all new commands from running
   run_.store(false, std::memory_order_relaxed);

   //shutdown rpc write queue
   rpcBroadcastQueue_.terminate();

   //shutdown Clients gc thread
   gcCommands_.completed();

   //shutdown unregistration thread and wait on it
   unregBDVQueue_.terminate();
   if (unregThread_.joinable()) {
      unregThread_.join();
   }

   //cleanup all BDVs
   unregisterAllBDVs();

   //shutdown maintenance threads
   outerBDVNotifStack_->completed();
   innerBDVNotifStack_.completed();
   payloadQueue_.terminate();

   //exit BDM notification handler thread
   bdm_->notificationQueue->terminate();

   //wait on all control threads
   for (auto& thrPair : controlThreads_) {
      LOGDEBUG << "joining control thread: " << thrPair.first;
      if (thrPair.second.joinable()) {
         thrPair.second.join();
      }
   }
}

///////////////////////////////////////////////////////////////////////////////
void Clients::unregisterAllBDVs()
{
   std::unique_lock<std::mutex> lock(BDVs_.mu);
   for (auto& bdv : BDVs_.bdvs) {
      bdv.second->haltThreads();
   }
   BDVs_.bdvs.clear();
}

///////////////////////////////////////////////////////////////////////////////
bool Clients::registerBDV(const std::string& magicWord, Types::BdvId bdvId)
{
   if (magicWord.empty() || bdvId == BDV_NOTIF_BROADCAST) {
      return false;
   }
   auto thisMagicWord =
      Config::BitcoinSettings::getMagicBytes().toHexStr();
   if (thisMagicWord != magicWord) {
      return false;
   }

   auto newBDV = std::make_shared<BdvClient>(
      bdvId, bdm_, outerBDVNotifStack_);

   //add to BDVs map
   BDVs_.add(newBDV);
   LOGINFO << std::format("registered bdv: {:x}", bdvId);
   return true;
}

///////////////////////////////////////////////////////////////////////////////
void Clients::unregisterBDV(Types::BdvId bdvId)
{
   unregBDVQueue_.push_back(std::move(bdvId));
}

void Clients::unregisterBDVThread()
{
   while (true) {
      //grab bdv id
      Types::BdvId bdvId;
      try {
         bdvId = std::move(unregBDVQueue_.pop_front());
      } catch(const Threading::StopBlockingLoop&) {
         break;
      }

      //grab bdv ptr
      std::shared_ptr<BdvClient> bdvPtr;
      {
         std::unique_lock<std::mutex> lock(BDVs_.mu);
         auto bdvIter = BDVs_.bdvs.find(bdvId);
         if (bdvIter == BDVs_.bdvs.end()) {
            continue;
         }

         //copy shared_ptr and erase from bdv map
         bdvPtr = bdvIter->second;
         BDVs_.bdvs.erase(bdvId);
      }

      if (bdvPtr == nullptr) {
         LOGERR << "empty bdv ptr before unregistration";
         continue;
      }

      //shutdown bdv threads
      bdvPtr->haltThreads();

      //done
      bdvPtr.reset();
      LOGINFO << std::format("unregistered bdv: {:x}", bdvId);
   }
}

///////////////////////////////////////////////////////////////////////////////
void Clients::bdmNotificationLoop()
{
   if (bdm_ == nullptr) {
      throw std::runtime_error("BDM is null!");
   }
   auto bdmNotifQueue = bdm_->notificationQueue;

   while (true) {
      bool timedout = true;
      std::shared_ptr<BDV_Notification> notifPtr;
      try {
         notifPtr = std::move(bdmNotifQueue->pop_front(60s));
         timedout = false;
      } catch (const Threading::StackTimedOutException&) {
         //nothing to do
      } catch (const Threading::StopBlockingLoop&) {
         return;
      } catch (const Threading::IsEmpty&) {
         LOGERR << "caught isEmpty in Clients maintenance loop";
         continue;
      }

      //trigger gc thread
      if (timedout == true || notifPtr->actionType() != BDV_Progress) {
         gcCommands_.push_back(true);
      }

      //grab notif type and move it to bdv notif queue
      if (notifPtr == nullptr) {
         continue;
      }
      auto aType = notifPtr->actionType();
      auto fatal = notifPtr->fatal();
      outerBDVNotifStack_->push_back(std::move(notifPtr));

      //is this a fatal error notif?
      if (aType == BDV_Error && fatal) {
         std::thread shutdownThr([]{ WebSocketServer::shutdown(); });
         shutdownThr.detach();
         return;
      }
   }
}

///////////////////////////////////////////////////////////////////////////////
void Clients::parseStandAlonePayload(std::shared_ptr<BDV_Payload> payloadPtr)
{
   Network::WebSocketMessagePartial msg;
   auto packetData = payloadPtr->moveData();
   if (!msg.parsePacket(packetData)) {
      //we only allow single packet payloads in here
      return;
   }
   if (!msg.isReady()) {
      return;
   }

   try {
      auto msgReader = msg.getReader();
      auto decoded = decodeRequest(*msgReader);
      auto request = decoded.request;
      std::unique_ptr<capnp::MessageBuilder> builderPtr;
      switch (request.which())
      {
         case Codec::BDV::Request::Which::STATIC:
         {
            auto staticRequest = request.getStatic();
            builderPtr = parseStaticRequest(
               staticRequest, request.getMsgId(), this,
               payloadPtr->getBdvID(), payloadPtr->getPubkey());
            break;
         }

         case Codec::BDV::Request::Which::CHAIN:
         {
            auto chainRequest = request.getChain();
            builderPtr = parseChainRequest(
               chainRequest, request.getMsgId(), this,
               payloadPtr->getBdvID());
            break;
         }

         default:
            //we only allow static and chain requests in here
            return;
      }

      if (builderPtr != nullptr) {
         WebSocketServer::write(payloadPtr->getBdvID(),
            std::make_unique<Network::WritePayload_Capnp>(
               payloadPtr->getMessageID(),
               std::move(builderPtr), std::vector<uint8_t>{})
         );
      }
   } catch (const UndecodableRequest& e) {
      //not a request: drop the client instead of answering it
      LOGWARN << std::format("dropping client {:x}, request does not decode: {}",
         payloadPtr->getBdvID(), e.what());
      WebSocketServer::dropConnection(payloadPtr->getBdvID());
   } catch (const std::exception& e) {
      //capnp exceptions do not derive from std::runtime_error
      LOGWARN << "failed to parse msg with error: " << e.what();
      WebSocketServer::write(payloadPtr->getBdvID(),
         makeErrorReply(payloadPtr->getMessageID(), e.what()));
   }
}

///////////////////////////////////////////////////////////////////////////////
void Clients::messageParserThread()
{
   while (true) {
      std::shared_ptr<BDV_Payload> payloadPtr;
      try {
         payloadPtr = std::move(payloadQueue_.pop_front());
      } catch (const Threading::StopBlockingLoop&) {
         break;
      }

      //sanity check
      if (payloadPtr == nullptr) {
         LOGDEBUG << "[Clients::messageParserThread] null payload";
         continue;
      }

      auto bdvPtr = payloadPtr->getBdvPtr();
      if (bdvPtr == nullptr) {
         //no bdv, is this a static command?
         parseStandAlonePayload(payloadPtr);
         continue;
      }

      unsigned zero = 0;
      if (bdvPtr && !bdvPtr->packetProcessSpinLock.compare_exchange_weak(
         zero, 1, std::memory_order_relaxed, std::memory_order_relaxed)) {
         //Failed to grab lock, there's already a thread processing a payload
         //for this bdv. Insert the payload back into the queue. Another
         //thread will eventually pick it up and successfully grab the lock
         payloadQueue_.push_back(std::move(payloadPtr));
         continue;
      }

      /*
      Grabbed the thread lock, time to process the payload.

      However, since the thread lock is only a spin lock with loose ordering
      semantics (for speed), we need the current thread to be up to date with
      all changes previous threads have made to this bdv object, hence acquiring
      the object's process mutex
      */

      std::unique_lock<std::mutex> lock(bdvPtr->processPacketMutex_);
      std::unique_ptr<Network::Socket_WritePayload> result;
      bool dropClient = false;
      try {
         result = processCommand(payloadPtr);
      } catch (const UndecodableRequest& e) {
         //not a request: drop the client instead of answering it
         LOGWARN << std::format(
            "dropping client {:x}, request does not decode: {}",
            payloadPtr->getBdvID(), e.what());
         dropClient = true;
      } catch (const std::exception& e) {
         //a malformed request should fail on its own, not end this thread
         LOGWARN << "failed to process command with error: " << e.what();
         result = makeErrorReply(payloadPtr->getMessageID(), e.what());
      }

      //check if the map has the next message
      {
         auto nextId = bdvPtr->nextReadyMessageId();
         if (!dropClient && nextId != UINT32_MAX) {
            /*
            We have the next message and it is ready, push a packet
            with no data on the queue to assign this bdv a new processing
            thread.

            This is done because we don't want one bdv to hog a thread
            constantly if it has a lot of queued up messages. It should
            compete for a thread like all other bdv objects, regardless
            of its message queue depth.
            */
            auto flagPacket = std::make_shared<BDV_Payload>(
               nextId, bdvPtr, payloadPtr->getBdvID(),
               payloadPtr->getPubkey());
            payloadQueue_.push_back(std::move(flagPacket));
         }
      }
      //release the locks
      lock.unlock();
      bdvPtr->packetProcessSpinLock.store(0);

      if (dropClient) {
         //closing the socket unregisters the bdv
         WebSocketServer::dropConnection(payloadPtr->getBdvID());
         continue;
      }

      //write back the reply if any
      if (result != nullptr) {
         WebSocketServer::write(
            payloadPtr->getBdvID(),
            std::move(result)
         );
      }
   }
}

///////////////////////////////////////////////////////////////////////////////
void Clients::broadcastThroughRPC()
{
   auto notifyError = [this](
      const BinaryData& hash, std::shared_ptr<BdvClient> bdvPtr,
      int errCode, const std::string& verbose)->void
   {
      auto notifPacket = std::make_shared<BDV_Notification_Packet>();
      notifPacket->bdvPtr = bdvPtr;
      notifPacket->notifPtr = std::make_shared<BDV_Notification_Error>(
         bdvPtr->getID(), errCode, hash, verbose);
      innerBDVNotifStack_.push_back(std::move(notifPacket));
   };

   while (true) {
      RpcBroadcastPacket packet;
      try {
         packet = std::move(rpcBroadcastQueue_.pop_front());
      }
      catch (const Threading::StopBlockingLoop&) {
         break;
      }

      //create & set a zc batch for this tx
      std::vector<BinaryData> hashes;
      try {
         Tx tx(*packet.rawTx_);
         hashes.emplace_back(tx.getThisHash());
      } catch (const std::exception& e) {
         //invalid tx, notify the bdv and move on to the next broadcast
         LOGWARN << "rpc broadcast: invalid tx: " << e.what();
         notifyError({}, packet.bdvPtr_,
            (int)ArmoryErrorCodes::ZcBroadcast_Error, e.what());
         continue;
      }
      auto zcPtr = bdm_->zeroConfCont();

      //feed the watcher map with all relevant bdv ids
      {
         //if this is a RPC fallback from a timed out P2P zc push
         //we may have extra requestors attached to this broadcast
         std::set<Types::BdvId> extraRequestors;
         for (const auto& exReq : packet.extraRequestors_) {
            extraRequestors.emplace(exReq->getID());
         }

         if (!zcPtr->insertWatcherEntry(
            *hashes.begin(), packet.rawTx_, //tx
            packet.bdvPtr_->getID(),
            extraRequestors, //extra requestor, in case this is a fallback
            false)) { //do not process watcher node invs for this entry
            //there is already a watcher entry for this tx, our request has been 
            //attached to it, skip the RPC broadcast
            continue;
         }
      }

      auto batchPtr = zcPtr->initiateZcBatch(
         hashes,
         0, //no timeout, this batch promise has to be set to progress
         nullptr, //no error callback
         true,
         packet.bdvPtr_->getID()
      );

      //push to rpc
      std::string verbose;
      auto result = bdm_->nodeRPC->broadcastTx(
         packet.rawTx_->getRef(), verbose);
      switch (ArmoryErrorCodes(result))
      {
         case ArmoryErrorCodes::Success:
         {
            /*
            RPC zc broadcast will return success whether the tx was in 
            the node's mempool or not.
            */

            //fulfill the batch to parse the tx
            try {
               //set the tx body and batch promise
               auto txPtr = batchPtr->zcMap.begin()->second;
               txPtr->setTx(*packet.rawTx_, time(0));
               batchPtr->isReadyPromise->set_value(ArmoryErrorCodes::Success);
            } catch (const std::future_error&) {
               LOGWARN << "rpc broadcast promise was already set";
            }

            //signal all extra requestors for an already-in-mempool error
            for (auto& requestor : packet.extraRequestors_) {
               notifyError(*hashes.begin(), requestor,
                  (int)ArmoryErrorCodes::ZcBroadcast_AlreadyInMempool,
                  "Extra requestor RPC broadcast error: Already in mempool");
            }

            LOGINFO << "rpc broadcast success";
            break;
         }

         default:
            LOGWARN << std::format(
               "RPC broadcast error for tx: {}, verbose: {}",
               hashes.begin()->toHexStr(), verbose);

            //cleanup watcher map
            auto watcherEntry = zcPtr->eraseWatcherEntry(*hashes.begin());
            if (watcherEntry != nullptr) {
               if (!watcherEntry->extraRequestors.empty()) {
                  std::unique_lock<std::mutex> lock(BDVs_.mu);
                  for (auto& extraReq : watcherEntry->extraRequestors) {
                     auto bdvIter = BDVs_.bdvs.find(extraReq);
                     if (bdvIter == BDVs_.bdvs.end()) {
                        continue;
                     }
                     packet.extraRequestors_.emplace(bdvIter->second);
                  }
               }
            }

            //fail the batch promise
            batchPtr->isReadyPromise->set_exception(
               std::make_exception_ptr(ZeroConf::ZcBatchError{}));

            //notify the bdv of the error
            notifyError(*hashes.begin(), packet.bdvPtr_,
               result, verbose);

            //notify extra requestors of the error as well
            for (auto& requestor : packet.extraRequestors_) {
               notifyError(*hashes.begin(), requestor,
                  result, verbose);
            }
      }
   }
}

///////////////////////////////////////////////////////////////////////////////
std::shared_ptr<BDV_Payload> Clients::snoopOnPayloadQueue()
{
   if (Config::DBSettings::getServiceType() == SERVICE_UNITTEST_WITHWS) {
      //only allowed in unit tests
      return payloadQueue_.pop_front();
   }
   throw std::runtime_error("not allowed outside of tests");
}

void Clients::queuePayload(std::shared_ptr<BDV_Payload>& payload)
{
   payloadQueue_.push_back(std::move(payload));
}

////////
std::unique_ptr<Network::Socket_WritePayload> Clients::processCommand(
   std::shared_ptr<BDV_Payload> payload)
{
   //clear bdvPtr from the payload to avoid circular ownership
   auto bdvPtr = payload->moveBdvPtr();

   //process payload
   auto preparedPayload = bdvPtr->preparePayload(payload);
   if (!preparedPayload.isReady()) {
      return nullptr;
   }

   auto msgReader = preparedPayload.getReader();
   if (msgReader == nullptr) {
      throw std::runtime_error("invalid reader");
   }
   auto decoded = decodeRequest(*msgReader);
   auto request = decoded.request;
   switch (request.which())
   {
      case Codec::BDV::Request::Which::STATIC:
      {
         //process static command
         auto staticRequest = request.getStatic();
         auto builderPtr = parseStaticRequest(
            staticRequest, request.getMsgId(), this,
            payload->getBdvID(), payload->getPubkey());
         if (builderPtr != nullptr) {
            return std::make_unique<Network::WritePayload_Capnp>(
               payload->getMessageID(), std::move(builderPtr),
               std::vector<uint8_t>{}
            );
         }
         break;
      }

      case Codec::BDV::Request::Which::CHAIN:
      {
         //process chain command
         auto chainRequest = request.getChain();
         auto builderPtr = parseChainRequest(
            chainRequest, request.getMsgId(), this, payload->getBdvID());
         if (builderPtr != nullptr) {
            return std::make_unique<Network::WritePayload_Capnp>(
               payload->getMessageID(), std::move(builderPtr),
               std::vector<uint8_t>{}
            );
         }
         break;
      }

      default:
         auto builder = parseRequest(request, request.getMsgId(), bdvPtr);
         if (builder.isValid()) {
            size_t size = builder.builder->sizeInWords() * sizeof(capnp::word);
            if (size < SCRATCHPAD_SIZE) {
               /*
               Message is small enough to fit in the scratchpad, copy it
               over to a raw payload
               */

               //we can avoid this extra copy
               auto flat = capnp::messageToFlatArray(*builder.builder);
               auto bytes = flat.asBytes();
               std::vector<uint8_t> firstSegment(bytes.begin(), bytes.end());
               return std::make_unique<Network::WritePayload_Raw>(
                  payload->getMessageID(), firstSegment);
            } else {
               /*
               Message lives across multiple segments, we have to pass it to a
               capnp payload, along with the scratchpad, which contains the
               first segment
               */
               return std::make_unique<Network::WritePayload_Capnp>(
                  payload->getMessageID(),
                  std::move(builder.builder),
                  std::move(bdvPtr->getScratchPad())
               );
            }
         }
   }
   return nullptr;
}

///////////////////////////////////////////////////////////////////////////////
void Clients::rpcBroadcast(RpcBroadcastPacket& packet)
{
   rpcBroadcastQueue_.push_back(std::move(packet));
}

////////
void Clients::p2pBroadcast(Types::BdvId bdvId, std::vector<BinaryDataRef>& rawZCs)
{
   //run through submitted ZCs, prune already mined ones
   auto db = bdm_->getIFace();
   for (auto& rawZcRef : rawZCs) {
      Tx tx(rawZcRef);
      auto hash = tx.getThisHash();

      bool isMined = false;
      try {
         //do we know this txhash?
         auto candidateTxKey = db->getDBKeyForHash(hash);
         if (Types::isTxKeyValid(candidateTxKey)) {
            /*
            We have a txkey for this hash, do a hard check against
            the actual tx data
            */
            try {
               //if the collision check doesn't throw, there is a known mined
               //tx for this key
               std::set<Types::TxKey> hints{candidateTxKey};
               auto solution = bdm_->blockchainData()->resolveTxHintCollision(
                  TxHintCollision{hash, hints});
               isMined = true;
            } catch (const NoSolutionException&) {
               //we do not know of a TxKey which points to a tx carrying
               //our desired hash: we can conclude this tx isn't mined
            }
         }
      } catch (const TxHintCollision& collision){
         //multiple candidates, look for a solution
         try {
            //same as before, no throw == mined tx
            auto solution = bdm_->blockchainData()->resolveTxHintCollision(
               collision);
            isMined = true;
         } catch (const NoSolutionException&) {
            //no known solution, this tx is not mined
         }
      }

      if (isMined) {
         //this hash is mined, notify the bdv of the error
         auto notifPacket = std::make_shared<BDV_Notification_Packet>();
         notifPacket->bdvPtr = BDVs_.get(bdvId);

         notifPacket->notifPtr = std::make_shared<BDV_Notification_Error>(
            bdvId,
            (int)ArmoryErrorCodes::ZcBroadcast_AlreadyInChain,
            hash, "RPC broadcast error: Already in chain"
         );
         innerBDVNotifStack_.push_back(std::move(notifPacket));

         //reset data ref so as to not parse the zc
         rawZcRef.reset();
      }
   }

   auto errorCallback = [this, bdvId](
      std::vector<ZeroConf::ZeroConfBatchFallbackStruct> zcVec)->void
   {
      std::vector<RpcBroadcastPacket> rpcPackets;
      auto bdvPtr = BDVs_.get(bdvId);
      for (const auto& fallbackStruct : zcVec) {
         std::set<std::shared_ptr<BdvClient>> extraRequestors;
         for (const auto& extraBdvId : fallbackStruct.extraRequestors) {
            auto secondBdv = BDVs_.get(extraBdvId);
            if (secondBdv == nullptr) {
               continue;
            }
            extraRequestors.emplace(secondBdv);
         }

         if (fallbackStruct.err != ArmoryErrorCodes::ZcBatch_Timeout) {
            //signal error to caller
            auto notifPacket = std::make_shared<BDV_Notification_Packet>();
            notifPacket->bdvPtr = bdvPtr;
            notifPacket->notifPtr = std::make_shared<BDV_Notification_Error>(
               bdvId,
               (int)fallbackStruct.err, fallbackStruct.txHash, std::string{}
            );
            innerBDVNotifStack_.push_back(std::move(notifPacket));

            //then signal extra requestors
            for (const auto& extraBDV : extraRequestors) {
               auto notifPacket = std::make_shared<BDV_Notification_Packet>();
               notifPacket->bdvPtr = extraBDV;
               notifPacket->notifPtr = std::make_shared<BDV_Notification_Error>(
                  extraBDV->getID(),
                  (int)fallbackStruct.err, fallbackStruct.txHash, std::string{}
               );
               innerBDVNotifStack_.push_back(std::move(notifPacket));
            }

            //finally, skip RPC fallback
            continue;
         }

         //tally timed out zc
         RpcBroadcastPacket packet;
         packet.rawTx_ = fallbackStruct.rawTxPtr;
         packet.bdvPtr_ = bdvPtr;
         packet.extraRequestors_ = std::move(extraRequestors);
         rpcPackets.emplace_back(std::move(packet));
      }

      if (rpcPackets.empty()) {
         return;
      }

      //push through rpc
      for (auto& packet : rpcPackets) {
         rpcBroadcastQueue_.push_back(std::move(packet));
      }
   };

   //broadcast
   bdm_->zeroConfCont()->broadcastZC(
      rawZCs, 5000, errorCallback, bdvId);
}

///////////////////////////////////////////////////////////////////////////////
// PushToClient
PushToClient::~PushToClient()
{}

void PushToWSClient::push(
   std::unique_ptr<Network::Socket_WritePayload> payload)
{
   //write to socket
   WebSocketServer::write(bdvID_, std::move(payload));
}

////////
void PushToTestClient::push(
   std::unique_ptr<Network::Socket_WritePayload> payload)
{
   //stash the notification, unit test will pull it as needed
   notifQueue_.push_back(std::move(payload));
}

BinaryData PushToTestClient::getNotification()
{
   try {
      auto notifPtr = notifQueue_.pop_front();
      std::vector<uint8_t> flat;
      notifPtr->serialize(flat);
      return BinaryData{flat.data(), flat.size()};
   }
   catch (const Threading::StopBlockingLoop&) {}
   return {};
}

///////////////////////////////////////////////////////////////////////////////
// BDVMap
void BDVMap::add(std::shared_ptr<BdvClient> bdvObj)
{
   std::unique_lock<std::mutex> lock(mu);
   bdvs.emplace(bdvObj->getID(), bdvObj);
}

void BDVMap::del(Types::BdvId bdvId)
{
   std::unique_lock<std::mutex> lock(mu);
   bdvs.erase(bdvId);
}

std::shared_ptr<BdvClient> BDVMap::get(Types::BdvId bdvId) const
{
   std::unique_lock<std::mutex> lock(mu);
   auto iter = bdvs.find(bdvId);
   if (iter == bdvs.end()) {
      return nullptr;
   }
   return iter->second;
}

std::map<Types::BdvId, std::shared_ptr<BdvClient>> BDVMap::get() const
{
   std::unique_lock<std::mutex> lock(mu);
   return bdvs;
}
