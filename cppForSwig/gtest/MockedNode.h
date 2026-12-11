////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2019-2025, goatpig.                                         //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#pragma once

#include <memory>
#include <vector>
#include <map>

#include <Utils/ArmoryErrors.h>
#include <Utils/BinaryData.h>
#include <Node/BitcoinP2P.h>
#include <Node/RPC.h>

class BlockFiles;
class LMDBBlockDatabase;
class BlockDataManager;
class Tx;

namespace Armory
{
   namespace Signing
   {
      class ScriptRecipient;
   }
   class BlockHeader;
   class Blockchain;
}

////////////////////////////////////////////////////////////////////////////////
struct UnitTestBlock
{
   BinaryData rawHeader;
   BinaryData headerHash;

   std::shared_ptr<Tx> coinbase;
   std::vector<Tx> transactions;

   unsigned height;
   unsigned timestamp;
   BinaryData diffBits;
};

////////////////////////////////////////////////////////////////////////////////
struct MempoolObject
{
   BinaryData rawTx;
   BinaryData hash;
   unsigned order;
   unsigned blocksUntilMined = 0;
   bool staged;

   bool operator<(const MempoolObject&) const;
};

////////////////////////////////////////////////////////////////////////////////
class NodeUnitTest : public Node::Core::P2P::Iface
{
   friend class NodeRPC_UnitTest;

private:
   struct MinedHeader
   {
      BinaryData prevHash_;
      unsigned blockHeight_;

      unsigned timestamp_;
      BinaryData diffBits_;
   };

   //bdm holds a reference to nodes, so mocked nodes shouldn't hold
   //a shared_ptr to bdm
   BlockDataManager* bdm_;

   std::map<Armory::Types::TxHash, std::shared_ptr<MempoolObject>> mempool_;
   std::map<Armory::Types::TxHash, std::map<Armory::Types::TxIOId, Armory::Types::TxHash>> spenderSet_;
   std::vector<UnitTestBlock> blocks_;
   std::atomic<unsigned> counter_;

   std::atomic<unsigned> skipZc_ = {0};
   std::mutex sendMessageMutex_;
   std::deque<unsigned> zcDelays_;
   std::deque<unsigned> zcStalls_;

   MinedHeader header_;

   Armory::Threading::TransactionalMap<BinaryData, BinaryData> rawTxMap_;

   //each watcher has its own inv queue and the primary pushes to the latest
   //one: a node going away (end of a test) stops only its own queue
   using InvQueue = Armory::Threading::BlockingQueue<BinaryData>;
   std::shared_ptr<InvQueue> watcherInvQueue_;
   static std::shared_ptr<InvQueue> latestInvQueue_;
   static std::mutex latestInvQueueMutex_;
   std::thread watcherThread_;

   std::set<BinaryData> seenHashes_;
   bool checkSigs_ = true;

private:
   void purgeSpender(const BinaryData&);

public:
   NodeUnitTest(uint32_t, bool);
   ~NodeUnitTest(void);

   //locals
   void updateNodeStatus(bool);
   void notifyNewBlock(void);
   void watcherProcess(void);

   std::map<unsigned, BinaryData> mineNewBlock(
      unsigned, const BinaryData&, double = 1.0);
   std::map<unsigned, BinaryData> mineNewBlock(
      unsigned, Armory::Signing::ScriptRecipient*, double = 1.0);

   std::vector<UnitTestBlock> getMinedBlocks(void) const;
   void setReorgBranchPoint(std::shared_ptr<Armory::BlockHeader>);
   void skipZc(unsigned);
   void delayNextZc(unsigned);
   void stallNextZc(unsigned);
   void checkSigs(bool);

   //<raw tx, blocks to wait until mining>
   void pushZC(const std::vector<std::pair<BinaryData, unsigned>>&, bool);
   void evictZC(const BinaryData&);
   uint64_t getFeeForTx(const Tx&) const;

   //sends a P2P reject for this tx hash, as the node would
   void pushReject(const BinaryData&, ArmoryErrorCodes);

   //set
   void setBDM(std::shared_ptr<BlockDataManager>);

   //virtuals
   void sendMessage(std::unique_ptr<Node::Core::P2P::Payload>) override;

   void connectToNode(bool) override;
   bool connected(void) const override;
   void shutdown(void) override;

   //misc
   void presentZcHash(const BinaryData&);
};


////////////////////////////////////////////////////////////////////////////////
class NodeRPC_UnitTest : public Node::Core::RPC::Iface
{
private:
   std::shared_ptr<NodeUnitTest> primaryNode_;
   std::shared_ptr<NodeUnitTest> watcherNode_;

   std::deque<unsigned> zcStalls_;
   std::mutex zcStallMutex_;

public:
   std::shared_ptr<std::promise<void>> loopOnSync = nullptr;

public:
   NodeRPC_UnitTest(
      std::shared_ptr<NodeUnitTest>,
      std::shared_ptr<NodeUnitTest>
   );

   //virtuals
   bool requestNodeShutdown(void) override;
   Node::RpcState testConnection(void) override;
   void waitOnChainSync(std::function<void(void)>, bool) override;
   int broadcastTx(const BinaryDataRef&, std::string&) override;

   Node::FeeSchedule getFeeSchedule(const std::string&) override;
   Node::FeeEstimate getFeeByte(unsigned, const std::string&) override;

   //locals
   void stallNextZc(unsigned);
};
