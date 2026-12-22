////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2026, goatpig.                                              //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#pragma once

#include <unordered_map>

#include <Utils/ThreadSafeClasses.h>
#include <Utils/ReentrantLock.h>
#include <Utils/Types.h>
#include <Utils/BinaryData.h>
#include <Utils/FileUtils.h>
#include <Progress.h>
#include "BlockObj.h"

class LMDBBlockDatabase;
class BlockFiles;
class ScrAddrFilter;

namespace Armory
{
   class Blockchain;

   /////////////////////////////////////////////////////////////////////////////
   struct PreparedInput
   {
      Hash32 outpointHash;
      Types::TxIOId outpointIndex;

      PreparedInput(BinaryDataRef);
   };

   struct PreparedOutput
   {
      Types::Amount amount;
      Types::ScrAddr scrAddr;
   };

   struct PreparedTx
   {
      //inputs and outputs appear in tx order in their respective vector
      Hash32 txHash;
      std::vector<PreparedInput> inputs;
      std::vector<PreparedOutput> outputs;

      PreparedTx(const BinaryData&);
   };

   struct PreparedBlockData
   {
      //txs appear in block order in the vector
      HeaderPtr header;
      std::vector<PreparedTx> txs;
   };

   struct ParsedTxOut
   {
      const Types::Amount     amount;
      const Types::ScrAddrId  scrAddrId;
      const Types::BlockId    blockID;
      const Types::TxId       txId;
      const Types::TxIOId     txOutId;
   };

   /////////////////////////////////////////////////////////////////////////////
   /*
   HashMaps:
      We have to track of all relevant transactions, with their associated
      TxKey.

      At the task level, all transactions are unique so each hash only has
      one TxKey.

      At the historical level, represent by ScanContext, a tx may appear
      across multiple branches, and therefor have multiple TxKey.
   */
   using HashMap = std::unordered_map<
      Hash32, std::set<Types::TxKey>,
      Hash32::Hasher, Hash32::IsEqual>;

   using HashMapUnique = std::unordered_map<
      Hash32, Types::TxKey,
      Hash32::Hasher, Hash32::IsEqual>;

   using ScrAddrIdMap = std::unordered_map<
      Types::ScrAddr, Types::ScrAddrId,
      BinaryData::Hasher, BinaryData::IsEqual>;

   ////
   using BlocksByHeight = std::map<uint32_t, PreparedBlockData>;
   struct HeadersByFileStruct
   {
      bool loaded = false;
      BlocksByHeight blocks;
   };

   /////////////////////////////////////////////////////////////////////////////
   // carries addresses and outputs data across scans
   class AddressContext
   {
   private:
      //tx hash to tx key map of relevant outputs
      HashMap hashMap_;

      //scrAddr and their respective unique int id
      ScrAddrIdMap scrAddrIds_;

      mutable std::mutex mu_;

   public:
      void init(LMDBBlockDatabase*);
      void update(ScrAddrFilter*);
      void merge(AddressContext&);
      void updateHashMap(const HashMap&);

      const HashMap& getHashMap(void) const;
      const ScrAddrIdMap& getScrAddrIdMap(void) const;
   };

   /////////////////////////////////////////////////////////////////////////////
   // context for one scan
   class ScanContext : public Lockable
   {
   public:
      struct ScanResult
      {
         const bool success;
         const Armory::Hash32 topScannedBlockHash;
         const std::string error;
      };

      const LMDBBlockDatabase* db;
      const std::chrono::milliseconds start;

   private:
      struct ScanStatus
      {
         std::promise<Armory::Hash32> prom;
      };

   private:
      //scrAddr and their respective unique int id
      const ScrAddrIdMap& scrAddrIds_;

      //this mutex is used to update the context data across workers. To lock
      //the context across scans, use the Lockable interface instead.
      mutable std::mutex scanMu_;

      //tx hash to tx key map
      HashMap hashMap_;

      //headers and block data
      std::map<Types::FileId, HeadersByFileStruct> headersByFile_;

      //instantiated when the lock is acquired
      std::unique_ptr<ScanStatus> scanStatus_ = nullptr;

      uint32_t lastScannedHeight = 0;

   private:
      virtual void initAfterLock(void) override;
      virtual void cleanUpBeforeUnlock(void) override;

   public:
      ScanContext(const LMDBBlockDatabase*, const ScrAddrIdMap&, HashMap,
         std::shared_ptr<Blockchain>, HeaderPtr);

      std::vector<Types::FileId> filterFilesToLoad(
         const std::set<Types::FileId>&) const;
      const std::map<Types::FileId, HeadersByFileStruct>& headersByFile(void);
      void updateBlockData(std::vector<std::vector<PreparedBlockData>>&);
      std::vector<PreparedBlockData> consumeBlockData(const BlocksByHeight&);
      size_t getBlockDataCacheSize(void) const;

      const ScrAddrIdMap& getScrAddrIdMap(void) const;
      const HashMap& getHashMap(void) const;
      HashMap moveHashMap(void);
      void updateHashMap(const std::vector<HashMapUnique>&);

      void setFinality(const Armory::Hash32&);
      void setFinality(const std::string&);
      ScanResult waitOnFinality(void);
   };

   /////////////////////////////////////////////////////////////////////////////
   // context per task, for a given scan
   class ScanTaskContext
   {
      friend class ScanTask;

      enum class State : int
      {
         LOAD = 0,
         READ,
         PREPARE,
         MERGE_BLOCKS,
         SCAN_OUTPUTS,
         MERGE_OUTPUTS,
         PREP_NEXT_TASK,
         SCAN_INPUTS,
         COMMIT,
         DONE
      };

   private:
      State state_;
      bool isFinal_;
      std::map<State, std::pair<std::chrono::milliseconds, uint32_t>> timestamps;

   public:
      const Threading::TaskId taskId;
      const uint32_t maxThreadCount;
      const HeaderPtr startHeader;
      const std::shared_ptr<BlockFiles> blockFiles;
      uint32_t workerCount;
      uint32_t workerPeak;

      //a job can have multiple workers, this counter is used to
      //coordinate them during
      std::atomic<uint32_t> counter;

      //a job with multiple workers needs to merge results at job
      //end; it will lock this mutex to that avail
      std::mutex taskMu;

      /* the actual job results */

      //load job result: the consecutive set of blocks we want to scan,
      //along with the block file ids
      BlocksByHeight blocksByHeight;
      std::vector<Types::FileId> filesToLoad;

      //read job result
      std::map<Types::FileId, std::unique_ptr<FileUtils::FileCopy>> fileCopies;

      //prepare job result
      std::vector<HeaderPtr> blocksToPrepare;
      std::vector<std::vector<PreparedBlockData>> resultOfPrepareJob;
   
      //merge blocks result, the actually blocks datga to scan, ordered
      //by block height
      std::vector<PreparedBlockData> blocksToScan;

      //scan jobs results
      std::deque<ParsedTxOut> addrHistory;
      std::deque<std::pair<Types::TxIOKey, Types::TxIOKey>> spenders;

      /***
      hashMaps is populated by both output and input scan jobs.
      It is used in the MERGE_OUTPUTS job to update the scan context's
      hash maps, and later in the COMMIT job to update the KNOWNHASHES db
      ***/
      std::vector<HashMapUnique> hashMaps;

   public:
      ScanTaskContext(Threading::TaskId, uint32_t, HeaderPtr,
         std::shared_ptr<BlockFiles>);
      void incrementWorkerCount(void);
      void bumpState(void);
      bool isFinal(void) const;
      State state(void) const;
      void printStats(std::chrono::milliseconds) const;
      static std::string_view getStateName(State);
   };

   /////////////////////////////////////////////////////////////////////////////
   // the actual task
   class ScanTask : public Threading::Task
   {
   private:
      std::shared_ptr<ScanContext> scanCtx_;
      std::shared_ptr<ScanTaskContext> taskCtx_;

   private:
      void setTaskIsFinal(void);

   public:
      ScanTask(uint32_t, HeaderPtr,
         std::shared_ptr<BlockFiles>,
         std::shared_ptr<ScanContext>);

      std::pair<std::unique_ptr<Threading::Job>, bool> getJob(void) override;
      Priority getPriority(void) const override;

      //a ScanTask can schedule another ScanTask, for the following block range
      bool haveAnotherTask(void) const override;
      std::unique_ptr<Task> getNextTask(void) const override;
      void setFailure(const std::string&) override;
   };

   /////////////////////////////////////////////////////////////////////////////
   // the jobs for the scan task
   class LoadJob : public Threading::Job
   {
   private:
      const std::shared_ptr<ScanContext> scanCtx_;
      const std::shared_ptr<ScanTaskContext> taskCtx_;

   public:
      LoadJob(
         std::shared_ptr<ScanContext>,
         std::shared_ptr<ScanTaskContext>);
      Threading::Job::Finality run(void) override;
   };

   class ReadJob : public Threading::Job
   {
   private:
      const std::shared_ptr<ScanContext> scanCtx_;
      const std::shared_ptr<ScanTaskContext> taskCtx_;

   public:
      ReadJob(
         std::shared_ptr<ScanContext>,
         std::shared_ptr<ScanTaskContext>);
      Threading::Job::Finality run(void) override;
   };

   ////////
   class PrepareJob : public Threading::Job
   {
   private:
      const std::shared_ptr<ScanContext> scanCtx_;
      const std::shared_ptr<ScanTaskContext> taskCtx_;

   public:
      PrepareJob(
         std::shared_ptr<ScanContext>,
         std::shared_ptr<ScanTaskContext>);
      Threading::Job::Finality run(void) override;
   };

   ////////
   class MergeBlocksJob : public Threading::Job
   {
   private:
      const std::shared_ptr<ScanContext> scanCtx_;
      const std::shared_ptr<ScanTaskContext> taskCtx_;

   public:
      MergeBlocksJob(
         std::shared_ptr<ScanContext>,
         std::shared_ptr<ScanTaskContext>);
      Threading::Job::Finality run(void) override;
   };

   ////////
   class ScanOutputsJob : public Threading::Job
   {
   private:
      const std::shared_ptr<ScanContext> scanCtx_;
      const std::shared_ptr<ScanTaskContext> taskCtx_;

   public:
      ScanOutputsJob(
         std::shared_ptr<ScanContext>,
         std::shared_ptr<ScanTaskContext>);
      Threading::Job::Finality run(void) override;
   };

   ////////
   class MergeOutputsJob : public Threading::Job
   {
   private:
      const std::shared_ptr<ScanContext> scanCtx_;
      const std::shared_ptr<ScanTaskContext> taskCtx_;

   public:
      MergeOutputsJob(
         std::shared_ptr<ScanContext>,
         std::shared_ptr<ScanTaskContext>);
      Threading::Job::Finality run(void) override;
   };

   ////////
   class ScanInputsJob : public Threading::Job
   {
   private:
      const std::shared_ptr<ScanContext> scanCtx_;
      const std::shared_ptr<ScanTaskContext> taskCtx_;

   public:
      ScanInputsJob(
         std::shared_ptr<ScanContext>,
         std::shared_ptr<ScanTaskContext>);
      Threading::Job::Finality run(void) override;
   };

   ////////
   class CommitJob : public Threading::Job
   {
   private:
      const std::shared_ptr<ScanContext> scanCtx_;
      const std::shared_ptr<ScanTaskContext> taskCtx_;

   public:
      CommitJob(
         std::shared_ptr<ScanContext>,
         std::shared_ptr<ScanTaskContext>);
      Threading::Job::Finality run(void) override;
   };

   /////////////////////////////////////////////////////////////////////////////
   class Scanner
   {
   private:
      const LMDBBlockDatabase* db_;
      const std::shared_ptr<BlockFiles> blkFiles_;
      const uint32_t threadCount_;

   public:
      Scanner(LMDBBlockDatabase*, std::shared_ptr<BlockFiles>,
         uint32_t, const BDMProgress::ReportFunc&);

      ScanContext::ScanResult run(HeaderPtr, std::shared_ptr<Blockchain>,
         const std::unique_ptr<AddressContext>&);
      const Hash32& getTopScannedBlockHash(void) const;
   };
} //namespace Armory
