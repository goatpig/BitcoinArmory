////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2026, goatpig.                                              //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include <cstring>

#include "ScannerBare.h"
#include <Utils/ArmoryConfig.h>
#include <Utils/FileUtils.h>
#include <Utils/BCTX.h>
#include <Utils/BtcUtils.h>

#include "BlockDataMap.h"
#include "Blockchain.h"
#include "StoredBlockObj.h"
#include "lmdb_wrapper.h"
#include "ScrAddrFilter.h"

using namespace Armory;
using namespace std::string_view_literals;

namespace {
   std::chrono::milliseconds getTimestampMs()
   {
      auto now = std::chrono::system_clock::now();
      auto now_ms = std::chrono::time_point_cast<std::chrono::milliseconds>(now);
      return now_ms.time_since_epoch();
   }
}

////////////////////////////////////////////////////////////////////////////////
// Scanner
Scanner::Scanner(LMDBBlockDatabase* db,
   std::shared_ptr<BlockFiles> blkFiles,
   const BDMProgress::ReportFunc&) :
   db_{db}, blkFiles_{blkFiles}
{}

ScanContext::ScanResult Scanner::run(
   HeaderPtr startHeader, std::shared_ptr<Blockchain> bcPtr,
   const std::unique_ptr<AddressContext>& addrCtx,
   std::shared_ptr<Threading::ThreadPool> pool)
{
   auto scanCtx = std::make_shared<ScanContext>(
      db_, addrCtx->getScrAddrIdMap(), addrCtx->getHashMap(), bcPtr,
      startHeader, pool->threadCount());
   pool->scheduleTask(std::make_unique<ScanTask>(
      startHeader, blkFiles_, scanCtx));

   /*
   A thread pool runs any amount of tasks, it isn't aware of what each
   task does.

   For block data scans, a task covers a range of block heights, and queues
   the next range if there are blocks left to scan. The ScanContext carries
   that data so we have to check against the main context, not a single task.

   To that avail, we lock the scan context, which will reset its completion
   promise. We then wait on that promise.
   */
   SingleLock lock{scanCtx.get()};
   auto scanResult = scanCtx->waitOnFinality();
   if (scanResult.success) {
      //as a final step, update the hash map of the AddressContext
      auto scanHashMap = scanCtx->moveHashMap();
      addrCtx->updateHashMap(scanHashMap);
   }
   return scanResult;
}

/*** PreparedBlockData definitions ***/
////////////////////////////////////////////////////////////////////////////////
// PreparedTx
PreparedInput::PreparedInput(BinaryDataRef hash) :
   outpointHash{hash}
{}

////////////////////////////////////////////////////////////////////////////////
// PreparedTx
PreparedTx::PreparedTx(const BinaryData& hash) :
   txHash{hash}
{}

/*** Context definitions ***/

////////////////////////////////////////////////////////////////////////////////
// AddressContext
void AddressContext::init(LMDBBlockDatabase* db)
{
   if (!hashMap_.empty()) {
      throw std::runtime_error("hashmap isn't empty");
   }
   auto tx = db->beginTransaction(
      DB_SELECT::KNOWNHASHES, LMDB::Mode::ReadOnly);

   auto ldbIter = tx->getIterator();
   for (ldbIter.seekToFirst(); ldbIter.isValid(); ldbIter.advanceAndRead()) {
      auto keyRef = ldbIter.getKeyRef();
      if (keyRef.getSize() != 32) {
         //not a hash entry
         continue;
      }

      auto dataReader = ldbIter.getValueReader();
      std::set<uint64_t> vals;
      for (unsigned i = 0; i < dataReader.getSize() / 8; i++) {
         vals.emplace(dataReader.get_uint64_t());
      }
      hashMap_.emplace(Hash32{keyRef}, std::move(vals));
   }
}

void AddressContext::update(ScrAddrFilter* saf)
{
   scrAddrIds_ = std::move(saf->getScrAddrIds());
}

const ScrAddrIdMap& AddressContext::getScrAddrIdMap() const
{
   return scrAddrIds_;
}

void AddressContext::updateHashMap(const HashMap& incomingMap)
{
   //ScannerBare implementation of the hash map update: straight forward
   //merge of the incoming map into the context's map
   std::unique_lock<std::mutex> lock(mu_);
   for (const auto& hashPair : incomingMap) {
      auto emplaceIter = hashMap_.emplace(hashPair.first, hashPair.second);
      if (emplaceIter.second == false) {
         for (const auto& txKey : hashPair.second) {
            emplaceIter.first->second.emplace(txKey);
         }
      }
   }
}

const HashMap& AddressContext::getHashMap() const
{
   //lock the mutex to reflect the map changes in caller thread
   std::unique_lock<std::mutex> lock{mu_};
   return hashMap_;
}

void AddressContext::merge(AddressContext& incoming)
{
   //we only care to merge the hashMap from the incoming context
   //we also expect the incoming hashMap has a single txkey per hash
   //therefor, we can use update(hashMap) as is and ignore the return map
   updateHashMap(incoming.hashMap_);
}

////////////////////////////////////////////////////////////////////////////////
// ScanContext
ScanContext::ScanContext(const LMDBBlockDatabase* dbPtr,
   const ScrAddrIdMap& scrAddrIdMap, HashMap txHashMap,
   std::shared_ptr<Blockchain> bcPtr, HeaderPtr startHeader,
   uint32_t threadCount) :
   db{dbPtr}, scrAddrIds_{scrAddrIdMap}, hashMap_{std::move(txHashMap)},
   maxWorkers{threadCount}, start{getTimestampMs()}
{
   //sort headers by fileId from targeted start
   const auto& headersById = bcPtr->headersById();
   auto currentHeader = startHeader;
   while (currentHeader != nullptr) {
      auto headersStructIter = headersByFile_.find(currentHeader->getBlockFileId());
      if (headersStructIter == headersByFile_.end()) {
         headersStructIter = headersByFile_.emplace(
            currentHeader->getBlockFileId(), HeadersByFileStruct{}
         ).first;
      }
      headersStructIter->second.blocks.emplace(
         currentHeader->getBlockHeight(),
         PreparedBlockData{currentHeader}
      );
      currentHeader = currentHeader->getNextHeader();
   }
}

////////
void ScanContext::initAfterLock()
{
   if (scanStatus_ != nullptr) {
      throw LockableException("ScanStatus is set before locking");
   }
   scanStatus_ = std::make_unique<ScanStatus>();
}

void ScanContext::cleanUpBeforeUnlock()
{
   scanStatus_.reset();
}

////////
std::vector<Types::FileId> ScanContext::filterFilesToLoad(
   const std::set<Types::FileId>& fileIds) const
{
   std::vector<Types::FileId> result;
   std::unique_lock<std::mutex> lock{scanMu_};

   for (const auto& fileId : fileIds) {
      const auto& fileIdObj = headersByFile_.at(fileId);
      if (!fileIdObj.loaded) {
         result.emplace_back(fileId);
      }
   }
   return result;
}

const std::map<Types::FileId, HeadersByFileStruct>& ScanContext::headersByFile()
{
   std::unique_lock<std::mutex> lock{scanMu_};
   return headersByFile_;
}

void ScanContext::updateBlockData(
   std::vector<std::vector<PreparedBlockData>>& parsedBlocksVec)
{
   std::unique_lock<std::mutex> lock{scanMu_};
   for (auto& parsedBlocks : parsedBlocksVec) {
      for (auto& parsedBlock : parsedBlocks) {
         auto& fileMapObj = headersByFile_.at(
            parsedBlock.header->getBlockFileId());
         auto& blockData = fileMapObj.blocks.at(
            parsedBlock.header->getBlockHeight());
         blockData.txs = std::move(parsedBlock.txs);
         fileMapObj.loaded = true;
      }
   }
}

std::vector<PreparedBlockData> ScanContext::consumeBlockData(const BlocksByHeight& blocks)
{
   std::vector<PreparedBlockData> result;
   result.reserve(blocks.size());

   std::unique_lock<std::mutex> lock{scanMu_};
   for (const auto& block : blocks) {
      //add the block
      auto& emplacedBlock = result.emplace_back(block.second);

      //look for the block data carried in scan ctx
      auto fileMapIter = headersByFile_.find(
         emplacedBlock.header->getBlockFileId());
      auto blockDataIter = fileMapIter->second.blocks.find(
         emplacedBlock.header->getBlockHeight());

      //move the block data into our result vector
      emplacedBlock.txs = std::move(blockDataIter->second.txs);

      //clean up the block data from scan context
      fileMapIter->second.blocks.erase(blockDataIter);
      if (fileMapIter->second.blocks.empty()) {
         headersByFile_.erase(fileMapIter);
      }
   }
   return result;
}

size_t ScanContext::getBlockDataCacheSize() const
{
   std::unique_lock<std::mutex> lock{scanMu_};
   size_t result = 0;

   for (const auto& blockFile : headersByFile_) {
      if (!blockFile.second.loaded) {
         continue;
      }
      for (const auto& block : blockFile.second.blocks) {
         if (block.second.txs.empty()) {
            continue;
         }
         result += block.second.header->getBlockSize();
      }
   }
   return result;
}

////////
const ScrAddrIdMap& ScanContext::getScrAddrIdMap() const
{
   return scrAddrIds_;
}

////////
const HashMap& ScanContext::getHashMap() const
{
   std::unique_lock<std::mutex> lock{scanMu_};
   return hashMap_;
}

HashMap ScanContext::moveHashMap()
{
   std::unique_lock<std::mutex> lock{scanMu_};
   return std::move(hashMap_);
}

void ScanContext::updateHashMap(const std::vector<HashMapUnique>& jobResults)
{
   std::unique_lock<std::mutex> lock{scanMu_};
   for (const auto& resultVec : jobResults) {
      for (const auto& hashPair : resultVec) {
         //low likelyhood that the scan context knows this hash, it is
         //therefor cheaper to blindly insert the hash and remedy
         //collisions after.
         auto emplaceResult = hashMap_.emplace(
            hashPair.first,
            std::set<Types::TxKey>{ hashPair.second }
         );
         if (!emplaceResult.second) {
            emplaceResult.first->second.emplace(hashPair.second);
         }
      }
   }
}

////////
void ScanContext::setFinality(const Hash32& lastScannedHash)
{
   if (scanStatus_ == nullptr) {
      LOGWARN << "trying to set finality on a scan context that isn't locked";
      return;
   }
   scanStatus_->prom.set_value(lastScannedHash);
}

void ScanContext::setFinality(const std::string& error)
{
   if (scanStatus_ == nullptr) {
      LOGWARN << "trying to set finality on a scan context that isn't locked";
      return;
   }
   scanStatus_->prom.set_exception(
      std::make_exception_ptr(std::runtime_error(error)));
}

ScanContext::ScanResult ScanContext::waitOnFinality()
{
   if (!ownsLock()) {
      throw std::runtime_error("we have to own the lock to wait on result");
   }
   if (scanStatus_ == nullptr) {
      throw std::runtime_error("scanStatus is not set");
   }
   auto fut = scanStatus_->prom.get_future();
   try {
      auto finalHash = fut.get();
      return { true, finalHash, {} };
   } catch (const std::exception& e) {
      return { false, Hash32{}, e.what() };
   }
}

////////////////////////////////////////////////////////////////////////////////
// ScanTaskContext
ScanTaskContext::ScanTaskContext(Threading::TaskId id,
   HeaderPtr header,
   std::shared_ptr<BlockFiles> blkFiles) :
   taskId{id}, startHeader{header}, blockFiles{blkFiles}
{
   state_ = State::LOAD;
   timestamps[State::LOAD] = std::make_pair(getTimestampMs(), 0);
   isFinal_ = false;

   workerCount = 0;
   workerPeak = 0;
   counter.store(0, std::memory_order_relaxed);
}

void ScanTaskContext::bumpState()
{
   if (state_ <= State::DONE) {
      state_ = State{(int)state_ + 1};
   }
   auto now = std::chrono::system_clock::now();
   auto now_ms = std::chrono::time_point_cast<std::chrono::milliseconds>(now);
   timestamps[state_] = std::make_pair(getTimestampMs(), workerPeak);

   workerCount = 0;
   workerPeak = 0;
   counter.store(0, std::memory_order_relaxed);
}

void ScanTaskContext::incrementWorkerCount()
{
   ++workerCount;
   workerPeak = std::max(workerPeak, workerCount);
}

bool ScanTaskContext::isFinal() const
{
   return isFinal_;
}

////////
std::string_view ScanTaskContext::getStateName(State s)
{
   switch (s)
   {
      case State::LOAD:
         return "LOAD"sv;

      case State::READ:
         return "READ"sv;

      case State::PREPARE:
         return "PREPARE"sv;

      case State::MERGE_BLOCKS:
         return "MERGE_BLOCKS"sv;

      case State::SCAN_OUTPUTS:
         return "SCAN_OUTPUTS"sv;

      case State::MERGE_OUTPUTS:
         return "MERGE_OUTPUTS"sv;

      case State::PREP_NEXT_TASK:
         return "PREP_NEXT_TASK"sv;

      case State::SCAN_INPUTS:
         return "SCAN_INPUTS"sv;

      case State::COMMIT:
         return "COMMIT"sv;

      case State::DONE:
         return "DONE"sv;

      default:
         return "N/A"sv;
   }
}

void ScanTaskContext::printStats(std::chrono::milliseconds start) const
{
   auto now = getTimestampMs();
   std::cout << std::format("   task lifetime: {}, scan lifetime: {}",
      timestamps.rbegin()->second.first - timestamps.begin()->second.first,
      std::chrono::duration_cast<std::chrono::seconds>(now - start)) << std::endl;
   for (int i = 0; i != (int)State::DONE; i++) {
      auto tsFirst = timestamps.at((State)i);
      auto tsNext = timestamps.at((State)(i+1));
      std::cout << std::format("      {}: {}, peak workers: {}",
         getStateName((State)i), tsNext.first - tsFirst.first, tsNext.second) << std::endl;
   }
}

/*** ScanTask defintions ***/

////////////////////////////////////////////////////////////////////////////////
// ScanTask
ScanTask::ScanTask(HeaderPtr startHeader,
   std::shared_ptr<BlockFiles> blkFiles,
   std::shared_ptr<ScanContext> scanCtx) :
   Threading::Task{}, scanCtx_{scanCtx}
{
   taskCtx_ = std::make_shared<ScanTaskContext>(
      getId(), startHeader, blkFiles);
}

std::pair<std::unique_ptr<Threading::Job>, bool> ScanTask::getJob()
{
   std::unique_lock<std::mutex> lock{taskCtx_->taskMu};
   switch (taskCtx_->state_)
   {
      case ScanTaskContext::State::LOAD:
      {
         auto job = std::make_unique<LoadJob>(scanCtx_, taskCtx_);
         if (job->hasEnoughWorkers()) {
            return { nullptr, false };
         }
         taskCtx_->incrementWorkerCount();
         auto hasEnoughWorkers = job->hasEnoughWorkers();
         return { std::move(job), !hasEnoughWorkers };
      }

      case ScanTaskContext::State::READ:
      {
         auto job = std::make_unique<ReadJob>(scanCtx_, taskCtx_);
         if (job->hasEnoughWorkers()) {
            return { nullptr, false };
         }
         taskCtx_->incrementWorkerCount();
         auto hasEnoughWorkers = job->hasEnoughWorkers();
         return { std::move(job), !hasEnoughWorkers };
      }

      case ScanTaskContext::State::PREPARE:
      {
         auto job = std::make_unique<PrepareJob>(scanCtx_, taskCtx_);
         if (job->hasEnoughWorkers()) {
            return { nullptr, false };
         }
         taskCtx_->incrementWorkerCount();
         auto hasEnoughWorkers = job->hasEnoughWorkers();
         return { std::move(job), !hasEnoughWorkers };
      }

      case ScanTaskContext::State::MERGE_BLOCKS:
      {
         auto job = std::make_unique<MergeBlocksJob>(scanCtx_, taskCtx_);
         if (job->hasEnoughWorkers()) {
            return { nullptr, false };
         }
         taskCtx_->incrementWorkerCount();
         auto hasEnoughWorkers = job->hasEnoughWorkers();
         return { std::move(job), !hasEnoughWorkers };
      }

      case ScanTaskContext::State::SCAN_OUTPUTS:
      {
         auto job = std::make_unique<ScanOutputsJob>(scanCtx_, taskCtx_);
         if (job->hasEnoughWorkers()) {
            return { nullptr, false };
         }
         taskCtx_->incrementWorkerCount();
         auto hasEnoughWorkers = job->hasEnoughWorkers();
         return { std::move(job), !hasEnoughWorkers };
      }

      case ScanTaskContext::State::MERGE_OUTPUTS:
      {
         auto job = std::make_unique<MergeOutputsJob>(scanCtx_, taskCtx_);
         if (job->hasEnoughWorkers()) {
            return { nullptr, false };
         }
         taskCtx_->incrementWorkerCount();
         auto hasEnoughWorkers = job->hasEnoughWorkers();
         return { std::move(job), !hasEnoughWorkers };
      }

      case ScanTaskContext::State::SCAN_INPUTS:
      {
         auto job = std::make_unique<ScanInputsJob>(scanCtx_, taskCtx_);
         if (job->hasEnoughWorkers()) {
            return { nullptr, false };
         }
         taskCtx_->incrementWorkerCount();
         auto hasEnoughWorkers = job->hasEnoughWorkers();
         return { std::move(job), !hasEnoughWorkers };
      }

      case ScanTaskContext::State::COMMIT:
      {
         auto job = std::make_unique<CommitJob>(scanCtx_, taskCtx_);
         if (job->hasEnoughWorkers()) {
            return { nullptr, false };
         }
         taskCtx_->incrementWorkerCount();
         auto hasEnoughWorkers = job->hasEnoughWorkers();
         return { std::move(job), !hasEnoughWorkers };
      }

      default:
         return { nullptr, false };
   }
}

Threading::Task::Priority ScanTask::getPriority() const
{
   /*
   The logic behind priority:
      Mulit-hreaded jobs hog as many workers as available. Single-threaded
      jobs need to complete to progress to the next job so they shouldn't
      have to compete with MT jobs for workers. Therefor, prioritize ST jobs
      over adjacent MT jobs.
   */

   std::unique_lock<std::mutex> lock{taskCtx_->taskMu};
   switch (taskCtx_->state_)
   {
      case ScanTaskContext::State::LOAD:
         return Threading::Task::Priority::LOWEST;

      case ScanTaskContext::State::READ:
         return Threading::Task::Priority::LOWEST;

      case ScanTaskContext::State::PREPARE:
         return Threading::Task::Priority::LOW;

      case ScanTaskContext::State::MERGE_BLOCKS:
         return Threading::Task::Priority::HIGH;

      case ScanTaskContext::State::SCAN_OUTPUTS:
         return Threading::Task::Priority::MID;

      case ScanTaskContext::State::MERGE_OUTPUTS:
         return Threading::Task::Priority::VERY_HIGH;

      case ScanTaskContext::State::SCAN_INPUTS:
         return Threading::Task::Priority::HIGH;

      case ScanTaskContext::State::COMMIT:
         return Threading::Task::Priority::HIGHEST;

      default:
         //in doubt, return highest priority to guarantee the
         //job gets workers assigned
         return Threading::Task::Priority::HIGHEST;
   }
}

bool ScanTask::haveAnotherTask() const
{
   std::unique_lock<std::mutex> lock{taskCtx_->taskMu};
   return taskCtx_->state_ == ScanTaskContext::State::PREP_NEXT_TASK;
}

std::unique_ptr<Threading::Task> ScanTask::getNextTask() const
{
   std::unique_lock<std::mutex> lock{taskCtx_->taskMu};
   if (taskCtx_->state_ != ScanTaskContext::State::PREP_NEXT_TASK) {
      throw std::runtime_error(std::format(
         "ScanTask has no new task at state {}", (int)taskCtx_->state_));
   }
   taskCtx_->bumpState();

   //figure out the next start block
   if (taskCtx_->blocksToScan.empty()) {
      //this shouldn't be empty, treat as end of scan for now
      taskCtx_->isFinal_ = true;
      return nullptr;
   }
   auto lastBlockToScan = taskCtx_->blocksToScan.at(
      taskCtx_->blocksToScan.size() - 1);
   auto nextHeader = lastBlockToScan.header->getNextHeader();
   if (nextHeader == nullptr) {
      //nothing left to scan, this is the last task
      taskCtx_->isFinal_ = true;
      return nullptr;
   }

   //build & return next scan task
   return std::make_unique<ScanTask>(
      nextHeader,
      taskCtx_->blockFiles,
      scanCtx_);
}

void ScanTask::setFailure(const std::string& err)
{
   scanCtx_->setFinality(err);
}

/*** Jobs implementation starts here ***/

////////////////////////////////////////////////////////////////////////////////
// ScanJob
ScanJob::ScanJob(const std::string& jobName,
   std::shared_ptr<ScanContext> scanCtx,
   std::shared_ptr<ScanTaskContext> taskCtx) :
   Threading::Job{taskCtx->taskId, jobName},
   scanCtx_{scanCtx}, taskCtx_{taskCtx}
{}

ScanJob::~ScanJob()
{}

////////////////////////////////////////////////////////////////////////////////
/* LoadJob - Single-threaded

   Find a consecutive string of blocks for memTarget worth of data to parse,
   sorted by height. Figure out the associated block files which we do not
   hold in the cache.
*/
LoadJob::LoadJob(std::shared_ptr<ScanContext> scanCtx,
   std::shared_ptr<ScanTaskContext> taskCtx) :
   ScanJob{"load block file", scanCtx, taskCtx}
{}

bool LoadJob::hasEnoughWorkers() const
{
   return taskCtx_->workerCount >= 1;
}

Threading::Job::Finality LoadJob::run()
{
   /***
   Line up memTarget worth of block data.
   We treat ramUsage as the number of block files to load per task.
   We treat a block file as 128MB worth of data.
   ***/
#ifndef UNIT_TESTS
   size_t memTarget = Config::DBSettings::ramUsage() * 128 * 1024 * 1024;
#else
   size_t memTarget = 600;
#endif

   std::set<Types::FileId> filesToLoad;
   BlocksByHeight blocksByHeight;

   size_t totalBytes = 0;
   auto currentHeader = taskCtx_->startHeader;
   while (totalBytes < memTarget) {
      if (currentHeader == nullptr) {
         break;
      }
      if (!currentHeader->isMainBranch()) {
         currentHeader = currentHeader->getNextHeader();
         continue;
      }
      totalBytes += currentHeader->getBlockSize();
      blocksByHeight.emplace(
         currentHeader->getBlockHeight(),
         PreparedBlockData{currentHeader}
      );

      //track block files we need data from
      filesToLoad.emplace(currentHeader->getBlockFileId());
      currentHeader = currentHeader->getNextHeader();
   }

   //filter out the block files we have already loaded in previous tasks
   std::unique_lock<std::mutex> taskLock{taskCtx_->taskMu};
   taskCtx_->filesToLoad = scanCtx_->filterFilesToLoad(filesToLoad);
   taskCtx_->blocksByHeight = std::move(blocksByHeight);

   //bump state and return
   taskCtx_->bumpState();
   return Threading::Job::Finality::JOB_DONE_CONTINUE_TASK;
}

////////////////////////////////////////////////////////////////////////////////
/* ReadJob - Multi-threaded

   Read block files from disk, save in ram

   NOTE: this job is meant to be multi-threaded but that seems to slow down
         the IO more than anything else, so it's gimped to a single thread
         for now.
*/
ReadJob::ReadJob(std::shared_ptr<ScanContext> scanCtx,
   std::shared_ptr<ScanTaskContext> taskCtx) :
   ScanJob{"prepare block data", scanCtx, taskCtx}
{}

bool ReadJob::hasEnoughWorkers() const
{
   return taskCtx_->workerCount >= 1;
}

Threading::Job::Finality ReadJob::run()
{
   std::unique_lock<std::mutex> taskLock{taskCtx_->taskMu};
   const auto& filesToLoad = taskCtx_->filesToLoad;
   taskLock.unlock();

   std::map<Types::FileId, std::unique_ptr<FileUtils::FileCopy>> fileCopies;
   while (true) {
      auto index = taskCtx_->counter.fetch_add(1, std::memory_order_relaxed);
      if (index >= filesToLoad.size()) {
         break;
      }

      auto fileId = filesToLoad.at(index);
      try {
         auto fileStat = taskCtx_->blockFiles->getFileStatForID(fileId);
         auto& fileCopy = fileCopies.emplace(
            fileId,
            std::make_unique<FileUtils::FileCopy>(fileStat.path)
         ).first->second;
         if (Config::DBSettings::isXored()) {
            fileCopy->xorMe(Config::DBSettings::getXorKey());
         }
      } catch (const std::range_error&) {
         //could not find the fileId, something went wrong
         LOGERR << "could not load fileId " << fileId;
         return Threading::Job::Finality::JOB_FAILURE;
      }
   }

   taskLock.lock();
   for (auto& fileCopy : fileCopies) {
      taskCtx_->fileCopies.emplace(
         fileCopy.first, std::move(fileCopy.second));
   }

   if (--taskCtx_->workerCount > 0) {
      //there are workers left for this job
      return Threading::Job::Finality::JOB_STILL_RUNNING;
   } else {
      //setup the block preparation job
      taskCtx_->resultOfPrepareJob.reserve(scanCtx_->maxWorkers);

      //setup a continuous vector of headers we need to prepare block data for
      taskCtx_->blocksToPrepare.reserve(taskCtx_->filesToLoad.size() * 200);
      const auto& headersMap = scanCtx_->headersByFile();
      for (const auto& fileId : taskCtx_->filesToLoad) {
         auto headersByFile = headersMap.at(fileId);
         for (const auto& headersPair : headersByFile.blocks) {
            taskCtx_->blocksToPrepare.emplace_back(headersPair.second.header);
         }
      }

      taskCtx_->bumpState();
      return Threading::Job::Finality::JOB_DONE_CONTINUE_TASK;
   }
}


////////////////////////////////////////////////////////////////////////////////
/* PrepareJob - Multi-threaded

   Run through all headers known for the loaded block files, break down the
   associated raw chain data into usable entries for the scan jobs.
*/
PrepareJob::PrepareJob(std::shared_ptr<ScanContext> scanCtx,
   std::shared_ptr<ScanTaskContext> taskCtx) :
   ScanJob{"prepare block data", scanCtx, taskCtx}
{}

bool PrepareJob::hasEnoughWorkers() const
{
   uint32_t threshold = std::min(
      (taskCtx_->blocksToPrepare.size() + 2) / 2,
      (size_t)scanCtx_->maxWorkers);
   return taskCtx_->workerCount >= threshold;
}

Threading::Job::Finality PrepareJob::run()
{
   std::vector<PreparedBlockData> preparedBlocks;
   preparedBlocks.reserve(taskCtx_->blocksToPrepare.size());

   std::unique_lock<std::mutex> taskLock{taskCtx_->taskMu};
   const auto& blocksToPrepare = taskCtx_->blocksToPrepare;
   taskLock.unlock();

   while (true) {
      auto index = taskCtx_->counter.fetch_add(1, std::memory_order_relaxed);
      if (index >= blocksToPrepare.size()) {
         break;
      }
      const auto& header = blocksToPrepare.at(index);
      if (!header->isMainBranch()) {
         continue;
      }

      //NOTE: piggy back on BlockData for now, but we do not need most of
      //that deserialized data, so we should write something bespoke to speed
      //this up
      const auto& fileCopy = taskCtx_->fileCopies.at(header->getBlockFileId());
      auto blockData = BlockData::deserialize(
         fileCopy->ptr() + header->getOffset(),
         fileCopy->size() - header->getOffset(),
         header, BlockData::CheckHashes::NoChecks
      );

      //convert to PreparedBlockData
      PreparedBlockData preparedBlock{header};

      const auto& txns = blockData->getTxns();
      preparedBlock.txs.reserve(txns.size());
      for (unsigned txId = 0; txId < txns.size(); txId++) {
         const auto& txn = txns[txId];
         PreparedTx preparedTx{txn->getHash()};

         //inputs
         preparedTx.inputs.reserve(txn->txins_.size());
         for (unsigned txInId = 0; txInId < txn->txins_.size(); txInId++) {
            auto txInRef = txn->getTxInRef(txInId);

            //outpoint hash
            PreparedInput preparedInput{txInRef.getSliceRef(0, 32)};
            if (txId == 0 && txInId == 0) {
               //don't process the coinbase input any futher
               preparedTx.inputs.emplace_back(std::move(preparedInput));
               continue;
            }

            //outpoint id
            uint32_t outpointId;
            std::memcpy(&outpointId, txInRef.getPtr() + 32, 4);
            if (outpointId >= UINT16_MAX) {
               //we do not tolerate outpoint ids over 16 bits
               LOGERR << "outpointId over 16 bits!";
               return Threading::Job::Finality::JOB_FAILURE;
            }
            preparedInput.outpointIndex = (uint16_t)outpointId;

            //append input to tx
            preparedTx.inputs.emplace_back(std::move(preparedInput));
         }

         //outputs
         preparedTx.outputs.reserve(txn->txouts_.size());
         for (unsigned i = 0; i < txn->txouts_.size(); i++) {
            BinaryRefReader brr{txn->getTxOutRef(i)};
            PreparedOutput preparedOutput;

            //amount
            preparedOutput.amount = brr.get_uint64_t();

            //scrAddr
            size_t scriptSize = (unsigned)brr.get_var_int();
            if (scriptSize != 0) {
               preparedOutput.scrAddr = BtcUtils::getTxOutScrAddr(
                  brr.get_BinaryDataRef(scriptSize));
            }

            //append output to tx
            preparedTx.outputs.emplace_back(std::move(preparedOutput));
         }

         //append tx to block
         preparedBlock.txs.emplace_back(std::move(preparedTx));
      }

      //append block to result
      preparedBlocks.emplace_back(std::move(preparedBlock));
   }

   //merge result into task context
   taskLock.lock();
   taskCtx_->resultOfPrepareJob.emplace_back(std::move(preparedBlocks));

   if (--taskCtx_->workerCount > 0) {
      //there are workers left for this job
      return Threading::Job::Finality::JOB_STILL_RUNNING;
   } else {
      //we're the last worker for the job, clear the file copies as we are
      //done with them, then bump task state to the merge blocks job
      taskCtx_->fileCopies.clear();
      taskCtx_->bumpState();
      return Threading::Job::Finality::JOB_DONE_CONTINUE_TASK;
   }
}

////////////////////////////////////////////////////////////////////////////////
/* MergeBlocksJob - Single-threaded

   1. update the scan context's fileMap with the newly prepared block data
      from the disordered job result dump.
   2. from that map, create a vector of prepared block data according to
      blocksToPrepare, a vector of headers ordered by consecutive height.
   3. also cleanup the previous job results, as do not need them anymore.
*/
MergeBlocksJob::MergeBlocksJob(std::shared_ptr<ScanContext> scanCtx,
   std::shared_ptr<ScanTaskContext> taskCtx) :
   ScanJob{"merge block data", scanCtx, taskCtx}
{}

bool MergeBlocksJob::hasEnoughWorkers() const
{
   return taskCtx_->workerCount >= 1;
}

Threading::Job::Finality MergeBlocksJob::run()
{
   std::unique_lock<std::mutex> lock{taskCtx_->taskMu};

   //1. update the scan context's fileMap with the prepare job result
   scanCtx_->updateBlockData(taskCtx_->resultOfPrepareJob);

   //2. get the vector of consecutive block data to scan
   taskCtx_->blocksToScan = scanCtx_->consumeBlockData(taskCtx_->blocksByHeight);

   //3. cleanup
   taskCtx_->blocksByHeight.clear();
   taskCtx_->blocksToPrepare.clear();
   taskCtx_->resultOfPrepareJob.clear();

   //done, bump state & reschedule
   taskCtx_->bumpState();
   return Threading::Job::Finality::JOB_DONE_CONTINUE_TASK;
}

////////////////////////////////////////////////////////////////////////////////
/* ScanOutputsJob - Multi-threaded

   1. grab a block
   2. run through its txs' outputs, looking for a matching scrAddr
   3. on match, track:
      3.a. the TxOut keyed by the relevant scrAddrId, along with its amount.
         This is part of the address on-chain history.
      3.b. the tx hash, for the known hash db.
      3.c. the outpoint. At this time in the scan, the output is unspent,
         we will need it when checking inputs.

   NOTE: we can scan blocks out of order within the prepared batched
*/
ScanOutputsJob::ScanOutputsJob(std::shared_ptr<ScanContext> scanCtx,
   std::shared_ptr<ScanTaskContext> taskCtx) :
   ScanJob{"scan outputs", scanCtx, taskCtx}
{}

bool ScanOutputsJob::hasEnoughWorkers() const
{
   uint32_t threshold = std::min(
      taskCtx_->blocksToScan.size() + 1,
      (size_t)scanCtx_->maxWorkers);
   return taskCtx_->workerCount >= threshold;
}

Threading::Job::Finality ScanOutputsJob::run()
{
   HashMapUnique knownHashes;
   std::deque<ParsedTxOut> parsedTxOuts;

   //scrAddrId is read-only for the lifetime of the scan, no need
   //to lock the scan context to use it
   const auto& scrAddrIds = scanCtx_->getScrAddrIdMap();

   while (true) {
      auto counter = taskCtx_->counter.fetch_add(1, std::memory_order_relaxed);
      if (counter >= taskCtx_->blocksToScan.size()) {
         break;
      }

      //1. grab a block
      auto& block = taskCtx_->blocksToScan.at(counter);

      for (Types::TxId txId = 0; txId < block.txs.size(); txId++) {
         auto& tx = block.txs[txId];

         bool txIsRelevant = false;
         for (Types::TxIOId txOutId = 0; txOutId < tx.outputs.size(); txOutId++) {
            //2. run through the outputs, look for a matching scrAddr
            const auto& txOut = tx.outputs[txOutId];
            if (txOut.scrAddr.empty()) {
               continue;
            }

            auto scrAddrIter = scrAddrIds.find(txOut.scrAddr);
            if (scrAddrIter == scrAddrIds.end()) {
               continue;
            }

            /* 3. we have a match */
            txIsRelevant = true;

            //3.a. txout data is keyed by the scrAddr unique id
            const auto& scrAddrId = scrAddrIter->second;
            parsedTxOuts.emplace_back(ParsedTxOut{
               txOut.amount, scrAddrId,
               block.header->getUniqueID(), txId, txOutId
            });
         }

         //we do not need the outputs for this tx anymore
         tx.outputs.clear();

         if (txIsRelevant) {
            //3.b. track this hash and its txkey
            auto txKey = Types::constructTxKey(
               block.header->getUniqueID(), txId);
            knownHashes.emplace(tx.txHash, txKey);

            /* Regarding 3.c.
               The inputs scan job considers all hashes in the scan context's
               hashMap as representing unspent transactions. Known hashes from
               this job are merged into the scan context, so simply populating
               the local knownHashes as part of 3.b. fulfills the 3.c. tracking
               requirement.
            */
         }
      }
   }

   /* worker is done, merge its local results into the task context */

   //lock the task context
   std::unique_lock<std::mutex> lock{taskCtx_->taskMu};

   //move in the hashes
   if (taskCtx_->hashMaps.capacity() != scanCtx_->maxWorkers * 2) {
      //make room for hashes found by the input scanner too
      taskCtx_->hashMaps.reserve(scanCtx_->maxWorkers * 2);
   }
   if (!knownHashes.empty()) {
      taskCtx_->hashMaps.emplace_back(std::move(knownHashes));
   }

   //move in the history
   for (auto& parsedTxOut : parsedTxOuts) {
      taskCtx_->addrHistory.emplace_back(std::move(parsedTxOut));
   }

   if (--taskCtx_->workerCount > 0) {
      //there are workers left for this job
      return Threading::Job::Finality::JOB_STILL_RUNNING;
   } else {
      //we're the last worker for the job, bump the task to the next state
      taskCtx_->bumpState();
      return Threading::Job::Finality::JOB_DONE_CONTINUE_TASK;
   }
}

////////////////////////////////////////////////////////////////////////////////
/* MergeOutputsJob - Single-threaded

   Update the scan context hashMap with all tx hashes from the scan output job.
*/
MergeOutputsJob::MergeOutputsJob(std::shared_ptr<ScanContext> scanCtx,
   std::shared_ptr<ScanTaskContext> taskCtx) :
   ScanJob{"merge scan outputs result", scanCtx, taskCtx}
{}

bool MergeOutputsJob::hasEnoughWorkers() const
{
   return taskCtx_->workerCount >= 1;
}

Threading::Job::Finality MergeOutputsJob::run()
{
   /*
   Same as other merge jobs, we lock the task context to see the effect of
   all previous workers on said context.
   */
   std::unique_lock<std::mutex> lock{taskCtx_->taskMu};
   scanCtx_->updateHashMap(taskCtx_->hashMaps);

   //done, bump state & reschedule
   taskCtx_->bumpState();
   return Threading::Job::Finality::JOB_DONE_CONTINUE_TASK;
}

////////////////////////////////////////////////////////////////////////////////
/* ScanInputsJob - Multi-threaded

   1. grab a block
   2. run through its txs' inputs, looking for an outpoint hash that matches
      the scan context's hash map
   3. on match, track:
      3.a. TxIn, keyed by TxOutKey. This is part of the address on-chain
         history.
      3.b. the tx hash, for the known hash db.

   NOTE 1: An exhaustive outpoint match would check both hash and outpointId.
      To do achieve that, we would need to know the specific output index we own
      within each transactions.
      It is simpler and cheaper to track all spenders of transactions for which
      we carry at least one output, so we ignore the outpointId match entirely.
      The BDV looks up history by ScrAddr, which yields TxOuts. TxIns are then
      fetched by their TxOut keys, so history as seen by the BDV will not be
      polluted by this extra spender data.

   NOTE 2: TxIns are keyed by their relevant TxOuts, not the ScrAddr for the
      consumed outpoint.
      Rationale: while TxIns are part of an address' history, it is expensive
      to resolve the ScrAddr for an outpoint.
      On the other hand, it is cheap to resolve an outpoint to its TxOut key,
      since all we need is the TxHash to TxKey relationship, which ScanContext
      makes available.
      Since we opt to key TxIns by their relevant TxOut, it will be cheap to
      resolve TxIn to ScrAddr relationships when looking up TxIO history, on
      the BDV side of things.

   NOTE 3: It is possible for a tx hash to have multiple TxKeys, in case of a
      reorg. In this case, as with NOTE 1, we tracks all instances of this
      spend. The BDV clients can filter out the TxIOs off the main chain at
      little cost.
*/
ScanInputsJob::ScanInputsJob(std::shared_ptr<ScanContext> scanCtx,
   std::shared_ptr<ScanTaskContext> taskCtx) :
   ScanJob{"scan inputs", scanCtx, taskCtx}
{}

bool ScanInputsJob::hasEnoughWorkers() const
{
   uint32_t threshold = std::min(
      taskCtx_->blocksToScan.size() + 1,
      (size_t)scanCtx_->maxWorkers);
   return taskCtx_->workerCount >= threshold;
}

Threading::Job::Finality ScanInputsJob::run()
{
   HashMapUnique knownHashes;
   std::deque<std::pair<Types::TxIOKey, Types::TxIOKey>> spenders;

   //After the ScanContext bootstrap, its HashMap is only modified by the
   //output scan merge job. So long as we lock the scan context, we are safe.
   const auto& hashMap = scanCtx_->getHashMap();

   while (true) {
      auto counter = taskCtx_->counter.fetch_add(1, std::memory_order_relaxed);
      if (counter >= taskCtx_->blocksToScan.size()) {
         break;
      }

      //1. grab a block
      auto& block = taskCtx_->blocksToScan.at(counter);

      for (Types::TxId txId = 0; txId < block.txs.size(); txId++) {
         auto& tx = block.txs[txId];

         bool txIsRelevant = false;
         for (Types::TxIOId txInId = 0; txInId < tx.inputs.size(); txInId++) {
            if (txId == 0 && txInId == 0) {
               //ignore the coinbase input
               continue;
            }

            //2. run through the inputs, look for outpoint hash matches
            const auto& txIn = tx.inputs[txInId];
            auto hashIter = hashMap.find(txIn.outpointHash);
            if (hashIter == hashMap.end()) {
               continue;
            }

            /* 3. we have a match */
            txIsRelevant = true;

            //3.a. track all spenders by their output
            auto txInKey = Types::constructTxIOKey(
               block.header->getUniqueID(), txId, txInId);
            for (const auto& txKey : hashIter->second) {
               auto txOutKey = Types::constructTxIOKeyFromTxKey(
                  txKey, txIn.outpointIndex);
               spenders.emplace_back(txOutKey, txInKey);
            }
         }

         //we do not need these inputs anymore
         tx.inputs.clear();

         if (txIsRelevant) {
            //3.b. track this hash and its txkey
            auto txKey = Types::constructTxKey(
               block.header->getUniqueID(), txId);
            knownHashes.emplace(tx.txHash, txKey);
         }
      }
   }

   /* worker is done, merge its local results into the task context */

   //lock the task context
   std::unique_lock<std::mutex> lock{taskCtx_->taskMu};

   //move in the known hashes
   if (!knownHashes.empty()) {
      taskCtx_->hashMaps.emplace_back(std::move(knownHashes));
   }

   //move in the input keys
   for (auto& spender : spenders) {
      taskCtx_->spenders.emplace_back(std::move(spender));
   }

   if (--taskCtx_->workerCount > 0) {
      //there are workers left for this job
      return Threading::Job::Finality::JOB_STILL_RUNNING;
   } else {
      //we're the last worker for the job, bump the task to the next state
      taskCtx_->bumpState();
      return Threading::Job::Finality::JOB_DONE_CONTINUE_TASK;
   }
}

////////////////////////////////////////////////////////////////////////////////
/* CommitJob - Single-threaded

   1. Serialize txouts
   2. Write txouts in TXOUTS db
   3. Write txins in TXINS db
   4. Write hashes in KNOWNHASHES db
   5. Update top scanned hash in SCRADDR db

   NOTE1: database model is write ahead. In case of a rollback, txouts, txins
      and known hashes can be safely written over. Only thing that matter is
      that top scanned block hash tracked in the SCRADDR db is commited *AFTER*
      the relevant data hits the other dbs.

   NOTE2: txins are generated in their serialized form at inputs scans, there
      is no explicit serialization step for them, unlike txouts

   NOTE3: some known hashes may already carry a txkey, we do not want to
      overwrite those so we check for collisions at write time.
*/
CommitJob::CommitJob(std::shared_ptr<ScanContext> scanCtx,
   std::shared_ptr<ScanTaskContext> taskCtx) :
   ScanJob{"commit scan result", scanCtx, taskCtx}
{}

bool CommitJob::hasEnoughWorkers() const
{
   return taskCtx_->workerCount >= 1;
}

Threading::Job::Finality CommitJob::run()
{
   /*
   Same as with merge jobs, we lock the task context to see the effect of
   all previous workers on said context.
   */
   std::unique_lock<std::mutex> lock{taskCtx_->taskMu};

   /* 1. serialize txouts */

   std::map<Types::ScrAddrKey, BinaryWriter> serializedTxOuts;
   {
      //order txOuts by scrAddr and blockId
      std::unordered_map<Types::ScrAddrId,
         std::map<Types::BlockId, std::deque<ParsedTxOut>>> scrAddrMap;
      for (auto& txOut : taskCtx_->addrHistory) {
         auto& blockMap = scrAddrMap[txOut.scrAddrId];
         auto& txOuts = blockMap[txOut.blockID];
         txOuts.emplace_back(std::move(txOut));
      }

      //we do not need the precursor anymore
      taskCtx_->addrHistory.clear();

      //serialize
      for (const auto& perScrAddr : scrAddrMap) {
         for (const auto& perBlockId : perScrAddr.second) {
            //serialize the key for this scrAddr and blockId
            auto saKey = Types::constructScrAddrKey(
               perScrAddr.first, perBlockId.first);
            auto emplaceResult = serializedTxOuts.emplace(saKey, BinaryWriter{});

            //reserve the space for serialized txouts: 12 bytes per
            auto& bw = emplaceResult.first->second;
            bw.reserve(12 * perBlockId.second.size());

            //serialize the txouts
            for (const auto& txOut : perBlockId.second) {
               bw.put_uint64_t(txOut.amount);
               bw.put_uint16_t(txOut.txId);
               bw.put_uint16_t(txOut.txOutId);
            }
         }
      }
   }

   /* 2. write txouts */
   {
      auto tx = scanCtx_->db->beginTransaction(
         DB_SELECT::TXOUTS, LMDB::Mode::ReadWrite);
      for (const auto& txoPair : serializedTxOuts) {
         LMDB::DataRef keyRef{sizeof(uint64_t), (const uint8_t*)&txoPair.first};
         auto valBdr = txoPair.second.getDataRef();
         LMDB::DataRef valRef{valBdr.getSize(), valBdr.getPtr()};
         tx->insert(keyRef, valRef);
      }
      serializedTxOuts.clear();
   }

   /* 3. write txins */
   {
      auto tx = scanCtx_->db->beginTransaction(
         DB_SELECT::TXINS, LMDB::Mode::ReadWrite);
      for (const auto& txinPair : taskCtx_->spenders) {
         LMDB::DataRef keyRef{sizeof(uint64_t), (const uint8_t*)&txinPair.first};
         LMDB::DataRef valRef{sizeof(uint64_t), (const uint8_t*)&txinPair.second};
         tx->insert(keyRef, valRef);
      }
   }

   /* 4. write known hashes */
   {
      auto tx = scanCtx_->db->beginTransaction(
         DB_SELECT::KNOWNHASHES, LMDB::Mode::ReadWrite);
      for (const auto& hashMap : taskCtx_->hashMaps) {
         for (const auto& hashPair : hashMap) {
            //do we know this hash?
            LMDB::DataRef keyRef{32, (const uint8_t*)hashPair.first.data};
            auto keyForHash = tx->get(keyRef);

            if (keyForHash.len == 0) {
               //we do not know this hash, commit our single key
               LMDB::DataRef valRef{8, (const uint8_t*)&hashPair.second};
               tx->insert(keyRef, valRef);
            } else {
               //we know this hash, deser the keys
               BinaryRefReader brrKeys{
                  (const uint8_t*)keyForHash.data,
                  keyForHash.len
               };

               //ward against mangled entries at deser
               std::vector<Types::TxKey> keys;
               size_t keyCount = keyForHash.len / sizeof(Types::TxKey);
               keys.reserve(keyCount);

               bool haveKey = false;
               for (size_t i = 0; i < keyCount; i++) {
                  keys.emplace_back(brrKeys.get_uint64_t());
                  if (keys.back() == hashPair.second) {
                     haveKey = true;
                     break;
                  }
               }

               if (haveKey) {
                  //we already have this key for this hash, nothing to do
                  continue;
               }

               //add our new key; we suspect it is more relevant than those
               //already on record, so make it appear first
               BinaryWriter bwKeys{ (keys.size() + 1) * 8 };
               bwKeys.put_uint64_t(hashPair.second);
               for (const auto& key : keys) {
                  bwKeys.put_uint64_t(key);
               }

               //write the updated set of keys
               auto serializedKeys = bwKeys.getDataRef();
               LMDB::DataRef valRef{
                  serializedKeys.getSize(),
                  serializedKeys.getPtr()
               };
               tx->insert(keyRef, valRef);
            }
         }
      }
   }

   /* 5. TODO: update top scanned hash */

   taskCtx_->bumpState();
   if (true) {
      auto cachedBytes = scanCtx_->getBlockDataCacheSize();
      Types::FileId minFId = taskCtx_->startHeader->getBlockFileId();
      Types::FileId maxFId = taskCtx_->startHeader->getBlockFileId();
      for (const auto& block : taskCtx_->blocksToScan) {
         minFId = std::min(minFId, block.header->getBlockFileId());
         maxFId = std::max(maxFId, block.header->getBlockFileId());
      }
      auto lastBlockToScan = taskCtx_->blocksToScan.at(
         taskCtx_->blocksToScan.size() - 1);
      LOGINFO << std::format("scanned from height {} to {} (blocks left in cache: {} MB), fileId {} to {}",
         taskCtx_->startHeader->getBlockHeight(), lastBlockToScan.header->getBlockHeight(),
         cachedBytes / 1048576, minFId, maxFId);
      //taskCtx_->printStats(scanCtx_->start);
   }

   //this is the last job in this task
   if (taskCtx_->isFinal()) {
      //this is the last task for this scan, notify the caller
      auto lastScannedBlock = taskCtx_->blocksToScan.at(
         taskCtx_->blocksToScan.size() - 1);
      scanCtx_->setFinality(lastScannedBlock.header->getThisHash());
   }
   return Threading::Job::Finality::JOB_DONE_TASK_DONE;
}
