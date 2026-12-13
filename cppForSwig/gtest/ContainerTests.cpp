////////////////////////////////////////////////////////////////////////////////
//                                                                            //
//  Copyright (C) 2016, goatpig                                               //
//  Distributed under the MIT license                                         //
//  See LICENSE-MIT or https://opensource.org/licenses/MIT                    //
//                                                                            //
////////////////////////////////////////////////////////////////////////////////

#include <iostream>
#include <stdlib.h>
#include <stdint.h>
#include <thread>
#include <atomic>
#include <future>
#include <memory>
#include <gtest/gtest.h>

#include "Utils/ThreadSafeClasses.h"

using namespace std;
using namespace Armory::Threading;
using namespace std::chrono_literals;

////////////////////////////////////////////////////////////////////////////////
class ContainerTests : public ::testing::Test
{
protected:

   uint64_t threadCount_;

   void SetUp() override
   {
      threadCount_ = thread::hardware_concurrency() * 2;
   }

   void TearDown() override
   {}
};

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, TransactionalMap)
{
   unsigned iterations = 200;
   TransactionalMap<unsigned, unsigned> theMap;

   auto insert_thread = [&theMap, &iterations](unsigned id)
   {
      for (auto i = id * iterations; i < (id + 1) * iterations; i++) {
         theMap.insert(make_pair(i, i));
      }
   };

   auto find_thread = [&theMap, &iterations](unsigned id, uint32_t* tally)
   {
      *tally = 0;
      for (auto i = id * iterations; i < (id + 1) * iterations; i++) {
         auto mapptr = theMap.get();
         auto iter = mapptr->find(i);
         if (iter != mapptr->end()) {
            *tally += iter->second;
         }
      }
   };

   std::vector<std::thread> vecthr;
   vecthr.reserve(threadCount_);
   for (unsigned i = 0; i < threadCount_; i++) {
      vecthr.emplace_back(std::thread(insert_thread, i));
   }

   for (auto& thr : vecthr) {
      if (thr.joinable()) {
         thr.join();
      }
   }

   vecthr.clear();
   std::vector<uint32_t> tallies(threadCount_);
   for (unsigned i = 0; i < threadCount_; i++) {
      vecthr.emplace_back(std::thread(find_thread, i, &tallies[i]));
   }
   insert_thread(threadCount_);

   for (auto& thr : vecthr) {
      if (thr.joinable()) {
         thr.join();
      }
   }

   uint32_t total = 0;
   for (const auto& tally : tallies) {
      total += tally;
   }

   uint32_t maxtotal = threadCount_ * iterations - 1;
   uint32_t calctotal = (maxtotal + 1) * maxtotal;
   calctotal /= 2;

   EXPECT_EQ(total, calctotal);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, Queue_Sequential)
{
   Queue<uint64_t> theStack;
   unsigned iterCount = 100000;

   auto push_thread = [&theStack, iterCount](uint64_t* tally)
   {
      //create random numbers, push to queue, increment tally
      srand(time(0));

      *tally = 0;
      for (unsigned i = 0; i < iterCount; i++) {
         uint64_t val = rand();
         *tally += val;
         theStack.push_back(std::move(val));
      }
   };

   auto pop_thread = [&theStack](uint64_t* tally)
   {
      //pop from queue, increment tally
      *tally = 0;
      while (true) {
         try {
            *tally += theStack.pop_front();
         } catch (const IsEmpty&) {
            break;
         }
      }
   };

   //producers
   std::vector<std::thread> push_threads;
   push_threads.reserve(threadCount_);
   std::vector<uint64_t> push_tallies(threadCount_);
   for (unsigned i = 0; i < threadCount_; i++) {
      push_threads.emplace_back(std::thread(push_thread, &push_tallies[i]));
   }

   for (auto& pushthr : push_threads) {
      if (pushthr.joinable()) {
         pushthr.join();
      }
   }
   EXPECT_EQ(theStack.count(), threadCount_ * iterCount);

   //consumers
   std::vector<std::thread> pop_threads;
   pop_threads.reserve(threadCount_);
   std::vector<uint64_t> pop_tallies(threadCount_);
   for (unsigned y = 0; y < threadCount_; y++) {
      pop_threads.emplace_back(std::thread(pop_thread, &pop_tallies[y]));
   }

   for (auto& popthr : pop_threads) {
      if (popthr.joinable()) {
         popthr.join();
      }
   }

   uint64_t pushtally = 0;
   for (const auto& tally : push_tallies) {
      pushtally += tally;
   }

   uint64_t poptally = 0;
   for (const auto& tally : pop_tallies) {
      poptally += tally;
   }

   EXPECT_EQ(pushtally, poptally);
   EXPECT_EQ(theStack.count(), 0ULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, Queue_Concurrent)
{
   Queue<uint64_t> theStack;
   unsigned iterCount = 100000;

   auto push_thread = [&theStack, iterCount](uint64_t* tally)
   {
      //create random numbers, push to pile, increment tally
      srand(time(0));

      *tally = 0;
      for (unsigned i = 0; i < iterCount; i++) {
         uint64_t val = rand();
         *tally += val;
         theStack.push_back(std::move(val));
      }
   };

   auto pop_thread = [&theStack](uint64_t* tally, std::shared_ptr<std::atomic<bool>> done)
   {
      //pop from pile, increment tally
      *tally = 0;
      while (!done->load(memory_order_acquire)) {
         try {
            while (true) {
               *tally += theStack.pop_front();
            }
         } catch (const IsEmpty&) {}
      }
   };

   auto stop_pop_threads = std::make_shared<std::atomic<bool>>();
   stop_pop_threads->store(false, memory_order_relaxed);

   std::vector<std::thread> push_threads, pop_threads;
   std::vector<uint64_t> push_tallies(threadCount_), pop_tallies(threadCount_);

   push_threads.reserve(threadCount_);
   for (unsigned i = 0; i < threadCount_; i++) {
      push_threads.emplace_back(
         std::thread(push_thread, &push_tallies[i]));
   }

   for (unsigned y = 0; y < threadCount_; y++) {
      pop_threads.emplace_back(
         std::thread(pop_thread, &pop_tallies[y], stop_pop_threads));
   }

   for (auto& pushthr : push_threads) {
      if (pushthr.joinable()) {
         pushthr.join();
      }
   }
   stop_pop_threads->store(true, memory_order_release);

   for (auto& popthr : pop_threads) {
      if (popthr.joinable()) {
         popthr.join();
      }
   }

   uint64_t pushtally = 0;
   for (const auto& tally : push_tallies) {
      pushtally += tally;
   }

   uint64_t poptally = 0;
   for (const auto& tally : pop_tallies) {
      poptally += tally;
   }

   EXPECT_EQ(pushtally, poptally);
   EXPECT_EQ(theStack.count(), 0ULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, BlockingQueue_Sequential)
{
   BlockingQueue<uint64_t> theStack;
   unsigned iterCount = 100000;

   auto push_thread = [&theStack, iterCount](uint64_t* tally)
   {
      //create random numbers, push to pile, increment tally
      srand(time(0));

      *tally = 0;
      for (unsigned i = 0; i < iterCount; i++) {
         uint64_t val = rand();
         *tally += val;
         theStack.push_back(std::move(val));
      }
   };

   auto pop_thread = [&theStack](uint64_t* tally)
   {
      //pop from pile, increment tally
      *tally = 0;
      try {
         while (true) {
            *tally += theStack.pop_front();
         }
      } catch (const StopBlockingLoop&) {}
   };

   //run producers first
   std::vector<thread> push_threads;
   push_threads.reserve(threadCount_);
   std::vector<uint64_t> push_tallies(threadCount_);
   for (unsigned i = 0; i < threadCount_; i++) {
      push_threads.emplace_back(
         std::thread(push_thread, &push_tallies[i]));
   }

   for (auto& pushthr : push_threads) {
      if (pushthr.joinable()) {
         pushthr.join();
      }
   }

   uint64_t pushtally = 0;
   for (auto& tally : push_tallies) {
      pushtally += tally;
   }

   EXPECT_EQ(theStack.count(), threadCount_ * iterCount);
   theStack.completed();

   //run consumers now
   std::vector<thread> pop_threads;
   pop_threads.reserve(threadCount_);
   std::vector<uint64_t> pop_tallies(threadCount_);
   for (unsigned y = 0; y < threadCount_; y++) {
      pop_threads.emplace_back(
         std::thread(pop_thread, &pop_tallies[y]));
   }

   for (auto& popthr : pop_threads) {
      if (popthr.joinable()) {
         popthr.join();
      }
   }

   uint64_t poptally = 0;
   for (auto& tally : pop_tallies) {
      poptally += tally;
   }

   //final checks
   EXPECT_EQ(pushtally, poptally);
   EXPECT_EQ(theStack.count(), 0ULL);
   EXPECT_EQ(theStack.waiting(), 0);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, BlockingQueue_Concurrent)
{
   BlockingQueue<uint64_t> theStack;
   unsigned iterCount = 100000;

   auto push_thread = [&theStack, iterCount](uint64_t* tally)
   {
      //create random numbers, push to pile, increment tally
      srand(time(0));

      *tally = 0;
      for (unsigned i = 0; i < iterCount; i++) {
         uint64_t val = rand();
         *tally += val;
         theStack.push_back(std::move(val));
      }
   };

   auto pop_thread = [&theStack](uint64_t* tally)
   {
      //pop from pile, increment tally
      *tally = 0;
      try {
         while (true) {
            *tally += theStack.pop_front();
         }
      } catch (const StopBlockingLoop&) {}
   };

   //run producers and consumers concurrently
   std::vector<std::thread> push_threads, pop_threads;

   push_threads.reserve(threadCount_);
   std::vector<uint64_t> push_tallies(threadCount_);
   for (unsigned i = 0; i < threadCount_; i++) {
      push_threads.emplace_back(
         std::thread(push_thread, &push_tallies[i]));
   }

   pop_threads.reserve(threadCount_);
   std::vector<uint64_t> pop_tallies(threadCount_);
   for (unsigned y = 0; y < threadCount_; y++) {
      pop_threads.emplace_back(
         std::thread(pop_thread, &pop_tallies[y]));
   }

   //wait on producers
   for (auto& pushthr : push_threads) {
      if (pushthr.joinable()) {
         pushthr.join();
      }
   }
   theStack.completed();

   //wait on consumers
   for (auto& popthr : pop_threads) {
      if (popthr.joinable()) {
         popthr.join();
      }
   }

   //tally everything
   uint64_t pushtally = 0;
   for (auto& tally : push_tallies) {
      pushtally += tally;
   }

   uint64_t poptally = 0;
   for (auto& tally : pop_tallies) {
      poptally += tally;
   }

   //check tallies
   EXPECT_EQ(theStack.waiting(), 0);
   EXPECT_EQ(pushtally, poptally);
   EXPECT_EQ(theStack.count(), 0ULL);

   theStack.clear();
   push_threads.clear();
   pop_threads.clear();

   //run again, then terminate with entries left in the queue. Consumers
   //popping as fast as the producers push can empty it before terminate()
   //runs, so each one takes a single entry and waits for terminate() before
   //popping again
   std::promise<void> terminatedProm;
   std::shared_future<void> terminatedFut = terminatedProm.get_future();
   std::atomic<unsigned> popCount{0};
   std::atomic<unsigned> stopCount{0};
   auto pop_once_thread = [&theStack, &popCount, &stopCount, terminatedFut]()
   {
      theStack.pop_front();
      ++popCount;
      terminatedFut.wait();
      try {
         theStack.pop_front();
      } catch (const StopBlockingLoop&) {
         ++stopCount;
      }
   };

   for (unsigned i = 0; i < threadCount_; i++) {
      push_threads.emplace_back(
         std::thread(push_thread, &push_tallies[i]));
   }

   for (unsigned y = 0; y < threadCount_; y++) {
      pop_threads.emplace_back(std::thread(pop_once_thread));
   }

   for (auto& pushthr : push_threads) {
      if (pushthr.joinable()) {
         pushthr.join();
      }
   }
   while (popCount.load() < threadCount_) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
   }
   theStack.terminate();
   terminatedProm.set_value();

   for (auto& popthr : pop_threads) {
      if (popthr.joinable()) {
         popthr.join();
      }
   }

   //every consumer's pop_front() after terminate() throws StopBlockingLoop
   EXPECT_EQ(stopCount.load(), threadCount_);
   EXPECT_EQ(theStack.count(), threadCount_ * (iterCount - 1));
   theStack.clear();
   EXPECT_EQ(theStack.count(), 0ULL);
}

////////////////////////////////////////////////////////////////////////////////
namespace {
   /*
   Park consumers on an empty queue and terminate it once they are all inside
   pop_front: some of them may be between the flag check and the wait at that
   point, which is where a notification sent without the lock gets lost.
   Returns the trial at which a consumer missed terminate(), 0 if none did.
   The consumers are detached and own the queue, so a lost wakeup fails the
   test instead of hanging it.
   */
   template<typename Q, typename PopFunc>
   unsigned terminateWakesConsumers(unsigned trials, unsigned consumers,
      PopFunc popFunc)
   {
      for (unsigned trial = 1; trial <= trials; trial++) {
         auto queue = std::make_shared<Q>();
         auto stopped = std::make_shared<std::atomic<unsigned>>(0);
         for (unsigned i = 0; i < consumers; i++) {
            std::thread([queue, stopped, popFunc]() {
               try {
                  popFunc(*queue);
               } catch (const StopBlockingLoop&) {
                  ++*stopped;
               } catch (...) {}
            }).detach();
         }

         while (queue->waiting() < (int)consumers) {
            std::this_thread::yield();
         }
         queue->terminate();

         auto deadline = std::chrono::steady_clock::now() + 5s;
         while (stopped->load() < consumers) {
            if (std::chrono::steady_clock::now() > deadline) {
               return trial;
            }
            std::this_thread::sleep_for(1ms);
         }
      }
      return 0;
   }
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, BlockingQueue_TerminateWakesConsumers)
{
   auto lostAt = terminateWakesConsumers<BlockingQueue<int>>(
      1000, 4, [](BlockingQueue<int>& q) { q.pop_front(); });
   EXPECT_EQ(lostAt, 0U) << "a consumer missed terminate()";
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, TimedQueue_TerminateWakesConsumers)
{
   //a missed terminate() leaves the consumer waiting until its timeout
   auto lostAt = terminateWakesConsumers<TimedQueue<int>>(
      1000, 4, [](TimedQueue<int>& q) { q.pop_front(60s); });
   EXPECT_EQ(lostAt, 0U) << "a consumer missed terminate()";
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, BlockingQueue_CompletedWakesConsumers)
{
   /*
   completed() runs while the consumers are still entering pop_front, after a
   delay that changes with each trial: a consumer that is counted as waiting
   but hasn't read the flag yet has to see it or get the notification. The
   consumers are detached and own the queue, so a lost wakeup fails the test
   instead of hanging it.
   */
   const unsigned trials = 20000;
   const unsigned consumers = 2;
   unsigned lostAt = 0;
   for (unsigned trial = 1; trial <= trials && lostAt == 0; trial++) {
      auto queue = std::make_shared<BlockingQueue<int>>();
      auto stopped = std::make_shared<std::atomic<unsigned>>(0);
      auto go = std::make_shared<std::atomic<bool>>(false);
      for (unsigned i = 0; i < consumers; i++) {
         std::thread([queue, stopped, go]() {
            while (!go->load()) {}
            try {
               queue->pop_front();
            } catch (const StopBlockingLoop&) {
               ++*stopped;
            } catch (...) {}
         }).detach();
      }

      go->store(true);
      for (unsigned spin = trial % 64; spin > 0; spin--) {
         std::this_thread::yield();
      }
      queue->completed();

      auto deadline = std::chrono::steady_clock::now() + 5s;
      while (stopped->load() < consumers) {
         if (std::chrono::steady_clock::now() > deadline) {
            lostAt = trial;
            break;
         }
         std::this_thread::yield();
      }
   }
   EXPECT_EQ(lostAt, 0U) << "a consumer missed completed()";
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, BlockingQueue_ClearLetsConsumersOut)
{
   /*
   clear() resets the completed flag right after completed() returns, so
   completed() has to wait for the consumers inside pop_front to leave it:
   a consumer parked on the empty queue gets out with StopBlockingLoop.
   */
   const unsigned trials = 100;
   unsigned stuckAt = 0;
   for (unsigned trial = 1; trial <= trials && stuckAt == 0; trial++) {
      auto queue = std::make_shared<BlockingQueue<int>>();
      auto stopped = std::make_shared<std::atomic<bool>>(false);
      std::thread([queue, stopped]() {
         try {
            queue->pop_front();
         } catch (const StopBlockingLoop&) {
            stopped->store(true);
         } catch (...) {}
      }).detach();

      while (queue->waiting() == 0) {
         std::this_thread::yield();
      }
      queue->clear();

      auto deadline = std::chrono::steady_clock::now() + 5s;
      while (!stopped->load()) {
         if (std::chrono::steady_clock::now() > deadline) {
            stuckAt = trial;
            queue->terminate();
            break;
         }
         std::this_thread::yield();
      }
   }
   EXPECT_EQ(stuckAt, 0U) << "a consumer stayed in pop_front after clear()";
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, TimedQueue_Concurrent)
{
   TimedQueue<uint64_t> theStack;
   unsigned iterCount = 35000;

   auto push_thread = [&](uint64_t* tally)
   {
      //create random numbers, push to pile, increment tally
      srand(time(0));
      for (unsigned i = 0; i < iterCount; i++) {
         uint64_t val = rand();
         *tally += val;
         theStack.push_back(move(val));
      }
   };

   auto pop_thread = [&theStack](uint64_t* tally)
   {
      //pop from pile, increment tally
      try {
         while (true) {
            *tally += theStack.pop_front(2s);
         }
      } catch (const StackTimedOutException&) {
         //thread will exit when control reaches here
      }
   };

   std::vector<std::thread> push_threads, pop_threads;
   push_threads.reserve(threadCount_); pop_threads.reserve(threadCount_);
   std::vector<uint64_t> push_tallies(threadCount_), pop_tallies(threadCount_);

   //start consumer threads
   for (unsigned y = 0; y < threadCount_; y++) {
      pop_threads.emplace_back(
         std::thread(pop_thread, &pop_tallies[0] + y));
   }

   //producer threads, wave 1
   for (unsigned i = 0; i < threadCount_; i++) {
      push_threads.emplace_back(
         std::thread(push_thread, &push_tallies[0] + i));
   }
   for (auto& pushthr : push_threads) {
      if (pushthr.joinable()) {
         pushthr.join();
      }
   }
   push_threads.clear();

   //wave 2
   std::this_thread::sleep_for(1s);
   for (unsigned i = 0; i < threadCount_; i++) {
      push_threads.emplace_back(
         std::thread(push_thread, &push_tallies[0] + i));
   }
   for (auto& pushthr : push_threads) {
      if (pushthr.joinable()) {
         pushthr.join();
      }
   }
   push_threads.clear();

   //wave 3
   std::this_thread::sleep_for(1s);
   for (unsigned i = 0; i < threadCount_; i++) {
      push_threads.emplace_back(
         std::thread(push_thread, &push_tallies[0] + i));
   }
   for (auto& pushthr : push_threads) {
      if (pushthr.joinable()) {
         pushthr.join();
      }
   }

   //wait on consumers to exit
   for (auto& popthr : pop_threads) {
      if (popthr.joinable()) {
         popthr.join();
      }
   }

   uint64_t pushtally = 0;
   for (auto& tally : push_tallies) {
      pushtally += tally;
   }

   uint64_t poptally = 0;
   for (auto& tally : pop_tallies) {
      poptally += tally;
   }

   EXPECT_EQ(theStack.waiting(), 0);
   EXPECT_EQ(pushtally, poptally);
   EXPECT_EQ(theStack.count(), 0ULL);

   //run producers again, without consumers
   push_threads.clear();
   push_tallies.clear(); push_tallies.resize(threadCount_);
   for (unsigned i = 0; i < threadCount_; i++) {
      push_threads.emplace_back(
         std::thread(push_thread, &push_tallies[0] + i));
   }
   for (auto& pushthr : push_threads) {
      if (pushthr.joinable()) {
         pushthr.join();
      }
   }

   pushtally = 0;
   for (auto& tally : push_tallies) {
      pushtally += tally;
   }
   ASSERT_NE(pushtally, 0);

   //check pop_all tally consistency
   auto values = theStack.pop_all();
   poptally = 0;
   for (auto& val : values) {
      poptally += val;
   }

   EXPECT_EQ(theStack.waiting(), 0);
   EXPECT_EQ(pushtally, poptally);
   EXPECT_EQ(theStack.count(), 0ULL);
}

////////////////////////////////////////////////////////////////////////////////
TEST_F(ContainerTests, TimedQueue_SingleConsumer)
{
   /*
   One consumer, many producers, random sleeps between pushes
   */
   TimedQueue<uint64_t> theStack;
   unsigned producerCount = 5;

   //consumer
   std::promise<uint64_t> consumerProm;
   auto consumerFut = consumerProm.get_future();
   auto consumer = [&theStack](std::promise<uint64_t> myProm)
   {
      uint64_t tally = 0;
      while (true) {
         try {
            tally += theStack.pop_front(1s);
         } catch (const StopBlockingLoop&) {
            break;
         } catch (const StackTimedOutException&) {
            continue;
         }
      }
      myProm.set_value(tally);
   };

   //producer
   auto producer = [&theStack](std::promise<uint64_t> prom)
   {
      srand(time(0));
      uint64_t tally = 0;
      for (unsigned i=0; i<200; i++) {
         //random sleep duration then push to queue
         std::chrono::milliseconds toSleep{ rand() % 300 };
         if (toSleep > 50ms) {
            std::this_thread::sleep_for(toSleep);
         }

         uint64_t val = rand();
         tally += val;
         theStack.push_back(std::move(val));
      }

      std::this_thread::sleep_for(100ms);
      prom.set_value(tally);
   };

   //start consumer thread
   std::thread consumerThr(consumer, std::move(consumerProm));
   if (consumerThr.joinable()) {
      consumerThr.detach();
   }

   //start producers
   std::vector<std::future<uint64_t>> futs;
   futs.reserve(producerCount);
   for (unsigned i=0; i<producerCount; i++) {
      std::promise<uint64_t> thrProm;
      futs.emplace_back(thrProm.get_future());
      std::thread producerThr(producer, std::move(thrProm));
      if (producerThr.joinable()) {
         producerThr.detach();
      }

      //stagger producers
      std::this_thread::sleep_for(1s);
   }

   //tally producer side
   uint64_t producerTally = 0;
   for (auto& fut : futs) {
      producerTally += fut.get();
   }
   ASSERT_NE(producerTally, 0);

   //shutdown consumer and get its tally
   theStack.terminate();
   auto consumerTally = consumerFut.get();

   //check tallies
   EXPECT_EQ(producerTally, consumerTally);
   EXPECT_EQ(theStack.waiting(), 0);
   EXPECT_EQ(theStack.count(), 0ULL);
}

////////////////////////////////////////////////////////////////////////////////
GTEST_API_ int main(int argc, char **argv)
{
#ifdef _MSC_VER
   _CrtSetDbgFlag(_CRTDBG_ALLOC_MEM_DF | _CRTDBG_LEAK_CHECK_DF);
#endif

   testing::InitGoogleTest(&argc, argv);
   int exitCode = RUN_ALL_TESTS();
   return exitCode;
}
